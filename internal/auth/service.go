package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"intelligence-platform/pkg/crypto"
	"intelligence-platform/pkg/email"
	"intelligence-platform/pkg/middleware"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
)

const mfaIssuer = "Ko'z Intelligence Platform"

var ErrInvalidSession = errors.New("refresh token expired or revoked")
var ErrMFAAlreadyEnabled = errors.New("MFA is already enabled; disable it with a current code before enrolling again")

const (
	accessTokenTTL     = 15 * time.Minute
	refreshTokenTTL    = 7 * 24 * time.Hour
	passwordResetTTL   = 15 * time.Minute
	passwordResetBytes = 32
)

// Service handles authentication business logic.
type Service struct {
	db               *mongo.Database
	jwtSecret        string
	jwtRefreshSecret string
	log              *zap.Logger
	// devMode gates whether ForgotPassword echoes the raw reset token/link in
	// its response, and whether the token is also written to the server log
	// (never do either outside development — see ForgotPassword).
	devMode bool
	// emailSender delivers the password-reset link. Falls back to a no-op
	// (logging) sender when SMTP isn't configured — see pkg/email.
	emailSender email.Sender
	// appBaseURL is the frontend origin used to build the link embedded in
	// the reset email, e.g. {appBaseURL}/reset-password?token=...
	appBaseURL string
}

// passwordResetToken is the stored password-reset-token document, keyed by
// the SHA-256 hash of the (single-use) random token handed to the user, and
// TTL-expired via seed.go's index on expires_at.
type passwordResetToken struct {
	TokenHash string    `bson:"_id"`
	UserID    string    `bson:"user_id"`
	ExpiresAt time.Time `bson:"expires_at"`
	Used      bool      `bson:"used"`
}

// NewService creates a new auth service. sender delivers password-reset
// emails (pass a *email.NoopSender to disable real delivery); appBaseURL is
// used to build the link in that email and defaults to
// email.DefaultAppBaseURL when empty.
func NewService(db *mongo.Database, jwtSecret, jwtRefreshSecret string, log *zap.Logger, devMode bool, sender email.Sender, appBaseURL string) *Service {
	if sender == nil {
		sender = &email.NoopSender{}
	}
	if appBaseURL == "" {
		appBaseURL = email.DefaultAppBaseURL
	}
	return &Service{
		db:               db,
		jwtSecret:        jwtSecret,
		jwtRefreshSecret: jwtRefreshSecret,
		log:              log,
		devMode:          devMode,
		emailSender:      sender,
		appBaseURL:       appBaseURL,
	}
}

func (s *Service) users() *mongo.Collection    { return s.db.Collection("users") }
func (s *Service) sessions() *mongo.Collection { return s.db.Collection("sessions") }
func (s *Service) passwordResetTokens() *mongo.Collection {
	return s.db.Collection("password_reset_tokens")
}

func hashResetToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// hashRefreshToken mirrors hashResetToken — a session's stored token_hash is
// never the raw refresh token, same reasoning as passwordResetToken.
func hashRefreshToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ValidateAccessSession checks the mutable server-side facts behind a signed
// access token. This closes the token's former 15-minute revocation window:
// deleting a session, suspending/deleting an account, or changing its role or
// clearance now invalidates the old token on the very next request.
func (s *Service) ValidateAccessSession(ctx context.Context, claims *middleware.Claims) error {
	if claims == nil || claims.UserID == "" || claims.SessionID == "" {
		return middleware.ErrInactiveAccessSession
	}

	err := s.sessions().FindOne(ctx, bson.M{
		"_id":        claims.SessionID,
		"user_id":    claims.UserID,
		"expires_at": bson.M{"$gt": time.Now()},
	}, options.FindOne().SetProjection(bson.M{"_id": 1})).Err()
	if errors.Is(err, mongo.ErrNoDocuments) {
		return middleware.ErrInactiveAccessSession
	}
	if err != nil {
		return fmt.Errorf("validate access session: %w", err)
	}

	var user struct {
		Role           string `bson:"role"`
		ClearanceLevel int    `bson:"clearance_level"`
		Status         string `bson:"status"`
	}
	err = s.users().FindOne(ctx, bson.M{"_id": claims.UserID}, options.FindOne().SetProjection(bson.M{
		"role": 1, "clearance_level": 1, "status": 1,
	})).Decode(&user)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return middleware.ErrInactiveAccessSession
	}
	if err != nil {
		return fmt.Errorf("validate access user: %w", err)
	}
	if user.Status != "active" || user.Role != claims.Role || user.ClearanceLevel != claims.ClearanceLevel {
		return middleware.ErrInactiveAccessSession
	}
	return nil
}

// deviceLabelFromUA derives a short, human-readable label like "Chrome on
// Windows" from a browser's User-Agent string for the sessions list — good
// enough to tell active sessions apart at a glance, not a full UA parser.
func deviceLabelFromUA(ua string) string {
	browser := "Unknown browser"
	switch {
	case strings.Contains(ua, "Edg/"):
		browser = "Edge"
	case strings.Contains(ua, "OPR/"), strings.Contains(ua, "Opera"):
		browser = "Opera"
	case strings.Contains(ua, "Firefox/"):
		browser = "Firefox"
	case strings.Contains(ua, "Chrome/"):
		browser = "Chrome"
	case strings.Contains(ua, "Safari/"):
		browser = "Safari"
	}

	os := "Unknown OS"
	switch {
	case strings.Contains(ua, "Windows"):
		os = "Windows"
	// iPhone/iPad before Android/macOS: an iOS UA's own compatibility string
	// ("CPU iPhone OS 17_1 like Mac OS X") contains "Mac OS X" verbatim, so
	// checking that case first would misread every iPhone as a Mac.
	case strings.Contains(ua, "iPhone"), strings.Contains(ua, "iPad"):
		os = "iOS"
	case strings.Contains(ua, "Mac OS X"), strings.Contains(ua, "Macintosh"):
		os = "macOS"
	case strings.Contains(ua, "Android"):
		os = "Android"
	case strings.Contains(ua, "Linux"):
		os = "Linux"
	}

	return browser + " on " + os
}

// Login validates credentials and returns a token pair. If the account has MFA
// enabled, a valid TOTP code must be supplied; when it is missing the response
// signals mfa_required instead of issuing tokens. userAgent/ip are recorded
// on the new session row (see createSession) purely for the sessions list's
// device label — never used for any authorization decision.
func (s *Service) Login(ctx context.Context, email, password, otp, userAgent, ip string) (*LoginResponse, error) {
	user, err := s.getUserByEmail(ctx, email)
	if err != nil {
		return nil, fmt.Errorf("invalid credentials")
	}

	if !crypto.CheckPassword(password, user.PasswordHash) {
		return nil, fmt.Errorf("invalid credentials")
	}

	if user.Status != "active" {
		return nil, fmt.Errorf("account is %s", user.Status)
	}

	if user.MFAEnabled {
		if otp == "" {
			return &LoginResponse{MFARequired: true}, nil
		}
		if !totp.Validate(otp, user.MFASecret) {
			return nil, fmt.Errorf("invalid MFA code")
		}
	}

	// Update last login
	_, _ = s.users().UpdateByID(ctx, user.ID, bson.M{"$set": bson.M{"last_login": time.Now()}})

	sessionID := uuid.New().String()
	tokens, err := s.generateTokenPair(user, sessionID)
	if err != nil {
		return nil, fmt.Errorf("failed to generate tokens: %w", err)
	}

	if err := s.createSession(ctx, sessionID, user.ID, tokens.RefreshToken, userAgent, ip); err != nil {
		return nil, fmt.Errorf("failed to store session: %w", err)
	}

	return &LoginResponse{
		AccessToken:  tokens.AccessToken,
		RefreshToken: tokens.RefreshToken,
		ExpiresIn:    int(accessTokenTTL.Seconds()),
		User:         user,
	}, nil
}

// Refresh validates a refresh token and issues a new token pair, keeping the
// same session ID (and so the same row in the sessions list) — only the
// token strings and last_used_at/expires_at change, so this doesn't spawn a
// new "device" in the list every 15 minutes.
func (s *Service) Refresh(ctx context.Context, refreshTokenStr string) (*LoginResponse, error) {
	claims := &middleware.Claims{}
	token, err := jwt.ParseWithClaims(refreshTokenStr, claims, func(t *jwt.Token) (interface{}, error) {
		return []byte(s.jwtRefreshSecret), nil
	},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer("intelligence-platform"),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !token.Valid || claims.UserID == "" || claims.Subject != claims.UserID || claims.SessionID == "" {
		return nil, ErrInvalidSession
	}

	// Verify the session exists, belongs to this user, and its stored token
	// hash matches — a mismatch means this refresh token was already rotated
	// away (an old, reused token) or the session was revoked.
	var stored session
	err = s.sessions().FindOne(ctx, bson.M{"_id": claims.SessionID, "user_id": claims.UserID}).Decode(&stored)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, ErrInvalidSession
	}
	if err != nil {
		return nil, err
	}
	if stored.TokenHash != hashRefreshToken(refreshTokenStr) || !stored.ExpiresAt.After(time.Now()) {
		return nil, ErrInvalidSession
	}

	user, err := s.getUserByID(ctx, claims.UserID)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrInvalidSession
		}
		return nil, err
	}
	if user.Status != "active" {
		return nil, ErrInvalidSession
	}

	tokens, err := s.generateTokenPair(user, claims.SessionID)
	if err != nil {
		return nil, err
	}

	if err := s.rotateSession(ctx, claims.SessionID, refreshTokenStr, tokens.RefreshToken); err != nil {
		return nil, err
	}

	return &LoginResponse{
		AccessToken:  tokens.AccessToken,
		RefreshToken: tokens.RefreshToken,
		ExpiresIn:    int(accessTokenTTL.Seconds()),
		User:         user,
	}, nil
}

// Logout revokes exactly the caller's own session (identified by the access
// token's embedded session ID) — not every session the user has open on
// other devices. See RevokeSession/RevokeOtherSessions for those.
func (s *Service) Logout(ctx context.Context, sessionID string) error {
	if sessionID == "" {
		return nil
	}
	_, err := s.sessions().DeleteOne(ctx, bson.M{"_id": sessionID})
	return err
}

// ListSessions returns every session for userID (one per logged-in device),
// most-recently-used first, flagging whichever one matches currentSessionID.
func (s *Service) ListSessions(ctx context.Context, userID, currentSessionID string) ([]*SessionInfo, error) {
	cur, err := s.sessions().Find(ctx,
		bson.M{"user_id": userID, "expires_at": bson.M{"$gt": time.Now()}},
		options.Find().SetSort(bson.D{{Key: "last_used_at", Value: -1}}),
	)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	var rows []session
	if err := cur.All(ctx, &rows); err != nil {
		return nil, err
	}

	out := make([]*SessionInfo, 0, len(rows))
	for _, r := range rows {
		out = append(out, &SessionInfo{
			ID:          r.ID,
			DeviceLabel: r.DeviceLabel,
			IP:          r.IP,
			CreatedAt:   r.CreatedAt,
			LastUsedAt:  r.LastUsedAt,
			IsCurrent:   r.ID == currentSessionID,
		})
	}
	return out, nil
}

// RevokeSession deletes one session, scoped to userID so a caller can only
// ever revoke their own sessions — never another user's, even if they
// somehow guessed a valid-looking session ID.
func (s *Service) RevokeSession(ctx context.Context, userID, sessionID string) error {
	res, err := s.sessions().DeleteOne(ctx, bson.M{"_id": sessionID, "user_id": userID})
	if err != nil {
		return err
	}
	if res.DeletedCount == 0 {
		return mongo.ErrNoDocuments
	}
	return nil
}

// RevokeOtherSessions deletes every session for userID except
// currentSessionID ("log out of other devices") and reports how many were revoked.
func (s *Service) RevokeOtherSessions(ctx context.Context, userID, currentSessionID string) (int64, error) {
	res, err := s.sessions().DeleteMany(ctx, bson.M{
		"user_id": userID,
		"_id":     bson.M{"$ne": currentSessionID},
	})
	if err != nil {
		return 0, err
	}
	return res.DeletedCount, nil
}

// GetMe returns the full user profile for a given user ID.
func (s *Service) GetMe(ctx context.Context, userID string) (*User, error) {
	return s.getUserByID(ctx, userID)
}

// ChangePassword verifies the caller's current password, stores the new
// (bcrypt-hashed) one, and revokes the user's refresh token so every other
// session is forced to re-authenticate.
func (s *Service) ChangePassword(ctx context.Context, userID, currentPassword, newPassword string) error {
	user, err := s.getUserByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("user not found")
	}

	if !crypto.CheckPassword(currentPassword, user.PasswordHash) {
		return fmt.Errorf("current password is incorrect")
	}

	if len(newPassword) < 8 {
		return fmt.Errorf("new password must be at least 8 characters")
	}

	hash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	if _, err := s.users().UpdateByID(ctx, userID, bson.M{"$set": bson.M{"password_hash": hash}}); err != nil {
		return fmt.Errorf("failed to update password: %w", err)
	}

	// Revoke every session — a password change should end every logged-in
	// device, not just the one that made the change.
	if _, err := s.sessions().DeleteMany(ctx, bson.M{"user_id": userID}); err != nil {
		s.log.Error("failed to revoke sessions after password change", zap.Error(err))
	}

	return nil
}

// ForgotPassword issues a single-use, TTL-expiring password-reset token for
// the given email and emails the reset link (via s.emailSender — an SMTP
// sender when configured, otherwise a no-op logging fallback). It always
// returns a generic success response — whether or not the email is
// registered — to avoid leaking which addresses exist. The raw token/link is
// only ever written to the server log in development (see s.devMode); it is
// never logged in production, since it grants a password reset to whoever
// reads it.
func (s *Service) ForgotPassword(ctx context.Context, userEmail string) (*ForgotPasswordResponse, error) {
	resp := &ForgotPasswordResponse{
		Message: "if an account exists for that email, a password reset link has been sent",
	}

	user, err := s.getUserByEmail(ctx, userEmail)
	if err != nil {
		return resp, nil
	}

	token, err := crypto.GenerateToken(passwordResetBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to generate reset token: %w", err)
	}

	doc := passwordResetToken{
		TokenHash: hashResetToken(token),
		UserID:    user.ID,
		ExpiresAt: time.Now().Add(passwordResetTTL),
	}
	if _, err := s.passwordResetTokens().InsertOne(ctx, doc); err != nil {
		return nil, fmt.Errorf("failed to store reset token: %w", err)
	}

	link := fmt.Sprintf("/reset-password?token=%s", token)
	fullLink := fmt.Sprintf("%s%s", s.appBaseURL, link)

	// Only ever logged server-side in development — this token is
	// equivalent to the user's password until it's used or expires.
	if s.devMode {
		s.log.Info("password reset requested",
			zap.String("email", userEmail),
			zap.String("reset_token", token),
			zap.String("reset_link", link),
		)
	}

	body := fmt.Sprintf(
		"A password reset was requested for your account.\n\n"+
			"Use the link below to set a new password. It expires in %s.\n\n%s\n\n"+
			"If you did not request this, you can safely ignore this email.",
		passwordResetTTL, fullLink,
	)
	if err := s.emailSender.Send(userEmail, "Reset your password", body); err != nil {
		// Best-effort: a delivery failure shouldn't fail the request (which
		// must return the same generic response either way), but it should
		// be visible in the logs.
		s.log.Error("failed to send password reset email", zap.Error(err))
	}

	if s.devMode {
		resp.ResetToken = token
		resp.ResetLink = link
	}
	return resp, nil
}

// ErrInvalidResetToken is returned by ResetPassword when the token is
// unknown, already used, or expired — the only failure the client may see
// verbatim; anything else is an internal error the handler must not echo.
var ErrInvalidResetToken = errors.New("invalid or expired reset token")

// ResetPassword validates a reset token issued by ForgotPassword, sets the
// new (bcrypt-hashed) password, marks the token used, and revokes the user's
// refresh token so other sessions are forced to re-authenticate.
func (s *Service) ResetPassword(ctx context.Context, token, newPassword string) error {
	if len(newPassword) < 8 {
		return fmt.Errorf("new password must be at least 8 characters")
	}

	// Atomically claim the token (used=false → true) so two concurrent resets
	// with the same token can't both pass validation.
	var stored passwordResetToken
	err := s.passwordResetTokens().FindOneAndUpdate(ctx,
		bson.M{
			"_id":        hashResetToken(token),
			"used":       false,
			"expires_at": bson.M{"$gt": time.Now()},
		},
		bson.M{"$set": bson.M{"used": true}},
	).Decode(&stored)
	if err != nil {
		return ErrInvalidResetToken
	}

	hash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	if _, err := s.users().UpdateByID(ctx, stored.UserID, bson.M{"$set": bson.M{"password_hash": hash}}); err != nil {
		return fmt.Errorf("failed to update password: %w", err)
	}
	if _, err := s.sessions().DeleteMany(ctx, bson.M{"user_id": stored.UserID}); err != nil {
		s.log.Error("failed to revoke sessions after password reset", zap.Error(err))
	}

	return nil
}

// EnrollMFA generates a new TOTP secret for the user (not yet enabled — the
// user must confirm with VerifyMFA) and returns the enrollment details.
func (s *Service) EnrollMFA(ctx context.Context, userID string) (*MFAEnrollResponse, error) {
	user, err := s.getUserByID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("user not found")
	}
	if user.MFAEnabled {
		return nil, ErrMFAAlreadyEnabled
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: mfaIssuer, AccountName: user.Email})
	if err != nil {
		return nil, fmt.Errorf("failed to generate MFA secret: %w", err)
	}
	// Store the pending secret; MFAEnabled stays false until verified.
	res, err := s.users().UpdateOne(ctx,
		bson.M{"_id": userID, "mfa_enabled": bson.M{"$ne": true}},
		bson.M{"$set": bson.M{"mfa_secret": key.Secret(), "mfa_enabled": false}})
	if err != nil {
		return nil, err
	}
	if res.MatchedCount == 0 {
		return nil, ErrMFAAlreadyEnabled
	}
	return &MFAEnrollResponse{Secret: key.Secret(), OTPAuthURL: key.URL()}, nil
}

// VerifyMFA confirms the pending TOTP secret and enables MFA for the user.
func (s *Service) VerifyMFA(ctx context.Context, userID, otp string) error {
	user, err := s.getUserByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("user not found")
	}
	if user.MFASecret == "" {
		return fmt.Errorf("no pending MFA enrollment; call enroll first")
	}
	if !totp.Validate(otp, user.MFASecret) {
		return fmt.Errorf("invalid MFA code")
	}
	res, err := s.users().UpdateOne(ctx, bson.M{"_id": userID, "mfa_secret": user.MFASecret}, bson.M{"$set": bson.M{"mfa_enabled": true}})
	if err != nil {
		return err
	}
	if res.MatchedCount == 0 {
		return fmt.Errorf("MFA enrollment changed; enroll again")
	}
	return nil
}

// DisableMFA turns off MFA after verifying a current code.
func (s *Service) DisableMFA(ctx context.Context, userID, otp string) error {
	user, err := s.getUserByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("user not found")
	}
	if !user.MFAEnabled {
		return fmt.Errorf("MFA is not enabled")
	}
	if !totp.Validate(otp, user.MFASecret) {
		return fmt.Errorf("invalid MFA code")
	}
	_, err = s.users().UpdateByID(ctx, userID, bson.M{"$set": bson.M{"mfa_enabled": false, "mfa_secret": ""}})
	return err
}

// generateTokenPair creates access + refresh JWT tokens for user, both
// tagged with sessionID — a fresh uuid on login, or the existing session's
// ID when rotating tokens on refresh (see Refresh).
func (s *Service) generateTokenPair(user *User, sessionID string) (*TokenPair, error) {
	now := time.Now()

	accessClaims := middleware.Claims{
		UserID:         user.ID,
		Email:          user.Email,
		Role:           user.Role,
		ClearanceLevel: user.ClearanceLevel,
		SessionID:      sessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   user.ID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(accessTokenTTL)),
			Issuer:    "intelligence-platform",
		},
	}
	accessToken := jwt.NewWithClaims(jwt.SigningMethodHS256, accessClaims)
	accessStr, err := accessToken.SignedString([]byte(s.jwtSecret))
	if err != nil {
		return nil, err
	}

	refreshClaims := middleware.Claims{
		UserID:    user.ID,
		Email:     user.Email,
		Role:      user.Role,
		SessionID: sessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        uuid.New().String(),
			Subject:   user.ID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(refreshTokenTTL)),
			Issuer:    "intelligence-platform",
		},
	}
	refreshTok := jwt.NewWithClaims(jwt.SigningMethodHS256, refreshClaims)
	refreshStr, err := refreshTok.SignedString([]byte(s.jwtRefreshSecret))
	if err != nil {
		return nil, err
	}

	return &TokenPair{AccessToken: accessStr, RefreshToken: refreshStr, SessionID: sessionID}, nil
}

// createSession inserts a new session row — one per login, so a user can
// have any number of these at once (one per device), each independently
// revocable. userAgent/ip are best-effort display metadata only.
func (s *Service) createSession(ctx context.Context, sessionID, userID, refreshTok, userAgent, ip string) error {
	now := time.Now()
	doc := session{
		ID:          sessionID,
		UserID:      userID,
		TokenHash:   hashRefreshToken(refreshTok),
		DeviceLabel: deviceLabelFromUA(userAgent),
		IP:          ip,
		CreatedAt:   now,
		LastUsedAt:  now,
		ExpiresAt:   now.Add(refreshTokenTTL),
	}
	_, err := s.sessions().InsertOne(ctx, doc)
	return err
}

// rotateSession updates an existing session's stored token hash and
// last_used_at/expires_at in place — called on every successful
// /auth/refresh. Deliberately does NOT touch device_label/ip/created_at, and
// deliberately does NOT insert a new row: minting a new session per refresh
// would make "list active sessions" show a "new device" every 15 minutes.
func (s *Service) rotateSession(ctx context.Context, sessionID, previousToken, refreshTok string) error {
	now := time.Now()
	res, err := s.sessions().UpdateOne(ctx,
		bson.M{"_id": sessionID, "token_hash": hashRefreshToken(previousToken), "expires_at": bson.M{"$gt": now}},
		bson.M{"$set": bson.M{
			"token_hash":   hashRefreshToken(refreshTok),
			"last_used_at": now,
			"expires_at":   now.Add(refreshTokenTTL),
		}},
	)
	if err != nil {
		return err
	}
	if res.MatchedCount == 0 {
		return ErrInvalidSession
	}
	return nil
}

func (s *Service) getUserByEmail(ctx context.Context, email string) (*User, error) {
	user := &User{}
	err := s.users().FindOne(ctx, bson.M{"email": strings.ToLower(strings.TrimSpace(email))}).Decode(user)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, fmt.Errorf("user not found")
		}
		return nil, err
	}
	return user, nil
}

func (s *Service) getUserByID(ctx context.Context, id string) (*User, error) {
	user := &User{}
	err := s.users().FindOne(ctx, bson.M{"_id": id}).Decode(user)
	if err != nil {
		return nil, err
	}
	return user, nil
}
