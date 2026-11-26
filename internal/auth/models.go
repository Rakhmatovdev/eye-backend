package auth

import (
	"time"
)

// User represents a platform user.
type User struct {
	ID             string     `json:"id" bson:"_id"`
	Email          string     `json:"email" bson:"email"`
	PasswordHash   string     `json:"-" bson:"password_hash"`
	FirstName      string     `json:"first_name" bson:"first_name"`
	LastName       string     `json:"last_name" bson:"last_name"`
	Role           string     `json:"role" bson:"role"`
	ClearanceLevel int        `json:"clearance_level" bson:"clearance_level"`
	Status         string     `json:"status" bson:"status"`
	MFAEnabled     bool       `json:"mfa_enabled" bson:"mfa_enabled"`
	MFASecret      string     `json:"-" bson:"mfa_secret"`
	LastLogin      *time.Time `json:"last_login,omitempty" bson:"last_login"`
	CreatedAt      time.Time  `json:"created_at" bson:"created_at"`
}

// LoginRequest is the body for POST /auth/login.
type LoginRequest struct {
	Email    string `json:"email" binding:"required,email"`
	Password string `json:"password" binding:"required,min=6"`
	OTP      string `json:"otp"` // required only when the account has MFA enabled
}

// LoginResponse is returned on successful login/refresh. When MFARequired is
// true the caller must resubmit with a valid OTP; the token fields are then
// empty. AccessToken/RefreshToken/ExpiresIn are deliberately excluded from
// the JSON response (json:"-") — the handler sets them as HttpOnly cookies
// instead (see SetAuthCookies in handler.go) rather than returning them in
// the body, where they'd be readable by any script on the page (XSS).
type LoginResponse struct {
	AccessToken  string `json:"-"`
	RefreshToken string `json:"-"`
	ExpiresIn    int    `json:"-"`
	MFARequired  bool   `json:"mfa_required,omitempty"`
	User         *User  `json:"user,omitempty"`
}

// MFAEnrollResponse is returned by POST /auth/mfa/enroll.
type MFAEnrollResponse struct {
	Secret     string `json:"secret"`
	OTPAuthURL string `json:"otpauth_url"`
}

// MFAVerifyRequest is the body for MFA verify/disable.
type MFAVerifyRequest struct {
	OTP string `json:"otp" binding:"required"`
}

// ChangePasswordRequest is the body for POST /auth/change-password.
type ChangePasswordRequest struct {
	CurrentPassword string `json:"current_password" binding:"required"`
	NewPassword     string `json:"new_password" binding:"required,min=8"`
}

// ForgotPasswordRequest is the body for POST /auth/forgot-password.
type ForgotPasswordRequest struct {
	Email string `json:"email" binding:"required,email"`
}

// ForgotPasswordResponse is returned by POST /auth/forgot-password. It is
// deliberately generic (identical shape whether or not the email is
// registered) to avoid leaking which addresses exist. ResetToken/ResetLink
// are only populated outside production — there is no email sender yet, so
// this is how the reset flow stays testable; the real value is always also
// written to the server log.
type ForgotPasswordResponse struct {
	Message    string `json:"message"`
	ResetToken string `json:"reset_token,omitempty"`
	ResetLink  string `json:"reset_link,omitempty"`
}

// ResetPasswordRequest is the body for POST /auth/reset-password.
type ResetPasswordRequest struct {
	Token       string `json:"token" binding:"required"`
	NewPassword string `json:"new_password" binding:"required,min=8"`
}

// TokenPair holds both access and refresh tokens plus the session ID
// embedded in both — the caller uses SessionID to create/update the
// corresponding sessions collection row.
type TokenPair struct {
	AccessToken  string
	RefreshToken string
	SessionID    string
}

// session is one logged-in device/browser for a user — the stored
// counterpart of a single access+refresh token pair. Unlike the old
// single-document-per-user refresh_tokens collection this replaces, a user
// can have any number of these at once (one per device), each independently
// revocable. TokenHash (not the raw refresh token) is what's compared on
// refresh — same reasoning as passwordResetToken's TokenHash in service.go:
// a DB read alone shouldn't hand over a directly-usable credential.
type session struct {
	ID          string    `bson:"_id"`
	UserID      string    `bson:"user_id"`
	TokenHash   string    `bson:"token_hash"`
	DeviceLabel string    `bson:"device_label"`
	IP          string    `bson:"ip"`
	CreatedAt   time.Time `bson:"created_at"`
	LastUsedAt  time.Time `bson:"last_used_at"`
	ExpiresAt   time.Time `bson:"expires_at"`
}

// SessionInfo is the API-facing view of a session — no TokenHash, and
// IsCurrent flags whichever session the requesting access token itself
// belongs to (so the UI can disable "revoke" on the session the user is
// looking at from, and drive a separate "log out of other devices" action).
type SessionInfo struct {
	ID          string    `json:"id"`
	DeviceLabel string    `json:"device_label"`
	IP          string    `json:"ip"`
	CreatedAt   time.Time `json:"created_at"`
	LastUsedAt  time.Time `json:"last_used_at"`
	IsCurrent   bool      `json:"is_current"`
}
