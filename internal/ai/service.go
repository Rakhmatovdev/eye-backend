// Package ai provides a multi-provider AI analyst assistant. It grounds replies
// in a live snapshot of the platform's data (entities, threats, incidents, …)
// and answers via a LOCAL model (Ollama), the Anthropic Claude API, or a
// deterministic simulated fallback — whichever is available. All platform data
// is synthetic demo data.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
)

const (
	anthropicURL     = "https://api.anthropic.com/v1/messages"
	anthropicVersion = "2023-06-01"
)

type Service struct {
	db     *mongo.Database
	log    *zap.Logger
	cfg    Config
	client *http.Client
}

func NewService(db *mongo.Database, log *zap.Logger, cfg Config) *Service {
	return &Service{db: db, log: log, cfg: cfg, client: &http.Client{Timeout: 90 * time.Second}}
}

// Chat answers a user message, grounded in a live platform snapshot. It picks a
// provider based on config and availability, falling back gracefully.
func (s *Service) Chat(ctx context.Context, req ChatRequest, scope Scope) (ChatResponse, error) {
	evidence, err := s.gatherEvidence(ctx, req.EntityIDs, scope)
	if err != nil {
		return ChatResponse{}, err
	}
	return s.ChatWithEvidence(ctx, req, evidence)
}

// ChatWithEvidence runs the configured provider against evidence that an
// upstream authorization boundary has already scoped (for example, a case
// workspace). It preserves the same strict citation validation as Chat.
func (s *Service) ChatWithEvidence(ctx context.Context, req ChatRequest, evidence []Evidence) (ChatResponse, error) {
	if len(evidence) == 0 {
		return evidenceFallback(evidence), nil
	}
	system := evidencePrompt(evidence)

	// Assemble the running conversation.
	msgs := make([]ChatMessage, 0, len(req.History)+1)
	for _, h := range req.History {
		if h.Role == "user" || h.Role == "assistant" {
			msgs = append(msgs, h)
		}
	}
	msgs = append(msgs, ChatMessage{Role: "user", Content: req.Message})

	provider := s.cfg.Provider
	if provider == "" {
		provider = "auto"
	}

	tryLocal := provider == "auto" || provider == "local"
	tryClaude := provider == "auto" || provider == "claude"

	if tryLocal && s.cfg.OllamaURL != "" {
		if reply, err := s.callOllama(ctx, system, msgs); err == nil && strings.TrimSpace(reply) != "" {
			if response, ok := groundedResponse(reply, "local:"+s.cfg.OllamaModel, evidence); ok {
				return response, nil
			}
		} else if err != nil {
			s.log.Debug("ollama unavailable, falling back", zap.Error(err))
		}
	}

	if tryClaude && s.cfg.AnthropicAPIKey != "" {
		if reply, err := s.callClaude(ctx, system, msgs); err == nil && strings.TrimSpace(reply) != "" {
			if response, ok := groundedResponse(reply, "claude", evidence); ok {
				return response, nil
			}
		} else if err != nil {
			s.log.Warn("claude call failed, falling back", zap.Error(err))
		}
	}

	return evidenceFallback(evidence), nil
}

func (s *Service) chats() *mongo.Collection { return s.db.Collection("ai_chats") }

// SaveChat persists one chat exchange to the `ai_chats` collection. It is
// best-effort: a failure is logged but never returned to the caller, so a
// storage hiccup never fails the already-answered chat response.
func (s *Service) SaveChat(ctx context.Context, userID, message string, response ChatResponse) {
	if userID == "" {
		userID = "anonymous"
	}
	doc := ChatHistoryEntry{
		ID:              uuid.New().String(),
		UserID:          userID,
		Message:         message,
		Reply:           response.Reply,
		Source:          response.Source,
		Citations:       response.Citations,
		Claims:          response.Claims,
		Grounding:       response.Grounding,
		ContextEvidence: response.ContextEvidence,
		Timestamp:       time.Now(),
	}
	if _, err := s.chats().InsertOne(ctx, doc); err != nil {
		s.log.Error("failed to persist ai chat exchange", zap.Error(err))
	}
}

// History returns the current user's most recent chat exchanges, oldest
// first, capped at limit (default/invalid -> 50, max 200).
func (s *Service) History(ctx context.Context, userID string, limit int, scope Scope) ([]*ChatHistoryEntry, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	opts := options.Find().SetSort(bson.D{{Key: "ts", Value: -1}}).SetLimit(int64(limit))
	cur, err := s.chats().Find(ctx, bson.M{"user_id": userID}, opts)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	list := []*ChatHistoryEntry{}
	if err := cur.All(ctx, &list); err != nil {
		return nil, err
	}
	// Reverse the (newest-first) query result to oldest-first for the client.
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		list[i], list[j] = list[j], list[i]
	}
	visible := make([]*ChatHistoryEntry, 0, len(list))
	for _, entry := range list {
		allowed, err := s.historyAllowed(ctx, entry, scope)
		if err != nil {
			return nil, err
		}
		if allowed {
			visible = append(visible, entry)
		}
	}
	return visible, nil
}

/* ------------------------------ Ollama (local) --------------------------- */

type ollamaReq struct {
	Model    string        `json:"model"`
	Messages []ollamaMsg   `json:"messages"`
	Stream   bool          `json:"stream"`
	Options  ollamaOptions `json:"options"`
}
type ollamaMsg struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}
type ollamaOptions struct {
	Temperature float64 `json:"temperature"`
}
type ollamaResp struct {
	Message ollamaMsg `json:"message"`
	Error   string    `json:"error"`
}

func (s *Service) callOllama(ctx context.Context, system string, msgs []ChatMessage) (string, error) {
	om := make([]ollamaMsg, 0, len(msgs)+1)
	om = append(om, ollamaMsg{Role: "system", Content: system})
	for _, m := range msgs {
		om = append(om, ollamaMsg{Role: m.Role, Content: m.Content})
	}
	body, _ := json.Marshal(ollamaReq{Model: s.cfg.OllamaModel, Messages: om, Stream: false, Options: ollamaOptions{Temperature: 0.4}})

	// Short timeout so an absent Ollama fails fast and we can fall back.
	reqCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, strings.TrimRight(s.cfg.OllamaURL, "/")+"/api/chat", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("ollama %d: %s", resp.StatusCode, string(data))
	}
	var or ollamaResp
	if err := json.Unmarshal(data, &or); err != nil {
		return "", err
	}
	if or.Error != "" {
		return "", fmt.Errorf("ollama: %s", or.Error)
	}
	return or.Message.Content, nil
}

/* ------------------------------ Anthropic Claude ------------------------- */

type anthropicReq struct {
	Model     string         `json:"model"`
	MaxTokens int            `json:"max_tokens"`
	System    string         `json:"system,omitempty"`
	Messages  []anthropicMsg `json:"messages"`
}
type anthropicMsg struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}
type anthropicResp struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StopReason string `json:"stop_reason"`
	Error      *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func (s *Service) callClaude(ctx context.Context, system string, msgs []ChatMessage) (string, error) {
	am := make([]anthropicMsg, 0, len(msgs))
	for _, m := range msgs {
		am = append(am, anthropicMsg{Role: m.Role, Content: m.Content})
	}
	body, _ := json.Marshal(anthropicReq{Model: s.cfg.AnthropicModel, MaxTokens: 1024, System: system, Messages: am})

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, anthropicURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("content-type", "application/json")
	httpReq.Header.Set("x-api-key", s.cfg.AnthropicAPIKey)
	httpReq.Header.Set("anthropic-version", anthropicVersion)

	resp, err := s.client.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("anthropic %d: %s", resp.StatusCode, string(data))
	}
	var ar anthropicResp
	if err := json.Unmarshal(data, &ar); err != nil {
		return "", err
	}
	if ar.StopReason == "refusal" {
		return "", fmt.Errorf("request refused by safety policy")
	}
	var sb strings.Builder
	for _, b := range ar.Content {
		if b.Type == "text" {
			sb.WriteString(b.Text)
		}
	}
	return sb.String(), nil
}
