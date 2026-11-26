package ai

import "time"

// ChatMessage is one turn of the conversation (role: "user" | "assistant").
type ChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ChatRequest is the payload for POST /api/v1/ai/chat.
type ChatRequest struct {
	EntityIDs []string      `json:"entity_ids"`
	Message   string        `json:"message" binding:"required"`
	History   []ChatMessage `json:"history"`
	Context   string        `json:"context"` // optional: what the analyst is currently viewing
}

// ChatResponse is returned to the client. Source identifies which backend
// answered: "local:<model>", "claude", or "simulated".
type ChatResponse struct {
	Citations       []Evidence `json:"citations"`
	Claims          []Claim    `json:"claims"`
	Grounding       string     `json:"grounding"`
	ContextEvidence []Evidence `json:"-"`
	Reply           string     `json:"reply"`
	Source          string     `json:"source"`
}

// Config carries the resolved AI settings from the app config.
type Config struct {
	Provider        string // auto | local | claude | off
	OllamaURL       string
	OllamaModel     string
	AnthropicAPIKey string
	AnthropicModel  string
}

// ChatHistoryEntry is one persisted exchange in the `ai_chats` collection,
// returned by GET /ai/history oldest-first.
type ChatHistoryEntry struct {
	Citations       []Evidence `json:"citations" bson:"citations"`
	Claims          []Claim    `json:"claims" bson:"claims"`
	Grounding       string     `json:"grounding" bson:"grounding"`
	ContextEvidence []Evidence `json:"-" bson:"context_evidence"`
	ID              string     `json:"id" bson:"_id"`
	UserID          string     `json:"user_id" bson:"user_id"`
	Message         string     `json:"message" bson:"message"`
	Reply           string     `json:"reply" bson:"reply"`
	Source          string     `json:"source" bson:"source"`
	Timestamp       time.Time  `json:"ts" bson:"ts"`
}

// Scope comes exclusively from the authenticated server session.
type Scope struct {
	Clearance int
	Admin     bool
}

type Claim struct {
	Text        string   `json:"text" bson:"text"`
	Kind        string   `json:"kind" bson:"kind"`
	CitationIDs []string `json:"citation_ids" bson:"citation_ids"`
}

// SnapshotSHA256 hashes the exact excerpt given to the model. FileSHA256 is
// the stored attachment digest, not a fresh verification of its contents.
type Evidence struct {
	ExtractedText  bool      `json:"extracted_text,omitempty" bson:"extracted_text,omitempty"`
	Filename       string    `json:"filename,omitempty" bson:"filename,omitempty"`
	Page           int       `json:"page,omitempty" bson:"page,omitempty"`
	ID             string    `json:"id" bson:"id"`
	EntityID       string    `json:"entity_id" bson:"entity_id"`
	AttachmentID   string    `json:"attachment_id,omitempty" bson:"attachment_id,omitempty"`
	Classification string    `json:"classification" bson:"classification"`
	Excerpt        string    `json:"excerpt" bson:"excerpt"`
	SnapshotSHA256 string    `json:"snapshot_sha256" bson:"snapshot_sha256"`
	FileSHA256     string    `json:"file_sha256,omitempty" bson:"file_sha256,omitempty"`
	RetrievedAt    time.Time `json:"retrieved_at" bson:"retrieved_at"`
}
