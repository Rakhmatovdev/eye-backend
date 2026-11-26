package cases

import "time"

type Case struct {
	ID             string `json:"id" bson:"_id"`
	Title          string `json:"title" bson:"title"`
	Description    string `json:"description" bson:"description"`
	Status         string `json:"status" bson:"status"`
	Priority       string `json:"priority" bson:"priority"`
	Classification string `json:"classification" bson:"classification"`
	OwnerID        string `json:"owner_id" bson:"owner_id"`
	// ProjectID is a case's optional single parent project (1:N from the
	// project side) — a plain nullable field rather than a join collection
	// like case_entities, since a case belongs to at most one project.
	// Written by internal/projects (which queries this "cases" collection
	// directly by name rather than importing this package, mirroring the
	// sibling-collection-access convention used throughout this codebase —
	// see internal/analytics/service.go, internal/alerts/evaluator.go).
	ProjectID *string   `json:"project_id,omitempty" bson:"project_id,omitempty"`
	CreatedAt time.Time `json:"created_at" bson:"created_at"`
	UpdatedAt time.Time `json:"updated_at" bson:"updated_at"`
}

type CreateCaseRequest struct {
	Title          string `json:"title" binding:"required"`
	Description    string `json:"description"`
	Priority       string `json:"priority" binding:"required,oneof=low medium high critical"`
	Classification string `json:"classification" binding:"required,oneof=public internal confidential secret"`
}

type AddEntityRequest struct {
	EntityID string `json:"entity_id" binding:"required"`
}

// UpdateCaseRequest is the body for PATCH /cases/:id — a partial update.
type UpdateCaseRequest struct {
	ExpectedUpdatedAt *time.Time `json:"expected_updated_at"`
	Title             *string    `json:"title"`
	Description       *string    `json:"description"`
	Status            *string    `json:"status" binding:"omitempty,oneof=open investigating closed archived"`
}
