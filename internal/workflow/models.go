package workflow

import "time"

type WorkItem struct {
	ID          string        `json:"id" bson:"_id"`
	CaseID      string        `json:"case_id" bson:"case_id"`
	Title       string        `json:"title" bson:"title"`
	Description string        `json:"description" bson:"description"`
	AssigneeID  string        `json:"assignee_id" bson:"assignee_id"`
	ReviewerID  string        `json:"reviewer_id,omitempty" bson:"reviewer_id,omitempty"`
	DueAt       *time.Time    `json:"due_at,omitempty" bson:"due_at,omitempty"`
	Status      string        `json:"status" bson:"status"`
	CreatedBy   string        `json:"created_by" bson:"created_by"`
	CreatedAt   time.Time     `json:"created_at" bson:"created_at"`
	UpdatedAt   time.Time     `json:"updated_at" bson:"updated_at"`
	History     []HistoryItem `json:"history" bson:"history"`
	Overdue     bool          `json:"overdue" bson:"-"`
}

type HistoryItem struct {
	ActorID string    `json:"actor_id" bson:"actor_id"`
	Action  string    `json:"action" bson:"action"`
	Comment string    `json:"comment,omitempty" bson:"comment,omitempty"`
	At      time.Time `json:"at" bson:"at"`
}

type CreateRequest struct {
	Title       string     `json:"title" binding:"required,max=200"`
	Description string     `json:"description" binding:"max=4000"`
	AssigneeID  string     `json:"assignee_id" binding:"required"`
	ReviewerID  string     `json:"reviewer_id"`
	DueAt       *time.Time `json:"due_at"`
}

type UpdateRequest struct {
	Title       *string    `json:"title"`
	Description *string    `json:"description"`
	AssigneeID  *string    `json:"assignee_id"`
	ReviewerID  *string    `json:"reviewer_id"`
	DueAt       *time.Time `json:"due_at"`
}

type TransitionRequest struct {
	Action  string `json:"action" binding:"required,oneof=submit_review request_changes approve complete reopen"`
	Comment string `json:"comment" binding:"max=2000"`
}
