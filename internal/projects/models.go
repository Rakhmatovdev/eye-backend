package projects

import "time"

// Project groups multiple Cases under a shared umbrella (e.g. a long-running
// operation spanning several individual case files). The relationship is
// carried on the Case side (cases.Case.ProjectID), not a join collection —
// see that field's doc comment for why.
type Project struct {
	ID          string    `json:"id" bson:"_id"`
	Title       string    `json:"title" bson:"title"`
	Description string    `json:"description" bson:"description"`
	Status      string    `json:"status" bson:"status"` // active | archived
	OwnerID     string    `json:"owner_id" bson:"owner_id"`
	MyRole      string    `json:"my_role,omitempty" bson:"-"`
	CreatedAt   time.Time `json:"created_at" bson:"created_at"`
	UpdatedAt   time.Time `json:"updated_at" bson:"updated_at"`
}

type CreateProjectRequest struct {
	Title       string `json:"title" binding:"required"`
	Description string `json:"description"`
}

// UpdateProjectRequest is the body for PATCH /projects/:id — a partial
// update, mirroring cases.UpdateCaseRequest's shape.
type UpdateProjectRequest struct {
	Title       *string `json:"title"`
	Description *string `json:"description"`
	Status      *string `json:"status" binding:"omitempty,oneof=active archived"`
}

type AddCaseRequest struct {
	CaseID string `json:"case_id" binding:"required"`
}

// CaseSummary is the subset of a cases.Case a project's case list needs —
// duplicated here (rather than importing internal/cases) to keep this
// package dependency-free of its sibling, matching the convention already
// used by internal/entities/report.go and internal/analytics/service.go for
// cross-cutting collection reads.
type CaseSummary struct {
	ID             string    `json:"id" bson:"_id"`
	Title          string    `json:"title" bson:"title"`
	Status         string    `json:"status" bson:"status"`
	Priority       string    `json:"priority" bson:"priority"`
	Classification string    `json:"classification" bson:"classification"`
	CreatedAt      time.Time `json:"created_at" bson:"created_at"`
}

type Membership struct {
	ProjectID string    `json:"project_id" bson:"project_id"`
	UserID    string    `json:"user_id" bson:"user_id"`
	UserName  string    `json:"user_name,omitempty" bson:"-"`
	UserEmail string    `json:"user_email,omitempty" bson:"-"`
	Role      string    `json:"role" bson:"role"`
	AddedBy   string    `json:"added_by" bson:"added_by"`
	CreatedAt time.Time `json:"created_at" bson:"created_at"`
}

type MemberCandidate struct {
	ID             string `json:"id" bson:"_id"`
	Name           string `json:"name" bson:"name"`
	Email          string `json:"email" bson:"email"`
	Role           string `json:"role" bson:"role"`
	ClearanceLevel int    `json:"clearance_level" bson:"clearance_level"`
}

type AddMemberRequest struct {
	UserID string `json:"user_id" binding:"required"`
	Role   string `json:"role" binding:"required,oneof=viewer analyst reviewer"`
}
