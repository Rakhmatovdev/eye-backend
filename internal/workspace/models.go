package workspace

import "time"

type Actor struct {
	ID        string
	Clearance int
	Admin     bool
}
type Participant struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
}
type Context struct {
	Participants []Participant `json:"participants"`
	CanWrite     bool          `json:"can_write"`
	CanReview    bool          `json:"can_review"`
}
type EvidenceInput struct {
	Claims        []EvidenceClaim `json:"claims,omitempty" binding:"max=20"`
	Title         string          `json:"title" binding:"required,max=200"`
	Source        string          `json:"source" binding:"required,max=2000"`
	Conclusion    string          `json:"conclusion" binding:"required,max=8000"`
	Reliability   string          `json:"reliability" binding:"required,oneof=unassessed low medium high"`
	Assessment    string          `json:"assessment" binding:"required,oneof=observation inference disputed"`
	AttachmentIDs []string        `json:"attachment_ids" binding:"max=20,dive,max=100"`
}
type FileReference struct {
	ID       string `json:"id" bson:"id"`
	Filename string `json:"filename" bson:"filename"`
	SHA256   string `json:"sha256" bson:"sha256"`
}

// Evidence and report content are append-only. Classification is retained even
// if the parent case is later downgraded.
type Evidence struct {
	Claims         []EvidenceClaim `json:"claims,omitempty" bson:"claims,omitempty"`
	SnapshotSHA256 string          `json:"snapshot_sha256,omitempty" bson:"snapshot_sha256,omitempty"`
	ID             string          `json:"id" bson:"_id"`
	CaseID         string          `json:"case_id" bson:"case_id"`
	Title          string          `json:"title" bson:"title"`
	Source         string          `json:"source" bson:"source"`
	Conclusion     string          `json:"conclusion" bson:"conclusion"`
	Reliability    string          `json:"reliability" bson:"reliability"`
	Assessment     string          `json:"assessment" bson:"assessment"`
	Files          []FileReference `json:"files" bson:"files"`
	Classification string          `json:"classification" bson:"classification"`
	CreatedBy      string          `json:"created_by" bson:"created_by"`
	CreatedAt      time.Time       `json:"created_at" bson:"created_at"`
}
type CommentInput struct {
	Body       string   `json:"body" binding:"required,max=8000"`
	MentionIDs []string `json:"mention_ids" binding:"max=20,dive,max=100"`
}
type Comment struct {
	ID             string        `json:"id" bson:"_id"`
	CaseID         string        `json:"case_id" bson:"case_id"`
	Body           string        `json:"body" bson:"body"`
	Mentions       []Participant `json:"mentions" bson:"mentions"`
	Author         Participant   `json:"author" bson:"author"`
	Classification string        `json:"classification" bson:"classification"`
	CreatedAt      time.Time     `json:"created_at" bson:"created_at"`
}
type ReportInput struct {
	Summary     string   `json:"summary" binding:"required,max=16000"`
	EvidenceIDs []string `json:"evidence_ids" binding:"max=100,dive,max=100"`
}
type Report struct {
	ID             string     `json:"id" bson:"_id"`
	CaseID         string     `json:"case_id" bson:"case_id"`
	Version        int        `json:"version" bson:"version"`
	Title          string     `json:"title" bson:"title"`
	Summary        string     `json:"summary" bson:"summary"`
	Evidence       []Evidence `json:"evidence" bson:"evidence"`
	Classification string     `json:"classification" bson:"classification"`
	SHA256         string     `json:"sha256" bson:"sha256"`
	Status         string     `json:"status" bson:"status"`
	CreatedBy      string     `json:"created_by" bson:"created_by"`
	CreatedAt      time.Time  `json:"created_at" bson:"created_at"`
	ReviewedBy     string     `json:"reviewed_by,omitempty" bson:"reviewed_by,omitempty"`
	ReviewedAt     *time.Time `json:"reviewed_at,omitempty" bson:"reviewed_at,omitempty"`
	ReviewComment  string     `json:"review_comment,omitempty" bson:"review_comment,omitempty"`
}
type ReviewInput struct {
	Decision string `json:"decision" binding:"required,oneof=approved changes_requested"`
	Comment  string `json:"comment" binding:"max=2000"`
}
type Preferences struct {
	UserID           string   `json:"-" bson:"_id"`
	Widgets          []string `json:"widgets" bson:"widgets"`
	PinnedProjectIDs []string `json:"pinned_project_ids" bson:"pinned_project_ids"`
}
type Notification struct {
	ID                string     `json:"id" bson:"_id"`
	UserID            string     `json:"-" bson:"user_id"`
	CaseID            string     `json:"case_id" bson:"case_id"`
	SubjectID         string     `json:"subject_id" bson:"subject_id"`
	SearchID          string     `json:"search_id,omitempty" bson:"search_id,omitempty"`
	Kind              string     `json:"kind" bson:"kind"`
	Title             string     `json:"title" bson:"title"`
	Classification    string     `json:"-" bson:"classification"`
	CreatedAt         time.Time  `json:"created_at" bson:"created_at"`
	Read              bool       `json:"read" bson:"read"`
	SnoozedUntil      *time.Time `json:"snoozed_until,omitempty" bson:"snoozed_until,omitempty"`
	DueAt             *time.Time `json:"due_at,omitempty" bson:"due_at,omitempty"`
	TaskUpdatedAt     *time.Time `json:"-" bson:"task_updated_at,omitempty"`
	DeliveryAttempts  int        `json:"-" bson:"delivery_attempts,omitempty"`
	DeliveryStatus    string     `json:"delivery_status,omitempty" bson:"delivery_status,omitempty"`
	DeliveryError     string     `json:"-" bson:"delivery_error,omitempty"`
	DeliveredAt       *time.Time `json:"delivered_at,omitempty" bson:"delivered_at,omitempty"`
	AnalyticsRevision int        `json:"-" bson:"analytics_revision,omitempty"`
	AnalyticsScope    string     `json:"-" bson:"analytics_scope,omitempty"`
}
type NotificationInput struct {
	Read        *bool `json:"read"`
	SnoozeHours *int  `json:"snooze_hours" binding:"omitempty,min=0,max=168"`
}

type GraphPosition struct {
	X float64 `json:"x" bson:"x"`
	Y float64 `json:"y" bson:"y"`
}
type GraphFilters struct {
	EntityTypes []string `json:"entity_types" bson:"entity_types"`
	ValidFrom   string   `json:"valid_from" bson:"valid_from"`
	ValidTo     string   `json:"valid_to" bson:"valid_to"`
}
type GraphViewInput struct {
	Settings  *GraphSettings           `json:"settings"`
	Name      string                   `json:"name" binding:"required,max=120"`
	Notes     string                   `json:"notes" binding:"max=4000"`
	Positions map[string]GraphPosition `json:"positions"`
	Filters   GraphFilters             `json:"filters"`
}
type GraphView struct {
	Settings  *GraphSettings           `json:"settings,omitempty" bson:"settings,omitempty"`
	ID        string                   `json:"id" bson:"_id"`
	CaseID    string                   `json:"case_id" bson:"case_id"`
	Name      string                   `json:"name" bson:"name"`
	Notes     string                   `json:"notes" bson:"notes"`
	Positions map[string]GraphPosition `json:"positions" bson:"positions"`
	Filters   GraphFilters             `json:"filters" bson:"filters"`
	CreatedBy string                   `json:"created_by" bson:"created_by"`
	CreatedAt time.Time                `json:"created_at" bson:"created_at"`
}
type AnalysisInput struct {
	Question string `json:"question" binding:"max=2000"`
}
type GraphSettings struct {
	AsOf           string   `json:"asOf,omitempty" bson:"as_of,omitempty"`
	IncludeUndated *bool    `json:"includeUndated,omitempty" bson:"include_undated,omitempty"`
	FocusNode      string   `json:"focusNode,omitempty" bson:"focus_node,omitempty"`
	Layout         string   `json:"layout" bson:"layout"`
	Labels         bool     `json:"labels" bson:"labels"`
	EdgeLabels     bool     `json:"edgeLabels" bson:"edge_labels"`
	Animations     bool     `json:"animations" bson:"animations"`
	MinConfidence  float64  `json:"minConfidence" bson:"min_confidence"`
	IncludeUnrated bool     `json:"includeUnrated" bson:"include_unrated"`
	Focus          bool     `json:"focus" bson:"focus"`
	Pinned         []string `json:"pinned" bson:"pinned"`
	Hidden         []string `json:"hidden" bson:"hidden"`
}

type NotificationPreferences struct {
	UserID          string `json:"-" bson:"_id"`
	EmailEnabled    bool   `json:"email_enabled" bson:"email_enabled"`
	TelegramEnabled bool   `json:"telegram_enabled" bson:"telegram_enabled"`
	TelegramChatID  string `json:"telegram_chat_id" bson:"telegram_chat_id"`
}
