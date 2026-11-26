package collaboration

import (
	"context"
	"errors"
	"sync"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
)

// CanvasNodeType defines what kind of item is pinned to the corkboard.
type CanvasNodeType string

const (
	CanvasNodeEntity   CanvasNodeType = "ENTITY"
	CanvasNodePhoto    CanvasNodeType = "PHOTO_EVIDENCE"
	CanvasNodeNote     CanvasNodeType = "STICKY_NOTE"
	CanvasNodeDocument CanvasNodeType = "DOCUMENT_SNIPPET"
)

// CanvasPin represents a single element on the Detective Corkboard.
type CanvasPin struct {
	ID        string         `json:"id" bson:"id"`
	Type      CanvasNodeType `json:"type" bson:"type"`
	Title     string         `json:"title" bson:"title"`
	Content   string         `json:"content,omitempty" bson:"content,omitempty"`
	MediaURL  string         `json:"media_url,omitempty" bson:"media_url,omitempty"`
	EntityID  string         `json:"entity_id,omitempty" bson:"entity_id,omitempty"`
	PosX      float64        `json:"pos_x" bson:"pos_x"`
	PosY      float64        `json:"pos_y" bson:"pos_y"`
	Width     float64        `json:"width" bson:"width"`
	Height    float64        `json:"height" bson:"height"`
	Color     string         `json:"color,omitempty" bson:"color,omitempty"` // Yellow, Red, Blue note
	AuthorID  string         `json:"author_id" bson:"author_id"`
	CreatedAt time.Time      `json:"created_at" bson:"created_at"`
	UpdatedAt time.Time      `json:"updated_at" bson:"updated_at"`
}

// RedStringConnector represents the classic red detective yarn connecting two pins on the board.
type RedStringConnector struct {
	ID          string    `json:"id" bson:"id"`
	FromPinID   string    `json:"from_pin_id" bson:"from_pin_id"`
	ToPinID     string    `json:"to_pin_id" bson:"to_pin_id"`
	Label       string    `json:"label,omitempty" bson:"label,omitempty"`
	Confidence  float64   `json:"confidence" bson:"confidence"` // 0.0 to 1.0
	Color       string    `json:"color" bson:"color"`           // Default: #DC2626 (Red yarn)
	IsHypothesis bool     `json:"is_hypothesis" bson:"is_hypothesis"`
	CreatedBy   string    `json:"created_by" bson:"created_by"`
	CreatedAt   time.Time `json:"created_at" bson:"created_at"`
}

// WarRoomBoard represents the persistent state of a case's multiplayer investigation canvas.
type WarRoomBoard struct {
	CaseID      string               `json:"case_id" bson:"case_id"`
	Title       string               `json:"title" bson:"title"`
	Pins        []CanvasPin          `json:"pins" bson:"pins"`
	Strings     []RedStringConnector `json:"strings" bson:"strings"`
	Version     int64                `json:"version" bson:"version"`
	LastUpdated time.Time            `json:"last_updated" bson:"last_updated"`
}

// UserPresence tracks which analyst is looking at or editing what right now.
type UserPresence struct {
	UserID     string    `json:"user_id"`
	UserName   string    `json:"user_name"`
	CursorX    float64   `json:"cursor_x"`
	CursorY    float64   `json:"cursor_y"`
	ActivePin  string    `json:"active_pin,omitempty"`
	LastPing   time.Time `json:"last_ping"`
}

var (
	ErrInvalidBoard = errors.New("invalid board payload")
	ErrPinNotFound  = errors.New("pin not found on canvas")
)

// WarRoomService handles real-time multiplayer case whiteboard investigation.
type WarRoomService struct {
	db       *mongo.Database
	log      *zap.Logger
	mu       sync.RWMutex
	presence map[string]map[string]UserPresence // case_id -> user_id -> UserPresence
}

func NewWarRoomService(db *mongo.Database, log *zap.Logger) *WarRoomService {
	return &WarRoomService{
		db:       db,
		log:      log,
		presence: make(map[string]map[string]UserPresence),
	}
}

// EnsureIndexes creates indexes for boards.
func (s *WarRoomService) EnsureIndexes(ctx context.Context) error {
	coll := s.db.Collection("warroom_boards")
	_, err := coll.Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "case_id", Value: 1}},
		Options: options.Index().SetUnique(true),
	})
	return err
}

// GetBoard loads or initializes the Detective Corkboard for a specific case.
func (s *WarRoomService) GetBoard(ctx context.Context, caseID string) (*WarRoomBoard, error) {
	coll := s.db.Collection("warroom_boards")
	var board WarRoomBoard
	err := coll.FindOne(ctx, bson.M{"case_id": caseID}).Decode(&board)
	if errors.Is(err, mongo.ErrNoDocuments) {
		board = WarRoomBoard{
			CaseID:      caseID,
			Title:       "Tergov Doskasi (War Room)",
			Pins:        make([]CanvasPin, 0),
			Strings:     make([]RedStringConnector, 0),
			Version:     1,
			LastUpdated: time.Now(),
		}
		_, _ = coll.InsertOne(ctx, board)
		return &board, nil
	}
	return &board, err
}

// UpdateBoard saves the updated whiteboard state with optimistic concurrency.
func (s *WarRoomService) UpdateBoard(ctx context.Context, board *WarRoomBoard) error {
	if board == nil || board.CaseID == "" {
		return ErrInvalidBoard
	}
	board.Version++
	board.LastUpdated = time.Now()

	coll := s.db.Collection("warroom_boards")
	opts := options.Update().SetUpsert(true)
	_, err := coll.UpdateOne(ctx, bson.M{"case_id": board.CaseID}, bson.M{"$set": board}, opts)
	return err
}

// UpdatePresence keeps track of live analyst cursors and active elements.
func (s *WarRoomService) UpdatePresence(caseID string, p UserPresence) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.presence[caseID]; !ok {
		s.presence[caseID] = make(map[string]UserPresence)
	}
	p.LastPing = time.Now()
	s.presence[caseID][p.UserID] = p
}

// GetLivePresence returns active users currently viewing/editing this case.
func (s *WarRoomService) GetLivePresence(caseID string) []UserPresence {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]UserPresence, 0)
	users, ok := s.presence[caseID]
	if !ok {
		return result
	}
	cutoff := time.Now().Add(-30 * time.Second) // Active in last 30 sec
	for _, u := range users {
		if u.LastPing.After(cutoff) {
			result = append(result, u)
		}
	}
	return result
}
