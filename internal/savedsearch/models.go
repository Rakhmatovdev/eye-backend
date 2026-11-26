package savedsearch

import (
	"errors"
	"strings"
	"time"
)

var (
	ErrInvalid   = errors.New("saved search name and filters are invalid")
	ErrDuplicate = errors.New("a saved search with that name already exists")
	ErrLimit     = errors.New("saved search limit reached")
)

const MaxPerUser = 50

type SavedSearch struct {
	ID             string    `json:"id" bson:"_id"`
	UserID         string    `json:"-" bson:"user_id"`
	Name           string    `json:"name" bson:"name"`
	NameKey        string    `json:"-" bson:"name_key"`
	Query          string    `json:"query" bson:"query"`
	Type           string    `json:"type" bson:"type"`
	Classification string    `json:"classification" bson:"classification"`
	CreatedAt      time.Time `json:"created_at" bson:"created_at"`
	UpdatedAt      time.Time `json:"updated_at" bson:"updated_at"`
	AlertsEnabled  bool      `json:"alerts_enabled" bson:"alerts_enabled"`
	LastCheckedAt  time.Time `json:"last_checked_at" bson:"last_checked_at"`
	LastEntityID   string    `json:"-" bson:"last_entity_id"`
}

type SaveRequest struct {
	Name           string `json:"name" binding:"required"`
	Query          string `json:"query"`
	Type           string `json:"type"`
	Classification string `json:"classification"`
	AlertsEnabled  bool   `json:"alerts_enabled"`
}

func validate(req SaveRequest) (SaveRequest, string, error) {
	req.Name = strings.TrimSpace(req.Name)
	req.Query = strings.TrimSpace(req.Query)
	req.Type = strings.TrimSpace(req.Type)
	if n := len([]rune(req.Name)); n == 0 || n > 80 || len([]rune(req.Query)) > 200 || len(req.Type) > 40 {
		return req, "", ErrInvalid
	}
	switch req.Classification {
	case "", "all", "public", "internal", "confidential", "secret":
	default:
		return req, "", ErrInvalid
	}
	return req, strings.ToLower(req.Name), nil
}
