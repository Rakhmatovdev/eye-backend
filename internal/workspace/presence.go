package workspace

import (
	"context"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
	"strings"
	"time"
)

type Presence struct {
	ID        string    `json:"-" bson:"_id"`
	CaseID    string    `json:"-" bson:"case_id"`
	UserID    string    `json:"user_id" bson:"user_id"`
	Area      string    `json:"area" bson:"area"`
	ExpiresAt time.Time `json:"expires_at" bson:"expires_at"`
	Name      string    `json:"name" bson:"-"`
}

func (s *Service) TouchPresence(ctx context.Context, id string, a Actor, area string, sessions ...string) (*Presence, error) {
	if _, e := s.access(ctx, id, a, false); e != nil {
		return nil, e
	}
	switch area {
	case "board", "evidence", "reports", "research", "graph", "discussion", "diagnostics", "operations":
	default:
		return nil, ErrInvalid
	}
	v := &Presence{ID: id + ":" + a.ID, CaseID: id, UserID: a.ID, Area: area, ExpiresAt: time.Now().UTC().Add(75 * time.Second)}
	if len(sessions) > 0 && sessions[0] != "" {
		if !validPresenceSession(sessions[0]) {
			return nil, ErrInvalid
		}
		v.ID += ":" + sessions[0]
	}
	_, e := s.db.Collection("case_presence").ReplaceOne(ctx, bson.M{"_id": v.ID}, v, options.Replace().SetUpsert(true))
	return v, e
}
func (s *Service) Presence(ctx context.Context, id string, a Actor) ([]Presence, error) {
	w, e := s.Context(ctx, id, a)
	if e != nil {
		return nil, e
	}
	names := map[string]string{}
	for _, p := range w.Participants {
		names[p.ID] = p.Name
	}
	cur, e := s.db.Collection("case_presence").Find(ctx, bson.M{"case_id": id, "expires_at": bson.M{"$gt": time.Now().UTC()}}, options.Find().SetSort(bson.D{{Key: "expires_at", Value: -1}}).SetLimit(500))
	if e != nil {
		return nil, e
	}
	defer cur.Close(ctx)
	out := []Presence{}
	seen := map[string]bool{}
	for cur.Next(ctx) {
		var v Presence
		if e = cur.Decode(&v); e != nil {
			return nil, e
		}
		if name, ok := names[v.UserID]; ok && !seen[v.UserID] {
			seen[v.UserID] = true
			v.Name = name
			out = append(out, v)
		}
	}
	return out, cur.Err()
}
func (h *Handler) Presence(c *gin.Context) {
	v, e := h.svc.Presence(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}
func (h *Handler) TouchPresence(c *gin.Context) {
	var in struct {
		Area    string `json:"area" binding:"required"`
		Session string `json:"session_id" binding:"max=64"`
	}
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.TouchPresence(c.Request.Context(), c.Param("id"), actor(c), in.Area, in.Session)
	result(c, v, e)
}
func (h *Handler) LeavePresence(c *gin.Context) {
	a := actor(c)
	id := c.Param("id") + ":" + a.ID
	if session := c.Query("session_id"); session != "" {
		if !validPresenceSession(session) {
			result(c, nil, ErrInvalid)
			return
		}
		id += ":" + session
	}
	_, e := h.svc.db.Collection("case_presence").DeleteOne(c.Request.Context(), bson.M{"_id": id})
	result(c, gin.H{"removed": true}, e)
}
func validPresenceSession(v string) bool {
	return len(v) <= 64 && strings.TrimSpace(v) != "" && !strings.ContainsAny(v, ":\r\n")
}
