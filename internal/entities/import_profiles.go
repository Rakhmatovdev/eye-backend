package entities

import (
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
	apperrors "intelligence-platform/pkg/errors"
	mw "intelligence-platform/pkg/middleware"
	"strings"
	"time"
)

type ImportProfile struct {
	ID        string        `json:"id" bson:"_id"`
	Owner     string        `json:"-" bson:"owner"`
	Name      string        `json:"name" bson:"name" binding:"required,max=120"`
	Headers   []string      `json:"headers" bson:"headers" binding:"required,min=1,max=200,dive,max=1000"`
	Mapping   ImportMapping `json:"mapping" bson:"mapping"`
	CreatedAt time.Time     `json:"created_at" bson:"created_at"`
}

func (h *Handler) ImportProfiles(c *gin.Context) {
	cur, err := h.svc.db.Collection("import_profiles").Find(c.Request.Context(), bson.M{"owner": mw.GetUserID(c)}, options.Find().SetLimit(50).SetSort(bson.D{{Key: "created_at", Value: -1}}))
	if err != nil {
		apperrors.Internal(c, err)
		return
	}
	defer cur.Close(c.Request.Context())
	out := []ImportProfile{}
	if err = cur.All(c.Request.Context(), &out); err != nil {
		apperrors.Internal(c, err)
		return
	}
	apperrors.OK(c, out)
}
func (h *Handler) SaveImportProfile(c *gin.Context) {
	var in ImportProfile
	if err := c.ShouldBindJSON(&in); err != nil {
		apperrors.FailMsg(c, 400, "invalid mapping profile")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		apperrors.FailMsg(c, 400, "profile name is required")
		return
	}
	if _, _, err := mapImportTable(&importTable{Headers: in.Headers}, &in.Mapping); err != nil {
		apperrors.FailMsg(c, 400, err.Error())
		return
	}
	in.Owner = mw.GetUserID(c)
	n, err := h.svc.db.Collection("import_profiles").CountDocuments(c.Request.Context(), bson.M{"owner": in.Owner})
	if err != nil {
		apperrors.Internal(c, err)
		return
	}
	if n >= 50 {
		apperrors.FailMsg(c, 400, "maximum 50 mapping profiles")
		return
	}
	in.ID = uuid.NewString()
	in.CreatedAt = time.Now().UTC()
	if _, err = h.svc.db.Collection("import_profiles").InsertOne(c.Request.Context(), in); err != nil {
		apperrors.Internal(c, err)
		return
	}
	apperrors.OK(c, in)
}
func (h *Handler) DeleteImportProfile(c *gin.Context) {
	r, err := h.svc.db.Collection("import_profiles").DeleteOne(c.Request.Context(), bson.M{"_id": c.Param("profileId"), "owner": mw.GetUserID(c)})
	if err != nil {
		apperrors.Internal(c, err)
		return
	}
	if r.DeletedCount == 0 {
		apperrors.FailMsg(c, 404, "mapping profile not found")
		return
	}
	apperrors.OK(c, gin.H{"deleted": true})
}
