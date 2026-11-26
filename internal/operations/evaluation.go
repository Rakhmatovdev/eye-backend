package operations

import (
	"errors"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/ai"
	"sort"
)

func percentile95(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sort.Float64s(values)
	index := (95*len(values)+99)/100 - 1
	return values[index]
}
func (h *Handler) LastEvaluation(c *gin.Context) {
	var row struct {
		Report ai.EvaluationReport `bson:"report"`
	}
	err := h.s.db.Collection("operational_settings").FindOne(c.Request.Context(), bson.M{"_id": "ai_evaluation"}).Decode(&row)
	if errors.Is(err, mongo.ErrNoDocuments) {
		respond(c, nil, nil)
		return
	}
	respond(c, row.Report, err)
}
func (h *Handler) EvaluateAI(c *gin.Context) {
	var in struct {
		Live bool `json:"live"`
	}
	if c.ShouldBindJSON(&in) != nil {
		respond(c, nil, ErrInvalid)
		return
	}
	report := ai.ContractEvaluation()
	if in.Live {
		if h.s.ai == nil {
			respond(c, nil, ErrInvalid)
			return
		}
		report = h.s.ai.EvaluateProvider(c.Request.Context())
	}
	_, err := h.s.db.Collection("operational_settings").UpdateOne(c.Request.Context(), bson.M{"_id": "ai_evaluation"}, bson.M{"$set": bson.M{"report": report}}, options.Update().SetUpsert(true))
	respond(c, report, err)
}
