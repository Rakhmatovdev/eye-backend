package cases

import (
	"context"
	"fmt"
	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/pkg/errors"
	mw "intelligence-platform/pkg/middleware"
	"intelligence-platform/pkg/pagination"
	"strings"
	"time"
)

func (s *Service) ListPage(ctx context.Context, user string, clearance int, admin bool, pg pagination.Params) ([]*Case, int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	filter, err := s.AccessibleFilter(ctx, user, clearance, admin)
	if err != nil {
		return nil, 0, err
	}
	if pg.Page < 1 || pg.Limit < 1 || pg.Limit > 100 {
		return nil, 0, fmt.Errorf("invalid page")
	}
	count, err := s.cases().CountDocuments(ctx, filter)
	if err != nil {
		return nil, 0, err
	}
	if int64(pg.Page) > count/int64(pg.Limit)+1 {
		return []*Case{}, count, nil
	}
	cur, err := s.cases().Find(ctx, filter, options.Find().SetSort(bson.D{{Key: "updated_at", Value: -1}, {Key: "_id", Value: 1}}).SetSkip(int64((pg.Page-1)*pg.Limit)).SetLimit(int64(pg.Limit)))
	if err != nil {
		return nil, 0, err
	}
	defer cur.Close(ctx)
	out := []*Case{}
	err = cur.All(ctx, &out)
	return out, count, err
}
func (h *Handler) Page(c *gin.Context) {
	pg, ok := pagination.Parse(c.DefaultQuery("page", "1"), c.DefaultQuery("limit", "20"))
	if !ok {
		errors.FailMsg(c, 400, "invalid pagination")
		return
	}
	rows, total, err := h.svc.ListPage(c.Request.Context(), mw.GetUserID(c), mw.GetClearanceLevel(c), strings.EqualFold(mw.GetUserRole(c), "admin"), pg)
	if err != nil {
		caseError(c, err)
		return
	}
	errors.OKWithMeta(c, rows, pg.ToMeta(total))
}
