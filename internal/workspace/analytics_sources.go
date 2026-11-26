package workspace

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/entities"
	"intelligence-platform/internal/integrations"
)

type AnalyticsSource struct {
	ID               string     `json:"id" bson:"_id"`
	CaseID           string     `json:"case_id" bson:"case_id"`
	Classification   string     `json:"classification" bson:"classification"`
	Name             string     `json:"name" bson:"name"`
	Kind             string     `json:"kind" bson:"kind"`
	Unit             string     `json:"unit" bson:"unit"`
	URL              string     `json:"url,omitempty" bson:"url,omitempty"`
	ValuePath        string     `json:"value_path,omitempty" bson:"value_path,omitempty"`
	TimePath         string     `json:"time_path,omitempty" bson:"time_path,omitempty"`
	FreshnessMinutes int        `json:"freshness_minutes" bson:"freshness_minutes"`
	PollMinutes      int        `json:"poll_minutes" bson:"poll_minutes"`
	Value            *float64   `json:"value" bson:"value"`
	ObservedAt       *time.Time `json:"observed_at,omitempty" bson:"observed_at,omitempty"`
	LastSuccess      *time.Time `json:"last_success,omitempty" bson:"last_success,omitempty"`
	LastError        string     `json:"last_error,omitempty" bson:"last_error,omitempty"`
	NextAt           time.Time  `json:"next_at" bson:"next_at"`
	CreatedBy        string     `json:"created_by" bson:"created_by"`
	CreatedAt        time.Time  `json:"created_at" bson:"created_at"`
}
type AnalyticsSourceInput struct {
	Name             string `json:"name"`
	Kind             string `json:"kind"`
	Unit             string `json:"unit"`
	URL              string `json:"url"`
	ValuePath        string `json:"value_path"`
	TimePath         string `json:"time_path"`
	FreshnessMinutes int    `json:"freshness_minutes"`
	PollMinutes      int    `json:"poll_minutes"`
}
type AnalyticsObservation struct {
	ID         string    `json:"id" bson:"_id"`
	CaseID     string    `json:"-" bson:"case_id"`
	SourceID   string    `json:"source_id" bson:"source_id"`
	Value      float64   `json:"value" bson:"value"`
	ObservedAt time.Time `json:"observed_at" bson:"observed_at"`
	ImportedAt time.Time `json:"imported_at" bson:"imported_at"`
}
type ObservationInput struct {
	Value      float64   `json:"value"`
	ObservedAt time.Time `json:"observed_at"`
}

var analyticsJSONPath = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*(\.[A-Za-z_][A-Za-z0-9_-]*){0,7}$`)

func (s *Service) analyticsSource(ctx context.Context, id, sourceID string, a Actor) (*AnalyticsSource, error) {
	f := scoped(id, a)
	f["_id"] = sourceID
	var source AnalyticsSource
	err := s.db.Collection("case_analytics_sources").FindOne(ctx, f).Decode(&source)
	return &source, err
}
func (s *Service) AnalyticsSources(ctx context.Context, id string, a Actor) ([]AnalyticsSource, error) {
	if _, err := s.access(ctx, id, a, false); err != nil {
		return nil, err
	}
	cur, err := s.db.Collection("case_analytics_sources").Find(ctx, scoped(id, a), options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}}).SetLimit(50))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	rows := []AnalyticsSource{}
	err = cur.All(ctx, &rows)
	return rows, err
}
func (s *Service) CreateAnalyticsSource(ctx context.Context, id string, a Actor, in AnalyticsSourceInput) (*AnalyticsSource, error) {
	c, err := s.access(ctx, id, a, true)
	if err != nil {
		return nil, err
	}
	if !validText(in.Name, 120) || (in.Kind != "http" && in.Kind != "import") || (in.Unit != "number" && in.Unit != "count" && in.Unit != "percent") || in.FreshnessMinutes < 1 || in.FreshnessMinutes > 10080 {
		return nil, ErrInvalid
	}
	if in.Kind == "http" {
		if in.PollMinutes < 1 || in.PollMinutes > 60 || in.FreshnessMinutes < in.PollMinutes || integrations.ValidatePublicURL(in.URL) != nil || !analyticsJSONPath.MatchString(in.ValuePath) || (in.TimePath != "" && !analyticsJSONPath.MatchString(in.TimePath)) {
			return nil, ErrInvalid
		}
	} else if in.URL != "" || in.ValuePath != "" || in.TimePath != "" {
		return nil, ErrInvalid
	}
	now := time.Now().UTC()
	source := &AnalyticsSource{ID: uuid.NewString(), CaseID: id, Classification: c.Classification, Name: strings.TrimSpace(in.Name), Kind: in.Kind, Unit: in.Unit, URL: in.URL, ValuePath: in.ValuePath, TimePath: in.TimePath, FreshnessMinutes: in.FreshnessMinutes, PollMinutes: in.PollMinutes, CreatedBy: a.ID, CreatedAt: now, NextAt: now}
	_, err = s.db.Collection("case_analytics_sources").InsertOne(ctx, source)
	return source, err
}
func validObservation(unit string, row ObservationInput, now time.Time) bool {
	return !math.IsNaN(row.Value) && !math.IsInf(row.Value, 0) && math.Abs(row.Value) <= 1e12 && (!row.ObservedAt.IsZero()) && !row.ObservedAt.After(now.Add(time.Minute)) && row.ObservedAt.After(now.Add(-90*24*time.Hour)) && (unit != "percent" || (row.Value >= 0 && row.Value <= 100)) && (unit != "count" || (row.Value >= 0 && row.Value == math.Trunc(row.Value)))
}
func (s *Service) putObservations(ctx context.Context, source *AnalyticsSource, rows []ObservationInput, now time.Time) (int, error) {
	if len(rows) < 1 || len(rows) > 1000 {
		return 0, ErrInvalid
	}
	for _, row := range rows {
		if !validObservation(source.Unit, row, now) {
			return 0, fmt.Errorf("%w: finite numeric values and RFC3339 timestamps within the last 90 days are required", ErrInvalid)
		}
	}
	// Batch validation precedes an atomic transaction; retries deduplicate by source/time/value.
	session, err := s.db.Client().StartSession()
	if err != nil {
		return 0, err
	}
	defer session.EndSession(ctx)
	_, err = session.WithTransaction(ctx, func(sc mongo.SessionContext) (interface{}, error) {
		if e := s.db.Collection("case_analytics_sources").FindOne(sc, bson.M{"_id": source.ID}).Err(); e != nil {
			return nil, e
		}
		writes := []mongo.WriteModel{}
		latest := rows[0]
		for _, row := range rows {
			if row.ObservedAt.After(latest.ObservedAt) {
				latest = row
			}
			key := notificationID("observation", source.ID, row.ObservedAt.UTC().Format(time.RFC3339Nano), strconv.FormatFloat(row.Value, 'g', -1, 64))
			observation := AnalyticsObservation{key, source.CaseID, source.ID, row.Value, row.ObservedAt.UTC(), now}
			writes = append(writes, mongo.NewUpdateOneModel().SetFilter(bson.M{"_id": key}).SetUpdate(bson.M{"$setOnInsert": observation}).SetUpsert(true))
		}
		if _, e := s.db.Collection("case_analytics_observations").BulkWrite(sc, writes); e != nil {
			return nil, e
		}
		_, e := s.db.Collection("case_analytics_sources").UpdateOne(sc, bson.M{"_id": source.ID, "$or": bson.A{bson.M{"observed_at": bson.M{"$exists": false}}, bson.M{"observed_at": nil}, bson.M{"observed_at": bson.M{"$lt": latest.ObservedAt}}}}, bson.M{"$set": bson.M{"value": latest.Value, "observed_at": latest.ObservedAt.UTC()}})
		if e != nil {
			return nil, e
		}
		_, e = s.db.Collection("case_analytics_sources").UpdateByID(sc, source.ID, bson.M{"$set": bson.M{"last_success": now, "last_error": ""}})
		return nil, e
	})
	return len(rows), err
}
func (s *Service) AddAnalyticsObservation(ctx context.Context, id, sourceID string, a Actor, in ObservationInput) (int, error) {
	if _, err := s.access(ctx, id, a, true); err != nil {
		return 0, err
	}
	source, err := s.analyticsSource(ctx, id, sourceID, a)
	if err != nil {
		return 0, err
	}
	if source.Kind != "import" {
		return 0, ErrInvalid
	}
	return s.putObservations(ctx, source, []ObservationInput{in}, time.Now().UTC())
}
func parseAnalyticsImport(filename string, data []byte, sheet, valueColumn, timeColumn string) ([]ObservationInput, error) {
	headers, rows, err := entities.ReadAnalyticsTable(filename, data, sheet)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, err)
	}
	vi, ti := -1, -1
	for i, h := range headers {
		if strings.TrimSpace(h) == valueColumn {
			if vi != -1 {
				return nil, ErrInvalid
			}
			vi = i
		}
		if strings.TrimSpace(h) == timeColumn {
			if ti != -1 {
				return nil, ErrInvalid
			}
			ti = i
		}
	}
	if vi < 0 || ti < 0 || vi == ti {
		return nil, fmt.Errorf("%w: unique value and observed_at columns required", ErrInvalid)
	}
	result := []ObservationInput{}
	for i, row := range rows {
		if vi >= len(row) || ti >= len(row) {
			return nil, ErrInvalid
		}
		value, e := strconv.ParseFloat(strings.TrimSpace(row[vi]), 64)
		at, t := time.Parse(time.RFC3339, strings.TrimSpace(row[ti]))
		if e != nil || t != nil {
			return nil, fmt.Errorf("%w: invalid numeric value or RFC3339 time at row %d", ErrInvalid, i+2)
		}
		result = append(result, ObservationInput{value, at})
	}
	return result, nil
}
func (s *Service) ImportAnalyticsSource(ctx context.Context, id, sourceID string, a Actor, filename string, data []byte, sheet, valueColumn, timeColumn string) (int, error) {
	if _, err := s.access(ctx, id, a, true); err != nil {
		return 0, err
	}
	source, err := s.analyticsSource(ctx, id, sourceID, a)
	if err != nil {
		return 0, err
	}
	if source.Kind != "import" {
		return 0, ErrInvalid
	}
	rows, err := parseAnalyticsImport(filename, data, sheet, valueColumn, timeColumn)
	if err != nil {
		return 0, err
	}
	return s.putObservations(ctx, source, rows, time.Now().UTC())
}
func analyticsPath(root any, path string) (any, bool) {
	value := root
	for _, key := range strings.Split(path, ".") {
		m, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		value, ok = m[key]
		if !ok {
			return nil, false
		}
	}
	return value, true
}
func fetchAnalytics(ctx context.Context, client *http.Client, source *AnalyticsSource, now time.Time) (ObservationInput, error) {
	if integrations.ValidatePublicURL(source.URL) != nil {
		return ObservationInput{}, ErrInvalid
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
	if err != nil {
		return ObservationInput{}, err
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return ObservationInput{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return ObservationInput{}, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return ObservationInput{}, ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var root any
	if err = decoder.Decode(&root); err != nil {
		return ObservationInput{}, err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return ObservationInput{}, ErrInvalid
	}
	raw, ok := analyticsPath(root, source.ValuePath)
	if !ok {
		return ObservationInput{}, ErrInvalid
	}
	number, ok := raw.(json.Number)
	if !ok {
		return ObservationInput{}, ErrInvalid
	}
	value, err := number.Float64()
	if err != nil {
		return ObservationInput{}, err
	}
	at := now
	if source.TimePath != "" {
		raw, ok := analyticsPath(root, source.TimePath)
		if !ok {
			return ObservationInput{}, ErrInvalid
		}
		text, ok := raw.(string)
		if !ok {
			return ObservationInput{}, ErrInvalid
		}
		at, err = time.Parse(time.RFC3339, text)
		if err != nil {
			return ObservationInput{}, err
		}
	}
	row := ObservationInput{value, at}
	if !validObservation(source.Unit, row, now) {
		return row, ErrInvalid
	}
	return row, nil
}
func (s *Service) RefreshAnalyticsSource(ctx context.Context, id, sourceID string, a Actor) (*AnalyticsSource, error) {
	if _, err := s.access(ctx, id, a, true); err != nil {
		return nil, err
	}
	source, err := s.analyticsSource(ctx, id, sourceID, a)
	if err != nil {
		return nil, err
	}
	if source.Kind != "http" {
		return nil, ErrInvalid
	}
	bounded, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	now := time.Now().UTC()
	row, err := fetchAnalytics(bounded, integrations.PublicHTTPClient(), source, now)
	if err == nil {
		_, err = s.putObservations(bounded, source, []ObservationInput{row}, now)
	}
	if err != nil {
		_, _ = s.db.Collection("case_analytics_sources").UpdateByID(ctx, source.ID, bson.M{"$set": bson.M{"last_error": "Fetch failed; check URL, JSON mapping, timestamps and connectivity."}})
		return nil, fmt.Errorf("%w: external source fetch failed", ErrInvalid)
	}
	return s.analyticsSource(ctx, id, sourceID, a)
}
func (h *Handler) AnalyticsSources(c *gin.Context) {
	v, e := h.svc.AnalyticsSources(c.Request.Context(), c.Param("id"), actor(c))
	result(c, v, e)
}

func (s *Service) DeleteAnalyticsSource(ctx context.Context, id, sourceID string, a Actor) error {
	if _, e := s.access(ctx, id, a, true); e != nil {
		return e
	}
	filter := scoped(id, a)
	filter["_id"] = sourceID
	deleted, e := s.db.Collection("case_analytics_sources").DeleteOne(ctx, filter)
	if e != nil {
		return e
	}
	if deleted.DeletedCount != 1 {
		return mongo.ErrNoDocuments
	}
	return nil
}
func (h *Handler) DeleteAnalyticsSource(c *gin.Context) {
	e := h.svc.DeleteAnalyticsSource(c.Request.Context(), c.Param("id"), c.Param("sourceId"), actor(c))
	result(c, gin.H{"deleted": e == nil}, e)
}
func (h *Handler) CreateAnalyticsSource(c *gin.Context) {
	var in AnalyticsSourceInput
	if !bind(c, &in) {
		return
	}
	v, e := h.svc.CreateAnalyticsSource(c.Request.Context(), c.Param("id"), actor(c), in)
	result(c, v, e)
}
func (h *Handler) AddAnalyticsObservation(c *gin.Context) {
	var in struct {
		Value      *float64  `json:"value" binding:"required"`
		ObservedAt time.Time `json:"observed_at"`
	}
	if !bind(c, &in) {
		return
	}
	n, e := h.svc.AddAnalyticsObservation(c.Request.Context(), c.Param("id"), c.Param("sourceId"), actor(c), ObservationInput{Value: *in.Value, ObservedAt: in.ObservedAt})
	result(c, gin.H{"accepted": n}, e)
}
func (h *Handler) RefreshAnalyticsSource(c *gin.Context) {
	v, e := h.svc.RefreshAnalyticsSource(c.Request.Context(), c.Param("id"), c.Param("sourceId"), actor(c))
	result(c, v, e)
}
func (h *Handler) ImportAnalyticsSource(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, (5<<20)+(1<<16))
	header, err := c.FormFile("file")
	if err != nil {
		result(c, nil, ErrInvalid)
		return
	}
	file, err := header.Open()
	if err != nil {
		result(c, nil, err)
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, (5<<20)+1))
	if err != nil {
		result(c, nil, err)
		return
	}
	if len(data) > 5<<20 {
		result(c, nil, ErrInvalid)
		return
	}
	n, e := h.svc.ImportAnalyticsSource(c.Request.Context(), c.Param("id"), c.Param("sourceId"), actor(c), header.Filename, data, c.PostForm("sheet"), c.PostForm("value_column"), c.PostForm("time_column"))
	result(c, gin.H{"accepted": n}, e)
}
