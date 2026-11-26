package workspace

import (
	"context"
	"errors"
	"fmt"
	"go.mongodb.org/mongo-driver/bson"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type analyticsTransport func(*http.Request) (*http.Response, error)

func (f analyticsTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestExternalNumericMappingAndImportBounds(t *testing.T) {
	now := time.Now().UTC()
	source := &AnalyticsSource{URL: "https://example.org/kpi", ValuePath: "data.rate", TimePath: "data.at", Unit: "percent"}
	client := &http.Client{Transport: analyticsTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{"data":{"rate":92.5,"at":%q}}`, now.Format(time.RFC3339))))}, nil
	})}
	row, e := fetchAnalytics(context.Background(), client, source, now)
	if e != nil || row.Value != 92.5 {
		t.Fatal(row, e)
	}
	source.URL = "https://127.0.0.1/kpi"
	if _, e = fetchAnalytics(context.Background(), client, source, now); e == nil {
		t.Fatal("private URL accepted")
	}
	source.URL = "https://example.org/kpi"
	source.ValuePath = "missing"
	if _, e = fetchAnalytics(context.Background(), client, source, now); e == nil {
		t.Fatal("missing JSON path accepted")
	}
	source.ValuePath = "data.rate"
	client.Transport = analyticsTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"data":{"rate":"92.5"}}`))}, nil
	})
	if _, e = fetchAnalytics(context.Background(), client, source, now); e == nil {
		t.Fatal("numeric string accepted as metric")
	}
	csv := []byte("value,observed_at\n9," + now.Format(time.RFC3339) + "\n")
	rows, e := parseAnalyticsImport("sample.csv", csv, "", "value", "observed_at")
	if e != nil || len(rows) != 1 || rows[0].Value != 9 {
		t.Fatal(rows, e)
	}
	if _, e = parseAnalyticsImport("sample.csv", []byte("value,value,observed_at\n1,2,"+now.Format(time.RFC3339)), "", "value", "observed_at"); e == nil {
		t.Fatal("duplicate mapping column accepted")
	}
	if _, e = parseAnalyticsImport("sample.csv", []byte("value,observed_at\n=1+2,not-a-time"), "", "value", "observed_at"); e == nil {
		t.Fatal("formula/non-time accepted")
	}
	if validObservation("percent", ObservationInput{101, now}, now) || validObservation("count", ObservationInput{1.2, now}, now) || validObservation("number", ObservationInput{1, now.Add(time.Hour)}, now) {
		t.Fatal("invalid observation accepted")
	}
}
func analyticsRBAC(t *testing.T, s *Service) {
	t.Helper()
	ctx := context.Background()
	for col, rows := range map[string][]interface{}{"user_roles": {bson.M{"user_id": viewer.ID, "role_id": "analytics"}}, "permissions": {bson.M{"_id": "case-read", "resource": "cases", "action": "read"}, bson.M{"_id": "entity-read", "resource": "entities", "action": "read"}}, "role_permissions": {bson.M{"role_id": "analytics", "permission_id": "case-read"}, bson.M{"role_id": "analytics", "permission_id": "entity-read"}}} {
		if _, e := s.db.Collection(col).InsertMany(ctx, rows); e != nil {
			t.Fatal(e)
		}
	}
}
func TestExternalSourceHistoryAlertsDedupAndPermissionsMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	analyticsRBAC(t, s)
	now := time.Now().UTC()
	source, e := s.CreateAnalyticsSource(ctx, "case", owner, AnalyticsSourceInput{Name: "CSV completion", Kind: "import", Unit: "percent", FreshnessMinutes: 60})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CreateAnalyticsSource(ctx, "case", viewer, AnalyticsSourceInput{Name: "No write", Kind: "import", Unit: "count", FreshnessMinutes: 60}); e == nil {
		t.Fatal("reader source mutation allowed")
	}
	if _, e = s.CreateAnalyticsSource(ctx, "case", owner, AnalyticsSourceInput{Name: "Internal host", Kind: "http", Unit: "count", FreshnessMinutes: 60, PollMinutes: 5, URL: "https://localhost/kpi", ValuePath: "value"}); e == nil {
		t.Fatal("private HTTP source accepted")
	}
	input := ObservationInput{20, now.Add(-time.Minute)}
	if _, e = s.AddAnalyticsObservation(ctx, "case", source.ID, owner, input); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AddAnalyticsObservation(ctx, "case", source.ID, owner, input); e != nil {
		t.Fatal(e)
	}
	n, e := s.db.Collection("case_analytics_observations").CountDocuments(ctx, bson.M{"source_id": source.ID})
	if e != nil || n != 1 {
		t.Fatal("duplicate import", n, e)
	}
	if _, e = s.AddAnalyticsObservation(ctx, "case", source.ID, owner, ObservationInput{10, now.Add(-time.Hour)}); e != nil {
		t.Fatal(e)
	}
	loaded, e := s.analyticsSource(ctx, "case", source.ID, viewer)
	if e != nil || loaded.Value == nil || *loaded.Value != 20 {
		t.Fatal("older value overwrote latest", loaded, e)
	}
	csv := []byte("value,observed_at\n25," + now.Format(time.RFC3339) + "\n101," + now.Format(time.RFC3339) + "\n")
	if _, e = s.ImportAnalyticsSource(ctx, "case", source.ID, owner, "bad.csv", csv, "", "value", "observed_at"); !errors.Is(e, ErrInvalid) {
		t.Fatal("invalid batch accepted", e)
	}
	loaded, _ = s.analyticsSource(ctx, "case", source.ID, viewer)
	if *loaded.Value != 20 {
		t.Fatal("invalid batch partially wrote")
	}
	plan := &AnalyticsBrief{ID: "monitor-plan", CaseID: "case", Title: "Completion", Classification: "internal", Published: true, Revision: 1, Requirements: []BriefRequirement{{ID: "r", Text: "Completion ≥ 90%", Line: 1, Metric: "external", SourceID: source.ID, Target: func() *float64 { v := 90.; return &v }(), Operator: "gte"}}}
	if _, e = s.db.Collection("case_analytics_briefs").InsertOne(ctx, plan); e != nil {
		t.Fatal(e)
	}
	if _, e = s.SaveAnalyticsMonitor(ctx, "case", plan.ID, viewer, AnalyticsMonitorInput{true, true, 1}); e != nil {
		t.Fatal("reader personal monitor denied", e)
	}
	point, e := s.CaptureAnalytics(ctx, "case", plan.ID, viewer)
	if e != nil || point.KPIs[0].Status != "gap" {
		t.Fatal(point, e)
	}
	if _, e = s.CaptureAnalytics(ctx, "case", plan.ID, viewer); !errors.Is(e, ErrConflict) {
		t.Fatal("lease ignored", e)
	}
	count := func(kind string) int64 {
		n, e := s.db.Collection("workspace_notifications").CountDocuments(ctx, bson.M{"kind": kind})
		if e != nil {
			t.Fatal(e)
		}
		return n
	}
	if count("analytics_gap") != 1 {
		t.Fatal("initial gap notification missing")
	}
	capture := func() {
		t.Helper()
		if _, e := s.db.Collection("case_analytics_monitors").UpdateByID(ctx, monitorID(plan.ID, viewer.ID), bson.M{"$set": bson.M{"next_at": now.Add(-time.Minute)}}); e != nil {
			t.Fatal(e)
		}
		s.sweepAnalyticsMonitors(ctx, time.Now().UTC())
	}
	capture()
	if count("analytics_gap") != 1 {
		t.Fatal("unchanged problem spammed")
	}
	if _, e = s.AddAnalyticsObservation(ctx, "case", source.ID, owner, ObservationInput{95, now.Add(time.Second)}); e != nil {
		t.Fatal(e)
	}
	capture()
	if count("analytics_recovered") != 1 {
		t.Fatal("recovery not reported")
	}
	if _, e = s.db.Collection("case_analytics_sources").UpdateByID(ctx, source.ID, bson.M{"$set": bson.M{"observed_at": now.Add(-2 * time.Hour)}}); e != nil {
		t.Fatal(e)
	}
	capture()
	if count("analytics_stale") != 1 {
		t.Fatal("stale source not reported")
	}
	capture()
	if count("analytics_stale") != 1 {
		t.Fatal("stale notification spammed")
	}
	history, e := s.AnalyticsHistory(ctx, "case", plan.ID, viewer, 1)
	if e != nil || len(history.Points) != 1 {
		t.Fatal(history, e)
	}
	higher := viewer
	higher.Clearance = 2
	history, e = s.AnalyticsHistory(ctx, "case", plan.ID, higher, 1)
	if e != nil || len(history.Points) != 0 {
		t.Fatal("old scope exposed", history, e)
	}
	if _, e = s.AnalyticsHistory(ctx, "case", plan.ID, outsider, 1); e == nil {
		t.Fatal("outsider history access")
	}
	notices, e := s.Notifications(ctx, viewer)
	if e != nil || len(notices) != 3 {
		t.Fatal(notices, e)
	}
	for _, n := range notices {
		if n.DeliveryStatus != "skipped" {
			t.Fatal("external message queued")
		}
	}
	if _, e = s.db.Collection("role_permissions").DeleteOne(ctx, bson.M{"permission_id": "entity-read"}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AnalyticsHistory(ctx, "case", plan.ID, viewer, 1); !errors.Is(e, ErrForbidden) {
		t.Fatal("revoked permission ignored", e)
	}
	capture()
	monitor, e := s.AnalyticsMonitor(ctx, "case", plan.ID, viewer)
	if e != nil || monitor.Enabled {
		t.Fatal("revoked monitoring kept running", monitor, e)
	}
}
