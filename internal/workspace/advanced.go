package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/ai"
)

func (s *Service) GraphViews(ctx context.Context, caseID string, a Actor) ([]GraphView, error) {
	if _, err := s.access(ctx, caseID, a, false); err != nil {
		return nil, err
	}
	filter := bson.M{"case_id": caseID, "created_by": a.ID}
	cur, err := s.db.Collection("case_graph_views").Find(ctx, filter, options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	views := []GraphView{}
	err = cur.All(ctx, &views)
	return views, err
}

func (s *Service) AddGraphView(ctx context.Context, caseID string, a Actor, in GraphViewInput) (*GraphView, error) {
	if _, err := s.access(ctx, caseID, a, true); err != nil {
		return nil, err
	}
	if !validText(in.Name, 120) || len([]rune(in.Notes)) > 4000 || len(in.Positions) > 500 || len(in.Filters.EntityTypes) > 30 {
		return nil, ErrInvalid
	}
	for id, p := range in.Positions {
		if strings.TrimSpace(id) == "" || math.IsNaN(p.X) || math.IsNaN(p.Y) || math.IsInf(p.X, 0) || math.IsInf(p.Y, 0) || p.X < -100000 || p.X > 100000 || p.Y < -100000 || p.Y > 100000 {
			return nil, ErrInvalid
		}
	}
	for _, date := range []string{in.Filters.ValidFrom, in.Filters.ValidTo} {
		if date != "" {
			if _, e := time.Parse("2006-01-02", date); e != nil {
				return nil, ErrInvalid
			}
		}
	}
	if in.Filters.ValidFrom != "" && in.Filters.ValidTo != "" && in.Filters.ValidFrom > in.Filters.ValidTo {
		return nil, ErrInvalid
	}
	if p := in.Settings; p != nil {
		if p.AsOf != "" {
			if _, err := time.Parse("2006-01-02", p.AsOf); err != nil {
				return nil, ErrInvalid
			}
		}
		switch p.Layout {
		case "cose", "concentric", "breadthfirst", "circle", "grid":
		default:
			return nil, ErrInvalid
		}
		if math.IsNaN(p.MinConfidence) || p.MinConfidence < 0 || p.MinConfidence > 1 || len(p.Pinned) > 500 || len(p.Hidden) > 500 {
			return nil, ErrInvalid
		}
		p.Pinned = unique(p.Pinned)
		p.Hidden = unique(p.Hidden)
	}
	view := &GraphView{ID: uuid.NewString(), CaseID: caseID, Name: strings.TrimSpace(in.Name), Notes: strings.TrimSpace(in.Notes), Positions: in.Positions, Filters: in.Filters, CreatedBy: a.ID, CreatedAt: time.Now().UTC()}
	view.Settings = in.Settings
	if view.Positions == nil {
		view.Positions = map[string]GraphPosition{}
	}
	view.Filters.EntityTypes = unique(view.Filters.EntityTypes)
	_, err := s.db.Collection("case_graph_views").InsertOne(ctx, view)
	return view, err
}

func (s *Service) DeleteGraphView(ctx context.Context, caseID, viewID string, a Actor) error {
	if _, err := s.access(ctx, caseID, a, true); err != nil {
		return err
	}
	filter := bson.M{"_id": viewID, "case_id": caseID}
	if !a.Admin {
		filter["created_by"] = a.ID
	}
	res, err := s.db.Collection("case_graph_views").DeleteOne(ctx, filter)
	if err != nil {
		return err
	}
	if res.DeletedCount == 0 {
		return mongo.ErrNoDocuments
	}
	return nil
}

func (s *Service) AnalyzeCase(ctx context.Context, caseID string, a Actor, in AnalysisInput) (ai.ChatResponse, error) {
	c, err := s.access(ctx, caseID, a, false)
	if err != nil {
		return ai.ChatResponse{}, err
	}
	if s.ai == nil {
		return ai.ChatResponse{}, ErrInvalid
	}
	evidence, err := s.Evidence(ctx, caseID, a)
	if err != nil {
		return ai.ChatResponse{}, err
	}
	now := time.Now().UTC()
	items := make([]ai.Evidence, 0, min(len(evidence), 39)+1)
	for index, e := range evidence {
		if index >= 31 {
			break
		}
		excerpt := strings.TrimSpace(e.Title + "\nSource: " + e.Source + "\n" + e.Conclusion + "\nAssessment: " + e.Assessment + "; reliability: " + e.Reliability)
		if runes := []rune(excerpt); len(runes) > 2000 {
			excerpt = string(runes[:2000]) + " [excerpt truncated]"
		}
		h := sha256.Sum256([]byte(excerpt))
		items = append(items, ai.Evidence{ID: "case-evidence:" + e.ID, EntityID: "case:" + caseID, Classification: e.Classification, Excerpt: excerpt, SnapshotSHA256: hex.EncodeToString(h[:]), RetrievedAt: now})
	}
	fileItems, err := s.fileCitations(ctx, caseID, evidence, in.Question, min(8, 39-len(items)))
	if err != nil {
		return ai.ChatResponse{}, err
	}
	items = append(items, fileItems...)
	caseExcerpt := strings.TrimSpace(c.Title + "\n" + c.Description + "\nStatus: " + c.Status)
	h := sha256.Sum256([]byte(caseExcerpt))
	items = append(items, ai.Evidence{ID: "case:" + caseID, EntityID: "case:" + caseID, Classification: c.Classification, Excerpt: caseExcerpt, SnapshotSHA256: hex.EncodeToString(h[:]), RetrievedAt: now})
	question := strings.TrimSpace(in.Question)
	if question == "" {
		question = "Ushbu ish bo‘yicha asosiy topilmalar, ziddiyatlar, dalil bo‘shliqlari va keyingi tekshiruv qadamlarini ko‘rsating."
	}
	response, err := s.ai.ChatWithEvidence(ctx, ai.ChatRequest{Message: question, Context: "Authorized case workspace: " + c.Title}, items)
	if err != nil {
		return ai.ChatResponse{}, err
	}
	if response.Grounding == "insufficient_evidence" && len(evidence) > 0 {
		claims := []ai.Claim{}
		citations := []ai.Evidence{}
		lines := []string{"Dalillardan olingan tekshiriladigan asosiy nuqtalar:"}
		for index, e := range evidence {
			if index >= 15 || index >= len(items) {
				break
			}
			kind := "observation"
			if e.Assessment != "observation" {
				kind = "inference"
			}
			id := "case-evidence:" + e.ID
			claim := strings.TrimSpace(e.Title + ": " + e.Conclusion)
			claims = append(claims, ai.Claim{Text: claim, Kind: kind, CitationIDs: []string{id}})
			citations = append(citations, items[index])
			prefix := ""
			if kind == "inference" {
				prefix = "Taxmin: "
			}
			lines = append(lines, prefix+claim+" ["+id+"]")
		}
		gaps := []string{}
		for _, e := range evidence {
			if e.Reliability == "low" || e.Reliability == "unassessed" {
				gaps = append(gaps, e.Title+" — manba ishonchliligini tekshirish kerak")
			}
			if len(e.Files) == 0 {
				gaps = append(gaps, e.Title+" — fayl dalili biriktirilmagan")
			}
		}
		if len(gaps) > 0 {
			lines = append(lines, "\nTekshiruv bo‘shliqlari:")
			for i, gap := range gaps {
				if i >= 10 {
					break
				}
				lines = append(lines, "• "+gap)
			}
		}
		caseClaim := "Ish holati: " + c.Status
		claims = append(claims, ai.Claim{Text: caseClaim, Kind: "observation", CitationIDs: []string{"case:" + caseID}})
		citations = append(citations, fileItems...)
		citations = append(citations, items[len(items)-1])
		lines = append(lines, caseClaim+" [case:"+caseID+"]")
		response = ai.ChatResponse{Reply: strings.Join(lines, "\n"), Source: "deterministic-case-analysis", Grounding: "references_checked", Claims: claims, Citations: citations, ContextEvidence: items}
	}
	return response, nil
}

func (s *Service) NotificationPreferences(ctx context.Context, a Actor) (*NotificationPreferences, error) {
	p := &NotificationPreferences{UserID: a.ID}
	err := s.db.Collection("workspace_notification_preferences").FindOne(ctx, bson.M{"_id": a.ID}).Decode(p)
	if err == mongo.ErrNoDocuments {
		err = nil
	}
	return p, err
}

func (s *Service) SaveNotificationPreferences(ctx context.Context, a Actor, p NotificationPreferences) (*NotificationPreferences, error) {
	p.TelegramChatID = strings.TrimSpace(p.TelegramChatID)
	if len(p.TelegramChatID) > 80 || (p.TelegramEnabled && p.TelegramChatID == "") {
		return nil, ErrInvalid
	}
	p.UserID = a.ID
	_, err := s.db.Collection("workspace_notification_preferences").ReplaceOne(ctx, bson.M{"_id": a.ID}, p, options.Replace().SetUpsert(true))
	return &p, err
}
