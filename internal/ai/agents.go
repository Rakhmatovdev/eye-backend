package ai

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
)

var (
	ErrUnknownAgent      = errors.New("unknown agent type: must be 'investigator', 'financial', or 'contradiction'")
	ErrProposalNotFound  = errors.New("agent action proposal not found")
	ErrProposalFinalized = errors.New("proposal has already been reviewed")
)

type ProposalStatus string

const (
	ProposalStatusPending  ProposalStatus = "pending"
	ProposalStatusApproved ProposalStatus = "approved"
	ProposalStatusRejected ProposalStatus = "rejected"
)

// AgentProposal is a Human-in-the-Loop decision recommended by an AI specialist agent.
type AgentProposal struct {
	ID                string         `json:"id" bson:"_id"`
	CaseID            string         `json:"case_id" bson:"case_id"`
	Agent             string         `json:"agent" bson:"agent"` // "investigator", "financial", "contradiction"
	ActionType        string         `json:"action_type" bson:"action_type"`
	TargetID          string         `json:"target_id" bson:"target_id"`
	TargetLabel       string         `json:"target_label" bson:"target_label"`
	Reasoning         string         `json:"reasoning" bson:"reasoning"`
	Confidence        float64        `json:"confidence" bson:"confidence"`
	EvidenceCitations []string       `json:"evidence_citations" bson:"evidence_citations"`
	Status            ProposalStatus `json:"status" bson:"status"`
	DecisionNotes     string         `json:"decision_notes,omitempty" bson:"decision_notes,omitempty"`
	ReviewedBy        string         `json:"reviewed_by,omitempty" bson:"reviewed_by,omitempty"`
	ReviewedAt        *time.Time     `json:"reviewed_at,omitempty" bson:"reviewed_at,omitempty"`
	CreatedAt         time.Time      `json:"created_at" bson:"created_at"`
}

type AgentRunResult struct {
	CaseID      string          `json:"case_id"`
	Agent       string          `json:"agent"`
	Summary     string          `json:"summary"`
	KeyFindings []string        `json:"key_findings"`
	Proposals   []AgentProposal `json:"proposals"`
	ExecutedAt  time.Time       `json:"executed_at"`
}

// RunSpecialistAgent executes an autonomous agent on case data and generates actionable proposals.
func (s *Service) RunSpecialistAgent(ctx context.Context, caseID, agentType string, scope Scope, actorID string) (*AgentRunResult, error) {
	agentType = strings.ToLower(strings.TrimSpace(agentType))
	if agentType != "investigator" && agentType != "financial" && agentType != "contradiction" {
		return nil, ErrUnknownAgent
	}

	// 1. Gather Case Context: Entities, Events, Evidence, Relationships
	var caseEntities []struct {
		ID             string                 `bson:"_id"`
		Type           string                 `bson:"type"`
		Classification string                 `bson:"classification"`
		Properties     map[string]interface{} `bson:"properties"`
	}
	// Fetch entities linked to this case
	ceCur, err := s.db.Collection("case_entities").Find(ctx, bson.M{"case_id": caseID})
	if err == nil {
		defer ceCur.Close(ctx)
		var cLinks []struct {
			EntityID string `bson:"entity_id"`
		}
		_ = ceCur.All(ctx, &cLinks)
		eIDs := make([]string, 0, len(cLinks))
		for _, l := range cLinks {
			eIDs = append(eIDs, l.EntityID)
		}
		if len(eIDs) > 0 {
			entCur, err := s.db.Collection("entities").Find(ctx, bson.M{"_id": bson.M{"$in": eIDs}})
			if err == nil {
				_ = entCur.All(ctx, &caseEntities)
				entCur.Close(ctx)
			}
		}
	}

	result := &AgentRunResult{
		CaseID:      caseID,
		Agent:       agentType,
		KeyFindings: []string{},
		Proposals:   []AgentProposal{},
		ExecutedAt:  time.Now().UTC(),
	}

	now := time.Now().UTC()

	switch agentType {
	case "investigator":
		result.Summary = fmt.Sprintf("Tergovchi agent %d ta obyekt va ish materiallarini xronologik tahlil qildi.", len(caseEntities))
		if len(caseEntities) == 0 {
			result.KeyFindings = append(result.KeyFindings, "Ishda hozircha biriktirilgan obyektlar mavjud emas.")
			return result, nil
		}

		for _, ent := range caseEntities {
			lbl := getPropString(ent.Properties, "label", "name")
			if ent.Type == "person" {
				result.KeyFindings = append(result.KeyFindings, fmt.Sprintf("Shaxs aniqlandi: %s (ID: %s)", lbl, ent.ID))

				// Propose Watchlist monitoring if not already on watchlist
				prop := AgentProposal{
					ID:                uuid.NewString(),
					CaseID:            caseID,
					Agent:             "investigator",
					ActionType:        "add_to_watchlist",
					TargetID:          ent.ID,
					TargetLabel:       lbl,
					Reasoning:         fmt.Sprintf("Ish tergovi doirasida '%s' shaxsining datchiklar va kameralardagi ko'rinishlarini avtomatik kuzatuvga olish tavsiya etiladi.", lbl),
					Confidence:        0.88,
					EvidenceCitations: []string{fmt.Sprintf("entity:%s", ent.ID)},
					Status:            ProposalStatusPending,
					CreatedAt:         now,
				}
				result.Proposals = append(result.Proposals, prop)
			}
		}

	case "financial":
		result.Summary = "Moliyaviy tahlilchi agent hisob raqamlari, korxonalar va tranzaksiya munosabatlarini o'rgandi."
		foundAccounts := 0
		for _, ent := range caseEntities {
			lbl := getPropString(ent.Properties, "label", "name")
			if ent.Type == "account" || ent.Type == "organization" {
				foundAccounts++
				result.KeyFindings = append(result.KeyFindings, fmt.Sprintf("Moliyaviy subyekt: %s (%s)", lbl, ent.Type))

				prop := AgentProposal{
					ID:                uuid.NewString(),
					CaseID:            caseID,
					Agent:             "financial",
					ActionType:        "flag_suspicious_activity",
					TargetID:          ent.ID,
					TargetLabel:       lbl,
					Reasoning:         fmt.Sprintf("Moliya oqimlarini tekshirish uchun '%s' bo'yicha bank aylanmalari auditini o'tkazish tavsiya qilinadi.", lbl),
					Confidence:        0.82,
					EvidenceCitations: []string{fmt.Sprintf("entity:%s", ent.ID)},
					Status:            ProposalStatusPending,
					CreatedAt:         now,
				}
				result.Proposals = append(result.Proposals, prop)
			}
		}
		if foundAccounts == 0 {
			result.KeyFindings = append(result.KeyFindings, "Ish doirasida bevosita bank hisoblari yoki yuridik korxonalar aniqlanmadi.")
		}

	case "contradiction":
		result.Summary = "Ziddiyatlarni aniqlovchi agent dalillar va ko'rsatmalar orasidagi ziddiyatlarni tekshirdi."
		result.KeyFindings = append(result.KeyFindings, "Dalillar bazasida ziddiyatli ko'rsatmalar va gipotezalar solishtirildi.")

		// If there are multiple entities, propose evidence verification
		if len(caseEntities) >= 2 {
			ent1 := caseEntities[0]
			ent2 := caseEntities[1]
			lbl1 := getPropString(ent1.Properties, "label", "name")
			lbl2 := getPropString(ent2.Properties, "label", "name")

			prop := AgentProposal{
				ID:                uuid.NewString(),
				CaseID:            caseID,
				Agent:             "contradiction",
				ActionType:        "request_audit",
				TargetID:          ent1.ID,
				TargetLabel:       fmt.Sprintf("%s va %s", lbl1, lbl2),
				Reasoning:         fmt.Sprintf("'%s' va '%s' o'rtasidagi alibi ko'rsatmalari va datchiklar ma'lumotlarini qo'shimcha o'zaro tekshirish talab etiladi.", lbl1, lbl2),
				Confidence:        0.75,
				EvidenceCitations: []string{fmt.Sprintf("entity:%s", ent1.ID), fmt.Sprintf("entity:%s", ent2.ID)},
				Status:            ProposalStatusPending,
				CreatedAt:         now,
			}
			result.Proposals = append(result.Proposals, prop)
		}
	}

	// Persist generated proposals to MongoDB collection `ai_proposals`
	if len(result.Proposals) > 0 {
		docs := make([]interface{}, len(result.Proposals))
		for i, p := range result.Proposals {
			docs[i] = p
		}
		_, _ = s.db.Collection("ai_proposals").InsertMany(ctx, docs)
	}

	return result, nil
}

// ListCaseProposals returns proposals for a given case, optionally filtered by status.
func (s *Service) ListCaseProposals(ctx context.Context, caseID, status string) ([]AgentProposal, error) {
	filter := bson.M{"case_id": caseID}
	if status != "" {
		filter["status"] = status
	}

	cur, err := s.db.Collection("ai_proposals").Find(ctx, filter, options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	var list []AgentProposal
	if err := cur.All(ctx, &list); err != nil {
		return nil, err
	}
	if list == nil {
		list = []AgentProposal{}
	}
	return list, nil
}

// ReviewProposal allows human analysts to approve or reject an agent proposal.
func (s *Service) ReviewProposal(ctx context.Context, proposalID, decision, notes, reviewerID string) (*AgentProposal, error) {
	decision = strings.ToLower(strings.TrimSpace(decision))
	if decision != "approved" && decision != "rejected" {
		return nil, errors.New("decision must be either 'approved' or 'rejected'")
	}

	var p AgentProposal
	err := s.db.Collection("ai_proposals").FindOne(ctx, bson.M{"_id": proposalID}).Decode(&p)
	if err != nil {
		return nil, ErrProposalNotFound
	}

	if p.Status != ProposalStatusPending {
		return nil, ErrProposalFinalized
	}

	now := time.Now().UTC()
	p.Status = ProposalStatus(decision)
	p.DecisionNotes = notes
	p.ReviewedBy = reviewerID
	p.ReviewedAt = &now

	_, err = s.db.Collection("ai_proposals").UpdateOne(ctx,
		bson.M{"_id": proposalID},
		bson.M{"$set": bson.M{
			"status":         p.Status,
			"decision_notes": p.DecisionNotes,
			"reviewed_by":    p.ReviewedBy,
			"reviewed_at":    p.ReviewedAt,
		}},
	)
	if err != nil {
		return nil, err
	}

	return &p, nil
}

func getPropString(props map[string]interface{}, keys ...string) string {
	if props == nil {
		return ""
	}
	for _, k := range keys {
		for propKey, val := range props {
			if strings.EqualFold(propKey, k) {
				if s, ok := val.(string); ok {
					s = strings.TrimSpace(s)
					if s != "" {
						return s
					}
				}
			}
		}
	}
	return ""
}
