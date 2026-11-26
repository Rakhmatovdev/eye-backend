package entities

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"intelligence-platform/internal/classification"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
)

// This file implements bulk CSV/JSON import of entities and relationships
// (roadmap "Bosqich C #9"): parse an uploaded file into rows, suggest
// dedupe matches against existing entities (preview — no DB writes), then
// commit the admin-confirmed per-row create/merge/skip decisions.

// ImportEntityRow is one entity parsed from an uploaded import file, indexed
// by its position in that file (stable across CSV/JSON — used to resolve
// relationship endpoints that reference "the Nth entity in this batch").
type ImportEntityRow struct {
	Index          int                    `json:"index"`
	Type           string                 `json:"type"`
	Classification string                 `json:"classification"`
	SourceID       string                 `json:"source_id,omitempty"`
	Properties     map[string]interface{} `json:"properties"`
}

// ImportRelationshipRow is one relationship parsed from an uploaded import
// file (JSON only — CSV has no way to express edges). Endpoints resolve
// either against another row in the same batch (FromIndex/ToIndex, matching
// ImportEntityRow.Index) or an already-existing entity (FromEntityID/
// ToEntityID).
type ImportRelationshipRow struct {
	FromIndex    *int                   `json:"from_index,omitempty"`
	ToIndex      *int                   `json:"to_index,omitempty"`
	FromEntityID string                 `json:"from_entity_id,omitempty"`
	ToEntityID   string                 `json:"to_entity_id,omitempty"`
	Type         string                 `json:"type"`
	Properties   map[string]interface{} `json:"properties,omitempty"`
}

// ImportMatch is a suggested existing entity that an incoming row might
// duplicate (same type, same label/name property, case-insensitive).
type ImportMatch struct {
	EntityID string `json:"entity_id"`
	Label    string `json:"label"`
}

// ImportPreviewRow pairs a parsed entity row with its dedupe suggestion.
type ImportPreviewRow struct {
	ImportEntityRow
	Match *ImportMatch `json:"match,omitempty"`
}

// ImportPreviewResult is the response of the parse+dedupe-check step.
type ImportPreviewResult struct {
	Entities      []ImportPreviewRow      `json:"entities"`
	Relationships []ImportRelationshipRow `json:"relationships"`
	Errors        []string                `json:"errors,omitempty"`
}

// ImportAction is the admin's confirmed decision for one entity row.
type ImportAction string

const (
	ImportActionCreate ImportAction = "create"
	ImportActionMerge  ImportAction = "merge"
	ImportActionSkip   ImportAction = "skip"
)

// ImportCommitEntity is a preview row annotated with the admin's decision.
type ImportCommitEntity struct {
	ImportEntityRow
	Action        ImportAction `json:"action" binding:"required"`
	MatchEntityID string       `json:"match_entity_id,omitempty"`
}

// ImportCommitRequest is the body of POST /entities/import/commit.
type ImportCommitRequest struct {
	Entities      []ImportCommitEntity    `json:"entities"`
	Relationships []ImportRelationshipRow `json:"relationships"`
}

// ImportCommitResult summarizes what the commit step did.
type ImportCommitResult struct {
	Created              int      `json:"created"`
	Merged               int      `json:"merged"`
	Skipped              int      `json:"skipped"`
	RelationshipsCreated int      `json:"relationships_created"`
	Errors               []string `json:"errors,omitempty"`
}

// normalizeHeader lowercases and swaps spaces for underscores so a CSV
// header like "Source ID" matches the fixed field "source_id".
func normalizeHeader(h string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(h)), " ", "_")
}

// ParseImportCSV reads an entities-only CSV: a header row followed by one
// row per entity. The header must include "type" and "classification"
// (case/spacing-insensitive); an optional "source_id" column maps to
// SourceID. Every other column becomes a property keyed by its header, and
// blank cells are omitted rather than stored as empty-string properties.
// Row-level problems (missing type/classification, malformed CSV row) are
// collected as errors and the row is skipped rather than aborting the whole
// file. Index is the 0-based ordinal of the data row (header excluded) so it
// stays stable even when earlier rows are skipped.
func ParseImportCSV(r io.Reader) ([]ImportEntityRow, []string) {
	reader := csv.NewReader(r)
	reader.FieldsPerRecord = -1
	reader.TrimLeadingSpace = true

	header, err := reader.Read()
	if err != nil {
		if err == io.EOF {
			return nil, []string{"file is empty"}
		}
		return nil, []string{"failed to read header row: " + err.Error()}
	}

	cols := make([]string, len(header))
	fieldIdx := map[string]int{}
	for i, h := range header {
		norm := normalizeHeader(h)
		cols[i] = norm
		fieldIdx[norm] = i
	}
	typeIdx, hasType := fieldIdx["type"]
	classIdx, hasClass := fieldIdx["classification"]
	sourceIdx, hasSource := fieldIdx["source_id"]
	if !hasType || !hasClass {
		return nil, []string{`CSV header must include "type" and "classification" columns`}
	}

	var rows []ImportEntityRow
	var errs []string
	rowNum := 1 // header is row 1, so the first data row reads as row 2
	dataIdx := -1
	for {
		rec, err := reader.Read()
		if err == io.EOF {
			break
		}
		rowNum++
		if err != nil {
			errs = append(errs, fmt.Sprintf("row %d: %s", rowNum, err.Error()))
			continue
		}
		dataIdx++

		get := func(i int) string {
			if i < 0 || i >= len(rec) {
				return ""
			}
			return strings.TrimSpace(rec[i])
		}

		entType := get(typeIdx)
		classification := get(classIdx)
		if entType == "" || classification == "" {
			errs = append(errs, fmt.Sprintf("row %d: type and classification are required", rowNum))
			continue
		}

		props := map[string]interface{}{}
		for i, col := range cols {
			if i == typeIdx || i == classIdx || (hasSource && i == sourceIdx) {
				continue
			}
			if v := get(i); v != "" {
				props[col] = v
			}
		}

		row := ImportEntityRow{
			Index:          dataIdx,
			Type:           entType,
			Classification: classification,
			Properties:     props,
		}
		if hasSource {
			row.SourceID = get(sourceIdx)
		}
		rows = append(rows, row)
	}
	return rows, errs
}

// importJSONFile is the wire shape of a JSON import file.
type importJSONFile struct {
	Entities []struct {
		Type           string                 `json:"type"`
		Classification string                 `json:"classification"`
		SourceID       string                 `json:"source_id"`
		Properties     map[string]interface{} `json:"properties"`
	} `json:"entities"`
	Relationships []ImportRelationshipRow `json:"relationships"`
}

// ParseImportJSON reads a {"entities":[...],"relationships":[...]} document.
// Relationships may reference entities in the same file by array index
// (from_index/to_index, 0-based into "entities") or an already-existing
// entity directly (from_entity_id/to_entity_id). An entity's Index is its
// position in the "entities" array — kept stable even when the entity itself
// is dropped for a missing required field, so relationship index references
// still line up (and fail cleanly at commit if they point at a dropped row).
func ParseImportJSON(r io.Reader) ([]ImportEntityRow, []ImportRelationshipRow, []string) {
	var doc importJSONFile
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, nil, []string{"invalid JSON: " + err.Error()}
	}

	var errs []string
	rows := make([]ImportEntityRow, 0, len(doc.Entities))
	for i, e := range doc.Entities {
		if e.Type == "" || e.Classification == "" {
			errs = append(errs, fmt.Sprintf("entities[%d]: type and classification are required", i))
			continue
		}
		props := e.Properties
		if props == nil {
			props = map[string]interface{}{}
		}
		rows = append(rows, ImportEntityRow{
			Index:          i,
			Type:           e.Type,
			Classification: e.Classification,
			SourceID:       e.SourceID,
			Properties:     props,
		})
	}

	for i, rel := range doc.Relationships {
		if rel.Type == "" {
			errs = append(errs, fmt.Sprintf("relationships[%d]: type is required", i))
			continue
		}
		hasFrom := rel.FromIndex != nil || rel.FromEntityID != ""
		hasTo := rel.ToIndex != nil || rel.ToEntityID != ""
		if !hasFrom || !hasTo {
			errs = append(errs, fmt.Sprintf("relationships[%d]: from/to (index or entity id) are required", i))
		}
	}

	return rows, doc.Relationships, errs
}

// rowLabel picks the same "label" then "name" property a persisted entity's
// labelOf would, so dedupe matching considers an incoming row's own choice
// of label before it's ever been assigned an ID.
func rowLabel(props map[string]interface{}) string {
	if v, ok := props["label"].(string); ok && v != "" {
		return v
	}
	if v, ok := props["name"].(string); ok && v != "" {
		return v
	}
	return ""
}

// FindPotentialMatch looks for an existing entity of the same type whose
// label or name property equals candidateLabel, case-insensitively. Returns
// (nil, nil) when candidateLabel is empty (nothing to match on) or when no
// existing entity matches.
func (s *Service) FindPotentialMatch(ctx context.Context, entityType, candidateLabel string) (*Entity, error) {
	if candidateLabel == "" {
		return nil, nil
	}
	rx := "^" + regexp.QuoteMeta(candidateLabel) + "$"
	filter := bson.M{
		"type": entityType,
		"$or": bson.A{
			bson.M{"properties.label": bson.M{"$regex": rx, "$options": "i"}},
			bson.M{"properties.name": bson.M{"$regex": rx, "$options": "i"}},
		},
	}
	e := &Entity{}
	if err := s.entities().FindOne(ctx, filter).Decode(e); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, nil
		}
		return nil, err
	}
	return e, nil
}

// PreviewImport runs dedupe matching over already-parsed rows without
// writing anything — the "suggestion" step. Matching happens against the
// database only, not row-to-row within the same batch, so two new rows that
// would duplicate each other are left for the admin to notice in the
// preview table.
func (s *Service) PreviewImport(ctx context.Context, rows []ImportEntityRow) ([]ImportPreviewRow, error) {
	out := make([]ImportPreviewRow, 0, len(rows))
	for _, row := range rows {
		preview := ImportPreviewRow{ImportEntityRow: row}
		match, err := s.FindPotentialMatch(ctx, row.Type, rowLabel(row.Properties))
		if err != nil {
			return nil, err
		}
		if match != nil {
			preview.Match = &ImportMatch{EntityID: match.ID, Label: labelOf(match)}
		}
		out = append(out, preview)
	}
	return out, nil
}

// CommitImport applies the admin-confirmed per-row actions: creates new
// entities, merges matched ones (incoming properties overlay the existing
// ones; existing keys not present in the incoming row are kept), skips the
// rest, then resolves and creates relationships. A relationship whose
// endpoint was skipped, unresolvable, or missing is recorded as an error
// rather than aborting the batch — same partial-success posture as the
// parsers' row-level errors.
func (s *Service) CommitImport(ctx context.Context, req ImportCommitRequest) (*ImportCommitResult, error) {
	return s.CommitImportProgress(ctx, req, nil)
}

// CommitImportProgress applies an import and reports safe progress checkpoints.
func (s *Service) CommitImportProgress(ctx context.Context, req ImportCommitRequest, progress func(int, int)) (*ImportCommitResult, error) {
	result := &ImportCommitResult{}
	resolved := make(map[int]string, len(req.Entities)) // row Index -> entity ID

	for i, row := range req.Entities {
		if progress != nil && i > 0 && i%10 == 0 {
			progress(i, len(req.Entities)+len(req.Relationships))
		}
		if err := ctx.Err(); err != nil {
			return result, err
		}
		switch row.Action {
		case ImportActionSkip:
			result.Skipped++

		case ImportActionMerge:
			if row.MatchEntityID == "" {
				result.Errors = append(result.Errors, fmt.Sprintf("entities[%d]: merge requested without match_entity_id", row.Index))
				continue
			}
			if err := s.mergeImportRow(ctx, row); err != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("entities[%d]: merge failed: %s", row.Index, err.Error()))
				continue
			}
			resolved[row.Index] = row.MatchEntityID
			result.Merged++

		case ImportActionCreate:
			created, err := s.CreateEntity(ctx, CreateEntityRequest{
				Type:           row.Type,
				Properties:     row.Properties,
				Classification: row.Classification,
				SourceID:       row.SourceID,
			})
			if err != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("entities[%d]: create failed: %s", row.Index, err.Error()))
				continue
			}
			resolved[row.Index] = created.ID
			result.Created++

		default:
			result.Errors = append(result.Errors, fmt.Sprintf("entities[%d]: unknown action %q", row.Index, row.Action))
		}
	}

	for i, rel := range req.Relationships {
		if progress != nil && (len(req.Entities)+i)%10 == 0 {
			progress(len(req.Entities)+i, len(req.Entities)+len(req.Relationships))
		}
		if err := ctx.Err(); err != nil {
			return result, err
		}
		fromID, err := resolveImportEndpoint(rel.FromIndex, rel.FromEntityID, resolved)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("relationships[%d]: from endpoint %s", i, err.Error()))
			continue
		}
		toID, err := resolveImportEndpoint(rel.ToIndex, rel.ToEntityID, resolved)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("relationships[%d]: to endpoint %s", i, err.Error()))
			continue
		}
		if _, err := s.CreateRelationship(ctx, CreateRelationshipRequest{
			EntityIDFrom: fromID,
			EntityIDTo:   toID,
			Type:         rel.Type,
			Properties:   rel.Properties,
		}); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("relationships[%d]: create failed: %s", i, err.Error()))
			continue
		}
		result.RelationshipsCreated++
	}

	if progress != nil {
		total := len(req.Entities) + len(req.Relationships)
		progress(total, total)
	}
	return result, ctx.Err()
}

// Overlay fields and promote classification in the same database update. Two
// imports cannot overwrite each other's unrelated properties or downgrade a
// classification changed after a preview/read. Imported strings stay literals.
func (s *Service) mergeImportRow(ctx context.Context, row ImportCommitEntity) error {
	level, ok := classification.RequiredLevel(row.Classification)
	if !ok {
		return fmt.Errorf("invalid classification")
	}
	props := row.Properties
	if props == nil {
		props = map[string]interface{}{}
	}
	classificationExpr := bson.M{"$cond": bson.A{
		bson.M{"$in": bson.A{"$classification", classification.AllowedLabels(level)}},
		bson.M{"$literal": row.Classification},
		bson.M{"$cond": bson.A{bson.M{"$in": bson.A{"$classification", classification.AllowedLabels(5)}}, "$classification", "secret"}},
	}}
	update := mongo.Pipeline{bson.D{{Key: "$set", Value: bson.M{
		"properties":     bson.M{"$mergeObjects": bson.A{"$properties", bson.M{"$literal": props}}},
		"classification": classificationExpr,
		"updated_at":     time.Now().UTC(),
	}}}}
	res, err := s.entities().UpdateOne(ctx, bson.M{"_id": row.MatchEntityID, "type": row.Type}, update)
	if err != nil {
		return err
	}
	if res.MatchedCount == 0 {
		return fmt.Errorf("merge target is missing or has a different type")
	}
	return nil
}

// resolveImportEndpoint resolves one relationship endpoint: an explicit
// entity ID wins if given, otherwise idx is looked up in resolved (the
// index -> entity ID map built while committing entity rows).
func resolveImportEndpoint(idx *int, explicitID string, resolved map[int]string) (string, error) {
	if explicitID != "" {
		return explicitID, nil
	}
	if idx == nil {
		return "", fmt.Errorf("neither index nor entity id given")
	}
	id, ok := resolved[*idx]
	if !ok {
		return "", fmt.Errorf("row %d was skipped or not found", *idx)
	}
	return id, nil
}
