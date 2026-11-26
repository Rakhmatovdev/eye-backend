package workspace

import (
	"fmt"
	"go.mongodb.org/mongo-driver/bson"
	"testing"
)

func TestNeighborhoodPagesOnlyLinkedAndVisibleNodesMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	docs := []interface{}{bson.M{"_id": "root", "type": "person", "classification": "internal"}}
	links := []interface{}{bson.M{"case_id": "case", "entity_id": "root"}}
	edges := []interface{}{}
	for i := 0; i < 120; i++ {
		id := fmt.Sprintf("neighbor-%03d", i)
		docs = append(docs, bson.M{"_id": id, "classification": "internal"})
		links = append(links, bson.M{"case_id": "case", "entity_id": id})
		edges = append(edges, bson.M{"_id": "r-" + id, "entity_id_from": "root", "entity_id_to": id})
	}
	docs = append(docs, bson.M{"_id": "secret", "classification": "secret"}, bson.M{"_id": "foreign", "classification": "public"})
	links = append(links, bson.M{"case_id": "case", "entity_id": "secret"})
	edges = append(edges, bson.M{"_id": "secret-edge", "entity_id_from": "root", "entity_id_to": "secret"}, bson.M{"_id": "foreign-edge", "entity_id_from": "root", "entity_id_to": "foreign"})
	for col, rows := range map[string][]interface{}{"entities": docs, "case_entities": links, "relationships": edges} {
		if _, err := s.db.Collection(col).InsertMany(ctx, rows); err != nil {
			t.Fatal(err)
		}
	}
	first, err := s.Neighborhood(ctx, "case", "root", "", viewer)
	if err != nil || len(first.Nodes) != 101 || !first.HasMore {
		t.Fatal(first, err)
	}
	second, err := s.Neighborhood(ctx, "case", "root", first.NextCursor, viewer)
	if err != nil || len(second.Nodes) != 21 || second.HasMore {
		t.Fatal(second, err)
	}
	for _, n := range append(first.Nodes, second.Nodes...) {
		if n.ID == "secret" || n.ID == "foreign" {
			t.Fatal("neighborhood scope leaked")
		}
	}
	if _, err = s.Neighborhood(ctx, "case", "root", "", outsider); err == nil {
		t.Fatal("outside case access")
	}
	if _, err = s.Neighborhood(ctx, "case", "secret", "", viewer); err == nil {
		t.Fatal("secret root accepted")
	}
}
