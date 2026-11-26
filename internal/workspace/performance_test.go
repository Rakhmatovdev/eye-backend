package workspace

import (
	"fmt"
	"go.mongodb.org/mongo-driver/bson"
	"intelligence-platform/internal/entities"
	"reflect"
	"strings"
	"testing"
)

func benchmarkIdentities(prefix string, count int) []*entities.Entity {
	out := make([]*entities.Entity, count)
	for i := range out {
		out[i] = &entities.Entity{ID: fmt.Sprintf("%s-%d", prefix, i), Properties: map[string]interface{}{"name": fmt.Sprintf("Subject %d", i), "phone": fmt.Sprintf("%s901234%04d", prefix, i), "email": fmt.Sprintf("%s%d@example.com", prefix, i), "address": fmt.Sprintf("%s Street %d", prefix, i)}}
	}
	return out
}
func TestIdentityIndexMatchesPairwiseOrderAndBounds(t *testing.T) {
	left := benchmarkIdentities("998", 40)
	right := benchmarkIdentities("997", 40)
	for i := range right {
		if i%2 == 0 {
			right[i].Properties["phone"] = left[i].Properties["phone"]
		}
		if i%3 == 0 {
			right[i].Properties["email"] = left[0].Properties["email"]
		}
		if i%5 == 0 {
			right[i].ID = left[1].ID
		}
		right[i].Properties["address"] = "  SHARED   ADDRESS  "
	}
	left[0].Properties["address"] = "shared address"
	expected := []identityMatch{}
	for _, from := range left {
		for _, to := range right {
			reasons := crossCaseReasons(from, to)
			if len(reasons) > 0 {
				expected = append(expected, identityMatch{from, to, reasons})
			}
		}
	}
	base, peer := newIdentityIndex(left), newIdentityIndex(right)
	for _, limit := range []int{0, 1, 17, 1000} {
		want := expected[:min(limit, len(expected))]
		got := base.matches(peer, limit)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("indexed result changed at limit %d", limit)
		}
	}
	if got := base.matches(peer, -1); len(got) != 0 {
		t.Fatal("negative limit")
	}
}
func BenchmarkCrossCaseIndexed(b *testing.B) {
	left, right := benchmarkIdentities("998", 500), benchmarkIdentities("997", 500)
	b.ReportAllocs()
	b.ResetTimer()
	// Include construction of both indexes: this is conservative, since the
	// base index is reused across up to 50 cases in the production endpoint.
	for n := 0; n < b.N; n++ {
		benchmarkMatches = len(newIdentityIndex(left).matches(newIdentityIndex(right), 101))
	}
}

var benchmarkMatches int

func TestCrossCaseIdentityQueryDoesNotLoadEdgesOrUnrelatedPropertiesMongo(t *testing.T) {
	ctx, s, _ := testWorkspace(t)
	_, err := s.db.Collection("entities").InsertOne(ctx, bson.M{"_id": "identity", "classification": "internal", "properties": bson.M{"name": "Visible name", "phone": "998901234567", "large_payload": strings.Repeat("x", 1<<20)}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Collection("case_entities").InsertOne(ctx, bson.M{"case_id": "case", "entity_id": "identity"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Collection("cases").InsertOne(ctx, bson.M{"_id": "peer", "owner_id": "owner", "project_id": "project", "title": "Peer", "classification": "internal"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Collection("case_entities").InsertOne(ctx, bson.M{"case_id": "peer", "entity_id": "identity"})
	if err != nil {
		t.Fatal(err)
	}
	nodes, partial, err := s.caseIdentityNodes(ctx, "case", viewer)
	if err != nil || partial || len(nodes) != 1 || nodes[0].Properties["name"] != "Visible name" {
		t.Fatal(nodes, err)
	}
	if _, ok := nodes[0].Properties["large_payload"]; ok {
		t.Fatal("irrelevant payload loaded")
	}
	if err = s.db.RunCommand(ctx, bson.D{{Key: "profile", Value: 2}}).Err(); err != nil {
		t.Fatal(err)
	}
	result, err := s.CrossCase(ctx, "case", viewer)
	if err != nil || len(result.Items) != 1 {
		t.Fatal(result, err)
	}
	if err = s.db.RunCommand(ctx, bson.D{{Key: "profile", Value: 0}}).Err(); err != nil {
		t.Fatal(err)
	}
	count, err := s.db.Collection("system.profile").CountDocuments(ctx, bson.M{"ns": s.db.Name() + ".relationships", "op": "query"})
	if err != nil || count != 0 {
		t.Fatal("cross-case search loaded unused edges", count, err)
	}
}

func BenchmarkCrossCasePairwise(b *testing.B) {
	left, right := benchmarkIdentities("998", 500), benchmarkIdentities("997", 500)
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		count := 0
		for _, a := range left {
			for _, v := range right {
				if len(crossCaseReasons(a, v)) > 0 {
					count++
				}
			}
		}
		benchmarkMatches = count
	}
}
