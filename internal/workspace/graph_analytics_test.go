package workspace

import (
	"intelligence-platform/internal/entities"
	"testing"
)

func TestComputeGraphAnalytics_HubNode(t *testing.T) {
	// 1 Hub connected to 3 leaves: A -> B, A -> C, A -> D
	nodes := []*entities.Entity{
		{ID: "nodeA", Type: "person", Properties: map[string]interface{}{"label": "Hub Leader"}},
		{ID: "nodeB", Type: "person", Properties: map[string]interface{}{"label": "Leaf 1"}},
		{ID: "nodeC", Type: "person", Properties: map[string]interface{}{"label": "Leaf 2"}},
		{ID: "nodeD", Type: "person", Properties: map[string]interface{}{"label": "Leaf 3"}},
	}

	edges := []*entities.Relationship{
		{EntityIDFrom: "nodeA", EntityIDTo: "nodeB"},
		{EntityIDFrom: "nodeB", EntityIDTo: "nodeA"},
		{EntityIDFrom: "nodeA", EntityIDTo: "nodeC"},
		{EntityIDFrom: "nodeC", EntityIDTo: "nodeA"},
		{EntityIDFrom: "nodeA", EntityIDTo: "nodeD"},
		{EntityIDFrom: "nodeD", EntityIDTo: "nodeA"},
	}

	res := ComputeGraphAnalytics(nodes, edges)

	if res.TotalNodes != 4 {
		t.Fatalf("expected 4 nodes, got %d", res.TotalNodes)
	}
	if res.TotalEdges != 6 {
		t.Fatalf("expected 6 edges, got %d", res.TotalEdges)
	}
	if len(res.Communities) != 1 {
		t.Fatalf("expected 1 connected component, got %d", len(res.Communities))
	}

	// Hub with bidirectional links should have highest degree and PageRank
	top := res.TopInfluencers[0]
	if top.EntityID != "nodeA" || top.Degree != 6 {
		t.Fatalf("expected nodeA to be top influencer with degree 6, got %+v", top)
	}
}

func TestComputeGraphAnalytics_DisconnectedComponents(t *testing.T) {
	// Two separate pairs: A-B and C-D
	nodes := []*entities.Entity{
		{ID: "A"}, {ID: "B"}, {ID: "C"}, {ID: "D"},
	}
	edges := []*entities.Relationship{
		{EntityIDFrom: "A", EntityIDTo: "B"},
		{EntityIDFrom: "C", EntityIDTo: "D"},
	}

	res := ComputeGraphAnalytics(nodes, edges)

	if len(res.Communities) != 2 {
		t.Fatalf("expected 2 separate communities, got %d", len(res.Communities))
	}
	if res.Communities[0].NodeCount != 2 || res.Communities[1].NodeCount != 2 {
		t.Fatalf("expected each community to have 2 nodes, got %+v", res.Communities)
	}
}

func TestPredictHiddenLinks_AdamicAdarAndJaccard(t *testing.T) {
	// A and B are not directly connected, but share two neighbors C and D.
	// A and E share only one neighbor C. So (A, B) should rank higher than (A, E).
	nodes := []*entities.Entity{
		{ID: "A", Type: "person", Properties: map[string]interface{}{"label": "Alpha"}},
		{ID: "B", Type: "person", Properties: map[string]interface{}{"label": "Beta"}},
		{ID: "C", Type: "organization", Properties: map[string]interface{}{"label": "Org C"}},
		{ID: "D", Type: "organization", Properties: map[string]interface{}{"label": "Org D"}},
		{ID: "E", Type: "vehicle", Properties: map[string]interface{}{"label": "Car E"}},
	}
	edges := []*entities.Relationship{
		{EntityIDFrom: "A", EntityIDTo: "C", Type: "works_at"},
		{EntityIDFrom: "A", EntityIDTo: "D", Type: "owns"},
		{EntityIDFrom: "B", EntityIDTo: "C", Type: "works_at"},
		{EntityIDFrom: "B", EntityIDTo: "D", Type: "owns"},
		{EntityIDFrom: "E", EntityIDTo: "C", Type: "registered_to"},
	}

	preds := PredictHiddenLinks(nodes, edges)
	if len(preds) == 0 {
		t.Fatal("expected predicted links, got none")
	}

	var abPred, aePred *PredictedLink
	for i := range preds {
		p := &preds[i]
		if (p.SourceID == "A" && p.TargetID == "B") || (p.SourceID == "B" && p.TargetID == "A") {
			abPred = p
		}
		if (p.SourceID == "A" && p.TargetID == "E") || (p.SourceID == "E" && p.TargetID == "A") {
			aePred = p
		}
	}
	if abPred == nil {
		t.Fatalf("expected predicted link between A and B, got %+v", preds)
	}
	if len(abPred.CommonNeighbors) != 2 {
		t.Fatalf("expected 2 common neighbors for A-B, got %d", len(abPred.CommonNeighbors))
	}
	if abPred.JaccardScore != 1.0 {
		t.Fatalf("expected JaccardScore 1.0 for A-B, got %f", abPred.JaccardScore)
	}
	if abPred.Confidence < 0.50 || abPred.Confidence > 0.98 {
		t.Fatalf("expected confidence within [0.50, 0.98], got %f", abPred.Confidence)
	}
	if abPred.SuggestedRelation != "probable_associate" {
		t.Fatalf("expected probable_associate, got %s", abPred.SuggestedRelation)
	}
	if aePred != nil && abPred.AdamicAdarScore <= aePred.AdamicAdarScore {
		t.Fatalf("expected A-B AdamicAdar (%f) > A-E AdamicAdar (%f)", abPred.AdamicAdarScore, aePred.AdamicAdarScore)
	}

	res := ComputeGraphAnalytics(nodes, edges)
	if len(res.PredictedLinks) == 0 {
		t.Fatal("expected ComputeGraphAnalytics to include PredictedLinks")
	}
}

func TestFindKShortestPaths_MultipleRoutes(t *testing.T) {
	// Graph with 3 distinct paths from S to T:
	// 1) S -> M1 -> T (2 hops)
	// 2) S -> M2 -> T (2 hops)
	// 3) S -> A -> B -> T (3 hops)
	nodes := []*entities.Entity{
		{ID: "S", Properties: map[string]interface{}{"label": "Start"}},
		{ID: "M1", Properties: map[string]interface{}{"label": "Mid 1"}},
		{ID: "M2", Properties: map[string]interface{}{"label": "Mid 2"}},
		{ID: "A", Properties: map[string]interface{}{"label": "Node A"}},
		{ID: "B", Properties: map[string]interface{}{"label": "Node B"}},
		{ID: "T", Properties: map[string]interface{}{"label": "Target"}},
	}
	edges := []*entities.Relationship{
		{EntityIDFrom: "S", EntityIDTo: "M1", Type: "called"},
		{EntityIDFrom: "M1", EntityIDTo: "T", Type: "met"},
		{EntityIDFrom: "S", EntityIDTo: "M2", Type: "paid"},
		{EntityIDFrom: "M2", EntityIDTo: "T", Type: "owns"},
		{EntityIDFrom: "S", EntityIDTo: "A", Type: "associate"},
		{EntityIDFrom: "A", EntityIDTo: "B", Type: "associate"},
		{EntityIDFrom: "B", EntityIDTo: "T", Type: "associate"},
	}

	paths := FindKShortestPaths(nodes, edges, "S", "T", 3)
	if len(paths) != 3 {
		t.Fatalf("expected 3 paths, got %d: %+v", len(paths), paths)
	}
	if paths[0].HopCount != 2 || paths[1].HopCount != 2 || paths[2].HopCount != 3 {
		t.Fatalf("expected hop counts 2, 2, 3; got %d, %d, %d", paths[0].HopCount, paths[1].HopCount, paths[2].HopCount)
	}
	if paths[0].Rank != 1 || paths[2].Rank != 3 {
		t.Fatalf("unexpected ranks: %+v", paths)
	}
}
