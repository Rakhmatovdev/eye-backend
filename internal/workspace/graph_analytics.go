package workspace

import (
	"context"
	"math"
	"sort"
	"time"

	"intelligence-platform/internal/entities"
)

type NodeCentralityScore struct {
	EntityID    string  `json:"entity_id"`
	Label       string  `json:"label"`
	Type        string  `json:"type"`
	Degree      int     `json:"degree"`
	InDegree    int     `json:"in_degree"`
	OutDegree   int     `json:"out_degree"`
	PageRank    float64 `json:"page_rank"`
	Betweenness float64 `json:"betweenness"`
}

type GraphCommunity struct {
	ID        int      `json:"id"`
	NodeCount int      `json:"node_count"`
	NodeIDs   []string `json:"node_ids"`
}

type PredictedLink struct {
	SourceID          string   `json:"source_id"`
	SourceLabel       string   `json:"source_label"`
	SourceType        string   `json:"source_type"`
	TargetID          string   `json:"target_id"`
	TargetLabel       string   `json:"target_label"`
	TargetType        string   `json:"target_type"`
	CommonNeighbors   []string `json:"common_neighbors"`
	AdamicAdarScore   float64  `json:"adamic_adar_score"`
	JaccardScore      float64  `json:"jaccard_score"`
	Confidence        float64  `json:"confidence"`
	SuggestedRelation string   `json:"suggested_relation"`
}

type KShortestPath struct {
	Rank       int      `json:"rank"`
	HopCount   int      `json:"hop_count"`
	NodeIDs    []string `json:"node_ids"`
	NodeLabels []string `json:"node_labels"`
	EdgeTypes  []string `json:"edge_types"`
}

type GraphAnalyticsResult struct {
	CaseID         string                `json:"case_id"`
	TotalNodes     int                   `json:"total_nodes"`
	TotalEdges     int                   `json:"total_edges"`
	Density        float64               `json:"density"`
	TopInfluencers []NodeCentralityScore `json:"top_influencers"`
	Communities    []GraphCommunity      `json:"communities"`
	PredictedLinks []PredictedLink       `json:"predicted_links"`
	CalculatedAt   time.Time             `json:"calculated_at"`
}

// ComputeGraphAnalytics calculates PageRank, degree centrality, and community clusters.
func ComputeGraphAnalytics(nodes []*entities.Entity, edges []*entities.Relationship) *GraphAnalyticsResult {
	result := &GraphAnalyticsResult{
		TotalNodes:     len(nodes),
		TotalEdges:     len(edges),
		TopInfluencers: []NodeCentralityScore{},
		Communities:    []GraphCommunity{},
		PredictedLinks: []PredictedLink{},
		CalculatedAt:   time.Now().UTC(),
	}

	if len(nodes) == 0 {
		return result
	}

	n := len(nodes)
	if n > 1 {
		maxEdges := float64(n * (n - 1))
		result.Density = math.Round((float64(len(edges))/maxEdges)*10000) / 10000
	}

	nodeMap := make(map[string]*entities.Entity, n)
	nodeIndex := make(map[string]int, n)
	for i, node := range nodes {
		nodeMap[node.ID] = node
		nodeIndex[node.ID] = i
	}

	// Degree calculation and Adjacency lists
	inDegree := make(map[string]int, n)
	outDegree := make(map[string]int, n)
	adjOut := make(map[string][]string, n)
	adjUndir := make(map[string][]string, n)

	for _, e := range edges {
		if _, ok := nodeMap[e.EntityIDFrom]; !ok {
			continue
		}
		if _, ok := nodeMap[e.EntityIDTo]; !ok {
			continue
		}
		outDegree[e.EntityIDFrom]++
		inDegree[e.EntityIDTo]++
		adjOut[e.EntityIDFrom] = append(adjOut[e.EntityIDFrom], e.EntityIDTo)
		adjUndir[e.EntityIDFrom] = append(adjUndir[e.EntityIDFrom], e.EntityIDTo)
		adjUndir[e.EntityIDTo] = append(adjUndir[e.EntityIDTo], e.EntityIDFrom)
	}

	// 1. PageRank (20 iterations, damping factor 0.85)
	damping := 0.85
	pr := make(map[string]float64, n)
	initialPr := 1.0 / float64(n)
	for _, node := range nodes {
		pr[node.ID] = initialPr
	}

	for iter := 0; iter < 20; iter++ {
		nextPr := make(map[string]float64, n)
		base := (1.0 - damping) / float64(n)
		for _, node := range nodes {
			nextPr[node.ID] = base
		}

		for _, fromNode := range nodes {
			targets := adjOut[fromNode.ID]
			if len(targets) == 0 {
				// Distribute sink node PR equally
				dist := (damping * pr[fromNode.ID]) / float64(n)
				for _, toNode := range nodes {
					nextPr[toNode.ID] += dist
				}
			} else {
				dist := (damping * pr[fromNode.ID]) / float64(len(targets))
				for _, toID := range targets {
					nextPr[toID] += dist
				}
			}
		}
		pr = nextPr
	}

	// 2. Betweenness Centrality (Brandes algorithm for unweighted graphs)
	betweenness := make(map[string]float64, n)
	for _, s := range nodes {
		S := []string{}
		P := make(map[string][]string, n)
		sigma := make(map[string]float64, n)
		d := make(map[string]int, n)

		for _, node := range nodes {
			sigma[node.ID] = 0
			d[node.ID] = -1
		}
		sigma[s.ID] = 1
		d[s.ID] = 0

		queue := []string{s.ID}
		for len(queue) > 0 {
			v := queue[0]
			queue = queue[1:]
			S = append(S, v)

			for _, w := range adjUndir[v] {
				// Path discovery
				if d[w] < 0 {
					queue = append(queue, w)
					d[w] = d[v] + 1
				}
				// Path counting
				if d[w] == d[v]+1 {
					sigma[w] += sigma[v]
					P[w] = append(P[w], v)
				}
			}
		}

		delta := make(map[string]float64, n)
		for len(S) > 0 {
			w := S[len(S)-1]
			S = S[:len(S)-1]

			for _, v := range P[w] {
				if sigma[w] > 0 {
					delta[v] += (sigma[v] / sigma[w]) * (1.0 + delta[w])
				}
			}
			if w != s.ID {
				betweenness[w] += delta[w]
			}
		}
	}

	// Normalize betweenness for undirected graph: divide by ((n-1)(n-2)/2)
	if n > 2 {
		normFactor := float64((n - 1) * (n - 2))
		for k := range betweenness {
			betweenness[k] = math.Round((betweenness[k]/normFactor)*10000) / 10000
		}
	}

	// 3. Connected Components (Communities via BFS)
	visited := make(map[string]bool, n)
	var communities []GraphCommunity
	commID := 1

	for _, node := range nodes {
		if visited[node.ID] {
			continue
		}
		cluster := []string{}
		q := []string{node.ID}
		visited[node.ID] = true

		for len(q) > 0 {
			curr := q[0]
			q = q[1:]
			cluster = append(cluster, curr)

			for _, neighbor := range adjUndir[curr] {
				if !visited[neighbor] {
					visited[neighbor] = true
					q = append(q, neighbor)
				}
			}
		}

		sort.Strings(cluster)
		communities = append(communities, GraphCommunity{
			ID:        commID,
			NodeCount: len(cluster),
			NodeIDs:   cluster,
		})
		commID++
	}

	sort.Slice(communities, func(i, j int) bool {
		return communities[i].NodeCount > communities[j].NodeCount
	})
	result.Communities = communities

	// Build centrality scores
	scores := make([]NodeCentralityScore, 0, n)
	for _, node := range nodes {
		inD := inDegree[node.ID]
		outD := outDegree[node.ID]
		totD := inD + outD
		label := getNodeLabel(node)

		scores = append(scores, NodeCentralityScore{
			EntityID:    node.ID,
			Label:       label,
			Type:        node.Type,
			Degree:      totD,
			InDegree:    inD,
			OutDegree:   outD,
			PageRank:    math.Round(pr[node.ID]*10000) / 10000,
			Betweenness: betweenness[node.ID],
		})
	}

	// Sort by PageRank descending
	sort.Slice(scores, func(i, j int) bool {
		if scores[i].PageRank != scores[j].PageRank {
			return scores[i].PageRank > scores[j].PageRank
		}
		return scores[i].Degree > scores[j].Degree
	})

	if len(scores) > 20 {
		result.TopInfluencers = scores[:20]
	} else {
		result.TopInfluencers = scores
	}

	result.PredictedLinks = PredictHiddenLinks(nodes, edges)

	return result
}

func inferPredictedRelation(t1, t2 string) string {
	pair := t1 + ":" + t2
	rev := t2 + ":" + t1
	switch {
	case pair == "person:person":
		return "probable_associate"
	case pair == "person:organization" || rev == "person:organization":
		return "probable_affiliation"
	case pair == "person:vehicle" || rev == "person:vehicle":
		return "probable_user"
	case pair == "organization:organization":
		return "probable_shell_link"
	case pair == "person:location" || rev == "person:location":
		return "probable_presence"
	default:
		return "predicted_link"
	}
}

// PredictHiddenLinks identifies unlinked entity pairs with shared network topology
// using Adamic-Adar and Jaccard similarity indexes.
func PredictHiddenLinks(nodes []*entities.Entity, edges []*entities.Relationship) []PredictedLink {
	if len(nodes) < 3 || len(edges) < 2 {
		return []PredictedLink{}
	}

	nodeMap := make(map[string]*entities.Entity, len(nodes))
	adjSet := make(map[string]map[string]bool, len(nodes))
	nodeIDs := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if n == nil || n.ID == "" {
			continue
		}
		if _, exists := nodeMap[n.ID]; exists {
			continue
		}
		nodeMap[n.ID] = n
		adjSet[n.ID] = make(map[string]bool)
		nodeIDs = append(nodeIDs, n.ID)
	}
	sort.Strings(nodeIDs)

	for _, e := range edges {
		if e == nil || e.EntityIDFrom == "" || e.EntityIDTo == "" || e.EntityIDFrom == e.EntityIDTo {
			continue
		}
		if nodeMap[e.EntityIDFrom] == nil || nodeMap[e.EntityIDTo] == nil {
			continue
		}
		adjSet[e.EntityIDFrom][e.EntityIDTo] = true
		adjSet[e.EntityIDTo][e.EntityIDFrom] = true
	}

	// Cap candidate pair scanning on very large subgraphs to maintain sub-second latency.
	maxNodes := len(nodeIDs)
	if maxNodes > 300 {
		maxNodes = 300
	}

	predictions := []PredictedLink{}
	for i := 0; i < maxNodes; i++ {
		u := nodeIDs[i]
		nu := adjSet[u]
		if len(nu) == 0 {
			continue
		}
		for j := i + 1; j < maxNodes; j++ {
			v := nodeIDs[j]
			if nu[v] {
				continue
			}
			nv := adjSet[v]
			if len(nv) == 0 {
				continue
			}

			var commonIDs []string
			var commonLabels []string
			var adamicAdar float64
			for z := range nu {
				if nv[z] {
					commonIDs = append(commonIDs, z)
					degZ := len(adjSet[z])
					if degZ > 1 {
						adamicAdar += 1.0 / math.Log(float64(degZ))
					}
					lbl := getNodeLabel(nodeMap[z])
					if lbl == "" {
						lbl = z
					}
					commonLabels = append(commonLabels, lbl)
				}
			}

			if len(commonIDs) == 0 {
				continue
			}
			sort.Strings(commonLabels)

			unionSize := len(nu) + len(nv) - len(commonIDs)
			var jaccard float64
			if unionSize > 0 {
				jaccard = float64(len(commonIDs)) / float64(unionSize)
			}

			conf := 0.50 + 0.30*(1.0-math.Exp(-adamicAdar)) + 0.18*jaccard
			if conf < 0.50 {
				conf = 0.50
			}
			if conf > 0.98 {
				conf = 0.98
			}

			uEnt := nodeMap[u]
			vEnt := nodeMap[v]
			uLabel := getNodeLabel(uEnt)
			if uLabel == "" {
				uLabel = u
			}
			vLabel := getNodeLabel(vEnt)
			if vLabel == "" {
				vLabel = v
			}

			predictions = append(predictions, PredictedLink{
				SourceID:          u,
				SourceLabel:       uLabel,
				SourceType:        uEnt.Type,
				TargetID:          v,
				TargetLabel:       vLabel,
				TargetType:        vEnt.Type,
				CommonNeighbors:   commonLabels,
				AdamicAdarScore:   math.Round(adamicAdar*10000) / 10000,
				JaccardScore:      math.Round(jaccard*10000) / 10000,
				Confidence:        math.Round(conf*10000) / 10000,
				SuggestedRelation: inferPredictedRelation(uEnt.Type, vEnt.Type),
			})
		}
	}

	sort.Slice(predictions, func(i, j int) bool {
		if predictions[i].AdamicAdarScore != predictions[j].AdamicAdarScore {
			return predictions[i].AdamicAdarScore > predictions[j].AdamicAdarScore
		}
		if predictions[i].JaccardScore != predictions[j].JaccardScore {
			return predictions[i].JaccardScore > predictions[j].JaccardScore
		}
		if predictions[i].SourceID != predictions[j].SourceID {
			return predictions[i].SourceID < predictions[j].SourceID
		}
		return predictions[i].TargetID < predictions[j].TargetID
	})

	if len(predictions) > 15 {
		return predictions[:15]
	}
	return predictions
}

type pathAdjEdge struct {
	neighborID string
	edgeType   string
}

type pathSearchState struct {
	nodes []string
	edges []string
}

// FindKShortestPaths finds up to k (default 3, max 5) distinct simple paths between fromID and toID
// within a maximum depth of 6 hops, ordered by hop count ascending.
func FindKShortestPaths(nodes []*entities.Entity, edges []*entities.Relationship, fromID, toID string, k int) []KShortestPath {
	if fromID == "" || toID == "" || fromID == toID {
		return []KShortestPath{}
	}
	if k <= 0 {
		k = 3
	}
	if k > 5 {
		k = 5
	}

	nodeMap := make(map[string]*entities.Entity, len(nodes))
	for _, n := range nodes {
		if n != nil && n.ID != "" {
			nodeMap[n.ID] = n
		}
	}
	if nodeMap[fromID] == nil || nodeMap[toID] == nil {
		return []KShortestPath{}
	}

	// Deduplicate parallel edges between the same node pair while preserving deterministic ordering.
	adjMap := make(map[string]map[string]string, len(nodes))
	for _, e := range edges {
		if e == nil || e.EntityIDFrom == "" || e.EntityIDTo == "" || e.EntityIDFrom == e.EntityIDTo {
			continue
		}
		if nodeMap[e.EntityIDFrom] == nil || nodeMap[e.EntityIDTo] == nil {
			continue
		}
		relType := e.Type
		if relType == "" {
			relType = "related_to"
		}
		if adjMap[e.EntityIDFrom] == nil {
			adjMap[e.EntityIDFrom] = make(map[string]string)
		}
		if adjMap[e.EntityIDFrom][e.EntityIDTo] == "" {
			adjMap[e.EntityIDFrom][e.EntityIDTo] = relType
		}
		if adjMap[e.EntityIDTo] == nil {
			adjMap[e.EntityIDTo] = make(map[string]string)
		}
		if adjMap[e.EntityIDTo][e.EntityIDFrom] == "" {
			adjMap[e.EntityIDTo][e.EntityIDFrom] = relType
		}
	}

	adj := make(map[string][]pathAdjEdge, len(adjMap))
	for u, neighbors := range adjMap {
		list := make([]pathAdjEdge, 0, len(neighbors))
		for v, rType := range neighbors {
			list = append(list, pathAdjEdge{neighborID: v, edgeType: rType})
		}
		sort.Slice(list, func(i, j int) bool {
			return list[i].neighborID < list[j].neighborID
		})
		adj[u] = list
	}

	const maxHops = 6
	const maxExpansions = 5000

	queue := []pathSearchState{{nodes: []string{fromID}, edges: []string{}}}
	results := make([]KShortestPath, 0, k)
	expansions := 0

	for len(queue) > 0 && len(results) < k && expansions < maxExpansions {
		curr := queue[0]
		queue = queue[1:]
		expansions++

		last := curr.nodes[len(curr.nodes)-1]
		if len(curr.edges) >= maxHops {
			continue
		}

		for _, edge := range adj[last] {
			// Ensure simple path (no cycles)
			visited := false
			for _, existing := range curr.nodes {
				if existing == edge.neighborID {
					visited = true
					break
				}
			}
			if visited {
				continue
			}

			nextNodes := make([]string, len(curr.nodes)+1)
			copy(nextNodes, curr.nodes)
			nextNodes[len(curr.nodes)] = edge.neighborID

			nextEdges := make([]string, len(curr.edges)+1)
			copy(nextEdges, curr.edges)
			nextEdges[len(curr.edges)] = edge.edgeType

			if edge.neighborID == toID {
				labels := make([]string, len(nextNodes))
				for idx, id := range nextNodes {
					lbl := getNodeLabel(nodeMap[id])
					if lbl == "" {
						lbl = id
					}
					labels[idx] = lbl
				}
				results = append(results, KShortestPath{
					Rank:       len(results) + 1,
					HopCount:   len(nextEdges),
					NodeIDs:    nextNodes,
					NodeLabels: labels,
					EdgeTypes:  nextEdges,
				})
				if len(results) >= k {
					break
				}
				continue
			}

			if len(nextEdges) < maxHops {
				queue = append(queue, pathSearchState{
					nodes: nextNodes,
					edges: nextEdges,
				})
			}
		}
	}

	return results
}

func getNodeLabel(n *entities.Entity) string {
	if n == nil || n.Properties == nil {
		return ""
	}
	if v, ok := n.Properties["label"].(string); ok && v != "" {
		return v
	}
	if v, ok := n.Properties["name"].(string); ok && v != "" {
		return v
	}
	return n.ID
}

// CaseGraphAnalytics computes graph analytics for a given case.
func (s *Service) CaseGraphAnalytics(ctx context.Context, caseID string, actor Actor) (*GraphAnalyticsResult, error) {
	cg, err := s.CaseGraph(ctx, caseID, actor)
	if err != nil {
		return nil, err
	}
	res := ComputeGraphAnalytics(cg.Nodes, cg.Edges)
	res.CaseID = caseID
	return res, nil
}

// CaseKShortestPaths finds up to k shortest simple paths between two entities inside a case graph.
func (s *Service) CaseKShortestPaths(ctx context.Context, caseID, fromID, toID string, k int, actor Actor) ([]KShortestPath, error) {
	cg, err := s.CaseGraph(ctx, caseID, actor)
	if err != nil {
		return nil, err
	}
	return FindKShortestPaths(cg.Nodes, cg.Edges, fromID, toID, k), nil
}
