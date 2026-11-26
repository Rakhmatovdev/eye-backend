package workspace

import (
	"intelligence-platform/internal/entities"
	"sort"
)

var identityFields = [...]string{"phone", "email", "address"}

type identityKey struct{ Field, Value string }
type normalizedIdentity struct {
	Node   *entities.Entity
	Values [3]string
}
type identityIndex struct {
	Items []normalizedIdentity
	ByKey map[identityKey][]int
}
type identityMatch struct {
	From, To *entities.Entity
	Reasons  []LinkReason
}

func newIdentityIndex(nodes []*entities.Entity) *identityIndex {
	index := &identityIndex{Items: make([]normalizedIdentity, len(nodes)), ByKey: make(map[identityKey][]int, len(nodes)*4)}
	for i, node := range nodes {
		index.Items[i].Node = node
		index.ByKey[identityKey{"entity_id", node.ID}] = append(index.ByKey[identityKey{"entity_id", node.ID}], i)
		for k, field := range identityFields {
			value := matchingValue(field, node.Properties[field])
			index.Items[i].Values[k] = value
			if value != "" {
				key := identityKey{field, value}
				index.ByKey[key] = append(index.ByKey[key], i)
			}
		}
	}
	return index
}

// Normalize each identifier once and inspect only matching candidates. Original
// entity order is retained, including when callers request a bounded sample.
func (base *identityIndex) matches(peer *identityIndex, limit int) []identityMatch {
	if limit <= 0 {
		return []identityMatch{}
	}
	out := make([]identityMatch, 0, min(limit, len(base.Items)))
	for _, from := range base.Items {
		candidates := map[int]bool{}
		for _, i := range peer.ByKey[identityKey{"entity_id", from.Node.ID}] {
			candidates[i] = true
		}
		for k, field := range identityFields {
			if from.Values[k] != "" {
				for _, i := range peer.ByKey[identityKey{field, from.Values[k]}] {
					candidates[i] = true
				}
			}
		}
		positions := make([]int, 0, len(candidates))
		for i := range candidates {
			positions = append(positions, i)
		}
		sort.Ints(positions)
		for _, i := range positions {
			to := peer.Items[i]
			reasons := make([]LinkReason, 0, 3)
			if from.Node.ID == to.Node.ID {
				reasons = append(reasons, LinkReason{Field: "entity_id", Value: from.Node.ID})
			} else {
				for k, field := range identityFields {
					if from.Values[k] != "" && from.Values[k] == to.Values[k] {
						reasons = append(reasons, LinkReason{Field: field, Value: from.Values[k]})
					}
				}
			}
			out = append(out, identityMatch{from.Node, to.Node, reasons})
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}
