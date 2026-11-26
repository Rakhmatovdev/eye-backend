package workspace

import (
	"context"
	"fmt"
	"math"
	"sort"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
	"intelligence-platform/internal/classification"
	"intelligence-platform/internal/entities"
)

type Sighting struct {
	ID        string    `json:"id"`
	EntityID  string    `json:"entity_id"`
	Latitude  float64   `json:"latitude"`
	Longitude float64   `json:"longitude"`
	Timestamp time.Time `json:"timestamp"`
	Location  string    `json:"location,omitempty"`
	Source    string    `json:"source"` // "sensor_detection" or "timeline_event"
}

type CoLocationEncounter struct {
	Timestamp1      time.Time `json:"timestamp_1"`
	Timestamp2      time.Time `json:"timestamp_2"`
	TimeDiffSeconds float64   `json:"time_diff_seconds"`
	DistanceMeters  float64   `json:"distance_meters"`
	Latitude        float64   `json:"latitude"`
	Longitude       float64   `json:"longitude"`
	LocationName    string    `json:"location_name,omitempty"`
}

type CoTravelPair struct {
	Entity1ID            string                `json:"entity1_id"`
	Entity1Label         string                `json:"entity1_label"`
	Entity1Type          string                `json:"entity1_type"`
	Entity2ID            string                `json:"entity2_id"`
	Entity2Label         string                `json:"entity2_label"`
	Entity2Type          string                `json:"entity2_type"`
	EncounterCount       int                   `json:"encounter_count"`
	EarliestEncounter    time.Time             `json:"earliest_encounter"`
	LatestEncounter      time.Time             `json:"latest_encounter"`
	AverageDistanceMeters float64              `json:"average_distance_meters"`
	Encounters           []CoLocationEncounter `json:"encounters"`
}

type CoTravelResult struct {
	CaseID               string         `json:"case_id"`
	MaxDistanceMeters    float64        `json:"max_distance_meters"`
	MaxTimeWindowMinutes float64        `json:"max_time_window_minutes"`
	TotalPairs           int            `json:"total_pairs"`
	Pairs                []CoTravelPair `json:"pairs"`
	AnalyzedAt           time.Time      `json:"analyzed_at"`
}

// HaversineDistance calculates great-circle distance between two GPS coordinates in meters.
func HaversineDistance(lat1, lon1, lat2, lon2 float64) float64 {
	const earthRadius = 6371000 // Earth radius in meters

	rad := math.Pi / 180.0
	dLat := (lat2 - lat1) * rad
	dLon := (lon2 - lon1) * rad

	rLat1 := lat1 * rad
	rLat2 := lat2 * rad

	a := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Cos(rLat1)*math.Cos(rLat2)*math.Sin(dLon/2)*math.Sin(dLon/2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))

	return math.Round(earthRadius*c*10) / 10
}

// AnalyzeCoTravel finds spatio-temporal co-occurrences between entity sightings.
func AnalyzeCoTravel(sightings []Sighting, entityLabels map[string]*entities.Entity, maxDistMeters, maxTimeMinutes float64) []CoTravelPair {
	if len(sightings) < 2 {
		return []CoTravelPair{}
	}

	maxTimeSec := maxTimeMinutes * 60.0
	// Group sightings by entity
	byEntity := make(map[string][]Sighting)
	for _, s := range sightings {
		if s.EntityID != "" && s.Latitude != 0 && s.Longitude != 0 {
			byEntity[s.EntityID] = append(byEntity[s.EntityID], s)
		}
	}

	entityIDs := make([]string, 0, len(byEntity))
	for id := range byEntity {
		entityIDs = append(entityIDs, id)
	}
	sort.Strings(entityIDs)

	pairEncounters := make(map[string][]CoLocationEncounter)

	for i := 0; i < len(entityIDs); i++ {
		e1 := entityIDs[i]
		sightings1 := byEntity[e1]

		for j := i + 1; j < len(entityIDs); j++ {
			e2 := entityIDs[j]
			sightings2 := byEntity[e2]

			pairKey := fmt.Sprintf("%s:%s", e1, e2)

			for _, s1 := range sightings1 {
				for _, s2 := range sightings2 {
					timeDiff := math.Abs(s1.Timestamp.Sub(s2.Timestamp).Seconds())
					if timeDiff > maxTimeSec {
						continue
					}

					dist := HaversineDistance(s1.Latitude, s1.Longitude, s2.Latitude, s2.Longitude)
					if dist <= maxDistMeters {
						loc := s1.Location
						if loc == "" {
							loc = s2.Location
						}
						pairEncounters[pairKey] = append(pairEncounters[pairKey], CoLocationEncounter{
							Timestamp1:      s1.Timestamp,
							Timestamp2:      s2.Timestamp,
							TimeDiffSeconds: math.Round(timeDiff),
							DistanceMeters:  dist,
							Latitude:        math.Round(((s1.Latitude+s2.Latitude)/2)*100000) / 100000,
							Longitude:       math.Round(((s1.Longitude+s2.Longitude)/2)*100000) / 100000,
							LocationName:    loc,
						})
					}
				}
			}
		}
	}

	pairs := make([]CoTravelPair, 0, len(pairEncounters))
	for pairKey, encounters := range pairEncounters {
		if len(encounters) == 0 {
			continue
		}
		var e1, e2 string
		_, _ = fmt.Sscanf(pairKey, "%s", &e1)
		parts := splitPairKey(pairKey)
		if len(parts) == 2 {
			e1 = parts[0]
			e2 = parts[1]
		}

		ent1 := entityLabels[e1]
		ent2 := entityLabels[e2]

		var totDist float64
		earliest := encounters[0].Timestamp1
		latest := encounters[0].Timestamp1

		for _, enc := range encounters {
			totDist += enc.DistanceMeters
			if enc.Timestamp1.Before(earliest) {
				earliest = enc.Timestamp1
			}
			if enc.Timestamp1.After(latest) {
				latest = enc.Timestamp1
			}
		}

		avgDist := math.Round((totDist/float64(len(encounters)))*10) / 10

		pairs = append(pairs, CoTravelPair{
			Entity1ID:             e1,
			Entity1Label:          getNodeLabel(ent1),
			Entity1Type:           getEntityType(ent1),
			Entity2ID:             e2,
			Entity2Label:          getNodeLabel(ent2),
			Entity2Type:           getEntityType(ent2),
			EncounterCount:        len(encounters),
			EarliestEncounter:     earliest,
			LatestEncounter:       latest,
			AverageDistanceMeters: avgDist,
			Encounters:            encounters,
		})
	}

	sort.Slice(pairs, func(i, j int) bool {
		return pairs[i].EncounterCount > pairs[j].EncounterCount
	})

	return pairs
}

func splitPairKey(key string) []string {
	for i := 0; i < len(key); i++ {
		if key[i] == ':' {
			return []string{key[:i], key[i+1:]}
		}
	}
	return []string{key}
}

func getEntityType(e *entities.Entity) string {
	if e == nil {
		return ""
	}
	return e.Type
}

// CaseCoTravel queries sightings across detections and case events and identifies co-travelling entities.
func (s *Service) CaseCoTravel(ctx context.Context, caseID string, maxDistMeters, maxTimeMinutes float64, actor Actor) (*CoTravelResult, error) {
	if _, err := s.access(ctx, caseID, actor, false); err != nil {
		return nil, err
	}

	if maxDistMeters <= 0 {
		maxDistMeters = 100.0 // 100 meters default
	}
	if maxTimeMinutes <= 0 {
		maxTimeMinutes = 15.0 // 15 minutes default
	}

	// 1. Fetch case entities
	cg, err := s.CaseGraph(ctx, caseID, actor)
	if err != nil {
		return nil, err
	}
	if len(cg.Nodes) == 0 {
		return &CoTravelResult{
			CaseID:               caseID,
			MaxDistanceMeters:    maxDistMeters,
			MaxTimeWindowMinutes: maxTimeMinutes,
			TotalPairs:           0,
			Pairs:                []CoTravelPair{},
			AnalyzedAt:           time.Now().UTC(),
		}, nil
	}

	entityMap := make(map[string]*entities.Entity, len(cg.Nodes))
	entityIDs := make([]string, 0, len(cg.Nodes))
	for _, n := range cg.Nodes {
		entityMap[n.ID] = n
		entityIDs = append(entityIDs, n.ID)
	}

	// 2. Fetch sensor detections for these entities
	var sightings []Sighting

	detCur, err := s.db.Collection("detections").Find(ctx, bson.M{
		"entity_id": bson.M{"$in": entityIDs},
	}, options.Find().SetLimit(5000).SetSort(bson.D{{Key: "timestamp", Value: 1}}))
	if err == nil {
		defer detCur.Close(ctx)
		for detCur.Next(ctx) {
			var d struct {
				ID        string    `bson:"_id"`
				EntityID  string    `bson:"entity_id"`
				Location  string    `bson:"location"`
				Latitude  float64   `bson:"latitude"`
				Longitude float64   `bson:"longitude"`
				Timestamp time.Time `bson:"timestamp"`
			}
			if err := detCur.Decode(&d); err == nil && d.Latitude != 0 && d.Longitude != 0 {
				sightings = append(sightings, Sighting{
					ID:        d.ID,
					EntityID:  d.EntityID,
					Latitude:  d.Latitude,
					Longitude: d.Longitude,
					Timestamp: d.Timestamp,
					Location:  d.Location,
					Source:    "sensor_detection",
				})
			}
		}
	}

	// 3. Fetch events that reference case entities and have coordinates
	matchEvent := bson.M{
		"entity_ids": bson.M{"$in": entityIDs},
		"latitude":   bson.M{"$ne": 0},
		"longitude":  bson.M{"$ne": 0},
	}
	if !actor.Admin {
		matchEvent["classification"] = bson.M{"$in": classification.AllowedLabels(actor.Clearance)}
	}

	eventCur, err := s.db.Collection("events").Find(ctx, matchEvent, options.Find().SetLimit(2000))
	if err == nil {
		defer eventCur.Close(ctx)
		for eventCur.Next(ctx) {
			var ev struct {
				ID        string    `bson:"_id"`
				EntityIDs []string  `bson:"entity_ids"`
				Location  string    `bson:"location"`
				Latitude  float64   `bson:"latitude"`
				Longitude float64   `bson:"longitude"`
				Timestamp time.Time `bson:"timestamp"`
			}
			if err := eventCur.Decode(&ev); err == nil {
				for _, eID := range ev.EntityIDs {
					if entityMap[eID] != nil {
						sightings = append(sightings, Sighting{
							ID:        ev.ID,
							EntityID:  eID,
							Latitude:  ev.Latitude,
							Longitude: ev.Longitude,
							Timestamp: ev.Timestamp,
							Location:  ev.Location,
							Source:    "timeline_event",
						})
					}
				}
			}
		}
	}

	pairs := AnalyzeCoTravel(sightings, entityMap, maxDistMeters, maxTimeMinutes)

	return &CoTravelResult{
		CaseID:               caseID,
		MaxDistanceMeters:    maxDistMeters,
		MaxTimeWindowMinutes: maxTimeMinutes,
		TotalPairs:           len(pairs),
		Pairs:                pairs,
		AnalyzedAt:           time.Now().UTC(),
	}, nil
}

