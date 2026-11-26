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

type PatternAnomaly struct {
	SightingID               string    `json:"sighting_id"`
	Timestamp                time.Time `json:"timestamp"`
	AnomalyType              string    `json:"anomaly_type"` // "off_hours_activity" | "geofence_deviation" | "high_velocity_jump"
	Severity                 string    `json:"severity"`     // "high" | "medium" | "low"
	Description              string    `json:"description"`
	DistanceFromCenterMeters float64   `json:"distance_from_center_meters"`
	Latitude                 float64   `json:"latitude"`
	Longitude                float64   `json:"longitude"`
}

type PatternOfLifeProfile struct {
	EntityID         string           `json:"entity_id"`
	EntityLabel      string           `json:"entity_label"`
	EntityType       string           `json:"entity_type"`
	TotalSightings   int              `json:"total_sightings"`
	PrimaryZone      string           `json:"primary_zone"`
	PrimaryLatitude  float64          `json:"primary_latitude"`
	PrimaryLongitude float64          `json:"primary_longitude"`
	ActiveHours      []int            `json:"active_hours"`
	RoutineScore     float64          `json:"routine_score"`
	Anomalies        []PatternAnomaly `json:"anomalies"`
}

type PatternOfLifeResult struct {
	CaseID         string                 `json:"case_id"`
	Profiles       []PatternOfLifeProfile `json:"profiles"`
	TotalAnomalies int                    `json:"total_anomalies"`
	AnalyzedAt     time.Time              `json:"analyzed_at"`
}

// AnalyzePatternOfLife builds habitual movement/activity baselines per entity
// and detects off-hours activity, geofence deviations, and impossible travel speeds.
func AnalyzePatternOfLife(sightings []Sighting, entityMap map[string]*entities.Entity) *PatternOfLifeResult {
	res := &PatternOfLifeResult{
		Profiles:   []PatternOfLifeProfile{},
		AnalyzedAt: time.Now().UTC(),
	}
	if len(sightings) == 0 {
		return res
	}

	byEntity := make(map[string][]Sighting)
	for _, s := range sightings {
		if s.EntityID != "" && (s.Latitude != 0 || s.Longitude != 0) {
			byEntity[s.EntityID] = append(byEntity[s.EntityID], s)
		}
	}

	entityIDs := make([]string, 0, len(byEntity))
	for id := range byEntity {
		entityIDs = append(entityIDs, id)
	}
	sort.Strings(entityIDs)

	for _, eID := range entityIDs {
		list := byEntity[eID]
		sort.Slice(list, func(i, j int) bool {
			return list[i].Timestamp.Before(list[j].Timestamp)
		})

		var sumLat, sumLon float64
		lats := make([]float64, 0, len(list))
		lons := make([]float64, 0, len(list))
		hourSeen := make(map[int]bool)
		locFreq := make(map[string]int)

		for _, s := range list {
			sumLat += s.Latitude
			sumLon += s.Longitude
			lats = append(lats, s.Latitude)
			lons = append(lons, s.Longitude)
			hourSeen[s.Timestamp.Hour()] = true
			if s.Location != "" {
				locFreq[s.Location]++
			}
		}

		n := float64(len(list))
		var centerLat, centerLon float64
		if len(list) >= 3 {
			sort.Float64s(lats)
			sort.Float64s(lons)
			mid := len(lats) / 2
			centerLat = math.Round(lats[mid]*100000) / 100000
			centerLon = math.Round(lons[mid]*100000) / 100000
		} else {
			centerLat = math.Round((sumLat/n)*100000) / 100000
			centerLon = math.Round((sumLon/n)*100000) / 100000
		}

		primaryZone := fmt.Sprintf("%.4f, %.4f", centerLat, centerLon)
		maxLocCount := 0
		for loc, count := range locFreq {
			if count > maxLocCount || (count == maxLocCount && loc < primaryZone) {
				maxLocCount = count
				primaryZone = loc
			}
		}

		activeHours := make([]int, 0, len(hourSeen))
		for h := range hourSeen {
			activeHours = append(activeHours, h)
		}
		sort.Ints(activeHours)

		anomalies := []PatternAnomaly{}
		var totalDistFromCenter float64

		for i, s := range list {
			distCenter := HaversineDistance(centerLat, centerLon, s.Latitude, s.Longitude)
			totalDistFromCenter += distCenter

			hr := s.Timestamp.Hour()
			if hr >= 0 && hr < 5 {
				anomalies = append(anomalies, PatternAnomaly{
					SightingID:               s.ID,
					Timestamp:                s.Timestamp,
					AnomalyType:              "off_hours_activity",
					Severity:                 "medium",
					Description:              fmt.Sprintf("Tungi faollik qayd etildi (%02d:%02d)", hr, s.Timestamp.Minute()),
					DistanceFromCenterMeters: distCenter,
					Latitude:                 s.Latitude,
					Longitude:                s.Longitude,
				})
			}

			if len(list) >= 2 && distCenter > 5000.0 {
				sev := "medium"
				if distCenter > 25000.0 {
					sev = "high"
				}
				anomalies = append(anomalies, PatternAnomaly{
					SightingID:               s.ID,
					Timestamp:                s.Timestamp,
					AnomalyType:              "geofence_deviation",
					Severity:                 sev,
					Description:              fmt.Sprintf("Odatiy hudud markazidan %.1f km chetga chiqish", distCenter/1000.0),
					DistanceFromCenterMeters: distCenter,
					Latitude:                 s.Latitude,
					Longitude:                s.Longitude,
				})
			}

			if i > 0 {
				prev := list[i-1]
				dtHours := s.Timestamp.Sub(prev.Timestamp).Hours()
				if dtHours > 0 {
					hopMeters := HaversineDistance(prev.Latitude, prev.Longitude, s.Latitude, s.Longitude)
					hopKm := hopMeters / 1000.0
					speedKmh := hopKm / dtHours
					if hopKm >= 1.0 && speedKmh > 140.0 {
						anomalies = append(anomalies, PatternAnomaly{
							SightingID:               s.ID,
							Timestamp:                s.Timestamp,
							AnomalyType:              "high_velocity_jump",
							Severity:                 "high",
							Description:              fmt.Sprintf("G'ayritabiiy tezlikda ko'chish: %.0f km/h (%.1f km)", speedKmh, hopKm),
							DistanceFromCenterMeters: distCenter,
							Latitude:                 s.Latitude,
							Longitude:                s.Longitude,
						})
					}
				}
			}
		}

		avgSpreadKm := (totalDistFromCenter / n) / 1000.0
		anomalyRatio := float64(len(anomalies)) / n
		routineScore := 1.0 - math.Min(0.65, anomalyRatio*0.40) - math.Min(0.30, avgSpreadKm*0.01)
		if routineScore < 0.05 {
			routineScore = 0.05
		}
		if routineScore > 1.0 {
			routineScore = 1.0
		}
		routineScore = math.Round(routineScore*100) / 100

		ent := entityMap[eID]
		lbl := getNodeLabel(ent)
		if lbl == "" {
			lbl = eID
		}

		res.TotalAnomalies += len(anomalies)
		res.Profiles = append(res.Profiles, PatternOfLifeProfile{
			EntityID:         eID,
			EntityLabel:      lbl,
			EntityType:       getEntityType(ent),
			TotalSightings:   len(list),
			PrimaryZone:      primaryZone,
			PrimaryLatitude:  centerLat,
			PrimaryLongitude: centerLon,
			ActiveHours:      activeHours,
			RoutineScore:     routineScore,
			Anomalies:        anomalies,
		})
	}

	sort.Slice(res.Profiles, func(i, j int) bool {
		if len(res.Profiles[i].Anomalies) != len(res.Profiles[j].Anomalies) {
			return len(res.Profiles[i].Anomalies) > len(res.Profiles[j].Anomalies)
		}
		return res.Profiles[i].TotalSightings > res.Profiles[j].TotalSightings
	})

	return res
}

func extractFloatProp(props map[string]interface{}, keys ...string) (float64, bool) {
	if props == nil {
		return 0, false
	}
	for _, k := range keys {
		raw, ok := props[k]
		if !ok {
			continue
		}
		switch v := raw.(type) {
		case float64:
			if v != 0 {
				return v, true
			}
		case float32:
			if v != 0 {
				return float64(v), true
			}
		case int:
			if v != 0 {
				return float64(v), true
			}
		case int64:
			if v != 0 {
				return float64(v), true
			}
		}
	}
	return 0, false
}

// CasePatternOfLife collects detections, timeline events, and entity geolocation baselines
// to build behavioral Pattern of Life profiles and anomaly reports for a case.
func (s *Service) CasePatternOfLife(ctx context.Context, caseID string, actor Actor) (*PatternOfLifeResult, error) {
	if _, err := s.access(ctx, caseID, actor, false); err != nil {
		return nil, err
	}

	cg, err := s.CaseGraph(ctx, caseID, actor)
	if err != nil {
		return nil, err
	}
	if len(cg.Nodes) == 0 {
		return &PatternOfLifeResult{
			CaseID:     caseID,
			Profiles:   []PatternOfLifeProfile{},
			AnalyzedAt: time.Now().UTC(),
		}, nil
	}

	entityMap := make(map[string]*entities.Entity, len(cg.Nodes))
	entityIDs := make([]string, 0, len(cg.Nodes))
	for _, n := range cg.Nodes {
		entityMap[n.ID] = n
		entityIDs = append(entityIDs, n.ID)
	}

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
			if err := detCur.Decode(&d); err == nil && (d.Latitude != 0 || d.Longitude != 0) {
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

	// Fallback: derive baseline location sightings from entity properties if no sensor/event sightings exist.
	if len(sightings) == 0 {
		for _, n := range cg.Nodes {
			lat, okLat := extractFloatProp(n.Properties, "latitude", "lat")
			lon, okLon := extractFloatProp(n.Properties, "longitude", "lon", "lng")
			if okLat && okLon {
				loc, _ := n.Properties["location"].(string)
				if loc == "" {
					loc, _ = n.Properties["address"].(string)
				}
				ts := n.UpdatedAt
				if ts.IsZero() {
					ts = n.CreatedAt
				}
				if ts.IsZero() {
					ts = time.Now().UTC()
				}
				sightings = append(sightings, Sighting{
					ID:        "entity-base-" + n.ID,
					EntityID:  n.ID,
					Latitude:  lat,
					Longitude: lon,
					Timestamp: ts,
					Location:  loc,
					Source:    "entity_property",
				})
			}
		}
	}

	out := AnalyzePatternOfLife(sightings, entityMap)
	out.CaseID = caseID
	return out, nil
}
