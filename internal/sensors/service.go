package sensors

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"intelligence-platform/pkg/pagination"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
)

type Service struct {
	db  *mongo.Database
	log *zap.Logger
}

var ErrInvalidSensor = errors.New("invalid sensor: check name, type, status, coordinates, coverage and classification")

func normalizeSensor(in SensorInput) (SensorInput, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Area = strings.TrimSpace(in.Area)
	in.Resolution = strings.TrimSpace(in.Resolution)
	in.StreamURL = strings.TrimSpace(in.StreamURL)
	in.Model = strings.TrimSpace(in.Model)
	in.Status = orDefault(in.Status, "online")
	in.Classification = orDefault(in.Classification, "internal")

	// Set protocol based on URL if not explicitly supplied
	if in.StreamProtocol == "" {
		if strings.HasPrefix(in.StreamURL, "rtsp://") {
			in.StreamProtocol = "rtsp"
		} else if strings.HasSuffix(in.StreamURL, ".m3u8") {
			in.StreamProtocol = "hls"
		} else if strings.Contains(in.StreamURL, "mjpeg") {
			in.StreamProtocol = "mjpeg"
		} else {
			in.StreamProtocol = "simulated"
		}
	}

	// Normalize heading (0..359)
	for in.Heading < 0 {
		in.Heading += 360
	}
	for in.Heading >= 360 {
		in.Heading -= 360
	}

	// Default FOV (Field of view)
	if in.FOV <= 0 || in.FOV > 360 {
		in.FOV = 60
	}

	types := map[string]bool{"camera": true, "drone": true, "radar": true, "sigint": true, "thermal": true, "motion": true}
	statuses := map[string]bool{"online": true, "degraded": true, "offline": true}
	classes := map[string]bool{"public": true, "internal": true, "confidential": true, "secret": true}
	if len([]rune(in.Name)) < 1 || len([]rune(in.Name)) > 120 || len([]rune(in.Area)) > 200 || len([]rune(in.Resolution)) > 100 || !types[in.Type] || !statuses[in.Status] || !classes[in.Classification] || math.IsNaN(in.Lat) || math.IsInf(in.Lat, 0) || in.Lat < -90 || in.Lat > 90 || math.IsNaN(in.Lng) || math.IsInf(in.Lng, 0) || in.Lng < -180 || in.Lng > 180 || in.CoverageRadius < 0 || in.CoverageRadius > 1000000 {
		return in, ErrInvalidSensor
	}
	return in, nil
}

func NewService(db *mongo.Database, log *zap.Logger) *Service {
	return &Service{db: db, log: log}
}

func (s *Service) sensors() *mongo.Collection    { return s.db.Collection("sensors") }
func (s *Service) detections() *mongo.Collection { return s.db.Collection("detections") }
func (s *Service) entities() *mongo.Collection   { return s.db.Collection("entities") }
func (s *Service) watchlist() *mongo.Collection  { return s.db.Collection("watchlist") }

// List returns sensors, optionally filtered by type and/or status.
func (s *Service) List(ctx context.Context, sensorType, status string) ([]*Sensor, error) {
	filter := bson.M{}
	if sensorType != "" && sensorType != "all" {
		filter["type"] = sensorType
	}
	if status != "" && status != "all" {
		filter["status"] = status
	}
	cur, err := s.sensors().Find(ctx, filter, options.Find().SetSort(bson.D{{Key: "name", Value: 1}}))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	list := []*Sensor{}
	if err := cur.All(ctx, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (s *Service) Get(ctx context.Context, id string) (*Sensor, error) {
	out := &Sensor{}
	if err := s.sensors().FindOne(ctx, bson.M{"_id": id}).Decode(out); err != nil {
		return nil, err
	}
	return out, nil
}

// Detections returns recent detections (newest first), optionally scoped to a
// single sensor or a single entity.
func (s *Service) Detections(ctx context.Context, sensorID, entityID string, limit int64) ([]*Detection, error) {
	filter := bson.M{}
	if sensorID != "" {
		filter["sensor_id"] = sensorID
	}
	if entityID != "" {
		filter["entity_id"] = entityID
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	cur, err := s.detections().Find(ctx, filter,
		options.Find().SetSort(bson.D{{Key: "timestamp", Value: -1}}).SetLimit(limit))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	list := []*Detection{}
	if err := cur.All(ctx, &list); err != nil {
		return nil, err
	}
	return list, nil
}

// DetectionsPaginated returns a single page of detections plus total match count.
func (s *Service) DetectionsPaginated(ctx context.Context, sensorID, entityID string, pg pagination.Params) ([]*Detection, int64, error) {
	filter := bson.M{}
	if sensorID != "" {
		filter["sensor_id"] = sensorID
	}
	if entityID != "" {
		filter["entity_id"] = entityID
	}

	total, err := s.detections().CountDocuments(ctx, filter)
	if err != nil {
		return nil, 0, err
	}

	opts := options.Find().SetSort(bson.D{{Key: "timestamp", Value: -1}}).SetSkip(pg.Skip()).SetLimit(pg.Take())
	cur, err := s.detections().Find(ctx, filter, opts)
	if err != nil {
		return nil, 0, err
	}
	defer cur.Close(ctx)

	list := []*Detection{}
	if err := cur.All(ctx, &list); err != nil {
		return nil, 0, err
	}
	return list, total, nil
}

func (s *Service) Create(ctx context.Context, in SensorInput) (*Sensor, error) {
	var err error
	in, err = normalizeSensor(in)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	sen := &Sensor{
		ID:                     "sen-" + uuid.New().String()[:8],
		Name:                   in.Name,
		Type:                   in.Type,
		Status:                 orDefault(in.Status, "online"),
		Lat:                    in.Lat,
		Lng:                    in.Lng,
		Area:                   in.Area,
		CoverageRadius:         in.CoverageRadius,
		Resolution:             in.Resolution,
		Classification:         orDefault(in.Classification, "internal"),
		StreamURL:              in.StreamURL,
		StreamProtocol:         in.StreamProtocol,
		StreamStatus:           "active",
		Heading:                in.Heading,
		FOV:                    in.FOV,
		PTZEnabled:             in.PTZEnabled,
		ANPREnabled:            in.ANPREnabled,
		FaceRecognitionEnabled: in.FaceRecognitionEnabled,
		FPS:                    in.FPS,
		Bitrate:                in.Bitrate,
		Model:                  in.Model,
		LastHeartbeat:          now,
		CreatedAt:              now,
	}
	if in.StreamURL != "" {
		sen.FeedURL = in.StreamURL
	} else {
		sen.FeedURL = "sim://" + sen.ID
	}
	if _, err := s.sensors().InsertOne(ctx, sen); err != nil {
		return nil, err
	}
	return sen, nil
}

func (s *Service) Update(ctx context.Context, id string, in SensorInput) (*Sensor, error) {
	var err error
	in, err = normalizeSensor(in)
	if err != nil {
		return nil, err
	}
	feedURL := in.StreamURL
	if feedURL == "" {
		feedURL = "sim://" + id
	}
	set := bson.M{
		"name": in.Name, "type": in.Type, "status": orDefault(in.Status, "online"),
		"lat": in.Lat, "lng": in.Lng, "area": in.Area, "coverage_radius": in.CoverageRadius,
		"resolution": in.Resolution, "classification": orDefault(in.Classification, "internal"),
		"stream_url": in.StreamURL, "stream_protocol": in.StreamProtocol,
		"heading": in.Heading, "fov": in.FOV, "ptz_enabled": in.PTZEnabled,
		"anpr_enabled": in.ANPREnabled, "face_recognition_enabled": in.FaceRecognitionEnabled,
		"fps": in.FPS, "bitrate": in.Bitrate, "model": in.Model, "feed_url": feedURL,
	}
	if _, err := s.sensors().UpdateOne(ctx, bson.M{"_id": id}, bson.M{"$set": set}); err != nil {
		return nil, err
	}
	return s.Get(ctx, id)
}

func (s *Service) Delete(ctx context.Context, id string) error {
	deleted, err := s.sensors().DeleteOne(ctx, bson.M{"_id": id})
	if err != nil {
		return err
	}
	if deleted.DeletedCount == 0 {
		return mongo.ErrNoDocuments
	}
	return nil
}

/* ------------------- Real-time CV & Stream Ingestion ------------------- */

// IngestDetection handles an incoming CV detection event from a camera or edge AI model.
// It parses license plates, checks watchlists, performs face recognition, and stores the hit.
func (s *Service) IngestDetection(ctx context.Context, sensorID string, req IngestDetectionRequest) (*Detection, error) {
	sen, err := s.Get(ctx, sensorID)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	ts := now
	if req.Timestamp != nil && !req.Timestamp.IsZero() {
		ts = *req.Timestamp
	}

	det := &Detection{
		ID:            "det-" + uuid.New().String()[:8],
		SensorID:      sen.ID,
		SensorName:    sen.Name,
		Kind:          req.Kind,
		Confidence:    req.Confidence,
		Lat:           sen.Lat,
		Lng:           sen.Lng,
		Area:          sen.Area,
		Timestamp:     ts,
		BoundingBox:   req.BoundingBox,
		SnapshotURL:   req.SnapshotURL,
		VehicleColor:  req.VehicleColor,
		VehicleMake:   req.VehicleMake,
		FaceEmbedding: req.FaceEmbedding,
	}

	if det.Confidence <= 0 {
		det.Confidence = 0.90
	}

	// 1. Process License Plate if provided or kind is plate_match
	if req.PlateNumber != "" || req.Kind == "plate_match" {
		plateInfo, err := ParseUzbekPlate(req.PlateNumber)
		if err == nil {
			det.PlateNumber = plateInfo.Formatted
			det.PlateNormalized = plateInfo.Normalized
			det.Kind = "plate_match"

			// Search for vehicle entities with this plate
			matchResp, err := s.RecognizePlate(ctx, plateInfo.Normalized)
			if err == nil && matchResp.EntityID != "" {
				det.EntityID = matchResp.EntityID
				det.EntityName = matchResp.EntityName
				det.MatchScore = matchResp.MatchScore
				if matchResp.Watchlist {
					det.MatchReason = "Watchlisted vehicle detected"
				} else {
					det.MatchReason = "Registered vehicle matched"
				}
			}
		}
	}

	// 2. Process Face Embedding if provided or kind is face_match
	if len(req.FaceEmbedding) > 0 || req.Kind == "face_match" {
		det.Kind = "face_match"
		if len(req.FaceEmbedding) > 0 {
			matchResp, err := s.MatchFace(ctx, req.FaceEmbedding, DefaultFaceMatchThreshold)
			if err == nil && matchResp.Matched && matchResp.EntityID != "" {
				det.EntityID = matchResp.EntityID
				det.EntityName = matchResp.EntityName
				det.Confidence = matchResp.Similarity
				det.MatchScore = matchResp.Similarity
				if matchResp.Watchlist {
					det.MatchReason = "Watchlisted person face recognized"
				} else {
					det.MatchReason = "Person biometric profile matched"
				}
			}
		}
	}

	// Default entity name if still unidentified
	if det.EntityID == "" {
		if det.Kind == "plate_match" && det.PlateNumber != "" {
			det.EntityName = "Avtomobil: " + det.PlateNumber
		} else if det.Kind == "face_match" {
			det.EntityName = "Noma'lum shaxs"
		} else {
			det.EntityName = "Kuzatuv signali"
		}
	}

	// Persist detection
	if _, err := s.detections().InsertOne(ctx, det); err != nil {
		return nil, err
	}

	// Update sensor heartbeat and stream status
	_, _ = s.sensors().UpdateOne(ctx, bson.M{"_id": sen.ID}, bson.M{
		"$set": bson.M{
			"last_heartbeat": now,
			"stream_status":  "active",
		},
	})

	return det, nil
}

// RecognizePlate validates an Uzbekistan plate and searches for matches in the entity database and watchlist.
func (s *Service) RecognizePlate(ctx context.Context, rawPlate string) (*RecognizePlateResponse, error) {
	plateInfo, err := ParseUzbekPlate(rawPlate)
	if err != nil {
		return nil, err
	}

	resp := &RecognizePlateResponse{
		Plate: plateInfo,
	}

	// Search vehicle entities
	filter := bson.M{
		"$or": []bson.M{
			{"type": "vehicle", "properties.plate": plateInfo.Normalized},
			{"type": "vehicle", "properties.license_plate": plateInfo.Normalized},
			{"type": "vehicle", "properties.plate_number": plateInfo.Normalized},
			{"type": "vehicle", "label": bson.M{"$regex": plateInfo.Normalized, "$options": "i"}},
			{"type": "vehicle", "name": bson.M{"$regex": plateInfo.Normalized, "$options": "i"}},
		},
	}

	var matchedEntity struct {
		ID    string `bson:"_id"`
		Name  string `bson:"name"`
		Label string `bson:"label"`
	}
	err = s.entities().FindOne(ctx, filter).Decode(&matchedEntity)
	if err == nil && matchedEntity.ID != "" {
		resp.EntityID = matchedEntity.ID
		if matchedEntity.Label != "" {
			resp.EntityName = matchedEntity.Label
		} else {
			resp.EntityName = matchedEntity.Name
		}
		resp.MatchScore = 1.0

		// Check if entity is on the Watchlist
		wlCount, _ := s.watchlist().CountDocuments(ctx, bson.M{"entity_id": matchedEntity.ID})
		if wlCount > 0 {
			resp.Watchlist = true
		}
	}

	return resp, nil
}

// MatchFace searches the entities collection for persons with stored face embeddings.
func (s *Service) MatchFace(ctx context.Context, embedding []float64, threshold float64) (*FaceMatchResponse, error) {
	if threshold <= 0 {
		threshold = DefaultFaceMatchThreshold
	}

	resp := &FaceMatchResponse{
		Matched: false,
	}

	if len(embedding) == 0 {
		return resp, errors.New("empty embedding vector")
	}

	// Scan candidate persons that have biometrics or face vectors
	cur, err := s.entities().Find(ctx, bson.M{
		"type": "person",
		"$or": []bson.M{
			{"properties.face_embedding": bson.M{"$exists": true}},
			{"properties.face_vector": bson.M{"$exists": true}},
		},
	})
	if err != nil {
		return resp, err
	}
	defer cur.Close(ctx)

	type PersonCandidate struct {
		ID         string                 `bson:"_id"`
		Name       string                 `bson:"name"`
		Label      string                 `bson:"label"`
		Properties map[string]interface{} `bson:"properties"`
	}

	var bestID, bestName string
	var bestScore float64

	for cur.Next(ctx) {
		var p PersonCandidate
		if err := cur.Decode(&p); err != nil {
			continue
		}

		var rawVec []interface{}
		if v, ok := p.Properties["face_embedding"].([]interface{}); ok {
			rawVec = v
		} else if v, ok := p.Properties["face_vector"].([]interface{}); ok {
			rawVec = v
		}

		if len(rawVec) != len(embedding) {
			continue
		}

		candidateVec := make([]float64, len(rawVec))
		for i, val := range rawVec {
			if f, ok := val.(float64); ok {
				candidateVec[i] = f
			}
		}

		sim, err := CosineSimilarity(embedding, candidateVec)
		if err == nil && sim > bestScore {
			bestScore = sim
			bestID = p.ID
			if p.Label != "" {
				bestName = p.Label
			} else {
				bestName = p.Name
			}
		}
	}

	resp.Similarity = bestScore
	if bestScore >= threshold && bestID != "" {
		resp.EntityID = bestID
		resp.EntityName = bestName
		resp.Matched = true

		// Check Watchlist status
		wlCount, _ := s.watchlist().CountDocuments(ctx, bson.M{"entity_id": bestID})
		if wlCount > 0 {
			resp.Watchlist = true
		}
	}

	return resp, nil
}

// GetStreamInfo returns detailed stream telemetry, current vision cone, and latest hit.
func (s *Service) GetStreamInfo(ctx context.Context, sensorID string) (*StreamInfo, error) {
	sen, err := s.Get(ctx, sensorID)
	if err != nil {
		return nil, err
	}

	cone := CameraVisionCone(sen.Lat, sen.Lng, sen.Heading, sen.FOV, float64(sen.CoverageRadius))

	// Get latest detection
	dets, _ := s.Detections(ctx, sensorID, "", 1)
	var latest *Detection
	if len(dets) > 0 {
		latest = dets[0]
	}

	streamURL := sen.StreamURL
	if streamURL == "" {
		streamURL = sen.FeedURL
	}

	return &StreamInfo{
		SensorID:       sen.ID,
		SensorName:     sen.Name,
		StreamURL:      streamURL,
		StreamProtocol: sen.StreamProtocol,
		StreamStatus:   sen.StreamStatus,
		FPS:            sen.FPS,
		Bitrate:        sen.Bitrate,
		Resolution:     sen.Resolution,
		Heading:        sen.Heading,
		FOV:            sen.FOV,
		VisionCone:     cone,
		SnapshotURL:    fmt.Sprintf("/api/v1/sensors/%s/snapshot", sen.ID),
		LastDetection:  latest,
	}, nil
}

// GenerateSnapshot creates an SVG HUD frame representation for the sensor.
func (s *Service) GenerateSnapshot(sen *Sensor, lastDet *Detection) []byte {
	now := time.Now().UTC().Format("2006-01-02 15:04:05 UTC")
	targetOverlay := ""
	if lastDet != nil {
		boxX := 240
		boxY := 130
		boxW := 160
		boxH := 180
		if lastDet.BoundingBox != nil {
			boxX = int(lastDet.BoundingBox.X * 640)
			boxY = int(lastDet.BoundingBox.Y * 360)
			boxW = int(lastDet.BoundingBox.Width * 640)
			boxH = int(lastDet.BoundingBox.Height * 360)
		}
		targetOverlay = fmt.Sprintf(`
		<rect x="%d" y="%d" width="%d" height="%d" fill="none" stroke="#22d3ee" stroke-width="2" stroke-dasharray="4,2"/>
		<rect x="%d" y="%d" width="160" height="20" fill="rgba(14,116,144,0.85)"/>
		<text x="%d" y="%d" font-family="monospace" font-size="11" fill="#ffffff" font-weight="bold">%s [%.0f%%]</text>`,
			boxX, boxY, boxW, boxH,
			boxX, boxY-20,
			boxX+5, boxY-6, lastDet.EntityName, lastDet.Confidence*100)
	}

	svg := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<svg width="640" height="360" viewBox="0 0 640 360" xmlns="http://www.w3.org/2000/svg">
	<rect width="640" height="360" fill="#07090F"/>
	<!-- Grid lines -->
	<defs>
		<pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse">
			<path d="M 40 0 L 0 0 0 40" fill="none" stroke="rgba(34,211,238,0.08)" stroke-width="1"/>
		</pattern>
	</defs>
	<rect width="640" height="360" fill="url(#grid)"/>

	<!-- Crosshairs -->
	<circle cx="320" cy="180" r="45" fill="none" stroke="rgba(34,211,238,0.4)" stroke-width="1.5"/>
	<circle cx="320" cy="180" r="3" fill="#22d3ee"/>
	<line x1="260" y1="180" x2="380" y2="180" stroke="rgba(34,211,238,0.3)" stroke-width="1"/>
	<line x1="320" y1="120" x2="320" y2="240" stroke="rgba(34,211,238,0.3)" stroke-width="1"/>

	<!-- Telemetry HUD -->
	<rect x="15" y="15" width="220" height="50" rx="4" fill="rgba(0,0,0,0.65)"/>
	<circle cx="28" cy="30" r="5" fill="#ef4444"/>
	<text x="40" y="34" font-family="monospace" font-size="11" fill="#ffffff" font-weight="bold">REC · %s</text>
	<text x="40" y="52" font-family="monospace" font-size="10" fill="#94a3b8">%s</text>

	<rect x="420" y="15" width="205" height="50" rx="4" fill="rgba(0,0,0,0.65)"/>
	<text x="430" y="34" font-family="monospace" font-size="11" fill="#22d3ee" font-weight="bold">CAM: %s</text>
	<text x="430" y="52" font-family="monospace" font-size="10" fill="#94a3b8">HDG: %.0f° · FOV: %.0f°</text>

	<rect x="15" y="315" width="610" height="30" rx="4" fill="rgba(0,0,0,0.65)"/>
	<text x="25" y="335" font-family="monospace" font-size="11" fill="#e2e8f0">%s · %.4f, %.4f</text>
	<text x="490" y="335" font-family="monospace" font-size="11" fill="#38bdf8">%s</text>

	%s
</svg>`,
		strings.ToUpper(sen.Type), now, sen.ID, sen.Heading, sen.FOV,
		sen.Name, sen.Lat, sen.Lng, strings.ToUpper(sen.Classification),
		targetOverlay)

	return []byte(svg)
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func (s *Service) Stats(ctx context.Context) (*Stats, error) {
	st := &Stats{}
	var err error
	if st.Total, err = s.sensors().CountDocuments(ctx, bson.M{}); err != nil {
		return nil, err
	}
	if st.Online, err = s.sensors().CountDocuments(ctx, bson.M{"status": "online"}); err != nil {
		return nil, err
	}
	if st.Degraded, err = s.sensors().CountDocuments(ctx, bson.M{"status": "degraded"}); err != nil {
		return nil, err
	}
	if st.Offline, err = s.sensors().CountDocuments(ctx, bson.M{"status": "offline"}); err != nil {
		return nil, err
	}
	now := time.Now()
	since := now.Add(-24 * time.Hour)
	if st.Detections24h, err = s.detections().CountDocuments(ctx, bson.M{"timestamp": bson.M{"$gte": since, "$lte": now}}); err != nil {
		return nil, err
	}
	if st.IdentifiedHits, err = s.detections().CountDocuments(ctx, bson.M{"entity_id": bson.M{"$type": "string", "$ne": ""}, "timestamp": bson.M{"$gte": since, "$lte": now}}); err != nil {
		return nil, err
	}
	return st, nil
}
