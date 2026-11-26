package sensors

import "time"

// Sensor is a surveillance asset in the collection network — a fixed camera, an
// RTSP video source, a drone/UAV, a radar, a SIGINT collector, etc.
type Sensor struct {
	ID                     string    `json:"id" bson:"_id"`
	Name                   string    `json:"name" bson:"name"`
	Type                   string    `json:"type" bson:"type"`     // camera, drone, radar, sigint, thermal, motion
	Status                 string    `json:"status" bson:"status"` // online, offline, degraded
	Lat                    float64   `json:"lat" bson:"lat"`
	Lng                    float64   `json:"lng" bson:"lng"`
	Area                   string    `json:"area" bson:"area"`
	CoverageRadius         int       `json:"coverage_radius" bson:"coverage_radius"` // meters
	Resolution             string    `json:"resolution" bson:"resolution"`
	Classification         string    `json:"classification" bson:"classification"`
	FeedURL                string    `json:"feed_url" bson:"feed_url"` // stream identifier
	StreamURL              string    `json:"stream_url,omitempty" bson:"stream_url,omitempty"`
	StreamProtocol         string    `json:"stream_protocol,omitempty" bson:"stream_protocol,omitempty"` // rtsp, hls, mjpeg, webrtc, simulated
	StreamStatus           string    `json:"stream_status,omitempty" bson:"stream_status,omitempty"`     // active, idle, offline, error
	Heading                float64   `json:"heading" bson:"heading"`                                     // degrees 0..359
	FOV                    float64   `json:"fov" bson:"fov"`                                             // field of view degrees, e.g. 60, 90
	PTZEnabled             bool      `json:"ptz_enabled" bson:"ptz_enabled"`
	ANPREnabled            bool      `json:"anpr_enabled" bson:"anpr_enabled"`
	FaceRecognitionEnabled bool      `json:"face_recognition_enabled" bson:"face_recognition_enabled"`
	FPS                    int       `json:"fps,omitempty" bson:"fps,omitempty"`
	Bitrate                int       `json:"bitrate,omitempty" bson:"bitrate,omitempty"`
	Model                  string    `json:"model,omitempty" bson:"model,omitempty"`
	LastHeartbeat          time.Time `json:"last_heartbeat" bson:"last_heartbeat"`
	CreatedAt              time.Time `json:"created_at" bson:"created_at"`
}

// Detection is a "hit" produced by a sensor — the moment a sensor identifies a
// tracked entity (face match, plate match) or picks up an unattributed signal.
type Detection struct {
	ID              string       `json:"id" bson:"_id"`
	SensorID        string       `json:"sensor_id" bson:"sensor_id"`
	SensorName      string       `json:"sensor_name" bson:"sensor_name"`
	EntityID        string       `json:"entity_id" bson:"entity_id"` // "" = unidentified
	EntityName      string       `json:"entity_name" bson:"entity_name"`
	Kind            string       `json:"kind" bson:"kind"`             // face_match, plate_match, thermal, motion, signal
	Confidence      float64      `json:"confidence" bson:"confidence"` // 0..1
	Lat             float64      `json:"lat" bson:"lat"`
	Lng             float64      `json:"lng" bson:"lng"`
	Area            string       `json:"area" bson:"area"`
	Timestamp       time.Time    `json:"timestamp" bson:"timestamp"`
	PlateNumber     string       `json:"plate_number,omitempty" bson:"plate_number,omitempty"`
	PlateNormalized string       `json:"plate_normalized,omitempty" bson:"plate_normalized,omitempty"`
	VehicleColor    string       `json:"vehicle_color,omitempty" bson:"vehicle_color,omitempty"`
	VehicleMake     string       `json:"vehicle_make,omitempty" bson:"vehicle_make,omitempty"`
	FaceEmbedding   []float64    `json:"face_embedding,omitempty" bson:"face_embedding,omitempty"`
	BoundingBox     *BoundingBox `json:"bounding_box,omitempty" bson:"bounding_box,omitempty"`
	SnapshotURL     string       `json:"snapshot_url,omitempty" bson:"snapshot_url,omitempty"`
	MatchScore      float64      `json:"match_score,omitempty" bson:"match_score,omitempty"`
	MatchReason     string       `json:"match_reason,omitempty" bson:"match_reason,omitempty"`
}

// SensorInput is the create/update payload for admin management of a sensor.
type SensorInput struct {
	Name                   string  `json:"name" binding:"required"`
	Type                   string  `json:"type" binding:"required"`
	Status                 string  `json:"status"`
	Lat                    float64 `json:"lat"`
	Lng                    float64 `json:"lng"`
	Area                   string  `json:"area"`
	CoverageRadius         int     `json:"coverage_radius"`
	Resolution             string  `json:"resolution"`
	Classification         string  `json:"classification"`
	StreamURL              string  `json:"stream_url"`
	StreamProtocol         string  `json:"stream_protocol"`
	Heading                float64 `json:"heading"`
	FOV                    float64 `json:"fov"`
	PTZEnabled             bool    `json:"ptz_enabled"`
	ANPREnabled            bool    `json:"anpr_enabled"`
	FaceRecognitionEnabled bool    `json:"face_recognition_enabled"`
	FPS                    int     `json:"fps"`
	Bitrate                int     `json:"bitrate"`
	Model                  string  `json:"model"`
}

// IngestDetectionRequest is the ingestion payload submitted by edge cameras or AI pipelines.
type IngestDetectionRequest struct {
	Kind          string       `json:"kind" binding:"required"` // plate_match, face_match, motion, thermal, object
	Confidence    float64      `json:"confidence"`
	PlateNumber   string       `json:"plate_number"`
	VehicleColor  string       `json:"vehicle_color"`
	VehicleMake   string       `json:"vehicle_make"`
	FaceEmbedding []float64    `json:"face_embedding"`
	BoundingBox   *BoundingBox `json:"bounding_box"`
	SnapshotURL   string       `json:"snapshot_url"`
	Timestamp     *time.Time   `json:"timestamp"`
}

// RecognizePlateRequest is the payload for testing / parsing license plates.
type RecognizePlateRequest struct {
	Plate string `json:"plate" binding:"required"`
}

// RecognizePlateResponse returns parsed plate details and matching entity if found.
type RecognizePlateResponse struct {
	Plate      *PlateInfo `json:"plate"`
	MatchScore float64    `json:"match_score"`
	EntityID   string     `json:"entity_id,omitempty"`
	EntityName string     `json:"entity_name,omitempty"`
	Watchlist  bool       `json:"watchlist"`
}

// FaceMatchRequest is the payload for matching a 512-d face vector against database entities.
type FaceMatchRequest struct {
	Embedding []float64 `json:"embedding" binding:"required"`
	Threshold float64   `json:"threshold"`
}

// FaceMatchResponse returns the closest match found.
type FaceMatchResponse struct {
	EntityID   string  `json:"entity_id,omitempty"`
	EntityName string  `json:"entity_name,omitempty"`
	Similarity float64 `json:"similarity"`
	Matched    bool    `json:"matched"`
	Watchlist  bool    `json:"watchlist"`
}

// StreamInfo provides details about a sensor's active video or data stream.
type StreamInfo struct {
	SensorID       string        `json:"sensor_id"`
	SensorName     string        `json:"sensor_name"`
	StreamURL      string        `json:"stream_url"`
	StreamProtocol string        `json:"stream_protocol"`
	StreamStatus   string        `json:"stream_status"`
	FPS            int           `json:"fps"`
	Bitrate        int           `json:"bitrate"`
	Resolution     string        `json:"resolution"`
	Heading        float64       `json:"heading"`
	FOV            float64       `json:"fov"`
	VisionCone     [][2]float64  `json:"vision_cone"`
	SnapshotURL    string        `json:"snapshot_url"`
	LastDetection  *Detection    `json:"last_detection,omitempty"`
}

// Stats is an aggregate summary for the surveillance dashboard header.
type Stats struct {
	Total          int64 `json:"total"`
	Online         int64 `json:"online"`
	Degraded       int64 `json:"degraded"`
	Offline        int64 `json:"offline"`
	Detections24h  int64 `json:"detections_24h"`
	IdentifiedHits int64 `json:"identified_hits"`
}
