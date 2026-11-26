package flightdrone

import (
	"context"
	"errors"
	"math"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.uber.org/zap"
)

// FlightTelemetry represents an ADS-B transponder broadcast from a commercial, private, or military aircraft.
type FlightTelemetry struct {
	ICAO24        string    `json:"icao24" bson:"icao24"` // Hex transponder address
	Callsign      string    `json:"callsign" bson:"callsign"`
	OriginCountry string    `json:"origin_country" bson:"origin_country"`
	Latitude      float64   `json:"latitude" bson:"latitude"`
	Longitude     float64   `json:"longitude" bson:"longitude"`
	AltitudeBaro  float64   `json:"altitude_baro" bson:"altitude_baro"` // Altitude in meters
	Velocity      float64   `json:"velocity_mps" bson:"velocity_mps"`   // Speed in m/s
	Heading       float64   `json:"heading" bson:"heading"`             // 0-359 deg
	Squawk        string    `json:"squawk,omitempty" bson:"squawk,omitempty"` // 7500 (Hijack), 7600 (Radio Fail), 7700 (Emergency)
	OnGround      bool      `json:"on_ground" bson:"on_ground"`
	Timestamp     time.Time `json:"timestamp" bson:"timestamp"`
}

// DroneLogPoint represents a GPS waypoint recorded during a drone flight.
type DroneLogPoint struct {
	WaypointIndex int       `json:"index"`
	Latitude      float64   `json:"latitude"`
	Longitude     float64   `json:"longitude"`
	AltitudeRel   float64   `json:"altitude_rel"` // Relative height above takeoff point
	SpeedMps      float64   `json:"speed_mps"`
	Timestamp     time.Time `json:"timestamp"`
	HasMediaEvent bool      `json:"has_media"` // Photo or video captured at this location
}

// DroneMission represents a full drone forensic flight log.
type DroneMission struct {
	MissionID   string          `json:"mission_id" bson:"mission_id"`
	DroneSerial string          `json:"drone_serial" bson:"drone_serial"`
	Model       string          `json:"model" bson:"model"` // DJI Mavic 3, Matrice 300, Autel Evo, etc.
	PilotMSISDN string          `json:"pilot_msisdn,omitempty" bson:"pilot_msisdn,omitempty"`
	StartTime   time.Time       `json:"start_time" bson:"start_time"`
	EndTime     time.Time       `json:"end_time" bson:"end_time"`
	MaxAltitude float64         `json:"max_altitude" bson:"max_altitude"`
	TotalDistM  float64         `json:"total_distance_m" bson:"total_distance_m"`
	Waypoints   []DroneLogPoint `json:"waypoints" bson:"waypoints"`
	AssociatedCase string       `json:"associated_case,omitempty" bson:"associated_case,omitempty"`
}

// RestrictedAirspace defines a no-fly zone (airport, government facility, prison).
type RestrictedAirspace struct {
	Name        string    `json:"name"`
	CenterLat   float64   `json:"center_lat"`
	CenterLon   float64   `json:"center_lon"`
	RadiusM     float64   `json:"radius_m"`
	CeilingM    float64   `json:"ceiling_m"`
}

var (
	ErrEmptyTelemetry = errors.New("telemetry packet cannot be empty")
)

// FlightDroneService handles ADS-B aircraft monitoring and drone flight reconstruction.
type FlightDroneService struct {
	db  *mongo.Database
	log *zap.Logger
}

func NewFlightDroneService(db *mongo.Database, log *zap.Logger) *FlightDroneService {
	return &FlightDroneService{db: db, log: log}
}

// EnsureIndexes creates geospatial and time indexes.
func (s *FlightDroneService) EnsureIndexes(ctx context.Context) error {
	flights := s.db.Collection("telemetry_flights")
	_, err := flights.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{
			Keys: bson.D{{Key: "icao24", Value: 1}, {Key: "timestamp", Value: -1}},
		},
		{
			Keys: bson.D{{Key: "callsign", Value: 1}},
		},
	})
	if err != nil {
		return err
	}

	drones := s.db.Collection("telemetry_drones")
	_, err = drones.Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "mission_id", Value: 1}},
		Options: options.Index().SetUnique(true),
	})
	return err
}

// IngestADSB stores live transponder sightings.
func (s *FlightDroneService) IngestADSB(ctx context.Context, tracks []FlightTelemetry) (int, error) {
	if len(tracks) == 0 {
		return 0, ErrEmptyTelemetry
	}
	coll := s.db.Collection("telemetry_flights")
	docs := make([]interface{}, len(tracks))
	for i, t := range tracks {
		docs[i] = t
	}
	res, err := coll.InsertMany(ctx, docs)
	if err != nil {
		return 0, err
	}
	return len(res.InsertedIDs), nil
}

// GetLiveFlights returns the latest active positions of aircraft in a geographic bounding box.
func (s *FlightDroneService) GetLiveFlights(ctx context.Context, minLat, minLon, maxLat, maxLon float64) ([]FlightTelemetry, error) {
	coll := s.db.Collection("telemetry_flights")
	since := time.Now().Add(-15 * time.Minute)

	filter := bson.M{
		"timestamp": bson.M{"$gte": since},
		"latitude":  bson.M{"$gte": minLat, "$lte": maxLat},
		"longitude": bson.M{"$gte": minLon, "$lte": maxLon},
	}

	cursor, err := coll.Find(ctx, filter, options.Find().SetSort(bson.D{{Key: "timestamp", Value: -1}}).SetLimit(500))
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	results := make([]FlightTelemetry, 0)
	for cursor.Next(ctx) {
		var f FlightTelemetry
		if err := cursor.Decode(&f); err == nil {
			results = append(results, f)
		}
	}
	return results, nil
}

// CheckAirspaceViolations verifies whether a drone path breached prohibited airspaces.
func (s *FlightDroneService) CheckAirspaceViolations(m DroneMission, zones []RestrictedAirspace) []string {
	violations := make([]string, 0)
	for _, wp := range m.Waypoints {
		for _, zone := range zones {
			dist := haversineM(wp.Latitude, wp.Longitude, zone.CenterLat, zone.CenterLon)
			if dist <= zone.RadiusM && wp.AltitudeRel <= zone.CeilingM {
				violations = append(violations, "Airspace Breach: "+zone.Name+" at waypoint #"+string(rune('0'+wp.WaypointIndex)))
			}
		}
	}
	return violations
}

func haversineM(lat1, lon1, lat2, lon2 float64) float64 {
	const R = 6371000.0
	dLat := (lat2 - lat1) * math.Pi / 180.0
	dLon := (lon2 - lon1) * math.Pi / 180.0
	a := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Sin(dLon/2)*math.Sin(dLon/2)*math.Cos(lat1*math.Pi/180.0)*math.Cos(lat2*math.Pi/180.0)
	return R * 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
}

// SeedDemoFlights populates active commercial and drone flights over Uzbekistan.
func (s *FlightDroneService) SeedDemoFlights(ctx context.Context) error {
	now := time.Now()
	tracks := []FlightTelemetry{
		{
			ICAO24:        "1540a2",
			Callsign:      "UZB271",
			OriginCountry: "Uzbekistan",
			Latitude:      41.257,
			Longitude:     69.281,
			AltitudeBaro:  9450.0,
			Velocity:      230.5,
			Heading:       115.0,
			Squawk:        "2104",
			OnGround:      false,
			Timestamp:     now,
		},
		{
			ICAO24:        "4b18c0",
			Callsign:      "THY368",
			OriginCountry: "Turkey",
			Latitude:      41.420,
			Longitude:     69.110,
			AltitudeBaro:  10600.0,
			Velocity:      245.0,
			Heading:       85.0,
			Squawk:        "1420",
			OnGround:      false,
			Timestamp:     now,
		},
		{
			ICAO24:        "drone-m300",
			Callsign:      "UAV-SURV-09",
			OriginCountry: "Uzbekistan",
			Latitude:      41.315,
			Longitude:     69.290,
			AltitudeBaro:  150.0,
			Velocity:      12.0,
			Heading:       240.0,
			Squawk:        "0000",
			OnGround:      false,
			Timestamp:     now,
		},
	}
	_, err := s.IngestADSB(ctx, tracks)
	return err
}
