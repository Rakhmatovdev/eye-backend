package telecom

import (
	"context"
	"errors"
	"math"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.uber.org/zap"
)

// CallType defines the telecommunication event category.
type CallType string

const (
	CallTypeVoiceOut CallType = "VOICE_OUT"
	CallTypeVoiceIn  CallType = "VOICE_IN"
	CallTypeSMSOut   CallType = "SMS_OUT"
	CallTypeSMSIn    CallType = "SMS_IN"
	CallTypeData     CallType = "DATA_SESSION"
)

// CDRRecord represents a single Call Detail Record from telecom operators (Ucell, Beeline, Mobiuz, UzMobile, Humans).
type CDRRecord struct {
	RecordID    string    `json:"record_id" bson:"record_id"`
	CallerMSISDN string   `json:"caller_msisdn" bson:"caller_msisdn"` // +99890XXXXXXX
	CalleeMSISDN string   `json:"callee_msisdn" bson:"callee_msisdn"`
	CallType    CallType  `json:"call_type" bson:"call_type"`
	Timestamp   time.Time `json:"timestamp" bson:"timestamp"`
	DurationSec int       `json:"duration_sec" bson:"duration_sec"`
	IMEI        string    `json:"imei" bson:"imei"` // 15-digit device identifier
	IMSI        string    `json:"imsi" bson:"imsi"` // SIM card identifier
	CellID      string    `json:"cell_id" bson:"cell_id"`
	Azimuth     float64   `json:"azimuth" bson:"azimuth"` // Sector direction in degrees 0..359
	Latitude    float64   `json:"latitude" bson:"latitude"`
	Longitude   float64   `json:"longitude" bson:"longitude"`
	Operator    string    `json:"operator" bson:"operator"`
	CaseID      string    `json:"case_id,omitempty" bson:"case_id,omitempty"`
}

// BTSStation represents a Base Transceiver Station (cellular tower).
type BTSStation struct {
	CellID      string  `json:"cell_id" bson:"cell_id"`
	Operator    string  `json:"operator" bson:"operator"`
	SiteName    string  `json:"site_name" bson:"site_name"`
	Latitude    float64 `json:"latitude" bson:"latitude"`
	Longitude   float64 `json:"longitude" bson:"longitude"`
	Azimuth     float64 `json:"azimuth" bson:"azimuth"`
	BeamWidth   float64 `json:"beam_width" bson:"beam_width"`     // Sector coverage width, standard ~65 deg
	RangeMeters float64 `json:"range_meters" bson:"range_meters"` // Effective coverage radius, e.g. 1500m
}

// GeoFenceDumpQuery criteria to find all devices active within a radius during a specific crime time window.
type GeoFenceDumpQuery struct {
	Latitude  float64   `json:"latitude"`
	Longitude float64   `json:"longitude"`
	RadiusM   float64   `json:"radius_meters"`
	FromTime  time.Time `json:"from_time"`
	ToTime    time.Time `json:"to_time"`
	Operator  string    `json:"operator,omitempty"`
}

// SIMSwapAnomaly detects suspicious SIM / Device swaps.
type SIMSwapAnomaly struct {
	Identifier    string    `json:"identifier"` // Phone number or IMEI
	AnomalyType   string    `json:"anomaly_type"` // "MULTI_SIM_ONE_DEVICE" or "ONE_SIM_MULTI_DEVICE"
	AssociatedIDs []string  `json:"associated_ids"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
	Severity      string    `json:"severity"` // "CRITICAL", "HIGH", "MEDIUM"
}

// ContactAffinity represents frequent calling pairs with duration and mutual interaction.
type ContactAffinity struct {
	PartnerMSISDN string `json:"partner_msisdn"`
	CallCount     int    `json:"call_count"`
	TotalDuration int    `json:"total_duration_sec"`
	LastContact   time.Time `json:"last_contact"`
}

var (
	ErrEmptyCDRData     = errors.New("cdr batch cannot be empty")
	ErrInvalidRadius    = errors.New("radius must be positive")
	ErrInvalidTimeRange = errors.New("from_time must precede to_time")
)

// TelecomService handles telecom intelligence, CDR analysis, and cell-tower geo-fencing.
type TelecomService struct {
	db  *mongo.Database
	log *zap.Logger
}

func NewTelecomService(db *mongo.Database, log *zap.Logger) *TelecomService {
	return &TelecomService{db: db, log: log}
}

// EnsureIndexes creates high-performance indexes for spatial-temporal CDR search.
func (s *TelecomService) EnsureIndexes(ctx context.Context) error {
	cdrs := s.db.Collection("telecom_cdrs")
	_, err := cdrs.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{
			Keys: bson.D{
				{Key: "caller_msisdn", Value: 1},
				{Key: "timestamp", Value: -1},
			},
		},
		{
			Keys: bson.D{
				{Key: "callee_msisdn", Value: 1},
				{Key: "timestamp", Value: -1},
			},
		},
		{
			Keys: bson.D{
				{Key: "imei", Value: 1},
				{Key: "imsi", Value: 1},
			},
		},
		{
			Keys: bson.D{
				{Key: "latitude", Value: 1},
				{Key: "longitude", Value: 1},
				{Key: "timestamp", Value: 1},
			},
		},
	})
	return err
}

// IngestCDRBatch stores bulk CDR records into the collection.
func (s *TelecomService) IngestCDRBatch(ctx context.Context, records []CDRRecord) (int, error) {
	if len(records) == 0 {
		return 0, ErrEmptyCDRData
	}
	coll := s.db.Collection("telecom_cdrs")
	docs := make([]interface{}, len(records))
	for i, r := range records {
		r.CallerMSISDN = normalizeMSISDN(r.CallerMSISDN)
		r.CalleeMSISDN = normalizeMSISDN(r.CalleeMSISDN)
		docs[i] = r
	}
	res, err := coll.InsertMany(ctx, docs)
	if err != nil {
		return 0, err
	}
	return len(res.InsertedIDs), nil
}

// GeoFenceDump extracts all telephone numbers that pinged cell towers near a specific coordinate and time.
func (s *TelecomService) GeoFenceDump(ctx context.Context, q GeoFenceDumpQuery) ([]CDRRecord, error) {
	if q.RadiusM <= 0 {
		return nil, ErrInvalidRadius
	}
	if !q.FromTime.Before(q.ToTime) {
		return nil, ErrInvalidTimeRange
	}

	filter := bson.M{
		"timestamp": bson.M{
			"$gte": q.FromTime,
			"$lte": q.ToTime,
		},
	}
	if q.Operator != "" {
		filter["operator"] = q.Operator
	}

	cursor, err := s.db.Collection("telecom_cdrs").Find(ctx, filter)
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	results := make([]CDRRecord, 0)
	for cursor.Next(ctx) {
		var r CDRRecord
		if err := cursor.Decode(&r); err != nil {
			continue
		}
		dist := haversineDistanceMeters(q.Latitude, q.Longitude, r.Latitude, r.Longitude)
		if dist <= q.RadiusM {
			results = append(results, r)
		}
	}
	return results, nil
}

// DetectSIMSwaps identifies IMEI/SIM hopping tactics often used by organized crime groups.
func (s *TelecomService) DetectSIMSwaps(ctx context.Context, targetMSISDN string, targetIMEI string) ([]SIMSwapAnomaly, error) {
	anomalies := make([]SIMSwapAnomaly, 0)
	coll := s.db.Collection("telecom_cdrs")

	// 1. One device (IMEI) using multiple distinct SIM cards (IMSIs or Phone numbers)
	if targetIMEI != "" {
		pipe := mongo.Pipeline{
			{{Key: "$match", Value: bson.M{"imei": targetIMEI}}},
			{{Key: "$group", Value: bson.M{
				"_id": "$imei",
				"phone_numbers": bson.M{"$addToSet": "$caller_msisdn"},
				"imsis":         bson.M{"$addToSet": "$imsi"},
				"first_seen":    bson.M{"$min": "$timestamp"},
				"last_seen":     bson.M{"$max": "$timestamp"},
			}}},
		}
		cursor, err := coll.Aggregate(ctx, pipe)
		if err == nil {
			defer cursor.Close(ctx)
			for cursor.Next(ctx) {
				var res struct {
					PhoneNumbers []string  `bson:"phone_numbers"`
					IMSIs        []string  `bson:"imsis"`
					FirstSeen    time.Time `bson:"first_seen"`
					LastSeen     time.Time `bson:"last_seen"`
				}
				if err := cursor.Decode(&res); err == nil {
					if len(res.PhoneNumbers) >= 2 || len(res.IMSIs) >= 2 {
						anomalies = append(anomalies, SIMSwapAnomaly{
							Identifier:    targetIMEI,
							AnomalyType:   "MULTI_SIM_ONE_DEVICE",
							AssociatedIDs: res.PhoneNumbers,
							FirstSeen:     res.FirstSeen,
							LastSeen:      res.LastSeen,
							Severity:      "HIGH",
						})
					}
				}
			}
		}
	}

	// 2. One phone number used across multiple different phones (IMEIs)
	if targetMSISDN != "" {
		norm := normalizeMSISDN(targetMSISDN)
		pipe := mongo.Pipeline{
			{{Key: "$match", Value: bson.M{"caller_msisdn": norm}}},
			{{Key: "$group", Value: bson.M{
				"_id":        "$caller_msisdn",
				"imeis":      bson.M{"$addToSet": "$imei"},
				"first_seen": bson.M{"$min": "$timestamp"},
				"last_seen":  bson.M{"$max": "$timestamp"},
			}}},
		}
		cursor, err := coll.Aggregate(ctx, pipe)
		if err == nil {
			defer cursor.Close(ctx)
			for cursor.Next(ctx) {
				var res struct {
					IMEIs     []string  `bson:"imeis"`
					FirstSeen time.Time `bson:"first_seen"`
					LastSeen  time.Time `bson:"last_seen"`
				}
				if err := cursor.Decode(&res); err == nil {
					if len(res.IMEIs) >= 2 {
						anomalies = append(anomalies, SIMSwapAnomaly{
							Identifier:    norm,
							AnomalyType:   "ONE_SIM_MULTI_DEVICE",
							AssociatedIDs: res.IMEIs,
							FirstSeen:     res.FirstSeen,
							LastSeen:      res.LastSeen,
							Severity:      "CRITICAL",
						})
					}
				}
			}
		}
	}

	return anomalies, nil
}

// AnalyzeTopContacts generates an affinity matrix showing who a suspect speaks to most frequently.
func (s *TelecomService) AnalyzeTopContacts(ctx context.Context, targetMSISDN string, limit int) ([]ContactAffinity, error) {
	norm := normalizeMSISDN(targetMSISDN)
	coll := s.db.Collection("telecom_cdrs")

	pipe := mongo.Pipeline{
		{{Key: "$match", Value: bson.M{
			"$or": []bson.M{
				{"caller_msisdn": norm},
				{"callee_msisdn": norm},
			},
		}}},
		{{Key: "$project", Value: bson.M{
			"partner": bson.M{
				"$cond": bson.A{
					bson.M{"$eq": bson.A{"$caller_msisdn", norm}},
					"$callee_msisdn",
					"$caller_msisdn",
				},
			},
			"duration_sec": "$duration_sec",
			"timestamp":    "$timestamp",
		}}},
		{{Key: "$group", Value: bson.M{
			"_id":            "$partner",
			"call_count":     bson.M{"$sum": 1},
			"total_duration": bson.M{"$sum": "$duration_sec"},
			"last_contact":   bson.M{"$max": "$timestamp"},
		}}},
		{{Key: "$sort", Value: bson.D{{Key: "call_count", Value: -1}}}},
	}
	if limit > 0 {
		pipe = append(pipe, bson.D{{Key: "$limit", Value: limit}})
	}

	cursor, err := coll.Aggregate(ctx, pipe)
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	results := make([]ContactAffinity, 0)
	for cursor.Next(ctx) {
		var item struct {
			Partner       string    `bson:"_id"`
			CallCount     int       `bson:"call_count"`
			TotalDuration int       `bson:"total_duration"`
			LastContact   time.Time `bson:"last_contact"`
		}
		if err := cursor.Decode(&item); err == nil && item.Partner != "" {
			results = append(results, ContactAffinity{
				PartnerMSISDN: item.Partner,
				CallCount:     item.CallCount,
				TotalDuration: item.TotalDuration,
				LastContact:   item.LastContact,
			})
		}
	}
	return results, nil
}

// SeedDemoData creates sample BTS towers across Tashkent with CDR call patterns.
func (s *TelecomService) SeedDemoData(ctx context.Context) error {
	now := time.Now()
	records := []CDRRecord{
		{
			RecordID:     "cdr-001",
			CallerMSISDN: "+998901234567",
			CalleeMSISDN: "+998934567890",
			CallType:     CallTypeVoiceOut,
			Timestamp:    now.Add(-45 * time.Minute),
			DurationSec:  320,
			IMEI:         "864201048291029",
			IMSI:         "434041029384712",
			CellID:       "TAS-CHORSU-01",
			Azimuth:      45.0,
			Latitude:     41.327068,
			Longitude:    69.238473,
			Operator:     "Beeline (Unitel)",
		},
		{
			RecordID:     "cdr-002",
			CallerMSISDN: "+998901234567",
			CalleeMSISDN: "+998978881234",
			CallType:     CallTypeVoiceOut,
			Timestamp:    now.Add(-20 * time.Minute),
			DurationSec:  180,
			IMEI:         "864201048291029",
			IMSI:         "434041029384712",
			CellID:       "TAS-YUNUSOBOD-04",
			Azimuth:      180.0,
			Latitude:     41.350021,
			Longitude:    69.288210,
			Operator:     "Beeline (Unitel)",
		},
		{
			RecordID:     "cdr-003",
			CallerMSISDN: "+998901234567",
			CalleeMSISDN: "+998934567890",
			CallType:     CallTypeVoiceIn,
			Timestamp:    now.Add(-5 * time.Minute),
			DurationSec:  420,
			IMEI:         "351928049281726", // Second IMEI -> SIM Swap!
			IMSI:         "434041029384712",
			CellID:       "TAS-CHILONZOR-02",
			Azimuth:      270.0,
			Latitude:     41.282910,
			Longitude:    69.201820,
			Operator:     "Beeline (Unitel)",
		},
	}
	_, err := s.IngestCDRBatch(ctx, records)
	return err
}

func normalizeMSISDN(num string) string {
	cleaned := strings.ReplaceAll(num, " ", "")
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, "(", "")
	cleaned = strings.ReplaceAll(cleaned, ")", "")
	if strings.HasPrefix(cleaned, "8") && len(cleaned) == 11 {
		cleaned = "+7" + cleaned[1:]
	}
	if !strings.HasPrefix(cleaned, "+") && len(cleaned) == 12 && strings.HasPrefix(cleaned, "998") {
		cleaned = "+" + cleaned
	}
	return cleaned
}

func haversineDistanceMeters(lat1, lon1, lat2, lon2 float64) float64 {
	const earthRadius = 6371000.0 // meters
	dLat := (lat2 - lat1) * math.Pi / 180.0
	dLon := (lon2 - lon1) * math.Pi / 180.0

	radLat1 := lat1 * math.Pi / 180.0
	radLat2 := lat2 * math.Pi / 180.0

	a := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Sin(dLon/2)*math.Sin(dLon/2)*math.Cos(radLat1)*math.Cos(radLat2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))

	return earthRadius * c
}
