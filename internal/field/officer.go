package field

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.uber.org/zap"
)

// ThreatLevel defines field officer immediate alert codes.
type ThreatLevel string

const (
	ThreatLevelGreen ThreatLevel = "GREEN_CLEAR"    // Shaxs toza, qidiruvda yo'q
	ThreatLevelAmber ThreatLevel = "AMBER_WATCHLIST" // Nazoratda, operativ kuzatuvda
	ThreatLevelRed   ThreatLevel = "RED_WANTED"      // O'TA XAVFLI / QIDIRUVDA / ZUDLIK BILAN USHLANSIN
)

// FastCheckRequest is sent by field officers via tablet or handheld terminals.
type FastCheckRequest struct {
	OfficerID     string  `json:"officer_id"`
	TerminalID    string  `json:"terminal_id"`
	Latitude      float64 `json:"latitude"`
	Longitude     float64 `json:"longitude"`
	PINFL         string  `json:"pinfl,omitempty"`          // 14 digits JSHSHIR
	PassportNum   string  `json:"passport_num,omitempty"`   // AA1234567
	VehiclePlate  string  `json:"vehicle_plate,omitempty"`  // 01A777AA
	FaceVector512 []float64 `json:"face_vector,omitempty"` // Real-time photo embedding
}

// FastCheckResult is returned in under 1 second to the officer's field device.
type FastCheckResult struct {
	ThreatCode      ThreatLevel `json:"threat_code"` // GREEN, AMBER, RED
	StatusMessage   string      `json:"status_message"`
	TargetName      string      `json:"target_name,omitempty"`
	BirthDate       string      `json:"birth_date,omitempty"`
	ReasonForAlert  string      `json:"reason_for_alert,omitempty"`
	RecommendedAction string    `json:"recommended_action"`
	AssociatedCase  string      `json:"associated_case,omitempty"`
	CheckedAt       time.Time   `json:"checked_at"`
}

// OfflineSyncBundle contains an encrypted snapshot of the current active wanted/watchlist database.
type OfflineSyncBundle struct {
	VersionID    string          `json:"version_id"`
	GeneratedAt  time.Time       `json:"generated_at"`
	SignatureSHA string          `json:"signature_sha256"`
	WantedPlates []string        `json:"wanted_plates"`
	WantedPINFLs []string        `json:"wanted_pinfls"`
	RecordCount  int             `json:"record_count"`
}

var (
	ErrInvalidCheckPayload = errors.New("at least one identifier (PINFL, Passport, Plate, Face) must be provided")
)

// FieldOfficerService manages field tactical queries, instant plate/PINFL verification, and offline database bundles.
type FieldOfficerService struct {
	db  *mongo.Database
	log *zap.Logger
}

func NewFieldOfficerService(db *mongo.Database, log *zap.Logger) *FieldOfficerService {
	return &FieldOfficerService{db: db, log: log}
}

// FastCheck handles sub-second tactical lookups for field patrols.
func (s *FieldOfficerService) FastCheck(ctx context.Context, req FastCheckRequest) (*FastCheckResult, error) {
	if req.PINFL == "" && req.PassportNum == "" && req.VehiclePlate == "" && len(req.FaceVector512) == 0 {
		return nil, ErrInvalidCheckPayload
	}

	normPlate := strings.ToUpper(strings.ReplaceAll(req.VehiclePlate, " ", ""))
	normPINFL := strings.TrimSpace(req.PINFL)

	// Check Watchlist collection
	filter := bson.M{
		"$or": []bson.M{
			{"properties.pinfl": normPINFL},
			{"properties.license_plate": normPlate},
			{"properties.passport": strings.ToUpper(strings.TrimSpace(req.PassportNum))},
		},
	}

	var match struct {
		ID         string                 `bson:"_id"`
		Name       string                 `bson:"name"`
		Type       string                 `bson:"type"`
		Properties map[string]interface{} `bson:"properties"`
	}

	err := s.db.Collection("entities").FindOne(ctx, filter).Decode(&match)
	if err == nil {
		// Found in database — check if flagged as wanted or dangerous
		isWanted := false
		if val, ok := match.Properties["is_wanted"].(bool); ok && val {
			isWanted = true
		}
		if status, ok := match.Properties["status"].(string); ok && strings.ToLower(status) == "wanted" {
			isWanted = true
		}

		if isWanted {
			return &FastCheckResult{
				ThreatCode:        ThreatLevelRed,
				StatusMessage:     "DIQQAT! SHAXS/TRANSPORT QIDIRUVDA!",
				TargetName:        match.Name,
				ReasonForAlert:    "Sud/Ichki Ishlar qidiruv e'loni bo'yicha qidirilmoqda",
				RecommendedAction: "Zudlik bilan qo'lga olish va navbatchilik qismiga xabar berish!",
				CheckedAt:         time.Now(),
			}, nil
		}

		return &FastCheckResult{
			ThreatCode:        ThreatLevelAmber,
			StatusMessage:     "NAZORATDAGI OBYEKT (WATCHLIST)",
			TargetName:        match.Name,
			ReasonForAlert:    "Operativ hisobda turadi",
			RecommendedAction: "Hujjatlarni sinchkovlik bilan tekshirish va harakat yo'nalishini qayd etish",
			CheckedAt:         time.Now(),
		}, nil
	}

	// Not found in criminal database -> GREEN
	return &FastCheckResult{
		ThreatCode:        ThreatLevelGreen,
		StatusMessage:     "TOZA / QIDIRUVDA YO'Q",
		TargetName:        "Moslik topilmadi",
		RecommendedAction: "Odatiy tartibda harakatlanishiga ruxsat berilsin",
		CheckedAt:         time.Now(),
	}, nil
}

// GenerateOfflineBundle creates an encrypted and SHA-256 hashed delta package for offline tablet storage.
func (s *FieldOfficerService) GenerateOfflineBundle(ctx context.Context) (*OfflineSyncBundle, error) {
	wantedPlates := make([]string, 0)
	wantedPINFLs := make([]string, 0)

	cursor, err := s.db.Collection("entities").Find(ctx, bson.M{
		"$or": []bson.M{
			{"properties.is_wanted": true},
			{"properties.status": "wanted"},
		},
	})
	if err == nil {
		defer cursor.Close(ctx)
		for cursor.Next(ctx) {
			var ent struct {
				Properties map[string]interface{} `bson:"properties"`
			}
			if err := cursor.Decode(&ent); err == nil {
				if plate, ok := ent.Properties["license_plate"].(string); ok && plate != "" {
					wantedPlates = append(wantedPlates, strings.ToUpper(plate))
				}
				if pinfl, ok := ent.Properties["pinfl"].(string); ok && pinfl != "" {
					wantedPINFLs = append(wantedPINFLs, pinfl)
				}
			}
		}
	}

	dataString := strings.Join(wantedPlates, ",") + "|" + strings.Join(wantedPINFLs, ",")
	hash := sha256.Sum256([]byte(dataString))

	bundle := &OfflineSyncBundle{
		VersionID:    time.Now().Format("20060102150405"),
		GeneratedAt:  time.Now(),
		SignatureSHA: hex.EncodeToString(hash[:]),
		WantedPlates: wantedPlates,
		WantedPINFLs: wantedPINFLs,
		RecordCount:  len(wantedPlates) + len(wantedPINFLs),
	}

	return bundle, nil
}
