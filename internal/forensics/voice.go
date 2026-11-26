package forensics

import (
	"context"
	"math"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.uber.org/zap"
)

// AudioTranscript represents the transcribed speech from wiretaps, interrogations, or surveillance audio.
type AudioTranscript struct {
	ID         string            `json:"id" bson:"id"`
	MediaID    string            `json:"media_id" bson:"media_id"`
	CaseID     string            `json:"case_id,omitempty" bson:"case_id,omitempty"`
	DurationS  float64           `json:"duration_sec" bson:"duration_sec"`
	Language   string            `json:"language" bson:"language"` // "uz", "ru", "en"
	FullText   string            `json:"full_text" bson:"full_text"`
	Segments   []SpeechSegment   `json:"segments" bson:"segments"`
	Keywords   []KeywordHit      `json:"keywords" bson:"keywords"`
	Speakers   []SpeakerIdentity `json:"speakers" bson:"speakers"`
	RecordedAt time.Time         `json:"recorded_at" bson:"recorded_at"`
}

// SpeechSegment represents a single spoken utterance with timing and speaker tag.
type SpeechSegment struct {
	SpeakerTag string  `json:"speaker_tag"` // "Speaker 1", "Speaker 2"
	StartTimeS float64 `json:"start_time"`
	EndTimeS   float64 `json:"end_time"`
	Text       string  `json:"text"`
	Confidence float64 `json:"confidence"`
}

// KeywordHit marks where critical investigation keywords appeared.
type KeywordHit struct {
	Keyword    string  `json:"keyword"`
	TimestampS float64 `json:"timestamp_sec"`
	Category   string  `json:"category"` // "WEAPONS", "NARCOTICS", "FINANCE_CORRUPTION", "THREAT"
}

// SpeakerIdentity links biometric voiceprint to a person.
type SpeakerIdentity struct {
	SpeakerTag     string    `json:"speaker_tag"`
	MatchedEntityID string   `json:"matched_entity_id,omitempty"`
	MatchedName    string    `json:"matched_name,omitempty"`
	Voiceprint     []float64 `json:"voiceprint_256d,omitempty"` // 256-dimensional acoustic embedding
	Similarity     float64   `json:"similarity"`
}

// VoiceForensicsService handles speech-to-text, keyword spotting, and acoustic biometric voice matching.
type VoiceForensicsService struct {
	db  *mongo.Database
	log *zap.Logger
}

func NewVoiceForensicsService(db *mongo.Database, log *zap.Logger) *VoiceForensicsService {
	return &VoiceForensicsService{db: db, log: log}
}

// ScanCriticalKeywords analyzes transcription text for dangerous operational terms in Uzbek & Russian.
func (s *VoiceForensicsService) ScanCriticalKeywords(text string) []KeywordHit {
	hits := make([]KeywordHit, 0)
	lower := strings.ToLower(text)

	keywordDictionary := map[string]string{
		"qurol":       "WEAPONS",
		"pistolet":    "WEAPONS",
		"avtomat":     "WEAPONS",
		"patron":      "WEAPONS",
		"bomba":       "WEAPONS",
		"dollar":      "FINANCE_CORRUPTION",
		"pora":        "FINANCE_CORRUPTION",
		"otkat":       "FINANCE_CORRUPTION",
		"summa":       "FINANCE_CORRUPTION",
		"narkotik":    "NARCOTICS",
		"geroin":      "NARCOTICS",
		"gashish":     "NARCOTICS",
		"zakladka":    "NARCOTICS",
		"o'ldirish":   "THREAT",
		"yo'q qilish": "THREAT",
		"uchrashuv":   "OPERATIONAL",
		"parol":       "OPERATIONAL",
	}

	for kw, cat := range keywordDictionary {
		if strings.Contains(lower, kw) {
			hits = append(hits, KeywordHit{
				Keyword:    kw,
				Category:   cat,
				TimestampS: 0.0,
			})
		}
	}
	return hits
}

// MatchVoiceprint calculates cosine similarity between two 256-d voice vectors.
func (s *VoiceForensicsService) MatchVoiceprint(v1, v2 []float64) float64 {
	if len(v1) == 0 || len(v1) != len(v2) {
		return 0.0
	}
	var dot, norm1, norm2 float64
	for i := range v1 {
		dot += v1[i] * v2[i]
		norm1 += v1[i] * v1[i]
		norm2 += v2[i] * v2[i]
	}
	if norm1 <= 0 || norm2 <= 0 {
		return 0.0
	}
	return dot / (math.Sqrt(norm1) * math.Sqrt(norm2))
}

// SaveTranscript persists an analyzed transcript into the database.
func (s *VoiceForensicsService) SaveTranscript(ctx context.Context, t AudioTranscript) error {
	coll := s.db.Collection("voice_transcripts")
	_, err := coll.InsertOne(ctx, t)
	return err
}

// GetCaseTranscripts retrieves audio files analyzed within a case.
func (s *VoiceForensicsService) GetCaseTranscripts(ctx context.Context, caseID string) ([]AudioTranscript, error) {
	coll := s.db.Collection("voice_transcripts")
	cursor, err := coll.Find(ctx, bson.M{"case_id": caseID})
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	results := make([]AudioTranscript, 0)
	for cursor.Next(ctx) {
		var item AudioTranscript
		if err := cursor.Decode(&item); err == nil {
			results = append(results, item)
		}
	}
	return results, nil
}
