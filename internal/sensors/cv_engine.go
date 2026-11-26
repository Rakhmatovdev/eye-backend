package sensors

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
)

// BoundingBox represents an object's normalized bounding box on a video frame (0.0 to 1.0).
type BoundingBox struct {
	X      float64 `json:"x" bson:"x"`
	Y      float64 `json:"y" bson:"y"`
	Width  float64 `json:"width" bson:"width"`
	Height float64 `json:"height" bson:"height"`
}

// PlateInfo contains the parsed components and validation result of a vehicle license plate.
type PlateInfo struct {
	Raw         string `json:"raw"`
	Normalized  string `json:"normalized"`  // clean uppercase without spaces, e.g. 01A777AA
	Formatted   string `json:"formatted"`   // canonical format with spacing, e.g. 01 A 777 AA
	RegionCode  string `json:"region_code"` // e.g. 01
	RegionName  string `json:"region_name"` // e.g. Toshkent shahri
	Category    string `json:"category"`    // private, commercial, state, diplomatic, military, unknown
	Series      string `json:"series"`      // e.g. A ... AA or AAA
	Number      string `json:"number"`      // e.g. 777
	IsValid     bool   `json:"is_valid"`
}

// Uzbekistan region code mapping according to Road Safety Directorate (YHXX).
var uzbRegions = map[string]string{
	"01": "Toshkent shahri",
	"10": "Toshkent viloyati",
	"20": "Sirdaryo viloyati",
	"25": "Jizzax viloyati",
	"30": "Samarqand viloyati",
	"40": "Farg'ona viloyati",
	"50": "Namangan viloyati",
	"60": "Andijon viloyati",
	"70": "Qashqadaryo viloyati",
	"75": "Surxondaryo viloyati",
	"80": "Buxoro viloyati",
	"85": "Navoiy viloyati",
	"90": "Xorazm viloyati",
	"95": "Qoraqalpog'iston Respublikasi",
}

// Cyrillic to Latin homoglyph mapping for common OCR errors on plates.
var homoglyphs = map[rune]rune{
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H',
	'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'У': 'Y', 'Х': 'X',
	'а': 'A', 'в': 'B', 'е': 'E', 'к': 'K', 'м': 'M', 'н': 'H',
	'о': 'O', 'р': 'P', 'с': 'C', 'т': 'T', 'у': 'Y', 'х': 'X',
	'a': 'A', 'b': 'B', 'e': 'E', 'k': 'K', 'm': 'M', 'h': 'H',
	'o': 'O', 'p': 'P', 'c': 'C', 't': 'T', 'y': 'Y', 'x': 'X',
}

// Regex patterns for Uzbekistan license plate standards:
// 1. Private individual: 01 A 777 AA (2 digits, 1 letter, 3 digits, 2 letters)
var rePrivate = regexp.MustCompile(`^(\d{2})([A-Z])(\d{3})([A-Z]{2})$`)

// 2. Legal entity / commercial: 01 777 AAA (2 digits, 3 digits, 3 letters)
var reCommercial = regexp.MustCompile(`^(\d{2})(\d{3})([A-Z]{3})$`)

// 3. State / Government / Executive: 01 001 PAA (PAA, PPP, TST, etc.)
var reState = regexp.MustCompile(`^(\d{2})(\d{3})(PAA|PPP|TST|MV|VS|XHV)$`)

// 4. Diplomatic: CMD 01 01, D 001 001, UN 001 001, T 001 001
var reDiplomatic = regexp.MustCompile(`^(CMD|D|UN|T)(\d{2,3})(\d{2,3})$`)

// NormalizePlate cleans a plate string, converts homoglyphs, and removes whitespace/delimiters.
func NormalizePlate(raw string) string {
	var sb strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if mapped, ok := homoglyphs[r]; ok {
			sb.WriteRune(mapped)
		} else if (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') {
			sb.WriteRune(r)
		} else if r >= 'a' && r <= 'z' {
			sb.WriteRune(r - ('a' - 'A'))
		}
	}
	return sb.String()
}

// ParseUzbekPlate analyzes and validates a raw license plate string according to Uzbekistan standards.
func ParseUzbekPlate(raw string) (*PlateInfo, error) {
	norm := NormalizePlate(raw)
	if norm == "" {
		return nil, errors.New("empty plate string")
	}

	info := &PlateInfo{
		Raw:        raw,
		Normalized: norm,
		Category:   "unknown",
		IsValid:    false,
	}

	// 1. Check State/Executive format first (special subset of commercial)
	if m := reState.FindStringSubmatch(norm); m != nil {
		regCode := m[1]
		regName, validReg := uzbRegions[regCode]
		info.RegionCode = regCode
		info.RegionName = regName
		info.Number = m[2]
		info.Series = m[3]
		info.Category = "state"
		info.Formatted = fmt.Sprintf("%s %s %s", regCode, m[2], m[3])
		info.IsValid = validReg
		return info, nil
	}

	// 2. Check Private individual format: 01 A 777 AA
	if m := rePrivate.FindStringSubmatch(norm); m != nil {
		regCode := m[1]
		regName, validReg := uzbRegions[regCode]
		info.RegionCode = regCode
		info.RegionName = regName
		info.Series = m[2] + " " + m[4]
		info.Number = m[3]
		info.Category = "private"
		info.Formatted = fmt.Sprintf("%s %s %s %s", regCode, m[2], m[3], m[4])
		info.IsValid = validReg
		return info, nil
	}

	// 3. Check Commercial / Legal Entity format: 01 777 AAA
	if m := reCommercial.FindStringSubmatch(norm); m != nil {
		regCode := m[1]
		regName, validReg := uzbRegions[regCode]
		info.RegionCode = regCode
		info.RegionName = regName
		info.Number = m[2]
		info.Series = m[3]
		info.Category = "commercial"
		info.Formatted = fmt.Sprintf("%s %s %s", regCode, m[2], m[3])
		info.IsValid = validReg
		return info, nil
	}

	// 4. Check Diplomatic format
	if m := reDiplomatic.FindStringSubmatch(norm); m != nil {
		info.Category = "diplomatic"
		info.Series = m[1]
		info.Number = m[2] + " " + m[3]
		info.Formatted = fmt.Sprintf("%s %s %s", m[1], m[2], m[3])
		info.IsValid = true
		return info, nil
	}

	// Unrecognized format
	info.Formatted = norm
	return info, nil
}

// MatchPlate computes a match score between a detected plate and a target plate.
// Returns score in [0.0, 1.0] and whether it qualifies as a match.
func MatchPlate(detected, target string) (float64, bool) {
	normDet := NormalizePlate(detected)
	normTgt := NormalizePlate(target)
	if normDet == "" || normTgt == "" {
		return 0, false
	}
	if normDet == normTgt {
		return 1.0, true
	}

	// 1-character OCR distance check (Levenshtein distance <= 1 on plates >= 7 chars)
	dist := levenshteinDistance(normDet, normTgt)
	if dist == 1 && len(normTgt) >= 7 && len(normDet) >= 7 {
		return 0.88, true
	}
	if dist == 2 && len(normTgt) >= 8 && len(normDet) >= 8 {
		return 0.72, false
	}

	return 0.0, false
}

func levenshteinDistance(s1, s2 string) int {
	r1, r2 := []rune(s1), []rune(s2)
	n1, n2 := len(r1), len(r2)
	if n1 == 0 {
		return n2
	}
	if n2 == 0 {
		return n1
	}

	dp := make([]int, n2+1)
	for j := 0; j <= n2; j++ {
		dp[j] = j
	}

	for i := 1; i <= n1; i++ {
		prev := dp[0]
		dp[0] = i
		for j := 1; j <= n2; j++ {
			temp := dp[j]
			cost := 0
			if r1[i-1] != r2[j-1] {
				cost = 1
			}
			dp[j] = min(dp[j]+1, min(dp[j-1]+1, prev+cost))
			prev = temp
		}
	}
	return dp[n2]
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

/* ----------------------- 512-D Face Recognition ----------------------- */

// CosineSimilarity computes the cosine similarity between two face embeddings.
// Returns a value between -1.0 and 1.0. A score >= 0.82 indicates a confirmed match.
func CosineSimilarity(a, b []float64) (float64, error) {
	if len(a) == 0 || len(b) == 0 {
		return 0, errors.New("empty embedding vector")
	}
	if len(a) != len(b) {
		return 0, fmt.Errorf("embedding vector dimension mismatch: %d vs %d", len(a), len(b))
	}

	var dot, normA, normB float64
	for i := 0; i < len(a); i++ {
		dot += a[i] * b[i]
		normA += a[i] * a[i]
		normB += b[i] * b[i]
	}

	if normA <= 1e-12 || normB <= 1e-12 {
		return 0, nil // zero-vector protection
	}

	sim := dot / (math.Sqrt(normA) * math.Sqrt(normB))
	// clamp to [-1, 1] to prevent floating point inaccuracies
	if sim > 1.0 {
		sim = 1.0
	} else if sim < -1.0 {
		sim = -1.0
	}
	return sim, nil
}

// MatchFace compares a candidate embedding against a reference embedding with a given threshold.
const DefaultFaceMatchThreshold = 0.82

func MatchFace(candidate, reference []float64, threshold float64) (float64, bool) {
	if threshold <= 0 {
		threshold = DefaultFaceMatchThreshold
	}
	score, err := CosineSimilarity(candidate, reference)
	if err != nil {
		return 0, false
	}
	return score, score >= threshold
}

/* ----------------------- Spatio-Temporal Sensor FOV ----------------------- */

// CameraVisionCone calculates the geographic boundary vertices of a camera's vision cone.
// It returns a closed polygon starting and ending at the camera's location.
func CameraVisionCone(lat, lng, headingDeg, fovDeg, rangeMeters float64) [][2]float64 {
	if rangeMeters <= 0 {
		rangeMeters = 100
	}
	if fovDeg <= 0 || fovDeg > 360 {
		fovDeg = 60
	}

	startAngle := headingDeg - fovDeg/2.0
	endAngle := headingDeg + fovDeg/2.0
	steps := 12

	coords := [][2]float64{{lat, lng}} // apex at camera

	for i := 0; i <= steps; i++ {
		angle := startAngle + (endAngle-startAngle)*float64(i)/float64(steps)
		ptLat, ptLng := destinationPoint(lat, lng, angle, rangeMeters)
		coords = append(coords, [2]float64{ptLat, ptLng})
	}

	coords = append(coords, [2]float64{lat, lng}) // close polygon
	return coords
}

// destinationPoint calculates destination coordinate from a starting point, bearing, and distance (meters).
func destinationPoint(lat, lng, bearingDeg, distanceMeters float64) (float64, float64) {
	const earthRadius = 6371000.0 // meters
	radLat := lat * math.Pi / 180.0
	radLng := lng * math.Pi / 180.0
	radBearing := bearingDeg * math.Pi / 180.0
	angularDistance := distanceMeters / earthRadius

	resLat := math.Asin(math.Sin(radLat)*math.Cos(angularDistance) +
		math.Cos(radLat)*math.Sin(angularDistance)*math.Cos(radBearing))

	resLng := radLng + math.Atan2(math.Sin(radBearing)*math.Sin(angularDistance)*math.Cos(radLat),
		math.Cos(angularDistance)-math.Sin(radLat)*math.Sin(resLat))

	return resLat * 180.0 / math.Pi, resLng * 180.0 / math.Pi
}

// IsPointInFOV checks whether a geographic target point is within the sensor's active vision cone.
func IsPointInFOV(sensorLat, sensorLng, headingDeg, fovDeg, maxRangeMeters float64, targetLat, targetLng float64) bool {
	dist := haversineDistance(sensorLat, sensorLng, targetLat, targetLng)
	if dist > maxRangeMeters {
		return false
	}
	if fovDeg >= 360 {
		return true
	}

	bearing := initialBearing(sensorLat, sensorLng, targetLat, targetLng)
	diff := math.Abs(normalizeAngle(bearing - headingDeg))
	if diff > 180 {
		diff = 360 - diff
	}
	return diff <= fovDeg/2.0
}

func haversineDistance(lat1, lon1, lat2, lon2 float64) float64 {
	const R = 6371000 // Earth radius in meters
	phi1 := lat1 * math.Pi / 180
	phi2 := lat2 * math.Pi / 180
	dphi := (lat2 - lat1) * math.Pi / 180
	dlambda := (lon2 - lon1) * math.Pi / 180

	a := math.Sin(dphi/2)*math.Sin(dphi/2) +
		math.Cos(phi1)*math.Cos(phi2)*math.Sin(dlambda/2)*math.Sin(dlambda/2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
	return R * c
}

func initialBearing(lat1, lon1, lat2, lon2 float64) float64 {
	y := math.Sin((lon2-lon1)*math.Pi/180) * math.Cos(lat2*math.Pi/180)
	x := math.Cos(lat1*math.Pi/180)*math.Sin(lat2*math.Pi/180) -
		math.Sin(lat1*math.Pi/180)*math.Cos(lat2*math.Pi/180)*math.Cos((lon2-lon1)*math.Pi/180)
	bearing := math.Atan2(y, x) * 180 / math.Pi
	return normalizeAngle(bearing)
}

func normalizeAngle(deg float64) float64 {
	for deg < 0 {
		deg += 360
	}
	for deg >= 360 {
		deg -= 360
	}
	return deg
}
