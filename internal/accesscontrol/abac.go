package accesscontrol

import (
	"context"
	"net"
	"regexp"
	"strings"
	"time"

	"intelligence-platform/internal/classification"
)

// SubjectAttributes represents the authenticated actor attempting an action.
type SubjectAttributes struct {
	UserID         string   `json:"user_id"`
	Roles          []string `json:"roles"`
	ClearanceLevel int      `json:"clearance_level"` // 0 to 5
	Department     string   `json:"department,omitempty"`
	IsAdmin        bool     `json:"is_admin"`
}

// ObjectAttributes represents the targeted data record.
type ObjectAttributes struct {
	ID             string `json:"id"`
	Type           string `json:"type"`
	Classification string `json:"classification"` // "public", "internal", "confidential", "secret"
	Department     string `json:"department,omitempty"`
	OwnerID        string `json:"owner_id,omitempty"`
}

// ContextAttributes represents ambient environment properties of the request.
type ContextAttributes struct {
	ClientIP     string    `json:"client_ip"`
	Timestamp    time.Time `json:"timestamp"`
	MFAVerified  bool      `json:"mfa_verified"`
	TrustedIPNet string    `json:"trusted_ip_net,omitempty"` // CIDR block allowed for secret ops
}

// ABACDecision is the result of evaluating subject, object, action, and context.
type ABACDecision struct {
	Permitted     bool                   `json:"permitted"`
	Reason        string                 `json:"reason"`
	MaskFields    []string               `json:"mask_fields"` // Fields to dynamically redact/mask
	ClearanceOK   bool                   `json:"clearance_ok"`
	MaskedPreview map[string]interface{} `json:"masked_preview,omitempty"`
}

// EvaluateABAC evaluates an access request against dynamic enterprise security policies.
func EvaluateABAC(sub SubjectAttributes, obj ObjectAttributes, action string, ctx ContextAttributes) ABACDecision {
	// 1. Super-admin override
	if sub.IsAdmin {
		return ABACDecision{
			Permitted:   true,
			Reason:      "Administrative override",
			MaskFields:  []string{},
			ClearanceOK: true,
		}
	}

	// 2. Clearance evaluation
	objClearance, _ := classification.RequiredLevel(obj.Classification)
	clearanceOK := sub.ClearanceLevel >= objClearance

	// If clearance is strictly lower, read may be allowed with data masking, but write/delete is denied
	if !clearanceOK {
		if action == "write" || action == "delete" || action == "export" {
			return ABACDecision{
				Permitted:   false,
				Reason:      "Insufficient security clearance for action: " + action,
				ClearanceOK: false,
			}
		}

		// Read with Dynamic Data Masking
		return ABACDecision{
			Permitted:   true,
			Reason:      "Permitted with dynamic data masking due to partial clearance",
			MaskFields:  []string{"pinfl", "passport", "phone", "account", "iban", "card", "pan", "address", "stir", "inn", "plate", "avtoraqam", "kadastr", "cadastral"},
			ClearanceOK: false,
		}
	}

	// 3. High-clearance context checks: Secret (>=3) requires trusted IP or MFA
	if objClearance >= 3 {
		if !ctx.MFAVerified {
			return ABACDecision{
				Permitted:   false,
				Reason:      "Multi-factor authentication required for secret object access",
				ClearanceOK: true,
			}
		}

		// If a trusted network is enforced
		if ctx.TrustedIPNet != "" && ctx.ClientIP != "" {
			_, ipNet, err := net.ParseCIDR(ctx.TrustedIPNet)
			if err == nil {
				clientIP := net.ParseIP(ctx.ClientIP)
				if clientIP != nil && !ipNet.Contains(clientIP) {
					return ABACDecision{
						Permitted:   false,
						Reason:      "Access to classified object denied from untrusted network location",
						ClearanceOK: true,
					}
				}
			}
		}
	}

	// 4. Department segregation if specified
	if obj.Department != "" && sub.Department != "" {
		if !strings.EqualFold(obj.Department, sub.Department) && objClearance >= 3 {
			return ABACDecision{
				Permitted:   false,
				Reason:      "Cross-departmental compartment violation",
				ClearanceOK: true,
			}
		}
	}

	return ABACDecision{
		Permitted:   true,
		Reason:      "Access granted by policy",
		MaskFields:  []string{},
		ClearanceOK: true,
	}
}

// DynamicDataMasking masks sensitive identifiers in properties map.
func DynamicDataMasking(props map[string]interface{}, fieldsToMask []string) map[string]interface{} {
	if props == nil {
		return nil
	}

	masked := make(map[string]interface{}, len(props))
	for k, v := range props {
		masked[k] = v
	}

	maskSet := make(map[string]bool, len(fieldsToMask))
	for _, f := range fieldsToMask {
		maskSet[strings.ToLower(f)] = true
	}

	for k, v := range props {
		kLower := strings.ToLower(k)
		shouldMask := maskSet[kLower]
		if !shouldMask {
			for f := range maskSet {
				if strings.Contains(kLower, f) {
					shouldMask = true
					break
				}
			}
		}

		if shouldMask {
			strVal, ok := v.(string)
			if ok && strVal != "" {
				masked[k] = MaskString(kLower, strVal)
			}
		}
	}

	return masked
}

// MaskString applies tailored redaction masks depending on identifier type.
func MaskString(fieldType, val string) string {
	val = strings.TrimSpace(val)
	if len(val) == 0 {
		return ""
	}

	// 1. PINFL / JSHSHIR (14 digits): 3010190******1
	digits := regexp.MustCompile(`\D`).ReplaceAllString(val, "")
	if strings.Contains(fieldType, "pinfl") || strings.Contains(fieldType, "jshshir") {
		if len(val) >= 7 {
			return val[:7] + "******" + val[len(val)-1:]
		}
	}

	// 1b. STIR / INN (9 digits): 201122334 -> 201****34
	if strings.Contains(fieldType, "stir") || strings.Contains(fieldType, "inn") {
		if len(val) >= 5 {
			return val[:3] + "****" + val[len(val)-2:]
		}
	}

	// 1c. Vehicle license plate (Avtoraqam): 01 A 777 AA -> 01 *** AA
	if strings.Contains(fieldType, "plate") || strings.Contains(fieldType, "avtoraqam") {
		if len(val) >= 5 {
			return val[:2] + " *** " + val[len(val)-2:]
		}
	}

	// 1d. Cadastral number (Kadastr): 10:01:00:01:02:0001 -> 10:01:****:0001
	if strings.Contains(fieldType, "kadastr") || strings.Contains(fieldType, "cadastral") {
		if parts := strings.Split(val, ":"); len(parts) >= 4 {
			return parts[0] + ":" + parts[1] + ":****:" + parts[len(parts)-1]
		}
		if len(val) >= 8 {
			return val[:4] + "****" + val[len(val)-3:]
		}
	}

	// Heuristic fallback for unlabeled 14-digit PINFL values
	if len(digits) == 14 && len(val) >= 7 && !strings.Contains(val, ":") {
		return val[:7] + "******" + val[len(val)-1:]
	}

	// 2. Passport: AA1234567 -> AA*****67
	if strings.Contains(fieldType, "pass") || strings.Contains(fieldType, "pasport") {
		if len(val) >= 4 {
			return val[:2] + "*****" + val[len(val)-2:]
		}
	}

	// 3. Phone: +998901234567 -> +998 90 *** ** 67
	if strings.Contains(fieldType, "phone") || strings.Contains(fieldType, "tel") {
		if len(val) >= 7 {
			return val[:5] + " *** ** " + val[len(val)-2:]
		}
	}

	// 4. Bank Account / Card / PAN
	if strings.Contains(fieldType, "card") || strings.Contains(fieldType, "pan") || strings.Contains(fieldType, "account") || strings.Contains(fieldType, "iban") {
		if len(val) >= 8 {
			return val[:4] + " **** **** " + val[len(val)-4:]
		}
	}

	// Default fallback masking: preserve first 2 and last 2, star middle
	if len(val) <= 4 {
		return "****"
	}
	midStars := strings.Repeat("*", len(val)-4)
	if len(midStars) > 8 {
		midStars = "********"
	}
	return val[:2] + midStars + val[len(val)-2:]
}

// MaskEntityPayload evaluates ABAC read access for an entity and returns dynamically masked properties when permitted.
func MaskEntityPayload(entityType, classification string, props map[string]interface{}, sub SubjectAttributes, env ContextAttributes) (map[string]interface{}, ABACDecision) {
	obj := ObjectAttributes{
		Type:           entityType,
		Classification: classification,
	}
	decision := EvaluateABAC(sub, obj, "read", env)
	if !decision.Permitted {
		return nil, decision
	}
	if len(decision.MaskFields) > 0 {
		return DynamicDataMasking(props, decision.MaskFields), decision
	}
	out := make(map[string]interface{}, len(props))
	for k, v := range props {
		out[k] = v
	}
	return out, decision
}

// EvaluateABACRequest evaluated from HTTP handler.
func (s *RBACService) EvaluateABAC(ctx context.Context, sub SubjectAttributes, obj ObjectAttributes, action string, env ContextAttributes) ABACDecision {
	return EvaluateABAC(sub, obj, action, env)
}
