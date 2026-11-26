package accesscontrol

import (
	"testing"
)

func TestEvaluateABAC_AdminOverride(t *testing.T) {
	sub := SubjectAttributes{IsAdmin: true, ClearanceLevel: 0}
	obj := ObjectAttributes{Classification: "secret"}
	ctx := ContextAttributes{}

	decision := EvaluateABAC(sub, obj, "delete", ctx)
	if !decision.Permitted || len(decision.MaskFields) > 0 {
		t.Fatalf("expected admin override to allow full access, got %+v", decision)
	}
}

func TestEvaluateABAC_ClearanceLower_ReadMasksData(t *testing.T) {
	// Clearance Level 1 (Internal), Object is Secret (Level 5)
	sub := SubjectAttributes{ClearanceLevel: 1}
	obj := ObjectAttributes{Classification: "secret"}
	ctx := ContextAttributes{MFAVerified: true}

	decision := EvaluateABAC(sub, obj, "read", ctx)
	if !decision.Permitted {
		t.Fatalf("expected read permitted with masking, got %+v", decision)
	}
	if len(decision.MaskFields) == 0 {
		t.Fatalf("expected mask fields to be non-empty, got %+v", decision)
	}

	// Write must be denied
	writeDecision := EvaluateABAC(sub, obj, "write", ctx)
	if writeDecision.Permitted {
		t.Fatalf("expected write to be denied due to clearance, got %+v", writeDecision)
	}
}

func TestEvaluateABAC_SecretRequiresMFA(t *testing.T) {
	sub := SubjectAttributes{ClearanceLevel: 5}
	obj := ObjectAttributes{Classification: "secret"}
	ctx := ContextAttributes{MFAVerified: false} // No MFA

	decision := EvaluateABAC(sub, obj, "read", ctx)
	if decision.Permitted {
		t.Fatalf("expected secret access to be denied without MFA, got %+v", decision)
	}
}

func TestDynamicDataMasking(t *testing.T) {
	props := map[string]interface{}{
		"name":     "Aliyev Vali",
		"pinfl":    "30101901234567",
		"passport": "AA1234567",
		"phone":    "+998901234567",
		"card":     "8600123456789012",
	}

	masked := DynamicDataMasking(props, []string{"pinfl", "passport", "phone", "card"})

	// Name should not be masked
	if masked["name"] != "Aliyev Vali" {
		t.Fatalf("expected name to be preserved, got %v", masked["name"])
	}

	// PINFL should have middle masked
	pinfl := masked["pinfl"].(string)
	if pinfl != "3010190******7" {
		t.Fatalf("expected masked pinfl 3010190******7, got %s", pinfl)
	}

	// Passport should be masked
	pass := masked["passport"].(string)
	if pass != "AA*****67" {
		t.Fatalf("expected masked passport AA*****67, got %s", pass)
	}

	// Phone should be masked
	phone := masked["phone"].(string)
	if phone != "+9989 *** ** 67" {
		t.Fatalf("expected masked phone +9989 *** ** 67, got %s", phone)
	}
}

func TestMaskString_Fallback(t *testing.T) {
	masked := MaskString("other", "SecretDocumentCode")
	if masked == "SecretDocumentCode" || len(masked) == 0 {
		t.Fatalf("expected masked string, got %s", masked)
	}
}

func TestDynamicDataMasking_NationalIdentifiers(t *testing.T) {
	props := map[string]interface{}{
		"stir":    "201122334",
		"plate":   "01 A 777 AA",
		"kadastr": "10:01:00:01:02:0001",
	}
	sub := SubjectAttributes{ClearanceLevel: 1}
	env := ContextAttributes{MFAVerified: true}

	masked, decision := MaskEntityPayload("person", "secret", props, sub, env)
	if !decision.Permitted {
		t.Fatalf("expected read permitted with masking, got %+v", decision)
	}
	if masked["stir"] != "201****34" {
		t.Fatalf("expected masked stir 201****34, got %v", masked["stir"])
	}
	if masked["plate"] != "01 *** AA" {
		t.Fatalf("expected masked plate '01 *** AA', got %v", masked["plate"])
	}
	if masked["kadastr"] != "10:01:****:0001" {
		t.Fatalf("expected masked kadastr '10:01:****:0001', got %v", masked["kadastr"])
	}
}
