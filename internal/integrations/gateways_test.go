package integrations

import (
	"testing"
)

func TestListGatewayTemplates(t *testing.T) {
	list := ListGatewayTemplates()
	if len(list) != 5 {
		t.Fatalf("expected 5 gateway templates, got %d", len(list))
	}
	expected := map[string]bool{
		"iiv_passport_yhx":      false,
		"dsq_soliq_egrp":        false,
		"kadastr_ko_chmas_mulk": false,
		"telecom_cdr_billing":   false,
		"osint_telegram_media":  false,
	}
	for _, g := range list {
		if _, ok := expected[g.ID]; ok {
			expected[g.ID] = true
		}
	}
	for id, seen := range expected {
		if !seen {
			t.Fatalf("missing gateway template %s", id)
		}
	}
}

func TestTransformGatewayPayload_AllGateways(t *testing.T) {
	// 1. IIV
	row, rels, err := TransformGatewayPayload("iiv_passport_yhx", map[string]interface{}{
		"pinfl":         "3010190-1234567",
		"passport":      "aa 1234567",
		"full_name":     "Karimov Jasur",
		"plate":         "01 a 777 aa",
		"vehicle_model": "Malibu",
	})
	if err != nil {
		t.Fatalf("IIV transform failed: %v", err)
	}
	if row.Type != "person" || row.Properties["pinfl"] != "30101901234567" || row.Properties["passport"] != "AA1234567" {
		t.Fatalf("unexpected IIV entity: %+v", row)
	}
	if len(rels) != 1 || rels[0].Type != "registered_owner" {
		t.Fatalf("expected registered_owner rel, got %+v", rels)
	}

	// 2. DSQ
	row, rels, err = TransformGatewayPayload("dsq_soliq_egrp", map[string]interface{}{
		"stir":          "201-122-334",
		"company_name":  "Paxta Logistics",
		"director_name": "Aliyev Vali",
	})
	if err != nil {
		t.Fatalf("DSQ transform failed: %v", err)
	}
	if row.Type != "organization" || row.Properties["stir"] != "201122334" {
		t.Fatalf("unexpected DSQ entity: %+v", row)
	}
	if len(rels) != 1 || rels[0].Type != "director_of" {
		t.Fatalf("expected director_of rel, got %+v", rels)
	}

	// 3. Kadastr
	row, rels, err = TransformGatewayPayload("kadastr_ko_chmas_mulk", map[string]interface{}{
		"kadastr":    "10:01:00:01:02:0001",
		"address":    "Toshkent, Chilonzor 5",
		"latitude":   41.2858,
		"longitude":  69.2036,
		"owner_name": "Azimov Botir",
	})
	if err != nil {
		t.Fatalf("Kadastr transform failed: %v", err)
	}
	if row.Type != "location" || row.Properties["kadastr"] != "10:01:00:01:02:0001" {
		t.Fatalf("unexpected Kadastr entity: %+v", row)
	}
	if len(rels) != 1 || rels[0].Type != "owns_property" {
		t.Fatalf("expected owns_property rel, got %+v", rels)
	}

	// 4. Telecom CDR
	row, rels, err = TransformGatewayPayload("telecom_cdr_billing", map[string]interface{}{
		"caller_phone": "901234567",
		"callee_phone": "+998977654321",
		"duration_sec": 120,
	})
	if err != nil {
		t.Fatalf("CDR transform failed: %v", err)
	}
	if row.Type != "phone" || row.Properties["phone"] != "+998901234567" {
		t.Fatalf("unexpected CDR entity: %+v", row)
	}
	if len(rels) != 1 || rels[0].Type != "called" {
		t.Fatalf("expected called rel, got %+v", rels)
	}

	// 5. OSINT Telegram
	row, rels, err = TransformGatewayPayload("osint_telegram_media", map[string]interface{}{
		"channel":         "toshkent_osint",
		"mentioned_phone": "935554433",
		"message_text":    "Test xabar",
	})
	if err != nil {
		t.Fatalf("OSINT transform failed: %v", err)
	}
	if row.Type != "document" || row.Properties["channel"] != "@toshkent_osint" {
		t.Fatalf("unexpected OSINT entity: %+v", row)
	}
	if len(rels) != 1 || rels[0].Type != "mentioned_in_osint" {
		t.Fatalf("expected mentioned_in_osint rel, got %+v", rels)
	}
}

func TestSimulateGatewayQuery_Invalid(t *testing.T) {
	if _, err := SimulateGatewayQuery("non_existent", "123"); err == nil {
		t.Fatal("expected error for unknown gateway")
	}
	res, err := SimulateGatewayQuery("iiv_passport_yhx", "30101901234567")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.NormalizedIdentifiers["pinfl"] != "30101901234567" || len(res.Entities) != 2 {
		t.Fatalf("unexpected simulation result: %+v", res)
	}
}
