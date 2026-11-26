package integrations

import (
	"fmt"
	"strings"

	"intelligence-platform/internal/entities"
)

// GatewayTemplate describes a supported Uzbekistan government registry, telecom CDR, or OSINT ETL adapter.
type GatewayTemplate struct {
	ID                    string   `json:"id"`
	Name                  string   `json:"name"`
	Agency                string   `json:"agency"`
	Category              string   `json:"category"` // gov_registry | telecom_cdr | osint_stream
	Protocol              string   `json:"protocol"`
	DefaultClassification string   `json:"default_classification"`
	IdentifierTypes       []string `json:"identifier_types"`
	Description           string   `json:"description"`
}

// GatewayTransformResult holds the normalized ontological entities and relationships emitted by a gateway adapter.
type GatewayTransformResult struct {
	GatewayID             string                           `json:"gateway_id"`
	Agency                string                           `json:"agency"`
	Mode                  string                           `json:"mode"`
	Entities              []entities.ImportEntityRow       `json:"entities"`
	Relationships         []entities.ImportRelationshipRow `json:"relationships"`
	NormalizedIdentifiers map[string]string                `json:"normalized_identifiers"`
}

var gatewayCatalog = []GatewayTemplate{
	{
		ID:                    "iiv_passport_yhx",
		Name:                  "IIV Yagona Axborot Tizimi (Pasport-Viza & YHXX)",
		Agency:                "O'zbekiston Respublikasi Ichki ishlar vazirligi (IIV)",
		Category:              "gov_registry",
		Protocol:              "mTLS REST / SOAP",
		DefaultClassification: "secret",
		IdentifierTypes:       []string{"PINFL (14 raqam)", "Passport", "Avtoraqam"},
		Description:           "Fuqarolarning pasport-viza ma'lumotlari, ro'yxatdan o'tgan avtotransport vositalari va YHXX qoidabuzarliklari bilan sinxronlash.",
	},
	{
		ID:                    "dsq_soliq_egrp",
		Name:                  "Davlat Soliq Qo'mitasi (Yuridik Shaxslar & Hisobvaraqlar)",
		Agency:                "Davlat soliq qo'mitasi (DSQ)",
		Category:              "gov_registry",
		Protocol:              "mTLS REST / XML",
		DefaultClassification: "confidential",
		IdentifierTypes:       []string{"STIR (INN 9 raqam)", "OKED", "Bank Hisobvaraq"},
		Description:           "Korxonalar reyestri, ta'sischilar, rahbarlar, OKED faoliyat turlari va bank rekvizitlari ETL konveyeri.",
	},
	{
		ID:                    "kadastr_ko_chmas_mulk",
		Name:                  "Kadastr Agentligi (Ko'chmas Mulk & Yer Chegaralari)",
		Agency:                "Kadastr agentligi",
		Category:              "gov_registry",
		Protocol:              "mTLS REST / GeoJSON",
		DefaultClassification: "confidential",
		IdentifierTypes:       []string{"Kadastr raqami", "GPS WGS-84", "Owner PINFL"},
		Description:           "Ko'chmas mulk obyektlari, yer uchastkalari koordinatalari va mulkdorlar bog'lanishlarini import qilish.",
	},
	{
		ID:                    "telecom_cdr_billing",
		Name:                  "Aloqa Operatorlari CDR / Billing Shlyuzi",
		Agency:                "Telekom operatorlari (Sanksiyalangan)",
		Category:              "telecom_cdr",
		Protocol:              "SMPP / CDR Stream",
		DefaultClassification: "secret",
		IdentifierTypes:       []string{"E.164 Phone", "IMEI", "Cell Tower Azimuth"},
		Description:           "Qo'ng'iroqlar tafsilotlari (CDR), baza stansiyalari (BTS) geolokatsiyasi va IMEI bog'lanishlari oqimi.",
	},
	{
		ID:                    "osint_telegram_media",
		Name:                  "OSINT Telegram & OAV Monitoring Konveyeri",
		Agency:                "Ochiq manbalar (OSINT)",
		Category:              "osint_stream",
		Protocol:              "Telegram MTProto / Web Scraper",
		DefaultClassification: "internal",
		IdentifierTypes:       []string{"Telegram Username/ID", "Phone", "Geo-mention", "Keyword hit"},
		Description:           "Ochiq Telegram kanallari, guruhlar va OAV xabarlaridan shaxs, telefon va joylashuv obyektlarini avtomatik ajratish.",
	},
}

// ListGatewayTemplates returns the supported national registry, telecom, and OSINT gateway templates.
func ListGatewayTemplates() []GatewayTemplate {
	out := make([]GatewayTemplate, len(gatewayCatalog))
	copy(out, gatewayCatalog)
	return out
}

func findGatewayTemplate(gatewayID string) (GatewayTemplate, bool) {
	for _, g := range gatewayCatalog {
		if g.ID == gatewayID {
			return g, true
		}
	}
	return GatewayTemplate{}, false
}

func strVal(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func numVal(m map[string]interface{}, keys ...string) (float64, bool) {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch t := v.(type) {
			case float64:
				return t, true
			case float32:
				return float64(t), true
			case int:
				return float64(t), true
			case int64:
				return float64(t), true
			}
		}
	}
	return 0, false
}

func intPtr(v int) *int { return &v }

func transformGatewayBatch(gatewayID string, rawRecord map[string]interface{}) ([]entities.ImportEntityRow, []entities.ImportRelationshipRow, map[string]string, error) {
	tmpl, ok := findGatewayTemplate(gatewayID)
	if !ok {
		return nil, nil, nil, fmt.Errorf("%w: unknown gateway %q", ErrInvalid, gatewayID)
	}
	if len(rawRecord) == 0 {
		return nil, nil, nil, fmt.Errorf("%w: raw gateway record is empty", ErrInvalid)
	}

	norm := map[string]string{}
	rows := []entities.ImportEntityRow{}
	rels := []entities.ImportRelationshipRow{}
	sourceID := "gateway:" + tmpl.ID

	switch gatewayID {
	case "iiv_passport_yhx":
		pinfl := entities.NormalizePINFL(strVal(rawRecord, "pinfl", "jshshir"))
		passport := entities.NormalizePassport(strVal(rawRecord, "passport", "passport_number"))
		plate := entities.NormalizePlate(strVal(rawRecord, "plate", "avtoraqam"))
		fullName := strVal(rawRecord, "full_name", "name", "label")
		if fullName == "" {
			fullName = "IIV Subyekt"
		}
		if pinfl != "" {
			norm["pinfl"] = pinfl
		}
		if passport != "" {
			norm["passport"] = passport
		}
		if plate != "" {
			norm["plate"] = plate
		}
		extID := "iiv-" + firstNonEmpty(pinfl, passport, plate, fullName)
		props := map[string]interface{}{
			"external_id": extID,
			"label":       fullName,
			"name":        fullName,
			"agency":      tmpl.Agency,
		}
		if pinfl != "" {
			props["pinfl"] = pinfl
		}
		if passport != "" {
			props["passport"] = passport
		}
		if reg := strVal(rawRecord, "region", "address"); reg != "" {
			props["address"] = reg
		}
		rows = append(rows, entities.ImportEntityRow{
			Index:          0,
			Type:           "person",
			Classification: tmpl.DefaultClassification,
			SourceID:       sourceID,
			Properties:     props,
		})
		if plate != "" {
			model := strVal(rawRecord, "vehicle_model", "model")
			if model == "" {
				model = "Transport vositasi"
			}
			rows = append(rows, entities.ImportEntityRow{
				Index:          1,
				Type:           "vehicle",
				Classification: tmpl.DefaultClassification,
				SourceID:       sourceID,
				Properties: map[string]interface{}{
					"external_id": "yhx-" + plate,
					"label":       plate + " (" + model + ")",
					"plate":       plate,
					"model":       model,
					"agency":      tmpl.Agency,
				},
			})
			rels = append(rels, entities.ImportRelationshipRow{
				FromIndex: intPtr(0),
				ToIndex:   intPtr(1),
				Type:      "registered_owner",
				Properties: map[string]interface{}{
					"source": sourceID,
				},
			})
		}

	case "dsq_soliq_egrp":
		stir := entities.NormalizeINN(strVal(rawRecord, "stir", "inn"))
		company := strVal(rawRecord, "company_name", "name", "label")
		if company == "" {
			company = "Tashkilot STIR " + stir
		}
		if stir != "" {
			norm["stir"] = stir
		}
		props := map[string]interface{}{
			"external_id": "dsq-" + firstNonEmpty(stir, company),
			"label":       company,
			"name":        company,
			"agency":      tmpl.Agency,
		}
		if stir != "" {
			props["stir"] = stir
		}
		if oked := strVal(rawRecord, "oked"); oked != "" {
			props["oked"] = oked
			norm["oked"] = oked
		}
		if acct := strVal(rawRecord, "bank_account", "account"); acct != "" {
			props["account"] = acct
		}
		rows = append(rows, entities.ImportEntityRow{
			Index:          0,
			Type:           "organization",
			Classification: tmpl.DefaultClassification,
			SourceID:       sourceID,
			Properties:     props,
		})
		dirName := strVal(rawRecord, "director_name")
		dirPinfl := entities.NormalizePINFL(strVal(rawRecord, "director_pinfl"))
		if dirPinfl != "" {
			norm["director_pinfl"] = dirPinfl
		}
		if dirName != "" || dirPinfl != "" {
			if dirName == "" {
				dirName = "Rahbar " + dirPinfl
			}
			dProps := map[string]interface{}{
				"external_id": "dsq-dir-" + firstNonEmpty(dirPinfl, dirName),
				"label":       dirName,
				"name":        dirName,
			}
			if dirPinfl != "" {
				dProps["pinfl"] = dirPinfl
			}
			rows = append(rows, entities.ImportEntityRow{
				Index:          1,
				Type:           "person",
				Classification: tmpl.DefaultClassification,
				SourceID:       sourceID,
				Properties:     dProps,
			})
			rels = append(rels, entities.ImportRelationshipRow{
				FromIndex: intPtr(1),
				ToIndex:   intPtr(0),
				Type:      "director_of",
				Properties: map[string]interface{}{
					"source": sourceID,
				},
			})
		}

	case "kadastr_ko_chmas_mulk":
		kadastr := strVal(rawRecord, "kadastr", "cadastral_number")
		addr := strVal(rawRecord, "address", "location", "label")
		if addr == "" {
			addr = "Kadastr obyekti " + kadastr
		}
		if kadastr != "" {
			norm["kadastr"] = kadastr
		}
		props := map[string]interface{}{
			"external_id": "kadastr-" + firstNonEmpty(kadastr, addr),
			"label":       addr,
			"address":     addr,
			"agency":      tmpl.Agency,
		}
		if kadastr != "" {
			props["kadastr"] = kadastr
		}
		if lat, okLat := numVal(rawRecord, "latitude", "lat"); okLat {
			props["latitude"] = lat
		}
		if lon, okLon := numVal(rawRecord, "longitude", "lon", "lng"); okLon {
			props["longitude"] = lon
		}
		rows = append(rows, entities.ImportEntityRow{
			Index:          0,
			Type:           "location",
			Classification: tmpl.DefaultClassification,
			SourceID:       sourceID,
			Properties:     props,
		})
		ownerName := strVal(rawRecord, "owner_name")
		ownerPinfl := entities.NormalizePINFL(strVal(rawRecord, "owner_pinfl"))
		if ownerPinfl != "" {
			norm["owner_pinfl"] = ownerPinfl
		}
		if ownerName != "" || ownerPinfl != "" {
			if ownerName == "" {
				ownerName = "Mulkdor " + ownerPinfl
			}
			oProps := map[string]interface{}{
				"external_id": "kadastr-owner-" + firstNonEmpty(ownerPinfl, ownerName),
				"label":       ownerName,
				"name":        ownerName,
			}
			if ownerPinfl != "" {
				oProps["pinfl"] = ownerPinfl
			}
			rows = append(rows, entities.ImportEntityRow{
				Index:          1,
				Type:           "person",
				Classification: tmpl.DefaultClassification,
				SourceID:       sourceID,
				Properties:     oProps,
			})
			rels = append(rels, entities.ImportRelationshipRow{
				FromIndex: intPtr(1),
				ToIndex:   intPtr(0),
				Type:      "owns_property",
				Properties: map[string]interface{}{
					"source": sourceID,
				},
			})
		}

	case "telecom_cdr_billing":
		caller := entities.NormalizePhone(strVal(rawRecord, "caller_phone", "phone"))
		callee := entities.NormalizePhone(strVal(rawRecord, "callee_phone"))
		imei := strVal(rawRecord, "imei")
		if caller != "" {
			norm["caller_phone"] = caller
		}
		if callee != "" {
			norm["callee_phone"] = callee
		}
		if imei != "" {
			norm["imei"] = imei
		}
		cProps := map[string]interface{}{
			"external_id": "cdr-" + firstNonEmpty(caller, imei, "unknown"),
			"label":       firstNonEmpty(caller, imei, "CDR Abonent"),
			"phone":       caller,
			"agency":      tmpl.Agency,
		}
		if imei != "" {
			cProps["imei"] = imei
		}
		if tower := strVal(rawRecord, "cell_tower"); tower != "" {
			cProps["cell_tower"] = tower
		}
		if lat, okLat := numVal(rawRecord, "latitude", "lat"); okLat {
			cProps["latitude"] = lat
		}
		if lon, okLon := numVal(rawRecord, "longitude", "lon", "lng"); okLon {
			cProps["longitude"] = lon
		}
		rows = append(rows, entities.ImportEntityRow{
			Index:          0,
			Type:           "phone",
			Classification: tmpl.DefaultClassification,
			SourceID:       sourceID,
			Properties:     cProps,
		})
		if callee != "" {
			rows = append(rows, entities.ImportEntityRow{
				Index:          1,
				Type:           "phone",
				Classification: tmpl.DefaultClassification,
				SourceID:       sourceID,
				Properties: map[string]interface{}{
					"external_id": "cdr-" + callee,
					"label":       callee,
					"phone":       callee,
				},
			})
			relProps := map[string]interface{}{"source": sourceID}
			if dur, okDur := numVal(rawRecord, "duration_sec"); okDur {
				relProps["duration_sec"] = dur
			}
			rels = append(rels, entities.ImportRelationshipRow{
				FromIndex:  intPtr(0),
				ToIndex:    intPtr(1),
				Type:       "called",
				Properties: relProps,
			})
		}

	case "osint_telegram_media":
		channel := strVal(rawRecord, "channel", "username", "source")
		if channel == "" {
			channel = "@osint_channel"
		}
		if !strings.HasPrefix(channel, "@") {
			channel = "@" + channel
		}
		norm["channel"] = channel
		phone := entities.NormalizePhone(strVal(rawRecord, "mentioned_phone", "phone"))
		if phone != "" {
			norm["mentioned_phone"] = phone
		}
		docProps := map[string]interface{}{
			"external_id": "osint-" + strings.TrimPrefix(channel, "@"),
			"label":       "OSINT " + channel,
			"channel":     channel,
			"agency":      tmpl.Agency,
		}
		if msg := strVal(rawRecord, "message_text", "text"); msg != "" {
			docProps["excerpt"] = msg
		}
		if kw := strVal(rawRecord, "keywords"); kw != "" {
			docProps["keywords"] = kw
		}
		rows = append(rows, entities.ImportEntityRow{
			Index:          0,
			Type:           "document",
			Classification: tmpl.DefaultClassification,
			SourceID:       sourceID,
			Properties:     docProps,
		})
		geo := strVal(rawRecord, "geo_mention", "location")
		if phone != "" || geo != "" {
			targetLabel := firstNonEmpty(phone, geo)
			targetType := "phone"
			if phone == "" {
				targetType = "location"
			}
			tProps := map[string]interface{}{
				"external_id": "osint-ref-" + targetLabel,
				"label":       targetLabel,
			}
			if phone != "" {
				tProps["phone"] = phone
			}
			if geo != "" {
				tProps["location"] = geo
			}
			rows = append(rows, entities.ImportEntityRow{
				Index:          1,
				Type:           targetType,
				Classification: tmpl.DefaultClassification,
				SourceID:       sourceID,
				Properties:     tProps,
			})
			rels = append(rels, entities.ImportRelationshipRow{
				FromIndex: intPtr(0),
				ToIndex:   intPtr(1),
				Type:      "mentioned_in_osint",
				Properties: map[string]interface{}{
					"source": sourceID,
				},
			})
		}
	}

	return rows, rels, norm, nil
}

// TransformGatewayPayload transforms a raw agency or OSINT payload into an ontological entity row and relationship edges.
func TransformGatewayPayload(gatewayID string, rawRecord map[string]interface{}) (entities.ImportEntityRow, []entities.ImportRelationshipRow, error) {
	rows, rels, _, err := transformGatewayBatch(gatewayID, rawRecord)
	if err != nil {
		return entities.ImportEntityRow{}, nil, err
	}
	return rows[0], rels, nil
}

// SimulateGatewayQuery generates a normalized ETL transformation preview for Air-Gapped testing of national gateways.
func SimulateGatewayQuery(gatewayID, queryValue string) (*GatewayTransformResult, error) {
	tmpl, ok := findGatewayTemplate(gatewayID)
	if !ok {
		return nil, fmt.Errorf("%w: unknown gateway %q", ErrInvalid, gatewayID)
	}
	q := strings.TrimSpace(queryValue)
	var raw map[string]interface{}

	switch gatewayID {
	case "iiv_passport_yhx":
		pinfl := entities.NormalizePINFL(q)
		if pinfl == "" {
			pinfl = "30101901234567"
		}
		plate := entities.NormalizePlate(q)
		if plate == "" || pinfl == q {
			plate = "01A777AA"
		}
		raw = map[string]interface{}{
			"pinfl":         pinfl,
			"passport":      "AA1234567",
			"full_name":     "Karimov Jasur Rustamovich",
			"plate":         plate,
			"vehicle_model": "Chevrolet Malibu 2",
			"region":        "Toshkent sh., Yunusobod tumani",
		}
	case "dsq_soliq_egrp":
		stir := entities.NormalizeINN(q)
		if stir == "" {
			stir = "201122334"
		}
		raw = map[string]interface{}{
			"stir":           stir,
			"company_name":   "O'zTransLogistika MChJ",
			"oked":           "49410",
			"bank_account":   "20208000900123456001",
			"director_name":  "Raximov Sardor Akmalovich",
			"director_pinfl": "31204850012345",
		}
	case "kadastr_ko_chmas_mulk":
		kad := q
		if kad == "" {
			kad = "10:01:00:01:02:0001"
		}
		raw = map[string]interface{}{
			"kadastr":     kad,
			"address":     "Toshkent sh., Mirzo Ulug'bek t., Buyuk Ipak Yo'li 45",
			"latitude":    41.3268,
			"longitude":   69.3292,
			"owner_name":  "Tursunov Azizbek",
			"owner_pinfl": "30508880045678",
		}
	case "telecom_cdr_billing":
		caller := entities.NormalizePhone(q)
		if caller == "" {
			caller = "+998901234567"
		}
		raw = map[string]interface{}{
			"caller_phone": caller,
			"callee_phone": "+998977654321",
			"imei":         "356938035643809",
			"cell_tower":   "BTS-TSH-0412 (Chilonzor)",
			"latitude":     41.2858,
			"longitude":    69.2036,
			"duration_sec": 248,
		}
	case "osint_telegram_media":
		ch := q
		if ch == "" {
			ch = "@toshkent_osint"
		}
		raw = map[string]interface{}{
			"channel":         ch,
			"message_text":    "Toshkent markazida shubhali yuk tashish bo'yicha ochiq xabar",
			"mentioned_phone": "+998935554433",
			"geo_mention":     "Toshkent, Chilonzor",
			"keywords":        "logistika, yuk, tranzit",
		}
	}

	rows, rels, norm, err := transformGatewayBatch(gatewayID, raw)
	if err != nil {
		return nil, err
	}
	return &GatewayTransformResult{
		GatewayID:             tmpl.ID,
		Agency:                tmpl.Agency,
		Mode:                  "air_gapped_simulation",
		Entities:              rows,
		Relationships:         rels,
		NormalizedIdentifiers: norm,
	}, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
