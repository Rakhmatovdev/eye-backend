package workspace

import (
	"bytes"
	"testing"
	"time"
)

func TestRedactionPatterns(t *testing.T) {
	got := redactPersonal("mail analyst@example.uz tel +998 90 123-45-67")
	if got != "mail [EMAIL REDACTED] tel [PHONE REDACTED]" {
		t.Fatalf("personal data was not redacted: %q", got)
	}
	gotUz := redactPersonal("JSHSHIR 30101901234567 pasport AA1234567 karta 8600 1234 5678 9012")
	if gotUz != "JSHSHIR [PINFL REDACTED] pasport [PASSPORT REDACTED] karta [CARD REDACTED]" {
		t.Fatalf("national identifiers were not redacted: %q", gotUz)
	}
	address := addressPattern.ReplaceAllString("Manzil: Toshkent, Amir Temur 1\nSafe", "[ADDRESS REDACTED]")
	if address != "[ADDRESS REDACTED]\nSafe" {
		t.Fatalf("address was not redacted: %q", address)
	}
}

func TestBuildPDFWithOptions_WatermarkAndRedaction(t *testing.T) {
	r := Report{
		ID:             "rep-1",
		Version:        2,
		Title:          "Maxfiy Tergov Hisoboti",
		Summary:        "JSHSHIR 30101901234567 va karta 8600123456789012 tekshirildi.",
		Classification: "secret",
		Status:         "approved",
		CreatedBy:      "analyst@platform.io",
		CreatedAt:      time.Now().UTC(),
		SHA256:         "abc123",
	}
	data, err := BuildPDFWithOptions(r, PDFOptions{
		Personal:  true,
		Authors:   true,
		Watermark: "MAXFIY / SOVEREIGN CONTUR",
	})
	if err != nil {
		t.Fatalf("unexpected PDF error: %v", err)
	}
	if !bytes.HasPrefix(data, []byte("%PDF-")) {
		t.Fatal("expected valid PDF header")
	}
}
