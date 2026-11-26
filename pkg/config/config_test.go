package config

import (
	"reflect"
	"testing"
)

func TestEnvironmentOnlyConfiguration(t *testing.T) {
	t.Setenv("ENVIRONMENT", "development")
	t.Setenv("SMTP_HOST", "mail.example.test")
	t.Setenv("SMTP_USERNAME", "mailer")
	t.Setenv("SMTP_PASSWORD", "test-only")
	t.Setenv("SMTP_FROM", "app@example.test")
	t.Setenv("ANTHROPIC_API_KEY", "test-key")
	t.Setenv("SEED_ADMIN_PASSWORD", "test-admin-password")
	t.Setenv("CORS_ORIGINS", "http://localhost:3000, http://localhost:3001")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SMTPHost != "mail.example.test" || cfg.SMTPUsername != "mailer" || cfg.SMTPPassword != "test-only" || cfg.SMTPFrom != "app@example.test" || cfg.AnthropicAPIKey != "test-key" || cfg.SeedAdminPassword != "test-admin-password" {
		t.Fatal("environment-only settings were not loaded")
	}
	want := []string{"http://localhost:3000", "http://localhost:3001"}
	if !reflect.DeepEqual(cfg.CORSOrigins, want) {
		t.Fatalf("origins = %v; want %v", cfg.CORSOrigins, want)
	}
}

func TestIsWeakSecret(t *testing.T) {
	weak := []string{
		"short",
		"default-secret-change-in-production-32chars",
		"anything-with-change-in-production-here",
	}
	for _, s := range weak {
		if !isWeakSecret(s) {
			t.Errorf("expected %q to be weak", s)
		}
	}
	strong := "76bbd9482b67ec3acef969d88451245b100eb818ee6fa8bf212fc82d776374b1"
	if isWeakSecret(strong) {
		t.Errorf("expected %q to be strong", strong)
	}
}

func TestIsProduction(t *testing.T) {
	if !(&Config{Environment: "production"}).IsProduction() {
		t.Error("production should be production")
	}
	if !(&Config{Environment: "PROD"}).IsProduction() {
		t.Error("PROD should be production")
	}
	if (&Config{Environment: "development"}).IsProduction() {
		t.Error("development is not production")
	}
}
