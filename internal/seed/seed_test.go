package seed

import "testing"

func TestShouldSeedDemoUsers(t *testing.T) {
	cases := []struct {
		name             string
		isProduction     bool
		seedDemoUsersEnv bool
		want             bool
	}{
		{"dev, env unset", false, false, true},
		{"dev, env true", false, true, true},
		{"production, env unset", true, false, false},
		{"production, env true", true, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := shouldSeedDemoUsers(c.isProduction, c.seedDemoUsersEnv); got != c.want {
				t.Errorf("shouldSeedDemoUsers(%v, %v) = %v, want %v", c.isProduction, c.seedDemoUsersEnv, got, c.want)
			}
		})
	}
}

func TestResolveAdminPassword(t *testing.T) {
	if got := resolveAdminPassword(""); got != "Admin123!" {
		t.Errorf("expected default demo password when override is empty, got %q", got)
	}
	if got := resolveAdminPassword("Sup3r$ecretOverride"); got != "Sup3r$ecretOverride" {
		t.Errorf("expected override to win, got %q", got)
	}
}
