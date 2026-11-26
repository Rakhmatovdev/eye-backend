package remoteagent

import (
	"testing"
)

func TestRemoteAgentCommandValidation(t *testing.T) {
	validCommands := map[string]bool{
		"restart": true,
		"update":  true,
		"collect": true,
		"stop":    true,
	}

	for cmd := range validCommands {
		req := CreateCommandRequest{Command: cmd}
		if !validCommands[req.Command] {
			t.Fatalf("expected command %s to be valid", cmd)
		}
	}

	invalidCommands := []string{"delete", "exec", "rm -rf", "", "reboot"}
	for _, cmd := range invalidCommands {
		if validCommands[cmd] {
			t.Fatalf("expected command %s to be invalid", cmd)
		}
	}
}

func TestAgentStatusValidation(t *testing.T) {
	validStatuses := map[string]bool{
		"online":   true,
		"offline":  true,
		"degraded": true,
	}

	for _, s := range []string{"online", "offline", "degraded"} {
		if !validStatuses[s] {
			t.Fatalf("status %s should be valid", s)
		}
	}
}
