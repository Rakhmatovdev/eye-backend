package realtime

import (
	"net/http"
	"testing"
)

// TestCheckOrigin covers the WS upgrader's origin gate directly (rather than
// through a real HTTP upgrade), since it's the piece that closes the
// cross-site-WS-hijack risk that implicit cookie auth introduces (see
// ConfigureOrigins's doc comment).
func TestCheckOrigin(t *testing.T) {
	ConfigureOrigins([]string{"https://app.example.com"}, false)
	t.Cleanup(func() { ConfigureOrigins(nil, false) })

	newReq := func(origin string) *http.Request {
		req, _ := http.NewRequest(http.MethodGet, "/ws", nil)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		return req
	}

	if !upgrader.CheckOrigin(newReq("https://app.example.com")) {
		t.Fatal("expected an allowlisted origin to be accepted")
	}
	if upgrader.CheckOrigin(newReq("https://evil.example.com")) {
		t.Fatal("expected a non-allowlisted origin to be rejected")
	}
	if upgrader.CheckOrigin(newReq("")) {
		t.Fatal("expected a missing Origin header to be rejected (fail closed)")
	}
}

func TestCheckOriginAllowsPrivateNetworksWhenConfigured(t *testing.T) {
	ConfigureOrigins([]string{"https://app.example.com"}, true)
	t.Cleanup(func() { ConfigureOrigins(nil, false) })

	req, _ := http.NewRequest(http.MethodGet, "/ws", nil)
	req.Header.Set("Origin", "http://localhost:5173")

	if !upgrader.CheckOrigin(req) {
		t.Fatal("expected a localhost origin to be accepted when private networks are allowed")
	}
}
