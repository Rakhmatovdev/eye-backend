package collaboration

import (
	"testing"
)

func TestWarRoomPresence(t *testing.T) {
	svc := NewWarRoomService(nil, nil)
	svc.UpdatePresence("case_123", UserPresence{
		UserID:   "usr_analyst1",
		UserName: "Aliyev A.",
		CursorX:  120.5,
		CursorY:  340.0,
	})

	users := svc.GetLivePresence("case_123")
	if len(users) != 1 {
		t.Fatalf("expected 1 active user in presence, got %d", len(users))
	}
	if users[0].UserName != "Aliyev A." {
		t.Fatalf("expected name Aliyev A., got %s", users[0].UserName)
	}

	// Empty case
	empty := svc.GetLivePresence("case_other")
	if len(empty) != 0 {
		t.Fatalf("expected 0 active users for empty case, got %d", len(empty))
	}
}
