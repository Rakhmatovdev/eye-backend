package cache_test

import (
	"testing"
	"time"

	"intelligence-platform/pkg/cache"
)

func TestTTLCache_GetSet(t *testing.T) {
	c := cache.NewTTLCache[string](time.Minute)
	c.Set("key1", "val1", 500*time.Millisecond)

	val, ok := c.Get("key1")
	if !ok || val != "val1" {
		t.Fatalf("expected val1, got %v (ok=%v)", val, ok)
	}

	time.Sleep(600 * time.Millisecond)
	_, ok = c.Get("key1")
	if ok {
		t.Fatal("expected item to expire, but still found")
	}
}

func TestTTLCache_DeleteAndClear(t *testing.T) {
	c := cache.NewTTLCache[int](0)
	c.Set("a", 100, time.Hour)
	c.Set("b", 200, time.Hour)

	c.Delete("a")
	if _, ok := c.Get("a"); ok {
		t.Fatal("expected 'a' to be deleted")
	}

	c.Clear()
	if _, ok := c.Get("b"); ok {
		t.Fatal("expected 'b' to be cleared")
	}
}
