package cache

import (
	"sync"
	"time"
)

type cacheItem[T any] struct {
	value      T
	expiration time.Time
}

// TTLCache is a thread-safe, generic in-memory cache with expiration.
// Designed for high-frequency lookup operations (e.g., RBAC permissions,
// carrier metadata, system configurations) to reduce database load.
type TTLCache[T any] struct {
	mu    sync.RWMutex
	items map[string]cacheItem[T]
}

func NewTTLCache[T any](sweepInterval time.Duration) *TTLCache[T] {
	c := &TTLCache[T]{
		items: make(map[string]cacheItem[T]),
	}
	if sweepInterval > 0 {
		go func() {
			ticker := time.NewTicker(sweepInterval)
			defer ticker.Stop()
			for range ticker.C {
				c.sweep()
			}
		}()
	}
	return c
}

// Get returns the cached item if present and not expired.
func (c *TTLCache[T]) Get(key string) (T, bool) {
	c.mu.RLock()
	item, ok := c.items[key]
	c.mu.RUnlock()

	if !ok {
		var zero T
		return zero, false
	}
	if time.Now().After(item.expiration) {
		var zero T
		return zero, false
	}
	return item.value, true
}

// Set inserts or updates an item with a time-to-live.
func (c *TTLCache[T]) Set(key string, val T, ttl time.Duration) {
	c.mu.Lock()
	c.items[key] = cacheItem[T]{
		value:      val,
		expiration: time.Now().Add(ttl),
	}
	c.mu.Unlock()
}

// Delete removes an item from the cache.
func (c *TTLCache[T]) Delete(key string) {
	c.mu.Lock()
	delete(c.items, key)
	c.mu.Unlock()
}

// Clear flushes all cached entries.
func (c *TTLCache[T]) Clear() {
	c.mu.Lock()
	c.items = make(map[string]cacheItem[T])
	c.mu.Unlock()
}

func (c *TTLCache[T]) sweep() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for k, item := range c.items {
		if now.After(item.expiration) {
			delete(c.items, k)
		}
	}
}
