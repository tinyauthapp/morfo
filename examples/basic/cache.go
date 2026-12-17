package main

import (
	"sync"
	"time"

	"github.com/tinyauthapp/morfo"
)

// An extremely simple implementation of an in-memory
// store that implements the required Morfo interface.
// If you are interested in a more feature-rich one,
// either use Redis or https://github.com/tinyauthapp/tinyauth/blob/main/pkg/cache/cache_store.go

type cacheEntry struct {
	expiresAt time.Time
	bytes     []byte
}

type cache struct {
	kv map[string]cacheEntry
	mu sync.RWMutex
}

func newCache() *cache {
	return &cache{
		kv: make(map[string]cacheEntry),
	}
}

func (c *cache) getCallback(k string) []byte {
	v, ok := c.kv[k]
	if !ok {
		return nil
	}
	if time.Now().After(v.expiresAt) {
		delete(c.kv, k)
		return nil
	}
	return v.bytes
}

func (c *cache) Store(k string, v []byte, ttl time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.kv[k] = cacheEntry{
		expiresAt: time.Now().Add(ttl),
		bytes:     v,
	}
	return nil
}

func (c *cache) Load(k string) ([]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	v := c.getCallback(k)
	if v == nil {
		return nil, morfo.CacheErrorNotFound
	}
	return v, nil
}

func (c *cache) Delete(k string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.kv, k)
	return nil
}

func (c *cache) Consume(k string) ([]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	bytes := c.getCallback(k)
	if bytes == nil {
		return nil, morfo.CacheErrorNotFound
	}
	delete(c.kv, k)
	return bytes, nil
}
