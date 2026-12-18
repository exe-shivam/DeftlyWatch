// Package replay protects ingestion endpoints against captured request replays
// using a bounded timestamp-skew window and a thread-safe TTL nonce cache.
//
// Copyright 2026 Shivam Jaiswal / Deftly Solutions. Licensed under Apache-2.0.
package replay

import (
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"
)

const (
	// HeaderTimestamp is the request header carrying RFC3339 or Unix seconds.
	HeaderTimestamp = "X-DeftlyWatch-Timestamp"
	// HeaderNonce is the request header carrying a per-request unique nonce.
	HeaderNonce = "X-DeftlyWatch-Nonce"

	defaultMaxSkew    = 5 * time.Minute
	defaultMaxEntries = 50_000
)

// Guard tracks recently seen nonces within a configurable clock-skew window.
type Guard struct {
	mu         sync.Mutex
	maxSkew    time.Duration
	maxEntries int
	seen       map[string]time.Time
	nowFn      func() time.Time
}

// NewGuard constructs a replay Guard with sane defaults.
func NewGuard(maxSkew time.Duration, maxEntries int) *Guard {
	if maxSkew <= 0 {
		maxSkew = defaultMaxSkew
	}
	if maxEntries <= 0 {
		maxEntries = defaultMaxEntries
	}
	return &Guard{
		maxSkew:    maxSkew,
		maxEntries: maxEntries,
		seen:       make(map[string]time.Time),
		nowFn:      time.Now,
	}
}

// Validate verifies timestamp freshness and nonce uniqueness for a scoped key
// (e.g., agentID + ":" + nonce).
func (g *Guard) Validate(scope, timestampRaw, nonce string) error {
	if timestampRaw == "" || nonce == "" {
		return errors.New("replay: missing timestamp or nonce header")
	}
	if len(nonce) < 8 || len(nonce) > 128 {
		return errors.New("replay: invalid nonce length")
	}
	ts, err := parseTimestamp(timestampRaw)
	if err != nil {
		return err
	}

	now := g.nowFn().UTC()
	skew := now.Sub(ts)
	if skew < 0 {
		skew = -skew
	}
	if skew > g.maxSkew {
		return fmt.Errorf("replay: timestamp outside allowed skew (%s)", g.maxSkew)
	}

	key := scope + "|" + nonce
	g.mu.Lock()
	defer g.mu.Unlock()

	g.pruneLocked(now)
	if _, exists := g.seen[key]; exists {
		return errors.New("replay: duplicate nonce detected")
	}
	if len(g.seen) >= g.maxEntries {
		// Evict oldest half when full so memory stays strictly bounded.
		target := len(g.seen) / 2
		for k := range g.seen {
			delete(g.seen, k)
			if len(g.seen) <= target {
				break
			}
		}
	}
	g.seen[key] = now.Add(g.maxSkew)
	return nil
}

func (g *Guard) pruneLocked(now time.Time) {
	for k, exp := range g.seen {
		if !now.Before(exp) {
			delete(g.seen, k)
		}
	}
}

func parseTimestamp(raw string) (time.Time, error) {
	if unixSec, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return time.Unix(unixSec, 0).UTC(), nil
	}
	if ts, err := time.Parse(time.RFC3339, raw); err == nil {
		return ts.UTC(), nil
	}
	return time.Time{}, errors.New("replay: invalid timestamp format (expected Unix seconds or RFC3339)")
}
