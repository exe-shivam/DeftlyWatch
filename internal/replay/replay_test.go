package replay

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestGuardRejectsReplaysAndStaleTimestamps(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	g := NewGuard(5*time.Minute, 100)
	g.nowFn = func() time.Time { return now }

	ts := fmt.Sprintf("%d", now.Unix())
	if err := g.Validate("agent-1", ts, "nonce-abc12345"); err != nil {
		t.Fatalf("expected fresh request to pass: %v", err)
	}

	// Replayed nonce must fail
	if err := g.Validate("agent-1", ts, "nonce-abc12345"); err == nil {
		t.Fatal("expected replayed nonce to fail")
	}

	// Different agent scope with same nonce is allowed
	if err := g.Validate("agent-2", ts, "nonce-abc12345"); err != nil {
		t.Fatalf("expected different scope to pass: %v", err)
	}

	// Stale timestamp (> 5m old) rejected
	staleTS := now.Add(-6 * time.Minute).Format(time.RFC3339)
	if err := g.Validate("agent-1", staleTS, "nonce-stale123"); err == nil {
		t.Fatal("expected stale timestamp to fail")
	}

	// Future timestamp (> 5m ahead) rejected
	futureTS := now.Add(6 * time.Minute).Format(time.RFC3339)
	if err := g.Validate("agent-1", futureTS, "nonce-future12"); err == nil {
		t.Fatal("expected future timestamp to fail")
	}

	// Concurrent validations remain race-free
	var wg sync.WaitGroup
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_ = g.Validate("agent-conc", ts, fmt.Sprintf("nonce-conc-%04d", idx))
		}(i)
	}
	wg.Wait()
}
