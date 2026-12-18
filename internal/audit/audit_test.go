package audit

import (
	"path/filepath"
	"testing"
)

func TestAuditRecordRedactionAndFilter(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	err = l.Record(Event{
		Actor:        "shivam@deftly.solutions",
		Action:       "agent.enroll",
		ResourceType: "agent",
		ResourceID:   "agent-1",
		Status:       "ok",
		IPAddress:    "127.0.0.1",
		Detail: map[string]string{
			"hostname":    "web-01",
			"agent_token": "super-secret-raw-token",
		},
	})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}

	events, err := l.List(50, "agent.enroll", "")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].Detail["agent_token"] != "[REDACTED]" {
		t.Fatalf("expected secret redaction, got %q", events[0].Detail["agent_token"])
	}
	if events[0].Detail["hostname"] != "web-01" {
		t.Fatalf("expected hostname preserved, got %q", events[0].Detail["hostname"])
	}
}
