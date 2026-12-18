package incident

import (
	"path/filepath"
	"testing"
	"time"
)

func TestIncidentDedupeEscalateAndTimeline(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	inc1, created, err := st.OpenOrDedupe("disk-crit", "db-01", "critical", "Disk / at 94%", "engine")
	if err != nil || !created {
		t.Fatalf("expected new incident, created=%v err=%v", created, err)
	}

	// Duplicate open incident on same (ruleID, server) must dedupe
	inc2, created2, err := st.OpenOrDedupe("disk-crit", "db-01", "critical", "Disk / at 95%", "engine")
	if err != nil || created2 || inc2.ID != inc1.ID {
		t.Fatalf("expected deduped incident, created=%v id1=%s id2=%s err=%v", created2, inc1.ID, inc2.ID, err)
	}

	if _, err := st.Transition(inc1.ID, "acknowledged", "shivam", "Investigating log growth", 0); err != nil {
		t.Fatalf("ack: %v", err)
	}
	esc, err := st.Escalate(inc1.ID, "oncall-bot", "sre-lead", "Paged tier-2")
	if err != nil || esc.EscalationLevel != 1 || esc.AssignedTo != "sre-lead" {
		t.Fatalf("escalate failed: %+v err=%v", esc, err)
	}
	res, err := st.Transition(inc1.ID, "resolved", "sre-lead", "Truncated old journals", 0)
	if err != nil || res.Status != "resolved" || res.ResolvedAt == nil {
		t.Fatalf("resolve failed: %+v err=%v", res, err)
	}

	if _, err := st.Transition(inc1.ID, "snoozed", "shivam", "Invalid", time.Hour); err == nil {
		t.Fatal("expected transition on resolved incident to fail")
	}

	tl, err := st.Timeline(inc1.ID)
	if err != nil || len(tl) != 4 {
		t.Fatalf("expected 4 timeline events, got %d err=%v", len(tl), err)
	}
}
