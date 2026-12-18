package maintenance

import (
	"path/filepath"
	"testing"
	"time"
)

func TestMaintenanceWindowSilencing(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "maint.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	if _, err := st.Create(Window{
		Title:     "Bad Window",
		StartsAt:  now,
		EndsAt:    now.Add(-1 * time.Hour),
		CreatedBy: "admin",
	}); err == nil {
		t.Fatal("expected invalid window range to fail")
	}

	w, err := st.Create(Window{
		Title:     "Kernel Patching",
		Reason:    "Monthly security reboot",
		Targets:   []string{"web-01", "group:prod-db"},
		StartsAt:  now.Add(-10 * time.Minute),
		EndsAt:    now.Add(50 * time.Minute),
		CreatedBy: "shivam",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if ok, _, err := st.IsSilenced("web-01", nil, now); err != nil || !ok {
		t.Fatalf("expected web-01 to be silenced, ok=%v err=%v", ok, err)
	}
	if ok, _, err := st.IsSilenced("db-99", []string{"prod-db"}, now); err != nil || !ok {
		t.Fatalf("expected group:prod-db to be silenced, ok=%v err=%v", ok, err)
	}
	if ok, _, err := st.IsSilenced("cache-01", []string{"staging"}, now); err != nil || ok {
		t.Fatalf("expected cache-01 NOT to be silenced, ok=%v err=%v", ok, err)
	}
	if ok, _, err := st.IsSilenced("web-01", nil, now.Add(2*time.Hour)); err != nil || ok {
		t.Fatalf("expected expired window NOT to silence")
	}

	if err := st.Delete(w.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if ok, _, _ := st.IsSilenced("web-01", nil, now); ok {
		t.Fatal("expected deleted window NOT to silence")
	}
}
