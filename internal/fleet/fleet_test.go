package fleet

import (
	"path/filepath"
	"testing"
)

func TestFleetGroupingSearchAndSummary(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "fleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.UpsertHostMeta(HostMeta{
		Hostname:    "web-01",
		GroupName:   "edge",
		Environment: "production",
		Labels:      map[string]string{"region": "us-east", "tier": "frontend"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertHostMeta(HostMeta{
		Hostname:    "db-01",
		GroupName:   "data",
		Environment: "staging",
		Labels:      map[string]string{"engine": "postgres"},
	}); err != nil {
		t.Fatal(err)
	}

	hosts := []HostSnapshot{
		{Hostname: "web-01", Status: "ok", OS: "ubuntu"},
		{Hostname: "db-01", Status: "warning", OS: "debian"},
		{Hostname: "worker-01", Status: "critical", OS: "alpine"},
	}

	filtered, err := st.FilterHosts(hosts, "tier=frontend", "edge", "production")
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered) != 1 || filtered[0].Hostname != "web-01" {
		t.Fatalf("unexpected filter result: %+v", filtered)
	}

	sum, err := st.Summarize(hosts)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Total != 3 || sum.OK != 1 || sum.Warning != 1 || sum.Critical != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	if sum.ByGroup["edge"] != 1 || sum.ByGroup["default"] != 1 {
		t.Fatalf("unexpected group counts: %+v", sum.ByGroup)
	}
}
