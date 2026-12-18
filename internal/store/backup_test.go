package store

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jsdosanj/lookout/internal/collect"
)

func TestStoreIntegrityBackupAndExport(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "watch.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.Save(&collect.Report{
		CollectedAt: time.Now().UTC(),
		Host:        collect.Host{Hostname: "api-01"},
		Specs: collect.Specs{
			CPUPercent: 42.5,
			MemTotalMB: 1000,
			MemUsedMB:  500,
			Disks:      []collect.Disk{{Mount: "/", TotalMB: 1000, UsedMB: 250}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.CheckIntegrity(); err != nil {
		t.Fatalf("CheckIntegrity: %v", err)
	}

	backupPath := filepath.Join(dir, "backups", "watch-backup.db")
	if err := st.BackupTo(backupPath); err != nil {
		t.Fatalf("BackupTo: %v", err)
	}

	restored, err := Open(backupPath)
	if err != nil {
		t.Fatalf("reopen backup: %v", err)
	}
	defer restored.Close()
	if err := restored.CheckIntegrity(); err != nil {
		t.Fatalf("restored CheckIntegrity: %v", err)
	}
	if len(restored.List()) != 1 || restored.List()[0].ID != "api-01" {
		t.Fatalf("expected api-01 in restored backup")
	}

	csvBytes, err := restored.ExportSamplesCSV("api-01")
	if err != nil {
		t.Fatalf("ExportSamplesCSV: %v", err)
	}
	if !strings.Contains(string(csvBytes), "api-01") || !strings.Contains(string(csvBytes), "42.50") {
		t.Fatalf("unexpected CSV export: %s", string(csvBytes))
	}

	if safeCSVCell("=SUM(A1)") != "'=SUM(A1)" {
		t.Fatal("expected CSV formula neutralization")
	}
}
