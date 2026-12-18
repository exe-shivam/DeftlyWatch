// Copyright 2026 Shivam Jaiswal / Deftly Solutions. Licensed under Apache-2.0.
// DeftlyWatch Phase B additions: SQLite integrity checks, online backups, and
// historical metrics export.
package store

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CheckIntegrity runs SQLite PRAGMA integrity_check and returns an error if
// the database reports any corruption.
func (s *Store) CheckIntegrity() error {
	var result string
	if err := s.db.QueryRow("PRAGMA integrity_check").Scan(&result); err != nil {
		return fmt.Errorf("store integrity check: %w", err)
	}
	if !strings.EqualFold(result, "ok") {
		return fmt.Errorf("store integrity check failed: %s", result)
	}
	return nil
}

// BackupTo creates a consistent online snapshot at destPath using SQLite VACUUM INTO.
func (s *Store) BackupTo(destPath string) error {
	if destPath == "" {
		return errors.New("backup destination path is required")
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return err
	}
	_ = os.Remove(destPath)
	_, err := s.db.Exec("VACUUM INTO ?", destPath)
	if err != nil {
		return fmt.Errorf("sqlite vacuum into backup: %w", err)
	}
	return os.Chmod(destPath, 0o600)
}

func safeCSVCell(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}

// ExportSamplesCSV exports historical resource samples for serverID as CSV with
// formula-injection neutralization.
func (s *Store) ExportSamplesCSV(serverID string) ([]byte, error) {
	rows, err := s.db.Query(
		`SELECT server_id, at, cpu, mem, disk FROM samples WHERE server_id = ? ORDER BY at ASC`,
		serverID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"server_id", "timestamp_utc", "cpu_percent", "mem_percent", "disk_percent"})
	for rows.Next() {
		var sid string
		var atNs int64
		var cpu, mem, disk float64
		if err := rows.Scan(&sid, &atNs, &cpu, &mem, &disk); err != nil {
			return nil, err
		}
		_ = w.Write([]string{
			safeCSVCell(sid),
			time.Unix(0, atNs).UTC().Format(time.RFC3339),
			fmt.Sprintf("%.2f", cpu),
			fmt.Sprintf("%.2f", mem),
			fmt.Sprintf("%.2f", disk),
		})
	}
	w.Flush()
	return buf.Bytes(), rows.Err()
}

// ExportServersJSON exports all current server summaries as indented JSON.
func (s *Store) ExportServersJSON() ([]byte, error) {
	servers := s.List()
	return json.MarshalIndent(servers, "", "  ")
}
