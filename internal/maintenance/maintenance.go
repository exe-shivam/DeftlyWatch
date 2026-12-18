// Package maintenance manages scheduled maintenance windows that silence
// alert notifications during planned infrastructure work.
//
// Copyright 2026 Shivam Jaiswal / Deftly Solutions. Licensed under Apache-2.0.
package maintenance

import (
	"database/sql"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS dw_maintenance_windows (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  targets_json TEXT NOT NULL,
  starts_at TEXT NOT NULL,
  ends_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dw_maint_window ON dw_maintenance_windows(starts_at, ends_at);
`

// Window represents a scheduled maintenance window.
type Window struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Reason    string    `json:"reason,omitempty"`
	Targets   []string  `json:"targets"` // hostnames, group:<name>, or "*"
	StartsAt  time.Time `json:"starts_at"`
	EndsAt    time.Time `json:"ends_at"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// Store persists maintenance windows in SQLite.
type Store struct {
	mu sync.Mutex
	db *sql.DB
}

// Open opens or initializes the maintenance window table.
func Open(dbPath string) (*Store, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close closes the database handle.
func (s *Store) Close() error { return s.db.Close() }

// Create validates and persists a maintenance window.
func (s *Store) Create(w Window) (*Window, error) {
	if w.Title == "" {
		return nil, errors.New("maintenance title is required")
	}
	if !w.EndsAt.After(w.StartsAt) {
		return nil, errors.New("maintenance ends_at must be after starts_at")
	}
	if len(w.Targets) == 0 {
		w.Targets = []string{"*"}
	}
	if w.ID == "" {
		w.ID = uuid.NewString()
	}
	if w.CreatedAt.IsZero() {
		w.CreatedAt = time.Now().UTC()
	}
	targetsRaw, _ := json.Marshal(w.Targets)

	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(
		`INSERT INTO dw_maintenance_windows (id, title, reason, targets_json, starts_at, ends_at, created_by, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		w.ID, w.Title, w.Reason, string(targetsRaw),
		w.StartsAt.UTC().Format(time.RFC3339),
		w.EndsAt.UTC().Format(time.RFC3339),
		w.CreatedBy,
		w.CreatedAt.UTC().Format(time.RFC3339),
	)
	if err != nil {
		return nil, err
	}
	return &w, nil
}

// List returns all scheduled maintenance windows ordered by start time descending.
func (s *Store) List() ([]Window, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT id, title, reason, targets_json, starts_at, ends_at, created_by, created_at
		 FROM dw_maintenance_windows ORDER BY starts_at DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Window
	for rows.Next() {
		var w Window
		var tRaw, sRaw, eRaw, cRaw string
		if err := rows.Scan(&w.ID, &w.Title, &w.Reason, &tRaw, &sRaw, &eRaw, &w.CreatedBy, &cRaw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(tRaw), &w.Targets)
		w.StartsAt, _ = time.Parse(time.RFC3339, sRaw)
		w.EndsAt, _ = time.Parse(time.RFC3339, eRaw)
		w.CreatedAt, _ = time.Parse(time.RFC3339, cRaw)
		out = append(out, w)
	}
	return out, rows.Err()
}

// Delete removes a maintenance window by ID.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM dw_maintenance_windows WHERE id = ?`, id)
	return err
}

// IsSilenced returns true and the matching Window if hostname or any of its groups
// fall within an active maintenance window at now.
func (s *Store) IsSilenced(hostname string, groups []string, now time.Time) (bool, *Window, error) {
	windows, err := s.List()
	if err != nil {
		return false, nil, err
	}
	nowUTC := now.UTC()
	groupSet := make(map[string]bool, len(groups))
	for _, g := range groups {
		groupSet["group:"+g] = true
	}
	for i := range windows {
		w := &windows[i]
		if nowUTC.Before(w.StartsAt) || !nowUTC.Before(w.EndsAt) {
			continue
		}
		for _, t := range w.Targets {
			if t == "*" || t == hostname || groupSet[t] {
				return true, w, nil
			}
		}
	}
	return false, nil, nil
}
