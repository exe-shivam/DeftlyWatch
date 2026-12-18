// Package incident provides durable SQLite incident lifecycle management,
// duplicate incident prevention, escalation policies, and immutable timelines.
//
// Copyright 2026 Shivam Jaiswal / Deftly Solutions. Licensed under Apache-2.0.
package incident

import (
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS dw_incidents (
  id TEXT PRIMARY KEY,
  rule_id TEXT NOT NULL,
  server TEXT NOT NULL,
  severity TEXT NOT NULL,
  status TEXT NOT NULL, -- open | acknowledged | snoozed | resolved
  summary TEXT NOT NULL,
  assigned_to TEXT NOT NULL DEFAULT '',
  escalation_level INTEGER NOT NULL DEFAULT 0,
  snoozed_until TEXT,
  opened_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  resolved_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_dw_inc_open ON dw_incidents(rule_id, server, status);

CREATE TABLE IF NOT EXISTS dw_incident_events (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES dw_incidents(id) ON DELETE CASCADE,
  actor TEXT NOT NULL,
  event_type TEXT NOT NULL,
  note TEXT NOT NULL,
  created_at TEXT NOT NULL
);
`

// Incident represents one tracked operational incident.
type Incident struct {
	ID              string     `json:"id"`
	RuleID          string     `json:"rule_id"`
	Server          string     `json:"server"`
	Severity        string     `json:"severity"`
	Status          string     `json:"status"`
	Summary         string     `json:"summary"`
	AssignedTo      string     `json:"assigned_to,omitempty"`
	EscalationLevel int        `json:"escalation_level"`
	SnoozedUntil    *time.Time `json:"snoozed_until,omitempty"`
	OpenedAt        time.Time  `json:"opened_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
	ResolvedAt      *time.Time `json:"resolved_at,omitempty"`
}

// TimelineEvent is one immutable entry in an incident's timeline.
type TimelineEvent struct {
	ID         string    `json:"id"`
	IncidentID string    `json:"incident_id"`
	Actor      string    `json:"actor"`
	EventType  string    `json:"event_type"`
	Note       string    `json:"note"`
	CreatedAt  time.Time `json:"created_at"`
}

// Store persists incidents and timeline events in SQLite.
type Store struct {
	mu sync.Mutex
	db *sql.DB
}

// Open opens or initializes the incident tables.
func Open(dbPath string) (*Store, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA foreign_keys = ON;"); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close closes the database handle.
func (s *Store) Close() error { return s.db.Close() }

// OpenOrDedupe creates a new open incident for (ruleID, server) unless a
// non-resolved incident already exists, in which case it updates the existing
// incident without creating a duplicate.
func (s *Store) OpenOrDedupe(ruleID, server, severity, summary, actor string) (*Incident, bool, error) {
	if ruleID == "" || server == "" || summary == "" {
		return nil, false, errors.New("incident: ruleID, server, and summary are required")
	}
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)

	s.mu.Lock()
	defer s.mu.Unlock()

	var existingID string
	err := s.db.QueryRow(
		`SELECT id FROM dw_incidents WHERE rule_id = ? AND server = ? AND status != 'resolved' LIMIT 1`,
		ruleID, server,
	).Scan(&existingID)
	if err == nil && existingID != "" {
		_, _ = s.db.Exec(
			`UPDATE dw_incidents SET severity = ?, summary = ?, updated_at = ? WHERE id = ?`,
			severity, summary, nowStr, existingID,
		)
		inc, gerr := s.getLocked(existingID)
		return inc, false, gerr
	}

	id := uuid.NewString()
	_, err = s.db.Exec(
		`INSERT INTO dw_incidents (id, rule_id, server, severity, status, summary, opened_at, updated_at)
		 VALUES (?, ?, ?, ?, 'open', ?, ?, ?)`,
		id, ruleID, server, severity, summary, nowStr, nowStr,
	)
	if err != nil {
		return nil, false, err
	}
	_, _ = s.db.Exec(
		`INSERT INTO dw_incident_events (id, incident_id, actor, event_type, note, created_at)
		 VALUES (?, ?, ?, 'opened', ?, ?)`,
		uuid.NewString(), id, actor, summary, nowStr,
	)
	inc, gerr := s.getLocked(id)
	return inc, true, gerr
}

// Transition updates an incident status (acknowledged | snoozed | resolved) and
// appends an immutable timeline event.
func (s *Store) Transition(id, toStatus, actor, note string, snoozeFor time.Duration) (*Incident, error) {
	switch toStatus {
	case "acknowledged", "snoozed", "resolved":
	default:
		return nil, fmt.Errorf("incident: invalid status %q", toStatus)
	}
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)

	s.mu.Lock()
	defer s.mu.Unlock()

	inc, err := s.getLocked(id)
	if err != nil {
		return nil, err
	}
	if inc.Status == "resolved" {
		return nil, errors.New("incident: already resolved")
	}

	var snoozeStr sql.NullString
	var resolvedStr sql.NullString
	if toStatus == "snoozed" {
		if snoozeFor <= 0 {
			snoozeFor = time.Hour
		}
		snoozeStr = sql.NullString{String: now.Add(snoozeFor).Format(time.RFC3339Nano), Valid: true}
	}
	if toStatus == "resolved" {
		resolvedStr = sql.NullString{String: nowStr, Valid: true}
	}

	_, err = s.db.Exec(
		`UPDATE dw_incidents SET status = ?, snoozed_until = ?, resolved_at = COALESCE(?, resolved_at), updated_at = ? WHERE id = ?`,
		toStatus, snoozeStr, resolvedStr, nowStr, id,
	)
	if err != nil {
		return nil, err
	}
	_, _ = s.db.Exec(
		`INSERT INTO dw_incident_events (id, incident_id, actor, event_type, note, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		uuid.NewString(), id, actor, toStatus, note, nowStr,
	)
	return s.getLocked(id)
}

// Escalate increments the escalation level and records a timeline note.
func (s *Store) Escalate(id, actor, assignTo, note string) (*Incident, error) {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.getLocked(id); err != nil {
		return nil, err
	}
	_, err := s.db.Exec(
		`UPDATE dw_incidents SET escalation_level = escalation_level + 1, assigned_to = COALESCE(NULLIF(?, ''), assigned_to), updated_at = ? WHERE id = ?`,
		assignTo, nowStr, id,
	)
	if err != nil {
		return nil, err
	}
	_, _ = s.db.Exec(
		`INSERT INTO dw_incident_events (id, incident_id, actor, event_type, note, created_at)
		 VALUES (?, ?, ?, 'escalated', ?, ?)`,
		uuid.NewString(), id, actor, note, nowStr,
	)
	return s.getLocked(id)
}

// List returns incidents filtered optionally by status.
func (s *Store) List(statusFilter string) ([]Incident, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := `SELECT id, rule_id, server, severity, status, summary, assigned_to, escalation_level, snoozed_until, opened_at, updated_at, resolved_at FROM dw_incidents`
	var args []any
	if statusFilter != "" {
		q += ` WHERE status = ?`
		args = append(args, statusFilter)
	}
	q += ` ORDER BY updated_at DESC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Incident
	for rows.Next() {
		inc, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *inc)
	}
	return out, rows.Err()
}

// Timeline returns the chronological events for an incident.
func (s *Store) Timeline(incidentID string) ([]TimelineEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT id, incident_id, actor, event_type, note, created_at FROM dw_incident_events WHERE incident_id = ? ORDER BY created_at ASC`,
		incidentID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TimelineEvent
	for rows.Next() {
		var ev TimelineEvent
		var ts string
		if err := rows.Scan(&ev.ID, &ev.IncidentID, &ev.Actor, &ev.EventType, &ev.Note, &ts); err != nil {
			return nil, err
		}
		ev.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) getLocked(id string) (*Incident, error) {
	row := s.db.QueryRow(
		`SELECT id, rule_id, server, severity, status, summary, assigned_to, escalation_level, snoozed_until, opened_at, updated_at, resolved_at FROM dw_incidents WHERE id = ? LIMIT 1`,
		id,
	)
	return scanIncident(row)
}

type scanner interface {
	Scan(dest ...any) error
}

func scanIncident(sc scanner) (*Incident, error) {
	var inc Incident
	var snoozeRaw, resolvedRaw sql.NullString
	var openRaw, updRaw string
	if err := sc.Scan(&inc.ID, &inc.RuleID, &inc.Server, &inc.Severity, &inc.Status, &inc.Summary, &inc.AssignedTo, &inc.EscalationLevel, &snoozeRaw, &openRaw, &updRaw, &resolvedRaw); err != nil {
		return nil, err
	}
	inc.OpenedAt, _ = time.Parse(time.RFC3339Nano, openRaw)
	inc.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updRaw)
	if snoozeRaw.Valid {
		t, _ := time.Parse(time.RFC3339Nano, snoozeRaw.String)
		inc.SnoozedUntil = &t
	}
	if resolvedRaw.Valid {
		t, _ := time.Parse(time.RFC3339Nano, resolvedRaw.String)
		inc.ResolvedAt = &t
	}
	return &inc, nil
}
