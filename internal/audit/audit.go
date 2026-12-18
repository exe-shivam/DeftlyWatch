// Package audit provides persistent SQLite audit logging with automatic
// secret redaction for security-relevant control-plane operations.
//
// Copyright 2026 Shivam Jaiswal / Deftly Solutions. Licensed under Apache-2.0.
package audit

import (
	"database/sql"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

const auditSchema = `
CREATE TABLE IF NOT EXISTS dw_audit_events (
  id TEXT PRIMARY KEY,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  ip_address TEXT NOT NULL DEFAULT '',
  detail_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dw_audit_created ON dw_audit_events(created_at DESC);
`

// Event represents one auditable action in DeftlyWatch.
type Event struct {
	ID           string            `json:"id"`
	Actor        string            `json:"actor"`
	Action       string            `json:"action"`
	ResourceType string            `json:"resource_type"`
	ResourceID   string            `json:"resource_id,omitempty"`
	Status       string            `json:"status"` // ok | denied | error
	IPAddress    string            `json:"ip_address,omitempty"`
	Detail       map[string]string `json:"detail,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
}

// Logger persists audit events to SQLite.
type Logger struct {
	mu sync.Mutex
	db *sql.DB
}

// Open opens or initializes the audit log table at the given SQLite path.
func Open(dbPath string) (*Logger, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(auditSchema); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Logger{db: db}, nil
}

// Close closes the underlying database handle.
func (l *Logger) Close() error {
	return l.db.Close()
}

var sensitiveSubstrings = []string{
	"token", "secret", "password", "authorization", "bearer", "api_key", "private_key",
}

// RedactDetails replaces sensitive values with "[REDACTED]".
func RedactDetails(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		lower := strings.ToLower(k)
		redacted := false
		for _, sub := range sensitiveSubstrings {
			if strings.Contains(lower, sub) {
				redacted = true
				break
			}
		}
		if redacted {
			out[k] = "[REDACTED]"
		} else {
			out[k] = v
		}
	}
	return out
}

// Record writes one audit event synchronously with secret redaction.
func (l *Logger) Record(ev Event) error {
	if ev.ID == "" {
		ev.ID = uuid.NewString()
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	clean := RedactDetails(ev.Detail)
	detailBytes, _ := json.Marshal(clean)
	if len(clean) == 0 {
		detailBytes = []byte("{}")
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	_, err := l.db.Exec(
		`INSERT INTO dw_audit_events (id, actor, action, resource_type, resource_id, status, ip_address, detail_json, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.ID, ev.Actor, ev.Action, ev.ResourceType, ev.ResourceID, ev.Status, ev.IPAddress, string(detailBytes), ev.CreatedAt.Format(time.RFC3339Nano),
	)
	return err
}

// List returns recent audit events with optional action/actor filtering.
func (l *Logger) List(limit int, actionFilter, actorFilter string) ([]Event, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT id, actor, action, resource_type, resource_id, status, ip_address, detail_json, created_at
	          FROM dw_audit_events WHERE 1=1`
	var args []any
	if actionFilter != "" {
		query += ` AND action = ?`
		args = append(args, actionFilter)
	}
	if actorFilter != "" {
		query += ` AND actor = ?`
		args = append(args, actorFilter)
	}
	query += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)

	l.mu.Lock()
	defer l.mu.Unlock()
	rows, err := l.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Event
	for rows.Next() {
		var ev Event
		var detailRaw, tsRaw string
		if err := rows.Scan(&ev.ID, &ev.Actor, &ev.Action, &ev.ResourceType, &ev.ResourceID, &ev.Status, &ev.IPAddress, &detailRaw, &tsRaw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(detailRaw), &ev.Detail)
		ev.CreatedAt, _ = time.Parse(time.RFC3339Nano, tsRaw)
		out = append(out, ev)
	}
	return out, rows.Err()
}
