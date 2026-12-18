// Package fleet manages host grouping, tags/labels, search/filtering, and
// fleet-wide operational health summaries.
//
// Copyright 2026 Shivam Jaiswal / Deftly Solutions. Licensed under Apache-2.0.
package fleet

import (
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS dw_host_meta (
  hostname TEXT PRIMARY KEY,
  group_name TEXT NOT NULL DEFAULT 'default',
  environment TEXT NOT NULL DEFAULT 'production',
  labels_json TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT NOT NULL
);
`

// HostMeta stores grouping and label metadata for one monitored host.
type HostMeta struct {
	Hostname    string            `json:"hostname"`
	GroupName   string            `json:"group_name"`
	Environment string            `json:"environment"`
	Labels      map[string]string `json:"labels,omitempty"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

// HostSnapshot is a minimal view used for fleet filtering and summarization.
type HostSnapshot struct {
	Hostname string `json:"hostname"`
	Status   string `json:"status"` // ok | warning | critical | stale
	OS       string `json:"os,omitempty"`
}

// Summary aggregates fleet health counts and group breakdowns.
type Summary struct {
	Total       int            `json:"total"`
	OK          int            `json:"ok"`
	Warning     int            `json:"warning"`
	Critical    int            `json:"critical"`
	Stale       int            `json:"stale"`
	ByGroup     map[string]int `json:"by_group"`
	ByEnv       map[string]int `json:"by_environment"`
	GeneratedAt time.Time      `json:"generated_at"`
}

// Store persists host groups and labels in SQLite.
type Store struct {
	mu sync.Mutex
	db *sql.DB
}

// Open opens or initializes the fleet metadata table.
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

// UpsertHostMeta creates or updates grouping/label metadata for hostname.
func (s *Store) UpsertHostMeta(meta HostMeta) (*HostMeta, error) {
	if strings.TrimSpace(meta.Hostname) == "" {
		return nil, errors.New("fleet: hostname is required")
	}
	if strings.TrimSpace(meta.GroupName) == "" {
		meta.GroupName = "default"
	}
	if strings.TrimSpace(meta.Environment) == "" {
		meta.Environment = "production"
	}
	meta.UpdatedAt = time.Now().UTC()
	if meta.Labels == nil {
		meta.Labels = map[string]string{}
	}
	raw, _ := json.Marshal(meta.Labels)

	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(
		`INSERT INTO dw_host_meta (hostname, group_name, environment, labels_json, updated_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(hostname) DO UPDATE SET
		   group_name = excluded.group_name,
		   environment = excluded.environment,
		   labels_json = excluded.labels_json,
		   updated_at = excluded.updated_at`,
		meta.Hostname, meta.GroupName, meta.Environment, string(raw), meta.UpdatedAt.Format(time.RFC3339),
	)
	if err != nil {
		return nil, err
	}
	return &meta, nil
}

// ListMeta returns all host metadata keyed by hostname.
func (s *Store) ListMeta() (map[string]HostMeta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT hostname, group_name, environment, labels_json, updated_at FROM dw_host_meta`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]HostMeta)
	for rows.Next() {
		var m HostMeta
		var lRaw, uRaw string
		if err := rows.Scan(&m.Hostname, &m.GroupName, &m.Environment, &lRaw, &uRaw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(lRaw), &m.Labels)
		m.UpdatedAt, _ = time.Parse(time.RFC3339, uRaw)
		out[m.Hostname] = m
	}
	return out, rows.Err()
}

// FilterHosts filters snapshots by substring query, group, and environment.
func (s *Store) FilterHosts(hosts []HostSnapshot, query, groupFilter, envFilter string) ([]HostSnapshot, error) {
	metaMap, err := s.ListMeta()
	if err != nil {
		return nil, err
	}
	q := strings.ToLower(strings.TrimSpace(query))
	var out []HostSnapshot
	for _, h := range hosts {
		m, ok := metaMap[h.Hostname]
		if !ok {
			m = HostMeta{Hostname: h.Hostname, GroupName: "default", Environment: "production"}
		}
		if groupFilter != "" && m.GroupName != groupFilter {
			continue
		}
		if envFilter != "" && m.Environment != envFilter {
			continue
		}
		if q != "" {
			matched := strings.Contains(strings.ToLower(h.Hostname), q) ||
				strings.Contains(strings.ToLower(m.GroupName), q) ||
				strings.Contains(strings.ToLower(h.OS), q)
			if !matched {
				for k, v := range m.Labels {
					if strings.Contains(strings.ToLower(k+"="+v), q) {
						matched = true
						break
					}
				}
			}
			if !matched {
				continue
			}
		}
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out, nil
}

// Summarize computes fleet health and group/environment counts.
func (s *Store) Summarize(hosts []HostSnapshot) (*Summary, error) {
	metaMap, err := s.ListMeta()
	if err != nil {
		return nil, err
	}
	sum := &Summary{
		Total:       len(hosts),
		ByGroup:     make(map[string]int),
		ByEnv:       make(map[string]int),
		GeneratedAt: time.Now().UTC(),
	}
	for _, h := range hosts {
		switch h.Status {
		case "ok":
			sum.OK++
		case "warning":
			sum.Warning++
		case "critical":
			sum.Critical++
		default:
			sum.Stale++
		}
		m, ok := metaMap[h.Hostname]
		if !ok {
			sum.ByGroup["default"]++
			sum.ByEnv["production"]++
		} else {
			sum.ByGroup[m.GroupName]++
			sum.ByEnv[m.Environment]++
		}
	}
	return sum, nil
}
