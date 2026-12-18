// Package api provides the DeftlyWatch versioned REST API (/api/v1/*) with
// SHA-256 API key authentication, RBAC enforcement, per-client rate limiting,
// request size caps, and persistent audit logging.
//
// Copyright 2026 Shivam Jaiswal / Deftly Solutions. Licensed under Apache-2.0.
package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jsdosanj/lookout/internal/audit"
	"github.com/jsdosanj/lookout/internal/fleet"
	"github.com/jsdosanj/lookout/internal/incident"
	"github.com/jsdosanj/lookout/internal/maintenance"
	"github.com/jsdosanj/lookout/internal/store"
)

const maxRequestBodyBytes = 1 << 20 // 1 MB

// Role represents API RBAC authorization levels.
type Role string

const (
	RoleViewer   Role = "viewer"
	RoleOperator Role = "operator"
	RoleAdmin    Role = "admin"
)

func roleRank(r Role) int {
	switch r {
	case RoleAdmin:
		return 3
	case RoleOperator:
		return 2
	case RoleViewer:
		return 1
	default:
		return 0
	}
}

// KeyRecord represents one API key stored as a SHA-256 hash.
type KeyRecord struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Prefix  string `json:"prefix"`
	KeyHash string `json:"-"`
	Role    Role   `json:"role"`
	Revoked bool   `json:"revoked"`
}

// KeyStore manages API keys in memory (thread-safe).
type KeyStore struct {
	mu   sync.RWMutex
	keys map[string]*KeyRecord
}

// NewKeyStore initializes an empty KeyStore.
func NewKeyStore() *KeyStore {
	return &KeyStore{keys: make(map[string]*KeyRecord)}
}

// Issue creates a new prefixed API key (`dw_live_...`), returning the plaintext
// token once and storing only its SHA-256 digest.
func (ks *KeyStore) Issue(name string, role Role) (rawKey string, rec *KeyRecord) {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	rawKey = "dw_live_" + hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(rawKey))
	rec = &KeyRecord{
		ID:      hex.EncodeToString(b[:8]),
		Name:    name,
		Prefix:  rawKey[:16],
		KeyHash: hex.EncodeToString(sum[:]),
		Role:    role,
	}
	ks.mu.Lock()
	ks.keys[rec.ID] = rec
	ks.mu.Unlock()
	return rawKey, rec
}

// Authenticate validates a raw Bearer API key in constant time.
func (ks *KeyStore) Authenticate(rawKey string) (*KeyRecord, bool) {
	if !strings.HasPrefix(rawKey, "dw_live_") {
		return nil, false
	}
	sum := sha256.Sum256([]byte(rawKey))
	target := []byte(hex.EncodeToString(sum[:]))

	ks.mu.RLock()
	defer ks.mu.RUnlock()
	var match *KeyRecord
	for _, k := range ks.keys {
		if k.Revoked {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(k.KeyHash), target) == 1 {
			match = k
		}
	}
	if match == nil {
		return nil, false
	}
	return match, true
}

// RateLimiter implements a bounded per-client fixed-window limiter.
type RateLimiter struct {
	mu         sync.Mutex
	limit      int
	window     time.Duration
	maxEntries int
	buckets    map[string]bucket
}

type bucket struct {
	count   int
	resetAt time.Time
}

// NewRateLimiter creates a RateLimiter allowing limit requests per window.
func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	if limit <= 0 {
		limit = 120
	}
	if window <= 0 {
		window = time.Minute
	}
	return &RateLimiter{
		limit:      limit,
		window:     window,
		maxEntries: 10_000,
		buckets:    make(map[string]bucket),
	}
}

// Allow checks and increments the client's quota.
func (rl *RateLimiter) Allow(clientKey string) bool {
	now := time.Now().UTC()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	if len(rl.buckets) >= rl.maxEntries {
		for k, b := range rl.buckets {
			if !now.Before(b.resetAt) {
				delete(rl.buckets, k)
			}
		}
	}

	b, ok := rl.buckets[clientKey]
	if !ok || !now.Before(b.resetAt) {
		rl.buckets[clientKey] = bucket{count: 1, resetAt: now.Add(rl.window)}
		return true
	}
	if b.count >= rl.limit {
		return false
	}
	b.count++
	rl.buckets[clientKey] = b
	return true
}

// Deps bundles dependencies for the versioned REST API handler.
type Deps struct {
	Store       *store.Store
	Agents      *store.AgentStore
	Fleet       *fleet.Store
	Incidents   *incident.Store
	Maintenance *maintenance.Store
	Audit       *audit.Logger
	Keys        *KeyStore
	Limiter     *RateLimiter
}

// RegisterRoutes mounts all DeftlyWatch /api/v1/* endpoints onto mux.
func RegisterRoutes(mux *http.ServeMux, d Deps) {
	if d.Limiter == nil {
		d.Limiter = NewRateLimiter(120, time.Minute)
	}
	guard := func(minRole Role, h func(http.ResponseWriter, *http.Request, *KeyRecord)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			ip := clientIP(r)
			if !d.Limiter.Allow(ip) {
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
				return
			}
			authHdr := r.Header.Get("Authorization")
			rawKey := strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
			if !strings.HasPrefix(authHdr, "Bearer ") || rawKey == "" {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing bearer API key"})
				return
			}
			rec, ok := d.Keys.Authenticate(rawKey)
			if !ok {
				if d.Audit != nil {
					_ = d.Audit.Record(audit.Event{
						Actor: "anonymous", Action: "api.auth_failed", ResourceType: "api",
						Status: "denied", IPAddress: ip,
					})
				}
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or revoked API key"})
				return
			}
			if roleRank(rec.Role) < roleRank(minRole) {
				if d.Audit != nil {
					_ = d.Audit.Record(audit.Event{
						Actor: rec.Name, Action: "api.forbidden", ResourceType: "api",
						Status: "denied", IPAddress: ip, Detail: map[string]string{"required": string(minRole)},
					})
				}
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient role"})
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
			h(w, r, rec)
		}
	}

	mux.HandleFunc("GET /api/v1/fleet/summary", guard(RoleViewer, func(w http.ResponseWriter, r *http.Request, rec *KeyRecord) {
		snaps := toHostSnapshots(d.Store)
		sum, err := d.Fleet.Summarize(snaps)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, sum)
	}))

	mux.HandleFunc("GET /api/v1/hosts", guard(RoleViewer, func(w http.ResponseWriter, r *http.Request, rec *KeyRecord) {
		q := r.URL.Query().Get("q")
		grp := r.URL.Query().Get("group")
		env := r.URL.Query().Get("env")
		filtered, err := d.Fleet.FilterHosts(toHostSnapshots(d.Store), q, grp, env)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"hosts": filtered})
	}))

	mux.HandleFunc("POST /api/v1/hosts/meta", guard(RoleOperator, func(w http.ResponseWriter, r *http.Request, rec *KeyRecord) {
		var body fleet.HostMeta
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		saved, err := d.Fleet.UpsertHostMeta(body)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if d.Audit != nil {
			_ = d.Audit.Record(audit.Event{
				Actor: rec.Name, Action: "host.meta_update", ResourceType: "host",
				ResourceID: saved.Hostname, Status: "ok", IPAddress: clientIP(r),
			})
		}
		writeJSON(w, http.StatusOK, saved)
	}))

	mux.HandleFunc("GET /api/v1/incidents", guard(RoleViewer, func(w http.ResponseWriter, r *http.Request, rec *KeyRecord) {
		list, err := d.Incidents.List(r.URL.Query().Get("status"))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"incidents": list})
	}))

	mux.HandleFunc("POST /api/v1/incidents/transition", guard(RoleOperator, func(w http.ResponseWriter, r *http.Request, rec *KeyRecord) {
		var body struct {
			ID            string `json:"id"`
			Status        string `json:"status"`
			Note          string `json:"note"`
			SnoozeMinutes int    `json:"snooze_minutes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		inc, err := d.Incidents.Transition(body.ID, body.Status, rec.Name, body.Note, time.Duration(body.SnoozeMinutes)*time.Minute)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if d.Audit != nil {
			_ = d.Audit.Record(audit.Event{
				Actor: rec.Name, Action: "incident." + body.Status, ResourceType: "incident",
				ResourceID: inc.ID, Status: "ok", IPAddress: clientIP(r),
			})
		}
		writeJSON(w, http.StatusOK, inc)
	}))

	mux.HandleFunc("GET /api/v1/maintenance", guard(RoleViewer, func(w http.ResponseWriter, r *http.Request, rec *KeyRecord) {
		list, err := d.Maintenance.List()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"windows": list})
	}))

	mux.HandleFunc("POST /api/v1/maintenance", guard(RoleOperator, func(w http.ResponseWriter, r *http.Request, rec *KeyRecord) {
		var body maintenance.Window
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		body.CreatedBy = rec.Name
		win, err := d.Maintenance.Create(body)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if d.Audit != nil {
			_ = d.Audit.Record(audit.Event{
				Actor: rec.Name, Action: "maintenance.create", ResourceType: "maintenance_window",
				ResourceID: win.ID, Status: "ok", IPAddress: clientIP(r),
			})
		}
		writeJSON(w, http.StatusCreated, win)
	}))

	mux.HandleFunc("GET /api/v1/audit", guard(RoleAdmin, func(w http.ResponseWriter, r *http.Request, rec *KeyRecord) {
		events, err := d.Audit.List(100, r.URL.Query().Get("action"), r.URL.Query().Get("actor"))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": events})
	}))

	mux.HandleFunc("GET /api/v1/export/samples.csv", guard(RoleViewer, func(w http.ResponseWriter, r *http.Request, rec *KeyRecord) {
		serverID := r.URL.Query().Get("server")
		if serverID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "server query param required"})
			return
		}
		csvBytes, err := d.Store.ExportSamplesCSV(serverID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(csvBytes)
	}))

	mux.HandleFunc("POST /api/v1/agents/{id}/rotate", guard(RoleAdmin, func(w http.ResponseWriter, r *http.Request, rec *KeyRecord) {
		agentID := r.PathValue("id")
		newTok, err := d.Agents.RotateToken(agentID)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if d.Audit != nil {
			_ = d.Audit.Record(audit.Event{
				Actor: rec.Name, Action: "agent.rotate_token", ResourceType: "agent",
				ResourceID: agentID, Status: "ok", IPAddress: clientIP(r),
			})
		}
		writeJSON(w, http.StatusOK, map[string]string{"agent_id": agentID, "agent_token": newTok})
	}))

	mux.HandleFunc("POST /api/v1/agents/{id}/revoke", guard(RoleAdmin, func(w http.ResponseWriter, r *http.Request, rec *KeyRecord) {
		var body struct {
			ConfirmDestructive bool `json:"confirm_destructive"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !body.ConfirmDestructive {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "destructive operation requires confirm_destructive: true"})
			return
		}
		agentID := r.PathValue("id")
		if err := d.Agents.RevokeAgent(agentID); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if d.Audit != nil {
			_ = d.Audit.Record(audit.Event{
				Actor: rec.Name, Action: "agent.revoke", ResourceType: "agent",
				ResourceID: agentID, Status: "ok", IPAddress: clientIP(r),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"agent_id": agentID, "revoked": true})
	}))
}

func toHostSnapshots(st *store.Store) []fleet.HostSnapshot {
	servers := st.List()
	out := make([]fleet.HostSnapshot, 0, len(servers))
	for _, s := range servers {
		out = append(out, fleet.HostSnapshot{
			Hostname: s.ID,
			Status:   "ok",
			OS:       s.LastReport.Host.OS,
		})
	}
	return out
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
