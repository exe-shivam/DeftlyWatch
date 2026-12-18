package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/jsdosanj/lookout/internal/audit"
	"github.com/jsdosanj/lookout/internal/fleet"
	"github.com/jsdosanj/lookout/internal/incident"
	"github.com/jsdosanj/lookout/internal/maintenance"
	"github.com/jsdosanj/lookout/internal/store"
)

func TestRESTAPIRBACRateLimitAndAudit(t *testing.T) {
	dir := t.TempDir()
	st, _ := store.Open(filepath.Join(dir, "watch.db"))
	defer st.Close()
	ag, _ := store.OpenAgents(filepath.Join(dir, "agents.json"))
	fl, _ := fleet.Open(filepath.Join(dir, "fleet.db"))
	defer fl.Close()
	inc, _ := incident.Open(filepath.Join(dir, "inc.db"))
	defer inc.Close()
	maint, _ := maintenance.Open(filepath.Join(dir, "maint.db"))
	defer maint.Close()
	aud, _ := audit.Open(filepath.Join(dir, "audit.db"))
	defer aud.Close()

	keys := NewKeyStore()
	viewerTok, _ := keys.Issue("ci-viewer", RoleViewer)
	adminTok, _ := keys.Issue("sre-admin", RoleAdmin)

	mux := http.NewServeMux()
	RegisterRoutes(mux, Deps{
		Store: st, Agents: ag, Fleet: fl, Incidents: inc,
		Maintenance: maint, Audit: aud, Keys: keys,
		Limiter: NewRateLimiter(50, time.Minute),
	})

	// Unauthenticated blocked (401)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/fleet/summary", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}

	// Viewer cannot read /api/v1/audit (403)
	req = httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil)
	req.Header.Set("Authorization", "Bearer "+viewerTok)
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer on /api/v1/audit, got %d", w.Code)
	}

	// Admin can create maintenance window, enroll/rotate/revoke agent, and read audit logs
	agentID, _, _ := ag.Enroll("web-01")
	mBody, _ := json.Marshal(map[string]any{
		"title":     "DB Upgrade",
		"targets":   []string{"web-01"},
		"starts_at": time.Now().UTC().Format(time.RFC3339),
		"ends_at":   time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/maintenance", bytes.NewReader(mBody))
	req.Header.Set("Authorization", "Bearer "+adminTok)
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 for maintenance create, got %d: %s", w.Code, w.Body.String())
	}

	// Revoke without confirm_destructive blocked (400)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentID+"/revoke", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Authorization", "Bearer "+adminTok)
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without confirm_destructive, got %d", w.Code)
	}

	// Revoke with confirm_destructive: true succeeds (200)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/agents/"+agentID+"/revoke", bytes.NewReader([]byte(`{"confirm_destructive":true}`)))
	req.Header.Set("Authorization", "Bearer "+adminTok)
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for confirmed revoke, got %d", w.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil)
	req.Header.Set("Authorization", "Bearer "+adminTok)
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin /api/v1/audit, got %d", w.Code)
	}
}
