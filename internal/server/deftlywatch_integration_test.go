package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/jsdosanj/lookout/internal/audit"
	"github.com/jsdosanj/lookout/internal/collect"
	"github.com/jsdosanj/lookout/internal/mtls"
	"github.com/jsdosanj/lookout/internal/replay"
	"github.com/jsdosanj/lookout/internal/store"
)

func TestDeftlyWatchReplayMTLSAndAuditIntegration(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "watch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ag, err := store.OpenAgents(filepath.Join(dir, "agents.json"))
	if err != nil {
		t.Fatal(err)
	}
	aud, err := audit.Open(filepath.Join(dir, "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer aud.Close()
	ca, err := mtls.LoadOrCreateCA(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}

	srv := New(st, ag, "enroll-secret", true, nil, nil, nil, nil)
	srv.SetReplayGuard(replay.NewGuard(5*time.Minute, 1000))
	srv.SetMTLSCA(ca)
	srv.SetAudit(aud)
	routes := srv.Routes()

	// 1. Enroll an agent
	enrollReq := httptest.NewRequest(http.MethodPost, "/api/v1/agents/enroll", bytes.NewReader([]byte(`{"hostname":"node-01"}`)))
	enrollReq.Header.Set("Authorization", "Bearer enroll-secret")
	ew := httptest.NewRecorder()
	routes.ServeHTTP(ew, enrollReq)
	if ew.Code != http.StatusOK {
		t.Fatalf("enroll failed: %d %s", ew.Code, ew.Body.String())
	}
	var enrollResp struct {
		AgentID    string `json:"agent_id"`
		AgentToken string `json:"agent_token"`
	}
	_ = json.Unmarshal(ew.Body.Bytes(), &enrollResp)

	// 2. Report with valid replay headers passes (204)
	repBody, _ := json.Marshal(collect.Report{
		CollectedAt: time.Now().UTC(),
		Host:        collect.Host{Hostname: "node-01"},
	})
	ts := fmt.Sprintf("%d", time.Now().UTC().Unix())
	req1 := httptest.NewRequest(http.MethodPost, "/api/v1/agents/report", bytes.NewReader(repBody))
	req1.Header.Set("Authorization", "Bearer "+enrollResp.AgentToken)
	req1.Header.Set(replay.HeaderTimestamp, ts)
	req1.Header.Set(replay.HeaderNonce, "nonce-unique-0001")
	w1 := httptest.NewRecorder()
	routes.ServeHTTP(w1, req1)
	if w1.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for valid report, got %d: %s", w1.Code, w1.Body.String())
	}

	// 3. Replaying exact same nonce is rejected (401) and audited
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/agents/report", bytes.NewReader(repBody))
	req2.Header.Set("Authorization", "Bearer "+enrollResp.AgentToken)
	req2.Header.Set(replay.HeaderTimestamp, ts)
	req2.Header.Set(replay.HeaderNonce, "nonce-unique-0001")
	w2 := httptest.NewRecorder()
	routes.ServeHTTP(w2, req2)
	if w2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for replayed nonce, got %d", w2.Code)
	}

	// 4. mTLS client certificate authenticates without Bearer token
	issued, err := ca.IssueAgentCert(enrollResp.AgentID, "node-01", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(issued.CertPEM)
	x509Cert, _ := x509.ParseCertificate(blk.Bytes)
	reqMTLS := httptest.NewRequest(http.MethodPost, "/api/v1/agents/report", bytes.NewReader(repBody))
	reqMTLS.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{x509Cert}}
	reqMTLS.Header.Set(replay.HeaderTimestamp, ts)
	reqMTLS.Header.Set(replay.HeaderNonce, "nonce-unique-0002")
	w3 := httptest.NewRecorder()
	routes.ServeHTTP(w3, reqMTLS)
	if w3.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for mTLS report, got %d: %s", w3.Code, w3.Body.String())
	}

	events, err := aud.List(20, "agent.replay_rejected", "")
	if err != nil || len(events) != 1 {
		t.Fatalf("expected 1 replay_rejected audit event, got %d err=%v", len(events), err)
	}
}
