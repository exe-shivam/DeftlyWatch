package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"path/filepath"
	"testing"
	"time"
)

func parseCertPEM(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("expected PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert
}

func TestCAIssueVerifyRotateAndRevoke(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOrCreateCA(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")); err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}

	// Reload from disk to verify persistence
	reloaded, err := LoadOrCreateCA(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatalf("reload CA: %v", err)
	}

	issued, err := reloaded.IssueAgentCert("agent-web-01", "web-01.internal", 24*time.Hour)
	if err != nil {
		t.Fatalf("IssueAgentCert: %v", err)
	}

	// Verify X.509 keypair parses for tls.X509KeyPair
	if _, err := tls.X509KeyPair(issued.CertPEM, issued.KeyPEM); err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}

	cert := parseCertPEM(t, issued.CertPEM)
	agentID, err := reloaded.VerifyClientCert(cert, time.Now().UTC())
	if err != nil {
		t.Fatalf("VerifyClientCert valid: %v", err)
	}
	if agentID != "agent-web-01" {
		t.Fatalf("expected agent-web-01, got %s", agentID)
	}

	// Negative test: expired certificate rejected
	if _, err := reloaded.VerifyClientCert(cert, time.Now().UTC().Add(48*time.Hour)); err == nil {
		t.Fatal("expected expired certificate to be rejected")
	}

	// Rotate certificate: old serial must be revoked, new cert must pass
	rotated, err := reloaded.RotateAgentCert("agent-web-01", "web-01.internal", issued.SerialHex, 24*time.Hour)
	if err != nil {
		t.Fatalf("RotateAgentCert: %v", err)
	}
	if _, err := reloaded.VerifyClientCert(cert, time.Now().UTC()); err == nil {
		t.Fatal("expected revoked old certificate to be rejected after rotation")
	}
	newCert := parseCertPEM(t, rotated.CertPEM)
	if got, err := reloaded.VerifyClientCert(newCert, time.Now().UTC()); err != nil || got != "agent-web-01" {
		t.Fatalf("expected rotated cert to verify, got id=%q err=%v", got, err)
	}

	// Negative test: certificate signed by a different CA is rejected
	otherCA, err := LoadOrCreateCA("", "")
	if err != nil {
		t.Fatalf("otherCA: %v", err)
	}
	rogue, err := otherCA.IssueAgentCert("agent-web-01", "web-01", 24*time.Hour)
	if err != nil {
		t.Fatalf("rogue issue: %v", err)
	}
	rogueCert := parseCertPEM(t, rogue.CertPEM)
	if _, err := reloaded.VerifyClientCert(rogueCert, time.Now().UTC()); err == nil {
		t.Fatal("expected certificate from untrusted CA to be rejected")
	}
}
