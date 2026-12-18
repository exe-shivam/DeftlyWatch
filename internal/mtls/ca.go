// Package mtls provides an internal ECDSA P-256 Certificate Authority for
// issuing, validating, rotating, and revoking per-agent mTLS client certificates.
//
// Copyright 2026 Shivam Jaiswal / Deftly Solutions. Licensed under Apache-2.0.
package mtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// CA represents the DeftlyWatch internal Certificate Authority.
type CA struct {
	mu      sync.RWMutex
	cert    *x509.Certificate
	certPEM []byte
	key     *ecdsa.PrivateKey
	pool    *x509.CertPool
	revoked map[string]time.Time // hex serial -> revokedAt
}

// IssuedCert holds a newly issued agent certificate and private key in PEM form.
type IssuedCert struct {
	AgentID     string    `json:"agent_id"`
	SerialHex   string    `json:"serial_hex"`
	CertPEM     []byte    `json:"cert_pem"`
	KeyPEM      []byte    `json:"key_pem"`
	CACertPEM   []byte    `json:"ca_cert_pem"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Fingerprint string    `json:"fingerprint"`
}

// LoadOrCreateCA loads an existing CA keypair from disk or generates a new
// ECDSA P-256 CA with 0600 key permissions.
func LoadOrCreateCA(certPath, keyPath string) (*CA, error) {
	if certBytes, err := os.ReadFile(certPath); err == nil {
		if keyBytes, kerr := os.ReadFile(keyPath); kerr == nil {
			return parseCA(certBytes, keyBytes)
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("mtls: generate ca key: %w", err)
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "DeftlyWatch Internal Agent CA",
			Organization: []string{"Deftly Solutions"},
		},
		NotBefore:             now,
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("mtls: create ca cert: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("mtls: marshal ca key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if certPath != "" && keyPath != "" {
		if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
			return nil, err
		}
		if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
			return nil, err
		}
	}
	return parseCA(certPEM, keyPEM)
}

func parseCA(certPEM, keyPEM []byte) (*CA, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("mtls: invalid ca certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("mtls: parse ca cert: %w", err)
	}
	kblock, _ := pem.Decode(keyPEM)
	if kblock == nil {
		return nil, errors.New("mtls: invalid ca key PEM")
	}
	key, err := x509.ParseECPrivateKey(kblock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("mtls: parse ca key: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &CA{
		cert:    cert,
		certPEM: certPEM,
		key:     key,
		pool:    pool,
		revoked: make(map[string]time.Time),
	}, nil
}

func randSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("mtls: serial: %w", err)
	}
	return n, nil
}

// IssueAgentCert issues a short-lived ECDSA P-256 client certificate bound to agentID.
func (c *CA) IssueAgentCert(agentID, hostname string, ttl time.Duration) (*IssuedCert, error) {
	if agentID == "" {
		return nil, errors.New("mtls: agentID is required")
	}
	if ttl <= 0 {
		ttl = 30 * 24 * time.Hour
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("mtls: generate agent key: %w", err)
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	notBefore := now.Add(-1 * time.Minute)
	notAfter := now.Add(ttl)

	sanURI, _ := url.Parse("spiffe://deftlywatch/agent/" + agentID)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   agentID,
			Organization: []string{"DeftlyWatch Agent"},
			Locality:     []string{hostname},
		},
		URIs:                  []*url.URL{sanURI},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	c.mu.RLock()
	caCert, caKey, caPEM := c.cert, c.key, c.certPEM
	c.mu.RUnlock()

	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("mtls: sign agent cert: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	parsed, _ := x509.ParseCertificate(der)

	return &IssuedCert{
		AgentID:     agentID,
		SerialHex:   fmt.Sprintf("%x", serial),
		CertPEM:     certPEM,
		KeyPEM:      keyPEM,
		CACertPEM:   caPEM,
		NotBefore:   notBefore,
		NotAfter:    notAfter,
		Fingerprint: fmt.Sprintf("%x", parsed.SerialNumber),
	}, nil
}

// RotateAgentCert revokes oldSerialHex (if non-empty) and issues a new cert.
func (c *CA) RotateAgentCert(agentID, hostname, oldSerialHex string, ttl time.Duration) (*IssuedCert, error) {
	if oldSerialHex != "" {
		c.RevokeSerial(oldSerialHex)
	}
	return c.IssueAgentCert(agentID, hostname, ttl)
}

// RevokeSerial marks a certificate serial number as revoked.
func (c *CA) RevokeSerial(serialHex string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.revoked[serialHex] = time.Now().UTC()
}

// VerifyClientCert verifies a peer certificate against this CA, EKU ClientAuth,
// current time, and revocation list, returning the bound AgentID.
func (c *CA) VerifyClientCert(cert *x509.Certificate, now time.Time) (string, error) {
	if cert == nil {
		return "", errors.New("mtls: nil client certificate")
	}
	c.mu.RLock()
	pool := c.pool
	serialHex := fmt.Sprintf("%x", cert.SerialNumber)
	_, isRevoked := c.revoked[serialHex]
	c.mu.RUnlock()

	if isRevoked {
		return "", fmt.Errorf("mtls: certificate serial %s is revoked", serialHex)
	}
	opts := x509.VerifyOptions{
		Roots:       pool,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if _, err := cert.Verify(opts); err != nil {
		return "", fmt.Errorf("mtls: verify failed: %w", err)
	}
	if cert.Subject.CommonName == "" {
		return "", errors.New("mtls: certificate missing CommonName agent ID")
	}
	return cert.Subject.CommonName, nil
}

// ServerTLSConfig returns a tls.Config requiring and verifying client certs
// against this CA.
func (c *CA) ServerTLSConfig(serverCert tls.Certificate) *tls.Config {
	c.mu.RLock()
	pool := c.pool
	c.mu.RUnlock()
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}
}

// CACertPEM returns the CA certificate in PEM format.
func (c *CA) CACertPEM() []byte {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]byte(nil), c.certPEM...)
}
