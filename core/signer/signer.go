// SPDX-License-Identifier: AGPL-3.0-or-later

// Package signer is the LinTune signing service. It holds the online policy
// signing keys and the agent certificate authority, neither of which the web
// application can read. It listens only on a Unix socket, checks every
// request itself, and keeps its own append-only, hash-chained log of every
// signature it makes, so that the control plane's record of what it asked to
// be signed can be compared with what was actually signed.
package signer

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/pbassill/lintune/core/pki"
	"github.com/pbassill/lintune/core/protocol"
)

// Config is read from /etc/lintune/signer.json.
type Config struct {
	Socket         string                  `json:"socket"`
	SocketGroup    string                  `json:"socket_group"`
	Roots          string                  `json:"roots"`
	TrustStatement string                  `json:"trust_statement"`
	CACert         string                  `json:"ca_cert"`
	CAKey          string                  `json:"ca_key"`
	Log            string                  `json:"log"`
	ClientCertDays int                     `json:"client_cert_days"`
	Tenants        map[string]TenantConfig `json:"tenants"`
}

// TenantConfig names a tenant's online key and the root's certificate for it.
type TenantConfig struct {
	OnlineKey string `json:"online_key"`
	KeyCert   string `json:"keycert"`
}

type tenantKeys struct {
	key     ed25519.PrivateKey
	keycert *protocol.Envelope
	kc      *protocol.KeyCert
}

// Service is a running signer.
type Service struct {
	cfg     Config
	roots   []protocol.Root
	trust   *protocol.Envelope
	ca      *x509.Certificate
	caKey   *ecdsa.PrivateKey
	tenants map[string]*tenantKeys
	log     *signingLog
	now     func() time.Time
}

// Load reads all key material named in cfg and checks it is consistent: each
// key certificate verifies against the roots and certifies its online key.
func Load(cfg Config) (*Service, error) {
	s := &Service{cfg: cfg, tenants: map[string]*tenantKeys{}, now: func() time.Time { return time.Now().UTC() }}
	if err := readJSON(cfg.Roots, &s.roots); err != nil {
		return nil, fmt.Errorf("roots: %w", err)
	}
	store := &protocol.TrustStore{Roots: s.roots}
	if cfg.TrustStatement != "" {
		var env protocol.Envelope
		if err := readJSON(cfg.TrustStatement, &env); err != nil {
			return nil, fmt.Errorf("trust statement: %w", err)
		}
		if _, err := store.VerifyTrustStatement(&env, s.now()); err != nil {
			return nil, fmt.Errorf("trust statement: %w", err)
		}
		s.trust = &env
	}
	caPEM, err := os.ReadFile(cfg.CACert)
	if err != nil {
		return nil, err
	}
	if s.ca, err = pki.ParseCertPEM(caPEM); err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(cfg.CAKey)
	if err != nil {
		return nil, err
	}
	if s.caKey, err = pki.ParseKeyPEM(keyPEM); err != nil {
		return nil, err
	}
	if !s.caKey.PublicKey.Equal(s.ca.PublicKey) {
		return nil, errors.New("certificate authority key does not match its certificate")
	}
	for tenant, tc := range cfg.Tenants {
		if !protocol.ValidTenant(tenant) {
			return nil, fmt.Errorf("invalid tenant %q", tenant)
		}
		raw, err := os.ReadFile(tc.OnlineKey)
		if err != nil {
			return nil, err
		}
		key, err := pki.DecodeSeed(raw)
		if err != nil {
			return nil, err
		}
		var env protocol.Envelope
		if err := readJSON(tc.KeyCert, &env); err != nil {
			return nil, fmt.Errorf("keycert for %s: %w", tenant, err)
		}
		kc, pub, err := store.VerifyKeyCert(&env, "policy", tenant, s.now())
		if err != nil {
			return nil, fmt.Errorf("keycert for %s: %w", tenant, err)
		}
		if !pub.Equal(key.Public()) {
			return nil, fmt.Errorf("keycert for %s does not certify its online key", tenant)
		}
		s.tenants[tenant] = &tenantKeys{key: key, keycert: &env, kc: kc}
	}
	if s.log, err = openLog(cfg.Log); err != nil {
		return nil, err
	}
	return s, nil
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// Handler returns the HTTP handler served on the Unix socket.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/trust", s.handleTrust)
	mux.HandleFunc("POST /v1/manifest", s.handleManifest)
	mux.HandleFunc("POST /v1/certificate", s.handleCertificate)
	mux.HandleFunc("GET /v1/log/head", s.handleLogHead)
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// TrustResponse is what GET /v1/trust returns.
type TrustResponse struct {
	Roots          []protocol.Root               `json:"roots"`
	TrustStatement *protocol.Envelope            `json:"trust_statement,omitempty"`
	KeyCerts       map[string]*protocol.Envelope `json:"keycerts"`
	CAPEM          string                        `json:"ca_pem"`
}

func (s *Service) handleTrust(w http.ResponseWriter, _ *http.Request) {
	kcs := map[string]*protocol.Envelope{}
	for t, k := range s.tenants {
		kcs[t] = k.keycert
	}
	writeJSON(w, http.StatusOK, TrustResponse{Roots: s.roots, TrustStatement: s.trust, KeyCerts: kcs, CAPEM: string(pki.CertPEM(s.ca))})
}

// ManifestRequest asks for a manifest to be signed.
type ManifestRequest struct {
	Manifest protocol.Manifest `json:"manifest"`
}

func (s *Service) handleManifest(w http.ResponseWriter, r *http.Request) {
	var req ManifestRequest
	if err := decode(r, &req); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	m := req.Manifest
	if err := m.Validate(); err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	tk, ok := s.tenants[m.Tenant]
	if !ok {
		fail(w, http.StatusUnprocessableEntity, errors.New("no signing key for this tenant"))
		return
	}
	now := s.now()
	if m.IssuedAt.After(now.Add(5*time.Minute)) || m.IssuedAt.Before(now.Add(-time.Hour)) {
		fail(w, http.StatusUnprocessableEntity, errors.New("manifest issue time is not current"))
		return
	}
	if m.NotAfter.After(tk.kc.NotAfter) {
		m.NotAfter = tk.kc.NotAfter
	}
	// Phase 1 carries no resources. From phase 7, every resource revision
	// must carry approvals that this service verifies itself before signing.
	if len(m.Resources) > 0 {
		fail(w, http.StatusUnprocessableEntity, errors.New("resources require verified approvals, which this release does not yet accept"))
		return
	}
	env, err := protocol.Sign(protocol.TypeManifest, m, tk.key)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if err := s.log.append(logEntry{Kind: "manifest", Tenant: m.Tenant, Subject: m.SystemID,
		Detail: fmt.Sprintf("generation=%d", m.Generation), KeyID: env.KeyID, Digest: env.PayloadDigest()}); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.SignedManifest{KeyCert: tk.keycert, Manifest: env})
}

// CertificateRequest asks for an agent certificate.
type CertificateRequest struct {
	Tenant   string `json:"tenant"`
	SystemID string `json:"system_id"`
	CSRPEM   string `json:"csr_pem"`
}

// CertificateResponse returns an issued agent certificate.
type CertificateResponse struct {
	CertificatePEM string    `json:"certificate_pem"`
	CAPEM          string    `json:"ca_pem"`
	SHA256         string    `json:"sha256"`
	Serial         string    `json:"serial"`
	NotAfter       time.Time `json:"not_after"`
}

func (s *Service) handleCertificate(w http.ResponseWriter, r *http.Request) {
	var req CertificateRequest
	if err := decode(r, &req); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if !protocol.ValidTenant(req.Tenant) || !protocol.ValidSystemID(req.SystemID) {
		fail(w, http.StatusUnprocessableEntity, errors.New("invalid tenant or system id"))
		return
	}
	if _, ok := s.tenants[req.Tenant]; !ok {
		fail(w, http.StatusUnprocessableEntity, errors.New("unknown tenant"))
		return
	}
	days := s.cfg.ClientCertDays
	if days <= 0 {
		days = 30
	}
	cert, err := pki.IssueClient(s.ca, s.caKey, []byte(req.CSRPEM), req.Tenant, req.SystemID, time.Duration(days)*24*time.Hour)
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	sum := protocol.CertSHA256(cert.Raw)
	if err := s.log.append(logEntry{Kind: "certificate", Tenant: req.Tenant, Subject: req.SystemID,
		Detail: "serial=" + cert.SerialNumber.Text(16), Digest: sum}); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, CertificateResponse{
		CertificatePEM: string(pki.CertPEM(cert)), CAPEM: string(pki.CertPEM(s.ca)),
		SHA256: sum, Serial: cert.SerialNumber.Text(16), NotAfter: cert.NotAfter.UTC(),
	})
}

func (s *Service) handleLogHead(w http.ResponseWriter, _ *http.Request) {
	count, head := s.log.headState()
	writeJSON(w, http.StatusOK, map[string]any{"count": count, "head": head})
}

// --- signing log ---

type logEntry struct {
	Seq      uint64    `json:"seq"`
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"`
	Tenant   string    `json:"tenant"`
	Subject  string    `json:"subject"`
	Detail   string    `json:"detail"`
	KeyID    string    `json:"key_id,omitempty"`
	Digest   string    `json:"digest"`
	PrevHash string    `json:"prev_hash"`
	Hash     string    `json:"hash"`
}

type signingLog struct {
	mu    sync.Mutex
	f     *os.File
	count uint64
	head  string
}

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

func entryHash(e logEntry) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func openLog(path string) (*signingLog, error) {
	l := &signingLog{head: genesis}
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			var e logEntry
			if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
				f.Close()
				return nil, fmt.Errorf("signing log line %d: %w", l.count+1, err)
			}
			if e.PrevHash != l.head || entryHash(e) != e.Hash || e.Seq != l.count+1 {
				f.Close()
				return nil, fmt.Errorf("signing log is broken at entry %d; refusing to start", l.count+1)
			}
			l.head, l.count = e.Hash, e.Seq
		}
		f.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	l.f = f
	return l, nil
}

func (l *signingLog) append(e logEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Seq = l.count + 1
	e.At = time.Now().UTC()
	e.PrevHash = l.head
	e.Hash = entryHash(e)
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		return err
	}
	if err := l.f.Sync(); err != nil {
		return err
	}
	l.count, l.head = e.Seq, e.Hash
	return nil
}

func (l *signingLog) headState() (uint64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count, l.head
}
