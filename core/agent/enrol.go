// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/user"
	"slices"
	"strconv"
	"time"

	"github.com/pbassill/lintune/core/pki"
	"github.com/pbassill/lintune/core/protocol"
)

// TrustResponse is served at /agent/v1/trust without authentication. Every
// part of it that matters is signed by a root, so it can be fetched before
// the agent trusts the server.
type TrustResponse struct {
	Roots          []protocol.Root    `json:"roots"`
	TrustStatement *protocol.Envelope `json:"trust_statement"`
	CAPEM          string             `json:"ca_pem"`
}

type enrolRequest struct {
	Token    string         `json:"token"`
	SystemID string         `json:"system_id"`
	CSRPEM   string         `json:"csr_pem"`
	Facts    map[string]any `json:"facts"`
}

type enrolResponse struct {
	SystemID       string `json:"system_id"`
	Tenant         string `json:"tenant"`
	Status         string `json:"status"`
	CertificatePEM string `json:"certificate_pem"`
	CAPEM          string `json:"ca_pem"`
}

// newSystemID returns a random identifier in the canonical UUID form.
func newSystemID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// establishTrust fetches the trust bundle, verifies it against the root
// fingerprint carried in the token, and returns the roots to pin, the
// certificate authority to trust and the server name to expect.
func establishTrust(tok *Token, now time.Time) (*protocol.TrustStore, []byte, string, error) {
	u, _ := url.Parse(tok.ServerURL)
	host := u.Hostname()

	// The first request cannot authenticate the server, because the agent
	// does not yet know which authority issued its certificate. Nothing in
	// the response is trusted until it has been verified against the root
	// fingerprint in the token, and nothing secret is sent on this connection.
	insecure := newClient(tok.ServerURL, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}) //nolint:gosec // see above
	var tr TrustResponse
	if err := insecure.do("GET", "/agent/v1/trust", nil, &tr); err != nil {
		return nil, nil, "", fmt.Errorf("fetch trust bundle: %w", err)
	}

	var pinned *protocol.Root
	for i := range tr.Roots {
		if tr.Roots[i].Fingerprint == tok.RootFingerprint {
			pinned = &tr.Roots[i]
		}
	}
	if pinned == nil {
		return nil, nil, "", errors.New("the server does not present the root named in the enrolment token")
	}
	first := &protocol.TrustStore{Roots: []protocol.Root{*pinned}}
	ts, err := first.VerifyTrustStatement(tr.TrustStatement, now)
	if err != nil {
		return nil, nil, "", fmt.Errorf("trust statement: %w", err)
	}
	if !slices.Contains(ts.RootFingerprints, tok.RootFingerprint) {
		return nil, nil, "", errors.New("trust statement does not list the pinned root")
	}
	// Pin every root the verified statement lists, and only those.
	store := &protocol.TrustStore{}
	for _, r := range tr.Roots {
		if slices.Contains(ts.RootFingerprints, r.Fingerprint) {
			store.Roots = append(store.Roots, r)
		}
	}
	if _, err := (&protocol.TrustStore{Roots: store.Roots}).VerifyTrustStatement(tr.TrustStatement, now); err != nil {
		return nil, nil, "", err
	}
	if !slices.Contains(ts.ServerNames, host) {
		return nil, nil, "", fmt.Errorf("the trust statement does not cover server name %q", host)
	}
	block, _ := pem.Decode([]byte(tr.CAPEM))
	if block == nil {
		return nil, nil, "", errors.New("trust bundle has no certificate authority")
	}
	sum := sha256.Sum256(block.Bytes)
	if !slices.Contains(ts.CASHA256, hex.EncodeToString(sum[:])) {
		return nil, nil, "", errors.New("the certificate authority offered is not the one the root vouches for")
	}
	return store, []byte(tr.CAPEM), host, nil
}

// Enrol registers this system with LinTune. It must run as root.
func Enrol(p Paths, tokenStr string, facts map[string]any) (*enrolResponse, error) {
	if _, err := os.Stat(p.AgentConfig()); err == nil {
		return nil, errors.New("this system is already enrolled; retire it in the console before enrolling again")
	}
	tok, err := ParseToken(tokenStr)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	store, caPEM, host, err := establishTrust(tok, now)
	if err != nil {
		return nil, err
	}

	systemID := newSystemID()
	key, csr, err := pki.NewClientRequest(systemID)
	if err != nil {
		return nil, err
	}
	tlsCfg, err := pinnedTLS(caPEM, host, nil)
	if err != nil {
		return nil, err
	}
	c := newClient(tok.ServerURL, tlsCfg)
	var resp enrolResponse
	if err := c.do("POST", "/agent/v1/enrol", enrolRequest{Token: tok.Secret, SystemID: systemID, CSRPEM: string(csr), Facts: facts}, &resp); err != nil {
		return nil, err
	}
	if resp.SystemID != systemID || !protocol.ValidTenant(resp.Tenant) {
		return nil, errors.New("the server's enrolment response does not match the request")
	}
	cert, err := pki.ParseCertPEM([]byte(resp.CertificatePEM))
	if err != nil {
		return nil, err
	}
	if cert.Subject.CommonName != systemID {
		return nil, errors.New("the certificate issued names another system")
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("the certificate issued is not for this system's key")
	}

	// Write everything only once all checks have passed.
	if err := makeDirs(p); err != nil {
		return nil, err
	}
	keyPEM, err := pki.KeyPEM(key)
	if err != nil {
		return nil, err
	}
	if err := writeAtomic(p.KeyFile(), keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeAtomic(p.CertFile(), []byte(resp.CertificatePEM), 0o644); err != nil {
		return nil, err
	}
	if err := writeAtomic(p.CAFile(), caPEM, 0o644); err != nil {
		return nil, err
	}
	if err := writeJSONAtomic(p.TrustFile(), store, 0o644); err != nil {
		return nil, err
	}
	cfg := AgentConfig{ServerURL: tok.ServerURL, ServerName: host, Tenant: resp.Tenant, SystemID: systemID}
	if err := writeJSONAtomic(p.AgentConfig(), cfg, 0o644); err != nil {
		return nil, err
	}
	if err := chownFetcherFiles(p); err != nil {
		return nil, err
	}
	return &resp, nil
}

func makeDirs(p Paths) error {
	dirs := []struct {
		path string
		mode os.FileMode
	}{
		{p.ConfigDir(), 0o755}, {p.StateDir(), 0o755}, {p.FetcherDir(), 0o700}, {p.SpoolDir(), 0o755},
		{p.ResultsDir(), 0o750}, {p.ApplierDir(), 0o700}, {p.StatusDir(), 0o755},
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d.path, d.mode); err != nil {
			return err
		}
		if err := os.Chmod(d.path, d.mode); err != nil {
			return err
		}
	}
	return nil
}

// chownFetcherFiles gives the unprivileged lintune account the files the
// fetcher needs to write, when running for real as root.
func chownFetcherFiles(p Paths) error {
	if os.Geteuid() != 0 || p.Root != "" {
		return nil
	}
	u, err := user.Lookup("lintune")
	if err != nil {
		return errors.New("the lintune account does not exist; install the agent package first")
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	for _, path := range []string{p.FetcherDir(), p.KeyFile(), p.CertFile(), p.SpoolDir(), p.StatusDir()} {
		if err := os.Chown(path, uid, gid); err != nil {
			return err
		}
	}
	// Results are written by the applier (root) and read by the fetcher.
	return os.Chown(p.ResultsDir(), 0, gid)
}
