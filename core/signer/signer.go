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
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pbassill/lintune/core/pki"
	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/ssh"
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
	// SSHUserCA is the tenant's SSH user certificate authority key, made by
	// "lintune-rootkey ssh-ca-init". Optional: without it no SSH
	// certificates are issued for the tenant.
	SSHUserCA string `json:"ssh_user_ca,omitempty"`
	// EscrowKey is the tenant's escrow key for break-glass passwords, made
	// by "lintune-rootkey escrow-init". Optional: without it systems are
	// given no break-glass account.
	EscrowKey string `json:"escrow_key,omitempty"`
	// SecretsKey is the tenant's key for the secrets used in application
	// configuration, made by "lintune-rootkey secrets-init". The console
	// seals each secret to its public half as it is entered; the signing
	// service alone can open one, and does so only to seal it again to the
	// key of the system it is for. Optional: without it, no secrets.
	SecretsKey string `json:"secrets_key,omitempty"`
	// RepositoryKeys are the fingerprints of the OpenPGP keys whose
	// repositories systems may be given. A repository signed by any other
	// key is refused, so that the server cannot add a source of software
	// that the signing service's operator has not chosen.
	RepositoryKeys []string `json:"repository_keys,omitempty"`
	// ClassicSnaps names the snaps that may be installed with classic
	// confinement, which gives a snap the run of the system.
	ClassicSnaps []string `json:"classic_snaps,omitempty"`
}

type tenantKeys struct {
	key     ed25519.PrivateKey
	keycert *protocol.Envelope
	kc      *protocol.KeyCert
	sshCA   ssh.Signer
	// escrow is the X25519 key break-glass passwords are sealed to.
	escrow, escrowPub *[32]byte
	// secrets is the X25519 key application secrets are sealed to.
	secrets, secretsPub *[32]byte
	// repoKeys and classic are the operator's allow-lists.
	repoKeys, classic map[string]bool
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
		tk := &tenantKeys{key: key, keycert: &env, kc: kc, repoKeys: map[string]bool{}, classic: map[string]bool{}}
		for _, fp := range tc.RepositoryKeys {
			fp = strings.ToUpper(strings.ReplaceAll(fp, " ", ""))
			if len(fp) != 40 {
				return nil, fmt.Errorf("repository key %q for %s is not a 40-character fingerprint", fp, tenant)
			}
			tk.repoKeys[fp] = true
		}
		for _, n := range tc.ClassicSnaps {
			tk.classic[n] = true
		}
		if tc.SSHUserCA != "" {
			raw, err := os.ReadFile(tc.SSHUserCA)
			if err != nil {
				return nil, err
			}
			seed, err := pki.DecodeSeed(raw)
			if err != nil {
				return nil, fmt.Errorf("ssh ca for %s: %w", tenant, err)
			}
			if tk.sshCA, err = ssh.NewSignerFromKey(seed); err != nil {
				return nil, err
			}
		}
		if tc.EscrowKey != "" {
			raw, err := os.ReadFile(tc.EscrowKey)
			if err != nil {
				return nil, err
			}
			if tk.escrow, err = pki.DecodeX25519(raw); err != nil {
				return nil, fmt.Errorf("escrow key for %s: %w", tenant, err)
			}
			tk.escrowPub = new([32]byte)
			pubKey, err := curve25519.X25519(tk.escrow[:], curve25519.Basepoint)
			if err != nil {
				return nil, err
			}
			copy(tk.escrowPub[:], pubKey)
		}
		if tc.SecretsKey != "" {
			raw, err := os.ReadFile(tc.SecretsKey)
			if err != nil {
				return nil, err
			}
			if tk.secrets, err = pki.DecodeX25519(raw); err != nil {
				return nil, fmt.Errorf("secrets key for %s: %w", tenant, err)
			}
			pubKey, err := curve25519.X25519(tk.secrets[:], curve25519.Basepoint)
			if err != nil {
				return nil, err
			}
			tk.secretsPub = new([32]byte)
			copy(tk.secretsPub[:], pubKey)
			if tk.escrowPub != nil && *tk.escrowPub == *tk.secretsPub {
				return nil, fmt.Errorf("the secrets key for %s must not be its escrow key", tenant)
			}
		}
		s.tenants[tenant] = tk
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
	mux.HandleFunc("POST /v1/ssh-certificate", s.handleSSHCertificate)
	mux.HandleFunc("POST /v1/escrow/open", s.handleEscrowOpen)
	mux.HandleFunc("POST /v1/secrets/seal", s.handleSecretsSeal)
	mux.HandleFunc("POST /v1/support-grant", s.handleSupportGrant)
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
	// SSHUserCAs gives each tenant's SSH certificate authority public key,
	// in authorized_keys form, for the SSH policy LinTune delivers.
	SSHUserCAs map[string]string `json:"ssh_user_cas"`
	// EscrowKeys gives each tenant's escrow public key (X25519, base64).
	EscrowKeys map[string]string `json:"escrow_keys"`
	// SecretsKeys gives each tenant's secrets public key, which the console
	// seals application secrets to.
	SecretsKeys map[string]string `json:"secrets_keys"`
	// RepositoryKeys and ClassicSnaps give each tenant's allow-lists, so
	// that the console can say before signing what will be refused.
	RepositoryKeys map[string][]string `json:"repository_keys"`
	ClassicSnaps   map[string][]string `json:"classic_snaps"`
}

func (s *Service) handleTrust(w http.ResponseWriter, _ *http.Request) {
	kcs := map[string]*protocol.Envelope{}
	for t, k := range s.tenants {
		kcs[t] = k.keycert
	}
	cas, escrow, secrets := map[string]string{}, map[string]string{}, map[string]string{}
	for t, k := range s.tenants {
		if k.escrowPub != nil {
			escrow[t] = base64.StdEncoding.EncodeToString(k.escrowPub[:])
		}
		if k.secretsPub != nil {
			secrets[t] = base64.StdEncoding.EncodeToString(k.secretsPub[:])
		}
		if k.sshCA != nil {
			cas[t] = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.sshCA.PublicKey())))
		}
	}
	repos, classic := map[string][]string{}, map[string][]string{}
	for t, k := range s.tenants {
		repos[t], classic[t] = sortedKeys(k.repoKeys), sortedKeys(k.classic)
	}
	writeJSON(w, http.StatusOK, TrustResponse{Roots: s.roots, TrustStatement: s.trust, KeyCerts: kcs, CAPEM: string(pki.CertPEM(s.ca)), SSHUserCAs: cas, EscrowKeys: escrow, SecretsKeys: secrets,
		RepositoryKeys: repos, ClassicSnaps: classic})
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
	// Every resource must be of a known kind and obey that kind's rules,
	// whatever the server asks: no account with root's ID or outside
	// LinTune's ranges, no sudo for anyone but the sysadmin group, no
	// command without a password. From phase 7, revisions must also carry
	// approvals that this service verifies itself.
	for _, res := range m.Resources {
		spec, err := resources.Validate(res.Kind, res.ID, res.Spec)
		if err == nil {
			err = tk.allowed(res.ID, spec)
		}
		if err != nil {
			fail(w, http.StatusUnprocessableEntity, fmt.Errorf("resource %s/%s: %w", res.Kind, res.ID, err))
			return
		}
	}
	env, err := protocol.Sign(protocol.TypeManifest, m, tk.key)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if err := s.log.append(logEntry{Kind: "manifest", Tenant: m.Tenant, Subject: m.SystemID,
		Detail: fmt.Sprintf("generation=%d resources=%d mode=%s", m.Generation, len(m.Resources), m.Mode), KeyID: env.KeyID, Digest: env.PayloadDigest()}); err != nil {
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

// SSHCertificateRequest asks for an SSH user certificate for an
// administrative account's hardware-backed key.
type SSHCertificateRequest struct {
	Tenant          string `json:"tenant"`
	PublicKey       string `json:"public_key"`
	Principal       string `json:"principal"`
	KeyID           string `json:"key_id"`
	ValiditySeconds int    `json:"validity_seconds"`
}

// SSHCertificateResponse returns the certificate in authorized_keys form.
type SSHCertificateResponse struct {
	Certificate string    `json:"certificate"`
	Serial      string    `json:"serial"` // decimal, as JSON numbers cannot hold every uint64 exactly
	ValidBefore time.Time `json:"valid_before"`
}

var (
	adminPrincipalRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,27}-adm$`)
	sshKeyIDRE       = regexp.MustCompile(`^[A-Za-z0-9@._:+-]{1,120}$`)
)

// handleSSHCertificate certifies an administrative account's SSH key. Only
// hardware-backed (security key) types are accepted, the certificate
// requires the key's PIN to be verified at every use, permits only a
// terminal, and lasts at most a day.
func (s *Service) handleSSHCertificate(w http.ResponseWriter, r *http.Request) {
	var req SSHCertificateRequest
	if err := decode(r, &req); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tk, ok := s.tenants[req.Tenant]
	if !ok || tk.sshCA == nil {
		fail(w, http.StatusUnprocessableEntity, errors.New("no SSH certificate authority for this tenant"))
		return
	}
	if !adminPrincipalRE.MatchString(req.Principal) {
		fail(w, http.StatusUnprocessableEntity, errors.New("SSH certificates are issued only to administrative accounts"))
		return
	}
	if !sshKeyIDRE.MatchString(req.KeyID) {
		fail(w, http.StatusUnprocessableEntity, errors.New("invalid key id"))
		return
	}
	if req.ValiditySeconds < 60 || req.ValiditySeconds > 86400 {
		fail(w, http.StatusUnprocessableEntity, errors.New("validity must be between a minute and a day"))
		return
	}
	pub, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(req.PublicKey))
	if err != nil || len(bytes.TrimSpace(rest)) != 0 {
		fail(w, http.StatusUnprocessableEntity, errors.New("public key could not be read"))
		return
	}
	if t := pub.Type(); t != ssh.KeyAlgoSKED25519 && t != ssh.KeyAlgoSKECDSA256 {
		fail(w, http.StatusUnprocessableEntity, errors.New("only hardware-backed (sk-) keys are certified"))
		return
	}
	var serialBytes [8]byte
	if _, err := rand.Read(serialBytes[:]); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	now := s.now()
	cert := &ssh.Certificate{
		Key: pub, Serial: binary.BigEndian.Uint64(serialBytes[:]), CertType: ssh.UserCert,
		KeyId: req.KeyID, ValidPrincipals: []string{req.Principal},
		ValidAfter: uint64(now.Add(-5 * time.Minute).Unix()), ValidBefore: uint64(now.Add(time.Duration(req.ValiditySeconds) * time.Second).Unix()),
		Permissions: ssh.Permissions{
			CriticalOptions: map[string]string{"verify-required": ""},
			Extensions:      map[string]string{"permit-pty": ""},
		},
	}
	if err := cert.SignCert(rand.Reader, tk.sshCA); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if err := s.log.append(logEntry{Kind: "ssh-certificate", Tenant: req.Tenant, Subject: req.Principal,
		Detail: fmt.Sprintf("serial=%d key=%s id=%s", cert.Serial, ssh.FingerprintSHA256(pub), req.KeyID), Digest: ssh.FingerprintSHA256(cert)}); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, SSHCertificateResponse{Certificate: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))),
		Serial: strconv.FormatUint(cert.Serial, 10), ValidBefore: time.Unix(int64(cert.ValidBefore), 0).UTC()})
}

// EscrowOpenRequest asks for a sealed break-glass password to be opened and
// sealed again to a one-time key of the administrator who retrieves it, so
// that it is never in plain text outside the signer and their browser.
type EscrowOpenRequest struct {
	Tenant    string `json:"tenant"`
	Sealed    string `json:"sealed"`    // base64, sealed to the tenant's escrow key
	Recipient string `json:"recipient"` // base64 X25519 public key, one-time
	Reference string `json:"reference"` // the retrieval, for the signing log
}

// handleEscrowOpen re-seals an escrowed secret to a one-time recipient key.
// The worker calls it only for a retrieval that a second administrator has
// approved; every call is written to the signing log.
func (s *Service) handleEscrowOpen(w http.ResponseWriter, r *http.Request) {
	var req EscrowOpenRequest
	if err := decode(r, &req); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tk, ok := s.tenants[req.Tenant]
	if !ok || tk.escrow == nil {
		fail(w, http.StatusUnprocessableEntity, errors.New("no escrow key for this tenant"))
		return
	}
	if !sshKeyIDRE.MatchString(req.Reference) {
		fail(w, http.StatusUnprocessableEntity, errors.New("invalid reference"))
		return
	}
	sealed, err1 := base64.StdEncoding.DecodeString(req.Sealed)
	recipient, err2 := base64.StdEncoding.DecodeString(req.Recipient)
	if err1 != nil || err2 != nil || len(recipient) != 32 || len(sealed) > 4096 {
		fail(w, http.StatusUnprocessableEntity, errors.New("sealed data or recipient key could not be read"))
		return
	}
	plain, ok := box.OpenAnonymous(nil, sealed, tk.escrowPub, tk.escrow)
	if !ok {
		fail(w, http.StatusUnprocessableEntity, errors.New("the sealed data was not made for this tenant's escrow key"))
		return
	}
	var to [32]byte
	copy(to[:], recipient)
	out, err := box.SealAnonymous(nil, plain, &to, rand.Reader)
	for i := range plain {
		plain[i] = 0
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if err := s.log.append(logEntry{Kind: "escrow-open", Tenant: req.Tenant, Subject: req.Reference,
		Detail: "re-sealed to a one-time key", Digest: hex.EncodeToString(sha256Sum(sealed))}); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"sealed": base64.StdEncoding.EncodeToString(out)})
}

// SecretsSealRequest asks for a system's secrets, sealed to the tenant's
// secrets key, to be sealed again to the system's own key.
type SecretsSealRequest struct {
	Tenant    string            `json:"tenant"`
	SystemID  string            `json:"system_id"`
	Recipient string            `json:"recipient"` // base64 X25519 public key of the system
	Secrets   map[string]string `json:"secrets"`   // name: base64, sealed to the secrets key
}

var secretNameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

// handleSecretsSeal seals secrets again for one system. The plain text
// exists only here, for the moment it takes; every call is logged with the
// system, the names and the key they were sealed to.
func (s *Service) handleSecretsSeal(w http.ResponseWriter, r *http.Request) {
	var req SecretsSealRequest
	if err := decode(r, &req); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tk, ok := s.tenants[req.Tenant]
	if !ok || tk.secrets == nil {
		fail(w, http.StatusUnprocessableEntity, errors.New("no secrets key for this tenant"))
		return
	}
	if !protocol.ValidSystemID(req.SystemID) || len(req.Secrets) == 0 || len(req.Secrets) > resources.MaxAppSecrets {
		fail(w, http.StatusUnprocessableEntity, errors.New("a system and 1 to 100 secrets are needed"))
		return
	}
	recipient, err := base64.StdEncoding.DecodeString(req.Recipient)
	if err != nil || len(recipient) != 32 {
		fail(w, http.StatusUnprocessableEntity, errors.New("the system's key could not be read"))
		return
	}
	var to [32]byte
	copy(to[:], recipient)
	out := map[string]string{}
	names := make([]string, 0, len(req.Secrets))
	for n, v := range req.Secrets {
		sealed, err := base64.StdEncoding.DecodeString(v)
		if !secretNameRE.MatchString(n) || err != nil || len(sealed) > 8192 {
			fail(w, http.StatusUnprocessableEntity, fmt.Errorf("secret %q could not be read", n))
			return
		}
		plain, ok := box.OpenAnonymous(nil, sealed, tk.secretsPub, tk.secrets)
		if !ok {
			fail(w, http.StatusUnprocessableEntity, fmt.Errorf("secret %q was not sealed to this tenant's secrets key", n))
			return
		}
		again, err := box.SealAnonymous(nil, plain, &to, rand.Reader)
		for i := range plain {
			plain[i] = 0
		}
		if err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		out[n] = base64.StdEncoding.EncodeToString(again)
		names = append(names, n)
	}
	sort.Strings(names)
	if err := s.log.append(logEntry{Kind: "secrets-seal", Tenant: req.Tenant, Subject: req.SystemID,
		Detail: "secrets=" + strings.Join(names, ","), Digest: hex.EncodeToString(sha256Sum(recipient))}); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"secrets": out})
}

// SupportGrantRequest asks for a support session to be authorised.
type SupportGrantRequest struct {
	Grant protocol.SupportGrant `json:"grant"`
}

// handleSupportGrant signs a support grant with the tenant's online key. It
// checks the grant's structure and that its times are current, and writes it
// to the signing log with the administrator, the session and its length.
func (s *Service) handleSupportGrant(w http.ResponseWriter, r *http.Request) {
	var req SupportGrantRequest
	if err := decode(r, &req); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	g := req.Grant
	g.Type = protocol.TypeSupportGrant
	if err := g.Validate(); err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	tk, ok := s.tenants[g.Tenant]
	if !ok {
		fail(w, http.StatusUnprocessableEntity, errors.New("no signing key for this tenant"))
		return
	}
	now := s.now()
	if g.NotBefore.After(now.Add(5*time.Minute)) || g.NotBefore.Before(now.Add(-5*time.Minute)) {
		fail(w, http.StatusUnprocessableEntity, errors.New("a support session starts now"))
		return
	}
	if g.NotAfter.After(tk.kc.NotAfter) {
		fail(w, http.StatusUnprocessableEntity, errors.New("the session would outlast the signing key's certificate"))
		return
	}
	env, err := protocol.Sign(protocol.TypeSupportGrant, g, tk.key)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if err := s.log.append(logEntry{Kind: "support-grant", Tenant: g.Tenant, Subject: g.SystemID,
		Detail: fmt.Sprintf("session=%s kind=%s admin=%s minutes=%d", g.SessionID, g.Kind, g.Admin, int(g.NotAfter.Sub(g.NotBefore).Minutes())),
		KeyID:  env.KeyID, Digest: env.PayloadDigest()}); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.SignedSupportGrant{KeyCert: tk.keycert, Grant: env})
}

func sha256Sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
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

// allowed applies the operator's allow-lists, which go beyond the rules the
// agent also checks: software comes only from repositories whose keys the
// operator has named, and only the snaps the operator has named may have
// classic confinement.
func (tk *tenantKeys) allowed(id string, spec any) error {
	switch v := spec.(type) {
	case resources.AptRepository:
		fps, err := resources.KeyFingerprints(v.Key)
		if err != nil {
			return err
		}
		for _, fp := range fps {
			if !tk.repoKeys[fp] {
				return fmt.Errorf("the repository's key %s is not among the signing service's repository keys", fp)
			}
		}
	case resources.Snap:
		if v.Classic && !tk.classic[id] {
			return fmt.Errorf("the snap %s may not have classic confinement: it is not among the signing service's classic snaps", id)
		}
	}
	return nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
