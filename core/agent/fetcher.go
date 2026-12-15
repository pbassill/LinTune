// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/pbassill/lintune/core/pki"
	"github.com/pbassill/lintune/core/protocol"
)

// HeartbeatInterval is the base interval between heartbeats.
const HeartbeatInterval = 60 * time.Second

// InventoryInterval is how often a full inventory is sent regardless.
const InventoryInterval = 4 * time.Hour

type heartbeatResponse struct {
	Status       string    `json:"status"` // pending, active, retired, lost
	Generation   uint64    `json:"generation"`
	InventoryDue bool      `json:"inventory_due"`
	ServerTime   time.Time `json:"server_time"`
	// Support lists the support sessions waiting for this system.
	Support []string `json:"support,omitempty"`
}

type fetcherState struct {
	LastInventory  time.Time `json:"last_inventory"`
	ReportedResult uint64    `json:"reported_result"`
	// Deposited is the creation time of the last escrow deposit made.
	Deposited time.Time `json:"deposited"`
	// PatchReported is the finish time of the last patching report sent.
	PatchReported time.Time `json:"patch_reported"`
	// SettingsDigest and SettingsReported: the last settings report sent,
	// which is sent again only when it changes, or hourly.
	SettingsDigest   string    `json:"settings_digest,omitempty"`
	SettingsReported time.Time `json:"settings_reported"`
	// AppsDigest and AppsReported: the last application configuration
	// report sent.
	AppsDigest   string    `json:"apps_digest,omitempty"`
	AppsReported time.Time `json:"apps_reported"`
	// DisksDeposited is, for each volume, the creation time of the last
	// recovery key deposited; DisksDigest and DisksReported, the last disks
	// report sent.
	DisksDeposited map[string]time.Time `json:"disks_deposited,omitempty"`
	DisksDigest    string               `json:"disks_digest,omitempty"`
	DisksReported  time.Time            `json:"disks_reported"`
	// CompanionSynced and CompanionGeneration: when the desktop companion's
	// requests and offers were last exchanged, and at which generation.
	CompanionSynced     time.Time `json:"companion_synced"`
	CompanionGeneration uint64    `json:"companion_generation"`
	// SupportStarted records the support sessions taken up, so that each
	// is taken up once.
	SupportStarted map[string]time.Time `json:"support_started,omitempty"`
}

// FetcherStatus is published for the lintune command.
type FetcherStatus struct {
	SystemID          string    `json:"system_id"`
	Tenant            string    `json:"tenant"`
	Server            string    `json:"server"`
	ServerStatus      string    `json:"server_status"`
	LastHeartbeat     time.Time `json:"last_heartbeat"`
	LastError         string    `json:"last_error,omitempty"`
	LastErrorAt       time.Time `json:"last_error_at,omitempty"`
	TargetGeneration  uint64    `json:"target_generation"`
	SpooledGeneration uint64    `json:"spooled_generation"`
	CertificateExpiry time.Time `json:"certificate_expiry"`
	LastInventory     time.Time `json:"last_inventory"`
	AgentVersion      string    `json:"agent_version"`
	// DisksDeposited tells the applier which recovery keys the server holds,
	// so that it may retire the keys they replace.
	DisksDeposited map[string]time.Time `json:"disks_deposited,omitempty"`
}

// Fetcher is the unprivileged half of the agent.
type Fetcher struct {
	p      Paths
	c      *client
	cfg    *AgentConfig
	trust  *protocol.TrustStore
	state  fetcherState
	status FetcherStatus
	now    func() time.Time
	// once is a single check-in asked for by hand, which exchanges
	// everything at once, the desktop companion's news included.
	once bool
}

// NewFetcher loads the enrolled agent's configuration.
func NewFetcher(p Paths) (*Fetcher, error) {
	c, cfg, err := clientFromDisk(p)
	if err != nil {
		return nil, err
	}
	var store protocol.TrustStore
	if err := readJSON(p.TrustFile(), &store); err != nil {
		return nil, err
	}
	f := &Fetcher{p: p, c: c, cfg: cfg, trust: &store, now: func() time.Time { return time.Now().UTC() }}
	_ = readJSON(p.FetcherState(), &f.state)
	f.status = FetcherStatus{SystemID: cfg.SystemID, Tenant: cfg.Tenant, Server: cfg.ServerURL, AgentVersion: Version}
	return f, nil
}

func (f *Fetcher) spooledGeneration() uint64 {
	var sm protocol.SignedManifest
	if err := readJSON(f.p.SpoolManifest(), &sm); err != nil {
		return 0
	}
	m, err := f.trust.VerifyManifest(&sm, protocol.ManifestCheck{Tenant: f.cfg.Tenant, SystemID: f.cfg.SystemID, Now: f.now()})
	if err != nil {
		return 0
	}
	return m.Generation
}

// Cycle performs one heartbeat and whatever it calls for.
func (f *Fetcher) Cycle() error {
	var hb heartbeatResponse
	if err := f.c.do("GET", "/agent/v1/heartbeat", nil, &hb); err != nil {
		return err
	}
	f.status.LastHeartbeat = f.now()
	f.status.ServerStatus = hb.Status
	f.status.TargetGeneration = hb.Generation
	if hb.Status != "active" {
		return nil
	}

	if len(hb.Support) > 0 {
		if err := f.startSupport(hb.Support); err != nil {
			log.Printf("support: %v", err)
		}
	}

	spooled := f.spooledGeneration()
	if hb.Generation > spooled {
		if err := f.fetchManifest(spooled); err != nil {
			return fmt.Errorf("manifest: %w", err)
		}
	}
	f.status.SpooledGeneration = f.spooledGeneration()

	if hb.InventoryDue || f.now().Sub(f.state.LastInventory) > InventoryInterval {
		inv := CollectInventory()
		// What only root can read, left by the applier for this account.
		var pf PrivilegedFacts
		if readJSON(f.p.PrivilegedFacts(), &pf) == nil {
			inv.Facts["privileged"] = pf
		}
		if err := f.c.do("POST", "/agent/v1/inventory", inv, nil); err != nil {
			return fmt.Errorf("inventory: %w", err)
		}
		f.state.LastInventory = f.now()
	}
	f.status.LastInventory = f.state.LastInventory

	if err := f.sendResults(); err != nil {
		return fmt.Errorf("report: %w", err)
	}
	if err := f.depositEscrow(); err != nil {
		return fmt.Errorf("escrow: %w", err)
	}
	if err := f.sendSettings(); err != nil {
		return err
	}
	if err := f.sendAppConfig(); err != nil {
		return fmt.Errorf("application configuration report: %w", err)
	}
	if err := f.depositDiskKeys(); err != nil {
		return fmt.Errorf("recovery key escrow: %w", err)
	}
	if err := f.sendDisks(); err != nil {
		return fmt.Errorf("disks report: %w", err)
	}
	if err := f.sendPatchReports(); err != nil {
		return fmt.Errorf("patching report: %w", err)
	}
	// People's requests from the desktop companion; a failure here waits
	// for the next round and holds nothing else up.
	if err := f.syncCompanion(); err != nil {
		log.Printf("companion: %v", err)
	}
	if err := f.renewIfDue(); err != nil {
		return fmt.Errorf("certificate renewal: %w", err)
	}
	return nil
}

// fetchManifest downloads, verifies and spools the current manifest. The
// applier verifies it again for itself before acting on it.
func (f *Fetcher) fetchManifest(current uint64) error {
	var sm protocol.SignedManifest
	if err := f.c.do("GET", "/agent/v1/manifest", nil, &sm); err != nil {
		return err
	}
	if _, err := f.trust.VerifyManifest(&sm, protocol.ManifestCheck{Tenant: f.cfg.Tenant, SystemID: f.cfg.SystemID, LastGeneration: current, Now: f.now()}); err != nil {
		return err
	}
	return writeJSONAtomic(f.p.SpoolManifest(), sm, 0o644)
}

// Result is written by the applier for each generation it acts on.
type Result struct {
	Generation uint64           `json:"generation"`
	Status     string           `json:"status"` // applied, observed, failed, refused
	Detail     string           `json:"detail,omitempty"`
	At         time.Time        `json:"at"`
	Resources  []ResourceResult `json:"resources"`
}

// ResourceResult is the outcome for one resource.
type ResourceResult struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Outcome string `json:"outcome"` // unchanged, changed, failed, unsupported
	Detail  string `json:"detail,omitempty"`
}

func (f *Fetcher) sendResults() error {
	entries, err := os.ReadDir(f.p.ResultsDir())
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "result-") && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, n := range names {
		var r Result
		if err := readJSON(filepath.Join(f.p.ResultsDir(), n), &r); err != nil {
			continue
		}
		if r.Generation <= f.state.ReportedResult {
			continue
		}
		if err := f.c.do("POST", "/agent/v1/report", r, nil); err != nil {
			return err
		}
		f.state.ReportedResult = r.Generation
	}
	return nil
}

// depositEscrow hands the server a sealed break-glass password that the
// applier has made, once. The fetcher cannot open it.
func (f *Fetcher) depositEscrow() error {
	d, err := readEscrowDeposit(f.p.EscrowDeposit())
	if err != nil || !d.CreatedAt.After(f.state.Deposited) {
		return nil
	}
	if err := f.c.do("POST", "/agent/v1/escrow", d, nil); err != nil {
		return err
	}
	f.state.Deposited = d.CreatedAt
	return nil
}

// depositDiskKeys hands the server each sealed recovery key the applier has
// made, once, and tells the applier which the server now holds.
func (f *Fetcher) depositDiskKeys() error {
	if f.state.DisksDeposited == nil {
		f.state.DisksDeposited = map[string]time.Time{}
	}
	f.status.DisksDeposited = f.state.DisksDeposited
	var deps []DiskDeposit
	if readJSON(f.p.DiskDeposits(), &deps) != nil {
		return nil
	}
	for _, d := range deps {
		if f.state.DisksDeposited[d.UUID].Equal(d.CreatedAt) {
			continue
		}
		if err := f.c.do("POST", "/agent/v1/escrow", d, nil); err != nil {
			return err
		}
		f.state.DisksDeposited[d.UUID] = d.CreatedAt
	}
	f.status.DisksDeposited = f.state.DisksDeposited
	return nil
}

// sendDisks sends the disks report when it changes, and hourly.
func (f *Fetcher) sendDisks() error {
	rep, err := disksSnapshot(f.p)
	if err != nil {
		return nil
	}
	body, _ := json.Marshal(struct {
		V []DiskVolume
		U []Unencrypted
		E []DiskEvent
		P string
	}{rep.Volumes, rep.Unencrypted, rep.Events, rep.Policy})
	d := digest(body)
	if d == f.state.DisksDigest && time.Since(f.state.DisksReported) < time.Hour {
		return nil
	}
	if err := f.c.do("POST", "/agent/v1/disks", rep, nil); err != nil {
		return err
	}
	f.state.DisksDigest, f.state.DisksReported = d, time.Now().UTC()
	return nil
}

// renewIfDue replaces the agent certificate when it has less than a third of
// its life left.
func (f *Fetcher) renewIfDue() error {
	b, err := os.ReadFile(f.p.CertFile())
	if err != nil {
		return err
	}
	cert, err := pki.ParseCertPEM(b)
	if err != nil {
		return err
	}
	f.status.CertificateExpiry = cert.NotAfter
	life := cert.NotAfter.Sub(cert.NotBefore)
	if f.now().Before(cert.NotAfter.Add(-life / 3)) {
		return nil
	}
	key, csr, err := pki.NewClientRequest(f.cfg.SystemID)
	if err != nil {
		return err
	}
	var resp struct {
		CertificatePEM string `json:"certificate_pem"`
	}
	if err := f.c.do("POST", "/agent/v1/certificate/renew", map[string]string{"csr_pem": string(csr)}, &resp); err != nil {
		return err
	}
	nc, err := pki.ParseCertPEM([]byte(resp.CertificatePEM))
	if err != nil {
		return err
	}
	if !key.PublicKey.Equal(nc.PublicKey) || nc.Subject.CommonName != f.cfg.SystemID {
		return errors.New("renewed certificate does not match the request")
	}
	pool := x509.NewCertPool()
	caPEM, _ := os.ReadFile(f.p.CAFile())
	pool.AppendCertsFromPEM(caPEM)
	if _, err := nc.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("renewed certificate does not chain to the pinned authority: %w", err)
	}
	keyPEM, err := pki.KeyPEM(key)
	if err != nil {
		return err
	}
	if err := writeAtomic(f.p.KeyFile(), keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeAtomic(f.p.CertFile(), []byte(resp.CertificatePEM), 0o644); err != nil {
		return err
	}
	kp, err := tls.X509KeyPair([]byte(resp.CertificatePEM), keyPEM)
	if err != nil {
		return err
	}
	tlsCfg, err := pinnedTLS(caPEM, f.cfg.ServerName, &kp)
	if err != nil {
		return err
	}
	f.c = newClient(f.cfg.ServerURL, tlsCfg)
	f.status.CertificateExpiry = nc.NotAfter
	return nil
}

// Once performs one cycle and saves what it learnt, as each cycle of Run does,
// so that a run by hand does not repeat a deposit or an inventory.
func (f *Fetcher) Once() error {
	f.once = true
	err := f.Cycle()
	if err != nil {
		f.status.LastError, f.status.LastErrorAt = err.Error(), f.now()
	}
	f.persist()
	return err
}

func (f *Fetcher) persist() {
	if err := writeJSONAtomic(f.p.FetcherState(), f.state, 0o600); err != nil {
		log.Printf("save state: %v", err)
	}
	if err := writeJSONAtomic(f.p.FetcherStatus(), f.status, 0o644); err != nil {
		log.Printf("save status: %v", err)
	}
}

// Run loops until the context ends, with jitter so that a fleet does not
// check in all at once.
func (f *Fetcher) Run(ctx context.Context) {
	backoff := time.Duration(0)
	for {
		if err := f.Cycle(); err != nil {
			log.Printf("cycle: %v", err)
			f.status.LastError, f.status.LastErrorAt = err.Error(), f.now()
			if backoff < 10*time.Minute {
				backoff = backoff*2 + 30*time.Second
			}
		} else {
			f.status.LastError = ""
			backoff = 0
		}
		f.persist()
		wait := HeartbeatInterval + time.Duration(rand.Int64N(int64(10*time.Second))) + backoff
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// sendPatchReports hands the server the patching runs it has not yet seen.
func (f *Fetcher) sendPatchReports() error {
	var reps []PatchReport
	if err := readJSON(f.p.PatchReports(), &reps); err != nil {
		return nil
	}
	for _, r := range reps {
		if !r.Finished.After(f.state.PatchReported) {
			continue
		}
		if err := f.c.do("POST", "/agent/v1/patching", r, nil); err != nil {
			return err
		}
		f.state.PatchReported = r.Finished
	}
	return nil
}

// sendSettings sends the applier's settings report when it has changed, and
// at least hourly while there is one.
func (f *Fetcher) sendSettings() error {
	rep, err := settingsSnapshot(f.p)
	if err != nil {
		return nil
	}
	body, _ := json.Marshal(struct {
		G uint64
		S []SettingState
		E []ConfigEvent
	}{rep.Generation, rep.Settings, rep.Events})
	d := digest(body)
	if d == f.state.SettingsDigest && time.Since(f.state.SettingsReported) < time.Hour {
		return nil
	}
	if err := f.c.do("POST", "/agent/v1/settings", rep, nil); err != nil {
		return err
	}
	f.state.SettingsDigest, f.state.SettingsReported = d, time.Now().UTC()
	return nil
}

// sendAppConfig sends the application configuration report when it has
// changed, and at least hourly while there is one.
func (f *Fetcher) sendAppConfig() error {
	rep, err := appConfigSnapshot(f.p)
	if err != nil {
		return nil
	}
	body, _ := json.Marshal(struct {
		G uint64
		K string
		A []AppState
		E []ConfigEvent
	}{rep.Generation, rep.SecretsKey, rep.Apps, rep.Events})
	d := digest(body)
	if d == f.state.AppsDigest && time.Since(f.state.AppsReported) < time.Hour {
		return nil
	}
	if err := f.c.do("POST", "/agent/v1/app-config", rep, nil); err != nil {
		return err
	}
	f.state.AppsDigest, f.state.AppsReported = d, time.Now().UTC()
	return nil
}
