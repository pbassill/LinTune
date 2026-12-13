// SPDX-License-Identifier: Apache-2.0

// Package agent implements the LinTune agent: an unprivileged fetcher that is
// the only part to speak to the server, and a privileged applier that has no
// network at all and acts only on manifests it has verified for itself.
package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Version is set at build time.
var Version = "0.1.0-dev"

// Paths locates the agent's files. Every path can be moved under a prefix by
// setting LINTUNE_ROOT, which the tests use.
type Paths struct {
	Root string
}

// DefaultPaths returns the paths for this host.
func DefaultPaths() Paths { return Paths{Root: os.Getenv("LINTUNE_ROOT")} }

func (p Paths) j(parts ...string) string { return filepath.Join(append([]string{p.Root}, parts...)...) }

// Root-owned configuration, readable by the fetcher.
func (p Paths) ConfigDir() string   { return p.j("/etc/lintune") }
func (p Paths) AgentConfig() string { return p.j("/etc/lintune/agent.json") }
func (p Paths) TrustFile() string   { return p.j("/etc/lintune/trust.json") }
func (p Paths) CAFile() string      { return p.j("/etc/lintune/ca.pem") }

// State.
func (p Paths) StateDir() string   { return p.j("/var/lib/lintune") }
func (p Paths) FetcherDir() string { return p.j("/var/lib/lintune/fetcher") } // lintune, 0700
func (p Paths) SpoolDir() string   { return p.j("/var/lib/lintune/spool") }   // lintune, 0755
func (p Paths) ResultsDir() string { return p.j("/var/lib/lintune/results") } // root:lintune, 0750
func (p Paths) ApplierDir() string { return p.j("/var/lib/lintune/applier") } // root, 0700
func (p Paths) StatusDir() string  { return p.j("/var/lib/lintune/status") }  // lintune, 0755

func (p Paths) KeyFile() string       { return filepath.Join(p.FetcherDir(), "key.pem") }
func (p Paths) CertFile() string      { return filepath.Join(p.FetcherDir(), "cert.pem") }
func (p Paths) FetcherState() string  { return filepath.Join(p.FetcherDir(), "state.json") }
func (p Paths) SpoolManifest() string { return filepath.Join(p.SpoolDir(), "manifest.json") }

// PatchState is the applier's record of patching.
func (p Paths) PatchState() string { return filepath.Join(p.ApplierDir(), "patch.json") }

// PatchReports holds the latest patching runs, for the fetcher to send.
// SettingsState is the applier's record of the settings in force and the
// files it wrote.
func (p Paths) SettingsState() string { return filepath.Join(p.ApplierDir(), "settings.json") }

// SettingsReport is the settings report the fetcher sends.
func (p Paths) SettingsReport() string { return filepath.Join(p.ResultsDir(), "settings.json") }

func (p Paths) PatchReports() string { return filepath.Join(p.ResultsDir(), "patch-reports.json") }

// SoftwareHolds lists the packages LinTune itself has held.
func (p Paths) SoftwareHolds() string { return filepath.Join(p.ApplierDir(), "holds.json") }
func (p Paths) ApplierState() string  { return filepath.Join(p.ApplierDir(), "state.json") }

// BreakglassState records the rotation of the break-glass password last made.
func (p Paths) BreakglassState() string { return filepath.Join(p.ApplierDir(), "breakglass.json") }

// EscrowDeposit is a sealed break-glass password waiting for the fetcher.
func (p Paths) EscrowDeposit() string { return filepath.Join(p.ResultsDir(), "escrow-breakglass.json") }

// DisksState is the applier's record of the LUKS2 volumes it manages.
func (p Paths) DisksState() string { return filepath.Join(p.ApplierDir(), "disks.json") }

// DiskKeyDir holds each volume's management key, sealed with systemd-creds.
func (p Paths) DiskKeyDir() string { return filepath.Join(p.ApplierDir(), "disk-keys") }

// DisksPoke asks the applier to look at the disks now, not at its next round.
func (p Paths) DisksPoke() string { return filepath.Join(p.ApplierDir(), "disks-poke") }

// DisksReport is the disks report, for the fetcher to send.
func (p Paths) DisksReport() string { return filepath.Join(p.ResultsDir(), "disks.json") }

// DiskDeposits are sealed recovery keys waiting for the fetcher to deposit.
func (p Paths) DiskDeposits() string { return filepath.Join(p.ResultsDir(), "escrow-disks.json") }

// DiskHandover holds, for a system built by LinTune, the build's one-time
// passphrase for each volume, which the applier uses once and deletes.
// AppConfigState is the applier's record of the application configuration
// it manages, and the values keys had before LinTune set them.
func (p Paths) AppConfigState() string { return filepath.Join(p.ApplierDir(), "appconfig.json") }

// AppConfigReport is the application configuration report for the server.
func (p Paths) AppConfigReport() string { return filepath.Join(p.ResultsDir(), "appconfig.json") }

func (p Paths) DiskHandover() string  { return p.j("/etc/lintune/disk-handover") }
func (p Paths) FetcherStatus() string { return filepath.Join(p.StatusDir(), "fetcher.json") }
func (p Paths) ApplierStatus() string { return filepath.Join(p.ResultsDir(), "applier-status.json") }
func (p Paths) PrivilegedFacts() string {
	return filepath.Join(p.ResultsDir(), "privileged-facts.json")
}

// AgentConfig is written at enrolment.
type AgentConfig struct {
	ServerURL  string `json:"server_url"`
	ServerName string `json:"server_name"`
	Tenant     string `json:"tenant"`
	SystemID   string `json:"system_id"`
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// writeAtomic writes a file by renaming a temporary file into place, so that
// a reader never sees a partial file.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func writeJSONAtomic(path string, v any, mode os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(b, '\n'), mode)
}
