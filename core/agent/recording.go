// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
)

// Session recording. On a system its policy names, sudo sends what is done
// through it to LinTune's recorder as it happens: the output of every
// command, and the keystrokes too if the policy asks, over TLS, with the
// system's own certificate, to a recorder whose certificate LinTune's
// authority issued. The record leaves the system as it is made, so root on
// the system cannot alter what has been sent. In strict mode sudo refuses
// to run a command while the recorder cannot be reached; otherwise it runs
// the command unrecorded.
//
// Recording needs the original sudo (sudo.ws). Where sudo-rs provides sudo,
// as it does by default from Ubuntu 25.10, the applier switches the sudo
// alternative to sudo.ws while recording is in force, and back afterwards.

// RecordingSudoers is LinTune's sudoers file for recording, read after the
// roles' files so that its settings stand.
const RecordingSudoers = "/etc/sudoers.d/zz-lintune-recording"

// recordingInterval is how often the applier checks that recording is in
// place between manifests.
const recordingInterval = 15 * time.Minute

// RecordingState is the applier's record of what it changed.
func (p Paths) RecordingState() string { return filepath.Join(p.ApplierDir(), "recording.json") }

type recordingState struct {
	// Provider is set when the applier switched sudo's provider: what it
	// was, so that it can be put back.
	Provider  *providerChoice `json:"provider,omitempty"`
	CheckedAt time.Time       `json:"checked_at"`
}

type providerChoice struct {
	Auto  bool   `json:"auto"`
	Value string `json:"value"`
}

// sudoAlternative reads update-alternatives' choice for sudo. ok is false
// where sudo is no alternative, as on Ubuntu 24.04.
func (a *Applier) sudoAlternative() (choice providerChoice, ok bool) {
	out, err := a.runner("", "update-alternatives", "--query", "sudo")
	if err != nil {
		return choice, false
	}
	for _, line := range strings.Split(out, "\n") {
		if v, found := strings.CutPrefix(line, "Status: "); found {
			choice.Auto = strings.TrimSpace(v) == "auto"
		}
		if v, found := strings.CutPrefix(line, "Value: "); found {
			choice.Value = strings.TrimSpace(v)
		}
	}
	return choice, choice.Value != ""
}

// classicSudo makes sure the original sudo provides sudo, and returns the
// choice it replaced, if it changed one.
func (a *Applier) classicSudo() (*providerChoice, error) {
	cur, ok := a.sudoAlternative()
	if !ok || filepath.Base(cur.Value) == "sudo.ws" {
		return nil, nil
	}
	ws := "/usr/bin/sudo.ws"
	if _, err := os.Stat(a.p.j(ws)); err != nil {
		return nil, errors.New("recording needs the original sudo, which is not installed here: install the sudo package")
	}
	if _, err := a.runner("", "update-alternatives", "--set", "sudo", ws); err != nil {
		return nil, fmt.Errorf("sudo could not be switched to the original sudo for recording: %w", err)
	}
	return &cur, nil
}

// restoreSudo puts back the provider the applier replaced.
func (a *Applier) restoreSudo(prev *providerChoice) error {
	if prev == nil {
		return nil
	}
	if prev.Auto {
		_, err := a.runner("", "update-alternatives", "--auto", "sudo")
		return err
	}
	_, err := a.runner("", "update-alternatives", "--set", "sudo", prev.Value)
	return err
}

// recordingSudoers renders the file. The certificate and key are the
// agent's own.
func (a *Applier) recordingSudoers(r resources.SessionRecording) string {
	var b strings.Builder
	b.WriteString(managedHeader)
	b.WriteString("# What is done through sudo here is sent to LinTune's recorder as it happens.\n")
	b.WriteString("Defaults log_output\n")
	if r.Input {
		b.WriteString("Defaults log_input\n")
	}
	fmt.Fprintf(&b, "Defaults log_servers = %s(tls)\n", r.Server)
	fmt.Fprintf(&b, "Defaults log_server_cabundle = %s\n", strings.TrimPrefix(a.p.CAFile(), a.p.Root))
	fmt.Fprintf(&b, "Defaults log_server_peer_cert = %s\n", strings.TrimPrefix(a.p.CertFile(), a.p.Root))
	fmt.Fprintf(&b, "Defaults log_server_peer_key = %s\n", strings.TrimPrefix(a.p.KeyFile(), a.p.Root))
	b.WriteString("Defaults log_server_verify, log_server_keepalive, log_server_timeout = 30\n")
	if !r.Strict {
		b.WriteString("Defaults ignore_iolog_errors\n")
	}
	return b.String()
}

// visudo is the original sudo's visudo, which knows the recording settings.
func (a *Applier) visudo() string {
	if _, err := os.Stat(a.p.j("/usr/sbin/visudo.ws")); err == nil {
		return "visudo.ws"
	}
	return "visudo"
}

func (a *Applier) recordingTick(list []protocol.Resource, fresh bool) []ResourceResult {
	var st recordingState
	_ = readJSON(a.p.RecordingState(), &st)
	var want *resources.SessionRecording
	for _, r := range list {
		if r.Kind != resources.KindSessionRecording {
			continue
		}
		if v, err := resources.Validate(r.Kind, r.ID, r.Spec); err == nil {
			rec := v.(resources.SessionRecording)
			want = &rec
		}
	}
	path := a.p.j(RecordingSudoers)
	_, statErr := os.Stat(path)
	installed := statErr == nil
	if !fresh && (a.now().Sub(st.CheckedAt) < recordingInterval || (want == nil && !installed && st.Provider == nil)) {
		return nil
	}
	st.CheckedAt = a.now()
	defer func() { _ = writeJSONAtomic(a.p.RecordingState(), st, 0o600) }()
	result := func(outcome, detail string) []ResourceResult {
		if !fresh && outcome == "unchanged" {
			return nil
		}
		return []ResourceResult{{Kind: resources.KindSessionRecording, ID: "sudo", Outcome: outcome, Detail: detail}}
	}

	if want == nil {
		if !installed && st.Provider == nil {
			return nil
		}
		// The file first, then the provider: sudo-rs does not know the
		// recording settings.
		if installed {
			if err := os.Remove(path); err != nil {
				return result("failed", err.Error())
			}
		}
		if err := a.restoreSudo(st.Provider); err != nil {
			return result("failed", "recording was withdrawn, but sudo's provider could not be put back: "+err.Error())
		}
		st.Provider = nil
		return result("changed", "withdrawn: sudo no longer sends sessions to the recorder")
	}

	detail := "output"
	if want.Input {
		detail = "output and keystrokes"
	}
	detail += " of every command run through sudo, to " + want.Server
	if want.Strict {
		detail += "; privilege is refused while the recorder cannot be reached"
	}
	// The provider first, then the file.
	prev, err := a.classicSudo()
	if err != nil {
		return result("failed", err.Error())
	}
	if prev != nil && st.Provider == nil {
		st.Provider = prev
	}
	content := a.recordingSudoers(*want)
	if cur, err := os.ReadFile(path); err == nil && string(cur) == content {
		if prev != nil {
			return result("changed", detail+"; sudo was switched back to the original sudo")
		}
		return result("unchanged", detail)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return result("failed", err.Error())
	}
	tmp, err := os.CreateTemp(dir, ".lintune-check-")
	if err != nil {
		return result("failed", err.Error())
	}
	_, _ = tmp.WriteString(content)
	tmp.Close()
	if _, err := a.runner("", a.visudo(), "-cf", tmp.Name()); err != nil {
		os.Remove(tmp.Name())
		return result("failed", "visudo refused the recording settings: "+firstLine(err.Error()))
	}
	_ = os.Chmod(tmp.Name(), 0o440)
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name())
		return result("failed", err.Error())
	}
	if prev != nil {
		detail += "; sudo is now the original sudo, which records sessions"
	}
	return result("changed", detail)
}
