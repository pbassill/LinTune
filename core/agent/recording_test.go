// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
)

// fakeSudo answers update-alternatives and visudo. alternative is "" where
// sudo is no alternative, as on Ubuntu 24.04.
type fakeSudo struct {
	alternative string
	auto        bool
	refuse      bool
	calls       []string
}

func (f *fakeSudo) run(stdin, name string, args ...string) (string, error) {
	cmd := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, cmd)
	switch {
	case cmd == "update-alternatives --query sudo":
		if f.alternative == "" {
			return "update-alternatives: error: no alternatives for sudo", errors.New("exit status 2")
		}
		status := "manual"
		if f.auto {
			status = "auto"
		}
		return "Name: sudo\nLink: /usr/bin/sudo\nStatus: " + status + "\nBest: /usr/lib/cargo/bin/sudo\nValue: " + f.alternative + "\n", nil
	case strings.HasPrefix(cmd, "update-alternatives --set sudo "):
		f.alternative, f.auto = args[2], false
	case cmd == "update-alternatives --auto sudo":
		f.alternative, f.auto = "/usr/lib/cargo/bin/sudo", true
	case strings.HasPrefix(name, "visudo"):
		if f.refuse {
			return "syntax error", errors.New("exit status 1")
		}
	}
	return "", nil
}

func recordingManifest(t *testing.T, r *resources.SessionRecording) []protocol.Resource {
	t.Helper()
	if r == nil {
		return nil
	}
	spec, _ := json.Marshal(r)
	return []protocol.Resource{{Kind: resources.KindSessionRecording, ID: "sudo", Spec: spec}}
}

func TestSessionRecordingWithClassicSudo(t *testing.T) {
	root := t.TempDir()
	sudo := &fakeSudo{}
	clock := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	a := &Applier{p: Paths{Root: root}, runner: sudo.run, now: func() time.Time { return clock }}
	_ = os.MkdirAll(a.p.ApplierDir(), 0o700)

	out := a.recordingTick(recordingManifest(t, &resources.SessionRecording{Server: "lintune.example.org:8447", Input: true, Strict: true}), true)
	if len(out) != 1 || out[0].Outcome != "changed" || !strings.Contains(out[0].Detail, "keystrokes") || !strings.Contains(out[0].Detail, "refused") {
		t.Fatalf("recording put in place: %+v", out)
	}
	data, err := os.ReadFile(filepath.Join(root, RecordingSudoers))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Defaults log_output\n", "Defaults log_input\n", "log_servers = lintune.example.org:8447(tls)",
		"log_server_cabundle = /etc/lintune/ca.pem", "log_server_peer_key = /var/lib/lintune/fetcher/key.pem", "log_server_verify"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("the sudoers file lacks %q:\n%s", want, data)
		}
	}
	if strings.Contains(string(data), "ignore_iolog_errors") {
		t.Fatal("strict recording lets sudo run unrecorded")
	}
	if fi, _ := os.Stat(filepath.Join(root, RecordingSudoers)); fi.Mode().Perm() != 0o440 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	for _, c := range sudo.calls {
		if strings.HasPrefix(c, "update-alternatives --set") {
			t.Fatal("classic sudo was switched")
		}
	}

	// Unchanged on a second pass, and checked again only after a while.
	if out := a.recordingTick(recordingManifest(t, &resources.SessionRecording{Server: "lintune.example.org:8447", Input: true, Strict: true}), true); out[0].Outcome != "unchanged" {
		t.Fatalf("second pass: %+v", out)
	}
	_ = os.Remove(filepath.Join(root, RecordingSudoers))
	current := recordingManifest(t, &resources.SessionRecording{Server: "lintune.example.org:8447", Input: true, Strict: true})
	if out := a.recordingTick(current, false); out != nil {
		t.Fatal("checked again before the interval")
	}
	clock = clock.Add(recordingInterval)
	if out := a.recordingTick(current, false); len(out) != 1 || out[0].Outcome != "changed" {
		t.Fatalf("a file removed by hand is put back: %+v", out)
	}

	// Lenient: sudo may run commands unrecorded.
	a.recordingTick(recordingManifest(t, &resources.SessionRecording{Server: "lintune.example.org:8447"}), true)
	data, _ = os.ReadFile(filepath.Join(root, RecordingSudoers))
	if !strings.Contains(string(data), "Defaults ignore_iolog_errors") || strings.Contains(string(data), "log_input") {
		t.Fatalf("lenient, output only:\n%s", data)
	}

	// visudo refuses: nothing is installed in place of what was there.
	sudo.refuse = true
	before, _ := os.ReadFile(filepath.Join(root, RecordingSudoers))
	if out := a.recordingTick(recordingManifest(t, &resources.SessionRecording{Server: "other.example.org:8447"}), true); out[0].Outcome != "failed" {
		t.Fatalf("visudo's refusal: %+v", out)
	}
	if after, _ := os.ReadFile(filepath.Join(root, RecordingSudoers)); string(after) != string(before) {
		t.Fatal("a file visudo refused was installed")
	}
	sudo.refuse = false

	// Withdrawn.
	if out := a.recordingTick(nil, true); len(out) != 1 || out[0].Outcome != "changed" || !strings.Contains(out[0].Detail, "withdrawn") {
		t.Fatalf("withdrawn: %+v", out)
	}
	if _, err := os.Stat(filepath.Join(root, RecordingSudoers)); !os.IsNotExist(err) {
		t.Fatal("the file outlived the policy")
	}
	if out := a.recordingTick(nil, true); out != nil {
		t.Fatalf("nothing to withdraw: %+v", out)
	}
}

func TestSessionRecordingSwitchesFromSudoRs(t *testing.T) {
	root := t.TempDir()
	sudo := &fakeSudo{alternative: "/usr/lib/cargo/bin/sudo", auto: true}
	a := &Applier{p: Paths{Root: root}, runner: sudo.run, now: func() time.Time { return time.Now().UTC() }}
	_ = os.MkdirAll(a.p.ApplierDir(), 0o700)
	want := recordingManifest(t, &resources.SessionRecording{Server: "lintune.example.org:8447", Strict: true})

	if out := a.recordingTick(want, true); out[0].Outcome != "failed" || !strings.Contains(out[0].Detail, "install the sudo package") {
		t.Fatalf("without the original sudo: %+v", out)
	}
	if _, err := os.Stat(filepath.Join(root, RecordingSudoers)); !os.IsNotExist(err) {
		t.Fatal("settings sudo-rs does not know were installed under it")
	}

	_ = os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "usr/bin/sudo.ws"), nil, 0o755)
	out := a.recordingTick(want, true)
	if out[0].Outcome != "changed" || sudo.alternative != "/usr/bin/sudo.ws" || !strings.Contains(out[0].Detail, "original sudo") {
		t.Fatalf("switched to the original sudo: %+v, now %s", out, sudo.alternative)
	}
	set := -1
	for i, c := range sudo.calls {
		if strings.HasPrefix(c, "update-alternatives --set") {
			set = i
		}
		if strings.HasPrefix(c, "visudo") && set < 0 {
			t.Fatal("the file was checked before sudo was switched")
		}
	}

	// Someone switches back by hand: the next check switches again, and
	// still remembers the choice before LinTune's.
	sudo.alternative, sudo.auto = "/usr/lib/cargo/bin/sudo", true
	if out := a.recordingTick(want, true); out[0].Outcome != "changed" || sudo.alternative != "/usr/bin/sudo.ws" {
		t.Fatalf("switched again: %+v", out)
	}

	if out := a.recordingTick(nil, true); out[0].Outcome != "changed" || sudo.alternative != "/usr/lib/cargo/bin/sudo" || !sudo.auto {
		t.Fatalf("withdrawn, sudo-rs is back as it was: %+v, %s auto=%v", out, sudo.alternative, sudo.auto)
	}
	var st recordingState
	_ = readJSON(a.p.RecordingState(), &st)
	if st.Provider != nil {
		t.Fatal("the replaced choice was kept after it was put back")
	}
}

func TestSessionRecordingResource(t *testing.T) {
	for _, bad := range []string{`{"server":"x"}`, `{"server":"host:99999"}`, `{"server":"a b:1"}`, `{"server":"h:1","extra":1}`, `{"server":"-h:1"}`} {
		if _, err := resources.Validate(resources.KindSessionRecording, "sudo", json.RawMessage(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	if _, err := resources.Validate(resources.KindSessionRecording, "other", json.RawMessage(`{"server":"h.example:8447"}`)); err == nil {
		t.Fatal("accepted another name")
	}
	if _, err := resources.Validate(resources.KindSessionRecording, "sudo", json.RawMessage(`{"server":"h.example:8447","input":true,"strict":true}`)); err != nil {
		t.Fatal(err)
	}
}
