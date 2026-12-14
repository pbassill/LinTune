// SPDX-License-Identifier: Apache-2.0

package resources

import (
	"encoding/base64"
	"os/exec"
	"strings"
	"testing"
)

func TestKeyFingerprintsMatchGnuPG(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg is not installed")
	}
	home := t.TempDir()
	gpg := func(args ...string) string {
		cmd := exec.Command("gpg", append([]string{"--homedir", home, "--batch", "--quiet", "--no-tty"}, args...)...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("gpg %v: %v", args, err)
		}
		return string(out)
	}
	gpg("--passphrase", "", "--quick-gen-key", "Test Repository <repo@example.org>", "ed25519", "sign", "1d")
	var fp string
	for _, line := range strings.Split(gpg("--with-colons", "--list-keys"), "\n") {
		if strings.HasPrefix(line, "fpr:") && fp == "" {
			fp = strings.Split(line, ":")[9]
		}
	}
	key := gpg("--export", fp)
	got, err := KeyFingerprints(base64.StdEncoding.EncodeToString([]byte(key)))
	if err != nil || len(got) != 1 || got[0] != fp {
		t.Fatalf("got %v %v, want %s", got, err, fp)
	}
	secret := gpg("--pinentry-mode", "loopback", "--passphrase", "", "--export-secret-keys", fp)
	if _, err := KeyFingerprints(base64.StdEncoding.EncodeToString([]byte(secret))); err == nil {
		t.Fatal("a secret key was accepted as a repository key")
	}
	if _, err := KeyFingerprints(base64.StdEncoding.EncodeToString([]byte(key + "junk"))); err == nil {
		t.Fatal("trailing bytes were accepted")
	}
}

func TestKeyFingerprintsRefuseOddPackets(t *testing.T) {
	v3 := []byte{0xC6, 6, 3, 0, 0, 0, 0, 1}
	literal := []byte{0xCB, 3, 'b', 0, 0}
	for name, k := range map[string][]byte{"version 3 key": v3, "literal data": literal, "empty": {}, "truncated": {0xC6, 50, 4}} {
		if _, err := KeyFingerprints(base64.StdEncoding.EncodeToString(k)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestLinTunePackagesInPolicy(t *testing.T) {
	ok := func(id, spec string) bool {
		_, err := Validate(KindPackage, id, []byte(spec))
		return err == nil
	}
	if ok("lintune-agent", `{"state":"present"}`) || ok("lintune-agent", `{"state":"absent"}`) {
		t.Error("the agent's own package was taken into policy")
	}
	if !ok(CompanionPackage, `{"state":"present"}`) || !ok(CompanionPackage, `{"state":"absent"}`) {
		t.Error("the desktop companion cannot be installed or removed by policy")
	}
	if ok(CompanionPackage, `{"state":"present","version":"0.16.0"}`) || ok(CompanionPackage, `{"state":"present","hold":true}`) {
		t.Error("the desktop companion was pinned or held apart from the agent")
	}
	if !Protected("lintune-server") || Protected(CompanionPackage) {
		t.Error("protection of LinTune's packages")
	}
}
