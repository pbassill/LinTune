// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"

	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
)

const commonAuthService = "#%PAM-1.0\nauth requisite pam_nologin.so\n@include common-auth\n@include common-account\n"

func TestLoginPolicy(t *testing.T) {
	root := newPrefix(t)
	for _, svc := range []string{"gdm-password", "login", "sudo", "polkit-1"} {
		_ = os.WriteFile(filepath.Join(root, "etc/pam.d", svc), []byte(commonAuthService), 0o644)
	}
	_ = os.WriteFile(filepath.Join(root, "etc/pam.d/passwd"), []byte("#%PAM-1.0\n@include common-password\n"), 0o644)
	a := &Applier{p: Paths{Root: root}, now: time.Now, runner: execRunner}
	cred := "AAAAAAAAAAAAAAAAAAAAAAAA,BBBBBBBBBBBBBBBBBBBBBBBB,es256,+presence"
	policy := res("login_policy", "pam", `{"credentials":{"alice":["`+cred+`"]},"bypass":["bob"],"require":true}`)

	// Without pam_u2f installed nothing is touched.
	out := outcomes(a.apply(1, []protocol.Resource{policy}))
	if !strings.HasPrefix(out["login_policy/pam"], "failed") {
		t.Fatalf("applied without pam_u2f: %v", out)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "etc/pam.d/login")); string(b) != commonAuthService {
		t.Fatal("a PAM file changed although pam_u2f is missing")
	}

	_ = os.MkdirAll(filepath.Join(root, "usr/lib/x86_64-linux-gnu/security"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "usr/lib/x86_64-linux-gnu/security/pam_u2f.so"), nil, 0o644)
	out = outcomes(a.apply(1, []protocol.Resource{
		res("account", "bob", `{"uid":20002,"full_name":"Bob","shell":"/bin/bash","home":"/home/bob","state":"active","groups":[]}`), policy}))
	if !strings.HasPrefix(out["login_policy/pam"], "changed") {
		t.Fatalf("login policy: %v", out)
	}
	login, _ := os.ReadFile(filepath.Join(root, "etc/pam.d/login"))
	if !strings.Contains(string(login), "@include common-auth\nauth include lintune-u2f # LinTune\n") {
		t.Errorf("the key is not asked for after the password:\n%s", login)
	}
	gdm, _ := os.ReadFile(filepath.Join(root, "etc/pam.d/gdm-password"))
	if !strings.Contains(string(gdm), "pam_succeed_if.so quiet user notingroup sysadmin # LinTune\n@include common-auth") {
		t.Errorf("administrative accounts are not refused a graphical session:\n%s", gdm)
	}
	stack, _ := os.ReadFile(filepath.Join(root, "etc/pam.d/lintune-u2f"))
	if !strings.Contains(string(stack), "uid < 20000") || !strings.Contains(string(stack), "origin=pam://lintune") || strings.Contains(string(stack), "nouserok") {
		t.Errorf("stack:\n%s", stack)
	}
	keys, _ := os.ReadFile(filepath.Join(root, "etc/lintune/u2f_keys"))
	if !strings.Contains(string(keys), "\nalice:"+cred+"\n") {
		t.Errorf("credentials:\n%s", keys)
	}
	id := &identity{root: root, runner: execRunner}
	if m := id.groups()[resources.BypassGroup].members; len(m) != 1 || m[0] != "bob" {
		t.Errorf("bypass group: %v", m)
	}
	pw, _ := os.ReadFile(filepath.Join(root, "etc/pam.d/passwd"))
	if !strings.HasPrefix(string(pw), "password [success=3 default=ignore] pam_succeed_if.so quiet uid < 20000") || !strings.Contains(string(pw), "pam_deny.so # LinTune") {
		t.Errorf("passwd:\n%s", pw)
	}
	// Applying it again changes nothing.
	if out := outcomes(a.apply(1, []protocol.Resource{policy})); !strings.HasPrefix(out["login_policy/pam"], "unchanged") {
		t.Errorf("second run: %v", out)
	}
	// Withdrawn, it leaves the PAM files as they were.
	a.apply(1, nil)
	for _, svc := range []string{"gdm-password", "login", "sudo", "polkit-1"} {
		if b, _ := os.ReadFile(filepath.Join(root, "etc/pam.d", svc)); string(b) != commonAuthService {
			t.Errorf("%s not restored:\n%s", svc, b)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "etc/pam.d/lintune-u2f")); !os.IsNotExist(err) {
		t.Error("the shared stack was not removed")
	}
}

func TestBreakglass(t *testing.T) {
	root := newPrefix(t)
	_ = os.MkdirAll(filepath.Join(root, "var/lib/lintune/results"), 0o750)
	a := &Applier{p: Paths{Root: root}, now: time.Now, runner: execRunner}
	pub, sec, _ := box.GenerateKey(rand.Reader)
	bg := func(rotation string) protocol.Resource {
		return res("breakglass", "breakglass", `{"escrow_key":"`+base64.StdEncoding.EncodeToString(pub[:])+`","rotation":`+rotation+`}`)
	}
	open := func() string {
		d, err := readEscrowDeposit(a.p.EscrowDeposit())
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := base64.StdEncoding.DecodeString(d.Sealed)
		plain, ok := box.OpenAnonymous(nil, raw, pub, sec)
		if !ok {
			t.Fatal("the deposit does not open with the escrow key")
		}
		return string(plain)
	}
	if out := outcomes(a.apply(1, []protocol.Resource{bg("1")})); !strings.HasPrefix(out["breakglass/breakglass"], "changed") {
		t.Fatalf("break-glass: %v", out)
	}
	id := &identity{root: root, runner: execRunner}
	if u := id.passwd()["breakglass"]; u.uid != 19999 {
		t.Fatalf("account: %+v", u)
	}
	first := open()
	if len(first) != 29 || strings.Count(first, "-") != 5 {
		t.Errorf("password shape: %q", first)
	}
	if h, _ := id.shadowHash("breakglass"); !strings.HasPrefix(h, "$6$") {
		t.Errorf("password not set: %q", h)
	}
	rule, _ := os.ReadFile(filepath.Join(root, "etc/sudoers.d/lintune-breakglass"))
	if !strings.Contains(string(rule), "breakglass ALL=(ALL:ALL) ALL") || strings.Contains(string(rule), "NOPASSWD") {
		t.Errorf("sudo rule:\n%s", rule)
	}
	// The same rotation: nothing new. A higher one: a new password.
	before, _ := os.ReadFile(a.p.EscrowDeposit())
	a.apply(1, []protocol.Resource{bg("1")})
	if after, _ := os.ReadFile(a.p.EscrowDeposit()); string(after) != string(before) {
		t.Error("a password was remade without a new rotation")
	}
	a.apply(1, []protocol.Resource{bg("2")})
	if second := open(); second == first {
		t.Error("rotation did not make a new password")
	}
	// Sudo roles do not remove the break-glass rule.
	a.apply(1, []protocol.Resource{bg("2"), res("sudo_role", "full", `{"group":"sysadmin","commands":["ALL"]}`)})
	if _, err := os.Stat(filepath.Join(root, "etc/sudoers.d/lintune-breakglass")); err != nil {
		t.Error("the break-glass rule was removed with the sudo roles")
	}
}

func TestLeases(t *testing.T) {
	root := newPrefix(t)
	_ = os.MkdirAll(filepath.Join(root, "var/lib/lintune/status"), 0o755)
	checkin := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	_ = writeJSONAtomic(filepath.Join(root, "var/lib/lintune/status/fetcher.json"), FetcherStatus{LastHeartbeat: checkin}, 0o644)
	clock := checkin.Add(time.Hour)
	a := &Applier{p: Paths{Root: root}, now: func() time.Time { return clock }, runner: execRunner}
	acct := res("account", "carol", `{"uid":20003,"full_name":"Carol","shell":"/bin/bash","home":"/home/carol","state":"active","groups":[],"lease_days":14}`)
	a.apply(1, []protocol.Resource{acct})
	id := &identity{root: root, runner: execRunner}
	if got := id.shadowExpiry("carol"); got != daysSinceEpoch("2026-12-15") {
		t.Fatalf("lease: expiry %s", got)
	}
	// A later check-in moves the lease on.
	clock = checkin.AddDate(0, 0, 3).Add(time.Hour)
	_ = writeJSONAtomic(filepath.Join(root, "var/lib/lintune/status/fetcher.json"), FetcherStatus{LastHeartbeat: checkin.AddDate(0, 0, 3)}, 0o644)
	a.renewLeases([]protocol.Resource{acct})
	if got := id.shadowExpiry("carol"); got != daysSinceEpoch("2026-12-18") {
		t.Fatalf("renewed lease: expiry %s", got)
	}
	// An end date sooner than the lease wins.
	ended := res("account", "carol", `{"uid":20003,"full_name":"Carol","shell":"/bin/bash","home":"/home/carol","state":"active","groups":[],"lease_days":14,"expires":"2026-12-10"}`)
	a.apply(1, []protocol.Resource{ended})
	if got := id.shadowExpiry("carol"); got != daysSinceEpoch("2026-12-10") {
		t.Fatalf("end date: expiry %s", got)
	}
}
