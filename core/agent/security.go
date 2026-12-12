// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"

	"github.com/pbassill/lintune/core/resources"
)

// The applier's security-key and break-glass resources.
//
// The login policy makes pam_u2f ask for a touch of the person's security key
// after their password, at every sign-in, screen unlock, su and sudo on a
// workstation. It applies only to accounts in LinTune's ranges, so that root
// and the break-glass account are never locked out by it. Before it changes
// any PAM file it checks that pam_u2f is installed: a "required" line naming
// a missing module would refuse every login.
//
// The break-glass account is the one account outside the user model. Its
// password is made here, set, sealed to the tenant's escrow key and left for
// the fetcher to deposit. The plain password never leaves this process.

const (
	u2fKeysFile  = "/etc/lintune/u2f_keys"
	u2fStackFile = "/etc/pam.d/lintune-u2f"
	pamMarker    = " # LinTune"
	// u2fOrigin is the same on every system, so that one credential on a
	// key works at every desk.
	u2fOrigin = "pam://lintune"
)

// The PAM services that ask for the key, on a workstation.
var u2fServices = []string{"gdm-password", "login", "su", "sudo", "polkit-1"}

func (id *identity) pamU2FInstalled() bool {
	for _, pattern := range []string{"/usr/lib/*/security/pam_u2f.so", "/lib/*/security/pam_u2f.so", "/usr/lib/security/pam_u2f.so"} {
		if m, _ := filepath.Glob(id.path(pattern)); len(m) > 0 {
			return true
		}
	}
	return false
}

// insertPAMLine puts line into a PAM file, marked as LinTune's, just after
// the line that includes common-auth (or, with before, just ahead of it).
// It reports whether the file changed. A file without that include is left
// alone and reported.
func (id *identity) insertPAMLine(service, line string, before bool) (bool, error) {
	path := filepath.Join("/etc/pam.d", service)
	b, err := os.ReadFile(id.path(path))
	if err != nil {
		return false, nil // not installed here
	}
	marked := line + pamMarker
	lines := strings.Split(string(b), "\n")
	for _, l := range lines {
		if l == marked {
			return false, nil
		}
	}
	out := make([]string, 0, len(lines)+1)
	done := false
	for _, l := range lines {
		t := strings.Fields(l)
		include := len(t) >= 2 && ((t[0] == "@include" && t[1] == "common-auth") || (t[0] == "auth" && (t[1] == "include" || t[1] == "substack") && len(t) >= 3 && t[2] == "common-auth"))
		if include && before && !done {
			out = append(out, marked)
			done = true
		}
		out = append(out, l)
		if include && !before && !done {
			out = append(out, marked)
			done = true
		}
	}
	if !done {
		return false, fmt.Errorf("%s does not include common-auth; it was not changed", path)
	}
	return id.writeIfChanged(path, []byte(strings.Join(out, "\n")), 0o644)
}

// removePAMLines takes LinTune's lines out of a PAM file.
func (id *identity) removePAMLines(service string) bool {
	path := filepath.Join("/etc/pam.d", service)
	b, err := os.ReadFile(id.path(path))
	if err != nil {
		return false
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasSuffix(l, pamMarker) {
			out = append(out, l)
		}
	}
	c, _ := id.writeIfChanged(path, []byte(strings.Join(out, "\n")), 0o644)
	return c
}

func (id *identity) applyLoginPolicy(p resources.LoginPolicy) (bool, string, error) {
	if !id.pamU2FInstalled() {
		return false, "", errors.New("pam_u2f is not installed (package libpam-u2f); nothing was changed, so that nobody is locked out")
	}
	changed := false
	// The credentials file: one line per account, public parts only.
	names := make([]string, 0, len(p.Credentials))
	for n := range p.Credentials {
		names = append(names, n)
	}
	sort.Strings(names)
	var keys strings.Builder
	keys.WriteString(managedHeader)
	for _, n := range names {
		if len(p.Credentials[n]) > 0 {
			keys.WriteString(n + ":" + strings.Join(p.Credentials[n], ":") + "\n")
		}
	}
	if c, err := id.writeIfChanged(u2fKeysFile, []byte(keys.String()), 0o644); err != nil {
		return changed, "", err
	} else if c {
		changed = true
	}

	// Who may, for now, sign in without a key.
	if _, ok := id.groups()[resources.BypassGroup]; !ok {
		if _, err := id.run("groupadd", append(id.prefix(), "-r", resources.BypassGroup)...); err != nil {
			return changed, "", err
		}
		changed = true
	}
	bypass := append([]string(nil), p.Bypass...)
	sort.Strings(bypass)
	if have := append([]string(nil), id.groups()[resources.BypassGroup].members...); strings.Join(sorted(have), ",") != strings.Join(bypass, ",") {
		if _, err := id.run("groupmod", append(id.prefix(), "-U", strings.Join(bypass, ","), resources.BypassGroup)...); err != nil {
			return changed, "", err
		}
		changed = true
	}

	// The shared stack, included after common-auth by each service.
	nouserok := ""
	if !p.Require {
		nouserok = " nouserok"
	}
	stack := managedHeader + `# A touch of the person's security key at every sign-in. Accounts outside
# LinTune's ranges (root, the break-glass account, system accounts) are not
# asked, and neither are the accounts in the bypass group.
auth [success=3 default=ignore] pam_succeed_if.so quiet uid < ` + strconv.Itoa(resources.UserMin) + `
auth [success=2 default=ignore] pam_succeed_if.so quiet uid > ` + strconv.Itoa(resources.SysadminID) + `
auth [success=1 default=ignore] pam_succeed_if.so quiet user ingroup ` + resources.BypassGroup + `
auth required pam_u2f.so authfile=` + u2fKeysFile + ` origin=` + u2fOrigin + ` appid=` + u2fOrigin + ` cue` + nouserok + `
`
	if c, err := id.writeIfChanged(u2fStackFile, []byte(stack), 0o644); err != nil {
		return changed, "", err
	} else if c {
		changed = true
	}
	var notes []string
	for _, svc := range u2fServices {
		c, err := id.insertPAMLine(svc, "auth include lintune-u2f", false)
		if err != nil {
			notes = append(notes, err.Error())
		}
		changed = changed || c
	}
	// Administrative accounts never start a graphical session.
	if c, err := id.insertPAMLine("gdm-password", "auth required pam_succeed_if.so quiet user notingroup "+resources.Sysadmin, true); err != nil {
		notes = append(notes, err.Error())
	} else {
		changed = changed || c
	}
	// Passwords of managed accounts are changed in the portal, not here.
	if c, err := id.applyPasswdNotice(); err != nil {
		notes = append(notes, err.Error())
	} else {
		changed = changed || c
	}
	return changed, strings.Join(notes, "; "), nil
}

// applyPasswdNotice makes passwd refuse to change a managed account's
// password, and say where to change it, so that the central record and the
// systems never disagree.
func (id *identity) applyPasswdNotice() (bool, error) {
	path := "/etc/pam.d/passwd"
	b, err := os.ReadFile(id.path(path))
	if err != nil {
		return false, nil
	}
	want := []string{
		"password [success=3 default=ignore] pam_succeed_if.so quiet uid < " + strconv.Itoa(resources.UserMin) + pamMarker,
		"password [success=2 default=ignore] pam_succeed_if.so quiet uid > " + strconv.Itoa(resources.SysadminID) + pamMarker,
		"password optional pam_echo.so Change your password in the LinTune self-service portal; it reaches every system you use." + pamMarker,
		"password requisite pam_deny.so" + pamMarker,
	}
	var rest []string
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasSuffix(l, pamMarker) {
			rest = append(rest, l)
		}
	}
	// LinTune's lines go before everything else in the password stack.
	return id.writeIfChanged(path, []byte(strings.Join(append(want, rest...), "\n")), 0o644)
}

// removeLoginPolicy undoes the login policy when a manifest no longer has
// one, so that it can be withdrawn as it was given.
func (id *identity) removeLoginPolicy() bool {
	if _, err := os.Stat(id.path(u2fStackFile)); err != nil {
		return false
	}
	for _, svc := range append(u2fServices, "passwd") {
		id.removePAMLines(svc)
	}
	_ = os.Remove(id.path(u2fStackFile))
	_ = os.Remove(id.path(u2fKeysFile))
	return true
}

func sorted(s []string) []string {
	sort.Strings(s)
	return s
}

// EscrowDeposit is a sealed break-glass password waiting for the fetcher to
// deposit. Only the escrow key's holder can open Sealed.
type EscrowDeposit struct {
	Kind      string    `json:"kind"`
	Rotation  int64     `json:"rotation"`
	Sealed    string    `json:"sealed"`
	CreatedAt time.Time `json:"created_at"`
}

type breakglassState struct {
	Rotation int64 `json:"rotation"`
}

// breakglassPassword is long and typed by hand, so it avoids characters
// that look alike: 24 characters from 31, about 119 bits, in groups of four.
func breakglassPassword() (string, error) {
	const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	var out strings.Builder
	for i, c := range b {
		if i > 0 && i%4 == 0 {
			out.WriteByte('-')
		}
		out.WriteByte(alphabet[int(c)%len(alphabet)]) // 256 % 31 bias is under 1%, accepted
	}
	return out.String(), nil
}

// applyBreakglass ensures the break-glass account and its sudo rule, and
// makes a new password when the rotation rises. It returns the deposit to
// hand to the fetcher, if a new password was made.
func (id *identity) applyBreakglass(b resources.Breakglass, statePath string) (bool, string, *EscrowDeposit, error) {
	name := resources.BreakglassName
	uid := resources.BreakglassID
	changed := false
	if g, ok := id.groups()[name]; ok && g.gid != uid {
		return false, "", nil, fmt.Errorf("a group %s already exists with ID %d", name, g.gid)
	}
	for _, g := range id.groups() {
		if g.gid == uid && g.name != name {
			return false, "", nil, fmt.Errorf("ID %d is already used by group %s", uid, g.name)
		}
	}
	pw := id.passwd()
	if u, ok := pw[name]; ok && u.uid != uid {
		return false, "", nil, fmt.Errorf("an account %s already exists with ID %d", name, u.uid)
	}
	for _, u := range pw {
		if u.uid == uid && u.name != name {
			return false, "", nil, fmt.Errorf("ID %d is already used by account %s", uid, u.name)
		}
	}
	created := false
	if _, ok := id.groups()[name]; !ok {
		if _, err := id.run("groupadd", append(id.prefix(), "-g", strconv.Itoa(uid), name)...); err != nil {
			return false, "", nil, err
		}
	}
	if _, ok := pw[name]; !ok {
		args := append(id.prefix(), "-u", strconv.Itoa(uid), "-g", strconv.Itoa(uid), "-d", "/home/"+name, "-s", "/bin/bash", "-c", "LinTune break-glass")
		if id.root == "" {
			args = append(args, "-m")
		} else {
			args = append(args, "-M")
		}
		if _, err := id.run("useradd", append(args, name)...); err != nil {
			return false, "", nil, err
		}
		created, changed = true, true
	}
	rule := managedHeader + `# The break-glass account, for when everything else has failed. Its password
# is unique to this system and held in escrow; every use raises an alert.
Defaults:` + name + ` timestamp_timeout=0, !visiblepw, log_output
` + name + ` ALL=(ALL:ALL) ALL
`
	if c, err := id.installSudoers("/etc/sudoers.d/lintune-"+name, rule); err != nil {
		return changed, "", nil, fmt.Errorf("break-glass sudo rule: %w", err)
	} else if c {
		changed = true
	}

	var st breakglassState
	_ = readJSON(statePath, &st)
	if !created && st.Rotation >= b.Rotation {
		return changed, "", nil, nil
	}
	password, err := breakglassPassword()
	if err != nil {
		return changed, "", nil, err
	}
	if err := id.setPlainPassword(name, password); err != nil {
		return changed, "", nil, err
	}
	key, _ := base64.StdEncoding.DecodeString(b.EscrowKey)
	var pub [32]byte
	copy(pub[:], key)
	sealed, err := box.SealAnonymous(nil, []byte(password), &pub, rand.Reader)
	if err != nil {
		return true, "", nil, err
	}
	st.Rotation = b.Rotation
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		return true, "", nil, err
	}
	if err := writeJSONAtomic(statePath, st, 0o600); err != nil {
		return true, "", nil, err
	}
	return true, "new password made and sealed for escrow", &EscrowDeposit{Kind: "breakglass", Rotation: b.Rotation,
		Sealed: base64.StdEncoding.EncodeToString(sealed), CreatedAt: id.now().UTC()}, nil
}

// setPlainPassword sets a password from its plain text, hashed by the
// system's own method, passing it on standard input only.
func (id *identity) setPlainPassword(name, password string) error {
	if id.root == "" {
		_, err := id.runner(name+":"+password+"\n", "chpasswd")
		return err
	}
	// Tests: hash with openssl, as chpasswd cannot work on a prefix.
	if _, err := exec.LookPath("openssl"); err != nil {
		return err
	}
	out, err := id.runner(password+"\n", "openssl", "passwd", "-6", "-stdin")
	if err != nil {
		return err
	}
	return id.setHash(name, strings.TrimSpace(out))
}

// renewLeases moves each leased account's expiry on from the latest
// check-in. It is called between manifests, as the system keeps checking in.
func (id *identity) renewLeases(accounts map[string]resources.Account) []string {
	var renewed []string
	pw := id.passwd()
	for name, a := range accounts {
		if a.LeaseDays == 0 || a.State != "active" {
			continue
		}
		if _, ok := pw[name]; !ok {
			continue
		}
		exp := id.expiry(a)
		if id.shadowExpiry(name) == daysSinceEpoch(exp) {
			continue
		}
		if _, err := id.run("usermod", append(append(id.prefix(), "-e", exp), name)...); err == nil {
			renewed = append(renewed, name)
		}
	}
	sort.Strings(renewed)
	return renewed
}

// readEscrowDeposit reads a pending deposit, for the fetcher.
func readEscrowDeposit(path string) (*EscrowDeposit, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var d EscrowDeposit
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	return &d, nil
}
