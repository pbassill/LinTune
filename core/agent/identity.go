// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pbassill/lintune/core/resources"
)

// The applier's identity resources: groups, accounts, sudo roles, the root
// policy and the SSH policy. Each is reconciled to its spec and reports
// whether it changed anything. The applier manages only accounts and groups
// within LinTune's ID ranges, and only files it placed; it never adopts an
// existing account of another ID, whatever the manifest says.

// Runner runs a command with the given standard input. Commands are never
// run through a shell. Tests replace it.
type Runner func(stdin, name string, args ...string) (string, error)

func execRunner(stdin, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}

// identity holds what the applier needs to reconcile identity resources.
type identity struct {
	root   string // "" for the running system; a directory in tests
	runner Runner
	now    func() time.Time
	// anchor is when the system last checked in; account leases run from it.
	anchor time.Time
}

// expiry is the date an account should expire: its own end date, or the
// end of its lease, whichever is sooner.
func (id *identity) expiry(a resources.Account) string {
	exp := a.Expires
	if a.LeaseDays > 0 {
		from := id.anchor
		if from.IsZero() {
			from = id.now()
		}
		if lease := from.UTC().AddDate(0, 0, a.LeaseDays).Format("2006-01-02"); exp == "" || lease < exp {
			exp = lease
		}
	}
	return exp
}

func (id *identity) run(name string, args ...string) (string, error) {
	return id.runner("", name, args...)
}

// setHash sets an account's password hash. On a running system it is passed
// to chpasswd on its standard input, so that it never appears in the process
// list; chpasswd has no prefix option, so tests use usermod.
func (id *identity) setHash(name, hash string) error {
	if id.root != "" {
		_, err := id.run("usermod", append(id.prefix(), "-p", hash, name)...)
		return err
	}
	_, err := id.runner(name+":"+hash+"\n", "chpasswd", "-e")
	return err
}

func (id *identity) path(p string) string {
	if id.root == "" {
		return p
	}
	return filepath.Join(id.root, p)
}

// prefix returns the shadow tools' --prefix arguments in tests.
func (id *identity) prefix() []string {
	if id.root == "" {
		return nil
	}
	return []string{"-P", id.root}
}

type pwEntry struct {
	name  string
	uid   int
	gid   int
	gecos string
	home  string
	shell string
}

type grEntry struct {
	name    string
	gid     int
	members []string
}

func (id *identity) passwd() map[string]pwEntry {
	out := map[string]pwEntry{}
	b, _ := os.ReadFile(id.path("/etc/passwd"))
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		uid, _ := strconv.Atoi(f[2])
		gid, _ := strconv.Atoi(f[3])
		out[f[0]] = pwEntry{f[0], uid, gid, f[4], f[5], f[6]}
	}
	return out
}

func (id *identity) groups() map[string]grEntry {
	out := map[string]grEntry{}
	b, _ := os.ReadFile(id.path("/etc/group"))
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 4 {
			continue
		}
		gid, _ := strconv.Atoi(f[2])
		var m []string
		if f[3] != "" {
			m = strings.Split(f[3], ",")
		}
		out[f[0]] = grEntry{f[0], gid, m}
	}
	return out
}

func (id *identity) shadowHash(name string) (string, bool) {
	b, err := os.ReadFile(id.path("/etc/shadow"))
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) > 1 && f[0] == name {
			return f[1], true
		}
	}
	return "", false
}

func (id *identity) shadowExpiry(name string) string {
	b, _ := os.ReadFile(id.path("/etc/shadow"))
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) > 7 && f[0] == name {
			return f[7]
		}
	}
	return ""
}

// supplementary returns the groups a user is a member of, by name.
func (id *identity) supplementary(user string) []string {
	var out []string
	for _, g := range id.groups() {
		for _, m := range g.members {
			if m == user {
				out = append(out, g.name)
			}
		}
	}
	sort.Strings(out)
	return out
}

func managedID(n int) bool { return n >= resources.UserMin && n <= resources.SysadminID }

// applyGroup ensures a managed group exists with its ID.
func (id *identity) applyGroup(name string, g resources.Group) (bool, error) {
	if existing, ok := id.groups()[name]; ok {
		if existing.gid != g.GID {
			return false, fmt.Errorf("a group %s already exists with ID %d; LinTune will not take it over", name, existing.gid)
		}
		return false, nil
	}
	for _, e := range id.groups() {
		if e.gid == g.GID {
			return false, fmt.Errorf("ID %d is already used by group %s", g.GID, e.name)
		}
	}
	_, err := id.run("groupadd", append(id.prefix(), "-g", strconv.Itoa(g.GID), name)...)
	return err == nil, err
}

// daysSinceEpoch converts YYYY-MM-DD to the shadow file's day number.
func daysSinceEpoch(date string) string {
	t, err := time.Parse("2006-01-02", date)
	if err != nil {
		return ""
	}
	return strconv.FormatInt(t.Unix()/86400, 10)
}

// applyAccount reconciles one managed account.
func (id *identity) applyAccount(name string, a resources.Account) (bool, string, error) {
	pw := id.passwd()
	existing, exists := pw[name]
	if exists && existing.uid != a.UID {
		return false, "", fmt.Errorf("an account %s already exists with ID %d; LinTune will not take it over", name, existing.uid)
	}
	if !exists {
		for _, e := range pw {
			if e.uid == a.UID {
				return false, "", fmt.Errorf("ID %d is already used by account %s", a.UID, e.name)
			}
		}
	}

	if a.State == "absent" {
		if !exists {
			return false, "", nil
		}
		return id.removeAccount(existing, a.HomePolicy)
	}

	changed := false
	if !exists {
		// The primary group has the same number as the account.
		if _, ok := id.groups()[name]; !ok {
			if _, err := id.run("groupadd", append(id.prefix(), "-g", strconv.Itoa(a.UID), name)...); err != nil {
				return false, "", err
			}
		}
		args := append(id.prefix(), "-u", strconv.Itoa(a.UID), "-g", strconv.Itoa(a.UID), "-d", a.Home, "-s", a.Shell, "-c", a.FullName)
		if id.root == "" {
			args = append(args, "-m") // home from /etc/skel
		} else {
			args = append(args, "-M")
		}
		if _, err := id.run("useradd", append(args, name)...); err != nil {
			return false, "", err
		}
		changed = true
		existing = id.passwd()[name]
	}

	// Attributes and group membership.
	var mod []string
	if existing.gecos != a.FullName {
		mod = append(mod, "-c", a.FullName)
	}
	if existing.shell != a.Shell {
		mod = append(mod, "-s", a.Shell)
	}
	want := append([]string(nil), a.Groups...)
	sort.Strings(want)
	have := id.supplementary(name)
	if strings.Join(want, ",") != strings.Join(have, ",") {
		mod = append(mod, "-G", strings.Join(want, ","))
	}
	hash := a.PasswordHash
	if hash == "" {
		hash = "!" // no password set: the account cannot be entered with one
	}
	cur, _ := id.shadowHash(name)
	wantHash := hash
	if a.State == "disabled" {
		// Keep the right hash, locked, so that enabling restores it.
		wantHash = "!" + strings.TrimPrefix(hash, "!")
	}
	if cur != wantHash {
		if err := id.setHash(name, wantHash); err != nil {
			return changed, "", err
		}
		changed = true
	}
	wantExpiry := ""
	if a.State == "disabled" {
		wantExpiry = "1" // 2 January 1970: the account has expired
	} else if exp := id.expiry(a); exp != "" {
		a.Expires = exp
		wantExpiry = daysSinceEpoch(exp)
	}
	if id.shadowExpiry(name) != wantExpiry {
		if wantExpiry == "" {
			mod = append(mod, "-e", "")
		} else if wantExpiry == "1" {
			mod = append(mod, "-e", "1970-01-02")
		} else {
			mod = append(mod, "-e", a.Expires)
		}
	}
	if len(mod) > 0 {
		if _, err := id.run("usermod", append(append(id.prefix(), mod...), name)...); err != nil {
			return changed, "", err
		}
		changed = true
	}
	if a.State == "disabled" && id.root == "" {
		// Locking is not enough: end the user's sessions and processes and
		// suspend their scheduled jobs. Their home is left untouched.
		did := id.suspend(existing)
		changed = changed || did
	}
	if a.State == "active" && id.root == "" {
		changed = id.resume(existing) || changed
	}
	return changed, "", nil
}

const suspendedCrontabs = "/var/lib/lintune/suspended-crontabs"

func (id *identity) suspend(u pwEntry) bool {
	changed := false
	if _, err := exec.LookPath("loginctl"); err == nil {
		if _, err := os.Stat("/run/systemd/system"); err == nil {
			_, _ = id.run("loginctl", "disable-linger", u.name)
			if out, _ := id.run("loginctl", "list-sessions", "--no-legend"); strings.Contains(out, " "+u.name+" ") {
				_, _ = id.run("loginctl", "terminate-user", u.name)
				changed = true
			}
		}
	}
	if _, err := id.run("pkill", "-KILL", "-U", strconv.Itoa(u.uid)); err == nil {
		changed = true
	}
	src := filepath.Join("/var/spool/cron/crontabs", u.name)
	if _, err := os.Stat(src); err == nil {
		_ = os.MkdirAll(suspendedCrontabs, 0o700)
		if os.Rename(src, filepath.Join(suspendedCrontabs, u.name)) == nil {
			changed = true
		}
	}
	return changed
}

func (id *identity) resume(u pwEntry) bool {
	src := filepath.Join(suspendedCrontabs, u.name)
	if _, err := os.Stat(src); err == nil {
		return os.Rename(src, filepath.Join("/var/spool/cron/crontabs", u.name)) == nil
	}
	return false
}

// removeAccount deletes a managed account after its retention period. The
// home directory is kept in place owned by root, or removed, as the tenant's
// policy says, and files elsewhere still owned by the old ID are reported.
func (id *identity) removeAccount(u pwEntry, policy string) (bool, string, error) {
	if !managedID(u.uid) {
		return false, "", fmt.Errorf("account %s is not LinTune's to remove", u.name)
	}
	if id.root == "" {
		id.suspend(u)
	}
	if _, err := id.run("userdel", append(id.prefix(), u.name)...); err != nil {
		return false, "", err
	}
	if g, ok := id.groups()[u.name]; ok && g.gid == u.uid && len(g.members) == 0 {
		_, _ = id.run("groupdel", append(id.prefix(), u.name)...)
	}
	home := id.path(u.home)
	detail := ""
	if strings.HasPrefix(u.home, "/home/") {
		if policy == "remove" {
			_ = os.RemoveAll(home)
			detail = "home removed"
		} else if _, err := os.Stat(home); err == nil {
			_ = filepath.Walk(home, func(p string, _ os.FileInfo, _ error) error { _ = os.Lchown(p, 0, 0); return nil })
			_ = os.Chmod(home, 0o700)
			detail = "home retained, owned by root"
		}
	}
	if id.root == "" {
		if out, _ := id.run("find", "/home", "/srv", "/opt", "/var", "/tmp", "-xdev", "-uid", strconv.Itoa(u.uid)); strings.TrimSpace(out) != "" {
			lines := strings.Split(strings.TrimSpace(out), "\n")
			detail += fmt.Sprintf("; %d file(s) elsewhere still owned by ID %d, such as %s", len(lines), u.uid, lines[0])
		}
	}
	return true, strings.TrimPrefix(detail, "; "), nil
}

// disableUnlisted disables managed accounts that the manifest no longer
// lists, so that a withdrawn grant takes access away at once. Deleting them
// is left to an explicit "absent" resource after the retention period.
func (id *identity) disableUnlisted(listed map[string]bool) []string {
	var done []string
	for _, u := range id.passwd() {
		if !managedID(u.uid) || listed[u.name] {
			continue
		}
		if h, _ := id.shadowHash(u.name); strings.HasPrefix(h, "!") && id.shadowExpiry(u.name) == "1" {
			continue
		}
		cur, _ := id.shadowHash(u.name)
		if id.setHash(u.name, "!"+strings.TrimPrefix(cur, "!")) != nil {
			continue
		}
		if _, err := id.run("usermod", append(id.prefix(), "-e", "1970-01-02", u.name)...); err == nil {
			if id.root == "" {
				id.suspend(u)
			}
			done = append(done, u.name)
		}
	}
	sort.Strings(done)
	return done
}

// writeIfChanged writes a file atomically when its content differs.
func (id *identity) writeIfChanged(path string, content []byte, mode os.FileMode) (bool, error) {
	full := id.path(path)
	if cur, err := os.ReadFile(full); err == nil && bytes.Equal(cur, content) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return false, err
	}
	tmp := full + ".lintune-new"
	if err := os.WriteFile(tmp, content, mode); err != nil {
		return false, err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return false, err
	}
	return true, os.Rename(tmp, full)
}

const managedHeader = "# Managed by LinTune. Changes made here are overwritten.\n"

// applySudoRoles renders each role as its own sudoers file, checks it with
// visudo before installing it, and removes LinTune's files for roles no
// longer granted. Sudo always asks for the account's password.
var errVisudo = errors.New("visudo refused the file")

// installSudoers installs a sudoers file only once visudo has accepted it.
func (id *identity) installSudoers(path, content string) (bool, error) {
	full := id.path(path)
	if cur, err := os.ReadFile(full); err == nil && string(cur) == content {
		return false, nil
	}
	dir := filepath.Dir(full)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(dir, ".lintune-check-")
	if err != nil {
		return false, err
	}
	_, _ = tmp.WriteString(content)
	tmp.Close()
	if _, err := id.run("visudo", "-cf", tmp.Name()); err != nil {
		os.Remove(tmp.Name())
		return false, errVisudo
	}
	_ = os.Chmod(tmp.Name(), 0o440)
	if err := os.Rename(tmp.Name(), full); err != nil {
		os.Remove(tmp.Name())
		return false, err
	}
	return true, nil
}

func (id *identity) applySudoRoles(roles map[string]resources.SudoRole) (bool, error) {
	changed := false
	dir := "/etc/sudoers.d"
	names := make([]string, 0, len(roles))
	for n := range roles {
		names = append(names, n)
	}
	sort.Strings(names)
	var errs []string
	for _, n := range names {
		r := roles[n]
		var b strings.Builder
		b.WriteString(managedHeader)
		fmt.Fprintf(&b, "# Sudo role %q, granted to the %s group.\n", n, r.Group)
		fmt.Fprintf(&b, "Defaults:%%%s timestamp_timeout=5, !visiblepw, log_output\n", r.Group)
		fmt.Fprintf(&b, "%%%s ALL=(ALL:ALL) %s\n", r.Group, strings.Join(r.Commands, ", "))
		c, err := id.installSudoers(filepath.Join(dir, "lintune-"+n), b.String())
		if err != nil {
			if errors.Is(err, errVisudo) {
				errs = append(errs, fmt.Sprintf("role %s failed visudo's check and was not installed", n))
				continue
			}
			return changed, err
		}
		changed = changed || c
	}
	entries, _ := os.ReadDir(id.path(dir))
	for _, e := range entries {
		n := strings.TrimPrefix(e.Name(), "lintune-")
		if strings.HasPrefix(e.Name(), "lintune-") && roles[n].Group == "" && n != resources.BreakglassName {
			if os.Remove(filepath.Join(id.path(dir), e.Name())) == nil {
				changed = true
			}
		}
	}
	if len(errs) > 0 {
		return changed, errors.New(strings.Join(errs, "; "))
	}
	return changed, nil
}

// applyRootPolicy closes every route to root other than sudo for the
// sysadmin group: root's password is locked, su is limited to the sysadmin
// group, polkit recognises only that group as administrators, and the
// root-equivalent groups are emptied of everyone the policy does not name.
func (id *identity) applyRootPolicy(p resources.RootPolicy) (bool, string, error) {
	changed := false
	var notes []string
	if h, ok := id.shadowHash("root"); ok && !strings.HasPrefix(h, "!") && h != "*" {
		if _, err := id.run("usermod", append(id.prefix(), "-L", "root")...); err != nil {
			return false, "", err
		}
		changed = true
		notes = append(notes, "root's password locked")
	}
	if b, err := os.ReadFile(id.path("/etc/pam.d/su")); err == nil {
		line := "auth       required   pam_wheel.so group=" + resources.Sysadmin + " # LinTune"
		if !strings.Contains(string(b), line) {
			lines := strings.Split(string(b), "\n")
			var out []string
			inserted := false
			for _, l := range lines {
				out = append(out, l)
				if !inserted && strings.Contains(l, "pam_rootok.so") && !strings.HasPrefix(strings.TrimSpace(l), "#") {
					out = append(out, line)
					inserted = true
				}
			}
			if !inserted {
				out = append([]string{line}, out...)
			}
			if c, err := id.writeIfChanged("/etc/pam.d/su", []byte(strings.Join(out, "\n")), 0o644); err != nil {
				return changed, "", err
			} else if c {
				changed = true
				notes = append(notes, "su limited to the sysadmin group")
			}
		}
	}
	if _, err := os.Stat(id.path("/etc/polkit-1")); err == nil {
		rule := managedHeader + "// Only the sysadmin group are administrators for polkit.\npolkit.addAdminRule(function(action, subject) {\n    return [\"unix-group:" + resources.Sysadmin + "\"];\n});\n"
		if c, err := id.writeIfChanged("/etc/polkit-1/rules.d/49-lintune-admin.rules", []byte(rule), 0o644); err != nil {
			return changed, "", err
		} else if c {
			changed = true
		}
	}
	groups := id.groups()
	for _, rg := range resources.RootEquivalentGroups {
		g, ok := groups[rg]
		if !ok {
			continue
		}
		allowed := map[string]bool{}
		for _, m := range p.Allowed[rg] {
			allowed[m] = true
		}
		var keep, removed []string
		for _, m := range g.members {
			if allowed[m] {
				keep = append(keep, m)
			} else {
				removed = append(removed, m)
			}
		}
		if len(removed) == 0 {
			continue
		}
		// Set the member list outright: it also clears names that no longer
		// have an account, which usermod cannot.
		if _, err := id.run("groupmod", append(id.prefix(), "-U", strings.Join(keep, ","), rg)...); err != nil {
			return changed, "", err
		}
		changed = true
		notes = append(notes, fmt.Sprintf("%s removed from %s", strings.Join(removed, ", "), rg))
	}
	return changed, strings.Join(notes, "; "), nil
}

// applySSHPolicy makes sshd accept only administrative accounts, with a
// certificate from LinTune's SSH authority on a hardware-backed key. It is
// skipped where no SSH server is installed. The new configuration is tested
// with "sshd -t" before it takes effect, and withdrawn if the test fails.
func (id *identity) applySSHPolicy(p resources.SSHPolicy, admins []string) (bool, string, error) {
	if _, err := os.Stat(id.path("/etc/ssh/sshd_config")); err != nil {
		return false, "no SSH server installed", nil
	}
	changed := false
	ca := managedHeader + strings.Join(p.TrustedUserCAKeys, "\n") + "\n"
	c, err := id.writeIfChanged("/etc/ssh/lintune_user_ca.pub", []byte(ca), 0o644)
	if err != nil {
		return false, "", err
	}
	changed = changed || c
	// Each administrative account accepts only certificates naming it.
	sort.Strings(admins)
	want := map[string]bool{}
	for _, a := range admins {
		want[a] = true
		if c, err := id.writeIfChanged(filepath.Join("/etc/ssh/lintune_principals", a), []byte(a+"\n"), 0o644); err != nil {
			return changed, "", err
		} else if c {
			changed = true
		}
	}
	entries, _ := os.ReadDir(id.path("/etc/ssh/lintune_principals"))
	for _, e := range entries {
		if !want[e.Name()] && os.Remove(filepath.Join(id.path("/etc/ssh/lintune_principals"), e.Name())) == nil {
			changed = true
		}
	}
	// Keys whose certificates are no longer honoured. sshd refuses every key
	// if the file is missing, so it is always written, empty or not.
	revoked := managedHeader + strings.Join(p.RevokedKeys, "\n")
	if len(p.RevokedKeys) > 0 {
		revoked += "\n"
	}
	if c, err := id.writeIfChanged("/etc/ssh/lintune_revoked_keys", []byte(revoked), 0o644); err != nil {
		return changed, "", err
	} else if c {
		changed = true
	}
	conf := managedHeader + `# Only administrative accounts may log in, with a hardware-backed key
# certified by LinTune's SSH authority; no passwords and no authorised-keys files.
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
AuthorizedKeysFile none
TrustedUserCAKeys /etc/ssh/lintune_user_ca.pub
AuthorizedPrincipalsFile /etc/ssh/lintune_principals/%u
RevokedKeys /etc/ssh/lintune_revoked_keys
PubkeyAcceptedAlgorithms sk-ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com
AllowGroups ` + resources.Sysadmin + `
X11Forwarding no
AllowAgentForwarding no
MaxAuthTries 3
`
	if p.LoopbackOnly {
		conf += "# A workstation: reached for support only through LinTune's relay.\nListenAddress 127.0.0.1\nListenAddress ::1\n"
	}
	path := "/etc/ssh/sshd_config.d/10-lintune.conf"
	old, oldErr := os.ReadFile(id.path(path))
	c, err = id.writeIfChanged(path, []byte(conf), 0o644)
	if err != nil {
		return changed, "", err
	}
	if c && id.root == "" {
		if _, err := exec.LookPath("sshd"); err == nil {
			// With socket activation (Ubuntu 24.04 and later) sshd's
			// privilege separation directory exists only while a connection
			// is open, and "sshd -t" refuses to run without it.
			if err := os.MkdirAll("/run/sshd", 0o755); err == nil {
				_ = os.Chmod("/run/sshd", 0o755)
			}
			if _, err := id.run("sshd", "-t"); err != nil {
				if oldErr == nil {
					_ = os.WriteFile(path, old, 0o644)
				} else {
					_ = os.Remove(path)
				}
				return changed, "", fmt.Errorf("the SSH server rejected the configuration, which was withdrawn: %v", err)
			}
			if _, err := os.Stat("/run/systemd/system"); err == nil {
				_, _ = id.run("systemctl", "try-reload-or-restart", "ssh.service")
				// Where sshd is started by its socket, the addresses it listens
				// on are the socket's, made from the configuration at reload.
				if _, err := id.run("systemctl", "is-active", "--quiet", "ssh.socket"); err == nil {
					_, _ = id.run("systemctl", "daemon-reload")
					_, _ = id.run("systemctl", "restart", "ssh.socket")
				}
			}
		}
	}
	return changed || c, "", nil
}
