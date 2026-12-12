// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"github.com/pbassill/lintune/core/resources"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Privileged discovery facts: what only root can read. The applier collects
// them, since it runs as root, and leaves them in the results directory for
// the fetcher to send with the inventory; the applier itself never uses the
// network. No secret leaves the system: password hashes are reduced to
// whether a password is set, and SSH keys to their fingerprints.

const privilegedFactsInterval = 6 * time.Hour

// PrivilegedFacts is the file the applier writes and the fetcher forwards.
type PrivilegedFacts struct {
	CollectedAt time.Time           `json:"collected_at"`
	Sudo        []map[string]string `json:"sudo"`
	SSHKeys     []map[string]string `json:"ssh_keys"`
	Passwords   []map[string]any    `json:"passwords"`
	SSHD        map[string]string   `json:"sshd,omitempty"`
	// Members of the sysadmin group and of the groups that amount to root.
	PrivilegedGroups map[string][]string `json:"privileged_groups"`
	// The last login of each account in LinTune's ranges, in UTC, so that
	// the server can find accounts nobody uses.
	LastLogins map[string]time.Time `json:"last_logins"`
	// The services listening on the network and their packages, software
	// installed outside the package database, and firmware.
	Listening []Listener      `json:"listening"`
	Software  []OtherSoftware `json:"software"`
	Firmware  *FirmwareFacts  `json:"firmware,omitempty"`
}

// sudoRules returns the non-comment lines of the sudoers policy, by file.
// "#include" and "#includedir" are directives, not comments, and are kept.
func sudoRules(root string) []map[string]string {
	files := []string{filepath.Join(root, "etc/sudoers")}
	if entries, err := os.ReadDir(filepath.Join(root, "etc/sudoers.d")); err == nil {
		for _, e := range entries {
			n := e.Name()
			// sudo itself ignores names ending in ~ or containing a dot.
			if e.Type().IsRegular() && !strings.HasSuffix(n, "~") && !strings.Contains(n, ".") {
				files = append(files, filepath.Join(root, "etc/sudoers.d", n))
			}
		}
	}
	var out []map[string]string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || (strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "#include")) {
				continue
			}
			out = append(out, map[string]string{"file": displayPath(f, root), "rule": strings.Join(strings.Fields(line), " ")})
			if len(out) >= 1000 {
				return out
			}
		}
	}
	return out
}

// displayPath gives a path as it is on the system, without the test root.
func displayPath(p, root string) string {
	if root == "" || root == "/" {
		return p
	}
	return "/" + strings.TrimPrefix(strings.TrimPrefix(p, root), "/")
}

// sshFingerprint returns the OpenSSH SHA256 fingerprint of a base64 key blob.
func sshFingerprint(blob string) string {
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

var sshKeyTypes = map[string]bool{
	"ssh-ed25519": true, "ssh-rsa": true, "ssh-dss": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
	"sk-ssh-ed25519@openssh.com": true, "sk-ecdsa-sha2-nistp256@openssh.com": true,
}

// sshAuthorisedKeys lists, for every local account, the keys allowed to log
// in to it: type, fingerprint, comment and whether options restrict the key.
func sshAuthorisedKeys(root string) []map[string]string {
	var out []map[string]string
	for _, acct := range readAccounts(filepath.Join(root, "etc/passwd")) {
		for _, name := range []string{"authorized_keys", "authorized_keys2"} {
			path := filepath.Join(root, acct.Home, ".ssh", name)
			b, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			sc := bufio.NewScanner(bytes.NewReader(b))
			for sc.Scan() {
				f := strings.Fields(sc.Text())
				if len(f) < 2 || strings.HasPrefix(f[0], "#") {
					continue
				}
				i := 0
				for i < len(f) && !sshKeyTypes[f[i]] {
					i++
				}
				if i+1 >= len(f) {
					continue
				}
				comment := strings.Join(f[i+2:], " ")
				if len(comment) > 100 {
					comment = comment[:100]
				}
				opts := "no"
				if i > 0 {
					opts = "yes"
				}
				out = append(out, map[string]string{"account": acct.Name, "file": displayPath(path, root),
					"type": f[i], "fingerprint": sshFingerprint(f[i+1]), "comment": comment, "restricted": opts})
				if len(out) >= 2000 {
					return out
				}
			}
		}
	}
	return out
}

// passwordStatus says, for each account in the shadow file, whether a
// password is set, empty or locked, and nothing more.
func passwordStatus(root string) []map[string]any {
	b, err := os.ReadFile(filepath.Join(root, "etc/shadow"))
	if err != nil {
		return nil
	}
	var out []map[string]any
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 5 || f[0] == "" {
			continue
		}
		status := "set"
		switch {
		case f[1] == "":
			status = "empty"
		case f[1] == "*" || f[1] == "!*" || f[1] == "!!":
			status = "none"
		case strings.HasPrefix(f[1], "!"):
			status = "locked"
		}
		out = append(out, map[string]any{"account": f[0], "status": status, "max_days": f[4]})
	}
	return out
}

// sshdSettings returns the SSH server's effective values for the settings
// that matter to an assessor, from "sshd -T".
func sshdSettings() map[string]string {
	path, err := exec.LookPath("sshd")
	if err != nil {
		return nil
	}
	out, err := exec.Command(path, "-T").Output()
	if err != nil {
		return nil
	}
	want := map[string]bool{"permitrootlogin": true, "passwordauthentication": true, "kbdinteractiveauthentication": true,
		"pubkeyauthentication": true, "permitemptypasswords": true, "authenticationmethods": true, "maxauthtries": true,
		"x11forwarding": true, "allowtcpforwarding": true, "trustedusercakeys": true}
	got := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(line, " "); ok && want[k] {
			got[k] = v
		}
	}
	return got
}

// CollectPrivilegedFacts gathers the facts only root can read.
func CollectPrivilegedFacts(root string, now time.Time) PrivilegedFacts {
	if root == "" {
		root = "/"
	}
	return PrivilegedFacts{
		CollectedAt:      now.UTC(),
		Sudo:             sudoRules(root),
		SSHKeys:          sshAuthorisedKeys(root),
		Passwords:        passwordStatus(root),
		SSHD:             sshdSettings(),
		PrivilegedGroups: privilegedGroups(root),
		LastLogins:       lastLogins(root),
	}
}

// collectBeyondPackages adds what the package database does not show.
func collectBeyondPackages(pf *PrivilegedFacts, root string, run Runner) {
	owners := dpkgOwners(root)
	pf.Listening = listeners("/", owners)
	pf.Software = otherSoftware(root, owners)
	if run != nil {
		pf.Firmware = firmwareFacts(run)
	}
	if pf.Listening == nil {
		pf.Listening = []Listener{}
	}
}

// refreshPrivilegedFacts rewrites the privileged facts file when it is
// missing or older than the interval.
func (a *Applier) refreshPrivilegedFacts() {
	path := a.p.PrivilegedFacts()
	if fi, err := os.Stat(path); err == nil && a.now().Sub(fi.ModTime()) < privilegedFactsInterval {
		return
	}
	pf := CollectPrivilegedFacts(a.p.Root, a.now())
	root := a.p.Root
	if root == "" {
		root = "/"
	}
	collectBeyondPackages(&pf, root, a.runner)
	_ = a.writeShared(path, pf)
}

// privilegedGroups lists the members of sysadmin and the root-equivalent
// groups, from /etc/group (primary-group members appear in /etc/passwd only
// and cannot gain privilege by it, since those groups are not anyone's
// primary group on Ubuntu).
func privilegedGroups(root string) map[string][]string {
	out := map[string][]string{}
	want := map[string]bool{resources.Sysadmin: true}
	for _, g := range resources.RootEquivalentGroups {
		want[g] = true
	}
	b, err := os.ReadFile(filepath.Join(root, "etc/group"))
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 4 || !want[f[0]] {
			continue
		}
		members := []string{}
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				members = append(members, m)
			}
		}
		out[f[0]] = members
	}
	return out
}

// lastlogRecord is the size of one record of the classic lastlog file:
// a 32-bit time, a 32-byte line and a 256-byte host.
const lastlogRecord = 4 + 32 + 256

// lastLogins reads the last login time of the accounts in LinTune's ranges.
// Ubuntu 24.04 keeps them in /var/log/lastlog, indexed by user ID; 26.04
// keeps them in lastlog2's database, which its command reads for us.
func lastLogins(root string) map[string]time.Time {
	out := map[string]time.Time{}
	accounts := map[string]int{}
	for _, a := range readAccounts(filepath.Join(root, "etc/passwd")) {
		if (a.UID >= resources.UserMin && a.UID <= resources.AdminMax) || a.UID == resources.BreakglassID {
			accounts[a.Name] = a.UID
		}
	}
	if len(accounts) == 0 {
		return out
	}
	if f, err := os.Open(filepath.Join(root, "var/log/lastlog")); err == nil {
		buf := make([]byte, 4)
		for name, uid := range accounts {
			if n, err := f.ReadAt(buf, int64(uid)*lastlogRecord); err == nil && n == 4 {
				if t := binary.LittleEndian.Uint32(buf); t > 0 {
					out[name] = time.Unix(int64(t), 0).UTC()
				}
			}
		}
		f.Close()
	}
	if root == "/" || root == "" {
		if path, err := exec.LookPath("lastlog2"); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, path)
			cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "TZ=UTC"}
			if b, err := cmd.Output(); err == nil {
				for name, t := range parseLastlog2(string(b)) {
					if _, ok := accounts[name]; ok && t.After(out[name]) {
						out[name] = t
					}
				}
			}
		}
	}
	return out
}

// parseLastlog2 reads lastlog2's table: a header, then one line per account
// whose last five fields are the time, as in "Thu Dec 11 09:14:02 +0000 2026".
func parseLastlog2(s string) map[string]time.Time {
	out := map[string]time.Time{}
	for i, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 7 || strings.Contains(line, "Never logged in") {
			continue
		}
		stamp := strings.Join(f[len(f)-6:], " ")
		if t, err := time.Parse("Mon Jan _2 15:04:05 -0700 2006", stamp); err == nil {
			out[f[0]] = t.UTC()
		}
	}
	return out
}
