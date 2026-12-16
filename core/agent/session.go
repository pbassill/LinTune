// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
)

// The per-person session. The applier verifies the manifest as always and
// gives each person with an account on the workstation their own part of the
// session policy, in a file readable by them alone: their mail account, with
// their address and name from the directory; the organisation's shares; and
// the approved login and logout scripts. A helper running as the person, at
// login and logout, applies it (see session_helper.go). The helper holds no
// privilege and reads nothing that is not the person's own.

// PersonSession is one person's part of the policy.
type PersonSession struct {
	User       string                    `json:"user"`
	Name       string                    `json:"name"`
	Email      string                    `json:"email,omitempty"`
	Mail       *resources.MailAccount    `json:"mail,omitempty"`
	Shares     []resources.Share         `json:"shares,omitempty"`
	Login      []resources.SessionScript `json:"login,omitempty"`
	Logout     []resources.SessionScript `json:"logout,omitempty"`
	Generation uint64                    `json:"generation"`
}

// SessionDir holds each person's file, named after their account.
func (p Paths) SessionDir() string { return p.j("/var/lib/lintune/session") }

// SessionFile is one person's file.
func (p Paths) SessionFile(name string) string { return filepath.Join(p.SessionDir(), name+".json") }

// lookupAccount finds a local account's IDs; tests replace it.
var lookupAccount = func(name string) (uid, gid int, err error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	uid, _ = strconv.Atoi(u.Uid)
	gid, _ = strconv.Atoi(u.Gid)
	return uid, gid, nil
}

func (a *Applier) sessionTick(gen uint64, list []protocol.Resource) []ResourceResult {
	var want *resources.SessionPolicy
	for _, r := range list {
		if r.Kind != resources.KindSessionPolicy {
			continue
		}
		if v, err := resources.Validate(r.Kind, r.ID, r.Spec); err == nil {
			p := v.(resources.SessionPolicy)
			want = &p
		}
	}
	dir := a.p.SessionDir()
	existing, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if want == nil {
		if len(existing) == 0 {
			return nil
		}
		for _, f := range existing {
			_ = os.Remove(f)
		}
		return []ResourceResult{{Kind: resources.KindSessionPolicy, ID: "session", Outcome: "changed", Detail: "withdrawn: people's session settings removed"}}
	}
	// The directory may be passed through, not listed: names stay private.
	if err := os.MkdirAll(dir, 0o711); err != nil {
		return []ResourceResult{{Kind: resources.KindSessionPolicy, ID: "session", Outcome: "failed", Detail: err.Error()}}
	}
	_ = os.Chmod(dir, 0o711)
	keep := map[string]bool{}
	var missing, failed []string
	changed := false
	for _, person := range want.People {
		uid, gid, err := lookupAccount(person.User)
		if err != nil || uid < resources.UserMin || uid > resources.UserMax {
			missing = append(missing, person.User)
			continue
		}
		ps := PersonSession{User: person.User, Name: person.Name, Email: person.Email, Shares: want.Shares,
			Login: want.Login, Logout: want.Logout, Generation: gen}
		if want.Mail != nil && person.Email != "" {
			ps.Mail = want.Mail
		}
		path := a.p.SessionFile(person.User)
		keep[path] = true
		var cur PersonSession
		same := readJSON(path, &cur) == nil && sessionDigest(cur) == sessionDigest(ps)
		if !same {
			if err := writeJSONAtomic(path, ps, 0o640); err != nil {
				failed = append(failed, person.User)
				continue
			}
			changed = true
		}
		// Readable by the person's own group alone.
		if os.Geteuid() == 0 {
			if err := os.Chown(path, 0, gid); err != nil {
				failed = append(failed, person.User)
			}
		}
	}
	for _, f := range existing {
		if !keep[f] {
			_ = os.Remove(f)
			changed = true
		}
	}
	var parts []string
	if want.Mail != nil {
		parts = append(parts, "mail account")
	}
	if n := len(want.Shares); n > 0 {
		parts = append(parts, fmt.Sprintf("%d share%s", n, plural(n)))
	}
	if n := len(want.Login) + len(want.Logout); n > 0 {
		parts = append(parts, fmt.Sprintf("%d login and %d logout script%s", len(want.Login), len(want.Logout), plural(len(want.Logout))))
	}
	detail := fmt.Sprintf("for %d %s here", len(keep), map[bool]string{true: "person", false: "people"}[len(keep) == 1])
	if len(parts) > 0 {
		detail = strings.Join(parts, ", ") + ", " + detail
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		detail += "; no account here yet for " + strings.Join(missing, ", ")
	}
	out := ResourceResult{Kind: resources.KindSessionPolicy, ID: "session", Outcome: "unchanged", Detail: detail}
	if changed {
		out.Outcome = "changed"
	}
	if len(failed) > 0 {
		out.Outcome, out.Detail = "failed", "could not write the session settings of "+strings.Join(failed, ", ")
	}
	return []ResourceResult{out}
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// sessionDigest compares two people's settings, leaving out the generation,
// which moves on with every manifest.
func sessionDigest(ps PersonSession) string {
	ps.Generation = 0
	b, _ := json.Marshal(ps)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// fileOwnedBy says whether a file belongs to root and to the given group,
// and is readable by nobody else: what the helper insists on before it
// trusts its settings.
func fileOwnedBy(fi os.FileInfo, gid int) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("the settings file's owner cannot be read")
	}
	switch {
	case st.Uid != 0:
		return errors.New("the settings file does not belong to root")
	case int(st.Gid) != gid:
		return errors.New("the settings file is not for this account")
	case fi.Mode().Perm()&0o027 != 0:
		return errors.New("the settings file can be changed or read by others")
	}
	return nil
}
