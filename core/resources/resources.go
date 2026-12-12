// SPDX-License-Identifier: Apache-2.0

// Package resources defines the kinds of resource a LinTune manifest may
// carry and the rules each must obey. The signing service checks every
// resource against these rules before it signs, and the agent checks them
// again before it acts, so that neither a compromised server nor a forged
// request can, for example, create an account with root's ID, give sudo to
// anyone outside the sysadmin group, or let a command run without a password.
package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Kinds.
const (
	KindGroup      = "group"
	KindAccount    = "account"
	KindSudoRole   = "sudo_role"
	KindRootPolicy = "root_policy"
	KindSSHPolicy  = "ssh_policy"
)

// LinTune's numeric ID ranges. A person's ID and their primary group's are
// the same number. The sysadmin group has a fixed ID at the top of the
// administrative range.
const (
	UserMin     = 20000
	UserMax     = 59999
	AdminMin    = 60000
	AdminMax    = 64998
	SysadminID  = 64999
	Sysadmin    = "sysadmin"
	AdminSuffix = "-adm"
)

// RootEquivalentGroups are the groups whose members can become root. LinTune
// keeps them empty except for administrative accounts a policy names.
var RootEquivalentGroups = []string{"sudo", "admin", "wheel", "lxd", "docker", "libvirt", "disk", "kvm"}

// AllowedShells are the login shells an account may be given.
var AllowedShells = map[string]bool{
	"/bin/bash": true, "/usr/bin/bash": true, "/bin/sh": true, "/usr/bin/zsh": true, "/bin/zsh": true,
	"/usr/bin/fish": true, "/usr/sbin/nologin": true, "/bin/false": true,
}

var (
	nameRE     = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	roleRE     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,40}$`)
	hashRE     = regexp.MustCompile(`^\$(6|y|gy|7)\$[./A-Za-z0-9$=,]{8,200}$`)
	dateRE     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	commandRE  = regexp.MustCompile(`^/[A-Za-z0-9_./+-]+( [A-Za-z0-9_./=:+*@%-]+)*$`)
	gecosBadRE = regexp.MustCompile(`[:\n\r\x00,]`)
)

// Group is a managed group. Its members are set from the accounts' side.
type Group struct {
	GID int `json:"gid"`
}

// Account is a managed local account.
type Account struct {
	UID          int      `json:"uid"`
	FullName     string   `json:"full_name"`
	Shell        string   `json:"shell"`
	Home         string   `json:"home"`
	State        string   `json:"state"` // active, disabled, absent
	PasswordHash string   `json:"password_hash,omitempty"`
	Groups       []string `json:"groups"`
	// Expires is an account lease (YYYY-MM-DD), after which the account
	// cannot be used until the agent renews it.
	Expires string `json:"expires,omitempty"`
	// HomePolicy, for an absent account: retain (in place, owned by root)
	// or remove.
	HomePolicy string `json:"home_policy,omitempty"`
}

// Admin reports whether the account is an administrative account.
func (a Account) Admin() bool { return a.UID >= AdminMin && a.UID <= AdminMax }

// SudoRole is a named set of commands that members of the sysadmin group
// may run as root on this system. The password is always asked for.
type SudoRole struct {
	Group    string   `json:"group"`
	Commands []string `json:"commands"`
}

// RootPolicy closes every route to root except sudo for the sysadmin group.
type RootPolicy struct {
	// Allowed names, for each root-equivalent group, the administrative
	// accounts a policy places in it. Everyone else is removed.
	Allowed map[string][]string `json:"allowed"`
}

// SSHPolicy makes the SSH server accept only administrative accounts with a
// hardware-backed key certified by LinTune's SSH authority.
type SSHPolicy struct {
	TrustedUserCAKeys []string `json:"trusted_user_ca_keys"`
}

func decode(spec json.RawMessage, v any) error {
	d := json.NewDecoder(strings.NewReader(string(spec)))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("spec: %w", err)
	}
	return nil
}

// Validate checks one resource. It returns the decoded spec.
func Validate(kind, id string, spec json.RawMessage) (any, error) {
	if len(spec) == 0 {
		spec = json.RawMessage(`{}`)
	}
	switch kind {
	case KindGroup:
		var g Group
		if err := decode(spec, &g); err != nil {
			return nil, err
		}
		if !nameRE.MatchString(id) {
			return nil, errors.New("group: invalid name")
		}
		if id == Sysadmin {
			if g.GID != SysadminID {
				return nil, fmt.Errorf("group: sysadmin must have ID %d", SysadminID)
			}
		} else if g.GID < UserMin || g.GID > AdminMax {
			return nil, errors.New("group: ID outside LinTune's ranges")
		}
		return g, nil

	case KindAccount:
		var a Account
		if err := decode(spec, &a); err != nil {
			return nil, err
		}
		if !nameRE.MatchString(id) {
			return nil, errors.New("account: invalid name")
		}
		admin := strings.HasSuffix(id, AdminSuffix)
		switch {
		case admin && (a.UID < AdminMin || a.UID > AdminMax):
			return nil, errors.New("account: an administrative account must have an ID in the administrative range")
		case !admin && (a.UID < UserMin || a.UID > UserMax):
			return nil, errors.New("account: ID outside LinTune's user range")
		case !AllowedShells[a.Shell]:
			return nil, errors.New("account: shell not allowed")
		case a.Home != "/home/"+id:
			return nil, errors.New("account: home must be /home/<name>")
		case a.State != "active" && a.State != "disabled" && a.State != "absent":
			return nil, errors.New("account: unknown state")
		case a.PasswordHash != "" && !hashRE.MatchString(a.PasswordHash):
			return nil, errors.New("account: password hash not in an accepted format")
		case gecosBadRE.MatchString(a.FullName) || len(a.FullName) > 100:
			return nil, errors.New("account: invalid full name")
		case a.Expires != "" && !dateRE.MatchString(a.Expires):
			return nil, errors.New("account: invalid expiry")
		case a.HomePolicy != "" && a.HomePolicy != "retain" && a.HomePolicy != "remove":
			return nil, errors.New("account: unknown home policy")
		}
		for _, g := range a.Groups {
			if !nameRE.MatchString(g) {
				return nil, errors.New("account: invalid group name")
			}
			if g == Sysadmin && !admin {
				return nil, errors.New("account: only administrative accounts may be in the sysadmin group")
			}
			for _, rg := range RootEquivalentGroups {
				if g == rg {
					return nil, errors.New("account: root-equivalent groups are set by the root policy, not by accounts")
				}
			}
		}
		return a, nil

	case KindSudoRole:
		var r SudoRole
		if err := decode(spec, &r); err != nil {
			return nil, err
		}
		if !roleRE.MatchString(id) {
			return nil, errors.New("sudo role: invalid name")
		}
		if r.Group != Sysadmin {
			return nil, errors.New("sudo role: only the sysadmin group may be given sudo")
		}
		if len(r.Commands) == 0 || len(r.Commands) > 100 {
			return nil, errors.New("sudo role: between 1 and 100 commands")
		}
		for _, c := range r.Commands {
			if c == "ALL" {
				continue
			}
			if !commandRE.MatchString(c) || strings.Contains(strings.ToUpper(c), "NOPASSWD") {
				return nil, fmt.Errorf("sudo role: command %q is not an absolute path with plain arguments", c)
			}
		}
		return r, nil

	case KindRootPolicy:
		var p RootPolicy
		if err := decode(spec, &p); err != nil {
			return nil, err
		}
		if id != "root" {
			return nil, errors.New("root policy: id must be root")
		}
		for g, members := range p.Allowed {
			known := false
			for _, rg := range RootEquivalentGroups {
				known = known || g == rg
			}
			if !known {
				return nil, fmt.Errorf("root policy: %q is not a root-equivalent group", g)
			}
			for _, m := range members {
				if !nameRE.MatchString(m) || !strings.HasSuffix(m, AdminSuffix) {
					return nil, errors.New("root policy: only administrative accounts may be allowed")
				}
			}
		}
		return p, nil

	case KindSSHPolicy:
		var p SSHPolicy
		if err := decode(spec, &p); err != nil {
			return nil, err
		}
		if id != "sshd" {
			return nil, errors.New("ssh policy: id must be sshd")
		}
		if len(p.TrustedUserCAKeys) == 0 || len(p.TrustedUserCAKeys) > 4 {
			return nil, errors.New("ssh policy: between 1 and 4 certificate authority keys")
		}
		for _, k := range p.TrustedUserCAKeys {
			pk, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(k))
			if err != nil || len(rest) != 0 || pk.Type() != ssh.KeyAlgoED25519 || strings.ContainsAny(k, "\n\r") {
				return nil, errors.New("ssh policy: certificate authority keys must be single ssh-ed25519 keys")
			}
		}
		return p, nil
	}
	return nil, fmt.Errorf("unknown resource kind %q", kind)
}

// Order is the order in which kinds are applied: groups before the accounts
// that join them, accounts before the privilege they hold, and the SSH
// server last, once the accounts that will log in exist.
var Order = map[string]int{KindGroup: 0, KindAccount: 1, KindSudoRole: 2, KindRootPolicy: 3, KindSSHPolicy: 4}
