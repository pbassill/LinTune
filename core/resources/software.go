// SPDX-License-Identifier: Apache-2.0

package resources

import (
	"crypto/sha1" //nolint:gosec // OpenPGP v4 fingerprints are SHA-1 by definition (RFC 4880, 12.2)
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Software kinds. They are applied after identity, in this order: the
// component policy, then repositories, then packages, then snaps.
const (
	// KindComponentPolicy says which parts of the Ubuntu archive LinTune may
	// install packages from.
	KindComponentPolicy = "component_policy"
	// KindAptRepository is a package repository LinTune configures, with a
	// signing key trusted for it alone.
	KindAptRepository = "apt_repository"
	// KindPackage is a Debian package that must be present, or absent.
	KindPackage = "package"
	// KindSnap is a snap that must be present, or absent.
	KindSnap = "snap"
)

func init() {
	Order[KindComponentPolicy] = 7
	Order[KindAptRepository] = 8
	Order[KindPackage] = 9
	Order[KindSnap] = 10
}

// ComponentPolicy governs what LinTune installs from the Ubuntu archive. In
// strict mode only packages from main and restricted are installed, with the
// named exceptions; a package from a repository LinTune itself configures is
// always allowed, since that repository was chosen deliberately.
type ComponentPolicy struct {
	Mode    string   `json:"mode"` // strict or open
	Allowed []string `json:"allowed,omitempty"`
}

// AptRepository is a repository in deb822 form. Key is the repository's
// OpenPGP public keyring, binary, in standard base64.
type AptRepository struct {
	URI           string   `json:"uri"`
	Suites        []string `json:"suites"`
	Components    []string `json:"components,omitempty"`
	Architectures []string `json:"architectures,omitempty"`
	Key           string   `json:"key"`
	Priority      int      `json:"priority"`
	Audit         bool     `json:"audit,omitempty"`
}

// Package is a Debian package. Version, if given, is an exact version or a
// prefix ending in "*", and is pinned. Hold keeps it at its installed version.
type Package struct {
	State   string `json:"state"` // present or absent
	Version string `json:"version,omitempty"`
	Hold    bool   `json:"hold,omitempty"`
	Audit   bool   `json:"audit,omitempty"`
}

// Snap is a snap from the store, on a channel. Classic confinement gives a
// snap the run of the system, so the signing service allows it only for the
// snaps its operator names.
type Snap struct {
	State   string `json:"state"` // present or absent
	Channel string `json:"channel,omitempty"`
	Classic bool   `json:"classic,omitempty"`
	Audit   bool   `json:"audit,omitempty"`
}

var (
	debNameRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,99}$`)
	debVersionRE = regexp.MustCompile(`^[0-9A-Za-z.+~:-]{1,100}\*?$`)
	repoNameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)
	suiteRE      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,60}$|^\./?$`)
	componentRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,40}$`)
	archRE       = regexp.MustCompile(`^[a-z0-9]{2,16}$`)
	snapNameRE   = regexp.MustCompile(`^[a-z0-9](-?[a-z0-9])*$`)
	snapChanRE   = regexp.MustCompile(`^([a-z0-9][a-z0-9.+_-]{0,40}/)?(stable|candidate|beta|edge)(/[a-z0-9][a-z0-9.+_-]{0,40})?$`)
)

// ProtectedPackages may never be made absent: removing them would break the
// system, its administration or LinTune itself. The agent also refuses any
// removal that would take away an Essential or required package.
var ProtectedPackages = map[string]bool{
	"apt": true, "dpkg": true, "base-files": true, "base-passwd": true, "bash": true, "coreutils": true, "libc6": true,
	"login": true, "passwd": true, "sudo": true, "systemd": true, "systemd-sysv": true, "init": true, "udev": true,
	"openssh-server": true, "openssh-client": true, "ca-certificates": true, "gnupg": true, "gpgv": true,
	"netplan.io": true, "network-manager": true, "ubuntu-minimal": true, "ubuntu-standard": true, "ubuntu-server": true,
	"ubuntu-desktop": true, "ubuntu-desktop-minimal": true, "linux-generic": true, "grub-efi-amd64-signed": true,
	"shim-signed": true, "libpam-modules": true, "libpam-runtime": true, "libpam-u2f": true, "cryptsetup": true,
	"snapd": true, "apparmor": true, "auditd": true, "chrony": true, "nftables": true,
}

// ProtectedPrefixes extend ProtectedPackages to whole families.
var ProtectedPrefixes = []string{"lintune-", "linux-image-", "linux-modules-", "linux-firmware"}

// CompanionPackage is the one LinTune package that policy may install or
// remove: the desktop companion, which belongs on workstations only. It
// comes from LinTune's own repository, which the agent's installation set
// up, and is updated with the agent, so it takes no version pin or hold.
const CompanionPackage = "lintune-companion"

// Protected reports whether a package must never be removed by LinTune.
func Protected(name string) bool {
	if name == CompanionPackage {
		return false
	}
	if ProtectedPackages[name] {
		return true
	}
	for _, p := range ProtectedPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func validateSoftware(kind, id string, spec []byte) (any, error) {
	switch kind {
	case KindComponentPolicy:
		var p ComponentPolicy
		if err := decode(spec, &p); err != nil {
			return nil, err
		}
		if id != "apt" {
			return nil, errors.New("component policy: id must be apt")
		}
		if p.Mode != "strict" && p.Mode != "open" {
			return nil, errors.New("component policy: mode is strict or open")
		}
		if len(p.Allowed) > 2000 {
			return nil, errors.New("component policy: at most 2000 exceptions")
		}
		for _, n := range p.Allowed {
			if !debNameRE.MatchString(n) {
				return nil, fmt.Errorf("component policy: %q is not a package name", n)
			}
		}
		return p, nil

	case KindAptRepository:
		var r AptRepository
		if err := decode(spec, &r); err != nil {
			return nil, err
		}
		if !repoNameRE.MatchString(id) {
			return nil, errors.New("repository: invalid name")
		}
		u, err := url.Parse(r.URI)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
			strings.ContainsAny(r.URI, " \t\r\n\"'\\") || len(r.URI) > 300 {
			return nil, errors.New("repository: the address must be a plain https URL")
		}
		if h := strings.ToLower(u.Hostname()); h == "ubuntu.com" || strings.HasSuffix(h, ".ubuntu.com") {
			return nil, errors.New("repository: the Ubuntu archive is the system's own and is not configured by LinTune")
		}
		if len(r.Suites) == 0 || len(r.Suites) > 10 {
			return nil, errors.New("repository: between 1 and 10 suites")
		}
		for _, s := range r.Suites {
			if !suiteRE.MatchString(s) || strings.Contains(s, "..") {
				return nil, fmt.Errorf("repository: invalid suite %q", s)
			}
		}
		flat := len(r.Suites) == 1 && strings.HasSuffix(r.Suites[0], "/")
		if flat && len(r.Components) > 0 || !flat && (len(r.Components) == 0 || len(r.Components) > 10) {
			return nil, errors.New("repository: a flat repository has no components; any other has 1 to 10")
		}
		for _, c := range r.Components {
			if !componentRE.MatchString(c) {
				return nil, fmt.Errorf("repository: invalid component %q", c)
			}
		}
		for _, a := range r.Architectures {
			if !archRE.MatchString(a) {
				return nil, fmt.Errorf("repository: invalid architecture %q", a)
			}
		}
		// Above 990 a repository could outrank the distribution itself, and
		// at 1000 or more it could force downgrades.
		if r.Priority < 1 || r.Priority > 990 {
			return nil, errors.New("repository: priority is 1 to 990")
		}
		if _, err := KeyFingerprints(r.Key); err != nil {
			return nil, fmt.Errorf("repository: %w", err)
		}
		return r, nil

	case KindPackage:
		var p Package
		if err := decode(spec, &p); err != nil {
			return nil, err
		}
		if !debNameRE.MatchString(id) {
			return nil, errors.New("package: invalid name")
		}
		switch p.State {
		case "present":
		case "absent":
			if Protected(id) {
				return nil, fmt.Errorf("package: %s is protected and is never removed", id)
			}
			if p.Version != "" || p.Hold {
				return nil, errors.New("package: an absent package has no version or hold")
			}
		default:
			return nil, errors.New("package: state is present or absent")
		}
		if p.Version != "" && !debVersionRE.MatchString(p.Version) {
			return nil, errors.New("package: invalid version")
		}
		if id == CompanionPackage && (p.Version != "" || p.Hold) {
			return nil, errors.New("package: the desktop companion is updated with the agent and takes no version or hold")
		}
		if strings.HasPrefix(id, "lintune-") && id != CompanionPackage {
			return nil, errors.New("package: LinTune's own packages are managed by the agent's update, not by policy")
		}
		return p, nil

	case KindSnap:
		var s Snap
		if err := decode(spec, &s); err != nil {
			return nil, err
		}
		if len(id) > 40 || !snapNameRE.MatchString(id) {
			return nil, errors.New("snap: invalid name")
		}
		switch s.State {
		case "present":
		case "absent":
			if id == "snapd" || id == "core" || strings.HasPrefix(id, "core2") {
				return nil, fmt.Errorf("snap: %s is protected and is never removed", id)
			}
			if s.Channel != "" || s.Classic {
				return nil, errors.New("snap: an absent snap has no channel or confinement")
			}
		default:
			return nil, errors.New("snap: state is present or absent")
		}
		if s.Channel != "" && !snapChanRE.MatchString(s.Channel) {
			return nil, errors.New("snap: invalid channel")
		}
		return s, nil
	case KindPatchPolicy:
		return validatePatchPolicy(id, spec)
	case KindOSSettings:
		return validateOSSettings(id, spec)
	case KindDiskEncryption:
		return validateDiskEncryption(id, spec)
	case KindAppConfig:
		return validateAppConfig(id, spec)
	case KindPrinters:
		return validatePrinters(id, spec)
	case KindSessionRecording:
		return validateSessionRecording(id, spec)
	case KindSessionPolicy:
		return validateSessionPolicy(id, spec)
	}
	return nil, fmt.Errorf("unknown resource kind %q", kind)
}

// KeyFingerprints parses a binary OpenPGP keyring, given in standard base64,
// and returns the version 4 fingerprints of its primary keys. It accepts only
// public key, subkey, user ID, user attribute and signature packets, so that
// nothing but keys can be planted in a system's apt keyrings.
func KeyFingerprints(b64 string) ([]string, error) {
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(data) == 0 || len(data) > 64*1024 {
		return nil, errors.New("the signing key must be a binary OpenPGP public keyring of at most 64 KiB")
	}
	var fps []string
	for len(data) > 0 {
		tag, body, rest, err := openpgpPacket(data)
		if err != nil {
			return nil, err
		}
		data = rest
		switch tag {
		case 6: // public key
			if len(body) < 1 || body[0] != 4 {
				return nil, errors.New("only version 4 OpenPGP keys are accepted")
			}
			h := sha1.New() //nolint:gosec
			h.Write([]byte{0x99, byte(len(body) >> 8), byte(len(body))})
			h.Write(body)
			fps = append(fps, strings.ToUpper(hex.EncodeToString(h.Sum(nil))))
		case 14, 13, 17, 2, 12: // subkey, user ID, user attribute, signature, trust
			if len(fps) == 0 {
				return nil, errors.New("the keyring must begin with a public key")
			}
		default:
			return nil, fmt.Errorf("the keyring holds an OpenPGP packet of type %d, which is not part of a public key", tag)
		}
	}
	if len(fps) == 0 || len(fps) > 10 {
		return nil, errors.New("the keyring must hold between 1 and 10 public keys")
	}
	return fps, nil
}

// openpgpPacket splits off one packet (RFC 4880, section 4.2).
func openpgpPacket(d []byte) (tag int, body, rest []byte, err error) {
	bad := errors.New("the signing key is not a well-formed OpenPGP keyring")
	if len(d) < 2 || d[0]&0x80 == 0 {
		return 0, nil, nil, bad
	}
	var n, hdr int
	if d[0]&0x40 != 0 { // new format
		tag = int(d[0] & 0x3f)
		switch l := int(d[1]); {
		case l < 192:
			n, hdr = l, 2
		case l < 224:
			if len(d) < 3 {
				return 0, nil, nil, bad
			}
			n, hdr = (l-192)<<8+int(d[2])+192, 3
		case l == 255:
			if len(d) < 6 {
				return 0, nil, nil, bad
			}
			n, hdr = int(d[2])<<24|int(d[3])<<16|int(d[4])<<8|int(d[5]), 6
		default:
			return 0, nil, nil, errors.New("partial-length OpenPGP packets are not accepted in a keyring")
		}
	} else { // old format
		tag = int(d[0]>>2) & 0x0f
		switch d[0] & 3 {
		case 0:
			n, hdr = int(d[1]), 2
		case 1:
			if len(d) < 3 {
				return 0, nil, nil, bad
			}
			n, hdr = int(d[1])<<8|int(d[2]), 3
		case 2:
			if len(d) < 5 {
				return 0, nil, nil, bad
			}
			n, hdr = int(d[1])<<24|int(d[2])<<16|int(d[3])<<8|int(d[4]), 5
		default:
			return 0, nil, nil, errors.New("indeterminate-length OpenPGP packets are not accepted")
		}
	}
	if n < 0 || hdr+n > len(d) {
		return 0, nil, nil, bad
	}
	return tag, d[hdr : hdr+n], d[hdr+n:], nil
}

// KindPatchPolicy is the standing rule for daily patching: the snapshot of
// the archive the system installs from, when, and how it restarts. The
// snapshot is the signed pointer the specification describes: a system
// installs only from the snapshot its manifest names.
const KindPatchPolicy = "patch_policy"

func init() { Order[KindPatchPolicy] = 11 }

// PatchWindow is a maintenance window in UTC.
type PatchWindow struct {
	Days  []int  `json:"days"`  // 0 Sunday to 6 Saturday
	Start string `json:"start"` // HH:MM
	Hours int    `json:"hours"` // 1 to 24
}

// Expedite names packages to update at once, outside the window and the
// rings, from the snapshot given.
type Expedite struct {
	ID       string   `json:"id"`
	Packages []string `json:"packages"`
	Snapshot string   `json:"snapshot"`
}

// PatchPolicy is how a system takes its updates.
type PatchPolicy struct {
	Snapshot string      `json:"snapshot"` // Ubuntu snapshot ID, YYYYMMDDTHHMMSSZ
	Window   PatchWindow `json:"window"`
	// OtherUpdates: security updates are taken at every run; other updates
	// daily, or weekly on OtherWeekday.
	OtherUpdates    string `json:"other_updates"`
	OtherWeekday    int    `json:"other_weekday,omitempty"`
	RestartServices bool   `json:"restart_services"`
	RebootDays      int    `json:"reboot_days"`
	// Class decides how restarts and missed windows are handled: a
	// workstation that missed its window patches shortly after it next
	// starts, and is restarted with a warning to whoever is signed in; a
	// server waits for its window.
	Class    string     `json:"class"`
	Expedite []Expedite `json:"expedite,omitempty"`
	// Firmware updates, through fwupd, are applied in the same window.
	Firmware bool `json:"firmware,omitempty"`
	// RebootUrgent brings a pending restart forward to the next window (a
	// server) or the next opportunity (a workstation): the server sets it
	// when the running kernel has a critical flaw, or one known to be
	// exploited, that an installed kernel fixes.
	RebootUrgent bool `json:"reboot_urgent,omitempty"`
}

var (
	snapshotRE = regexp.MustCompile(`^20[0-9]{2}[01][0-9][0-3][0-9]T[0-2][0-9][0-5][0-9][0-5][0-9]Z$`)
	hhmmRE     = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	uuidRE     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

func validatePatchPolicy(id string, spec []byte) (any, error) {
	var p PatchPolicy
	if err := decode(spec, &p); err != nil {
		return nil, err
	}
	if id != "daily" {
		return nil, errors.New("patch policy: id must be daily")
	}
	if !snapshotRE.MatchString(p.Snapshot) {
		return nil, errors.New("patch policy: the snapshot must be an Ubuntu snapshot ID such as 20261212T000000Z")
	}
	if len(p.Window.Days) == 0 || len(p.Window.Days) > 7 || !hhmmRE.MatchString(p.Window.Start) || p.Window.Hours < 1 || p.Window.Hours > 24 {
		return nil, errors.New("patch policy: a window has 1 to 7 days, a start of HH:MM and 1 to 24 hours")
	}
	seen := map[int]bool{}
	for _, d := range p.Window.Days {
		if d < 0 || d > 6 || seen[d] {
			return nil, errors.New("patch policy: window days are 0 (Sunday) to 6, each once")
		}
		seen[d] = true
	}
	if p.OtherUpdates != "daily" && p.OtherUpdates != "weekly" {
		return nil, errors.New("patch policy: other updates are daily or weekly")
	}
	if p.OtherWeekday < 0 || p.OtherWeekday > 6 {
		return nil, errors.New("patch policy: the weekday is 0 to 6")
	}
	if p.Class != "workstation" && p.Class != "server" {
		return nil, errors.New("patch policy: class is workstation or server")
	}
	if p.RebootDays < 1 || p.RebootDays > 30 {
		return nil, errors.New("patch policy: a restart is due 1 to 30 days after it is needed")
	}
	if len(p.Expedite) > 20 {
		return nil, errors.New("patch policy: at most 20 expedited updates")
	}
	for _, e := range p.Expedite {
		if !uuidRE.MatchString(e.ID) || !snapshotRE.MatchString(e.Snapshot) || len(e.Packages) == 0 || len(e.Packages) > 50 {
			return nil, errors.New("patch policy: an expedited update has an ID, a snapshot and 1 to 50 packages")
		}
		for _, n := range e.Packages {
			if !debNameRE.MatchString(n) {
				return nil, fmt.Errorf("patch policy: %q is not a package name", n)
			}
		}
	}
	return p, nil
}
