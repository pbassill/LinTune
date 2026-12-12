// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
)

// Software is changed by the system's own package managers, apt and snapd,
// which must reach their repositories. The applier has no network, so it
// hands the software resources of a verified manifest to a short-lived
// systemd unit of its own, which checks them again against the same rules
// and runs the package managers. Where systemd is not running (a container
// or a test), the applier runs them itself.

const (
	aptSourcesDir  = "/etc/apt/sources.list.d"
	aptKeyringsDir = "/etc/apt/keyrings"
	aptPrefsDir    = "/etc/apt/preferences.d"
	managedPkgHd   = "# Managed by LinTune. Changes made here are overwritten.\n"
)

// SoftwareKinds are the resource kinds the software runner applies.
var SoftwareKinds = map[string]bool{
	resources.KindComponentPolicy: true, resources.KindAptRepository: true, resources.KindPackage: true, resources.KindSnap: true,
}

func init() {
	for k := range SoftwareKinds {
		SupportedKinds[k] = true
	}
}

// softwarePlan is what the applier hands to the software runner.
type softwarePlan struct {
	Generation uint64              `json:"generation"`
	Resources  []protocol.Resource `json:"resources"`
}

// softwareRunner runs a package manager with a long time limit and the
// environment it needs to run unattended.
func softwareRunner(stdin, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive",
		"APT_LISTCHANGES_FRONTEND=none", "NEEDRESTART_SUSPEND=1"}
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s: %v: %s", name, err, tail(out.String(), 600))
	}
	return out.String(), nil
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}

// hasSoftwareState reports whether LinTune has configured software here
// before, so that a manifest with no software resources still withdraws it.
func hasSoftwareState(p Paths) bool {
	for _, g := range []string{filepath.Join(aptSourcesDir, "lintune-*.sources"), filepath.Join(aptPrefsDir, "lintune-*.pref")} {
		if m, _ := filepath.Glob(g); len(m) > 0 {
			return true
		}
	}
	var holds holdState
	return readJSON(p.SoftwareHolds(), &holds) == nil && len(holds.Held) > 0
}

// applySoftware applies the software resources of a verified manifest.
func (a *Applier) applySoftware(gen uint64, list []protocol.Resource) []ResourceResult {
	if len(list) == 0 && !hasSoftwareState(a.p) {
		return nil
	}
	if a.p.Root != "" {
		var out []ResourceResult
		for _, r := range list {
			out = append(out, ResourceResult{Kind: r.Kind, ID: r.ID, Outcome: "skipped", Detail: "software is managed only on a real system, not under a test root"})
		}
		return out
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil || os.Getenv("LINTUNE_SOFTWARE_INPROCESS") == "1" {
		sw := &software{run: a.softwareRun, holdsPath: a.p.SoftwareHolds()}
		return sw.apply(list)
	}
	fail := func(err error) []ResourceResult {
		var out []ResourceResult
		for _, r := range list {
			out = append(out, ResourceResult{Kind: r.Kind, ID: r.ID, Outcome: "failed", Detail: err.Error()})
		}
		if len(out) == 0 {
			out = append(out, ResourceResult{Kind: resources.KindAptRepository, ID: "(withdrawn)", Outcome: "failed", Detail: err.Error()})
		}
		return out
	}
	plan := filepath.Join(a.p.ApplierDir(), "software-plan.json")
	result := filepath.Join(a.p.ApplierDir(), "software-result.json")
	_ = os.Remove(result)
	if err := writeJSONAtomic(plan, softwarePlan{Generation: gen, Resources: list}, 0o600); err != nil {
		return fail(err)
	}
	self, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	unit := fmt.Sprintf("lintune-software-%d-%d", gen, a.now().Unix())
	_, err = a.softwareRun("", "systemd-run", "--wait", "--collect", "--quiet", "--unit="+unit,
		"--description=LinTune software changes", "--property=RuntimeMaxSec=3600", "--property=PrivateTmp=yes",
		"--property=ProtectKernelModules=yes", "--property=ProtectKernelLogs=yes", "--property=ProtectClock=yes",
		"--property=LockPersonality=yes", "--property=UMask=0022", self, "software-apply", plan, result)
	var out []ResourceResult
	if rerr := readJSON(result, &out); rerr != nil {
		if err == nil {
			err = rerr
		}
		return fail(fmt.Errorf("the software unit did not complete: %w", err))
	}
	return out
}

// SoftwareApply is the entry point of the software unit: it reads the plan
// the applier left, which must be root's alone, checks every resource again,
// applies them, and leaves the results for the applier.
func SoftwareApply(p Paths, planPath, resultPath string) error {
	fi, err := os.Stat(planPath)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || fi.Mode().Perm()&0o077 != 0 || filepath.Dir(planPath) != p.ApplierDir() {
		return errors.New("the software plan must be root's alone, in the applier's directory")
	}
	var plan softwarePlan
	if err := readJSON(planPath, &plan); err != nil {
		return err
	}
	for _, r := range plan.Resources {
		if !SoftwareKinds[r.Kind] {
			return fmt.Errorf("the software plan holds a %s resource", r.Kind)
		}
		if _, err := resources.Validate(r.Kind, r.ID, r.Spec); err != nil {
			return fmt.Errorf("%s/%s: %w", r.Kind, r.ID, err)
		}
	}
	sw := &software{run: softwareRunner, holdsPath: p.SoftwareHolds()}
	return writeJSONAtomic(resultPath, sw.apply(plan.Resources), 0o600)
}

// software reconciles repositories, packages and snaps.
type software struct {
	run       Runner
	holdsPath string
	// fs is the root of the files it writes; empty in production.
	fs string
}

func (sw *software) path(p string) string { return filepath.Join(sw.fs, p) }

func (sw *software) write(p string, content []byte, mode os.FileMode) (bool, error) {
	full := sw.path(p)
	if old, err := os.ReadFile(full); err == nil && bytes.Equal(old, content) {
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

type swResult struct{ out []ResourceResult }

func (r *swResult) add(kind, id, outcome, detail string) {
	r.out = append(r.out, ResourceResult{Kind: kind, ID: id, Outcome: outcome, Detail: detail})
}

func (sw *software) apply(list []protocol.Resource) []ResourceResult {
	res := &swResult{}
	repos := map[string]resources.AptRepository{}
	pkgs := map[string]resources.Package{}
	snaps := map[string]resources.Snap{}
	policy := resources.ComponentPolicy{Mode: "open"}
	for _, r := range list {
		spec, err := resources.Validate(r.Kind, r.ID, r.Spec)
		if err != nil {
			res.add(r.Kind, r.ID, "invalid", err.Error())
			continue
		}
		switch v := spec.(type) {
		case resources.ComponentPolicy:
			policy = v
			res.add(r.Kind, r.ID, "unchanged", "mode "+v.Mode)
		case resources.AptRepository:
			repos[r.ID] = v
		case resources.Package:
			pkgs[r.ID] = v
		case resources.Snap:
			snaps[r.ID] = v
		}
	}
	reposChanged := sw.applyRepositories(repos, res)
	sw.applyPackages(pkgs, repos, policy, reposChanged, res)
	sw.applySnaps(snaps, res)
	return res.out
}

// --- repositories ---

func repoFiles(name string) (src, key, pref string) {
	return filepath.Join(aptSourcesDir, "lintune-"+name+".sources"), filepath.Join(aptKeyringsDir, "lintune-"+name+".gpg"),
		filepath.Join(aptPrefsDir, "lintune-"+name+".pref")
}

func repoSources(name string, r resources.AptRepository) string {
	_, key, _ := repoFiles(name)
	var b strings.Builder
	b.WriteString(managedPkgHd)
	b.WriteString("Types: deb\nURIs: " + r.URI + "\nSuites: " + strings.Join(r.Suites, " ") + "\n")
	if len(r.Components) > 0 {
		b.WriteString("Components: " + strings.Join(r.Components, " ") + "\n")
	}
	if len(r.Architectures) > 0 {
		b.WriteString("Architectures: " + strings.Join(r.Architectures, " ") + "\n")
	}
	b.WriteString("Signed-By: " + key + "\n")
	return b.String()
}

func repoPref(r resources.AptRepository) string {
	u, _ := url.Parse(r.URI)
	return managedPkgHd + "Package: *\nPin: origin \"" + u.Hostname() + "\"\nPin-Priority: " + strconv.Itoa(r.Priority) + "\n"
}

// applyRepositories writes the repositories' sources, keys and pins and
// removes those LinTune configured before but no longer lists. It reports
// whether anything changed, so that the package lists are refreshed.
func (sw *software) applyRepositories(repos map[string]resources.AptRepository, res *swResult) bool {
	changed := false
	names := sortedNames(repos)
	for _, name := range names {
		r := repos[name]
		src, keyPath, prefPath := repoFiles(name)
		key, _ := base64.StdEncoding.DecodeString(r.Key)
		want := map[string][]byte{keyPath: key, src: []byte(repoSources(name, r)), prefPath: []byte(repoPref(r))}
		if r.Audit {
			differs := false
			for p, c := range want {
				if old, err := os.ReadFile(sw.path(p)); err != nil || !bytes.Equal(old, c) {
					differs = true
				}
			}
			if differs {
				res.add(resources.KindAptRepository, name, "would_change", "audit mode: would configure "+r.URI)
			} else {
				res.add(resources.KindAptRepository, name, "unchanged", "")
			}
			continue
		}
		c := false
		var err error
		// The key first, so that the source never names a key that is not there.
		for _, p := range []string{keyPath, prefPath, src} {
			var ci bool
			if ci, err = sw.write(p, want[p], 0o644); err != nil {
				break
			}
			c = c || ci
		}
		switch {
		case err != nil:
			res.add(resources.KindAptRepository, name, "failed", err.Error())
		case c:
			changed = true
			res.add(resources.KindAptRepository, name, "changed", r.URI)
		default:
			res.add(resources.KindAptRepository, name, "unchanged", "")
		}
	}
	// Withdraw what is no longer listed.
	existing, _ := filepath.Glob(sw.path(filepath.Join(aptSourcesDir, "lintune-*.sources")))
	for _, f := range existing {
		name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "lintune-"), ".sources")
		if _, ok := repos[name]; ok {
			continue
		}
		src, keyPath, prefPath := repoFiles(name)
		for _, p := range []string{src, prefPath, keyPath} {
			_ = os.Remove(sw.path(p))
		}
		changed = true
		res.add(resources.KindAptRepository, name, "changed", "withdrawn")
	}
	return changed
}

// --- packages ---

type dpkgState struct {
	version   string
	installed bool
}

func (sw *software) installedState(names []string) map[string]dpkgState {
	out := map[string]dpkgState{}
	if len(names) == 0 {
		return out
	}
	// dpkg-query exits non-zero when some names are unknown; the rest are listed.
	s, _ := sw.run("", "dpkg-query", append([]string{"-W", "-f", "${Package}\t${Version}\t${db:Status-Abbrev}\n"}, names...)...)
	for _, line := range strings.Split(s, "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 3 || strings.HasPrefix(line, "dpkg-query") {
			continue
		}
		name := strings.SplitN(f[0], ":", 2)[0]
		out[name] = dpkgState{version: f[1], installed: strings.HasPrefix(f[2], "ii") || strings.HasPrefix(f[2], "hi")}
	}
	return out
}

func versionMatches(want, have string) bool {
	if want == "" {
		return true
	}
	if strings.HasSuffix(want, "*") {
		return strings.HasPrefix(have, strings.TrimSuffix(want, "*"))
	}
	return want == have
}

// candidateSources returns the candidate version apt would install and the
// "suite/component" of each source offering it, with each source's address.
func (sw *software) candidateSources(name string) (string, [][2]string) {
	s, err := sw.run("", "apt-cache", "policy", name)
	if err != nil {
		return "", nil
	}
	var cand string
	var srcs [][2]string
	in := false
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		line := sc.Text()
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "Candidate:") {
			cand = strings.TrimSpace(strings.TrimPrefix(t, "Candidate:"))
			continue
		}
		f := strings.Fields(strings.TrimPrefix(t, "*** "))
		if len(f) == 2 && !strings.Contains(f[1], "/") && cand != "" {
			if _, err := strconv.Atoi(f[1]); err == nil || f[1] == "-1" {
				in = f[0] == cand
				continue
			}
		}
		if in && len(f) >= 3 && strings.Contains(f[1], "://") {
			srcs = append(srcs, [2]string{f[1], f[2]})
		}
	}
	if cand == "(none)" {
		cand = ""
	}
	return cand, srcs
}

// componentAllowed applies the component policy to a package apt would
// install.
func (sw *software) componentAllowed(name string, policy resources.ComponentPolicy, repos map[string]resources.AptRepository) error {
	cand, srcs := sw.candidateSources(name)
	if cand == "" {
		return errors.New("apt has no installable version of it; check that its repository is configured")
	}
	if policy.Mode != "strict" {
		return nil
	}
	for _, n := range policy.Allowed {
		if n == name {
			return nil
		}
	}
	for _, s := range srcs {
		for _, r := range repos {
			if strings.HasPrefix(s[0], strings.TrimSuffix(r.URI, "/")) {
				return nil // a repository LinTune configures was chosen deliberately
			}
		}
		comp := s[1]
		if i := strings.LastIndex(comp, "/"); i >= 0 {
			comp = comp[i+1:]
		}
		if comp == "main" || comp == "restricted" {
			return nil
		}
	}
	return errors.New("the component policy permits packages from main and restricted only, and this one is not among its exceptions")
}

type holdState struct {
	Held []string `json:"held"`
}

func (sw *software) applyPackages(pkgs map[string]resources.Package, repos map[string]resources.AptRepository, policy resources.ComponentPolicy, refresh bool, res *swResult) {
	names := sortedNames(pkgs)
	state := sw.installedState(names)
	heldOut, _ := sw.run("", "apt-mark", "showhold")
	held := map[string]bool{}
	for _, l := range strings.Fields(heldOut) {
		held[strings.SplitN(l, ":", 2)[0]] = true
	}
	var ours holdState
	_ = readJSON(sw.holdsPath, &ours)
	oursSet := map[string]bool{}
	for _, n := range ours.Held {
		oursSet[n] = true
	}

	// Version pins, one file per pinned package; stale ones go.
	pinsChanged := false
	for _, n := range names {
		p := pkgs[n]
		if p.State == "present" && p.Version != "" && !p.Audit {
			c, err := sw.write(filepath.Join(aptPrefsDir, "lintune-pin-"+n+".pref"),
				[]byte(managedPkgHd+"Package: "+n+"\nPin: version "+p.Version+"\nPin-Priority: 1001\n"), 0o644)
			pinsChanged = pinsChanged || (c && err == nil)
		}
	}
	pins, _ := filepath.Glob(sw.path(filepath.Join(aptPrefsDir, "lintune-pin-*.pref")))
	for _, f := range pins {
		n := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "lintune-pin-"), ".pref")
		if p, ok := pkgs[n]; !ok || p.State != "present" || p.Version == "" {
			_ = os.Remove(f)
		}
	}

	var install, remove []string
	for _, n := range names {
		p, st := pkgs[n], state[n]
		switch {
		case p.State == "present" && st.installed && versionMatches(p.Version, st.version):
		case p.State == "present":
			if p.Audit {
				res.add(resources.KindPackage, n, "would_change", "audit mode: would install "+n)
				continue
			}
			install = append(install, n)
		case p.State == "absent" && st.installed:
			if p.Audit {
				res.add(resources.KindPackage, n, "would_change", "audit mode: would remove "+n)
				continue
			}
			remove = append(remove, n)
		}
	}

	failed := map[string]string{}
	_ = pinsChanged // a pin needs no refresh of the lists; an install it causes does
	if len(install) > 0 || refresh {
		if _, err := sw.run("", "apt-get", "update", "-q", "-o", "DPkg::Lock::Timeout=600"); err != nil {
			for _, n := range install {
				failed[n] = "the package lists could not be refreshed: " + err.Error()
			}
			install = nil
		}
	}
	var ok []string
	for _, n := range install {
		if err := sw.componentAllowed(n, policy, repos); err != nil {
			failed[n] = err.Error()
			continue
		}
		ok = append(ok, n)
	}
	install = ok
	if len(install) > 0 {
		for _, n := range install {
			if held[n] {
				_, _ = sw.run("", "apt-mark", "unhold", n)
			}
		}
		installArgs := func(list []string) []string {
			args := []string{"install", "-y", "-q", "-o", "DPkg::Lock::Timeout=600", "-o", "Dpkg::Options::=--force-confdef",
				"-o", "Dpkg::Options::=--force-confold", "--allow-downgrades"}
			for _, n := range list {
				if v := pkgs[n].Version; v != "" && !strings.HasSuffix(v, "*") {
					args = append(args, n+"="+v)
				} else {
					args = append(args, n)
				}
			}
			return args
		}
		if _, err := sw.run("", "apt-get", installArgs(install)...); err != nil && len(install) > 1 {
			// One at a time, so that one bad package does not stop the rest.
			for _, n := range install {
				if _, err := sw.run("", "apt-get", installArgs([]string{n})...); err != nil {
					failed[n] = err.Error()
				}
			}
		} else if err != nil {
			failed[install[0]] = err.Error()
		}
	}
	for _, n := range remove {
		if err := sw.safeToRemove(n); err != nil {
			failed[n] = err.Error()
			continue
		}
		if _, err := sw.run("", "apt-get", "remove", "--purge", "-y", "-q", "-o", "DPkg::Lock::Timeout=600", n); err != nil {
			failed[n] = err.Error()
		}
	}

	// Holds: what policy holds is held; what LinTune held and policy no
	// longer holds is released. Holds others made are left alone.
	after := sw.installedState(names)
	var newOurs []string
	for _, n := range names {
		p := pkgs[n]
		if p.State == "present" && p.Hold && !p.Audit && after[n].installed {
			if !held[n] || contains(install, n) {
				if _, err := sw.run("", "apt-mark", "hold", n); err != nil {
					failed[n] = err.Error()
				}
			}
			newOurs = append(newOurs, n)
		}
	}
	for n := range oursSet {
		if !contains(newOurs, n) {
			_, _ = sw.run("", "apt-mark", "unhold", n)
		}
	}
	_ = writeJSONAtomic(sw.holdsPath, holdState{Held: newOurs}, 0o600)

	for _, n := range names {
		p := pkgs[n]
		if p.Audit {
			if !hasResult(res, resources.KindPackage, n) {
				res.add(resources.KindPackage, n, "unchanged", "audit mode")
			}
			continue
		}
		switch {
		case failed[n] != "":
			res.add(resources.KindPackage, n, "failed", failed[n])
		case contains(install, n):
			res.add(resources.KindPackage, n, "changed", "installed "+after[n].version)
		case contains(remove, n):
			res.add(resources.KindPackage, n, "changed", "removed")
		case p.State == "present" && after[n].installed:
			res.add(resources.KindPackage, n, "unchanged", after[n].version)
		case p.State == "absent" && !after[n].installed:
			res.add(resources.KindPackage, n, "unchanged", "not installed")
		default:
			res.add(resources.KindPackage, n, "failed", "not in the state asked for")
		}
	}
}

// safeToRemove simulates removing a package and refuses if apt would take
// away anything protected, Essential or required with it.
func (sw *software) safeToRemove(name string) error {
	s, err := sw.run("", "apt-get", "-s", "remove", "--purge", "-q", name)
	if err != nil {
		return err
	}
	var gone []string
	for _, line := range strings.Split(s, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && (f[0] == "Remv" || f[0] == "Purg") {
			gone = append(gone, strings.SplitN(f[1], ":", 2)[0])
		}
	}
	gone = uniq(gone)
	for _, g := range gone {
		if resources.Protected(g) {
			return fmt.Errorf("removing %s would also remove %s, which is protected", name, g)
		}
	}
	if len(gone) > 0 {
		out, _ := sw.run("", "dpkg-query", append([]string{"-W", "-f", "${Package} ${Essential} ${Priority}\n"}, gone...)...)
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) >= 3 && (f[1] == "yes" || f[2] == "required") {
				return fmt.Errorf("removing %s would also remove %s, which is Essential or required", name, f[0])
			}
		}
	}
	if len(gone) > 20 {
		return fmt.Errorf("removing %s would remove %d packages; LinTune will not make a change that large unasked", name, len(gone))
	}
	return nil
}

// --- snaps ---

func (sw *software) applySnaps(snaps map[string]resources.Snap, res *swResult) {
	if len(snaps) == 0 {
		return
	}
	list, err := sw.run("", "snap", "list", "--unicode=never", "--color=never")
	if err != nil && !strings.Contains(list, "No snaps") {
		for _, n := range sortedNames(snaps) {
			res.add(resources.KindSnap, n, "failed", "snapd is not available: "+err.Error())
		}
		return
	}
	have := map[string]string{} // name -> tracking channel
	for i, line := range strings.Split(list, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 4 {
			continue
		}
		have[f[0]] = f[3]
	}
	for _, n := range sortedNames(snaps) {
		s := snaps[n]
		tracking, installed := have[n]
		var args []string
		switch {
		case s.State == "present" && !installed:
			args = []string{"install", n}
			if s.Channel != "" {
				args = append(args, "--channel="+s.Channel)
			}
			if s.Classic {
				args = append(args, "--classic")
			}
		case s.State == "present" && s.Channel != "" && !channelMatches(s.Channel, tracking):
			args = []string{"refresh", n, "--channel=" + s.Channel}
		case s.State == "absent" && installed:
			args = []string{"remove", n}
		}
		switch {
		case args == nil:
			res.add(resources.KindSnap, n, "unchanged", tracking)
		case s.Audit:
			res.add(resources.KindSnap, n, "would_change", "audit mode: would run snap "+strings.Join(args, " "))
		default:
			if _, err := sw.run("", "snap", args...); err != nil {
				res.add(resources.KindSnap, n, "failed", err.Error())
			} else {
				res.add(resources.KindSnap, n, "changed", "snap "+args[0])
			}
		}
	}
}

// channelMatches compares a wanted channel with what snap list shows as
// tracking, which leaves out "latest/".
func channelMatches(want, tracking string) bool {
	return want == tracking || "latest/"+tracking == want || want == "latest/"+tracking
}

// --- helpers ---

func sortedNames[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func uniq(list []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range list {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

func hasResult(r *swResult, kind, id string) bool {
	for _, x := range r.out {
		if x.Kind == kind && x.ID == id {
			return true
		}
	}
	return false
}
