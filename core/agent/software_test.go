// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pbassill/lintune/core/protocol"
)

// fakeApt stands in for dpkg-query, apt-get, apt-cache, apt-mark and snap,
// keeping a small package database so that the reconciler's decisions can
// be seen in what it runs.
type fakeApt struct {
	installed map[string]string // name -> version
	held      map[string]bool
	component map[string]string // name -> suite/component of its candidate
	// removes lists what a simulated removal of a package takes with it.
	removes  map[string][]string
	snaps    map[string]string
	calls    []string
	failSnap bool
}

func (f *fakeApt) run(_ string, name string, args ...string) (string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	switch name {
	case "dpkg-query":
		var b strings.Builder
		for _, a := range args[3:] {
			if v, ok := f.installed[a]; ok {
				if strings.Contains(args[2], "Essential") {
					b.WriteString(a + " no optional\n")
				} else {
					b.WriteString(a + "\t" + v + "\tii \n")
				}
			}
		}
		return b.String(), nil
	case "apt-mark":
		switch args[0] {
		case "showhold":
			var out []string
			for n := range f.held {
				out = append(out, n)
			}
			return strings.Join(out, "\n"), nil
		case "hold":
			f.held[args[1]] = true
		case "unhold":
			delete(f.held, args[1])
		}
		return "", nil
	case "apt-cache":
		n := args[1]
		comp, ok := f.component[n]
		if !ok {
			return n + ":\n  Installed: (none)\n  Candidate: (none)\n", nil
		}
		return n + ":\n  Installed: (none)\n  Candidate: 1.0-1\n  Version table:\n     1.0-1 500\n        500 http://archive.ubuntu.com/ubuntu " + comp + " amd64 Packages\n", nil
	case "apt-get":
		switch {
		case args[0] == "update":
			return "", nil
		case args[0] == "-s":
			n := args[len(args)-1]
			out := "Remv " + n + " [1.0]\n"
			for _, d := range f.removes[n] {
				out += "Remv " + d + " [1.0]\n"
			}
			return out, nil
		case args[0] == "install":
			for _, a := range args[1:] {
				if !strings.HasPrefix(a, "-") && !strings.Contains(a, "::") && !strings.Contains(a, "=600") {
					n, v, _ := strings.Cut(a, "=")
					if v == "" {
						v = "1.0-1"
					}
					f.installed[n] = v
				}
			}
			return "", nil
		case args[0] == "remove":
			delete(f.installed, args[len(args)-1])
			return "", nil
		}
	case "snap":
		if f.failSnap {
			return "", errors.New("snap: not found")
		}
		switch args[0] {
		case "list":
			out := "Name Version Rev Tracking Publisher Notes\n"
			for n, ch := range f.snaps {
				out += n + " 1.0 1 " + ch + " canonical -\n"
			}
			return out, nil
		case "install", "refresh":
			ch := "latest/stable"
			for _, a := range args {
				if strings.HasPrefix(a, "--channel=") {
					ch = strings.TrimPrefix(a, "--channel=")
				}
			}
			f.snaps[args[1]] = ch
		case "remove":
			delete(f.snaps, args[1])
		}
		return "", nil
	}
	return "", nil
}

func (f *fakeApt) ran(prefix string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func newFake() *fakeApt {
	return &fakeApt{installed: map[string]string{"bash": "5.2"}, held: map[string]bool{}, component: map[string]string{},
		removes: map[string][]string{}, snaps: map[string]string{}}
}

func swRes(kind, id, spec string) protocol.Resource {
	return protocol.Resource{Kind: kind, ID: id, Spec: json.RawMessage(spec)}
}

func keyB64() string {
	body := []byte{4, 0x65, 0, 0, 0, 22}
	for i := 0; i < 40; i++ {
		body = append(body, byte(i))
	}
	return base64.StdEncoding.EncodeToString(append([]byte{0xC6, byte(len(body))}, body...))
}

func TestRepositoriesAreWrittenAndWithdrawn(t *testing.T) {
	root := t.TempDir()
	f := newFake()
	sw := &software{run: f.run, holdsPath: filepath.Join(root, "holds.json"), fs: root}
	repo := swRes("apt_repository", "internal", `{"uri":"https://repo.example.org/apt","suites":["stable"],"components":["main"],"key":"`+keyB64()+`","priority":600}`)
	out := outcomes(sw.apply([]protocol.Resource{repo}))
	if !strings.HasPrefix(out["apt_repository/internal"], "changed") {
		t.Fatalf("repository not configured: %v", out)
	}
	src, _ := os.ReadFile(filepath.Join(root, "/etc/apt/sources.list.d/lintune-internal.sources"))
	pref, _ := os.ReadFile(filepath.Join(root, "/etc/apt/preferences.d/lintune-internal.pref"))
	key, _ := os.ReadFile(filepath.Join(root, "/etc/apt/keyrings/lintune-internal.gpg"))
	if !strings.Contains(string(src), "URIs: https://repo.example.org/apt\nSuites: stable\nComponents: main\nSigned-By: /etc/apt/keyrings/lintune-internal.gpg\n") {
		t.Fatalf("sources:\n%s", src)
	}
	if !strings.Contains(string(pref), "Pin: origin \"repo.example.org\"\nPin-Priority: 600\n") || len(key) == 0 {
		t.Fatalf("pin or key missing:\n%s", pref)
	}
	if !f.ran("apt-get update") {
		t.Fatal("the package lists were not refreshed after a repository changed")
	}
	f.calls = nil
	if out := outcomes(sw.apply([]protocol.Resource{repo})); !strings.HasPrefix(out["apt_repository/internal"], "unchanged") || f.ran("apt-get update") {
		t.Fatalf("a second run must change nothing: %v %v", out, f.calls)
	}
	out = outcomes(sw.apply(nil))
	if !strings.HasPrefix(out["apt_repository/internal"], "changed:withdrawn") {
		t.Fatalf("not withdrawn: %v", out)
	}
	if _, err := os.Stat(filepath.Join(root, "/etc/apt/keyrings/lintune-internal.gpg")); err == nil {
		t.Fatal("the key was left behind")
	}
}

func TestPackagesFollowPolicy(t *testing.T) {
	root := t.TempDir()
	f := newFake()
	f.installed["telnet"] = "0.17"
	f.installed["nmap"] = "7.94"
	f.component["hello"] = "noble/main"
	f.component["cowsay"] = "noble/universe"
	f.component["libpam-u2f"] = "noble/universe"
	f.component["htop"] = "noble/main"
	f.removes["nmap"] = []string{"sudo"}
	sw := &software{run: f.run, holdsPath: filepath.Join(root, "holds.json"), fs: root}
	out := outcomes(sw.apply([]protocol.Resource{
		swRes("component_policy", "apt", `{"mode":"strict","allowed":["libpam-u2f"]}`),
		swRes("package", "hello", `{"state":"present","hold":true}`),
		swRes("package", "cowsay", `{"state":"present"}`),
		swRes("package", "libpam-u2f", `{"state":"present"}`),
		swRes("package", "htop", `{"state":"present","version":"3.3.0-4"}`),
		swRes("package", "telnet", `{"state":"absent"}`),
		swRes("package", "nmap", `{"state":"absent"}`),
		swRes("package", "bash", `{"state":"present"}`),
		swRes("package", "ghost", `{"state":"present","audit":true}`),
	}))
	want := map[string]string{
		"package/hello":      "changed",
		"package/cowsay":     "failed:the component policy",
		"package/libpam-u2f": "changed",
		"package/htop":       "changed:installed 3.3.0-4",
		"package/telnet":     "changed:removed",
		"package/nmap":       "failed:removing nmap would also remove sudo",
		"package/bash":       "unchanged",
		"package/ghost":      "would_change",
	}
	for k, v := range want {
		if !strings.HasPrefix(out[k], v) {
			t.Errorf("%s = %q, want %q…", k, out[k], v)
		}
	}
	if _, ok := f.installed["nmap"]; !ok {
		t.Error("nmap was removed although removing it would take sudo")
	}
	if _, ok := f.installed["ghost"]; ok {
		t.Error("an audit-mode package was installed")
	}
	if !f.held["hello"] {
		t.Error("hello was not held")
	}
	pin, err := os.ReadFile(filepath.Join(root, "/etc/apt/preferences.d/lintune-pin-htop.pref"))
	if err != nil || !strings.Contains(string(pin), "Pin: version 3.3.0-4\nPin-Priority: 1001") {
		t.Errorf("htop not pinned: %s", pin)
	}
	// Policy withdraws its hold and pin; a hold someone else made stays.
	f.held["bash"] = true
	sw.apply([]protocol.Resource{swRes("package", "hello", `{"state":"present"}`)})
	if f.held["hello"] || !f.held["bash"] {
		t.Errorf("holds after withdrawal: %v", f.held)
	}
	if _, err := os.Stat(filepath.Join(root, "/etc/apt/preferences.d/lintune-pin-htop.pref")); err == nil {
		t.Error("a stale pin was left")
	}
}

func TestSnaps(t *testing.T) {
	f := newFake()
	f.snaps["vlc"] = "stable"
	f.snaps["evil"] = "stable"
	sw := &software{run: f.run, holdsPath: filepath.Join(t.TempDir(), "holds.json")}
	out := outcomes(sw.apply([]protocol.Resource{
		swRes("snap", "code", `{"state":"present","channel":"latest/stable","classic":true}`),
		swRes("snap", "vlc", `{"state":"present","channel":"latest/beta"}`),
		swRes("snap", "evil", `{"state":"absent"}`),
	}))
	if !strings.HasPrefix(out["snap/code"], "changed") || !strings.HasPrefix(out["snap/vlc"], "changed") || !strings.HasPrefix(out["snap/evil"], "changed") {
		t.Fatalf("snaps: %v", out)
	}
	if !f.ran("snap install code --channel=latest/stable --classic") || f.snaps["vlc"] != "latest/beta" || f.snaps["evil"] != "" {
		t.Fatalf("snap calls: %v", f.calls)
	}
	f.failSnap = true
	if out := outcomes(sw.apply([]protocol.Resource{swRes("snap", "code", `{"state":"present"}`)})); !strings.HasPrefix(out["snap/code"], "failed:snapd is not available") {
		t.Fatalf("without snapd: %v", out)
	}
}

func TestSoftwareIsSkippedUnderATestRoot(t *testing.T) {
	a := &Applier{p: Paths{Root: t.TempDir()}}
	out := a.applySoftware(1, []protocol.Resource{swRes("package", "hello", `{"state":"present"}`)})
	if len(out) != 1 || out[0].Outcome != "skipped" {
		t.Fatalf("%+v", out)
	}
}

func TestSoftwarePlanMustBeRootsAlone(t *testing.T) {
	root := t.TempDir()
	p := Paths{Root: root}
	_ = os.MkdirAll(p.ApplierDir(), 0o700)
	plan := filepath.Join(p.ApplierDir(), "software-plan.json")
	_ = writeJSONAtomic(plan, softwarePlan{Resources: []protocol.Resource{swRes("account", "evil", `{}`)}}, 0o644)
	if err := SoftwareApply(p, plan, filepath.Join(root, "out.json")); err == nil {
		t.Fatal("a plan others can read or write was accepted")
	}
	_ = os.Chmod(plan, 0o600)
	if os.Geteuid() == 0 {
		if err := SoftwareApply(p, plan, filepath.Join(root, "out.json")); err == nil || !strings.Contains(err.Error(), "account") {
			t.Fatalf("a plan with an identity resource was accepted: %v", err)
		}
	}
}
