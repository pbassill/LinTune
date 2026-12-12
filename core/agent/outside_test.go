// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseFirmwareDevices(t *testing.T) {
	out := `{"Devices":[{"Name":"System Firmware","DeviceId":"abc","Vendor":"Dell","Version":"1.2.3","Flags":["internal","updatable","needs-reboot"],
	"Releases":[{"Version":"1.3.0"}]},{"Name":"Fingerprint reader","DeviceId":"def","Version":"0.1","Flags":["usable-during-update"]},{"Name":"no id"}]}`
	d := parseFirmwareDevices(out)
	if len(d) != 2 || !d[0].Updatable || !d[0].NeedsReboot || d[0].Update != "1.3.0" || d[1].Updatable || d[1].Update != "" {
		t.Fatalf("firmware devices: %+v", d)
	}
	if parseFirmwareDevices("No updatable devices") != nil {
		t.Fatal("text output parsed as devices")
	}
}

func write(t *testing.T, root, path, body string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func TestOtherSoftware(t *testing.T) {
	root := t.TempDir()
	write(t, root, "var/lib/dpkg/info/python3-yaml.list", "/usr/lib/python3/dist-packages/PyYAML-6.0.1.dist-info\n/opt/packaged\n", 0o644)
	write(t, root, "usr/lib/python3/dist-packages/PyYAML-6.0.1.dist-info/METADATA", "Name: PyYAML\nVersion: 6.0.1\n", 0o644)
	write(t, root, "usr/local/lib/python3.12/dist-packages/requests-2.31.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n", 0o644)
	write(t, root, "usr/local/lib/node_modules/@scope/tool/package.json", `{"name":"@scope/tool","version":"1.4.0"}`, 0o644)
	write(t, root, "var/lib/gems/3.2.0/specifications/rails-html-sanitizer-1.6.0.gemspec", "", 0o644)
	write(t, root, "snap/firefox/current/meta/snap.yaml", "name: firefox\nversion: '146.0.1-1'\n", 0o644)
	write(t, root, "var/lib/docker/image/overlay2/repositories.json", `{"Repositories":{"nginx":{"nginx:1.27":"sha256:aa","nginx@sha256:bb":"sha256:aa"}}}`, 0o644)
	write(t, root, "usr/local/bin/tool", "#!/bin/sh\n", 0o755)
	write(t, root, "usr/local/bin/notes.txt", "", 0o644)
	write(t, root, "opt/vendorapp/bin/run", "", 0o755)
	write(t, root, "opt/packaged/x", "", 0o644)

	got := map[string]OtherSoftware{}
	for _, o := range otherSoftware(root, dpkgOwners(root)) {
		got[o.Type+":"+o.Name] = o
	}
	for key, version := range map[string]string{"pip:requests": "2.31.0", "npm:@scope/tool": "1.4.0", "gem:rails-html-sanitizer": "1.6.0",
		"snap:firefox": "146.0.1-1", "container:nginx:1.27": "sha256:aa", "unknown:tool": "", "unknown:vendorapp": ""} {
		if o, ok := got[key]; !ok || o.Version != version {
			t.Errorf("%s: got %+v, want version %q", key, o, version)
		}
	}
	for _, key := range []string{"pip:PyYAML", "unknown:notes.txt", "unknown:packaged"} {
		if _, ok := got[key]; ok {
			t.Errorf("%s listed although the package database knows it, or it is not a program", key)
		}
	}
	if len(got) != 7 {
		t.Errorf("unexpected entries: %v", got)
	}
}

func TestDpkgSource(t *testing.T) {
	root := t.TempDir()
	write(t, root, "status", "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nSource: glibc\nVersion: 2.39-0ubuntu8.6\n\n"+
		"Package: libssl3t64\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl (3.0.13-0ubuntu3.6)\nVersion: 3.0.13-0ubuntu3.6\n\n"+
		"Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2.21-2ubuntu4\n\n", 0o644)
	p := dpkgPackages(filepath.Join(root, "status"))
	if len(p) != 3 || p[0].Source != "bash" || p[0].SourceVersion != "5.2.21-2ubuntu4" || p[1].Source != "glibc" || p[1].SourceVersion != "2.39-0ubuntu8.6" ||
		p[2].Source != "openssl" || p[2].SourceVersion != "3.0.13-0ubuntu3.6" {
		t.Fatalf("sources: %+v", p)
	}
}

func TestListenersFindPackages(t *testing.T) {
	// The real system: whatever listens, the call must not fail, and every
	// entry must have a port.
	for _, l := range listeners("/", map[string]string{}) {
		if l.Port == 0 || l.Scope == "" {
			t.Fatalf("listener without port or scope: %+v", l)
		}
	}
}
