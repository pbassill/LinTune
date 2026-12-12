// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestManagedFiles(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string, mode os.FileMode) {
		p := filepath.Join(root, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("ssh/sshd_config.d/10-hardening.conf", "# Ansible managed\nPasswordAuthentication no\n", 0o644)
	write("ntp.conf", "# This file is managed by Puppet. DO NOT EDIT.\n", 0o644)
	write("netplan/50-cloud-init.yaml", "# This file is generated from information provided by the datasource.\n", 0o644)
	write("hosts", "127.0.0.1 localhost\n", 0o644)
	write("secret.conf", "# Ansible managed\npassword=x\n", 0o600) // not world-readable: not read
	got := managedFiles(root)
	want := map[string]string{"netplan/50-cloud-init.yaml": "cloud-init", "ntp.conf": "Puppet", "ssh/sshd_config.d/10-hardening.conf": "Ansible"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for _, g := range got {
		rel, _ := filepath.Rel(root, g["path"])
		if want[rel] != g["tool"] {
			t.Errorf("%s: got %s, want %s", rel, g["tool"], want[rel])
		}
	}
}

func TestManagementTools(t *testing.T) {
	got := managementTools([]Package{{Name: "salt-minion"}, {Name: "ansible-core"}, {Name: "ansible"}, {Name: "bash"}})
	tools := map[string]bool{}
	for _, g := range got {
		tools[g["tool"]] = true
	}
	if !tools["Salt"] || !tools["Ansible"] || len(got) < 2 {
		t.Fatalf("got %v", got)
	}
	n := 0
	for _, g := range got {
		if g["tool"] == "Ansible" {
			n++
		}
	}
	if n != 1 {
		t.Fatal("a tool is reported once")
	}
}

func TestClassifyComponents(t *testing.T) {
	dir := t.TempDir()
	lists := map[string]string{
		"archive.ubuntu.com_ubuntu_dists_noble_main_binary-amd64_Packages":                 "Package: bash\nVersion: 5\n\nPackage: htop\n",
		"archive.ubuntu.com_ubuntu_dists_noble_universe_binary-amd64_Packages.lz4":         "Package: htop\n\nPackage: cowsay\n",
		"security.ubuntu.com_ubuntu_dists_noble-security_multiverse_binary-amd64_Packages": "Package: unrar\n",
		"packages.wazuh.com_4.x_apt_dists_stable_main_binary-amd64_Packages":               "Package: wazuh-agent\n",
	}
	for n, c := range lists {
		_ = os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644)
	}
	pkgs := []Package{{Name: "bash"}, {Name: "htop"}, {Name: "cowsay"}, {Name: "unrar"}, {Name: "wazuh-agent"}, {Name: "mytool"}}
	classifyComponents(pkgs, dir, os.ReadFile)
	want := []string{"main", "main", "universe", "multiverse", "third-party", "local"}
	for i, p := range pkgs {
		if p.Component != want[i] {
			t.Errorf("%s: %q, want %q", p.Name, p.Component, want[i])
		}
	}
}
