// SPDX-License-Identifier: Apache-2.0

package catalogue

import (
	"encoding/json"
	"testing"
)

func TestCheck(t *testing.T) {
	cases := []struct {
		id, value string
		ok        bool
	}{
		{"kernel.dmesg_restrict", `true`, true},
		{"kernel.dmesg_restrict", `1`, false},
		{"kernel.aslr", `2`, true},
		{"kernel.aslr", `3`, false},
		{"kernel.aslr", `2.5`, false},
		{"kernel.unprivileged_bpf", `"2"`, true},
		{"kernel.unprivileged_bpf", `"9"`, false},
		{"time.servers", `["ntp.ubuntu.com","10.0.0.1"]`, true},
		{"time.servers", `["ntp.ubuntu.com","ntp.ubuntu.com"]`, false},
		{"time.servers", `["a b"]`, false},
		{"time.timezone", `"Europe/London"`, true},
		{"time.timezone", `"../../etc/passwd"`, false},
		{"ssh.max_startups", `"10:30:60"`, true},
		{"ssh.max_startups", `"10:30:60\nPermitRootLogin yes"`, false},
		{"banners.issue_net", `"Authorised use only.\nAll activity is recorded.\n"`, true},
		{"banners.issue_net", `"Hostname \\n"`, false},
		{"logging.audit_rules", `["identity","logins"]`, true},
		{"logging.audit_rules", `["identity","-D"]`, false},
		{"firewall.rules", `[{"proto":"tcp","port":22,"from":"10.20.0.0/16","reason":"administration over SSH"}]`, true},
		{"firewall.rules", `[{"proto":"tcp","port":443,"to":444,"reason":"web"}]`, true},
		{"firewall.rules", `[{"proto":"tcp","port":22,"reason":""}]`, false},
		{"firewall.rules", `[{"proto":"tcp","port":22,"reason":"x\" accept; drop"}]`, false},
		{"firewall.rules", `[{"proto":"icmp","port":1,"reason":"ping please"}]`, false},
		{"firewall.rules", `[{"proto":"tcp","port":22,"from":"not an address","reason":"admin"}]`, false},
		{"firewall.rules", `[{"proto":"tcp","port":80,"to":70,"reason":"backwards"}]`, false},
		{"firewall.rules", `[{"proto":"tcp","port":22,"reason":"admin","extra":1}]`, false},
		{"accounts.quality.minlen", `7`, false},
		{"accounts.lockout.deny", `10`, true},
		{"accounts.lockout.deny", `0`, false},
		{"browser.secure_dns", `"off"`, true},
		{"browser.secure_dns", `"https://dns.example.org/dns-query"`, true},
		{"browser.secure_dns", `"http://dns.example.org/dns-query"`, false},
		{"browser.home_page", `"javascript:alert(1)"`, false},
		{"browser.firefox_extensions_required", `["passwords@nextcloud https://addons.mozilla.org/firefox/downloads/latest/nextcloud-passwords/latest.xpi"]`, true},
		{"browser.firefox_extensions_required", `["passwords@nextcloud http://example.org/x.xpi"]`, false},
		{"browser.chromium_extensions_allowed", `["cjpalhdlnbpafiamejdnhcphjbkeiagm"]`, true},
		{"browser.chromium_extensions_allowed", `["cjpalhdlnbpafiamejdnhcphjbkeiagz"]`, false},
		{"browser.certificates", `["../../etc/shadow"]`, false},
		{"office.trusted_locations", `["/srv/templates"]`, true},
		{"office.trusted_locations", `["/srv/my templates"]`, false},
		{"desktop.default_apps", `["application/pdf=org.gnome.Papers.desktop"]`, true},
		{"desktop.default_apps", `["application/pdf=../x.desktop"]`, false},
		{"desktop.wallpaper", `"/usr/share/backgrounds/../../../etc/shadow.png"`, false},
		{"desktop.wallpaper", `"/usr/share/backgrounds/acme/wallpaper-2027.png"`, true},
		{"office.trusted_locations", `["/srv/../etc"]`, false},
		{"desktop.autostart", `["evil\nExec=sh.desktop"]`, false},
		{"language.locale", `"en_GB.UTF-8"`, true},
		{"language.locale", `"en_GB.UTF-8\nLC_ALL=C"`, false},
	}
	for _, c := range cases {
		s, ok := Lookup(c.id)
		if !ok {
			t.Fatalf("%s is not in the catalogue", c.id)
		}
		if err := s.Check(json.RawMessage(c.value)); (err == nil) != c.ok {
			t.Errorf("%s = %s: got %v, want ok=%v", c.id, c.value, err, c.ok)
		}
	}
}

func TestStricter(t *testing.T) {
	raw := func(s string) json.RawMessage { return json.RawMessage(s) }
	for _, c := range []struct {
		id, a, b string
		want     int
	}{
		{"kernel.dmesg_restrict", `true`, `false`, -1},
		{"kernel.ip_forward", `true`, `false`, 1},
		{"kernel.aslr", `2`, `1`, -1},
		{"accounts.pass_max_days", `90`, `365`, -1},
		{"firewall.inbound", `"drop"`, `"accept"`, -1},
		{"services.cups", `"enabled"`, `"masked"`, 1},
		{"time.timezone", `"Etc/UTC"`, `"Europe/London"`, 0},
	} {
		s, _ := Lookup(c.id)
		if got := s.Stricter(raw(c.a), raw(c.b)); (got > 0) != (c.want > 0) || (got < 0) != (c.want < 0) {
			t.Errorf("%s: %s against %s: got %d, want %d", c.id, c.a, c.b, got, c.want)
		}
	}
}

func TestEverySettingIsComplete(t *testing.T) {
	for _, s := range All() {
		if s.Title == "" || s.Domain == "" || len(s.Releases) == 0 || len(s.Direction) == 0 {
			t.Errorf("%s is incomplete", s.ID)
		}
	}
}
