// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
)

func TestBrowserMailAndOfficePolicy(t *testing.T) {
	r := newSettingsRig(t)
	// A policies file someone wrote by hand before LinTune: kept, and put
	// back when the typed settings are withdrawn.
	write(t, r.root, "etc/firefox/policies/policies.json", `{"policies": {"DisableAppUpdate": true}}`+"\n", 0o644)
	write(t, r.root, "usr/local/share/ca-certificates/acme-root.crt", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", 0o644)
	list := r.manifest(map[string][2]string{
		"browser.home_page":                   {`"https://intranet.example.org/"`, "enforce"},
		"browser.password_manager":            {`false`, "enforce"},
		"browser.telemetry":                   {`false`, "enforce"},
		"browser.secure_dns":                  {`"https://dns.example.org/dns-query"`, "enforce"},
		"browser.certificates":                {`["acme-root.crt"]`, "enforce"},
		"browser.block_other_extensions":      {`true`, "enforce"},
		"browser.firefox_extensions_required": {`["passwords@nextcloud https://addons.mozilla.org/firefox/downloads/latest/nextcloud-passwords/latest.xpi"]`, "enforce"},
		"browser.chromium_extensions_allowed": {`["cjpalhdlnbpafiamejdnhcphjbkeiagm"]`, "enforce"},
		"mail.remote_content":                 {`false`, "enforce"},
		"mail.block_other_add_ons":            {`true`, "enforce"},
		"office.macros":                       {`false`, "enforce"},
		"office.macro_security":               {`"very_high"`, "enforce"},
		"office.trusted_locations":            {`["/srv/templates"]`, "enforce"},
		"office.update_links":                 {`"never"`, "enforce"},
		"office.default_format":               {`"odf"`, "enforce"},
		"office.remove_personal_info":         {`true`, "audit"},
	})
	r.a.settingsTick(1, list, true)

	var ff struct {
		Policies map[string]json.RawMessage `json:"policies"`
	}
	if err := json.Unmarshal([]byte(r.read("etc/firefox/policies/policies.json")), &ff); err != nil {
		t.Fatalf("Firefox's policies: %v", err)
	}
	for k, want := range map[string]string{
		"Homepage":               `"URL":"https://intranet.example.org/"`,
		"PasswordManagerEnabled": `false`,
		"DisableTelemetry":       `true`,
		"DNSOverHTTPS":           `"ProviderURL":"https://dns.example.org/dns-query"`,
		"Certificates":           `/etc/firefox/policies/certificates/acme-root.crt`,
		"ExtensionSettings":      `"installation_mode":"force_installed"`,
	} {
		got, _ := json.Marshal(ff.Policies[k])
		if !strings.Contains(string(got), want) {
			t.Errorf("Firefox %s: %s, want %s", k, got, want)
		}
	}
	if _, hand := ff.Policies["DisableAppUpdate"]; hand {
		t.Error("the hand-written policies were mixed in with LinTune's")
	}
	if !strings.Contains(r.read("etc/firefox/policies/certificates/acme-root.crt"), "BEGIN CERTIFICATE") {
		t.Error("the certificate was not put where Firefox can read it")
	}
	chromium := r.read("etc/chromium-browser/policies/managed/00-lintune.json")
	for _, want := range []string{`"ExtensionInstallBlocklist": [`, `"cjpalhdlnbpafiamejdnhcphjbkeiagm"`, `"DnsOverHttpsMode": "secure"`, `"HomepageLocation": "https://intranet.example.org/"`} {
		if !strings.Contains(chromium, want) {
			t.Errorf("Chromium's policies lack %s: %s", want, chromium)
		}
	}
	if r.read("etc/opt/chrome/policies/managed/00-lintune.json") != chromium {
		t.Error("Chrome's policies differ from Chromium's")
	}
	if tb := r.read("etc/thunderbird/policies/policies.json"); !strings.Contains(tb, `"mailnews.message_display.disable_remote_image": {`) || !strings.Contains(tb, `"Status": "locked"`) {
		t.Errorf("Thunderbird's policies: %s", tb)
	}
	xcd := r.read("etc/libreoffice/registry/lintune.xcd")
	for _, want := range []string{
		`<prop oor:name="DisableMacrosExecution" oor:type="xs:boolean" oor:finalized="true"><value>true</value></prop>`,
		`<prop oor:name="MacroSecurityLevel" oor:type="xs:int" oor:finalized="true"><value>3</value></prop>`,
		`<value>file:///srv/templates</value>`,
		`oor:name="Writer"`, `oor:name="Calc"`,
		`<prop oor:name="ooSetupFactoryDefaultFilter" oor:type="xs:string" oor:finalized="true"><value>writer8</value></prop>`,
	} {
		if !strings.Contains(xcd, want) {
			t.Errorf("LibreOffice's layer lacks %s:\n%s", want, xcd)
		}
	}
	if strings.Contains(xcd, "RemovePersonalInfoOnSaving") {
		t.Error("a setting in audit mode was written")
	}
	rep := r.report()
	for _, id := range []string{"browser.home_page", "browser.certificates", "browser.chromium_extensions_allowed", "mail.remote_content", "office.update_links", "office.default_format"} {
		if s := stateOf(rep, id); s.State != "changed" {
			t.Errorf("%s: %+v", id, s)
		}
	}
	if s := stateOf(rep, "office.remove_personal_info"); s.State != "different" {
		t.Errorf("a setting only checked, and not in force: %+v", s)
	}
	if !typedOwner(r.a.p.ApplierDir(), firefoxPolicies) {
		t.Error("application configuration would not know that typed settings manage Firefox's policies")
	}

	// A change by hand within the application's policy is found and put
	// right.
	write(t, r.root, "etc/thunderbird/policies/policies.json", `{"policies": {}}`, 0o644)
	r.a.settingsTick(2, list, true)
	if !strings.Contains(r.read("etc/thunderbird/policies/policies.json"), "disable_remote_image") {
		t.Error("Thunderbird's policies were not put right")
	}
	rep = r.report()
	for _, id := range []string{"browser.home_page", "browser.secure_dns", "browser.block_other_extensions", "office.macros", "office.trusted_locations"} {
		if s := stateOf(rep, id); s.State != "compliant" {
			t.Errorf("once applied, %s: %+v", id, s)
		}
	}

	// Withdrawn: LinTune's files go, the hand-written one comes back.
	r.a.settingsTick(3, r.manifest(map[string][2]string{}), true)
	if got := r.read("etc/firefox/policies/policies.json"); !strings.Contains(got, "DisableAppUpdate") {
		t.Errorf("the hand-written Firefox policies were not put back: %q", got)
	}
	for _, p := range []string{"etc/chromium-browser/policies/managed/00-lintune.json", "etc/opt/chrome/policies/managed/00-lintune.json", "etc/thunderbird/policies/policies.json",
		"etc/libreoffice/registry/lintune.xcd", "etc/firefox/policies/certificates/acme-root.crt"} {
		if r.read(p) != "" {
			t.Errorf("%s was left behind", p)
		}
	}
	if typedOwner(r.a.p.ApplierDir(), firefoxPolicies) {
		t.Error("typed settings still claim Firefox's policies")
	}
}

func TestATrackedFileChangedByAnotherToolIsLeftAlone(t *testing.T) {
	r := newSettingsRig(t)
	r.a.settingsTick(1, r.manifest(map[string][2]string{"office.macros": {`false`, "enforce"}}), true)
	write(t, r.root, "etc/libreoffice/registry/lintune.xcd", "<oor:data/>\n", 0o644)
	r.a.settingsTick(2, r.manifest(map[string][2]string{}), true)
	if r.read("etc/libreoffice/registry/lintune.xcd") != "<oor:data/>\n" {
		t.Error("a file no longer as LinTune wrote it was removed")
	}
}

func TestDesktopSettings(t *testing.T) {
	r := newSettingsRig(t)
	write(t, r.root, "usr/bin/dconf", "", 0o755)
	write(t, r.root, "etc/dconf/profile/gdm", "user-db:user\nsystem-db:gdm\n", 0o644)
	write(t, r.root, "usr/share/applications/com.nextcloud.desktopclient.nextcloud.desktop", "[Desktop Entry]\nName=Nextcloud Desktop\nExec=nextcloud %u\n[Desktop Action Quit]\nExec=nextcloud --quit\n", 0o644)
	write(t, r.root, "etc/default/keyboard", "XKBMODEL=\"pc105\"\nXKBLAYOUT=\"us\"\nXKBVARIANT=\"intl\"\nXKBOPTIONS=\"\"\nBACKSPACE=\"guess\"\n", 0o644)
	write(t, r.root, "etc/default/locale", "LANG=C.UTF-8\n", 0o644)
	settings := map[string][2]string{
		"desktop.idle_delay":       {`300`, "enforce"},
		"desktop.lock_preferences": {`false`, "enforce"},
		"desktop.favourite_apps":   {`["firefox_firefox.desktop","org.gnome.Nautilus.desktop"]`, "enforce"},
		"desktop.wallpaper":        {`"/usr/share/backgrounds/acme.png"`, "enforce"},
		"desktop.keyboard_layouts": {`["gb","gb+extd"]`, "enforce"},
		"desktop.user_extensions":  {`false`, "enforce"},
		"desktop.login_user_list":  {`false`, "enforce"},
		"desktop.default_apps":     {`["application/pdf=org.gnome.Papers.desktop"]`, "enforce"},
		"desktop.autostart":        {`["com.nextcloud.desktopclient.nextcloud.desktop","im.riot.Riot.desktop"]`, "enforce"},
		"language.locale":          {`"en_GB.UTF-8"`, "enforce"},
		"language.keyboard":        {`"gb"`, "enforce"},
	}
	r.a.settingsTick(1, r.manifest(settings), true)
	db := r.read("etc/dconf/db/local.d/60-lintune")
	for _, want := range []string{"favorite-apps=['firefox_firefox.desktop', 'org.gnome.Nautilus.desktop']", "picture-uri='file:///usr/share/backgrounds/acme.png'",
		"picture-uri-dark='file:///usr/share/backgrounds/acme.png'", "sources=[('xkb', 'gb'), ('xkb', 'gb+extd')]", "disable-user-extensions=true", "[org/gnome/desktop/session]\nidle-delay=uint32 300"} {
		if !strings.Contains(db, want) {
			t.Errorf("the desktop database lacks %q:\n%s", want, db)
		}
	}
	locks := r.read("etc/dconf/db/local.d/locks/60-lintune")
	if !strings.Contains(locks, "/org/gnome/desktop/session/idle-delay") || !strings.Contains(locks, "/org/gnome/shell/disable-user-extensions") || strings.Contains(locks, "favorite-apps") {
		t.Errorf("security settings are locked and preferences are not: %s", locks)
	}
	if gdm := r.read("etc/dconf/db/gdm.d/60-lintune"); !strings.Contains(gdm, "[org/gnome/login-screen]\ndisable-user-list=true") || strings.Contains(db, "login-screen") {
		t.Errorf("the login screen's settings: %q", gdm)
	}
	if !strings.Contains(r.read("etc/xdg/mimeapps.list"), "[Default Applications]\napplication/pdf=org.gnome.Papers.desktop;") {
		t.Errorf("default applications: %q", r.read("etc/xdg/mimeapps.list"))
	}
	if a := r.read("etc/xdg/autostart/lintune-com.nextcloud.desktopclient.nextcloud.desktop"); !strings.Contains(a, "Exec=nextcloud\n") || !strings.Contains(a, "Name=Nextcloud Desktop") {
		t.Errorf("autostart entry: %q", a)
	}
	if r.read("etc/default/locale") != managedHeader+"LANG=en_GB.UTF-8\n" {
		t.Errorf("locale: %q", r.read("etc/default/locale"))
	}
	if k := r.read("etc/default/keyboard"); !strings.Contains(k, `XKBLAYOUT="gb"`) || !strings.Contains(k, `XKBVARIANT=""`) || !strings.Contains(k, `BACKSPACE="guess"`) {
		t.Errorf("keyboard: %q", k)
	}
	rep := r.report()
	for _, id := range []string{"desktop.favourite_apps", "desktop.wallpaper", "desktop.keyboard_layouts", "desktop.login_user_list", "desktop.lock_preferences",
		"desktop.default_apps", "desktop.autostart", "language.locale", "language.keyboard"} {
		if s := stateOf(rep, id); s.State != "changed" {
			t.Errorf("%s: %+v", id, s)
		}
	}

	// Locked preferences; an application installed later starts at login.
	settings["desktop.lock_preferences"] = [2]string{`true`, "enforce"}
	write(t, r.root, "var/lib/snapd/desktop/applications/im.riot.Riot.desktop", "[Desktop Entry]\nName=Element\nExec=/snap/bin/element-desktop %U\n", 0o644)
	r.a.settingsTick(2, r.manifest(settings), true)
	if locks := r.read("etc/dconf/db/local.d/locks/60-lintune"); !strings.Contains(locks, prefsLocked) || !strings.Contains(locks, "/org/gnome/shell/favorite-apps") {
		t.Errorf("preferences were not locked: %s", locks)
	}
	if !strings.Contains(r.read("etc/xdg/autostart/lintune-im.riot.Riot.desktop"), "Exec=/snap/bin/element-desktop\n") {
		t.Error("an application installed later was not started at login")
	}
	rep = r.report()
	for _, id := range []string{"desktop.favourite_apps", "desktop.default_apps", "desktop.login_user_list", "language.keyboard"} {
		if s := stateOf(rep, id); s.State != "compliant" {
			t.Errorf("once applied, %s: %+v", id, s)
		}
	}
	if s := stateOf(rep, "desktop.lock_preferences"); s.State != "changed" || s.Current != "true" {
		t.Errorf("locking the preferences: %+v", s)
	}

	// One taken off the list no longer starts; everything withdrawn goes,
	// and the distribution's files come back.
	settings["desktop.autostart"] = [2]string{`["im.riot.Riot.desktop"]`, "enforce"}
	r.a.settingsTick(3, r.manifest(settings), true)
	if r.read("etc/xdg/autostart/lintune-com.nextcloud.desktopclient.nextcloud.desktop") != "" {
		t.Error("an application taken off the list still starts at login")
	}
	r.a.settingsTick(4, r.manifest(map[string][2]string{}), true)
	if r.read("etc/dconf/db/local.d/60-lintune") != "" || r.read("etc/dconf/db/gdm.d/60-lintune") != "" || r.read("etc/xdg/mimeapps.list") != "" ||
		r.read("etc/xdg/autostart/lintune-im.riot.Riot.desktop") != "" || r.read("etc/default/locale") != "LANG=C.UTF-8\n" || !strings.Contains(r.read("etc/default/keyboard"), `XKBVARIANT="intl"`) {
		t.Errorf("withdrawal: db %q, gdm %q, mimeapps %q, autostart %q, locale %q, keyboard %q", r.read("etc/dconf/db/local.d/60-lintune"), r.read("etc/dconf/db/gdm.d/60-lintune"),
			r.read("etc/xdg/mimeapps.list"), r.read("etc/xdg/autostart/lintune-im.riot.Riot.desktop"), r.read("etc/default/locale"), r.read("etc/default/keyboard"))
	}
}

func TestApplicationConfigurationLeavesTypedPoliciesAlone(t *testing.T) {
	r := newAppRig(t)
	write(t, r.root, "var/lib/dpkg/status", "Package: firefox\nStatus: install ok installed\n", 0o644)
	sr := &settingsRig{t: t, root: r.root, a: r.a}
	r.a.settingsTick(1, sr.manifest(map[string][2]string{"browser.telemetry": {`false`, "enforce"}}), true)
	ff := r.res("firefox", resources.AppConfig{Items: []resources.AppItem{{Target: "policies", Kind: "set", Key: []string{"policies", "DisableAppUpdate"}, Value: json.RawMessage(`true`), Mode: "enforce", Profile: "Browsers"}}})
	out := r.a.appConfigTick(2, []protocol.Resource{ff}, true)
	if len(out) != 1 || out[0].Outcome != "failed" || !strings.Contains(r.item("firefox", "policies / DisableAppUpdate").Detail, "typed settings") {
		t.Errorf("result %+v, item %+v", out, r.item("firefox", "policies / DisableAppUpdate"))
	}
	if strings.Contains(r.read("etc/firefox/policies/policies.json"), "DisableAppUpdate") {
		t.Error("application configuration wrote into a file typed settings manage")
	}
	// With the typed settings withdrawn, the profile may manage the file.
	r.a.settingsTick(3, sr.manifest(map[string][2]string{}), true)
	r.a.appConfigTick(4, []protocol.Resource{ff}, true)
	if !strings.Contains(r.read("etc/firefox/policies/policies.json"), "DisableAppUpdate") {
		t.Errorf("the profile did not take the file over: %q", r.read("etc/firefox/policies/policies.json"))
	}
}

func TestNetworkPrintersAndTheSyncClient(t *testing.T) {
	r := newSettingsRig(t)
	write(t, r.root, "etc/cups/cups-browsed.conf", "BrowseRemoteProtocols dnssd cups\n", 0o644)
	write(t, r.root, "usr/share/applications/com.nextcloud.desktopclient.nextcloud.desktop", "[Desktop Entry]\nName=Nextcloud\nExec=nextcloud %u\n", 0o644)
	settings := map[string][2]string{
		"printing.discovered_printers": {`false`, "enforce"},
		"desktop.nextcloud_server":     {`"https://cloud.acme.example"`, "enforce"},
		"desktop.autostart":            {`["com.nextcloud.desktopclient.nextcloud.desktop"]`, "enforce"},
	}
	r.a.settingsTick(1, r.manifest(settings), true)
	if c := r.read("etc/cups/cups-browsed.conf"); !strings.Contains(c, "CreateIPPPrinterQueues No\n") || !strings.Contains(c, "BrowseRemoteProtocols none\n") {
		t.Errorf("cups-browsed: %q", c)
	}
	if a := r.read("etc/xdg/autostart/lintune-com.nextcloud.desktopclient.nextcloud.desktop"); !strings.Contains(a, "Exec=nextcloud --overrideserverurl https://cloud.acme.example\n") {
		t.Errorf("the sync client at login: %q", a)
	}
	r.a.settingsTick(2, r.manifest(settings), true)
	rep := r.report()
	for _, id := range []string{"printing.discovered_printers", "desktop.nextcloud_server", "desktop.autostart"} {
		if s := stateOf(rep, id); s.State != "compliant" {
			t.Errorf("%s: %+v", id, s)
		}
	}
	r.a.settingsTick(3, r.manifest(map[string][2]string{}), true)
	if r.read("etc/cups/cups-browsed.conf") != "BrowseRemoteProtocols dnssd cups\n" || r.read("etc/xdg/autostart/lintune-com.nextcloud.desktopclient.nextcloud.desktop") != "" {
		t.Error("withdrawal did not put the distribution's configuration back")
	}
}
