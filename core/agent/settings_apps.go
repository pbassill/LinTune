// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// Typed policy for the applications through which most hostile content
// arrives: the web browsers, the mail client and the office suite. Each is
// written to the application's own system-wide policy, which a person cannot
// change from within the application. The files are written whether or not
// the application is installed yet, so that it is governed from its first
// start.

const (
	firefoxPolicies     = "/etc/firefox/policies/policies.json"
	firefoxCertificates = "/etc/firefox/policies/certificates"
	chromiumPolicies    = "/etc/chromium-browser/policies/managed/00-lintune.json"
	chromePolicies      = "/etc/opt/chrome/policies/managed/00-lintune.json"
	thunderbirdPolicies = "/etc/thunderbird/policies/policies.json"
	libreofficeXCD      = "/etc/libreoffice/registry/lintune.xcd"
	caSource            = "/usr/local/share/ca-certificates"
	chromeWebStore      = "https://clients2.google.com/service/update2/crx"
	blockedMessage      = "Your organisation allows only the extensions it has approved. Ask your administrator for this one."
)

func init() {
	providers["browser"] = browserProvider
	providers["thunderbird"] = thunderbirdProvider
	providers["libreoffice"] = libreofficeProvider
}

func ownedByRoot(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

// mozillaExtensions is Firefox's or Thunderbird's ExtensionSettings.
func mozillaExtensions(pol map[string]any, it item, blockID, allowedID, requiredID string) {
	ext, _ := pol["ExtensionSettings"].(map[string]any)
	if ext == nil {
		ext = map[string]any{}
	}
	switch it.def.ID {
	case blockID:
		if it.boolean() {
			ext["*"] = map[string]any{"installation_mode": "blocked", "blocked_install_message": blockedMessage}
		}
	case allowedID:
		for _, id := range it.list() {
			ext[id] = map[string]any{"installation_mode": "allowed"}
		}
	case requiredID:
		for _, x := range it.list() {
			id, url, _ := strings.Cut(x, " ")
			ext[id] = map[string]any{"installation_mode": "force_installed", "install_url": url}
		}
	default:
		return
	}
	if len(ext) > 0 {
		pol["ExtensionSettings"] = ext
	}
}

// browserPolicies renders the browser settings for Firefox and for Chromium
// and Chrome, which read the same policies.
func browserPolicies(items []item) (firefox, chromium map[string]any) {
	firefox, chromium = map[string]any{}, map[string]any{}
	for _, it := range sortItems(items) {
		switch it.def.ID {
		case "browser.home_page":
			firefox["Homepage"] = map[string]any{"URL": it.text(), "Locked": true, "StartPage": "homepage-locked"}
			chromium["HomepageLocation"] = it.text()
			chromium["HomepageIsNewTabPage"] = false
			chromium["ShowHomeButton"] = true
			chromium["RestoreOnStartup"] = 4
			chromium["RestoreOnStartupURLs"] = []string{it.text()}
		case "browser.password_manager":
			firefox["PasswordManagerEnabled"] = it.boolean()
			firefox["OfferToSaveLogins"] = it.boolean()
			chromium["PasswordManagerEnabled"] = it.boolean()
		case "browser.telemetry":
			firefox["DisableTelemetry"] = !it.boolean()
			firefox["DisableFirefoxStudies"] = !it.boolean()
			chromium["MetricsReportingEnabled"] = it.boolean()
			chromium["UrlKeyedAnonymizedDataCollectionEnabled"] = it.boolean()
		case "browser.secure_dns":
			if it.text() == "off" {
				firefox["DNSOverHTTPS"] = map[string]any{"Enabled": false, "Locked": true}
				chromium["DnsOverHttpsMode"] = "off"
			} else {
				firefox["DNSOverHTTPS"] = map[string]any{"Enabled": true, "ProviderURL": it.text(), "Fallback": false, "Locked": true}
				chromium["DnsOverHttpsMode"] = "secure"
				chromium["DnsOverHttpsTemplates"] = it.text()
			}
		case "browser.certificates":
			var paths []string
			for _, n := range it.list() {
				paths = append(paths, firefoxCertificates+"/"+n)
			}
			if len(paths) > 0 {
				firefox["Certificates"] = map[string]any{"Install": paths}
			}
		case "browser.block_other_extensions":
			mozillaExtensions(firefox, it, "browser.block_other_extensions", "", "")
			if it.boolean() {
				chromium["ExtensionInstallBlocklist"] = []string{"*"}
			}
		case "browser.firefox_extensions_allowed", "browser.firefox_extensions_required":
			mozillaExtensions(firefox, it, "", "browser.firefox_extensions_allowed", "browser.firefox_extensions_required")
		case "browser.chromium_extensions_allowed":
			if l := it.list(); len(l) > 0 {
				chromium["ExtensionInstallAllowlist"] = l
			}
		case "browser.chromium_extensions_required":
			var l []string
			for _, id := range it.list() {
				l = append(l, id+";"+chromeWebStore)
			}
			if len(l) > 0 {
				chromium["ExtensionInstallForcelist"] = l
			}
		}
	}
	return firefox, chromium
}

func policyJSON(v any) []byte {
	data, _ := json.MarshalIndent(v, "", "  ")
	return append(data, '\n')
}

// policyContains says whether have holds everything in want: every key of an
// object, with a value it contains in turn, and anything else equal.
func policyContains(have, want any) bool {
	if wm, ok := want.(map[string]any); ok {
		hm, ok := have.(map[string]any)
		if !ok {
			return false
		}
		for k, wv := range wm {
			if hv, ok := hm[k]; !ok || !policyContains(hv, wv) {
				return false
			}
		}
		return true
	}
	a, _ := json.Marshal(have)
	b, _ := json.Marshal(want)
	return bytes.Equal(a, b)
}

// policyCurrent says whether a policy file holds what one setting puts there.
func policyCurrent(e *cfgEngine, path string, wrap bool, want map[string]any) (bool, bool) {
	data, err := os.ReadFile(e.path(path))
	if err != nil {
		return len(want) == 0, true
	}
	var doc map[string]any
	if json.Unmarshal(data, &doc) != nil {
		return false, true
	}
	if wrap {
		doc, _ = doc["policies"].(map[string]any)
	}
	// Round trip the wanted value so that its types match what was read.
	var w any
	_ = json.Unmarshal(policyJSON(want), &w)
	return policyContains(doc, w), true
}

func compliance(ok bool, it item) string {
	if ok {
		return it.text()
	}
	return "not as set"
}

var browserProvider = provider{
	files: func(e *cfgEngine, enforce []item) []fileSpec {
		firefox, chromium := browserPolicies(enforce)
		specs := []fileSpec{{Path: firefoxPolicies, Distro: true, Track: true}, {Path: chromiumPolicies, Track: true}, {Path: chromePolicies, Track: true}}
		if len(firefox) > 0 {
			specs[0].Content, specs[0].Mode = policyJSON(map[string]any{"policies": firefox}), 0o644
		}
		if len(chromium) > 0 {
			specs[1].Content, specs[1].Mode = policyJSON(chromium), 0o644
			specs[2].Content, specs[2].Mode = specs[1].Content, 0o644
		}
		// Firefox reads the certificates it is to trust from beside its
		// policies, where the snap can reach them.
		want := map[string]bool{}
		for _, it := range enforce {
			if it.def.ID != "browser.certificates" {
				continue
			}
			for _, n := range it.list() {
				data, err := os.ReadFile(e.path(caSource + "/" + n))
				if err != nil {
					continue
				}
				want[n] = true
				specs = append(specs, fileSpec{Path: firefoxCertificates + "/" + n, Content: data, Mode: 0o644, Track: true})
			}
		}
		old, _ := filepath.Glob(e.path(firefoxCertificates + "/*"))
		for _, p := range old {
			if !want[filepath.Base(p)] {
				specs = append(specs, fileSpec{Path: firefoxCertificates + "/" + filepath.Base(p), Track: true})
			}
		}
		return specs
	},
	current: func(e *cfgEngine, it item) (string, bool) {
		firefox, chromium := browserPolicies([]item{it})
		ok, known := true, false
		if len(firefox) > 0 || !strings.HasPrefix(it.def.ID, "browser.chromium_") {
			f, k := policyCurrent(e, firefoxPolicies, true, firefox)
			ok, known = ok && f, known || k
		}
		if len(chromium) > 0 {
			c, k := policyCurrent(e, chromiumPolicies, false, chromium)
			ok, known = ok && c, known || k
		}
		if !known {
			return "", false
		}
		if it.def.ID == "browser.certificates" {
			for _, n := range it.list() {
				if _, err := os.Stat(e.path(firefoxCertificates + "/" + n)); err != nil {
					return "not as set: " + n + " is not in " + caSource, true
				}
			}
		}
		return compliance(ok, it), true
	},
}

func thunderbirdPolicyMap(items []item) map[string]any {
	pol := map[string]any{}
	for _, it := range sortItems(items) {
		switch it.def.ID {
		case "mail.remote_content":
			prefs, _ := pol["Preferences"].(map[string]any)
			if prefs == nil {
				prefs = map[string]any{}
			}
			prefs["mailnews.message_display.disable_remote_image"] = map[string]any{"Value": !it.boolean(), "Status": "locked"}
			pol["Preferences"] = prefs
		case "mail.telemetry":
			pol["DisableTelemetry"] = !it.boolean()
		case "mail.password_manager":
			pol["PasswordManagerEnabled"] = it.boolean()
		default:
			mozillaExtensions(pol, it, "mail.block_other_add_ons", "mail.add_ons_allowed", "mail.add_ons_required")
		}
	}
	return pol
}

var thunderbirdProvider = provider{
	files: func(e *cfgEngine, enforce []item) []fileSpec {
		spec := fileSpec{Path: thunderbirdPolicies, Distro: true, Track: true}
		if pol := thunderbirdPolicyMap(enforce); len(pol) > 0 {
			spec.Content, spec.Mode = policyJSON(map[string]any{"policies": pol}), 0o644
		}
		return []fileSpec{spec}
	},
	current: func(e *cfgEngine, it item) (string, bool) {
		ok, known := policyCurrent(e, thunderbirdPolicies, true, thunderbirdPolicyMap([]item{it}))
		if !known {
			return "", false
		}
		return compliance(ok, it), true
	},
}

// An office setting is one or more properties in LibreOffice's
// configuration: a component, the path of groups within it, a property, and
// its value as LibreOffice's schema types it.
type officeProp struct {
	pkg, component string
	nodes          []string
	name, typ      string
	value          string
}

var officeFactories = map[string][2]string{
	"com.sun.star.text.TextDocument":                 {"writer8", "MS Word 2007 XML"},
	"com.sun.star.sheet.SpreadsheetDocument":         {"calc8", "Calc MS Excel 2007 XML"},
	"com.sun.star.presentation.PresentationDocument": {"impress8", "Impress MS PowerPoint 2007 XML"},
}

func officeProps(it item) []officeProp {
	common := func(name, typ, value string) officeProp {
		return officeProp{"org.openoffice.Office", "Common", []string{"Security", "Scripting"}, name, typ, value}
	}
	switch it.def.ID {
	case "office.macros":
		return []officeProp{common("DisableMacrosExecution", "xs:boolean", fmt.Sprint(!it.boolean()))}
	case "office.macro_security":
		level := map[string]string{"very_high": "3", "high": "2", "medium": "1"}[it.text()]
		return []officeProp{common("MacroSecurityLevel", "xs:int", level)}
	case "office.trusted_locations":
		var urls []string
		for _, p := range it.list() {
			urls = append(urls, "file://"+p)
		}
		return []officeProp{common("SecureURL", "oor:string-list", strings.Join(urls, " "))}
	case "office.update_links":
		// Writer counts never, on request and always as 0, 1 and 2; Calc as
		// 1, 2 and 0.
		writer := map[string]string{"never": "0", "on_request": "1", "always": "2"}[it.text()]
		calc := map[string]string{"never": "1", "on_request": "2", "always": "0"}[it.text()]
		return []officeProp{
			{"org.openoffice.Office", "Writer", []string{"Content", "Update"}, "Link", "xs:int", writer},
			{"org.openoffice.Office", "Calc", []string{"Content", "Update"}, "Link", "xs:int", calc},
		}
	case "office.remote_content":
		return []officeProp{common("BlockUntrustedRefererLinks", "xs:boolean", fmt.Sprint(!it.boolean()))}
	case "office.remove_personal_info":
		return []officeProp{common("RemovePersonalInfoOnSaving", "xs:boolean", fmt.Sprint(it.boolean()))}
	case "office.default_format":
		var out []officeProp
		names := make([]string, 0, len(officeFactories))
		for n := range officeFactories {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			f := officeFactories[n][0]
			if it.text() == "ooxml" {
				f = officeFactories[n][1]
			}
			out = append(out, officeProp{"org.openoffice", "Setup", []string{"Office", "Factories", n}, "ooSetupFactoryDefaultFilter", "xs:string", f})
		}
		return out
	}
	return nil
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// officeXCD is the configuration layer LibreOffice reads from its shared
// registry, every property marked final so that no one can change it within
// the suite.
func officeXCD(items []item) []byte {
	type comp struct{ pkg, name string }
	byComp := map[comp][]officeProp{}
	var order []comp
	for _, it := range sortItems(items) {
		for _, p := range officeProps(it) {
			c := comp{p.pkg, p.component}
			if _, ok := byComp[c]; !ok {
				order = append(order, c)
			}
			byComp[c] = append(byComp[c], p)
		}
	}
	if len(order) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- Managed by LinTune. Changes made here are overwritten. -->\n")
	b.WriteString("<oor:data xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns:oor=\"http://openoffice.org/2001/registry\">\n")
	for _, c := range order {
		b.WriteString(fmt.Sprintf(" <oor:component-data oor:package=%q oor:name=%q>\n", c.pkg, c.name))
		for _, p := range byComp[c] {
			indent := "  "
			for _, n := range p.nodes {
				b.WriteString(indent + "<node oor:name=\"" + xmlEscape(n) + "\">\n")
				indent += " "
			}
			b.WriteString(indent + "<prop oor:name=\"" + xmlEscape(p.name) + "\" oor:type=\"" + p.typ + "\" oor:finalized=\"true\"><value>" + xmlEscape(p.value) + "</value></prop>\n")
			for range p.nodes {
				indent = indent[:len(indent)-1]
				b.WriteString(indent + "</node>\n")
			}
		}
		b.WriteString(" </oor:component-data>\n")
	}
	b.WriteString("</oor:data>\n")
	return []byte(b.String())
}

// officeValue reads one property back from LinTune's layer.
func officeValue(data []byte, p officeProp) (string, bool) {
	d := xml.NewDecoder(bytes.NewReader(data))
	var path []string
	comp := ""
	for {
		tok, err := d.Token()
		if err != nil {
			return "", false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			attr := func(name string) string {
				for _, a := range t.Attr {
					if a.Name.Local == name {
						return a.Value
					}
				}
				return ""
			}
			switch t.Name.Local {
			case "component-data":
				comp, path = attr("package")+"/"+attr("name"), nil
			case "node":
				path = append(path, attr("name"))
			case "prop":
				if comp == p.pkg+"/"+p.component && strings.Join(path, "/") == strings.Join(p.nodes, "/") && attr("name") == p.name {
					var v struct {
						Value string `xml:"value"`
					}
					if d.DecodeElement(&v, &t) != nil {
						return "", false
					}
					return v.Value, true
				}
			}
		case xml.EndElement:
			if t.Name.Local == "node" && len(path) > 0 {
				path = path[:len(path)-1]
			}
		}
	}
}

var libreofficeProvider = provider{
	files: func(e *cfgEngine, enforce []item) []fileSpec {
		spec := fileSpec{Path: libreofficeXCD, Track: true}
		if data := officeXCD(enforce); data != nil {
			spec.Content, spec.Mode = data, 0o644
		}
		return []fileSpec{spec}
	},
	validate: func(e *cfgEngine, enforce []item) error {
		data, err := os.ReadFile(e.path(libreofficeXCD))
		if err != nil {
			return nil // nothing in force
		}
		d := xml.NewDecoder(bytes.NewReader(data))
		for {
			if _, err := d.Token(); err != nil {
				if err.Error() == "EOF" {
					return nil
				}
				return fmt.Errorf("LibreOffice's configuration is not well formed: %v", err)
			}
		}
	},
	current: func(e *cfgEngine, it item) (string, bool) {
		data, err := os.ReadFile(e.path(libreofficeXCD))
		if err != nil {
			return "", false
		}
		for _, p := range officeProps(it) {
			if v, ok := officeValue(data, p); !ok || v != p.value {
				return "not as set", true
			}
		}
		return it.text(), true
	},
}
