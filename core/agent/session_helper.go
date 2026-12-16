// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pbassill/lintune/core/resources"
)

// The session helper, which runs as the person at login and logout (the
// user unit lintune-session.service). It applies their part of the session
// policy, which only they and root can read: it adds their mail account to
// Thunderbird once, offers the organisation's shares in the file manager and
// mounts those whose credentials their keyring already holds, and runs the
// approved login or logout scripts, each with its own time limit. It tells
// the companion service what happened, for the console.

// SessionItem is one thing the helper did, as reported.
type SessionItem struct {
	Phase    string `json:"phase"` // login or logout
	Kind     string `json:"kind"`  // script, share or mail
	Name     string `json:"name"`
	Revision int    `json:"revision,omitempty"`
	Outcome  string `json:"outcome"`        // done, failed, skipped
	Exit     *int   `json:"exit,omitempty"` // for scripts: their exit status, -1 if stopped
	Output   string `json:"output,omitempty"`
}

// Limits of what the helper reports.
const (
	sessionMaxItems   = 12
	sessionMaxOutput  = 1000
	sessionMaxWaiting = 4
)

// SessionHelper is the helper for one person.
type SessionHelper struct {
	p       Paths
	user    string
	uid     int
	gid     int
	home    string
	runtime string
	// run runs a program with a time limit and returns its combined output
	// and exit status; tests replace it.
	run    func(timeout time.Duration, name string, args ...string) (string, int, error)
	report func(items []SessionItem) error
	which  func(string) bool
}

// NewSessionHelper is the helper for the person running it.
func NewSessionHelper(p Paths) (*SessionHelper, error) {
	if os.Geteuid() == 0 {
		return nil, errors.New("the session helper runs as the person signing in, not as root")
	}
	u, err := user.Current()
	if err != nil {
		return nil, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	h := &SessionHelper{p: p, user: u.Username, uid: uid, gid: gid, home: u.HomeDir, runtime: os.Getenv("XDG_RUNTIME_DIR"),
		run: runTimed, which: func(n string) bool { _, err := exec.LookPath(n); return err == nil }}
	h.report = h.reportToCompanion
	return h, nil
}

func runTimed(timeout time.Duration, name string, args ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = nil
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	}
	if ctx.Err() == context.DeadlineExceeded {
		return out.String(), -1, errors.New("stopped at its time limit")
	}
	return out.String(), code, err
}

// load reads the person's settings, which must be root's and their own
// group's alone.
func (h *SessionHelper) load() (*PersonSession, error) {
	path := h.p.SessionFile(h.user)
	fi, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if h.p.Root == "" {
		if err := fileOwnedBy(fi, h.gid); err != nil {
			return nil, err
		}
	}
	var ps PersonSession
	if err := readJSON(path, &ps); err != nil {
		return nil, err
	}
	if ps.User != h.user {
		return nil, errors.New("the settings file is for someone else")
	}
	// Checked again here, as the signing service and the applier checked them.
	if ps.Mail != nil {
		if err := resources.CheckMailAccount(*ps.Mail); err != nil {
			return nil, err
		}
	}
	for _, s := range ps.Shares {
		if err := resources.CheckShare(s); err != nil {
			return nil, err
		}
	}
	for _, s := range append(append([]resources.SessionScript{}, ps.Login...), ps.Logout...) {
		if err := resources.CheckSessionScript(s); err != nil {
			return nil, err
		}
	}
	return &ps, nil
}

// Run applies the person's settings at login ("start") or logout ("stop").
func (h *SessionHelper) Run(phase string) ([]SessionItem, error) {
	ps, err := h.load()
	if err != nil || ps == nil {
		return nil, err
	}
	var items []SessionItem
	if phase == "start" {
		if ps.Mail != nil {
			items = append(items, h.mailAccount(ps))
		}
		items = append(items, h.shares(ps.Shares)...)
		items = append(items, h.scripts("login", ps.Login)...)
	} else {
		items = append(items, h.scripts("logout", ps.Logout)...)
	}
	if len(items) > 0 && h.report != nil {
		if len(items) > sessionMaxItems {
			items = items[:sessionMaxItems]
		}
		_ = h.report(items)
	}
	return items, nil
}

// ------------------------------------------------------------- scripts

func (h *SessionHelper) scripts(phase string, list []resources.SessionScript) []SessionItem {
	var out []SessionItem
	dir := h.runtime
	if dir == "" {
		dir = os.TempDir()
	}
	for _, s := range list {
		item := SessionItem{Phase: phase, Kind: "script", Name: s.Name, Revision: s.Revision}
		var b [8]byte
		_, _ = rand.Read(b[:])
		path := filepath.Join(dir, "lintune-"+phase+"-"+hex.EncodeToString(b[:])+".sh")
		if err := os.WriteFile(path, []byte(s.Body), 0o700); err != nil {
			item.Outcome, item.Output = "failed", err.Error()
			out = append(out, item)
			continue
		}
		limit := time.Duration(s.Timeout) * time.Second
		var output string
		var code int
		var err error
		if h.which("systemd-run") && h.runtime != "" {
			// A unit of its own in the person's service manager, which ends
			// it, and everything it started, at the time limit.
			output, code, err = h.run(limit+10*time.Second, "systemd-run", "--user", "--wait", "--pipe", "--quiet", "--collect",
				"--property=RuntimeMaxSec="+strconv.Itoa(s.Timeout), "--property=NoNewPrivileges=yes",
				"--setenv=LINTUNE_PHASE="+phase, "--", s.Interpreter, path)
		} else {
			output, code, err = h.run(limit, s.Interpreter, path)
		}
		_ = os.Remove(path)
		item.Exit = &code
		item.Output = clip(output, sessionMaxOutput)
		switch {
		case err != nil && code == 0:
			item.Outcome = "failed"
			item.Output = clip(err.Error()+"\n"+output, sessionMaxOutput)
		case code != 0:
			item.Outcome = "failed"
		default:
			item.Outcome = "done"
		}
		out = append(out, item)
	}
	return out
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}

// -------------------------------------------------------------- shares

// sharesState is what the helper added to the file manager's bookmarks, so
// that it takes away only its own.
type sharesState struct {
	Bookmarks []string `json:"bookmarks"`
}

func (h *SessionHelper) stateFile() string {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		base = filepath.Join(h.home, ".local", "state")
	}
	return filepath.Join(base, "lintune", "session.json")
}

func (h *SessionHelper) shares(list []resources.Share) []SessionItem {
	var st sharesState
	_ = readJSON(h.stateFile(), &st)
	if len(list) == 0 && len(st.Bookmarks) == 0 {
		return nil
	}
	cfg := os.Getenv("XDG_CONFIG_HOME")
	if cfg == "" {
		cfg = filepath.Join(h.home, ".config")
	}
	path := filepath.Join(cfg, "gtk-3.0", "bookmarks")
	mine := map[string]bool{}
	for _, b := range st.Bookmarks {
		mine[b] = true
	}
	var lines []string
	if data, err := os.ReadFile(path); err == nil {
		for _, l := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
			if l != "" && !mine[l] {
				lines = append(lines, l)
			}
		}
	}
	st.Bookmarks = nil
	for _, s := range list {
		line := strings.TrimSuffix(s.URL, "/") + " " + s.Name
		lines = append(lines, line)
		st.Bookmarks = append(st.Bookmarks, line)
	}
	var items []SessionItem
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err == nil {
		content := ""
		if len(lines) > 0 {
			content = strings.Join(lines, "\n") + "\n"
		}
		if err := writeAtomic(path, []byte(content), 0o600); err != nil {
			items = append(items, SessionItem{Phase: "login", Kind: "share", Name: "bookmarks", Outcome: "failed", Output: err.Error()})
		}
	}
	_ = os.MkdirAll(filepath.Dir(h.stateFile()), 0o700)
	_ = writeJSONAtomic(h.stateFile(), st, 0o600)
	for _, s := range list {
		item := SessionItem{Phase: "login", Kind: "share", Name: s.Name, Outcome: "skipped", Output: "offered in Files; it mounts when opened"}
		// Mounted now only if the person's keyring already holds the
		// credentials: with nobody to answer, gio asks for nothing.
		if h.which("gio") {
			if _, code, err := h.run(20*time.Second, "gio", "mount", s.URL); err == nil && code == 0 {
				item.Outcome, item.Output = "done", "mounted with the credentials in the keyring"
			}
		}
		items = append(items, item)
	}
	return items
}

// ---------------------------------------------------------------- mail

// The keys under which LinTune keeps the organisation's account in a
// Thunderbird profile; high numbers, so as not to meet accounts the person
// made.
const (
	tbAccount  = "account901"
	tbServer   = "server901"
	tbIdentity = "id901"
	tbSMTP     = "smtp901"
)

var userPrefRE = regexp.MustCompile(`^user_pref\("([^"]+)",\s*(.*)\);\s*$`)

// thunderbirdDir is where Thunderbird keeps its profiles: the snap's, where
// Thunderbird is a snap, as from Ubuntu 24.04, or the classic place.
func (h *SessionHelper) thunderbirdDir() string {
	if _, err := os.Stat(h.p.j("/snap/bin/thunderbird")); err == nil {
		return filepath.Join(h.home, "snap", "thunderbird", "common", ".thunderbird")
	}
	return filepath.Join(h.home, ".thunderbird")
}

// thunderbirdProfile finds the default profile, making one if there is none.
func (h *SessionHelper) thunderbirdProfile() (string, error) {
	dir := h.thunderbirdDir()
	ini := filepath.Join(dir, "profiles.ini")
	data, err := os.ReadFile(ini)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Join(dir, "lintune.default"), 0o700); err != nil {
			return "", err
		}
		content := "[General]\nStartWithLastProfile=1\nVersion=2\n\n[Profile0]\nName=default\nIsRelative=1\nPath=lintune.default\nDefault=1\n"
		if err := writeAtomic(ini, []byte(content), 0o600); err != nil {
			return "", err
		}
		return filepath.Join(dir, "lintune.default"), nil
	} else if err != nil {
		return "", err
	}
	// The profile marked as the default, or else the first.
	type entry struct {
		path     string
		relative bool
		def      bool
	}
	var profiles []entry
	var cur *entry
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(l, "["):
			cur = nil
			if strings.HasPrefix(l, "[Profile") {
				profiles = append(profiles, entry{relative: true})
				cur = &profiles[len(profiles)-1]
			}
		case cur != nil && strings.HasPrefix(l, "Path="):
			cur.path = strings.TrimPrefix(l, "Path=")
		case cur != nil && l == "IsRelative=0":
			cur.relative = false
		case cur != nil && l == "Default=1":
			cur.def = true
		}
	}
	pick := ""
	for _, e := range profiles {
		if e.path == "" {
			continue
		}
		if pick == "" || e.def {
			pick = profilePath(dir, e.path, e.relative)
			if e.def {
				break
			}
		}
	}
	if pick == "" || strings.Contains(pick, "..") {
		return "", errors.New("Thunderbird's profiles.ini names no usable profile")
	}
	return pick, nil
}

func profilePath(dir, path string, relative bool) string {
	if relative {
		return filepath.Join(dir, path)
	}
	return path
}

// mailAccount adds the organisation's account to the person's Thunderbird
// profile, once, while Thunderbird is not running: the person may change
// it afterwards, and LinTune does not undo what they change.
func (h *SessionHelper) mailAccount(ps *PersonSession) SessionItem {
	item := SessionItem{Phase: "login", Kind: "mail", Name: ps.Mail.Label}
	profile, err := h.thunderbirdProfile()
	if err != nil {
		item.Outcome, item.Output = "failed", err.Error()
		return item
	}
	marker := filepath.Join(profile, ".lintune-mail")
	if b, err := os.ReadFile(marker); err == nil && strings.TrimSpace(string(b)) == ps.Email {
		item.Outcome, item.Output = "skipped", "already set up for "+ps.Email
		return item
	}
	if _, err := os.Lstat(filepath.Join(profile, "lock")); err == nil {
		item.Outcome, item.Output = "skipped", "Thunderbird is open; the account is added at the next sign-in"
		return item
	}
	prefsPath := filepath.Join(profile, "prefs.js")
	var lines []string
	values := map[string]string{}
	if data, err := os.ReadFile(prefsPath); err == nil {
		for _, l := range strings.Split(string(data), "\n") {
			if m := userPrefRE.FindStringSubmatch(l); m != nil {
				values[m[1]] = m[2]
			}
			lines = append(lines, l)
		}
	}
	unquote := func(v string) string {
		if s, err := strconv.Unquote(v); err == nil {
			return s
		}
		return ""
	}
	appendTo := func(key, add string) string {
		cur := unquote(values[key])
		for _, x := range strings.Split(cur, ",") {
			if strings.TrimSpace(x) == add {
				return cur
			}
		}
		if cur == "" {
			return add
		}
		return cur + "," + add
	}
	m := ps.Mail
	login := ps.Email
	if m.Login == "username" {
		login = h.user
	}
	socket := map[string]int{"ssl": 3, "starttls": 2}
	set := map[string]any{
		"mail.accountmanager.accounts":                  appendTo("mail.accountmanager.accounts", tbAccount),
		"mail.account." + tbAccount + ".identities":     tbIdentity,
		"mail.account." + tbAccount + ".server":         tbServer,
		"mail.server." + tbServer + ".type":             "imap",
		"mail.server." + tbServer + ".name":             m.Label,
		"mail.server." + tbServer + ".hostname":         m.IMAPHost,
		"mail.server." + tbServer + ".port":             m.IMAPPort,
		"mail.server." + tbServer + ".socketType":       socket[m.IMAPSecurity],
		"mail.server." + tbServer + ".authMethod":       3,
		"mail.server." + tbServer + ".userName":         login,
		"mail.server." + tbServer + ".login_at_startup": true,
		"mail.identity." + tbIdentity + ".useremail":    ps.Email,
		"mail.identity." + tbIdentity + ".fullName":     ps.Name,
		"mail.identity." + tbIdentity + ".valid":        true,
		"mail.identity." + tbIdentity + ".smtpServer":   tbSMTP,
		"mail.smtpservers":                              appendTo("mail.smtpservers", tbSMTP),
		"mail.smtpserver." + tbSMTP + ".hostname":       m.SMTPHost,
		"mail.smtpserver." + tbSMTP + ".port":           m.SMTPPort,
		"mail.smtpserver." + tbSMTP + ".try_ssl":        socket[m.SMTPSecurity],
		"mail.smtpserver." + tbSMTP + ".authMethod":     3,
		"mail.smtpserver." + tbSMTP + ".username":       login,
		"mail.smtpserver." + tbSMTP + ".description":    m.Label,
	}
	if unquote(values["mail.accountmanager.defaultaccount"]) == "" {
		set["mail.accountmanager.defaultaccount"] = tbAccount
	}
	if unquote(values["mail.smtp.defaultserver"]) == "" {
		set["mail.smtp.defaultserver"] = tbSMTP
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, l := range lines {
		if mm := userPrefRE.FindStringSubmatch(l); mm != nil {
			if _, ours := set[mm[1]]; ours {
				continue
			}
		}
		out = append(out, l)
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	if len(out) == 0 {
		out = append(out, "// Mozilla User Preferences")
	}
	for _, k := range keys {
		v, _ := json.Marshal(set[k])
		out = append(out, fmt.Sprintf("user_pref(%q, %s);", k, v))
	}
	if err := writeAtomic(prefsPath, []byte(strings.Join(out, "\n")+"\n"), 0o600); err != nil {
		item.Outcome, item.Output = "failed", err.Error()
		return item
	}
	_ = writeAtomic(marker, []byte(ps.Email+"\n"), 0o600)
	item.Outcome, item.Output = "done", "added for "+ps.Email+"; Thunderbird asks for the password once, and keeps it in its own store"
	return item
}

// ------------------------------------------------------------- reports

// reportToCompanion hands what happened to the companion service, which the
// fetcher passes on to the server. Without the service, nothing is reported.
func (h *SessionHelper) reportToCompanion(items []SessionItem) error {
	sock := os.Getenv("LINTUNE_COMPANION_SOCKET")
	if sock == "" {
		sock = h.p.CompanionSocket()
	}
	c, err := net.DialTimeout("unix", sock, 3*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	b, _ := json.Marshal(map[string]any{"op": "session-report", "report": items})
	if _, err := c.Write(append(b, '\n')); err != nil {
		return err
	}
	var a companionAnswer
	if err := json.NewDecoder(c).Decode(&a); err != nil {
		return err
	}
	if !a.OK {
		return errors.New(a.Error)
	}
	return nil
}

// sessionReport keeps what a person's session helper reports, for the
// fetcher to pass on. It is checked here, since the person could send
// anything.
func (c *Companion) sessionReport(name string, items []SessionItem) error {
	if len(items) == 0 || len(items) > sessionMaxItems {
		return errors.New("a report holds from one to twelve items")
	}
	for i, it := range items {
		switch {
		case it.Phase != "login" && it.Phase != "logout":
			return errors.New("a report's phase is login or logout")
		case it.Kind != "script" && it.Kind != "share" && it.Kind != "mail":
			return errors.New("a report's items are scripts, shares or mail")
		case it.Outcome != "done" && it.Outcome != "failed" && it.Outcome != "skipped":
			return errors.New("an item is done, failed or skipped")
		case !plainLine(it.Name, 60) || it.Revision < 0 || it.Revision > 1_000_000:
			return errors.New("an item's name is a line of at most 60 characters")
		}
		items[i].Output = clip(it.Output, sessionMaxOutput)
	}
	// A person signing in and out while the computer is away from LinTune
	// keeps their last few reports waiting, not so many that a request for
	// help could not be queued.
	var waiting []string
	for _, r := range c.outbox(c.results()) {
		if r.User == name && r.Kind == "session" {
			waiting = append(waiting, r.ID)
		}
	}
	var replaces func(CompanionRequest) bool
	if len(waiting) >= sessionMaxWaiting {
		oldest := waiting[0]
		replaces = func(r CompanionRequest) bool { return r.ID == oldest }
	}
	_, err := c.enqueue(CompanionRequest{User: name, Kind: "session", Report: items}, replaces)
	return err
}

func plainLine(s string, max int) bool {
	if s == "" || len(s) > max*4 || len([]rune(s)) > max {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
