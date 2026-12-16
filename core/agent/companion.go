// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The desktop companion is the small application people see in the system
// tray. It never speaks to the server and holds no privilege: it asks this
// service, over a local socket, what the computer's state is, and leaves
// requests here. The service runs as its own unprivileged account with no
// network. It learns who is asking from the kernel (SO_PEERCRED), never from
// the request, and answers each person only about themselves.
//
// The service writes only its own directory: the outbox, which the fetcher
// reads and relays to the server, and the restart time a person chose,
// which the applier reads. It reads what the fetcher leaves for it (the
// applications offered to each person, and what became of their requests)
// and the status the fetcher and applier publish for everyone.

// CompanionDir is the service's own state: lintune-companion:lintune, 2750,
// so that the fetcher can read the outbox.
func (p Paths) CompanionDir() string { return p.j("/var/lib/lintune/companion") }

// CompanionInbox is what the fetcher leaves for the service:
// lintune:lintune-companion, 2750.
func (p Paths) CompanionInbox() string { return p.j("/var/lib/lintune/companion-in") }

func (p Paths) CompanionOutbox() string  { return filepath.Join(p.CompanionDir(), "outbox.json") }
func (p Paths) RestartChoice() string    { return filepath.Join(p.CompanionDir(), "restart-choice.json") }
func (p Paths) CompanionOffers() string  { return filepath.Join(p.CompanionInbox(), "offers.json") }
func (p Paths) CompanionResults() string { return filepath.Join(p.CompanionInbox(), "results.json") }

// RestartStatus is published by the applier for everyone to read.
func (p Paths) RestartStatus() string { return filepath.Join(p.StatusDir(), "restart.json") }

// CompanionSocket is where the service listens when systemd does not hand
// it a socket.
func (p Paths) CompanionSocket() string { return p.j("/run/lintune-companion.sock") }

// Limits on what the service will hold.
const (
	companionMaxRequest  = 32768
	companionMaxQueued   = 50
	companionMaxPerUser  = 10
	companionRequestLife = 7 * 24 * time.Hour
	companionResultLife  = 30 * 24 * time.Hour
	companionHealthyLag  = 15 * time.Minute
)

// CompanionRequest is a person's request, queued for the server.
type CompanionRequest struct {
	ID          string    `json:"id"`
	User        string    `json:"user"`
	Kind        string    `json:"kind"` // install, remove, help or key
	Application string    `json:"application_id,omitempty"`
	At          time.Time `json:"at"`
	// A request for help.
	Topic   string `json:"topic,omitempty"`
	Message string `json:"message,omitempty"`
	// A security key's sign-in credential, and the code the person will
	// type in the portal to confirm it.
	Credential string `json:"credential,omitempty"`
	Code       string `json:"code,omitempty"`
	// What the session helper did at login or logout.
	Report []SessionItem `json:"report,omitempty"`
}

// CompanionResult is what the server made of a request.
type CompanionResult struct {
	Outcome string    `json:"outcome"` // accepted or refused
	Detail  string    `json:"detail,omitempty"`
	At      time.Time `json:"at"`
	// The request it answers, filled in by the fetcher.
	User        string `json:"user,omitempty"`
	Kind        string `json:"kind,omitempty"`
	Application string `json:"application_id,omitempty"`
}

// CompanionOffer is an application a person may install on this computer.
type CompanionOffer struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Publisher   string `json:"publisher,omitempty"`
	Description string `json:"description,omitempty"`
	Kind        string `json:"kind,omitempty"`
	// State is installed or removed when the person has chosen, and empty
	// when they have not.
	State string `json:"state,omitempty"`
}

// CompanionOffers is the offers file the fetcher writes.
type CompanionOffers struct {
	FetchedAt time.Time                   `json:"fetched_at"`
	Offers    map[string][]CompanionOffer `json:"offers"`
}

// RestartStatus is whether this computer needs a restart, and by when.
type RestartStatus struct {
	Needed  bool       `json:"needed"`
	Since   time.Time  `json:"since,omitempty"`
	Due     time.Time  `json:"due,omitempty"`
	Urgent  bool       `json:"urgent,omitempty"`
	Class   string     `json:"class,omitempty"`
	Chosen  *time.Time `json:"chosen,omitempty"`
	Planned bool       `json:"planned,omitempty"`
}

// RestartChoice is the moment a person chose for a pending restart.
type RestartChoice struct {
	At       time.Time `json:"at"`
	User     string    `json:"user"`
	UID      int       `json:"uid"`
	ChosenAt time.Time `json:"chosen_at"`
}

// CompanionStatus answers "status".
type CompanionStatus struct {
	User         string         `json:"user"`
	Managed      bool           `json:"managed"`
	Hostname     string         `json:"hostname"`
	Tenant       string         `json:"tenant,omitempty"`
	ServerStatus string         `json:"server_status,omitempty"`
	LastCheckin  time.Time      `json:"last_checkin,omitempty"`
	Healthy      bool           `json:"healthy"`
	Note         string         `json:"note,omitempty"`
	AgentVersion string         `json:"agent_version,omitempty"`
	Restart      *RestartStatus `json:"restart,omitempty"`
}

// CompanionApp is one offer as a person sees it.
type CompanionApp struct {
	CompanionOffer
	// Pending is install or remove while a request waits for the server.
	Pending string `json:"pending,omitempty"`
	// Refused is the server's reason when it refused the last request.
	Refused string `json:"refused,omitempty"`
}

type companionAsk struct {
	Op          string        `json:"op"`
	Application string        `json:"application_id,omitempty"`
	At          string        `json:"at,omitempty"`
	Topic       string        `json:"topic,omitempty"`
	Message     string        `json:"message,omitempty"`
	Credential  string        `json:"credential,omitempty"`
	Session     string        `json:"session,omitempty"`
	Answer      string        `json:"answer,omitempty"`
	Port        int           `json:"port,omitempty"`
	Fingerprint string        `json:"fingerprint,omitempty"`
	Username    string        `json:"username,omitempty"`
	Password    string        `json:"password,omitempty"`
	Report      []SessionItem `json:"report,omitempty"`
}

type companionAnswer struct {
	OK        bool             `json:"ok"`
	Error     string           `json:"error,omitempty"`
	Status    *CompanionStatus `json:"status,omitempty"`
	Apps      []CompanionApp   `json:"applications,omitempty"`
	FetchedAt *time.Time       `json:"fetched_at,omitempty"`
	Queued    string           `json:"queued,omitempty"`
	Help      []HelpRequest    `json:"help,omitempty"`
	Keys      []KeyEnrolment   `json:"keys,omitempty"`
	Portal    string           `json:"portal,omitempty"`
	Code      string           `json:"code,omitempty"`
	Support   []SupportView    `json:"support,omitempty"`
}

// Companion is the local service.
type Companion struct {
	p      Paths
	now    func() time.Time
	minUID uint32
	lookup func(uid uint32) (string, error)
	host   func() (string, error)
	mu     sync.Mutex
}

// NewCompanion returns the service for this host. Only people, with a UID
// of 1000 or more, are answered.
func NewCompanion(p Paths) *Companion {
	return &Companion{p: p, now: func() time.Time { return time.Now().UTC() }, minUID: 1000, host: os.Hostname,
		lookup: func(uid uint32) (string, error) {
			u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
			if err != nil {
				return "", err
			}
			return u.Username, nil
		}}
}

// CompanionListener is the socket systemd passed, or one made at path.
func CompanionListener(path string) (*net.UnixListener, error) {
	if os.Getenv("LISTEN_PID") == strconv.Itoa(os.Getpid()) && os.Getenv("LISTEN_FDS") == "1" {
		_ = os.Unsetenv("LISTEN_PID")
		_ = os.Unsetenv("LISTEN_FDS")
		l, err := net.FileListener(os.NewFile(3, "lintune-companion.socket"))
		if err != nil {
			return nil, err
		}
		ul, ok := l.(*net.UnixListener)
		if !ok {
			return nil, errors.New("the socket systemd passed is not a Unix socket")
		}
		return ul, nil
	}
	_ = os.Remove(path)
	ul, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	// Anyone on the computer may ask; the kernel says who they are.
	return ul, os.Chmod(path, 0o666)
}

// Serve answers until ctx ends, or until nobody has asked for idle (zero:
// never), so that a socket-activated service does not linger.
func (c *Companion) Serve(ctx context.Context, ln *net.UnixListener, idle time.Duration) error {
	go func() { <-ctx.Done(); _ = ln.Close() }()
	slots := make(chan struct{}, 8)
	for {
		if idle > 0 {
			_ = ln.SetDeadline(time.Now().Add(idle))
		}
		conn, err := ln.AcceptUnix()
		if err != nil {
			var ne net.Error
			if ctx.Err() != nil || (errors.As(err, &ne) && ne.Timeout()) {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); c.handle(conn) }()
		default:
			_ = conn.Close() // too many at once
		}
	}
}

func peerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if cerr != nil {
		return 0, cerr
	}
	return cred.Uid, nil
}

func (c *Companion) handle(conn *net.UnixConn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	answer := func(a companionAnswer) {
		b, _ := json.Marshal(a)
		_, _ = conn.Write(append(b, '\n'))
	}
	uid, err := peerUID(conn)
	if err != nil {
		answer(companionAnswer{Error: "the service could not tell who is asking"})
		return
	}
	if uid < c.minUID {
		answer(companionAnswer{Error: "this service answers people signed in to this computer"})
		return
	}
	name, err := c.lookup(uid)
	if err != nil {
		answer(companionAnswer{Error: "this account is not known on this computer"})
		return
	}
	var ask companionAsk
	dec := json.NewDecoder(io.LimitReader(conn, companionMaxRequest))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ask); err != nil {
		answer(companionAnswer{Error: "the request could not be read"})
		return
	}
	answer(c.respond(name, int(uid), ask))
}

// respond handles one request from the named person; the tests call it
// directly, as they cannot choose their own UID.
func (c *Companion) respond(name string, uid int, ask companionAsk) companionAnswer {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tidySupport()
	switch ask.Op {
	case "status":
		return companionAnswer{OK: true, Status: c.status(name)}
	case "applications":
		apps, at := c.apps(name)
		return companionAnswer{OK: true, Apps: apps, FetchedAt: at}
	case "install", "remove":
		id, err := c.queue(name, ask.Op, ask.Application)
		if err != nil {
			return companionAnswer{Error: err.Error()}
		}
		return companionAnswer{OK: true, Queued: id}
	case "restart":
		if err := c.chooseRestart(name, uid, ask.At); err != nil {
			return companionAnswer{Error: err.Error()}
		}
		return companionAnswer{OK: true, Status: c.status(name)}
	case "help":
		id, err := c.askForHelp(name, ask.Topic, ask.Message)
		if err != nil {
			return companionAnswer{Error: err.Error()}
		}
		return companionAnswer{OK: true, Queued: id}
	case "requests":
		help, keys, portal := c.requests(name)
		return companionAnswer{OK: true, Help: help, Keys: keys, Portal: portal}
	case "enrol-key":
		id, code, err := c.enrolKey(name, ask.Credential)
		if err != nil {
			return companionAnswer{Error: err.Error()}
		}
		_, _, portal := c.requests(name)
		return companionAnswer{OK: true, Queued: id, Code: code, Portal: portal}
	case "session-report":
		if err := c.sessionReport(name, ask.Report); err != nil {
			return companionAnswer{Error: err.Error()}
		}
		return companionAnswer{OK: true}
	case "support":
		return companionAnswer{OK: true, Support: c.supportAsks(name)}
	case "support-answer":
		if err := c.answerSupport(name, ask); err != nil {
			return companionAnswer{Error: err.Error()}
		}
		return companionAnswer{OK: true, Support: c.supportAsks(name)}
	case "support-control", "support-end":
		if err := c.changeSupport(name, ask.Session, strings.TrimPrefix(ask.Op, "support-")); err != nil {
			return companionAnswer{Error: err.Error()}
		}
		return companionAnswer{OK: true, Support: c.supportAsks(name)}
	}
	return companionAnswer{Error: "unknown request"}
}

func (c *Companion) status(name string) *CompanionStatus {
	st := &CompanionStatus{User: name}
	st.Hostname, _ = c.host()
	var rs RestartStatus
	if readJSON(c.p.RestartStatus(), &rs) == nil && rs.Needed {
		if ch := c.choice(rs); ch != nil {
			at := ch.At
			rs.Chosen = &at
		}
		st.Restart = &rs
	}
	var fs FetcherStatus
	if err := readJSON(c.p.FetcherStatus(), &fs); err != nil {
		st.Note = "This computer is not managed by LinTune yet."
		return st
	}
	st.Managed, st.Tenant, st.ServerStatus, st.LastCheckin, st.AgentVersion = true, fs.Tenant, fs.ServerStatus, fs.LastHeartbeat, fs.AgentVersion
	now := c.now()
	switch {
	case fs.LastHeartbeat.IsZero():
		st.Note = "This computer has not reached LinTune yet."
	case fs.ServerStatus == "pending":
		st.Note = "This computer is waiting for an administrator to approve it."
	case fs.ServerStatus != "active":
		st.Note = "LinTune is not managing this computer at the moment."
	case now.Sub(fs.LastHeartbeat) > companionHealthyLag:
		st.Note = "This computer has not reached LinTune since " + fs.LastHeartbeat.UTC().Format("2 January 15:04") + " UTC. It keeps its settings meanwhile."
	default:
		st.Healthy = true
	}
	return st
}

// choice is the restart time chosen for this restart, if one was.
func (c *Companion) choice(rs RestartStatus) *RestartChoice {
	var ch RestartChoice
	if readJSON(c.p.RestartChoice(), &ch) != nil || ch.ChosenAt.Before(rs.Since) || ch.At.After(rs.Due) {
		return nil
	}
	return &ch
}

func (c *Companion) chooseRestart(name string, uid int, at string) error {
	var rs RestartStatus
	if readJSON(c.p.RestartStatus(), &rs) != nil || !rs.Needed {
		return errors.New("this computer does not need a restart")
	}
	now := c.now()
	t := now
	if at != "now" {
		var err error
		if t, err = time.Parse(time.RFC3339, at); err != nil {
			return errors.New("the time could not be read")
		}
		if t.Before(now) {
			t = now
		}
	}
	if t.After(rs.Due) {
		return fmt.Errorf("the restart is due by %s UTC; choose a time before then", rs.Due.UTC().Format("2 January 15:04"))
	}
	return writeJSONAtomic(c.p.RestartChoice(), RestartChoice{At: t.UTC().Truncate(time.Second), User: name, UID: uid, ChosenAt: now}, 0o640)
}

func (c *Companion) offers() CompanionOffers {
	var o CompanionOffers
	_ = readJSON(c.p.CompanionOffers(), &o)
	return o
}

func (c *Companion) results() map[string]CompanionResult {
	r := map[string]CompanionResult{}
	_ = readJSON(c.p.CompanionResults(), &r)
	return r
}

// outbox is the queue still waiting, without what the server has answered
// and what has waited too long.
func (c *Companion) outbox(results map[string]CompanionResult) []CompanionRequest {
	var q []CompanionRequest
	_ = readJSON(c.p.CompanionOutbox(), &q)
	keep := q[:0]
	for _, r := range q {
		if _, done := results[r.ID]; !done && c.now().Sub(r.At) < companionRequestLife {
			keep = append(keep, r)
		}
	}
	return keep
}

func (c *Companion) apps(name string) ([]CompanionApp, *time.Time) {
	o := c.offers()
	results := c.results()
	pending := map[string]string{}
	for _, r := range c.outbox(results) {
		if r.User == name {
			pending[r.Application] = r.Kind
		}
	}
	// The server's answer to each application's latest request: a refusal
	// is shown until the person asks again.
	latest := map[string]CompanionResult{}
	for _, res := range results {
		if res.User == name && res.At.After(latest[res.Application].At) {
			latest[res.Application] = res
		}
	}
	refused := map[string]string{}
	for app, res := range latest {
		if res.Outcome == "refused" && pending[app] == "" {
			refused[app] = res.Detail
		}
	}
	out := []CompanionApp{}
	for _, off := range o.Offers[name] {
		out = append(out, CompanionApp{CompanionOffer: off, Pending: pending[off.ID], Refused: refused[off.ID]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if o.FetchedAt.IsZero() {
		return out, nil
	}
	return out, &o.FetchedAt
}

func (c *Companion) queue(name, kind, app string) (string, error) {
	offered := false
	for _, off := range c.offers().Offers[name] {
		if off.ID == app {
			offered = true
			break
		}
	}
	if !offered {
		return "", errors.New("that application is not offered to you on this computer")
	}
	// A newer request replaces an older one for the same application.
	return c.enqueue(CompanionRequest{User: name, Kind: kind, Application: app}, func(r CompanionRequest) bool {
		return r.Application == app && (r.Kind == "install" || r.Kind == "remove")
	})
}

// enqueue adds a person's request to the outbox, in place of any of theirs
// that replaces says it supersedes, within the limits.
func (c *Companion) enqueue(r CompanionRequest, replaces func(CompanionRequest) bool) (string, error) {
	results := c.results()
	q := c.outbox(results)
	mine := 0
	keep := q[:0]
	for _, old := range q {
		if old.User == r.User && replaces != nil && replaces(old) {
			continue
		}
		if old.User == r.User {
			mine++
		}
		keep = append(keep, old)
	}
	if mine >= companionMaxPerUser || len(keep) >= companionMaxQueued {
		return "", errors.New("too many requests are waiting; try again once this computer has reached LinTune")
	}
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	r.ID, r.At = hex.EncodeToString(b[:]), c.now()
	keep = append(keep, r)
	if err := writeJSONAtomic(c.p.CompanionOutbox(), keep, 0o640); err != nil {
		log.Printf("companion: %v", err)
		return "", errors.New("the request could not be kept")
	}
	return r.ID, nil
}

// --- the fetcher's side ---

type companionSync struct {
	Requests []CompanionRequest `json:"requests"`
}

type companionSyncResponse struct {
	Results map[string]CompanionResult  `json:"results"`
	Offers  map[string][]CompanionOffer `json:"offers"`
	Help    map[string][]HelpRequest    `json:"help"`
	Keys    map[string][]KeyEnrolment   `json:"keys"`
	Portal  string                      `json:"portal"`
}

// syncCompanion relays people's requests to the server, and fetches what
// each person is offered: when requests wait, when the system's policy has
// moved on, and otherwise every quarter of an hour.
func (f *Fetcher) syncCompanion() error {
	if _, err := os.Stat(f.p.CompanionInbox()); err != nil {
		return nil // the companion is not installed
	}
	results := map[string]CompanionResult{}
	_ = readJSON(f.p.CompanionResults(), &results)
	var q []CompanionRequest
	_ = readJSON(f.p.CompanionOutbox(), &q)
	waiting := []CompanionRequest{}
	for _, r := range q {
		if _, done := results[r.ID]; !done && f.now().Sub(r.At) < companionRequestLife {
			waiting = append(waiting, r)
		}
	}
	// Sooner while someone waits for an answer: a reply to a request for
	// help, or the confirmation of a key.
	every := 15 * time.Minute
	if companionAwaiting(f.p) {
		every = 5 * time.Minute
	}
	if !f.once && len(waiting) == 0 && f.state.CompanionGeneration == f.status.TargetGeneration && f.now().Sub(f.state.CompanionSynced) < every {
		return nil
	}
	var resp companionSyncResponse
	if err := f.c.do("POST", "/agent/v1/companion", companionSync{Requests: waiting}, &resp); err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == 404 {
			f.state.CompanionSynced = f.now() // a server without the companion
			return nil
		}
		return err
	}
	asked := map[string]CompanionRequest{}
	for _, r := range waiting {
		asked[r.ID] = r
	}
	for id, r := range resp.Results {
		req, ok := asked[id]
		if !ok || (r.Outcome != "accepted" && r.Outcome != "refused") {
			continue // only answers to what was asked
		}
		r.User, r.Kind, r.Application = req.User, req.Kind, req.Application
		if r.At.IsZero() {
			r.At = f.now()
		}
		if len(r.Detail) > 300 {
			r.Detail = r.Detail[:300]
		}
		results[id] = r
	}
	for id, r := range results {
		if f.now().Sub(r.At) > companionResultLife {
			delete(results, id)
		}
	}
	if err := writeJSONAtomic(f.p.CompanionResults(), results, 0o640); err != nil {
		return err
	}
	if resp.Offers == nil {
		resp.Offers = map[string][]CompanionOffer{}
	}
	if err := writeJSONAtomic(f.p.CompanionOffers(), CompanionOffers{FetchedAt: f.now(), Offers: resp.Offers}, 0o640); err != nil {
		return err
	}
	if err := writeJSONAtomic(f.p.CompanionPeople(), peopleFrom(resp, f.now()), 0o640); err != nil {
		return err
	}
	f.state.CompanionSynced, f.state.CompanionGeneration = f.now(), f.status.TargetGeneration
	return nil
}

// --- the applier's side ---

// readRestartChoice reads the time a person chose, refusing a link: the
// file is written by an unprivileged account and read here as root.
func (a *Applier) readRestartChoice() *RestartChoice {
	fd, err := syscall.Open(a.p.RestartChoice(), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), a.p.RestartChoice())
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	var ch RestartChoice
	if json.NewDecoder(io.LimitReader(f, companionMaxRequest)).Decode(&ch) != nil || ch.At.IsZero() {
		return nil
	}
	return &ch
}

// publishRestart leaves the restart state where the companion and the
// lintune command can read it, when it has changed.
func (a *Applier) publishRestart(rs RestartStatus) {
	b, _ := json.Marshal(rs)
	if string(b) == a.restartPublished {
		return
	}
	if err := writeJSONAtomic(a.p.RestartStatus(), rs, 0o644); err != nil {
		log.Printf("patching: %v", err)
		return
	}
	a.restartPublished = string(b)
}
