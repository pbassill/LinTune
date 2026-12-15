// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/support"
)

// Remote support at the command line. No managed system listens on the
// network for support. When a sysadmin opens a session in the console, the
// server has the signing service sign a grant for it, and lists the session
// in the system's next heartbeat. The fetcher fetches the grant and its
// token, verifies the grant for itself, and starts a tunnel, as the lintune
// account: the tunnel connects out to the relay and, once the relay has
// joined it to the administrator's client, to the system's own SSH server on
// the loopback address. The SSH connection inside is the administrator's
// own, made with their security key and LinTune certificate, and is
// encrypted from end to end. The tunnel ends when either side closes, when
// the session is ended in the console, or when the grant expires.
//
// The applier, which verifies the grant again, starts the SSH server if it
// is not running, as on a workstation, and stops it again when no grant is
// in force.

// SSHPort is the port of the system's own SSH server.
const SSHPort = 22

// supportFile is what the fetcher keeps for a session: the grant, and the
// token the agent side presents. Only the lintune account can read it.
type supportFile struct {
	Grant *protocol.SignedSupportGrant `json:"grant"`
	Token string                       `json:"token"`
}

type supportAccept struct {
	Grant *protocol.SignedSupportGrant `json:"grant"`
	Token string                       `json:"token"`
}

// SupportDir is where the fetcher keeps sessions; SupportSpool where it
// leaves the grants alone for the applier.
func (p Paths) SupportDir() string   { return filepath.Join(p.FetcherDir(), "support") }
func (p Paths) SupportSpool() string { return filepath.Join(p.SpoolDir(), "support") }

// SupportState is the applier's record of starting the SSH server.
func (p Paths) SupportState() string { return filepath.Join(p.ApplierDir(), "support.json") }

// startSupport takes up the sessions the server lists that have not been
// started yet.
func (f *Fetcher) startSupport(ids []string) error {
	if f.state.SupportStarted == nil {
		f.state.SupportStarted = map[string]time.Time{}
	}
	for id, at := range f.state.SupportStarted {
		if f.now().Sub(at) > protocol.MaxSupportSession+time.Hour {
			delete(f.state.SupportStarted, id)
		}
	}
	var errs []string
	for _, id := range ids {
		if !protocol.ValidSystemID(id) {
			continue
		}
		if _, done := f.state.SupportStarted[id]; done {
			continue
		}
		f.state.SupportStarted[id] = f.now()
		if err := f.takeUp(id); err != nil {
			errs = append(errs, err.Error())
			_ = f.c.do("POST", "/agent/v1/support/"+id, map[string]string{"event": "failed", "detail": firstLine(err.Error())}, nil)
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (f *Fetcher) takeUp(id string) error {
	var acc supportAccept
	if err := f.c.do("POST", "/agent/v1/support/"+id, map[string]string{"event": "accept"}, &acc); err != nil {
		return err
	}
	g, err := f.trust.VerifySupportGrant(acc.Grant, f.cfg.Tenant, f.cfg.SystemID, f.now())
	if err != nil {
		return fmt.Errorf("support session %s: %w", id, err)
	}
	if g.SessionID != id || support.HashOf(acc.Token) != g.AgentTokenHash {
		return fmt.Errorf("support session %s: the grant is for another session, or the token is not its own", id)
	}
	for _, d := range []string{f.p.SupportDir(), f.p.SupportSpool()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	if err := writeJSONAtomic(filepath.Join(f.p.SupportDir(), id+".json"), supportFile{Grant: acc.Grant, Token: acc.Token}, 0o600); err != nil {
		return err
	}
	// The applier reads the grant, which holds no secret, from the spool,
	// to start the SSH server; a desktop session needs no SSH server.
	if g.Kind == "ssh" {
		if err := os.Chmod(f.p.SupportSpool(), 0o755); err != nil {
			return err
		}
		if err := writeJSONAtomic(filepath.Join(f.p.SupportSpool(), id+".json"), acc.Grant, 0o644); err != nil {
			return err
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "support-tunnel", id)
	if f.p.Root != "" {
		cmd.Env = append(os.Environ(), "LINTUNE_ROOT="+f.p.Root)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	logf, err := os.OpenFile(filepath.Join(f.p.SupportDir(), id+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		logf.Close()
		return err
	}
	logf.Close()
	go func() { _ = cmd.Wait() }()
	log.Printf("support session %s opened by %s: tunnel started", id, g.Admin)
	return nil
}

// SupportTunnel is the system's side of one session. It runs as the lintune
// account, apart from the fetcher, until the session ends.
func SupportTunnel(p Paths, id string) error {
	if os.Geteuid() == 0 {
		return errors.New("the support tunnel does not run as root")
	}
	if !protocol.ValidSystemID(id) {
		return errors.New("not a session")
	}
	c, cfg, err := clientFromDisk(p)
	if err != nil {
		return err
	}
	var store protocol.TrustStore
	if err := readJSON(p.TrustFile(), &store); err != nil {
		return err
	}
	var sf supportFile
	file := filepath.Join(p.SupportDir(), id+".json")
	if err := readJSON(file, &sf); err != nil {
		return err
	}
	defer os.Remove(file)
	report := func(event string, extra map[string]any) {
		body := map[string]any{"event": event}
		for k, v := range extra {
			body[k] = v
		}
		if err := c.do("POST", "/agent/v1/support/"+id, body, nil); err != nil {
			log.Printf("support session %s: report %s: %v", id, event, err)
		}
	}
	g, err := store.VerifySupportGrant(sf.Grant, cfg.Tenant, cfg.SystemID, time.Now().UTC())
	if err != nil {
		report("failed", map[string]any{"detail": err.Error()})
		return err
	}
	caPEM, err := os.ReadFile(p.CAFile())
	if err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(g.Relay)
	if err != nil {
		return err
	}
	kp, err := tls.LoadX509KeyPair(p.CertFile(), p.KeyFile())
	if err != nil {
		return err
	}
	tlsCfg, err := pinnedTLS(caPEM, host, &kp)
	if err != nil {
		return err
	}
	port := SSHPort
	var desk *desktopWatch
	if g.Kind == "desktop" {
		desk = &desktopWatch{p: p, id: id, g: g, report: report, status: func() string {
			var st struct {
				State string `json:"state"`
			}
			if err := c.do("POST", "/agent/v1/support/"+id, map[string]string{"event": "status"}, &st); err != nil {
				return ""
			}
			return st.State
		}, now: func() time.Time { return time.Now().UTC() }, sleep: time.Sleep}
		defer desk.close()
		a, err := desk.consent()
		if err != nil {
			log.Printf("support session %s: %v", id, err)
			return nil
		}
		port = a.Port
		log.Printf("support session %s: %s allowed %s to see their screen", id, g.User, g.Admin)
	}
	log.Printf("support session %s: waiting at the relay %s until %s", id, g.Relay, g.NotAfter.Format(time.RFC3339))
	relayConn, err := support.Dial(g.Relay, tlsCfg, support.Hello{Side: "agent", Grant: sf.Grant, Token: sf.Token}, time.Until(g.NotAfter))
	if err != nil {
		report("failed", map[string]any{"detail": "the relay: " + err.Error()})
		return err
	}
	if desk != nil && desk.watch() {
		relayConn.Close()
		return nil
	}
	local, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)), 30*time.Second)
	if err != nil {
		relayConn.Close()
		what := "the SSH server on this system"
		if desk != nil {
			what = "the remote desktop service on this workstation"
		}
		report("failed", map[string]any{"detail": what + " did not answer: " + err.Error()})
		return err
	}
	report("connected", nil)
	if desk != nil {
		desk.connected()
	}
	log.Printf("support session %s: joined; carrying the %s connection", id, map[bool]string{true: "remote desktop", false: "SSH"}[desk != nil])
	stop := make(chan struct{})
	// The session ends when the console ends it, or when the grant expires.
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		expire := time.NewTimer(time.Until(g.NotAfter))
		defer expire.Stop()
		// A desktop session also ends when the person ends it, and reports
		// their letting the sysadmin take control.
		var personC <-chan time.Time
		if desk != nil {
			pt := time.NewTicker(2 * time.Second)
			defer pt.Stop()
			personC = pt.C
		}
		for {
			select {
			case <-stop:
				return
			case <-personC:
				if desk.watch() {
					relayConn.Close()
					local.Close()
					return
				}
			case <-expire.C:
				relayConn.Close()
				local.Close()
				return
			case <-t.C:
				var st struct {
					State string `json:"state"`
				}
				if err := c.do("POST", "/agent/v1/support/"+id, map[string]string{"event": "status"}, &st); err == nil && st.State != "connected" && st.State != "granted" {
					relayConn.Close()
					local.Close()
					return
				}
			}
		}
	}()
	toSystem, fromSystem := support.Pipe(relayConn, local)
	close(stop)
	ended := map[string]any{"bytes_to_system": toSystem, "bytes_from_system": fromSystem}
	if desk != nil && desk.ended {
		ended["by"] = "person"
	}
	report("ended", ended)
	log.Printf("support session %s: ended (%d bytes in, %d out)", id, toSystem, fromSystem)
	return nil
}

// supportState is the applier's record.
type supportState struct {
	Started bool      `json:"started_by_lintune"`
	Until   time.Time `json:"until"`
}

// supportTick starts the SSH server while a support grant is in force, if
// it was not running, and stops it again once none is.
func (a *Applier) supportTick() {
	entries, err := os.ReadDir(a.p.SupportSpool())
	var st supportState
	_ = readJSON(a.p.SupportState(), &st)
	if err != nil && !st.Started {
		return
	}
	now := a.now()
	var until time.Time
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, n := range names {
		path := filepath.Join(a.p.SupportSpool(), n)
		var sg protocol.SignedSupportGrant
		if readJSON(path, &sg) != nil {
			_ = os.Remove(path)
			continue
		}
		g, err := a.trust.VerifySupportGrant(&sg, a.cfg.Tenant, a.cfg.SystemID, now)
		if err != nil || g.Kind != "ssh" {
			_ = os.Remove(path) // expired, not for this system, or not for SSH
			continue
		}
		if g.NotAfter.After(until) {
			until = g.NotAfter
		}
	}
	e := &cfgEngine{root: a.p.Root, runner: a.runner, testRun: a.settingsTestRun}
	if !e.systemd() {
		return
	}
	switch {
	case !until.IsZero() && !e.active("ssh.service"):
		if _, err := e.run("systemctl", "start", "ssh.service"); err != nil {
			log.Printf("support: could not start the SSH server: %v", err)
			return
		}
		st = supportState{Started: true, Until: until}
		log.Printf("support: started the SSH server for a support session, until %s", until.Format(time.RFC3339))
	case !until.IsZero():
		if st.Started {
			st.Until = until
		}
	case st.Started:
		if _, err := e.run("systemctl", "stop", "ssh.service", "ssh.socket"); err != nil {
			log.Printf("support: could not stop the SSH server: %v", err)
			return
		}
		log.Printf("support: no support session is in force; stopped the SSH server LinTune had started")
		st = supportState{}
	default:
		return
	}
	_ = writeJSONAtomic(a.p.SupportState(), st, 0o600)
}
