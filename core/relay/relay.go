// SPDX-License-Identifier: AGPL-3.0-or-later

// Package relay is the LinTune support relay. No managed system listens on
// the network for support: when a session is opened, the system's agent
// connects out to the relay, the administrator's client connects to it from
// the other side, and the relay joins the two connections and copies bytes
// between them. What passes is the administrator's SSH connection to the
// system's own SSH server, encrypted from end to end; the relay cannot read
// it.
//
// The relay holds no credential that can open a session. It holds the roots,
// to verify the support grant each side presents, which the signing service
// signs; the transport authority's certificate, to check that the agent side
// is the system the grant names; and its own TLS certificate. Each side must
// also present the token whose SHA-256 the grant names, the agent the one
// the server gave it and the administrator the one shown to them once, so
// that the grant alone, which both sides hold, admits neither. A grant is
// used once and ends at its expiry, whatever is passing.
package relay

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pbassill/lintune/core/pki"
	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/support"
)

// Config is read from /etc/lintune/relay.json.
type Config struct {
	Listen string `json:"listen"`
	Cert   string `json:"cert"`
	Key    string `json:"key"`
	// CA is the transport authority's certificate, which issues agents'
	// client certificates.
	CA string `json:"ca"`
	// Roots is the roots file, to verify support grants.
	Roots       string `json:"roots"`
	MaxSessions int    `json:"max_sessions,omitempty"`
	// ClientWait is how long a client waits for the agent side, in seconds.
	ClientWait int `json:"client_wait,omitempty"`
}

const (
	helloTimeout = 15 * time.Second
	maxHello     = 64 * 1024
)

type waiting struct {
	conn  net.Conn
	r     *bufio.Reader
	grant *protocol.SupportGrant
	ready chan *waiting // the other side, when it arrives
	done  chan struct{}
	token string
	// peeked is closed once a side that waited has data or has gone; gone
	// only when it has gone. Nothing reads from a side until then, so that
	// noticing a hang-up never races with copying.
	peeked, gone chan struct{}
}

type slot struct {
	agent, client *waiting
	used          bool
	expires       time.Time
}

// Relay is a running relay.
type Relay struct {
	cfg   Config
	trust protocol.TrustStore
	tls   *tls.Config
	now   func() time.Time
	mu    sync.Mutex
	slots map[string]*slot
	conns atomic.Int64
	logMu sync.Mutex
	logw  io.Writer
}

// Event is one line of the relay's log.
type Event struct {
	At       time.Time `json:"at"`
	Event    string    `json:"event"`
	Session  string    `json:"session,omitempty"`
	Tenant   string    `json:"tenant,omitempty"`
	System   string    `json:"system,omitempty"`
	Side     string    `json:"side,omitempty"`
	Remote   string    `json:"remote,omitempty"`
	BytesIn  int64     `json:"bytes_to_system,omitempty"`
	BytesOut int64     `json:"bytes_from_system,omitempty"`
	Detail   string    `json:"detail,omitempty"`
}

// New loads a relay's configuration.
func New(cfg Config) (*Relay, error) {
	r := &Relay{cfg: cfg, slots: map[string]*slot{}, now: func() time.Time { return time.Now().UTC() }, logw: os.Stdout}
	if r.cfg.MaxSessions <= 0 {
		r.cfg.MaxSessions = 256
	}
	if r.cfg.ClientWait <= 0 {
		r.cfg.ClientWait = 60
	}
	b, err := os.ReadFile(cfg.Roots)
	if err != nil {
		return nil, fmt.Errorf("roots: %w", err)
	}
	// The roots file is a list of roots, or an object holding one.
	if err := json.Unmarshal(b, &r.trust.Roots); err != nil {
		var wrapped protocol.TrustStore
		if err2 := json.Unmarshal(b, &wrapped); err2 != nil {
			return nil, fmt.Errorf("roots: %w", err)
		}
		r.trust = wrapped
	}
	cert, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(cfg.CA)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("the transport authority's certificate could not be read")
	}
	r.tls = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.VerifyClientCertIfGiven}
	return r, nil
}

func (r *Relay) log(e Event) {
	e.At = r.now()
	b, _ := json.Marshal(e)
	r.logMu.Lock()
	defer r.logMu.Unlock()
	_, _ = r.logw.Write(append(b, '\n'))
}

// Serve accepts connections until the listener closes.
func (r *Relay) Serve(l net.Listener) error {
	tl := tls.NewListener(l, r.tls)
	go r.sweep()
	for {
		c, err := tl.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		// Each pair is two connections; a few more wait for a partner.
		if r.conns.Load() >= int64(r.cfg.MaxSessions*2+16) {
			_ = c.Close()
			continue
		}
		r.conns.Add(1)
		go func() {
			defer r.conns.Add(-1)
			r.handle(c)
		}()
	}
}

// ListenAndServe listens on the configured address.
func (r *Relay) ListenAndServe() error {
	l, err := net.Listen("tcp", r.cfg.Listen)
	if err != nil {
		return err
	}
	log.Printf("lintune-relay listening on %s", r.cfg.Listen)
	return r.Serve(l)
}

// sweep forgets used and expired grants.
func (r *Relay) sweep() {
	for range time.Tick(time.Minute) {
		r.mu.Lock()
		for id, s := range r.slots {
			if r.now().After(s.expires) {
				delete(r.slots, id)
			}
		}
		r.mu.Unlock()
	}
}

func refuse(c net.Conn, msg string) {
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, "ERR "+msg+"\n")
	_ = c.Close()
}

func (r *Relay) handle(c net.Conn) {
	remote := c.RemoteAddr().String()
	_ = c.SetDeadline(time.Now().Add(helloTimeout))
	tc := c.(*tls.Conn)
	if err := tc.Handshake(); err != nil {
		_ = c.Close()
		return
	}
	br := bufio.NewReaderSize(io.LimitReader(c, maxHello+1), 4096)
	line, err := br.ReadBytes('\n')
	if err != nil || len(line) > maxHello {
		refuse(c, "no greeting")
		return
	}
	var h support.Hello
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if err := d.Decode(&h); err != nil || (h.Side != "agent" && h.Side != "client") || len(h.Token) < 32 || len(h.Token) > 128 {
		refuse(c, "the greeting is not one the relay understands")
		return
	}
	w := &waiting{conn: c, r: bufio.NewReader(io.MultiReader(bytes.NewReader(bufferedOf(br)), c)), ready: make(chan *waiting, 1),
		done: make(chan struct{}), peeked: make(chan struct{}), gone: make(chan struct{}), token: h.Token}
	var g *protocol.SupportGrant
	if h.Side == "agent" {
		var err error
		if g, err = r.trust.VerifySupportGrant(h.Grant, "", "", r.now()); err != nil {
			r.log(Event{Event: "refused", Side: h.Side, Remote: remote, Detail: err.Error()})
			refuse(c, "the support grant does not verify")
			return
		}
		if !tokenIs(h.Token, g.AgentTokenHash) {
			r.log(Event{Event: "refused", Session: g.SessionID, System: g.SystemID, Side: h.Side, Remote: remote, Detail: "wrong token"})
			refuse(c, "the token is not the one this grant names")
			return
		}
		// The agent side is the system the grant names, by its certificate.
		state := tc.ConnectionState()
		ok := false
		if len(state.PeerCertificates) > 0 {
			for _, u := range state.PeerCertificates[0].URIs {
				ok = ok || u.String() == pki.SystemURI(g.Tenant, g.SystemID)
			}
		}
		if !ok {
			r.log(Event{Event: "refused", Session: g.SessionID, System: g.SystemID, Side: h.Side, Remote: remote, Detail: "not the system's certificate"})
			refuse(c, "the agent side must present the system's own certificate")
			return
		}
		w.grant = g
		h.Session = g.SessionID
	} else if h.Grant != nil || !protocol.ValidSystemID(h.Session) {
		refuse(c, "a client names its session and nothing more")
		return
	}

	r.mu.Lock()
	s := r.slots[h.Session]
	if s == nil {
		// A client that names a session no agent has offered is held only
		// as long as a client waits.
		s = &slot{expires: r.now().Add(time.Duration(r.cfg.ClientWait) * time.Second)}
		r.slots[h.Session] = s
	}
	if g != nil && g.NotAfter.After(s.expires) {
		s.expires = g.NotAfter
	}
	var other, turnedAway *waiting
	refusal := ""
	switch {
	case s.used:
		refusal = "this session has already been used"
	case h.Side == "agent" && s.agent != nil, h.Side == "client" && s.client != nil:
		refusal = "the " + h.Side + " side of this session is already connected"
	case h.Side == "agent" && s.client != nil:
		if tokenIs(s.client.token, g.ClientTokenHash) {
			other = s.client
		} else {
			turnedAway, s.client = s.client, nil
		}
	case h.Side == "client" && s.agent != nil:
		if tokenIs(h.Token, s.agent.grant.ClientTokenHash) {
			other = s.agent
		} else {
			refusal = "the token is not the one this session's grant names"
		}
	}
	switch {
	case refusal != "":
	case other != nil:
		s.used, s.agent, s.client = true, nil, nil
	case h.Side == "agent":
		s.agent = w
	default:
		s.client = w
	}
	r.mu.Unlock()
	if turnedAway != nil {
		r.log(Event{Event: "refused", Session: h.Session, Side: "client", Detail: "wrong token"})
		turnedAway.ready <- nil
	}
	if refusal != "" {
		r.log(Event{Event: "refused", Session: h.Session, Side: h.Side, Remote: remote, Detail: refusal})
		refuse(c, refusal)
		return
	}
	ev := Event{Event: "arrived", Session: h.Session, Side: h.Side, Remote: remote}
	if g != nil {
		ev.Tenant, ev.System = g.Tenant, g.SystemID
	}
	r.log(ev)
	if other != nil {
		close(w.peeked) // nothing waits on this side: it is read at once
		other.ready <- w
		<-w.done // the waiting side's goroutine joins the two
		return
	}
	// Wait for the other side: the agent until the grant ends, a client a
	// minute.
	wait := time.Duration(r.cfg.ClientWait) * time.Second
	if g != nil {
		wait = time.Until(g.NotAfter)
	}
	_ = c.SetDeadline(time.Time{})
	timer := time.NewTimer(wait)
	defer timer.Stop()
	go func() {
		// A side that hangs up while waiting frees its place.
		if _, err := w.r.Peek(1); err != nil {
			close(w.gone)
		}
		close(w.peeked)
	}()
	select {
	case peer := <-w.ready:
		if peer == nil {
			refuse(c, "the token is not the one this session's grant names")
			return
		}
		r.join(w, peer, h.Side)
	case <-timer.C:
		r.unwait(h.Session, h.Side, w)
		refuse(c, "the other side did not arrive in time")
	case <-w.gone:
		r.unwait(h.Session, h.Side, w)
		_ = c.Close()
	}
}

func tokenIs(token, hash string) bool {
	return subtle.ConstantTimeCompare([]byte(support.HashOf(token)), []byte(hash)) == 1
}

func (r *Relay) unwait(id, side string, w *waiting) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := r.slots[id]; s != nil {
		if side == "agent" && s.agent == w {
			s.agent = nil
		}
		if side == "client" && s.client == w {
			s.client = nil
		}
	}
}

// join copies between the two sides until either closes or the grant ends.
func (r *Relay) join(w, peer *waiting, side string) {
	defer close(peer.done)
	agent, client := w, peer
	if side == "client" {
		agent, client = peer, w
	}
	g := agent.grant
	for _, x := range []*waiting{agent, client} {
		_ = x.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(x.conn, "OK\n"); err != nil {
			_ = agent.conn.Close()
			_ = client.conn.Close()
			return
		}
		_ = x.conn.SetDeadline(time.Time{})
	}
	r.log(Event{Event: "joined", Session: g.SessionID, Tenant: g.Tenant, System: g.SystemID})
	end := time.AfterFunc(time.Until(g.NotAfter), func() {
		_ = agent.conn.Close()
		_ = client.conn.Close()
	})
	defer end.Stop()
	var toSystem, fromSystem int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-client.peeked
		toSystem, _ = io.Copy(agent.conn, client.r)
		closeWrite(agent.conn)
	}()
	go func() {
		defer wg.Done()
		<-agent.peeked
		fromSystem, _ = io.Copy(client.conn, agent.r)
		closeWrite(client.conn)
	}()
	wg.Wait()
	_ = agent.conn.Close()
	_ = client.conn.Close()
	r.log(Event{Event: "closed", Session: g.SessionID, Tenant: g.Tenant, System: g.SystemID, BytesIn: toSystem, BytesOut: fromSystem})
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*tls.Conn); ok {
		_ = tc.CloseWrite()
	}
}

// bufferedOf returns what a reader holds beyond what has been read.
func bufferedOf(br *bufio.Reader) []byte {
	b, _ := br.Peek(br.Buffered())
	return append([]byte(nil), b...)
}
