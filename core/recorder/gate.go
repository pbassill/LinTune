// SPDX-License-Identifier: AGPL-3.0-or-later

// Package recorder is the gate in front of LinTune's session recorder.
//
// The recorder is sudo's own log server, sudo_logsrvd. Its own TLS checks a
// client's certificate against the client's host name, which a system's
// LinTune certificate does not carry: it names the system instead. The gate
// therefore takes the systems' TLS connections itself, admits only a client
// that presents a certificate from LinTune's authority naming a system, and
// carries each connection to the log server on the loopback address, which
// listens nowhere else. It logs which system connected, from where, and how
// much it sent, and never what.
package recorder

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config is the gate's configuration file.
type Config struct {
	Listen  string `json:"listen"`
	Cert    string `json:"cert"`
	Key     string `json:"key"`
	CA      string `json:"ca"`
	Backend string `json:"backend"`
	// MaxConnections bounds the connections carried at once.
	MaxConnections int `json:"max_connections,omitempty"`
}

// Event is one line of the gate's log.
type Event struct {
	At       time.Time `json:"at"`
	Event    string    `json:"event"`
	System   string    `json:"system,omitempty"`
	Remote   string    `json:"remote,omitempty"`
	BytesIn  int64     `json:"bytes_in,omitempty"`
	BytesOut int64     `json:"bytes_out,omitempty"`
	Detail   string    `json:"detail,omitempty"`
}

// Gate is a running gate.
type Gate struct {
	cfg  Config
	tls  *tls.Config
	logw io.Writer
	mu   sync.Mutex
	open atomic.Int64
}

const systemURIPrefix = "lintune://system/"

// SystemOf is the system a certificate names, as tenant/system, or "".
func SystemOf(c *x509.Certificate) string {
	for _, u := range c.URIs {
		if s, ok := strings.CutPrefix(u.String(), systemURIPrefix); ok && strings.Count(s, "/") == 1 && !strings.Contains(s, "..") {
			return s
		}
	}
	return ""
}

// New loads the gate's certificate and LinTune's authority, and checks that
// the log server it carries connections to is on the loopback address.
func New(cfg Config) (*Gate, error) {
	host, _, err := net.SplitHostPort(cfg.Backend)
	if err != nil {
		return nil, errors.New("backend: the log server's address and port, such as 127.0.0.1:30343")
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, errors.New("backend: the log server listens on the loopback address alone, where only the gate reaches it")
	}
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = 512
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
		return nil, errors.New("LinTune's certificate authority could not be read")
	}
	g := &Gate{cfg: cfg, logw: os.Stdout}
	g.tls = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || SystemOf(cs.PeerCertificates[0]) == "" {
				return errors.New("the certificate names no system")
			}
			for _, eku := range cs.PeerCertificates[0].ExtKeyUsage {
				if eku == x509.ExtKeyUsageClientAuth {
					return nil
				}
			}
			return errors.New("the certificate is not a client's")
		},
	}
	return g, nil
}

func (g *Gate) log(e Event) {
	e.At = time.Now().UTC()
	b, _ := json.Marshal(e)
	g.mu.Lock()
	defer g.mu.Unlock()
	_, _ = g.logw.Write(append(b, '\n'))
}

// Serve accepts connections until the listener closes.
func (g *Gate) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		if g.open.Load() >= int64(g.cfg.MaxConnections) {
			g.log(Event{Event: "refused", Remote: c.RemoteAddr().String(), Detail: "too many connections"})
			c.Close()
			continue
		}
		g.open.Add(1)
		go func() {
			defer g.open.Add(-1)
			g.handle(c)
		}()
	}
}

// ListenAndServe listens on the configured address.
func (g *Gate) ListenAndServe() error {
	l, err := net.Listen("tcp", g.cfg.Listen)
	if err != nil {
		return err
	}
	g.log(Event{Event: "listening", Detail: fmt.Sprintf("%s, to %s", g.cfg.Listen, g.cfg.Backend)})
	return g.Serve(l)
}

func (g *Gate) handle(raw net.Conn) {
	remote := raw.RemoteAddr().String()
	tc := tls.Server(raw, g.tls)
	defer tc.Close()
	_ = tc.SetDeadline(time.Now().Add(30 * time.Second))
	if err := tc.Handshake(); err != nil {
		g.log(Event{Event: "refused", Remote: remote, Detail: err.Error()})
		return
	}
	_ = tc.SetDeadline(time.Time{})
	system := SystemOf(tc.ConnectionState().PeerCertificates[0])
	back, err := net.DialTimeout("tcp", g.cfg.Backend, 10*time.Second)
	if err != nil {
		g.log(Event{Event: "failed", System: system, Remote: remote, Detail: "the log server: " + err.Error()})
		return
	}
	defer back.Close()
	g.log(Event{Event: "connected", System: system, Remote: remote})
	var in, out int64
	done := make(chan struct{})
	go func() {
		out, _ = io.Copy(tc, back)
		_ = tc.CloseWrite()
		close(done)
	}()
	in, _ = io.Copy(back, tc)
	if bc, ok := back.(*net.TCPConn); ok {
		_ = bc.CloseWrite()
	}
	<-done
	g.log(Event{Event: "closed", System: system, Remote: remote, BytesIn: in, BytesOut: out})
}

// Fatal is log.Fatal, for the command.
var Fatal = log.Fatal
