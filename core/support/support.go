// SPDX-License-Identifier: Apache-2.0

// Package support is what both ends of a support session need to reach the
// support relay: the greeting each side sends, and a dialler that sends it
// and waits for the relay to join the two sides. The agent uses it for the
// system's side, and "lintune support connect" for the administrator's.
package support

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"github.com/pbassill/lintune/core/protocol"
)

// Hello is the first line each side sends the relay, as JSON. The agent
// sends the grant; the administrator's client sends only the session's
// identifier, and the relay checks its token against the grant the agent
// presented.
type Hello struct {
	Side    string                       `json:"side"` // agent or client
	Grant   *protocol.SignedSupportGrant `json:"grant,omitempty"`
	Session string                       `json:"session,omitempty"`
	Token   string                       `json:"token"`
}

// ClientCode is what an administrator is given: the session and its token,
// as one string.
func ClientCode(session, token string) string { return session + "." + token }

// ParseClientCode splits what ClientCode made.
func ParseClientCode(code string) (session, token string, err error) {
	session, token, ok := strings.Cut(strings.TrimSpace(code), ".")
	if !ok || !protocol.ValidSystemID(session) || len(token) != 64 {
		return "", "", errors.New("not a support session code: it is the session, a full stop and its token")
	}
	return session, token, nil
}

// Token makes a token for one side of a session, and its SHA-256.
func Token() (token, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	token = hex.EncodeToString(b)
	return token, HashOf(token), nil
}

// HashOf is the SHA-256 of a token, as a grant names it.
func HashOf(token string) string {
	s := sha256.Sum256([]byte(token))
	return hex.EncodeToString(s[:])
}

// Conn is a joined connection: reads come through the reader, which may
// hold bytes the relay sent straight after joining.
type Conn struct {
	net.Conn
	r *bufio.Reader
}

func (c *Conn) Read(p []byte) (int, error) { return c.r.Read(p) }

// CloseWrite tells the far side nothing more will be sent.
func (c *Conn) CloseWrite() error {
	if tc, ok := c.Conn.(*tls.Conn); ok {
		return tc.CloseWrite()
	}
	return nil
}

// Dial connects to the relay, sends the greeting and waits, until wait has
// passed, for the relay to join the other side.
func Dial(addr string, cfg *tls.Config, h Hello, wait time.Duration) (*Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	c, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(h)
	if err != nil {
		c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := c.Write(append(b, '\n')); err != nil {
		c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(wait))
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil {
		c.Close()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the relay closed the connection")
		}
		return nil, err
	}
	line = strings.TrimSpace(line)
	if line != "OK" {
		c.Close()
		return nil, errors.New("the relay refused: " + strings.TrimPrefix(line, "ERR "))
	}
	_ = c.SetDeadline(time.Time{})
	return &Conn{Conn: c, r: r}, nil
}

// Pipe copies between two connections until both directions end. It
// returns the bytes copied each way.
func Pipe(a, b io.ReadWriteCloser) (aToB, bToA int64) {
	done := make(chan struct{})
	go func() {
		bToA, _ = io.Copy(a, b)
		halfClose(a)
		close(done)
	}()
	aToB, _ = io.Copy(b, a)
	halfClose(b)
	<-done
	a.Close()
	b.Close()
	return aToB, bToA
}

func halfClose(c io.ReadWriteCloser) {
	switch x := c.(type) {
	case interface{ CloseWrite() error }:
		_ = x.CloseWrite()
	default:
		_ = c.Close()
	}
}
