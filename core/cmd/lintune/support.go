// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/pbassill/lintune/core/support"
)

const supportUsage = `usage: lintune support connect [--ca FILE] RELAY CODE
       lintune support forward [--ca FILE] [--listen ADDRESS] RELAY CODE

connect joins a remote support session that was opened in the LinTune
console, and carries the SSH connection over its standard input and output.
It is meant to be ssh's ProxyCommand:

  ssh -o ProxyCommand='lintune support connect relay.example.org:8446 CODE' \
      -o HostKeyAlias=HOSTNAME you-adm@HOSTNAME

The code is shown once, when the session is opened. The relay is trusted
through LinTune's certificate authority, /etc/lintune/ca.pem on a machine
LinTune manages, or the file given with --ca.

forward joins a session at a person's desktop, once they have allowed it.
It listens on a loopback address, 127.0.0.1:3390 unless --listen says
otherwise, for one connection from your remote desktop client, which it
carries to the person's screen:

  lintune support forward relay.example.org:8446 CODE &
  xfreerdp /v:127.0.0.1:3390 /u:USER /p:PASSWORD \
      /cert:fingerprint:sha256:FINGERPRINT

The console shows the user name, password and certificate fingerprint the
person's computer made for the session, once they allow it. The session
carries one connection: if the client disconnects, open a new session.`

// stdio is standard input and output as one connection.
type stdio struct{}

func (stdio) Read(p []byte) (int, error)  { return os.Stdin.Read(p) }
func (stdio) Write(p []byte) (int, error) { return os.Stdout.Write(p) }
func (stdio) Close() error                { return os.Stdout.Close() }
func (stdio) CloseWrite() error           { return os.Stdout.Close() }

func supportCmd(args []string) int {
	if len(args) == 0 || (args[0] != "connect" && args[0] != "forward") {
		fmt.Fprintln(os.Stderr, supportUsage)
		return 2
	}
	fs := flag.NewFlagSet("support "+args[0], flag.ContinueOnError)
	ca := fs.String("ca", "/etc/lintune/ca.pem", "LinTune's certificate authority")
	wait := fs.Duration("wait", time.Minute, "how long to wait for the system's side")
	listen := fs.String("listen", "127.0.0.1:3390", "where forward listens for the remote desktop client")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 2 {
		fmt.Fprintln(os.Stderr, supportUsage)
		return 2
	}
	var err error
	if args[0] == "forward" {
		err = forward(fs.Arg(0), fs.Arg(1), *ca, *listen, *wait)
	} else {
		err = connect(fs.Arg(0), fs.Arg(1), *ca, *wait)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "lintune support %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

func connect(relay, code, caFile string, wait time.Duration) error {
	c, err := dialRelay(relay, code, caFile, wait)
	if err != nil {
		return err
	}
	support.Pipe(c, stdio{})
	return nil
}

// forward listens on a loopback address for one connection, and carries it
// to the session.
func forward(relay, code, caFile, listen string, wait time.Duration) error {
	if _, _, err := support.ParseClientCode(code); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return errors.New("--listen is an address and a port, such as 127.0.0.1:3390")
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return errors.New("forward listens on a loopback address only, so that nobody else can reach the session")
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Listening on %s for your remote desktop client.\n", ln.Addr())
	local, err := ln.Accept()
	ln.Close()
	if err != nil {
		return err
	}
	defer local.Close()
	c, err := dialRelay(relay, code, caFile, wait)
	if err != nil {
		return err
	}
	toSystem, fromSystem := support.Pipe(c, local.(*net.TCPConn))
	fmt.Fprintf(os.Stderr, "The session has ended (%d bytes sent, %d received).\n", toSystem, fromSystem)
	return nil
}

func dialRelay(relay, code, caFile string, wait time.Duration) (*support.Conn, error) {
	session, token, err := support.ParseClientCode(code)
	if err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(relay)
	if err != nil {
		return nil, errors.New("the relay is a host name and a port, such as relay.example.org:8446")
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("LinTune's certificate authority: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("no certificate authority could be read from " + caFile)
	}
	return support.Dial(relay, &tls.Config{RootCAs: pool, ServerName: host, MinVersion: tls.VersionTLS13},
		support.Hello{Side: "client", Session: session, Token: token}, wait)
}
