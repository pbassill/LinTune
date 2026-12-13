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

connect joins a remote support session that was opened in the LinTune
console, and carries the SSH connection over its standard input and output.
It is meant to be ssh's ProxyCommand:

  ssh -o ProxyCommand='lintune support connect relay.example.org:8446 CODE' \
      -o HostKeyAlias=HOSTNAME you-adm@HOSTNAME

The code is shown once, when the session is opened. The relay is trusted
through LinTune's certificate authority, /etc/lintune/ca.pem on a machine
LinTune manages, or the file given with --ca.`

// stdio is standard input and output as one connection.
type stdio struct{}

func (stdio) Read(p []byte) (int, error)  { return os.Stdin.Read(p) }
func (stdio) Write(p []byte) (int, error) { return os.Stdout.Write(p) }
func (stdio) Close() error                { return os.Stdout.Close() }
func (stdio) CloseWrite() error           { return os.Stdout.Close() }

func supportCmd(args []string) int {
	if len(args) == 0 || args[0] != "connect" {
		fmt.Fprintln(os.Stderr, supportUsage)
		return 2
	}
	fs := flag.NewFlagSet("support connect", flag.ContinueOnError)
	ca := fs.String("ca", "/etc/lintune/ca.pem", "LinTune's certificate authority")
	wait := fs.Duration("wait", time.Minute, "how long to wait for the system's side")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 2 {
		fmt.Fprintln(os.Stderr, supportUsage)
		return 2
	}
	if err := connect(fs.Arg(0), fs.Arg(1), *ca, *wait); err != nil {
		fmt.Fprintln(os.Stderr, "lintune support connect:", err)
		return 1
	}
	return 0
}

func connect(relay, code, caFile string, wait time.Duration) error {
	session, token, err := support.ParseClientCode(code)
	if err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(relay)
	if err != nil {
		return errors.New("the relay is a host name and a port, such as relay.example.org:8446")
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return fmt.Errorf("LinTune's certificate authority: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return errors.New("no certificate authority could be read from " + caFile)
	}
	c, err := support.Dial(relay, &tls.Config{RootCAs: pool, ServerName: host, MinVersion: tls.VersionTLS13},
		support.Hello{Side: "client", Session: session, Token: token}, wait)
	if err != nil {
		return err
	}
	support.Pipe(c, stdio{})
	return nil
}
