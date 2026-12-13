// SPDX-License-Identifier: AGPL-3.0-or-later

// lintune-relay joins the two sides of a remote support session: the
// system's agent, which connects out, and the administrator's client. See
// package relay.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/pbassill/lintune/core/relay"
)

func main() {
	path := flag.String("config", "/etc/lintune/relay.json", "configuration file")
	flag.Parse()
	if os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "lintune-relay does not run as root; run it as the lintune-relay account")
		os.Exit(2)
	}
	b, err := os.ReadFile(*path)
	if err != nil {
		log.Fatal(err)
	}
	var cfg relay.Config
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&cfg); err != nil {
		log.Fatalf("%s: %v", *path, err)
	}
	r, err := relay.New(cfg)
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(r.ListenAndServe())
}
