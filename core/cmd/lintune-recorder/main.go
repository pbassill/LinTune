// SPDX-License-Identifier: AGPL-3.0-or-later

// lintune-recorder is the gate in front of LinTune's session recorder. See
// package recorder.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/pbassill/lintune/core/recorder"
)

func main() {
	path := flag.String("config", "/etc/lintune/recorder/gate.json", "configuration file")
	flag.Parse()
	if os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "lintune-recorder does not run as root; run it as the lintune-recorder account")
		os.Exit(2)
	}
	b, err := os.ReadFile(*path)
	if err != nil {
		recorder.Fatal(err)
	}
	var cfg recorder.Config
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&cfg); err != nil {
		recorder.Fatal(fmt.Errorf("%s: %w", *path, err))
	}
	g, err := recorder.New(cfg)
	if err != nil {
		recorder.Fatal(err)
	}
	recorder.Fatal(g.ListenAndServe())
}
