// SPDX-License-Identifier: Apache-2.0

// Command lintune shows the state of the LinTune agent on this machine.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/pbassill/lintune/core/agent"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] == "status" {
		os.Exit(status())
	}
	if os.Args[1] == "version" {
		fmt.Println(agent.Version)
		return
	}
	fmt.Fprintln(os.Stderr, "usage: lintune status|version")
	os.Exit(2)
}

func when(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC") + fmt.Sprintf(" (%s ago)", time.Since(t).Round(time.Second))
}

func status() int {
	p := agent.DefaultPaths()
	var cfg agent.AgentConfig
	b, err := os.ReadFile(p.AgentConfig())
	if err != nil {
		fmt.Println("This system is not enrolled in LinTune.")
		return 1
	}
	_ = json.Unmarshal(b, &cfg)
	fmt.Printf("System:        %s\nTenant:        %s\nServer:        %s\n", cfg.SystemID, cfg.Tenant, cfg.ServerURL)

	var st agent.FetcherStatus
	if b, err := os.ReadFile(p.FetcherStatus()); err == nil && json.Unmarshal(b, &st) == nil {
		fmt.Printf("Status:        %s\n", st.ServerStatus)
		fmt.Printf("Last check-in: %s\n", when(st.LastHeartbeat))
		fmt.Printf("Policy:        generation %d received, %d current on the server\n", st.SpooledGeneration, st.TargetGeneration)
		fmt.Printf("Inventory:     last sent %s\n", when(st.LastInventory))
		fmt.Printf("Certificate:   expires %s\n", st.CertificateExpiry.UTC().Format("2006-01-02"))
		if st.LastError != "" {
			fmt.Printf("Last error:    %s at %s\n", st.LastError, st.LastErrorAt.UTC().Format(time.RFC3339))
		}
	} else {
		fmt.Println("Status:        the fetcher has not run yet")
	}
	var ap struct {
		AppliedGeneration uint64    `json:"applied_generation"`
		AppliedAt         time.Time `json:"applied_at"`
	}
	if b, err := os.ReadFile(p.ApplierStatus()); err == nil && json.Unmarshal(b, &ap) == nil {
		fmt.Printf("Applied:       generation %d at %s\n", ap.AppliedGeneration, when(ap.AppliedAt))
	}
	fmt.Printf("Agent:         %s\n", agent.Version)
	return 0
}
