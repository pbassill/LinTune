// SPDX-License-Identifier: Apache-2.0

// Command lintune-agent is the LinTune agent. It runs as two services:
// "fetcher", unprivileged, the only part that talks to the server; and
// "applier", privileged, with no network, acting only on verified manifests.
// "enrol" registers the system and must be run once as root.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/pbassill/lintune/core/agent"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		usage()
	}
	p := agent.DefaultPaths()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if (os.Args[1] == "fetcher" || os.Args[1] == "fetcher-once") && os.Geteuid() == 0 && p.Root == "" {
		log.Fatal("the fetcher must not run as root; it runs as the lintune account")
	}

	switch os.Args[1] {
	case "enrol", "enroll":
		fs := flag.NewFlagSet("enrol", flag.ExitOnError)
		token := fs.String("token", "", "enrolment token (or set LINTUNE_TOKEN)")
		tokenFile := fs.String("token-file", "", "file holding the enrolment token, readable only by root")
		_ = fs.Parse(os.Args[2:])
		if *token == "" && *tokenFile != "" {
			b, err := readTokenFile(*tokenFile)
			if err != nil {
				log.Fatal(err)
			}
			*token = b
		}
		if *token == "" {
			*token = os.Getenv("LINTUNE_TOKEN")
		}
		if *token == "" {
			log.Fatal("an enrolment token is required: lintune-agent enrol -token lt1....")
		}
		if os.Geteuid() != 0 && p.Root == "" {
			log.Fatal("enrolment must be run as root")
		}
		resp, err := agent.Enrol(p, *token, agent.EnrolmentFacts())
		if err != nil {
			log.Fatalf("enrolment failed: %v", err)
		}
		fmt.Printf("Enrolled as system %s in tenant %s.\n", resp.SystemID, resp.Tenant)
		if resp.Status == "pending" {
			fmt.Println("The system is waiting for an administrator to approve it in the LinTune console.")
		}
		fmt.Println("Start the agent with: systemctl enable --now lintune-fetcher lintune-applier")
	case "fetcher":
		f, err := agent.NewFetcher(p)
		if err != nil {
			log.Fatal(err)
		}
		f.Run(ctx)
	case "fetcher-once":
		f, err := agent.NewFetcher(p)
		if err != nil {
			log.Fatal(err)
		}
		if err := f.Once(); err != nil {
			log.Fatal(err)
		}
	case "companion":
		// The desktop companion's local service, as its own account.
		if os.Geteuid() == 0 && p.Root == "" {
			log.Fatal("the companion service must not run as root; it runs as the lintune-companion account")
		}
		fs := flag.NewFlagSet("companion", flag.ExitOnError)
		sock := fs.String("socket", p.CompanionSocket(), "where to listen when systemd does not pass a socket")
		idle := fs.Duration("idle", 0, "end after this long without a request (systemd starts it again on demand)")
		_ = fs.Parse(os.Args[2:])
		ln, err := agent.CompanionListener(*sock)
		if err != nil {
			log.Fatal(err)
		}
		if err := agent.NewCompanion(p).Serve(ctx, ln, *idle); err != nil {
			log.Fatal(err)
		}
	case "applier":
		a, err := agent.NewApplier(p)
		if err != nil {
			log.Fatal(err)
		}
		a.Run(ctx)
	case "applier-once":
		a, err := agent.NewApplier(p)
		if err != nil {
			log.Fatal(err)
		}
		if _, err := a.Step(); err != nil {
			log.Fatal(err)
		}
	case "software-apply":
		// Started by the applier as a short-lived systemd unit; see agent/software.go.
		if len(os.Args) != 4 || os.Geteuid() != 0 {
			log.Fatal("software-apply is run by the applier, as root, with a plan and a result path")
		}
		if err := agent.SoftwareApply(p, os.Args[2], os.Args[3]); err != nil {
			log.Fatal(err)
		}
	case "patch-apply":
		// Started by the applier as a short-lived systemd unit; see agent/patching.go.
		if len(os.Args) != 4 || os.Geteuid() != 0 {
			log.Fatal("patch-apply is run by the applier, as root, with a plan and a result path")
		}
		if err := agent.PatchApply(p, os.Args[2], os.Args[3]); err != nil {
			log.Fatal(err)
		}
	case "support-tunnel":
		// Started by the fetcher for one support session; see agent/support.go.
		if len(os.Args) != 3 {
			log.Fatal("support-tunnel is started by the fetcher, with a session")
		}
		if err := agent.SupportTunnel(p, os.Args[2]); err != nil {
			log.Fatal(err)
		}
	case "session":
		// Run as the person, at login (start) and logout (stop), by the user
		// unit lintune-session.service; see agent/session_helper.go.
		if len(os.Args) != 3 || (os.Args[2] != "start" && os.Args[2] != "stop") {
			log.Fatal("usage: lintune-agent session start|stop")
		}
		h, err := agent.NewSessionHelper(p)
		if err != nil {
			log.Fatal(err)
		}
		items, err := h.Run(os.Args[2])
		if err != nil {
			log.Fatal(err)
		}
		for _, it := range items {
			log.Printf("%s %s %s: %s", it.Phase, it.Kind, it.Name, it.Outcome)
		}
	case "version":
		fmt.Println(agent.Version)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: lintune-agent enrol|fetcher|applier|companion|session|version")
	os.Exit(2)
}

// readTokenFile reads an enrolment token from a file that no one but its
// owner can read, since the token admits machines to the estate.
func readTokenFile(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s must not be readable by group or others (mode %o)", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}
