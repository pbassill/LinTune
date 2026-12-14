// SPDX-License-Identifier: Apache-2.0

// Command lintune shows the state of the LinTune agent on this machine.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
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
	if os.Args[1] == "disk" {
		os.Exit(disk(os.Args[2:]))
	}
	if os.Args[1] == "support" {
		os.Exit(supportCmd(os.Args[2:]))
	}
	fmt.Fprintln(os.Stderr, "usage: lintune status|version|disk|support")
	os.Exit(2)
}

const diskUsage = `usage: lintune disk status
       sudo lintune disk handover DEVICE [--passphrase-file FILE]

handover gives LinTune its own key slot on an encrypted volume, using a
passphrase or key that opens it now, so that LinTune can keep its recovery
key in escrow and bind it to the TPM as policy asks. The passphrase is not
kept, and its key slot is left in place.`

func disk(args []string) int {
	p := agent.DefaultPaths()
	if len(args) == 0 || args[0] == "status" {
		var rep agent.DisksReport
		b, err := os.ReadFile(p.DisksReport())
		if err != nil || json.Unmarshal(b, &rep) != nil {
			fmt.Println("The agent has not reported on the disks yet.")
			return 1
		}
		for _, v := range rep.Volumes {
			fmt.Printf("%s  %s  %s\n", v.Device, v.UUID, strings.ReplaceAll(v.State, "_", " "))
			if len(v.Mounts) > 0 {
				fmt.Printf("    mounted at %s\n", strings.Join(v.Mounts, ", "))
			}
			if v.RecoverySlot > 0 {
				fmt.Printf("    recovery key in slot %d, in escrow: %v\n", v.RecoverySlot, v.RecoveryInEscrow)
			}
			fmt.Printf("    TPM: %s %s\n", strings.ReplaceAll(v.TPM, "_", " "), v.TPMDetail)
			if v.Detail != "" {
				fmt.Printf("    %s\n", v.Detail)
			}
		}
		for _, u := range rep.Unencrypted {
			fmt.Printf("%s  %s  not encrypted\n", u.Device, u.Mount)
		}
		return 0
	}
	if args[0] != "handover" || len(args) < 2 {
		fmt.Fprintln(os.Stderr, diskUsage)
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "handover changes the volume's key slots: run it with sudo")
		return 1
	}
	device := args[1]
	var secret []byte
	switch {
	case len(args) == 4 && args[2] == "--passphrase-file":
		b, err := os.ReadFile(args[3])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		secret = []byte(strings.TrimRight(string(b), "\r\n"))
	case len(args) == 2:
		fmt.Fprintf(os.Stderr, "A passphrase or recovery key that opens %s: ", device)
		s, err := readHidden()
		fmt.Fprintln(os.Stderr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		secret = []byte(s)
	default:
		fmt.Fprintln(os.Stderr, diskUsage)
		return 2
	}
	uuid, slot, err := agent.HandOver(p, device, secret)
	for i := range secret {
		secret[i] = 0
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "handover failed:", err)
		return 1
	}
	fmt.Printf("LinTune now holds key slot %d of volume %s. The agent will add its recovery key\nand report the volume within a minute.\n", slot, uuid)
	return 0
}

// readHidden reads a line from the terminal without showing it.
func readHidden() (string, error) {
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return "", err
	}
	defer tty.Close()
	stty := func(arg string) { c := exec.Command("stty", arg); c.Stdin = tty; _ = c.Run() }
	stty("-echo")
	defer stty("echo")
	line, err := bufio.NewReader(tty).ReadString('\n')
	return strings.TrimRight(line, "\r\n"), err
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
	var apps agent.AppConfigReport
	if b, err := os.ReadFile(p.AppConfigReport()); err == nil && json.Unmarshal(b, &apps) == nil && len(apps.Apps) > 0 {
		for i, a := range apps.Apps {
			label := "Applications:"
			if i > 0 {
				label = ""
			}
			fmt.Printf("%-14s %s: %s (%s)\n", label, a.ID, strings.ReplaceAll(a.State, "_", " "), a.Detail)
		}
	}
	var rs agent.RestartStatus
	if b, err := os.ReadFile(p.RestartStatus()); err == nil && json.Unmarshal(b, &rs) == nil && rs.Needed {
		line := "needed by " + rs.Due.UTC().Format("2006-01-02 15:04 UTC")
		if rs.Chosen != nil {
			line += ", chosen for " + rs.Chosen.UTC().Format("2006-01-02 15:04 UTC")
		}
		if rs.Planned {
			line += ", now scheduled"
		}
		fmt.Printf("Restart:       %s\n", line)
	}
	fmt.Printf("Agent:         %s\n", agent.Version)
	return 0
}
