// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
)

// fakeCUPS answers lpstat and lpadmin as the scheduler would.
type fakeCUPS struct {
	queues map[string]string
	def    string
	calls  []string
	refuse string
}

func (c *fakeCUPS) run(stdin, name string, args ...string) (string, error) {
	cmd := name + " " + strings.Join(args, " ")
	c.calls = append(c.calls, cmd)
	switch {
	case cmd == "lpstat -v":
		if len(c.queues) == 0 {
			return "lpstat: No destinations added.", errors.New("exit status 1")
		}
		var lines []string
		for n, u := range c.queues {
			lines = append(lines, "device for "+n+": "+u)
		}
		sort.Strings(lines)
		return strings.Join(lines, "\n") + "\n", nil
	case cmd == "lpstat -d":
		if c.def == "" {
			return "no system default destination\n", nil
		}
		return "system default destination: " + c.def + "\n", nil
	case name == "lpadmin" && c.refuse != "" && args[0] == "-p" && strings.Contains(cmd, c.refuse):
		// The scheduler makes the queue, then fails to reach the printer
		// for its description, and the half-made queue stays.
		for i, a := range args {
			if a == "-v" {
				c.queues[args[1]] = args[i+1]
			}
		}
		return "lpadmin: Unable to connect to printer.", errors.New("exit status 1")
	case name == "lpadmin" && args[0] == "-p":
		for i, a := range args {
			if a == "-v" {
				c.queues[args[1]] = args[i+1]
			}
		}
	case name == "lpadmin" && args[0] == "-x":
		delete(c.queues, args[1])
	case name == "lpadmin" && args[0] == "-d":
		c.def = args[1]
	}
	return "", nil
}

func printersRes(t *testing.T, p resources.Printers) protocol.Resource {
	data, _ := json.Marshal(p)
	return protocol.Resource{Kind: resources.KindPrinters, ID: "cups", Spec: data}
}

func queueOutcomes(rs []ResourceResult) map[string]string {
	m := map[string]string{}
	for _, r := range rs {
		m[r.ID] = r.Outcome + ": " + r.Detail
	}
	return m
}

func TestPrintQueues(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"var/lib/lintune/applier", "usr/sbin"} {
		_ = os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	clock := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	cups := &fakeCUPS{queues: map[string]string{"Home-Inkjet": "ipp://192.168.1.20/ipp/print"}}
	a := &Applier{p: Paths{Root: root}, runner: cups.run, now: func() time.Time { return clock }}

	finance := resources.PrintQueue{Name: "Finance", Description: "Finance, second floor", Location: "Duxford", URI: "ipps://printer-2.acme.example/ipp/print", Driver: "everywhere"}
	plotter := resources.PrintQueue{Name: "Plotter", URI: "socket://10.0.4.20:9100", Driver: "drv:///hpcups.drv/hp-designjet_t230.ppd"}
	list := []protocol.Resource{printersRes(t, resources.Printers{Queues: []resources.PrintQueue{finance, plotter}, Default: "Finance"})}

	// Without CUPS, every queue says so.
	if got := queueOutcomes(a.printersTick(1, list, true)); !strings.Contains(got["Finance"], "CUPS is not installed") {
		t.Fatalf("without CUPS: %v", got)
	}
	write(t, root, "usr/sbin/lpadmin", "", 0o755)

	got := queueOutcomes(a.printersTick(2, list, true))
	if !strings.HasPrefix(got["Finance"], "changed: added") || !strings.HasPrefix(got["Plotter"], "changed: added") || cups.def != "Finance" || got["(default)"] != "changed: Finance is the default printer" {
		t.Fatalf("added: %v, default %q", got, cups.def)
	}
	want := "lpadmin -p Finance -E -v ipps://printer-2.acme.example/ipp/print -m everywhere -o printer-is-shared=false -D Finance, second floor -L Duxford"
	found := false
	for _, c := range cups.calls {
		found = found || c == want
	}
	if !found {
		t.Errorf("the queue was not made as it should be: %v", cups.calls)
	}

	// Nothing to do when nothing has changed; a queue removed by hand comes back.
	cups.calls = nil
	if got := queueOutcomes(a.printersTick(3, list, true)); got["Finance"] != "unchanged: ipps://printer-2.acme.example/ipp/print" {
		t.Errorf("unchanged: %v", got)
	}
	for _, c := range cups.calls {
		if strings.HasPrefix(c, "lpadmin") {
			t.Errorf("CUPS was changed for nothing: %s", c)
		}
	}
	delete(cups.queues, "Plotter")
	if got := a.printersTick(0, nil, false); len(got) != 0 {
		t.Errorf("checked before its time: %v", got)
	}
	clock = clock.Add(6 * time.Minute)
	if got := queueOutcomes(a.printersTick(0, nil, false)); !strings.HasPrefix(got["Plotter"], "changed: added") || len(got) != 1 {
		t.Errorf("a queue removed by hand: %v", got)
	}

	// A refusal is reported and the queue tried again; the others carry on.
	cups.refuse = "Reception"
	reception := resources.PrintQueue{Name: "Reception", URI: "ipp://reception.acme.example/ipp/print", Driver: "everywhere"}
	list = []protocol.Resource{printersRes(t, resources.Printers{Queues: []resources.PrintQueue{finance, reception}, Default: "Finance"})}
	got = queueOutcomes(a.printersTick(4, list, true))
	if !strings.Contains(got["Reception"], "failed: CUPS refused the queue: lpadmin: Unable to connect") || got["Plotter"] != "changed: removed" {
		t.Errorf("refusal and removal: %v", got)
	}
	if _, ok := cups.queues["Plotter"]; ok {
		t.Error("a queue no longer assigned was kept")
	}
	if _, ok := cups.queues["Reception"]; ok {
		t.Error("the half-made queue CUPS left behind was kept")
	}

	// Withdrawn altogether: LinTune's queues go, the one added by hand stays.
	cups.refuse = ""
	got = queueOutcomes(a.printersTick(5, nil, true))
	if got["Finance"] != "changed: removed" || cups.queues["Home-Inkjet"] == "" || len(cups.queues) != 1 {
		t.Errorf("withdrawal: %v, left %v", got, cups.queues)
	}
	if got := a.printersTick(6, nil, true); len(got) != 0 {
		t.Errorf("nothing left to do, yet: %v", got)
	}
}
