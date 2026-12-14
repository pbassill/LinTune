// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/pbassill/lintune/core/protocol"
	"github.com/pbassill/lintune/core/resources"
)

// Print queues are kept in CUPS through lpadmin, which talks to the
// scheduler over its local socket: the applier needs no network for this,
// even for a driverless printer, whose description the scheduler fetches
// itself. Only queues LinTune made are ever changed or removed, so a printer
// someone added by hand, or one the desktop found, is left alone.

const printerInterval = 5 * time.Minute

type printersState struct {
	// Desired is the resource in force, kept for the checks between manifests.
	Desired *resources.Printers `json:"desired,omitempty"`
	// Queues are the queues LinTune made, with a digest of how it made them.
	Queues    map[string]string `json:"queues"`
	Default   string            `json:"default,omitempty"`
	CheckedAt time.Time         `json:"checked_at"`
}

func (p Paths) PrintersState() string { return filepath.Join(p.ApplierDir(), "printers.json") }

func queueDigest(q resources.PrintQueue) string {
	data, _ := json.Marshal(q)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// cupsQueues lists the queues CUPS has, with their addresses, and its
// default destination.
func (a *Applier) cupsQueues() (map[string]string, string, error) {
	out, err := a.runner("", "lpstat", "-v")
	queues := map[string]string{}
	if err != nil && !strings.Contains(out, "No destinations added") {
		return nil, "", fmt.Errorf("CUPS did not answer: %s", oneLine(out, err))
	}
	for _, l := range strings.Split(out, "\n") {
		// device for NAME: URI
		rest, ok := strings.CutPrefix(strings.TrimSpace(l), "device for ")
		if !ok {
			continue
		}
		if name, uri, ok := strings.Cut(rest, ": "); ok {
			queues[name] = uri
		}
	}
	def := ""
	if out, err := a.runner("", "lpstat", "-d"); err == nil {
		if v, ok := strings.CutPrefix(strings.TrimSpace(out), "system default destination: "); ok {
			def = strings.TrimSpace(v)
		}
	}
	return queues, def, nil
}

func (a *Applier) printersTick(gen uint64, list []protocol.Resource, fresh bool) []ResourceResult {
	var st printersState
	_ = readJSON(a.p.PrintersState(), &st)
	if st.Queues == nil {
		st.Queues = map[string]string{}
	}
	if fresh {
		st.Desired = nil
		for _, r := range list {
			if r.Kind != resources.KindPrinters {
				continue
			}
			if v, err := resources.Validate(r.Kind, r.ID, r.Spec); err == nil {
				p := v.(resources.Printers)
				st.Desired = &p
			}
		}
	} else if (st.Desired == nil && len(st.Queues) == 0) || a.now().Sub(st.CheckedAt) < printerInterval {
		return nil
	}
	if st.Desired == nil && len(st.Queues) == 0 {
		return nil
	}
	var out []ResourceResult
	result := func(id, outcome, detail string) {
		if fresh || outcome != "unchanged" {
			out = append(out, ResourceResult{Kind: "printer", ID: id, Outcome: outcome, Detail: detail})
		}
	}
	st.CheckedAt = a.now()
	defer func() { _ = writeJSONAtomic(a.p.PrintersState(), st, 0o600) }()

	if _, err := os.Stat(filepath.Join(a.p.Root, "usr/sbin/lpadmin")); err != nil {
		if st.Desired != nil {
			for _, q := range st.Desired.Queues {
				result(q.Name, "failed", "CUPS is not installed here: deploy cups, or let the role's applications install it")
			}
		}
		return out
	}
	have, def, err := a.cupsQueues()
	if err != nil {
		if st.Desired != nil {
			for _, q := range st.Desired.Queues {
				result(q.Name, "failed", err.Error())
			}
		}
		return out
	}

	want := map[string]bool{}
	if st.Desired != nil {
		for _, q := range st.Desired.Queues {
			want[q.Name] = true
			d := queueDigest(q)
			if st.Queues[q.Name] == d && have[q.Name] == q.URI {
				result(q.Name, "unchanged", q.URI)
				continue
			}
			args := []string{"-p", q.Name, "-E", "-v", q.URI, "-m", q.Driver, "-o", "printer-is-shared=false"}
			if q.Description != "" {
				args = append(args, "-D", q.Description)
			}
			if q.Location != "" {
				args = append(args, "-L", q.Location)
			}
			if o, err := a.runner("", "lpadmin", args...); err != nil {
				// lpadmin makes a new queue before it sets the driver, so
				// a refusal can leave half a queue behind: take it away
				// rather than leave a printer that cannot print.
				if _, existed := have[q.Name]; !existed {
					_, _ = a.runner("", "lpadmin", "-x", q.Name)
				}
				result(q.Name, "failed", "CUPS refused the queue: "+oneLine(o, err))
				continue
			}
			st.Queues[q.Name] = d
			if _, existed := have[q.Name]; existed {
				result(q.Name, "changed", "updated: "+q.URI)
			} else {
				result(q.Name, "changed", "added: "+q.URI)
			}
		}
	}

	// Queues LinTune made that are no longer assigned.
	names := make([]string, 0, len(st.Queues))
	for n := range st.Queues {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if want[n] {
			continue
		}
		if _, ok := have[n]; ok {
			if o, err := a.runner("", "lpadmin", "-x", n); err != nil {
				result(n, "failed", "CUPS would not remove the queue: "+oneLine(o, err))
				continue
			}
			result(n, "changed", "removed")
		}
		delete(st.Queues, n)
	}

	// The default printer, set only to a queue LinTune made and only while
	// it is assigned; withdrawing it leaves the choice to the system.
	if st.Desired != nil && st.Desired.Default != "" && st.Queues[st.Desired.Default] != "" && def != st.Desired.Default {
		if o, err := a.runner("", "lpadmin", "-d", st.Desired.Default); err != nil {
			result("(default)", "failed", "CUPS would not make "+st.Desired.Default+" the default: "+oneLine(o, err))
		} else {
			st.Default = st.Desired.Default
			result("(default)", "changed", st.Desired.Default+" is the default printer")
		}
	}
	if st.Desired == nil {
		st.Default = ""
	}
	return out
}
