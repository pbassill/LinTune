// SPDX-License-Identifier: Apache-2.0

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// KindPrinters carries a system's print queues and its default printer,
// which the agent keeps in CUPS. There is one such resource, "cups".
const KindPrinters = "printers"

func init() { Order[KindPrinters] = 15 }

// MaxPrintQueues is the most queues one system is given.
const MaxPrintQueues = 50

// PrintQueue is one queue: its name in CUPS, what people see of it, the
// printer's address, and its driver: "everywhere" for a printer that speaks
// IPP Everywhere, which needs no driver, or the name of a model from a driver
// installed on the system, as lpinfo -m lists it.
type PrintQueue struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Location    string `json:"location,omitempty"`
	URI         string `json:"uri"`
	Driver      string `json:"driver"`
}

type Printers struct {
	Queues  []PrintQueue `json:"queues"`
	Default string       `json:"default,omitempty"`
}

var (
	queueNameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}$`)
	printerURIRE  = regexp.MustCompile(`^(ipps?|socket|lpd)://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._~%/:@=+-]{0,200})?$`)
	driverModelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:/._+,() -]{0,199}$`)
)

// plainText is text people see, on one line and without control characters.
func plainText(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// CheckPrintQueue checks one queue; the console applies the same rules.
func CheckPrintQueue(q PrintQueue) error {
	switch {
	case !queueNameRE.MatchString(q.Name):
		return fmt.Errorf("printer %q: the name is letters, digits, dot, dash and underscore, at most 40", q.Name)
	case !plainText(q.Description, 127) || !plainText(q.Location, 127):
		return fmt.Errorf("printer %s: the description and location are single lines of at most 127 characters", q.Name)
	case !printerURIRE.MatchString(q.URI) || strings.Contains(q.URI, ".."):
		return fmt.Errorf("printer %s: the address must be ipp://, ipps://, socket:// or lpd:// with a host name", q.Name)
	case q.Driver == "everywhere":
		if !strings.HasPrefix(q.URI, "ipp://") && !strings.HasPrefix(q.URI, "ipps://") {
			return fmt.Errorf("printer %s: a driverless printer is reached by ipp:// or ipps://", q.Name)
		}
	case !driverModelRE.MatchString(q.Driver) || strings.Contains(q.Driver, ".."):
		return fmt.Errorf("printer %s: the driver is everywhere, or a model name as lpinfo -m lists it", q.Name)
	}
	return nil
}

func validatePrinters(id string, spec json.RawMessage) (any, error) {
	if id != "cups" {
		return nil, errors.New("printers: the resource is called cups")
	}
	var p Printers
	if err := decode(spec, &p); err != nil {
		return nil, fmt.Errorf("printers: %w", err)
	}
	if len(p.Queues) > MaxPrintQueues {
		return nil, errors.New("printers: too many queues")
	}
	names := map[string]bool{}
	for _, q := range p.Queues {
		if err := CheckPrintQueue(q); err != nil {
			return nil, err
		}
		if names[strings.ToLower(q.Name)] {
			return nil, fmt.Errorf("printers: %s is named twice", q.Name)
		}
		names[strings.ToLower(q.Name)] = true
	}
	if p.Default != "" && !names[strings.ToLower(p.Default)] {
		return nil, errors.New("printers: the default is not one of the queues")
	}
	return p, nil
}
