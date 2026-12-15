// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/pbassill/lintune/core/protocol"
)

// Attended support at a person's desktop. A sysadmin opens a desktop
// session in the console for one person on one workstation. The fetcher
// takes it up as it does a command-line session, but the tunnel it starts
// does not go to the relay at once: it leaves the ask in the companion's
// inbox and waits. The person's desktop companion shows the ask, naming the
// sysadmin and the reason, and nothing is shared unless the person allows
// it. If they do, the companion switches on GNOME Remote Desktop for their
// own session, view-only, with a certificate and credentials made for this
// session alone, and hands the service the port, the certificate's
// fingerprint and the credentials. The tunnel reports them to the server,
// for the sysadmin who opened the session, and only then joins the relay
// and carries the connection to the remote desktop service on the loopback
// address. The person may let the sysadmin take control, which they agree
// to separately, and may end the session at any moment; when it ends,
// however it ends, the companion switches the sharing off and clears the
// credentials.

// Desktop sessions reach GNOME Remote Desktop on one of these ports, which
// it moves along from 3389 when the first is taken.
const (
	DesktopPortLow  = 3389
	DesktopPortHigh = 3399
)

// SupportAsk is what the tunnel leaves in the companion's inbox for the
// person whose desktop a session is for.
type SupportAsk struct {
	Session  string    `json:"session"`
	Admin    string    `json:"admin"`
	Reason   string    `json:"reason"`
	User     string    `json:"user"`
	AskedAt  time.Time `json:"asked_at"`
	NotAfter time.Time `json:"not_after"`
	// Connected is set once the sysadmin has joined.
	Connected bool `json:"connected,omitempty"`
}

// SupportAnswer is the person's answer, which the service keeps for the
// tunnel.
type SupportAnswer struct {
	Session     string     `json:"session"`
	User        string     `json:"user"`
	Answer      string     `json:"answer"` // view or refused
	At          time.Time  `json:"at"`
	Port        int        `json:"port,omitempty"`
	Fingerprint string     `json:"fingerprint,omitempty"`
	Username    string     `json:"username,omitempty"`
	Password    string     `json:"password,omitempty"`
	ControlAt   *time.Time `json:"control_at,omitempty"`
	EndedAt     *time.Time `json:"ended_at,omitempty"`
}

// SupportView is what the companion is told of the person's own session.
type SupportView struct {
	SupportAsk
	Answer    string `json:"answer,omitempty"`
	Control   bool   `json:"control,omitempty"`
	Ended     bool   `json:"ended,omitempty"`
	Remaining int    `json:"remaining_seconds"`
}

// CompanionSupportAsk and CompanionSupportAnswer are one session's files.
func (p Paths) CompanionSupportAsk(id string) string {
	return filepath.Join(p.CompanionInbox(), "support-"+id+".json")
}
func (p Paths) CompanionSupportAnswer(id string) string {
	return filepath.Join(p.CompanionDir(), "support-"+id+".json")
}

var (
	fingerprintPattern = regexp.MustCompile(`^([0-9a-f]{2}:){31}[0-9a-f]{2}$`)
	rdpUserPattern     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
	rdpPasswordPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
)

// ValidSupportAnswer checks what a companion hands over before anything
// passes it on.
func ValidSupportAnswer(a SupportAnswer) error {
	switch a.Answer {
	case "refused":
		if a.Port != 0 || a.Fingerprint != "" || a.Username != "" || a.Password != "" {
			return errors.New("a refusal carries nothing else")
		}
		return nil
	case "view":
	default:
		return errors.New("the answer is to allow viewing, or to refuse")
	}
	switch {
	case a.Port < DesktopPortLow || a.Port > DesktopPortHigh:
		return fmt.Errorf("the remote desktop service listens on a port from %d to %d", DesktopPortLow, DesktopPortHigh)
	case !fingerprintPattern.MatchString(a.Fingerprint):
		return errors.New("the certificate's fingerprint is 32 pairs of hexadecimal digits, separated by colons")
	case !rdpUserPattern.MatchString(a.Username) || !rdpPasswordPattern.MatchString(a.Password):
		return errors.New("the session's credentials are not in the expected form")
	}
	return nil
}

// supportAsks are the sessions waiting at, or under way on, this person's
// desktop.
func (c *Companion) supportAsks(name string) []SupportView {
	entries, _ := filepath.Glob(filepath.Join(c.p.CompanionInbox(), "support-*.json"))
	now := c.now()
	var out []SupportView
	for _, path := range entries {
		var ask SupportAsk
		if readJSON(path, &ask) != nil || ask.User != name || !protocol.ValidSystemID(ask.Session) || !now.Before(ask.NotAfter) {
			continue
		}
		v := SupportView{SupportAsk: ask, Remaining: int(ask.NotAfter.Sub(now) / time.Second)}
		var a SupportAnswer
		if readJSON(c.p.CompanionSupportAnswer(ask.Session), &a) == nil && a.User == name {
			v.Answer, v.Control, v.Ended = a.Answer, a.ControlAt != nil, a.EndedAt != nil
		}
		out = append(out, v)
	}
	return out
}

// tidySupport removes the answers to sessions that have gone, with the
// credentials in them.
func (c *Companion) tidySupport() {
	entries, _ := filepath.Glob(filepath.Join(c.p.CompanionDir(), "support-*.json"))
	for _, path := range entries {
		id := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), "support-"), ".json")
		var ask SupportAsk
		if readJSON(c.p.CompanionSupportAsk(id), &ask) != nil || !c.now().Before(ask.NotAfter) {
			_ = os.Remove(path)
		}
	}
}

// supportFor finds the named person's session, which must still be open.
func (c *Companion) supportFor(name, id string) (*SupportAsk, *SupportAnswer, error) {
	if !protocol.ValidSystemID(id) {
		return nil, nil, errors.New("not a session")
	}
	var ask SupportAsk
	if readJSON(c.p.CompanionSupportAsk(id), &ask) != nil || ask.User != name || !c.now().Before(ask.NotAfter) {
		return nil, nil, errors.New("no session is waiting for you with that reference; it may have ended")
	}
	var a SupportAnswer
	if readJSON(c.p.CompanionSupportAnswer(id), &a) != nil {
		return &ask, nil, nil
	}
	return &ask, &a, nil
}

// answerSupport records the person's answer, which is given once.
func (c *Companion) answerSupport(name string, ask companionAsk) error {
	_, prior, err := c.supportFor(name, ask.Session)
	if err != nil {
		return err
	}
	if prior != nil {
		return errors.New("you have already answered this session")
	}
	a := SupportAnswer{Session: ask.Session, User: name, Answer: ask.Answer, At: c.now(), Port: ask.Port,
		Fingerprint: strings.ToLower(ask.Fingerprint), Username: ask.Username, Password: ask.Password}
	if err := ValidSupportAnswer(a); err != nil {
		return err
	}
	return writeJSONAtomic(c.p.CompanionSupportAnswer(ask.Session), a, 0o640)
}

// changeSupport records the person letting the sysadmin take control, or
// ending the session.
func (c *Companion) changeSupport(name, id, what string) error {
	_, a, err := c.supportFor(name, id)
	if err != nil {
		return err
	}
	now := c.now()
	switch {
	case a == nil && what == "end":
		// Ending before answering is a refusal.
		a = &SupportAnswer{Session: id, User: name, Answer: "refused", At: now}
		return writeJSONAtomic(c.p.CompanionSupportAnswer(id), a, 0o640)
	case a == nil || a.Answer != "view":
		return errors.New("you have not allowed this session")
	case a.EndedAt != nil:
		return errors.New("this session has ended")
	case what == "control":
		if a.ControlAt == nil {
			a.ControlAt = &now
		}
	default:
		a.EndedAt = &now
		a.Password = ""
	}
	return writeJSONAtomic(c.p.CompanionSupportAnswer(id), a, 0o640)
}

// desktopWatch is the tunnel's side of a desktop session: it leaves the ask
// for the person, waits for their answer, and follows what they do after.
type desktopWatch struct {
	p      Paths
	id     string
	g      *protocol.SupportGrant
	report func(event string, extra map[string]any)
	status func() string
	now    func() time.Time
	sleep  func(time.Duration)

	ask     SupportAsk
	control bool
	ended   bool
}

// errNotAllowed is the end of a session the person did not allow.
var errNotAllowed = errors.New("the session was not allowed")

func (d *desktopWatch) answer() *SupportAnswer {
	var a SupportAnswer
	if readJSON(d.p.CompanionSupportAnswer(d.id), &a) != nil || a.Session != d.id || a.User != d.g.User {
		return nil
	}
	return &a
}

// consent leaves the ask and waits for the person's answer, until the grant
// expires or the session is ended in the console.
func (d *desktopWatch) consent() (*SupportAnswer, error) {
	d.ask = SupportAsk{Session: d.id, Admin: d.g.Admin, Reason: d.g.Reason, User: d.g.User, AskedAt: d.now(), NotAfter: d.g.NotAfter}
	if err := os.MkdirAll(d.p.CompanionInbox(), 0o2750); err != nil {
		return nil, err
	}
	if err := writeJSONAtomic(d.p.CompanionSupportAsk(d.id), d.ask, 0o640); err != nil {
		d.report("failed", map[string]any{"detail": "the ask could not be left for the desktop companion: " + err.Error()})
		return nil, err
	}
	d.report("asking", nil)
	for i := 0; ; i++ {
		if a := d.answer(); a != nil {
			if a.Answer == "refused" || a.EndedAt != nil {
				d.report("refused", nil)
				return nil, errNotAllowed
			}
			if err := ValidSupportAnswer(*a); err != nil {
				d.report("failed", map[string]any{"detail": "the desktop companion's answer: " + err.Error()})
				return nil, err
			}
			d.report("consent", map[string]any{"port": a.Port, "fingerprint": a.Fingerprint, "username": a.Username, "password": a.Password})
			d.control = a.ControlAt != nil
			if d.control {
				d.report("control", nil)
			}
			return a, nil
		}
		if !d.now().Before(d.g.NotAfter) {
			return nil, errors.New("nobody answered before the session expired")
		}
		if i%15 == 14 {
			if st := d.status(); st != "" && st != "granted" {
				return nil, errors.New("the session was ended in the console")
			}
		}
		d.sleep(2 * time.Second)
	}
}

// connected tells the companion that the sysadmin has joined.
func (d *desktopWatch) connected() {
	d.ask.Connected = true
	_ = writeJSONAtomic(d.p.CompanionSupportAsk(d.id), d.ask, 0o640)
}

// watch reports the person's letting the sysadmin take control, and says
// whether they have ended the session.
func (d *desktopWatch) watch() bool {
	a := d.answer()
	if a == nil {
		return true
	}
	if a.ControlAt != nil && !d.control {
		d.control = true
		d.report("control", nil)
	}
	if a.EndedAt != nil && !d.ended {
		d.ended = true
		return true
	}
	return d.ended
}

// close takes the ask away, which tells the companion to switch sharing off.
func (d *desktopWatch) close() {
	_ = os.Remove(d.p.CompanionSupportAsk(d.id))
}
