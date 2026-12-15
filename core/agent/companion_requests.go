// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/rand"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// People's requests through the desktop companion beyond applications: a
// request for help, which the console answers, and a security key to sign
// in to workstations with, which the person confirms in the portal before
// it counts anywhere.

// HelpTopics are what a person may ask for help with.
var HelpTopics = map[string]string{
	"working":  "Something is not working",
	"software": "Software",
	"access":   "Access or passwords",
	"device":   "A device or accessory",
	"other":    "Something else",
}

const (
	helpMaxMessage = 2000
	// keyCodeAlphabet leaves out letters and digits that are easily
	// mistaken for one another.
	keyCodeAlphabet = "ACDEFHJKMNPQRTUVWXY34679"
	keyCodeLength   = 6
)

// u2fCredentialPattern is one credential as pamu2fcfg prints it; the
// server checks the same.
var u2fCredentialPattern = regexp.MustCompile(`^[A-Za-z0-9+/=_-]{16,1000},[A-Za-z0-9+/=_-]{16,1000},(es256|eddsa|rs256),[+a-z]{0,40}$`)

// HelpRequest is a request for help as the server reports it.
type HelpRequest struct {
	ID        string    `json:"id"`
	Topic     string    `json:"topic"`
	Message   string    `json:"message"`
	Status    string    `json:"status"` // sending, open, answered or closed
	Reply     string    `json:"reply,omitempty"`
	RepliedBy string    `json:"replied_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	RepliedAt time.Time `json:"replied_at,omitempty"`
}

// KeyEnrolment is a security key enrolled from this computer.
type KeyEnrolment struct {
	ID        string    `json:"id"`
	Code      string    `json:"code"`
	State     string    `json:"state"` // sending, pending, confirmed, rejected or expired
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

// CompanionPeople is what the fetcher brings back for each person: their
// requests for help and their keys' enrolments, and where the portal is.
type CompanionPeople struct {
	FetchedAt time.Time                 `json:"fetched_at"`
	Portal    string                    `json:"portal,omitempty"`
	Help      map[string][]HelpRequest  `json:"help"`
	Keys      map[string][]KeyEnrolment `json:"keys"`
}

func (p Paths) CompanionPeople() string { return filepath.Join(p.CompanionInbox(), "people.json") }

func peopleFrom(resp companionSyncResponse, now time.Time) CompanionPeople {
	out := CompanionPeople{FetchedAt: now, Help: resp.Help, Keys: resp.Keys}
	if strings.HasPrefix(resp.Portal, "https://") && len(resp.Portal) <= 200 {
		out.Portal = resp.Portal
	}
	if out.Help == nil {
		out.Help = map[string][]HelpRequest{}
	}
	if out.Keys == nil {
		out.Keys = map[string][]KeyEnrolment{}
	}
	return out
}

// companionAwaiting reports whether anyone here waits for an answer.
func companionAwaiting(p Paths) bool {
	var pe CompanionPeople
	if readJSON(p.CompanionPeople(), &pe) != nil {
		return false
	}
	for _, hs := range pe.Help {
		for _, h := range hs {
			if h.Status == "open" {
				return true
			}
		}
	}
	for _, ks := range pe.Keys {
		for _, k := range ks {
			if k.State == "pending" {
				return true
			}
		}
	}
	return false
}

func (c *Companion) askForHelp(name, topic, message string) (string, error) {
	if _, ok := HelpTopics[topic]; !ok {
		return "", errors.New("choose what the request is about")
	}
	message = strings.TrimSpace(message)
	if message == "" {
		return "", errors.New("say what you need help with")
	}
	if !utf8.ValidString(message) || utf8.RuneCountInString(message) > helpMaxMessage {
		return "", errors.New("keep the message to 2,000 characters")
	}
	for _, r := range message {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return "", errors.New("the message holds characters that cannot be sent")
		}
	}
	return c.enqueue(CompanionRequest{User: name, Kind: "help", Topic: topic, Message: message}, nil)
}

// enrolKey queues a key's sign-in credential, as pamu2fcfg printed it, with
// a code for the person to confirm it in the portal. A person has one
// enrolment waiting at a time.
func (c *Companion) enrolKey(name, line string) (string, string, error) {
	line = strings.TrimSpace(line)
	if line == "" || len(line) > 2100 {
		return "", "", errors.New("the key's credential could not be read")
	}
	if i := strings.Index(line, ":"); i > 0 && !strings.Contains(line[:i], ",") {
		if line[:i] != name {
			return "", "", errors.New("that credential was made for someone else")
		}
		line = line[i+1:]
	}
	creds := strings.Split(line, ":")
	if len(creds) > 2 {
		return "", "", errors.New("enrol one key at a time")
	}
	for _, cr := range creds {
		if !u2fCredentialPattern.MatchString(cr) {
			return "", "", errors.New("the key's credential could not be read")
		}
	}
	code, err := keyCode()
	if err != nil {
		return "", "", err
	}
	id, err := c.enqueue(CompanionRequest{User: name, Kind: "key", Credential: line, Code: code}, func(r CompanionRequest) bool { return r.Kind == "key" })
	return id, code, err
}

func keyCode() (string, error) {
	b := make([]byte, keyCodeLength)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		// 256 is not a multiple of 24, so draw again rather than bias the code.
		for b[i] >= byte(256-256%len(keyCodeAlphabet)) {
			var one [1]byte
			if _, err := rand.Read(one[:]); err != nil {
				return "", err
			}
			b[i] = one[0]
		}
		b[i] = keyCodeAlphabet[int(b[i])%len(keyCodeAlphabet)]
	}
	return string(b), nil
}

// requests is a person's requests for help and keys' enrolments: what the
// server last reported, and what still waits to be sent.
func (c *Companion) requests(name string) ([]HelpRequest, []KeyEnrolment, string) {
	var pe CompanionPeople
	_ = readJSON(c.p.CompanionPeople(), &pe)
	help := []HelpRequest{}
	keys := []KeyEnrolment{}
	results := c.results()
	for _, r := range c.outbox(results) {
		if r.User != name {
			continue
		}
		switch r.Kind {
		case "help":
			help = append(help, HelpRequest{ID: r.ID, Topic: r.Topic, Message: r.Message, Status: "sending", CreatedAt: r.At})
		case "key":
			keys = append(keys, KeyEnrolment{ID: r.ID, Code: r.Code, State: "sending", CreatedAt: r.At})
		}
	}
	help = append(help, pe.Help[name]...)
	keys = append(keys, pe.Keys[name]...)
	// What the server refused never reached it, so it says why here.
	for id, res := range results {
		if res.User == name && res.Outcome == "refused" && res.Kind == "help" {
			help = append(help, HelpRequest{ID: id, Status: "refused", Reply: res.Detail, CreatedAt: res.At})
		}
		if res.User == name && res.Outcome == "refused" && res.Kind == "key" {
			keys = append(keys, KeyEnrolment{ID: id, State: "refused", CreatedAt: res.At})
		}
	}
	return help, keys, pe.Portal
}
