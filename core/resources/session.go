// SPDX-License-Identifier: Apache-2.0

package resources

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// KindSessionPolicy carries what a workstation's people have set up for
// them when they sign in: their mail account in Thunderbird, from their own
// details in the directory; the organisation's network shares, which they
// reach with their own credentials; and the login and logout scripts the
// organisation has approved. The applier gives each person their part,
// readable by them alone; a helper running as the person applies it at login.
// There is one such resource, "session".
const KindSessionPolicy = "session_policy"

func init() { Order[KindSessionPolicy] = 17 }

// Limits of a session policy.
const (
	MaxSessionPeople     = 2000
	MaxSessionShares     = 30
	MaxSessionScripts    = 10
	MaxSessionScriptSize = 16 * 1024
)

// SessionPolicy is the resource.
type SessionPolicy struct {
	Mail   *MailAccount    `json:"mail,omitempty"`
	Shares []Share         `json:"shares,omitempty"`
	Login  []SessionScript `json:"login,omitempty"`
	Logout []SessionScript `json:"logout,omitempty"`
	People []SessionPerson `json:"people"`
}

// MailAccount is the organisation's mail service. Each person's address and
// name come from the directory; their password stays with them.
type MailAccount struct {
	Label        string `json:"label"`
	IMAPHost     string `json:"imap_host"`
	IMAPPort     int    `json:"imap_port"`
	IMAPSecurity string `json:"imap_security"` // ssl or starttls
	SMTPHost     string `json:"smtp_host"`
	SMTPPort     int    `json:"smtp_port"`
	SMTPSecurity string `json:"smtp_security"`
	// Login is what people sign in to the mail service with: their address,
	// or their account name.
	Login string `json:"login"`
}

// Share is a network share, offered to everyone signing in, and reached with
// each person's own credentials, which stay in their own keyring.
type Share struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// SessionScript is an approved login or logout script, run as the person.
type SessionScript struct {
	Name        string `json:"name"`
	Revision    int    `json:"revision"`
	Interpreter string `json:"interpreter"`
	Body        string `json:"body"`
	SHA256      string `json:"sha256"`
	Timeout     int    `json:"timeout"`
}

// SessionPerson is someone with an account on the system, as the directory
// names them.
type SessionPerson struct {
	User  string `json:"user"`
	Name  string `json:"name"`
	Email string `json:"email,omitempty"`
}

var (
	mailHostRE    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*$`)
	shareURLRE    = regexp.MustCompile(`^(smb|davs|nfs)://[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*(:[0-9]{1,5})?(/[A-Za-z0-9._~%!$&()*+,;=:-]{1,200})*/?$`)
	shareNameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,59}$`)
	scriptNameRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}$`)
	emailRE       = regexp.MustCompile(`^[A-Za-z0-9.!#$%&'*+/=?^_{|}~-]{1,64}@[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))+$`)
	sha256HexRE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	interpreters  = map[string]bool{"/bin/sh": true, "/bin/bash": true}
	mailSecurity  = map[string]bool{"ssl": true, "starttls": true}
	mailLoginKind = map[string]bool{"email": true, "username": true}
)

// CheckShare checks one share; the console applies the same rules.
func CheckShare(s Share) error {
	switch {
	case !shareNameRE.MatchString(s.Name):
		return fmt.Errorf("share %q: the name is letters, digits, spaces and . _ ( ) -, at most 60", s.Name)
	case len(s.URL) > 300 || !shareURLRE.MatchString(s.URL) || strings.Contains(s.URL, "..") || strings.Contains(s.URL, "@"):
		return fmt.Errorf("share %s: the address is smb://, davs:// or nfs:// with a host name, and holds no user name or password", s.Name)
	}
	return nil
}

// CheckMailAccount checks the mail service's settings.
func CheckMailAccount(m MailAccount) error {
	switch {
	case !plainText(m.Label, 60) || strings.TrimSpace(m.Label) == "":
		return errors.New("mail: the account's label is a line of at most 60 characters")
	case !mailHostRE.MatchString(m.IMAPHost) || len(m.IMAPHost) > 253 || !mailHostRE.MatchString(m.SMTPHost) || len(m.SMTPHost) > 253:
		return errors.New("mail: the servers are host names")
	case m.IMAPPort < 1 || m.IMAPPort > 65535 || m.SMTPPort < 1 || m.SMTPPort > 65535:
		return errors.New("mail: the ports are from 1 to 65535")
	case !mailSecurity[m.IMAPSecurity] || !mailSecurity[m.SMTPSecurity]:
		return errors.New("mail: each connection is encrypted, with SSL/TLS or STARTTLS")
	case !mailLoginKind[m.Login]:
		return errors.New("mail: people sign in with their address or their account name")
	}
	return nil
}

// CheckSessionScript checks one script; the console applies the same rules.
func CheckSessionScript(s SessionScript) error {
	sum := sha256.Sum256([]byte(s.Body))
	switch {
	case !scriptNameRE.MatchString(s.Name):
		return fmt.Errorf("script %q: the name is letters, digits, spaces and . _ -, at most 60", s.Name)
	case s.Revision < 1:
		return fmt.Errorf("script %s: no revision", s.Name)
	case !interpreters[s.Interpreter]:
		return fmt.Errorf("script %s: the interpreter is /bin/sh or /bin/bash", s.Name)
	case s.Body == "" || len(s.Body) > MaxSessionScriptSize || !utf8.ValidString(s.Body) || strings.ContainsRune(s.Body, 0):
		return fmt.Errorf("script %s: the script is text of at most 16 KiB", s.Name)
	case !sha256HexRE.MatchString(s.SHA256) || hex.EncodeToString(sum[:]) != s.SHA256:
		return fmt.Errorf("script %s: the digest does not match the script", s.Name)
	case s.Timeout < 5 || s.Timeout > 600:
		return fmt.Errorf("script %s: the time limit is from 5 to 600 seconds", s.Name)
	}
	return nil
}

func validateSessionPolicy(id string, spec json.RawMessage) (any, error) {
	if id != "session" {
		return nil, errors.New("session policy: the resource is called session")
	}
	var p SessionPolicy
	if err := decode(spec, &p); err != nil {
		return nil, fmt.Errorf("session policy: %w", err)
	}
	if p.Mail != nil {
		if err := CheckMailAccount(*p.Mail); err != nil {
			return nil, err
		}
	}
	if len(p.Shares) > MaxSessionShares {
		return nil, errors.New("session policy: too many shares")
	}
	names := map[string]bool{}
	for _, s := range p.Shares {
		if err := CheckShare(s); err != nil {
			return nil, err
		}
		if names[strings.ToLower(s.Name)] {
			return nil, fmt.Errorf("session policy: the share %s is named twice", s.Name)
		}
		names[strings.ToLower(s.Name)] = true
	}
	for _, list := range [][]SessionScript{p.Login, p.Logout} {
		if len(list) > MaxSessionScripts {
			return nil, errors.New("session policy: too many scripts")
		}
		for _, s := range list {
			if err := CheckSessionScript(s); err != nil {
				return nil, err
			}
		}
	}
	if len(p.People) > MaxSessionPeople {
		return nil, errors.New("session policy: too many people")
	}
	seen := map[string]bool{}
	for _, person := range p.People {
		switch {
		case !nameRE.MatchString(person.User) || seen[person.User]:
			return nil, fmt.Errorf("session policy: %q is not an account name, or is listed twice", person.User)
		case !plainText(person.Name, 100) || strings.ContainsAny(person.Name, `"\`):
			return nil, fmt.Errorf("session policy: %s's name is a line of at most 100 characters, without quotes or backslashes", person.User)
		case person.Email != "" && (len(person.Email) > 254 || !emailRE.MatchString(person.Email)):
			return nil, fmt.Errorf("session policy: %s's address is not an email address", person.User)
		}
		seen[person.User] = true
	}
	return p, nil
}
