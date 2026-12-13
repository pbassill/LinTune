// SPDX-License-Identifier: Apache-2.0

// Package appcfg holds what application configuration needs on both sides
// of the signature: logic-less templates, and editors that set keys in a
// configuration file and leave the rest of it as it was. The signing service
// uses it to check a profile's items before signing, and the agent to put
// them into effect.
package appcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Templates are deliberately logic-less. {{var.name}}, {{fact.name}} and
// {{secret.name}} put in a value; {{#var.list}}...{{/var.list}} repeats its
// contents for each entry of a list, within which {{.}} is the entry and
// {{field}} a field of a record; the same tags around a single value include
// their contents when it is set and not empty, and {{^var.name}}...{{/var.name}}
// when it is not. {{! comment }} is dropped. Nothing else is recognised:
// a template cannot run anything, read a file or reach the network.

const (
	maxDepth   = 4
	maxOutput  = 1 << 20
	maxRepeats = 10000
)

var (
	nameRE  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
	fieldRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
)

// Namespaces a template may name.
const (
	NSVar    = "var"
	NSFact   = "fact"
	NSSecret = "secret"
)

// Facts are the system's facts a template may use.
var Facts = map[string]string{
	"hostname":   "The system's host name",
	"fqdn":       "The system's fully qualified name",
	"system_id":  "LinTune's identifier for the system",
	"tenant":     "The tenant's short name",
	"class":      "workstation or server",
	"os_release": "The Ubuntu release, such as 26.04",
	"address":    "The system's main IPv4 address",
	"address6":   "The system's main IPv6 address",
}

type nodeKind int

const (
	textNode nodeKind = iota
	valueNode
	sectionNode
	invertedNode
)

type node struct {
	kind  nodeKind
	text  string // text, or the name
	nodes []*node
}

// Template is a parsed template.
type Template struct{ nodes []*node }

// Ref is a name a template refers to from the top level.
type Ref struct{ NS, Name string }

func (r Ref) String() string { return r.NS + "." + r.Name }

// Parse reads a template.
func Parse(text string) (*Template, error) {
	if !utf8Clean(text) {
		return nil, errors.New("not valid UTF-8, or holds a NUL")
	}
	nodes, rest, _, err := parse(text, "", 0, 0, true)
	if err != nil {
		return nil, err
	}
	if rest != "" {
		return nil, errors.New("internal: text left over")
	}
	t := &Template{nodes: nodes}
	if err := t.checkNames(); err != nil {
		return nil, err
	}
	return t, nil
}

func utf8Clean(s string) bool {
	return !strings.ContainsRune(s, 0) && strings.ToValidUTF8(s, "�") == s
}

// standalone reports whether a tag stands on a line of its own: only spaces
// or tabs before it on its line and after it up to the end of the line. Such
// a line is dropped whole, as Mustache does, so that sections can be laid
// out one tag to a line without leaving blank lines in the file.
func standalone(before string, lineStart bool, after string) (trimBefore int, skipAfter int, ok bool) {
	prefix := before
	if k := strings.LastIndexByte(before, '\n'); k >= 0 {
		prefix = before[k+1:]
	} else if !lineStart {
		return 0, 0, false
	}
	if strings.Trim(prefix, " \t") != "" {
		return 0, 0, false
	}
	rest := after
	k := strings.IndexByte(after, '\n')
	if k >= 0 {
		rest = after[:k]
	}
	if strings.Trim(strings.TrimSuffix(rest, "\r"), " \t") != "" {
		return 0, 0, false
	}
	if k < 0 {
		return len(prefix), len(after), true
	}
	return len(prefix), k + 1, true
}

func parse(s, closing string, depth, offset int, lineStart bool) ([]*node, string, bool, error) {
	var out []*node
	for {
		i := strings.Index(s, "{{")
		if i < 0 {
			if closing != "" {
				return nil, "", false, fmt.Errorf("{{#%s}} is not closed", closing)
			}
			if s != "" {
				out = append(out, &node{kind: textNode, text: s})
			}
			return out, "", false, nil
		}
		j := strings.Index(s[i:], "}}")
		if j < 0 {
			return nil, "", false, fmt.Errorf("a tag at character %d is not closed", offset+i+1)
		}
		tag := strings.TrimSpace(s[i+2 : i+j])
		after := s[i+j+2:]
		pos := offset + i + j + 2
		before := s[:i]
		nextLineStart := false
		if tag != "" && strings.ContainsRune("!#^/", rune(tag[0])) {
			if tb, sa, ok := standalone(before, lineStart, after); ok {
				before = before[:len(before)-tb]
				after = after[sa:]
				pos += sa
				nextLineStart = true
			}
		}
		if before != "" {
			out = append(out, &node{kind: textNode, text: before})
		}
		switch {
		case tag == "":
			return nil, "", false, fmt.Errorf("an empty tag at character %d", offset+i+1)
		case tag[0] == '!':
		case tag[0] == '#' || tag[0] == '^':
			if depth >= maxDepth {
				return nil, "", false, fmt.Errorf("sections are nested more than %d deep", maxDepth)
			}
			name := strings.TrimSpace(tag[1:])
			inner, rest, ls, err := parse(after, name, depth+1, pos, nextLineStart)
			if err != nil {
				return nil, "", false, err
			}
			k := sectionNode
			if tag[0] == '^' {
				k = invertedNode
			}
			out = append(out, &node{kind: k, text: name, nodes: inner})
			offset = pos + len(after) - len(rest)
			s, lineStart = rest, ls
			continue
		case tag[0] == '/':
			name := strings.TrimSpace(tag[1:])
			if name != closing {
				if closing == "" {
					return nil, "", false, fmt.Errorf("{{/%s}} closes nothing", name)
				}
				return nil, "", false, fmt.Errorf("{{/%s}} found where {{/%s}} was expected", name, closing)
			}
			return out, after, nextLineStart, nil
		case strings.ContainsAny(tag, "{}<>=&"):
			return nil, "", false, fmt.Errorf("{{%s}} is not a tag LinTune understands", tag)
		default:
			out = append(out, &node{kind: valueNode, text: tag})
		}
		s, offset, lineStart = after, pos, nextLineStart
	}
}

// split reads a name: namespace.name, a bare field, or ".".
func split(name string) (ns, n string, ok bool) {
	if name == "." {
		return "", ".", true
	}
	if a, b, found := strings.Cut(name, "."); found {
		switch a {
		case NSVar, NSSecret:
			return a, b, nameRE.MatchString(b)
		case NSFact:
			_, known := Facts[b]
			return a, b, known
		}
		return "", "", false
	}
	return "", name, fieldRE.MatchString(name)
}

func (t *Template) checkNames() error {
	var walk func([]*node, int) error
	walk = func(ns []*node, depth int) error {
		for _, n := range ns {
			if n.kind == textNode {
				continue
			}
			space, name, ok := split(n.text)
			if !ok {
				return fmt.Errorf("{{%s}}: names are var.name, fact.name or secret.name, with a fact LinTune knows", n.text)
			}
			if space == "" && depth == 0 {
				return fmt.Errorf("{{%s}}: outside a section, a name needs var., fact. or secret. before it", n.text)
			}
			if (n.kind == sectionNode || n.kind == invertedNode) && (space == NSSecret || name == ".") {
				return fmt.Errorf("{{#%s}}: sections are over variables or their fields", n.text)
			}
			if err := walk(n.nodes, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(t.nodes, 0)
}

// Refs lists the names a template refers to, sorted.
func (t *Template) Refs() []Ref {
	set := map[Ref]bool{}
	var walk func([]*node)
	walk = func(ns []*node) {
		for _, n := range ns {
			if n.kind != textNode {
				if space, name, _ := split(n.text); space != "" {
					set[Ref{space, name}] = true
				}
			}
			walk(n.nodes)
		}
	}
	walk(t.nodes)
	out := make([]Ref, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// Context is what a template is rendered with.
type Context struct {
	Vars    map[string]json.RawMessage
	Facts   map[string]string
	Secrets map[string]string
}

type frame struct{ v any }

type renderer struct {
	ctx   Context
	out   strings.Builder
	stack []frame
	n     int
}

// Render renders the template. A name that is not defined is an error, so
// that a file is never written with a value missing; within a section test,
// a missing name counts as empty.
func (t *Template) Render(ctx Context) (string, error) {
	r := &renderer{ctx: ctx}
	if err := r.nodes(t.nodes); err != nil {
		return "", err
	}
	return r.out.String(), nil
}

func (r *renderer) lookup(name string) (any, bool, error) {
	space, n, _ := split(name)
	switch space {
	case NSVar:
		raw, ok := r.ctx.Vars[n]
		if !ok {
			return nil, false, nil
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, false, fmt.Errorf("variable %s: %v", n, err)
		}
		return v, true, nil
	case NSFact:
		v, ok := r.ctx.Facts[n]
		return v, ok && v != "", nil
	case NSSecret:
		v, ok := r.ctx.Secrets[n]
		return v, ok, nil
	}
	for i := len(r.stack) - 1; i >= 0; i-- {
		if n == "." {
			return r.stack[i].v, true, nil
		}
		if m, ok := r.stack[i].v.(map[string]any); ok {
			if v, found := m[n]; found {
				return v, true, nil
			}
		}
	}
	return nil, false, nil
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	return true
}

// Scalar renders a value as text.
func Scalar(v any) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case bool:
		return strconv.FormatBool(x), nil
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), nil
	case json.Number:
		return x.String(), nil
	case nil:
		return "", nil
	}
	return "", errors.New("is a list or a record, which needs a section")
}

func (r *renderer) nodes(ns []*node) error {
	for _, n := range ns {
		switch n.kind {
		case textNode:
			r.out.WriteString(n.text)
		case valueNode:
			v, ok, err := r.lookup(n.text)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("{{%s}} is not defined for this system", n.text)
			}
			s, err := Scalar(v)
			if err != nil {
				return fmt.Errorf("{{%s}} %v", n.text, err)
			}
			r.out.WriteString(s)
		case sectionNode, invertedNode:
			v, _, err := r.lookup(n.text)
			if err != nil {
				return err
			}
			if n.kind == invertedNode {
				if !truthy(v) {
					if err := r.nodes(n.nodes); err != nil {
						return err
					}
				}
				continue
			}
			if !truthy(v) {
				continue
			}
			items := []any{v}
			if list, ok := v.([]any); ok {
				items = list
			}
			for _, it := range items {
				if r.n++; r.n > maxRepeats {
					return errors.New("a section repeats too many times")
				}
				r.stack = append(r.stack, frame{v: it})
				err := r.nodes(n.nodes)
				r.stack = r.stack[:len(r.stack)-1]
				if err != nil {
					return err
				}
			}
		}
		if r.out.Len() > maxOutput {
			return errors.New("the result is larger than 1 MiB")
		}
	}
	return nil
}

// CheckVariable checks a variable's value: a single line of text, a number,
// on or off, a block of text, a list of lines, or a list of records whose
// fields are single lines.
func CheckVariable(raw json.RawMessage) error {
	var v any
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		return errors.New("not a value")
	}
	if len(raw) > 64*1024 {
		return errors.New("larger than 64 KiB")
	}
	line := func(s string) bool { return utf8Clean(s) && !strings.ContainsAny(s, "\r\n") && len(s) <= 4096 }
	switch x := v.(type) {
	case string:
		if !utf8Clean(x) {
			return errors.New("not valid text")
		}
		return nil
	case bool, json.Number:
		return nil
	case []any:
		if len(x) > 1000 {
			return errors.New("more than 1000 entries")
		}
		for _, e := range x {
			switch y := e.(type) {
			case string:
				if !line(y) {
					return errors.New("a list's entries are single lines")
				}
			case json.Number, bool:
			case map[string]any:
				if len(y) > 40 {
					return errors.New("a record has more than 40 fields")
				}
				for k, f := range y {
					s, ok := f.(string)
					if !fieldRE.MatchString(k) || (!ok && !isScalar(f)) || (ok && !line(s)) {
						return fmt.Errorf("field %q: fields are named in lower case and hold a single line", k)
					}
				}
			default:
				return errors.New("a list holds lines, numbers or records")
			}
		}
		return nil
	}
	return errors.New("a variable is text, a number, on or off, or a list")
}

func isScalar(v any) bool {
	switch v.(type) {
	case json.Number, bool, float64:
		return true
	}
	return false
}

// ValidName reports whether a variable or secret name is well formed.
func ValidName(n string) bool { return nameRE.MatchString(n) }

// walkStrings calls f for every string in a JSON value, letting it replace
// the string, and returns the value again as JSON.
func walkStrings(v json.RawMessage, f func(string) (string, error)) (json.RawMessage, error) {
	var x any
	d := json.NewDecoder(strings.NewReader(string(v)))
	d.UseNumber()
	if err := d.Decode(&x); err != nil {
		return nil, err
	}
	var walk func(any) (any, error)
	walk = func(x any) (any, error) {
		switch t := x.(type) {
		case string:
			return f(t)
		case []any:
			for i, e := range t {
				r, err := walk(e)
				if err != nil {
					return nil, err
				}
				t[i] = r
			}
		case map[string]any:
			for k, e := range t {
				r, err := walk(e)
				if err != nil {
					return nil, err
				}
				t[k] = r
			}
		}
		return x, nil
	}
	out, err := walk(x)
	if err != nil {
		return nil, err
	}
	return marshalNoEscape(out)
}

// ValueRefs parses the templates in a value's strings and lists the names
// they refer to.
func ValueRefs(v json.RawMessage) ([]Ref, error) {
	set := map[Ref]bool{}
	_, err := walkStrings(v, func(s string) (string, error) {
		if !strings.Contains(s, "{{") {
			return s, nil
		}
		t, err := Parse(s)
		if err != nil {
			return "", err
		}
		for _, r := range t.Refs() {
			set[r] = true
		}
		return s, nil
	})
	out := make([]Ref, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out, err
}

// RenderValue renders the templates in a value's strings.
func RenderValue(v json.RawMessage, ctx Context) (json.RawMessage, error) {
	return walkStrings(v, func(s string) (string, error) {
		if !strings.Contains(s, "{{") {
			return s, nil
		}
		t, err := Parse(s)
		if err != nil {
			return "", err
		}
		return t.Render(ctx)
	})
}
