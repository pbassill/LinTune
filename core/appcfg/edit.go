// SPDX-License-Identifier: Apache-2.0

package appcfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// An Editor sets keys in a configuration file of one format and leaves the
// rest of the file as it was: its comments, its order and every key LinTune
// does not manage. Get returns a key's value in canonical form (see Canon),
// so that what is wanted and what is there can be compared as text.
type Editor interface {
	Get(doc []byte, path []string) (cur string, found bool, err error)
	// Set sets a key to a value, creating what leads to it; a nil value
	// removes the key.
	Set(doc []byte, path []string, value json.RawMessage) ([]byte, error)
}

// EditorFor returns the editor for a format. sep and comment are the INI
// separator and comment character.
func EditorFor(format, sep, comment string) (Editor, error) {
	switch format {
	case "ini":
		return iniEditor{sep: sep, comment: comment}, nil
	case "json":
		return jsonEditor{}, nil
	case "yaml":
		return yamlEditor{}, nil
	case "toml":
		return tomlEditor{}, nil
	case "xml":
		return xmlEditor{}, nil
	}
	return nil, fmt.Errorf("no editor for %q", format)
}

// MaxPath is the most segments a key may have.
const MaxPath = 16

// CheckPath checks a key for a format.
func CheckPath(format string, path []string) error {
	if len(path) == 0 || len(path) > MaxPath {
		return fmt.Errorf("a key has 1 to %d parts", MaxPath)
	}
	for _, p := range path {
		if p == "" || len(p) > 200 || !utf8Clean(p) || strings.ContainsAny(p, "\r\n\t") {
			return errors.New("each part of a key is a single line of up to 200 characters")
		}
	}
	switch format {
	case "ini":
		if len(path) > 2 {
			return errors.New("an INI key is a name, or a section and a name")
		}
		for _, p := range path {
			if strings.ContainsAny(p, "=[];#\"") || strings.TrimSpace(p) != p {
				return fmt.Errorf("%q cannot be an INI section or name", p)
			}
		}
	case "xml":
		for i, p := range path {
			name := p
			if strings.HasPrefix(p, "@") {
				if i != len(path)-1 || i == 0 {
					return errors.New("an attribute (@name) can only be the last part, after an element")
				}
				name = p[1:]
			}
			if !xmlNameRE.MatchString(name) {
				return fmt.Errorf("%q is not an XML name", name)
			}
		}
	case "yaml", "toml", "json":
		for _, p := range path {
			if format == "yaml" && strings.ContainsAny(p, ":#{}[]") {
				return fmt.Errorf("%q cannot be a YAML key LinTune sets", p)
			}
		}
	default:
		return fmt.Errorf("unknown format %q", format)
	}
	return nil
}

// CheckValue checks a value for a format.
func CheckValue(format string, v json.RawMessage) error {
	if len(v) > 64*1024 {
		return errors.New("a value is at most 64 KiB")
	}
	var x any
	d := json.NewDecoder(bytes.NewReader(v))
	d.UseNumber()
	if err := d.Decode(&x); err != nil {
		return errors.New("not a JSON value")
	}
	switch format {
	case "ini", "xml":
		switch s := x.(type) {
		case string:
			if !utf8Clean(s) || (format == "ini" && strings.ContainsAny(s, "\r\n")) {
				return errors.New("an INI value is a single line")
			}
		case json.Number, bool:
		default:
			return errors.New("the value is text, a number, or true or false")
		}
	case "toml":
		if hasNull(x) {
			return errors.New("TOML has no empty value")
		}
	}
	return nil
}

func hasNull(x any) bool {
	switch v := x.(type) {
	case nil:
		return true
	case []any:
		for _, e := range v {
			if hasNull(e) {
				return true
			}
		}
	case map[string]any:
		for _, e := range v {
			if hasNull(e) {
				return true
			}
		}
	}
	return false
}

// Canon is the canonical form of a value, for comparison: the text of a
// scalar for INI and XML, and compact JSON with sorted keys otherwise.
func Canon(format string, v json.RawMessage) (string, error) {
	var x any
	d := json.NewDecoder(bytes.NewReader(v))
	d.UseNumber()
	if err := d.Decode(&x); err != nil {
		return "", err
	}
	if format == "ini" || format == "xml" {
		t, err := Scalar(x)
		if format == "ini" {
			t = unquoteINI(t)
		}
		return t, err
	}
	return canonJSON(x), nil
}

func canonJSON(x any) string {
	var b bytes.Buffer
	writeCanon(&b, x)
	return b.String()
}

func writeCanon(b *bytes.Buffer, x any) {
	switch v := x.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			b.Write(kb)
			b.WriteByte(':')
			writeCanon(b, v[k])
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanon(b, e)
		}
		b.WriteByte(']')
	case json.Number:
		b.WriteString(v.String())
	default:
		enc := json.NewEncoder(b)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v)
		b.Truncate(b.Len() - 1) // the encoder's newline
	}
}

// lines splits a file into lines, each with its newline.
func lines(doc []byte) []string {
	if len(doc) == 0 {
		return nil
	}
	return strings.SplitAfter(string(doc), "\n")
}

// join puts lines back together, making sure the file ends with a newline.
func join(ls []string) []byte {
	out := strings.Join(ls, "")
	if out != "" && !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	return []byte(out)
}

func indentOf(s string) int { return len(s) - len(strings.TrimLeft(s, " \t")) }

func blankOrComment(s, comment string) bool {
	t := strings.TrimSpace(s)
	return t == "" || strings.HasPrefix(t, comment)
}

// ------------------------------------------------------------------ INI

type iniEditor struct{ sep, comment string }

type iniLine struct {
	section string
	key     string
	value   string
	idx     int
}

func (e iniEditor) isComment(t string) bool {
	return strings.HasPrefix(t, ";") || strings.HasPrefix(t, "#")
}

// scan finds the sections and keys. A key before any section has the
// section "".
func (e iniEditor) scan(ls []string) (keys []iniLine, headers map[string]int) {
	headers = map[string]int{}
	sec := ""
	for i, l := range ls {
		t := strings.TrimSpace(l)
		switch {
		case t == "" || e.isComment(t):
		case strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]"):
			sec = strings.TrimSpace(t[1 : len(t)-1])
			if _, ok := headers[sec]; !ok {
				headers[sec] = i
			}
		default:
			if k, v, ok := strings.Cut(t, "="); ok {
				keys = append(keys, iniLine{section: sec, key: strings.TrimSpace(k), value: strings.TrimSpace(v), idx: i})
			}
		}
	}
	return keys, headers
}

func iniTarget(path []string) (string, string) {
	if len(path) == 1 {
		return "", path[0]
	}
	return path[0], path[1]
}

func unquoteINI(v string) string {
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return v[1 : len(v)-1]
	}
	return v
}

func (e iniEditor) Get(doc []byte, path []string) (string, bool, error) {
	sec, key := iniTarget(path)
	keys, _ := e.scan(lines(doc))
	cur, found := "", false
	for _, k := range keys {
		if k.section == sec && k.key == key {
			cur, found = unquoteINI(k.value), true // the last one counts
		}
	}
	return cur, found, nil
}

func (e iniEditor) Set(doc []byte, path []string, value json.RawMessage) ([]byte, error) {
	sec, key := iniTarget(path)
	ls := lines(doc)
	keys, headers := e.scan(ls)
	if value == nil {
		drop := map[int]bool{}
		for _, k := range keys {
			if k.section == sec && k.key == key {
				drop[k.idx] = true
			}
		}
		var out []string
		for i, l := range ls {
			if !drop[i] {
				out = append(out, l)
			}
		}
		return join(out), nil
	}
	var x any
	d := json.NewDecoder(bytes.NewReader(value))
	d.UseNumber()
	if err := d.Decode(&x); err != nil {
		return nil, err
	}
	text, err := Scalar(x)
	if err != nil {
		return nil, err
	}
	found := false
	for _, k := range keys {
		if k.section != sec || k.key != key {
			continue
		}
		found = true
		l := ls[k.idx]
		eq := strings.Index(l, "=")
		// Keep the key and the spacing around the separator as they were.
		after := l[eq+1:]
		sp := after[:len(after)-len(strings.TrimLeft(after, " \t"))]
		nl := ""
		if strings.HasSuffix(l, "\n") {
			nl = "\n"
		}
		ls[k.idx] = l[:eq+1] + sp + text + nl
	}
	if found {
		return join(ls), nil
	}
	line := key + e.sep + text + "\n"
	if sec == "" {
		// Before the first section, after the last key above it.
		at := len(ls)
		first := -1
		for _, i := range headers {
			if first < 0 || i < first {
				first = i
			}
		}
		if first >= 0 {
			at = first
			for at > 0 && strings.TrimSpace(ls[at-1]) == "" {
				at--
			}
		}
		return join(insertAt(endLines(ls, at), at, line)), nil
	}
	if h, ok := headers[sec]; ok {
		// After the section's last line that is not blank, before the next.
		end := len(ls)
		for i := h + 1; i < len(ls); i++ {
			t := strings.TrimSpace(ls[i])
			if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
				end = i
				break
			}
		}
		at := end
		for at > h+1 && strings.TrimSpace(ls[at-1]) == "" {
			at--
		}
		return join(insertAt(endLines(ls, at), at, line)), nil
	}
	out := endLines(ls, len(ls))
	if len(out) > 0 && strings.TrimSpace(out[len(out)-1]) != "" {
		out = append(out, "\n")
	}
	return join(append(out, "["+sec+"]\n", line)), nil
}

// endLines makes sure the line before at ends with a newline.
func endLines(ls []string, at int) []string {
	if at > 0 && at <= len(ls) && !strings.HasSuffix(ls[at-1], "\n") {
		ls[at-1] += "\n"
	}
	return ls
}

func insertAt(ls []string, at int, add ...string) []string {
	out := make([]string, 0, len(ls)+len(add))
	out = append(out, ls[:at]...)
	out = append(out, add...)
	return append(out, ls[at:]...)
}
