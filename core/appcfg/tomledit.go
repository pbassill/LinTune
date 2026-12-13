// SPDX-License-Identifier: Apache-2.0

package appcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The TOML editor works on lines, as the YAML one does. It knows a key by
// its full name: the table it is in and its own, dotted, name. It reads
// values that run over several lines, and writes values on one line, with
// tables inside values written inline. Keys inside arrays of tables are not
// addressed.

var tomlBareRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

type tentry struct {
	path       []string
	rawKey     string
	indent     string
	start, end int // lines, inclusive
	value      string
	arrayTable bool
}

type theader struct {
	path       []string
	line       int
	arrayTable bool
}

// parseKey reads a dotted key, returning its parts and the rest of s.
func parseKey(s string) ([]string, string, error) {
	var parts []string
	s = strings.TrimLeft(s, " \t")
	for {
		var part string
		switch {
		case strings.HasPrefix(s, `"`):
			v, rest, err := tomlBasic(s)
			if err != nil {
				return nil, "", err
			}
			part, s = v, rest
		case strings.HasPrefix(s, "'"):
			i := strings.IndexByte(s[1:], '\'')
			if i < 0 {
				return nil, "", errors.New("a quoted key is not closed")
			}
			part, s = s[1:i+1], s[i+2:]
		default:
			i := 0
			for i < len(s) && (s[i] == '_' || s[i] == '-' || (s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= '0' && s[i] <= '9')) {
				i++
			}
			if i == 0 {
				return nil, "", errors.New("a key is missing")
			}
			part, s = s[:i], s[i:]
		}
		parts = append(parts, part)
		s = strings.TrimLeft(s, " \t")
		if !strings.HasPrefix(s, ".") {
			return parts, s, nil
		}
		s = strings.TrimLeft(s[1:], " \t")
	}
}

// valueEnd finds where a value that starts at text ends: the index just
// past it, with text holding the rest of the file from the value's start.
func valueEnd(text string) (int, error) {
	depth := 0
	i := 0
	for i < len(text) {
		c := text[i]
		switch {
		case strings.HasPrefix(text[i:], `"""`) || strings.HasPrefix(text[i:], `'''`):
			q := text[i : i+3]
			j := i + 3
			for {
				k := strings.Index(text[j:], q)
				if k < 0 {
					return 0, errors.New("a multi-line string is not closed")
				}
				j += k
				if q == `"""` && backslashes(text, j)%2 == 1 {
					j++
					continue
				}
				for j+3 < len(text) && text[j+3] == q[0] {
					j++ // up to two quotes may end the string's content
				}
				break
			}
			i = j + 3
			continue
		case c == '"':
			j := i + 1
			for j < len(text) && text[j] != '"' && text[j] != '\n' {
				if text[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(text) || text[j] != '"' {
				return 0, errors.New("a string is not closed")
			}
			i = j + 1
			continue
		case c == '\'':
			j := strings.IndexAny(text[i+1:], "'\n")
			if j < 0 || text[i+1+j] != '\'' {
				return 0, errors.New("a string is not closed")
			}
			i += j + 2
			continue
		case c == '[' || c == '{':
			depth++
		case c == ']' || c == '}':
			depth--
		case c == '#':
			nl := strings.IndexByte(text[i:], '\n')
			if depth == 0 {
				return i, nil
			}
			if nl < 0 {
				return 0, errors.New("an array or inline table is not closed")
			}
			i += nl
			continue
		case c == '\n' && depth == 0:
			return i, nil
		}
		i++
	}
	if depth != 0 {
		return 0, errors.New("an array or inline table is not closed")
	}
	return i, nil
}

func backslashes(s string, at int) int {
	n := 0
	for at-1-n >= 0 && s[at-1-n] == '\\' {
		n++
	}
	return n
}

func tscan(doc []byte) ([]string, []tentry, []theader, error) {
	ls := lines(doc)
	var es []tentry
	var hs []theader
	var table []string
	array := false
	offsets := make([]int, len(ls)+1)
	for i, l := range ls {
		offsets[i+1] = offsets[i] + len(l)
	}
	text := string(doc)
	lineOf := func(off int) int {
		for i := range ls {
			if offsets[i+1] > off {
				return i
			}
		}
		return len(ls) - 1
	}
	for i := 0; i < len(ls); i++ {
		l := strings.TrimRight(ls[i], "\r\n")
		t := strings.TrimSpace(l)
		switch {
		case t == "" || strings.HasPrefix(t, "#"):
		case strings.HasPrefix(t, "[["):
			p, rest, err := parseKey(t[2:])
			if err != nil || !strings.HasPrefix(strings.TrimSpace(rest), "]]") {
				return nil, nil, nil, fmt.Errorf("line %d: not a table header", i+1)
			}
			table, array = p, true
			hs = append(hs, theader{path: p, line: i, arrayTable: true})
		case strings.HasPrefix(t, "["):
			p, rest, err := parseKey(t[1:])
			if err != nil || !strings.HasPrefix(strings.TrimSpace(rest), "]") {
				return nil, nil, nil, fmt.Errorf("line %d: not a table header", i+1)
			}
			table, array = p, false
			hs = append(hs, theader{path: p, line: i})
		default:
			k, rest, err := parseKey(l)
			if err != nil || !strings.HasPrefix(rest, "=") {
				return nil, nil, nil, fmt.Errorf("line %d: not a key and value", i+1)
			}
			eq := strings.Index(l, "=")
			valStart := offsets[i] + eq + 1
			n, err := valueEnd(text[valStart:])
			if err != nil {
				return nil, nil, nil, fmt.Errorf("line %d: %v", i+1, err)
			}
			end := lineOf(valStart + n)
			full := append(append([]string{}, table...), k...)
			es = append(es, tentry{path: full, rawKey: strings.TrimSpace(l[:eq]), indent: l[:indentOf(l)], start: i, end: end,
				value: strings.TrimSpace(text[valStart : valStart+n]), arrayTable: array})
			i = end
		}
	}
	return ls, es, hs, nil
}

func samePath(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func tomlKey(parts []string) string {
	out := make([]string, len(parts))
	for i, p := range parts {
		if tomlBareRE.MatchString(p) {
			out[i] = p
		} else {
			b, _ := marshalNoEscape(p)
			out[i] = string(b)
		}
	}
	return strings.Join(out, ".")
}

func tomlEncode(n *jnode) (string, error) {
	switch n.kind {
	case jScalar:
		if string(n.raw) == "null" {
			return "", errors.New("TOML has no empty value")
		}
		return string(n.raw), nil
	case jArray:
		parts := make([]string, len(n.items))
		for i, it := range n.items {
			s, err := tomlEncode(it)
			if err != nil {
				return "", err
			}
			parts[i] = s
		}
		return "[" + strings.Join(parts, ", ") + "]", nil
	}
	parts := make([]string, len(n.keys))
	for i, k := range n.keys {
		s, err := tomlEncode(n.vals[i])
		if err != nil {
			return "", err
		}
		parts[i] = tomlKey([]string{k}) + " = " + s
	}
	if len(parts) == 0 {
		return "{}", nil
	}
	return "{ " + strings.Join(parts, ", ") + " }", nil
}

type tomlEditor struct{}

func (tomlEditor) Get(doc []byte, path []string) (string, bool, error) {
	_, es, _, err := tscan(doc)
	if err != nil {
		return "", false, err
	}
	for _, e := range es {
		if !e.arrayTable && samePath(e.path, path) {
			v, rest, err := tomlValue(e.value)
			if err != nil || strings.TrimSpace(rest) != "" {
				return "\x00unreadable", true, nil
			}
			return canonJSON(v), true, nil
		}
	}
	return "", false, nil
}

func (tomlEditor) Set(doc []byte, path []string, value json.RawMessage) ([]byte, error) {
	ls, es, hs, err := tscan(doc)
	if err != nil {
		return nil, err
	}
	enc := ""
	if value != nil {
		n, err := fromValue(value)
		if err != nil {
			return nil, err
		}
		if enc, err = tomlEncode(n); err != nil {
			return nil, err
		}
	}
	for _, e := range es {
		if e.arrayTable {
			continue
		}
		if samePath(e.path, path) {
			out := append([]string{}, ls[:e.start]...)
			if value != nil {
				out = append(out, e.indent+e.rawKey+" = "+enc+"\n")
			}
			return join(append(out, ls[e.end+1:]...)), nil
		}
		if len(e.path) < len(path) && samePath(e.path, path[:len(e.path)]) {
			if value == nil {
				return doc, nil
			}
			return nil, fmt.Errorf("%s is set as a value, not a table", strings.Join(e.path, " / "))
		}
	}
	if value == nil {
		return doc, nil
	}
	table, key := path[:len(path)-1], path[len(path)-1]
	line := tomlKey([]string{key}) + " = " + enc + "\n"
	sectionEnd := func(from int) int {
		end := len(ls)
		for _, h := range hs {
			if h.line > from && h.line < end {
				end = h.line
			}
		}
		at := end
		for at > from+1 && strings.TrimSpace(ls[at-1]) == "" {
			at--
		}
		return at
	}
	if len(table) == 0 {
		at := sectionEnd(-1)
		if len(hs) == 0 {
			at = len(ls)
		}
		return join(insertAt(endLines(ls, at), at, line)), nil
	}
	for _, h := range hs {
		if !h.arrayTable && samePath(h.path, table) {
			at := sectionEnd(h.line)
			return join(insertAt(endLines(ls, at), at, line)), nil
		}
	}
	out := endLines(ls, len(ls))
	if len(out) > 0 && strings.TrimSpace(out[len(out)-1]) != "" {
		out = append(out, "\n")
	}
	return join(append(out, "["+tomlKey(table)+"]\n", line)), nil
}

// ---------------------------------------------------------- reading values

func skipWS(s string) string {
	for {
		s = strings.TrimLeft(s, " \t\r\n")
		if strings.HasPrefix(s, "#") {
			if i := strings.IndexByte(s, '\n'); i >= 0 {
				s = s[i:]
				continue
			}
			return ""
		}
		return s
	}
}

var (
	tIntRE   = regexp.MustCompile(`^[-+]?(0x[0-9A-Fa-f_]+|0o[0-7_]+|0b[01_]+|[0-9][0-9_]*)`)
	tFloatRE = regexp.MustCompile(`^[-+]?([0-9][0-9_]*)(\.[0-9][0-9_]*)?([eE][-+]?[0-9_]+)?`)
	tDateRE  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}([Tt ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|z|[-+]\d{2}:\d{2})?)?|^\d{2}:\d{2}(:\d{2}(\.\d+)?)?`)
	tSpecial = regexp.MustCompile(`^[-+]?(inf|nan)`)
)

// tomlValue reads one value from the start of s.
func tomlValue(s string) (any, string, error) {
	switch {
	case strings.HasPrefix(s, `"""`):
		end := 3
		for {
			k := strings.Index(s[end:], `"""`)
			if k < 0 {
				return nil, "", errors.New("unclosed string")
			}
			end += k
			if backslashes(s, end)%2 == 0 {
				break
			}
			end++
		}
		for end+3 < len(s) && s[end+3] == '"' {
			end++
		}
		body := strings.TrimPrefix(strings.TrimPrefix(s[3:end], "\r"), "\n")
		v, err := tomlUnescape(body, true)
		return v, s[end+3:], err
	case strings.HasPrefix(s, `'''`):
		k := strings.Index(s[3:], `'''`)
		if k < 0 {
			return nil, "", errors.New("unclosed string")
		}
		end := 3 + k
		for end+3 < len(s) && s[end+3] == '\'' {
			end++
		}
		return strings.TrimPrefix(strings.TrimPrefix(s[3:end], "\r"), "\n"), s[end+3:], nil
	case strings.HasPrefix(s, `"`):
		return tomlBasic(s)
	case strings.HasPrefix(s, "'"):
		k := strings.IndexByte(s[1:], '\'')
		if k < 0 {
			return nil, "", errors.New("unclosed string")
		}
		return s[1 : k+1], s[k+2:], nil
	case strings.HasPrefix(s, "["):
		var out []any
		s = skipWS(s[1:])
		for !strings.HasPrefix(s, "]") {
			v, rest, err := tomlValue(s)
			if err != nil {
				return nil, "", err
			}
			out = append(out, v)
			s = skipWS(rest)
			if strings.HasPrefix(s, ",") {
				s = skipWS(s[1:])
			} else if !strings.HasPrefix(s, "]") {
				return nil, "", errors.New("an array is not closed")
			}
		}
		if out == nil {
			out = []any{}
		}
		return out, s[1:], nil
	case strings.HasPrefix(s, "{"):
		out := map[string]any{}
		s = strings.TrimLeft(s[1:], " \t")
		for !strings.HasPrefix(s, "}") {
			k, rest, err := parseKey(s)
			if err != nil || !strings.HasPrefix(rest, "=") {
				return nil, "", errors.New("an inline table is not well formed")
			}
			v, rest, err := tomlValue(strings.TrimLeft(rest[1:], " \t"))
			if err != nil {
				return nil, "", err
			}
			m := out
			for _, p := range k[:len(k)-1] {
				sub, ok := m[p].(map[string]any)
				if !ok {
					sub = map[string]any{}
					m[p] = sub
				}
				m = sub
			}
			m[k[len(k)-1]] = v
			s = strings.TrimLeft(rest, " \t")
			if strings.HasPrefix(s, ",") {
				s = strings.TrimLeft(s[1:], " \t")
			} else if !strings.HasPrefix(s, "}") {
				return nil, "", errors.New("an inline table is not closed")
			}
		}
		return out, s[1:], nil
	case strings.HasPrefix(s, "true"):
		return true, s[4:], nil
	case strings.HasPrefix(s, "false"):
		return false, s[5:], nil
	}
	if m := tDateRE.FindString(s); m != "" {
		return m, s[len(m):], nil
	}
	if m := tSpecial.FindString(s); m != "" {
		return m, s[len(m):], nil
	}
	if f := tFloatRE.FindString(s); f != "" && strings.ContainsAny(f, ".eE") {
		return json.Number(strings.ReplaceAll(strings.TrimPrefix(f, "+"), "_", "")), s[len(f):], nil
	}
	if m := tIntRE.FindString(s); m != "" {
		clean := strings.ReplaceAll(m, "_", "")
		neg := strings.HasPrefix(clean, "-")
		clean = strings.TrimLeft(clean, "+-")
		n, err := strconv.ParseInt(clean, 0, 64)
		if strings.HasPrefix(clean, "0o") {
			n, err = strconv.ParseInt(clean[2:], 8, 64)
		}
		if err != nil {
			return nil, "", err
		}
		if neg {
			n = -n
		}
		return json.Number(strconv.FormatInt(n, 10)), s[len(m):], nil
	}
	return nil, "", errors.New("not a TOML value")
}

func tomlBasic(s string) (string, string, error) {
	j := 1
	for j < len(s) && s[j] != '"' {
		if s[j] == '\n' {
			return "", "", errors.New("unclosed string")
		}
		if s[j] == '\\' {
			j++
		}
		j++
	}
	if j >= len(s) {
		return "", "", errors.New("unclosed string")
	}
	v, err := tomlUnescape(s[1:j], false)
	return v, s[j+1:], err
}

func tomlUnescape(s string, multi bool) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(s) {
			return "", errors.New("a backslash ends a string")
		}
		switch s[i] {
		case 'b':
			b.WriteByte('\b')
		case 't':
			b.WriteByte('\t')
		case 'n':
			b.WriteByte('\n')
		case 'f':
			b.WriteByte('\f')
		case 'r':
			b.WriteByte('\r')
		case 'e':
			b.WriteByte(0x1b)
		case '"':
			b.WriteByte('"')
		case '\\':
			b.WriteByte('\\')
		case 'u', 'U':
			n := 4
			if s[i] == 'U' {
				n = 8
			}
			if i+n >= len(s) {
				return "", errors.New("a short escape")
			}
			r, err := strconv.ParseUint(s[i+1:i+1+n], 16, 32)
			if err != nil || !utf8.ValidRune(rune(r)) {
				return "", errors.New("a bad escape")
			}
			b.WriteRune(rune(r))
			i += n
		default:
			if multi && (s[i] == '\n' || s[i] == ' ' || s[i] == '\t' || s[i] == '\r') {
				// A backslash at the end of a line joins it to the next.
				rest := strings.TrimLeft(s[i:], " \t\r\n")
				i = len(s) - len(rest) - 1
				continue
			}
			return "", fmt.Errorf("unknown escape \\%c", s[i])
		}
	}
	return b.String(), nil
}
