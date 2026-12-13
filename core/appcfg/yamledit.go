// SPDX-License-Identifier: Apache-2.0

package appcfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// The YAML editor works on lines, so that comments and layout survive. It
// follows block mappings by indentation and writes values in flow style,
// which for any JSON value is also valid YAML. It refuses what it cannot
// follow safely: several documents in one file, and keys inside lists or
// flow mappings.

var (
	yKeyRE   = regexp.MustCompile(`^(\s*)("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s#'"\-?:,\[\]{}&*!|>%@` + "`" + `][^#]*?|-[^\s#][^#]*?)\s*:(?:[ \t]+(.*?))?\s*$`)
	ySafeKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_./-]*$`)
	yIntRE   = regexp.MustCompile(`^[-+]?[0-9]+$`)
	yFloatRE = regexp.MustCompile(`^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$`)
)

type yline struct {
	indent  int
	content bool // not blank, not a comment, not a document marker
	seq     bool
	isKey   bool
	key     string
	rawKey  string
	inline  string
}

func yscan(ls []string) ([]yline, error) {
	out := make([]yline, len(ls))
	seen := false
	for i, l := range ls {
		t := strings.TrimRight(l, "\r\n")
		trim := strings.TrimSpace(t)
		y := yline{indent: indentOf(t)}
		switch {
		case trim == "" || strings.HasPrefix(trim, "#"):
		case trim == "---" || strings.HasPrefix(trim, "--- ") || trim == "...":
			if seen {
				return nil, errors.New("the file holds more than one YAML document")
			}
		default:
			seen = true
			y.content = true
			if trim == "-" || strings.HasPrefix(trim, "- ") {
				y.seq = true
				break
			}
			if m := yKeyRE.FindStringSubmatch(t); m != nil {
				y.isKey = true
				y.rawKey = m[2]
				y.key = unquoteYAMLKey(m[2])
				y.inline = stripYAMLComment(m[3])
			}
		}
		out[i] = y
	}
	return out, nil
}

func unquoteYAMLKey(k string) string {
	switch {
	case strings.HasPrefix(k, `"`):
		var s string
		if json.Unmarshal([]byte(k), &s) == nil {
			return s
		}
	case strings.HasPrefix(k, "'"):
		return strings.ReplaceAll(k[1:len(k)-1], "''", "'")
	}
	return k
}

func stripYAMLComment(v string) string {
	if v == "" || v[0] == '"' || v[0] == '\'' {
		return strings.TrimSpace(v)
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

// blockEnd is where the block under the key at i ends.
func blockEnd(ys []yline, i int) int {
	for j := i + 1; j < len(ys); j++ {
		if !ys[j].content {
			continue
		}
		if ys[j].indent < ys[i].indent || (ys[j].indent == ys[i].indent && !(ys[j].seq && ys[i].inline == "")) {
			return lastContent(ys, i, j) + 1
		}
	}
	return lastContent(ys, i, len(ys)) + 1
}

// lastContent is the last line with content in [from, to), or from.
func lastContent(ys []yline, from, to int) int {
	for j := to - 1; j > from; j-- {
		if ys[j].content {
			return j
		}
	}
	return from
}

func firstContent(ys []yline, lo, hi int) int {
	for j := lo; j < hi; j++ {
		if ys[j].content {
			return j
		}
	}
	return -1
}

// findKey finds a key among the lines of a mapping.
func findKey(ys []yline, lo, hi int, seg string) (int, error) {
	f := firstContent(ys, lo, hi)
	if f < 0 {
		return -1, nil
	}
	ind := ys[f].indent
	for j := lo; j < hi; j++ {
		y := ys[j]
		if !y.content || y.indent != ind {
			continue
		}
		if y.seq {
			return -1, errors.New("is a list; LinTune sets keys in mappings only")
		}
		if y.isKey && y.key == seg {
			return j, nil
		}
	}
	return -1, nil
}

func yamlFlow(v json.RawMessage) (string, error) {
	var x any
	d := json.NewDecoder(bytes.NewReader(v))
	d.UseNumber()
	if err := d.Decode(&x); err != nil {
		return "", err
	}
	b, err := marshalNoEscape(x)
	return string(b), err
}

func yamlKey(k string) string {
	if ySafeKey.MatchString(k) && !yIntRE.MatchString(k) {
		switch strings.ToLower(k) {
		case "true", "false", "null", "yes", "no", "on", "off", "y", "n", "~":
		default:
			return k
		}
	}
	b, _ := marshalNoEscape(k)
	return string(b)
}

func yamlScalar(t string) any {
	switch {
	case t == "" || t == "~" || t == "null" || t == "Null" || t == "NULL":
		return nil
	case strings.HasPrefix(t, `"`):
		var s string
		if json.Unmarshal([]byte(t), &s) == nil {
			return s
		}
		return t
	case strings.HasPrefix(t, "'") && strings.HasSuffix(t, "'") && len(t) >= 2:
		return strings.ReplaceAll(t[1:len(t)-1], "''", "'")
	case strings.HasPrefix(t, "[") || strings.HasPrefix(t, "{"):
		var x any
		d := json.NewDecoder(strings.NewReader(t))
		d.UseNumber()
		if d.Decode(&x) == nil {
			return x
		}
		return t
	}
	switch t {
	case "true", "True", "TRUE":
		return true
	case "false", "False", "FALSE":
		return false
	}
	if yIntRE.MatchString(t) || yFloatRE.MatchString(t) {
		return json.Number(strings.TrimPrefix(t, "+"))
	}
	return t
}

type yamlEditor struct{}

func (yamlEditor) Get(doc []byte, path []string) (string, bool, error) {
	ls := lines(doc)
	ys, err := yscan(ls)
	if err != nil {
		return "", false, err
	}
	lo, hi := 0, len(ys)
	for k, seg := range path {
		i, err := findKey(ys, lo, hi, seg)
		if err != nil {
			return "", false, fmt.Errorf("%s %v", strings.Join(path[:k], " / "), err)
		}
		if i < 0 {
			return "", false, nil
		}
		if k == len(path)-1 {
			if ys[i].inline == "" && blockEnd(ys, i) > i+1 {
				return "\x00a block", true, nil // not comparable: written again in flow style
			}
			return canonJSON(yamlScalar(ys[i].inline)), true, nil
		}
		if ys[i].inline != "" {
			return "", false, nil
		}
		lo, hi = i+1, blockEnd(ys, i)
	}
	return "", false, nil
}

func (yamlEditor) Set(doc []byte, path []string, value json.RawMessage) ([]byte, error) {
	ls := lines(doc)
	ys, err := yscan(ls)
	if err != nil {
		return nil, err
	}
	flow := ""
	if value != nil {
		if flow, err = yamlFlow(value); err != nil {
			return nil, err
		}
	}
	lo, hi, parentIndent := 0, len(ys), -2
	for k, seg := range path {
		last := k == len(path)-1
		i, err := findKey(ys, lo, hi, seg)
		if err != nil {
			return nil, fmt.Errorf("%s %v", strings.Join(path[:k], " / "), err)
		}
		if i < 0 {
			if value == nil {
				return doc, nil
			}
			ind := parentIndent + 2
			if f := firstContent(ys, lo, hi); f >= 0 {
				ind = ys[f].indent
			}
			at := lo
			if f := firstContent(ys, lo, hi); f >= 0 {
				at = lastContent(ys, lo, hi) + 1
				if !ys[at-1].content {
					at = lo
				}
			}
			var add []string
			for j, s := range path[k:] {
				pad := strings.Repeat(" ", ind+2*j)
				if k+j == len(path)-1 {
					add = append(add, pad+yamlKey(s)+": "+flow+"\n")
				} else {
					add = append(add, pad+yamlKey(s)+":\n")
				}
			}
			return join(insertAt(endLines(ls, at), at, add...)), nil
		}
		end := blockEnd(ys, i)
		pad := strings.Repeat(" ", ys[i].indent)
		if last {
			if value == nil {
				return join(append(append([]string{}, ls[:i]...), ls[end:]...)), nil
			}
			repl := pad + ys[i].rawKey + ": " + flow + "\n"
			return join(append(append(append([]string{}, ls[:i]...), repl), ls[end:]...)), nil
		}
		if ys[i].inline != "" {
			if value == nil {
				return doc, nil
			}
			if strings.HasPrefix(ys[i].inline, "{") || strings.HasPrefix(ys[i].inline, "[") || strings.HasPrefix(ys[i].inline, "&") || strings.HasPrefix(ys[i].inline, "*") {
				return nil, fmt.Errorf("%s is written in flow style or with an anchor; LinTune does not edit inside it", strings.Join(path[:k+1], " / "))
			}
			// A value where a mapping is wanted: it becomes the mapping.
			ls[i] = pad + ys[i].rawKey + ":\n"
			ys[i].inline = ""
			lo, hi, parentIndent = i+1, i+1, ys[i].indent
			continue
		}
		lo, hi, parentIndent = i+1, end, ys[i].indent
	}
	return doc, nil
}
