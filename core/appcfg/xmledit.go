// SPDX-License-Identifier: Apache-2.0

package appcfg

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// The XML editor changes the bytes of a file only where a value it manages
// is: the text of an element, or an attribute in a start tag. Everything
// else, comments and layout included, is left as it was. A file may hold
// several top-level elements, as some programs' configuration files do.

var (
	xmlNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,100}$`)
	xmlAttrRE = regexp.MustCompile(`([A-Za-z_:][A-Za-z0-9._:-]*)\s*=\s*("[^"]*"|'[^']*')`)
)

type xelem struct {
	name                   string
	start, startEnd        int // the start tag
	endStart, end          int // the end tag; equal to startEnd when self-closing
	self                   bool
	children               []*xelem
	text                   strings.Builder
	hasChildren, multiText bool
	parent                 *xelem
}

func parseXML(doc []byte) ([]*xelem, error) {
	d := xml.NewDecoder(bytes.NewReader(doc))
	d.Strict = true
	var roots []*xelem
	var stack []*xelem
	for {
		before := int(d.InputOffset())
		tok, err := d.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the file is not well-formed XML: %v", err)
		}
		after := int(d.InputOffset())
		switch t := tok.(type) {
		case xml.StartElement:
			e := &xelem{name: t.Name.Local, start: before, startEnd: after}
			if t.Name.Space != "" {
				e.name = t.Name.Space + ":" + t.Name.Local
			}
			if len(stack) > 0 {
				p := stack[len(stack)-1]
				e.parent = p
				p.children = append(p.children, e)
				p.hasChildren = true
			} else {
				roots = append(roots, e)
			}
			stack = append(stack, e)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, errors.New("the file is not well-formed XML")
			}
			e := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if before == after && after == e.startEnd {
				e.self = true
				e.endStart, e.end = e.startEnd, e.startEnd
			} else {
				e.endStart, e.end = before, after
			}
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].text.Write(t)
			}
		}
	}
	if len(stack) > 0 {
		return nil, errors.New("the file is not well-formed XML: an element is not closed")
	}
	return roots, nil
}

func (e *xelem) child(name string) *xelem {
	for _, c := range e.children {
		if c.name == name {
			return c
		}
	}
	return nil
}

// locate follows a path of elements. It returns the deepest element found
// and how many parts of the path it accounts for.
func locate(roots []*xelem, path []string) (*xelem, int) {
	var cur *xelem
	for _, r := range roots {
		if r.name == path[0] {
			cur = r
			break
		}
	}
	if cur == nil {
		return nil, 0
	}
	n := 1
	for _, seg := range path[1:] {
		if strings.HasPrefix(seg, "@") {
			break
		}
		c := cur.child(seg)
		if c == nil {
			break
		}
		cur, n = c, n+1
	}
	return cur, n
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func attrOf(tag, name string) (val string, loc []int, ok bool) {
	for _, m := range xmlAttrRE.FindAllStringSubmatchIndex(tag, -1) {
		if tag[m[2]:m[3]] == name {
			var x struct {
				V string `xml:"v,attr"`
			}
			v := tag[m[4]+1 : m[5]-1]
			if xml.Unmarshal([]byte("<a v="+tag[m[4]:m[5]]+"/>"), &x) == nil {
				v = x.V
			}
			return v, m, true
		}
	}
	return "", nil, false
}

type xmlEditor struct{}

func (xmlEditor) Get(doc []byte, path []string) (string, bool, error) {
	roots, err := parseXML(doc)
	if err != nil {
		return "", false, err
	}
	attr := ""
	if strings.HasPrefix(path[len(path)-1], "@") {
		attr, path = path[len(path)-1][1:], path[:len(path)-1]
	}
	e, n := locate(roots, path)
	if e == nil || n < len(path) {
		return "", false, nil
	}
	if attr != "" {
		v, _, ok := attrOf(string(doc[e.start:e.startEnd]), attr)
		return v, ok, nil
	}
	if e.hasChildren {
		return "\x00elements", true, nil
	}
	return strings.TrimSpace(e.text.String()), true, nil
}

func lineIndent(doc []byte, at int) string {
	i := bytes.LastIndexByte(doc[:at], '\n') + 1
	j := i
	for j < at && (doc[j] == ' ' || doc[j] == '\t') {
		j++
	}
	return string(doc[i:j])
}

func (xmlEditor) Set(doc []byte, path []string, value json.RawMessage) ([]byte, error) {
	roots, err := parseXML(doc)
	if err != nil {
		return nil, err
	}
	text := ""
	if value != nil {
		if text, err = Canon("xml", value); err != nil {
			return nil, err
		}
	}
	attr := ""
	if strings.HasPrefix(path[len(path)-1], "@") {
		attr, path = path[len(path)-1][1:], path[:len(path)-1]
	}
	e, n := locate(roots, path)
	splice := func(from, to int, with string) []byte {
		out := append([]byte{}, doc[:from]...)
		out = append(out, with...)
		return append(out, doc[to:]...)
	}
	if e != nil && n == len(path) {
		tag := string(doc[e.start:e.startEnd])
		if attr != "" {
			_, loc, ok := attrOf(tag, attr)
			switch {
			case value == nil && ok:
				from := loc[0]
				for from > 0 && (tag[from-1] == ' ' || tag[from-1] == '\t') {
					from--
				}
				return splice(e.start+from, e.start+loc[1], ""), nil
			case value == nil:
				return doc, nil
			case ok:
				return splice(e.start+loc[4], e.start+loc[5], `"`+strings.ReplaceAll(xmlEscape(text), `"`, "&quot;")+`"`), nil
			}
			end := len(tag) - 1
			if strings.HasSuffix(tag, "/>") {
				end = len(tag) - 2
			}
			for end > 0 && (tag[end-1] == ' ' || tag[end-1] == '\t') {
				end--
			}
			return splice(e.start+end, e.start+end, ` `+attr+`="`+strings.ReplaceAll(xmlEscape(text), `"`, "&quot;")+`"`), nil
		}
		if value == nil {
			// The element goes, with its line if it stood alone on one.
			from, to := e.start, e.end
			ind := lineIndent(doc, from)
			if bytes.LastIndexByte(doc[:from], '\n')+1+len(ind) == from {
				if nl := bytes.IndexByte(doc[to:], '\n'); nl >= 0 && strings.TrimSpace(string(doc[to:to+nl])) == "" {
					from -= len(ind)
					to += nl + 1
				}
			}
			return splice(from, to, ""), nil
		}
		if e.hasChildren {
			return nil, fmt.Errorf("%s holds other elements; set one of them", strings.Join(path, " / "))
		}
		if e.self {
			open := strings.TrimRight(strings.TrimSuffix(tag, "/>"), " \t") + ">"
			return splice(e.start, e.end, open+xmlEscape(text)+"</"+e.name+">"), nil
		}
		return splice(e.startEnd, e.endStart, xmlEscape(text)), nil
	}
	if value == nil {
		return doc, nil
	}
	if attr != "" && e != nil && n == len(path) {
		return nil, errors.New("internal: attribute")
	}
	// Create what is missing, inside the deepest element there is.
	rest := path[n:]
	build := func(base, step string) string {
		var b strings.Builder
		for i, seg := range rest {
			pad := base + strings.Repeat(step, i)
			b.WriteString(pad + "<" + seg)
			if i == len(rest)-1 {
				if attr != "" {
					b.WriteString(` ` + attr + `="` + strings.ReplaceAll(xmlEscape(text), `"`, "&quot;") + `"/>`)
				} else {
					b.WriteString(">" + xmlEscape(text) + "</" + seg + ">")
				}
				b.WriteString("\n")
				for j := len(rest) - 2; j >= 0; j-- {
					b.WriteString(base + strings.Repeat(step, j) + "</" + rest[j] + ">\n")
				}
				break
			}
			b.WriteString(">\n")
		}
		return b.String()
	}
	if e == nil {
		add := build("", "  ")
		if len(doc) > 0 && !bytes.HasSuffix(doc, []byte("\n")) {
			add = "\n" + add
		}
		return append(append([]byte{}, doc...), add...), nil
	}
	ind := lineIndent(doc, e.start)
	step := "  "
	if len(e.children) > 0 {
		if ci := lineIndent(doc, e.children[0].start); len(ci) > len(ind) {
			step = ci[len(ind):]
		}
	}
	if e.self {
		tag := string(doc[e.start:e.startEnd])
		open := strings.TrimRight(strings.TrimSuffix(tag, "/>"), " \t") + ">"
		return splice(e.start, e.end, open+"\n"+build(ind+step, step)+ind+"</"+e.name+">"), nil
	}
	if !e.hasChildren && strings.TrimSpace(e.text.String()) != "" {
		return nil, fmt.Errorf("%s holds text, not elements", strings.Join(path[:n], " / "))
	}
	// Before the end tag, on a line of its own.
	at := e.endStart
	lineStart := bytes.LastIndexByte(doc[:at], '\n') + 1
	if strings.TrimSpace(string(doc[lineStart:at])) == "" && lineStart > e.startEnd {
		return splice(lineStart, lineStart, build(ind+step, step)), nil
	}
	return splice(at, at, "\n"+build(ind+step, step)+ind), nil
}
