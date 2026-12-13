// SPDX-License-Identifier: Apache-2.0

package appcfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// JSON files have no comments to keep, so the editor keeps what matters:
// the order of keys, and the file's indentation.

type jkind int

const (
	jScalar jkind = iota
	jObject
	jArray
)

type jnode struct {
	kind  jkind
	keys  []string
	vals  []*jnode
	items []*jnode
	raw   json.RawMessage
}

func parseJSON(doc []byte) (*jnode, error) {
	if len(bytes.TrimSpace(doc)) == 0 {
		return &jnode{kind: jObject}, nil
	}
	d := json.NewDecoder(bytes.NewReader(doc))
	d.UseNumber()
	n, err := readJSON(d, 0)
	if err != nil {
		return nil, fmt.Errorf("the file is not JSON: %v", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("the file is not JSON: more than one value")
	}
	return n, nil
}

func readJSON(d *json.Decoder, depth int) (*jnode, error) {
	if depth > 64 {
		return nil, errors.New("nested too deeply")
	}
	tok, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			n := &jnode{kind: jObject}
			for d.More() {
				kt, err := d.Token()
				if err != nil {
					return nil, err
				}
				k, _ := kt.(string)
				v, err := readJSON(d, depth+1)
				if err != nil {
					return nil, err
				}
				n.keys, n.vals = append(n.keys, k), append(n.vals, v)
			}
			_, err := d.Token()
			return n, err
		case '[':
			n := &jnode{kind: jArray}
			for d.More() {
				v, err := readJSON(d, depth+1)
				if err != nil {
					return nil, err
				}
				n.items = append(n.items, v)
			}
			_, err := d.Token()
			return n, err
		}
		return nil, errors.New("unexpected delimiter")
	default:
		b, err := marshalNoEscape(t)
		if err != nil {
			return nil, err
		}
		return &jnode{kind: jScalar, raw: b}, nil
	}
}

func fromValue(v json.RawMessage) (*jnode, error) {
	d := json.NewDecoder(bytes.NewReader(v))
	d.UseNumber()
	return readJSON(d, 0)
}

func (n *jnode) write(b *bytes.Buffer, indent string, level int) {
	pad := func(l int) {
		b.WriteByte('\n')
		b.WriteString(strings.Repeat(indent, l))
	}
	switch n.kind {
	case jScalar:
		b.Write(n.raw)
	case jObject:
		if len(n.keys) == 0 {
			b.WriteString("{}")
			return
		}
		b.WriteByte('{')
		for i, k := range n.keys {
			if i > 0 {
				b.WriteByte(',')
			}
			pad(level + 1)
			kb, _ := marshalNoEscape(k)
			b.Write(kb)
			b.WriteString(": ")
			n.vals[i].write(b, indent, level+1)
		}
		pad(level)
		b.WriteByte('}')
	case jArray:
		if len(n.items) == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteByte('[')
		for i, it := range n.items {
			if i > 0 {
				b.WriteByte(',')
			}
			pad(level + 1)
			it.write(b, indent, level+1)
		}
		pad(level)
		b.WriteByte(']')
	}
}

func marshalNoEscape(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// jsonIndent is the indentation the file uses: that of its first indented
// line, or two spaces.
func jsonIndent(doc []byte) string {
	for _, l := range strings.Split(string(doc), "\n")[1:] {
		if i := indentOf(l); i > 0 && strings.TrimSpace(l) != "" {
			return l[:i]
		}
	}
	return "  "
}

func (n *jnode) value() any {
	var b bytes.Buffer
	n.write(&b, "", 0)
	var x any
	d := json.NewDecoder(&b)
	d.UseNumber()
	_ = d.Decode(&x)
	return x
}

func (n *jnode) child(seg string) (*jnode, int) {
	switch n.kind {
	case jObject:
		for i, k := range n.keys {
			if k == seg {
				return n.vals[i], i
			}
		}
	case jArray:
		if i, err := strconv.Atoi(seg); err == nil && i >= 0 && i < len(n.items) && strconv.Itoa(i) == seg {
			return n.items[i], i
		}
	}
	return nil, -1
}

type jsonEditor struct{}

func (jsonEditor) Get(doc []byte, path []string) (string, bool, error) {
	n, err := parseJSON(doc)
	if err != nil {
		return "", false, err
	}
	for _, seg := range path {
		if n, _ = n.child(seg); n == nil {
			return "", false, nil
		}
	}
	return canonJSON(n.value()), true, nil
}

func (jsonEditor) Set(doc []byte, path []string, value json.RawMessage) ([]byte, error) {
	root, err := parseJSON(doc)
	if err != nil {
		return nil, err
	}
	if root.kind != jObject {
		return nil, errors.New("the file's top level is not an object")
	}
	n := root
	for i, seg := range path[:len(path)-1] {
		c, _ := n.child(seg)
		if c == nil {
			if value == nil {
				return writeJSONDoc(root, doc), nil // nothing to remove
			}
			if n.kind != jObject {
				return nil, fmt.Errorf("%s is a list, and has no entry %q", strings.Join(path[:i], " / "), seg)
			}
			c = &jnode{kind: jObject}
			n.keys, n.vals = append(n.keys, seg), append(n.vals, c)
		}
		if c.kind == jScalar {
			if value == nil {
				return writeJSONDoc(root, doc), nil
			}
			return nil, fmt.Errorf("%s holds a value, not an object", strings.Join(path[:i+1], " / "))
		}
		n = c
	}
	last := path[len(path)-1]
	_, at := n.child(last)
	if value == nil {
		if at >= 0 {
			if n.kind == jObject {
				n.keys = append(n.keys[:at], n.keys[at+1:]...)
				n.vals = append(n.vals[:at], n.vals[at+1:]...)
			} else {
				n.items = append(n.items[:at], n.items[at+1:]...)
			}
		}
		return writeJSONDoc(root, doc), nil
	}
	v, err := fromValue(value)
	if err != nil {
		return nil, err
	}
	switch {
	case at >= 0 && n.kind == jObject:
		n.vals[at] = v
	case at >= 0:
		n.items[at] = v
	case n.kind == jObject:
		n.keys, n.vals = append(n.keys, last), append(n.vals, v)
	default:
		return nil, fmt.Errorf("the list has no entry %q", last)
	}
	return writeJSONDoc(root, doc), nil
}

func writeJSONDoc(root *jnode, orig []byte) []byte {
	var b bytes.Buffer
	root.write(&b, jsonIndent(orig), 0)
	b.WriteByte('\n')
	return b.Bytes()
}

// ValidJSON reports whether a whole file is JSON, for targets whose files
// must be.
func ValidJSON(doc []byte) error {
	_, err := parseJSON(doc)
	if err == nil && len(bytes.TrimSpace(doc)) == 0 {
		return errors.New("the file is empty")
	}
	return err
}
