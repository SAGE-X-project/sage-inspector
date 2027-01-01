package oracle

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limits of signed JSON (02 §2).
const (
	maxSignedBytes = 64 << 10
	maxDepth       = 16
	maxEntries     = 256
)

// Object is a JSON object with its member names in the order received.
type Object struct {
	Names  []string
	Values map[string]any
}

// ParseSigned reads a signed JSON text as 02 §2 demands. Its values are nil,
// bool, string, json.Number, []any and *Object. numbers allows JSON numbers,
// which no signed object of SAGE has.
func ParseSigned(data []byte, numbers bool) (any, error) {
	if len(data) > maxSignedBytes {
		return nil, refuse(JSONSize, "the text has more than %d bytes", maxSignedBytes)
	}
	return parse(data, numbers)
}

// CheckText applies the rules of signed JSON to any other text, such as a file
// of vectors. The caller limits its size.
func CheckText(data []byte) error {
	_, err := parse(data, true)
	return err
}

func parse(data []byte, numbers bool) (any, error) {
	// Valid takes exactly one value, and no byte order mark.
	if !utf8.Valid(data) || !json.Valid(data) {
		return nil, refuse(JSONText, "not one well-formed JSON value in UTF-8")
	}
	if loneSurrogate(data) {
		return nil, refuse(JSONText, "an escape is half of a surrogate pair")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	r := reader{dec: dec, numbers: numbers}
	v, err := r.value(1)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, refuse(JSONText, "data after the value")
	}
	return v, nil
}

type reader struct {
	dec     *json.Decoder
	numbers bool
}

func (r reader) value(depth int) (any, error) {
	tok, err := r.dec.Token()
	if err != nil {
		return nil, refuse(JSONText, "%v", err)
	}
	switch t := tok.(type) {
	case json.Delim:
		if depth > maxDepth {
			return nil, refuse(JSONText, "nested deeper than %d levels", maxDepth)
		}
		if t == '{' {
			return r.object(depth)
		}
		return r.array(depth)
	case json.Number:
		if !r.numbers {
			return nil, refuse(JSONText, "a signed object of SAGE has no number")
		}
	}
	return tok, nil
}

func (r reader) object(depth int) (*Object, error) {
	o := &Object{Values: map[string]any{}}
	folded := map[string]bool{}
	for r.dec.More() {
		tok, err := r.dec.Token()
		if err != nil {
			return nil, refuse(JSONText, "%v", err)
		}
		name, _ := tok.(string)
		if folded[lowerASCII(name)] {
			return nil, refuse(JSONText, "two members of one object are named %q, or differ only in case", name)
		}
		folded[lowerASCII(name)] = true
		if len(o.Names) == maxEntries {
			return nil, refuse(JSONText, "an object has more than %d members", maxEntries)
		}
		v, err := r.value(depth + 1)
		if err != nil {
			return nil, err
		}
		o.Names, o.Values[name] = append(o.Names, name), v
	}
	_, err := r.dec.Token()
	return o, err
}

func (r reader) array(depth int) ([]any, error) {
	list := []any{}
	for r.dec.More() {
		if len(list) == maxEntries {
			return nil, refuse(JSONText, "an array has more than %d elements", maxEntries)
		}
		v, err := r.value(depth + 1)
		if err != nil {
			return nil, err
		}
		list = append(list, v)
	}
	_, err := r.dec.Token()
	return list, err
}

// Without returns the object without one top-level member.
func (o *Object) Without(name string) *Object {
	out := &Object{Values: map[string]any{}}
	for _, n := range o.Names {
		if n != name {
			out.Names, out.Values[n] = append(out.Names, n), o.Values[n]
		}
	}
	return out
}

func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// loneSurrogate looks for a \u escape of a surrogate that is not part of a
// pair. data is valid JSON, so a backslash occurs only in strings.
func loneSurrogate(data []byte) bool {
	unit := func(i int) uint64 {
		if i+6 > len(data) || data[i] != '\\' || data[i+1] != 'u' {
			return 0
		}
		n, _ := strconv.ParseUint(string(data[i+2:i+6]), 16, 16)
		return n
	}
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		switch n := unit(i); {
		case n >= 0xdc00 && n <= 0xdfff:
			return true
		case n >= 0xd800 && n <= 0xdbff:
			if low := unit(i + 6); low < 0xdc00 || low > 0xdfff {
				return true
			}
			i += 11
		default:
			i++ // the escaped byte
		}
	}
	return false
}
