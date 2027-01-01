package oracle

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Canonical writes a value of ParseSigned in the form of RFC 8785 (02 §1).
func Canonical(v any) (string, error) {
	var b strings.Builder
	err := write(&b, v)
	return b.String(), err
}

func write(b *strings.Builder, v any) error {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(t))
	case string:
		writeString(b, t)
	case json.Number:
		return writeNumber(b, t)
	case []any:
		return writeArray(b, t)
	case *Object:
		return writeObject(b, t)
	default:
		return fmt.Errorf("a %T has no canonical form", v)
	}
	return nil
}

func writeArray(b *strings.Builder, list []any) error {
	b.WriteByte('[')
	for i, v := range list {
		if i > 0 {
			b.WriteByte(',')
		}
		if err := write(b, v); err != nil {
			return err
		}
	}
	b.WriteByte(']')
	return nil
}

func writeObject(b *strings.Builder, o *Object) error {
	names := slices.Clone(o.Names)
	slices.SortFunc(names, func(x, y string) int {
		return slices.Compare(utf16.Encode([]rune(x)), utf16.Encode([]rune(y)))
	})
	b.WriteByte('{')
	for i, name := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		writeString(b, name)
		b.WriteByte(':')
		if err := write(b, o.Values[name]); err != nil {
			return err
		}
	}
	b.WriteByte('}')
	return nil
}

func writeString(b *strings.Builder, s string) {
	short := map[rune]string{'"': `\"`, '\\': `\\`, '\b': `\b`, '\f': `\f`, '\n': `\n`, '\r': `\r`, '\t': `\t`}
	b.WriteByte('"')
	for _, r := range s {
		esc, ok := short[r]
		switch {
		case ok:
			b.WriteString(esc)
		case r < 0x20:
			fmt.Fprintf(b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
}

// writeNumber writes a number as Number::toString of ECMAScript does: the
// shortest digits, with an exponent below 1e-6 and from 1e21.
func writeNumber(b *strings.Builder, n json.Number) error {
	f, err := n.Float64()
	if err != nil {
		return err
	}
	if f == 0 { // also -0
		b.WriteByte('0')
		return nil
	}
	if abs := math.Abs(f); abs >= 1e-6 && abs < 1e21 {
		b.WriteString(strconv.FormatFloat(f, 'f', -1, 64))
		return nil
	}
	digits, exponent, _ := strings.Cut(strconv.FormatFloat(f, 'e', -1, 64), "e")
	b.WriteString(digits + "e" + exponent[:1] + strings.TrimLeft(exponent[1:], "0"))
	return nil
}
