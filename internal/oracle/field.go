package oracle

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// Item is a bare item of RFC 8941 with its parameters. Value is a string,
// int64, bool, []byte, Token or Decimal.
type Item struct {
	Value  any
	Params []Param
}

// Param is one parameter of an item or an inner list.
type Param struct {
	Key   string
	Value any
}

// Token and Decimal keep the text of an item of these types.
type (
	Token   string
	Decimal string
)

// member is one member of a dictionary. List is set for an inner list, and Item
// otherwise. Text is the member as received, without its key.
type member struct {
	Key    string
	Text   string
	IsList bool
	List   []Item
	Item   Item // for an inner list only its parameters are used
}

// dictionary reads the field lines of a name as one dictionary (RFC 8941
// §3.2). It keeps members with the same key, which the caller refuses.
func dictionary(h http.Header, name string) ([]member, error) {
	p := &fieldParser{s: strings.Trim(strings.Join(h.Values(name), ", "), " ")}
	var out []member
	for p.i < len(p.s) {
		m, err := p.member()
		if err != nil {
			return nil, err
		}
		out = append(out, m)
		p.skip(" \t")
		if p.i == len(p.s) {
			break
		}
		if !p.take(',') {
			return nil, p.fail("a comma")
		}
		if p.skip(" \t"); p.i == len(p.s) {
			return nil, p.fail("a member after the comma")
		}
	}
	return out, nil
}

type fieldParser struct {
	s string
	i int
}

func (p *fieldParser) fail(want string) error {
	return fmt.Errorf("byte %d of the field is not %s", p.i, want)
}

func (p *fieldParser) peek(c byte) bool { return p.i < len(p.s) && p.s[p.i] == c }

func (p *fieldParser) take(c byte) bool {
	if !p.peek(c) {
		return false
	}
	p.i++
	return true
}

func (p *fieldParser) skip(set string) { p.run(set) }

// run takes the longest text of characters from set.
func (p *fieldParser) run(set string) string {
	start := p.i
	for p.i < len(p.s) && strings.IndexByte(set, p.s[p.i]) >= 0 {
		p.i++
	}
	return p.s[start:p.i]
}

func (p *fieldParser) key() (string, error) {
	if p.i == len(p.s) || strings.IndexByte(lowers+"*", p.s[p.i]) < 0 {
		return "", p.fail("the start of a key")
	}
	return p.run(lowers + digits + "_-.*"), nil
}

func (p *fieldParser) member() (member, error) {
	key, err := p.key()
	if err != nil {
		return member{}, err
	}
	m := member{Key: key, Item: Item{Value: true}}
	if p.take('=') {
		start := p.i
		if p.take('(') {
			m.IsList = true
			if m.List, err = p.list(); err != nil {
				return member{}, err
			}
		} else if m.Item.Value, err = p.bare(); err != nil {
			return member{}, err
		}
		m.Item.Params, err = p.params()
		m.Text = p.s[start:p.i]
		return m, err
	}
	m.Item.Params, err = p.params()
	return m, err
}

func (p *fieldParser) list() ([]Item, error) {
	out := []Item{}
	for {
		p.skip(" ")
		if p.take(')') {
			return out, nil
		}
		if n := len(out); n > 0 && p.s[p.i-1] != ' ' {
			return nil, p.fail("a space or the end of the list")
		}
		v, err := p.bare()
		if err != nil {
			return nil, err
		}
		params, err := p.params()
		if err != nil {
			return nil, err
		}
		out = append(out, Item{Value: v, Params: params})
	}
}

func (p *fieldParser) params() ([]Param, error) {
	var out []Param
	for p.take(';') {
		p.skip(" ")
		key, err := p.key()
		if err != nil {
			return nil, err
		}
		v := any(true)
		if p.take('=') {
			if v, err = p.bare(); err != nil {
				return nil, err
			}
		}
		out = append(out, Param{key, v})
	}
	return out, nil
}

func (p *fieldParser) bare() (any, error) {
	switch {
	case p.take('"'):
		return p.text()
	case p.take(':'):
		end := strings.IndexByte(p.s[p.i:], ':')
		if end < 0 {
			return nil, p.fail("a byte sequence with an end")
		}
		text := p.s[p.i : p.i+end]
		if strings.Trim(text, letters+digits+"+/=") != "" { // the decoder skips line breaks
			return nil, p.fail("the start of a byte sequence in base64")
		}
		b, err := base64.StdEncoding.Strict().DecodeString(text)
		p.i += end + 1
		return b, err
	case p.take('?'):
		if p.take('1') {
			return true, nil
		}
		if p.take('0') {
			return false, nil
		}
		return nil, p.fail("a boolean")
	case p.i < len(p.s) && strings.IndexByte("-"+digits, p.s[p.i]) >= 0:
		return p.number()
	case p.i < len(p.s) && strings.IndexByte(letters+"*", p.s[p.i]) >= 0:
		return Token(p.run(letters + digits + "!#$%&'*+-.^_`|~:/")), nil
	}
	return nil, p.fail("the start of a value")
}

func (p *fieldParser) text() (string, error) {
	var b strings.Builder
	for p.i < len(p.s) {
		c := p.s[p.i]
		p.i++
		switch {
		case c == '"':
			return b.String(), nil
		case c == '\\':
			if !p.peek('"') && !p.peek('\\') {
				return "", p.fail("an escaped quote or backslash")
			}
			c = p.s[p.i]
			p.i++
		case c < 0x20 || c > 0x7e:
			return "", p.fail("printable ASCII")
		}
		b.WriteByte(c)
	}
	return "", p.fail("the end of a string")
}

func (p *fieldParser) number() (any, error) {
	start := p.i
	p.take('-')
	whole := p.run(digits)
	if p.take('.') {
		if part := p.run(digits); whole == "" || len(whole) > 12 || part == "" || len(part) > 3 {
			return nil, p.fail("a decimal")
		}
		return Decimal(p.s[start:p.i]), nil
	}
	if whole == "" || len(whole) > 15 {
		return nil, p.fail("an integer of at most 15 digits")
	}
	return strconv.ParseInt(p.s[start:p.i], 10, 64)
}

// serialize writes an inner list as RFC 8941 §4.1 does.
func serialize(list []Item, params []Param) string {
	out := make([]string, len(list))
	for i, item := range list {
		out[i] = item.String()
	}
	return "(" + strings.Join(out, " ") + ")" + writeParams(params)
}

// String writes the item as RFC 8941 §4.1 does.
func (i Item) String() string { return writeBare(i.Value) + writeParams(i.Params) }

// writeParams writes the last value of a repeated key, in the place of the
// first one (RFC 8941 §3.1.2).
func writeParams(params []Param) string {
	last, order := map[string]any{}, []string{}
	for _, p := range params {
		if _, seen := last[p.Key]; !seen {
			order = append(order, p.Key)
		}
		last[p.Key] = p.Value
	}
	out := ""
	for _, key := range order {
		out += ";" + key
		if last[key] != true {
			out += "=" + writeBare(last[key])
		}
	}
	return out
}

func writeBare(v any) string {
	switch t := v.(type) {
	case string:
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(t) + `"`
	case []byte:
		return ":" + base64.StdEncoding.EncodeToString(t) + ":"
	case bool:
		if t {
			return "?1"
		}
		return "?0"
	}
	return fmt.Sprint(v) // an integer, a token or a decimal
}
