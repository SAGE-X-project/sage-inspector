package oracle

import (
	"net/http"
	"strings"
)

// Limits of 03 §1.
const (
	maxFieldBytes  = 8 << 10
	maxHeaderBytes = 64 << 10
	maxComponents  = 32
)

// Message is an HTTP message as received. Request is the signed request that a
// response answers, and nil for a request.
type Message struct {
	Method  string
	Target  string // absolute URI, as the signer sent the request to it
	Status  int
	Header  http.Header
	Body    []byte
	Request *Message
}

// Signature is one signature of a message, as its fields show it.
type Signature struct {
	Label      string
	Components []string // covered components, as in the signature base
	Params     string   // value of @signature-params
	KeyID      string
	Alg        string
	Nonce      string
	Created    int64
	Expires    int64

	list   []Item
	params []Param
	value  []byte
}

// Labels returns the labels in Signature-Input, in the order received, or none
// for a message over the limits of 03 §1.
func Labels(h http.Header) []string {
	if PlaceOf(checkFields(h)) == FieldSize {
		return nil
	}
	members, _ := dictionary(h, "Signature-Input")
	var out []string
	for _, m := range members {
		out = append(out, m.Key)
	}
	return out
}

// ReadSignature is step 1 of 03 §5. label is "" when the caller names none. A
// signature that can be read but is refused is returned with the refusal, so
// that it can still be explained. One over the limits of 03 §1 is not returned.
func ReadSignature(h http.Header, label string) (*Signature, error) {
	if err := checkFields(h); err != nil && PlaceOf(err) == FieldSize {
		return nil, err
	}
	inputs, err := dictionary(h, "Signature-Input")
	if err != nil {
		return nil, at(MessageParse, "Signature-Input", err)
	}
	values, err := dictionary(h, "Signature")
	if err != nil {
		return nil, at(MessageParse, "Signature", err)
	}
	if len(inputs) == 0 || len(values) == 0 {
		return nil, refuse(MessageParse, "the message has no Signature-Input or no Signature")
	}
	wanted := label
	if label == "" {
		wanted = inputs[0].Key
	}
	sig, err := read(inputs, values, wanted)
	if sig == nil || err != nil {
		return sig, err
	}
	if err := checkFields(h); err != nil {
		return sig, err
	}
	if label == "" && (len(inputs) > 1 || len(values) > 1) {
		return sig, refuse(MessageParse, "the message has more than one signature, and no label was named")
	}
	return sig, nil
}

// checkFields checks the sizes of 03 §1 and the single field lines of 03 §2.
func checkFields(h http.Header) error {
	total := 0
	for name, lines := range h {
		for _, v := range lines {
			total += len(name) + len(": ") + len(v) + len("\r\n")
		}
	}
	if total > maxHeaderBytes {
		return refuse(FieldSize, "the header section has more than %d bytes", maxHeaderBytes)
	}
	for _, name := range []string{"Signature-Input", "Signature"} {
		if len(strings.Join(h.Values(name), ", ")) > maxFieldBytes {
			return refuse(FieldSize, "%s has more than %d bytes", name, maxFieldBytes)
		}
	}
	for _, name := range []string{"Signature-Input", "Signature", "Content-Digest", "X-Sage-Did"} {
		if len(h.Values(name)) > 1 {
			return refuse(MessageParse, "the message has more than one field line of %s", name)
		}
	}
	return nil
}

func read(inputs, values []member, label string) (*Signature, error) {
	input, n := find(inputs, label)
	value, k := find(values, label)
	if n == 0 || !input.IsList {
		return nil, refuse(MessageParse, "Signature-Input has no signature with the label %q", label)
	}
	if len(input.List) > maxComponents {
		return nil, refuse(FieldSize, "the signature covers more than %d components", maxComponents)
	}
	sig := &Signature{Label: label, list: input.List, params: input.Item.Params}
	for _, item := range input.List {
		if _, ok := item.Value.(string); !ok {
			return nil, refuse(MessageParse, "a covered component is not a string")
		}
		sig.Components = append(sig.Components, item.String())
	}
	sig.Params = serialize(sig.list, sig.params)
	sig.fill()
	if n > 1 || k > 1 {
		return sig, refuse(MessageParse, "the label %q is there more than once", label)
	}
	var ok bool
	if sig.value, ok = value.Item.Value.([]byte); k == 0 || !ok {
		return sig, refuse(MessageParse, "Signature has no byte sequence with the label %q", label)
	}
	if len(value.Item.Params) > 0 {
		return sig, refuse(MessageParse, "the member %q of Signature has a parameter", label)
	}
	if input.Text != sig.Params {
		return sig, refuse(MessageParse, "Signature-Input is not in its canonical form")
	}
	return sig, nil
}

func find(members []member, key string) (found member, n int) {
	for _, m := range members {
		if m.Key == key {
			found, n = m, n+1
		}
	}
	return found, n
}

func (s *Signature) fill() {
	for _, p := range s.params {
		text, _ := p.Value.(string)
		number, _ := p.Value.(int64)
		switch p.Key {
		case "keyid":
			s.KeyID = text
		case "alg":
			s.Alg = text
		case "nonce":
			s.Nonce = text
		case "created":
			s.Created = number
		case "expires":
			s.Expires = number
		}
	}
}

func (s *Signature) has(key string) bool {
	for _, p := range s.params {
		if p.Key == key {
			return true
		}
	}
	return false
}

// covers reports whether the signature covers a component, named as in the
// signature base without its quotes, such as @method or @method;req.
func (s *Signature) covers(name string) bool {
	name, flag, _ := strings.Cut(name, ";")
	want := `"` + name + `"`
	if flag != "" {
		want += ";" + flag
	}
	for _, c := range s.Components {
		if c == want {
			return true
		}
	}
	return false
}
