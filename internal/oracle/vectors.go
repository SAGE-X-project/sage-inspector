package oracle

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Suites returns the vector suites that this package makes statements about.
func Suites() []string { return []string{"crypto", "jcs", "did", "rfc9421"} }

// ErrNoStatement is returned for an input that this package does not read.
var ErrNoStatement = errors.New("the inspector makes no statement of its own about this input")

// Refuse reads the input of a reject vector and returns the *Refusal of the
// first step that refuses it, or nil when every step accepts it. Any other
// error means that the input was not examined.
func Refuse(suite string, input map[string]any) error {
	in := args{m: input}
	var verdict error
	switch {
	case suite == "crypto" && in.has("signature"):
		verdict = refuseSignature(&in)
	case suite == "jcs" && in.has("json"):
		_, verdict = ParseSigned([]byte(in.text("json")), false)
	case suite == "jcs" && in.has("json_hex"):
		_, verdict = ParseSigned(in.bytes("json_hex"), false)
	case suite == "did" && in.has("card_json"):
		verdict = refuseCard(&in)
	case suite == "did" && in.has("record"):
		_, _, verdict = in.record("record").SigningKey()
	case suite == "did" && in.has("did"):
		_, verdict = ParseDID(in.text("did"))
	case suite == "rfc9421" && in.has("fields"):
		verdict = refuseMessages(&in)
	default:
		return ErrNoStatement
	}
	if in.err != nil {
		return in.err
	}
	return verdict
}

func refuseSignature(in *args) error {
	key, err := ParseKey(in.text("alg"), in.bytes("public_key"))
	if err != nil {
		return err
	}
	return key.Verify(in.bytes("message"), in.bytes("signature"))
}

func refuseCard(in *args) error {
	record := in.record("record")
	c, err := ReadCard([]byte(in.text("card_json")))
	if err != nil {
		return err
	}
	for _, s := range c.Check() {
		if s.Err != nil {
			return s.Err
		}
	}
	return c.CheckRecord(record)
}

// refuseMessages checks the messages in the order in which one receiver saw
// them. Those of rejected_first must be refused, and those of prior accepted.
func refuseMessages(in *args) error {
	seen := map[string]bool{}
	now := time.Unix(in.number("verify_at"), 0)
	for _, m := range in.list("rejected_first") {
		if accept(m, now, seen) == nil {
			return errors.New("a message of rejected_first is accepted")
		}
	}
	for _, m := range in.list("prior") {
		if err := accept(m, now, seen); err != nil {
			return fmt.Errorf("a message of prior is refused: %w", err)
		}
	}
	return accept(in, now, seen)
}

// accept runs the steps of 03 §5 up to the replay store, which is seen.
func accept(in *args, now time.Time, seen map[string]bool) error {
	m, label := in.message(), in.text("key_label")
	if in.err != nil {
		return in.err
	}
	sig, err := ReadSignature(m.Header, "")
	if err != nil {
		return err
	}
	key, err := LabelKey(label)
	if err != nil {
		return err
	}
	for _, s := range m.Check(sig, &key, now) {
		if s.Err != nil {
			return s.Err
		}
	}
	d, _, err := ParseKeyID(sig.KeyID)
	if err != nil {
		return err
	}
	pair := d.Canonical() + " " + sig.Nonce
	if sig.Nonce != "" && seen[pair] {
		return refuse(MessageReplay, "the nonce was used before by this agent")
	}
	seen[pair] = true
	return nil
}

// Received is the message of an rfc9421 vector as its receiver sees it.
type Received struct {
	Message Message
	Key     Key
	Now     time.Time
}

// ReadReceived reads the message of a reject vector of the suite rfc9421.
func ReadReceived(input map[string]any) (Received, error) {
	in := args{m: input}
	r := Received{Message: in.message(), Now: time.Unix(in.number("verify_at"), 0)}
	key, err := LabelKey(in.text("key_label"))
	r.Key = key
	return r, errors.Join(in.err, err)
}

// args reads the input of a vector. The first failure stays in err.
type args struct {
	m   map[string]any
	err error
}

func (a *args) has(name string) bool { _, ok := a.m[name]; return ok }

func (a *args) fail(name string) {
	if a.err == nil {
		a.err = fmt.Errorf("the input has no usable member %q", name)
	}
}

func (a *args) text(name string) string {
	s, ok := a.m[name].(string)
	if !ok {
		a.fail(name)
	}
	return s
}

func (a *args) bytes(name string) []byte {
	b, err := hex.DecodeString(a.text(name))
	if err != nil {
		a.fail(name)
	}
	return b
}

func (a *args) number(name string) int64 {
	n, _ := a.m[name].(json.Number)
	i, err := n.Int64()
	if err != nil {
		a.fail(name)
	}
	return i
}

// object returns a member that is an object. Its failures are those of a.
func (a *args) object(name string) *args {
	o, ok := a.m[name].(map[string]any)
	if !ok {
		a.fail(name)
	}
	return &args{m: o}
}

// list returns the objects of an array, or none when the member is missing.
func (a *args) list(name string) []*args {
	var out []*args
	list, _ := a.m[name].([]any)
	for _, v := range list {
		o, ok := v.(map[string]any)
		if !ok {
			a.fail(name)
		}
		out = append(out, &args{m: o})
	}
	return out
}

func (a *args) record(name string) Record {
	o := a.object(name)
	r := Record{DID: o.text("did"), Active: o.m["is_active"] == true}
	if o.has("endpoint") {
		r.Endpoint = o.text("endpoint")
	}
	for _, k := range o.list("keys") {
		if _, isBool := k.m["verified"].(bool); !isBool {
			k.fail("verified")
		}
		r.Keys = append(r.Keys, RecordKey{Type: int(k.number("type")), Data: k.bytes("key_data"), Signature: k.bytes("signature")})
		if k.err != nil {
			a.err = k.err
		}
	}
	if o.err != nil {
		a.err = o.err
	}
	return r
}

// message reads a request (method, url) or a response (status, request).
func (a *args) message() Message {
	m := Message{Header: http.Header{}, Body: []byte(a.text("body"))}
	lines, _ := a.m["fields"].([]any)
	for _, l := range lines {
		pair, _ := l.([]any)
		if len(pair) != 2 {
			a.fail("fields")
			return m
		}
		name, _ := pair[0].(string)
		value, _ := pair[1].(string)
		m.Header.Add(name, value)
	}
	if !a.has("status") {
		m.Method, m.Target = a.text("method"), a.text("url")
		return m
	}
	m.Status = int(a.number("status"))
	o := a.object("request")
	request := o.message()
	m.Request = &request
	if o.err != nil {
		a.err = o.err
	}
	return m
}
