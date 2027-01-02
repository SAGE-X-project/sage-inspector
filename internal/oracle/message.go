package oracle

import (
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Limits of 03 §5: the default MaxAge and the recommended MaxClockSkew in
// seconds, and the longest body of a digest.
const (
	maxAge       = 300
	maxSkew      = 60
	maxBodyBytes = 16 << 20
)

// Step is one check of 03 §5 and its result.
type Step struct {
	Name  string
	Place Place
	Err   error // nil when the check passed
}

// Check runs the steps of 03 §5 that need no registry and no replay store:
// steps 2, 3, 5, 6 and 7. Every step runs, also after one that failed. Without
// a key there is no step 6.
func (m Message) Check(s *Signature, key *Key, now time.Time) []Step {
	steps := []Step{
		{"parameters", MessageParams, m.checkParams(s)},
		{"coverage", MessageCover, m.checkCoverage(s)},
		{"keyid", MessageSigner, m.checkSigner(s)},
		{"timing", MessageTime, s.CheckTime(now)},
	}
	if key != nil {
		steps = append(steps, Step{"signature", MessageVerify, m.checkSignature(s, *key)})
	}
	return append(steps, Step{"content-digest", MessageDigest, m.checkDigest()})
}

// CheckAnswered applies the rules of 03 §1 to §3 that the request of a response
// keeps whichever of its signatures counts: its fields are there and can be read,
// and its body is the one of its Content-Digest. Whether it has a signature with a
// label is a check of the request itself. It returns nil for a request.
func (m Message) CheckAnswered() error {
	if m.Request == nil {
		return nil
	}
	h := m.Request.Header
	// The response has to cover both, so it is the coverage that fails.
	if len(h.Values("Signature")) == 0 || len(m.Request.Body) > 0 && len(h.Values("Content-Digest")) == 0 {
		return refuse(MessageCover, "the request has no Signature, or a body and no Content-Digest")
	}
	if err := checkFields(h); err != nil {
		return err
	}
	if len(h.Values("Signature-Input")) == 0 {
		return refuse(MessageParse, "the request has no Signature-Input")
	}
	for _, name := range []string{"Signature-Input", "Signature"} {
		if _, err := dictionary(h, name); err != nil {
			return at(MessageParse, name+" of the request", err)
		}
	}
	return m.Request.checkDigest()
}

func (m Message) checkParams(s *Signature) error {
	for _, p := range s.params {
		var ok bool
		switch p.Key {
		case "keyid", "alg", "nonce":
			_, ok = p.Value.(string)
		case "created", "expires":
			var n int64
			n, ok = p.Value.(int64)
			ok = ok && n >= 0
		default:
			return refuse(MessageParams, "the parameter %q is not one of the five of 03 §1", p.Key)
		}
		if !ok {
			return refuse(MessageParams, "the parameter %q has a value of another type", p.Key)
		}
	}
	if s.has("alg") && !slices.Contains([]string{AlgEd25519, AlgES256K, AlgP256}, s.Alg) {
		return refuse(MessageParams, "alg names no algorithm of 01 §3")
	}
	required := []string{"keyid", "created"}
	if m.Request == nil {
		required = append(required, "nonce")
	}
	for _, name := range required {
		if !s.has(name) {
			return refuse(MessageParams, "the parameter %q is missing", name)
		}
	}
	if s.has("nonce") && (len(s.Nonce) < 16 || len(s.Nonce) > 64 || strings.Trim(s.Nonce, letters+digits+"-_") != "") {
		return refuse(MessageParams, "the nonce is not 16 to 64 letters, digits, - and _")
	}
	return nil
}

func (m Message) checkCoverage(s *Signature) error {
	derived := []string{"@method", "@target-uri", "@authority", "@scheme", "@query"}
	required := derived[:3:3]
	if m.Request != nil {
		required = []string{"@status", "@method;req", "@target-uri;req", "@authority;req", "signature;req"}
		if len(m.Request.Header.Values("Content-Digest")) > 0 || len(m.Request.Body) > 0 {
			required = append(required, "content-digest;req")
		}
	}
	if len(m.Body) > 0 {
		required = append(required, "content-digest")
	}
	for i, item := range s.list {
		name := item.Value.(string) // read refused any other type
		ofRequest := len(item.Params) == 1 && item.Params[0] == Param{"req", true}
		switch {
		case len(item.Params) > 0 && (!ofRequest || m.Request == nil):
			return refuse(MessageCover, "%s has a parameter that is not allowed here", s.Components[i])
		case slices.Index(s.Components, s.Components[i]) != i:
			return refuse(MessageCover, "%s is covered twice", s.Components[i])
		case name != lowerASCII(name):
			return refuse(MessageCover, "%s is not in lower case", s.Components[i])
		case m.Request != nil && !ofRequest && name == "@status":
		case strings.HasPrefix(name, "@") && (!slices.Contains(derived, name) || ofRequest != (m.Request != nil)):
			return refuse(MessageCover, "%s is not a component that a signature here may cover", s.Components[i])
		}
		if _, err := m.component(item); err != nil {
			return err
		}
	}
	for _, name := range required {
		if !s.covers(name) {
			return refuse(MessageCover, "the signature does not cover %s", name)
		}
	}
	return nil
}

func (m Message) checkSigner(s *Signature) error {
	d, _, err := ParseKeyID(s.KeyID)
	if err != nil {
		return at(MessageSigner, "keyid", err)
	}
	if len(m.Header.Values("X-Sage-Did")) == 0 {
		return nil
	}
	header, err := ParseDID(m.Header.Get("X-Sage-Did"))
	if err != nil {
		return at(MessageSigner, "X-SAGE-DID", err)
	}
	if header.Canonical() != d.Canonical() {
		return refuse(MessageSigner, "X-SAGE-DID and keyid name two agents")
	}
	return nil
}

// CheckTime is step 5 of 03 §5.
func (s *Signature) CheckTime(now time.Time) error {
	age := now.Unix() - s.Created
	switch {
	case !s.has("created"):
		return refuse(MessageTime, "created is missing")
	case age > maxAge:
		return refuse(MessageTime, "created is %d s ago, and %d s are the limit", age, maxAge)
	case -age > maxSkew:
		return refuse(MessageTime, "created is %d s in the future, and %d s are the limit", -age, maxSkew)
	case s.has("expires") && (s.Expires <= s.Created || now.Unix() >= s.Expires):
		return refuse(MessageTime, "expires has passed, or is not after created")
	}
	return nil
}

func (m Message) checkSignature(s *Signature, key Key) error {
	if s.has("alg") && s.Alg != key.Alg {
		return refuse(MessageVerify, "alg is %q, and the key is one for %s", s.Alg, key.Alg)
	}
	base, err := m.Base(s)
	if err != nil {
		return at(MessageVerify, "the signature base cannot be built", err)
	}
	return at(MessageVerify, "the signature does not verify with this key", key.Verify([]byte(base), s.value))
}

// ContentDigest returns the Content-Digest of a body (03 §1).
func ContentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

func (m Message) checkDigest() error {
	if len(m.Body) > maxBodyBytes {
		return refuse(MessageDigest, "the body has more than %d bytes", maxBodyBytes)
	}
	members, err := dictionary(m.Header, "Content-Digest")
	if err != nil {
		return at(MessageDigest, "Content-Digest", err)
	}
	if len(m.Header.Values("Content-Digest")) == 0 && len(m.Body) == 0 {
		return nil
	}
	if len(members) != 1 || members[0].Key != "sha-256" || len(members[0].Item.Params) > 0 {
		return refuse(MessageDigest, "Content-Digest is not one sha-256 member")
	}
	sum := sha256.Sum256(m.Body)
	if got, ok := members[0].Item.Value.([]byte); !ok || !slices.Equal(got, sum[:]) {
		return refuse(MessageDigest, "Content-Digest is not the digest of the body")
	}
	return nil
}

// Base rebuilds the signature base (03 §2).
func (m Message) Base(s *Signature) (string, error) {
	var b strings.Builder
	for i, item := range s.list {
		v, err := m.component(item)
		if err != nil {
			return "", err
		}
		b.WriteString(s.Components[i] + ": " + v + "\n")
	}
	return b.String() + `"@signature-params": ` + s.Params, nil
}

// component returns the value of a covered component.
func (m Message) component(item Item) (string, error) {
	name := item.Value.(string)
	for _, p := range item.Params {
		if p.Key == "req" && m.Request != nil {
			m = *m.Request
			break
		}
	}
	switch name {
	case "@method":
		return m.Method, nil
	case "@status":
		if m.Status < 100 || m.Status > 599 { // RFC 9110 §15
			return "", refuse(MessageCover, "%d is no status code", m.Status)
		}
		return strconv.Itoa(m.Status), nil
	case "@target-uri", "@scheme", "@authority", "@query":
		t, err := parseTarget(m.Target)
		return map[string]string{"@target-uri": m.Target, "@scheme": t.scheme, "@authority": t.authority, "@query": t.query}[name], err
	}
	lines := m.Header.Values(name)
	if strings.HasPrefix(name, "@") || len(lines) == 0 {
		return "", refuse(MessageCover, "the message has no value for %s", item)
	}
	trimmed := make([]string, len(lines))
	for i, l := range lines {
		trimmed[i] = strings.Trim(l, " \t")
		// The base is ASCII, and a control character could add a line to it
		// (RFC 9421 §2.5).
		if strings.ContainsFunc(trimmed[i], func(r rune) bool { return r != '\t' && (r < ' ' || r > '~') }) {
			return "", refuse(MessageCover, "%s has a control character or one that is not ASCII", item)
		}
	}
	return strings.Join(trimmed, ", "), nil
}
