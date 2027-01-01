package oracle

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
)

// Confirm compares the output of a deterministic or verify vector with what
// this package states for its input. It names every member that differs, and
// every member that it did not look at.
func Confirm(suite string, input, output map[string]any) error {
	in := args{m: input}
	c := &comparison{output: output, seen: map[string]bool{}}
	switch {
	case suite == "crypto" && in.has("message"):
		c.signature(&in)
	case suite == "crypto":
		c.keyID(&in)
	case suite == "jcs" && in.has("json"):
		c.canonical(&in)
	case suite == "did" && in.has("valid"):
		c.parsed(&in)
	case suite == "did" && in.has("names"):
		c.chains(&in)
	case suite == "did" && in.has("a"):
		c.equal(&in)
	case suite == "did" && in.has("record"):
		c.selection(&in)
	case suite == "did" && in.has("endpoint"):
		c.card(&in)
	case suite == "did" && in.has("did"):
		c.possession(&in)
	case suite == "rfc9421" && in.has("fields"):
		c.accepted(&in)
	case suite == "rfc9421":
		c.message(&in)
	default:
		return ErrNoStatement
	}
	return errors.Join(in.err, c.result())
}

type comparison struct {
	output map[string]any
	seen   map[string]bool
	errs   []error
}

func (c *comparison) is(name string, own any) {
	c.seen[name] = true
	if got := c.output[name]; !reflect.DeepEqual(got, own) {
		c.errs = append(c.errs, fmt.Errorf("%s is %v, and the inspector states %v", name, got, own))
	}
}

func (c *comparison) check(err error) {
	if err != nil {
		c.errs = append(c.errs, err)
	}
}

func (c *comparison) text(name string) string {
	c.seen[name] = true
	s, ok := c.output[name].(string)
	if !ok {
		c.check(fmt.Errorf("the output has no text %q", name))
	}
	return s
}

func (c *comparison) result() error {
	for name := range c.output {
		if !c.seen[name] {
			c.check(fmt.Errorf("the output has the member %q, which the inspector does not know", name))
		}
	}
	return errors.Join(c.errs...)
}

func (c *comparison) signature(in *args) {
	message, label := in.bytes("message"), ""
	if in.has("seed_label") {
		label = in.text("seed_label")
	} else {
		label = in.text("scalar_label")
	}
	key, err := LabelKey(label)
	if err != nil {
		c.check(err)
		return
	}
	seed := sha256.Sum256([]byte(label))
	c.is("public_key", hex.EncodeToString(key.Bytes))
	sig, err := hex.DecodeString(c.text("signature"))
	c.check(err)
	c.check(key.Verify(message, sig))
	if key.Alg == AlgP256 { // its signature is not deterministic
		c.is("private_scalar", hex.EncodeToString(p256Scalar(seed[:])))
		return
	}
	// The members that are parts of the signature are compared with parts of this
	// one, whose length is known.
	own, err := signWithLabel(label, message, ethcrypto.Keccak256(message))
	if err != nil {
		c.check(err)
		return
	}
	c.is("signature", hex.EncodeToString(own))
	c.is("key_id", key.ID())
	if key.Alg == AlgEd25519 {
		c.is("seed", hex.EncodeToString(seed[:]))
		return
	}
	c.is("private_scalar", hex.EncodeToString(seed[:]))
	c.is("public_key_compressed", hex.EncodeToString(append([]byte{2 + key.Bytes[64]&1}, key.Bytes[1:33]...)))
	c.is("ethereum_address", key.EthereumAddress())
	c.is("signature_rs", hex.EncodeToString(own[:64]))
	c.is("recovery_id", json.Number(fmt.Sprint(own[64])))
}

func (c *comparison) keyID(in *args) {
	if in.has("public_key") {
		key, err := ParseKey(AlgEd25519, in.bytes("public_key"))
		c.check(err)
		c.is("key_id", key.ID())
		return
	}
	key, err := ParseKey(AlgES256K, in.bytes("public_key_compressed"))
	c.check(err)
	c.is("public_key", hex.EncodeToString(key.Bytes))
	c.is("key_id", key.ID())
}

func (c *comparison) canonical(in *args) {
	v, err := ParseSigned([]byte(in.text("json")), true)
	c.check(err)
	text, err := Canonical(v)
	c.check(err)
	sum := sha256.Sum256([]byte(text))
	c.is("canonical", text)
	c.is("canonical_hex", hex.EncodeToString([]byte(text)))
	c.is("sha256", hex.EncodeToString(sum[:]))
}

func (c *comparison) parsed(in *args) {
	valid, _ := in.m["valid"].([]any)
	invalid, _ := in.m["invalid"].([]any)
	parsed, rejected := []any{}, []any{}
	for _, v := range slices.Concat(valid, invalid) {
		s, _ := v.(string)
		d, err := ParseDID(s)
		if err != nil {
			rejected = append(rejected, s)
			continue
		}
		parsed = append(parsed, map[string]any{"chain": d.Chain, "did": s, "identifier": d.Identifier})
	}
	c.is("parsed", parsed)
	c.is("rejected", rejected)
}

func (c *comparison) chains(in *args) {
	names, _ := in.m["names"].([]any)
	own := map[string]any{}
	for _, v := range names {
		name, _ := v.(string)
		if chain, ok := ParseChain(name); ok {
			own[name] = chain
		}
	}
	c.is("chains", own)
	// The input does not say what it is generated from.
	_, err := ParseDID(c.text("generated"))
	c.check(err)
}

func (c *comparison) equal(in *args) {
	a, errA := ParseDID(in.text("a"))
	b, errB := ParseDID(in.text("b"))
	c.check(errors.Join(errA, errB))
	c.is("canonical_a", a.Canonical())
	c.is("canonical_b", b.Canonical())
	c.is("equal", a.Canonical() == b.Canonical())
}

func (c *comparison) selection(in *args) {
	key, typ, err := in.record("record").SigningKey()
	c.check(err)
	c.is("signing_key", hex.EncodeToString(key.Bytes))
	c.is("signing_key_type", json.Number(fmt.Sprint(typ)))
}

func (c *comparison) possession(in *args) {
	did, name := in.text("did"), "seed_label"
	if !in.has(name) {
		name = "scalar_label"
	}
	key, err := LabelKey(in.text(name))
	c.check(err)
	challenge := Challenge(did, key.Bytes)
	c.is("key_data", hex.EncodeToString(key.Bytes))
	c.is("challenge", challenge)
	digest := sha256.Sum256([]byte(challenge))
	own, err := signWithLabel(in.text(name), digest[:], digest[:])
	c.check(err)
	c.is("proof", hex.EncodeToString(own))
}

// card checks a card of 07 §3 against the record that its input describes.
func (c *comparison) card(in *args) {
	card, err := ReadCard([]byte(c.text("card_json")))
	if err != nil {
		c.check(err)
		return
	}
	for _, s := range card.Check() {
		c.check(s.Err)
	}
	name := "seed_label"
	if !in.has(name) {
		name = "scalar_label"
	}
	key, err := LabelKey(in.text(name))
	c.check(err)
	kem, err := kemPublic(in.text("kem_label"))
	c.check(err)
	if card.Key == nil || !card.Key.Equal(key) || len(card.keys) != 2 || card.keys[1].text("publicKeyHex") != hex.EncodeToString(kem) {
		c.check(errors.New("the keys of the card are not those of the labels"))
	}
	if card.DID != in.text("did") || card.Name != in.text("name") || card.Endpoint != in.text("endpoint") ||
		card.body.text("created") != in.text("created") {
		c.check(errors.New("the card does not hold the values of the input"))
	}
	if in.has("proof_created") {
		text, err := Canonical(card.body)
		c.check(err)
		c.is("signing_input", text)
	}
}

// accepted checks a message that is good after others were refused.
func (c *comparison) accepted(in *args) {
	c.is("accepted", refuseMessages(in) == nil)
	now, seen, own := time.Unix(in.number("verify_at"), 0), map[string]bool{}, []any{}
	for _, m := range in.list("rejected_first") {
		if RefusedAt(accept(m, now, seen), MessageDigest) {
			own = append(own, "digest")
		}
	}
	c.is("rejected_first", own)
}

// message checks a signed message that the input describes, and the request
// that it answers.
func (c *comparison) message(in *args) {
	m, key := c.received(in, "")
	if in.has("request") {
		asked := in.object("request")
		request, requestKey := c.received(asked, "request_")
		c.signed(asked, request, requestKey)
		m.Request = &request
	}
	sig := c.signed(in, m, key)
	if sig == nil {
		return
	}
	base, err := m.Base(sig)
	c.check(err)
	c.is("signature_base", base)
	if key.Alg != AlgP256 {
		own, err := signWithLabel(in.text("key_label"), []byte(base), ethcrypto.Keccak256([]byte(base)))
		c.check(err)
		c.is("signature", sig.Label+"=:"+base64.StdEncoding.EncodeToString(own)+":")
	}
}

// signed checks the signature of m, and that it holds the values of the input.
func (c *comparison) signed(in *args, m Message, key Key) *Signature {
	sig, err := ReadSignature(m.Header, in.text("signature_name"))
	if err != nil {
		c.check(err)
		return nil
	}
	for _, s := range m.Check(sig, &key, time.Unix(in.number("created"), 0)) {
		c.check(s.Err)
	}
	covered := make([]any, len(sig.Components))
	for i, name := range sig.Components {
		covered[i] = name
	}
	if !reflect.DeepEqual(in.m["covered"], covered) || sig.KeyID != in.text("keyid") || sig.Alg != in.text("alg") ||
		sig.Nonce != in.text("nonce") || sig.Created != in.number("created") || sig.has("expires") {
		c.check(errors.New("signature_input does not hold the values of the input"))
	}
	c.check(in.err)
	return sig
}

// received builds the message of an input with the fields of the output. Those
// of the request of a response have a prefix.
func (c *comparison) received(in *args, prefix string) (Message, Key) {
	m := Message{Header: map[string][]string{}, Body: []byte(in.text("body"))}
	headers, _ := in.m["headers"].(map[string]any)
	for name, v := range headers {
		s, _ := v.(string)
		m.Header.Set(name, s)
	}
	m.Header.Set("Content-Digest", ContentDigest(m.Body))
	if prefix == "" {
		c.is("content_digest", ContentDigest(m.Body))
	}
	m.Header.Set("Signature-Input", c.text(prefix+"signature_input"))
	m.Header.Set("Signature", c.text(prefix+"signature"))
	if in.has("status") {
		m.Status = int(in.number("status"))
	} else {
		m.Method, m.Target = in.text("method"), in.text("url")
	}
	key, err := LabelKey(in.text("key_label"))
	c.check(errors.Join(err, in.err))
	return m, key
}
