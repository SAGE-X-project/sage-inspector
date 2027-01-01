package oracle

import (
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	keyTypeX25519  = "X25519KeyAgreementKey2019"
	messageService = "MessageService"
	maxCardEntries = 32
)

// cardSuites gives the algorithm and the proof type of a key type (07 §3).
func cardSuites() map[string][2]string {
	return map[string][2]string{
		"Ed25519VerificationKey2020":        {AlgEd25519, "Ed25519Signature2020"},
		"EcdsaSecp256k1VerificationKey2019": {AlgES256K, "EcdsaSecp256k1Signature2019"},
		keyTypeX25519:                       {},
	}
}

// Card is an agent card that was parsed. Nothing in it is verified.
type Card struct {
	DID       string
	Name      string
	Endpoint  string // URI of the first MessageService
	ProofType string
	Method    string // verificationMethod
	Key       *Key   // the signing key that verificationMethod names

	id    DID
	body  *Object // without the proof
	proof *Object
	keys  []*Object
}

// ReadCard parses a card (07 §3 step 1, 02 §2): its members are those of 07 §1
// and §2, and no others.
func ReadCard(data []byte) (*Card, error) {
	v, err := ParseSigned(data, false)
	if err != nil {
		return nil, at(CardParse, "the card is not signed JSON", err)
	}
	root, err := members(v, "id name description created updated", "@context type publicKey service proof", "capabilities")
	if err != nil {
		return nil, err
	}
	c := &Card{DID: root.text("id"), Name: root.text("name"), body: root.Without("proof")}
	if c.id, err = ParseDID(c.DID); err != nil {
		return nil, at(CardParse, "id", err)
	}
	if c.proof, err = members(root.Values["proof"], "type created verificationMethod proofPurpose proofValue", "", ""); err != nil {
		return nil, err
	}
	c.ProofType, c.Method = c.proof.text("type"), c.proof.text("verificationMethod")
	if c.keys, err = entries(root.Values["publicKey"], "id type controller publicKeyBase58 publicKeyHex"); err != nil {
		return nil, err
	}
	services, err := entries(root.Values["service"], "type uri")
	if err != nil {
		return nil, err
	}
	if len(services) == 0 || services[0].text("type") != messageService {
		return nil, refuse(CardParse, "the first service is not the %s", messageService)
	}
	c.Endpoint = services[0].text("uri")
	return c, c.checkValues(root)
}

// CardKey names one key of a card.
type CardKey struct{ ID, Type string }

// Keys returns the keys that the card lists.
func (c *Card) Keys() []CardKey {
	out := make([]CardKey, len(c.keys))
	for i, e := range c.keys {
		out[i] = CardKey{e.text("id"), e.text("type")}
	}
	return out
}

// checkValues checks the members with a fixed form.
func (c *Card) checkValues(root *Object) error {
	fixed := map[string][]any{
		"@context": {"https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/ed25519-2020/v1", "https://w3id.org/security/suites/secp256k1-2019/v1"},
		"type":     {"Agent", "AIAgent"},
	}
	for name, want := range fixed {
		if got, ok := root.Values[name].([]any); !ok || !slices.Equal(got, want) {
			return refuse(CardParse, "%s is not that of a SAGE card", name)
		}
	}
	if v, ok := root.Values["capabilities"]; ok {
		list, isList := v.([]any)
		if !isList || slices.ContainsFunc(list, func(v any) bool { _, ok := v.(string); return !ok }) {
			return refuse(CardParse, "capabilities is not an array of names")
		}
	}
	for _, t := range []string{root.text("created"), root.text("updated"), c.proof.text("created")} {
		if _, err := time.Parse(time.RFC3339, t); err != nil || !rfc3339.MatchString(t) {
			return refuse(CardParse, "a date is not an RFC 3339 time")
		}
	}
	return nil
}

var rfc3339 = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$`)

// members checks that v is an object with exactly the named members. Those in
// texts are strings.
func members(v any, texts, others, optional string) (*Object, error) {
	o, ok := v.(*Object)
	if !ok {
		return nil, refuse(CardParse, "a part of the card is not an object")
	}
	strs, rest := strings.Fields(texts), strings.Fields(others)
	for _, name := range slices.Concat(strs, rest) {
		if _, ok := o.Values[name]; !ok {
			return nil, refuseMissing(name)
		}
	}
	for _, name := range o.Names {
		_, isText := o.Values[name].(string)
		switch {
		case slices.Contains(strs, name) && !isText:
			return nil, refuse(CardParse, "%s is not a string", name)
		case !slices.Contains(strs, name) && !slices.Contains(rest, name) && name != optional:
			return nil, refuse(CardParse, "unknown member %q", name)
		}
	}
	return o, nil
}

// refuseMissing names the place of a missing member: 07 §1 demands both
// encodings of a key.
func refuseMissing(name string) error {
	place := CardParse
	if strings.HasPrefix(name, "publicKey") && name != "publicKey" {
		place = CardKeys
	}
	return refuse(place, "the member %q is missing", name)
}

func entries(v any, texts string) ([]*Object, error) {
	list, ok := v.([]any)
	if !ok || len(list) > maxCardEntries {
		return nil, refuse(CardParse, "publicKey or service is not an array of at most %d entries", maxCardEntries)
	}
	out := make([]*Object, len(list))
	for i, e := range list {
		var err error
		if out[i], err = members(e, texts, "", ""); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// text returns a member that members found to be a string.
func (o *Object) text(name string) string {
	s, _ := o.Values[name].(string)
	return s
}

// Check makes the checks of 07 §1 and of §3 steps 2, 3 and 4. They show only
// that the card agrees with itself.
func (c *Card) Check() []Step {
	method, options := c.checkMethod(), c.checkOptions()
	steps := []Step{{"keys", CardKeys, c.checkKeys()}, {"verification-method", CardMethod, method}, {"proof-options", CardOptions, options}}
	if c.Key == nil {
		return steps
	}
	return append(steps, Step{"signature", CardProof, c.checkProof()})
}

func (c *Card) checkKeys() error {
	for _, e := range c.keys {
		if _, err := entryKey(e); err != nil {
			return at(CardKeys, e.text("id"), err)
		}
	}
	return nil
}

// entryKey decodes a publicKey entry. The key is nil for X25519.
func entryKey(e *Object) (*Key, error) {
	raw, ok := decodeBase58(e.text("publicKeyBase58"))
	if !ok || hex.EncodeToString(raw) != e.text("publicKeyHex") {
		return nil, refuse(CardKeys, "publicKeyBase58 and publicKeyHex are not the same bytes")
	}
	suite, ok := cardSuites()[e.text("type")]
	if !ok {
		return nil, refuse(CardKeys, "unknown key type %q", e.text("type"))
	}
	if suite[0] == "" {
		if len(raw) != 32 {
			return nil, refuse(CardKeys, "an X25519 key has 32 bytes, not %d", len(raw))
		}
		return nil, nil
	}
	key, err := ParseKey(suite[0], raw)
	if err != nil {
		return nil, err
	}
	if len(raw) != len(key.Bytes) {
		return nil, refuse(CardKeys, "a secp256k1 key in a card has 65 bytes, not %d", len(raw))
	}
	return &key, nil
}

// isKeyNumber reports whether n is a position in the keys[] of a record (07 §1),
// which has a limit (06 §3).
func isKeyNumber(n string) bool {
	i, err := strconv.Atoi(n)
	return err == nil && i >= 1 && i <= maxKeys
}

func (c *Card) checkMethod() error {
	d, n, err := ParseKeyID(c.Method)
	if err != nil {
		return at(CardMethod, "verificationMethod", err)
	}
	if !isKeyNumber(n) || d.Canonical() != c.id.Canonical() {
		return refuse(CardMethod, "verificationMethod is not <DID>#key-<n> with the DID of the card")
	}
	return nil
}

// checkOptions finds the entry of the proof key and sets c.Key.
func (c *Card) checkOptions() error {
	var found []*Object
	for _, e := range c.keys {
		d, n, err := ParseKeyID(e.text("id"))
		if err != nil || !isKeyNumber(n) || d.Canonical() != c.id.Canonical() {
			return refuse(CardOptions, "the id of a key is not <DID>#key-<n> with the DID of the card")
		}
		if owner, err := ParseDID(e.text("controller")); err != nil || owner.Canonical() != c.id.Canonical() {
			return refuse(CardOptions, "the controller of a key is not the DID of the card")
		}
		if _, m, err := ParseKeyID(c.Method); err == nil && m == n {
			found = append(found, e)
		}
	}
	if len(found) != 1 {
		return refuse(CardOptions, "%d keys have the id of verificationMethod, not 1", len(found))
	}
	if suite := cardSuites()[found[0].text("type")]; suite[1] == "" || suite[1] != c.ProofType {
		return refuse(CardOptions, "a key of type %q makes no proof of type %q", found[0].text("type"), c.ProofType)
	}
	if c.proof.text("proofPurpose") != "assertionMethod" {
		return refuse(CardOptions, "proofPurpose is not assertionMethod")
	}
	c.Key, _ = entryKey(found[0]) // checkKeys reports the error
	return nil
}

func (c *Card) checkProof() error {
	sig, ok := decodeBase58(c.proof.text("proofValue"))
	if !ok {
		return refuse(CardProof, "proofValue is not base58 of a signature")
	}
	input, err := Canonical(c.body)
	if err != nil {
		return err
	}
	return at(CardProof, "the card is not signed by the key that it names", c.Key.Verify([]byte(input), sig))
}

// CheckRecord makes the checks of 07 §3 step 5 and of the endpoint against the
// registry record of the agent.
func (c *Card) CheckRecord(r Record) error {
	if d, err := ParseDID(r.DID); err != nil || d.Canonical() != c.id.Canonical() {
		return refuse(CardRecord, "the record is that of another agent")
	}
	if !r.Active {
		return refuse(CardRecord, "the agent is not active")
	}
	if err := r.checkLimits(); err != nil {
		return at(CardRecord, "the record", err)
	}
	if c.Key == nil || !r.Eligible(*c.Key) {
		return refuse(CardRecord, "the key of the proof is not an eligible signing key of the record")
	}
	services, _ := c.body.Values["service"].([]any)
	for _, s := range services {
		if e, ok := s.(*Object); ok && e.text("type") == messageService && e.text("uri") != r.Endpoint {
			return refuse(CardEndpoint, "the %s is not the endpoint of the record", messageService)
		}
	}
	return nil
}
