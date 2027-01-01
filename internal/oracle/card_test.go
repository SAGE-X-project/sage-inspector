package oracle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

type object = map[string]any

// encodeBase58 is the inverse of decodeBase58.
func encodeBase58(b []byte) string {
	n, out := new(big.Int).SetBytes(b), ""
	for m := new(big.Int); n.Sign() > 0; {
		n.DivMod(n, big.NewInt(58), m)
		out = string(base58Digits[m.Int64()]) + out
	}
	for i := 0; i < len(b) && b[i] == 0; i++ {
		out = "1" + out
	}
	return out
}

func TestBase58(t *testing.T) {
	for in, want := range map[string]string{"": "", "61": "2g", "00000000000000000000": "1111111111", "0000ff": "115Q",
		"00eb15231dfceb60925886b67d065299925915aeb172c06647": "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L"} {
		b, _ := hex.DecodeString(in)
		if got, ok := decodeBase58(want); !ok || hex.EncodeToString(got) != in || encodeBase58(b) != want {
			t.Errorf("%s: %x", want, got)
		}
	}
	for _, s := range []string{"0", "O", "I", "l", " 2g", "2g\n", "é", strings.Repeat("1", 66), strings.Repeat("z", 90), strings.Repeat("z", 1<<16)} {
		if b, ok := decodeBase58(s); ok {
			t.Errorf("%.20q decodes to %x", s, b)
		}
	}
}

// testCard returns the published card of agent-a, and its key.
func testCard(t *testing.T) (object, Key) {
	t.Helper()
	for _, v := range published(t, "did") {
		if v.Name == "a2a-card-proof-ed25519" {
			var card object
			if err := json.Unmarshal([]byte(v.Output["card_json"].(string)), &card); err != nil {
				t.Fatal(err)
			}
			key, err := LabelKey(v.Input["seed_label"].(string))
			if err != nil {
				t.Fatal(err)
			}
			return card, key
		}
	}
	t.Fatal("no card")
	return nil, Key{}
}

func encodeCard(t *testing.T, card object) []byte {
	t.Helper()
	data, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// resign signs the card again, so that only the rule under test is broken.
func resign(t *testing.T, card object) []byte {
	t.Helper()
	proof, ok := card["proof"].(object)
	if !ok {
		return encodeCard(t, card)
	}
	v, err := parse(encodeCard(t, card), true)
	if err != nil {
		t.Fatal(err)
	}
	text, err := Canonical(v.(*Object).Without("proof"))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signWithLabel(labelPrefix+"ed25519/agent-a", []byte(text), nil)
	if err != nil {
		t.Fatal(err)
	}
	proof["proofValue"] = encodeBase58(sig)
	return encodeCard(t, card)
}

func cardRefusal(data []byte, r Record) Place {
	c, err := ReadCard(data)
	if err != nil {
		return PlaceOf(err)
	}
	for _, s := range c.Check() {
		if s.Err != nil {
			return s.Place
		}
	}
	return PlaceOf(c.CheckRecord(r))
}

func TestCardRules(t *testing.T) {
	_, key := testCard(t)
	const id = "did:sage:ethereum:0x1111111111111111111111111111111111111111"
	possession := func(did string) []byte {
		digest := sha256.Sum256([]byte(Challenge(did, key.Bytes)))
		proof, err := signWithLabel(labelPrefix+"ed25519/agent-a", digest[:], digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	proof := possession(id)
	good := Record{DID: id, Active: true, Endpoint: "https://agent-a.example/a2a", Keys: []RecordKey{{typeEd25519, key.Bytes, proof}}}
	entry := func(c object, i int) object { return c["publicKey"].([]any)[i].(object) }
	compressed := testKey(t, k1Label).Bytes
	compressed = append([]byte{2 + compressed[64]&1}, compressed[1:33]...)
	for _, tc := range []struct {
		name   string
		change func(object)
		want   Place
	}{
		{"nothing", func(object) {}, ""},
		{"alias of the DID", func(c object) {
			c["proof"].(object)["verificationMethod"] = strings.Replace(id, "ethereum", "eth", 1) + "#key-1"
		}, ""},
		{"no capabilities", func(c object) { delete(c, "capabilities") }, ""},
		{"another service", func(c object) { c["service"] = append(c["service"].([]any), object{"type": "X", "uri": "x:"}) }, ""},
		{"unknown member", func(c object) { c["x"] = "y" }, CardParse},
		{"no name", func(c object) { delete(c, "name") }, CardParse},
		{"no proof", func(c object) { delete(c, "proof") }, CardParse},
		{"name is a list", func(c object) { c["name"] = []any{} }, CardParse},
		{"id", func(c object) { c["id"] = "did:web:a" }, CardParse},
		{"context", func(c object) { c["@context"] = []any{"https://www.w3.org/ns/did/v1"} }, CardParse},
		{"type", func(c object) { c["type"] = "Agent" }, CardParse},
		{"capabilities", func(c object) { c["capabilities"] = []any{true} }, CardParse},
		{"date", func(c object) { c["updated"] = "2026-09-01" }, CardParse},
		{"hour of one digit", func(c object) { c["updated"] = "2026-09-01T1:00:00Z" }, CardParse},
		{"proof date", func(c object) { c["proof"].(object)["created"] = "now" }, CardParse},
		{"proof member", func(c object) { c["proof"].(object)["domain"] = "x" }, CardParse},
		{"no service", func(c object) { c["service"] = []any{} }, CardParse},
		{"service type", func(c object) { c["service"].([]any)[0].(object)["type"] = "X" }, CardParse},
		{"service member", func(c object) { c["service"].([]any)[0].(object)["x"] = "X" }, CardParse},
		{"key is a text", func(c object) { c["publicKey"] = []any{"x"} }, CardParse},
		{"no base58", func(c object) { delete(entry(c, 0), "publicKeyBase58") }, CardKeys},
		{"upper-case hex", func(c object) { entry(c, 1)["publicKeyHex"] = strings.ToUpper(entry(c, 1)["publicKeyHex"].(string)) }, CardKeys},
		{"unknown key type", func(c object) { entry(c, 1)["type"] = "JsonWebKey2020" }, CardKeys},
		{"short KEM key", func(c object) { entry(c, 1)["publicKeyHex"], entry(c, 1)["publicKeyBase58"] = "61", "2g" }, CardKeys},
		{"compressed key", func(c object) {
			e := entry(c, 1)
			e["type"], e["publicKeyHex"], e["publicKeyBase58"] = "EcdsaSecp256k1VerificationKey2019", hex.EncodeToString(compressed), encodeBase58(compressed)
		}, CardKeys},
		{"small-order key", func(c object) {
			e, b := entry(c, 1), make([]byte, 32)
			e["type"], e["publicKeyHex"], e["publicKeyBase58"] = "Ed25519VerificationKey2020", hex.EncodeToString(b), encodeBase58(b)
		}, CardKeys},
		{"method without a key", func(c object) { c["proof"].(object)["verificationMethod"] = id }, CardMethod},
		{"method key-0", func(c object) { c["proof"].(object)["verificationMethod"] = id + "#key-0" }, CardMethod},
		{"method not there", func(c object) { c["proof"].(object)["verificationMethod"] = id + "#key-3" }, CardOptions},
		{"two keys, one id", func(c object) { entry(c, 1)["id"] = id + "#key-1" }, CardOptions},
		{"key of another agent", func(c object) { entry(c, 1)["id"] = "did:sage:ethereum:0x12#key-2" }, CardOptions},
		{"controller", func(c object) { entry(c, 1)["controller"] = "did:sage:ethereum:0x12" }, CardOptions},
		{"purpose", func(c object) { c["proof"].(object)["proofPurpose"] = "authentication" }, CardOptions},
		{"proof type", func(c object) { c["proof"].(object)["type"] = "DataIntegrityProof" }, CardOptions},
		{"endpoint", func(c object) { c["service"].([]any)[0].(object)["uri"] = "https://other.example" }, CardEndpoint},
		{"second endpoint", func(c object) {
			c["service"] = append(c["service"].([]any), object{"type": messageService, "uri": "x:"})
		}, CardEndpoint},
	} {
		c, _ := testCard(t)
		tc.change(c)
		if got := cardRefusal(resign(t, c), good); got != tc.want {
			t.Errorf("%s: refused at %q, want %q", tc.name, got, tc.want)
		}
	}
	c, _ := testCard(t)
	data := encodeCard(t, c)
	for name, tc := range map[string]struct {
		r    Record
		want Place
	}{
		"inactive":      {Record{DID: id, Endpoint: good.Endpoint, Keys: good.Keys}, CardRecord},
		"another agent": {Record{DID: id + "1", Active: true, Endpoint: good.Endpoint, Keys: []RecordKey{{typeEd25519, key.Bytes, possession(id + "1")}}}, CardRecord},
		"no key":        {Record{DID: id, Active: true, Endpoint: good.Endpoint}, CardRecord},
		"no possession": {Record{DID: id, Active: true, Endpoint: good.Endpoint, Keys: []RecordKey{{typeEd25519, key.Bytes, make([]byte, 64)}}}, CardRecord},
		"KEM key only":  {Record{DID: id, Active: true, Endpoint: good.Endpoint, Keys: []RecordKey{{2, key.Bytes, proof}}}, CardRecord},
	} {
		if got := cardRefusal(data, tc.r); got != tc.want {
			t.Errorf("%s: refused at %q, want %q", name, got, tc.want)
		}
	}
	c["name"] = "another"
	if got := cardRefusal(encodeCard(t, c), good); got != CardProof {
		t.Errorf("changed after the signature: refused at %q", got)
	}
}
