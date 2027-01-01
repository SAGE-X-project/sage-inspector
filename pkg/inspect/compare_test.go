package inspect

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core/crypto"

	"github.com/sage-x-project/sage-inspector/internal/oracle"
)

// rounds is the number of changed inputs that the inspector and the library
// both read. SAGE_COMPARE_ROUNDS sets another one.
func rounds(t *testing.T) int {
	t.Helper()
	text := os.Getenv("SAGE_COMPARE_ROUNDS")
	if text == "" {
		return 3000
	}
	n, err := strconv.Atoi(text)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// change makes one to three small edits of text: a part left out, doubled or
// replaced by something that matters to one of the parsers.
func change(r *rand.Rand, text string) string {
	parts := []string{`"`, `;`, `,`, ` `, `(`, `)`, `=`, `:`, `#`, `0`, `1`, `-`, `A`, `a`, "\t", `\`, `.`, `?1`, `;req`, `;sf`, `;x=1`, "\n", `#key-33`, `"@method"`, `"@status"`, `"@query"`,
		`"@scheme"`, `"host"`, `"Date"`, `expires=1`, `;created=1`, `sig1=()`, `=:AA==:`, `é`, "\x00", `/`, `%20`, `{`, `}`, `[`, `null`, `\u0041`, `\ud800`, `1e3`}
	for range 1 + r.IntN(3) {
		i := r.IntN(len(text) + 1)
		j := min(len(text), i+r.IntN(8))
		switch r.IntN(4) {
		case 0:
			text = text[:i] + text[j:]
		case 1:
			text = text[:j] + text[i:]
		case 2:
			text = text[:i] + parts[r.IntN(len(parts))] + text[i:]
		default:
			text = text[:i] + parts[r.IntN(len(parts))] + text[j:]
		}
	}
	return text
}

// TestCompareMessages: for changed messages the inspector and the library agree
// whether they are refused.
func TestCompareMessages(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- the same inputs in every run
	var seeds []oracle.Received
	list, err := readVectors(publishedFiles(), "rfc9421")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range list {
		if _, ok := v.Input["fields"]; ok {
			m, err := oracle.ReadReceived(v.Input)
			if err != nil {
				t.Fatal(err)
			}
			if len(m.Message.Header.Get("Signature-Input")) < 1000 {
				seeds = append(seeds, m)
			}
		}
	}
	refusals := 0
	for range rounds(t) {
		s := seeds[r.IntN(len(seeds))]
		m := s.Message
		m.Header = m.Header.Clone()
		names := []string{"Signature-Input", "Signature-Input", "Signature", "Content-Digest", "X-Sage-Did", "Date"}
		name := names[r.IntN(len(names))]
		m.Header[name] = []string{change(r, strings.Join(m.Header[name], ", "))}
		if r.IntN(8) == 0 {
			m.Target = change(r, m.Target)
		}
		if r.IntN(50) == 0 { // a message without a body, whose digest has no value
			m.Body, m.Header["Content-Digest"] = nil, []string{""}
		}
		if m.Request != nil && r.IntN(8) == 0 {
			m.Status = []int{0, 99, 100, 599, 600}[r.IntN(5)]
		}
		if compareMessage(t, m, s) {
			refusals++
		}
	}
	if refusals == 0 || refusals == rounds(t) {
		t.Errorf("%d changed messages are refused", refusals)
	}
}

// compareMessage leaves out the signature, which hides every other difference.
func compareMessage(t *testing.T, m oracle.Message, s oracle.Received) (refused bool) {
	t.Helper()
	var own error
	sig, err := oracle.ReadSignature(m.Header, "")
	base := ""
	if err != nil {
		own = err
	} else {
		base, _ = m.Base(sig)
		for _, step := range m.Check(sig, nil, s.Now) {
			if own == nil {
				own = step.Err
			}
		}
	}
	if m.Request == nil && strings.HasSuffix(strings.SplitN(m.Target+"///", "/", 4)[2], ".") {
		return true // the text does not say whether a host may end with a dot
	}
	lib := libraryMessage(m, "", nil, s.Now)
	if (own == nil) != (lib.Err == nil) || (own == nil && base != string(lib.Base)) {
		t.Errorf("inspector: %v\nlibrary: %v (%s)\n%q %q", own, explain(lib.Err), lib.Place, m.Target, m.Header)
	}
	return own != nil
}

// TestCompareCards does the same for agent cards. Most of the changed cards are
// signed again, because the signature hides every other difference.
func TestCompareCards(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4)) // #nosec G404 -- the same inputs in every run
	v := publishedVector(t, "did", "a2a-card-proof-ed25519")
	card, label := v.Output["card_json"].(string), v.Input["seed_label"].(string)
	signed, accepted := 0, 0
	for range rounds(t) {
		data := []byte(change(r, card))
		if r.IntN(2) == 0 {
			data = changeMember(t, r, card)
		}
		again := false
		if r.IntN(4) > 0 {
			if data, again = signAgain(t, data, label); again {
				signed++
			}
		}
		c, own := oracle.ReadCard(data)
		if own == nil {
			for _, s := range c.Check() {
				if own == nil {
					own = s.Err
				}
			}
		}
		if lib := libraryCard(data, time.Unix(0, 0)); (own == nil) != (lib.Err == nil) {
			t.Errorf("inspector: %v\nlibrary: %v\n%s", own, explain(lib.Err), data)
		}
		if own == nil && again {
			accepted++
		}
	}
	// Names, dates and numbers of keys may change in a card that is signed again.
	if signed < rounds(t)/4 || accepted < signed/20 || accepted == signed {
		t.Errorf("%d cards were signed again, and %d of them accepted", signed, accepted)
	}
}

// signAgain signs a card with the key of a label. ok is false when the text is
// no signed JSON with a proof.
func signAgain(t *testing.T, data []byte, label string) (signed []byte, ok bool) {
	t.Helper()
	v, err := oracle.ParseSigned(data, false)
	if err != nil {
		return data, false
	}
	card, _ := v.(*oracle.Object)
	if card == nil {
		return data, false
	}
	proof, _ := card.Values["proof"].(*oracle.Object)
	if proof == nil {
		return data, false
	}
	old, _ := proof.Values["proofValue"].(string)
	text, err := oracle.Canonical(card.Without("proof"))
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte(label))
	value := base58Text(ed25519.Sign(ed25519.NewKeyFromSeed(seed[:]), []byte(text)))
	if old == "" {
		return data, false
	}
	return bytes.Replace(data, []byte(old), []byte(value), 1), true
}

// base58Text encodes the bytes of a signature.
func base58Text(b []byte) string {
	const digits = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	n, m, out := new(big.Int).SetBytes(b), new(big.Int), ""
	for n.Sign() > 0 {
		n.DivMod(n, big.NewInt(58), m)
		out = string(digits[m.Int64()]) + out
	}
	for i := 0; i < len(b) && b[i] == 0; i++ {
		out = "1" + out
	}
	return out
}

// changeMember changes one text in a card that stays JSON.
func changeMember(t *testing.T, r *rand.Rand, card string) []byte {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(card), &v); err != nil {
		t.Fatal(err)
	}
	var texts []func(func(string) any)
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case object:
			names := make([]string, 0, len(v))
			for n := range v {
				names = append(names, n)
			}
			slices.Sort(names)
			for _, n := range names {
				if s, ok := v[n].(string); ok {
					texts = append(texts, func(f func(string) any) { v[n] = f(s) })
				}
				walk(v[n])
			}
		case []any:
			for i := range v {
				if s, ok := v[i].(string); ok {
					texts = append(texts, func(f func(string) any) { v[i] = f(s) })
				}
				walk(v[i])
			}
		}
	}
	walk(v)
	texts[r.IntN(len(texts))](func(s string) any {
		if r.IntN(10) == 0 {
			return nil
		}
		return strings.ToValidUTF8(change(r, s), "")
	})
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// TestCompareKeys: both read the same public keys and signatures.
func TestCompareKeys(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6)) // #nosec G404 -- the same inputs in every run
	algs := []string{oracle.AlgEd25519, oracle.AlgES256K, oracle.AlgP256, "rsa"}
	for range rounds(t) {
		alg := algs[r.IntN(len(algs))]
		raw := make([]byte, []int{32, 33, 64, 65, r.IntN(70)}[r.IntN(5)])
		for i := range raw {
			raw[i] = byte(r.Uint32() & 0xff)
		}
		if len(raw) > 31 && r.IntN(4) == 0 {
			copy(raw[1:31], bytes.Repeat([]byte{[]byte{0, 0xff}[r.IntN(2)]}, 30))
			raw[0], raw[31] = []byte{0, 1, 0xec, 0xed, 0xee}[r.IntN(5)], []byte{0, 0x7f, 0x80, 0xff}[r.IntN(4)]
		}
		_, own := oracle.ParseKey(alg, raw)
		_, _, lib := libraryKey(alg, raw)
		if (own == nil) != (lib == nil) {
			t.Errorf("%s %x: inspector: %v, library: %v", alg, raw, own, explain(lib))
		}
	}
}

// TestCompareSignatures: both take the same signatures of a right key.
func TestCompareSignatures(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8)) // #nosec G404 -- the same inputs in every run
	type signed struct {
		key          *signerKey
		message, sig []byte
	}
	var seeds []signed
	for _, name := range []string{"ed25519-sign", "secp256k1-keccak-sign", "p256-sha256-sign"} {
		v := publishedVector(t, "crypto", name)
		decode := func(o object, member string) []byte {
			b, err := hex.DecodeString(o[member].(string))
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		alg := map[string]string{"ed25519-sign": oracle.AlgEd25519, "secp256k1-keccak-sign": oracle.AlgES256K, "p256-sha256-sign": oracle.AlgP256}[name]
		key, err := newSignerKey(alg, decode(v.Output, "public_key"))
		if err != nil {
			t.Fatal(err)
		}
		seeds = append(seeds, signed{key, decode(v.Input, "message"), decode(v.Output, "signature")})
	}
	accepted := 0
	for i := range rounds(t) {
		s := seeds[i%len(seeds)]
		sig := slices.Clone(s.sig)
		for range r.IntN(3) {
			sig[r.IntN(len(sig))] = []byte{0, 1, 27, 0x7f, 0x80, 0xff, byte(r.Uint32() & 0xff)}[r.IntN(7)]
		}
		if r.IntN(10) == 0 {
			sig = append(sig, 0)[r.IntN(2):]
		}
		own := s.key.own.Verify(s.message, sig)
		parsed, lib := crypto.ParseSignature(s.key.lib.Alg(), sig)
		if lib == nil {
			lib = crypto.Verify(s.key.lib, parsed, s.message)
		}
		if (own == nil) != (lib == nil) {
			t.Errorf("%s %x: inspector: %v, library: %v", s.key.own.Alg, sig, own, explain(lib))
		}
		if own == nil {
			accepted++
		}
	}
	if accepted == 0 {
		t.Error("no signature is accepted")
	}
}
