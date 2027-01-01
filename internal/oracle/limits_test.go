package oracle

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestComponentLimit: a signature over more components than 03 §1 allows is not
// returned, so nobody builds its base.
func TestComponentLimit(t *testing.T) {
	list := func(n int) http.Header {
		return http.Header{"Signature-Input": {"a=(" + strings.TrimSuffix(strings.Repeat(`"x" `, n), " ") + ")"}, "Signature": {"a=:AA==:"}}
	}
	if s, err := ReadSignature(list(32), ""); err != nil || len(s.Components) != 32 {
		t.Errorf("32 components: %+v, %v", s, err)
	}
	if s, err := ReadSignature(list(33), ""); PlaceOf(err) != FieldSize || s != nil {
		t.Errorf("33 components: %+v, %v", s, err)
	}
}

// TestLabelsSize: the labels of a message over the limits are not read.
func TestLabelsSize(t *testing.T) {
	h := http.Header{"Signature-Input": {"a=(), b=()"}}
	if got := Labels(h); len(got) != 2 {
		t.Errorf("%v", got)
	}
	if got := Labels(http.Header{"Signature-Input": {"a=()", "b=()"}}); len(got) != 2 { // refused, but explained
		t.Errorf("two lines: %v", got)
	}
	for name, size := range map[string]int{"Signature": maxFieldBytes, "X-Long": maxHeaderBytes} {
		long := h.Clone()
		long.Set(name, strings.Repeat("a", size+1))
		if got := Labels(long); got != nil {
			t.Errorf("%s with %d bytes: %v", name, size+1, got)
		}
	}
}

// TestEmptyDigestLine: a Content-Digest line must hold a digest, also without a
// body.
func TestEmptyDigestLine(t *testing.T) {
	for _, line := range []string{"", " "} {
		m := Message{Header: http.Header{"Content-Digest": {line}}}
		if got := PlaceOf(m.checkDigest()); got != MessageDigest {
			t.Errorf("%q: refused at %q", line, got)
		}
	}
}

// TestByteSequence: nothing but base64 stands between the colons (RFC 8941
// §4.2.7).
func TestByteSequence(t *testing.T) {
	for _, value := range []string{":A\nA==:", ":AA\r==:", ":AA==\n:", ":\r\nAA==:", ":AA==\r\n:", ": AA==:", ":AA= =:", ":AA-_:"} {
		if got, err := dictionary(http.Header{"A": {"a=" + value}}, "A"); err == nil {
			t.Errorf("%q: %+v", value, got)
		}
	}
	if _, err := dictionary(http.Header{"A": {"a=:AA==:, b=::"}}, "A"); err != nil {
		t.Error(err)
	}
}

// TestStatusCode: a status code is one of 100 to 599 (RFC 9110 §15).
func TestStatusCode(t *testing.T) {
	status := Item{Value: "@status"}
	for code, good := range map[int]bool{0: false, 99: false, 100: true, 599: true, 600: false, 999: false} {
		m := Message{Status: code, Request: &Message{}}
		if got, err := m.component(status); (err == nil) != good || (!good && PlaceOf(err) != MessageCover) {
			t.Errorf("%d: %q, %v", code, got, err)
		}
	}
}

// TestCardKeyNumber: n of #key-<n> is a position in keys[], which holds 32
// entries at most.
func TestCardKeyNumber(t *testing.T) {
	for n, good := range map[string]bool{"1": true, "9": true, "32": true, "33": false, "40": false, "99999999999999999999": false} {
		c, _ := testCard(t)
		id := c["id"].(string) + "#key-"
		key, proof := c["publicKey"].([]any), c["proof"].(object)
		key[0].(object)["id"], proof["verificationMethod"] = id+n, id+n
		want := CardMethod
		if good {
			want = CardRecord // it gets as far as the empty record
		}
		if got := cardRefusal(resign(t, c), Record{DID: c["id"].(string)}); got != want {
			t.Errorf("method %s: refused at %q, want %q", n, got, want)
		}
		key[0].(object)["id"], proof["verificationMethod"] = id+"1", id+"1"
		key[1].(object)["id"] = id + n
		if want = CardOptions; good && n != "1" {
			want = CardRecord
		}
		if got := cardRefusal(resign(t, c), Record{DID: c["id"].(string)}); got != want {
			t.Errorf("another key %s: refused at %q, want %q", n, got, want)
		}
	}
}

// TestRecordLimits: a record over the limits of 06 §3 gives no key.
func TestRecordLimits(t *testing.T) {
	key := testKey(t, edLabel)
	c, _ := testCard(t)
	card, err := ReadCard(resign(t, c))
	if err != nil {
		t.Fatal(err)
	}
	card.Check()
	for _, tc := range []struct {
		endpoint, keys int
		active         bool
		want           Place
	}{
		{2048, 32, true, KeySelect}, {2049, 32, true, RecordLimits}, {2048, 33, true, RecordLimits}, {2049, 33, false, RecordActive},
	} {
		r := Record{DID: card.DID, Active: tc.active, Endpoint: strings.Repeat("a", tc.endpoint)}
		for range tc.keys {
			r.Keys = append(r.Keys, RecordKey{Type: typeEd25519, Data: key.Bytes, Signature: make([]byte, 64)})
		}
		if _, _, err := r.SigningKey(); PlaceOf(err) != tc.want {
			t.Errorf("%d bytes, %d keys: %v at %q", tc.endpoint, tc.keys, err, PlaceOf(err))
		}
		err := card.CheckRecord(r)
		if PlaceOf(err) != CardRecord || RefusedAt(err, RecordLimits) != (tc.want == RecordLimits) {
			t.Errorf("card with %d bytes, %d keys: %v", tc.endpoint, tc.keys, err)
		}
	}
}

// TestPriorKey: a message that came before is checked with the key that it
// names.
func TestPriorKey(t *testing.T) {
	for _, v := range published(t, "rfc9421") {
		for _, name := range []string{"prior", "rejected_first"} {
			list, ok := v.Input[name].([]any)
			if !ok {
				continue
			}
			list[0].(object)["key_label"] = labelPrefix + "ed25519/agent-b"
			err := Confirm("rfc9421", v.Input, v.Output)
			if v.Mode == "reject" {
				err = Refuse("rfc9421", v.Input)
			}
			if err == nil || PlaceOf(err) == MessageReplay {
				t.Errorf("%s with another key in %s: %v", v.Name, name, err)
			}
			delete(list[0].(object), "key_label")
			if in := (args{m: list[0].(object)}); accept(&in, time.Unix(0, 0), map[string]bool{}) == nil || in.err == nil {
				t.Errorf("%s: a message without key_label is read", v.Name)
			}
		}
	}
}

// TestOddSignatures: an output that holds no signature differs, and nothing
// else happens.
func TestOddSignatures(t *testing.T) {
	for _, v := range published(t, "crypto") {
		if _, ok := v.Output["signature"]; !ok {
			continue
		}
		for _, other := range []any{"", "zz", "00", strings.Repeat("00", 64), strings.Repeat("00", 65), nil, 7, []any{}, object{}} {
			v.Output["signature"] = other
			if err := Confirm("crypto", v.Input, v.Output); err == nil {
				t.Errorf("%s: %v is a signature", v.Name, other)
			}
		}
	}
}

// TestRegistryFlag: the flag verified decides nothing, but it is a boolean.
func TestRegistryFlag(t *testing.T) {
	for _, v := range published(t, "did") {
		if v.Name != "select-ignores-flag" {
			continue
		}
		key := v.Input["record"].(object)["keys"].([]any)[0].(object)
		for other, good := range map[any]bool{true: true, false: true, "true": false, nil: false} {
			key["verified"] = other
			if err := Confirm("did", v.Input, v.Output); (err == nil) != good {
				t.Errorf("verified %v: %v", other, err)
			}
		}
	}
}

// TestUnknownLabel: a label of no known kind is a difference.
func TestUnknownLabel(t *testing.T) {
	for _, v := range published(t, "crypto") {
		for _, name := range []string{"seed_label", "scalar_label"} {
			if _, ok := v.Input[name]; !ok {
				continue
			}
			v.Input[name] = "x"
			if err := Confirm("crypto", v.Input, v.Output); err == nil || !strings.Contains(err.Error(), "label") {
				t.Errorf("%s: %v", v.Name, err)
			}
		}
	}
}
