package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/sage-x-project/sage/core/httpsig"
)

const suites = "../../vectors/0.10.0/"

type testCase struct {
	ID        string          `json:"id"`
	Operation string          `json:"operation"`
	Input     json.RawMessage `json:"input"`
	Expected  struct {
		Verdict string         `json:"verdict"`
		Output  map[string]any `json:"output"`
	} `json:"expected"`
}

func readSuite(t *testing.T, name string) []testCase {
	t.Helper()
	data, err := os.ReadFile(suites + name + ".json") // #nosec G304 -- a suite of this repository
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Cases []testCase `json:"cases"`
	}
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	return s.Cases
}

func call(t *testing.T, id, op string, input json.RawMessage) (response, error) {
	t.Helper()
	q, err := json.Marshal(request{1, "0.10.0", "primitive-foundation", id, op, input})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(bytes.NewReader(q), &out); err != nil {
		return response{}, err
	}
	var r response
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Schema != 1 || r.Case != id {
		t.Fatalf("%s: %v %s", id, err, out.Bytes())
	}
	return r, nil
}

// otherRules names the cases that 0.9.0-draft.1.1 decides in another way than
// the suites, which state 0.10.0.
var otherRules = map[string]string{
	// 0.10.0 demands the parameter tag, 03 §1 refuses it.
	"base-sage-request":       reject,
	"base-sage-response":      reject,
	"wire-http-request-base":  reject,
	"wire-http-response-base": reject,
	// 01 §2 refuses a public key of small order, and no other point for its order.
	"ed25519-identity-R": accept,
	"ed25519-mixed-A":    accept,
	"ed25519-mixed-R":    accept,
	// 01 §1 lets a record hold a compressed secp256k1 key.
	"secp256k1-compressed-key": accept,
	// RFC 8785 writes -0 as 0. Signed objects have no numbers (02 §2).
	"jcs-negative-zero":         accept,
	"jcs-negative-decimal-zero": accept,
	"jcs-negative-underflow":    accept,
	"json-negative-zero":        accept,
	"json-negative-underflow":   accept,
}

// TestSuites runs the cases of the published suites, which hold the
// expectations.
func TestSuites(t *testing.T) {
	seen := map[string]int{}
	others := 0
	for _, suite := range []string{"foundation", "jcs-signatures", "http-signatures", "wire-http-binding", "http-envelope-primitives", "hpke-primitives", "guard-records", "registry-records"} {
		for _, c := range readSuite(t, suite) {
			if operations[c.Operation] == nil || c.Operation == "sage.content-digest" {
				continue
			}
			seen[c.Operation]++
			r, err := call(t, c.ID, c.Operation, c.Input)
			if err != nil {
				t.Errorf("%s: %v", c.ID, err)
				continue
			}
			if other, ok := otherRules[c.ID]; ok {
				others++
				if r.Verdict != other {
					t.Errorf("%s: %s, want %s", c.ID, r.Verdict, other)
				}
				continue
			}
			if r.Verdict != c.Expected.Verdict || !maps.Equal(r.Output, c.Expected.Output) {
				t.Errorf("%s: %+v, want %+v", c.ID, r, c.Expected)
			}
		}
	}
	want := map[string]int{"jcs.canonicalize": 37, "json.syntax": 9, "rfc9421.base": 9, "signature.verify": 60}
	if !maps.Equal(seen, want) || others != len(otherRules) {
		t.Errorf("%v, %d of %d other rules", seen, others, len(otherRules))
	}
}

// TestContentDigest runs the ten digest cases. The version of sage/core in
// go.mod decides one of them, digest-unpadded, in another way than the suite;
// the pin follows the next version.
func TestContentDigest(t *testing.T) {
	n := 0
	for _, c := range readSuite(t, "http-signatures") {
		if c.Operation != "sage.content-digest" {
			continue
		}
		n++
		r, err := call(t, c.ID, c.Operation, c.Input)
		if err != nil {
			t.Errorf("%s: %v", c.ID, err)
			continue
		}
		same := r.Verdict == c.Expected.Verdict && maps.Equal(r.Output, c.Expected.Output)
		if same == (c.ID == "digest-unpadded") {
			t.Errorf("%s: %+v, the suite says %+v", c.ID, r, c.Expected)
		}
	}
	if n != 10 {
		t.Errorf("%d cases", n)
	}
	response := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Digest: " + httpsig.ContentDigest([]byte("{}")) + "\r\n\r\n"
	for body, want := range map[string]string{"{}": accept, "[]": reject, "{": reject} {
		input := fmt.Sprintf(`{"response_hex":"%x","body_repeat":1}`, response+body)
		if r, err := call(t, "response", "sage.content-digest", json.RawMessage(input)); err != nil || r.Verdict != want {
			t.Errorf("response with %q: %+v, %v", body, r, err)
		}
	}
}

func TestUnsupported(t *testing.T) {
	for _, op := range []string{"sage.did.validate", "sage.registry.pop.verify", "sage.http.verify", "sage.session.record.open", "unknown"} {
		if r, err := call(t, "one", op, json.RawMessage("{}")); err != nil || r.Verdict != unsupported || len(r.Output) != 0 {
			t.Errorf("%s: %+v, %v", op, r, err)
		}
	}
}

// TestBadInput: a mistake of the caller is an error and never a verdict.
func TestBadInput(t *testing.T) {
	for _, tc := range []struct{ op, input string }{
		{"jcs.canonicalize", `[]`},
		{"json.syntax", `{"document_hex":"zz"}`},
		{"signature.verify", `[]`},
		{"signature.verify", `{"algorithm":"rsa"}`},
		{"signature.verify", `{"algorithm":"ed25519","public_key_hex":"z"}`},
		{"signature.verify", `{"algorithm":"ed25519","message_hex":"z"}`},
		{"signature.verify", `{"algorithm":"ed25519","signature_hex":"z"}`},
		{"rfc9421.base", `[]`},
		{"rfc9421.base", `{"body_repeat":1}`},
		{"rfc9421.base", `{"body_repeat":1,"request_hex":"z"}`},
		{"rfc9421.base", `{"body_repeat":1,"response_hex":"z"}`},
		{"sage.content-digest", `{"request_hex":"504f5354202f20485454502f312e310d0a0d0a7b","body_repeat":0}`},
		{"sage.content-digest", `{"request_hex":"504f5354202f20485454502f312e310d0a0d0a7b","body_repeat":16777218}`},
		{"sage.content-digest", `{"request_hex":"00","body_repeat":2}`},
	} {
		if r, err := call(t, "one", tc.op, json.RawMessage(tc.input)); err == nil {
			t.Errorf("%s %s: %+v", tc.op, tc.input, r)
		}
	}
	good := `{"schema_version":1,"protocol_version":"0.10.0","profile":"primitive-foundation","case_id":"one","operation":"x","input":{}}`
	if err := run(strings.NewReader(good), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		"", good + "{}", strings.Replace(good, `"input"`, `"expected":{},"input"`, 1), strings.Replace(good, "0.10.0", "0.9.0", 1),
		strings.Replace(good, `"one"`, `""`, 1), strings.Replace(good, "foundation", "foundation-010", 1), strings.Replace(good, `"schema_version":1`, `"schema_version":2`, 1),
	} {
		if err := run(strings.NewReader(text), &bytes.Buffer{}); err == nil {
			t.Errorf("accepted: %s", text)
		}
	}
}

func TestOperations(t *testing.T) {
	want := []string{"jcs.canonicalize", "json.syntax", "rfc9421.base", "sage.content-digest", "signature.verify"}
	if got := slices.Sorted(maps.Keys(operations)); !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
}
