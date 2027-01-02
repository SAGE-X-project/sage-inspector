package inspect

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/sage-x-project/sage-inspector/internal/oracle"
)

const (
	askedAt   = 1_000_000
	askedBody = `{"amount":1}`
	askedOver = `"@method" "@target-uri" "@authority" "content-digest"`
	askedBy   = `;keyid="did:sage:ethereum:0x11#key-1";created=1000000;nonce="0123456789abcdef"`
)

// askedRequest writes a request whose signature is no signature at all, which
// only a check with the key of its signer can see.
func askedRequest(over, params, more string) string {
	return fmt.Sprintf("POST /pay HTTP/1.1\r\nHost: b.example\r\nContent-Digest: %s\r\nSignature-Input: sig1=(%s)%s\r\nSignature: sig1=:AAAA:\r\n%sContent-Length: %d\r\n\r\n%s",
		oracle.ContentDigest([]byte(askedBody)), over, params, more, len(askedBody), askedBody)
}

// answered returns what is said about a good response to raw, made age seconds
// after it.
func answered(t *testing.T, raw string, age int64, label string) *MessageReport {
	t.Helper()
	req := mustRequest(t, []byte(raw))
	const keyLabel, body = "sage-spec/vectors/ed25519/agent-a", "[]"
	m := oracle.Message{Status: 200, Body: []byte(body), Header: http.Header{
		"Content-Digest": {oracle.ContentDigest([]byte(body))},
		"Signature-Input": {fmt.Sprintf(`sig1=("@status" "@method";req "@target-uri";req "@authority";req "content-digest";req "signature";req "content-digest");keyid="did:sage:ethereum:0x22#key-1";created=%d`,
			askedAt+age)},
		"Signature": {"sig1=:AAAA:"},
	}}
	asked, err := requestMessage(req)
	if err != nil {
		t.Fatal(err)
	}
	m.Request = &asked
	sig, err := oracle.ReadSignature(m.Header, "")
	if err != nil {
		t.Fatal(err)
	}
	base, err := m.Base(sig)
	if err != nil {
		t.Fatal(err)
	}
	// The library makes no response to a request that it refuses.
	seed := sha256.Sum256([]byte(keyLabel))
	value := ed25519.Sign(ed25519.NewKeyFromSeed(seed[:]), []byte(base))
	m.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(value)+":")
	return InspectResponse(&http.Response{StatusCode: m.Status, Header: m.Header, Body: io.NopCloser(strings.NewReader(body))},
		MessageOptions{PublicKey: labelKey(t, keyLabel), Request: req, RequestLabel: label, Now: at(askedAt + age)})
}

func detail(o Outcome, name string) string {
	i := slices.IndexFunc(o.Checks, func(c Check) bool { return c.Name == name })
	if i < 0 {
		return ""
	}
	return o.Checks[i].Detail
}

// TestRequestOfResponse: a response counts as verified only when its request
// passes every step that needs no key. The library refuses the response for some
// of them as well, and never in another way than the inspector.
func TestRequestOfResponse(t *testing.T) {
	good := askedRequest(askedOver, askedBy, "")
	twice := strings.Replace(strings.Replace(good, "Signature-Input: ", "Signature-Input: proxy=();created=1, ", 1), "Signature: ", "Signature: proxy=:AAAA:, ", 1)
	for _, tc := range []struct{ name, raw, label, fails, library string }{
		{"good", good, "", "", CheckPass},
		{"another body", strings.Replace(good, `"amount":1`, `"amount":9`, 1), "", "request-content-digest", CheckFail},
		{"no signature", strings.Replace(good, "sig1=:AAAA:", "nothing at all", 1), "", "request-signature-input", CheckFail},
		{"two lines", askedRequest(askedOver, askedBy, "Signature: sig1=:AAAA:\r\n"), "", "request-signature-input", CheckFail},
		{"no Signature-Input", strings.Replace(good, "Signature-Input", "Signature-Output", 1), "", "request-signature-input", CheckFail},
		{"an empty Signature-Input", strings.Replace(good, "Signature-Input: sig1", "Signature-Input: \r\nX-Other: sig1", 1), "", "request-signature-input", CheckPass},
		{"an empty Signature", strings.Replace(good, "sig1=:AAAA:", "", 1), "", "request-signature-input", CheckPass},
		{"a digest that cannot be read", strings.Replace(good, "sha-256=:", "sha-256=:!", 1), "", "request-content-digest", CheckFail},
		{"another digest", strings.Replace(good, "sha-256=:", "sha-512=:", 1), "", "request-content-digest", CheckFail},
		{"large headers", askedRequest(askedOver, askedBy, "X-Large: "+strings.Repeat("a", 64<<10)+"\r\n"), "", "request-signature-input", CheckFail},
		{"no nonce", askedRequest(askedOver, strings.Split(askedBy, ";nonce")[0], ""), "", "request-parameters", CheckPass},
		{"no @authority", askedRequest(strings.Replace(askedOver, ` "@authority"`, "", 1), askedBy, ""), "", "request-coverage", CheckPass},
		{"another agent", askedRequest(askedOver, askedBy, "X-SAGE-DID: did:sage:ethereum:0x33\r\n"), "", "request-keyid", CheckPass},
		{"expires before created", askedRequest(askedOver, askedBy+";expires=999999", ""), "", "request-timing", CheckPass},
		{"two signatures", twice, "", "request-signature-input", CheckPass},
		{"the other signature", twice, "proxy", "request-parameters", CheckPass},
		{"two signatures and a label", twice, "sig1", "", CheckPass},
	} {
		for _, age := range []int64{0, 10000} {
			r := answered(t, tc.raw, age, tc.label)
			if status(r.Outcome, "signature") != CheckPass {
				t.Fatalf("%s: the response itself is not good: %+v", tc.name, r.Checks)
			}
			if status(r.Outcome, "agreement") != CheckPass || status(r.Outcome, "library") != tc.library {
				t.Errorf("%s: the library: %+v", tc.name, r.Checks)
			}
			if tc.fails != "" {
				if r.Result != ResultRefused || r.Verified || status(r.Outcome, tc.fails) != CheckFail {
					t.Errorf("%s: %s, want a failure of %s: %+v", tc.name, r.Result, tc.fails, r.Checks)
				}
				continue
			}
			want := []string{"request-timing", "request-signature", "request-registry", "request-replay", "registry", "replay"}
			if r.Result != ResultVerified || !slices.Equal(r.NotChecked, want) || status(r.Outcome, "request-agreement") != CheckPass {
				t.Errorf("%s: %s, not checked %v: %+v", tc.name, r.Result, r.NotChecked, r.Checks)
			}
			if d := detail(r.Outcome, "request-signature"); !strings.Contains(d, "the request itself was not verified") {
				t.Errorf("%s: %q", tc.name, d)
			}
			if d := detail(r.Outcome, "request-timing"); !strings.Contains(d, fmt.Sprintf("(%d s ago)", age)) || !strings.Contains(d, "not checked") {
				t.Errorf("%s: %q", tc.name, d)
			}
		}
	}
}

// TestTargetNote: the report says that https is assumed only when the message
// does not hold the scheme.
func TestTargetNote(t *testing.T) {
	for _, tc := range []struct {
		line, target string
		assumed      bool
	}{
		{"/pay?u=http://x", "https://b.example/pay?u=http://x", true},
		{"*", "https://b.example", true},
		{"http://b.example/pay", "http://b.example/pay", false},
		{"https://b.example/pay", "https://b.example/pay", false},
	} {
		raw := strings.Replace(askedRequest(askedOver, askedBy, ""), "/pay", tc.line, 1)
		for _, r := range []*MessageReport{InspectRequest(mustRequest(t, []byte(raw)), MessageOptions{}), answered(t, raw, 0, "")} {
			if d := detail(r.Outcome, "target"); r.Target != tc.target || !strings.HasPrefix(d, tc.target) || strings.Contains(d, "https is assumed") != tc.assumed {
				t.Errorf("%s %s: %q, %q", r.Kind, tc.line, r.Target, d)
			}
		}
	}
	// The caller of the package names the scheme.
	v := publishedVector(t, "rfc9421", "two-labels")
	if d := detail(InspectRequest(vectorRequest(t, v.Input), MessageOptions{}).Outcome, "target"); d != v.Input["url"] {
		t.Errorf("%q", d)
	}
}
