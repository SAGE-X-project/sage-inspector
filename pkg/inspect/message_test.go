package inspect

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sage-x-project/sage-inspector/internal/oracle"
)

func publishedVector(t testing.TB, suite, name string) vector {
	t.Helper()
	list, err := readVectors(publishedFiles(), suite)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(v vector) bool { return v.Name == name })
	if i < 0 {
		t.Fatalf("no vector %s/%s", suite, name)
	}
	return list[i]
}

func labelKey(t testing.TB, label string) crypto.PublicKey {
	t.Helper()
	k, err := oracle.LabelKey(label)
	if err != nil {
		t.Fatal(err)
	}
	spec := hex.EncodeToString(k.Bytes)
	if k.Alg == oracle.AlgP256 {
		spec = "p256:" + spec
	}
	pub, err := ParsePublicKey(spec)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func number(t testing.TB, v any) int64 {
	t.Helper()
	n, err := v.(json.Number).Int64()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// rawRequest writes the request of a signing vector as it is on the wire.
func rawRequest(t testing.TB, in, out object, prefix string) []byte {
	t.Helper()
	u, err := url.Parse(in["url"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\n", in["method"], u.RequestURI(), u.Host) + rawRest(in, out, prefix))
}

func rawRest(in, out object, prefix string) string {
	var b strings.Builder
	for name, value := range in["headers"].(object) {
		fmt.Fprintf(&b, "%s: %s\r\n", name, value)
	}
	body := in["body"].(string)
	fmt.Fprintf(&b, "Content-Digest: %s\r\nSignature-Input: %s\r\nSignature: %s\r\nContent-Length: %d\r\n\r\n%s",
		oracle.ContentDigest([]byte(body)), out[prefix+"signature_input"], out[prefix+"signature"], len(body), body)
	return b.String()
}

func mustRequest(t testing.TB, raw []byte) *http.Request {
	t.Helper()
	req, err := ReadRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func at(seconds int64) func() time.Time { return func() time.Time { return time.Unix(seconds, 0) } }

// status returns the status of a check, or "" when the report has none.
func status(o Outcome, name string) string {
	for _, c := range o.Checks {
		if c.Name == name {
			return c.Status
		}
	}
	return ""
}

// TestInspectRequest: a captured request verifies with the key of its signer
// only, and the report says that no registry was asked.
func TestInspectRequest(t *testing.T) {
	for _, name := range []string{"request-ed25519", "request-es256k", "request-ecdsa-p256-sha256"} {
		v := publishedVector(t, "rfc9421", name)
		raw, created := rawRequest(t, v.Input, v.Output, ""), number(t, v.Input["created"])
		key := labelKey(t, v.Input["key_label"].(string))
		r := InspectRequest(mustRequest(t, raw), MessageOptions{PublicKey: key, Now: at(created)})
		if !r.Verified || r.Result != ResultVerified || !slices.Equal(r.NotChecked, []string{"registry", "replay"}) {
			t.Errorf("%s: %s, not checked %v: %+v", name, r.Result, r.NotChecked, r.Checks)
		}
		if r.SignatureBase != v.Output["signature_base"] || r.KeyID != v.Input["keyid"] || r.Target != v.Input["url"] ||
			r.DID+"#key-1" != r.KeyID || r.Algorithm != v.Input["alg"] || r.Nonce != v.Input["nonce"] || r.Created != created ||
			r.Label != "sig1" || len(r.Components) != 7 || r.ContentDigest != r.ExpectedDigest {
			t.Errorf("%s: %+v", name, r)
		}

		r = InspectRequest(mustRequest(t, raw), MessageOptions{Now: at(created)})
		if r.Verified || r.Result != ResultIncomplete || !slices.Equal(r.NotChecked, []string{"signature", "registry", "replay"}) {
			t.Errorf("%s without a key: %s, not checked %v", name, r.Result, r.NotChecked)
		}
		other := labelKey(t, "sage-spec/vectors/ed25519/agent-b")
		r = InspectRequest(mustRequest(t, raw), MessageOptions{PublicKey: other, Now: at(created)})
		if r.Verified || r.Result != ResultRefused || status(r.Outcome, "signature") != CheckFail || status(r.Outcome, "agreement") != CheckPass {
			t.Errorf("%s with another key: %+v", name, r.Outcome)
		}
	}
}

// TestIgnoreAge: the option leaves out one check and says so. The message does
// not count as verified, and every other check is still made.
func TestIgnoreAge(t *testing.T) {
	v := publishedVector(t, "rfc9421", "request-ed25519")
	raw, created := rawRequest(t, v.Input, v.Output, ""), number(t, v.Input["created"])
	key := labelKey(t, v.Input["key_label"].(string))
	old := MessageOptions{PublicKey: key, Now: at(created + 301)}
	if r := InspectRequest(mustRequest(t, raw), old); r.Result != ResultRefused || status(r.Outcome, "timing") != CheckFail || status(r.Outcome, "agreement") != CheckPass {
		t.Fatalf("an old message: %+v", r.Outcome)
	}
	old.IgnoreAge = true
	r := InspectRequest(mustRequest(t, raw), old)
	if r.Verified || r.Result != ResultIncomplete || !slices.Equal(r.NotChecked, []string{"timing", "registry", "replay"}) || status(r.Outcome, "signature") != CheckPass {
		t.Fatalf("with IgnoreAge: %+v", r.Outcome)
	}
	// Also for a message of which the age would be right.
	r = InspectRequest(mustRequest(t, raw), MessageOptions{PublicKey: key, Now: at(created), IgnoreAge: true})
	if r.Verified || r.Result != ResultIncomplete {
		t.Errorf("a new message with IgnoreAge: %+v", r.Outcome)
	}
	tampered := bytes.Replace(raw, []byte("hello"), []byte("HELLO"), 1)
	r = InspectRequest(mustRequest(t, tampered), old)
	if r.Result != ResultRefused || status(r.Outcome, "content-digest") != CheckFail {
		t.Errorf("another body with IgnoreAge: %+v", r.Outcome)
	}
	// expires before created is wrong at any time.
	wrong := publishedVector(t, "rfc9421", "expires-before-created")
	r = InspectRequest(vectorRequest(t, wrong.Input), MessageOptions{PublicKey: key, IgnoreAge: true})
	if r.Result != ResultRefused || status(r.Outcome, "timing") != CheckFail {
		t.Errorf("expires before created with IgnoreAge: %+v", r.Outcome)
	}
}

// vectorRequest returns the request of a reject vector.
func vectorRequest(t testing.TB, in object) *http.Request {
	t.Helper()
	u, err := url.Parse(in["url"].(string))
	if err != nil {
		t.Fatal(err)
	}
	req := &http.Request{Method: in["method"].(string), URL: u, Host: u.Host, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(in["body"].(string)))}
	for _, l := range in["fields"].([]any) {
		req.Header.Add(l.([]any)[0].(string), l.([]any)[1].(string))
	}
	return req
}

// TestRefusedVectors: no message of the reject vectors looks verified, and the
// inspector and the library refuse each at the same step.
func TestRefusedVectors(t *testing.T) {
	list, err := readVectors(publishedFiles(), "rfc9421")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, v := range list {
		if v.Mode != ModeReject {
			continue
		}
		n++
		o := MessageOptions{PublicKey: labelKey(t, v.Input["key_label"].(string)), Now: at(number(t, v.Input["verify_at"]))}
		var r *MessageReport
		if in, ok := v.Input["request"].(object); ok {
			o.Request = vectorRequest(t, in)
			resp := vectorRequest(t, object{"url": in["url"], "method": "", "body": v.Input["body"], "fields": v.Input["fields"]})
			r = InspectResponse(&http.Response{StatusCode: int(number(t, v.Input["status"])), Header: resp.Header, Body: resp.Body}, o)
		} else {
			r = InspectRequest(vectorRequest(t, v.Input), o)
		}
		want := ResultRefused
		if v.Output["code"] == "replay" { // listed as not checked
			want = ResultVerified
		}
		left := 2
		if o.Request != nil { // the same two and what was not checked about the request
			left = 6
		}
		if r.Result != want || r.Verified != (want == ResultVerified) || status(r.Outcome, "agreement") != CheckPass || len(r.NotChecked) != left {
			t.Errorf("%s: %+v", v.Name, r.Outcome)
		}
	}
	if n != 34 {
		t.Errorf("%d vectors", n)
	}
}

func rawResponse(t testing.TB) (raw, request []byte, v vector) {
	t.Helper()
	v = publishedVector(t, "rfc9421", "response-ed25519")
	in := v.Input["request"].(object)
	return []byte("HTTP/1.1 200 OK\r\n" + rawRest(v.Input, v.Output, "")), rawRequest(t, in, v.Output, "request_"), v
}

// TestInspectResponse: a response verifies only for the request it answers.
func TestInspectResponse(t *testing.T) {
	raw, rawReq, v := rawResponse(t)
	inspect := func(rawReq []byte, change func(*MessageOptions)) *MessageReport {
		req := mustRequest(t, rawReq)
		resp, err := ReadResponse(raw, req)
		if err != nil {
			t.Fatal(err)
		}
		o := MessageOptions{PublicKey: labelKey(t, v.Input["key_label"].(string)), Request: req, Now: at(number(t, v.Input["created"]))}
		change(&o)
		r := InspectResponse(resp, o)
		if err := resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
		return r
	}
	same := func(*MessageOptions) {}
	if r := inspect(rawReq, same); !r.Verified || r.SignatureBase != v.Output["signature_base"] || r.Kind != "response" {
		t.Errorf("%+v", r)
	}
	if r := inspect(rawReq, func(o *MessageOptions) { o.PublicKey = nil }); r.Result != ResultIncomplete {
		t.Errorf("without a key: %+v", r.Outcome)
	}
	if r := inspect(bytes.Replace(rawReq, []byte("/mcp/tools/call"), []byte("/mcp/tools/list"), 1), same); r.Result != ResultRefused || status(r.Outcome, "signature") != CheckFail {
		t.Errorf("for another request: %+v", r.Outcome)
	}
	unsigned := withoutLine(rawReq, "Signature")
	if r := inspect(unsigned, same); r.Result != ResultRefused || status(r.Outcome, "agreement") != CheckPass {
		t.Errorf("for a request without a signature: %+v", r.Outcome)
	}
	resp, err := ReadResponse(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := InspectResponse(resp, MessageOptions{}); r.Result != ResultRefused {
		t.Errorf("without a request: %+v", r.Outcome)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
}

// withoutLine takes one header line out of a raw message.
func withoutLine(raw []byte, name string) []byte {
	start := bytes.Index(raw, []byte("\r\n"+name+": ")) + 2
	end := start + bytes.Index(raw[start:], []byte("\r\n")) + 2
	return slices.Concat(raw[:start], raw[end:])
}

// TestTwoSignatures: a message with two signatures is refused unless one is
// named, and still explained.
func TestTwoSignatures(t *testing.T) {
	v := publishedVector(t, "rfc9421", "two-labels")
	o := MessageOptions{PublicKey: labelKey(t, v.Input["key_label"].(string)), Now: at(number(t, v.Input["verify_at"]))}
	r := InspectRequest(vectorRequest(t, v.Input), o)
	if r.Result != ResultRefused || !slices.Equal(r.AllSignatures, []string{"sig1", "sig2"}) || r.Label != "sig1" || r.SignatureBase == "" {
		t.Errorf("%+v", r)
	}
	o.Label = "sig2"
	if r := InspectRequest(vectorRequest(t, v.Input), o); !r.Verified || r.Label != "sig2" {
		t.Errorf("sig2: %+v", r)
	}
	o.Label = "sig3"
	if r := InspectRequest(vectorRequest(t, v.Input), o); r.Result != ResultRefused || status(r.Outcome, "agreement") != CheckPass {
		t.Errorf("sig3: %+v", r)
	}
}

func TestReadMessages(t *testing.T) {
	get := "GET /a%2Fb?q=%7e HTTP/1.1\r\nHost: B.example\r\n"
	req := mustRequest(t, []byte(get+"\r\n\n"))
	m, err := requestMessage(req)
	if err != nil || m.Target != "https://B.example/a%2Fb?q=%7e" || m.Header.Get("Host") != "B.example" || len(m.Body) != 0 {
		t.Errorf("%+v, %v", m, err)
	}
	for line, want := range map[string]string{
		"GET http://b.example/x": "http://b.example/x",
		"GET http://b.example?a": "http://b.example?a",
		"GET /a|b":               "https://c.example/a|b",
		"OPTIONS *":              "https://c.example",
		"CONNECT b.example:8443": "https://b.example:8443/",
	} {
		m, err = requestMessage(mustRequest(t, []byte(line+" HTTP/1.1\r\nHost: c.example\r\n\r\n")))
		if err != nil || m.Target != want {
			t.Errorf("%s: %+v, %v", line, m, err)
		}
	}
	for name, raw := range map[string]string{
		"body without a length": get + "\r\n{}", "short body": get + "Content-Length: 5\r\n\r\n{}", "long body": get + "Content-Length: 1\r\n\r\n{}", "nothing": "",
	} {
		if _, err := ReadRequest([]byte(raw)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	if _, err := ReadResponse([]byte("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{}"), nil); err == nil { //nolint:bodyclose // there is no response
		t.Error("a response with a long body: read")
	}
}

func TestParsePublicKey(t *testing.T) {
	ed, k1 := strings.Repeat("0", 64), "02e4ca58183538cf9b3ae81e0a2b9f77c1f32f2ad256025f856c2182bb548675e3"
	for _, spec := range []string{"0x123e4e4034bebe7db6edcbb65d0f95bf10dab35729cd218da51a72abe7bc7610", k1, " " + k1 + "\n"} {
		if _, err := ParsePublicKey(spec); err != nil {
			t.Errorf("%s: %v", spec, err)
		}
	}
	for _, spec := range []string{"", "zz", "00", "p256:" + k1, "p256:", "03" + ed, ed, "04" + ed + ed} {
		if k, err := ParsePublicKey(spec); err == nil {
			t.Errorf("%q is the key %v", spec, k)
		}
	}
	r := InspectRequest(mustRequest(t, []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n")), MessageOptions{PublicKey: "text"})
	if r.Result != ResultRefused || status(r.Outcome, "key") != CheckFail {
		t.Errorf("%+v", r.Outcome)
	}
}

// TestCompare: a difference between the inspector and the library refuses the
// message, whoever is right.
func TestCompare(t *testing.T) {
	refusal := errors.New("refused")
	for _, tc := range []struct {
		own, library oracle.Place
		err          error
		want         string
	}{
		{"", "", nil, CheckPass},
		{oracle.MessageTime, oracle.MessageTime, refusal, CheckPass},
		{oracle.MessageTime, oracle.MessageVerify, refusal, CheckInfo},
		{oracle.MessageTime, "", refusal, CheckInfo},
		{oracle.MessageTime, "", nil, CheckFail},
		{"", oracle.MessageTime, refusal, CheckFail},
		{"", "", refusal, CheckFail},
	} {
		var o Outcome
		o.compare(tc.own, tc.library, tc.err)
		if got := status(o, "agreement"); got != tc.want {
			t.Errorf("%+v: %s", tc, got)
		}
		if got := status(o, "library"); (got == CheckPass) != (tc.err == nil) {
			t.Errorf("%+v: library %s", tc, got)
		}
	}
	r := MessageReport{SignatureBase: "a"}
	for _, library := range [][]byte{nil, []byte("a"), []byte("b")} {
		r.compareBase(library)
	}
	if r.finish(); len(r.Checks) != 1 || r.Result != ResultRefused {
		t.Errorf("%+v", r.Outcome)
	}
}
