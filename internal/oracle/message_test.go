package oracle

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"
)

const testKeyID = `keyid="did:sage:eth:0x11#key-1"`

// signedMessage returns m signed with the test key over the given components
// and parameters, whether or not the specification allows them.
func signedMessage(t *testing.T, m Message, input string) Message {
	t.Helper()
	m.Header = m.Header.Clone()
	m.Header.Set("Signature-Input", "sig1="+input)
	m.Header.Set("Signature", "sig1=:AA==:")
	s, err := ReadSignature(m.Header, "")
	if s == nil {
		t.Fatal(err)
	}
	base, err := m.Base(s)
	if err != nil {
		return m // the component has no value
	}
	sig, err := signWithLabel(edLabel, []byte(base), nil)
	if err != nil {
		t.Fatal(err)
	}
	m.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(sig)+":")
	return m
}

func testRequest() Message {
	return Message{Method: "POST", Target: "https://b.example/a?q=1", Body: []byte("{}"),
		Header: http.Header{"Content-Digest": {ContentDigest([]byte("{}"))}, "X-Two": {" a ", "b"}}}
}

// firstRefusal returns the place of the first step that refuses m.
func firstRefusal(t *testing.T, m Message, now int64) Place {
	t.Helper()
	s, err := ReadSignature(m.Header, "")
	if err != nil {
		return PlaceOf(err)
	}
	key := testKey(t, edLabel)
	for _, step := range m.Check(s, &key, time.Unix(now, 0)) {
		if step.Err != nil {
			if PlaceOf(step.Err) != step.Place && PlaceOf(step.Err) != FieldSize {
				t.Errorf("step %s refuses at %q", step.Name, PlaceOf(step.Err))
			}
			return step.Place
		}
	}
	return ""
}

func TestRequestRules(t *testing.T) {
	const three = `"@method" "@target-uri" "@authority"`
	const nonce = `;nonce="0123456789abcdef"`
	params := ";" + testKeyID + ";created=1000" + nonce
	list := "(" + three + ` "content-digest"`
	for _, tc := range []struct {
		name, input string
		now         int64
		want        Place
	}{
		{"good", list + ")" + params, 1000, ""},
		{"all components", list + ` "@scheme" "@query" "x-two")` + params, 1000, ""},
		{"oldest", list + ")" + params, 1300, ""},
		{"too old", list + ")" + params, 1301, MessageTime},
		{"newest", list + ")" + params, 940, ""},
		{"too new", list + ")" + params, 939, MessageTime},
		{"before expires", list + ")" + params + ";expires=1010", 1009, ""},
		{"at expires", list + ")" + params + ";expires=1010", 1010, MessageTime},
		{"expires at created", list + ")" + params + ";expires=1000", 999, MessageTime},
		{"no keyid", list + ");created=1000" + nonce, 1000, MessageParams},
		{"no created", list + ");" + testKeyID + nonce, 1000, MessageParams},
		{"no nonce", list + ");" + testKeyID + ";created=1000", 1000, MessageParams},
		{"short nonce", list + ");" + testKeyID + `;created=1000;nonce="0123456789abcde"`, 1000, MessageParams},
		{"long nonce", list + ");" + testKeyID + `;created=1000;nonce="` + strings.Repeat("a", 65) + `"`, 1000, MessageParams},
		{"nonce with a dot", list + ");" + testKeyID + `;created=1000;nonce="0123456789abcdef."`, 1000, MessageParams},
		{"created as text", list + ");" + testKeyID + `;created="1000"` + nonce, 1000, MessageParams},
		{"created below 0", list + ");" + testKeyID + `;created=-1` + nonce, 0, MessageParams},
		{"keyid as token", list + ");keyid=a;created=1000" + nonce, 1000, MessageParams},
		{"tag", list + ")" + params + `;tag="x"`, 1000, MessageParams},
		{"no method", `("@target-uri" "@authority" "content-digest")` + params, 1000, MessageCover},
		{"no target", `("@method" "@authority" "content-digest")` + params, 1000, MessageCover},
		{"no authority", `("@method" "@target-uri" "content-digest")` + params, 1000, MessageCover},
		{"no digest", "(" + three + ")" + params, 1000, MessageCover},
		{"twice", list + ` "@method")` + params, 1000, MessageCover},
		{"upper case", list + ` "X-Two")` + params, 1000, MessageCover},
		{"status", list + ` "@status")` + params, 1000, MessageCover},
		{"path", list + ` "@path")` + params, 1000, MessageCover},
		{"req", list + ` "x-two";req)` + params, 1000, MessageCover},
		{"absent field", list + ` "x-none")` + params, 1000, MessageCover},
		{"no DID", list + `);keyid="abc";created=1000` + nonce, 1000, MessageSigner},
		{"alg of another key", list + ")" + params + `;alg="es256k"`, 1000, MessageVerify},
		{"alg", list + ")" + params + `;alg="ed25519"`, 1000, ""},
		{"unknown alg", list + ")" + params + `;alg="hmac-sha256"`, 1000, MessageParams},
	} {
		if got := firstRefusal(t, signedMessage(t, testRequest(), tc.input), tc.now); got != tc.want {
			t.Errorf("%s: refused at %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestChangedRequest: a change after the signature is found by its own step.
func TestChangedRequest(t *testing.T) {
	good := signedMessage(t, testRequest(), `("@method" "@target-uri" "@authority" "content-digest" "x-two");`+testKeyID+`;created=1000;nonce="0123456789abcdef"`)
	header := func(name string, lines ...string) func(*Message) {
		return func(m *Message) { m.Header[name] = lines }
	}
	digest := good.Header.Get("Content-Digest")
	for _, tc := range []struct {
		name   string
		change func(*Message)
		want   Place
	}{
		{"nothing", func(*Message) {}, ""},
		{"method", func(m *Message) { m.Method = "PUT" }, MessageVerify},
		{"query", func(m *Message) { m.Target = "https://b.example/a?q=2" }, MessageVerify},
		{"field", header("X-Two", "a", "c"), MessageVerify},
		{"body", func(m *Message) { m.Body = []byte("[]") }, MessageDigest},
		{"same agent", header("X-Sage-Did", "did:sage:ethereum:0x11"), ""},
		{"another agent", header("X-Sage-Did", "did:sage:ethereum:0x12"), MessageSigner},
		{"no agent", header("X-Sage-Did", "x"), MessageSigner},
		{"two agents", header("X-Sage-Did", "did:sage:eth:0x11", "did:sage:eth:0x11"), MessageParse},
		{"two digests", header("Content-Digest", digest, digest), MessageParse},
		{"no signature", header("Signature"), MessageParse},
		{"no input", header("Signature-Input"), MessageParse},
		{"another label", header("Signature", "sig2=:AA==:"), MessageParse},
		{"two labels", func(m *Message) { m.Header.Set("Signature", m.Header.Get("Signature")+", sig2=:AA==:") }, MessageParse},
		{"control character", header("X-Two", "a\n\"@method\": GET"), MessageCover},
		{"not ASCII", header("X-Two", "é"), MessageCover},
		{"target", func(m *Message) { m.Target = "https://b.example:443/a?q=1" }, MessageCover},
		{"parameter of Signature", func(m *Message) { m.Header.Set("Signature", m.Header.Get("Signature")+";a") }, MessageParse},
		{"signature as text", header("Signature", `sig1="AA=="`), MessageParse},
		{"8 KiB", header("Signature", `sig1=:AA==:;a="`+strings.Repeat("a", maxFieldBytes)+`"`), FieldSize},
		{"64 KiB", header("X-Long", strings.Repeat("a", maxHeaderBytes)), FieldSize},
	} {
		m := good
		m.Header = good.Header.Clone()
		tc.change(&m)
		if got := firstRefusal(t, m, 1000); got != tc.want {
			t.Errorf("%s: refused at %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestDigest(t *testing.T) {
	for _, tc := range []struct {
		size  int
		field string
		want  Place
	}{
		{0, "", ""}, {0, "right", ""}, {1, "", MessageDigest}, {0, "x", MessageDigest}, {1, "sha-256=1", MessageDigest}, {1, "sha-256=:AA==:", MessageDigest},
		{1, "right;a=1", MessageDigest}, {1, "right, right", MessageDigest}, {1, "right, sha-512=:AA==:", MessageDigest}, {1, "right", ""},
		{maxBodyBytes, "right", ""}, {maxBodyBytes + 1, "right", MessageDigest},
	} {
		m := Message{Body: make([]byte, tc.size), Header: http.Header{}}
		if tc.field != "" {
			m.Header.Set("Content-Digest", strings.ReplaceAll(tc.field, "right", ContentDigest(m.Body)))
		}
		if got := PlaceOf(m.checkDigest()); got != tc.want {
			t.Errorf("%d bytes, %q: refused at %q", tc.size, tc.field, got)
		}
	}
}

func TestReadSignature(t *testing.T) {
	two := http.Header{"Signature-Input": {`b=("@method");created=1, a=();keyid="x"`}, "Signature": {"a=:AA==:, b=:AQ==:"}}
	if s, err := ReadSignature(two, "a"); err != nil || s.KeyID != "x" || len(s.Components) != 0 {
		t.Errorf("label a: %+v, %v", s, err)
	}
	// Refused, and still explained.
	if s, err := ReadSignature(two, ""); PlaceOf(err) != MessageParse || s == nil || s.Label != "b" || s.Created != 1 {
		t.Errorf("no label: %+v, %v", s, err)
	}
	if s, err := ReadSignature(two, "c"); PlaceOf(err) != MessageParse || s != nil {
		t.Errorf("label c: %+v, %v", s, err)
	}
	if got := Labels(two); len(got) != 2 || got[0] != "b" {
		t.Errorf("labels %v", got)
	}
	twice := http.Header{"Signature-Input": {`a=()`}, "Signature": {"a=:AA==:, a=:AA==:"}}
	if s, err := ReadSignature(twice, "a"); PlaceOf(err) != MessageParse || s == nil {
		t.Errorf("a label twice: %+v, %v", s, err)
	}
	many := http.Header{"Signature-Input": {"a=(" + strings.TrimSuffix(strings.Repeat(`"x" `, 33), " ") + ")"}, "Signature": {"a=:AA==:"}}
	if _, err := ReadSignature(many, ""); PlaceOf(err) != FieldSize {
		t.Errorf("33 components: %v", err)
	}
	spaced := http.Header{"Signature-Input": {`a=( "x")`}, "Signature": {"a=:AA==:"}}
	if _, err := ReadSignature(spaced, ""); PlaceOf(err) != MessageParse {
		t.Errorf("another form: %v", err)
	}
}

func TestTarget(t *testing.T) {
	for target, want := range map[string]targetParts{
		"https://a.example/":           {"https", "a.example", "?"},
		"https://a.example:8443?":      {"https", "a.example:8443", "?"},
		"http://a.example:443/%2F?a=?": {"http", "a.example:443", "?a=?"},
		"https://[::1]:8443/x":         {"https", "[::1]:8443", "?"},
		"https://[::1]":                {"https", "[::1]", "?"},
	} {
		if got, err := parseTarget(target); err != nil || got != want {
			t.Errorf("%s: %+v, %v", target, got, err)
		}
	}
	for _, target := range []string{
		"https://a.example:443/", "http://a.example:80", "https://A.example/", "https://u@a.example/", "https://a.example:/", "https://a.example:0443/",
		"https://a.example:65536/", "https:///x", "/x", "ftp://a.example/", "https://a.example/#x", "https://a.example/%2", "https://a.example/[", "https://a.example/\x00",
		"https://a.example/é", "https://[::1/", "https://[1.2.3.4]/", "https://[]/", "https://a%2eb/", "HTTPS://a.example/", "",
	} {
		if got, err := parseTarget(target); PlaceOf(err) != MessageCover {
			t.Errorf("%s: %+v, %v", target, got, err)
		}
	}
}

func TestResponseRules(t *testing.T) {
	request := signedMessage(t, testRequest(), `("@method" "@target-uri" "@authority" "content-digest");`+testKeyID+`;created=1000;nonce="0123456789abcdef"`)
	response := Message{Status: 200, Header: http.Header{}, Request: &request}
	list := []string{`"@status"`, `"@method";req`, `"@target-uri";req`, `"@authority";req`, `"signature";req`, `"content-digest";req`}
	params := ");" + testKeyID + ";created=1000"
	if got := firstRefusal(t, signedMessage(t, response, "("+strings.Join(list, " ")+params), 1000); got != "" {
		t.Errorf("good: refused at %q", got)
	}
	for i, left := range list {
		rest := append(append([]string{}, list[:i]...), list[i+1:]...)
		if got := firstRefusal(t, signedMessage(t, response, "("+strings.Join(rest, " ")+params), 1000); got != MessageCover {
			t.Errorf("without %s: refused at %q", left, got)
		}
	}
	for _, extra := range []string{`"@method"`, `"@status";req`, `"@target-uri"`} {
		if got := firstRefusal(t, signedMessage(t, response, "("+strings.Join(list, " ")+" "+extra+params), 1000); got != MessageCover {
			t.Errorf("with %s: refused at %q", extra, got)
		}
	}
	noDigest := request
	noDigest.Header = request.Header.Clone()
	noDigest.Header.Del("Content-Digest")
	if got := firstRefusal(t, signedMessage(t, Message{Status: 200, Header: http.Header{}, Request: &noDigest}, "("+strings.Join(list[:5], " ")+params), 1000); got != MessageCover {
		t.Errorf("a request with a body and without a digest: refused at %q", got)
	}
	body := response
	body.Body = []byte("{}")
	if got := firstRefusal(t, signedMessage(t, body, "("+strings.Join(list, " ")+params), 1000); got != MessageCover {
		t.Errorf("a body without a digest: refused at %q", got)
	}
}
