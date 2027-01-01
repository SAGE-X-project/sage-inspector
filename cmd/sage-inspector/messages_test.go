package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/httpsig"
	"github.com/sage-x-project/sage/core/secret"

	"github.com/sage-x-project/sage-inspector/pkg/inspect"
)

// capture signs a request and its response at the time created, and writes them
// as they are on the wire.
func capture(t *testing.T, created time.Time) (request, response, key string) {
	t.Helper()
	signer, err := crypto.NewEd25519Signer(secret.From(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	ref, err := did.ParseKeyRef("did:sage:ethereum:0x11#key-1")
	if err != nil {
		t.Fatal(err)
	}
	s, err := httpsig.NewSigner(ref, signer)
	if err != nil {
		t.Fatal(err)
	}
	req := httpsig.Request{Method: "POST", Target: "https://b.example/mcp?q=1", Header: http.Header{}, Body: []byte("{}")}
	params := httpsig.Params{Created: created.Unix(), Nonce: "0123456789abcdef"}
	f, err := s.SignRequest(context.Background(), req, params)
	if err != nil {
		t.Fatal(err)
	}
	f.Apply(req.Header)
	resp := httpsig.Response{Status: 200, Header: http.Header{}, Body: []byte("[]")}
	if f, err = s.SignResponse(context.Background(), resp, req, params); err != nil {
		t.Fatal(err)
	}
	f.Apply(resp.Header)
	request = write(t, "request.http", wire("POST /mcp?q=1 HTTP/1.1\r\nHost: b.example\r\n", req.Header, req.Body))
	response = write(t, "response.http", wire("HTTP/1.1 200 OK\r\n", resp.Header, resp.Body))
	return request, response, hex.EncodeToString(signer.Public().Bytes())
}

func write(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil { // #nosec G703 -- a test directory
		t.Fatal(err)
	}
	return path
}

func wire(start string, h http.Header, body []byte) []byte {
	var b bytes.Buffer
	b.WriteString(start + "Content-Length: 2\r\n")
	for name, lines := range h {
		b.WriteString(name + ": " + lines[0] + "\r\n")
	}
	b.WriteString("\r\n")
	return append(b.Bytes(), body...)
}

// forged changes the body of the request in the file path.
func forged(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- a file of this test
	if err != nil {
		t.Fatal(err)
	}
	return write(t, "forged.http", append(bytes.TrimSuffix(data, []byte("{}")), "[]"...))
}

const (
	textAsked    = "the request was NOT verified"
	textVerified = "result: verified with the given key; the registry was not asked"
	textRefused  = "result: REFUSED"
	textLeft     = "result: NOT VERIFIED"
)

func TestMessageCommands(t *testing.T) {
	request, response, key := capture(t, time.Now())
	old, _, _ := capture(t, time.Now().Add(-time.Hour))
	const other = "123e4e4034bebe7db6edcbb65d0f95bf10dab35729cd218da51a72abe7bc7610"
	for _, tc := range []struct {
		name string
		args []string
		code int
		want []string
	}{
		{"request", []string{"request", "-f", request, "-key", key}, exitOK, []string{textVerified, "not checked: registry, replay", `  | "@target-uri": https://b.example/mcp?q=1`}},
		{"request without a key", []string{"request", "-f", request}, exitIncomplete, []string{textLeft, "not checked: signature, registry, replay", "skip  signature"}},
		{"request with another key", []string{"request", "-f", request, "-key", other}, exitFailed, []string{textRefused, "fail  signature"}},
		{"request without its age", []string{"request", "-f", request, "-key", key, "-ignore-age"}, exitIncomplete, []string{textLeft, "not checked: timing, registry, replay", "skip  timing"}},
		{"old request", []string{"request", "-f", old, "-key", key}, exitFailed, []string{textRefused, "fail  timing"}},
		{"old request without its age", []string{"request", "-f", old, "-key", key, "-ignore-age"}, exitIncomplete, []string{textLeft, "pass  signature"}},
		{"request with a label", []string{"request", "-f", request, "-key", key, "-label", "sig2"}, exitFailed, []string{textRefused}},
		{"response", []string{"response", "-f", response, "-request", request, "-key", key}, exitOK, []string{textVerified, textAsked, "request-signature, request-registry, request-replay"}},
		{"response with a label", []string{"response", "-f", response, "-request", request, "-key", key, "-request-label", "sig1"}, exitOK, []string{textVerified, textAsked}},
		{"response with another label", []string{"response", "-f", response, "-request", request, "-key", key, "-request-label", "sig2"}, exitFailed, []string{textRefused, "fail  request-signature-input"}},
		{"response to a forged request", []string{"response", "-f", response, "-request", forged(t, request), "-key", key}, exitFailed, []string{textRefused, "fail  request-content-digest", "pass  signature "}},
		{"response to another request", []string{"response", "-f", response, "-request", old, "-key", key}, exitFailed, []string{textRefused}},
		{"response without a request", []string{"response", "-f", response, "-key", key}, exitUsage, nil},
		{"request with a request", []string{"request", "-f", request, "-request", request}, exitUsage, nil},
		{"bad key", []string{"request", "-f", request, "-key", "zz"}, exitUsage, nil},
		{"no message", []string{"request", "-f", response}, exitUsage, nil},
		{"request as response", []string{"response", "-f", request, "-request", request}, exitUsage, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errs := call(tc.args...)
			if code != tc.code {
				t.Fatalf("exit %d, want %d\n%s%s", code, tc.code, out, errs)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("no %q in\n%s", want, out)
				}
			}
			if tc.args[0] == "request" && strings.Contains(out, textAsked) {
				t.Errorf("a request says something about another one:\n%s", out)
			}
			if code != exitOK && strings.Contains(out, "result: verified") {
				t.Errorf("exit %d and verified:\n%s", code, out)
			}
			if code == exitUsage {
				return
			}
			var r inspect.MessageReport
			code, out, _ = call(append(tc.args, "-json")...)
			if err := json.Unmarshal([]byte(out), &r); err != nil || code != tc.code || r.Verified != (code == exitOK) || len(r.NotChecked) < 2 {
				t.Errorf("-json: exit %d, %v\n%s", code, err, out)
			}
		})
	}
}

func TestCardCommand(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(published, "did.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []struct {
			Name   string
			Output map[string]any
		}
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	card := ""
	for _, v := range f.Vectors {
		if v.Name == "a2a-card-proof-ed25519" {
			card, _ = v.Output["card_json"].(string)
		}
	}
	good := write(t, "card.json", []byte(card))
	bad := write(t, "card.json", []byte(strings.Replace(card, "vector-agent", "\x9b31magent", 1)))
	const key = "123e4e4034bebe7db6edcbb65d0f95bf10dab35729cd218da51a72abe7bc7610"
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"-f", good}, exitIncomplete, textLeft},
		{[]string{"-f", good, "-key", key}, exitOK, textVerified},
		{[]string{"-f", bad, "-key", key}, exitFailed, textRefused},
	} {
		code, out, _ := call(append([]string{"card"}, tc.args...)...)
		if code != tc.code || !strings.Contains(out, tc.want) || (code != exitOK && strings.Contains(out, "result: verified")) {
			t.Errorf("%v: exit %d\n%s", tc.args, code, out)
		}
		var r inspect.CardReport
		code, out, _ = call(append([]string{"card", "-json"}, tc.args...)...)
		if err := json.Unmarshal([]byte(out), &r); err != nil || code != tc.code || r.Verified != (code == exitOK) {
			t.Errorf("-json %v: exit %d, %v", tc.args, code, err)
		}
	}
}
