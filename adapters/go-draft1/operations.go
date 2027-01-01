package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/httpsig"
	"github.com/sage-x-project/sage/core/jcs"
)

const (
	label   = "sig1"
	maxBody = 16<<20 + 1 // one byte more than the library takes
)

func jsonSyntax(raw json.RawMessage) (map[string]any, error) {
	if _, err := canonicalize(raw); err != nil {
		return nil, err
	}
	return map[string]any{"valid": true}, nil
}

// canonicalize allows numbers: the operation is that of RFC 8785, not of the
// signed objects of SAGE, which have none.
func canonicalize(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Document string `json:"document_hex"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	document, err := unhex("document_hex", in.Document)
	if err != nil {
		return nil, err
	}
	limits := jcs.TransportLimits()
	limits.Numbers = true
	canonical, err := jcs.Canonicalize(document, limits)
	if err != nil {
		return nil, err
	}
	return map[string]any{"canonical_hex": hex.EncodeToString(canonical)}, nil
}

var algorithms = map[string]string{
	"ed25519":                  "ed25519",
	"ecdsa-p256-sha256":        "ecdsa-p256-sha256",
	"sage-secp256k1-keccak256": "es256k",
}

func verifySignature(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Algorithm string `json:"algorithm"`
		Public    string `json:"public_key_hex"`
		Message   string `json:"message_hex"`
		Signature string `json:"signature_hex"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	public, err := unhex("public_key_hex", in.Public)
	if err != nil {
		return nil, err
	}
	message, err := unhex("message_hex", in.Message)
	if err != nil {
		return nil, err
	}
	signature, err := unhex("signature_hex", in.Signature)
	if err != nil {
		return nil, err
	}
	alg, err := crypto.ParseAlg(algorithms[in.Algorithm])
	if err != nil {
		return nil, fmt.Errorf("algorithm %q", in.Algorithm)
	}
	key, err := crypto.ParsePublicKey(alg, public)
	if err != nil {
		return nil, err
	}
	sig, err := crypto.ParseSignature(alg, signature)
	if err != nil {
		return nil, err
	}
	if err := crypto.Verify(key, sig, message); err != nil {
		return nil, err
	}
	return map[string]any{"valid": true}, nil
}

func signatureBase(raw json.RawMessage) (map[string]any, error) {
	req, resp, err := readMessages(raw)
	if err != nil {
		return nil, err
	}
	header := req.Header
	if resp != nil {
		header = resp.Header
	}
	parsed, err := httpsig.Parse(header, label, core.DefaultLimits())
	if err != nil {
		return nil, err
	}
	var base httpsig.Base
	if resp != nil {
		base, err = httpsig.ResponseBase(parsed, *resp, req)
	} else {
		base, err = httpsig.RequestBase(parsed, req)
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"base_hex": hex.EncodeToString(base.Bytes())}, nil
}

func contentDigest(raw json.RawMessage) (map[string]any, error) {
	req, resp, err := readMessages(raw)
	if err != nil {
		return nil, err
	}
	header, body := req.Header, req.Body
	if resp != nil {
		header, body = resp.Header, resp.Body
	}
	if err := httpsig.CheckDigest(header, body, core.DefaultLimits()); err != nil {
		return nil, err
	}
	return map[string]any{"valid": true}, nil
}

// readMessages reads the request and the response as HTTP/1.1 messages. One of
// them may be missing.
func readMessages(raw json.RawMessage) (httpsig.Request, *httpsig.Response, error) {
	var in struct {
		Request  string `json:"request_hex"`
		Response string `json:"response_hex"`
		Repeat   int    `json:"body_repeat"`
	}
	var req httpsig.Request
	if err := json.Unmarshal(raw, &in); err != nil {
		return req, nil, err
	}
	request, err := unhex("request_hex", in.Request)
	if err != nil {
		return req, nil, err
	}
	response, err := unhex("response_hex", in.Response)
	if err != nil {
		return req, nil, err
	}
	if len(request) == 0 && len(response) == 0 {
		return req, nil, fmt.Errorf("request_hex and response_hex are empty")
	}
	if request, err = repeatBody(request, in.Repeat); err != nil {
		return req, nil, err
	}
	var parent *http.Request
	if len(request) > 0 {
		if parent, req, err = readRequestMessage(request); err != nil {
			return req, nil, err
		}
	}
	if len(response) == 0 {
		return req, nil, nil
	}
	resp, err := readResponseMessage(response, parent)
	return req, resp, err
}

// repeatBody writes the one byte of the body n times, so that a suite can name a
// large body.
func repeatBody(message []byte, n int) ([]byte, error) {
	if n < 1 || n > maxBody {
		return nil, fmt.Errorf("body_repeat is %d", n)
	}
	if n == 1 {
		return message, nil
	}
	head, body, ok := bytes.Cut(message, []byte("\r\n\r\n"))
	if !ok || len(body) != 1 {
		return nil, fmt.Errorf("body_repeat needs a body of one byte")
	}
	return bytes.Join([][]byte{head, bytes.Repeat(body, n)}, []byte("\r\n\r\n")), nil
}

func readRequestMessage(data []byte) (*http.Request, httpsig.Request, error) {
	r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(data)))
	if err != nil {
		return nil, httpsig.Request{}, fmt.Errorf("%w: %w", errMessage, err)
	}
	body, err := readBody(r.Body)
	return r, httpsig.Request{Method: r.Method, Target: r.RequestURI, Header: r.Header, Body: body}, err
}

func readResponseMessage(data []byte, parent *http.Request) (*httpsig.Response, error) {
	r, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(data)), parent) //nolint:bodyclose // readBody closes it
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errMessage, err)
	}
	body, err := readBody(r.Body)
	return &httpsig.Response{Status: r.StatusCode, Header: r.Header, Body: body}, err
}

func readBody(r io.ReadCloser) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxBody))
	if err = errors.Join(err, r.Close()); err != nil {
		return nil, fmt.Errorf("%w: %w", errMessage, err)
	}
	return body, nil
}
