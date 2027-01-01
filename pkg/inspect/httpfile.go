package inspect

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/sage-x-project/sage-inspector/internal/oracle"
)

// ReadRequest parses a raw HTTP/1.x request (as captured on the wire).
func ReadRequest(raw []byte) (*http.Request, error) {
	r := bufio.NewReader(bytes.NewReader(raw))
	req, err := http.ReadRequest(r)
	if err != nil {
		return nil, err
	}
	body, err := readAll(req.Body, r)
	if err != nil {
		return nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	// http.ReadRequest leaves URL relative; RFC 9421 needs the absolute target.
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	if req.URL.Scheme == "" {
		req.URL.Scheme = "https"
	}
	return req, nil
}

// ReadResponse parses a raw HTTP/1.x response.
func ReadResponse(raw []byte, req *http.Request) (*http.Response, error) {
	r := bufio.NewReader(bytes.NewReader(raw))
	resp, err := http.ReadResponse(r, req)
	if err != nil {
		return nil, err
	}
	body, err := readAll(resp.Body, r)
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

// readAll reads the body of a message to the end of the file. Bytes that the
// message does not own are an error: they are often a body without a length,
// which would otherwise look like an empty one.
func readAll(body io.ReadCloser, rest *bufio.Reader) ([]byte, error) {
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	if err := body.Close(); err != nil {
		return nil, err
	}
	left, err := io.ReadAll(rest)
	if err != nil {
		return nil, err
	}
	if strings.Trim(string(left), "\r\n") != "" {
		return nil, fmt.Errorf("%d bytes follow the end of the message; its header gives no length for them", len(left))
	}
	return data, nil
}

// requestMessage returns a request as its signer sent it. The scheme and the
// host come from req.URL, and the path and the query from the request line.
func requestMessage(req *http.Request) (oracle.Message, error) {
	if req.URL == nil {
		return oracle.Message{}, errors.New("the request has no target")
	}
	body, err := drain(&req.Body)
	if err != nil {
		return oracle.Message{}, err
	}
	target := req.URL.Scheme + "://" + req.URL.Host
	switch {
	case strings.HasPrefix(req.RequestURI, "/"):
		target += req.RequestURI
	case req.RequestURI == "*": // RFC 9110 §7.1: a target without a path
	case strings.Contains(req.RequestURI, "://"):
		target = req.RequestURI
	default:
		target += req.URL.RequestURI()
	}
	header := req.Header.Clone()
	if header == nil {
		header = http.Header{}
	}
	if header.Get("Host") == "" && req.Host != "" {
		header.Set("Host", req.Host) // net/http takes it out of the header
	}
	return oracle.Message{Method: req.Method, Target: target, Header: header, Body: body}, nil
}

// schemeAssumed reports whether the request line of a captured request holds no
// scheme, so that the one in req.URL is that of ReadRequest.
func schemeAssumed(req *http.Request) bool {
	return strings.HasPrefix(req.RequestURI, "/") || req.RequestURI == "*"
}

// drain reads the whole body, leaves a fresh reader in its place and
// returns the bytes so several checks can consume the same body.
func drain(body *io.ReadCloser) ([]byte, error) {
	if *body == nil || *body == http.NoBody {
		return nil, nil
	}
	data, err := io.ReadAll(*body)
	if err != nil {
		return nil, err
	}
	if err := (*body).Close(); err != nil {
		return nil, err
	}
	*body = io.NopCloser(bytes.NewReader(data))
	return data, nil
}

// responseMessage returns a response with the request that it answers.
func responseMessage(resp *http.Response, req *http.Request) (oracle.Message, error) {
	if req == nil {
		req = resp.Request
	}
	if req == nil {
		return oracle.Message{}, errors.New("a response is checked only together with its request, which was not given")
	}
	request, err := requestMessage(req)
	if err != nil {
		return oracle.Message{}, err
	}
	body, err := drain(&resp.Body)
	if err != nil {
		return oracle.Message{}, err
	}
	header := resp.Header.Clone()
	if header == nil {
		header = http.Header{}
	}
	return oracle.Message{Status: resp.StatusCode, Header: header, Body: body, Request: &request}, nil
}
