// A thin adapter for github.com/sage-x-project/sage/core, the library of
// 0.9.0-draft.1.1. The library decides about documents, signatures and fields;
// the Go standard library decides whether the bytes are an HTTP message. The
// adapter serves the operations that do not depend on a name, a key or a record
// of one version of the protocol, and answers UNSUPPORTED for the others.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/httpsig"
)

const (
	accept      = "ACCEPT"
	reject      = "REJECT"
	unsupported = "UNSUPPORTED"

	maxRequest = 4 << 20
)

type request struct {
	Schema    int             `json:"schema_version"`
	Version   string          `json:"protocol_version"`
	Profile   string          `json:"profile"`
	Case      string          `json:"case_id"`
	Operation string          `json:"operation"`
	Input     json.RawMessage `json:"input"`
}

type response struct {
	Schema  int            `json:"schema_version"`
	Case    string         `json:"case_id"`
	Verdict string         `json:"verdict"`
	Output  map[string]any `json:"output"`
}

// An operation returns its output or an error. Only a refusal is a verdict.
// Every other error, such as input that is not that of the operation, ends the
// process.
type operation func(json.RawMessage) (map[string]any, error)

var operations = map[string]operation{
	"json.syntax":         jsonSyntax,
	"jcs.canonicalize":    canonicalize,
	"signature.verify":    verifySignature,
	"rfc9421.base":        signatureBase,
	"sage.content-digest": contentDigest,
}

// errMessage is the refusal of bytes that are no HTTP message.
var errMessage = errors.New("not an HTTP message")

func refused(err error) bool {
	return errors.Is(err, core.ErrAuthentication) || errors.Is(err, httpsig.ErrUnsignedRequest) || errors.Is(err, errMessage)
}

func run(r io.Reader, w io.Writer) error {
	q, err := readRequest(r)
	if err != nil {
		return err
	}
	answer := response{Schema: 1, Case: q.Case, Verdict: unsupported, Output: map[string]any{}}
	if op, ok := operations[q.Operation]; ok {
		out, err := op(q.Input)
		switch {
		case err == nil:
			answer.Verdict, answer.Output = accept, out
		case refused(err):
			answer.Verdict = reject
		default:
			return fmt.Errorf("%s: %w", q.Operation, err)
		}
	}
	return json.NewEncoder(w).Encode(answer)
}

func readRequest(r io.Reader) (request, error) {
	var q request
	d := json.NewDecoder(io.LimitReader(r, maxRequest+1))
	d.DisallowUnknownFields()
	if err := d.Decode(&q); err != nil {
		return q, fmt.Errorf("read the request: %w", err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return q, errors.New("data after the request")
	}
	if q.Schema != 1 || q.Version != "0.10.0" || q.Profile != "primitive-foundation" || q.Case == "" {
		return q, errors.New("not a request of the primitive-foundation profile")
	}
	return q, nil
}

func unhex(member, text string) ([]byte, error) {
	b, err := hex.DecodeString(text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", member, err)
	}
	return b, nil
}

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
