package main

import (
	"crypto"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/sage-x-project/sage-inspector/pkg/inspect"
)

const keyUsage = "public key of the signer in hex: 32 bytes Ed25519, 33 or 65 bytes secp256k1, p256:<65 bytes>; it is used as given, and no registry is asked"

func runMessage(c *command, response bool) (int, error) {
	file := c.String("f", "", "raw HTTP message file")
	var reqFile, reqLabel *string
	if response {
		reqFile = c.String("request", "", "raw HTTP request the response answers; it must pass the checks that need no key")
		reqLabel = c.String("request-label", "", "signature label of the request (default: the only one)")
	}
	keySpec := c.String("key", "", keyUsage)
	label := c.String("label", "", "signature label (default: the only one)")
	ignoreAge := c.Bool("ignore-age", false, "leave out the check of the age; the message is then not verified")
	asJSON := c.Bool("json", false, "print the report as JSON")
	if err := c.parse(); err != nil {
		return exitUsage, err
	}
	raw, err := readInput(*file, "-f")
	if err != nil {
		return exitUsage, err
	}
	key, err := parseKey(*keySpec)
	if err != nil {
		return exitUsage, err
	}
	opts := inspect.MessageOptions{PublicKey: key, Label: *label, IgnoreAge: *ignoreAge}
	var report *inspect.MessageReport
	if response {
		opts.RequestLabel = *reqLabel
		report, err = inspectResponse(raw, *reqFile, opts)
	} else {
		report, err = inspectRequest(raw, opts)
	}
	if err != nil {
		return exitUsage, err
	}
	return resultCode(report.Result), c.report(*asJSON, report, messageLines(report))
}

func inspectRequest(raw []byte, opts inspect.MessageOptions) (*inspect.MessageReport, error) {
	req, err := inspect.ReadRequest(raw)
	if err != nil {
		return nil, fmt.Errorf("parse request: %w", err)
	}
	return inspect.InspectRequest(req, opts), nil
}

func inspectResponse(raw []byte, reqFile string, opts inspect.MessageOptions) (*inspect.MessageReport, error) {
	rawReq, err := readInput(reqFile, "-request")
	if err != nil {
		return nil, err
	}
	var req *http.Request
	if req, err = inspect.ReadRequest(rawReq); err != nil {
		return nil, fmt.Errorf("parse request: %w", err)
	}
	resp, err := inspect.ReadResponse(raw, req)
	if err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}
	opts.Request = req
	report := inspect.InspectResponse(resp, opts)
	return report, resp.Body.Close()
}

func messageLines(r *inspect.MessageReport) []string {
	out := []string{fmt.Sprintf("%s  label=%s keyid=%s alg=%s", r.Kind, r.Label, r.KeyID, r.Algorithm)}
	if len(r.Components) > 0 {
		out = append(out, "covered: "+strings.Join(r.Components, " "))
	}
	out = append(out, outcomeLines(r.Outcome)...)
	if r.SignatureBase != "" {
		out = append(out, "signature base:")
		for _, l := range strings.Split(r.SignatureBase, "\n") {
			out = append(out, "  | "+l)
		}
	}
	out = append(out, resultLines(r.Outcome)...)
	if r.Kind == "response" && r.Result != inspect.ResultRefused {
		out = append(out, "the request was NOT verified: its form and its body were checked, but not its signature, its age or a reuse; the request command checks the signature with the key of its signer")
	}
	return out
}

func runCard(c *command) (int, error) {
	file := c.String("f", "", "agent card JSON file")
	keySpec := c.String("key", "", "a signing key of the agent's registry record in hex; no registry is asked")
	asJSON := c.Bool("json", false, "print the report as JSON")
	if err := c.parse(); err != nil {
		return exitUsage, err
	}
	raw, err := readInput(*file, "-f")
	if err != nil {
		return exitUsage, err
	}
	key, err := parseKey(*keySpec)
	if err != nil {
		return exitUsage, err
	}
	report := inspect.InspectCard(raw, inspect.CardOptions{PublicKey: key})
	out := []string{"card " + report.DID}
	for _, k := range report.Keys {
		out = append(out, "  key "+k)
	}
	out = append(out, outcomeLines(report.Outcome)...)
	return resultCode(report.Result), c.report(*asJSON, report, append(out, resultLines(report.Outcome)...))
}

func readInput(path, name string) ([]byte, error) {
	if path == "" {
		return nil, errors.New(name + " is required")
	}
	return os.ReadFile(path) // #nosec G304 -- operator-supplied path
}

func parseKey(spec string) (crypto.PublicKey, error) {
	if spec == "" {
		return nil, nil
	}
	key, err := inspect.ParsePublicKey(spec)
	if err != nil {
		return nil, fmt.Errorf("-key: %w", err)
	}
	return key, nil
}

func outcomeLines(o inspect.Outcome) []string {
	var out []string
	for _, c := range o.Checks {
		out = append(out, strings.TrimRight(fmt.Sprintf("  %-5s %-19s %s", c.Status, c.Name, c.Detail), " "))
	}
	return out
}

// resultLines says what the checks mean.
func resultLines(o inspect.Outcome) []string {
	left := "not checked: " + strings.Join(o.NotChecked, ", ")
	switch o.Result {
	case inspect.ResultRefused:
		return []string{"result: REFUSED", left}
	case inspect.ResultIncomplete:
		return []string{"result: NOT VERIFIED, nothing was refused but checks were left out", left}
	}
	return []string{"result: verified with the given key; the registry was not asked whether it is the key of the agent", left}
}

func resultCode(result string) int {
	switch result {
	case inspect.ResultVerified:
		return exitOK
	case inspect.ResultRefused:
		return exitFailed
	}
	return exitIncomplete
}
