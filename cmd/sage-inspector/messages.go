package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/sage-x-project/sage-inspector/pkg/inspect"
)

func runMessage(c *command, response bool) (int, error) {
	file := c.String("f", "", "raw HTTP message file")
	reqFile := c.String("request", "", "raw HTTP request the response answers (response only)")
	keySpec := c.String("key", "", "signer's public key (hex; 32 bytes Ed25519, 33/65 secp256k1, p256:<65 bytes>)")
	label := c.String("label", "", "signature label (default: first)")
	ignoreAge := c.Bool("ignore-age", false, "do not fail on old created timestamps")
	asJSON := c.Bool("json", false, "print the report as JSON")
	if err := c.parse(); err != nil {
		return exitUsage, err
	}
	if *file == "" {
		return exitUsage, fmt.Errorf("-f is required")
	}
	raw, err := os.ReadFile(*file) // #nosec G304 -- operator-supplied path
	if err != nil {
		return exitUsage, err
	}
	opts := inspect.MessageOptions{Label: *label, IgnoreAge: *ignoreAge}
	if *keySpec != "" {
		pub, err := inspect.ParsePublicKey(*keySpec)
		if err != nil {
			return exitUsage, fmt.Errorf("-key: %w", err)
		}
		opts.PublicKey = pub
	}
	var report *inspect.MessageReport
	if response {
		if *reqFile == "" {
			return exitUsage, fmt.Errorf("-request is required for responses")
		}
		rawReq, err := os.ReadFile(*reqFile) // #nosec G304 -- operator-supplied path
		if err != nil {
			return exitUsage, err
		}
		req, err := inspect.ReadRequest(rawReq)
		if err != nil {
			return exitUsage, fmt.Errorf("parse request: %w", err)
		}
		resp, err := inspect.ReadResponse(raw, req)
		if err != nil {
			return exitUsage, fmt.Errorf("parse response: %w", err)
		}
		opts.Request = req
		report = inspect.InspectResponse(resp, opts)
	} else {
		req, err := inspect.ReadRequest(raw)
		if err != nil {
			return exitUsage, fmt.Errorf("parse request: %w", err)
		}
		report = inspect.InspectRequest(req, opts)
	}
	lines := []string{}
	lines = append(lines, fmt.Sprintf("%s  label=%s keyid=%s alg=%s", report.Kind, report.Label, report.KeyID, report.Algorithm))
	if len(report.Components) > 0 {
		lines = append(lines, fmt.Sprintf("covered: %s", strings.Join(report.Components, " ")))
	}
	for _, k := range report.Checks {
		lines = append(lines, fmt.Sprintf("  %-5s %-18s %s", k.Status, k.Name, k.Detail))
	}
	if report.SignatureBase != "" {
		lines = append(lines, "signature base:")
		for _, l := range strings.Split(report.SignatureBase, "\n") {
			lines = append(lines, "  | "+l)
		}
	}
	return okChecks(report.Checks), c.report(*asJSON, report, lines)
}

func runCard(c *command) (int, error) {
	file := c.String("f", "", "agent card JSON file")
	asJSON := c.Bool("json", false, "print the report as JSON")
	if err := c.parse(); err != nil {
		return exitUsage, err
	}
	if *file == "" {
		return exitUsage, fmt.Errorf("-f is required")
	}
	raw, err := os.ReadFile(*file) // #nosec G304 -- operator-supplied path
	if err != nil {
		return exitUsage, err
	}
	report := inspect.InspectCard(raw)
	lines := []string{}
	lines = append(lines, fmt.Sprintf("card %s", report.DID))
	for _, k := range report.Keys {
		lines = append(lines, "  key "+k)
	}
	for _, k := range report.Checks {
		lines = append(lines, fmt.Sprintf("  %-5s %-10s %s", k.Status, k.Name, k.Detail))
	}
	return okChecks(report.Checks), c.report(*asJSON, report, lines)
}

func okChecks(checks []inspect.Check) int {
	for _, c := range checks {
		if c.Status == "fail" {
			return exitFailed
		}
	}
	return exitOK
}
