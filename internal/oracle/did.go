package oracle

import (
	"strings"
)

const (
	maxDIDBytes   = 256
	maxKeyIDBytes = 289
)

// DID is a did:sage identifier (06 §1).
type DID struct {
	AsSent     string
	Chain      string // canonical name
	Identifier string
}

// Canonical returns the form that every comparison uses (06 §2).
func (d DID) Canonical() string { return "did:sage:" + d.Chain + ":" + d.Identifier }

// ParseChain returns the canonical name of a chain (06 §2).
func ParseChain(name string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "ethereum", "eth":
		return "ethereum", true
	case "solana", "sol":
		return "solana", true
	}
	return "", false
}

// ParseDID reads a DID by the grammar of 06 §1.
func ParseDID(s string) (DID, error) {
	if len(s) > maxDIDBytes {
		return DID{}, refuse(DIDParse, "a DID has at most %d bytes", maxDIDBytes)
	}
	parts := strings.Split(s, ":")
	if len(parts) < 4 || parts[0] != "did" || parts[1] != "sage" {
		return DID{}, refuse(DIDParse, "a DID is did:sage:<chain>:<identifier>")
	}
	for _, segment := range parts[2:] {
		if segment == "" || strings.Trim(segment, letters+digits+"-._~") != "" {
			return DID{}, refuse(DIDParse, "a segment of the DID is empty or has a character that the grammar does not allow")
		}
	}
	chain, ok := ParseChain(parts[2])
	if !ok {
		return DID{}, refuse(DIDParse, "unknown chain %q", parts[2])
	}
	return DID{AsSent: s, Chain: chain, Identifier: strings.Join(parts[3:], ":")}, nil
}

const (
	lowers  = "abcdefghijklmnopqrstuvwxyz"
	letters = lowers + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digits  = "0123456789"
)

// ParseKeyID reads a DID, or a DID followed by #key-<n> (03 §3). It returns n
// as text, or "" without a fragment.
func ParseKeyID(s string) (DID, string, error) {
	if len(s) > maxKeyIDBytes {
		return DID{}, "", refuse(DIDParse, "a keyid has at most %d bytes", maxKeyIDBytes)
	}
	name, fragment, found := strings.Cut(s, "#")
	d, err := ParseDID(name)
	if err != nil || !found {
		return d, "", err
	}
	n, ok := strings.CutPrefix(fragment, "key-")
	if !ok || n == "" || strings.Trim(n, digits) != "" || (n[0] == '0' && n != "0") {
		return DID{}, "", refuse(DIDParse, "the fragment of a keyid is key-<n>")
	}
	return d, n, nil
}
