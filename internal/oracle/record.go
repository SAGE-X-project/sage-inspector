package oracle

import (
	"crypto/sha256"
	"encoding/hex"
)

// Key types of a registry record (01 §1).
const (
	typeSecp256k1 = 0
	typeEd25519   = 1
)

// Limits of 06 §3.
const (
	maxKeys          = 32
	maxEndpointBytes = 2 << 10
)

// Record holds the members of a registry record that 06 §3.1 and 07 §3 use.
type Record struct {
	DID      string
	Active   bool
	Endpoint string
	Keys     []RecordKey
}

// RecordKey is one entry of keys[]. The flag verified of the registry is not
// here, because it decides nothing (06 §3).
type RecordKey struct {
	Type      int
	Data      []byte
	Signature []byte
}

// Challenge returns the text of the proof of possession (06 §4).
func Challenge(did string, keyData []byte) string {
	return "SAGE-PoP:" + did + ":" + hex.EncodeToString(keyData)
}

// key decodes a signing key of the record.
func (k RecordKey) key() (Key, error) {
	alg := AlgEd25519
	if k.Type == typeSecp256k1 {
		alg = AlgES256K
	}
	return ParseKey(alg, k.Data)
}

// possession checks the proof of possession. Both algorithms sign the SHA-256
// of the challenge, secp256k1 without Keccak.
func (r Record) possession(k RecordKey, pub Key) error {
	digest := sha256.Sum256([]byte(Challenge(r.DID, k.Data)))
	return at(KeyProof, "an entry has no valid proof of possession", pub.verify(digest[:], digest[:], k.Signature))
}

// checkLimits checks the limits of 06 §3 for the members of Record.
func (r Record) checkLimits() error {
	if len(r.Endpoint) > maxEndpointBytes || len(r.Keys) > maxKeys {
		return refuse(RecordLimits, "the record has an endpoint of more than %d bytes or more than %d keys", maxEndpointBytes, maxKeys)
	}
	return nil
}

// SigningKey selects the signing key of 06 §3.1 and returns it with its type.
func (r Record) SigningKey() (Key, int, error) {
	if !r.Active {
		return Key{}, 0, refuse(RecordActive, "the agent is not active")
	}
	if err := r.checkLimits(); err != nil {
		return Key{}, 0, err
	}
	var last error
	for _, typ := range []int{typeSecp256k1, typeEd25519} {
		for _, k := range r.Keys {
			if k.Type != typ {
				continue
			}
			pub, err := k.key()
			if err != nil { // no other key is tried
				return Key{}, 0, at(KeySelect, "an entry does not decode", err)
			}
			if last = r.possession(k, pub); last == nil {
				return pub, typ, nil
			}
		}
	}
	return Key{}, 0, &Refusal{Place: KeySelect, Why: "the record has no eligible signing key", Cause: last}
}

// Eligible reports whether pub is an eligible signing key of the record.
func (r Record) Eligible(pub Key) bool {
	for _, k := range r.Keys {
		if k.Type != typeSecp256k1 && k.Type != typeEd25519 {
			continue
		}
		if got, err := k.key(); err == nil && got.Equal(pub) && r.possession(k, got) == nil {
			return true
		}
	}
	return false
}
