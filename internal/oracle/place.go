// Package oracle holds what the inspector itself states about SAGE
// 0.9.0-draft.1.1: signatures, signed JSON, DIDs, agent cards and signed HTTP
// messages. It is written from the text of sage-spec and imports no SAGE
// library, so its result can be compared with that of the library.
//
// It shares two things with the library: the Go standard library, and the
// arithmetic of secp256k1 when go-ethereum is built without cgo. It states
// nothing about the handshake, sessions and the transport envelopes.
package oracle

import (
	"errors"
	"fmt"
)

// Place is the step of the specification that refuses an input, in the words
// that the vectors of sage-spec use for it.
type Place string

// The places that this package can name.
const (
	KeyOnCurve     Place = "the public key is checked (01 §1)"
	KeyEd25519     Place = "the public key is checked (01 §2)"
	AlgNamed       Place = "alg is checked (01 §2)"
	SignatureForm  Place = "the encoding of the signature is checked (01 §2)"
	SignatureValid Place = "the signature is checked (01 §2)"
	KeyRecovered   Place = "the key recovered with v is compared with the public key (01 §2)"

	JSONSize Place = "the size of the JSON text is checked (02 §2)"
	JSONText Place = "the JSON text is parsed (02 §2)"

	FieldSize     Place = "the size of the field is checked, before it is parsed (03 §1)"
	MessageParse  Place = "Signature-Input and Signature are parsed (03 §5 step 1)"
	MessageParams Place = "the signature parameters are checked (03 §5 step 2)"
	MessageCover  Place = "the covered components are checked (03 §5 step 2)"
	MessageSigner Place = "keyid and the expected signer are checked (03 §5 step 3)"
	MessageTime   Place = "the timing is checked (03 §5 step 5)"
	MessageVerify Place = "the signature is verified (03 §5 step 6)"
	MessageDigest Place = "Content-Digest is checked against the body (03 §5 step 7)"
	MessageReplay Place = "the nonce is reserved (03 §5 step 8)"

	DIDParse     Place = "the DID is parsed (06 §1)"
	RecordActive Place = "is_active of the record is checked (06 §3)"
	RecordLimits Place = "the sizes of the record are checked (06 §3)" // no vector names it
	KeySelect    Place = "the signing key is selected (06 §3.1)"
	KeyProof     Place = "the proof of possession is verified (06 §4)"

	CardParse    Place = "the card is parsed (02 §2)"
	CardKeys     Place = "the key encodings of the card are checked (07 §1)"
	CardMethod   Place = "verificationMethod is checked (07 §3 step 2)"
	CardOptions  Place = "the key and the options of the proof are checked (07 §3 step 3)"
	CardProof    Place = "the signature of the proof is verified (07 §3 step 4)"
	CardRecord   Place = "the resolved record is checked (07 §3 step 5)"
	CardEndpoint Place = "the MessageService is compared with the resolved record (07 §3)"
)

// Refusal says that an input is refused, where, and why. Cause is the check
// that led to it, when that one has a place of its own.
type Refusal struct {
	Place Place
	Why   string
	Cause error
}

// Error returns the reason without the place.
func (r *Refusal) Error() string {
	if r.Cause != nil {
		return r.Why + ": " + r.Cause.Error()
	}
	return r.Why
}

// Unwrap returns the cause.
func (r *Refusal) Unwrap() error { return r.Cause }

// RefusedAt reports whether err is a refusal at place, or was caused by one.
func RefusedAt(err error, place Place) bool {
	for err != nil {
		var r *Refusal
		if !errors.As(err, &r) {
			return false
		}
		if r.Place == place {
			return true
		}
		err = r.Cause
	}
	return false
}

// PlaceOf returns the place of a refusal, or "" for any other error.
func PlaceOf(err error) Place {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Place
	}
	return ""
}

func refuse(place Place, format string, args ...any) error {
	return &Refusal{Place: place, Why: fmt.Sprintf(format, args...)}
}

// at moves a refusal to the step that made the check.
func at(place Place, why string, cause error) error {
	if cause == nil {
		return nil
	}
	return &Refusal{Place: place, Why: why, Cause: cause}
}
