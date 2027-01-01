package inspect

import "slices"

// placeCodes lists the codes with which the steps of 0.9.0-draft.1.1 refuse an
// input. The names of the steps are those in the descriptions of the vectors.
// The library reports a code only, so this table decides whether a code fits
// the step that a vector names.
func placeCodes() map[string][]string {
	return map[string][]string{
		"alg is checked (01 §2)":                                           {"algorithm"},
		"the public key is checked (01 §1)":                                {"malformed"},
		"the public key is checked (01 §2)":                                {"malformed", "non_canonical"},
		"the encoding of the signature is checked (01 §2)":                 {"malformed", "non_canonical"},
		"the key recovered with v is compared with the public key (01 §2)": {"signature"},
		"the JSON text is parsed (02 §2)":                                  {"duplicate", "malformed", "too_large"},
		"the size of the JSON text is checked (02 §2)":                     {"too_large"},
		"the size of the field is checked, before it is parsed (03 §1)":    {"too_large"},
		"Signature-Input and Signature are parsed (03 §5 step 1)":          {"non_canonical", "duplicate", "malformed"},
		"the signature parameters are checked (03 §5 step 2)":              {"parameters"},
		"the covered components are checked (03 §5 step 2)":                {"coverage"},
		"keyid and the expected signer are checked (03 §5 step 3)":         {"identifier", "header_mismatch"},
		"the timing is checked (03 §5 step 5)":                             {"stale", "future", "expired"},
		"the signature is verified (03 §5 step 6)":                         {"signature", "algorithm"},
		"Content-Digest is checked against the body (03 §5 step 7)":        {"digest"},
		"the nonce is reserved (03 §5 step 8)":                             {"replay"},
		"the syntax of ctxID is checked (04 §2)":                           {"identifier"},
		"the KEM key is selected (04 §3)":                                  {"key_not_eligible"},
		"the shared secret ssE2E is checked (04 §3)":                       {"signature"},
		"the init payload is parsed (04 §6)":                               {"identifier", "malformed", "non_canonical", "unknown_member", "duplicate"},
		"initDid and respDid are checked (04 §6)":                          {"peer_mismatch", "recipient"},
		"ts is checked (04 §6)":                                            {"stale", "future"},
		"info and exportCtx are recomputed (04 §6)":                        {"parameters"},
		"the nonce of the init payload is reserved (04 §6)":                {"replay"},
		"the signature of the envelope is verified (04 §6.0)":              {"signature"},
		"the response envelope is parsed (04 §6)":                          {"unknown_member"},
		"the values in the response envelope are checked (04 §6)":          {"parameters", "peer_mismatch", "identifier", "malformed"},
		"ackTag is compared (04 §6)":                                       {"signature"},
		"sigB64 is verified (04 §6)":                                       {"signature"},
		"the seed is derived (05 §1.2)":                                    {"parameters"},
		"the length of the record is checked (05 §3)":                      {"malformed"},
		"the AEAD tag of the record is checked (05 §3)":                    {"signature"},
		"the replay window is checked (05 §4)":                             {"replay"},
		"the DID is parsed (06 §1)":                                        {"identifier"},
		"is_active of the record is checked (06 §3)":                       {"inactive"},
		"the signing key is selected (06 §3.1)":                            {"key_not_eligible", "resolution"},
		"the proof of possession is verified (06 §4)":                      {"key_not_eligible"},
		"the card is parsed (02 §2)":                                       {"duplicate", "too_large"},
		"the key encodings of the card are checked (07 §1)":                {"malformed"},
		"verificationMethod is checked (07 §3 step 2)":                     {"identifier"},
		"the key and the options of the proof are checked (07 §3 step 3)":  {"identifier", "algorithm", "parameters"},
		"the signature of the proof is verified (07 §3 step 4)":            {"signature"},
		"the resolved record is checked (07 §3 step 5)":                    {"key_not_eligible", "inactive"},
		"the MessageService is compared with the resolved record (07 §3)":  {"peer_mismatch"},
		"the size of the body is checked (08 §1)":                          {"too_large"},
		"the sizes and the syntax of the envelope are checked (08 §1)":     {"malformed", "non_canonical", "identifier"},
		"the sizes and the syntax of the envelope are checked (00 §7.2)":   {"unknown_member"},
		"the recipient is checked (08 §1)":                                 {"recipient"},
		"the timing is checked (08 §1)":                                    {"stale", "future"},
		"the signature of the envelope is verified (08 §1)":                {"signature"},
		"the nonce is reserved (08 §1)":                                    {"replay"},
		"the signature of the response is verified (08 §2)":                {"signature"},
		"the response is compared with the request (08 §2)":                {"peer_mismatch"},
		"Signature-Input and Signature are parsed (08 §3)":                 {"malformed"},
		"the covered components of the HTTP signature are checked (08 §3)": {"coverage"},
		"the headers are compared with the body (08 §3)":                   {"header_mismatch"},
	}
}

func codeFits(place, code string) (known, fits bool) {
	codes, known := placeCodes()[place]
	return known, slices.Contains(codes, code)
}
