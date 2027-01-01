package inspect

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// form is one shape of a vector: the members that the checks know. A vector of
// no form is not run, because a member that nobody reads would pass with any
// value.
type form struct {
	suite, mode string
	name        string            // the one vector of this form, when a member more makes another form
	in          string            // members of the input
	out         string            // members of the output of a verify vector
	inner       map[string]string // members of the objects in the input
	only        map[string]string // members that no check reads, and their one value as JSON
	also        func(vector) error
}

const (
	requestMembers = "alg body covered created headers key_label keyid method nonce signature_name url"
	requestHeaders = "content-type date x-sage-did"
	received       = "body fields key_label method url"
	recordKey      = "key_data signature type verified"
	sessionMembers = "context_id eph_a eph_b label shared_secret"
	sessionRecords = sessionMembers + " plaintext rekey_interval"
	wireMembers    = "envelope key_label recipient verify_at"
	httpMembers    = received + " recipient verify_at"
)

// forms lists the forms of SpecVersion. The output of a deterministic vector is
// compared as a whole, and that of a reject vector has one form, which
// decodeVectors checks.
func forms() []form {
	return slices.Concat(cryptoForms(), messageForms(), handshakeForms(), sessionForms(), agentForms(), transportForms())
}

func cryptoForms() []form {
	return []form{
		{suite: "crypto", mode: ModeDeterministic, in: "message seed_label"},
		{suite: "crypto", mode: ModeDeterministic, in: "message scalar_label"},
		{suite: "crypto", mode: ModeVerify, in: "message scalar_label", out: "private_scalar public_key signature"},
		{suite: "crypto", mode: ModeDeterministic, in: "public_key"},
		{suite: "crypto", mode: ModeDeterministic, in: "public_key_compressed"},
		{suite: "crypto", mode: ModeReject, in: "alg message public_key signature"},
		{suite: "jcs", mode: ModeDeterministic, in: "json"},
		{suite: "jcs", mode: ModeReject, in: "json"},
		{suite: "jcs", mode: ModeReject, in: "json_hex"},
	}
}

func messageForms() []form {
	request := map[string]string{"headers": requestHeaders}
	return []form{
		{suite: "rfc9421", mode: ModeDeterministic, in: requestMembers, inner: request},
		{suite: "rfc9421", mode: ModeVerify, in: requestMembers, inner: request,
			out: "content_digest signature signature_base signature_input"},
		{suite: "rfc9421", mode: ModeDeterministic, in: "alg body covered created headers key_label keyid nonce request signature_name status",
			inner: map[string]string{"headers": "content-type", "request": requestMembers, "request.headers": requestHeaders}},
		{suite: "rfc9421", mode: ModeReject, in: received + " verify_at"},
		{suite: "rfc9421", mode: ModeReject, in: "body fields key_label request status verify_at",
			inner: map[string]string{"request": "body fields method url"}},
		{suite: "rfc9421", mode: ModeReject, in: received + " prior verify_at", inner: map[string]string{"prior": received}},
		{suite: "rfc9421", mode: ModeDeterministic, in: received + " rejected_first verify_at", inner: map[string]string{"rejected_first": received}},
	}
}

func handshakeForms() []form {
	const names = "context_id init_did resp_did"
	const response = names + " enc_label eph_c_label kem_label key_label nonce"
	return []form{
		{suite: "hpke", mode: ModeDeterministic, in: names},
		{suite: "hpke", mode: ModeDeterministic, in: "init_label resp_label"},
		{suite: "hpke", mode: ModeDeterministic, in: "context_id exporter_hpke ss_e2e"},
		{suite: "hpke", mode: ModeDeterministic, in: "seed"},
		{suite: "hpke", mode: ModeDeterministic, in: names + " enc eph_c eph_s kid nonce seed"},
		{suite: "hpke", mode: ModeVerify, in: names + " resp_label", out: "enc exporter resp_public"},
		{suite: "hpke", mode: ModeDeterministic, in: response + " created id ts wire_nonce",
			only: map[string]string{"kem_label": `"sage-spec/vectors/x25519/agent-b"`}},
		{suite: "hpke", mode: ModeDeterministic, in: response + " eph_s_label kid ts"},
		{suite: "hpke", mode: ModeReject, in: wireMembers + " kem_label"},
		{suite: "hpke", mode: ModeReject, in: wireMembers + " kem_label prior"},
		{suite: "hpke", mode: ModeReject, in: response + " response"},
		{suite: "hpke", mode: ModeReject, in: "record",
			inner: map[string]string{"record": "did is_active kem_public_key keys", "record.keys": recordKey}},
	}
}

func sessionForms() []form {
	return []form{
		{suite: "session", mode: ModeDeterministic, in: sessionMembers},
		{suite: "session", mode: ModeReject, in: sessionMembers},
		{suite: "session", mode: ModeVerify, in: sessionRecords, out: "seq0 seq0_header seq256 seq256_seq", also: sequenceOfRecord},
		// No record of this vector is late enough for another key.
		{suite: "session", mode: ModeVerify, in: sessionRecords, out: "aad c2s with_aad", only: map[string]string{"rekey_interval": "0"}},
		{suite: "session", mode: ModeDeterministic, in: "c2s_record s2c_record seed"},
		{suite: "session", mode: ModeDeterministic, name: "directional-s2c", in: "receiver record seed"},
		{suite: "session", mode: ModeDeterministic, in: "prior receiver record seed"},
		{suite: "session", mode: ModeReject, in: "aad receiver record seed"},
		{suite: "session", mode: ModeReject, in: "aad prior receiver record seed"},
		{suite: "session", mode: ModeReject, in: "prior receiver record seed"},
		{suite: "session", mode: ModeReject, name: "shared-key-on-peer-session", in: "receiver record seed"},
	}
}

func agentForms() []form {
	const card = "created did endpoint kem_label name"
	record := map[string]string{"record": "did is_active keys", "record.keys": recordKey}
	return []form{
		{suite: "did", mode: ModeDeterministic, in: "invalid valid"},
		{suite: "did", mode: ModeDeterministic, in: "names"},
		{suite: "did", mode: ModeDeterministic, in: "a b"},
		{suite: "did", mode: ModeReject, in: "did"},
		{suite: "did", mode: ModeDeterministic, in: "did seed_label"},
		{suite: "did", mode: ModeDeterministic, in: "did scalar_label"},
		{suite: "did", mode: ModeDeterministic, in: "record", inner: record},
		{suite: "did", mode: ModeReject, in: "record", inner: record},
		{suite: "did", mode: ModeVerify, in: card + " seed_label", out: "card_json"},
		{suite: "did", mode: ModeDeterministic, in: card + " proof_created scalar_label"},
		// The proof of a card has no age (07 §2).
		{suite: "did", mode: ModeReject, in: "card_json record verify_at", only: map[string]string{"verify_at": "1788609600"},
			inner: map[string]string{"record": "did endpoint is_active keys", "record.keys": recordKey}},
	}
}

func transportForms() []form {
	return []form{
		{suite: "transport", mode: ModeDeterministic, in: "constants", only: map[string]string{"constants": `["REQUEST_LABEL","RESPONSE_LABEL"]`}},
		{suite: "transport", mode: ModeDeterministic, in: "context_id created did id key_label metadata nonce payload_text recipient role task_id",
			inner: map[string]string{"metadata": "trace-id"}},
		{suite: "transport", mode: ModeReject, in: wireMembers},
		{suite: "transport", mode: ModeReject, in: wireMembers + " prior"},
		{suite: "transport", mode: ModeDeterministic, in: "created data_text did key_label request request_key_label success task_id"},
		{suite: "transport", mode: ModeDeterministic, in: wireMembers},
		{suite: "transport", mode: ModeReject, in: "key_label request request_key_label response verify_at"},
		{suite: "transport", mode: ModeReject, in: httpMembers},
		{suite: "transport", mode: ModeReject, in: httpMembers + " body_size"},
	}
}

// formOf returns the form of a vector, or an error that names the members which
// make it none.
func formOf(suite string, v vector) (form, error) {
	for _, f := range forms() {
		if f.suite != suite || f.mode != v.Mode || (f.name != "" && f.name != v.Name) {
			continue
		}
		if sameNames(v.Input, f.in) && (v.Mode != ModeVerify || sameNames(v.Output, f.out)) {
			return f, f.checkMembers("", v.Input)
		}
	}
	text := "the members of the input (" + names(v.Input) + ")"
	if v.Mode == ModeVerify {
		text += " and the output (" + names(v.Output) + ")"
	}
	return form{}, fmt.Errorf("%s are not those that the inspector knows for this vector", text)
}

// checkMembers checks the objects inside value, and the members that no check
// reads.
func (f form) checkMembers(path string, value any) error {
	switch v := value.(type) {
	case []any:
		for _, e := range v {
			if err := f.checkMembers(path, e); err != nil {
				return err
			}
		}
	case map[string]any:
		if path != "" && !sameNames(v, f.inner[path]) {
			return fmt.Errorf("the members of %s (%s) are not those that the inspector knows", path, names(v))
		}
		for name, e := range v {
			inner := strings.TrimPrefix(path+"."+name, ".")
			if want, ok := f.only[inner]; ok {
				if got, err := json.Marshal(e); err != nil || string(got) != want {
					return fmt.Errorf("%s is %s; no check reads it, and only %s is known", inner, got, want)
				}
			}
			if err := f.checkMembers(inner, e); err != nil {
				return err
			}
		}
	}
	return nil
}

func sameNames(o map[string]any, list string) bool {
	want := strings.Fields(list)
	slices.Sort(want)
	return slices.Equal(slices.Sorted(maps.Keys(o)), want)
}

func names(o map[string]any) string { return strings.Join(slices.Sorted(maps.Keys(o)), " ") }

// sequenceOfRecord compares seq256_seq with the number in the header of the
// record (05 §3) and with the interval after which the key changes (05 §5).
func sequenceOfRecord(v vector) error {
	text, _ := v.Output["seq256"].(string)
	record, err := hex.DecodeString(text)
	if err != nil || len(record) < 8 {
		return errors.New("seq256 is not a record")
	}
	number := json.Number(strconv.FormatUint(binary.BigEndian.Uint64(record), 10))
	if v.Output["seq256_seq"] != number || v.Input["rekey_interval"] != number {
		return fmt.Errorf("the header of seq256 holds the number %s, seq256_seq is %v and rekey_interval is %v", number, v.Output["seq256_seq"], v.Input["rekey_interval"])
	}
	return nil
}
