package inspect

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"
)

// objectsIn returns v and every object in it with its path.
func objectsIn(path string, v any) map[string]object {
	out := map[string]object{}
	switch v := v.(type) {
	case object:
		out[path] = v
		for name, inner := range v {
			maps.Copy(out, objectsIn(path+"."+name, inner))
		}
	case []any:
		for _, inner := range v {
			maps.Copy(out, objectsIn(path, inner))
		}
	}
	return out
}

// TestMembers: no vector passes with a member that is not one of its form, or
// without one that is.
func TestMembers(t *testing.T) {
	lib, err := newSubject()
	if err != nil {
		t.Fatal(err)
	}
	added, removed := 0, 0
	for _, suite := range VectorSuites() {
		list, err := readVectors(publishedFiles(), suite)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range list {
			objects := objectsIn("input", v.Input)
			if v.Mode != ModeReject { // decodeVectors checks that of a reject vector
				maps.Copy(objects, objectsIn("output", v.Output))
			}
			for path, o := range objects {
				o["zz"] = "1"
				if r := lib.check(suite, v); r.Status == VectorPass {
					t.Errorf("%s/%s passes with %s.zz", suite, v.Name, path)
				}
				delete(o, "zz")
				added++
				for name, value := range maps.Clone(o) {
					delete(o, name)
					if r := lib.check(suite, v); r.Status == VectorPass {
						t.Errorf("%s/%s passes without %s.%s", suite, v.Name, path, name)
					}
					o[name] = value
					removed++
				}
			}
			if r := lib.check(suite, v); r.Status != VectorPass {
				t.Errorf("%s/%s: %s", suite, v.Name, r.Error)
			}
		}
	}
	if added < 212 || removed < 1000 {
		t.Errorf("%d members added, %d removed", added, removed)
	}
}

// TestOutputMembers: no vector passes when one member of its output says
// something else.
func TestOutputMembers(t *testing.T) {
	lib, err := newSubject()
	if err != nil {
		t.Fatal(err)
	}
	for _, suite := range VectorSuites() {
		list, err := readVectors(publishedFiles(), suite)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range list {
			if v.Mode == ModeReject {
				continue
			}
			for name, value := range maps.Clone(v.Output) {
				others := []any{"", "zz", nil, json.Number("7"), []any{}, object{}}
				if text, ok := value.(string); ok && text != "" {
					others = append(others, text[1:], text[:len(text)-1], text+"0")
				}
				for _, other := range others {
					v.Output[name] = other
					if r := lib.check(suite, v); r.Status != VectorFail || r.Error == "" {
						t.Errorf("%s/%s with %s = %v: %+v", suite, v.Name, name, other, r)
					}
				}
				v.Output[name] = value
			}
		}
	}
}

// TestFixedMembers: a member that no check reads has one value only.
func TestFixedMembers(t *testing.T) {
	lib, err := newSubject()
	if err != nil {
		t.Fatal(err)
	}
	for name, other := range map[string]any{
		"session/directional-with-aad/rekey_interval": json.Number("256"),
		"transport/labels/constants":                  []any{"RESPONSE_LABEL", "REQUEST_LABEL"},
		"hpke/init-object/kem_label":                  "sage-spec/vectors/x25519/agent-a",
		"did/card-purpose/verify_at":                  json.Number("1788609601"),
	} {
		part := strings.Split(name, "/")
		v := publishedVector(t, part[0], part[1])
		v.Input[part[2]] = other
		if r := lib.check(part[0], v); r.Status != VectorNotRun || !strings.Contains(r.Error, part[2]) {
			t.Errorf("%s: %+v", name, r)
		}
	}
	for _, name := range []string{"digest-mismatch-keeps-nonce/rejected_first", "replay-other-fragment/prior"} {
		vectorName, member, _ := strings.Cut(name, "/")
		v := publishedVector(t, "rfc9421", vectorName)
		v.Input[member].([]any)[0].(object)["key_label"] = "sage-spec/vectors/ed25519/agent-b"
		if r := lib.check("rfc9421", v); r.Status != VectorFail {
			t.Errorf("%s with another key_label: %+v", name, r)
		}
	}
}

// TestSequenceOfRecord: seq256 is the record after the change of the key, and
// not another good one.
func TestSequenceOfRecord(t *testing.T) {
	for _, tc := range []struct {
		record        any
		seq, interval string
		good          bool
	}{
		{"0000000000000100ff", "256", "256", true},
		{"0000000000000005ff", "5", "256", false},
		{"0000000000000100ff", "255", "256", false},
		{"00000000000100", "256", "256", false},
		{"zz", "256", "256", false},
		{nil, "256", "256", false},
	} {
		v := vector{Input: object{"rekey_interval": json.Number(tc.interval)}, Output: object{"seq256": tc.record, "seq256_seq": json.Number(tc.seq)}}
		if err := sequenceOfRecord(v); (err == nil) != tc.good {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

// TestOwnPanic: a fault of the inspector's own checks fails the vector and does
// not end the run.
func TestOwnPanic(t *testing.T) {
	lib, err := newSubject()
	if err != nil {
		t.Fatal(err)
	}
	v := publishedVector(t, "crypto", "secp256k1-keccak-sign")
	v.Output["signature"] = ""
	if r := lib.check("crypto", v); r.Status != VectorFail || r.Oracle != OracleDiffers {
		t.Errorf("%+v", r)
	}
	lib.own = func(string, vector) error { panic("x") }
	for _, name := range []string{"p256-sha256-sign", "secp256k1-high-s"} {
		r := lib.check("crypto", publishedVector(t, "crypto", name))
		if r.Status != VectorFail || r.Oracle != OracleDiffers || !strings.Contains(r.Error, "own check panicked: x") {
			t.Errorf("%+v", r)
		}
	}
	left, err := edited(t, "crypto", func(_ object, v func(string) object) {
		v("secp256k1-keccak-sign")["output"].(object)["signature"] = ""
	})
	if err != nil || len(left) != 1 || left[0].Status != VectorFail {
		t.Errorf("%+v, %v", left, err)
	}
}

// TestFormsAreUsed: every form is that of a published vector.
func TestFormsAreUsed(t *testing.T) {
	used := map[string]bool{}
	for _, suite := range VectorSuites() {
		list, err := readVectors(publishedFiles(), suite)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range list {
			f, err := formOf(suite, v)
			if err != nil {
				t.Errorf("%s/%s: %v", suite, v.Name, err)
			}
			used[strings.Join([]string{f.suite, f.mode, f.in, f.out}, "/")] = true
		}
	}
	if len(used) != len(forms()) {
		t.Errorf("%d of %d forms are used", len(used), len(forms()))
	}
}
