package inspect

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/obs"
	"github.com/sage-x-project/sage/core/vectors"

	published "github.com/sage-x-project/sage-inspector/vectors"
)

const publishedDir = "../../vectors/0.9.0-draft.1.1"

func publishedFiles() fs.FS { return os.DirFS(publishedDir) }

func runPublished(t *testing.T, dir string) *VectorReport {
	t.Helper()
	rep, err := RunVectors(dir)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// TestRunVectors: every published vector is checked, and every reject vector is
// refused at the step that it names.
func TestRunVectors(t *testing.T) {
	rep := runPublished(t, publishedDir)
	for _, r := range rep.Results {
		if r.Status != VectorPass {
			t.Errorf("%s/%s: %s: %s", r.Suite, r.Name, r.Status, r.Error)
		}
	}
	if !rep.OK() || rep.Count != (Count{Passed: 212}) {
		t.Fatalf("%+v", rep.Count)
	}
	want := map[string]Count{ModeDeterministic: {Passed: 36}, ModeVerify: {Passed: 6}, ModeReject: {Passed: 170}}
	for mode, n := range want {
		if rep.Modes[mode] != n {
			t.Errorf("%s: %+v, want %+v", mode, rep.Modes[mode], n)
		}
	}
	if rep.Oracle[OracleAgrees] != 116 || rep.Oracle[OracleNone] != 96 || rep.Oracle[OracleDiffers] != 0 {
		t.Errorf("own checks: %v", rep.Oracle)
	}
	seen := map[string]int{}
	for _, r := range rep.Results {
		if r.Seen {
			seen[r.Suite]++
		}
		if r.Mode == ModeReject && (r.Place == "" || r.Code == "") {
			t.Errorf("%s/%s: place %q, code %q", r.Suite, r.Name, r.Place, r.Code)
		}
	}
	if len(seen) != 2 || seen["crypto"] != 13 || seen["rfc9421"] != 33 {
		t.Errorf("steps seen: %v", seen)
	}
}

type object = map[string]any

// edited runs a copy of the published files with one of them changed, and
// returns the results that are not a pass.
func edited(t *testing.T, suite string, change func(f object, v func(name string) object)) ([]VectorResult, error) {
	t.Helper()
	dir := t.TempDir()
	for _, s := range VectorSuites() {
		data, err := os.ReadFile(filepath.Join(publishedDir, s+".json")) // #nosec G304 -- fixed names
		if err != nil {
			t.Fatal(err)
		}
		if s == suite {
			data = editFile(t, data, change)
		}
		if err := os.WriteFile(filepath.Join(dir, s+".json"), data, 0o600); err != nil { // #nosec G703 -- a test directory
			t.Fatal(err)
		}
	}
	rep, err := RunVectors(dir)
	if err != nil {
		return nil, err
	}
	if rep.OK() {
		t.Error("the changed files pass")
	}
	return slices.DeleteFunc(rep.Results, func(r VectorResult) bool { return r.Status == VectorPass }), nil
}

func editFile(t *testing.T, data []byte, change func(object, func(string) object)) []byte {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var f object
	if err := dec.Decode(&f); err != nil {
		t.Fatal(err)
	}
	change(f, func(name string) object {
		for _, v := range f["vectors"].([]any) {
			if v.(object)["name"] == name {
				return v.(object)
			}
		}
		t.Fatalf("no vector %q", name)
		return nil
	})
	out, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestChangedVectors: a file that says something else than the library does is
// a failure, and a vector that cannot be run is not run.
func TestChangedVectors(t *testing.T) {
	describe := func(name, text string) func(object, func(string) object) {
		return func(_ object, v func(string) object) { v(name)["description"] = text }
	}
	for _, tc := range []struct {
		name, suite, vector, status, detail string
		change                              func(object, func(string) object)
	}{
		{"deterministic output", "crypto", "key-id", VectorFail, "computes another output", func(_ object, v func(string) object) {
			v("key-id")["output"].(object)["key_id"] = "31df14d7d9fcb732"
		}},
		{"session output", "session", "seed-and-id", VectorFail, "computes another output", func(_ object, v func(string) object) {
			v("seed-and-id")["output"] = object{"x": "y"}
		}},
		{"verify output", "crypto", "p256-sha256-sign", VectorFail, "", func(_ object, v func(string) object) {
			out := v("p256-sha256-sign")["output"].(object)
			out["signature"] = "00" + out["signature"].(string)[2:]
		}},
		{"verify output without an own check", "hpke", "hpke-export-roundtrip", VectorFail, "", func(_ object, v func(string) object) {
			out := v("hpke-export-roundtrip")["output"].(object)
			for name, value := range out {
				if text, ok := value.(string); ok {
					out[name] = "00" + text[2:]
				}
			}
		}},
		{"code", "jcs", "bom", VectorFail, `not "too_large"`, func(_ object, v func(string) object) {
			v("bom")["output"].(object)["code"] = "too_large"
		}},
		{"step of another code", "session", "replayed-seq", VectorFail, "not one of the step", describe("replayed-seq", "x; rejected when the seed is derived (05 §1.2).")},
		{"step with the same code", "crypto", "ed25519-s-not-reduced", VectorFail, "the library refuses the input when", describe("ed25519-s-not-reduced", "x; rejected when the public key is checked (01 §2).")},
		{"own step", "did", "pop-wrong-key", VectorFail, "own check differs", describe("pop-wrong-key", "x; rejected when is_active of the record is checked (06 §3).")},
		{"unknown step", "session", "replayed-seq", VectorNotRun, "names no step", describe("replayed-seq", "x; rejected when the moon is full (05 §4).")},
		{"no step", "session", "replayed-seq", VectorNotRun, "names no step", describe("replayed-seq", "x")},
		{"input accepted", "crypto", "secp256k1-high-s", VectorFail, "accepts an input", func(_ object, v func(string) object) {
			in, good := v("secp256k1-high-s")["input"].(object), v("secp256k1-keccak-sign")["output"].(object)
			in["signature"] = good["signature"]
		}},
		{"new vector", "hpke", "new", VectorNotRun, "no case", func(f object, _ func(string) object) {
			f["vectors"] = append(f["vectors"].([]any), object{"name": "new", "description": "", "mode": "verify", "input": object{"a": "b"}, "output": object{"a": "b"}})
		}},
		{"vector left out", "hpke", "", VectorNotRun, "no such vector", func(f object, _ func(string) object) {
			f["vectors"] = f["vectors"].([]any)[1:]
		}},
		{"mode", "crypto", "key-id", VectorFail, "in the mode", func(_ object, v func(string) object) { v("key-id")["mode"] = "verify" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			left, err := edited(t, tc.suite, tc.change)
			if err != nil {
				t.Fatal(err)
			}
			if len(left) != 1 || left[0].Status != tc.status || !strings.Contains(left[0].Error, tc.detail) || (tc.vector != "" && left[0].Name != tc.vector) {
				t.Fatalf("%+v", left)
			}
		})
	}
}

// TestUnreadableFiles: a file that is not one of this version is an error, not
// a result.
func TestUnreadableFiles(t *testing.T) {
	first := func(f object) object { return f["vectors"].([]any)[0].(object) }
	for name, change := range map[string]func(object){
		"version":     func(f object) { f["spec_version"] = "0.9.0-draft.1" },
		"suite":       func(f object) { f["suite"] = "jcs" },
		"member":      func(f object) { f["extra"] = true },
		"no vectors":  func(f object) { f["vectors"] = []any{} },
		"same name":   func(f object) { f["vectors"] = append(f["vectors"].([]any), first(f)) },
		"no name":     func(f object) { first(f)["name"] = "" },
		"no output":   func(f object) { delete(first(f), "output") },
		"mode":        func(f object) { first(f)["mode"] = "skip" },
		"reject":      func(f object) { first(f)["mode"] = "reject" },
		"other input": func(f object) { first(f)["input"] = []any{} },
		"MODE":        func(f object) { first(f)["MODE"] = first(f)["mode"]; delete(first(f), "mode") },
		"Suite":       func(f object) { f["Suite"] = f["suite"]; delete(f, "suite") },
		"VECTORS too": func(f object) { f["VECTORS"] = f["vectors"] },
		"no text":     func(f object) { delete(first(f), "description") },
		"note":        func(f object) { first(f)["note"] = "x" },
	} {
		if _, err := edited(t, "crypto", func(f object, _ func(string) object) { change(f) }); err == nil || !strings.Contains(err.Error(), "crypto.json") {
			t.Errorf("%s: %v", name, err)
		}
	}
	good, err := os.ReadFile(filepath.Join(publishedDir, "jcs.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeVectors(good, "jcs"); err != nil {
		t.Fatal(err)
	}
	twice := strings.Replace(string(good), "{", `{"suite":"jcs",`, 1)
	for name, text := range map[string]string{"twice": twice, "after": string(good) + "{}", "no JSON": "x"} {
		if _, err := decodeVectors([]byte(text), "jcs"); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// TestMissingFiles: nothing that is missing counts as passed.
func TestMissingFiles(t *testing.T) {
	rep := runPublished(t, t.TempDir())
	if rep.OK() || rep.Count != (Count{NotRun: 212}) {
		t.Fatalf("empty directory: %+v", rep.Count)
	}
	if _, err := RunVectors(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("no directory")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "guard.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep := runPublished(t, dir); rep.NotRun != 213 {
		t.Errorf("a file of no suite: %+v", rep.Count)
	}
	if err := os.WriteFile(filepath.Join(dir, "zzz.JSON"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep := runPublished(t, dir); rep.NotRun != 214 || rep.Results[213].Suite != "zzz.JSON" {
		t.Errorf("two files of no suite: %+v", rep.Count)
	}
	if (&VectorReport{}).OK() {
		t.Error("a run without a vector is good")
	}
}

// TestBuiltInVectors: the program holds the published files.
func TestBuiltInVectors(t *testing.T) {
	rep, err := RunBuiltInVectors()
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() || rep.Passed != 212 || rep.Dir != "" {
		t.Errorf("%+v", rep.Count)
	}
	for _, s := range VectorSuites() {
		data, err := os.ReadFile(filepath.Join(publishedDir, s+".json")) // #nosec G304 -- fixed names
		if err != nil {
			t.Fatal(err)
		}
		files, err := published.Files()
		if err != nil {
			t.Fatal(err)
		}
		if own, err := fs.ReadFile(files, s+".json"); err != nil || !bytes.Equal(own, data) {
			t.Errorf("%s: another file, %v", s, err)
		}
	}
	// No name is not a wish for the built-in files: an unset variable gives one.
	if _, err := RunVectors(""); err == nil {
		t.Error("an empty name is a directory")
	}
}

// TestCasesReadTheInput: the cases of the library take the input from the file.
// Each one, given the input of another reject vector of the same form, refuses
// it with the code of that vector.
func TestCasesReadTheInput(t *testing.T) {
	lib, err := newSubject()
	if err != nil {
		t.Fatal(err)
	}
	form := func(v vector) string {
		var names []string
		for n := range v.Input {
			names = append(names, n)
		}
		slices.Sort(names)
		return strings.Join(names, " ")
	}
	swapped := 0
	for _, suite := range VectorSuites() {
		list, err := readVectors(publishedFiles(), suite)
		if err != nil {
			t.Fatal(err)
		}
		for i, v := range list {
			c, _ := lib.find(suite, v.Name)
			for _, other := range slices.Concat(list[i+1:], list[:i]) {
				if v.Mode != ModeReject || other.Mode != ModeReject || form(v) != form(other) || v.Output["code"] == other.Output["code"] {
					continue
				}
				res := VectorResult{Suite: suite, Place: other.place()}
				if err := lib.run(c, other, &res); err != nil {
					t.Errorf("%s/%s with the input of %s: %v", suite, v.Name, other.Name, err)
				}
				swapped++
				break
			}
		}
	}
	if swapped != 145 { // the others have no vector of their form with another code
		t.Errorf("%d cases were tried with another input", swapped)
	}
}

// TestRepairedInputs: an input without its fault is accepted, which fails the
// vector.
func TestRepairedInputs(t *testing.T) {
	lib, err := newSubject()
	if err != nil {
		t.Fatal(err)
	}
	noPrior := func(in object) { in["prior"] = []any{} }
	for name, repair := range map[string]func(object){
		"did/parse-reject-percent":      func(in object) { in["did"] = "did:sage:ethereum:0x11" },
		"session/empty-label":           func(in object) { in["label"] = "x" },
		"session/replayed-seq":          noPrior,
		"session/stale-seq":             noPrior,
		"hpke/nonce-replay":             noPrior,
		"transport/nonce-replay":        noPrior,
		"rfc9421/replay-other-fragment": noPrior,
	} {
		suite, vectorName, _ := strings.Cut(name, "/")
		list, err := readVectors(publishedFiles(), suite)
		if err != nil {
			t.Fatal(err)
		}
		v := list[slices.IndexFunc(list, func(v vector) bool { return v.Name == vectorName })]
		repair(v.Input)
		if r := lib.check(suite, v); r.Status != VectorFail || !strings.Contains(r.Error, "the library accepts") {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// TestSubjectFaults: a library that misbehaves fails the vector.
func TestSubjectFaults(t *testing.T) {
	refusal := core.Reject(obs.ReasonReplay, obs.Known("x"))
	v := vector{Name: "x", Mode: ModeReject, Input: object{"aad": "", "receiver": "", "record": "", "seed": ""}, Output: object{"reject": true, "code": "replay"},
		Description: "rejected when the replay window is checked (05 §4)."}
	run := func(c vectors.Case) VectorResult {
		c.Name = v.Name
		return (&subject{cases: map[string][]vectors.Case{"session": {c}}, own: ownResult}).check("session", v)
	}
	reject := func(f func() error) vectors.Case {
		return vectors.Case{Mode: vectors.ModeReject, Reject: func(object) error { return f() }}
	}
	if r := run(reject(func() error { return refusal })); r.Status != VectorPass || r.Oracle != OracleNone {
		t.Fatalf("%+v", r)
	}
	for name, f := range map[string]func() error{
		"accepts":  func() error { return nil },
		"panics":   func() error { panic("x") },
		"no code":  func() error { return errors.New("x") },
		"two":      func() error { return errors.Join(refusal, refusal) },
		"another":  func() error { return core.Reject(obs.ReasonStale, obs.Known("x")) },
		"no cause": func() error { return core.ErrAuthentication },
	} {
		if r := run(reject(f)); r.Status != VectorFail || r.Error == "" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// The library refuses what the inspector accepts.
	good := vector{Name: "x", Mode: ModeReject, Input: object{"did": "did:sage:eth:0x11"}, Output: object{"reject": true, "code": "identifier"},
		Description: "rejected when the DID is parsed (06 §1)."}
	c := reject(func() error { return core.Reject(obs.ReasonIdentifier, obs.Known("x")) })
	c.Name = good.Name
	r := (&subject{cases: map[string][]vectors.Case{"did": {c}}, own: ownResult}).check("did", good)
	if r.Status != VectorFail || r.Oracle != OracleDiffers || !strings.Contains(r.Error, "it accepts the input") {
		t.Errorf("accepted by the inspector only: %+v", r)
	}
}
