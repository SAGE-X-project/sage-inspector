package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/sage-x-project/sage-inspector/pkg/inspect"
)

const published = "../../vectors/0.9.0-draft.1.1"

// call runs the command and returns its exit code, its output and its errors.
func call(args ...string) (code int, stdout, stderr string) {
	var out, errs strings.Builder
	code = run(args, &out, &errs)
	return code, out.String(), errs.String()
}

func TestVectorsCommand(t *testing.T) {
	code, out, errs := call("vectors", "-dir", published)
	if code != 0 || errs != "" {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	for _, want := range []string{
		"212 passed, 0 failed, 0 not run (spec 0.9.0-draft.1.1, " + published + ")", "reject         170 passed",
		"refuse 46 inputs at the named step", "116 agree, 0 differ, 96 vectors have none",
		"parameters: the signature parameters are checked (03 §5 step 2)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in the output", want)
		}
	}
	code, out, _ = call("vectors", "-json", "-dir", published)
	var r inspect.VectorReport
	if err := json.Unmarshal([]byte(out), &r); err != nil || code != 0 || r.Passed != 212 || len(r.Results) != 212 {
		t.Errorf("exit %d, %d passed, %v", code, r.Passed, err)
	}
	if !strings.Contains(out, `"not_run": 0`) {
		t.Error("the JSON report does not count the vectors that were not run")
	}
}

// TestVectorsWithoutDir: the command runs its own copy in any directory, and only
// when -dir is not there.
func TestVectorsWithoutDir(t *testing.T) {
	t.Chdir(t.TempDir())
	code, out, errs := call("vectors")
	if code != 0 || !strings.Contains(out, "212 passed, 0 failed, 0 not run (spec 0.9.0-draft.1.1, the copy in this program)") {
		t.Errorf("exit %d: %s%s", code, out[max(0, len(out)-300):], errs)
	}
	if code, _, errs := call("vectors", "-dir", ""); code != exitUsage || errs == "" {
		t.Errorf("an empty -dir: exit %d, %q", code, errs)
	}
}

// TestVectorsExitCodes: a vector that was not run fails the command.
func TestVectorsExitCodes(t *testing.T) {
	copyTo := func(change func(name string, data []byte) []byte) string {
		dir := t.TempDir()
		for _, s := range inspect.VectorSuites() {
			data, err := os.ReadFile(filepath.Join(published, s+".json")) // #nosec G304 -- fixed names
			if err != nil {
				t.Fatal(err)
			}
			if data = change(s, data); data == nil {
				continue
			}
			if err := os.WriteFile(filepath.Join(dir, s+".json"), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	noSession := copyTo(func(name string, data []byte) []byte {
		if name == "session" {
			return nil
		}
		return data
	})
	code, out, _ := call("vectors", "-dir", noSession)
	if code != exitIncomplete || !strings.Contains(out, "197 passed, 0 failed, 15 not run") {
		t.Errorf("without a file: exit %d\n%s", code, out[max(0, len(out)-300):])
	}
	changed := copyTo(func(_ string, data []byte) []byte {
		return []byte(strings.Replace(string(data), `"key_id": "31df14d7d9fcb731"`, `"key_id": "31df14d7d9fcb732"`, 1))
	})
	if code, _, _ := call("vectors", "-dir", changed); code != exitFailed {
		t.Errorf("with another output: exit %d", code)
	}
	other := copyTo(func(_ string, data []byte) []byte {
		return []byte(strings.Replace(string(data), `"spec_version": "0.9.0-draft.1.1"`, `"spec_version": "0.10.0"`, 1))
	})
	if code, _, errs := call("vectors", "-dir", other); code != exitUsage || !strings.Contains(errs, "0.10.0") {
		t.Errorf("another version: exit %d: %s", code, errs)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"x"}, {"vectors", "-dir", "/none"}, {"vectors", "-x"}, {"vectors", "x"}, {"request"}, {"response"}, {"card"}, {"card", "-f", "/none"}, {"version", "x"}} {
		if code, _, errs := call(args...); code != exitUsage || errs == "" {
			t.Errorf("%v: exit %d, %q", args, code, errs)
		}
	}
	if code, out, _ := call("version"); code != 0 || out != "sage-inspector dev\n" {
		t.Errorf("version: exit %d, %q", code, out)
	}
	if code, _, _ := call("vectors", "-h"); code != 0 {
		t.Errorf("-h: exit %d", code)
	}
}

func TestPrintable(t *testing.T) {
	if got := printable("a\x1b[2J\r\n\u009b\u202eé\t\xff"); got != `a\x1b[2J\r\n\u009b\u202eé`+"\t\uFFFD" {
		t.Errorf("%q", got)
	}
}

// Runes that a terminal acts on, or that change the order of a text: CSI, a
// right-to-left override, a line separator and a tag, which a header field may
// hold, and ESC and DEL, which it may not.
const (
	inField  = "\u009b31m\u202e\u2028\U000e0041"
	controls = inField + "\x1b[2J\x7f"
)

// TestEscapedOutput: nothing that the command prints holds such a rune, and the
// JSON report still says what was there.
func TestEscapedOutput(t *testing.T) {
	path := write(t, "request.http", []byte("GET /"+inField+" HTTP/1.1\r\nHost: b.example\r\nSignature-Input: sig1=();keyid=\"x\"\r\nSignature: sig1=:AA==:\r\nContent-Digest: é"+inField+"\r\n\r\n"))
	for _, tc := range []struct {
		code int
		args []string
	}{
		{exitFailed, []string{"request", "-f", path}},
		{exitFailed, []string{"request", "-json", "-f", path}},
		{exitUsage, []string{"request", "-f", "/none/" + controls}},
		{exitUsage, []string{"request", "-f", path, "-key", controls}},
		{exitUsage, []string{"vectors", "-dir", "/none/" + controls}},
		{exitUsage, []string{"card", controls}},
		{exitUsage, []string{"card", "-" + controls}},
		{exitUsage, []string{controls}},
	} {
		code, out, errs := call(tc.args...)
		if code != tc.code || out+errs == "" {
			t.Errorf("%q: exit %d", tc.args, code)
		}
		for _, r := range out + errs {
			if r != '\n' && r != '\t' && !unicode.IsPrint(r) {
				t.Errorf("%q prints %U", tc.args, r)
			}
		}
	}
	if _, out, _ := call("request", "-f", path); !strings.Contains(out, `https://b.example/\u009b31m\u202e\u2028\U000e0041`) {
		t.Errorf("the text does not show the target:\n%s", out)
	}
	_, out, _ := call("request", "-json", "-f", path)
	var r inspect.MessageReport
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.ContentDigest != "é"+inField || !strings.Contains(out, "é") {
		t.Errorf("%q, %v", r.ContentDigest, err)
	}
}

func TestEscapeJSON(t *testing.T) {
	in := `{"a": "é` + controls + `<\u0000"}`
	if got := string(escapeJSON([]byte(in))); got != `{"a": "é\u009b31m\u202e\u2028\udb40\udc41\u001b[2J\u007f<\u0000"}` {
		t.Errorf("%s", got)
	}
}
