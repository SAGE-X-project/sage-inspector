package oracle

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
)

type vector struct {
	Name, Mode, Description string
	Input, Output           map[string]any
}

func published(t *testing.T, suite string) []vector {
	t.Helper()
	data, err := os.ReadFile("../../vectors/0.9.0-draft.1.1/" + suite + ".json") // #nosec G304 -- fixed names
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var f struct{ Vectors []vector }
	if err := dec.Decode(&f); err != nil {
		t.Fatal(err)
	}
	return f.Vectors
}

var named = regexp.MustCompile(`rejected when (.*? \(\d\d §[^)]*\))`)

// TestVectors: the inspector refuses every reject vector at the place that the
// vector names, and confirms every other output.
func TestVectors(t *testing.T) {
	counts := map[string]int{}
	for _, suite := range Suites() {
		for _, v := range published(t, suite) {
			t.Run(suite+"/"+v.Name, func(t *testing.T) {
				counts[suite]++
				if v.Mode != "reject" {
					if err := Confirm(suite, v.Input, v.Output); err != nil {
						t.Fatal(err)
					}
					return
				}
				m := named.FindStringSubmatch(v.Description)
				if m == nil {
					t.Fatalf("no place in %q", v.Description)
				}
				if err := Refuse(suite, v.Input); !RefusedAt(err, Place(m[1])) {
					t.Fatalf("refused at %q with %v, want %q", PlaceOf(err), err, m[1])
				}
			})
		}
	}
	for suite, want := range map[string]int{"crypto": 18, "jcs": 15, "did": 44, "rfc9421": 39} {
		if counts[suite] != want {
			t.Errorf("%s: %d vectors, want %d", suite, counts[suite], want)
		}
	}
}

// TestConfirmDiffers: a change of any member of an output is reported.
func TestConfirmDiffers(t *testing.T) {
	for _, suite := range Suites() {
		for _, v := range published(t, suite) {
			if v.Mode == "reject" {
				continue
			}
			for name, value := range v.Output {
				other := map[string]any{"added": true}
				for n, o := range v.Output {
					other[n] = o
				}
				if err := Confirm(suite, v.Input, other); err == nil || !strings.Contains(err.Error(), `"added"`) {
					t.Errorf("%s/%s: an unknown member is not reported: %v", suite, v.Name, err)
				}
				delete(other, "added")
				switch text := value.(type) {
				case string:
					other[name] = text[:len(text)-1]
				default:
					other[name] = "x"
				}
				// generated has no source in the input.
				if err := Confirm(suite, v.Input, other); err == nil && name != "generated" {
					t.Errorf("%s/%s: a changed %s is not reported", suite, v.Name, name)
				}
			}
		}
	}
}

func TestNoStatement(t *testing.T) {
	for _, suite := range []string{"hpke", "session", "transport", "crypto"} {
		if err := Refuse(suite, map[string]any{"x": ""}); !errors.Is(err, ErrNoStatement) {
			t.Errorf("%s: %v", suite, err)
		}
	}
	if err := Confirm("hpke", nil, nil); !errors.Is(err, ErrNoStatement) {
		t.Error(err)
	}
	if err := Refuse("did", map[string]any{"did": 1}); err == nil || PlaceOf(err) != "" {
		t.Errorf("an input that cannot be read is refused at a place: %v", err)
	}
}
