package oracle

import (
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoLibrary: this package imports the standard library and the curve of
// go-ethereum only, so that what it states is not what the library states.
func TestNoLibrary(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 10 {
		t.Fatalf("%v: %v", files, err)
	}
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range f.Imports {
			path := strings.Trim(i.Path.Value, `"`)
			if strings.Contains(path, ".") && path != "github.com/ethereum/go-ethereum/crypto" {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
}

func TestParseSigned(t *testing.T) {
	deep := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	entries := func(n int) string { return "[" + strings.TrimSuffix(strings.Repeat("0,", n), ",") + "]" }
	members := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, `,"%d":0`, i)
		}
		return "{" + b.String()[1:] + "}"
	}
	for _, text := range []string{`{}`, `[null,true,"a\u0000"]`, `"\ud83d\ude02"`, `"\\ud83d"`, deep(16), members(256), ` {"a":{"A":1}} `, entries(256)} {
		if _, err := ParseSigned([]byte(text), true); err != nil {
			t.Errorf("%.40q: %v", text, err)
		}
	}
	for _, text := range []string{"", "{", `{"a":1}{}`, "\ufeff{}", "\"\xff\"", `{"a":1,"a":2}`, `{"a":1,"A":2}`, `{"b":[{"Key":1,"kEY":2}]}`,
		`"\ud83d"`, `"\ud83d\u0041"`, `"\ude02"`, `"\ud83d\\ude02"`, deep(17), members(257), entries(257), `01`, `{"a":1,}`, `NaN`} {
		if _, err := ParseSigned([]byte(text), true); PlaceOf(err) != JSONText {
			t.Errorf("%.40q is refused at %q: %v", text, PlaceOf(err), err)
		}
	}
	if _, err := ParseSigned([]byte("1"), false); PlaceOf(err) != JSONText {
		t.Errorf("a number: %v", err)
	}
	if _, err := ParseSigned([]byte(`"`+strings.Repeat("a", maxSignedBytes-2)+`"`), false); err != nil {
		t.Error(err)
	}
	if _, err := ParseSigned([]byte(`"`+strings.Repeat("a", maxSignedBytes-1)+`"`), false); PlaceOf(err) != JSONSize {
		t.Errorf("one byte too many: %v", err)
	}
	if err := CheckText([]byte(strings.Repeat(" ", maxSignedBytes) + "1")); err != nil {
		t.Errorf("a long text: %v", err)
	}
}

// TestCanonical uses examples of RFC 8785: §3.2.2, §3.2.3 and Appendix B.
func TestCanonical(t *testing.T) {
	for in, want := range map[string]string{
		`{"b":1,"a":[ ]}`: `{"a":[],"b":1}`,
		`"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/\b\f\t\u007f"`: `"€$\u000f\nA'B\"\\\\\"/\b\f\t` + "\x7f" + `"`,
		`{"\ud83d\ude02":1,"\ufb33":2}`:                               "{\"\U0001F602\":1,\"\ufb33\":2}", // UTF-16 order
		`-0`:                                                          `0`,
		`5e-324`:                                                      `5e-324`,
		`-1.7976931348623157e308`:                                     `-1.7976931348623157e+308`,
		`9007199254740992`:                                            `9007199254740992`,
		`295147905179352830000`:                                       `295147905179352830000`,
		`999999999999999900000`:                                       `999999999999999900000`,
		`1e21`:                                                        `1e+21`,
		`9.999999999999997e-7`:                                        `9.999999999999997e-7`,
		`0.000001`:                                                    `0.000001`,
		`333333333.3333332`:                                           `333333333.3333332`,
		`1424953923781206.2`:                                          `1424953923781206.2`,
	} {
		v, err := ParseSigned([]byte(in), true)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := Canonical(v); err != nil || got != want {
			t.Errorf("%s: %s, want %s (%v)", in, got, want, err)
		}
	}
	if _, err := Canonical(1); err == nil {
		t.Error("an int has a canonical form")
	}
	v, _ := ParseSigned([]byte("1e999"), true)
	if _, err := Canonical(v); err == nil {
		t.Error("1e999 has a canonical form")
	}
}

func TestDictionary(t *testing.T) {
	read := func(text string) ([]member, error) { return dictionary(http.Header{"X": {text}}, "X") }
	for in, want := range map[string]string{
		`a=( "x"  "y";sf;k=1 );p=?0;q`:     `("x" "y";sf;k=1);p=?0;q`,
		`a=("x\"\\");n=-15;d=1.50;t=a/b:c`: `("x\"\\");n=-15;d=1.50;t=a/b:c`,
		`a=();b=:AQI=:`:                    `();b=:AQI=:`,
		`a=();p=1;q=2;p=3`:                 `();p=3;q=2`,
	} {
		m, err := read(in)
		if err != nil || len(m) != 1 || !m[0].IsList {
			t.Errorf("%s: %+v, %v", in, m, err)
			continue
		}
		if got := serialize(m[0].List, m[0].Item.Params); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	m, err := read(`a, b=1 ,	c=("x"), a=2`)
	if err != nil || len(m) != 4 || m[0].Item.Value != true || m[2].Text != `("x")` || m[3].Key != "a" {
		t.Errorf("%+v, %v", m, err)
	}
	for _, in := range []string{`A=1`, `a=`, `a=1,`, `a=1 b=2`, `a=("x"`, `a=("x""y")`, `a=("x" `, `a="x`, `a="x\n"`, "a=\"\x7f\"", `a=:A:`, `a=:AR==:`, `a=:AQ==`,
		`a=?2`, `a=1.`, `a=1.2345`, `a=-`, `a=1234567890123456`, `a=1234567890123.1`, `a;B`, `a=1;b=`, `a=é`, `,`} {
		if m, err := read(in); err == nil {
			t.Errorf("%s is read as %+v", in, m)
		}
	}
}

func TestDID(t *testing.T) {
	const good = "did:sage:eth:0xA_b.c~d-e:7"
	if d, err := ParseDID(good); err != nil || d.Canonical() != "did:sage:ethereum:0xA_b.c~d-e:7" || d.AsSent != good {
		t.Errorf("%+v, %v", d, err)
	}
	long := "did:sage:sol:" + strings.Repeat("a", 256-len("did:sage:sol:"))
	if _, err := ParseDID(long); err != nil {
		t.Error(err)
	}
	for _, s := range []string{long + "a", "did:sage:btc:x", "did:sage: eth:x", "did:sage:eth:", "did:sage:eth:a#key-1", "DID:sage:eth:a"} {
		if _, err := ParseDID(s); PlaceOf(err) != DIDParse {
			t.Errorf("%.40q: %v", s, err)
		}
	}
	for s, want := range map[string]string{"did:sage:eth:a": "", "did:sage:eth:a#key-0": "0", "did:sage:eth:a#key-10": "10"} {
		if _, n, err := ParseKeyID(s); err != nil || n != want {
			t.Errorf("%s: %q, %v", s, n, err)
		}
	}
	for _, fragment := range []string{"#", "#key-", "#key-01", "#key-1x", "#1", "#Key-1", "#key-1#key-1", "#key-" + strings.Repeat("1", 290)} {
		if _, _, err := ParseKeyID("did:sage:eth:a" + fragment); PlaceOf(err) != DIDParse {
			t.Errorf("%.40q: %v", fragment, err)
		}
	}
}

func TestRefusal(t *testing.T) {
	err := at(KeySelect, "outer", refuse(KeyProof, "inner %d", 1))
	if err.Error() != "outer: inner 1" || PlaceOf(err) != KeySelect || !RefusedAt(err, KeySelect) || !RefusedAt(err, KeyProof) || RefusedAt(err, DIDParse) {
		t.Errorf("%v at %q", err, PlaceOf(err))
	}
	if at(KeySelect, "x", nil) != nil || PlaceOf(errors.New("x")) != "" || RefusedAt(nil, "") {
		t.Error("something that is no refusal has a place")
	}
}
