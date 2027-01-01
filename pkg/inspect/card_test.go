package inspect

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sage-x-project/sage-inspector/internal/oracle"
)

// TestInspectCard: a card does not verify by itself, only with a key of the
// record, and the report says that no registry was asked.
func TestInspectCard(t *testing.T) {
	for name, label := range map[string]string{"a2a-card-proof-ed25519": "seed_label", "a2a-card-proof-secp256k1": "scalar_label"} {
		v := publishedVector(t, "did", name)
		raw := []byte(v.Output["card_json"].(string))
		key := labelKey(t, v.Input[label].(string))

		r := InspectCard(raw, CardOptions{})
		if r.Verified || r.Result != ResultIncomplete || !slices.Equal(r.NotChecked, []string{"record-key", "registry"}) {
			t.Errorf("%s without a key: %+v", name, r.Outcome)
		}
		if r.DID != v.Input["did"] || r.Name != v.Input["name"] || r.Endpoint != v.Input["endpoint"] || len(r.Keys) != 2 || r.Method != r.DID+"#key-1" || r.ProofType == "" {
			t.Errorf("%s: %+v", name, r)
		}
		r = InspectCard(raw, CardOptions{PublicKey: key})
		if !r.Verified || r.Result != ResultVerified || !slices.Equal(r.NotChecked, []string{"registry"}) {
			t.Errorf("%s with the key: %+v", name, r.Outcome)
		}
		other := labelKey(t, "sage-spec/vectors/ed25519/agent-b")
		if r = InspectCard(raw, CardOptions{PublicKey: other}); r.Result != ResultRefused || status(r.Outcome, "record-key") != CheckFail || status(r.Outcome, "signature") != CheckPass {
			t.Errorf("%s with another key: %+v", name, r.Outcome)
		}
		changed := []byte(strings.Replace(string(raw), "vector-agent", "another-name", 1))
		r = InspectCard(changed, CardOptions{PublicKey: key})
		if r.Result != ResultRefused || status(r.Outcome, "signature") != CheckFail || status(r.Outcome, "library") != CheckFail || status(r.Outcome, "agreement") == CheckFail {
			t.Errorf("%s with another name: %+v", name, r.Outcome)
		}
	}
	if r := InspectCard([]byte("{"), CardOptions{PublicKey: "text"}); r.Result != ResultRefused || status(r.Outcome, "key") != CheckFail {
		t.Errorf("a key of no kind: %+v", r.Outcome)
	}
	if r := InspectCard([]byte("{"), CardOptions{Now: time.Now}); r.Result != ResultRefused || status(r.Outcome, "parse") != CheckFail || status(r.Outcome, "agreement") == CheckFail {
		t.Errorf("no card: %+v", r.Outcome)
	}
}

// TestRefusedCards: the cards that 07 §3 refuses before the registry are
// refused, by the inspector and by the library. The others are refused by the
// record only, so without one they are good for the key that made the proof.
func TestRefusedCards(t *testing.T) {
	list, err := readVectors(publishedFiles(), "did")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, v := range list {
		text, ok := v.Input["card_json"].(string)
		if !ok {
			continue
		}
		n++
		r := InspectCard([]byte(text), CardOptions{})
		place := oracle.Place(v.place())
		want := ResultRefused
		if place == oracle.CardRecord || place == oracle.CardEndpoint {
			want = ResultIncomplete
		}
		if r.Result != want || r.Verified || status(r.Outcome, "agreement") == CheckFail {
			t.Errorf("%s: %+v", v.Name, r.Outcome)
		}
	}
	if n != 14 {
		t.Errorf("%d cards", n)
	}
}
