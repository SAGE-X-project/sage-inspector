package inspect

import (
	"crypto"
	"errors"
	"fmt"
	"time"

	"github.com/sage-x-project/sage-inspector/internal/oracle"
)

// CardReport explains an A2A agent card with proof. Everything in it is what
// the card claims; Result says what came of the checks.
type CardReport struct {
	DID       string   `json:"did"`
	Name      string   `json:"name,omitempty"`
	Endpoint  string   `json:"endpoint,omitempty"`
	Keys      []string `json:"keys"`
	ProofType string   `json:"proof_type,omitempty"`
	Method    string   `json:"verification_method,omitempty"`
	Outcome
}

// CardOptions control verification.
type CardOptions struct {
	// PublicKey is a signing key of the agent's registry record. Without it the
	// card is only compared with itself and does not count as verified.
	PublicKey crypto.PublicKey
	// Now overrides the clock.
	Now func() time.Time
}

// InspectCard explains an agent card and checks it by 07 §3. No registry is
// asked: step 5 is made only as far as the given key allows.
func InspectCard(raw []byte, o CardOptions) *CardReport {
	r := &CardReport{}
	defer r.finish()
	key, now, err := MessageOptions{PublicKey: o.PublicKey, Now: o.Now}.keyAndTime()
	if err != nil {
		r.step("key", "", err)
		return r
	}
	card, err := oracle.ReadCard(raw)
	refused := oracle.PlaceOf(err)
	r.step("parse", "the members are those of a card", err)
	if card != nil {
		r.describe(card)
		for _, s := range card.Check() {
			if s.Err != nil && refused == "" {
				refused = s.Place
			}
			r.step(s.Name, "", s.Err)
		}
	}
	lib := libraryCard(raw, now)
	r.compare(refused, lib.Place, lib.Err)
	r.recordKey(card, key)
	r.add(checkRegistry, CheckSkip, "no registry was asked whether the agent is active, whether the key is one of its keys, and for its endpoint")
	return r
}

func (r *CardReport) describe(c *oracle.Card) {
	r.DID, r.Name, r.Endpoint, r.ProofType, r.Method = c.DID, c.Name, c.Endpoint, c.ProofType, c.Method
	for _, k := range c.Keys() {
		r.Keys = append(r.Keys, fmt.Sprintf("%s (%s)", k.ID, k.Type))
	}
}

// recordKey compares the key of the proof with the given key of the record.
func (r *CardReport) recordKey(c *oracle.Card, key *signerKey) {
	const name = "record-key"
	switch {
	case key == nil:
		r.add(name, CheckSkip, "no key of the record was given; the checks show only that the card agrees with itself")
	case c == nil || c.Key == nil || !c.Key.Equal(key.own):
		r.step(name, "", errors.New("the proof is not made with the given key"))
	default:
		r.step(name, "the proof is made with the given key", nil)
	}
}
