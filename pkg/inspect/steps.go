package inspect

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/card"
	"github.com/sage-x-project/sage/core/clock"
	"github.com/sage-x-project/sage/core/crypto"
	"github.com/sage-x-project/sage/core/did"
	"github.com/sage-x-project/sage/core/httpsig"
	"github.com/sage-x-project/sage/core/replay"

	"github.com/sage-x-project/sage-inspector/internal/oracle"
)

// signerKey is one public key, as the inspector and as the library read it.
type signerKey struct {
	own oracle.Key
	lib crypto.PublicKey
}

func newSignerKey(alg string, raw []byte) (*signerKey, error) {
	own, err := oracle.ParseKey(alg, raw)
	if err != nil {
		return nil, err
	}
	lib, _, err := libraryKey(alg, raw)
	return &signerKey{own, lib}, explain(err)
}

// libraryKey returns the step that refused the key with the error.
func libraryKey(alg string, raw []byte) (crypto.PublicKey, oracle.Place, error) {
	a, err := crypto.ParseAlg(alg)
	if err != nil {
		return nil, oracle.AlgNamed, err
	}
	key, err := crypto.ParsePublicKey(a, raw)
	if alg == oracle.AlgEd25519 {
		return key, oracle.KeyEd25519, err
	}
	return key, oracle.KeyOnCurve, err
}

// libraryResult is what the steps of the library say about a message. Place is
// the step that refused it.
type libraryResult struct {
	Base  []byte
	Place oracle.Place
	Err   error
}

// libraryMessage runs the steps 1, 2, 3, 5, 6 and 7 of 03 §5 with the library,
// one by one and in this order, up to the first that refuses the message. The
// library's Verifier would also ask a registry (step 4) and reserve the nonce
// (step 8). Without a key there is no step 6.
func libraryMessage(m oracle.Message, label string, key *signerKey, now time.Time) (out libraryResult) {
	limits := core.DefaultLimits()
	p, err := httpsig.Parse(m.Header, label, limits)
	if err != nil {
		return libraryResult{Place: parsePlace(err), Err: err}
	}
	base, err := libraryBase(p, m)
	if err != nil {
		return libraryResult{Place: checkPlace(err, oracle.PlaceOf(m.CheckAnswered())), Err: err}
	}
	out.Base = base.Bytes()
	if _, err := httpsig.CheckSigner(p, m.Header, httpsig.Expect{}); err != nil {
		return libraryResult{out.Base, oracle.MessageSigner, err}
	}
	if err := libraryTime(p, limits, now); err != nil {
		return libraryResult{out.Base, oracle.MessageTime, err}
	}
	if key != nil {
		if err := librarySignature(p, key.lib, out.Base); err != nil {
			return libraryResult{out.Base, oracle.MessageVerify, err}
		}
	}
	if err := httpsig.CheckDigest(m.Header, m.Body, limits); err != nil {
		return libraryResult{out.Base, oracle.MessageDigest, err}
	}
	return out
}

func libraryBase(p httpsig.Parsed, m oracle.Message) (httpsig.Base, error) {
	if m.Request == nil {
		return httpsig.RequestBase(p, libraryRequest(m))
	}
	return httpsig.ResponseBase(p, httpsig.Response{Status: m.Status, Header: m.Header, Body: m.Body}, libraryRequest(*m.Request))
}

func libraryRequest(m oracle.Message) httpsig.Request {
	return httpsig.Request{Method: m.Method, Target: m.Target, Header: m.Header, Body: m.Body}
}

func libraryTime(p httpsig.Parsed, limits core.Limits, now time.Time) error {
	c := clock.NewFixed(now)
	store, err := replay.NewMemStore(c, replay.Capacity{PerOwner: 1, PerScope: 1, Total: 1})
	if err != nil {
		return err
	}
	guard, err := httpsig.NewGuard(c, limits, store)
	if err != nil {
		return err
	}
	return guard.CheckTime(p)
}

func librarySignature(p httpsig.Parsed, key crypto.PublicKey, base []byte) error {
	if alg, ok := p.Alg(); ok && alg != key.Alg().String() {
		return fmt.Errorf("alg is %q, and the key is one for %s", alg, key.Alg())
	}
	sig, err := crypto.ParseSignature(key.Alg(), p.Signature())
	if err != nil {
		return err
	}
	return crypto.Verify(key, sig, base)
}

func reasonOf(err error) string {
	var r *core.Rejection
	if errors.As(err, &r) {
		return r.Reason().String()
	}
	return ""
}

// parsePlace returns the step behind a failure of httpsig.Parse, which also
// checks the sizes and the names of the parameters.
func parsePlace(err error) oracle.Place {
	switch reasonOf(err) {
	case "too_large":
		return oracle.FieldSize
	case "parameters":
		return oracle.MessageParams
	}
	return oracle.MessageParse
}

// checkPlace does the same for the signature base, which the library builds only
// after the checks of step 2. For a response these include its request. The
// library reports a code only, so the step is asked, at which the inspector
// refuses the request, when the code is one of that step.
func checkPlace(err error, asked oracle.Place) oracle.Place {
	reason := reasonOf(err)
	if _, fits := codeFits(string(asked), reason); fits {
		return asked
	}
	switch reason {
	case "parameters", "algorithm":
		return oracle.MessageParams
	}
	return oracle.MessageCover
}

// noRegistry is a resolver that has no registry. It notes that it was asked,
// which the library does only for a card that passed every step before.
type noRegistry struct{ asked bool }

var errNoRegistry = errors.New("no registry was asked")

func (r *noRegistry) Resolve(context.Context, did.DID) (did.Record, did.Observation, error) {
	r.asked = true
	return did.Record{}, did.Observation{}, errNoRegistry
}

// libraryCard runs the steps 1 to 4 of 07 §3 with the library. The library's
// verifier always asks a registry after them; here this only shows that it got
// that far.
func libraryCard(data []byte, now time.Time) libraryResult {
	settings, err := core.NewSettings(core.WithSpecVersion(SpecVersion))
	if err != nil {
		return libraryResult{Err: err}
	}
	registry := &noRegistry{}
	v, err := card.NewVerifier(clock.NewFixed(now), settings, registry)
	if err != nil {
		return libraryResult{Err: err}
	}
	_, err = v.Verify(context.Background(), did.DID{}, data)
	switch {
	case registry.asked:
		return libraryResult{}
	case err == nil:
		err = errors.New("the library verified a card without a registry")
	}
	return libraryResult{Err: err}
}
