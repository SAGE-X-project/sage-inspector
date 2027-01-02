package inspect

import (
	"bytes"
	"crypto"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/sage-x-project/sage-inspector/internal/oracle"
)

// MessageReport explains a signed HTTP request or response. Everything in it is
// what the message claims; Result says what came of the checks.
type MessageReport struct {
	Kind          string   `json:"kind"` // request or response
	Target        string   `json:"target,omitempty"`
	Label         string   `json:"label,omitempty"`
	KeyID         string   `json:"keyid,omitempty"`
	DID           string   `json:"did,omitempty"`
	Algorithm     string   `json:"alg,omitempty"`
	Created       int64    `json:"created,omitempty"`
	Expires       int64    `json:"expires,omitempty"`
	Nonce         string   `json:"nonce,omitempty"`
	Components    []string `json:"components,omitempty"`
	SignatureBase string   `json:"signature_base,omitempty"`
	Outcome
	AllSignatures  []string `json:"all_signatures,omitempty"`
	ContentDigest  string   `json:"content_digest,omitempty"`
	ExpectedDigest string   `json:"expected_digest,omitempty"`
}

// MessageOptions control verification.
type MessageOptions struct {
	// PublicKey verifies the signature; nil only explains the message.
	PublicKey crypto.PublicKey
	// Request is the request a response is bound to (responses only).
	Request *http.Request
	// RequestLabel is the Label of that request.
	RequestLabel string
	// Label selects the signature. Without it a message with more than one
	// signature is refused, and its first signature is explained.
	Label string
	// Now overrides the clock for the timing checks.
	Now func() time.Time
	// IgnoreAge leaves out the check of the time of receipt (for archived
	// messages). The report then lists timing as not checked, and the message
	// does not count as verified.
	IgnoreAge bool
}

// InspectRequest explains a signed request and checks it by 03 §5, without the
// registry (step 4) and the replay store (step 8).
func InspectRequest(req *http.Request, o MessageOptions) *MessageReport {
	r := &MessageReport{Kind: "request"}
	m, err := requestMessage(req)
	if err != nil {
		r.step("message", "", err)
		r.finish()
		return r
	}
	r.target(req, m)
	r.inspect(m, o)
	return r
}

// InspectResponse explains a signed response and checks it as the answer to
// its request. The request must pass the steps that need no key. Nobody checks
// its signature: the response only proves which request it answers.
func InspectResponse(resp *http.Response, o MessageOptions) *MessageReport {
	r := &MessageReport{Kind: "response"}
	m, err := responseMessage(resp, o.Request)
	if err != nil {
		r.step("message", "", err)
		r.finish()
		return r
	}
	asked := o.Request
	if asked == nil {
		asked = resp.Request
	}
	r.target(asked, *m.Request)
	r.addRequest(*m.Request, o)
	r.inspect(m, o)
	return r
}

// target reports the target URI of a request.
func (r *MessageReport) target(req *http.Request, m oracle.Message) {
	r.Target = m.Target
	note := ""
	if schemeAssumed(req) {
		note = " (a captured message does not hold the scheme; https is assumed)"
	}
	r.add("target", CheckInfo, m.Target+note)
}

// addRequest makes the checks on the request of a response that need no key,
// at the time of its own signature.
func (r *MessageReport) addRequest(m oracle.Message, o MessageOptions) {
	asked := &MessageReport{}
	asked.inspect(m, MessageOptions{Label: o.RequestLabel, Now: o.Now, IgnoreAge: true})
	for _, c := range asked.Checks {
		if c.Name == "signature" && c.Status == CheckSkip {
			c.Detail = "the request itself was not verified; the response proves only which request it answers"
		}
		r.add("request-"+c.Name, c.Status, c.Detail)
	}
}

func (r *MessageReport) inspect(m oracle.Message, o MessageOptions) {
	defer r.finish()
	key, now, err := o.keyAndTime()
	if err != nil {
		r.step("key", "", err)
		return
	}
	r.ContentDigest = m.Header.Get("Content-Digest")
	if r.ContentDigest != "" || len(m.Body) > 0 {
		r.ExpectedDigest = oracle.ContentDigest(m.Body)
	}
	r.AllSignatures = oracle.Labels(m.Header)
	sig, err := oracle.ReadSignature(m.Header, o.Label)
	refused := oracle.PlaceOf(err)
	r.step("signature-input", "one signature in its canonical form", err)
	at := now
	if sig != nil {
		r.describe(sig)
		if o.IgnoreAge {
			at = time.Unix(sig.Created, 0)
		}
		place := r.ownSteps(m, sig, key, now, at, o.IgnoreAge)
		if refused == "" {
			refused = place
		}
	}
	lib := libraryMessage(m, o.Label, key, at)
	r.compare(refused, lib.Place, lib.Err)
	r.compareBase(lib.Base)
	r.add(checkRegistry, CheckSkip, "no registry was asked whether the agent is active and whether the key is one of its keys")
	r.add(checkReplay, CheckSkip, "nobody can tell from a captured message whether its nonce was used before")
}

// keyAndTime returns the key of the options, or nil, and the time.
func (o MessageOptions) keyAndTime() (*signerKey, time.Time, error) {
	now := time.Now()
	if o.Now != nil {
		now = o.Now()
	}
	if o.PublicKey == nil {
		return nil, now, nil
	}
	key, err := signerKeyOf(o.PublicKey)
	return key, now, err
}

func (r *MessageReport) describe(s *oracle.Signature) {
	r.Label, r.KeyID, r.Algorithm, r.Nonce = s.Label, s.KeyID, s.Alg, s.Nonce
	r.Created, r.Expires, r.Components = s.Created, s.Expires, s.Components
	r.DID, _, _ = strings.Cut(s.KeyID, "#")
}

// ownSteps adds the steps of the inspector's own check at the time at, and
// returns the first place that refuses the message.
func (r *MessageReport) ownSteps(m oracle.Message, s *oracle.Signature, key *signerKey, now, at time.Time, ignoreAge bool) (refused oracle.Place) {
	if base, err := m.Base(s); err == nil { // the coverage step reports an error
		r.SignatureBase = base
	}
	var own *oracle.Key
	if key != nil {
		own = &key.own
	}
	age := fmt.Sprintf("created %s (%d s ago)", time.Unix(s.Created, 0).UTC().Format(time.RFC3339), now.Unix()-s.Created)
	details := map[oracle.Place]string{
		oracle.MessageCover:  fmt.Sprintf("%d components", len(s.Components)),
		oracle.MessageSigner: r.DID,
		oracle.MessageTime:   age,
		oracle.MessageVerify: "the signature is one of the given key over the signature base",
	}
	for _, step := range m.Check(s, own, at) {
		// The library looks at the request of a response before the coverage.
		// The report has it in the checks named request-.
		if step.Place == oracle.MessageCover && refused == "" {
			refused = oracle.PlaceOf(m.CheckAnswered())
		}
		if step.Err != nil && refused == "" {
			refused = step.Place
		}
		if step.Place == oracle.MessageTime && ignoreAge && step.Err == nil {
			r.add(step.Name, CheckSkip, age+"; the age was not checked")
			continue
		}
		r.step(step.Name, details[step.Place], step.Err)
	}
	if key == nil {
		r.add("signature", CheckSkip, "no key was given")
	}
	return refused
}

// compare adds the verdict of the library, and whether the inspector comes to
// the same one. own and library are the steps that refused the input; library
// is "" when its API does not show the step.
func (o *Outcome) compare(own, library oracle.Place, err error) {
	switch {
	case err == nil:
		o.add("library", CheckPass, "it refuses nothing in the steps that were run")
	case library == "":
		o.add("library", CheckFail, explain(err).Error())
	default:
		o.add("library", CheckFail, fmt.Sprintf("%v, when %s", explain(err), library))
	}
	switch {
	case (own == "") != (err == nil):
		o.add("agreement", CheckFail, "the inspector and the library come to different results")
	case own != library:
		o.add("agreement", CheckInfo, fmt.Sprintf("both refuse, the inspector when %s", own))
	default:
		o.add("agreement", CheckPass, "the inspector and the library come to the same result")
	}
}

// compareBase reports a signature base of the library that is not the
// inspector's. Either may be missing for a refused message.
func (r *MessageReport) compareBase(library []byte) {
	if r.SignatureBase != "" && library != nil && !bytes.Equal(library, []byte(r.SignatureBase)) {
		r.add("signature-base", CheckFail, "the library builds another signature base than the inspector")
	}
}
