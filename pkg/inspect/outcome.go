package inspect

import "slices"

// Check is one named observation about a message or a card.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass, fail, info, skip
	Detail string `json:"detail,omitempty"`
}

// Statuses of a Check. A skipped check is one that the specification demands
// and that was not made.
const (
	CheckPass = "pass"
	CheckFail = "fail"
	CheckInfo = "info"
	CheckSkip = "skip"
)

// Results of an inspection.
const (
	// ResultVerified: every check passed that can be made with the given key.
	// No registry was asked whether it is the key of the agent.
	ResultVerified = "verified"
	// ResultIncomplete: nothing was refused, but a check was left out that an
	// option can add.
	ResultIncomplete = "incomplete"
	// ResultRefused: a check failed.
	ResultRefused = "refused"
)

const (
	checkRegistry = "registry"
	checkReplay   = "replay"
)

// outOfReach names the checks that no option of this package can make. Those on
// a request are left out when its response is inspected: the signature of the
// response stands without them.
func outOfReach() []string {
	return []string{checkRegistry, checkReplay, "request-timing", "request-signature", "request-" + checkRegistry, "request-" + checkReplay}
}

// Outcome holds the checks of an inspection and what follows from them.
type Outcome struct {
	Checks   []Check `json:"checks"`
	Verified bool    `json:"verified"` // true for ResultVerified only
	Result   string  `json:"result"`   // verified, incomplete, refused
	// NotChecked names the checks of the specification that were not made. It
	// always holds registry: the key comes from the user.
	NotChecked []string `json:"not_checked"`
}

func (o *Outcome) add(name, status, detail string) {
	o.Checks = append(o.Checks, Check{Name: name, Status: status, Detail: detail})
}

// step adds a check that passed when err is nil.
func (o *Outcome) step(name, detail string, err error) {
	if err != nil {
		o.add(name, CheckFail, err.Error())
		return
	}
	o.add(name, CheckPass, detail)
}

// finish derives the result from the checks.
func (o *Outcome) finish() {
	o.Result, o.NotChecked = ResultVerified, nil
	for _, c := range o.Checks {
		if c.Status != CheckSkip {
			continue
		}
		o.NotChecked = append(o.NotChecked, c.Name)
		if !slices.Contains(outOfReach(), c.Name) {
			o.Result = ResultIncomplete
		}
	}
	if slices.ContainsFunc(o.Checks, func(c Check) bool { return c.Status == CheckFail }) {
		o.Result = ResultRefused
	}
	o.Verified = o.Result == ResultVerified
}
