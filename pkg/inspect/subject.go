package inspect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/sage-x-project/sage/core"
	"github.com/sage-x-project/sage/core/vectors"
	"github.com/sage-x-project/sage/core/vectors/suites"
)

// subject is the Go core under test. Its cases say how each kind of input is
// given to the library. The input and the expected result come from the file,
// never from the library.
type subject struct {
	cases map[string][]vectors.Case
}

func newSubject() (*subject, error) {
	runner, err := suites.NewRunner()
	if err != nil {
		return nil, err
	}
	s := &subject{cases: map[string][]vectors.Case{}}
	for _, suite := range runner.Suites() {
		s.cases[suite.Name] = suite.Cases
	}
	return s, nil
}

func (s *subject) find(suite, name string) (vectors.Case, bool) {
	for _, c := range s.cases[suite] {
		if c.Name == name {
			return c, true
		}
	}
	return vectors.Case{}, false
}

// run gives the input of v to the library and compares the result with the
// output of v. A panic of the library is a failure of the vector.
func (s *subject) run(c vectors.Case, v vector, res *VectorResult) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("the library panicked: %v", p)
		}
	}()
	if string(c.Mode) != v.Mode {
		return fmt.Errorf("the library checks this vector in the mode %q", c.Mode)
	}
	switch v.Mode {
	case ModeDeterministic:
		return reproduce(c, v)
	case ModeVerify:
		return verifyOutput(c, v)
	case ModeReject:
		return refuse(c, v, res)
	}
	return fmt.Errorf("unknown mode %q", v.Mode)
}

func reproduce(c vectors.Case, v vector) error {
	in, err := normal(v.Input)
	if err != nil {
		return err
	}
	out, err := c.Produce(in)
	if err != nil {
		return explain(err)
	}
	got, err := normal(out)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(got, v.Output) {
		return errors.New("the library computes another output")
	}
	if c.Verify == nil {
		return nil
	}
	return verifyOutput(c, v)
}

func verifyOutput(c vectors.Case, v vector) error {
	in, err := normal(v.Input)
	if err != nil {
		return err
	}
	out, err := normal(v.Output)
	if err != nil {
		return err
	}
	return explain(c.Verify(in, out))
}

// refuse checks that the library refuses the input once, with the published
// code, and that this code fits the step that the vector names. Where the steps
// of the library can be called one by one, it also checks the step.
func refuse(c vectors.Case, v vector, res *VectorResult) error {
	in, err := normal(v.Input)
	if err != nil {
		return err
	}
	err = c.Reject(in)
	if err == nil {
		return errors.New("the library accepts an input that must be refused")
	}
	found := rejections(err)
	if len(found) != 1 {
		return fmt.Errorf("the library fails with %d rejections, not 1: %w", len(found), err)
	}
	res.Code = found[0].Reason().String()
	if want, _ := v.Output["code"].(string); res.Code != want {
		return fmt.Errorf("the library refuses with the code %q, not %q", res.Code, want)
	}
	if _, fits := codeFits(res.Place, res.Code); !fits {
		return fmt.Errorf("the code %q is not one of the step that the vector names", res.Code)
	}
	res.Seen, err = observePlace(res.Suite, v)
	return err
}

// rejections returns every rejection in the tree of err.
func rejections(err error) []*core.Rejection {
	if r, ok := err.(*core.Rejection); ok { //nolint:errorlint // every node of the tree is visited
		return []*core.Rejection{r}
	}
	var out []*core.Rejection
	switch u := err.(type) { //nolint:errorlint // every node of the tree is visited
	case interface{ Unwrap() []error }:
		for _, e := range u.Unwrap() {
			out = append(out, rejections(e)...)
		}
	case interface{ Unwrap() error }:
		out = rejections(u.Unwrap())
	}
	return out
}

// explain adds the reason of a rejection, whose own text never says it.
func explain(err error) error {
	var r *core.Rejection
	if errors.As(err, &r) {
		return fmt.Errorf("the library refuses: %s: %s", r.Reason(), r.Detail())
	}
	return err
}

// normal copies an object into the types of a decoded file, so that the library
// gets its own copy and numbers compare by their text.
func normal(v map[string]any) (map[string]any, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var out map[string]any
	return out, dec.Decode(&out)
}
