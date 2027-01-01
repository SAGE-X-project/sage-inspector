// Package inspect implements the checks behind the sage-inspector command: it
// runs the vectors of SAGE 0.9.0-draft.1.1 against the Go core, and explains
// single SAGE messages and agent cards.
//
// The library is the subject of every check. It is judged by the published
// files and, where the inspector has checks of its own (package oracle), by
// those: a difference between the two is a failure.
package inspect

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/sage-x-project/sage-inspector/internal/oracle"
	published "github.com/sage-x-project/sage-inspector/vectors"
)

// Statuses of a vector.
const (
	VectorPass   = "pass"    // checked, with the published result
	VectorFail   = "fail"    // checked, with another result
	VectorNotRun = "not-run" // not checked; it never counts as passed
)

// What the inspector's own checks say about a vector.
const (
	OracleAgrees  = "agrees"
	OracleDiffers = "differs"
	OracleNone    = "none" // the inspector has no check of its own for it
)

// VectorResult is the outcome of one vector.
type VectorResult struct {
	Suite  string `json:"suite"`
	Name   string `json:"name"`
	Mode   string `json:"mode,omitempty"`
	Status string `json:"status"`           // pass, fail, not-run
	Place  string `json:"place,omitempty"`  // reject: the step that the vector names
	Code   string `json:"code,omitempty"`   // reject: the reason of the library
	Seen   bool   `json:"place_seen"`       // reject: the library was seen to refuse at that step
	Oracle string `json:"oracle,omitempty"` // agrees, differs, none
	Error  string `json:"error,omitempty"`
}

// Count holds the number of vectors with each status.
type Count struct {
	Passed int `json:"passed"`
	Failed int `json:"failed"`
	NotRun int `json:"not_run"`
}

func (c Count) add(status string) Count {
	switch status {
	case VectorPass:
		c.Passed++
	case VectorNotRun:
		c.NotRun++
	default:
		c.Failed++
	}
	return c
}

// VectorReport summarises a run over a directory of vectors.
type VectorReport struct {
	Dir         string         `json:"dir"` // "" for the copy in the program
	SpecVersion string         `json:"spec_version"`
	Results     []VectorResult `json:"results"`
	Count
	Modes  map[string]Count `json:"modes"`
	Oracle map[string]int   `json:"oracle"` // vectors per agrees, differs, none
}

// OK reports whether every vector was checked and passed.
func (r *VectorReport) OK() bool { return r.Passed > 0 && r.Failed == 0 && r.NotRun == 0 }

// RunVectors checks the files of every suite in dir. A vector that cannot be
// run is reported as not run, also when its file is missing. A file that cannot
// be read, or that belongs to another version, is an error.
func RunVectors(dir string) (*VectorReport, error) {
	if info, err := os.Stat(dir); err != nil {
		return nil, err
	} else if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	report, err := runVectors(os.DirFS(dir))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	report.Dir = dir
	return report, nil
}

// RunBuiltInVectors does the same with the copy of the published files that is
// part of the program.
func RunBuiltInVectors() (*VectorReport, error) {
	files, err := published.Files()
	if err != nil {
		return nil, err
	}
	return runVectors(files)
}

func runVectors(files fs.FS) (*VectorReport, error) {
	lib, err := newSubject()
	if err != nil {
		return nil, err
	}
	report := &VectorReport{SpecVersion: SpecVersion, Modes: map[string]Count{}, Oracle: map[string]int{}}
	for _, suite := range VectorSuites() {
		list, err := readVectors(files, suite)
		if err != nil && !isMissing(err) {
			return nil, err
		}
		done := map[string]bool{}
		for _, v := range list {
			done[v.Name] = true
			report.add(lib.check(suite, v))
		}
		for _, c := range lib.cases[suite] {
			if !done[c.Name] {
				report.add(VectorResult{Suite: suite, Name: c.Name, Mode: string(c.Mode), Status: VectorNotRun, Error: "the files hold no such vector"})
			}
		}
	}
	others, err := otherFiles(files)
	if err != nil {
		return nil, err
	}
	for _, name := range others {
		report.add(VectorResult{Suite: name, Name: "*", Status: VectorNotRun, Error: SpecVersion + " has no suite with this name"})
	}
	return report, nil
}

func (r *VectorReport) add(res VectorResult) {
	r.Results = append(r.Results, res)
	r.Count = r.Count.add(res.Status)
	if res.Mode != "" {
		r.Modes[res.Mode] = r.Modes[res.Mode].add(res.Status)
	}
	if res.Oracle != "" {
		r.Oracle[res.Oracle]++
	}
}

// check runs one vector against the library and against the inspector's own
// checks.
func (s *subject) check(suite string, v vector) VectorResult {
	res := VectorResult{Suite: suite, Name: v.Name, Mode: v.Mode, Status: VectorPass}
	with := func(status string, err error) VectorResult {
		res.Status, res.Error = status, err.Error()
		return res
	}
	c, ok := s.find(suite, v.Name)
	if !ok {
		return with(VectorNotRun, errors.New("the library has no case for this vector"))
	}
	if string(c.Mode) != v.Mode {
		return with(VectorFail, fmt.Errorf("the library checks this vector in the mode %q", c.Mode))
	}
	f, err := formOf(suite, v)
	if err != nil {
		return with(VectorNotRun, err)
	}
	if v.Mode == ModeReject {
		res.Place = v.place()
		if known, _ := codeFits(res.Place, ""); !known {
			return with(VectorNotRun, fmt.Errorf("the vector names no step that the inspector knows: %q", res.Place))
		}
	}
	errs := []error{s.run(c, v, &res)}
	if f.also != nil {
		errs = append(errs, f.also(v))
	}
	own := noPanic("the inspector's own check", func() error { return s.own(suite, v) })
	switch {
	case own == nil:
		res.Oracle = OracleAgrees
	case errors.Is(own, oracle.ErrNoStatement):
		res.Oracle = OracleNone
	default:
		res.Oracle = OracleDiffers
		errs = append(errs, fmt.Errorf("the inspector's own check differs: %w", own))
	}
	if err := errors.Join(errs...); err != nil {
		return with(VectorFail, err)
	}
	return res
}

// noPanic calls f, and returns a panic as an error, so that the other vectors
// are still checked.
func noPanic(who string, f func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("%s panicked: %v", who, p)
		}
	}()
	return f()
}

// ownResult compares a vector with what the inspector states itself.
func ownResult(suite string, v vector) error {
	if v.Mode != ModeReject {
		return oracle.Confirm(suite, v.Input, v.Output)
	}
	err := oracle.Refuse(suite, v.Input)
	switch {
	case err == nil:
		return errors.New("it accepts the input")
	case oracle.RefusedAt(err, oracle.Place(v.place())):
		return nil
	case oracle.PlaceOf(err) == "":
		return err
	}
	return fmt.Errorf("it refuses the input when %s: %w", oracle.PlaceOf(err), err)
}
