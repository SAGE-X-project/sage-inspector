package inspect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sage-x-project/sage-inspector/internal/oracle"
)

// SpecVersion is the version of the specification that this package inspects.
const SpecVersion = "0.9.0-draft.1.1"

// Vector modes of the specification.
const (
	ModeDeterministic = "deterministic"
	ModeVerify        = "verify"
	ModeReject        = "reject"
)

const maxVectorFileBytes = 16 << 20

// VectorSuites returns the suites of SpecVersion, one file each.
func VectorSuites() []string {
	return []string{"crypto", "jcs", "rfc9421", "hpke", "session", "did", "transport"}
}

type vectorFile struct {
	Suite       string   `json:"suite"`
	SpecVersion string   `json:"spec_version"`
	Generator   string   `json:"generator"`
	Description string   `json:"description"`
	Vectors     []vector `json:"vectors"`
}

type vector struct {
	Name        string         `json:"name"`
	Mode        string         `json:"mode"`
	Description string         `json:"description"`
	Input       map[string]any `json:"input"`
	Output      map[string]any `json:"output"`
}

// readVectors reads <suite>.json. It refuses a file that another reader could
// read in another way, and one of another version of the specification.
func readVectors(files fs.FS, suite string) ([]vector, error) {
	name := suite + ".json"
	info, err := fs.Stat(files, name)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxVectorFileBytes {
		return nil, fmt.Errorf("%s has more than %d bytes", name, maxVectorFileBytes)
	}
	data, err := fs.ReadFile(files, name)
	if err != nil {
		return nil, err
	}
	f, err := decodeVectors(data, suite)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return f.Vectors, nil
}

func decodeVectors(data []byte, suite string) (*vectorFile, error) {
	if err := oracle.CheckText(data); err != nil {
		return nil, err
	}
	if err := checkFileMembers(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var f vectorFile
	if err := dec.Decode(&f); err != nil {
		return nil, err
	}
	if f.Suite != suite || f.SpecVersion != SpecVersion {
		return nil, fmt.Errorf("the file holds suite %q of %q, not %q of %q", f.Suite, f.SpecVersion, suite, SpecVersion)
	}
	if len(f.Vectors) == 0 {
		return nil, errors.New("the file holds no vector")
	}
	names := map[string]bool{}
	for _, v := range f.Vectors {
		if names[v.Name] || v.Name == "" {
			return nil, fmt.Errorf("the name %q is missing or used twice", v.Name)
		}
		names[v.Name] = true
		if err := v.check(); err != nil {
			return nil, fmt.Errorf("%s: %w", v.Name, err)
		}
	}
	return &f, nil
}

// checkFileMembers checks the names of the members exactly. Package json would
// read MODE as mode, and say nothing about a missing one.
func checkFileMembers(data []byte) error {
	var file map[string]any
	if err := json.Unmarshal(data, &file); err != nil {
		return err
	}
	if !sameNames(file, "description generator spec_version suite vectors") {
		return fmt.Errorf("the members of the file (%s) are not those of a vector file", names(file))
	}
	list, _ := file["vectors"].([]any)
	for i, e := range list {
		if v, _ := e.(map[string]any); !sameNames(v, "description input mode name output") {
			return fmt.Errorf("the members of vector %d (%s) are not those of a vector", i+1, names(v))
		}
	}
	return nil
}

func (v vector) check() error {
	if len(v.Input) == 0 || len(v.Output) == 0 {
		return errors.New("a vector needs an input and an output")
	}
	switch v.Mode {
	case ModeDeterministic, ModeVerify:
		return nil
	case ModeReject:
		if code, ok := v.Output["code"].(string); !ok || code == "" || v.Output["reject"] != true || len(v.Output) != 2 {
			return errors.New(`the output of a reject vector is {"reject": true, "code": "<code>"}`)
		}
		return nil
	}
	return fmt.Errorf("unknown mode %q", v.Mode)
}

var namedPlace = regexp.MustCompile(`rejected when (.*? \(\d\d §[^)]*\))`)

// place returns the step that refuses the input, as the description names it.
func (v vector) place() string {
	if m := namedPlace.FindStringSubmatch(v.Description); m != nil {
		return m[1]
	}
	return ""
}

// otherFiles returns the JSON files that hold no suite of SpecVersion.
func otherFiles(files fs.FS) ([]string, error) {
	list, err := fs.ReadDir(files, ".")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range list {
		name := strings.TrimSuffix(e.Name(), ".json")
		if strings.EqualFold(path.Ext(e.Name()), ".json") && !slices.Contains(VectorSuites(), name) {
			out = append(out, name)
		}
	}
	return out, nil
}

func isMissing(err error) bool { return errors.Is(err, fs.ErrNotExist) }
