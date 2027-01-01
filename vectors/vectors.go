// Package vectors holds the published vectors of sage-spec that sage-inspector
// runs when no directory is named.
package vectors

import (
	"embed"
	"io/fs"
)

//go:embed 0.9.0-draft.1.1/*.json
var files embed.FS

// Files returns the files of SAGE 0.9.0-draft.1.1, one per suite. NOTICE.md says
// where they come from.
func Files() (fs.FS, error) { return fs.Sub(files, "0.9.0-draft.1.1") }
