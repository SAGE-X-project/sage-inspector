// sage-inspector checks the Go core and single messages against SAGE
// 0.9.0-draft.1.1.
//
//	sage-inspector vectors  [-dir ../sage-spec/v1/vectors] [-json]
//	sage-inspector request  -f request.http  [-key <hex public key>] [-ignore-age] [-json]
//	sage-inspector response -f response.http -request request.http [-key <hex>] [-request-label <label>] [-ignore-age] [-json]
//	sage-inspector card     -f agent-card.json [-key <hex>] [-json]
//	sage-inspector version
//
// request and response read raw HTTP/1.x messages (as captured on the wire).
// Without -key they only explain the message. No command asks a registry, so
// "verified" means verified with the given key.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/sage-x-project/sage-inspector/pkg/inspect"
)

// Version is set at build time.
var Version = "dev"

// Exit codes, as those of sage-conformance.
const (
	exitOK         = 0
	exitFailed     = 1 // a check failed
	exitUsage      = 2 // the input or the command line is wrong
	exitIncomplete = 3 // no check failed, but a check was left out
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	commands := map[string]func(*command) (int, error){
		"vectors":  runVectors,
		"request":  func(c *command) (int, error) { return runMessage(c, false) },
		"response": func(c *command) (int, error) { return runMessage(c, true) },
		"card":     runCard,
		"version":  runVersion,
	}
	if len(args) == 0 || commands[args[0]] == nil {
		_, _ = fmt.Fprintln(stderr, "usage: sage-inspector <vectors|request|response|card|version> [flags]")
		return exitUsage
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(escaped{stderr})
	code, err := commands[args[0]](&command{FlagSet: flags, args: args[1:], out: stdout})
	switch {
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case err != nil:
		_, _ = fmt.Fprintln(stderr, "sage-inspector:", printable(err.Error()))
		return exitUsage
	}
	return code
}

// command is one call of a subcommand.
type command struct {
	*flag.FlagSet
	args []string
	out  io.Writer
}

func (c *command) parse() error {
	if err := c.Parse(c.args); err != nil {
		return err
	}
	if c.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", c.Arg(0))
	}
	return nil
}

// report prints v as JSON, or its text.
func (c *command) report(asJSON bool, v any, lines []string) error {
	if asJSON {
		data, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		_, err = c.out.Write(append(escapeJSON(data), '\n'))
		return err
	}
	for _, l := range lines {
		if _, err := fmt.Fprintln(c.out, printable(l)); err != nil {
			return err
		}
	}
	return nil
}

// printable escapes what a terminal could take for a command. Most of the text
// comes from the message under inspection.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\t' || unicode.IsPrint(r) {
			b.WriteRune(r)
			continue
		}
		b.WriteString(strings.Trim(strconv.QuoteRuneToASCII(r), "'"))
	}
	return b.String()
}

// escapeJSON writes the runes that printable escapes as \u in the strings of a
// JSON text. Outside of its strings there is none but the line feed.
func escapeJSON(data []byte) []byte {
	var out []byte
	for _, r := range string(data) {
		if r == '\n' || unicode.IsPrint(r) {
			out = utf8.AppendRune(out, r)
			continue
		}
		for _, unit := range utf16.Encode([]rune{r}) {
			out = fmt.Appendf(out, `\u%04x`, unit)
		}
	}
	return out
}

// escaped writes text with printable. Package flag repeats the command line in
// its errors.
type escaped struct{ io.Writer }

func (e escaped) Write(p []byte) (int, error) {
	lines := strings.Split(string(p), "\n")
	for i := range lines {
		lines[i] = printable(lines[i])
	}
	if _, err := io.WriteString(e.Writer, strings.Join(lines, "\n")); err != nil {
		return 0, err
	}
	return len(p), nil
}

func runVersion(c *command) (int, error) {
	if err := c.parse(); err != nil {
		return exitUsage, err
	}
	_, err := fmt.Fprintln(c.out, "sage-inspector", Version)
	return exitOK, err
}

func runVectors(c *command) (int, error) {
	dir := c.String("dir", "", "directory with the vector files, v1/vectors of sage-spec (default: the copy in this program)")
	asJSON := c.Bool("json", false, "print the report as JSON")
	if err := c.parse(); err != nil {
		return exitUsage, err
	}
	check, files := inspect.RunBuiltInVectors, "the copy in this program"
	c.Visit(func(f *flag.Flag) {
		if f.Name == "dir" { // also when it is empty, which is an error
			check, files = func() (*inspect.VectorReport, error) { return inspect.RunVectors(*dir) }, *dir
		}
	})
	r, err := check()
	if err != nil {
		return exitUsage, err
	}
	if err := c.report(*asJSON, r, vectorLines(r, files)); err != nil {
		return exitUsage, err
	}
	switch {
	case r.OK():
		return exitOK, nil
	case r.Failed > 0:
		return exitFailed, nil
	}
	return exitIncomplete, nil
}

func vectorLines(r *inspect.VectorReport, files string) []string {
	var out []string
	seen := 0
	for _, v := range r.Results {
		if v.Seen {
			seen++
		}
		line := fmt.Sprintf("%-7s  %-9s  %-31s  %-13s", v.Status, v.Suite, v.Name, v.Mode)
		if v.Oracle != "" {
			line += fmt.Sprintf("  own check %-7s", v.Oracle)
		}
		if v.Code != "" {
			line += fmt.Sprintf("  %s: %s", v.Code, v.Place)
		}
		if v.Error != "" {
			line += "  ERROR " + strings.ReplaceAll(v.Error, "\n", "; ")
		}
		out = append(out, strings.TrimRight(line, " "))
	}
	out = append(out, countLine(r.Count)+" (spec "+r.SpecVersion+", "+files+")")
	for _, mode := range []string{inspect.ModeDeterministic, inspect.ModeVerify, inspect.ModeReject} {
		out = append(out, fmt.Sprintf("  %-13s  %s", mode, countLine(r.Modes[mode])))
	}
	return append(out,
		fmt.Sprintf("  the library was seen to refuse %d inputs at the named step; for the others its code is one of that step", seen),
		fmt.Sprintf("own checks of the inspector: %d agree, %d differ, %d vectors have none",
			r.Oracle[inspect.OracleAgrees], r.Oracle[inspect.OracleDiffers], r.Oracle[inspect.OracleNone]))
}

func countLine(c inspect.Count) string {
	return fmt.Sprintf("%d passed, %d failed, %d not run", c.Passed, c.Failed, c.NotRun)
}
