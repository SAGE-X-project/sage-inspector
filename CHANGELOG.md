# Changelog

## Unreleased

### Changed (breaking)

- `vectors` runs the seven suites of SAGE 0.9.0-draft.1.1 against
  `github.com/sage-x-project/sage/core`, and reports all 212 vectors as passed,
  failed or not run. Reject vectors must be refused at the step that they name.
  Vectors of an older version end the command with exit code 2.
- `-dir` is `vectors/0.9.0-draft.1.1` by default, a copy of the published files.
- `request`, `response` and `card` make the checks of 0.9.0-draft.1.1, each one
  with the code of the inspector and with the library. The result is `verified`,
  `incomplete` or `refused`. Checks that were left out are named; `registry` is
  always one of them.
- A message without `-key` or with `-ignore-age`, and a card without `-key`, are
  not verified.
- Exit code 3: nothing failed, but a vector was not run or a check was left out.
- `-request` is an option of `response` only. Bytes after the end of a message
  and arguments that are not options are errors.
- JSON reports: `vectors` has `place`, `place_seen`, `code`, `oracle` and counts;
  messages and cards have `result` and `not_checked`, and the names of their
  checks follow the specification.
- Package `pkg/inspect`: `InspectCard` takes `CardOptions`; `MessageReport` has
  `Target` and no `Signatures`; `ParsePublicKey` refuses keys that the
  specification refuses.

### Added

- `card -key` compares the proof with the key of the registry record.
- Checks of 0.9.0-draft.1.1 that use no SAGE code, for the suites `crypto`,
  `jcs`, `rfc9421` and `did`. A difference between them and the library fails.
- `adapters/go-draft1`, an adapter for `sage/core`.

### Earlier

- First skeleton: `vectors` runner with per-vector reporting, `request` /
  `response` inspection with signature-base reconstruction and optional
  verification, `card` proof verification; JSON output.
