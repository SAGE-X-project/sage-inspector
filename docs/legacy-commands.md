# sage-inspector commands

`sage-inspector` belongs to **SAGE 0.9.0-draft.1.1**. It runs the published
vectors of that version against the Go library
[`sage/core`](https://github.com/SAGE-X-project/sage) and explains single
messages and agent cards. The 0.10.0 profile has its own command,
`sage-conformance`; see the [README](../README.md).

| Command | What it does |
|---|---|
| `sage-inspector vectors [-dir DIR]` | Runs the seven vector suites and reports every vector. Without `-dir` it takes the copy in `vectors/0.9.0-draft.1.1`. |
| `sage-inspector request -f req.http [-key HEX] [-label L] [-ignore-age]` | Explains a captured HTTP request: the signature, its components, the signature base and every check. |
| `sage-inspector response -f resp.http -request req.http [...]` | The same for a response together with the request that it answers. |
| `sage-inspector card -f agent-card.json [-key HEX]` | Explains an agent card and its proof. |

Every command takes `-json`.

## Exit codes

| Code | `vectors` | `request`, `response`, `card` |
|---|---|---|
| 0 | every vector was checked and passed | verified with the given key |
| 1 | a vector failed | refused |
| 2 | wrong command line, unreadable file, or vectors of another version | the same |
| 3 | nothing failed, but a vector was not run | nothing was refused, but a check was left out |

Only code 0 is a success.

## Install

```bash
go install github.com/sage-x-project/sage-inspector/cmd/sage-inspector@latest
```

## Vectors

```bash
git clone https://github.com/SAGE-X-project/sage-spec
sage-inspector vectors -dir sage-spec/v1/vectors
# ...
# 212 passed, 0 failed, 0 not run (spec 0.9.0-draft.1.1)
#   deterministic  36 passed, 0 failed, 0 not run
#   verify         6 passed, 0 failed, 0 not run
#   reject         170 passed, 0 failed, 0 not run
```

| Mode | A vector passes when |
|---|---|
| `deterministic` | the library makes exactly the published output |
| `verify` | the library accepts the published output |
| `reject` | the library refuses the input at the step that the vector names |

A suite file that is missing, a suite that this version does not know and a
vector that could not be run are reported as `not-run`. They never count as
passed.

### The step of a refusal

The library returns a reason for each refusal. For 46 of the 170 reject vectors
(13 of `crypto`, 33 of `rfc9421`) the inspector calls the steps of the library
one by one and sees which one refuses. For the other 124 the library does not
show its step; the inspector then compares the reason with those that belong to
the named step. `place_seen` in the JSON report tells the two apart.

### What is independent

The library is the subject. It is judged by two things:

1. **The published files.** They were written by a generator that uses the same
   Go library, so agreement with them alone does not show that both are right.
   `sage-spec` checks them with a separate program of its own.
2. **The inspector's own checks** (`internal/oracle`). They are written from the
   text of the specification and import no SAGE code: a JSON reader with its
   canonical form, the DID rules, the HTTP field syntax, the signature base, the
   order of the steps and the card. When they and the library differ, the
   vector fails.

| Suite | Vectors | With an own check |
|---|---:|---:|
| `crypto` | 18 | 18 |
| `jcs` | 15 | 15 |
| `rfc9421` | 39 | 39 |
| `did` | 44 | 44 |
| `hpke` | 40 | 0 |
| `session` | 15 | 0 |
| `transport` | 41 | 0 |

For the 96 vectors of `hpke`, `session` and `transport` the published files are
the only judge.

The own checks are not free of common parts. Both sides use the Go standard
library for Ed25519, P-256, SHA-256 and base64. For secp256k1 and Keccak-256 the
inspector uses go-ethereum; in a build without cgo that package and the library
share the curve arithmetic of `decred/dcrd`.

## Messages and cards

```bash
sage-inspector request -f req.http -key 123e4e40...bc7610
```

Public keys are hex: 32 bytes for Ed25519, 33 or 65 bytes for secp256k1, and
`p256:` with 65 bytes for P-256. A key that the specification refuses is refused
here.

Each check is made by the inspector's own code and by the library. `agreement`
fails when one accepts what the other refuses, and then the input is refused.
A refused message is still explained as far as it can be read.

| Result | Meaning |
|---|---|
| `verified` | every check that can be made with the given key passed |
| `incomplete` | nothing was refused, but a check was left out: no `-key` was given, or `-ignore-age` was |
| `refused` | a check failed |

**No registry is asked.** The key comes from you, and the tool cannot know
whether it is the key of the agent, whether the agent is active, or whether its
endpoint is the one in the card. The output always lists `registry` under
`not checked`, also for a verified message. Nor can it tell from a captured
message whether its nonce was used before (`replay`).

- **`-ignore-age`** checks an old message at the time of its own signature.
  `timing` is then listed as not checked and the result is not `verified`.
- **A card without `-key`** agrees at best with itself: anyone can make such a
  card. It is `incomplete` with exit code 3. With `-key`, the key of the registry
  record, the proof must be made with that key.
- **The scheme** is not part of a captured message. `https` is assumed, unless the
  request line holds a whole URI. The line `target` shows the result.
- Bytes after the end of a message are an error, because they are often a body
  without `Content-Length`.

## Licence

LGPL-3.0 (see `LICENSE`), the licence of the Go library that it links.
