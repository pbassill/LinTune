# Contributing to LinTune

LinTune follows its design specification ([docs/design](docs/design)), and changes that alter the design are discussed in an issue before code is written. Smaller fixes and improvements are welcome as pull requests.

## Sign-off

Every commit must carry a `Signed-off-by` line, certifying the [Developer Certificate of Origin](https://developercertificate.org/): that you wrote the change, or otherwise have the right to submit it under the licence of the files it touches. `git commit -s` adds the line.

## Standards for code

Security comes before convenience in every part of LinTune. In particular:

The agent's fetcher must never gain privilege, and the applier must never gain network access. Anything the applier acts on must have been verified by the applier itself against the trust store.

Nothing the server sends to an agent is trusted unless it is signed, and nothing is signed except by the signing service, which checks every request for itself.

The server uses prepared statements for every query, escapes every value at the point of output with `e()`, checks the CSRF token on every state-changing request, and records every administrative change in the audit record in the same transaction as the change.

No inline script or style is used in the console; the content security policy forbids both.

Go code uses only the standard library unless there is no reasonable alternative, and must pass `go vet` and `gofmt`. PHP code must pass `php -l` and the unit tests. New behaviour comes with tests, and a change to the protocol comes with a change to [docs/protocol.md](docs/protocol.md).

## Language and time

Documentation and interface text are written in British English. All times are UTC, stored and shown as such.
