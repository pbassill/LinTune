# The LinTune protocol

This document specifies the messages that pass between the LinTune signing service, the server and the agent, and the checks each party makes. It is normative for any agent or tool that claims compatibility with LinTune. The reference implementation is `core/protocol`, whose tests exercise each rule below.

## Keys

There are three kinds of signing key, all Ed25519.

Two **root keys**, the active and the successor, are generated offline by the key ceremony and never held whole on a networked machine. Each is split by Shamir's scheme over GF(2⁸) into shares held by members of the sysadmin group; a quorum of shares rebuilds the key for the length of one ceremony. A root is identified by its fingerprint, the lower-case hexadecimal SHA-256 of its 32-byte public key.

An **online key** for each tenant is held by the signing service. It signs manifests and nothing else. It is trusted only through a key certificate signed by a root.

The **transport certificate authority** is an ECDSA P-256 X.509 authority with a path length of zero. It issues the server's TLS certificate and each agent's client certificate. It is trusted only through the trust statement.

## Envelopes

Every signed message is carried in an envelope:

```json
{ "type": "lintune.manifest.v1", "key_id": "…", "payload": "<base64>", "signature": "<base64>" }
```

`payload` is the message's JSON, base64-encoded, and is delivered byte for byte as it was signed. `key_id` is the first sixteen bytes of the SHA-256 of the signing public key, in hexadecimal; it is a hint for finding the key and is never trusted on its own. The signature is Ed25519 over the bytes

```
"LinTune signed message v1" 0x00 type 0x00 payload
```

so that a signature over one type of message can never be presented as another. A verifier names the type it expects and rejects an envelope of any other type before checking anything else.

The message types are `lintune.keycert.v1`, `lintune.trust.v1` and `lintune.manifest.v1`.

## Key certificates

A key certificate is signed by a root and authorises one online key for one purpose and one tenant for a bounded time:

```json
{ "type": "lintune.keycert.v1", "serial": "…", "purpose": "policy", "tenant": "acme",
  "key_id": "…", "public_key": "<base64>", "not_before": "…", "not_after": "…" }
```

A verifier accepts a key certificate only if its envelope verifies under a root in the trust store, its purpose and tenant are those expected, the current time lies between its bounds, and its `key_id` matches its public key. Times are RFC 3339 in UTC. The ceremony tool issues key certificates for between one and 366 days.

## The trust statement

The trust statement is signed by a root and binds the rest of the trust together:

```json
{ "type": "lintune.trust.v1", "serial": "…", "ca_sha256": ["…"], "server_names": ["agent.example.org"],
  "root_fingerprints": ["…", "…"], "not_before": "…", "not_after": "…" }
```

`ca_sha256` lists the SHA-256 of the DER of each transport authority certificate the agent may trust. `server_names` lists the names the agent may connect to. `root_fingerprints` lists the roots the agent should keep, which is how the successor root is introduced and how a lost root is retired.

## Manifests

A manifest states the complete desired state of one system:

```json
{ "type": "lintune.manifest.v1", "tenant": "acme", "system_id": "<uuid>", "generation": 7,
  "issued_at": "…", "not_after": "…", "resources": [ { "kind": "…", "id": "…", "spec": { } } ] }
```

The server delivers it together with the key certificate that authorises its signer:

```json
{ "keycert": <envelope>, "manifest": <envelope> }
```

An agent accepts a manifest only if all of the following hold. The key certificate verifies as above for purpose `policy` and the agent's own tenant, at the current time. The manifest envelope verifies under the certified key, and not under a root: roots never sign manifests. The tenant and system identifier are the agent's own. The generation is strictly greater than the last generation the agent applied. The current time is before `not_after`, `not_after` is after `issued_at`, and the lifetime is no more than thirty days. Resource kinds and identifiers are present and no pair is repeated.

The signing service itself refuses a manifest whose `issued_at` is more than five minutes ahead of its clock or more than an hour behind it, and shortens `not_after` to that of its key certificate, so a signed manifest never outlives the authority under which it was signed.

The generation counter defeats replay of an older manifest. The expiry bounds how long a captured manifest remains usable, and obliges the server to keep re-signing: in this release the worker signs a fresh generation when the current one has less than two days to run.

A manifest may carry `"mode": "observe"`. An agent then changes nothing whatever the manifest holds, reports each resource as `observed` and the run as `observed`, and records the generation as applied. An absent mode, or `"enforce"`, means the agent applies the manifest. Because the mode is inside the signed payload, a server cannot switch a system between observing and enforcing without a signature. Any other mode is rejected.

An agent that does not support a resource kind applies nothing from that manifest and reports it as refused.

The protocol's acceptance and rejection rules are pinned by the conformance vectors described in [conformance.md](conformance.md).

## Enrolment

An enrolment token has the form `lt1.` followed by the unpadded base64url encoding of

```json
{ "u": "https://agent.example.org", "f": "<root fingerprint>", "s": "<secret>" }
```

The address must be HTTPS. The agent then proceeds in this order, and stops at the first failure.

It fetches `GET /agent/v1/trust` without verifying the server's certificate, since it does not yet know which authority to trust. The response contains the roots, the trust statement and the authority certificate. Nothing in it is used unless it verifies.

It finds among the roots the one whose fingerprint is `f`, verifies the trust statement under it, and from then on trusts only the roots the statement lists. It checks that the host in `u` is among `server_names` and that the SHA-256 of the authority certificate is among `ca_sha256`.

Only then does it connect again, pinning that authority and requiring TLS 1.3, and send `POST /agent/v1/enrol` with the secret, a system identifier it has generated, a P-256 certificate request whose common name is that identifier, and its first facts. The server returns the system's certificate, which carries the URI `lintune://system/<tenant>/<id>`, and whether the system is approved or waiting.

`GET /agent/v1/trust` is the one call, besides enrolment, that the server accepts without a client certificate. It is not in Appendix A of the specification, version 0.9, and is added here because without it the agent would have to send the token's secret before knowing whom it was talking to.

## Installing the agent

`lintune-bootstrap` installs the agent on a fresh system, before any LinTune code is present to verify anything. It runs with only what every Ubuntu installation has: Python's standard library, the `openssl` command and apt. It follows the same order of trust as enrolment.

First it fetches the trust bundle and finds the root whose fingerprint the token names. It verifies the trust statement's Ed25519 signature under that root with `openssl pkeyutl -verify -rawin`. It then checks the statement's validity period, the server name and the authority's SHA-256.

Next it fetches `/repo/lintune-archive-keyring.gpg` over TLS 1.3, pinned to that authority, with host name verification. It installs the keyring as the `Signed-By` key of an apt source for `/repo`, and tells apt to verify the repository's TLS against the same authority.

Finally it lets apt install `lintune-agent`. Apt checks the package against the repository's signed `InRelease`. The agent then enrols as above, verifying the trust statement again for itself.

The repository key is therefore trusted because it arrived over a connection authenticated by the root-signed trust statement. A later version of the trust statement may name the repository key's fingerprint directly, so that trust in the repository no longer passes through the transport authority. Adding that field is compatible with existing agents, which ignore fields they do not know.

## Calls after enrolment

All other calls present the agent's client certificate. The server accepts it only if it chains to the transport authority and its SHA-256 is one the server issued to a system that is not retired, and has not been revoked or expired.

| Call | Request | Response |
|:-----|:--------|:---------|
| `GET /agent/v1/heartbeat` | none | `{status, generation, inventory_due, server_time}` |
| `GET /agent/v1/manifest` | none | the signed manifest, as above |
| `POST /agent/v1/inventory` | `{facts, packages: [{name, version, arch}]}` | `{ok}` |
| `POST /agent/v1/report` | `{generation, status, detail, at, resources: [{kind, id, outcome, detail}]}` | `{ok}` |
| `POST /agent/v1/certificate/renew` | `{csr_pem}` | `{certificate_pem}` |

A report's `status` is `applied`, `observed`, `failed` or `refused`.

Inventory facts may include `privileged`: what the agent's privileged half collected and left for the fetcher to send. It carries:
- the sudo policy's non-comment lines;
- authorised SSH keys as type, fingerprint and comment;
- each account's password status (`set`, `empty`, `locked` or `none`);
- the SSH server's effective settings for a fixed list of options.

It never carries a password hash or a key's full text.

`status` in a heartbeat is `pending`, `active` or `retired`; `generation` is the newest generation for which a signed, unexpired manifest is waiting, and is zero for a system that is not active. Errors are returned as `{"error": "…"}` with an appropriate HTTP status.

## The signing log

The signing service appends one JSON line for every key certificate it serves, manifest it signs and certificate it issues. Each line carries the SHA-256 of the line before it, so that removing or changing a line is evident, and the service refuses to start if the chain does not verify. `GET /v1/log/head` on the service's socket returns the count and the latest hash, which monitoring can record elsewhere.
