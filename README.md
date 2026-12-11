# LinTune

LinTune manages Linux workstations and servers in the way that Microsoft Intune manages Windows: people, devices, applications, configuration, patching and assurance from one console. It is built for Ubuntu (workstations on 26.04 LTS, servers on 24.04 LTS moving to 26.04) and needs no vendor subscription.

The design is set out in full in the [LinTune Design Specification, version 0.9](docs/design/LinTune-Design-Specification-v0.9.md), which is also available as an [OpenDocument file](docs/design/LinTune%20Design%20Specification%20v0.9.odt). This repository is building that design phase by phase, in the order the specification gives. [docs/STATUS.md](docs/STATUS.md) states exactly what is built today and what is not, and should be read before relying on any part of it.

## How it works

Every managed system runs a small agent in two halves. The fetcher runs without privilege as the `lintune` account and is the only part that talks to the network; it calls the server, and the server never calls the system. The applier runs as root with no network access at all, and acts only on a manifest whose signature it has checked for itself against the LinTune root key.

Manifests are signed by a separate signing service, not by the web application. The web application can ask for a signature but holds no key, and the signing service checks every request on its own account and writes every signature to a hash-chained log. The root keys that stand behind it are kept offline, split among the members of the sysadmin group by Shamir's scheme, with a successor root held at a different site so that the loss of one root does not strand the estate.

The server is PHP on Apache with MySQL, and Valkey (the open-source continuation of Redis, packaged in Ubuntu's main component) for short-lived state. The agent and the key tools are Go with no dependencies outside the standard library.

## Layout

| Path | Contents | Licence |
|:-----|:---------|:--------|
| `core/protocol` | Signed envelopes, manifests, key certificates, trust statements and their verification | Apache-2.0 |
| `core/shamir` | Secret sharing over GF(2⁸) for the root key ceremony | Apache-2.0 |
| `core/pki` | The transport certificate authority, server and agent certificates | Apache-2.0 |
| `core/agent`, `core/cmd/lintune-agent`, `core/cmd/lintune` | The agent and its local command | Apache-2.0 |
| `core/signer`, `core/cmd/lintune-signer` | The signing service | AGPL-3.0-or-later |
| `core/cmd/lintune-rootkey` | The offline key ceremony tool | AGPL-3.0-or-later |
| `server` | The control plane: console, agent API, administrative API and worker | AGPL-3.0-or-later |
| `packaging` | Apache, MySQL and systemd configuration | AGPL-3.0-or-later |
| `docs` | Specification, protocol, threat model, installation and status | Apache-2.0 |

The agent and protocol are under the Apache licence so that anyone may build compatible agents and tools; the server and signing service are under the AGPL so that improvements to a hosted LinTune are shared. See [LICENSE](LICENSE).

## Building and testing

```sh
cd core && go vet ./... && go test ./... && go build -trimpath -o ../bin/ ./cmd/...
cd server && composer install && vendor/bin/phpunit
```

`packaging/deb/build.sh` builds reproducible Debian packages and `packaging/deb/publish-repo.sh` publishes them as a signed apt repository. [docs/install.md](docs/install.md) describes a complete installation, including the key ceremony and zero-touch builds, and [tests/e2e](tests/e2e) holds the end-to-end test that builds the packages, installs the server from them, and installs and enrols a real agent from the repository.

## Compatibility

The protocol's rules are pinned by published conformance vectors ([docs/conformance.md](docs/conformance.md)), against which both the Go reference and an independent PHP verifier are tested, so that anyone can build a compatible agent or tool.

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md); [docs/vulnerability-handling.md](docs/vulnerability-handling.md) sets out what happens next. The design's security reasoning is in [docs/threat-model.md](docs/threat-model.md).
