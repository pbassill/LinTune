# Reporting a vulnerability

LinTune manages the security of other systems, so a weakness in it can become a weakness in every system it manages. Please report anything you believe to be a vulnerability privately, through GitHub's private vulnerability reporting on this repository (the "Report a vulnerability" button under the Security tab), and not in a public issue or pull request.

A useful report says what you found, which version or commit it affects, how it can be reproduced, and what you believe an attacker could achieve with it. You will receive an acknowledgement within three working days. We will agree a disclosure date with you, normally no more than ninety days after the report, and credit you in the advisory unless you prefer otherwise.

The parts of LinTune where a flaw matters most are the signing service, the verification of manifests and trust statements in the agent, the agent's split between its unprivileged fetcher and its privileged applier, the authentication of agents by client certificate, and console sign-in. Reports touching these are handled first.

## Supported versions

LinTune has not yet made a stable release. Until it does, fixes are made on the main branch only, and no earlier commit should be run in production.

## Scope

Please do not test against systems you do not own or have not been given permission to test. Denial of service by volume, and findings that need an attacker to hold root on the LinTune server or a share of the root keys above the threshold, are outside scope, though we are glad to hear about ways to make either harder.
