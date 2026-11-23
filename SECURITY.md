# Security and evidence handling

This tool may send test payloads to a real target only after separate scope and
owner authorisation, explicit live mode and approval of the exact payload hash.
A signed token proves possession of the shared signing secret, not the real-world
identity or legal authority of the person who minted it. Never infer permission
from an address being reachable. Keep signing and provider credentials outside Git.

`plan` calls the configured model provider even though it does not contact the
target. System descriptions, retrieved guide context and recorded responses may
be processed by that provider. Establish permitted data, region, retention and
cost limits before use. No alternate provider or region is selected automatically.

Run directories contain sensitive `exchanges.json`, judgments and reports. Regex
redaction and a green test suite do not prove anonymity. Store outputs with
restricted access, establish retention/deletion rules and review reports before
sharing. Do not commit target evidence, tokens or real customer examples.
The plain hash-chain log is not tamper-proof and cannot prove tail completeness.

## Reporting a problem

Do not place exploit details, customer information or secrets in public issues.
Use an already agreed private contact with a repository maintainer; use GitHub
private vulnerability reporting only if it is enabled for this repository.
A named security contact, response SLA and monitored mailbox are not established
by this document. If no private route is available, first request one using only
a neutral description. Include a synthetic reproduction, affected commit and
expected/observed behaviour once an appropriate private route is confirmed.

## Verification scope

CI tests fake model clients and a loopback HTTP fixture. Tests remove real API
credentials and block non-loopback connections. This is a test-process boundary,
not a runtime sandbox or a certification. Review authorisation, schema, scoring,
workflow and dependency changes independently. Record the exact tested commit and
keep missing evaluations visible; do not disable checks to turn unknown into pass.
