# Security policy

AVA Protocol 0.1.0 is a developer preview for local evaluation. Independent security review and production-network validation are pending. Use synthetic material and disposable accounts. Keep production funds, confidential records and real signing keys out of the examples.

## Report a concern privately

If the repository offers **Report a vulnerability**, use [GitHub private reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately). If that option is unavailable, ask the maintainers for a private contact in an issue. Include only the request for a contact. Keep technical details out of public issues, pull requests and logs.

In the private report, include the affected package and version or commit, the observed impact, the expected behaviour and a minimal local example with synthetic inputs if available. Remove credentials, signed transactions, identifying data and private evidence from any material you share.

## What the checks cover

- The [specification](docs/spec/protocol-spec.md) identifies what the contracts enforce and which obligations belong to applications or operators.
- Before relying on a chain event, check that the transaction succeeded in a canonical block with the required confirmations. Match the event log to the expected contract and action. For an external action, the downstream system must also check authorisation and prevent duplicate effects. See [external effects](docs/spec/external-effects.md) and [transaction recovery](docs/transaction-recovery.md).
- Network operators and application administrators have different powers. Review the [trust assumptions](docs/trust-tiers.md) before relying on a deployment.
- [Formal results](docs/spec/lean-traceability.md) apply within their model assumptions. The [review checklist](docs/audit-readiness.md) identifies remaining assurance work.
