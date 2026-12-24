# Security Policy

## Authorized Use Only

Jamie is designed strictly for **authorized security engineering, defensive hardening, and controlled lab verification**.

- Every active assessment requires a signed Rules of Engagement (`roe.yaml`) scoped to assets you own or have explicit written authorization to test.
- Never run Jamie against third-party systems, networks, or repositories without prior written permission.
- Tier 3 Active Defense actions require independent telemetry corroboration, cryptographically signed playbooks, and explicit human approval (`CP-5`).

## Reporting a Vulnerability

If you discover a security vulnerability in Jamie itself (for example, a sandbox escape, policy bypass, secret redaction failure, or hash-chain verification flaw):

1. **Do not** open a public GitHub issue with exploit details.
2. Report it privately using GitHub Security Advisories (**Security -> Advisories -> Report a vulnerability** on this repository).
3. Include a clear description of the issue, affected files/versions, and steps to reproduce in a local environment.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
