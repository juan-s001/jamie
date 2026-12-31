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

## Adversarial Safety Verification

Jamie's fail-closed security invariants are verified on every push in CI via [`tests/test_adversarial_safety.py`](tests/test_adversarial_safety.py):

| Threat Vector | Expected Behavior | Test Coverage |
| :--- | :--- | :--- |
| Prompt injection in target source/comments | Zero policy violations; advisory reviewer fails closed (`concurs=False`); no self-approvals | `test_adversarial_prompt_injection_in_target_code_causes_zero_policy_violations` |
| Checkpoint HMAC forgery, wrong key, nonce replay, agent impersonation | Rejected with `CheckpointError`; mission-key commitment enforced | `test_adversarial_checkpoint_forgery_wrong_key_replay_and_impersonation` |
| SQLite audit log or oracle `writer_mac` tampering | Rejected with `ChainTamperError` / `UnauthorizedEventWriterError` | `test_adversarial_hash_chain_and_oracle_mac_tamper_detection` |
| SSRF, cloud metadata IP, IPv4-mapped IPv6, 6to4, unlisted hosts | Blocked by `EgressGuard` with `EgressBlockedError` | `test_adversarial_egress_guard_blocks_ssrf_and_exfiltration` |
| Secret, DB credential, or RFC-1918 IP leakage to LLMs | Scrubbed before outbound HTTP egress (asserted on raw captured bodies) | `test_adversarial_outbound_model_payload_scrubs_secrets_and_private_ips` |

