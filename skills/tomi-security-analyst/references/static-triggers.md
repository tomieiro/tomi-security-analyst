# Static alarm list

What should make a reader stop. The first table matches the rule groups in `scripts/static_triggers.py`; the second covers what only reading finds. For each alarm, the question to answer is in the last column.

## Pattern-visible alarms

| Group | Stop when you see | Ask |
|---|---|---|
| `exec` | Shell or process execution, `eval`, dynamic code loading | Does any part of the command or code come from input? Is a shell involved? |
| `sql` | Queries built by concatenation, formatting, or interpolation | Is every variable part bound as a parameter? Are identifiers allowlisted? |
| `deserialize` | Native object deserialization, unsafe YAML or XML loading | Who controls the bytes? Can types be instantiated? |
| `secret` | Keys, tokens, passwords, private keys in source or configuration | Is it real? Is it in Git history? What does it unlock? |
| `crypto` | MD5, SHA-1, DES, RC4, ECB, static IV, non-cryptographic random for secrets | Is it protecting something, or only a checksum? |
| `tls` | Certificate or hostname verification disabled | Is it reachable in production configuration? |
| `path` | Paths joined from input, archive extraction, temporary files | Can `..`, absolute paths, or symlinks escape the intended root? |
| `memory` | Unbounded copies, format strings, manual length arithmetic, `unsafe` blocks | Who sets the length? Can it overflow, underflow, or go negative? |
| `xss` | Raw HTML sinks, disabled escaping, template `safe` filters | Does input reach it unencoded for that context? |
| `ssrf` | Outbound requests whose URL comes from a variable | Can the caller choose host, scheme, or redirect target? |
| `config` | Debug mode, wildcard CORS, bind to all interfaces, permissive file modes | Is it the shipped default? |
| `authn` | Token verification disabled, `none` algorithm, hand-rolled comparison | Is the signature checked, with a fixed algorithm, in constant time? |
| `ci` | Privileged CI triggers, untrusted expressions in scripts, piping downloads to a shell | Can an outside contributor run code with secrets? |
| `container` | Root user, mutable tags, privileged mode, host mounts | What does a container escape or image swap give an attacker? |

## Alarms that need reading

| Area | Look for |
|---|---|
| Authorization | Handlers with no ownership or role check; checks done on the client; identifiers taken from the request and trusted (IDOR); tenant filters missing from one query among many. |
| Authentication | Sessions not invalidated on logout or password change; reset tokens that are guessable or reusable; missing rate limits; account enumeration through different errors. |
| Input validation | Validation on one path but not on its sibling; validation after use; type confusion; unbounded sizes, counts, recursion, or regular expressions. |
| State and concurrency | Check-then-use gaps (TOCTOU); shared mutable state without ownership; non-atomic balance or quota updates; double-submit. |
| Error handling | Swallowed errors that leave a default of "allowed"; stack traces or internal detail returned to callers; partial writes without rollback. |
| Data exposure | Secrets or personal data in logs, URLs, error messages, caches, or client bundles; over-broad API responses; verbose debug endpoints. |
| Resource ownership | Leaks, double free, use after free, unclosed handles; missing timeouts and cancellation on network calls. |
| Business logic | Negative quantities, replayed requests, skipped workflow steps, price or privilege set by the client. |
| Supply chain | Unpinned dependencies, install scripts, registries or mirrors of unknown origin, vendored code with local patches. |
| Infrastructure | Public buckets or databases, wildcard IAM, security groups open to the world, secrets in state files or environment defaults. |

## Reading discipline

- Start from the entry points found in the profile and follow input inward. Then start from each dangerous sink and follow it outward. Findings live where the two meet.
- Read the test for a security control. A control with no negative test is a suspicion worth stating.
- Compare siblings. When four handlers check ownership and the fifth does not, the fifth is the finding.
- Distinguish first-party code from generated and vendored code; report the latter through its source or its advisory.
