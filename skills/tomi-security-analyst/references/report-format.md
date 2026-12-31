# Report format

## Severity scale

Rate the impact in this target, given the reachability established during the review.

| Severity | Meaning |
|---|---|
| Critical | Remote code execution, authentication bypass, or mass data compromise, reachable by an unauthenticated or low-privilege attacker. |
| High | Serious compromise of confidentiality, integrity, or availability that needs a precondition such as an authenticated account or user interaction. |
| Medium | Limited impact, or serious impact behind unlikely preconditions; weak controls that make another flaw exploitable. |
| Low | Hardening gaps and defense-in-depth issues with little direct impact. |
| Info | Observations with no security impact on their own, worth knowing. |

Within one severity, put confirmed findings before suspected ones, then order by ease of exploitation.

An unauthenticated read of arbitrary files or of a whole data store counts as mass data compromise. Rate a Not reachable advisory Low and an Undetermined one Low or Info, with the upstream rating beside it. When one root cause, such as missing authentication on every route, raises several findings, state it in each of them and do not add a separate entry.

## Layout

```markdown
# Security review: <target>

## Profile
- Languages: ...
- Build: ...
- Architecture: ...
- Trust boundaries: ...
- Context used: AICP manifest read (yes or no), companion skills used

## Summary
| # | Severity | Status | Type | Title | Location |
|---|---|---|---|---|---|
| 1 | Critical | Confirmed | Code | ... | path:line |
| 2 | High | Reachable | CVE | ... | package@version |

## Findings

### 1. [Critical] <title>
- Location: path:line (for a CVE: manifest path:line and package@version)
- Type: Code | CVE | Configuration
- Status: Confirmed | Suspected (code, configuration) or Reachable | Not reachable | Undetermined (CVE)
- Trigger: what an attacker sends or does
- Impact: what they obtain
- Evidence: the source-to-sink path, or the advisory identifier, installed version, and fixed version as returned by the lookup
- Fix: the smallest change that removes the flaw

## Limits
- Not read: ...
- Not verified: ...
- Checks that did not run: ...
- Neither the scripts nor this review prove the absence of vulnerabilities.
```

The summary table and the findings use the same order: highest severity first. For a CVE whose upstream rating differs from the rating given here, write both, for example `Medium (upstream: Critical, vulnerable function not called)`.
