---
name: tomi-security-analyst
description: Use when asked for a security review, security audit, vulnerability analysis, code review focused on security, CVE or dependency check, or a "what is wrong with this repo" assessment of a repository, branch, diff, or directory, in any language or build system.
---

# Tomi Security Analyst

A security review in four ordered phases: **profile, read, CVEs, ranked report**. Each phase feeds the next, so do not reorder or skip them. The review is read-only: report findings and proposed fixes, and change nothing in the target unless the user asks for corrections.

Scripts live next to this file. Run them through the interpreter, with the target as an argument, never from inside the target directory:

```bash
python3 -I <skill-dir>/scripts/repo_profile.py <target>
```

They use only the Python standard library, never execute target code, and only read the target.

## Phase 0: Companion skills

Check the skills available in this environment before anything else.

- If a skill named exactly `tomi-se` is in the session's skill list, invoke it now and keep following it for the whole review. Do this every time, including for small targets. Other `tomi-*` skills are not substitutes.
- If a skill named `aicp` is available, invoke it, then read the target's `project.aicp` or `.aicp/*.aicp` before reading any other target file and before forming any opinion about the code. Verify its claims against the real files as you go; a stale manifest never overrides the code.

If neither skill exists, continue. If the target has an AICP manifest but no `aicp` skill is installed, still read the manifest first; listing the target root to look for it is the only step allowed before that. Record in the report which of the two skills were used and whether a manifest was read.

## Phase 1: Profile the target

Establish what the thing is before judging it. Run:

```bash
python3 -I <skill-dir>/scripts/repo_profile.py <target>
```

Then confirm and complete the profile by reading the manifests, build files, CI configuration, and container files it lists. State, in a short block that opens the report:

- **Languages** and their share, plus runtime and framework versions.
- **Build type**: build system, package manager, lockfiles, how artifacts are produced and shipped.
- **Architecture**: library, CLI, service, monolith, microservices, serverless, mobile, firmware, infrastructure as code. Name the entry points, the process and network boundaries, the data stores, and the external services.
- **Trust boundaries**: where untrusted input enters (HTTP, CLI arguments, files, queues, environment, IPC, deserialized data) and where privilege or sensitive data sits.

The profile decides what is worth reading. A memory-unsafe parser, a web handler, and a Terraform module trigger different alarms.

## Phase 2: Read the code

This phase is a manual static analysis done by reading. Scanners and the trigger script only point at places to read.

1. Get a reading map:

   ```bash
   python3 -I <skill-dir>/scripts/static_triggers.py <target>
   ```

   Every hit is a candidate, never a finding. A file with no hits is not cleared.
2. Read the pertinent code in full: entry points, request handlers, authentication and authorization, input parsing, anything touching the shell, the filesystem, the database, the network, cryptography, secrets, serialization, or memory. Read the files around each hit, not only the flagged line.
3. For each alarm, trace the data: from the untrusted source, through every transformation and check, to the dangerous sink. A finding needs a reachable path and a trigger. Without them it is a suspicion, and the report says so.
4. Apply the alarm list in [static-triggers.md](references/static-triggers.md). It also covers what regular expressions cannot see: missing authorization, broken invariants, race conditions, logic flaws.

Scope by size. For a small target, read all first-party code. For a large one, read every entry point and trust-boundary module in full, follow the trigger hits, and name in the report what was not read.

## Phase 3: CVEs

List the pinned dependencies and query OSV:

```bash
python3 -I <skill-dir>/scripts/cve_lookup.py <target>
```

This sends package names and versions, and nothing else, to `api.osv.dev`. If the user has not allowed that, or the network is closed, run it with `--offline` to get the dependency inventory and check the versions another way.

The script reads common lockfiles. It does not see everything, so also check by hand:

- runtime, framework, base image, and operating system package versions from Phase 1;
- vendored or copied third-party code, Git submodules, and unpinned or range-only dependencies;
- build tooling and CI actions pinned by tag instead of digest.

For these, query an advisory source for the exact version (OSV's `POST /v1/query` takes the same ecosystem, name, and version fields the script sends) or name the item in the limits as unchecked.

Then decide whether each advisory matters here. For each one, find whether the vulnerable function or feature is used and whether attacker input reaches it, using what Phase 2 established. Classify it as **Reachable**, **Not reachable**, or **Undetermined**, with the evidence. Never report a version, an advisory identifier, or a fix version from memory; cite what the script or an advisory source returned.

## Phase 4: Ranked report

One list, ordered from the highest severity to the lowest, mixing code findings and CVEs. Follow [report-format.md](references/report-format.md) for the layout and the severity scale.

Each entry has: severity, title, location, the trigger, the impact, the evidence, a status, and the fix. A code or configuration finding is Confirmed when the source-to-sink path was traced by reading, and Suspected otherwise; say when nothing was executed. Rank by real impact in this target, so a reachable medium advisory can outrank an unreachable critical one; state the advisory's own rating next to yours when they differ.

Give each Reachable advisory its own entry. Group Not reachable and Undetermined advisories into one entry per package, listing every identifier inside it. Write the report in the language the user is writing in.

Close with the limits: what was not read, what could not be verified, which checks did not run, and that neither the scripts nor this review prove the absence of vulnerabilities.

## Quick reference

| Phase | Action | Tool | Output |
|---|---|---|---|
| 0 | Invoke `tomi-se`; with `aicp`, read the manifest first | Skill tool | Context loaded |
| 1 | Build type, architecture, language | `repo_profile.py` plus reading | Profile block |
| 2 | Read pertinent code, trace source to sink | `static_triggers.py` plus reading | Findings and suspicions |
| 3 | Dependency and platform advisories | `cve_lookup.py` plus manual checks | Advisories with reachability |
| 4 | Single list, highest severity first | `report-format.md` | Final report |

## Common mistakes

- Reading code before the profile exists, then missing the real entry points.
- Reporting trigger hits or scanner output as findings without reading the code and tracing the path.
- Listing every advisory at its upstream severity without checking reachability.
- Splitting the report into separate code and CVE sections instead of one severity-ordered list.
- Calling the target secure because the scripts found nothing.
- Editing the target during a review that only asked for analysis.
