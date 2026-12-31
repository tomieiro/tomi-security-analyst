# tomi-security-analyst

An agent skill that runs a security review the way Tomi does it: profile the target, read the code, check CVEs, and report everything in one list ordered from the highest severity to the lowest.

## Workflow

| Phase | What happens |
|---|---|
| 0 | If the `tomi-se` skill is available, it is always used. If the `aicp` skill is available, the project's AICP manifest is read before anything else. |
| 1 | Build type, architecture, and language are established. |
| 2 | The pertinent code is read as a manual static analysis; a trigger script only suggests where to look. |
| 3 | Pinned dependencies are checked against OSV.dev, then each advisory is judged for reachability. |
| 4 | Code findings and CVEs are merged into one severity-ordered report. |

The skill is in [skills/tomi-security-analyst](skills/tomi-security-analyst/SKILL.md).

## Install

Copy or link the skill folder into the skills directory of your agent runtime, for example:

```bash
ln -s "$PWD/skills/tomi-security-analyst" ~/.claude/skills/tomi-security-analyst
```

## Scripts

All three need only Python 3.11 or newer and its standard library. They read the target and never execute its code.

```bash
python3 -I skills/tomi-security-analyst/scripts/repo_profile.py <target>
python3 -I skills/tomi-security-analyst/scripts/static_triggers.py <target>
python3 -I skills/tomi-security-analyst/scripts/cve_lookup.py <target>
```

- `repo_profile.py`: languages, build systems, lockfiles, entry point candidates, architecture signals.
- `static_triggers.py`: lines worth reading, grouped by rule and priority. Hits are candidates, not findings.
- `cve_lookup.py`: reads common lockfiles and queries OSV.dev. It sends package names and versions only; `--offline` prints the inventory with no network access.

Each accepts `--json`.

## Tests

```bash
python3 -m unittest discover -s tests
```

One test calls the live OSV API and is skipped when the network is unavailable.

## License

Apache-2.0. See [LICENSE](LICENSE).
