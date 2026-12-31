"""Inventory pinned dependencies from lockfiles and look them up on OSV.dev.

Read-only and standard library only. Online mode sends package names and
versions, and nothing else, to https://api.osv.dev. Use --offline to list the
inventory without any network access.

An advisory listed here says the installed version is affected. Whether the
flaw is reachable in the target is decided by reading the code.
"""

import argparse
import json
import os
import re
import sys
import tomllib
import urllib.request
from pathlib import Path

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "third_party", "dist", "build",
    "target", "out", ".next", ".nuxt", "coverage", "__pycache__", ".venv", "venv",
    ".tox", ".gradle", ".idea", ".terraform", "Pods",
}
OSV = "https://api.osv.dev/v1"
RANK = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}


def toml_packages(ecosystem):
    def parse(text):
        return [(ecosystem, p["name"], p["version"]) for p in tomllib.loads(text).get("package", []) if "version" in p]
    return parse


def requirements(text):
    found = re.findall(r"(?m)^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([^\s;#\\]+)", text)
    return [("PyPI", name, version) for name, version in found]


def pipfile_lock(text):
    data = json.loads(text)
    return [
        ("PyPI", name, spec["version"].lstrip("="))
        for section in ("default", "develop")
        for name, spec in data.get(section, {}).items()
        if isinstance(spec, dict) and spec.get("version")
    ]


def package_lock(text):
    data, out = json.loads(text), []
    for key, spec in data.get("packages", {}).items():
        if key and spec.get("version") and not spec.get("link"):
            out.append(("npm", spec.get("name") or key.rsplit("node_modules/", 1)[-1], spec["version"]))

    def legacy(deps):
        for name, spec in (deps or {}).items():
            if spec.get("version"):
                out.append(("npm", name, spec["version"]))
            legacy(spec.get("dependencies"))

    if not out:
        legacy(data.get("dependencies"))
    return out


def yarn_lock(text):
    found = re.findall(r'(?m)^"?((?:@[^/@"\s]+/)?[^@"\s]+)@[^\n]*:\n(?:[ \t]+[^\n]*\n)*?[ \t]+version:?[ \t]+"?([^"\s]+)"?', text)
    return [("npm", name, version) for name, version in found if name != "__metadata"]


def pnpm_lock(text):
    body = text.split("\npackages:", 1)[-1].split("\nsnapshots:", 1)[0] if "\npackages:" in text else ""
    found = re.findall(r"(?m)^  '?/?((?:@[^/@\s']+/)?[^/@\s']+)[@/](\d[^\s:'(_]*)", body)
    return [("npm", name, version) for name, version in found]


def go_mod(text):
    found = re.findall(r"(?m)^\s*(?:require\s+)?([\w.~-]+\.[\w.~-]+(?:/[^\s]+)?)\s+(v\d[^\s]*)", text)
    return [("Go", name, version) for name, version in found]


def gemfile_lock(text):
    return [("RubyGems", name, version) for name, version in re.findall(r"(?m)^ {4}([A-Za-z0-9_.-]+) \(([^)\s]+)\)$", text)]


def composer_lock(text):
    data = json.loads(text)
    return [
        ("Packagist", p["name"], p["version"].lstrip("v"))
        for section in ("packages", "packages-dev")
        for p in data.get(section) or []
        if p.get("name") and p.get("version")
    ]


def gradle_lockfile(text):
    found = re.findall(r"(?m)^([\w.-]+):([\w.-]+):([^=\s]+)=", text)
    return [("Maven", f"{group}:{artifact}", version) for group, artifact, version in found]


def nuget_lock(text):
    return [
        ("NuGet", name, spec["resolved"])
        for deps in json.loads(text).get("dependencies", {}).values()
        for name, spec in deps.items()
        if isinstance(spec, dict) and spec.get("resolved")
    ]


PARSERS = {
    "poetry.lock": toml_packages("PyPI"), "uv.lock": toml_packages("PyPI"),
    "Pipfile.lock": pipfile_lock, "package-lock.json": package_lock,
    "npm-shrinkwrap.json": package_lock, "yarn.lock": yarn_lock,
    "pnpm-lock.yaml": pnpm_lock, "Cargo.lock": toml_packages("crates.io"),
    "go.mod": go_mod, "Gemfile.lock": gemfile_lock, "composer.lock": composer_lock,
    "gradle.lockfile": gradle_lockfile, "packages.lock.json": nuget_lock,
}
# Manifests this script cannot resolve to exact versions; reported so they are checked by hand.
UNRESOLVED = {"pom.xml", "build.gradle", "build.gradle.kts", "pyproject.toml", "setup.py", "Pipfile",
              "package.json", "Gemfile", "composer.json", "Cargo.toml", "mix.exs", "pubspec.yaml",
              "Package.swift", "Podfile", "CMakeLists.txt", "conanfile.txt", "vcpkg.json"}


def inventory(root):
    """Return (packages, sources read, manifests needing a manual check, parse errors)."""
    root = Path(root)
    packages, sources, manual, errors = {}, [], [], []
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        present = set(files)
        for name in sorted(files):
            path = Path(base) / name
            rel = path.relative_to(root).as_posix()
            parser = PARSERS.get(name) or (requirements if re.fullmatch(r"requirements[\w.-]*\.txt", name) else None)
            if parser is None:
                if name in UNRESOLVED and not (present & set(PARSERS)):
                    manual.append(rel)
                continue
            try:
                found = parser(path.read_text(errors="replace"))
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
                errors.append(f"{rel}: {error}")
                continue
            sources.append(f"{rel} ({len(found)})")
            for ecosystem, package, version in found:
                packages.setdefault((ecosystem, package, version), rel)
    return packages, sources, manual, errors


def post(url, payload, timeout):
    request = urllib.request.Request(url, json.dumps(payload).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def get(url, timeout):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return json.load(response)


def query(packages, timeout=30):
    """Map each affected (ecosystem, name, version) to its OSV advisory ids."""
    keys, affected = list(packages), {}
    for start in range(0, len(keys), 500):
        chunk = keys[start:start + 500]
        queries = [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]
        while queries:
            results = post(f"{OSV}/querybatch", {"queries": queries}, timeout)["results"]
            again, again_keys = [], []
            for key, sent, result in zip(chunk, queries, results):
                affected.setdefault(key, []).extend(v["id"] for v in result.get("vulns", []))
                if result.get("next_page_token"):
                    again.append({**sent, "page_token": result["next_page_token"]})
                    again_keys.append(key)
            queries, chunk = again, again_keys
    return {key: ids for key, ids in affected.items() if ids}


def severity_of(vuln):
    label = str((vuln.get("database_specific") or {}).get("severity") or "").upper()
    return label if label in RANK else "UNKNOWN"


def fixed_versions(vuln, ecosystem, name):
    fixed = set()
    for entry in vuln.get("affected", []):
        package = entry.get("package", {})
        if package.get("ecosystem") == ecosystem and package.get("name", "").lower() == name.lower():
            for version_range in entry.get("ranges", []):
                if version_range.get("type") != "GIT":
                    fixed.update(e["fixed"] for e in version_range.get("events", []) if "fixed" in e)
    return sorted(fixed)


def advisories(affected, packages, timeout=30):
    """Fetch advisory details, merge aliases of the same flaw, sort by severity."""
    details = {vuln_id: get(f"{OSV}/vulns/{vuln_id}", timeout) for vuln_id in sorted({i for ids in affected.values() for i in ids})}
    merged = {}
    for key, ids in affected.items():
        ecosystem, name, version = key
        for vuln_id in ids:
            vuln = details[vuln_id]
            names = sorted({vuln_id, *vuln.get("aliases", [])})
            cves = [n for n in names if n.startswith("CVE-")]
            row = merged.setdefault((key, cves[0] if cves else vuln_id), {
                "ecosystem": ecosystem, "package": name, "version": version, "source": packages[key],
                "ids": set(), "severity": "UNKNOWN", "cvss": [], "summary": "", "fixed": set(),
            })
            row["ids"].update(names)
            if RANK[severity_of(vuln)] < RANK[row["severity"]]:
                row["severity"] = severity_of(vuln)
            row["cvss"] = row["cvss"] or [s.get("score") for s in vuln.get("severity", []) if s.get("score")]
            row["summary"] = row["summary"] or (vuln.get("summary") or vuln.get("details") or "").strip().splitlines()[0][:200]
            row["fixed"].update(fixed_versions(vuln, ecosystem, name))
    rows = [{**row, "ids": sorted(row["ids"]), "fixed": sorted(row["fixed"])} for row in merged.values()]
    rows.sort(key=lambda r: (RANK[r["severity"]], r["package"], r["ids"]))
    return rows


def render(rows, packages, sources, manual, errors, offline):
    out = [f"Dependencies with exact versions: {len(packages)}", "Sources: " + (", ".join(sources) or "none")]
    if manual:
        out.append("Check by hand (no lockfile beside them): " + ", ".join(manual))
    out += [f"Parse error: {e}" for e in errors]
    if offline:
        out += ["", "## Inventory (offline, no advisory lookup)"]
        out += [f"{e} {n} {v}  [{packages[(e, n, v)]}]" for e, n, v in sorted(packages)]
        return "\n".join(out)
    out += ["", f"## Advisories from OSV.dev: {len(rows)} (upstream severity, highest first)"]
    for row in rows:
        out.append(f"[{row['severity']}] {row['package']} {row['version']} ({row['ecosystem']}, {row['source']})")
        out.append(f"    ids: {', '.join(row['ids'])}")
        out.append(f"    {row['summary']}")
        out.append(f"    fixed in (one per release branch): {', '.join(row['fixed']) or 'no fixed version listed'}")
        out.append(f"    details: https://osv.dev/vulnerability/{next((i for i in row['ids'] if not i.startswith('CVE-')), row['ids'][0])}")
        if row["severity"] == "UNKNOWN" and row["cvss"]:
            out.append(f"    cvss: {row['cvss'][0]}")
    if not rows:
        out.append("None for the versions listed.")
    out += ["", "Not covered: runtime and toolchain versions, base images, vendored code, and unpinned or transitive",
            "dependencies missing from the files above. UNKNOWN means the advisory carries no rating; read its details.",
            "Reachability is not assessed here: confirm in the code whether each flaw can be triggered."]
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("target", type=Path)
    parser.add_argument("--offline", action="store_true", help="list the inventory only; no network access")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    parser.add_argument("--timeout", type=int, default=30, help="seconds per HTTP request")
    args = parser.parse_args()
    if not args.target.is_dir():
        sys.exit(f"Not a directory: {args.target}")
    packages, sources, manual, errors = inventory(args.target)
    rows = []
    if not args.offline and packages:
        try:
            rows = advisories(query(packages, args.timeout), packages, args.timeout)
        except OSError as error:
            sys.exit(f"OSV lookup failed ({error}). Rerun with --offline and check the versions another way.")
    if args.json:
        print(json.dumps({
            "packages": [{"ecosystem": e, "name": n, "version": v, "source": s} for (e, n, v), s in sorted(packages.items())],
            "sources": sources, "manual_check": manual, "errors": errors,
            "advisories": None if args.offline else rows,
        }, indent=2))
    else:
        print(render(rows, packages, sources, manual, errors, args.offline))


if __name__ == "__main__":
    main()
