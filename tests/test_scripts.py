"""Tests for the skill's helper scripts. Run: python3 -m unittest discover -s tests"""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "skills" / "tomi-security-analyst" / "scripts"


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


repo_profile, static_triggers, cve_lookup = load("repo_profile"), load("static_triggers"), load("cve_lookup")

FILES = {
    "app.py": (
        "import pickle, subprocess, requests\n"
        "def run(request):\n"
        "    subprocess.run(request.args['cmd'], shell=True)\n"
        "    cur.execute(\"SELECT * FROM users WHERE id = \" + request.args['id'])\n"
        "    pickle.loads(request.data)\n"
        "    requests.get(url, verify=False)\n"
        "    API_TOKEN = 's3cr3t-admin-token'\n"
        "    return f\"SELECT * FROM t WHERE n = '{request.args['n']}'\"\n"
    ),
    "safe.py": "def add(a, b):\n    return a + b\n",
    "native/copy.c": "void f(char *s) { char b[8]; strcpy(b, s); }\n",
    "web/view.js": "el.innerHTML = location.hash;\n",
    "Dockerfile": "FROM python:latest\nUSER root\n",
    ".github/workflows/ci.yml": "on: pull_request_target\njobs:\n  a:\n    steps:\n      - run: echo ${{ github.event.pull_request.title }}\n",
    "node_modules/dep/index.js": "eval(x)\n",
    "requirements.txt": "jinja2==2.4.1\nflask[async]==0.12 ; python_version > '3'\nunpinned>=1\n# comment\n",
    "svc/go.mod": "module x\n\ngo 1.21\n\nrequire (\n\tgolang.org/x/text v0.3.0\n)\n",
    "svc/main.go": "package main\nfunc main() {}\n",
    "js/package.json": "{\"dependencies\": {\"express\": \"^4\"}}",
    "js/package-lock.json": json.dumps({"packages": {"": {"name": "x"}, "node_modules/lodash": {"version": "4.17.4"},
                                                     "node_modules/a/node_modules/@s/b": {"version": "1.0.0"}}}),
    "rs/Cargo.lock": "[[package]]\nname = \"time\"\nversion = \"0.1.43\"\n",
    "rb/Gemfile.lock": "GEM\n  specs:\n    rack (2.0.1)\n      dep (>= 1)\n",
    "java/pom.xml": "<project/>",
    "project.aicp": "@aicp v=semver:0.3.0 id=x\n",
}


class ScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        for rel, text in FILES.items():
            path = cls.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_profile_reports_languages_build_and_architecture(self):
        result = repo_profile.profile(self.root)
        languages = {row["language"] for row in result["languages"]}
        self.assertLessEqual({"Python", "Go", "C", "JavaScript"}, languages)
        self.assertIn("Go modules", result["build"])
        self.assertIn("Python (pip)", result["build"])
        self.assertIn("js/package-lock.json", result["lockfiles"])
        self.assertIn("express", result["frameworks_mentioned"])
        self.assertIn("app.py", result["entrypoint_candidates"])
        for signal in ("Container image", "GitHub Actions", "AICP manifest"):
            self.assertIn(signal, result["architecture_signals"])
        self.assertIn("Python", repo_profile.render(result))

    def test_profile_skips_dependency_directories(self):
        result = repo_profile.profile(self.root)
        self.assertEqual(sum(r["files"] for r in result["languages"] if r["language"] == "JavaScript"), 1)

    def test_triggers_flag_dangerous_lines_with_location(self):
        hits = static_triggers.scan(self.root)
        found = {(h["file"], h["line"], h["rule"]) for h in hits}
        for expected in [
            ("app.py", 3, "shell-true"), ("app.py", 4, "sql-string-build"), ("app.py", 5, "python-pickle"),
            ("app.py", 6, "verify-disabled"),
            ("app.py", 7, "hardcoded-credential"), ("app.py", 8, "sql-interpolation"), ("native/copy.c", 1, "unbounded-copy"),
            ("web/view.js", 1, "raw-html-sink"), ("Dockerfile", 1, "root-or-mutable-image"),
            (".github/workflows/ci.yml", 1, "privileged-trigger"),
            (".github/workflows/ci.yml", 5, "untrusted-expression"),
        ]:
            self.assertIn(expected, found)

    def test_triggers_ignore_clean_and_vendored_files(self):
        files = {h["file"] for h in static_triggers.scan(self.root)}
        self.assertNotIn("safe.py", files)
        self.assertFalse(any(f.startswith("node_modules/") for f in files))

    def test_triggers_sort_by_priority_and_filter_by_group(self):
        hits = static_triggers.scan(self.root)
        self.assertEqual([h["priority"] for h in hits], sorted(h["priority"] for h in hits))
        self.assertEqual({h["group"] for h in static_triggers.scan(self.root, {"memory"})}, {"memory"})
        self.assertIn("not findings", static_triggers.render(hits, 5))

    def test_inventory_reads_pinned_versions_from_each_lockfile(self):
        packages, sources, manual, errors = cve_lookup.inventory(self.root)
        self.assertEqual(errors, [])
        for expected in [
            ("PyPI", "jinja2", "2.4.1"), ("PyPI", "flask", "0.12"), ("Go", "golang.org/x/text", "v0.3.0"),
            ("npm", "lodash", "4.17.4"), ("npm", "@s/b", "1.0.0"), ("crates.io", "time", "0.1.43"),
            ("RubyGems", "rack", "2.0.1"),
        ]:
            self.assertIn(expected, packages)
        self.assertFalse(any(name == "unpinned" for _, name, _ in packages))
        self.assertEqual(manual, ["java/pom.xml"])
        self.assertEqual(len(sources), 5)

    def test_other_lockfile_formats(self):
        self.assertEqual(cve_lookup.yarn_lock('"@babel/core@^7.0.0", "@babel/core@^7.1":\n  version "7.2.0"\n\nleft-pad@1:\n  version: 1.3.0\n'),
                         [("npm", "@babel/core", "7.2.0"), ("npm", "left-pad", "1.3.0")])
        self.assertEqual(cve_lookup.pnpm_lock("lockfileVersion: 9\n\npackages:\n\n  '@s/b@1.2.3':\n    x: 1\n  /left-pad/1.3.0:\n    x: 1\n"),
                         [("npm", "@s/b", "1.2.3"), ("npm", "left-pad", "1.3.0")])
        self.assertEqual(cve_lookup.composer_lock('{"packages": [{"name": "a/b", "version": "v1.2.0"}], "packages-dev": null}'),
                         [("Packagist", "a/b", "1.2.0")])
        self.assertEqual(cve_lookup.gradle_lockfile("# c\norg.x:y:1.0=runtimeClasspath\nempty=\n"), [("Maven", "org.x:y", "1.0")])
        self.assertEqual(cve_lookup.pipfile_lock('{"default": {"django": {"version": "==1.11"}}}'), [("PyPI", "django", "1.11")])
        self.assertEqual(cve_lookup.nuget_lock('{"dependencies": {"net8.0": {"Newtonsoft.Json": {"resolved": "9.0.1"}}}}'),
                         [("NuGet", "Newtonsoft.Json", "9.0.1")])

    def test_advisories_merge_aliases_and_sort_by_severity(self):
        low, high = ("PyPI", "a", "1"), ("PyPI", "b", "1")
        store = {
            "GHSA-1": {"id": "GHSA-1", "aliases": ["CVE-1"], "summary": "low one", "database_specific": {"severity": "LOW"}},
            "GHSA-2": {"id": "GHSA-2", "aliases": ["CVE-2"], "summary": "high one", "database_specific": {"severity": "HIGH"},
                       "affected": [{"package": {"ecosystem": "PyPI", "name": "B"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2"}]}, {"type": "GIT", "events": [{"fixed": "abc123"}]}]}]},
            "PYSEC-2": {"id": "PYSEC-2", "aliases": ["CVE-2"], "severity": [{"score": "CVSS:3.1/x"}]},
        }
        original = cve_lookup.get
        cve_lookup.get = lambda url, timeout: store[url.rsplit("/", 1)[-1]]
        try:
            rows = cve_lookup.advisories({low: ["GHSA-1"], high: ["GHSA-2", "PYSEC-2"]}, {low: "r.txt", high: "r.txt"})
        finally:
            cve_lookup.get = original
        self.assertEqual([r["severity"] for r in rows], ["HIGH", "LOW"])
        self.assertEqual(rows[0]["ids"], ["CVE-2", "GHSA-2", "PYSEC-2"])
        self.assertEqual(rows[0]["fixed"], ["2"])

    def test_osv_lookup_live(self):
        key = ("PyPI", "jinja2", "2.4.1")
        try:
            affected = cve_lookup.query({key: "requirements.txt"}, timeout=20)
        except OSError as error:
            self.skipTest(f"OSV unreachable: {error}")
        self.assertIn("GHSA-462w-v97r-4m45", affected[key])


if __name__ == "__main__":
    unittest.main()
