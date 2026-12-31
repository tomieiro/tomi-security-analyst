"""Profile a repository: languages, build systems, architecture signals.

Read-only and standard library only. The output is a starting point for
Phase 1 of the review; confirm it by reading the files it lists.
"""

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "third_party", "dist", "build",
    "target", "out", ".next", ".nuxt", "coverage", "__pycache__", ".venv", "venv",
    ".tox", ".mypy_cache", ".pytest_cache", ".gradle", ".idea", ".terraform", "Pods",
}
MAX_BYTES = 2_000_000

LANGUAGES = {
    ".py": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".jsx": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript", ".go": "Go",
    ".rs": "Rust", ".java": "Java", ".kt": "Kotlin", ".kts": "Kotlin", ".scala": "Scala",
    ".c": "C", ".h": "C/C++ header", ".cc": "C++", ".cpp": "C++", ".cxx": "C++",
    ".hpp": "C++", ".cs": "C#", ".rb": "Ruby", ".php": "PHP", ".swift": "Swift",
    ".m": "Objective-C", ".dart": "Dart", ".ex": "Elixir", ".exs": "Elixir",
    ".erl": "Erlang", ".hs": "Haskell", ".lua": "Lua", ".pl": "Perl", ".r": "R",
    ".sh": "Shell", ".bash": "Shell", ".zsh": "Shell", ".ps1": "PowerShell",
    ".sql": "SQL", ".tf": "Terraform", ".sol": "Solidity", ".zig": "Zig",
    ".vue": "Vue", ".svelte": "Svelte", ".html": "HTML", ".asm": "Assembly", ".s": "Assembly",
}

# file name -> (build system or package manager, kind)
MANIFESTS = {
    "pyproject.toml": "Python (pyproject)", "setup.py": "Python (setuptools)",
    "setup.cfg": "Python (setuptools)", "requirements.txt": "Python (pip)",
    "Pipfile": "Python (pipenv)", "package.json": "Node.js (npm/yarn/pnpm)",
    "deno.json": "Deno", "bun.lockb": "Bun", "go.mod": "Go modules",
    "Cargo.toml": "Rust (cargo)", "pom.xml": "Java (Maven)",
    "build.gradle": "JVM (Gradle)", "build.gradle.kts": "JVM (Gradle)",
    "build.sbt": "Scala (sbt)", "Gemfile": "Ruby (bundler)",
    "composer.json": "PHP (composer)", "mix.exs": "Elixir (mix)",
    "pubspec.yaml": "Dart/Flutter (pub)", "Package.swift": "Swift (SwiftPM)",
    "Podfile": "iOS (CocoaPods)", "CMakeLists.txt": "C/C++ (CMake)",
    "Makefile": "Make", "meson.build": "Meson", "configure.ac": "Autotools",
    "BUILD.bazel": "Bazel", "WORKSPACE": "Bazel", "justfile": "just",
    "Taskfile.yml": "Task", "flake.nix": "Nix", "platformio.ini": "PlatformIO",
}
MANIFEST_SUFFIXES = {".csproj": ".NET (MSBuild)", ".sln": ".NET (MSBuild)", ".fsproj": ".NET (MSBuild)"}

LOCKFILES = {
    "poetry.lock", "uv.lock", "Pipfile.lock", "package-lock.json", "yarn.lock",
    "pnpm-lock.yaml", "Cargo.lock", "go.sum", "Gemfile.lock", "composer.lock",
    "gradle.lockfile", "packages.lock.json", "mix.lock", "pubspec.lock", "Podfile.lock",
}

# architecture signal -> predicate on (relative posix path, file name)
SIGNALS = {
    "Container image": lambda p, n: n == "Dockerfile" or n.startswith("Dockerfile.") or n == "Containerfile",
    "Compose stack": lambda p, n: re.fullmatch(r"(docker-)?compose(\..+)?\.ya?ml", n) is not None,
    "Kubernetes / Helm": lambda p, n: n in ("Chart.yaml", "kustomization.yaml", "skaffold.yaml")
    or re.search(r"(^|/)(k8s|kubernetes|manifests|helm)/", p) is not None,
    "Terraform / OpenTofu": lambda p, n: n.endswith((".tf", ".tofu")),
    "Serverless": lambda p, n: n in ("serverless.yml", "serverless.yaml", "template.yaml", "samconfig.toml", "cdk.json", "wrangler.toml", "vercel.json", "netlify.toml"),
    "GitHub Actions": lambda p, n: p.startswith(".github/workflows/"),
    "Other CI": lambda p, n: n in (".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml", "bitbucket-pipelines.yml", ".travis.yml") or p.startswith(".circleci/"),
    "AICP manifest": lambda p, n: n == "project.aicp" or p.startswith(".aicp/"),
    "Agent instructions": lambda p, n: n in ("CLAUDE.md", "AGENTS.md", "GEMINI.md", "llms.txt"),
    "API contract": lambda p, n: re.search(r"(openapi|swagger)\.(ya?ml|json)$", n) is not None or n.endswith((".proto", ".graphql", ".gql")),
    "Database migrations": lambda p, n: re.search(r"(^|/)(migrations|migrate|alembic)/", p) is not None,
    "Environment file": lambda p, n: n == ".env" or n.startswith(".env."),
}

ENTRYPOINTS = re.compile(
    r"(^|/)(main|app|server|index|manage|wsgi|asgi|cli|__main__|Program|Application|lambda_function|handler)"
    r"\.(py|js|mjs|ts|go|rs|java|kt|cs|rb|php|c|cc|cpp)$"
)

FRAMEWORKS = [
    "django", "flask", "fastapi", "starlette", "aiohttp", "tornado", "celery", "sqlalchemy",
    "express", "fastify", "koa", "nestjs", "next", "nuxt", "react", "vue", "angular", "svelte",
    "electron", "spring-boot", "spring-security", "quarkus", "micronaut", "hibernate", "struts",
    "rails", "sinatra", "laravel", "symfony", "gin-gonic", "labstack/echo", "gofiber", "grpc",
    "actix-web", "axum", "rocket", "tokio", "hyper", "openssl", "log4j", "jackson", "graphql",
    "prisma", "sequelize", "typeorm", "mongoose", "redis", "kafka", "boto3", "aws-sdk",
    "jsonwebtoken", "pyjwt", "passport", "tauri", "flutter", "react-native",
]


def walk(root):
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            yield Path(base) / name


def count_lines(path):
    try:
        if path.stat().st_size > MAX_BYTES:
            return 0
        data = path.read_bytes()
    except OSError:
        return 0
    if b"\0" in data[:4096]:
        return 0
    return data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0)


def profile(root):
    root = Path(root)
    lines, files = Counter(), Counter()
    manifests, lockfiles, entrypoints = defaultdict(list), [], []
    signals, frameworks = defaultdict(list), set()
    total = 0
    for path in walk(root):
        rel, name = path.relative_to(root).as_posix(), path.name
        total += 1
        language = LANGUAGES.get(path.suffix.lower())
        if language:
            files[language] += 1
            lines[language] += count_lines(path)
        kind = MANIFESTS.get(name) or MANIFEST_SUFFIXES.get(path.suffix)
        if kind or (name.startswith("requirements") and name.endswith(".txt")):
            manifests[kind or "Python (pip)"].append(rel)
            try:
                text = path.read_text(errors="replace")[:MAX_BYTES].lower()
            except OSError:
                text = ""
            frameworks.update(f for f in FRAMEWORKS if re.search(r"(?<![\w-])" + re.escape(f) + r"(?![\w])", text))
        if name in LOCKFILES:
            lockfiles.append(rel)
        if ENTRYPOINTS.search(rel):
            entrypoints.append(rel)
        for signal, match in SIGNALS.items():
            if match(rel, name):
                signals[signal].append(rel)
    all_lines = sum(lines.values()) or 1
    return {
        "root": str(root),
        "files_scanned": total,
        "languages": [
            {"language": k, "files": files[k], "lines": v, "share": round(v / all_lines, 3)}
            for k, v in lines.most_common()
        ],
        "build": {k: v for k, v in sorted(manifests.items())},
        "lockfiles": lockfiles,
        "missing_lockfile": bool(manifests) and not lockfiles,
        "frameworks_mentioned": sorted(frameworks),
        "entrypoint_candidates": entrypoints,
        "architecture_signals": {k: v for k, v in sorted(signals.items())},
        "multiple_manifest_dirs": sorted({str(Path(p).parent) for v in manifests.values() for p in v}),
    }


def render(result, limit=15):
    def listing(items):
        shown = ", ".join(items[:limit])
        return shown + (f" (+{len(items) - limit} more)" if len(items) > limit else "")

    out = [f"# Repository profile: {result['root']}", f"Files scanned: {result['files_scanned']}", "", "## Languages"]
    out += [f"- {r['language']}: {r['lines']} lines in {r['files']} files ({r['share']:.0%})" for r in result["languages"]] or ["- none detected"]
    out += ["", "## Build systems and manifests"]
    out += [f"- {k}: {listing(v)}" for k, v in result["build"].items()] or ["- none detected"]
    out += ["", "## Lockfiles", "- " + (listing(result["lockfiles"]) or "none")]
    if result["missing_lockfile"]:
        out.append("- WARNING: no lockfile found; check whether the manifests pin exact versions")
    out += ["", "## Frameworks and libraries mentioned in manifests", "- " + (", ".join(result["frameworks_mentioned"]) or "none recognized")]
    out += ["", "## Entry point candidates", "- " + (listing(result["entrypoint_candidates"]) or "none by name; read the manifests")]
    out += ["", "## Architecture signals"]
    out += [f"- {k}: {listing(v)}" for k, v in result["architecture_signals"].items()] or ["- none detected"]
    if len(result["multiple_manifest_dirs"]) > 1:
        out += ["", "## Manifest directories (possible monorepo or multi-service)", "- " + listing(result["multiple_manifest_dirs"])]
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("target", type=Path)
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    args = parser.parse_args()
    if not args.target.is_dir():
        sys.exit(f"Not a directory: {args.target}")
    result = profile(args.target)
    print(json.dumps(result, indent=2) if args.json else render(result))


if __name__ == "__main__":
    main()
