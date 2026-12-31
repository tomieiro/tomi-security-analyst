"""List source lines that deserve a careful read during a security review.

Read-only and standard library only. Every hit is a reading candidate, not a
finding, and a file without hits is not cleared. Rule groups match
references/static-triggers.md.
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "third_party", "dist", "build",
    "target", "out", ".next", ".nuxt", "coverage", "__pycache__", ".venv", "venv",
    ".tox", ".mypy_cache", ".pytest_cache", ".gradle", ".idea", ".terraform", "Pods",
}
SKIP_NAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock",
    "Cargo.lock", "go.sum", "composer.lock", "Gemfile.lock", "Pipfile.lock",
}
MAX_BYTES = 1_000_000
MAX_LINE = 500

PY, JS = (".py",), (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte")
C = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp")
JVM, WEB = (".java", ".kt", ".kts", ".scala", ".groovy"), JS + (".html", ".htm", ".erb", ".ejs", ".hbs", ".jinja", ".j2", ".php", ".twig")
YAML = (".yml", ".yaml")

# (group, rule id, priority 1-3 where 1 reads first, pattern, extensions or None for any, file-name regex or None)
RULES = [
    ("exec", "shell-true", 1, r"shell\s*=\s*True", PY, None),
    ("exec", "os-system", 1, r"\bos\.(system|popen)\s*\(|\bcommands\.getoutput", PY, None),
    ("exec", "eval-exec", 1, r"(?<![\w.])(eval|exec)\s*\(", PY + JS + (".rb", ".php", ".pl", ".lua"), None),
    ("exec", "node-child-process", 1, r"child_process|\b(execSync|spawnSync)\s*\(|new\s+Function\s*\(", JS, None),
    ("exec", "jvm-exec", 1, r"Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder|ScriptEngine", JVM, None),
    ("exec", "c-exec", 1, r"\b(system|popen|execl[pe]?|execv[pe]?)\s*\(", C, None),
    ("exec", "go-exec", 1, r"\bexec\.Command(Context)?\s*\(", (".go",), None),
    ("exec", "php-exec", 1, r"\b(shell_exec|passthru|proc_open|popen|system|exec)\s*\(|`\$", (".php",), None),
    ("exec", "ruby-exec", 1, r"\b(system|spawn|IO\.popen|Open3\.\w+)\s*[\( ]|%x[\(\{\[]", (".rb",), None),
    ("exec", "dotnet-process", 1, r"Process\.Start\s*\(", (".cs",), None),
    ("exec", "rust-command", 2, r"Command::new\s*\(", (".rs",), None),
    ("exec", "dynamic-import", 2, r"\b(__import__|importlib\.import_module)\s*\(|\brequire\s*\(\s*[a-zA-Z_$]", PY + JS, None),

    ("sql", "sql-string-build", 1, r"""(?i)["'`]\s*(select|insert\s+into|update|delete\s+from)\b[^"'`]*["'`]\s*(\+|%|\.format|\.\s*\$)""", None, None),
    ("sql", "sql-interpolation", 1, r"""(?i)(f["']|`)[^\n]*\b(select|insert\s+into|update|delete\s+from)\b[^\n]*(\{|\$\{)""", None, None),
    ("sql", "raw-query", 2, r"(?i)\b(execute|executemany|raw|rawQuery|query|exec)\s*\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(\+|%)|.*\bfmt\.Sprintf|.*String\.format)", None, None),

    ("deserialize", "python-pickle", 1, r"\b(pickle|cPickle|dill|shelve|marshal|joblib)\.(loads?|Unpickler)|\btorch\.load\s*\(", PY, None),
    ("deserialize", "yaml-load", 1, r"\byaml\.(load|load_all|unsafe_load)\s*\((?!.*Safe)", PY, None),
    ("deserialize", "jvm-deserialize", 1, r"ObjectInputStream|readObject\s*\(|XMLDecoder|enableDefaultTyping|XStream", JVM, None),
    ("deserialize", "php-unserialize", 1, r"\bunserialize\s*\(", (".php",), None),
    ("deserialize", "ruby-marshal", 1, r"Marshal\.load|YAML\.load\b(?!_file)|Oj\.load", (".rb",), None),
    ("deserialize", "dotnet-formatter", 1, r"BinaryFormatter|TypeNameHandling\.(All|Auto|Objects)", (".cs",), None),
    ("deserialize", "xml-parser", 2, r"\b(xml\.etree|xml\.dom|xml\.sax|lxml\.etree)|DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|libxml_disable_entity_loader|LIBXML_NOENT", None, None),

    ("secret", "private-key", 1, r"-----BEGIN [A-Z ]*PRIVATE KEY-----", None, None),
    ("secret", "cloud-key", 1, r"\bAKIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{35}\b|\bgh[pousr]_[0-9A-Za-z]{36,}\b|\bxox[abprs]-[0-9A-Za-z-]{10,}\b|\bsk_live_[0-9A-Za-z]{16,}", None, None),
    ("secret", "hardcoded-credential", 2, r"""(?i)(pass(word|wd)?|secret|api[_-]?key|token)\w*\s*[:=]\s*["'][^"'\s$<{]{6,}["']""", None, None),
    ("secret", "credential-in-url", 2, r"\b[a-z][a-z0-9+.-]*://[^/\s:@\"']+:[^/\s:@\"'$<{]+@", None, None),

    ("crypto", "weak-hash", 2, r"(?i)\b(md5|sha-?1)\b\s*\(|hashlib\.(md5|sha1)|MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1)\"|createHash\(\s*['\"](md5|sha1)", None, None),
    ("crypto", "weak-cipher", 2, r"(?i)\b(DES|3DES|RC4|Blowfish)\b|[/_]ECB\b|MODE_ECB|AES/ECB", None, None),
    ("crypto", "static-iv-or-key", 2, r"(?i)\b(iv|nonce|salt)\s*=\s*(b?[\"'][^\"']+[\"']|bytes\(\d+\)|\[0)", None, None),
    ("crypto", "weak-random", 3, r"\brandom\.(random|randint|choice|randrange)\s*\(|Math\.random\s*\(|\bnew\s+Random\s*\(|\brand\s*\(\s*\)|math/rand", None, None),

    ("tls", "verify-disabled", 1, r"verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|CERT_NONE|_create_unverified_context|TrustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER|danger_accept_invalid_certs|CURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*(0|false)|curl\s+[^|\n]*(-k\b|--insecure)", None, None),
    ("tls", "cleartext-url", 3, r"[\"']http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|www\.w3\.org|schemas\.|json-schema\.org|example\.)", None, None),

    ("path", "path-from-input", 2, r"(?i)(?<![\w.])(open|readFile(Sync)?|createReadStream|sendFile|send_file|send_from_directory|File\.(read|open)|os\.Open|ioutil\.ReadFile|include|require_once|fopen)\s*\(?[^\n]*(req(uest)?\b|params|args|query|\$_(GET|POST|REQUEST|FILES)|user_?input|filename)", None, None),
    ("path", "archive-extract", 2, r"\.extractall\s*\(|\bextract_all\b|ZipInputStream|\bunzip\b|tar\.Extract|\.getNextEntry\s*\(|shutil\.unpack_archive", None, None),
    ("path", "insecure-tempfile", 3, r"\bmktemp\s*\(|\btmpnam\s*\(|\btempnam\s*\(|[\"']/tmp/[^\"']+[\"']", None, None),

    ("memory", "unbounded-copy", 1, r"\b(strcpy|strcat|sprintf|vsprintf|gets|stpcpy|wcscpy|wcscat)\s*\(|\bscanf\s*\(\s*\"[^\"]*%s", C, None),
    ("memory", "length-arithmetic", 2, r"\b(memcpy|memmove|strncpy|strncat|alloca|malloc|realloc|calloc)\s*\([^;\n]*[+\-*]", C, None),
    ("memory", "format-string", 1, r"\b(printf|fprintf|syslog|snprintf)\s*\(\s*(stderr\s*,\s*|stdout\s*,\s*)?[a-zA-Z_]\w*\s*\)", C, None),
    ("memory", "rust-unsafe", 2, r"\bunsafe\s*(\{|fn|impl)|\btransmute\b|from_raw_parts|get_unchecked", (".rs",), None),
    ("memory", "go-unsafe", 2, r"\bunsafe\.Pointer|reflect\.SliceHeader", (".go",), None),

    ("xss", "raw-html-sink", 1, r"\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|insertAdjacentHTML|dangerouslySetInnerHTML|\bv-html\b|bypassSecurityTrust|\$\(\s*[^)]*\)\.html\s*\(", WEB, None),
    ("xss", "escaping-disabled", 1, r"\|\s*safe\b|mark_safe\s*\(|Markup\s*\(|autoescape\s*(=\s*False|\s+off|false)|\{\{\{|<%-|\braw\s*\(|html_safe|template\.HTML\s*\(|\{!!", None, None),
    ("xss", "open-redirect", 2, r"(?i)(redirect|location\.href|location\.replace|sendRedirect)\s*[\(=][^\n]*(req(uest)?\b|params|query|args|next|url|return_?to)", None, None),

    ("ssrf", "request-with-variable-url", 2, r"\b(requests|httpx|urllib\.request|aiohttp)\.\w*(get|post|put|request|urlopen)\s*\(\s*(?![\"'])|\b(fetch|axios(\.\w+)?|got|http\.Get|http\.Post|curl_init|file_get_contents|URL)\s*\(\s*(?![\"'`)])[a-zA-Z_$]", None, None),

    ("config", "debug-enabled", 2, r"(?i)\bDEBUG\s*[:=]\s*(True|1|\"true\")|app\.run\([^)]*debug\s*=\s*True|FLASK_DEBUG\s*=\s*1", None, None),
    ("config", "wildcard-cors", 2, r"(?i)Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*|allow_origins\s*=\s*\[\s*[\"']\*|origin\s*:\s*(true|[\"']\*)|AllowAllOrigins\s*:\s*true|CORS_ORIGIN_ALLOW_ALL\s*=\s*True", None, None),
    ("config", "bind-all-interfaces", 3, r"[\"']0\.0\.0\.0[\"']|\bINADDR_ANY\b", None, None),
    ("config", "permissive-mode", 2, r"chmod\s+(-R\s+)?(0?777|a\+rwx)|0o?777\b|umask\s*\(\s*0+\s*\)", None, None),
    ("config", "csrf-disabled", 1, r"csrf_exempt|csrf\(\)\.disable|WTF_CSRF_ENABLED\s*=\s*False|skip_before_action\s+:verify_authenticity_token|protect_from_forgery\s+except", None, None),

    ("authn", "jwt-unverified", 1, r"(?i)verify(_signature)?[\"']?\s*[:=]\s*False|algorithms?\s*[:=]\s*\[?\s*[\"']none[\"']|jwt\.decode\s*\([^)]*\)\s*$|ParseUnverified|ignoreExpiration\s*:\s*true", None, None),
    ("authn", "non-constant-compare", 3, r"(?i)(token|signature|hmac|digest|password|secret|api_?key)\w*\s*(==|!=|===|!==)\s*\w", None, None),
    ("authn", "insecure-cookie", 3, r"(?i)(secure|httponly)\s*[:=]\s*false|SESSION_COOKIE_SECURE\s*=\s*False", None, None),

    ("ci", "privileged-trigger", 1, r"pull_request_target|workflow_run", YAML, r"\.github/workflows/"),
    ("ci", "untrusted-expression", 1, r"\$\{\{\s*github\.(event\.(issue|pull_request|comment|review|head_commit|pages|discussion)|head_ref)", YAML, r"\.github/workflows/"),
    ("ci", "action-not-pinned-to-sha", 3, r"uses:\s*(?!\./)[\w./-]+@(?![0-9a-f]{40}\b)", YAML, r"\.github/workflows/"),
    ("ci", "pipe-to-shell", 2, r"(curl|wget)\s[^|\n]*\|\s*(sudo\s+)?(ba|z|k)?sh\b", None, None),

    ("container", "root-or-mutable-image", 3, r"^\s*USER\s+(root|0)\b|^\s*FROM\s+\S+:latest\b|^\s*FROM\s+[^\s:@]+\s*($|AS\b)|^\s*ADD\s+https?://", None, r"(^|/)(Dockerfile|Containerfile)[^/]*$"),
    ("container", "privileged-runtime", 2, r"privileged\s*:\s*true|allowPrivilegeEscalation\s*:\s*true|hostNetwork\s*:\s*true|hostPID\s*:\s*true|/var/run/docker\.sock|cap_add|runAsUser\s*:\s*0\b", YAML, None),
    ("container", "iac-open-access", 1, r"0\.0\.0\.0/0|\"Action\"\s*:\s*\"\*\"|actions\s*=\s*\[\s*\"\*\"|\"Principal\"\s*:\s*\"\*\"|acl\s*=\s*\"public-read|publicly_accessible\s*=\s*true", (".tf", ".tofu", ".json") + YAML, None),
]
COMPILED = [(g, i, p, re.compile(rx), ext, re.compile(fn) if fn else None) for g, i, p, rx, ext, fn in RULES]
GROUPS = sorted({rule[0] for rule in RULES})


def walk(root):
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            if name not in SKIP_NAMES and not name.endswith((".min.js", ".min.css", ".map")):
                yield Path(base) / name


def scan(root, groups=None):
    root = Path(root)
    hits = []
    for path in walk(root):
        rel, suffix = path.relative_to(root).as_posix(), path.suffix.lower()
        rules = [
            rule for rule in COMPILED
            if (not groups or rule[0] in groups)
            and (rule[4] is None or suffix in rule[4])
            and (rule[5] is None or rule[5].search(rel))
        ]
        if not rules:
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        if b"\0" in data[:4096]:
            continue
        for number, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            if len(line) > MAX_LINE:
                continue
            for group, rule_id, priority, pattern, _, _ in rules:
                if pattern.search(line):
                    hits.append({"file": rel, "line": number, "group": group, "rule": rule_id,
                                 "priority": priority, "text": line.strip()[:200]})
    hits.sort(key=lambda h: (h["priority"], h["group"], h["file"], h["line"]))
    return hits


def render(hits, limit):
    if not hits:
        return "No trigger matched. This clears nothing: read the entry points and trust boundaries anyway."
    lines = len({(h["file"], h["line"]) for h in hits})
    out = [f"{len(hits)} reading candidates on {lines} distinct lines (not findings). Priority 1 reads first.", ""]
    current, shown = None, 0
    for hit in hits:
        key = (hit["priority"], hit["group"], hit["rule"])
        if key != current:
            current, shown = key, 0
            total = sum(1 for h in hits if (h["priority"], h["group"], h["rule"]) == key)
            out.append(f"## P{key[0]} {key[1]}/{key[2]} ({total})")
        shown += 1
        if shown <= limit:
            out.append(f"{hit['file']}:{hit['line']}: {hit['text']}")
        elif shown == limit + 1:
            out.append(f"... more hits hidden; rerun with --limit 0 or --group {hit['group']}")
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("target", type=Path)
    parser.add_argument("--group", action="append", choices=GROUPS, help="restrict to a rule group; repeatable")
    parser.add_argument("--limit", type=int, default=25, help="hits shown per rule in text output; 0 shows all")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    args = parser.parse_args()
    if not args.target.is_dir():
        sys.exit(f"Not a directory: {args.target}")
    hits = scan(args.target, set(args.group or ()))
    print(json.dumps(hits, indent=2) if args.json else render(hits, args.limit or len(hits) + 1))


if __name__ == "__main__":
    main()
