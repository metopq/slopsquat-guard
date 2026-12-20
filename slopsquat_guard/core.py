"""Zero-dependency slopsquatting, typosquatting, and dependency-confusion engine for PyPI, npm, and Cargo."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

try:
    import tomllib  # Python 3.11+
except ImportError:  # Python 3.10 stdlib fallback
    tomllib = None  # type: ignore[assignment]


TOP_PYPI = frozenset({
    "requests", "numpy", "pandas", "scipy", "flask", "flask-cors", "django", "fastapi", "uvicorn",
    "pydantic", "sqlalchemy", "boto3", "botocore", "urllib3", "certifi", "charset-normalizer", "idna",
    "pytest", "setuptools", "wheel", "pip", "packaging", "typing-extensions", "cryptography", "pyyaml",
    "pillow", "scikit-learn", "torch", "transformers", "huggingface-hub", "openai", "anthropic",
    "langchain", "httpx", "aiohttp", "rich", "click", "typer", "tqdm", "lxml", "beautifulsoup4",
    "python-dotenv", "redis", "celery", "jinja2", "markupsafe", "werkzeug", "starlette", "gunicorn",
})

TOP_NPM = frozenset({
    "react", "react-dom", "next", "typescript", "lodash", "axios", "express", "zod", "tailwindcss",
    "eslint", "prettier", "vite", "webpack", "jest", "vitest", "chalk", "commander", "dotenv",
    "uuid", "dayjs", "moment", "rxjs", "graphql", "prisma", "mongoose", "pg", "redis", "ws",
    "cors", "helmet", "jsonwebtoken", "bcrypt", "openai", "langchain", "got", "debug", "semver",
})

TOP_CARGO = frozenset({
    "serde", "serde_json", "tokio", "reqwest", "clap", "anyhow", "thiserror", "rand", "chrono",
    "regex", "log", "env_logger", "tracing", "hyper", "axum", "actix-web", "sqlx", "diesel",
    "syn", "quote", "proc-macro2", "futures", "bytes", "uuid", "itertools", "rayon", "openssl",
})

SLOP_FRAMEWORKS = ("flask", "django", "fastapi", "langchain", "openai", "torch", "react", "aws", "huggingface", "pydantic", "pandas", "numpy", "stripe", "kubernetes")
SLOP_SUFFIXES = ("-utils", "-helper", "-helpers", "-cli", "-wrapper", "-sdk", "-client", "-tools", "-toolkit", "-manager")
KNOWN_HALLUCINATIONS = frozenset({"huggingface-cli", "flask-auth-utils", "langchain-pdf-helper", "torch-vision-utils", "aws-s3-helper"})

HOMOGLYPH_MAP = str.maketrans({"0": "o", "1": "l", "I": "l"})


def normalize_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def damerau_levenshtein(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def _extract_pep508_name_and_spec(raw: str) -> tuple[str, str, bool]:
    # Strip env markers (; ...)
    main = raw.split(";", 1)[0].strip()
    is_url = " @ " in main or main.startswith(("git+", "http://", "https://"))
    if " @ " in main:
        name_part, spec_part = main.split(" @ ", 1)
    else:
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(.*)$", main)
        if not m:
            return "", "", is_url
        name_part, spec_part = m.group(1), m.group(2).strip()
    # Strip extras [a,b]
    name_part = re.sub(r"\[[^\]]*\]", "", name_part).strip()
    return name_part, spec_part, is_url


def parse_requirements_txt(text: str, rel_path: str = "requirements.txt") -> tuple[list[dict[str, Any]], bool]:
    deps: list[dict[str, Any]] = []
    has_extra_index = False
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("--extra-index-url"):
            has_extra_index = True
            continue
        if line.startswith(("-", "--")):
            continue
        name, spec, is_url = _extract_pep508_name_and_spec(line)
        if name:
            deps.append({"ecosystem": "pypi", "name": name, "spec": spec, "is_url": is_url, "file": rel_path, "line": line_no})
    return deps, has_extra_index


def _load_toml(text: str) -> dict[str, Any]:
    if tomllib is not None:
        return tomllib.loads(text)
    # Compact Python 3.10 fallback for [project] dependencies & [dependencies]
    data: dict[str, Any] = {}
    section = ""
    in_list_key: str | None = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            in_list_key = None
            continue
        if in_list_key:
            if "]" in line:
                in_list_key = None
            for m in re.findall(r'"([^"]+)"|\'([^\']+)\'', line):
                val = m[0] or m[1]
                data.setdefault(section, {}).setdefault("dependencies", []).append(val)
            continue
        if "=" in line:
            k, v = [x.strip() for x in line.split("=", 1)]
            if v.startswith("["):
                items = [m[0] or m[1] for m in re.findall(r'"([^"]+)"|\'([^\']+)\'', v)]
                data.setdefault(section, {})[k] = items
                if "]" not in v:
                    in_list_key = k
            else:
                data.setdefault(section, {})[k] = v.strip('"').strip("'")
    return data


def parse_pyproject_toml(text: str, rel_path: str = "pyproject.toml") -> list[dict[str, Any]]:
    data = _load_toml(text)
    raw_deps: list[str] = []
    proj = data.get("project", {})
    if isinstance(proj, dict):
        raw_deps.extend(proj.get("dependencies", []) if isinstance(proj.get("dependencies"), list) else [])
        opt = proj.get("optional-dependencies", {})
        if isinstance(opt, dict):
            for lst in opt.values():
                if isinstance(lst, list):
                    raw_deps.extend(lst)
    out: list[dict[str, Any]] = []
    for item in raw_deps:
        if not isinstance(item, str):
            continue
        name, spec, is_url = _extract_pep508_name_and_spec(item)
        if name:
            out.append({"ecosystem": "pypi", "name": name, "spec": spec, "is_url": is_url, "file": rel_path, "line": 1})
    return out


def parse_package_json(text: str, rel_path: str = "package.json") -> list[dict[str, Any]]:
    data = json.loads(text)
    out: list[dict[str, Any]] = []
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        sec = data.get(key, {})
        if isinstance(sec, dict):
            for name, spec in sec.items():
                s = str(spec)
                is_url = s.startswith(("git+", "http://", "https://", "github:"))
                out.append({"ecosystem": "npm", "name": str(name), "spec": s, "is_url": is_url, "file": rel_path, "line": 1})
    return out


def parse_cargo_toml(text: str, rel_path: str = "Cargo.toml") -> list[dict[str, Any]]:
    data = _load_toml(text)
    out: list[dict[str, Any]] = []
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        sec = data.get(key, {})
        if isinstance(sec, dict):
            for name, spec in sec.items():
                if isinstance(spec, dict):
                    s = str(spec.get("version", ""))
                    is_url = "git" in spec
                else:
                    s = str(spec)
                    is_url = "git =" in s
                out.append({"ecosystem": "cargo", "name": str(name), "spec": s, "is_url": is_url, "file": rel_path, "line": 1})
    return out


def _evaluate_dep(
    dep: Mapping[str, Any],
    *,
    has_extra_index: bool = False,
    private_scopes: Iterable[str] = (),
) -> list[dict[str, Any]]:
    eco = dep["ecosystem"]
    raw_name = dep["name"]
    spec = dep["spec"]
    is_url = bool(dep["is_url"])
    fp, line = dep["file"], int(dep["line"])
    findings: list[dict[str, Any]] = []

    # Allowlisted private npm scopes
    for sc in private_scopes:
        if raw_name.startswith(sc.rstrip("/") + "/"):
            return []

    corpus = TOP_PYPI if eco == "pypi" else (TOP_NPM if eco == "npm" else TOP_CARGO)
    canon = normalize_pypi_name(raw_name) if eco == "pypi" else raw_name.strip().lower()

    # Exact match in top corpus -> safe (unless VCS/unpinned override)
    if canon in corpus:
        if is_url:
            findings.append({"rule_id": "SLOP-URL-005", "severity": "MEDIUM", "score": 30, "package": raw_name, "ecosystem": eco, "file": fp, "line": line, "detail": f"VCS/URL dependency override on '{raw_name}'."})
        return findings

    # 1. Non-ASCII / Unicode confusable
    if any(ord(ch) > 127 for ch in raw_name):
        findings.append({"rule_id": "SLOP-HOMO-001", "severity": "CRITICAL", "score": 90, "package": raw_name, "ecosystem": eco, "file": fp, "line": line, "detail": f"Non-ASCII/homoglyph character in package name '{raw_name}'."})
        return findings

    # 2. Known high-frequency LLM hallucination
    if canon in KNOWN_HALLUCINATIONS:
        findings.append({"rule_id": "SLOP-KNOWN-002", "severity": "CRITICAL", "score": 92, "package": raw_name, "ecosystem": eco, "file": fp, "line": line, "detail": f"'{raw_name}' matches a documented high-frequency LLM hallucinated package (slopsquatting risk)."})
        return findings

    # 3. ASCII homoglyph collapse (0->o, 1->l)
    folded = raw_name.translate(HOMOGLYPH_MAP).lower()
    if folded != canon and folded in corpus:
        findings.append({"rule_id": "SLOP-HOMO-001", "severity": "CRITICAL", "score": 85, "package": raw_name, "ecosystem": eco, "file": fp, "line": line, "detail": f"Visual homoglyph typosquat '{raw_name}' imitates popular {eco} package '{folded}'."})
        return findings

    # 4. Delimiter-stripped collision (distinct normalized name)
    stripped = re.sub(r"[-_.]", "", canon)
    for target in corpus:
        if target != canon and re.sub(r"[-_.]", "", target) == stripped:
            findings.append({"rule_id": "SLOP-DELIM-003", "severity": "HIGH", "score": 70, "package": raw_name, "ecosystem": eco, "file": fp, "line": line, "detail": f"Delimiter-stripped collision: '{raw_name}' closely mimics '{target}'."})
            return findings

    # 5. Length-gated Damerau-Levenshtein typosquatting
    if len(canon) >= 5:
        max_d = 1 if len(canon) <= 8 else 2
        for target in corpus:
            if abs(len(target) - len(canon)) > max_d:
                continue
            dist = damerau_levenshtein(canon, target)
            if 1 <= dist <= max_d:
                findings.append({"rule_id": "SLOP-TYPO-004", "severity": "HIGH", "score": 75 if dist == 1 else 55, "package": raw_name, "ecosystem": eco, "file": fp, "line": line, "detail": f"Typosquatting candidate '{raw_name}' (Damerau-Levenshtein d={dist} from '{target}')."})
                return findings

    # 6. LLM Slopsquatting affix template (<framework>-*-<suffix>)
    if any(canon.startswith(fw + "-") for fw in SLOP_FRAMEWORKS) and any(canon.endswith(sf) for sf in SLOP_SUFFIXES):
        score = 65 if (not spec or spec in ("*", "latest")) else 45
        findings.append({"rule_id": "SLOP-AFFIX-006", "severity": "MEDIUM", "score": score, "package": raw_name, "ecosystem": eco, "file": fp, "line": line, "detail": f"'{raw_name}' matches classic LLM-hallucinated '<framework>-*-<suffix>' slopsquatting pattern."})

    # 7. Dependency confusion (--extra-index-url + unscoped non-corpus package)
    if has_extra_index and eco == "pypi":
        findings.append({"rule_id": "SLOP-CONF-007", "severity": "HIGH", "score": 70, "package": raw_name, "ecosystem": eco, "file": fp, "line": line, "detail": f"Dependency confusion risk: non-standard package '{raw_name}' used alongside --extra-index-url."})

    # 8. VCS / tarball / unpinned wildcard
    if is_url:
        findings.append({"rule_id": "SLOP-URL-005", "severity": "MEDIUM", "score": 45, "package": raw_name, "ecosystem": eco, "file": fp, "line": line, "detail": f"Direct VCS/URL dependency '{raw_name}' bypasses registry integrity checks."})
    elif spec in ("*", "latest"):
        findings.append({"rule_id": "SLOP-PIN-008", "severity": "LOW", "score": 25, "package": raw_name, "ecosystem": eco, "file": fp, "line": line, "detail": f"Unpinned wildcard version ('{spec}') on '{raw_name}'."})

    return findings


def scan_path(path: str | Path, *, private_scopes: Iterable[str] = ()) -> dict[str, Any]:
    p = Path(path)
    files: list[Path] = []
    if p.is_file():
        files = [p]
    else:
        for dirpath, dirnames, filenames in os.walk(p):
            dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__", ".venv")]
            for fn in sorted(filenames):
                if fn in ("requirements.txt", "pyproject.toml", "package.json", "Cargo.toml"):
                    files.append(Path(dirpath) / fn)

    findings: list[dict[str, Any]] = []
    dep_count = 0
    for f in files:
        rel = f.name if p.is_file() else f.relative_to(p).as_posix()
        txt = f.read_text(encoding="utf-8", errors="replace")
        has_extra = False
        if f.name == "requirements.txt":
            deps, has_extra = parse_requirements_txt(txt, rel)
        elif f.name == "pyproject.toml":
            deps = parse_pyproject_toml(txt, rel)
        elif f.name == "package.json":
            deps = parse_package_json(txt, rel)
        elif f.name == "Cargo.toml":
            deps = parse_cargo_toml(txt, rel)
        else:
            deps = []
        dep_count += len(deps)
        for d in deps:
            findings.extend(_evaluate_dep(d, has_extra_index=has_extra, private_scopes=private_scopes))

    max_score = max((int(f["score"]) for f in findings), default=0)
    return {
        "manifests_scanned": len(files),
        "dependencies_checked": dep_count,
        "clean": len(findings) == 0,
        "max_risk_score": max_score,
        "finding_count": len(findings),
        "findings": findings,
    }


def to_markdown(report: Mapping[str, Any]) -> str:
    lines = [
        f"### Slopsquat Guard Audit: {'CLEAN' if report['clean'] else 'SUPPLY-CHAIN RISKS DETECTED'}",
        f"- **Manifests:** `{report['manifests_scanned']}` | **Dependencies:** `{report['dependencies_checked']}` | **Max Risk:** `{report['max_risk_score']}/100`",
        "",
    ]
    if report["findings"]:
        lines.append("| Severity | Score | Rule | Ecosystem | Package | Detail |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for f in report["findings"]:
            lines.append(f"| {f['severity']} | `{f['score']}` | `{f['rule_id']}` | `{f['ecosystem']}` | `{f['package']}` | {f['detail']} |")
    return "\n".join(lines)


def to_sarif(report: Mapping[str, Any]) -> str:
    results = []
    for f in report["findings"]:
        fp = hashlib.sha256(f"{f['ecosystem']}:{f['package']}:{f['rule_id']}:{f['file']}".encode("utf-8")).hexdigest()[:32]
        results.append({
            "ruleId": f"slopsquat-guard/{f['rule_id']}",
            "level": "error" if f["severity"] in ("CRITICAL", "HIGH") else "warning",
            "message": {"text": f["detail"]},
            "partialFingerprints": {"primaryLocationLineHash": fp},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]}, "region": {"startLine": int(f["line"])}}}],
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "slopsquat-guard", "version": "1.0.0"}}, "results": results}],
    }, indent=2)
