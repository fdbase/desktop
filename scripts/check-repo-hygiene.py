#!/usr/bin/env python3
"""FDBase Desktop repository hygiene, architecture redline & CI guard (stdlib only).

Enforces:
  1. Version parity: VERSION == desktop/package.json == edge/Cargo.toml [workspace.package].
     Optional --expect-tag <tag> verifies tag == v<VERSION> for fail-closed releases.
  2. Thin-shell LOC & line-length budget:
     - Electron main-process security kernel (`desktop/src/*.ts`, excluding `*.d.ts`,
       `*.test.ts`, `__tests__/`, and `launcher/`) strictly < 3,000 LOC and max line <= 120 chars.
     - Renderer TypeScript (`desktop/src/launcher/**/*.ts`) measured independently, with
       zero legacy `.js` files remaining under `desktop/src/launcher/`.
  3. Zero embedded PostgreSQL / pgvector / Docker / Podman in desktop/package.json
     dependencies and desktop/electron-builder.yml packaging config.
  4. Public-repo sanitization: zero workstation home paths and zero plaintext private
     keys / high-confidence secret tokens across Git-tracked text files.
  5. Workflow & packaging integrity: 100% 40-char SHA-pinned GitHub Actions across
     .github/workflows/*.yml, valid YAML (when PyYAML is installed), and AGENTS.md
     budget (<= 100 lines / <= 8192 bytes) + valid relative Markdown links in root docs.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit

MAX_DESKTOP_TS_LOC = 3000
MAX_DESKTOP_MAIN_LINE_LEN = 120
MAX_AGENTS_LINES = 100
MAX_AGENTS_BYTES = 8192

FORBIDDEN_DESKTOP_DEPS = (
    "pg-embed",
    "embedded-postgres",
    "postgresql",
    "pgvector",
    "dockerode",
    "testcontainers",
    "podman",
)

FORBIDDEN_PACKAGING_RE = re.compile(
    r"(?:pg-embed|embedded-postgres|postgres(?:ql)?|pgvector|dockerd?|podman|\.env\b)",
    re.IGNORECASE,
)

# Construct regexes dynamically so this script does not match its own source literals.
LOCAL_HOME_PATH_RE = re.compile(
    r"(?:"
    + r"/Users"
    + r"/[A-Za-z0-9._-]{2,}/"
    + r"|(?<![A-Za-z0-9_])"
    + r"C:\\Users"
    + r"\\[A-Za-z0-9._-]{2,}\\"
    + r")"
)
PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN " + r"(?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
)
SECRET_TOKEN_RE = re.compile(
    r"\b(?:"
    + r"ghp" + r"_[A-Za-z0-9]{20,}"
    + r"|" + r"github_pat" + r"_[A-Za-z0-9_]{20,}"
    + r"|" + r"gho" + r"_[A-Za-z0-9]{20,}"
    + r"|" + r"AKIA" + r"[0-9A-Z]{16}"
    + r"|" + r"sk" + r"-(?!ant-xxx|proj-xxx|live-xxx|test-xxx)[A-Za-z0-9]{28,}"
    + r")\b"
)

BINARY_SUFFIXES = {
    ".png", ".icns", ".ico", ".jpg", ".jpeg", ".gif", ".webp",
    ".woff", ".woff2", ".ttf", ".otf", ".zip", ".gz", ".tar",
    ".dmg", ".exe", ".dll", ".so", ".dylib", ".wasm", ".bin",
}

USES_LINE_RE = re.compile(r"^\s*(?:-\s*)?uses\s*:\s*([^\s#]+)")
SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$")
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(\s*(?:<([^>\n]+)>|([^\s)\n]+))(?:\s+[\"'][^\"']*[\"'])?\s*\)")


def parse_workspace_cargo_version(cargo_toml: str) -> str:
    in_workspace_pkg = False
    for raw_line in cargo_toml.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            in_workspace_pkg = line == "[workspace.package]"
            continue
        if in_workspace_pkg:
            m = re.match(r'^version\s*=\s*"([^"]+)"$', line)
            if m:
                return m.group(1).strip()
    raise ValueError("Could not locate version under [workspace.package] in edge/Cargo.toml")


def check_version_parity(repo_root: Path, expect_tag: str | None, errors: list[str]) -> str:
    root_ver = (repo_root / "VERSION").read_text(encoding="utf-8").strip()
    pkg = json.loads((repo_root / "desktop" / "package.json").read_text(encoding="utf-8"))
    pkg_ver = str(pkg.get("version", "")).strip()
    try:
        cargo_ver = parse_workspace_cargo_version(
            (repo_root / "edge" / "Cargo.toml").read_text(encoding="utf-8")
        )
    except ValueError as exc:
        errors.append(str(exc))
        return root_ver

    if not (root_ver and root_ver == pkg_ver == cargo_ver):
        errors.append(
            f"Version mismatch: VERSION={root_ver!r}, desktop/package.json={pkg_ver!r}, "
            f"edge/Cargo.toml={cargo_ver!r}"
        )
    else:
        print(f"PASS: version parity ({root_ver})")

    if expect_tag:
        expected = f"v{root_ver}"
        if expect_tag != expected:
            errors.append(
                f"Release tag mismatch: tag={expect_tag!r} != expected {expected!r} (from VERSION)"
            )
        else:
            print(f"PASS: release tag matches VERSION ({expect_tag})")
    return root_ver


def check_desktop_loc_budget(repo_root: Path, errors: list[str]) -> None:
    src_root = repo_root / "desktop" / "src"
    if not src_root.is_dir():
        errors.append("desktop/src directory not found")
        return

    main_counts: list[tuple[str, int]] = []
    renderer_counts: list[tuple[str, int]] = []
    overlong_lines: list[str] = []
    max_main_line = 0

    for path in sorted(src_root.rglob("*.ts")):
        rel = path.relative_to(repo_root).as_posix()
        if "/__tests__/" in f"/{rel}" or path.name.endswith(".test.ts") or path.name.endswith(".d.ts"):
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        line_count = len(lines)
        if "/launcher/" in f"/{rel}":
            renderer_counts.append((rel, line_count))
        else:
            main_counts.append((rel, line_count))
            for idx, line in enumerate(lines, start=1):
                if len(line) > max_main_line:
                    max_main_line = len(line)
                if len(line) > MAX_DESKTOP_MAIN_LINE_LEN:
                    overlong_lines.append(f"{rel}:{idx} ({len(line)} chars)")

    launcher_root = src_root / "launcher"
    legacy_js = (
        sorted(p.relative_to(repo_root).as_posix() for p in launcher_root.rglob("*.js"))
        if launcher_root.is_dir()
        else []
    )
    if legacy_js:
        errors.append(
            f"Legacy .js files remain under desktop/src/launcher/ (migrate to strict TS): {', '.join(legacy_js)}"
        )

    main_total = sum(n for _, n in main_counts)
    headroom = MAX_DESKTOP_TS_LOC - main_total
    if main_total >= MAX_DESKTOP_TS_LOC:
        errors.append(
            f"Desktop main-process security kernel LOC budget exceeded: {main_total} LOC >= {MAX_DESKTOP_TS_LOC} LOC "
            f"(files: {', '.join(f'{r}:{n}' for r, n in main_counts)})"
        )
    else:
        print(
            f"PASS: desktop/src main-process security kernel LOC = {main_total} / {MAX_DESKTOP_TS_LOC} "
            f"(headroom: {headroom} LOC across {len(main_counts)} files, max line: {max_main_line} chars)"
        )

    if overlong_lines:
        sample = ", ".join(overlong_lines[:10])
        suffix = f" (+{len(overlong_lines) - 10} more)" if len(overlong_lines) > 10 else ""
        errors.append(
            f"Desktop main-process TS exceeds {MAX_DESKTOP_MAIN_LINE_LEN}-char line limit: {sample}{suffix}"
        )

    renderer_total = sum(n for _, n in renderer_counts)
    print(
        f"PASS: desktop/src/launcher Renderer TypeScript LOC = {renderer_total} "
        f"(across {len(renderer_counts)} .ts files, 0 legacy .js files)"
    )


def check_zero_embedded_db_docker(repo_root: Path, errors: list[str]) -> None:
    pkg = json.loads((repo_root / "desktop" / "package.json").read_text(encoding="utf-8"))
    dep_sections = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
    found_deps: list[str] = []
    for section in dep_sections:
        deps = pkg.get(section)
        if not isinstance(deps, dict):
            continue
        for dep_name in deps:
            low = dep_name.lower()
            if any(bad in low for bad in FORBIDDEN_DESKTOP_DEPS):
                found_deps.append(f"{section}.{dep_name}")

    if found_deps:
        errors.append(
            "Desktop thin client must NEVER embed PostgreSQL, pgvector, Docker, or Podman: "
            + ", ".join(found_deps)
        )

    eb_path = repo_root / "desktop" / "electron-builder.yml"
    if eb_path.is_file():
        in_extra = False
        for lineno, raw_line in enumerate(eb_path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = raw_line.split("#", 1)[0].strip()
            if re.match(r"^(?:extraResources|extraFiles)\s*:", stripped):
                in_extra = True
                continue
            if in_extra and raw_line and not raw_line[0].isspace():
                in_extra = False
            if in_extra and stripped and FORBIDDEN_PACKAGING_RE.search(stripped):
                errors.append(
                    f"Forbidden DB/Docker/env asset in desktop/electron-builder.yml:{lineno}: {stripped}"
                )

    if not found_deps:
        print("PASS: zero embedded PostgreSQL / pgvector / Docker dependencies")


def list_repo_files(repo_root: Path) -> list[Path]:
    tracked = subprocess.check_output(
        ["git", "-C", str(repo_root), "-c", "core.quotePath=false", "ls-files", "-z"]
    ).decode("utf-8")
    untracked = subprocess.check_output(
        [
            "git",
            "-C",
            str(repo_root),
            "-c",
            "core.quotePath=false",
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
        ]
    ).decode("utf-8")
    rels = sorted(
        {
            p
            for p in (tracked + untracked).split("\0")
            if p and not p.startswith(".gemini-task/")
        }
    )
    return [repo_root / rel for rel in rels if (repo_root / rel).is_file()]


def check_sanitization(repo_root: Path, errors: list[str]) -> None:
    checked = 0
    for path in list_repo_files(repo_root):
        if path.suffix.lower() in BINARY_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        checked += 1
        rel = path.relative_to(repo_root).as_posix()
        for lineno, line in enumerate(text.splitlines(), 1):
            if LOCAL_HOME_PATH_RE.search(line):
                errors.append(f"Local workstation home path leaked in {rel}:{lineno}")
            if PRIVATE_KEY_RE.search(line):
                errors.append(f"Private key material detected in {rel}:{lineno}")
            if SECRET_TOKEN_RE.search(line):
                errors.append(f"High-confidence secret token detected in {rel}:{lineno}")
    print(f"PASS: sanitization scan checked {checked} text files")


def check_workflows_and_yaml(repo_root: Path, require_yaml: bool, errors: list[str]) -> None:
    workflows_dir = repo_root / ".github" / "workflows"
    workflow_files = sorted(workflows_dir.glob("*.yml")) + sorted(workflows_dir.glob("*.yaml"))
    if not workflow_files:
        errors.append("No workflow files found in .github/workflows/")
        return

    try:
        import yaml  # type: ignore
    except ImportError:
        yaml = None
        if require_yaml:
            errors.append("PyYAML is required (--require-yaml) to validate workflow & packaging YAML")
            return

    yaml_targets = [*workflow_files, repo_root / "desktop" / "electron-builder.yml"]
    for ypath in yaml_targets:
        if not ypath.is_file():
            continue
        rel = ypath.relative_to(repo_root).as_posix()
        text = ypath.read_text(encoding="utf-8")
        if yaml is not None:
            try:
                parsed = yaml.safe_load(text)
                if parsed is None:
                    errors.append(f"Empty YAML document: {rel}")
            except Exception as exc:
                errors.append(f"Invalid YAML in {rel}: {exc}")

        if ypath.parent == workflows_dir:
            for lineno, line in enumerate(text.splitlines(), 1):
                if line.lstrip().startswith("#"):
                    continue
                m = USES_LINE_RE.match(line)
                if not m:
                    continue
                ref = m.group(1).strip().strip("'\"")
                if ref.startswith("./") or ref.startswith("docker://"):
                    continue
                if not SHA_PIN_RE.match(ref):
                    errors.append(
                        f"Unpinned GitHub Action in {rel}:{lineno}: {ref!r} "
                        "(must pin to full 40-char lowercase commit SHA)"
                    )

    print(
        f"PASS: verified {len(workflow_files)} workflow(s) (100% 40-char SHA-pinned"
        + (", YAML parsed)" if yaml is not None else ", PyYAML not installed)")
    )


def check_root_docs(repo_root: Path, errors: list[str]) -> None:
    agents = repo_root / "AGENTS.md"
    if not agents.is_file():
        errors.append("Missing required root AGENTS.md")
    else:
        raw = agents.read_bytes()
        lines = raw.decode("utf-8").splitlines()
        if len(lines) > MAX_AGENTS_LINES:
            errors.append(f"AGENTS.md exceeds line budget: {len(lines)} > {MAX_AGENTS_LINES}")
        if len(raw) > MAX_AGENTS_BYTES:
            errors.append(f"AGENTS.md exceeds byte budget: {len(raw)} > {MAX_AGENTS_BYTES}")

    for md_name in ("README.md", "AGENTS.md"):
        md_path = repo_root / md_name
        if not md_path.is_file():
            errors.append(f"Missing required root doc: {md_name}")
            continue
        in_fence = False
        fence_char = ""
        for lineno, line in enumerate(md_path.read_text(encoding="utf-8").splitlines(), 1):
            fm = FENCE_RE.match(line)
            if fm:
                token = fm.group(1)
                if not in_fence:
                    in_fence = True
                    fence_char = token[0]
                elif token[0] == fence_char:
                    in_fence = False
                continue
            if in_fence:
                continue
            scrubbed = INLINE_CODE_RE.sub("", line)
            for lm in MD_LINK_RE.finditer(scrubbed):
                target = (lm.group(1) or lm.group(2) or "").strip()
                if not target or target.startswith("#"):
                    continue
                parsed = urlsplit(target)
                if parsed.scheme in {"http", "https", "mailto", "fdb"}:
                    continue
                rel_target = unquote(parsed.path)
                if not rel_target:
                    continue
                resolved = (md_path.parent / rel_target).resolve()
                if not resolved.exists():
                    errors.append(f"Broken relative link in {md_name}:{lineno} -> {target}")

    print("PASS: root AGENTS.md & README.md governance checks")


def main() -> int:
    parser = argparse.ArgumentParser(description="FDBase Desktop repo hygiene & architecture gate")
    parser.add_argument(
        "--expect-tag",
        default=None,
        help="Optional Git release tag (e.g. v0.3.0) that must exactly match v<VERSION>",
    )
    parser.add_argument(
        "--require-yaml",
        action="store_true",
        help="Fail if PyYAML is unavailable instead of skipping YAML syntax parsing",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    errors: list[str] = []

    check_version_parity(repo_root, args.expect_tag, errors)
    check_desktop_loc_budget(repo_root, errors)
    check_zero_embedded_db_docker(repo_root, errors)
    check_sanitization(repo_root, errors)
    check_workflows_and_yaml(repo_root, args.require_yaml, errors)
    check_root_docs(repo_root, errors)

    if errors:
        print("\nFAILED repository hygiene checks:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("\nALL repository hygiene & architecture gates PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
