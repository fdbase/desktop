#!/usr/bin/env python3
"""Validate all FDBase Desktop & Rust Edge client `/api/v1/*` routes against OpenAPI 3.1 contract.

Runs offline on every PR (in `.github/workflows/wire-parity.yml` and local checks) and can
optionally cross-check against an upstream OpenAPI JSON spec via `--openapi <path>`.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

DEFAULT_CONTRACT = (
    Path(__file__).resolve().parent.parent
    / "edge"
    / "crates"
    / "edge-core"
    / "tests"
    / "fixtures"
    / "client_routes_openapi.json"
)

# Match string/template literals containing `/api/v1/...` (handles JS `${...}` and Rust `{...}`).
ROUTE_LITERAL_RE = re.compile(r"/api/v1/(?:[A-Za-z0-9_./-]|(?:\$\{[^}]+\})|(?:\{[A-Za-z0-9_]+\}))+")
PARAM_SEGMENT_RE = re.compile(r"(?:\$\{[^}]+\}|\{[A-Za-z0-9_]+\})")


def normalize_route(raw: str) -> str:
    has_trailing_slash = raw.endswith("/")
    cleaned = raw.rstrip("/.,;:")
    parts = cleaned.split("/")
    out: list[str] = []
    for seg in parts:
        if not seg:
            continue
        if PARAM_SEGMENT_RE.search(seg):
            out.append("{param}")
        else:
            out.append(seg)
    if has_trailing_slash:
        out.append("{param}")
    return "/" + "/".join(out)


def strip_rust_cfg_test(text: str) -> str:
    """Truncate Rust file at the top-level `#[cfg(test)]` module so unit-test fixtures are excluded."""
    m = re.search(r"^\s*#\[cfg\(test\)\]", text, re.MULTILINE)
    return text[: m.start()] if m else text


def iter_production_sources(repo_root: Path) -> list[Path]:
    files: list[Path] = []
    desktop_src = repo_root / "desktop" / "src"
    if desktop_src.is_dir():
        for ext in ("*.ts", "*.js"):
            for path in sorted(desktop_src.rglob(ext)):
                rel = path.relative_to(repo_root).as_posix()
                if (
                    "/__tests__/" in f"/{rel}"
                    or path.name.endswith(".test.ts")
                    or path.name.endswith(".d.ts")
                ):
                    continue
                files.append(path)
    crates_dir = repo_root / "edge" / "crates"
    if crates_dir.is_dir():
        for path in sorted(crates_dir.glob("*/src/**/*.rs")):
            files.append(path)
    return files


def load_openapi_paths(spec_path: Path) -> tuple[set[str], set[str], dict[str, str]]:
    data = json.loads(spec_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("paths"), dict):
        raise ValueError(f"Invalid OpenAPI spec (missing 'paths' object): {spec_path}")
    normalized_to_canonical: dict[str, str] = {}
    for route in data["paths"]:
        if isinstance(route, str) and route.startswith("/api/v1/"):
            normalized_to_canonical[normalize_route(route)] = route
    forbidden = {
        normalize_route(r)
        for r in data.get("x-forbidden-paths", [])
        if isinstance(r, str) and r.startswith("/api/v1/")
    }
    return set(normalized_to_canonical.keys()), forbidden, normalized_to_canonical


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate client /api/v1/* routes against OpenAPI")
    parser.add_argument(
        "--contract",
        type=Path,
        default=DEFAULT_CONTRACT,
        help="Path to pinned client OpenAPI 3.1 contract JSON",
    )
    parser.add_argument(
        "--openapi",
        type=Path,
        default=None,
        help="Optional upstream OpenAPI JSON file to cross-validate pinned routes against",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    allowed_norm, forbidden_norm, canonical_map = load_openapi_paths(args.contract)

    upstream_norm: set[str] | None = None
    if args.openapi is not None:
        upstream_norm, _, _ = load_openapi_paths(args.openapi)

    errors: list[str] = []
    discovered: dict[str, list[str]] = {}

    for src in iter_production_sources(repo_root):
        rel = src.relative_to(repo_root).as_posix()
        raw_text = src.read_text(encoding="utf-8")
        text = strip_rust_cfg_test(raw_text) if src.suffix == ".rs" else raw_text
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith(("//", "/*", "*", "#")):
                continue
            for match in ROUTE_LITERAL_RE.finditer(line):
                raw_route = match.group(0)
                norm = normalize_route(raw_route)
                loc = f"{rel}:{lineno}"
                discovered.setdefault(norm, []).append(loc)
                if norm in forbidden_norm:
                    errors.append(f"FORBIDDEN route {raw_route!r} in {loc}")
                elif norm not in allowed_norm:
                    errors.append(
                        f"UNDECLARED client route {raw_route!r} (normalized: {norm}) in {loc} "
                        f"is missing from {args.contract.relative_to(repo_root).as_posix()}"
                    )
                elif upstream_norm is not None and norm not in upstream_norm:
                    errors.append(
                        f"UPSTREAM MISMATCH: {raw_route!r} ({canonical_map[norm]}) in {loc} "
                        f"not found in {args.openapi}"
                    )

    if errors:
        print("FAILED client-route OpenAPI validation:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"PASS: validated {len(discovered)} unique production /api/v1/* route template(s) "
        f"against OpenAPI contract ({len(allowed_norm)} declared, {len(forbidden_norm)} forbidden)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
