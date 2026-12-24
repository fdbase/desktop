#!/usr/bin/env bash
# Compare the pinned Rust wire-protocol golden contract fixture against upstream
# github.com/fdbase/fdbase (Go control plane).
#
# Intended for manual and scheduled drift checks — NEVER called during offline PR CI.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
LOCAL_FIXTURE="${REPO_ROOT}/edge/crates/edge-core/tests/fixtures/compute_node_wire_golden.json"
UPSTREAM_REL_PATH="server/internal/ext/bridge/testdata/compute_node_wire_golden.json"
UPSTREAM_REF="${FDBASE_UPSTREAM_REF:-main}"
UPSTREAM_URL="${FDBASE_UPSTREAM_GOLDEN_URL:-}"
LOCAL_UPSTREAM_PATH=""
UPDATE_MODE="false"

usage() {
  cat <<'EOF'
Usage: scripts/check-wire-parity.sh [options]

Compares edge/crates/edge-core/tests/fixtures/compute_node_wire_golden.json
against upstream github.com/fdbase/fdbase (server/internal/ext/bridge/testdata/compute_node_wire_golden.json).

Options:
  --ref <git-ref>      Upstream fdbase/fdbase branch, tag, or commit (default: main)
  --url <url>          Override upstream raw JSON URL
  --local <path>       Compare against a local fdbase/fdbase repo root or fixture file (offline)
  --update             Overwrite local fixture with upstream golden JSON after validation
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ref)
      UPSTREAM_REF="${2:?missing argument for --ref}"
      shift 2
      ;;
    --url)
      UPSTREAM_URL="${2:?missing argument for --url}"
      shift 2
      ;;
    --local)
      LOCAL_UPSTREAM_PATH="${2:?missing argument for --local}"
      shift 2
      ;;
    --update)
      UPDATE_MODE="true"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ ! -f "${LOCAL_FIXTURE}" ]]; then
  echo "ERROR: local golden fixture not found: ${LOCAL_FIXTURE}" >&2
  exit 1
fi

TMP_UPSTREAM="$(mktemp)"
trap 'rm -f "${TMP_UPSTREAM}"' EXIT

if [[ -n "${LOCAL_UPSTREAM_PATH}" ]]; then
  if [[ -d "${LOCAL_UPSTREAM_PATH}" ]]; then
    SOURCE_FILE="${LOCAL_UPSTREAM_PATH}/${UPSTREAM_REL_PATH}"
  else
    SOURCE_FILE="${LOCAL_UPSTREAM_PATH}"
  fi
  if [[ ! -f "${SOURCE_FILE}" ]]; then
    echo "ERROR: local upstream fixture not found: ${SOURCE_FILE}" >&2
    exit 1
  fi
  cp "${SOURCE_FILE}" "${TMP_UPSTREAM}"
  SOURCE_LABEL="local:${SOURCE_FILE}"
else
  if [[ -z "${UPSTREAM_URL}" ]]; then
    UPSTREAM_URL="https://raw.githubusercontent.com/fdbase/fdbase/${UPSTREAM_REF}/${UPSTREAM_REL_PATH}"
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "ERROR: curl is required to fetch ${UPSTREAM_URL}" >&2
    exit 1
  fi
  echo "Fetching upstream golden fixture from ${UPSTREAM_URL} ..."
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 2 --max-time 30 \
    "${UPSTREAM_URL}" -o "${TMP_UPSTREAM}"
  SOURCE_LABEL="${UPSTREAM_URL}"
fi

# Validate both JSON files are well-formed and carry protocol_version.
python3 - "${LOCAL_FIXTURE}" "${TMP_UPSTREAM}" <<'PY'
import json, pathlib, sys

for label, p in (("local", sys.argv[1]), ("upstream", sys.argv[2])):
    data = json.loads(pathlib.Path(p).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "protocol_version" not in data or "methods" not in data:
        raise SystemExit(f"ERROR: {label} fixture ({p}) is missing required wire schema keys")
PY

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

LOCAL_SHA="$(sha256_file "${LOCAL_FIXTURE}")"
UPSTREAM_SHA="$(sha256_file "${TMP_UPSTREAM}")"

if cmp -s "${LOCAL_FIXTURE}" "${TMP_UPSTREAM}"; then
  echo "PASS: compute_node_wire_golden.json is 100% identical to ${SOURCE_LABEL}"
  echo "      sha256=${LOCAL_SHA}"
  exit 0
fi

if [[ "${UPDATE_MODE}" == "true" ]]; then
  cp "${TMP_UPSTREAM}" "${LOCAL_FIXTURE}"
  echo "UPDATED: ${LOCAL_FIXTURE} synced from ${SOURCE_LABEL}"
  echo "         old sha256=${LOCAL_SHA}"
  echo "         new sha256=${UPSTREAM_SHA}"
  echo "Next: run '(cd edge && cargo test --workspace --test wire_parity)' to verify Rust parity."
  exit 0
fi

echo "DRIFT DETECTED: local compute_node_wire_golden.json differs from ${SOURCE_LABEL}" >&2
echo "  local    sha256=${LOCAL_SHA}" >&2
echo "  upstream sha256=${UPSTREAM_SHA}" >&2
diff -u "${LOCAL_FIXTURE}" "${TMP_UPSTREAM}" | head -n 120 >&2 || true
echo "" >&2
echo "Run 'bash scripts/check-wire-parity.sh --update' and update edge-core if upstream protocol changed." >&2
exit 1
