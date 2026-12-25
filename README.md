# FDBase Desktop

Cross-platform desktop client and local edge compute supervisor for **[FDBase](https://github.com/fdbase/fdbase)** — combining an ultra-thin, anti-RCE Electron shell (`desktop/`) with a native Rust local compute, audio, and file-sync daemon (`edge/`).

## Architecture Overview

```text
+------------------------------------------+         +------------------------------------------+
|     Electron Thin Shell (desktop/)       |         |   Rust Local Compute Daemon (edge/)      |
|  - Strict < 3,000 LOC non-test TS        |  0600   |  - edge-core: OS keychain / AES-256-GCM  |
|  - contextIsolation + sandbox + CSP      |  UDS /  |    vault, watch-folder VFS sync, local   |
|  - Navigation/redirect/openExternal      |  Named  |    CLI harness (pi/codex/claude/acp),    |
|    allowlists & SPKI TLS pinning         |  Pipe + |    local LLM proxy, zero-orphan exit     |
|  - OS-native OIDC loopback login         | 256-bit |  - edge-audio: dual-track CoreAudio tap  |
|  - Zero embedded DB / zero Docker        |  stdin  |    + mic, 16 kHz resample, VAD, spool    |
+------------------------------------------+  token  +---------------------+--------------------+
                                                                           |
                                                   wss:// JSON-RPC 2.0 +   |
                                                   SPKI TLS Pinning        v
                                                     +------------------------------------------+
                                                     |   FDBase Control Plane (fdbase/fdbase)   |
                                                     |   Go static binary + Standard PG17       |
                                                     +------------------------------------------+
```

## Security Model & Hard Redlines

See [AGENTS.md](AGENTS.md) for the complete engineering constitution enforced in CI:

- **Zero Embedded Database / Zero Docker**: `desktop/` never bundles PostgreSQL, `pgvector`, Docker, or Podman. All durable state lives on your FDBase server ([github.com/fdbase/fdbase](https://github.com/fdbase/fdbase)).
- **Hardened Electron Shell (`desktop/`)**: Enforces `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, `webSecurity: true`, `realpath` traversal defense on custom shell protocols, allowlisted `http:`/`https:`/`mailto:` external URL handling, and a strict `< 3,000 LOC` CI gate.
- **Authenticated Local IPC**: `desktop/` spawns `fdbase-edge` and hands a 256-bit CSPRNG token over `stdin` (never `argv` or env). Traffic uses a `0600` UID-verified Unix Domain Socket (macOS/Linux) or current-user DACL Named Pipe (Windows) with constant-time bearer auth.
- **Local Secret & Process Hygiene**: Watch-folder sync blocks `.env`, `.ssh`, and private key files; local CLI harness processes scrub sensitive env vars and guarantee zero-orphan teardown on parent exit.
- **Signed Cross-Platform Packaging**: `.github/workflows/release.yml` builds native-architecture `fdbase-edge` binaries across macOS (`arm64`/`x64`), Windows (`x64`/`arm64`), and Linux (`x64`/`arm64`), fail-closed verifies Mach-O/ELF/PE target archs, merges `latest*.yml` OTA feeds, and publishes `SHA256SUMS.txt` alongside signed installers.

## Repository Layout

```text
.
├── desktop/        # Hardened Electron thin client (TypeScript + Tone UI v1.3 launcher)
├── edge/           # Rust workspace: edge-core, edge-audio, fdbase-edge, fdbase-node
├── scripts/        # Repo hygiene gate (check-repo-hygiene.py) & upstream wire parity check
├── AGENTS.md       # Repository architecture redlines & contributor/AI constitution
├── VERSION         # Single version source synced with desktop/package.json & edge/Cargo.toml
└── .github/        # SHA-pinned ubuntu-latest CI, cache warm, wire parity & 6-target release
```

## Local Development & Verification

### Prerequisites

- Rust stable toolchain (`cargo`, `rustfmt`, `clippy`; on Linux also `libasound2-dev` and `pkg-config`)
- Node.js `>= 22`, `pnpm` `12`, and Python `3`

### 1. Repository Hygiene & Architecture Gate

```bash
python3 scripts/check-repo-hygiene.py
```

### 2. Build & Verify Rust `edge/` Workspace

```bash
cd edge
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin fdbase-edge
```

### 3. Typecheck & Test Electron `desktop/` Shell

```bash
cd desktop
pnpm install --frozen-lockfile
pnpm run typecheck
pnpm test
```

> `desktop/src/__tests__/edge-supervisor*.test.ts` run live E2E tests against `edge/target/{release,debug}/fdbase-edge` (or `FDBASE_EDGE_BIN`). Build `fdbase-edge` first before running `pnpm test`, or run `pnpm run test:unit` for fast pure-desktop unit tests without compiling Rust.

### 4. Upstream Wire Protocol Drift Check (Manual / Weekly)

Wire protocol parity with the Go control plane is tested offline by [`edge/crates/edge-core/tests/wire_parity.rs`](edge/crates/edge-core/tests/wire_parity.rs) against the pinned golden fixture [`edge/crates/edge-core/tests/fixtures/compute_node_wire_golden.json`](edge/crates/edge-core/tests/fixtures/compute_node_wire_golden.json). To check for drift against upstream `fdbase/fdbase`:

```bash
bash scripts/check-wire-parity.sh
# Or offline against a local fdbase/fdbase checkout:
bash scripts/check-wire-parity.sh --local /path/to/fdbase
```

## FDBase Open-Source Ecosystem

| Repository | Role |
| :--- | :--- |
| [`fdbase/fdbase`](https://github.com/fdbase/fdbase) | Core Go control plane, L1/L2 open protocols, 19 built-in L3 modules, Web Studio, `extsdk` & `fdbase-conformance` |
| **`fdbase/desktop`** *(this repo)* | Cross-platform Electron thin shell (`< 3,000 LOC`) + native Rust `edge/` daemon (zero embedded PG17/Docker) |
| [`fdbase/ios`](https://github.com/fdbase/ios) | Pure-native iOS (Swift 6 + SwiftUI) client with native 14+9 L1 Tone IR |
| [`fdbase/android`](https://github.com/fdbase/android) | Pure-native Android (Kotlin 2 + Compose) client with native 14+9 L1 Tone IR |
| [`fdbase/plugins`](https://github.com/fdbase/plugins) | Official Gold-certified cloud code plugins (7 IM channels & 3 enterprise KB connectors) |
| [`fdbase/templates`](https://github.com/fdbase/templates) | Official zero-code industry templates & pure-JSON OKLCH Tone UI v1.3 themes |
| [`fdbase/registry`](https://github.com/fdbase/registry) | Ed25519-signed ecosystem catalog (`https://fdbase.com/registry/index.json`) |
| [`fdbase/site`](https://github.com/fdbase/site) | Official website (`https://fdbase.com`) & Cloudflare R2 edge gateway (`/releases/*` & `/registry/*`) |

## License

Licensed under the **[FDBase Open Source License](LICENSE)** (Apache License 2.0 with Additional Conditions) by **Ningbo Xinghe Chuangzhi Technology Co., Ltd. (宁波星核创智科技有限公司)**. Free for personal use, single-organization internal deployment, and single-client delivery with official branding preserved; white-labeling, multi-tenant SaaS hosting, or OEM repackaging requires a [Commercial License](COMMERCIAL_LICENSE.md). See [TRADEMARK.md](TRADEMARK.md) and [NOTICE](NOTICE).
