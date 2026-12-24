# FDBase Desktop

Cross-platform desktop client and local edge compute supervisor for **[FDBase](https://github.com/fdbase/fdbase)** — combining an ultra-thin, hardened Electron security shell (`desktop/`) with a native Rust local compute, audio, and file-sync daemon (`edge/`).

## Architecture & Hard Redlines

- **Zero Embedded Database / Zero Docker**: `desktop/` NEVER bundles PostgreSQL, `pgvector`, Docker, or Podman. All control-plane state lives on your FDBase server ([github.com/fdbase/fdbase](https://github.com/fdbase/fdbase)).
- **Thin Hardened Electron Shell (`desktop/`)**:
  - Strict non-test source budget (`< 3,000 LOC`), context isolation, sandboxed renderers, hardened navigation/redirect/window-open guards, SPKI TLS pinning, and OS-native OIDC loopback login.
  - Communicates exclusively with `fdbase-edge` over a `0600` UID-verified Unix Domain Socket (macOS/Linux) or current-user DACL Named Pipe (Windows) with a 256-bit `stdin` handshake token.
- **Native Rust Local Compute Daemon (`edge/`)**:
  - `edge-core`: credential vault (OS keychain / AES-256-GCM fallback), watch-folder VFS uploader with hard secret blacklist (`.env`, `.ssh`), local CLI harness runner (`pi`, `codex`, `claude`, `acp`), local LLM proxy, and three-line zero-orphan parent-exit defense.
  - `edge-audio`: dual-track meeting audio capture (macOS CoreAudio Process Tap + mic), 16 kHz resampling, VAD, and crash-safe WAV/FLAC spooling.
  - `fdbase-edge` & `fdbase-node`: sidecar binary bundled with the desktop app and standalone headless node CLI.
- **Upstream Protocol Contract**:
  - Wire protocol parity with the Go control plane is verified by [`edge/crates/edge-core/tests/wire_parity.rs`](edge/crates/edge-core/tests/wire_parity.rs) against the pinned golden fixture [`edge/crates/edge-core/tests/fixtures/compute_node_wire_golden.json`](edge/crates/edge-core/tests/fixtures/compute_node_wire_golden.json) (mirrored from `github.com/fdbase/fdbase:server/internal/ext/bridge/testdata/compute_node_wire_golden.json`).

## Repository Layout

```text
.
├── desktop/        # Hardened Electron thin client (TypeScript + Tone UI v1.3 launcher)
├── edge/           # Rust workspace: edge-core, edge-audio, fdbase-edge, fdbase-node
├── VERSION         # Single version source synced with desktop/package.json & edge/Cargo.toml
└── .github/        # Fast ubuntu-latest CI & cross-platform macOS/Windows/Linux release workflows
```

## Local Development & Verification

### Prerequisites
- Rust stable toolchain (`cargo`, plus `libasound2-dev` & `pkg-config` on Linux)
- Node.js `>= 22` and `pnpm` `12`

### Build & Test Rust `edge/` Workspace
```bash
cd edge
cargo test --workspace
cargo build --release --bin fdbase-edge
```

### Typecheck & Test Electron `desktop/` Shell
```bash
cd desktop
pnpm install --frozen-lockfile
pnpm run typecheck
pnpm test
```

> `desktop/src/__tests__/edge-supervisor.test.ts` runs live E2E tests against `edge/target/release/fdbase-edge` (or `FDBASE_EDGE_BIN`). Build `fdbase-edge` first before running `pnpm test`.

## Related Repositories

- **Core Control Plane & Web OS**: [github.com/fdbase/fdbase](https://github.com/fdbase/fdbase)
- **Official Plugins**: [github.com/fdbase/plugins](https://github.com/fdbase/plugins)
- **Official Templates & Themes**: [github.com/fdbase/templates](https://github.com/fdbase/templates)
- **Extension & Template Registry**: [github.com/fdbase/registry](https://github.com/fdbase/registry)

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
