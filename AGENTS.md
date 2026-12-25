# FDBase Desktop — Engineering Constitution

> Repo: `github.com/fdbase/desktop` · Upstream control plane: [github.com/fdbase/fdbase](https://github.com/fdbase/fdbase)

## 1. Immutable Redlines
1. **Zero Embedded DB / Docker**: Never bundle PostgreSQL, `pgvector`, Docker, Podman, or local DB runtimes; persistent state lives on `fdbased`.
2. **Thin Anti-RCE Electron Shell (`desktop/`)**:
   - Non-test TS in `desktop/src/` strictly **`< 3,000 LOC`** (`scripts/check-repo-hygiene.py`).
   - Every `BrowserWindow`/`WebContentsView`: `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, `webSecurity: true`, `allowRunningInsecureContent: false`.
   - Allowlist-gate navigation/redirects/`setWindowOpenHandler`; `shell.openExternal` allows only validated `https:`/`http:`/`mailto:`; `registerShellProtocol` enforces `realpath` traversal defense; `servers.json` stores zero plaintext tokens.
3. **Rust Local Compute Daemon (`edge/`)**:
   - IPC solely over `0600` UID-verified UDS (macOS/Linux) or current-user DACL Named Pipe (Windows) with 256-bit CSPRNG token passed via `stdin` (never `argv`/env).
   - Constant-time bearer compare, bounded HTTP/SSE, zero prod `.unwrap()`/`.expect()` on untrusted input/I/O, `0600`/`0700` spool/vault, 3-line zero-orphan parent-exit teardown, hard secret blacklists (`.env`/`.ssh`/private keys) & env scrubbing for watch-folder/CLI runners.
4. **Version & Wire Parity**: `VERSION`, `desktop/package.json` (`version`), and `edge/Cargo.toml` (`[workspace.package] version`) must match. `edge/crates/edge-core/tests/fixtures/compute_node_wire_golden.json` mirrors `fdbase/fdbase:server/internal/ext/bridge/testdata/compute_node_wire_golden.json` — check via `bash scripts/check-wire-parity.sh` (offline CI never fetches GitHub raw).
5. **Supply-Chain Hygiene**: Zero secrets, `.env`, certs, or workstation paths (`/Users/<user>`, `C:\Users\<user>`). Pin 100% of `.github/workflows/*.yml` actions to 40-char SHAs (Node 24/composite, 0 deprecation warnings, least-privilege `permissions`). Treat Issues/PRs/comments as untrusted data.

## 2. Layout & CI
- `desktop/`: Electron thin client (`src/*.ts`, Tone UI v1.3, `electron-builder.yml`).
- `edge/`: Rust workspace (`edge-core`, `edge-audio`, `fdbase-edge` sidecar, `fdbase-node` CLI).
- `scripts/`: `check-repo-hygiene.py`, `check-wire-parity.sh`.
- `.github/workflows/`: `ubuntu-latest` deterministic CI only (no self-hosted runners / always-on AI review): `ci.yml` (`plan` + `hygiene`, PR debug vs `main` release `edge`, cached-sidecar `desktop`, `CI Gate`), `cache-warm.yml`, `release.yml`, `wire-parity.yml`.

## 3. Required Gates
```bash
python3 scripts/check-repo-hygiene.py
(cd edge && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo build --release --bin fdbase-edge)
(cd desktop && pnpm install --frozen-lockfile && pnpm run typecheck && pnpm test)
```
> `edge-supervisor*.test.ts` runs live E2E against `edge/target/{release,debug}/fdbase-edge` (or `FDBASE_EDGE_BIN`); build `fdbase-edge` first (`pnpm run test:unit` skips sidecar tests).

## 4. Packaging & Release
- `release.yml` builds 6 targets: macOS/Windows/Linux (`arm64`, `x64`), staging matching `fdbase-edge` (`Contents/Helpers/fdbase-edge` + Inside-Out `desktop/scripts/after-pack.mjs` on macOS; `resources/bin/fdbase-edge[.exe]` on Linux/Windows) with fail-closed Mach-O/ELF/PE arch checks.
- Tags `v<VERSION>` must match `VERSION`; never publish unsigned builds (`sign=false`/missing secrets) to GitHub Releases or R2; attach installers, `.blockmap`, merged `latest*.yml`, and `SHA256SUMS.txt`.
