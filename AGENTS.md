# AGENTS.md — Anvil

Guidelines for AI agents working in the Anvil codebase.

## What Anvil is

Pure-Rust SSH stack for Git tooling: transport, keys, signing, agent.  Foundation library extracted from [Spacecraft-Software/Gitway](https://github.com/Spacecraft-Software/gitway); primary consumer is the Gitway CLI binaries (`gitway`, `gitway-keygen`, `gitway-add`).

## Rust coding conventions

- Follow the **Spacecraft Software Rust Guidelines** on every Rust edit.
- All new Rust files must begin with `// SPDX-License-Identifier: GPL-3.0-or-later`.
- All public types must implement `Debug` (derive or custom).
- Use `#[expect(..., reason = "...")]` instead of `#[allow(...)]` for lint suppression.
- Comments must be in American English.
- Passphrase-holding strings must always use `Zeroizing<String>`.

## Forbidden patterns

- **No `unsafe` code.**  The crate enforces `#![forbid(unsafe_code)]`.
- **No `from_utf8_lossy` on passphrase data** — use `from_utf8` and return an error on non-UTF-8 output.
- **No relative `SSH_ASKPASS` paths** — the code already enforces absolute paths; do not relax this check.
- **No new panic sites** unless the invariant is genuinely unreachable (document why).
- **No TOFU (Trust On First Use)** for host key verification of known providers.

## Adding a new Git hosting provider

1. Find the provider's official SSH host key fingerprint documentation page.
2. Add `const DEFAULT_<PROVIDER>_HOST: &str` and `const <PROVIDER>_FINGERPRINTS` to `src/hostkey.rs`.
3. Add a `fingerprints_for_host` match arm covering the new host constant.
4. Add a `AnvilConfig::<provider>()` convenience constructor in `src/config.rs`.
5. Add tests for the new provider in `hostkey.rs`.
6. Update the fingerprint rotation URLs in this file.
7. Open a PR; downstream consumers (Gitway and friends) bump their pinned `anvil-ssh` version on next release.

## Dependency policy

- No new crates without discussion.  The dependency tree is intentionally narrow.
- `serde` (with derive) is intentionally absent — JSON output is the consumer's concern, not the library's.
- `chrono` and `time` are intentionally absent — ISO 8601 timestamps use the dependency-free helpers in `time.rs`.
- Do not switch the russh crypto backend from `aws-lc-rs` to `ring`.

## Tests

- Unit tests live inline in each module.
- Integration tests in `tests/`:
  - `test_connection.rs` — gated network test (`GITWAY_INTEGRATION_TESTS=1`)
  - `test_clone.rs` — full git clone end-to-end (also network-gated)
- Run hermetic tests with `cargo test`; network tests with `GITWAY_INTEGRATION_TESTS=1 cargo test -- --ignored`.

## Type rename roadmap

- `v0.1.x` — types carried over from the source crate as `GitwaySession` / `GitwayConfig` / `GitwayError` to keep the lift-and-shift extraction zero-rename.
- `v0.2.0` — types renamed to `AnvilSession` / `AnvilConfig` / `AnvilError`. Legacy `Gitway*` names retained as `#[deprecated]` re-exports.
- `v1.1.0` (current); the public API has been frozen under SemVer since v1.0.0 — stabilization, cut concurrently with Gitway 1.0.0.  Deprecated `Gitway*` aliases **kept** through the 1.x line.  This is a deliberate softening of the original roadmap (which had proposed removing them at 1.0): the corresponding `gitway-lib` shim re-exports `anvil_ssh::*` glob-style and is preserved through Gitway 1.x per Gitway's `docs/migration-from-v0.9.md`.  Removing the upstream aliases at 1.0 would silently break that shim.
- `v2.0.0` (planned) — deprecated `Gitway*` aliases removed.

## Versioning

SemVer.  As of v1.0.0, the public API is **frozen under SemVer**:

- **Patch bumps** (`1.0.x`) are bug fixes only — no API additions.
- **Minor bumps** (`1.x.0`) may add new public symbols; existing
  ones never change shape or behavior.
- **Major bumps** (`x.0.0`) are reserved for breaking changes and
  are coordinated with downstream consumers (primarily Gitway).

See `CHANGELOG.md` for the cumulative record.

## Layout

```
src/
  session.rs           russh-backed transport (retry-wrapped connect)
  auth.rs              key discovery (CLI → ~/.ssh → agent) + agent-auth
  hostkey.rs           pinned fingerprints (GitHub / GitLab / Codeberg)
  cert_authority.rs    @cert-authority / @revoked parser + HashedHost
  relay.rs             bidirectional stdin/stdout/stderr relay
  config.rs            AnvilConfig builder; per-provider constructors
  error.rs             unified error + the canonical exit-code map
  algorithms.rs        KEX/cipher/MAC catalogue + OpenSSH +/-/^/replace + denylist
  retry.rs             RetryPolicy + transient/fatal classifier + jittered backoff
  keygen.rs            Ed25519/ECDSA/RSA keygen in OpenSSH format
  sshsig.rs            SSHSIG sign/verify/check-novalidate/find-principals
  allowed_signers.rs   git allowed_signers parser
  log.rs               tracing-category constants + install_log_bridge()
  diagnostic.rs        single-line stderr failure diagnostic helper
  time.rs              ISO 8601 timestamp helpers (no chrono/time dep)
  agent/
    askpass.rs         $SSH_ASKPASS-driven interactive confirm
    client.rs          blocking SSH-agent client
    daemon.rs          async SSH-agent server (Session trait impl)
  proxy/
    command.rs         ProxyCommand spawn + stdio plumbing
    jump.rs            ProxyJump chains (up to 8 hops, per-hop host-key verify)
    stdio.rs           stdio<->channel adapter
    tokens.rs          %h %p %r %n %% token expansion
  ssh_config/
    lexer.rs           ssh_config(5) tokenizer
    parser.rs          directive parser
    matcher.rs         Host / Match block resolution
    resolver.rs        merged effective config per host
    include.rs         Include directive expansion
tests/
  test_connection.rs       gated real-network tests
  test_clone.rs            end-to-end git clone (network-gated)
  test_proxy_jump.rs       ProxyJump chain integration
  test_hashed_hosts.rs     OpenSSH HashKnownHosts (HMAC-SHA1) fixtures
  test_hostkey_writes.rs   known_hosts write paths
  test_known_hosts_cert.rs @cert-authority / @revoked semantics
  ssh_config_acceptance.rs YAML-driven ssh_config parser matrix
  ssh_config_matrix/       acceptance fixtures
benches/
  throughput.rs            criterion transport throughput
  ssh_config_latency.rs    ssh_config parse/resolve latency
  proxy_chain.rs           ProxyJump chain setup overhead
```

## Build and test

**MSRV:** Rust 1.88.

```sh
cargo build --release
cargo test
cargo test --test test_clone                            # single integration test file
cargo test sshsig::tests::verify_roundtrip              # single unit test by path
GITWAY_INTEGRATION_TESTS=1 cargo test -- --ignored      # gated network tests
cargo bench                                             # criterion benches
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

`perl` is required by `aws-lc-rs` (assembly pre-processing) on every platform; `nasm` is also required on Windows MSVC.  On Linux, `musl-tools` is needed for the static target used in CI release builds.

`nix` is a Unix-only dependency (`cfg(unix)` in Cargo.toml) used by the agent daemon for `setsid(2)`, signal handling, and socket-permission tightening.  When cross-checking against Windows (`cargo check --target x86_64-pc-windows-msvc`), expect the agent daemon's Unix paths to compile out, not fail.

## Key invariants

- **`#![forbid(unsafe_code)]`** — no unsafe in project-owned code.
- **Pinned host keys** — SHA-256 fingerprints for GitHub, GitLab, and Codeberg are embedded in `src/hostkey.rs`.  Update them by fetching the official fingerprint pages and running `cargo test` to verify.
- **stdout stays clean** — diagnostic output goes to stderr.  The library deliberately exposes no stdout-touching APIs; output framing is the consumer's concern.
- **Passphrase zeroization** — any `String` holding a passphrase must be wrapped in `Zeroizing<String>`.
- **Exit codes (when consumed via Gitway's CLI-Standard error mapping):**
  - `0` — success
  - `1` — general / unexpected error
  - `2` — usage error (bad arguments, invalid configuration)
  - `3` — not found (no key, unknown host)
  - `4` — permission denied (auth failed, host key mismatch)

## SSH fingerprint rotation procedure

When a hosting provider rotates its host key:

1. Fetch the new fingerprint from the provider's official documentation page.
2. Update the constant in `src/hostkey.rs`.
3. Run `cargo test` to ensure the embedded tests still pass.
4. Open a PR; the CI pipeline validates all targets.  Downstream consumers (Gitway, etc.) bump their `anvil-ssh` pin on next release.

Provider fingerprint pages:

- GitHub: <https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints>
- GitLab: <https://docs.gitlab.com/ee/user/gitlab_com/#ssh-host-keys-fingerprints>
- Codeberg: <https://codeberg.org/Codeberg/Community/issues/1192>

## Security invariants

- `SSH_ASKPASS` must be an absolute path (enforced in `agent::askpass::try_askpass`).
- World-writable `SSH_ASKPASS` programs are rejected on Unix.
- `from_utf8_lossy` is forbidden on passphrase data; use `from_utf8` and reject non-UTF-8 output.
- The raw stdout buffer from `SSH_ASKPASS` is zeroized on every exit path (success, error, and early return).

## Crypto backend

`russh` is configured with `default-features = false` and the feature set `["aws-lc-rs", "flate2", "rsa"]` (see Cargo.toml).  Do not switch the russh backend to `ring` — `aws-lc-rs` provides post-quantum algorithm support that `ring` lacks, and avoids CMake on non-FIPS builds.  On Windows, `nasm` is required for the build (handled in CI).

The `ssh-key` RustCrypto stack (`ed25519-dalek` 2.x, `rsa` 0.9, `p256`/`p384`/`p521`) is used only for keygen and SSHSIG blob formatting.  `PrivateKey` values never cross the boundary between the two stacks.

## Related

- [Spacecraft-Software/Gitway](https://github.com/Spacecraft-Software/gitway) — primary consumer.
- [Gitway PRD v1.0](https://github.com/Spacecraft-Software/gitway/blob/main/Gitway-PRD-v1.0.md) — full v1.0 scope and roadmap.

## Claude Code

Only Claude Code acts on this section; other harnesses can skip it.

### Skills to load

- `spacecraft-rust-guidelines` and `microsoft-rust-guidelines` — before any Rust edit.
