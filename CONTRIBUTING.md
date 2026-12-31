# Contributing to Airlock

Contributions are welcome! Because Airlock is a security boundary, every pull request must preserve the invariants in [SPEC.md](./SPEC.md) and pass the full verification suite.

## Development Setup

Requirements:
- Rust `1.85+` (Edition 2024) with `rustfmt` and `clippy`
- On Linux: kernel `>= 6.2` (Landlock LSM ABI v3+; older `5.13–6.1` kernels require `--allow-degraded-sandbox`) with unprivileged user namespaces enabled (`sysctl kernel.unprivileged_userns_clone=1`; on Ubuntu 24.04+, `kernel.apparmor_restrict_unprivileged_userns=0` for local E2E tests)
- Optional verification tools: `cargo-mutants`, `cargo-deny`, `cargo-audit`

## Running Verification Locally

```bash
# Formatting & strict Clippy lints
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Unit tests, proptest invariants, proxy integration tests, and Linux sandbox E2E tests
cargo test --workspace

# Rustdoc check
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# WASM portability check for airlock-core
rustup target add wasm32-unknown-unknown
cargo check -p airlock-core --target wasm32-unknown-unknown

# Mutation testing on security-critical policy, taint, and budget logic
cargo mutants -p airlock-core -j 4 \
  --file crates/airlock-core/src/taint.rs \
  --file crates/airlock-core/src/budget.rs \
  --file crates/airlock-core/src/engine.rs
```

## Engineering Guidelines

1. **Update `SPEC.md` first** whenever changing a safety invariant, timeout bound, taint rule, or exit code.
2. **Keep `airlock-core` pure:** `#![forbid(unsafe_code)]`, zero I/O, zero ambient wall-clock calls, zero ambient RNG. Pass entropy and timestamps explicitly.
3. **Never log real secrets or write private keys to disk:** Wrap sensitive host values in `ZeroizeOnDrop` and test redaction explicitly.
4. **Test failure and liveness paths:** Every new policy rule or proxy feature should include adversarial tests (bypass attempts, malformed inputs, and timeout/cancellation checks).
5. **No real credentials in commits:** Gitleaks runs in CI on full git history; use synthetic `al_ghost_*` / `ghp_REAL_*` placeholders in tests.
