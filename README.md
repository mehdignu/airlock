# Airlock

**Zero-Trust Egress Gateway & OS Sandbox for AI Agents**

Airlock wraps coding assistants (Claude Code, Codex, OpenCode, Cursor) and headless CI agents in a single CLI command so they can use APIs and tools **without ever holding real credentials, bypassing DNS/network rules, or exfiltrating private data**.

```bash
airlock run --policy ./airlock.yaml -- claude
```

## Key Capabilities

- **Ghost Credentials:** Injects fake placeholder tokens (`al_ghost_...`, `sk-ant-alghost-...`) into the agent's environment and swaps them for real secrets in flight only on policy-approved hosts (including HTTP Basic Auth for `git`). Real keys and the ephemeral Root CA private key stay strictly in host RAM (`zeroize` on drop).
- **Dynamic Taint Lockdown (Anti-Lethal-Trifecta):** Symmetric 4-state taint lattice (`CLEAN`, `PRIVATE_ONLY`, `UNTRUSTED_ONLY`, `LOCKED_DOWN`) automatically locks down egress and revokes open non-allowlisted connections/WebSockets the instant private data and untrusted external content mix.
- **Unbypassable OS Containment:**
  - **Linux:** Unprivileged `CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWIPC`, inherited `SCM_RIGHTS` loopback-to-proxy bridge (zero exposed host sockets), `PR_SET_DUMPABLE(0)`, Landlock LSM filesystem confinement, ephemeral session tool caches, and seccomp-bpf filtering.
  - **macOS:** `sandbox-exec` Seatbelt profile restricting outbound network to the exact local proxy port while blocking `mDNSResponder`, LaunchServices, AppleEvents, Pasteboard, and host credential stores.
- **Built for AI Agents:** Zero-buffer SSE/WebSocket streaming, separate LLM vs. external egress budgets, strict remote MCP JSON-RPC inspection, agent-readable JSON `403` block diagnostics, consecutive-deny retry-loop circuit breaker, `--audit` policy discovery, and `--json` structured logs.
- **Verified Rust Architecture:** Pure, `#![forbid(unsafe_code)]`, WASM-ready policy/taint core (`airlock-core`) verified with `proptest` and `cargo-mutants`, paired with timeout-bounded proxy and adversarial E2E scenarios.

## Workspace Layout

- `crates/airlock-core` — Pure deterministic policy, taint lattice, budget, MCP JSON-RPC, anti-SSRF IP validator, and Ghost Credential engine (`#![forbid(unsafe_code)]`).
- `crates/airlock-proxy` — Ephemeral in-memory Root CA and zero-buffer streaming HTTP/HTTPS/WS MITM proxy (`tokio`, `hyper`, `rustls`).
- `crates/airlock-sandbox` — OS-level network, IPC, syscall, and filesystem sandbox (Linux namespaces + Landlock + seccomp; macOS Seatbelt).
- `crates/airlock-cli` — `airlock` single static binary (`run`, `kill`, `init`).

## Quickstart

```bash
# Build
cargo build --release

# Generate a starter policy
./target/release/airlock init --preset claude-code -o airlock.yaml

# Run an agent in observe/audit mode first
./target/release/airlock run --policy ./airlock.yaml --audit -- claude

# Enforce policy
./target/release/airlock run --policy ./airlock.yaml -- claude
```

## Documentation

- [SPEC.md](./SPEC.md) — Formal Safety Invariants (`S1–S12`), Liveness Properties (`L1–L4`), Exit Codes, and Agent `403` Schema.
- [airlock_project_plan.md](./airlock_project_plan.md) — Master Architecture, Threat Model, and Milestone Roadmap.
