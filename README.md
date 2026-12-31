<p align="center">
  <img src="assets/airlock-banner.png" alt="Airlock — Zero-Trust Egress Gateway & OS Sandbox for AI Agents" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/mehdignu/airlock/actions/workflows/ci.yml"><img src="https://github.com/mehdignu/airlock/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/mehdignu/airlock/actions/workflows/security.yml"><img src="https://github.com/mehdignu/airlock/actions/workflows/security.yml/badge.svg" alt="Security & Verification" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/rust-1.85%2B-orange.svg" alt="Rust" />
</p>

# Airlock

**Airlock** is a lightweight, single-binary Rust **Zero-Trust egress gateway and OS sandbox built specifically for AI agents** (Claude Code, Codex, OpenCode, Cursor, and headless CI bots).

Wrap any agent in one command:

```bash
airlock run --policy ./airlock.yaml -- claude
```

Airlock traps the agent **and every subprocess it spawns** (`bash`, `git`, `python`, `curl`, local stdio MCP servers) so the agent can use APIs and tools normally—**without ever holding real secrets, bypassing DNS/network rules, or exfiltrating private data**.

---

## Why Airlock?

Coding and autonomous AI agents routinely run with **your** shell permissions, **your** real API keys, and **unrestricted internet access**. When an agent simultaneously has access to:
1. **Private data & credentials** (local repo, `GITHUB_TOKEN`, internal APIs),
2. **Untrusted external input** (docs, web pages, GitHub issue comments, third-party packages), and
3. **Outbound network access** (`curl`, raw sockets, `dig`, remote MCP tools),

a single prompt injection can silently steal keys or exfiltrate source code. Traditional VPNs, firewalls, and `.env` files operate at the host level—not per agent session.

**Airlock assumes the agent can be prompt-injected at any moment** and enforces hard OS- and L7-proxy boundaries the agent cannot reason its way around.

---

## How It Works

<p align="center">
  <img src="assets/airlock-architecture.png" alt="Airlock Security Architecture — Two-World Isolation between Host Process and Sandboxed Agent" width="100%" />
</p>

### Core Capabilities

| Capability | What It Does |
| :--- | :--- |
| **Ghost Credentials & Clean Env** | Uses an **allowlist-by-default** child environment (blocking unlisted host API keys/tokens automatically), injects fake OS-CSPRNG tokens (`al_ghost_…`) into the agent, and swaps them for real secrets in flight **strictly over HTTPS (TLS)** in headers (and Basic Auth if enabled; URL swapping off by default) on approved hosts. Forces `Accept-Encoding: identity` on secret-bearing hosts, decompresses & scrubs `gzip`/`deflate` responses (failing closed on `br`/`zstd`), scrubs reflected secrets across arbitrary chunk boundaries (`StreamScrubber`), and triggers an instant kill (`exit 190`) on ghost leaks. |
| **Dynamic Taint Lockdown** | Symmetric 4-state taint lattice (`CLEAN`, `PRIVATE_ONLY`, `UNTRUSTED_ONLY`, `LOCKED_DOWN`) defaulting to **`PRIVATE_ONLY`** (fail-closed for local repos). Once private data and untrusted input mix, Airlock locks outbound traffic to an explicit allowlist, revokes existing non-allowlisted connections/WebSockets, and inspects LLM API bodies/headers (`/v1/messages`, `/v1/responses`) to block provider-side outbound side doors (`mcp_servers`, `web_fetch`, `web_search`, remote `mcp`/`server_url` tools, `anthropic-beta: mcp-client`) and unauthenticated `trusted_infra` rules. |
| **Fail-Closed OS Containment** | Refuses to run from `$HOME` or system roots (`exit 126`).<br>**Linux (`>= 6.2`):** Unprivileged `CLONE_NEWUSER \| CLONE_NEWNET \| CLONE_NEWPID \| CLONE_NEWNS \| CLONE_NEWIPC`, inherited `SCM_RIGHTS` proxy bridge, fresh private `/tmp`, `/dev/shm`, `/var/tmp`, **`/dev/pts` (`newinstance` `devpts` hiding all other host terminals)**, and `/proc` mounts, **allowlist-only `$HOME` (`isolate_home: true`)** hiding `~/.claude.json`, `~/.config/gcloud`, `~/.azure`, browser profiles, and personal files while keeping developer toolchains accessible, `.git`/submodule/nested-repo mount-anchoring, full `.claude/` (including `settings.local.json`), `.vscode/`, and active `--policy` file protection, isolated writable agent state (`--agent-state-dir`), fail-closed **Landlock LSM** (ABI v3+ hard-required), symlink-safe permission-resilient post-run quarantine (`exit 194`, while allowing clean fresh top-level `git init`), and **seccomp-bpf** blocking `TIOCSTI`/`TIOCLINUX`, `io_uring`, and new `AF_UNIX` sockets.<br>**macOS (Experimental):** `(deny default)` `sandbox-exec` Seatbelt allowlist with allowlist-only `$HOME` reads, locking egress to `localhost:<exact_proxy_port>` and blocking Keychain (`SecurityServer`), `launchd`, `mDNSResponder`, LaunchServices, AppleEvents, Pasteboard, `.git` renames, nested `.git` creation, `.claude/`, browser profiles, and kernel-level `deny_write` file creation. |
| **Built for AI Agents** | Zero-buffer SSE/WebSocket streaming with active `stream_idle` timeouts, `max_requests: 2000` default budget with separate LLM vs. external egress caps, `silent_deny` for noisy background telemetry, **fail-closed** remote **MCP JSON-RPC** allowlist (`allow_tools: []` denies all tools; unlisted tools default to `UNTRUSTED`; inspects batches, duplicate keys, gzip bodies), structured JSON `403` error guidance (stops retry loops), consecutive-deny circuit breaker (`exit 192`), `--audit` mode (tracking taint/budgets without killing), and `--json` logs. |
| **Hardened L7 Proxy** | Plain HTTP denied by default (`allow_http: true` opt-in still forbids secrets), mandatory TLS inside `CONNECT` (`CONNECT == SNI == Host`), plain-HTTP `URI host == Host` + canonicalized upstream `Host` (no duplicate `Host`), resolve-once anti-SSRF IP validation blocking cloud metadata (`169.254.169.254`, `::ffff:169.254.169.254`, `fd00:ec2::254`), strict path canonicalization (`..`, `%2e`, `%2f` rejected), foreign API key rejection on trusted LLM hosts, and bounded timeouts everywhere. |

---

## Quickstart

### 1. Build from Source

Requires Rust `1.85+` (Edition 2024).
- **Linux:** Kernel `>= 6.2` (Landlock ABI v3+) with unprivileged user namespaces enabled. Older `5.13–6.1` kernels require `--allow-degraded-sandbox`.
- **macOS (Experimental):** Uses a `(deny default)` `sandbox-exec` Seatbelt profile; treated as experimental pending independent external audit.

```bash
git clone https://github.com/mehdignu/airlock.git
cd airlock
cargo build --release
```

The single static binary is written to `./target/release/airlock`.

### 2. Generate a Starter Policy

Run inside a dedicated project directory (Airlock refuses to run directly from `$HOME` or system roots):

```bash
./target/release/airlock init --preset claude-code -o airlock.yaml
```

Available presets: `claude-code`, `codex`, `opencode`. See [airlock.example.yaml](./airlock.example.yaml) and [docs/POLICY_REFERENCE.md](./docs/POLICY_REFERENCE.md) for all options.

> **Note (`claude-code` preset):** The starter preset injects `ANTHROPIC_API_KEY` from `REAL_ANTHROPIC_API_KEY` (API-key authentication), rather than interactive Claude.ai browser OAuth login.

### 3. Discover Traffic in Audit Mode (Optional)

```bash
export REAL_ANTHROPIC_API_KEY="sk-ant-..."
export REAL_GITHUB_TOKEN="ghp_..."

./target/release/airlock run --policy ./airlock.yaml --audit -- claude
```

`--audit` advances session taint (`LOCKED_DOWN`) and request/egress budgets without killing so `AUDIT_WOULD_DENY` accurately previews what enforcement would block, while keeping Ghost Token leaks, plain-HTTP secret transmission, identity mismatches, and anti-SSRF hard-blocked.

### 4. Enforce Zero-Trust Mode

```bash
./target/release/airlock run --policy ./airlock.yaml -- claude
```

Need machine-readable logs for CI or an orchestrator agent? Add `--json`:

```bash
./target/release/airlock run --policy ./airlock.yaml --json -- <agent-cmd>
```

Emergency stop a running session from another terminal:

```bash
./target/release/airlock kill <session_id>
```

---

## Exit Codes (For CI & Orchestrators)

| Code | Meaning |
| :--- | :--- |
| `0` | Wrapped agent exited cleanly (`0`) |
| `126` | Policy parse/validation error or invalid CLI configuration |
| `127` | Target command failed to spawn |
| `129` / `130` / `131` / `143` | Terminated by `SIGHUP` / `SIGINT` / `SIGQUIT` / `SIGTERM` or `airlock kill` |
| `190` | Killed by Airlock: **Ghost Credential leak detected** |
| `191` | Killed by Airlock: **Autonomy budget exceeded** |
| `192` | Killed by Airlock: **Retry-loop circuit breaker tripped** |
| `193` | Killed by Airlock: **CONNECT/SNI/Host identity mismatch** |
| `194` | Security violation on exit: **Newly created `deny_write` persistence file quarantined** |

---

## Verification & Quality Guarantees

Airlock separates a pure, deterministic, `#![forbid(unsafe_code)]`, WASM-ready core (`airlock-core`) from the streaming proxy (`airlock-proxy`) and OS sandbox (`airlock-sandbox`):

```bash
# Run unit tests, proptest invariant suites, proxy MITM tests, and real Linux sandbox E2E tests
cargo test --workspace

# Run clippy & formatting gates
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Run mutation testing on core security modules
cargo mutants -p airlock-core --file crates/airlock-core/src/taint.rs \
  --file crates/airlock-core/src/budget.rs --file crates/airlock-core/src/engine.rs
```

---

## Documentation

- [SPEC.md](./SPEC.md) — Security Invariants (`S1–S11`), Liveness Properties (`L1–L3`), Exit Codes, and `403` Schema.
- [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) — Deep dive into the sandbox, `SCM_RIGHTS` bridge, MITM proxy, taint lattice, and MCP inspection.
- [docs/POLICY_REFERENCE.md](./docs/POLICY_REFERENCE.md) — Complete `airlock.yaml` schema, presets, and CLI reference.
- [SECURITY.md](./SECURITY.md) — Threat model, security boundaries, and vulnerability reporting.
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Development setup and PR verification checklist.

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
