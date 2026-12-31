# Airlock Architecture

<p align="center">
  <img src="../assets/airlock-architecture.png" alt="Airlock Security Architecture — Two-World Isolation" width="100%" />
</p>

Airlock splits cleanly into four Rust crates with a strict trust boundary between a **pure, deterministic policy core** and a **timeout-bounded I/O & OS sandbox layer**.

```text
crates/
├── airlock-core     # Pure, `#![forbid(unsafe_code)]`, zero-I/O, WASM-ready brain
├── airlock-proxy    # `#![forbid(unsafe_code)]` Tokio/Hyper/Rustls MITM proxy + ephemeral CA
├── airlock-sandbox  # OS containment: Linux namespaces/Landlock/seccomp + macOS Seatbelt
└── airlock-cli      # Single static binary (`airlock run`, `kill`, `init`, `__sandbox-init`)
```

---

## 1. Pure Core (`airlock-core`)

`airlock-core` enforces `#![forbid(unsafe_code)]` and performs zero filesystem, network, clock, or ambient RNG operations. Every security decision reduces to a pure function:

```rust
evaluate(session: &AgentSession, policy: &PolicyConfig, req: &RequestMetadata) -> EvaluationOutcome
```

This boundary provides three advantages:
1. **High-assurance testing:** `proptest`, `cargo-mutants`, and formal verification harnesses run directly on `evaluate()` without mocking sockets or OS state.
2. **Single source of truth:** Compiles cleanly to both native targets and `wasm32-unknown-unknown` (for remote Cloudflare Durable Object control planes).
3. **Zero policy drift:** Local enforcement and cloud control planes evaluate identical logic.

### Modules
- **`taint.rs`** — Symmetric 4-state monotonic lattice (`Clean`, `PrivateOnly`, `UntrustedOnly`, `LockedDown`) derived from `(private_loaded, untrusted_seen)`.
- **`budget.rs`** — Saturating counters separating external egress bytes from trusted LLM context traffic, plus a consecutive-deny retry-loop circuit breaker.
- **`ip.rs`** — Anti-SSRF validator unmapping IPv4-mapped IPv6 (`::ffff:169.254.169.254`) and NAT64 (`64:ff9b::/96`), always denying link-local / cloud metadata ranges (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`).
- **`path.rs`** — Host normalization and strict RFC 3986 path canonicalization rejecting `..`, `.`, `%2e`, `%2f`, `\`, `%5c`, `\0`, and control bytes before prefix matching on segment boundaries.
- **`mcp.rs`** — Fail-closed MCP JSON-RPC 2.0 parser rejecting duplicate JSON object keys at any nesting depth, inspecting every element of JSON-RPC batch arrays, and covering `tools/call`, `resources/read`, `prompts/get`, and `sampling/createMessage`.
- **`secret.rs`** — `ZeroizeOnDrop` host-RAM vault, fork-safe Ghost Token generator (taking explicit OS CSPRNG bytes), Basic Auth Base64 swapper for `git`, raw/URL/Base64/hex leak detector, foreign-credential detector, and response scrubber.

---

## 2. Streaming MITM Proxy (`airlock-proxy`)

`airlock-proxy` enforces `#![forbid(unsafe_code)]` and runs strictly in the **host** process:

- **Ephemeral Root CA (`ca.rs`):** Mints a fresh ECDSA P-256 Root CA per session in host RAM. Only the public certificate bundle (`0600`, combining system roots + Airlock CA) is written to a temporary file removed on `Drop`. Per-host leaf certs are cached in a bounded 256-entry LRU cache.
- **Per-session authentication:** Every outer HTTP request and `CONNECT` tunnel must present the per-session `Proxy-Authorization` credential; the header is stripped before forwarding upstream.
- **Mandatory TLS & identity binding:** `CONNECT` only permits configured ports (default `443`), always terminates TLS via `LazyConfigAcceptor` (no blind passthrough), and verifies `CONNECT host == TLS SNI == inner HTTP Host`. Any mismatch triggers `IdentityMismatch` and kills the session (`exit 193`).
- **Resolve-once anti-SSRF dialer (`ssrf.rs`):** Resolves DNS once with a bounded timeout, fails closed if *any* returned A/AAAA record violates `validate_upstream_ip`, and connects directly to the validated `SocketAddr`.
- **Zero-buffer streaming & active revocation:** Upstream responses stream chunk-by-chunk with `Alt-Svc` stripped and reflected real secrets scrubbed in flight (`Content-Length` is removed when scrubbing is active so Hyper switches cleanly to chunked transfer encoding). Entering `LOCKED_DOWN` immediately cancels active connections/WebSockets to non-allowlisted hosts via per-connection `CancellationToken`s.

---

## 3. OS Sandbox (`airlock-sandbox`)

### Linux (Unprivileged Namespaces + `SCM_RIGHTS` + Landlock + Seccomp)

To avoid calling `unshare()` inside a multi-threaded Tokio process, `airlock run` spawns a single-threaded self-reexec helper (`airlock __sandbox-init`) receiving its JSON `SandboxSpec` over an anonymous pipe fd (keeping tokens out of `argv`/env) and an inherited `SOCK_SEQPACKET` `SCM_RIGHTS` fd:

1. **Host hardening:** The host `airlock` process sets `PR_SET_DUMPABLE(0)` so same-UID children cannot `ptrace` or inspect `/proc/<airlock_pid>/mem`.
2. **Namespaces:** `__sandbox-init` calls `unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWIPC)`, maps the current UID/GID 1:1, and forks into **PID 1** of the new PID namespace (with `PR_SET_PDEATHSIG(SIGKILL)` so the kernel atomically reaps the entire subtree—even `setsid()` children—if Airlock kills or exits).
3. **Mount isolation (fail-closed):** Remounts `/` private, replaces host `/tmp`, `/dev/shm`, and `/var/tmp` with fresh private `tmpfs` mounts (preserving only `workspace_dir` and optional `agent_state_dir` if under `/tmp`, plus `session_tmp_dir` and the public CA bundle—eliminating host `tmux`, X11, `ssh-agent`, and VS Code IPC sockets), mounts a fresh `/proc` showing only the isolated PID namespace, overmounts sensitive host IPC sockets (`/var/run/docker.sock`, `/run/podman`, `/run/containerd`, `/run/user/<uid>`, `~/.1password`, `~/.docker/desktop`, `~/.colima`, `~/.orbstack`, `/run/systemd/resolve`, D-Bus) and credential/login stores (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`, `~/.config/gh`, `~/.claude/.credentials.json`, `~/.codex/auth.json`, `~/.npmrc`, `~/.git-credentials`, `~/.docker/config.json`, `~/.pypirc`, `~/.cargo/credentials*`, `airlock.yaml`) with empty `mode=0000` read-only `tmpfs` or `/dev/null`, anchors existing `deny_write` parent directories (`.git`, `.vscode`, `.claude`, and parents of pre-existing nested `.git` repos & `.git/modules`) as read-write self-bind-mounts (blocking `rename(".git", ".git.old")` with `EBUSY` while normal `git` operations keep working), and read-only bind-mounts existing `.git/config`, `.git/hooks`, `.gitmodules`, nested `.git` configs/hooks, and workspace auto-exec configs (preserving locked mount flags via `statvfs`). Any previously non-existent `deny_write` regular file is moved to a `0700` quarantine dir and any newly created directory (such as a nested `sub/.git` repo) is **renamed in place** (`.git.airlock-quarantined-<session_id>`, preserving 100% of git history) before `airlock run` exits (`exit 194`), including on `SIGHUP`, `SIGINT`, `SIGQUIT`, and `SIGTERM`, using strict component-by-component `lstat` checks that never follow symlinks outside the workspace, temporarily restoring owner `u+rwx` on `chmod 0000`/`0500` workspace folders, and explicitly alerting if any path still cannot be read or quarantined.
4. **Zero-socket loopback bridge:** PID 1 brings up `lo` via `SIOCSIFFLAGS`, binds `127.0.0.1:0`, and bridges accepted TCP streams to host `airlock-proxy` by passing fresh `socketpair` fds over the inherited `SCM_RIGHTS` channel. No host Unix socket file exists on disk.
5. **Agent containment (PID 2):** Before `execvp`, PID 2 closes bridge fds, sets `PR_SET_NO_NEW_PRIVS(1)`, applies **Landlock LSM** (hard-requiring at least **ABI v3** for `WriteFile` + `Refer` + `Truncate` unless `--allow-degraded-sandbox` is passed, opportunistically enabling **ABI v6** `IoctlDev` + abstract-socket/signal scoping, and printing an explicit warning on `PartiallyEnforced`), redirects `CARGO_HOME`/`NPM_CONFIG_CACHE`/`PIP_CACHE_DIR`/`TMPDIR`/`XDG_CACHE_HOME`/`XDG_STATE_HOME`/`XDG_DATA_HOME`/`CLAUDE_CONFIG_DIR`/`CODEX_HOME` into the ephemeral temp dir, applies a **seccomp-bpf** filter blocking `ptrace`, `process_vm_*`, `bpf`, `keyctl`, `userfaultfd`, mount/namespace syscalls, `io_uring_setup`/`io_uring_enter`/`io_uring_register`, `TIOCSTI`/`TIOCLINUX` terminal injection ioctls (32-bit `Dword`), and `socket(AF_UNIX, ...)` by default (while keeping `socketpair` allowed), and constructs an **allowlist-by-default** child environment (stripping all unlisted host secrets and dangerous IPC/loader vars).

### macOS (`sandbox-exec` Seatbelt)

Generates a Seatbelt profile (`macos.rs`) that denies all IPv4/IPv6/Unix network traffic except TCP outbound to `localhost:<exact_proxy_port>`, blocks Mach IPC to `mDNSResponder`, LaunchServices (`open`), AppleEvents (`osascript`), and Pasteboard, confines writes to canonicalized workspace + session temp dir, blocks renaming `.git` / `deny_write` parent dirs (`file-write-unlink`), blocks creating/modifying nested `.git` repos and submodule `.git/modules/**/config|hooks` via regex, blocks writes and creation of `.git/config`/`.gitmodules`/`.envrc`/`.mcp.json`/auto-exec files at the kernel level, and denies reads of `airlock.yaml`, `~/.ssh`, `~/.aws`, etc. Verified by live `sandbox-exec` E2E tests (`macos_e2e.rs`) in macOS CI.

---

## 4. Verification Pyramid

Airlock verifies both **safety** (in the pure core) and **liveness/containment** (in the proxy & OS sandbox):

1. **Static guarantees:** `#![forbid(unsafe_code)]` in `airlock-core` and `airlock-proxy`, `cargo clippy -- -D warnings`, `cargo-deny`, and `cargo-audit`.
2. **Property testing (`proptest`):** Randomized multi-step request traces proving `S1–S5`, `S7–S10`.
3. **Mutation testing (`cargo-mutants`):** Automated mutation sweeps on `taint.rs`, `budget.rs`, and `engine.rs` catching logic regressions.
4. **Real proxy MITM integration tests:** HTTPS MITM, SNI/Host mismatch kills, zero-buffer SSE streaming, gzip MCP batch smuggling, SSRF metadata blocking, and response scrubbing.
5. **Adversarial OS sandbox E2E tests (Linux & macOS):** Real child processes executing inside Linux namespaces/Landlock/seccomp (`adversarial_e2e.rs`) and macOS `sandbox-exec` Seatbelt (`macos_e2e.rs`) attempting raw TCP/UDP DNS leaks, host `/tmp` tmux & abstract Unix socket escapes, unlisted host env secret leaks, outside-workspace writes, `.git/config` edits, newly created `.envrc`/`.mcp.json` persistence attacks, `~/.ssh` reads, `/proc` snooping, `ptrace`, and `setsid()` kill-switch escapes.
