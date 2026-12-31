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

This boundary provides two main advantages:
1. **High-assurance testing:** `proptest` and `cargo-mutants` run directly on `evaluate()` without mocking sockets or OS state.
2. **Clean zero-I/O portability:** Compiles cleanly to both native targets and `wasm32-unknown-unknown` with zero ambient I/O, clock, or RNG access.

### Modules
- **`taint.rs`** — Symmetric 4-state monotonic lattice (`Clean`, `PrivateOnly`, `UntrustedOnly`, `LockedDown`) derived from `(private_loaded, untrusted_seen)`, defaulting to `PrivateOnly` for local workspaces.
- **`budget.rs`** — Saturating counters (`max_requests: 2000` default) separating external egress bytes from trusted LLM context traffic, plus a consecutive-deny retry-loop circuit breaker.
- **`ip.rs`** — Anti-SSRF validator unmapping IPv4-mapped IPv6 (`::ffff:169.254.169.254`) and NAT64 (`64:ff9b::/96`), always denying link-local / cloud metadata ranges (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`).
- **`path.rs`** — Host normalization and strict RFC 3986 path canonicalization rejecting `..`, `.`, `%2e`, `%2f`, `\`, `%5c`, `\0`, and control bytes before prefix/suffix matching on segment boundaries.
- **`mcp.rs`** — Fail-closed MCP JSON-RPC 2.0 allowlist parser (`allow_tools: []` denies all `tools/call`; omitted `taint_tools_as_untrusted` defaults to `UNTRUSTED`), rejecting duplicate JSON object keys at any nesting depth, inspecting every element of JSON-RPC batch arrays, and covering `tools/call`, `resources/read`, `prompts/get`, and `sampling/createMessage`.
- **`llm.rs`** — Fail-closed LLM API request inspector (`trusted_infra` `/v1/messages`, `/v1/responses`) sharing duplicate-key-safe JSON parsing to block server-side outbound side doors (`mcp_servers`, `web_fetch*`, `web_search*`, remote `mcp`/`server_url` tools, `anthropic-beta: mcp-client`/`web-fetch`).
- **`secret.rs`** — `ZeroizeOnDrop` host-RAM vault, fork-safe Ghost Token generator (taking explicit OS CSPRNG bytes), header/Basic Auth swapper (`allow_url_swap: false` by default), raw/URL/Base64/hex leak detector, foreign-credential detector, and chunk-boundary-safe `StreamScrubber`.

---

## 2. Streaming MITM Proxy (`airlock-proxy`)

`airlock-proxy` enforces `#![forbid(unsafe_code)]` and runs strictly in the **host** process:

- **Ephemeral Root CA (`ca.rs`):** Mints a fresh ECDSA P-256 Root CA per session in host RAM with RFC 5280 `SubjectKeyIdentifier` / `AuthorityKeyIdentifier` and `KeyUsage` extensions (compatible with strict OpenSSL 3.5 / Python 3.13 verification). Only the public certificate bundle (`0600`, combining system roots + Airlock CA) is written to a temporary file removed on `Drop`. Per-host leaf certs are cached in a bounded 256-entry LRU cache.
- **Per-session authentication:** Every outer HTTP request and `CONNECT` tunnel must present the per-session `Proxy-Authorization` credential; the header is stripped before forwarding upstream.
- **TLS-only secrets, plain-HTTP default deny & identity binding:** Plain HTTP is denied by default (`INSECURE_TRANSPORT`) unless a rule sets `allow_http: true`, and Ghost Credentials are **never** swapped over plain HTTP (`!use_tls`) or in URLs by default (`allow_url_swap: false`). `CONNECT` only permits configured ports (default `443`), always terminates TLS via `LazyConfigAcceptor` (no blind passthrough), and verifies `CONNECT host == TLS SNI == inner HTTP Host`; plain HTTP verifies `URI host == Host` and rejects duplicate `Host` headers. Forwarded upstream requests always overwrite `Host` with the canonical validated host. Any identity mismatch triggers `IdentityMismatch` and kills the session (`exit 193`).
- **Resolve-once anti-SSRF dialer (`ssrf.rs`):** Resolves DNS once with a bounded timeout, fails closed if *any* returned A/AAAA record violates `validate_upstream_ip`, and connects directly to the validated `SocketAddr`.
- **Zero-buffer streaming, compressed/split secret scrubbing, idle timeouts & active revocation:** On secret-bearing hosts, `airlock-proxy` forces `Accept-Encoding: identity` upstream, streams `gzip`/`deflate` responses through incremental decompression (failing closed `502` on opaque encodings like `br`/`zstd`), and scrubs reflected secrets across arbitrary chunk boundaries via `StreamScrubber` (emitting non-matching SSE chunks with zero added delay, stripping `Alt-Svc` and `Content-Length`). Configured `stream_idle` timeouts are enforced on streaming request bodies, streaming response bodies, and WebSocket splice loops. Entering `LOCKED_DOWN` immediately cancels active connections/WebSockets to non-allowlisted hosts via per-connection `CancellationToken`s. `--audit` mode advances session taint and budget counters without killing so `AUDIT_WOULD_DENY` accurately previews real enforcement.

---

## 3. OS Sandbox (`airlock-sandbox`)

Before launching either sandbox backend, `airlock run` refuses (`exit 126`) to execute when the workspace is `$HOME`, `/`, `/tmp`, `/private/tmp`, `/etc`, `/usr`, `/var`, `/bin`, `/sbin`, `/home`, or `/Users`.

### Linux (`>= 6.2`, Unprivileged Namespaces + `SCM_RIGHTS` + Landlock + Seccomp)

To avoid calling `unshare()` inside a multi-threaded Tokio process, `airlock run` spawns a single-threaded self-reexec helper (`airlock __sandbox-init`) receiving its JSON `SandboxSpec` over an anonymous pipe fd (keeping tokens out of `argv`/env) and an inherited `SOCK_SEQPACKET` `SCM_RIGHTS` fd:

1. **Host hardening:** The host `airlock` process sets `PR_SET_DUMPABLE(0)` so same-UID children cannot `ptrace` or inspect `/proc/<airlock_pid>/mem`.
2. **Namespaces:** `__sandbox-init` calls `unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWIPC)`, maps the current UID/GID 1:1, and forks into **PID 1** of the new PID namespace (with `PR_SET_PDEATHSIG(SIGKILL)` so the kernel atomically reaps the entire subtree—even `setsid()` children—if Airlock kills or exits).
3. **Mount isolation (fail-closed):** Remounts `/` private, replaces host `/tmp`, `/dev/shm`, and `/var/tmp` with fresh private `tmpfs` mounts (preserving only `workspace_dir` and optional `agent_state_dir` if under `/tmp`, plus `session_tmp_dir` and the public CA bundle), mounts a fresh private **`devpts` (`newinstance`) on `/dev/pts`** and bind-mounts `/dev/pts/ptmx` over `/dev/ptmx` (hiding ALL other host terminals while keeping inherited stdio, `/dev/tty`, and in-sandbox `openpty()` working), mounts a fresh `/proc` showing only the isolated PID namespace, replaces `$HOME` with an **allowlist-only `tmpfs`** (`isolate_home: true`, exposing only `workspace_dir`, `agent_state_dir`, user toolchains, safe `$PATH` entries, and `allow_read`, hiding `~/.claude.json`, `~/.config/gcloud`, `~/.azure`, browser profiles, and personal files), overmounts sensitive host IPC sockets and defense-in-depth `deny_read` targets + the **active `--policy` file** with empty `mode=0000` read-only `tmpfs` or `/dev/null`, anchors existing `deny_write` parent directories (`.git`, `.vscode`, `.claude`, and parents of pre-existing nested `.git` repos & `.git/modules`) as read-write self-bind-mounts, and read-only bind-mounts existing `.git/config`, `.git/hooks`, `.gitmodules`, nested `.git` configs/hooks, `.vscode/`, `.claude/`, and workspace auto-exec configs. Post-run cleanup quarantines newly created `deny_write` entries (`exit 194`, including on `SIGHUP`) while permitting clean fresh top-level `git init`.
4. **Zero-socket loopback bridge:** PID 1 brings up `lo` via `SIOCSIFFLAGS`, binds `127.0.0.1:0`, and bridges accepted TCP streams to host `airlock-proxy` by passing fresh `socketpair` fds over the inherited `SCM_RIGHTS` channel. No host Unix socket file exists on disk.
5. **Agent containment (PID 2):** Before `execvp`, PID 2 closes bridge fds, sets `PR_SET_NO_NEW_PRIVS(1)`, applies **Landlock LSM** (hard-requiring at least **ABI v3 / Linux 6.2+** for `WriteFile` + `Refer` + `Truncate` unless `--allow-degraded-sandbox` is passed, granting `/dev/pts` + `/dev/ptmx` write access *only* when private `devpts` succeeded, and printing an explicit warning on `PartiallyEnforced`), redirects tool caches & agent state into the ephemeral temp dir (or optional `agent_state_dir`), applies a **seccomp-bpf** filter blocking `ptrace`, `process_vm_*`, `bpf`, `keyctl`, `userfaultfd`, mount/namespace syscalls, `io_uring_setup`/`io_uring_enter`/`io_uring_register`, `TIOCSTI`/`TIOCLINUX` terminal injection ioctls (32-bit `Dword`), and `socket(AF_UNIX, ...)` by default (while keeping `socketpair` allowed), and constructs an **allowlist-by-default** child environment.

### macOS (Experimental — `(deny default)` `sandbox-exec` Seatbelt)

Generates a **`(deny default)`** Seatbelt allowlist profile (`macos.rs`) that permits only minimal process execution, dyld executable mapping, sysctl reads, OS/runtime reads with **allowlist-only `$HOME` reads** (`isolate_home: true`), writes confined to canonicalized workspace + session temp + `agent_state_dir`, outbound TCP strictly to `localhost:<exact_proxy_port>`, and minimal `libSystem` Mach lookups (`com.apple.system.logger`, `com.apple.system.notification_center`, `com.apple.system.opendirectoryd.libinfo`, `com.apple.system.DirectoryService.libinfo_v1`). Keychain (`SecurityServer`), `launchd`, `mDNSResponder`, LaunchServices, AppleEvents, and Pasteboard are denied by default. It also blocks renaming `.git` / `deny_write` parent dirs (`file-write-unlink`), blocks creating/modifying nested `.git` repos and submodule `.git/modules/**/config|hooks` via regex, blocks writes and creation of `.git/config`/`.gitmodules`/`.envrc`/`.mcp.json`/`.vscode/`/`.claude/` at the kernel level, and denies reads of the active policy file, `~/Library/Keychains`, Safari/Chrome/Chromium/Brave/Firefox profiles, `~/.ssh`, `~/.aws`, `~/.claude.json`, `~/.config/gcloud`, `~/.azure`, and saved logins. Verified by live `sandbox-exec` E2E tests (`macos_e2e.rs`) in macOS CI, and labeled **Experimental** pending an independent external audit.

---

## 4. Verification Pyramid

Airlock verifies both **safety** (in the pure core) and **liveness/containment** (in the proxy & OS sandbox):

1. **Static guarantees:** `#![forbid(unsafe_code)]` in `airlock-core` and `airlock-proxy`, `cargo clippy -- -D warnings`, `cargo-deny`, and `cargo-audit`.
2. **Property testing (`proptest`):** Randomized multi-step request traces verifying `S1–S5`, `S7–S10`, including TLS-only secret enforcement.
3. **Mutation testing (`cargo-mutants`):** Automated mutation sweeps on `taint.rs`, `budget.rs`, and `engine.rs` catching logic regressions.
4. **Real proxy MITM integration tests:** Real TLS MITM Ghost Swap, plain-HTTP default deny & Host-mismatch kills, HTTPS SNI/Host mismatch kills, zero-buffer SSE streaming, stalled-stream `stream_idle` abort, `--audit` taint/budget tracking, gzip MCP batch smuggling, SSRF metadata blocking, and response scrubbing.
5. **Adversarial OS sandbox E2E tests (Linux & macOS):** Real child processes executing inside Linux namespaces/Landlock/seccomp (`adversarial_e2e.rs`) and macOS `(deny default)` Seatbelt (`macos_e2e.rs`) testing real HTTPS MITM Ghost Swap, plain-HTTP Ghost denial, raw TCP/UDP DNS leaks, host `/tmp` tmux & Unix socket escapes, unlisted host env secret leaks, outside-workspace writes, `$HOME` refusal, custom `--policy` file masking, `.git/config` edits, fresh `git init` vs. `.claude/settings.local.json`/`.envrc`/`.mcp.json` persistence attacks, `chmod 0000`/`0500` cleanup evasion, `~/.ssh`/saved-login reads, `/proc` snooping, `ptrace`, and `setsid()` kill-switch escapes.
