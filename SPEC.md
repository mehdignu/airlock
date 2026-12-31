# Airlock Security Invariants & Design Specification (`SPEC.md`)

This document is the prose design specification defining the **Safety Invariants**, **Liveness / Timeousness Properties**, **Environment Assumptions**, **CLI Exit Codes**, and **Agent-Readable Error Schema** for Airlock.

Every change to `airlock-core`, `airlock-proxy`, `airlock-sandbox`, or `airlock-cli` must preserve these invariants and update this specification when behavior changes.

---

## 1. Safety Invariants ("Something Bad Never Happens")

### S1 — Zero Secret Leakage
- A real secret value MUST NEVER be transmitted to any host outside its configured `allowed_hosts`.
- A real secret value MUST NEVER be transmitted or swapped over plain HTTP (`!use_tls`). Any plain-HTTP request carrying a Ghost Credential MUST be hard-denied with `DenyCode::InsecureTransport` (even if the rule sets `allow_http: true` or `--audit` mode is enabled).
- Ghost Credential swapping is header-only (and HTTP Basic Auth if `allow_basic_auth: true`) by default; URL/query-string swapping is disabled unless a secret rule explicitly sets `allow_url_swap: true`.
- Real secret values MUST NEVER appear in child process environments, CLI stdout/stderr, `--json` audit streams, HTTP `403` bodies, or files on disk.
- Child environments use an **allowlist-by-default** model: only safe baseline locale/terminal/toolchain variables plus variables explicitly listed in `env.passthrough` (excluding dangerous host IPC/loader vars and secret source vars) are forwarded to the child process.
- Real secret values and the ephemeral Root CA private key MUST be held only in host RAM and zeroized on drop (`zeroize`).
- On any secret-bearing host, `airlock-proxy` forces `Accept-Encoding: identity` upstream, streams responses through a chunk-boundary-safe `StreamScrubber` (catching raw, URL-encoded upper/lower, Base64 std/URL, and hex encodings even when split 1 byte per chunk across frames), transparently decompresses and scrubs `gzip`/`deflate` responses if an upstream still compresses, and fails closed (`502`) on opaque unsupported `Content-Encoding` (e.g. `br`/`zstd`). Response headers and `Location` redirects are likewise scrubbed before reaching the sandboxed child.
- Any request carrying a ghost token (raw, URL-encoded, Base64, Basic Auth, or hex-encoded) to a host NOT in `allowed_hosts` MUST immediately return `Deny { code: GhostTokenLeak, trigger_kill: true }`.

### S2 — Monotonic Taint Lattice
- Session taint is defined by two flags `(private_loaded, untrusted_seen)` forming a symmetric 4-state lattice:
  - `(false, false) => Clean`
  - `(true,  false) => PrivateOnly`
  - `(false, true)  => UntrustedOnly`
  - `(true,  true)  => LockedDown`
- Because coding agents run inside local workspaces that may already hold private source code or configuration before any network request is made, `PolicyConfig::initial_taint` defaults to **`PrivateOnly`** (fail-closed) unless explicitly overridden to `Clean`.
- Without an explicit host-authenticated override, `private_loaded` and `untrusted_seen` are strictly monotonic (`false -> true` only). Once both are `true`, `taint_state` MUST equal `LockedDown`.

### S3 — Lockdown Containment
- Whenever `session.taint_state == LockedDown` (or a request's own taint transition enters `LockedDown`), `evaluate()` MUST NOT return `Allow` unless the request matches an explicit entry in `rules.on_lockdown.allow` (host, canonical path prefix, HTTP method, and—if applicable—MCP tool policy).

### S4 — Kill & Budget Finality
- Once `session.killed == true`, `evaluate()` MUST ALWAYS return `Deny { code: SessionKilled, .. }`.
- Once `used_requests >= max_requests`, external/LLM egress exceeds its configured byte cap, or `consecutive_denies >= max_consecutive_denies`, `evaluate()` MUST return `Deny { trigger_kill: true, .. }` and set `next_session.killed = true`.

### S5 — Fork-Safe Cryptographic Entropy
- Session IDs, per-session proxy authentication tokens, and ghost credential suffixes MUST be generated exclusively from the OS CSPRNG (`getrandom` / `OsRng`), never a userspace PRNG that can duplicate state across `fork()`.

### S6 — Sandbox Network & Host Process Isolation
- Inside the OS sandbox, no child or descendant process may open direct outbound TCP/UDP/ICMP/IPv6 connections, query external DNS (`dig`, `getaddrinfo`, `mDNSResponder`, `systemd-resolved`), reach non-proxy localhost ports, read the ephemeral CA private key, read host `/proc/<airlock_pid>/*`, or connect to the host-only Airlock control socket.
- The host `airlock` process sets `PR_SET_DUMPABLE(0)` on Linux to block same-UID `ptrace` and `/proc` memory inspection.
- Every request to the local proxy MUST authenticate with the per-session `Proxy-Authorization` credential.

### S7 — Anti-SSRF & DNS Rebinding Protection
- `airlock-proxy` resolves DNS **once** per upstream dial, canonicalizes every resolved IP (unmapping IPv4-mapped IPv6 addresses such as `::ffff:169.254.169.254` and `::ffff:127.0.0.1`), validates the IP against the SSRF blocklist, and connects directly to the validated `SocketAddr`.
- Loopback (`127.0.0.0/8`, `::1`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), private RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), unspecified (`0.0.0.0`, `::`), multicast, and broadcast addresses are DENIED unless the matching rule explicitly sets `allow_private_ip: true`.

### S8 — Canonical Framing, Transport Security, MCP Strictness & Identity Binding
- Plain HTTP (`!use_tls`) is DENIED by default (`DenyCode::InsecureTransport`) unless the matched host or MCP rule explicitly sets `allow_http: true` (and even then, Ghost Credentials are NEVER swapped over plain HTTP; see `S1`).
- For plain HTTP requests:
  - Duplicate `Host` headers are forbidden, and the request URI authority host MUST exactly equal the `Host` header (case-insensitive, normalized); any mismatch returns `Deny { code: IdentityMismatch, trigger_kill: true }`.
  - Forwarded upstream requests always overwrite `Host` with the canonical validated host.
- For HTTPS `CONNECT` tunnels:
  - Only explicitly permitted ports (default `443`) are allowed.
  - TLS termination inside `CONNECT` is mandatory; blind non-TLS TCP passthrough is forbidden.
  - Duplicate `Host` headers are forbidden, and `CONNECT` authority hostname MUST exactly equal the TLS ClientHello SNI AND the inner HTTP `Host` header (case-insensitive, normalized); any mismatch returns `Deny { code: IdentityMismatch, trigger_kill: true }`.
- Request paths MUST be canonicalized and validated before rule matching: any path containing `..`, `%2e`, `%2f`, `\`, `%5c`, `\0`, `%00`, or control characters, or not starting with `/`, is rejected with `Deny { code: InvalidPath, .. }`.
- On configured `trusted_infra` LLM API endpoints (`POST`/`PUT`/`PATCH`, e.g. `/v1/messages`, `/v1/responses`):
  - `PolicyConfig::validate()` requires every `trusted_infra` rule to pin a Ghost Credential via `require_secret` whose secret rule has `reject_foreign_credentials: true` and covers the host (unless `allow_unauthenticated: true` is explicitly set), preventing attacker-supplied API keys.
  - Unless `allow_server_side_tools: true` is set (and **always** under `LOCKED_DOWN`), Airlock inspects decompressed JSON request bodies (fail-closed on duplicate keys, unsupported `Content-Encoding`, or bodies `> 32 MiB`) and `anthropic-beta` headers to block provider-side outbound side doors (`mcp_servers`, `web_fetch*`, `web_search*`, remote `mcp`/`server_url`/`connector_id` tools, `url_context*`, `anthropic-beta: mcp-client`/`web-fetch` -> `DenyCode::LlmSideDoorBlocked`), while allowing normal client-side tool schemas (`Bash`, `custom`, `function`, `text_editor_*`).
- On configured MCP endpoints:
  - Inspection fails closed on unparseable JSON-RPC, duplicate JSON object keys, unsupported `Content-Encoding`, or decompressed bodies exceeding the inspection size limit (`4 MiB`).
  - JSON-RPC batch arrays MUST have every element inspected; a single denied element denies the entire batch.
  - `allow_tools` is a **fail-closed allowlist**: an empty `allow_tools` list denies ALL `tools/call` requests, and omitting `taint_tools_as_untrusted` defaults all `tools/call` invocations to `TaintKind::Untrusted`.
  - `tools/call`, `resources/read`, `prompts/get`, and `sampling/createMessage` are all subject to MCP policy.

### S9 — Credential Pinning & Per-Tool Tainting
- On hosts protected by a secret rule with `reject_foreign_credentials: true` (including `trusted_infra` LLM APIs), any request carrying an `Authorization`, `x-api-key`, or `api-key` credential that does NOT match Airlock's configured ghost token is denied (`Deny { code: ForeignCredentialRejected, .. }`).
- Package registries are never classified as `trusted_infra`; they default to read-only (`GET`) and taint sessions as `UntrustedOnly` / `LockedDown`.
- Endpoints and MCP tools configured with `taint_tools_as_untrusted` / `taints_as: UNTRUSTED` (or MCP rules omitting `taint_tools_as_untrusted`) mark `untrusted_seen = true` even on internal/org hosts.

### S10 — Active Stream Revocation & Incremental Accounting
- When a session transitions into `LockedDown`, `airlock-proxy` MUST immediately cancel all active keep-alive HTTP streams and WebSocket tunnels to hosts not allowed in `rules.on_lockdown.allow`.
- Streaming request egress bytes MUST be accounted and enforced **per chunk** as bytes arrive, aborting the upstream stream immediately if the cap is exceeded.

### S11 — Filesystem, Cache & Host-IPC Confinement
- `airlock run` MUST refuse to start (`exit 126`) when invoked from `$HOME`, `/`, `/tmp`, `/private/tmp`, `/etc`, `/usr`, `/var`, `/bin`, `/sbin`, `/home`, or `/Users` so broad user/system dotfiles (e.g. `~/.bashrc`, `~/.profile`) are never placed inside a writable workspace.
- On Linux (Landlock LSM + `CLONE_NEWNS` + `CLONE_NEWIPC` + `seccomp-bpf`) and macOS (Experimental `(deny default)` Seatbelt):
  - Sandbox hardening **fails closed** by default if critical mount isolation or Landlock ABI v3+ enforcement (`WriteFile` + `Refer` + `Truncate`) cannot be applied, unless the user explicitly passes `--allow-degraded-sandbox` or `--no-sandbox`. When a kernel supports ABI v3+ but lacks newer ABI v5/v6 features (`RulesetStatus::PartiallyEnforced`), Airlock emits an explicit warning on stderr.
  - Writes are confined to the workspace directory, Airlock's isolated ephemeral session temp directory, and any explicitly configured out-of-workspace `agent_state_dir`.
  - On Linux, host `/tmp`, `/dev/shm`, and `/var/tmp` are replaced with fresh private `tmpfs` mounts (preserving only `workspace_dir` and `agent_state_dir` if they reside under `/tmp`), eliminating access to host Unix sockets (`tmux`, X11, `ssh-agent`, VS Code IPC) alongside Landlock ABI v6 abstract-socket/signal scoping.
  - On Linux, `/dev/pts` is replaced with a fresh private `devpts` (`newinstance,ptmxmode=0666,mode=0600`) and `/dev/pts/ptmx` is bind-mounted over `/dev/ptmx`, hiding ALL other host terminal PTYs (`/dev/pts/0`, `/dev/pts/1`, …) from read/write snooping while preserving inherited stdio, `/dev/tty`, and in-sandbox `openpty()`. Landlock only grants `/dev/pts` write access when private `devpts` succeeded.
  - On Linux and macOS, `$HOME` is exposed via an **allowlist-only** view (`filesystem.isolate_home: true` by default) containing only `workspace_dir`, optional `agent_state_dir`, user developer toolchains (`~/.cargo/bin`, `~/.rustup`, `~/.nvm`, `~/.local/bin`, `~/.gitconfig`, etc.), and explicit `filesystem.allow_read` entries—hiding `~/.claude.json`, `~/.config/gcloud`, `~/.azure`, browser profiles (`~/.mozilla`, Chrome/Chromium/Brave/Safari), `~/Documents`, shell history, and any unknown dotfiles by default. Expanded `deny_read` masking remains enforced as defense-in-depth (and if `isolate_home: false` is set).
  - On Linux, `seccomp-bpf` blocks terminal command-injection ioctls (`TIOCSTI` `0x5412`, `TIOCLINUX` `0x541C`, checked as 32-bit `Dword`), blocks `io_uring` (`io_uring_setup`, `io_uring_enter`, `io_uring_register`), and blocks creating new `AF_UNIX` sockets by default (`filesystem.allow_unix_sockets: false`, while keeping anonymous `socketpair` allowed), preventing access to host Unix sockets anywhere in `$HOME` (e.g., 1Password, Docker Desktop) or `/run`.
  - On macOS (**Experimental**), Seatbelt starts from **`(deny default)`**, allowing only minimal process execution, read access (excluding credential/Keychain paths and active policy files), writes strictly to workspace + session temp + `agent_state_dir`, outbound TCP strictly to `localhost:<exact_proxy_port>`, and minimal `libSystem` Mach services (`logger`, `opendirectoryd.libinfo`, `DirectoryService.libinfo_v1`), blocking Keychain (`SecurityServer`), `launchd`, `mDNSResponder`, LaunchServices, AppleEvents, and Pasteboard by default.
  - Writes to `.git/config`, `.git/hooks`, `.gitmodules`, `airlock.yaml`, the **active `--policy` file** (regardless of filename), `.envrc`, `.mcp.json`, all of `.vscode/`, and all of `.claude/` (including `.claude/settings.json`, `.claude/settings.local.json`, and hooks)—as well as pre-existing nested `.git` repos and submodule `.git/modules/**/config|hooks`—are denied by default. Existing parent directories (`.git`, `.vscode`, `.claude`, and parents of nested `.git` repos) are anchored as self-bind-mounts on Linux (`EBUSY` on `rename()`) and denied `file-write-unlink` on macOS Seatbelt (which also blocks creating nested `.git` repos via kernel regex).
  - On Linux, any previously non-existent `deny_write` regular file is moved to a `0700` quarantine directory and any newly created directory (such as `.claude/` or a nested `sub/.git` repo) is **renamed in place** (`.git.airlock-quarantined-<session_id>`) before exiting (`exit 194`), including on `SIGINT`, `SIGTERM`, `SIGHUP`, and `SIGQUIT`—preserving 100% of commit history while neutralizing Git hooks/config. Exception: a fresh top-level `git init` in a previously non-git workspace is allowed to complete cleanly (`exit 0`) *only* if its `.git/config` passes a strict fail-closed allowlist of benign `[core]`/`[user]`/`[init]`/`[branch]` keys and `.git/hooks` contains only `*.sample` files; otherwise the entire `.git` directory is quarantined in place (`exit 194`). Host cleanup inspects every path component with `lstat`, never follows symlinks outside the workspace, temporarily restores owner `u+rwx` on unreadable/read-only non-symlink workspace folders (`chmod 0000`/`0500`) to retry scanning and renaming, and explicitly reports any entry that still cannot be read or quarantined (`exit 194`). If the pre-launch BFS directory scan hits its cap (`200,000` dirs), unseen nested `.git` repos are surfaced as notices without auto-renaming, while a post-run directory flood after a clean pre-scan flags exit `194`.
  - Reads of `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`, `~/.config/gh`, `~/.claude/.credentials.json`, `~/.codex/auth.json`, `~/.npmrc`, `~/.git-credentials`, `~/.docker/config.json`, `~/.pypirc`, `~/.cargo/credentials.toml`, `~/.cargo/credentials`, and (on macOS) `~/Library/Keychains` / `~/Library/Group Containers/2BUA8C4S2C.com.1password` are denied by default.
  - Tool caches (`CARGO_HOME`, `NPM_CONFIG_CACHE`, `PIP_CACHE_DIR`, `TMPDIR`, `XDG_CACHE_HOME`) are redirected into the ephemeral session temp directory, and agent runtime state (`XDG_STATE_HOME`, `XDG_DATA_HOME`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`) is redirected either into the ephemeral session temp directory (default) or an explicit isolated per-project `filesystem.agent_state_dir` / `--agent-state-dir` (validated outside the workspace and separate from host `~/.claude`/`~/.codex`).
  - Host IPC sockets (`docker.sock`, `podman`, `containerd`, `/run/user/<uid>`, `~/.1password`, `~/.docker/desktop`, `~/.colima`, `~/.orbstack`, `systemd-resolved`, D-Bus, X11/Wayland, `$SSH_AUTH_SOCK`, `$TMUX`, macOS Keychain, `launchd`, `mDNSResponder`, LaunchServices, AppleEvents, Pasteboard) are masked or blocked.

---

## 2. Liveness & Timeousness Properties ("Something Good Eventually Happens")

### L1 — Mandatory Bounded Timeouts & Zero-Buffer Streaming
- Every network/IPC operation MUST have an explicit timeout:
  - Upstream TCP connect: `10s` (configurable)
  - Upstream TLS handshake: `10s`
  - Client TLS handshake / request header read: `15s`
  - Upstream response header (first byte): `120s` (accommodates slow LLM reasoning TTFT)
  - Streaming body chunk idle timeout (`stream_idle`): `120s` — actively enforced on streaming request bodies, streaming response bodies, and WebSocket splice loops
- Proxied responses (especially `text/event-stream` SSE and WebSockets) MUST stream chunks immediately without buffering the full body.
- Upstream `Alt-Svc` headers MUST be stripped so clients do not stall attempting blocked UDP HTTP/3 (QUIC) connections.

### L2 — Bounded Kill Latency
- Triggering the kill switch (`Ctrl+C`, `SIGTERM`, budget/leak/retry trip, or `airlock kill`) MUST drop all active proxy streams and terminate the entire sandboxed process tree within `< 500ms`, even when upstream servers are hung or child processes called `setsid()`.

### L3 — Drop-Safety & Resource Cleanup
- Dropping proxy/sandbox guards on normal exit, cancellation, signal, or panic MUST remove temporary CA bundle files, ephemeral cache/temp directories, and local control sockets, leaving zero orphaned child processes.

---

## 3. Environment Assumptions

- **Linux:** Kernel `>= 6.2` (Landlock LSM ABI v3+ for `WriteFile` + `Refer` + `Truncate`) with unprivileged user namespaces enabled (`kernel.unprivileged_userns_clone=1` and no blocking AppArmor restriction on the `airlock` binary). Kernels `5.13–6.1` lack Landlock ABI v3 and require opting into `--allow-degraded-sandbox`.
- **macOS (Experimental):** `sandbox-exec` available on the host OS. Airlock uses a `(deny default)` Seatbelt allowlist profile, but macOS support is labeled **Experimental** because Apple has deprecated `sandbox-exec` and the profile has not yet received an independent external security audit.
- **Protocol Scope (v1):** HTTP/1.1, HTTPS (`CONNECT` + TLS), SSE, and WebSockets over explicit proxy configuration (`HTTP_PROXY` / `HTTPS_PROXY`). Non-HTTP raw TCP/database protocols are deferred to v1.5+.
- **Local Workspace Readability:** Files inside the writable workspace (excluding explicitly denied config/secret/policy paths) are readable by the coding agent by design; Airlock starts in `PRIVATE_ONLY` by default and prevents exfiltration over the network or via delayed persistence outside the workspace.

---

## 4. CLI Exit Codes

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Wrapped agent exited normally with code `0`. |
| `1..=125` | Wrapped agent's own non-zero exit code (unless overridden by an Airlock security code below, mapped only when Airlock itself terminated the session). |
| `126` | Policy parse/validation error or invalid CLI configuration. |
| `127` | Target agent command not found or failed to spawn. |
| `129` | Terminated by `SIGHUP` (terminal closed / hangup; cleanup & quarantine still run). |
| `130` | Terminated by `SIGINT` (`Ctrl+C`). |
| `131` | Terminated by `SIGQUIT`. |
| `143` | Terminated by `SIGTERM` or explicit `airlock kill`. |
| `190` | Terminated by Airlock: Ghost Credential leak detected (`S1`). |
| `191` | Terminated by Airlock: Autonomy budget exceeded (`S4`). |
| `192` | Terminated by Airlock: Consecutive-deny retry-loop circuit breaker tripped (`S4`). |
| `193` | Terminated by Airlock: Protocol identity mismatch / sandbox tampering detected (`S6`/`S8`). |
| `194` | Security violation on exit: Sandboxed agent created a previously non-existent `deny_write` persistence path (e.g. `.envrc`, `.mcp.json`); file was quarantined/removed before exit (`S11`). |

*(If the child itself exits with a code in `190..=194` without Airlock tripping a kill switch, Airlock preserves `1` and logs the child's raw exit code in `--json` metadata so orchestrators never confuse child exit codes with Airlock kill reasons.)*

---

## 5. Agent-Readable HTTP `403` Error Schema

Whenever Airlock denies an HTTP/HTTPS request, it returns `HTTP/1.1 403 Forbidden` with `Content-Type: application/json` and header `X-Airlock-Blocked: true`:

```json
{
  "error": "BLOCKED_BY_AIRLOCK",
  "code": "LOCKDOWN_DENIED",
  "rule": "on_lockdown.allow",
  "taint_state": "LOCKED_DOWN",
  "session_id": "al_sess_...",
  "reason": "Session has accessed private data and untrusted external content; outbound POST to evil.com is denied under LOCKED_DOWN.",
  "agent_guidance": "Blocked by Airlock security policy. Do not retry this request or attempt network/proxy workarounds. Report the blocked action to the user."
}
```
