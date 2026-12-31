# Policy & CLI Reference

## CLI Commands

### `airlock run`
```bash
airlock run [OPTIONS] -- <COMMAND> [ARGS...]
```

| Flag | Description |
| :--- | :--- |
| `-p, --policy <PATH>` | Path to policy YAML file (defaults to `./airlock.yaml` if present). If inside the workspace, the active policy file is automatically masked/protected regardless of filename. |
| `--preset <PRESET>` | Built-in starter preset (`claude-code`, `codex`, `opencode`) when `--policy` is omitted. |
| `--audit` | Observe-only mode: advances session taint (`LOCKED_DOWN`) and request/egress budgets without killing so `AUDIT_WOULD_DENY` accurately reflects real enforcement (Ghost Token leaks, plain-HTTP secret transmission, identity mismatches, and anti-SSRF stay hard-blocked). |
| `--json` | Emit newline-delimited JSON audit events to stderr (keeps agent stdout clean). |
| `--no-sandbox` | Disable OS namespace/Seatbelt sandbox while keeping local MITM proxy, Ghost Credentials, taint tracking, and budgets active. |
| `--allow-degraded-sandbox` | Warn and continue instead of failing closed if the host kernel lacks Landlock ABI v3+ (`Linux < 6.2`) or private mount support. |
| `--agent-state-dir <PATH>` | Optional persistent directory for sandboxed agent conversation history & settings (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `XDG_STATE_HOME`, `XDG_DATA_HOME`), overriding `filesystem.agent_state_dir`. |
| `--allow-connect-port <PORT>` | Allow an additional HTTPS `CONNECT` port beyond default `443` (repeatable). |
| `--upstream-ca <PATH>` | Additional PEM-encoded CA certificate(s) trusted by `airlock-proxy` for upstream HTTPS connections (e.g. corporate/internal PKI or local HTTPS test servers). |
| `--task-id <ID>` | Attach a task identifier to session audit metadata. |

*(Note: `airlock run` refuses to start with exit code `126` if invoked directly from `$HOME`, `/`, `/tmp`, or system directories.)*

### `airlock init`
```bash
airlock init --preset claude-code -o airlock.yaml
```
Generates a starter policy for `claude-code`, `codex`, or `opencode`.

### `airlock kill`
```bash
airlock kill <SESSION_ID>
```
Connects to the host-only control socket for `<SESSION_ID>`, drops all active proxy streams, and `SIGKILL`s the entire child process tree.

---

## `airlock.yaml` Schema Reference

### Top-Level Fields
| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `version` | `u32` | *(required)* | Must be `1`. |
| `agent` | `string` | `"generic-agent"` | Agent label recorded in session audit logs. |
| `preset` | `string?` | `null` | Optional preset (`claude-code`, `codex`, `opencode`) merged as baseline defaults. |
| `initial_taint` | `enum` | `PRIVATE_ONLY` | Starting taint state (`CLEAN`, `PRIVATE_ONLY`, `UNTRUSTED_ONLY`, `LOCKED_DOWN`). Defaults to `PRIVATE_ONLY` (fail-closed) because local workspaces may contain private code; set `CLEAN` explicitly only for public/scratch workspaces. |

### `budget`
| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `max_requests` | `u64` | `2000` | Maximum allowed requests per session (must be `> 0`). |
| `max_external_egress_mb` | `u64` | `25` | Outbound body byte cap (MiB) for non-LLM external traffic. |
| `max_llm_egress_mb` | `u64?` | `500` | Separate outbound byte cap (MiB) for `trusted_infra` LLM providers. |
| `max_consecutive_denies` | `u32` | `15` | Trips retry-loop circuit breaker (`exit 192`) after `N` consecutive denials (`0` disables). |
| `max_cost_usd` | `u64?` | `null` | Optional USD cost ceiling (reserved for token-usage telemetry). |

### `env`
Airlock uses an **allowlist-by-default** child environment: only safe baseline POSIX/locale/terminal/toolchain variables plus entries listed here pass through. Dangerous host IPC/loader variables (`SSH_AUTH_SOCK`, `DOCKER_HOST`, `TMUX`, `LD_PRELOAD`, etc.) and secret `source_env` variables are always stripped even if listed here.

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `passthrough` | `string[]` | `[]` | Additional non-secret host environment variables to forward into the sandboxed child (e.g., `NODE_ENV`, `RUSTFLAGS`). |

### `secrets.<CHILD_ENV_NAME>`
Never write real secret values in `airlock.yaml`. Reference only the host environment variable name (`source_env`):

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `source_env` | `string` | *(required)* | Host env var read into RAM and stripped from the child process. |
| `ghost_prefix` | `string` | `"al_ghost_"` | Prefix for generated ghost tokens (min 4 chars; can match SDK format prefixes like `sk-ant-alghost-`). |
| `allowed_hosts` | `string[]` | *(required)* | Hosts/wildcards permitted to receive the swapped real secret. |
| `allow_basic_auth` | `bool` | `false` | Enables Base64-decoded HTTP Basic Auth swapping (required for `git` HTTPS). |
| `allow_url_swap` | `bool` | `false` | Enables swapping ghost tokens inside URL paths/query strings. Off by default to prevent allowed pages echoing their URL from reflecting real secrets. |
| `reject_foreign_credentials` | `bool` | `true` | Rejects requests on `allowed_hosts` carrying non-ghost `Authorization`/`x-api-key` headers (blocks attacker-key exfiltration through trusted APIs). |

### `filesystem`
| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `writable` | `string[]` | `["./"]` | Directories writable inside the sandbox (in addition to Airlock's ephemeral session temp dir). |
| `isolate_tool_caches` | `bool` | `true` | Redirects `CARGO_HOME`, `NPM_CONFIG_CACHE`, `PIP_CACHE_DIR`, `TMPDIR`, `XDG_CACHE_HOME`, `XDG_STATE_HOME`, `XDG_DATA_HOME`, `CLAUDE_CONFIG_DIR`, and `CODEX_HOME` into the ephemeral session dir (or `agent_state_dir` for agent state) so agents write state cleanly while host `~/.claude`/`~/.codex` stay inaccessible. |
| `isolate_home` | `bool` | `true` | Exposes `$HOME` via an **allowlist-only** view containing only the workspace, optional `agent_state_dir`, user developer toolchains (`~/.cargo/bin`, `~/.rustup`, `~/.nvm`, `~/.local/bin`, `~/.gitconfig`, safe `$PATH` dirs), and `allow_read`. Hides `~/.claude.json`, `~/.config/gcloud`, `~/.azure`, browser profiles, `~/Documents`, and unknown dotfiles by default. |
| `allow_read` | `string[]` | `[]` | Additional paths inside `$HOME` to expose read-only when `isolate_home: true` (never overrides `deny_read`). |
| `agent_state_dir` | `string?` | `null` | Optional persistent directory per project (e.g. `~/.local/share/airlock/my-repo`) so agent conversation history & sandbox-only settings survive across sessions. Must live outside the workspace and separate from host `~/.claude`/`~/.codex`. |
| `allow_unix_sockets` | `bool` | `false` | When `false` (default), Linux `seccomp-bpf` blocks `socket(AF_UNIX, ...)` (anonymous `socketpair` remains allowed) so host Unix sockets in `$HOME` (1Password, Docker Desktop) or `/run` cannot be reached. Set `true` only if an in-sandbox workload needs local Unix sockets. |
| `deny_write` | `string[]` | `.git/config`, `.git/hooks`, `.gitmodules`, `airlock.yaml`, `.envrc`, `.mcp.json`, `.vscode`, `.claude` | Paths protected read-only (or masked) even inside the workspace (plus the active `--policy` file regardless of filename), with parent directories anchored against rename bypasses and symlink-safe, `chmod`-resilient post-run quarantine (including newly created nested `.git` repos, while allowing clean fresh top-level `git init`). |
| `deny_read` | `string[]` | `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`, `~/.config/gh`, `~/.config/gcloud`, `~/.azure`, `~/.claude.json`, `~/.claude/.credentials.json`, `~/.codex/auth.json`, `~/.npmrc`, `~/.git-credentials`, `~/.docker/config.json`, `~/.pypirc`, `~/.cargo/credentials*`, `~/.mozilla`, Chrome/Chromium/Brave profiles, etc. | Defense-in-depth credential/browser blocklist enforced even if `isolate_home: false` or inside overlapping `allow_read` dirs (macOS additionally denies `~/Library/Keychains`, Safari/Chrome/Firefox profiles). |

### `rules`
All host rules support `host`, optional `path_prefix`, optional `path_suffix` (segment-boundary suffix match such as `/git-upload-pack` for HTTPS `git fetch`), `methods`, `require_secret`, `allow_http` (default `false` — plain HTTP is blocked with `INSECURE_TRANSPORT` unless opted in, and Ghost Credentials are **never** swapped over plain HTTP even when `allow_http: true`), `allow_server_side_tools` (default `false` on `trusted_infra`; always blocked under `LOCKED_DOWN`), `allow_unauthenticated` (default `false` on `trusted_infra`), `allow_private_ip`, `allow_loopback`, and `taints_as` (`NONE`, `PRIVATE`, `UNTRUSTED`, `BOTH`).

- **`trusted_infra`**: Hosts that do *not* taint the session and count against `max_llm_egress_mb`. `PolicyConfig::validate()` requires every `trusted_infra` rule to set `require_secret` pointing to a secret with `reject_foreign_credentials: true` (unless `allow_unauthenticated: true` is explicitly set). Write requests (`POST`/`PUT`/`PATCH`) have their JSON bodies and `anthropic-beta` headers inspected to block server-side outbound side doors (`mcp_servers`, `web_fetch*`, `web_search*`, remote `mcp`/`server_url` tools -> `403 LLM_SIDE_DOOR_BLOCKED`).
- **`private_sources`**: Private/authenticated hosts. Starter `airlock init` policies configure GitHub (`api.github.com`, `github.com`) as **read-only + `POST /*/git-upload-pack` (`git fetch`)** with `taints_as: BOTH` (so reading external GitHub issues/PRs immediately enters `LOCKED_DOWN` and unscoped writes/gists/`git push` stay blocked unless you explicitly add a repo-scoped rule such as `path_prefix: "/repos/my-org/my-repo/"`).
- **`package_registries`**: Always untrusted (`taints_as: UNTRUSTED`) and method-restricted (e.g., `methods: ["GET", "HEAD"]` to block `npm publish`/`cargo publish`).
- **`untrusted_sources`**: External hosts (e.g., `host: "*"`) marking `untrusted_seen = true`.
- **`silent_deny`**: Noisy background telemetry hosts (e.g., `statsig.anthropic.com`, `*.ingest.sentry.io`) denied cleanly with `403 SILENT_TELEMETRY_DENIED` without tainting the session or incrementing `consecutive_denies` (Ghost Token leaks to these hosts still trigger instant kill `190`).
- **`mcp`**: Strict **fail-closed** JSON-RPC 2.0 allowlist rules for remote MCP endpoints (`host`, `path_prefix`, `allow_http`, `allow_tools`, `taint_tools_as_untrusted`, `deny_methods`, `deny_tools_on_lockdown`). An empty `allow_tools` list denies **all** `tools/call` invocations, and omitting `taint_tools_as_untrusted` defaults every `tools/call` invocation to `UNTRUSTED`.
- **`on_lockdown.allow`**: Explicit allowlist of `{ host, path_prefix, path_suffix, methods }` enforced once `LOCKED_DOWN` is active. Starter presets include read-only `GET`/`HEAD` package registries, read-only GitHub, and `POST github.com /*/git-upload-pack` so dependency installs and `git fetch` continue cleanly under `LOCKED_DOWN` while blocking exfiltration and writes. Any unlisted host or method is denied.
