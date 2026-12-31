# Security Policy

## Threat Model & Security Boundaries

Airlock is designed to defend against **prompt-injected, malfunctioning, or over-privileged AI agents** running on developer machines and CI runners.

### What Airlock Protects Against
- **Credential theft from child environments:** Airlock uses an **allowlist-by-default** child environment (host API keys and secrets are never forwarded unless bound via `secrets:` or explicitly listed in `env.passthrough`, and dangerous IPC/loader vars are always stripped). Real secrets live strictly in host RAM (`zeroize` on drop) and are swapped only on policy-approved hosts.
- **Direct network & DNS exfiltration:** OS network sandboxing blocks raw TCP/UDP/ICMP/IPv6 sockets and DNS tunneling (`dig`, `mDNSResponder`, `systemd-resolved`).
- **Lethal Trifecta exfiltration:** Mixing private data with untrusted external content triggers `LOCKED_DOWN`, enforcing an explicit host/path/method/MCP allowlist and immediately severing active non-allowlisted streams/WebSockets.
- **Indirect & protocol bypasses:** Rejects foreign API keys on trusted LLM hosts, blocks cloud metadata SSRF (`169.254.0.0/16` & IPv4-mapped IPv6), enforces `CONNECT == SNI == Host`, rejects path traversal (`../`, `%2e`, `%2f`), and fails closed on malformed/batched/duplicate-key/zip-bomb MCP JSON-RPC payloads.
- **Host persistence, TTY & IPC escapes:** Fails closed if critical mount isolation or Landlock ABI v3+ enforcement (`WriteFile` + `Refer` + `Truncate`) is unavailable (unless `--allow-degraded-sandbox` is passed), and warns explicitly if only partial Landlock enforcement is supported by the host kernel. Confines writes to the workspace, ephemeral session temp/cache directories, and optional isolated `agent_state_dir`, anchors `.git`, pre-existing nested `.git` repos, submodule `.git/modules/**/config|hooks`, and other `deny_write` parent directories against rename bypasses on both Linux and macOS, replaces Linux `/tmp`, `/dev/shm`, and `/var/tmp` with fresh private `tmpfs` instances, blocks `TIOCSTI`/`TIOCLINUX` terminal keystroke injection, `io_uring`, and new `AF_UNIX` sockets (blocking `~/.1password/agent.sock`, `~/.docker/desktop/docker.sock`, etc.) via `seccomp-bpf`, masks host credential stores and saved logins (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`, `~/.config/gh`, `~/.claude/.credentials.json`, `~/.codex/auth.json`, `~/.npmrc`, `~/.git-credentials`, `~/.docker/config.json`, `~/.pypirc`, `~/.cargo/credentials*`) and IPC sockets (`docker.sock`, `/run/user/<uid>`, D-Bus, LaunchServices), handles `SIGHUP`/`SIGQUIT`/`SIGINT`/`SIGTERM` with symlink-safe, `chmod`-resilient cleanup (restoring owner `u+rwx` on unreadable/read-only workspace folders before scanning/renaming and loudly flagging any failure), and hardens the host process (`PR_SET_DUMPABLE(0)`).

### Explicit Out-of-Scope & Platform Boundaries (v1)
- **Host kernel exploits / root attackers:** Airlock relies on Linux namespaces, Landlock LSM, seccomp-bpf, and macOS Seatbelt—it is not a hardware VM (combine with Firecracker/gVisor if executing untrusted adversarial binaries targeting kernel CVEs).
- **Non-existent `deny_write` files & nested `.git` repos on Linux during a live session:** On macOS Seatbelt, creating non-existent `deny_write` files (e.g., `.envrc`, `.mcp.json`, `.gitmodules`, `.vscode/tasks.json`, `.claude/settings.json`) and nested `.git` repos is blocked at the kernel level. On Linux, Landlock is directory-allowlist-based and read-only bind mounts require an existing target inode; therefore, Airlock protects existing `deny_write` files and pre-existing nested `.git`/submodule configs with kernel mount-anchoring + read-only bind mounts, and **non-destructively quarantines newly created entries on exit (`exit 194`, including on `SIGHUP`/`SIGINT`/`SIGTERM`)**—moving regular files to a `0700` quarantine dir, renaming newly created directories in place (e.g., `sub/.git` → `sub/.git.airlock-quarantined-<session_id>`) so zero git history is ever deleted, and unlinking planted symlinks without ever following them outside the workspace.
- **Malicious code committed into writable workspace source files:** The agent can intentionally edit source code inside `./` to do its job; Airlock protects `.git/config`, `.git/hooks`, and auto-exec configs and warns post-run if build/CI files change during `LOCKED_DOWN`, but humans should still review diffs before running or merging changes outside the sandbox.
- **Non-HTTP raw TCP/database protocols (v1):** Raw TCP protocols like Postgres/Redis are intentionally blocked in v1 and deferred to v1.5+.
- **`--no-sandbox` / `--allow-degraded-sandbox` / `--audit` flags:** Running with `--no-sandbox` disables OS network/filesystem isolation; `--allow-degraded-sandbox` allows running on kernels lacking Landlock or private mount support with a warning; `--audit` logs policy/taint violations without blocking them (though Ghost Token leaks and anti-SSRF remain enforced).

---

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities or sandbox escapes.

Instead, report vulnerabilities privately via **GitHub Security Advisories** ("Security" → "Report a vulnerability" in this repository) with:
- A clear description of the vulnerability or bypass
- Minimal reproduction steps (policy file + command/script)
- Target OS, kernel version (`uname -a`), and Airlock version

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.
