# Security Policy

## Threat Model & Security Boundaries

Airlock is designed to defend against **prompt-injected, malfunctioning, or over-privileged AI agents** running on developer machines and CI runners.

### What Airlock Protects Against
- **Credential theft from child environments:** Real secrets live strictly in host RAM (`zeroize` on drop) and are swapped only on policy-approved hosts.
- **Direct network & DNS exfiltration:** OS network sandboxing blocks raw TCP/UDP/ICMP/IPv6 sockets and DNS tunneling (`dig`, `mDNSResponder`, `systemd-resolved`).
- **Lethal Trifecta exfiltration:** Mixing private data with untrusted external content triggers `LOCKED_DOWN`, enforcing an explicit host/path/method/MCP allowlist and immediately severing active non-allowlisted streams/WebSockets.
- **Indirect & protocol bypasses:** Rejects foreign API keys on trusted LLM hosts, blocks cloud metadata SSRF (`169.254.169.254` & IPv4-mapped IPv6), enforces `CONNECT == SNI == Host`, rejects path traversal (`../`, `%2e`, `%2f`), and fails closed on malformed/batched/duplicate-key/zip-bomb MCP JSON-RPC payloads.
- **Host persistence & IPC escapes:** Confines writes to the workspace and ephemeral session temp/cache directories, masks host credential stores (`~/.ssh`, `~/.aws`, etc.) and IPC sockets (`docker.sock`, D-Bus, LaunchServices), and hardens the host process (`PR_SET_DUMPABLE(0)`).

### Explicit Out-of-Scope Boundaries (v1)
- **Host kernel exploits / root attackers:** Airlock relies on Linux namespaces, Landlock LSM, seccomp-bpf, and macOS Seatbelt—it is not a hardware VM (combine with Firecracker/gVisor if executing untrusted adversarial binaries targeting kernel CVEs).
- **Malicious code committed into writable workspace source files:** The agent can intentionally edit source code inside `./` to do its job; Airlock protects `.git/config`, `.git/hooks`, and auto-exec configs and warns post-run if build/CI files change during `LOCKED_DOWN`, but humans should still review diffs before running or merging changes outside the sandbox.
- **Non-HTTP raw TCP/database protocols (v1):** Raw TCP protocols like Postgres/Redis are intentionally blocked in v1 and deferred to v1.5+.
- **`--no-sandbox` / `--audit` flags:** Running with `--no-sandbox` disables OS network/filesystem isolation; `--audit` logs policy/taint violations without blocking them (though Ghost Token leaks and anti-SSRF remain enforced).

---

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities or sandbox escapes.

Instead, report vulnerabilities privately via **GitHub Security Advisories** ("Security" → "Report a vulnerability" in this repository) with:
- A clear description of the vulnerability or bypass
- Minimal reproduction steps (policy file + command/script)
- Target OS, kernel version (`uname -a`), and Airlock version

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.
