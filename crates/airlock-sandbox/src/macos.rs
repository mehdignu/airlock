//! macOS `sandbox-exec` Seatbelt profile generator (SPEC S6, S11).
//!
//! Profile generation is compiled on all platforms so it can be unit-tested in Linux CI.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::config::{SandboxSpec, expand_tilde};

/// Generates a strict Seatbelt (`.sb`) profile for macOS `sandbox-exec`:
/// - Denies ALL IPv4/IPv6 network outbound except `localhost:<exact_proxy_port>` (SPEC S6)
/// - Explicitly blocks `mDNSResponder`, LaunchServices (`open`), AppleEvents (`osascript`),
///   and Pasteboard Mach IPC (SPEC S6, S11)
/// - Restricts file writes strictly to `workspace_dir` + `session_tmp_dir` while blocking
///   `.git/config`, `.git/hooks`, `airlock.yaml`, and workspace auto-exec files (SPEC S11)
/// - Denies reads of host credential stores (`~/.ssh`, `~/.aws`, etc.) (SPEC S11)
pub fn generate_seatbelt_profile(
    proxy_port: u16,
    spec: &SandboxSpec,
    home: Option<&str>,
) -> String {
    let mut sb = String::new();
    sb.push_str("(version 1)\n");
    sb.push_str("(allow default)\n\n");

    // 1. Network isolation: deny everything (IPv4, IPv6, UDP, DNS, other localhost ports),
    //    allowing ONLY TCP outbound to the exact Airlock local proxy port.
    sb.push_str("; --- Network Isolation (SPEC S6) ---\n");
    sb.push_str("(deny network*)\n");
    sb.push_str(&format!(
        "(allow network-outbound (remote tcp \"localhost:{proxy_port}\"))\n\n"
    ));

    // 2. Mach IPC isolation: block DNS via mDNSResponder, `open` via LaunchServices,
    //    `osascript` via AppleEvents, and clipboard exfiltration via Pasteboard.
    sb.push_str("; --- Host IPC & DNS Bypass Blocking (SPEC S6, S11) ---\n");
    for service in [
        "com.apple.dnssd.service",
        "com.apple.SystemConfiguration.DNSConfiguration",
        "com.apple.mDNSResponder",
        "com.apple.lsd",
        "com.apple.coreservices.launchservicesd",
        "com.apple.coreservices.appleevents",
        "com.apple.pasteboard.1",
        "com.apple.pboard",
    ] {
        sb.push_str(&format!(
            "(deny mach-lookup (global-name \"{}\"))\n",
            escape_sb(service)
        ));
    }
    sb.push_str("(deny network-outbound (remote unix-socket (path-literal \"/var/run/mDNSResponder\")))\n\n");

    // 3. Filesystem write confinement: deny all writes by default, allow only workspace + session tmp + tty/null.
    sb.push_str("; --- Filesystem Write Confinement (SPEC S11) ---\n");
    sb.push_str("(deny file-write*)\n");
    sb.push_str("(allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/tty\") (subpath \"/dev/fd\"))\n");
    sb.push_str(&format!(
        "(allow file-write* (subpath \"{}\"))\n",
        escape_sb(&spec.workspace_dir.to_string_lossy())
    ));
    sb.push_str(&format!(
        "(allow file-write* (subpath \"{}\"))\n",
        escape_sb(&spec.session_tmp_dir.to_string_lossy())
    ));
    if let Some(state_dir) = &spec.agent_state_dir {
        sb.push_str(&format!(
            "(allow file-write* (subpath \"{}\"))\n",
            escape_sb(&state_dir.to_string_lossy())
        ));
    }
    for w in &spec.filesystem.writable {
        let resolved = resolve_against_workspace(w, &spec.workspace_dir, home);
        if resolved != spec.workspace_dir && resolved != spec.session_tmp_dir {
            sb.push_str(&format!(
                "(allow file-write* (subpath \"{}\"))\n",
                escape_sb(&resolved.to_string_lossy())
            ));
        }
    }

    // Prevent renaming/removing parent directories of protected `deny_write` paths
    // (e.g. `rename(".git", ".git.old")` bypass) while still allowing normal writes/unlinks
    // inside `.git/` (`index.lock`, `HEAD`, objects) via exact `(literal ...)`.
    let mut protected_parents: BTreeSet<PathBuf> = BTreeSet::new();
    protected_parents.insert(spec.workspace_dir.join(".git"));
    for denied in &spec.filesystem.deny_write {
        let resolved = resolve_against_workspace(denied, &spec.workspace_dir, home);
        let mut cursor = resolved.parent();
        while let Some(parent) = cursor {
            if parent == spec.workspace_dir || !parent.starts_with(&spec.workspace_dir) {
                break;
            }
            protected_parents.insert(parent.to_path_buf());
            cursor = parent.parent();
        }
    }
    for parent in protected_parents {
        sb.push_str(&format!(
            "(deny file-write-unlink (literal \"{}\"))\n",
            escape_sb(&parent.to_string_lossy())
        ));
    }

    // Block creating or modifying nested `.git` repositories and submodule `config`/`hooks`
    // anywhere inside the workspace (prevents nested-repo `fsmonitor` / hook persistence).
    let ws_ere = escape_regex_ere(&spec.workspace_dir.to_string_lossy());
    sb.push_str(&format!(
        "(deny file-write* (regex #\"^{}/.+/\\.git(/.*)?$\"))\n",
        escape_sb(&ws_ere)
    ));
    sb.push_str(&format!(
        "(deny file-write* (regex #\"^{}/\\.git/modules/.+/(config|hooks(/.*)?)$\"))\n",
        escape_sb(&ws_ere)
    ));

    // Explicitly re-deny protected workspace config/persistence files (Seatbelt last-match wins).
    // Unlike Linux read-only bind mounts, Seatbelt blocks creating non-existent `deny_write` files
    // (such as `.envrc` or `.mcp.json`) at the kernel level too.
    for denied in &spec.filesystem.deny_write {
        let resolved = resolve_against_workspace(denied, &spec.workspace_dir, home);
        sb.push_str(&format!(
            "(deny file-write* (subpath \"{}\") (literal \"{}\"))\n",
            escape_sb(&resolved.to_string_lossy()),
            escape_sb(&resolved.to_string_lossy())
        ));
        if denied == "airlock.yaml" {
            sb.push_str(&format!(
                "(deny file-read* (literal \"{}\"))\n",
                escape_sb(&resolved.to_string_lossy())
            ));
        }
    }

    // 4. Host credential store read denials.
    sb.push_str("\n; --- Host Credential Read Denial (SPEC S11) ---\n");
    for denied_read in &spec.filesystem.deny_read {
        let resolved = expand_tilde(denied_read, home);
        sb.push_str(&format!(
            "(deny file-read* (subpath \"{}\") (literal \"{}\"))\n",
            escape_sb(&resolved.to_string_lossy()),
            escape_sb(&resolved.to_string_lossy())
        ));
    }

    sb
}

fn resolve_against_workspace(
    entry: &str,
    workspace: &Path,
    home: Option<&str>,
) -> std::path::PathBuf {
    let trimmed = entry.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return workspace.to_path_buf();
    }
    if entry.starts_with('~') {
        expand_tilde(trimmed, home)
    } else if Path::new(trimmed).is_absolute() {
        std::path::PathBuf::from(trimmed)
    } else {
        let rel = trimmed.strip_prefix("./").unwrap_or(trimmed);
        workspace.join(rel)
    }
}

fn escape_sb(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Escapes POSIX Extended Regular Expression metacharacters so workspace paths containing
/// `.` or `+` (common in macOS `/private/var/folders/...`) match literally in Seatbelt `(regex #"... ")`.
fn escape_regex_ere(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(
            ch,
            '\\' | '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use airlock_core::FilesystemConfig;

    #[test]
    fn seatbelt_profile_blocks_dns_ipc_writes_and_credentials() {
        let spec = SandboxSpec {
            command: vec!["claude".into()],
            workspace_dir: "/Users/dev/my-repo".into(),
            session_tmp_dir: "/private/tmp/airlock-123".into(),
            ca_bundle_path: "/private/tmp/airlock-123/ca.pem".into(),
            proxy_auth_token: "tok".into(),
            filesystem: FilesystemConfig::default(),
            inject_env: vec![],
            strip_env_keys: vec![],
            env_passthrough: vec![],
            agent_state_dir: None,
            allow_degraded_sandbox: false,
        };
        let profile = generate_seatbelt_profile(49152, &spec, Some("/Users/dev"));
        assert!(profile.contains("(deny network*)"));
        assert!(profile.contains("(allow network-outbound (remote tcp \"localhost:49152\"))"));
        assert!(profile.contains("com.apple.mDNSResponder"));
        assert!(profile.contains("com.apple.lsd"));
        assert!(profile.contains("com.apple.coreservices.appleevents"));
        assert!(profile.contains("(deny file-write-unlink (literal \"/Users/dev/my-repo/.git\"))"));
        assert!(profile.contains("/Users/dev/my-repo/.git/config"));
        assert!(profile.contains("/Users/dev/my-repo/.envrc"));
        assert!(profile.contains("/Users/dev/.ssh"));
    }
}
