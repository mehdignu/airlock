//! Experimental macOS `sandbox-exec` Seatbelt profile generator (SPEC S6, S11).
//!
//! Uses a strict **deny-by-default** (`(deny default)`) allowlist profile rather than an
//! `(allow default)` blocklist so Keychain (`SecurityServer`), `launchd`, LaunchServices,
//! AppleEvents, Pasteboard, `mDNSResponder`, and arbitrary XPC/Mach services are blocked
//! by default.
//!
//! Profile generation is compiled on all platforms so it can be unit-tested in Linux CI.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::config::{DEFAULT_HOME_ALLOW_READ, SandboxSpec, expand_tilde};

/// Generates a strict deny-by-default Seatbelt (`.sb`) profile for macOS `sandbox-exec`:
/// - Starts from `(deny default)` (no ambient Mach/XPC, Keychain, launchd, or network access)
/// - Allows ONLY TCP outbound to `localhost:<exact_proxy_port>` (SPEC S6)
/// - Allows only minimal POSIX libSystem Mach lookups (`logger`, `opendirectoryd.libinfo`)
/// - Restricts file writes strictly to canonicalized `workspace_dir` + `session_tmp_dir` +
///   optional `agent_state_dir` while blocking `.git` renames, nested `.git` repos,
///   `.git/config`, `.git/hooks`, `.gitmodules`, `.claude`, `.vscode`, `.envrc`, `.mcp.json`,
///   and the active policy file (SPEC S11)
/// - Denies reads of host credential stores, saved logins, macOS Keychains, and the active policy file.
pub fn generate_seatbelt_profile(
    proxy_port: u16,
    spec: &SandboxSpec,
    home: Option<&str>,
) -> String {
    let mut sb = String::new();
    sb.push_str("(version 1)\n");
    sb.push_str("(deny default)\n\n");

    // 1. Minimal process, dyld, sysctl, and same-sandbox signaling permissions.
    sb.push_str("; --- Minimal Process & Runtime Allowlist ---\n");
    sb.push_str("(allow process-exec process-fork)\n");
    sb.push_str("(allow process-info* (target same-sandbox))\n");
    sb.push_str("(allow signal (target same-sandbox))\n");
    sb.push_str("(allow sysctl-read)\n");
    sb.push_str("(allow file-map-executable)\n");
    sb.push_str("(allow ipc-posix-shm-read-data)\n");
    sb.push_str("(allow file-ioctl (literal \"/dev/tty\") (literal \"/dev/null\") (literal \"/dev/zero\") (subpath \"/dev/fd\"))\n\n");

    // 2. Minimal Mach IPC allowlist ONLY (Keychain/SecurityServer, launchd, mDNSResponder,
    //    LaunchServices, AppleEvents, and Pasteboard are ALL denied by `(deny default)`).
    sb.push_str("; --- Minimal libSystem Mach Allowlist (SPEC S6, S11) ---\n");
    sb.push_str("(allow mach-lookup\n");
    for service in [
        "com.apple.system.logger",
        "com.apple.system.notification_center",
        "com.apple.system.opendirectoryd.libinfo",
        "com.apple.system.DirectoryService.libinfo_v1",
    ] {
        sb.push_str(&format!("    (global-name \"{}\")\n", escape_sb(service)));
    }
    sb.push_str(")\n\n");

    // 3. Network isolation: `(deny default)` denies all IPv4/IPv6/UDP/DNS/Unix/PF_SYSTEM
    //    connections. Outbound connections are restricted strictly to TCP `localhost:<exact_proxy_port>`.
    sb.push_str("; --- Network Isolation (SPEC S6) ---\n");
    sb.push_str(&format!(
        "(allow network-outbound (remote tcp \"localhost:{proxy_port}\"))\n\n"
    ));

    // 4. Filesystem read access: allow OS/runtime paths, apply allowlist-only `$HOME` isolation
    //    when `isolate_home: true` (default), then explicitly deny credentials, Keychains, & browsers.
    sb.push_str(
        "; --- Filesystem Read Access, Allowlist-Only $HOME & Credential Denials (SPEC S11) ---\n",
    );
    sb.push_str("(allow file-read* file-read-metadata)\n");
    if spec.filesystem.isolate_home
        && let Some(home_str) = home
        && !home_str.is_empty()
        && home_str != "/"
    {
        let home_dir = PathBuf::from(home_str);
        sb.push_str(&format!(
            "(deny file-read* (subpath \"{}\"))\n",
            escape_sb(&home_dir.to_string_lossy())
        ));
        sb.push_str(&format!(
            "(allow file-read-metadata (literal \"{}\"))\n",
            escape_sb(&home_dir.to_string_lossy())
        ));

        let mut allowed_home_paths: BTreeSet<PathBuf> = BTreeSet::new();
        for cand in [
            Some(spec.workspace_dir.clone()),
            spec.agent_state_dir.clone(),
            Some(spec.session_tmp_dir.clone()),
            Some(spec.ca_bundle_path.clone()),
        ]
        .into_iter()
        .flatten()
        {
            if cand != home_dir && cand.starts_with(&home_dir) {
                allowed_home_paths.insert(cand);
            }
        }
        for w in &spec.filesystem.writable {
            let resolved = resolve_against_workspace(w, &spec.workspace_dir, home);
            if resolved != home_dir && resolved.starts_with(&home_dir) {
                allowed_home_paths.insert(resolved);
            }
        }
        for entry in DEFAULT_HOME_ALLOW_READ
            .iter()
            .copied()
            .chain(spec.filesystem.allow_read.iter().map(String::as_str))
        {
            let resolved = expand_tilde(entry, home);
            if resolved != home_dir && resolved.starts_with(&home_dir) {
                allowed_home_paths.insert(resolved);
            }
        }

        let mut meta_ancestors: BTreeSet<PathBuf> = BTreeSet::new();
        for p in &allowed_home_paths {
            collect_workspace_ancestors(p, &home_dir, &mut meta_ancestors);
        }
        for anc in meta_ancestors {
            sb.push_str(&format!(
                "(allow file-read-metadata (literal \"{}\"))\n",
                escape_sb(&anc.to_string_lossy())
            ));
        }
        for p in allowed_home_paths {
            let escaped = escape_sb(&p.to_string_lossy());
            sb.push_str(&format!(
                "(allow file-read* (subpath \"{escaped}\") (literal \"{escaped}\"))\n"
            ));
        }
    }

    for denied_read in &spec.filesystem.deny_read {
        let resolved = expand_tilde(denied_read, home);
        sb.push_str(&format!(
            "(deny file-read* (subpath \"{}\") (literal \"{}\"))\n",
            escape_sb(&resolved.to_string_lossy()),
            escape_sb(&resolved.to_string_lossy())
        ));
    }
    for mac_secret_path in [
        "~/Library/Keychains",
        "/Library/Keychains",
        "~/Library/Cookies",
        "~/Library/Safari",
        "~/Library/Application Support/Google/Chrome",
        "~/Library/Application Support/Chromium",
        "~/Library/Application Support/BraveSoftware",
        "~/Library/Application Support/Firefox",
        "~/Library/Application Support/1Password",
        "~/Library/Group Containers/2BUA8C4S2C.com.1password",
    ] {
        let resolved = expand_tilde(mac_secret_path, home);
        sb.push_str(&format!(
            "(deny file-read* (subpath \"{}\") (literal \"{}\"))\n",
            escape_sb(&resolved.to_string_lossy()),
            escape_sb(&resolved.to_string_lossy())
        ));
    }

    // 5. Filesystem write confinement: only workspace + session tmp + optional agent_state_dir + tty/null.
    sb.push_str("\n; --- Filesystem Write Confinement (SPEC S11) ---\n");
    sb.push_str("(allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/tty\") (literal \"/dev/dtracehelper\") (subpath \"/dev/fd\"))\n");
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

    // Prevent renaming/removing parent directories of protected `deny_write` paths & active policy
    // (e.g. `rename(".git", ".git.old")` bypass) while still allowing normal writes/unlinks
    // inside `.git/` (`index.lock`, `HEAD`, objects) via exact `(literal ...)`.
    let mut protected_parents: BTreeSet<PathBuf> = BTreeSet::new();
    protected_parents.insert(spec.workspace_dir.join(".git"));
    for denied in &spec.filesystem.deny_write {
        let resolved = resolve_against_workspace(denied, &spec.workspace_dir, home);
        collect_workspace_ancestors(&resolved, &spec.workspace_dir, &mut protected_parents);
    }
    if let Some(policy_path) = &spec.active_policy_path
        && policy_path.starts_with(&spec.workspace_dir)
    {
        collect_workspace_ancestors(policy_path, &spec.workspace_dir, &mut protected_parents);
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

    // Explicitly re-deny protected workspace config/persistence paths (Seatbelt last-match wins).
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

    // Protect & hide the active `--policy` file inside the workspace regardless of filename.
    if let Some(policy_path) = &spec.active_policy_path
        && policy_path.starts_with(&spec.workspace_dir)
    {
        let p = escape_sb(&policy_path.to_string_lossy());
        sb.push_str(&format!(
            "(deny file-write* (literal \"{p}\"))\n(deny file-read* (literal \"{p}\"))\n"
        ));
    }

    sb
}

fn collect_workspace_ancestors(target: &Path, workspace: &Path, out: &mut BTreeSet<PathBuf>) {
    let mut cursor = target.parent();
    while let Some(parent) = cursor {
        if parent == workspace || !parent.starts_with(workspace) {
            break;
        }
        out.insert(parent.to_path_buf());
        cursor = parent.parent();
    }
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
/// `.` or `+` (common in macOS `/private/var/folders/...`) match literally in Seatbelt `(regex #"...")`.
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
    fn seatbelt_profile_is_deny_default_and_blocks_keychain_ipc_writes_and_credentials() {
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
            active_policy_path: Some("/Users/dev/my-repo/custom-policy.yaml".into()),
            allow_degraded_sandbox: false,
        };
        let profile = generate_seatbelt_profile(49152, &spec, Some("/Users/dev"));
        assert!(profile.contains("(deny default)"));
        assert!(!profile.contains("(allow default)"));
        assert!(profile.contains("(allow network-outbound (remote tcp \"localhost:49152\"))"));
        // Keychain, launchd, mDNSResponder, and LaunchServices MUST NOT be in mach-lookup!
        assert!(!profile.contains("SecurityServer"));
        assert!(!profile.contains("mDNSResponder"));
        assert!(!profile.contains("com.apple.lsd"));
        assert!(profile.contains("/Users/dev/Library/Keychains"));
        assert!(profile.contains("(deny file-read* (subpath \"/Users/dev\"))"));
        assert!(profile.contains("(allow file-read* (subpath \"/Users/dev/my-repo\")"));
        assert!(profile.contains("/Users/dev/.claude.json"));
        assert!(profile.contains("/Users/dev/.config/gcloud"));
        assert!(profile.contains("/Users/dev/.azure"));
        assert!(profile.contains("(deny file-write-unlink (literal \"/Users/dev/my-repo/.git\"))"));
        assert!(profile.contains("/Users/dev/my-repo/.claude"));
        assert!(profile.contains("/Users/dev/my-repo/custom-policy.yaml"));
        assert!(profile.contains("/Users/dev/.ssh"));
    }
}
