//! Cross-platform sandbox launch specification shared between host CLI and sandbox init.

use std::path::PathBuf;

use airlock_core::FilesystemConfig;
use serde::{Deserialize, Serialize};

/// Sensitive host environment variables always stripped before spawning the sandboxed agent,
/// even if explicitly listed in `env.passthrough` (SPEC S11).
pub const DANGEROUS_HOST_ENV_VARS: &[&str] = &[
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "DBUS_SESSION_BUS_ADDRESS",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "DOCKER_HOST",
    "PODMAN_HOST",
    "KUBECONFIG",
    "TMUX",
    "TMUX_PANE",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "NO_PROXY",
    "no_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// Baseline non-secret host environment variables allowed into the sandboxed child by default.
/// Everything else is stripped unless explicitly listed in `policy.env.passthrough` (SPEC S1, S11).
pub const SAFE_PASSTHROUGH_ENV_VARS: &[&str] = &[
    // POSIX / shell / terminal
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "COLORTERM",
    "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION",
    "COLUMNS",
    "LINES",
    // Locale / timezone / editor
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_COLLATE",
    "LC_MESSAGES",
    "LC_MONETARY",
    "LC_NUMERIC",
    "LC_TIME",
    "TZ",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "__CF_USER_TEXT_ENCODING",
    // Color / CLI formatting
    "NO_COLOR",
    "FORCE_COLOR",
    "CLICOLOR",
    "CLICOLOR_FORCE",
    // Non-runtime XDG paths & tool caches (cache vars are overridden when isolate_tool_caches=true)
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "TMPDIR",
    "CARGO_HOME",
    "NPM_CONFIG_CACHE",
    "PIP_CACHE_DIR",
    // Non-secret language toolchain paths
    "RUSTUP_HOME",
    "RUST_BACKTRACE",
    "RUST_LOG",
    "GOPATH",
    "GOROOT",
    "VIRTUAL_ENV",
    "CONDA_DEFAULT_ENV",
    "NVM_DIR",
    "PYENV_ROOT",
    "HOMEBREW_PREFIX",
    "HOMEBREW_CELLAR",
    "HOMEBREW_REPOSITORY",
];

/// Default user-installed developer toolchains and non-secret git config exposed read-only
/// inside `$HOME` when `filesystem.isolate_home` is `true` (default). Everything else under
/// `$HOME` (such as `~/.claude.json`, `~/.config/gcloud`, `~/.azure`, browser profiles,
/// `~/Documents`, shell history, and future CLI credential stores) is hidden by default
/// (SPEC S11).
pub const DEFAULT_HOME_ALLOW_READ: &[&str] = &[
    "~/.gitconfig",
    "~/.config/git",
    "~/.cargo/bin",
    "~/.rustup",
    "~/.nvm",
    "~/.fnm",
    "~/.volta",
    "~/.nodenv",
    "~/.bun",
    "~/.deno",
    "~/.pyenv",
    "~/.asdf",
    "~/.mise",
    "~/.rbenv",
    "~/.sdkman",
    "~/.nix-profile",
    "~/.conda",
    "~/miniconda3",
    "~/anaconda3",
    "~/miniforge3",
    "~/.local/bin",
    "~/.local/lib",
    "~/.local/share/uv",
    "~/.local/share/pipx",
    "~/.local/share/claude",
    "~/.local/share/mise",
    "~/.local/share/fnm",
    "~/.local/share/pnpm",
    "~/.local/state/nix",
    "~/go/bin",
    "~/bin",
];

/// Complete specification passed from host `airlock run` into the OS sandbox initializer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxSpec {
    pub command: Vec<String>,
    pub workspace_dir: PathBuf,
    pub session_tmp_dir: PathBuf,
    pub ca_bundle_path: PathBuf,
    pub proxy_auth_token: String,
    pub filesystem: FilesystemConfig,
    /// Ghost credentials and any extra env vars injected into the child.
    pub inject_env: Vec<(String, String)>,
    /// Real secret source env names stripped from the child environment.
    pub strip_env_keys: Vec<String>,
    /// Additional host env var names explicitly permitted into the child (`policy.env.passthrough`).
    #[serde(default)]
    pub env_passthrough: Vec<String>,
    /// Optional persistent directory for sandboxed agent runtime state (`CLAUDE_CONFIG_DIR`,
    /// `CODEX_HOME`, `XDG_STATE_HOME`, `XDG_DATA_HOME`). When `None`, agent state is placed
    /// inside `session_tmp_dir` and wiped on exit.
    #[serde(default)]
    pub agent_state_dir: Option<PathBuf>,
    /// Canonical path of the active policy file passed via `--policy` (or `./airlock.yaml`),
    /// protected & masked inside the sandbox regardless of filename if inside the workspace.
    #[serde(default)]
    pub active_policy_path: Option<PathBuf>,
    /// If true, warn and continue when an OS sandbox hardening step (e.g. Landlock or a mount)
    /// is unsupported by the host kernel. Default is false (fail closed).
    #[serde(default)]
    pub allow_degraded_sandbox: bool,
}

/// Expands a leading `~/` against the current `HOME` directory.
pub fn expand_tilde(path: &str, home: Option<&str>) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(h) = home
    {
        return PathBuf::from(h).join(rest);
    }
    if path == "~"
        && let Some(h) = home
    {
        return PathBuf::from(h);
    }
    PathBuf::from(path)
}

/// Builds the sanitized allowlist-by-default environment variable list for the sandboxed agent process.
pub fn build_child_env(
    spec: &SandboxSpec,
    proxy_port: u16,
    parent_env: impl IntoIterator<Item = (String, String)>,
) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = parent_env
        .into_iter()
        .filter(|(k, _)| {
            let allowed_by_policy = SAFE_PASSTHROUGH_ENV_VARS.contains(&k.as_str())
                || spec.env_passthrough.iter().any(|p| p == k);
            allowed_by_policy
                && !DANGEROUS_HOST_ENV_VARS
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(k))
                && !spec.strip_env_keys.iter().any(|s| s == k)
                && !spec.inject_env.iter().any(|(ik, _)| ik == k)
                && !matches!(
                    k.as_str(),
                    "HTTP_PROXY"
                        | "HTTPS_PROXY"
                        | "http_proxy"
                        | "https_proxy"
                        | "SSL_CERT_FILE"
                        | "NODE_EXTRA_CA_CERTS"
                        | "REQUESTS_CA_BUNDLE"
                        | "CURL_CA_BUNDLE"
                        | "GIT_SSL_CAINFO"
                        | "AWS_CA_BUNDLE"
                )
        })
        .collect();

    let proxy_url = format!(
        "http://airlock:{}@127.0.0.1:{proxy_port}",
        spec.proxy_auth_token
    );
    for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        env.push((key.to_string(), proxy_url.clone()));
    }
    env.push(("NO_PROXY".to_string(), String::new()));
    env.push(("no_proxy".to_string(), String::new()));

    let ca_str = spec.ca_bundle_path.to_string_lossy().into_owned();
    for key in [
        "SSL_CERT_FILE",
        "NODE_EXTRA_CA_CERTS",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        "AWS_CA_BUNDLE",
    ] {
        env.push((key.to_string(), ca_str.clone()));
    }

    if spec.filesystem.isolate_tool_caches {
        let tmp = spec.session_tmp_dir.join("tmp");
        let cache = spec.session_tmp_dir.join("cache");
        let cargo_home = cache.join("cargo");
        let npm_cache = cache.join("npm");
        let pip_cache = cache.join("pip");
        let ephemeral_agent_state = spec.session_tmp_dir.join("agent-state");
        let agent_state = spec
            .agent_state_dir
            .as_deref()
            .unwrap_or(&ephemeral_agent_state);
        let claude_dir = agent_state.join("claude");
        let codex_dir = agent_state.join("codex");
        let xdg_state = agent_state.join("xdg-state");
        let xdg_data = agent_state.join("xdg-data");
        for dir in [
            &tmp,
            &cargo_home,
            &npm_cache,
            &pip_cache,
            &claude_dir,
            &codex_dir,
            &xdg_state,
            &xdg_data,
        ] {
            let _ = std::fs::create_dir_all(dir);
        }

        env.retain(|(k, _)| {
            !matches!(
                k.as_str(),
                "TMPDIR"
                    | "CARGO_HOME"
                    | "NPM_CONFIG_CACHE"
                    | "PIP_CACHE_DIR"
                    | "XDG_CACHE_HOME"
                    | "XDG_STATE_HOME"
                    | "XDG_DATA_HOME"
                    | "CLAUDE_CONFIG_DIR"
                    | "CODEX_HOME"
            )
        });
        env.push(("TMPDIR".into(), tmp.to_string_lossy().into_owned()));
        env.push((
            "CARGO_HOME".into(),
            cargo_home.to_string_lossy().into_owned(),
        ));
        env.push((
            "NPM_CONFIG_CACHE".into(),
            npm_cache.to_string_lossy().into_owned(),
        ));
        env.push((
            "PIP_CACHE_DIR".into(),
            pip_cache.to_string_lossy().into_owned(),
        ));
        env.push((
            "XDG_CACHE_HOME".into(),
            cache.to_string_lossy().into_owned(),
        ));
        env.push((
            "XDG_STATE_HOME".into(),
            xdg_state.to_string_lossy().into_owned(),
        ));
        env.push((
            "XDG_DATA_HOME".into(),
            xdg_data.to_string_lossy().into_owned(),
        ));
        env.push((
            "CLAUDE_CONFIG_DIR".into(),
            claude_dir.to_string_lossy().into_owned(),
        ));
        env.push((
            "CODEX_HOME".into(),
            codex_dir.to_string_lossy().into_owned(),
        ));
    }

    for (k, v) in &spec.inject_env {
        env.push((k.clone(), v.clone()));
    }

    env
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_env_uses_allowlist_and_blocks_unlisted_host_secrets() {
        let tmp = std::env::temp_dir().join(format!("airlock-cfg-test-{}", std::process::id()));
        let spec = SandboxSpec {
            command: vec!["claude".into()],
            workspace_dir: "/workspace".into(),
            session_tmp_dir: tmp.clone(),
            ca_bundle_path: tmp.join("ca.pem"),
            proxy_auth_token: "tok123".into(),
            filesystem: FilesystemConfig::default(),
            inject_env: vec![("ANTHROPIC_API_KEY".into(), "sk-ant-alghost-abc".into())],
            strip_env_keys: vec!["REAL_ANTHROPIC_API_KEY".into()],
            env_passthrough: vec![
                "NODE_ENV".into(),
                // Dangerous & stripped vars MUST still be denied even if listed here:
                "SSH_AUTH_SOCK".into(),
                "REAL_ANTHROPIC_API_KEY".into(),
            ],
            agent_state_dir: None,
            active_policy_path: None,
            allow_degraded_sandbox: false,
        };

        let parent = vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("HOME".into(), "/home/dev".into()),
            ("NODE_ENV".into(), "development".into()),
            ("REAL_ANTHROPIC_API_KEY".into(), "sk-ant-REAL".into()),
            ("REAL_GITHUB_TOKEN".into(), "ghp_UNLISTED_REAL".into()),
            ("OPENAI_API_KEY".into(), "sk-UNLISTED_OPENAI".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "aws_secret".into()),
            ("SSH_AUTH_SOCK".into(), "/tmp/ssh-123/agent.1".into()),
            ("TMUX".into(), "/tmp/tmux-1000/default,123,0".into()),
        ];

        let child = build_child_env(&spec, 45678, parent);
        let has = |k: &str| child.iter().any(|(ck, _)| ck == k);
        let get = |k: &str| {
            child
                .iter()
                .find(|(ck, _)| ck == k)
                .map(|(_, v)| v.as_str())
        };

        assert_eq!(get("PATH"), Some("/usr/bin:/bin"));
        assert_eq!(get("HOME"), Some("/home/dev"));
        assert_eq!(get("NODE_ENV"), Some("development"));
        assert_eq!(get("ANTHROPIC_API_KEY"), Some("sk-ant-alghost-abc"));
        assert!(
            get("CLAUDE_CONFIG_DIR").is_some_and(|v| v.contains("agent-state/claude")),
            "CLAUDE_CONFIG_DIR should be redirected into isolated session dir"
        );
        assert!(
            get("CODEX_HOME").is_some_and(|v| v.contains("agent-state/codex")),
            "CODEX_HOME should be redirected into isolated session dir"
        );

        // Unlisted host secrets & dangerous IPC vars MUST be stripped!
        assert!(!has("REAL_ANTHROPIC_API_KEY"));
        assert!(!has("REAL_GITHUB_TOKEN"));
        assert!(!has("OPENAI_API_KEY"));
        assert!(!has("AWS_SECRET_ACCESS_KEY"));
        assert!(!has("SSH_AUTH_SOCK"));
        assert!(!has("TMUX"));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
