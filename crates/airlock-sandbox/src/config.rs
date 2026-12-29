//! Cross-platform sandbox launch specification shared between host CLI and sandbox init.

use std::path::PathBuf;

use airlock_core::FilesystemConfig;
use serde::{Deserialize, Serialize};

/// Sensitive host environment variables always stripped before spawning the sandboxed agent (SPEC S11).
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
    "NO_PROXY",
    "no_proxy",
    "ALL_PROXY",
    "all_proxy",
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

/// Builds the full sanitized environment variable list for the sandboxed agent process.
pub fn build_child_env(
    spec: &SandboxSpec,
    proxy_port: u16,
    parent_env: impl IntoIterator<Item = (String, String)>,
) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = parent_env
        .into_iter()
        .filter(|(k, _)| {
            !DANGEROUS_HOST_ENV_VARS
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
        let _ = std::fs::create_dir_all(&tmp);
        let _ = std::fs::create_dir_all(&cargo_home);
        let _ = std::fs::create_dir_all(&npm_cache);
        let _ = std::fs::create_dir_all(&pip_cache);

        env.retain(|(k, _)| {
            !matches!(
                k.as_str(),
                "TMPDIR" | "CARGO_HOME" | "NPM_CONFIG_CACHE" | "PIP_CACHE_DIR" | "XDG_CACHE_HOME"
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
    }

    for (k, v) in &spec.inject_env {
        env.push((k.clone(), v.clone()));
    }

    env
}
