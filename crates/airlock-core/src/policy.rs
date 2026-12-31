//! YAML policy schema, built-in agent presets, and policy validation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::budget::AutonomyBudget;
use crate::path::{
    host_matches_pattern, path_matches_prefix, path_matches_suffix, validate_and_canonicalize_path,
};
use crate::taint::{TaintKind, TaintState};

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to parse policy YAML: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    #[error("unsupported policy version {0} (expected 1)")]
    UnsupportedVersion(u32),
    #[error("invalid policy configuration: {0}")]
    Invalid(String),
}

/// Built-in starter presets for common AI coding agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentPreset {
    ClaudeCode,
    Codex,
    OpenCode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub version: u32,
    #[serde(default = "default_agent_name")]
    pub agent: String,
    #[serde(default)]
    pub preset: Option<AgentPreset>,
    #[serde(default = "default_initial_taint")]
    pub initial_taint: TaintState,
    #[serde(default)]
    pub budget: BudgetConfig,
    #[serde(default)]
    pub env: EnvConfig,
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretRule>,
    #[serde(default)]
    pub filesystem: FilesystemConfig,
    #[serde(default)]
    pub rules: RulesConfig,
}

/// Controls which host environment variables are permitted into the sandboxed child.
/// Airlock uses an allowlist-by-default model: only safe baseline locale/terminal vars
/// plus variables explicitly listed here pass through (SPEC S1, S11).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EnvConfig {
    #[serde(default)]
    pub passthrough: Vec<String>,
}

fn default_agent_name() -> String {
    "generic-agent".to_string()
}

fn default_initial_taint() -> TaintState {
    TaintState::PrivateOnly
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetConfig {
    #[serde(default = "default_max_requests")]
    pub max_requests: u64,
    #[serde(default = "default_max_external_egress_mb")]
    pub max_external_egress_mb: u64,
    #[serde(default)]
    pub max_llm_egress_mb: Option<u64>,
    #[serde(default = "default_max_consecutive_denies")]
    pub max_consecutive_denies: u32,
    #[serde(default)]
    pub max_cost_usd: Option<u64>,
}

fn default_max_requests() -> u64 {
    2000
}
fn default_max_external_egress_mb() -> u64 {
    25
}
fn default_max_consecutive_denies() -> u32 {
    15
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            max_requests: default_max_requests(),
            max_external_egress_mb: default_max_external_egress_mb(),
            max_llm_egress_mb: Some(500),
            max_consecutive_denies: default_max_consecutive_denies(),
            max_cost_usd: None,
        }
    }
}

impl BudgetConfig {
    pub fn to_autonomy_budget(&self) -> AutonomyBudget {
        AutonomyBudget {
            max_requests: self.max_requests,
            used_requests: 0,
            max_external_egress_bytes: self.max_external_egress_mb.saturating_mul(1024 * 1024),
            used_external_egress_bytes: 0,
            max_llm_egress_bytes: self
                .max_llm_egress_mb
                .map(|mb| mb.saturating_mul(1024 * 1024)),
            used_llm_egress_bytes: 0,
            max_consecutive_denies: self.max_consecutive_denies,
            consecutive_denies: 0,
            max_cost_usd_micros: self.max_cost_usd.map(|d| d.saturating_mul(1_000_000)),
            used_cost_usd_micros: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRule {
    pub source_env: String,
    #[serde(default = "default_ghost_prefix")]
    pub ghost_prefix: String,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub allow_basic_auth: bool,
    /// When false (default), Ghost Credentials are ONLY swapped in request headers (and HTTP
    /// Basic Auth if `allow_basic_auth: true`), NEVER inside URL paths or query strings.
    /// Keeping URL swapping off by default prevents allowed pages that echo their URL from
    /// reflecting real secrets back to the agent (SPEC S1).
    #[serde(default)]
    pub allow_url_swap: bool,
    #[serde(default = "default_true")]
    pub reject_foreign_credentials: bool,
}

fn default_ghost_prefix() -> String {
    "al_ghost_".to_string()
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemConfig {
    #[serde(default = "default_writable")]
    pub writable: Vec<String>,
    #[serde(default = "default_true")]
    pub isolate_tool_caches: bool,
    /// When true (default), `$HOME` is exposed to the sandboxed agent via an **allowlist-only**
    /// view containing only the workspace, optional `agent_state_dir`, user developer toolchains
    /// (`~/.cargo/bin`, `~/.rustup`, `~/.nvm`, `~/.local/bin`, `~/.gitconfig`, etc.), and any
    /// extra entries listed in `allow_read`. All other dotfiles, cloud logins (`~/.claude.json`,
    /// `~/.config/gcloud`, `~/.azure`), browser profiles, and personal files in `$HOME` are
    /// completely hidden by default (SPEC S11).
    #[serde(default = "default_true")]
    pub isolate_home: bool,
    /// Additional paths inside `$HOME` to expose read-only when `isolate_home: true`
    /// (e.g. custom SDK directories or non-secret config files). Never overrides `deny_read`.
    #[serde(default)]
    pub allow_read: Vec<String>,
    /// Optional persistent directory for sandboxed agent runtime state (`CLAUDE_CONFIG_DIR`,
    /// `CODEX_HOME`, `XDG_STATE_HOME`, `XDG_DATA_HOME`) so conversation history and
    /// sandbox-specific settings survive across sessions (e.g. `~/.local/share/airlock/my-repo`).
    /// When omitted (`None`), agent state is ephemeral and wiped on exit.
    #[serde(default)]
    pub agent_state_dir: Option<String>,
    /// When false (default), Linux seccomp blocks `socket(AF_UNIX, ...)` (while keeping
    /// anonymous `socketpair` allowed) so host Unix sockets anywhere in `$HOME` or `/run`
    /// (e.g. 1Password, Docker Desktop) cannot be reached. Set true only if an in-sandbox
    /// workload genuinely requires local Unix sockets.
    #[serde(default)]
    pub allow_unix_sockets: bool,
    #[serde(default = "default_deny_write")]
    pub deny_write: Vec<String>,
    #[serde(default = "default_deny_read")]
    pub deny_read: Vec<String>,
}

fn default_writable() -> Vec<String> {
    vec!["./".to_string()]
}

fn default_deny_write() -> Vec<String> {
    vec![
        ".git/config".to_string(),
        ".git/hooks".to_string(),
        ".gitmodules".to_string(),
        "airlock.yaml".to_string(),
        ".envrc".to_string(),
        ".mcp.json".to_string(),
        ".vscode".to_string(),
        ".claude".to_string(),
    ]
}

fn default_deny_read() -> Vec<String> {
    vec![
        "~/.ssh".to_string(),
        "~/.aws".to_string(),
        "~/.gnupg".to_string(),
        "~/.kube".to_string(),
        "~/.netrc".to_string(),
        "~/.config/gh".to_string(),
        "~/.config/gcloud".to_string(),
        "~/.azure".to_string(),
        "~/.claude.json".to_string(),
        "~/.claude/.credentials.json".to_string(),
        "~/.codex/auth.json".to_string(),
        "~/.npmrc".to_string(),
        "~/.git-credentials".to_string(),
        "~/.docker/config.json".to_string(),
        "~/.pypirc".to_string(),
        "~/.cargo/credentials.toml".to_string(),
        "~/.cargo/credentials".to_string(),
        "~/.gem/credentials".to_string(),
        "~/.composer/auth.json".to_string(),
        "~/.pgpass".to_string(),
        "~/.my.cnf".to_string(),
        "~/.vault-token".to_string(),
        "~/.terraform.d".to_string(),
        "~/.config/helm".to_string(),
        "~/.config/doctl".to_string(),
        "~/.config/op".to_string(),
        "~/.config/1Password".to_string(),
        "~/.config/stripe".to_string(),
        "~/.config/vercel".to_string(),
        "~/.config/netlify".to_string(),
        "~/.config/fly".to_string(),
        "~/.config/sops".to_string(),
        "~/.config/age".to_string(),
        "~/.mozilla".to_string(),
        "~/.librewolf".to_string(),
        "~/.config/google-chrome".to_string(),
        "~/.config/chromium".to_string(),
        "~/.config/BraveSoftware".to_string(),
        "~/.config/vivaldi".to_string(),
        "~/.config/opera".to_string(),
        "~/.config/microsoft-edge".to_string(),
    ]
}

impl Default for FilesystemConfig {
    fn default() -> Self {
        Self {
            writable: default_writable(),
            isolate_tool_caches: true,
            isolate_home: true,
            allow_read: Vec::new(),
            agent_state_dir: None,
            allow_unix_sockets: false,
            deny_write: default_deny_write(),
            deny_read: default_deny_read(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RulesConfig {
    #[serde(default)]
    pub trusted_infra: Vec<HostRule>,
    #[serde(default)]
    pub private_sources: Vec<HostRule>,
    #[serde(default)]
    pub package_registries: Vec<HostRule>,
    #[serde(default)]
    pub untrusted_sources: Vec<HostRule>,
    /// Telemetry / noisy background hosts denied cleanly with 403 without tainting
    /// the session or incrementing `consecutive_denies`.
    #[serde(default)]
    pub silent_deny: Vec<HostRule>,
    #[serde(default)]
    pub mcp: Vec<McpRule>,
    #[serde(default)]
    pub on_lockdown: LockdownConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HostRule {
    pub host: String,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub path_suffix: Option<String>,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub require_secret: Option<String>,
    #[serde(default)]
    pub allow_private_ip: bool,
    #[serde(default)]
    pub allow_loopback: bool,
    /// When false (default), plain unencrypted HTTP (`http://`) is denied.
    /// Note: Ghost Credentials are NEVER swapped over plain HTTP even when `allow_http: true`.
    #[serde(default)]
    pub allow_http: bool,
    /// On `trusted_infra` LLM API rules, when false (default), Airlock inspects JSON request
    /// bodies and `anthropic-beta` headers to block server-side outbound side doors (`mcp_servers`,
    /// `web_fetch`, `web_search`, remote `mcp`/`server_url` tools) that would allow the LLM
    /// provider to make outbound network calls on the agent's behalf (SPEC S3, S8).
    /// Note: server-side outbound tools are ALWAYS blocked under `LOCKED_DOWN` even if true.
    #[serde(default)]
    pub allow_server_side_tools: bool,
    /// On `trusted_infra` rules, `require_secret` is mandatory by default so an agent cannot
    /// exfiltrate data through an LLM provider using an attacker's own API key (SPEC S9).
    /// Set `allow_unauthenticated: true` only for keyless local/self-hosted endpoints.
    #[serde(default)]
    pub allow_unauthenticated: bool,
    #[serde(default)]
    pub taints_as: Option<TaintKind>,
}

impl HostRule {
    /// Checks whether this rule matches the normalized host, canonical path, and HTTP method.
    pub fn matches(&self, normalized_host: &str, canonical_path: &str, method: &str) -> bool {
        if !host_matches_pattern(normalized_host, &self.host) {
            return false;
        }
        if let Some(prefix) = &self.path_prefix
            && !path_matches_prefix(canonical_path, prefix)
        {
            return false;
        }
        if let Some(suffix) = &self.path_suffix
            && !path_matches_suffix(canonical_path, suffix)
        {
            return false;
        }
        self.methods.is_empty() || self.methods.iter().any(|m| m.eq_ignore_ascii_case(method))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct McpRule {
    pub host: String,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub allow_tools: Vec<String>,
    #[serde(default)]
    pub taint_tools_as_untrusted: Vec<String>,
    #[serde(default)]
    pub deny_methods: Vec<String>,
    #[serde(default)]
    pub deny_tools_on_lockdown: Vec<String>,
    #[serde(default)]
    pub allow_private_ip: bool,
    #[serde(default)]
    pub allow_loopback: bool,
    /// When false (default), plain unencrypted HTTP (`http://`) is denied on this MCP endpoint.
    #[serde(default)]
    pub allow_http: bool,
}

impl McpRule {
    pub fn matches_endpoint(&self, normalized_host: &str, canonical_path: &str) -> bool {
        if !host_matches_pattern(normalized_host, &self.host) {
            return false;
        }
        if let Some(prefix) = &self.path_prefix
            && !path_matches_prefix(canonical_path, prefix)
        {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LockdownConfig {
    #[serde(default)]
    pub allow: Vec<HostRule>,
}

impl PolicyConfig {
    /// Parses a YAML string into a validated `PolicyConfig`, merging any configured preset defaults.
    pub fn from_yaml(yaml: &str) -> Result<Self, PolicyError> {
        let mut cfg: PolicyConfig = serde_yaml_ng::from_str(yaml)?;
        if cfg.version != 1 {
            return Err(PolicyError::UnsupportedVersion(cfg.version));
        }
        if let Some(preset) = cfg.preset {
            cfg.apply_preset_defaults(preset);
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Generates a ready-to-use starter policy for a given AI agent preset.
    pub fn default_for_preset(preset: AgentPreset) -> Self {
        let agent = match preset {
            AgentPreset::ClaudeCode => "claude-code",
            AgentPreset::Codex => "codex",
            AgentPreset::OpenCode => "opencode",
        };
        let mut cfg = Self {
            version: 1,
            agent: agent.to_string(),
            preset: Some(preset),
            initial_taint: TaintState::PrivateOnly,
            budget: BudgetConfig::default(),
            env: EnvConfig::default(),
            secrets: BTreeMap::new(),
            filesystem: FilesystemConfig::default(),
            rules: RulesConfig::default(),
        };
        cfg.apply_preset_defaults(preset);
        cfg
    }

    fn apply_preset_defaults(&mut self, preset: AgentPreset) {
        let is_blank_template = self.secrets.is_empty() && self.rules.untrusted_sources.is_empty();

        // Populate starter secret stubs when generating a fresh preset via `airlock init`.
        if is_blank_template {
            let secret_stubs: Vec<(&str, &str, &str, Vec<&str>, bool)> = match preset {
                AgentPreset::ClaudeCode => vec![
                    (
                        "ANTHROPIC_API_KEY",
                        "REAL_ANTHROPIC_API_KEY",
                        "sk-ant-alghost-",
                        vec!["api.anthropic.com"],
                        false,
                    ),
                    (
                        "GITHUB_TOKEN",
                        "REAL_GITHUB_TOKEN",
                        "al_ghost_gh_",
                        vec!["api.github.com", "github.com"],
                        true,
                    ),
                ],
                AgentPreset::Codex => vec![
                    (
                        "OPENAI_API_KEY",
                        "REAL_OPENAI_API_KEY",
                        "sk-alghost-",
                        vec!["api.openai.com"],
                        false,
                    ),
                    (
                        "GITHUB_TOKEN",
                        "REAL_GITHUB_TOKEN",
                        "al_ghost_gh_",
                        vec!["api.github.com", "github.com"],
                        true,
                    ),
                ],
                AgentPreset::OpenCode => vec![
                    (
                        "ANTHROPIC_API_KEY",
                        "REAL_ANTHROPIC_API_KEY",
                        "sk-ant-alghost-",
                        vec!["api.anthropic.com"],
                        false,
                    ),
                    (
                        "OPENAI_API_KEY",
                        "REAL_OPENAI_API_KEY",
                        "sk-alghost-",
                        vec!["api.openai.com"],
                        false,
                    ),
                    (
                        "GITHUB_TOKEN",
                        "REAL_GITHUB_TOKEN",
                        "al_ghost_gh_",
                        vec!["api.github.com", "github.com"],
                        true,
                    ),
                ],
            };
            for (env_name, source_env, ghost_prefix, hosts, allow_basic_auth) in secret_stubs {
                self.secrets.insert(
                    env_name.to_string(),
                    SecretRule {
                        source_env: source_env.to_string(),
                        ghost_prefix: ghost_prefix.to_string(),
                        allowed_hosts: hosts.into_iter().map(String::from).collect(),
                        allow_basic_auth,
                        allow_url_swap: false,
                        reject_foreign_credentials: true,
                    },
                );
            }
        }

        let llm_endpoints: Vec<(&str, &str, &str)> = match preset {
            AgentPreset::ClaudeCode => vec![
                ("api.anthropic.com", "/v1/messages", "ANTHROPIC_API_KEY"),
                ("api.anthropic.com", "/api/", "ANTHROPIC_API_KEY"),
            ],
            AgentPreset::Codex => vec![
                ("api.openai.com", "/v1/responses", "OPENAI_API_KEY"),
                ("api.openai.com", "/v1/chat/completions", "OPENAI_API_KEY"),
            ],
            AgentPreset::OpenCode => vec![
                ("api.anthropic.com", "/v1/messages", "ANTHROPIC_API_KEY"),
                ("api.openai.com", "/v1/responses", "OPENAI_API_KEY"),
            ],
        };

        for (host, path_prefix, env_name) in llm_endpoints {
            if !self.secrets.contains_key(env_name) {
                continue;
            }
            let has_trusted = self.rules.trusted_infra.iter().any(|r| {
                r.host.eq_ignore_ascii_case(host) && r.path_prefix.as_deref() == Some(path_prefix)
            });
            if !has_trusted {
                self.rules.trusted_infra.push(HostRule {
                    host: host.to_string(),
                    path_prefix: Some(path_prefix.to_string()),
                    methods: vec!["POST".to_string(), "GET".to_string()],
                    require_secret: Some(env_name.to_string()),
                    ..Default::default()
                });
            }
            let has_lockdown = self.rules.on_lockdown.allow.iter().any(|r| {
                r.host.eq_ignore_ascii_case(host) && r.path_prefix.as_deref() == Some(path_prefix)
            });
            if !has_lockdown {
                self.rules.on_lockdown.allow.push(HostRule {
                    host: host.to_string(),
                    path_prefix: Some(path_prefix.to_string()),
                    methods: vec!["POST".to_string(), "GET".to_string()],
                    ..Default::default()
                });
            }
        }

        // Silent-deny noisy background telemetry so interactive coding agents don't trip
        // the retry-loop circuit breaker on harmless analytics pings.
        if matches!(preset, AgentPreset::ClaudeCode | AgentPreset::OpenCode) {
            for telemetry_host in ["statsig.anthropic.com", "*.ingest.sentry.io"] {
                if !self
                    .rules
                    .silent_deny
                    .iter()
                    .any(|r| r.host.eq_ignore_ascii_case(telemetry_host))
                {
                    self.rules.silent_deny.push(HostRule {
                        host: telemetry_host.to_string(),
                        ..Default::default()
                    });
                }
            }
        }

        // When generating a blank starter template (`airlock init`), include:
        // - Read-only GitHub rules (`GET`/`HEAD` on `api.github.com` & `github.com`, plus
        //   `POST /*/git-upload-pack` for `git fetch`/`pull`/`clone`) marked `taints_as: BOTH`
        //   so reading external GitHub issues/PRs immediately enters `LOCKED_DOWN` and unscoped
        //   writes (such as `POST /gists` or `git-receive-pack`) are denied by default. Users
        //   who want write access explicitly add a repo-scoped rule (`path_prefix: "/repos/org/repo/"`).
        // - Read-only package registries in both `package_registries` and `on_lockdown.allow`
        //   so `npm`/`cargo`/`pip` installs work out of the box even with `initial_taint: PRIVATE_ONLY`.
        if is_blank_template {
            for gh_host in ["api.github.com", "github.com"] {
                self.rules.private_sources.push(HostRule {
                    host: gh_host.to_string(),
                    methods: vec!["GET".to_string(), "HEAD".to_string()],
                    taints_as: Some(TaintKind::Both),
                    ..Default::default()
                });
                self.rules.on_lockdown.allow.push(HostRule {
                    host: gh_host.to_string(),
                    methods: vec!["GET".to_string(), "HEAD".to_string()],
                    ..Default::default()
                });
            }
            // Git smart-HTTP `git fetch`/`git pull`/`git clone` requires `POST /*/git-upload-pack`
            // (while `git push` uses `/git-receive-pack` and remains denied).
            self.rules.private_sources.push(HostRule {
                host: "github.com".to_string(),
                path_suffix: Some("/git-upload-pack".to_string()),
                methods: vec!["POST".to_string()],
                taints_as: Some(TaintKind::Both),
                ..Default::default()
            });
            self.rules.on_lockdown.allow.push(HostRule {
                host: "github.com".to_string(),
                path_suffix: Some("/git-upload-pack".to_string()),
                methods: vec!["POST".to_string()],
                ..Default::default()
            });
            for reg in [
                "registry.npmjs.org",
                "crates.io",
                "index.crates.io",
                "static.crates.io",
                "pypi.org",
                "files.pythonhosted.org",
            ] {
                self.rules.package_registries.push(HostRule {
                    host: reg.to_string(),
                    methods: vec!["GET".to_string(), "HEAD".to_string()],
                    taints_as: Some(TaintKind::Untrusted),
                    ..Default::default()
                });
                self.rules.on_lockdown.allow.push(HostRule {
                    host: reg.to_string(),
                    methods: vec!["GET".to_string(), "HEAD".to_string()],
                    ..Default::default()
                });
            }
            self.rules.untrusted_sources.push(HostRule {
                host: "*".to_string(),
                ..Default::default()
            });
        }
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.budget.max_requests == 0 {
            return Err(PolicyError::Invalid(
                "budget.max_requests must be > 0".into(),
            ));
        }
        if let Some(dir) = &self.filesystem.agent_state_dir {
            let trimmed = dir.trim().trim_end_matches('/');
            if trimmed.is_empty()
                || matches!(
                    trimmed,
                    "/" | "~" | "." | "~/.claude" | "~/.codex" | "~/.ssh" | "~/.aws"
                )
            {
                return Err(PolicyError::Invalid(format!(
                    "filesystem.agent_state_dir '{dir}' must point to a dedicated isolated directory (not home, workspace root, or ~/.claude/~/.codex)"
                )));
            }
        }
        for (name, secret) in &self.secrets {
            if name.trim().is_empty() || secret.source_env.trim().is_empty() {
                return Err(PolicyError::Invalid(format!(
                    "secret '{name}' must have a non-empty name and source_env"
                )));
            }
            if secret.ghost_prefix.len() < 4 {
                return Err(PolicyError::Invalid(format!(
                    "secret '{name}' ghost_prefix must be at least 4 characters"
                )));
            }
            if secret.allowed_hosts.is_empty() {
                return Err(PolicyError::Invalid(format!(
                    "secret '{name}' must specify at least one allowed_host"
                )));
            }
        }
        for rule in self
            .rules
            .trusted_infra
            .iter()
            .chain(&self.rules.private_sources)
            .chain(&self.rules.package_registries)
            .chain(&self.rules.untrusted_sources)
            .chain(&self.rules.silent_deny)
            .chain(&self.rules.on_lockdown.allow)
        {
            if let Some(prefix) = &rule.path_prefix {
                validate_and_canonicalize_path(prefix).map_err(|e| {
                    PolicyError::Invalid(format!("invalid path_prefix '{prefix}': {e}"))
                })?;
            }
            if let Some(suffix) = &rule.path_suffix {
                validate_and_canonicalize_path(suffix).map_err(|e| {
                    PolicyError::Invalid(format!("invalid path_suffix '{suffix}': {e}"))
                })?;
            }
            if let Some(req_secret) = &rule.require_secret
                && !self.secrets.contains_key(req_secret)
            {
                return Err(PolicyError::Invalid(format!(
                    "rule for '{}' references unknown require_secret '{req_secret}'",
                    rule.host
                )));
            }
        }
        // Trusted infra rules stay open even under LOCKED_DOWN and do not taint the session,
        // so they MUST pin a Ghost Credential with `reject_foreign_credentials: true` unless
        // `allow_unauthenticated: true` is explicitly set (blocks attacker-key LLM exfiltration).
        for rule in &self.rules.trusted_infra {
            if rule.allow_unauthenticated {
                continue;
            }
            let Some(req_secret) = &rule.require_secret else {
                return Err(PolicyError::Invalid(format!(
                    "rules.trusted_infra['{}'] must set `require_secret` to pin a Ghost Credential (prevents attacker-supplied API keys), or explicitly set `allow_unauthenticated: true`",
                    rule.host
                )));
            };
            let secret = self.secrets.get(req_secret).ok_or_else(|| {
                PolicyError::Invalid(format!(
                    "rules.trusted_infra['{}'] references unknown require_secret '{req_secret}'",
                    rule.host
                ))
            })?;
            if !secret.reject_foreign_credentials {
                return Err(PolicyError::Invalid(format!(
                    "secret '{req_secret}' used by rules.trusted_infra['{}'] must have `reject_foreign_credentials: true`",
                    rule.host
                )));
            }
            let host_covered = secret
                .allowed_hosts
                .iter()
                .any(|p| host_matches_pattern(&rule.host, p) || p.eq_ignore_ascii_case(&rule.host));
            if !host_covered {
                return Err(PolicyError::Invalid(format!(
                    "secret '{req_secret}' allowed_hosts does not cover rules.trusted_infra['{}']",
                    rule.host
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_example_policy_yaml() {
        let yaml = include_str!("../../../airlock.example.yaml");
        let cfg = PolicyConfig::from_yaml(yaml).expect("example policy must parse cleanly");
        assert_eq!(cfg.version, 1);
        assert_eq!(cfg.initial_taint, TaintState::PrivateOnly);
        assert!(cfg.secrets.contains_key("GITHUB_TOKEN"));
        assert!(cfg.secrets.contains_key("ANTHROPIC_API_KEY"));
        assert_eq!(cfg.rules.mcp.len(), 1);
    }

    #[test]
    fn rejects_invalid_policy_version_and_traversal_prefix() {
        assert!(PolicyConfig::from_yaml("version: 2\n").is_err());
        let bad_prefix = r#"
version: 1
rules:
  private_sources:
    - host: "api.github.com"
      path_prefix: "/repos/../secret"
"#;
        assert!(PolicyConfig::from_yaml(bad_prefix).is_err());
    }

    #[test]
    fn claude_code_preset_includes_github_secret_registries_and_silent_deny() {
        let cfg = PolicyConfig::default_for_preset(AgentPreset::ClaudeCode);
        cfg.validate().expect("preset policy must validate");
        assert!(cfg.secrets.contains_key("ANTHROPIC_API_KEY"));
        assert!(cfg.secrets.contains_key("GITHUB_TOKEN"));
        assert_eq!(cfg.budget.max_consecutive_denies, 15);
        assert!(
            cfg.rules
                .trusted_infra
                .iter()
                .any(|r| r.host == "api.anthropic.com" && r.path_prefix.as_deref() == Some("/api/"))
        );
        assert!(
            cfg.rules
                .silent_deny
                .iter()
                .any(|r| r.host == "statsig.anthropic.com")
        );
        assert!(
            cfg.rules
                .private_sources
                .iter()
                .any(|r| r.host == "api.github.com")
        );
        assert!(
            cfg.rules
                .private_sources
                .iter()
                .any(|r| r.host == "github.com")
        );
        assert!(
            cfg.rules
                .on_lockdown
                .allow
                .iter()
                .any(|r| r.host == "api.github.com" && r.methods.iter().any(|m| m == "GET"))
        );
        assert!(
            cfg.rules
                .on_lockdown
                .allow
                .iter()
                .any(|r| r.host == "registry.npmjs.org" && r.methods.iter().any(|m| m == "GET"))
        );
    }

    #[test]
    fn parses_env_passthrough_yaml() {
        let yaml = r#"
version: 1
env:
  passthrough:
    - NODE_ENV
    - RUSTFLAGS
"#;
        let cfg = PolicyConfig::from_yaml(yaml).unwrap();
        assert_eq!(cfg.env.passthrough, vec!["NODE_ENV", "RUSTFLAGS"]);
        assert!(cfg.filesystem.isolate_home);
    }

    #[test]
    fn rejects_unauthenticated_trusted_infra_rule_without_require_secret() {
        let bad_yaml = r#"
version: 1
rules:
  trusted_infra:
    - host: "api.openai.com"
      path_prefix: "/v1/responses"
"#;
        assert!(
            PolicyConfig::from_yaml(bad_yaml).is_err(),
            "trusted_infra without require_secret MUST be rejected by default"
        );
    }
}
