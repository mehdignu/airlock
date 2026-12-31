//! Airlock CLI: `airlock run`, `airlock kill`, `airlock init`, and internal
//! single-threaded `__sandbox-init` entrypoint.

mod control;
mod persistence;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use airlock_core::{
    AgentPreset, AgentSession, PolicyConfig, SecretBinding, SecretValue, SecretVault,
    generate_ghost_token,
};
#[cfg(target_os = "linux")]
use airlock_proxy::serve_stream;
use airlock_proxy::{
    EphemeralCa, KillReason, ProxyConfig, ProxyState, StderrAuditSink, start_tcp_proxy,
    upstream_roots_with_extra_pem,
};
use airlock_sandbox::{SandboxSpec, build_child_env, expand_tilde, generate_seatbelt_profile};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use crate::control::{send_kill_command, start_control_socket};
use crate::persistence::{PersistenceSnapshot, QuarantineOutcome};

#[derive(Debug, Parser)]
#[command(
    name = "airlock",
    version,
    about = "Zero-Trust Egress Gateway & OS Sandbox for AI Agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run an AI agent command inside Airlock's Zero-Trust proxy and OS sandbox.
    Run {
        /// Path to policy YAML file (e.g. `./airlock.yaml`).
        #[arg(short, long)]
        policy: Option<PathBuf>,

        /// Built-in agent preset (used when `--policy` is omitted).
        #[arg(long, value_enum)]
        preset: Option<PresetArg>,

        /// Observe-only mode: logs would-be policy/taint denials without blocking
        /// (Ghost Token leaks and SSRF remain hard-blocked).
        #[arg(long)]
        audit: bool,

        /// Emit machine-readable JSON audit events to stderr.
        #[arg(long)]
        json: bool,

        /// Disable OS network/filesystem sandbox (proxy + Ghost Credentials still active).
        #[arg(long)]
        no_sandbox: bool,

        /// Warn and continue if an OS sandbox hardening step (such as Landlock LSM or a
        /// private `/tmp` mount) is unsupported on this kernel instead of failing closed.
        #[arg(long)]
        allow_degraded_sandbox: bool,

        /// Optional persistent host directory for sandboxed agent runtime state
        /// (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `XDG_STATE_HOME`, `XDG_DATA_HOME`) so
        /// conversation history & sandbox settings survive across sessions (overrides
        /// `filesystem.agent_state_dir`).
        #[arg(long)]
        agent_state_dir: Option<PathBuf>,

        /// Additional TCP ports permitted for HTTPS CONNECT (default: 443).
        #[arg(long = "allow-connect-port")]
        allow_connect_ports: Vec<u16>,

        /// Additional PEM CA certificate bundle trusted for upstream HTTPS connections
        /// (e.g. corporate/internal PKI or local mock TLS servers).
        #[arg(long)]
        upstream_ca: Option<PathBuf>,

        /// Optional task ID tag for session audit metadata.
        #[arg(long, default_value = "local-task")]
        task_id: String,

        /// Command and arguments to execute inside Airlock (after `--`).
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },

    /// Instantly terminate a running local Airlock session and its child tree.
    Kill {
        /// Session ID (e.g. `al_sess_...`).
        session_id: String,
    },

    /// Generate a starter `airlock.yaml` policy file for an AI coding agent.
    Init {
        #[arg(long, value_enum, default_value_t = PresetArg::ClaudeCode)]
        preset: PresetArg,

        #[arg(short, long, default_value = "airlock.yaml")]
        output: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PresetArg {
    ClaudeCode,
    Codex,
    OpenCode,
}

impl From<PresetArg> for AgentPreset {
    fn from(value: PresetArg) -> Self {
        match value {
            PresetArg::ClaudeCode => AgentPreset::ClaudeCode,
            PresetArg::Codex => AgentPreset::Codex,
            PresetArg::OpenCode => AgentPreset::OpenCode,
        }
    }
}

/// RAII guard cleaning up the per-session ephemeral temp directory on exit/panic (SPEC L3).
struct SessionTempGuard(PathBuf);

impl Drop for SessionTempGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn main() -> ExitCode {
    // CRITICAL: Intercept internal `__sandbox-init` BEFORE creating any Tokio threads so
    // Linux `unshare(CLONE_NEWUSER | ...)` and `fork()` run strictly single-threaded!
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.get(1).map(String::as_str) == Some("__sandbox-init") {
        return handle_internal_sandbox_init(&raw_args[2..]);
    }

    let cli = Cli::parse();

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("[airlock] failed to initialize runtime: {e}");
            return ExitCode::from(126);
        }
    };

    let code = rt.block_on(async move {
        match cli.command {
            Commands::Init { preset, output } => match run_init(preset.into(), &output) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("[airlock] init error: {e}");
                    126
                }
            },
            Commands::Kill { session_id } => match send_kill_command(&session_id).await {
                Ok(()) => {
                    eprintln!("[airlock] killed session {session_id}");
                    0
                }
                Err(e) => {
                    eprintln!("[airlock] kill error: {e}");
                    1
                }
            },
            Commands::Run {
                policy,
                preset,
                audit,
                json,
                no_sandbox,
                allow_degraded_sandbox,
                agent_state_dir,
                allow_connect_ports,
                upstream_ca,
                task_id,
                cmd,
            } => {
                run_agent(
                    policy.as_deref(),
                    preset.map(Into::into),
                    audit,
                    json,
                    no_sandbox,
                    allow_degraded_sandbox,
                    agent_state_dir,
                    allow_connect_ports,
                    upstream_ca,
                    task_id,
                    cmd,
                )
                .await
            }
        }
    });

    ExitCode::from(code.clamp(0, 255) as u8)
}

fn handle_internal_sandbox_init(args: &[String]) -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        let mut bridge_fd: Option<i32> = None;
        let mut spec_fd: Option<i32> = None;
        let mut i = 0;
        while i + 1 < args.len() {
            match args[i].as_str() {
                "--bridge-fd" => bridge_fd = args[i + 1].parse().ok(),
                "--spec-fd" => spec_fd = args[i + 1].parse().ok(),
                _ => {}
            }
            i += 2;
        }
        if let (Some(b), Some(s)) = (bridge_fd, spec_fd) {
            airlock_sandbox::linux::run_sandbox_init(b, s);
        }
        eprintln!("[airlock-sandbox] missing --bridge-fd or --spec-fd");
        ExitCode::from(127)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        eprintln!("[airlock-sandbox] __sandbox-init is Linux-only");
        ExitCode::from(127)
    }
}

fn run_init(preset: AgentPreset, output: &Path) -> Result<()> {
    let policy = PolicyConfig::default_for_preset(preset);
    let yaml = serde_yaml_ng::to_string(&policy)?;
    fs::write(output, yaml).with_context(|| format!("writing {}", output.display()))?;
    eprintln!("[airlock] wrote starter policy to {}", output.display());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_agent(
    policy_path: Option<&Path>,
    preset: Option<AgentPreset>,
    audit: bool,
    json: bool,
    no_sandbox: bool,
    allow_degraded_sandbox: bool,
    cli_agent_state_dir: Option<PathBuf>,
    allow_connect_ports: Vec<u16>,
    upstream_ca: Option<PathBuf>,
    task_id: String,
    cmd: Vec<String>,
) -> i32 {
    // Harden host process against same-UID ptrace / `/proc/<pid>/mem` reads (SPEC S6).
    #[cfg(target_os = "linux")]
    if let Err(e) = airlock_sandbox::linux::harden_host_process() {
        eprintln!("[airlock] warning: failed to set PR_SET_DUMPABLE(0): {e}");
    }

    // 0. Validate workspace directory: NEVER allow running with `$HOME`, `/`, `/tmp`, or system roots writable!
    let workspace_dir = std::env::current_dir()
        .ok()
        .and_then(|p| fs::canonicalize(&p).ok().or(Some(p)))
        .unwrap_or_else(|| PathBuf::from("."));
    if let Err(e) = validate_safe_workspace_dir(&workspace_dir) {
        eprintln!("[airlock] unsafe workspace directory: {e}");
        return 126;
    }

    // 1. Load & validate policy (recording canonical active policy file path for sandbox masking).
    let (policy, active_policy_path) = match load_policy(policy_path, preset) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[airlock] policy error: {e}");
            return 126;
        }
    };

    // 2. Generate fork-safe OS CSPRNG session ID, proxy auth token, and Ghost Credentials (SPEC S5).
    let session_id = match random_hex_token("al_sess_", 16) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[airlock] CSPRNG error: {e}");
            return 126;
        }
    };
    let proxy_auth_token = match random_hex_token("al_pa_", 24) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[airlock] CSPRNG error: {e}");
            return 126;
        }
    };

    let PreparedSecrets {
        vault,
        inject_env,
        strip_env_keys,
    } = match build_secret_vault(&policy) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[airlock] secret initialization error: {e}");
            return 126;
        }
    };

    // 3. Create isolated ephemeral temp directory (`0700`) and ephemeral Root CA (SPEC S1, L3).
    //    On Linux prefer `/tmp` so `session_tmp_dir` never lands inside `$XDG_RUNTIME_DIR`
    //    (`/run/user/<uid>`), which is unconditionally masked inside the sandbox.
    let session_tmp_dir = {
        let dir_name = format!("airlock-session-{session_id}");
        let candidate = if cfg!(target_os = "linux") && Path::new("/tmp").is_dir() {
            let p = Path::new("/tmp").join(&dir_name);
            if fs::create_dir_all(&p).is_ok() {
                p
            } else {
                let fallback = std::env::temp_dir().join(&dir_name);
                if let Err(e) = fs::create_dir_all(&fallback) {
                    eprintln!("[airlock] failed to create session temp dir: {e}");
                    return 126;
                }
                fallback
            }
        } else {
            let fallback = std::env::temp_dir().join(&dir_name);
            if let Err(e) = fs::create_dir_all(&fallback) {
                eprintln!("[airlock] failed to create session temp dir: {e}");
                return 126;
            }
            fallback
        };
        fs::canonicalize(&candidate).unwrap_or(candidate)
    };
    let _ = fs::set_permissions(&session_tmp_dir, fs::Permissions::from_mode(0o700));
    let _tmp_guard = SessionTempGuard(session_tmp_dir.clone());

    let ca = match EphemeralCa::generate(&session_tmp_dir, &session_id) {
        Ok(ca) => ca,
        Err(e) => {
            eprintln!("[airlock] failed to generate ephemeral CA: {e}");
            return 126;
        }
    };
    let ca_bundle_path = ca.bundle_path().to_path_buf();

    // 4. Construct ProxyState and start host-only control socket (SPEC S6).
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let owner_id = std::env::var("USER").unwrap_or_else(|_| "local-user".into());
    let session = AgentSession::new(
        session_id.clone(),
        task_id,
        owner_id,
        policy.agent.clone(),
        &policy,
        now_ms,
    );

    let mut proxy_cfg = ProxyConfig::new(proxy_auth_token.clone());
    proxy_cfg.audit_mode = audit;
    if !allow_connect_ports.is_empty() {
        proxy_cfg.allowed_connect_ports.extend(allow_connect_ports);
    }
    if let Some(ca_path) = upstream_ca {
        let pem = match fs::read(&ca_path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!(
                    "[airlock] failed to read --upstream-ca '{}': {e}",
                    ca_path.display()
                );
                return 126;
            }
        };
        match upstream_roots_with_extra_pem(&pem) {
            Ok(roots) => proxy_cfg.upstream_roots = Some(roots),
            Err(e) => {
                eprintln!(
                    "[airlock] invalid --upstream-ca '{}': {e}",
                    ca_path.display()
                );
                return 126;
            }
        }
    }

    let audit_sink = Arc::new(StderrAuditSink::new(json));
    let state = ProxyState::new(session, policy.clone(), vault, ca, proxy_cfg, audit_sink);

    let _ctrl_guard = match start_control_socket(&session_id, Arc::clone(&state)) {
        Ok(g) => Some(g),
        Err(e) => {
            eprintln!("[airlock] warning: failed to bind control socket: {e}");
            None
        }
    };

    if audit {
        eprintln!(
            "[airlock] WARNING: running in --audit observe mode (session {session_id}); policy/taint denials are logged only (Ghost Token leaks & SSRF stay blocked)."
        );
    } else if !json {
        eprintln!(
            "[airlock] session={session_id} initial_taint={:?} sandbox={}",
            policy.initial_taint,
            if no_sandbox { "disabled" } else { "enabled" }
        );
    }

    // Optional persistent sandbox-only agent state dir (`--agent-state-dir` or `filesystem.agent_state_dir`).
    let resolved_agent_state_dir = match prepare_agent_state_dir(
        cli_agent_state_dir.as_deref(),
        policy.filesystem.agent_state_dir.as_deref(),
        &workspace_dir,
    ) {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("[airlock] invalid agent_state_dir: {e}");
            return 126;
        }
    };

    let persistence_before =
        PersistenceSnapshot::capture(&workspace_dir, &policy.filesystem.deny_write);

    let sandbox_spec = SandboxSpec {
        command: cmd.clone(),
        workspace_dir: workspace_dir.clone(),
        session_tmp_dir: session_tmp_dir.clone(),
        ca_bundle_path,
        proxy_auth_token,
        filesystem: policy.filesystem.clone(),
        inject_env,
        strip_env_keys,
        env_passthrough: policy.env.passthrough.clone(),
        agent_state_dir: resolved_agent_state_dir,
        active_policy_path,
        allow_degraded_sandbox,
    };

    // 5. Launch child inside OS sandbox (or direct TCP proxy when `--no-sandbox`).
    let mut exit_code = if !no_sandbox && cfg!(target_os = "linux") {
        #[cfg(target_os = "linux")]
        {
            run_linux_sandboxed(&sandbox_spec, Arc::clone(&state)).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            unreachable!()
        }
    } else {
        run_tcp_backed(&sandbox_spec, Arc::clone(&state), !no_sandbox).await
    };

    // 6. Quarantine any previously non-existent `deny_write` persistence files or newly
    //    created nested `.git` repositories before returning control to the user's shell (SPEC S11).
    //    Directories (such as `sub/.git`) are renamed in place rather than deleted so zero
    //    git history is lost.
    let quarantine_report = persistence_before.quarantine_created_deny_write(&session_id);
    for item in &quarantine_report.quarantined {
        match &item.outcome {
            QuarantineOutcome::Quarantined(dest) => eprintln!(
                "[airlock] SECURITY VIOLATION: sandboxed agent created protected path '{}'; quarantined to '{}' before exiting (no files deleted).",
                item.original.display(),
                dest.display()
            ),
            QuarantineOutcome::SymlinkUnlinked => eprintln!(
                "[airlock] SECURITY VIOLATION: sandboxed agent planted protected symlink '{}'; unlinked before exiting.",
                item.original.display()
            ),
            QuarantineOutcome::StillPresent(err) => eprintln!(
                "[airlock] CRITICAL SECURITY VIOLATION: FAILED TO QUARANTINE '{}' ({err}); PATH IS STILL ACTIVE IN WORKSPACE — DO NOT RUN UNSANDBOXED TOOLS HERE UNTIL REMOVED!",
                item.original.display()
            ),
        }
    }
    for (dir, err) in &quarantine_report.unreadable_paths {
        eprintln!(
            "[airlock] CRITICAL SECURITY VIOLATION: workspace path '{}' could not be scanned/inspected ({err}); review manually before running unsandboxed git or build tools.",
            dir.display()
        );
    }
    if quarantine_report.post_scan_flood_detected {
        eprintln!(
            "[airlock] SECURITY VIOLATION: workspace directory count exceeded post-run nested-.git scan cap (possible directory-flood evasion); review workspace before running unsandboxed git commands."
        );
    }
    if !quarantine_report.unverified_git_notices.is_empty() {
        let paths: Vec<String> = quarantine_report
            .unverified_git_notices
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        eprintln!(
            "[airlock] SECURITY NOTICE: pre-scan was truncated on a large workspace; review these nested .git paths before running git unsandboxed (not auto-renamed): {}",
            paths.join(", ")
        );
    }
    if quarantine_report.has_violation() && !(190..=193).contains(&exit_code) {
        exit_code = 194;
    }

    // 7. Post-run persistence audit warning if build/CI files changed during LOCKED_DOWN (SPEC S11).
    let final_sess = state.session_snapshot();
    if final_sess.taint_state.is_locked_down() {
        let changed = persistence_before.diff_modified();
        if !changed.is_empty() {
            let paths: Vec<String> = changed.iter().map(|p| p.display().to_string()).collect();
            eprintln!(
                "[airlock] SECURITY NOTICE: sensitive build/CI files were modified during a LOCKED_DOWN session; review before running unsandboxed: {}",
                paths.join(", ")
            );
        }
    }

    exit_code
}

#[cfg(target_os = "linux")]
async fn run_linux_sandboxed(spec: &SandboxSpec, state: Arc<ProxyState>) -> i32 {
    use std::os::fd::AsRawFd;

    let mut handle = match airlock_sandbox::linux::spawn_sandboxed_child(spec) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[airlock] failed to spawn Linux sandbox: {e}");
            return 127;
        }
    };

    // Spawn host SCM_RIGHTS bridge receiver feeding incoming sandboxed streams into `airlock-proxy`.
    let bridge_fd = handle.bridge_host_fd.as_raw_fd();
    let rt_handle = tokio::runtime::Handle::current();
    let st_bridge = Arc::clone(&state);
    std::thread::spawn(move || {
        while !st_bridge.is_killed() {
            match airlock_sandbox::linux::recv_bridge_stream(bridge_fd) {
                Ok(Some(std_stream)) => {
                    if std_stream.set_nonblocking(true).is_ok() {
                        let st_conn = Arc::clone(&st_bridge);
                        rt_handle.spawn(async move {
                            if let Ok(tokio_stream) = tokio::net::UnixStream::from_std(std_stream) {
                                serve_stream(st_conn, tokio_stream).await;
                            }
                        });
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
    });

    // Wait for child completion, kill switch, or SIGINT/SIGTERM/SIGHUP/SIGQUIT with bounded teardown (SPEC L2).
    let (done_tx, done_rx) =
        tokio::sync::oneshot::channel::<std::io::Result<std::process::ExitStatus>>();
    let child_pid = handle.child.id();

    let wait_task = tokio::task::spawn_blocking(move || {
        let res = handle.child.wait();
        let _ = done_tx.send(res);
    });

    await_child_or_signal(child_pid, wait_task, done_rx, state).await
}

async fn run_tcp_backed(
    spec: &SandboxSpec,
    state: Arc<ProxyState>,
    use_macos_seatbelt: bool,
) -> i32 {
    let proxy_addr = match start_tcp_proxy(Arc::clone(&state)).await {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[airlock] failed to bind local proxy: {e}");
            return 126;
        }
    };

    let child_env = build_child_env(spec, proxy_addr.port(), std::env::vars());
    let mut cmd = if use_macos_seatbelt && cfg!(target_os = "macos") {
        let home = std::env::var("HOME").ok();
        let profile = generate_seatbelt_profile(proxy_addr.port(), spec, home.as_deref());
        let mut c = Command::new("sandbox-exec");
        c.arg("-p").arg(profile).arg(&spec.command[0]);
        c.args(&spec.command[1..]);
        c
    } else {
        let mut c = Command::new(&spec.command[0]);
        c.args(&spec.command[1..]);
        c
    };

    cmd.env_clear()
        .envs(child_env)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[airlock] failed to spawn '{}': {e}", spec.command[0]);
            return 127;
        }
    };
    let child_pid = child.id();

    let (done_tx, done_rx) =
        tokio::sync::oneshot::channel::<std::io::Result<std::process::ExitStatus>>();
    let wait_task = tokio::task::spawn_blocking(move || {
        let res = child.wait();
        let _ = done_tx.send(res);
    });

    await_child_or_signal(child_pid, wait_task, done_rx, state).await
}

async fn recv_signal_opt(sig: &mut Option<tokio::signal::unix::Signal>) {
    if let Some(s) = sig.as_mut() {
        s.recv().await;
    } else {
        std::future::pending::<()>().await;
    }
}

async fn await_child_or_signal(
    child_pid: u32,
    wait_task: tokio::task::JoinHandle<()>,
    mut done_rx: tokio::sync::oneshot::Receiver<std::io::Result<std::process::ExitStatus>>,
    state: Arc<ProxyState>,
) -> i32 {
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
    let mut sigquit = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::quit()).ok();

    tokio::select! {
        res = &mut done_rx => {
            state.active_connections.revoke_all();
            state.kill_token.cancel();
            match res {
                Ok(Ok(status)) => map_child_exit_status(status, state.kill_reason()),
                _ => 127,
            }
        }
        _ = state.kill_token.cancelled() => {
            kill_pid_fast(child_pid);
            let _ = tokio::time::timeout(Duration::from_millis(400), wait_task).await;
            state.kill_reason().exit_code().unwrap_or(143)
        }
        _ = tokio::signal::ctrl_c() => {
            state.trigger_kill(KillReason::ExplicitKill);
            kill_pid_fast(child_pid);
            let _ = tokio::time::timeout(Duration::from_millis(400), wait_task).await;
            130
        }
        _ = recv_signal_opt(&mut sigterm) => {
            state.trigger_kill(KillReason::ExplicitKill);
            kill_pid_fast(child_pid);
            let _ = tokio::time::timeout(Duration::from_millis(400), wait_task).await;
            143
        }
        _ = recv_signal_opt(&mut sighup) => {
            state.trigger_kill(KillReason::ExplicitKill);
            kill_pid_fast(child_pid);
            let _ = tokio::time::timeout(Duration::from_millis(400), wait_task).await;
            129
        }
        _ = recv_signal_opt(&mut sigquit) => {
            state.trigger_kill(KillReason::ExplicitKill);
            kill_pid_fast(child_pid);
            let _ = tokio::time::timeout(Duration::from_millis(400), wait_task).await;
            131
        }
    }
}

fn kill_pid_fast(pid: u32) {
    #[cfg(unix)]
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
    }
}

fn map_child_exit_status(status: std::process::ExitStatus, kill_reason: KillReason) -> i32 {
    if let Some(airlock_code) = kill_reason.exit_code() {
        return airlock_code;
    }
    let raw = status.code().unwrap_or(1);
    // Avoid confusing child exit codes with reserved Airlock security kill/violation codes 190..=194 (SPEC Section 4).
    if (190..=194).contains(&raw) { 1 } else { raw }
}

fn prepare_agent_state_dir(
    cli_override: Option<&Path>,
    policy_setting: Option<&str>,
    workspace_dir: &Path,
) -> Result<Option<PathBuf>> {
    let home = std::env::var("HOME").ok();
    let raw_path = if let Some(p) = cli_override {
        expand_tilde(&p.to_string_lossy(), home.as_deref())
    } else if let Some(s) = policy_setting {
        expand_tilde(s, home.as_deref())
    } else {
        return Ok(None);
    };

    let candidate = if raw_path.is_absolute() {
        raw_path
    } else {
        workspace_dir.join(raw_path)
    };

    // Refuse obviously dangerous locations before creating anything.
    if let Some(h) = home.as_deref() {
        let home_canon = fs::canonicalize(h).unwrap_or_else(|_| PathBuf::from(h));
        for forbidden in [
            home_canon.clone(),
            home_canon.join(".claude"),
            home_canon.join(".codex"),
            home_canon.join(".ssh"),
            home_canon.join(".aws"),
        ] {
            if candidate == forbidden
                || candidate.starts_with(&forbidden) && forbidden != home_canon
            {
                anyhow::bail!(
                    "'{}' overlaps protected host directory '{}'; use a dedicated directory such as ~/.local/share/airlock/<project>",
                    candidate.display(),
                    forbidden.display()
                );
            }
        }
    }

    fs::create_dir_all(&candidate)
        .with_context(|| format!("creating agent_state_dir '{}'", candidate.display()))?;
    let _ = fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700));
    let canon = fs::canonicalize(&candidate).unwrap_or(candidate);

    if canon == Path::new("/") || canon == workspace_dir || canon.starts_with(workspace_dir) {
        anyhow::bail!(
            "'{}' must live outside the workspace directory and not be '/'",
            canon.display()
        );
    }

    Ok(Some(canon))
}

fn validate_safe_workspace_dir(workspace_dir: &Path) -> Result<()> {
    for forbidden in [
        "/",
        "/tmp",
        "/private/tmp",
        "/etc",
        "/usr",
        "/var",
        "/bin",
        "/sbin",
        "/home",
        "/Users",
    ] {
        if workspace_dir == Path::new(forbidden) {
            anyhow::bail!(
                "refusing to run with '{}' as the writable workspace; cd into a dedicated project directory first",
                workspace_dir.display()
            );
        }
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        let home_canon = fs::canonicalize(&home).unwrap_or_else(|_| PathBuf::from(home));
        if workspace_dir == home_canon {
            anyhow::bail!(
                "refusing to run from your home directory '{}' (that would expose ~/.bashrc, ~/.zshrc, and dotfiles as writable); cd into a dedicated project directory first",
                workspace_dir.display()
            );
        }
    }
    Ok(())
}

fn load_policy(
    policy_path: Option<&Path>,
    preset: Option<AgentPreset>,
) -> Result<(PolicyConfig, Option<PathBuf>)> {
    if let Some(path) = policy_path {
        let yaml =
            fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        return Ok((PolicyConfig::from_yaml(&yaml)?, Some(canon)));
    }
    if let Some(p) = preset {
        return Ok((PolicyConfig::default_for_preset(p), None));
    }
    let default_path = Path::new("airlock.yaml");
    if default_path.exists() {
        let yaml = fs::read_to_string(default_path)?;
        let canon = fs::canonicalize(default_path).unwrap_or_else(|_| default_path.to_path_buf());
        return Ok((PolicyConfig::from_yaml(&yaml)?, Some(canon)));
    }
    anyhow::bail!(
        "no --policy specified and ./airlock.yaml not found (try `airlock init` or `--preset claude-code`)"
    )
}

struct PreparedSecrets {
    vault: SecretVault,
    inject_env: Vec<(String, String)>,
    strip_env_keys: Vec<String>,
}

fn build_secret_vault(policy: &PolicyConfig) -> Result<PreparedSecrets> {
    let mut bindings = Vec::new();
    let mut inject_env = Vec::new();
    let mut strip_env_keys = Vec::new();

    for (env_name, rule) in &policy.secrets {
        strip_env_keys.push(rule.source_env.clone());
        match std::env::var(&rule.source_env) {
            Ok(real) if !real.is_empty() => {
                let mut entropy = [0u8; 24];
                getrandom::fill(&mut entropy)
                    .map_err(|e| anyhow::anyhow!("OS CSPRNG failed: {e}"))?;
                let ghost = generate_ghost_token(&rule.ghost_prefix, &entropy);
                inject_env.push((env_name.clone(), ghost.clone()));
                bindings.push(SecretBinding::new(
                    env_name.clone(),
                    ghost,
                    SecretValue::new(real),
                    rule.clone(),
                ));
            }
            _ => {
                // Keep quiet unless debugging; if missing, secret isn't bound so child doesn't
                // receive a bogus ghost token for an unconfigured credential.
            }
        }
    }

    Ok(PreparedSecrets {
        vault: SecretVault::new(bindings),
        inject_env,
        strip_env_keys,
    })
}

fn random_hex_token(prefix: &str, num_bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::fill(&mut buf).map_err(|e| anyhow::anyhow!("OS CSPRNG failed: {e}"))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(prefix.len() + num_bytes * 2);
    out.push_str(prefix);
    for b in buf {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}
