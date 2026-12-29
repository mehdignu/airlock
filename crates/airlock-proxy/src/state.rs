//! Shared proxy runtime state, timeout bounds, active connection revocation,
//! and kill-switch coordination (SPEC S4, S6, S10, L1, L2).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use airlock_core::{
    AgentSession, DenyCode, EgressClass, PolicyConfig, SecretVault, host_matches_pattern,
};
use rustls::ClientConfig;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::audit::{AuditEmitter, AuditSink};
use crate::ca::{EphemeralCa, default_upstream_roots};

/// Explicit bounded timeouts for every proxy network/IPC phase (SPEC L1).
#[derive(Debug, Clone)]
pub struct ProxyTimeouts {
    pub upstream_connect: Duration,
    pub tls_handshake: Duration,
    pub client_header: Duration,
    pub upstream_header: Duration,
    pub stream_idle: Duration,
}

impl Default for ProxyTimeouts {
    fn default() -> Self {
        Self {
            upstream_connect: Duration::from_secs(10),
            tls_handshake: Duration::from_secs(10),
            client_header: Duration::from_secs(15),
            upstream_header: Duration::from_secs(120),
            stream_idle: Duration::from_secs(120),
        }
    }
}

/// Reason Airlock terminated the session, mapped cleanly to SPEC Section 4 exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KillReason {
    None = 0,
    ExplicitKill = 143,
    GhostTokenLeak = 190,
    BudgetExceeded = 191,
    RetryLoopCircuitBreaker = 192,
    IdentityMismatch = 193,
}

impl KillReason {
    pub fn from_u8(v: u8) -> Self {
        match v {
            143 => Self::ExplicitKill,
            190 => Self::GhostTokenLeak,
            191 => Self::BudgetExceeded,
            192 => Self::RetryLoopCircuitBreaker,
            193 => Self::IdentityMismatch,
            _ => Self::None,
        }
    }

    pub fn from_deny_code(code: DenyCode) -> Self {
        match code {
            DenyCode::GhostTokenLeak => Self::GhostTokenLeak,
            DenyCode::BudgetExceeded => Self::BudgetExceeded,
            DenyCode::RetryLoopCircuitBreaker => Self::RetryLoopCircuitBreaker,
            DenyCode::IdentityMismatch => Self::IdentityMismatch,
            _ => Self::ExplicitKill,
        }
    }

    pub fn exit_code(self) -> Option<i32> {
        match self {
            Self::None => None,
            other => Some(other as u8 as i32),
        }
    }
}

/// Runtime configuration for `airlock-proxy`.
#[derive(Clone)]
pub struct ProxyConfig {
    /// Observe-only mode: logs `AUDIT_WOULD_DENY` for policy/taint rules while still enforcing
    /// hard Ghost Token leak protection and SSRF blocking.
    pub audit_mode: bool,
    /// Per-session `Proxy-Authorization` secret required on every request/CONNECT (SPEC S6).
    pub proxy_auth_token: String,
    pub timeouts: ProxyTimeouts,
    /// Ports permitted for HTTPS `CONNECT` (defaults to `[443]`).
    pub allowed_connect_ports: Vec<u16>,
    /// Max concurrent client connections accepted by the proxy.
    pub max_concurrent_connections: usize,
    /// Max HTTP header buffer size in bytes.
    pub max_header_bytes: usize,
    /// Optional custom root cert store for upstream TLS (defaults to WebPKI roots).
    pub upstream_roots: Option<Arc<rustls::RootCertStore>>,
}

impl ProxyConfig {
    pub fn new(proxy_auth_token: String) -> Self {
        Self {
            audit_mode: false,
            proxy_auth_token,
            timeouts: ProxyTimeouts::default(),
            allowed_connect_ports: vec![443],
            max_concurrent_connections: 128,
            max_header_bytes: 64 * 1024,
            upstream_roots: None,
        }
    }
}

/// Registry of active client tunnels/streams supporting instant revocation on
/// `LOCKED_DOWN` transition (SPEC S10) or session kill (SPEC L2).
pub struct ActiveConnections {
    next_id: AtomicU64,
    conns: Mutex<HashMap<u64, (String, CancellationToken)>>,
}

impl Default for ActiveConnections {
    fn default() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            conns: Mutex::new(HashMap::new()),
        }
    }
}

impl ActiveConnections {
    /// Registers an active connection bound to `host` as a child of `parent_kill`.
    pub fn register(
        self: &Arc<Self>,
        host: String,
        parent_kill: &CancellationToken,
    ) -> ActiveConnGuard {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let token = parent_kill.child_token();
        let mut map = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(id, (host, token.clone()));
        ActiveConnGuard {
            id,
            token,
            registry: Arc::clone(self),
        }
    }

    /// Cancels every active connection whose host is NOT allowed in `policy.rules.on_lockdown.allow` (SPEC S10).
    pub fn revoke_non_lockdown(&self, policy: &PolicyConfig) {
        let map = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        for (host, token) in map.values() {
            let allowed = policy
                .rules
                .on_lockdown
                .allow
                .iter()
                .any(|rule| host_matches_pattern(host, &rule.host));
            if !allowed {
                token.cancel();
            }
        }
    }

    /// Cancels all active connections immediately (SPEC L2).
    pub fn revoke_all(&self) {
        let map = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        for (_, token) in map.values() {
            token.cancel();
        }
    }

    pub fn active_count(&self) -> usize {
        self.conns.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// RAII guard removing a connection from `ActiveConnections` on drop (SPEC L3).
pub struct ActiveConnGuard {
    id: u64,
    token: CancellationToken,
    registry: Arc<ActiveConnections>,
}

impl ActiveConnGuard {
    pub fn token(&self) -> &CancellationToken {
        &self.token
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        let mut map = self
            .registry
            .conns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(&self.id);
    }
}

/// Shared state owned by a running `airlock-proxy` instance.
pub struct ProxyState {
    pub session: Mutex<AgentSession>,
    pub policy: PolicyConfig,
    pub vault: SecretVault,
    pub ca: EphemeralCa,
    pub config: ProxyConfig,
    pub active_connections: Arc<ActiveConnections>,
    pub kill_token: CancellationToken,
    kill_reason: AtomicU8,
    pub conn_semaphore: Arc<Semaphore>,
    pub audit: AuditEmitter,
    pub upstream_tls: Arc<ClientConfig>,
}

impl ProxyState {
    pub fn new(
        session: AgentSession,
        policy: PolicyConfig,
        vault: SecretVault,
        ca: EphemeralCa,
        config: ProxyConfig,
        audit_sink: Arc<dyn AuditSink>,
    ) -> Arc<Self> {
        let roots = config
            .upstream_roots
            .clone()
            .unwrap_or_else(default_upstream_roots);
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid default TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let max_conns = config.max_concurrent_connections.max(1);
        Arc::new(Self {
            session: Mutex::new(session),
            policy,
            vault,
            ca,
            config,
            active_connections: Arc::new(ActiveConnections::default()),
            kill_token: CancellationToken::new(),
            kill_reason: AtomicU8::new(KillReason::None as u8),
            conn_semaphore: Arc::new(Semaphore::new(max_conns)),
            audit: AuditEmitter::new(audit_sink),
            upstream_tls: Arc::new(tls_cfg),
        })
    }

    /// Triggers the instant kill switch: marks session killed, cancels all active
    /// proxy streams, and signals the CLI supervisor to SIGKILL the child tree (SPEC L2).
    pub fn trigger_kill(&self, reason: KillReason) {
        let _ = self.kill_reason.compare_exchange(
            KillReason::None as u8,
            reason as u8,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
        {
            let mut sess = self.session.lock().unwrap_or_else(|e| e.into_inner());
            sess.killed = true;
        }
        self.active_connections.revoke_all();
        self.kill_token.cancel();
    }

    pub fn kill_reason(&self) -> KillReason {
        KillReason::from_u8(self.kill_reason.load(Ordering::SeqCst))
    }

    pub fn is_killed(&self) -> bool {
        self.kill_token.is_cancelled()
            || self
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .killed
    }

    /// Incrementally consumes streaming egress bytes for an active request or WebSocket (SPEC S10).
    /// Returns `Err` and triggers the kill switch immediately if a budget cap is exceeded.
    pub fn consume_streaming_egress(&self, class: EgressClass, bytes: u64) -> Result<(), String> {
        let mut sess = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if sess.killed {
            return Err("session already killed".to_string());
        }
        if let Err(violation) = sess.budget.try_consume_egress(class, bytes) {
            sess.killed = true;
            drop(sess);
            self.trigger_kill(KillReason::BudgetExceeded);
            return Err(violation.to_string());
        }
        Ok(())
    }

    /// Snapshot of current session state (for telemetry / post-run reporting).
    pub fn session_snapshot(&self) -> AgentSession {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}
