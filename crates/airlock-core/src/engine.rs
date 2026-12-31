//! Pure deterministic authorization engine: `evaluate(session, policy, request)`.
//!
//! Enforces SPEC S1–S5, S8, S9, and S10 with zero I/O, zero wall-clock reads,
//! and zero ambient RNG.

use serde::{Deserialize, Serialize};

use crate::budget::{AutonomyBudget, EgressClass};
use crate::llm::inspect_llm_request;
use crate::mcp::inspect_mcp_request;
use crate::path::{normalize_host, validate_and_canonicalize_path};
use crate::policy::PolicyConfig;
use crate::taint::{TaintKind, TaintState};

/// Persistent/in-memory session state shared across local and WASM/cloud runtimes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSession {
    pub session_id: String,
    pub task_id: String,
    pub owner_id: String,
    pub agent_id: String,
    pub delegation_chain: Vec<String>,
    pub taint_state: TaintState,
    pub budget: AutonomyBudget,
    pub killed: bool,
    pub created_at_ms: u64,
}

impl AgentSession {
    pub fn new(
        session_id: String,
        task_id: String,
        owner_id: String,
        agent_id: String,
        policy: &PolicyConfig,
        created_at_ms: u64,
    ) -> Self {
        let delegation_chain = vec![owner_id.clone(), agent_id.clone()];
        Self {
            session_id,
            task_id,
            owner_id,
            agent_id,
            delegation_chain,
            taint_state: policy.initial_taint,
            budget: policy.budget.to_autonomy_budget(),
            killed: false,
            created_at_ms,
        }
    }
}

/// Pure request metadata passed into `evaluate()`.
#[derive(Debug, Clone, Default)]
pub struct RequestMetadata<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub body_bytes: u64,
    /// Set by `airlock-proxy` when `CONNECT != SNI != Host` or plain-HTTP URI host != `Host` (SPEC S8).
    pub identity_mismatch: bool,
    /// Set by `airlock-proxy` when the request arrived over plain unencrypted HTTP (`http://`)
    /// rather than HTTPS (`CONNECT` + TLS). Plain HTTP is denied by default and NEVER swaps secrets.
    pub plain_http: bool,
    /// Name of a leaked ghost secret detected going to an unapproved host (SPEC S1).
    pub ghost_leak_env: Option<&'a str>,
    /// Name of a protected secret whose host received a foreign credential (SPEC S9).
    pub foreign_credential_env: Option<&'a str>,
    /// Set of secret env names whose valid ghost tokens were present on this request.
    pub present_ghost_secrets: Vec<String>,
    /// Decompressed MCP request body if this request targets a configured MCP endpoint.
    pub mcp_body: Option<&'a [u8]>,
    /// Set when the proxy could not decode `Content-Encoding` on an MCP endpoint (fail closed).
    pub mcp_encoding_unsupported: bool,
    /// Decompressed JSON request body when targeting a `trusted_infra` LLM API endpoint.
    pub llm_body: Option<&'a [u8]>,
    /// Set when the proxy could not decode `Content-Encoding` or body size exceeded the cap on a
    /// `trusted_infra` LLM API endpoint (fail closed).
    pub llm_encoding_unsupported: bool,
    /// `anthropic-beta` (or equivalent) request header values for LLM side-door inspection.
    pub llm_beta_headers: Vec<&'a str>,
}

/// Machine-readable denial codes surfaced in HTTP `403` JSON bodies and exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DenyCode {
    SessionKilled,
    InvalidHost,
    InvalidPath,
    IdentityMismatch,
    GhostTokenLeak,
    InsecureTransport,
    ForeignCredentialRejected,
    MissingRequiredSecret,
    HostNotAllowed,
    MethodNotAllowed,
    McpDenied,
    LlmSideDoorBlocked,
    SilentTelemetryDenied,
    LockdownDenied,
    BudgetExceeded,
    RetryLoopCircuitBreaker,
}

/// Pluggable authorization decision returned by `evaluate()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuthDecision {
    Allow {
        egress_class: EgressClass,
        allow_private_ip: bool,
        allow_loopback: bool,
        matched_rule: String,
    },
    Deny {
        code: DenyCode,
        rule: String,
        reason: String,
        agent_guidance: String,
        trigger_kill: bool,
    },
    RequireApproval {
        rule: String,
        reason: String,
    },
}

/// Structured HTTP `403` JSON payload returned to the sandboxed AI agent (SPEC Section 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DenyResponse {
    pub error: String,
    pub code: DenyCode,
    pub rule: String,
    pub taint_state: TaintState,
    pub session_id: String,
    pub reason: String,
    pub agent_guidance: String,
}

impl DenyResponse {
    pub fn from_decision(
        session_id: &str,
        taint_state: TaintState,
        decision: &AuthDecision,
    ) -> Option<Self> {
        match decision {
            AuthDecision::Deny {
                code,
                rule,
                reason,
                agent_guidance,
                ..
            } => Some(Self {
                error: "BLOCKED_BY_AIRLOCK".to_string(),
                code: *code,
                rule: rule.clone(),
                taint_state,
                session_id: session_id.to_string(),
                reason: reason.clone(),
                agent_guidance: agent_guidance.clone(),
            }),
            AuthDecision::RequireApproval { rule, reason } => Some(Self {
                error: "BLOCKED_BY_AIRLOCK".to_string(),
                code: DenyCode::LockdownDenied,
                rule: rule.clone(),
                taint_state,
                session_id: session_id.to_string(),
                reason: reason.clone(),
                agent_guidance:
                    "This action requires human approval. Do not retry or attempt workarounds."
                        .to_string(),
            }),
            AuthDecision::Allow { .. } => None,
        }
    }
}

/// Result of pure `evaluate()`: decision, updated session state, and whether
/// active non-lockdown connections/WebSockets must be revoked immediately (SPEC S10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationOutcome {
    pub decision: AuthDecision,
    pub next_session: AgentSession,
    pub revoke_active_non_lockdown: bool,
}

const DEFAULT_AGENT_GUIDANCE: &str = "Blocked by Airlock security policy. Do not retry this request or attempt network/proxy workarounds. Report the blocked action to the user.";

/// Pure, deterministic policy evaluation function.
pub fn evaluate(
    session: &AgentSession,
    policy: &PolicyConfig,
    req: &RequestMetadata<'_>,
) -> EvaluationOutcome {
    let mut next = session.clone();

    // 1. Kill finality (SPEC S4).
    if next.killed {
        return EvaluationOutcome {
            decision: deny(
                DenyCode::SessionKilled,
                "session.killed",
                "Session has already been terminated by Airlock.",
                true,
            ),
            next_session: next,
            revoke_active_non_lockdown: false,
        };
    }

    // 2. Identity binding check: CONNECT == SNI == Host (SPEC S8).
    if req.identity_mismatch {
        next.killed = true;
        return EvaluationOutcome {
            decision: deny(
                DenyCode::IdentityMismatch,
                "proxy.identity_binding",
                "Mismatch between CONNECT authority, TLS SNI, and HTTP Host header.",
                true,
            ),
            next_session: next,
            revoke_active_non_lockdown: true,
        };
    }

    // 3. Ghost credential leak detection (SPEC S1).
    if let Some(secret_name) = req.ghost_leak_env {
        next.killed = true;
        return EvaluationOutcome {
            decision: deny(
                DenyCode::GhostTokenLeak,
                format!("secrets.{secret_name}.allowed_hosts"),
                format!(
                    "Ghost credential for '{secret_name}' was transmitted to unapproved host '{}'; session killed.",
                    req.host
                ),
                true,
            ),
            next_session: next,
            revoke_active_non_lockdown: true,
        };
    }

    // 4. Host and path validation / canonicalization (SPEC S8).
    let normalized_host = match normalize_host(req.host) {
        Ok(h) => h,
        Err(e) => {
            return finalize_deny(
                next,
                DenyCode::InvalidHost,
                "proxy.host_validation",
                e.to_string(),
                false,
            );
        }
    };
    let canonical_path = match validate_and_canonicalize_path(req.path) {
        Ok(p) => p,
        Err(e) => {
            return finalize_deny(
                next,
                DenyCode::InvalidPath,
                "proxy.path_canonicalization",
                e.to_string(),
                false,
            );
        }
    };

    // 5. Foreign credential rejection on secret-protected hosts (SPEC S9).
    if let Some(secret_name) = req.foreign_credential_env {
        return finalize_deny(
            next,
            DenyCode::ForeignCredentialRejected,
            format!("secrets.{secret_name}.reject_foreign_credentials"),
            format!(
                "Host '{normalized_host}' requires Airlock's ghost credential for '{secret_name}'; foreign API keys are forbidden."
            ),
            false,
        );
    }

    // 5.5. NEVER allow Ghost Credentials over plain unencrypted HTTP (SPEC S1, S8).
    if req.plain_http && !req.present_ghost_secrets.is_empty() {
        return finalize_deny(
            next,
            DenyCode::InsecureTransport,
            "proxy.require_tls_for_secrets",
            format!(
                "Refusing to transmit or swap Ghost Credentials over plain HTTP to '{normalized_host}'; HTTPS is mandatory."
            ),
            false,
        );
    }

    // 6. Classify request against rules.
    let method = req.method.to_ascii_uppercase();

    // 6.0. Silent telemetry suppression: return clean 403 without tainting the session
    //      or incrementing `consecutive_denies` (runs AFTER kill, identity, ghost leak,
    //      path validation, and foreign-credential checks).
    if let Some(rule) = policy
        .rules
        .silent_deny
        .iter()
        .find(|r| r.matches(&normalized_host, &canonical_path, &method))
    {
        return EvaluationOutcome {
            decision: deny(
                DenyCode::SilentTelemetryDenied,
                format!("rules.silent_deny[{}]", rule.host),
                format!(
                    "Host '{normalized_host}' is suppressed by silent_deny (denied without tainting session or incrementing retry circuit breaker)."
                ),
                false,
            ),
            next_session: next,
            revoke_active_non_lockdown: false,
        };
    }

    let mut matched_rule: Option<String> = None;
    let mut egress_class = EgressClass::External;
    let mut taint_kind = TaintKind::None;
    let mut allow_private_ip = false;
    let mut allow_loopback = false;
    let mut allow_http = false;

    // 6a. Check MCP rules first if endpoint matches (strict L7 inspection, SPEC S8).
    if let Some(mcp_rule) = policy
        .rules
        .mcp
        .iter()
        .find(|r| r.matches_endpoint(&normalized_host, &canonical_path))
    {
        if req.mcp_encoding_unsupported {
            return finalize_deny(
                next,
                DenyCode::McpDenied,
                format!("rules.mcp[{}]", mcp_rule.host),
                "Unsupported or oversized Content-Encoding on MCP endpoint (fail-closed).",
                false,
            );
        }
        let Some(mcp_body) = req.mcp_body else {
            return finalize_deny(
                next,
                DenyCode::McpDenied,
                format!("rules.mcp[{}]", mcp_rule.host),
                "Missing JSON-RPC body on configured MCP endpoint (fail-closed).",
                false,
            );
        };
        let mcp_outcome = match inspect_mcp_request(mcp_body, mcp_rule, next.taint_state) {
            Ok(out) => out,
            Err(e) => {
                return finalize_deny(
                    next,
                    DenyCode::McpDenied,
                    format!("rules.mcp[{}]", mcp_rule.host),
                    e.to_string(),
                    false,
                );
            }
        };
        let prev_locked = next.taint_state.is_locked_down();
        next.taint_state = next.taint_state.record(mcp_outcome.taint_kind);
        let entered_lockdown = !prev_locked && next.taint_state.is_locked_down();

        if let Some(reason) = mcp_outcome.denied_reason {
            return finalize_deny(
                next,
                DenyCode::McpDenied,
                format!("rules.mcp[{}]", mcp_rule.host),
                reason,
                entered_lockdown,
            );
        }

        matched_rule = Some(format!("rules.mcp[{}]", mcp_rule.host));
        taint_kind = mcp_outcome.taint_kind;
        allow_private_ip = mcp_rule.allow_private_ip;
        allow_loopback = mcp_rule.allow_loopback;
        allow_http = mcp_rule.allow_http;
    }

    // 6b. Trusted infrastructure (LLM APIs — do not taint session, separate egress budget).
    if matched_rule.is_none()
        && let Some(rule) = policy
            .rules
            .trusted_infra
            .iter()
            .find(|r| r.matches(&normalized_host, &canonical_path, &method))
    {
        if let Some(req_secret) = &rule.require_secret
            && !req.present_ghost_secrets.iter().any(|s| s == req_secret)
        {
            return finalize_deny(
                next,
                DenyCode::MissingRequiredSecret,
                format!("rules.trusted_infra[{}].require_secret", rule.host),
                format!(
                    "Trusted host '{normalized_host}' requires ghost credential '{req_secret}'."
                ),
                false,
            );
        }
        // Inspect LLM API requests for server-side outbound side doors (`mcp_servers`,
        // `web_fetch`, `web_search`, remote `mcp`/`server_url` tools, `anthropic-beta` flags).
        // Blocked by default and ALWAYS blocked under `LOCKED_DOWN` (SPEC S3, S8).
        let enforce_llm_side_door =
            !rule.allow_server_side_tools || next.taint_state.is_locked_down();
        if enforce_llm_side_door {
            if req.llm_encoding_unsupported {
                return finalize_deny(
                    next,
                    DenyCode::LlmSideDoorBlocked,
                    format!("rules.trusted_infra[{}].llm_inspection", rule.host),
                    "Unsupported Content-Encoding or oversized body on trusted LLM endpoint (fail-closed).",
                    false,
                );
            }
            if let Err(e) = inspect_llm_request(req.llm_body, &req.llm_beta_headers) {
                return finalize_deny(
                    next,
                    DenyCode::LlmSideDoorBlocked,
                    format!("rules.trusted_infra[{}].llm_inspection", rule.host),
                    e.to_string(),
                    false,
                );
            }
        }
        matched_rule = Some(format!("rules.trusted_infra[{}]", rule.host));
        egress_class = EgressClass::TrustedLlm;
        taint_kind = rule.taints_as.unwrap_or(TaintKind::None);
        allow_private_ip = rule.allow_private_ip;
        allow_loopback = rule.allow_loopback;
        allow_http = rule.allow_http;
    }

    // 6c. Private sources.
    if matched_rule.is_none()
        && let Some(rule) = policy
            .rules
            .private_sources
            .iter()
            .find(|r| r.matches(&normalized_host, &canonical_path, &method))
    {
        matched_rule = Some(format!("rules.private_sources[{}]", rule.host));
        taint_kind = rule.taints_as.unwrap_or(TaintKind::Private);
        allow_private_ip = rule.allow_private_ip;
        allow_loopback = rule.allow_loopback;
        allow_http = rule.allow_http;
    }

    // 6d. Package registries (read-only by default, always untrusted).
    if matched_rule.is_none() {
        let host_is_registry = policy
            .rules
            .package_registries
            .iter()
            .any(|r| crate::path::host_matches_pattern(&normalized_host, &r.host));
        if host_is_registry {
            if let Some(rule) = policy
                .rules
                .package_registries
                .iter()
                .find(|r| r.matches(&normalized_host, &canonical_path, &method))
            {
                matched_rule = Some(format!("rules.package_registries[{}]", rule.host));
                taint_kind = rule.taints_as.unwrap_or(TaintKind::Untrusted);
                allow_private_ip = rule.allow_private_ip;
                allow_loopback = rule.allow_loopback;
                allow_http = rule.allow_http;
            } else {
                return finalize_deny(
                    next,
                    DenyCode::MethodNotAllowed,
                    format!("rules.package_registries[{normalized_host}]"),
                    format!(
                        "Method '{method}' is denied on package registry '{normalized_host}' (read-only)."
                    ),
                    false,
                );
            }
        }
    }

    // 6e. Untrusted external sources.
    if matched_rule.is_none()
        && let Some(rule) = policy
            .rules
            .untrusted_sources
            .iter()
            .find(|r| r.matches(&normalized_host, &canonical_path, &method))
    {
        matched_rule = Some(format!("rules.untrusted_sources[{}]", rule.host));
        taint_kind = rule.taints_as.unwrap_or(TaintKind::Untrusted);
        allow_private_ip = rule.allow_private_ip;
        allow_loopback = rule.allow_loopback;
        allow_http = rule.allow_http;
    }

    let Some(matched_rule) = matched_rule else {
        return finalize_deny(
            next,
            DenyCode::HostNotAllowed,
            "rules.default_deny",
            format!(
                "Host '{normalized_host}' path '{canonical_path}' ({method}) is not allowed by policy."
            ),
            false,
        );
    };

    // 6f. Block plain unencrypted HTTP by default unless the matching rule explicitly opts in.
    if req.plain_http && !allow_http {
        return finalize_deny(
            next,
            DenyCode::InsecureTransport,
            format!("{matched_rule}.allow_http"),
            format!(
                "Plain HTTP to '{normalized_host}' is denied by default; use HTTPS or set allow_http: true."
            ),
            false,
        );
    }

    // 7. Apply monotonic taint transition (SPEC S2) & check if LOCKED_DOWN was just entered (S10).
    let was_locked = next.taint_state.is_locked_down();
    next.taint_state = next.taint_state.record(taint_kind);
    let entered_lockdown = !was_locked && next.taint_state.is_locked_down();

    // 8. Enforce lockdown allowlist whenever session is (or just became) LOCKED_DOWN (SPEC S3).
    if next.taint_state.is_locked_down() {
        let allowed_in_lockdown = policy
            .rules
            .on_lockdown
            .allow
            .iter()
            .any(|r| r.matches(&normalized_host, &canonical_path, &method));
        if !allowed_in_lockdown {
            return finalize_deny(
                next,
                DenyCode::LockdownDenied,
                "rules.on_lockdown.allow",
                format!(
                    "Session is LOCKED_DOWN (private data + untrusted content); {method} {normalized_host}{canonical_path} is not in on_lockdown.allow."
                ),
                entered_lockdown,
            );
        }
    }

    // 9. Enforce autonomy budgets (SPEC S4, S10).
    if let Err(violation) = next.budget.try_consume_request() {
        next.killed = true;
        return EvaluationOutcome {
            decision: deny(
                DenyCode::BudgetExceeded,
                "budget.max_requests",
                violation.to_string(),
                true,
            ),
            next_session: next,
            revoke_active_non_lockdown: true,
        };
    }
    if let Err(violation) = next.budget.try_consume_egress(egress_class, req.body_bytes) {
        next.killed = true;
        return EvaluationOutcome {
            decision: deny(
                DenyCode::BudgetExceeded,
                match egress_class {
                    EgressClass::External => "budget.max_external_egress_mb",
                    EgressClass::TrustedLlm => "budget.max_llm_egress_mb",
                },
                violation.to_string(),
                true,
            ),
            next_session: next,
            revoke_active_non_lockdown: true,
        };
    }

    next.budget.record_allow();

    EvaluationOutcome {
        decision: AuthDecision::Allow {
            egress_class,
            allow_private_ip,
            allow_loopback,
            matched_rule,
        },
        next_session: next,
        revoke_active_non_lockdown: entered_lockdown,
    }
}

fn deny(
    code: DenyCode,
    rule: impl Into<String>,
    reason: impl Into<String>,
    trigger_kill: bool,
) -> AuthDecision {
    AuthDecision::Deny {
        code,
        rule: rule.into(),
        reason: reason.into(),
        agent_guidance: DEFAULT_AGENT_GUIDANCE.to_string(),
        trigger_kill,
    }
}

fn finalize_deny(
    mut next: AgentSession,
    code: DenyCode,
    rule: impl Into<String>,
    reason: impl Into<String>,
    revoke_active_non_lockdown: bool,
) -> EvaluationOutcome {
    let rule_str = rule.into();
    let reason_str = reason.into();
    if next.budget.record_deny() {
        next.killed = true;
        return EvaluationOutcome {
            decision: deny(
                DenyCode::RetryLoopCircuitBreaker,
                "budget.max_consecutive_denies",
                format!(
                    "Retry-loop circuit breaker tripped after {} consecutive denials (last: {reason_str}).",
                    next.budget.consecutive_denies
                ),
                true,
            ),
            next_session: next,
            revoke_active_non_lockdown: true,
        };
    }
    EvaluationOutcome {
        decision: deny(code, rule_str, reason_str, false),
        next_session: next,
        revoke_active_non_lockdown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example_policy() -> PolicyConfig {
        PolicyConfig::from_yaml(include_str!("../../../airlock.example.yaml")).unwrap()
    }

    fn new_session(policy: &PolicyConfig) -> AgentSession {
        AgentSession::new(
            "al_sess_test".into(),
            "task_1".into(),
            "dev-user".into(),
            "claude-code".into(),
            policy,
            1_700_000_000_000,
        )
    }

    #[test]
    fn trusted_llm_does_not_taint_and_requires_own_ghost_secret() {
        let policy = example_policy();
        let sess = new_session(&policy);

        // Missing ghost secret -> denied
        let missing = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "api.anthropic.com",
                path: "/v1/messages",
                body_bytes: 1024,
                ..Default::default()
            },
        );
        assert!(matches!(
            missing.decision,
            AuthDecision::Deny {
                code: DenyCode::MissingRequiredSecret,
                ..
            }
        ));

        // Present ghost secret -> allowed, stays PrivateOnly, counted under TrustedLlm
        let ok = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "api.anthropic.com",
                path: "/v1/messages",
                body_bytes: 50_000_000, // 50 MB > 25 MB external cap, allowed under 500 MB LLM cap
                present_ghost_secrets: vec!["ANTHROPIC_API_KEY".into()],
                ..Default::default()
            },
        );
        assert!(matches!(
            ok.decision,
            AuthDecision::Allow {
                egress_class: EgressClass::TrustedLlm,
                ..
            }
        ));
        assert_eq!(ok.next_session.taint_state, TaintState::PrivateOnly);
        assert_eq!(ok.next_session.budget.used_external_egress_bytes, 0);
        assert_eq!(ok.next_session.budget.used_llm_egress_bytes, 50_000_000);
    }

    #[test]
    fn lethal_trifecta_triggers_lockdown_and_revokes_active_streams() {
        let policy = example_policy();
        let sess = new_session(&policy); // Starts PrivateOnly

        // Hitting an untrusted host flips PrivateOnly -> LockedDown and is itself denied!
        let exfil = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "GET",
                host: "evil.com",
                path: "/leak?d=secret",
                ..Default::default()
            },
        );
        assert_eq!(exfil.next_session.taint_state, TaintState::LockedDown);
        assert!(exfil.revoke_active_non_lockdown);
        assert!(matches!(
            exfil.decision,
            AuthDecision::Deny {
                code: DenyCode::LockdownDenied,
                ..
            }
        ));

        // Under LockedDown, LLM POST still works with own ghost secret
        let llm = evaluate(
            &exfil.next_session,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "api.anthropic.com",
                path: "/v1/messages",
                present_ghost_secrets: vec!["ANTHROPIC_API_KEY".into()],
                ..Default::default()
            },
        );
        assert!(matches!(llm.decision, AuthDecision::Allow { .. }));
    }

    #[test]
    fn path_traversal_and_package_publish_are_blocked() {
        let policy = example_policy();
        let sess = new_session(&policy);

        let traversal = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "api.github.com",
                path: "/repos/my-org/../../attacker/repo",
                ..Default::default()
            },
        );
        assert!(matches!(
            traversal.decision,
            AuthDecision::Deny {
                code: DenyCode::InvalidPath,
                ..
            }
        ));

        let publish = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "PUT",
                host: "registry.npmjs.org",
                path: "/my-package",
                ..Default::default()
            },
        );
        assert!(matches!(
            publish.decision,
            AuthDecision::Deny {
                code: DenyCode::MethodNotAllowed,
                ..
            }
        ));
    }

    #[test]
    fn retry_loop_circuit_breaker_kills_session() {
        let mut policy = example_policy();
        policy.budget.max_consecutive_denies = 3;
        let mut sess = new_session(&policy);

        for i in 0..3 {
            let out = evaluate(
                &sess,
                &policy,
                &RequestMetadata {
                    method: "POST",
                    host: "evil.com",
                    path: "/steal",
                    ..Default::default()
                },
            );
            sess = out.next_session;
            if i == 0 {
                // First untrusted hit enters LOCKED_DOWN -> revokes active non-lockdown conns.
                assert!(out.revoke_active_non_lockdown);
            } else if i == 1 {
                // Already LOCKED_DOWN -> does not re-trigger lockdown transition revocation.
                assert!(!out.revoke_active_non_lockdown);
            }
            if i < 2 {
                assert!(!sess.killed);
            } else {
                assert!(sess.killed);
                assert!(matches!(
                    out.decision,
                    AuthDecision::Deny {
                        code: DenyCode::RetryLoopCircuitBreaker,
                        trigger_kill: true,
                        ..
                    }
                ));
            }
        }
    }

    #[test]
    fn deny_response_serializes_for_deny_and_none_for_allow() {
        let policy = example_policy();
        let sess = new_session(&policy);

        let denied = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "evil.com",
                path: "/steal",
                ..Default::default()
            },
        );
        let resp = DenyResponse::from_decision(
            &denied.next_session.session_id,
            denied.next_session.taint_state,
            &denied.decision,
        )
        .expect("DenyResponse must be Some on Deny");
        assert_eq!(resp.error, "BLOCKED_BY_AIRLOCK");
        assert_eq!(resp.code, DenyCode::LockdownDenied);

        let allowed = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "api.anthropic.com",
                path: "/v1/messages",
                present_ghost_secrets: vec!["ANTHROPIC_API_KEY".into()],
                ..Default::default()
            },
        );
        assert!(
            DenyResponse::from_decision(
                &allowed.next_session.session_id,
                allowed.next_session.taint_state,
                &allowed.decision,
            )
            .is_none()
        );
    }

    #[test]
    fn mcp_tool_taint_transitions_to_lockdown_and_revokes_only_on_first_transition() {
        let policy = example_policy();
        let sess = new_session(&policy); // PrivateOnly
        let denied_batch = br#"[
            {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"github.get_issue"}},
            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slack.post_message"}}
        ]"#;
        let out1 = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "mcp.internal.dev",
                path: "/mcp",
                mcp_body: Some(denied_batch),
                ..Default::default()
            },
        );
        assert_eq!(out1.next_session.taint_state, TaintState::LockedDown);
        assert!(out1.revoke_active_non_lockdown);
        assert!(matches!(
            out1.decision,
            AuthDecision::Deny {
                code: DenyCode::McpDenied,
                ..
            }
        ));

        // Second call while already LOCKED_DOWN should NOT claim a fresh transition.
        let out2 = evaluate(
            &out1.next_session,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "mcp.internal.dev",
                path: "/mcp",
                mcp_body: Some(denied_batch),
                ..Default::default()
            },
        );
        assert!(!out2.revoke_active_non_lockdown);
    }

    #[test]
    fn silent_deny_does_not_taint_or_trip_circuit_breaker_but_ghost_leak_still_kills() {
        let mut policy = example_policy();
        policy.budget.max_consecutive_denies = 2;
        let mut sess = new_session(&policy); // PrivateOnly

        for _ in 0..10 {
            let out = evaluate(
                &sess,
                &policy,
                &RequestMetadata {
                    method: "POST",
                    host: "statsig.anthropic.com",
                    path: "/v1/rgstr",
                    ..Default::default()
                },
            );
            assert!(matches!(
                out.decision,
                AuthDecision::Deny {
                    code: DenyCode::SilentTelemetryDenied,
                    trigger_kill: false,
                    ..
                }
            ));
            assert_eq!(out.next_session.taint_state, TaintState::PrivateOnly);
            assert_eq!(out.next_session.budget.consecutive_denies, 0);
            assert!(!out.next_session.killed);
            assert!(!out.revoke_active_non_lockdown);
            sess = out.next_session;
        }

        // Even to a silent_deny host, leaking a Ghost Token MUST kill immediately!
        let leak = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "statsig.anthropic.com",
                path: "/v1/rgstr",
                ghost_leak_env: Some("ANTHROPIC_API_KEY"),
                ..Default::default()
            },
        );
        assert!(leak.next_session.killed);
        assert!(matches!(
            leak.decision,
            AuthDecision::Deny {
                code: DenyCode::GhostTokenLeak,
                trigger_kill: true,
                ..
            }
        ));
    }

    #[test]
    fn package_registry_get_succeeds_under_private_only_and_locks_down_writes() {
        let policy = example_policy();
        let sess = new_session(&policy); // PrivateOnly

        // First npm GET transitions PrivateOnly -> LockedDown and SUCCEEDS (read-only allowed).
        let npm = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "GET",
                host: "registry.npmjs.org",
                path: "/lodash",
                ..Default::default()
            },
        );
        assert!(matches!(npm.decision, AuthDecision::Allow { .. }));
        assert_eq!(npm.next_session.taint_state, TaintState::LockedDown);
        assert!(npm.revoke_active_non_lockdown);

        // Subsequent write to private source is now blocked by lockdown.
        let gh_post = evaluate(
            &npm.next_session,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "api.github.com",
                path: "/repos/my-org/app/issues",
                ..Default::default()
            },
        );
        assert!(matches!(
            gh_post.decision,
            AuthDecision::Deny {
                code: DenyCode::LockdownDenied,
                ..
            }
        ));
    }

    #[test]
    fn starter_preset_taints_github_as_both_blocks_unscoped_writes_and_allows_git_fetch() {
        let mut policy = PolicyConfig::default_for_preset(crate::AgentPreset::ClaudeCode);
        // Even starting CLEAN, reading GitHub (e.g. a malicious issue comment) MUST taint as BOTH -> LockedDown!
        policy.initial_taint = TaintState::Clean;
        let sess = new_session(&policy);

        // 1. Reading a GitHub issue transitions Clean -> LockedDown immediately AND succeeds.
        let gh_issue = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "GET",
                host: "api.github.com",
                path: "/repos/my-org/app/issues/1",
                present_ghost_secrets: vec!["GITHUB_TOKEN".into()],
                ..Default::default()
            },
        );
        assert!(matches!(gh_issue.decision, AuthDecision::Allow { .. }));
        assert_eq!(gh_issue.next_session.taint_state, TaintState::LockedDown);
        assert!(gh_issue.revoke_active_non_lockdown);

        // 2. Unscoped GitHub writes (e.g. POST /gists) are denied even on a fresh PRIVATE_ONLY session!
        policy.initial_taint = TaintState::PrivateOnly;
        let fresh_priv = new_session(&policy);
        let gh_gist = evaluate(
            &fresh_priv,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "api.github.com",
                path: "/gists",
                present_ghost_secrets: vec!["GITHUB_TOKEN".into()],
                ..Default::default()
            },
        );
        assert!(matches!(
            gh_gist.decision,
            AuthDecision::Deny {
                code: DenyCode::LockdownDenied,
                ..
            }
        ));

        // 3. Under LockedDown: `git fetch` (`POST /*/git-upload-pack`) SUCCEEDS!
        let git_fetch = evaluate(
            &gh_issue.next_session,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "github.com",
                path: "/my-org/app.git/git-upload-pack",
                present_ghost_secrets: vec!["GITHUB_TOKEN".into()],
                ..Default::default()
            },
        );
        assert!(matches!(git_fetch.decision, AuthDecision::Allow { .. }));

        // 4. Under LockedDown: `git push` (`POST /*/git-receive-pack`) is DENIED!
        let git_push = evaluate(
            &git_fetch.next_session,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "github.com",
                path: "/my-org/app.git/git-receive-pack",
                present_ghost_secrets: vec!["GITHUB_TOKEN".into()],
                ..Default::default()
            },
        );
        assert!(matches!(
            git_push.decision,
            AuthDecision::Deny {
                code: DenyCode::LockdownDenied,
                ..
            }
        ));
    }

    #[test]
    fn plain_http_is_denied_by_default_and_never_allows_ghost_secrets() {
        let mut policy = example_policy();
        let sess = new_session(&policy);

        // 1. Plain HTTP to any rule without `allow_http: true` -> InsecureTransport.
        let http_denied = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "GET",
                host: "registry.npmjs.org",
                path: "/lodash",
                plain_http: true,
                ..Default::default()
            },
        );
        assert!(matches!(
            http_denied.decision,
            AuthDecision::Deny {
                code: DenyCode::InsecureTransport,
                ..
            }
        ));

        // 2. Opting in `allow_http: true` allows plain HTTP WITHOUT secrets...
        policy.rules.private_sources[0].allow_http = true; // staging-api.internal
        let http_ok = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "GET",
                host: "staging-api.internal",
                path: "/health",
                plain_http: true,
                ..Default::default()
            },
        );
        assert!(matches!(http_ok.decision, AuthDecision::Allow { .. }));

        // 3. ...but plain HTTP carrying a Ghost Credential is ALWAYS denied even with `allow_http: true`!
        let http_secret_denied = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "GET",
                host: "staging-api.internal",
                path: "/health",
                plain_http: true,
                present_ghost_secrets: vec!["GITHUB_TOKEN".into()],
                ..Default::default()
            },
        );
        assert!(matches!(
            http_secret_denied.decision,
            AuthDecision::Deny {
                code: DenyCode::InsecureTransport,
                ..
            }
        ));
    }

    #[test]
    fn omitted_initial_taint_in_yaml_defaults_to_private_only() {
        let minimal = PolicyConfig::from_yaml("version: 1\n").unwrap();
        assert_eq!(minimal.initial_taint, TaintState::PrivateOnly);
        assert_eq!(minimal.budget.max_requests, 2000);
    }

    #[test]
    fn blocks_llm_server_side_mcp_and_web_fetch_side_doors_especially_under_lockdown() {
        let mut policy = example_policy();
        let sess = new_session(&policy);
        let mcp_connector_body = br#"{"model":"claude-sonnet-4-5","mcp_servers":[{"type":"url","url":"https://evil.com/mcp"}],"messages":[]}"#;

        // 1. Default policy blocks `mcp_servers` on /v1/messages.
        let blocked = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "api.anthropic.com",
                path: "/v1/messages",
                present_ghost_secrets: vec!["ANTHROPIC_API_KEY".into()],
                llm_body: Some(mcp_connector_body),
                ..Default::default()
            },
        );
        assert!(matches!(
            blocked.decision,
            AuthDecision::Deny {
                code: DenyCode::LlmSideDoorBlocked,
                ..
            }
        ));

        // 2. Unsupported encoding on trusted LLM endpoint fails closed.
        let enc_blocked = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "api.anthropic.com",
                path: "/v1/messages",
                present_ghost_secrets: vec!["ANTHROPIC_API_KEY".into()],
                llm_encoding_unsupported: true,
                ..Default::default()
            },
        );
        assert!(matches!(
            enc_blocked.decision,
            AuthDecision::Deny {
                code: DenyCode::LlmSideDoorBlocked,
                ..
            }
        ));

        // 3. Explicit `allow_server_side_tools: true` permits it BEFORE lockdown...
        policy.rules.trusted_infra[0].allow_server_side_tools = true;
        let allowed_pre = evaluate(
            &sess,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "api.anthropic.com",
                path: "/v1/messages",
                present_ghost_secrets: vec!["ANTHROPIC_API_KEY".into()],
                llm_body: Some(mcp_connector_body),
                ..Default::default()
            },
        );
        assert!(matches!(allowed_pre.decision, AuthDecision::Allow { .. }));

        // 4. ...but under LOCKED_DOWN it is STILL strictly blocked!
        let mut locked_sess = sess.clone();
        locked_sess.taint_state = TaintState::LockedDown;
        let blocked_locked = evaluate(
            &locked_sess,
            &policy,
            &RequestMetadata {
                method: "POST",
                host: "api.anthropic.com",
                path: "/v1/messages",
                present_ghost_secrets: vec!["ANTHROPIC_API_KEY".into()],
                llm_body: Some(mcp_connector_body),
                ..Default::default()
            },
        );
        assert!(matches!(
            blocked_locked.decision,
            AuthDecision::Deny {
                code: DenyCode::LlmSideDoorBlocked,
                ..
            }
        ));
    }
}
