#![forbid(unsafe_code)]

//! Pure, deterministic, WASM-ready policy, taint, budget, MCP, anti-SSRF,
//! and Ghost Credential evaluation engine for Airlock.

pub mod budget;
pub mod engine;
pub mod ip;
pub mod llm;
pub mod mcp;
pub mod path;
pub mod policy;
pub mod secret;
pub mod taint;

pub use budget::{AutonomyBudget, BudgetViolation, EgressClass};
pub use engine::{
    AgentSession, AuthDecision, DenyCode, DenyResponse, EvaluationOutcome, RequestMetadata,
    evaluate,
};
pub use ip::{IpValidationOptions, SsrfViolation, validate_upstream_ip};
pub use llm::{LlmInspectionError, MAX_LLM_BODY_BYTES, inspect_llm_request};
pub use mcp::{MAX_MCP_BODY_BYTES, McpCall, McpError, McpInspectionOutcome, inspect_mcp_request};
pub use path::{
    PathError, host_matches_pattern, normalize_host, path_matches_prefix, path_matches_suffix,
    validate_and_canonicalize_path,
};
pub use policy::{
    AgentPreset, BudgetConfig, EnvConfig, FilesystemConfig, HostRule, LockdownConfig, McpRule,
    PolicyConfig, PolicyError, RulesConfig, SecretRule,
};
pub use secret::{SecretBinding, SecretValue, SecretVault, StreamScrubber, generate_ghost_token};
pub use taint::{TaintKind, TaintState};
