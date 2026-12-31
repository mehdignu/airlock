#![forbid(unsafe_code)]

//! Local streaming HTTP/HTTPS/WS MITM enforcer proxy and ephemeral Root CA.

pub mod audit;
pub mod ca;
pub mod proxy;
pub mod ssrf;
pub mod state;

pub use audit::{AuditEmitter, AuditEvent, AuditSink, StderrAuditSink};
pub use ca::{CaError, EphemeralCa, default_upstream_roots, upstream_roots_with_extra_pem};
pub use proxy::{serve_stream, start_tcp_proxy};
pub use ssrf::{DialError, resolve_and_connect};
pub use state::{
    ActiveConnGuard, ActiveConnections, KillReason, ProxyConfig, ProxyState, ProxyTimeouts,
};
