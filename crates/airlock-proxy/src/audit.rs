//! Structured audit event model and logging sink (SPEC S1, S12).
//!
//! Strips query strings from paths and never records real secret values.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use airlock_core::{DenyCode, TaintState};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub session_id: String,
    pub method: String,
    pub host: String,
    /// Query-stripped canonical path (SPEC S12).
    pub path: String,
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<DenyCode>,
    pub rule: String,
    pub taint_state: TaintState,
    pub egress_bytes: u64,
    pub audit_mode: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Sink for proxy decision events (`--json` or human stderr stream, or in-memory test collector).
pub trait AuditSink: Send + Sync {
    fn record(&self, event: AuditEvent);
}

/// Default stderr audit sink supporting both `--json` machine-readable and compact human output.
pub struct StderrAuditSink {
    json: bool,
}

impl StderrAuditSink {
    pub fn new(json: bool) -> Self {
        Self { json }
    }
}

impl AuditSink for StderrAuditSink {
    fn record(&self, event: AuditEvent) {
        if self.json {
            if let Ok(line) = serde_json::to_string(&event) {
                eprintln!("{line}");
            }
        } else {
            let reason_suffix = event
                .reason
                .as_deref()
                .map(|r| format!(" ({r})"))
                .unwrap_or_default();
            eprintln!(
                "[airlock #{:04}] {:<14} {:<13} {} {}{} [{}]{}",
                event.seq,
                event.decision,
                format!("{:?}", event.taint_state),
                event.method,
                event.host,
                event.path,
                event.rule,
                reason_suffix
            );
        }
    }
}

/// Thread-safe event sequencer wrapping an `AuditSink`.
pub struct AuditEmitter {
    seq: AtomicU64,
    sink: Arc<dyn AuditSink>,
}

impl AuditEmitter {
    pub fn new(sink: Arc<dyn AuditSink>) -> Self {
        Self {
            seq: AtomicU64::new(1),
            sink,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit(
        &self,
        session_id: &str,
        method: &str,
        host: &str,
        raw_path: &str,
        decision: &str,
        code: Option<DenyCode>,
        rule: &str,
        taint_state: TaintState,
        egress_bytes: u64,
        audit_mode: bool,
        reason: Option<String>,
    ) {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        // Strip query string and fragment before logging/emitting audit metadata (SPEC S12).
        let clean_path = raw_path
            .split_once('?')
            .map_or(raw_path, |(p, _)| p)
            .split_once('#')
            .map_or_else(
                || raw_path.split_once('?').map_or(raw_path, |(p, _)| p),
                |(p, _)| p,
            )
            .to_string();

        self.sink.record(AuditEvent {
            seq,
            timestamp_ms,
            session_id: session_id.to_string(),
            method: method.to_string(),
            host: host.to_string(),
            path: clean_path,
            decision: decision.to_string(),
            code,
            rule: rule.to_string(),
            taint_state,
            egress_bytes,
            audit_mode,
            reason,
        });
    }
}
