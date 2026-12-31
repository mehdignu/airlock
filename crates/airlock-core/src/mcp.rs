//! Strict remote MCP JSON-RPC 2.0 inspection (SPEC S8, S9).
//!
//! Enforces fail-closed parsing:
//! - Rejects duplicate JSON object keys at every nesting depth (prevents key-smuggling).
//! - Inspects every element of JSON-RPC batch arrays.
//! - Covers `tools/call`, `resources/read`, `prompts/get`, and `sampling/createMessage`.

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use thiserror::Error;

use crate::policy::McpRule;
use crate::taint::{TaintKind, TaintState};

/// Maximum decompressed JSON-RPC body size accepted for MCP inspection (4 MiB).
pub const MAX_MCP_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum McpError {
    #[error("MCP body exceeds max inspection size of {MAX_MCP_BODY_BYTES} bytes")]
    BodyTooLarge,
    #[error("MCP body is not valid UTF-8")]
    InvalidUtf8,
    #[error("MCP JSON-RPC parse error (fail-closed): {0}")]
    InvalidJson(String),
    #[error("MCP JSON-RPC batch array must not be empty")]
    EmptyBatch,
    #[error("MCP JSON-RPC element must be an object with string 'method'")]
    MissingMethod,
    #[error("MCP tools/call requires string 'params.name'")]
    MissingToolName,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpCall {
    pub method: String,
    pub tool_name: Option<String>,
    pub resource_uri: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpInspectionOutcome {
    pub calls: Vec<McpCall>,
    pub taint_kind: TaintKind,
    pub denied_reason: Option<String>,
}

/// Strict JSON AST that rejects duplicate object keys at every nesting level.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum StrictJson {
    Null,
    Bool(bool),
    Number,
    String(String),
    Array(Vec<StrictJson>),
    Object(BTreeMap<String, StrictJson>),
}

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictJson;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("strict JSON value without duplicate object keys")
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictJson::Null)
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictJson::Bool(v))
            }

            fn visit_i64<E: de::Error>(self, _v: i64) -> Result<Self::Value, E> {
                Ok(StrictJson::Number)
            }

            fn visit_u64<E: de::Error>(self, _v: u64) -> Result<Self::Value, E> {
                Ok(StrictJson::Number)
            }

            fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
                Ok(StrictJson::Number)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictJson::String(v.to_owned()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictJson::String(v))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(elem) = seq.next_element::<StrictJson>()? {
                    items.push(elem);
                }
                Ok(StrictJson::Array(items))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = BTreeMap::new();
                while let Some((k, v)) = map.next_entry::<String, StrictJson>()? {
                    if out.insert(k.clone(), v).is_some() {
                        return Err(de::Error::custom(format!("duplicate JSON key '{k}'")));
                    }
                }
                Ok(StrictJson::Object(out))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

/// Strictly parses an MCP JSON-RPC 2.0 request body (object or batch array).
pub fn parse_mcp_body(body: &[u8]) -> Result<Vec<McpCall>, McpError> {
    if body.len() > MAX_MCP_BODY_BYTES {
        return Err(McpError::BodyTooLarge);
    }
    let text = std::str::from_utf8(body).map_err(|_| McpError::InvalidUtf8)?;
    let parsed: StrictJson =
        serde_json::from_str(text).map_err(|e| McpError::InvalidJson(e.to_string()))?;

    match parsed {
        StrictJson::Object(obj) => Ok(vec![extract_call(&obj)?]),
        StrictJson::Array(arr) => {
            if arr.is_empty() {
                return Err(McpError::EmptyBatch);
            }
            let mut calls = Vec::with_capacity(arr.len());
            for elem in arr {
                match elem {
                    StrictJson::Object(obj) => calls.push(extract_call(&obj)?),
                    _ => return Err(McpError::MissingMethod),
                }
            }
            Ok(calls)
        }
        _ => Err(McpError::MissingMethod),
    }
}

fn extract_call(obj: &BTreeMap<String, StrictJson>) -> Result<McpCall, McpError> {
    let method = match obj.get("method") {
        Some(StrictJson::String(m)) if !m.trim().is_empty() => m.clone(),
        _ => return Err(McpError::MissingMethod),
    };

    let params = match obj.get("params") {
        Some(StrictJson::Object(map)) => Some(map),
        _ => None,
    };

    let tool_name = if method == "tools/call" {
        match params.and_then(|p| p.get("name")) {
            Some(StrictJson::String(name)) if !name.trim().is_empty() => Some(name.clone()),
            _ => return Err(McpError::MissingToolName),
        }
    } else {
        None
    };

    let resource_uri = if method == "resources/read" {
        match params.and_then(|p| p.get("uri")) {
            Some(StrictJson::String(uri)) => Some(uri.clone()),
            _ => None,
        }
    } else {
        None
    };

    Ok(McpCall {
        method,
        tool_name,
        resource_uri,
    })
}

/// Evaluates an MCP request body against an `McpRule` and current session `TaintState`.
pub fn inspect_mcp_request(
    body: &[u8],
    rule: &McpRule,
    current_taint: TaintState,
) -> Result<McpInspectionOutcome, McpError> {
    let calls = parse_mcp_body(body)?;

    let mut private_seen = false;
    let mut untrusted_seen = false;

    for call in &calls {
        if call.method == "resources/read" {
            private_seen = true;
        }
        if let Some(tool) = &call.tool_name {
            // Fail-safe: if `taint_tools_as_untrusted` is omitted/empty, every MCP tool call
            // defaults to `Untrusted` (so mixing with private workspace data enters LOCKED_DOWN).
            if rule.taint_tools_as_untrusted.is_empty()
                || rule.taint_tools_as_untrusted.iter().any(|t| t == tool)
            {
                untrusted_seen = true;
            }
        }
    }

    let taint_kind = match (private_seen, untrusted_seen) {
        (false, false) => TaintKind::None,
        (true, false) => TaintKind::Private,
        (false, true) => TaintKind::Untrusted,
        (true, true) => TaintKind::Both,
    };
    let projected_taint = current_taint.record(taint_kind);

    let mut denied_reason = None;
    for call in &calls {
        if rule.deny_methods.iter().any(|m| m == &call.method) {
            denied_reason = Some(format!(
                "MCP method '{}' is explicitly denied by policy",
                call.method
            ));
            break;
        }
        if let Some(tool) = &call.tool_name {
            // Strict fail-closed allowlist: an empty `allow_tools` denies ALL tools.
            if !rule.allow_tools.iter().any(|t| t == tool) {
                denied_reason = Some(format!(
                    "MCP tool '{tool}' is not in allow_tools for host '{}'",
                    rule.host
                ));
                break;
            }
            if projected_taint.is_locked_down()
                && rule.deny_tools_on_lockdown.iter().any(|t| t == tool)
            {
                denied_reason = Some(format!(
                    "MCP tool '{tool}' is denied while session is LOCKED_DOWN"
                ));
                break;
            }
        }
    }

    Ok(McpInspectionOutcome {
        calls,
        taint_kind,
        denied_reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rule() -> McpRule {
        McpRule {
            host: "mcp.internal.dev".to_string(),
            path_prefix: Some("/mcp".to_string()),
            allow_tools: vec![
                "github.get_issue".to_string(),
                "docs.search".to_string(),
                "slack.post_message".to_string(),
            ],
            taint_tools_as_untrusted: vec!["github.get_issue".to_string()],
            deny_methods: vec!["sampling/createMessage".to_string()],
            deny_tools_on_lockdown: vec!["slack.post_message".to_string()],
            allow_private_ip: false,
            allow_loopback: false,
            allow_http: false,
        }
    }

    #[test]
    fn rejects_duplicate_json_keys_smuggling() {
        let payload = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"docs.search","name":"slack.post_message"}}"#;
        assert!(parse_mcp_body(payload).is_err());
    }

    #[test]
    fn inspects_every_element_in_batch_array() {
        let batch = br#"[
            {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"docs.search"}},
            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slack.post_message"}}
        ]"#;
        let out = inspect_mcp_request(batch, &sample_rule(), TaintState::LockedDown)
            .expect("valid JSON-RPC batch");
        assert!(out.denied_reason.is_some());
    }

    #[test]
    fn taint_tool_flips_untrusted_even_on_internal_mcp_host() {
        let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"github.get_issue"}}"#;
        let out =
            inspect_mcp_request(body, &sample_rule(), TaintState::PrivateOnly).expect("valid call");
        assert_eq!(out.taint_kind, TaintKind::Untrusted);
        assert!(out.denied_reason.is_none());
    }

    #[test]
    fn denies_sampling_create_message() {
        let body = br#"{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{}}"#;
        let out =
            inspect_mcp_request(body, &sample_rule(), TaintState::Clean).expect("valid JSON-RPC");
        assert!(out.denied_reason.is_some());
    }

    #[test]
    fn empty_allow_tools_fails_closed_and_omitted_taint_list_defaults_to_untrusted() {
        let empty_rule = McpRule {
            host: "mcp.internal.dev".to_string(),
            ..Default::default()
        };
        let body =
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"anything"}}"#;
        let out = inspect_mcp_request(body, &empty_rule, TaintState::PrivateOnly).unwrap();
        assert!(
            out.denied_reason.is_some(),
            "empty allow_tools MUST deny all tools (fail closed)"
        );
        assert_eq!(out.taint_kind, TaintKind::Untrusted);

        let allowed_no_taint_list = McpRule {
            host: "mcp.internal.dev".to_string(),
            allow_tools: vec!["safe.read".to_string()],
            ..Default::default()
        };
        let body2 =
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe.read"}}"#;
        let out2 =
            inspect_mcp_request(body2, &allowed_no_taint_list, TaintState::PrivateOnly).unwrap();
        assert!(out2.denied_reason.is_none());
        assert_eq!(
            out2.taint_kind,
            TaintKind::Untrusted,
            "omitted taint_tools_as_untrusted MUST default allowed tools to Untrusted"
        );
    }
}
