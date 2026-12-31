//! Zero-buffer streaming HTTP/HTTPS/WebSocket MITM enforcer proxy (SPEC S1–S10, L1–L3).

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use airlock_core::{
    AuthDecision, DenyCode, DenyResponse, EgressClass, IpValidationOptions, MAX_LLM_BODY_BYTES,
    MAX_MCP_BODY_BYTES, RequestMetadata, StreamScrubber, evaluate, normalize_host,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use bytes::Bytes;
use flate2::read::{DeflateDecoder, GzDecoder};
use flate2::write::{GzDecoder as WriteGzDecoder, ZlibDecoder as WriteZlibDecoder};
use http::header::{
    ACCEPT_ENCODING, ALT_SVC, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST,
    LOCATION, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, UPGRADE,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

use crate::ssrf::resolve_and_connect;
use crate::state::{KillReason, ProxyState};

/// Threshold below which non-MCP request bodies are buffered for full pre-flight
/// ghost-leak scanning before dialing upstream (1 MiB). Larger/chunked bodies stream
/// incrementally with per-chunk ghost-leak + egress budget checks (SPEC S1, S10).
const PREFLIGHT_BODY_LIMIT: usize = 1024 * 1024;

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type BoxBody = http_body_util::combinators::BoxBody<Bytes, BoxError>;

/// Binds a local TCP listener on `127.0.0.1:0` and spawns the accept loop.
/// Returns the bound `SocketAddr`.
pub async fn start_tcp_proxy(state: Arc<ProxyState>) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = state.kill_token.cancelled() => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let _ = stream.set_nodelay(true);
                            let st = Arc::clone(&state);
                            tokio::spawn(async move {
                                serve_stream(st, stream).await;
                            });
                        }
                        Err(e) => {
                            tracing::debug!("proxy TCP accept error: {e}");
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok(addr)
}

/// Serves a single incoming proxy client stream (TCP or UnixStream received via SCM_RIGHTS).
pub async fn serve_stream<S>(state: Arc<ProxyState>, stream: S)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(_permit) = Arc::clone(&state.conn_semaphore).try_acquire_owned() else {
        tracing::warn!("max concurrent proxy connections reached; dropping client");
        return;
    };

    let io = TokioIo::new(stream);
    let st = Arc::clone(&state);

    let service = service_fn(move |req: Request<Incoming>| {
        let st = Arc::clone(&st);
        async move { handle_outer_request(st, req).await }
    });

    let mut builder = server_http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .half_close(true)
        .preserve_header_case(false)
        .title_case_headers(false)
        .max_buf_size(state.config.max_header_bytes)
        .header_read_timeout(state.config.timeouts.client_header);

    let conn = builder.serve_connection(io, service).with_upgrades();
    tokio::select! {
        _ = state.kill_token.cancelled() => {}
        res = conn => {
            if let Err(e) = res {
                tracing::debug!("proxy connection closed: {e}");
            }
        }
    }
}

/// Handles outer HTTP proxy requests (`CONNECT host:port` or plain `GET http://host/path`).
async fn handle_outer_request(
    state: Arc<ProxyState>,
    req: Request<Incoming>,
) -> Result<Response<BoxBody>, hyper::Error> {
    if !verify_proxy_auth(req.headers(), &state.config.proxy_auth_token) {
        return Ok(proxy_auth_required_response());
    }

    if req.method() == Method::CONNECT {
        return Ok(handle_connect(state, req).await);
    }

    // Plain HTTP forward proxy request (must carry an absolute URI or Host header).
    let (host, port) = match extract_http_host_port(&req) {
        Ok(hp) => hp,
        Err(msg) => {
            return Ok(simple_json_error(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                &msg,
            ));
        }
    };

    let conn_guard = state
        .active_connections
        .register(host.clone(), &state.kill_token);
    Ok(handle_l7_request(
        state,
        req,
        host,
        port,
        false,
        None,
        conn_guard.token().clone(),
    )
    .await)
}

/// Handles `CONNECT host:port` with mandatory TLS termination and strict SNI == CONNECT (SPEC S8).
async fn handle_connect(state: Arc<ProxyState>, req: Request<Incoming>) -> Response<BoxBody> {
    if state.is_killed() {
        return simple_json_error(
            StatusCode::FORBIDDEN,
            "SESSION_KILLED",
            "Session has been terminated by Airlock.",
        );
    }

    let authority = match req.uri().authority() {
        Some(a) => a,
        None => {
            return simple_json_error(
                StatusCode::BAD_REQUEST,
                "INVALID_CONNECT",
                "CONNECT target must include host:port",
            );
        }
    };

    let raw_host = authority.host();
    let port = authority.port_u16().unwrap_or(443);

    let normalized_host = match normalize_host(raw_host) {
        Ok(h) => h,
        Err(e) => {
            return simple_json_error(StatusCode::FORBIDDEN, "INVALID_HOST", &e.to_string());
        }
    };

    if !state.config.allowed_connect_ports.contains(&port) {
        return simple_json_error(
            StatusCode::FORBIDDEN,
            "PORT_NOT_ALLOWED",
            &format!("CONNECT to port {port} is forbidden by Airlock policy."),
        );
    }

    let host_for_task = normalized_host.clone();
    let st = Arc::clone(&state);

    tokio::spawn(async move {
        let upgraded = match hyper::upgrade::on(req).await {
            Ok(u) => TokioIo::new(u),
            Err(e) => {
                tracing::debug!("CONNECT upgrade failed: {e}");
                return;
            }
        };

        let conn_guard = st
            .active_connections
            .register(host_for_task.clone(), &st.kill_token);
        let conn_token = conn_guard.token().clone();

        // Mandatory TLS termination inside CONNECT; extract ClientHello SNI first (SPEC S8).
        let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), upgraded);
        let start_handshake = tokio::select! {
            _ = conn_token.cancelled() => return,
            res = tokio::time::timeout(st.config.timeouts.tls_handshake, acceptor) => match res {
                Ok(Ok(sh)) => sh,
                Ok(Err(e)) => {
                    tracing::warn!("Non-TLS or invalid TLS inside CONNECT for {host_for_task}: {e}");
                    return;
                }
                Err(_) => {
                    tracing::debug!("Client TLS handshake timed out for {host_for_task}");
                    return;
                }
            }
        };

        // Enforce CONNECT host == TLS SNI (SPEC S8).
        let sni_ok = start_handshake
            .client_hello()
            .server_name()
            .and_then(|s| normalize_host(s).ok())
            .is_some_and(|sni| sni == host_for_task);

        if !sni_ok {
            let sess = st.session_snapshot();
            st.audit.emit(
                &sess.session_id,
                "CONNECT",
                &host_for_task,
                "/",
                "DENY",
                Some(DenyCode::IdentityMismatch),
                "proxy.identity_binding",
                sess.taint_state,
                0,
                st.config.audit_mode,
                Some("TLS SNI missing or mismatched CONNECT authority".into()),
            );
            st.trigger_kill(KillReason::IdentityMismatch);
            return;
        }

        let server_cfg = match st.ca.server_config_for_host(&host_for_task) {
            Ok(cfg) => cfg,
            Err(e) => {
                tracing::error!("Failed to mint leaf cert for {host_for_task}: {e}");
                return;
            }
        };

        let tls_stream = match tokio::time::timeout(
            st.config.timeouts.tls_handshake,
            start_handshake.into_stream(server_cfg),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                tracing::debug!("Client TLS finish failed for {host_for_task}: {e}");
                return;
            }
            Err(_) => return,
        };

        let inner_io = TokioIo::new(tls_stream);
        let st_inner = Arc::clone(&st);
        let host_inner = host_for_task.clone();
        let tok_inner = conn_token.clone();

        let service = service_fn(move |inner_req: Request<Incoming>| {
            let st_inner = Arc::clone(&st_inner);
            let host_inner = host_inner.clone();
            let tok_inner = tok_inner.clone();
            async move {
                Ok::<_, hyper::Error>(
                    handle_l7_request(
                        st_inner,
                        inner_req,
                        host_inner.clone(),
                        port,
                        true,
                        Some(host_inner),
                        tok_inner,
                    )
                    .await,
                )
            }
        });

        let mut builder = server_http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .half_close(true)
            .max_buf_size(st.config.max_header_bytes)
            .header_read_timeout(st.config.timeouts.client_header);

        let conn = builder.serve_connection(inner_io, service).with_upgrades();
        tokio::select! {
            _ = conn_token.cancelled() => {}
            res = conn => {
                if let Err(e) = res {
                    tracing::debug!("Inner MITM HTTP connection closed for {host_for_task}: {e}");
                }
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(empty_body())
        .expect("valid 200 CONNECT response")
}

/// Core L7 policy inspection, Ghost Credential swapping, anti-SSRF upstream dialing,
/// and zero-buffer streaming response delivery.
#[allow(clippy::too_many_arguments)]
async fn handle_l7_request(
    state: Arc<ProxyState>,
    req: Request<Incoming>,
    target_host: String,
    target_port: u16,
    use_tls: bool,
    tunnel_host: Option<String>,
    conn_token: CancellationToken,
) -> Response<BoxBody> {
    let method_str = req.method().as_str().to_string();
    let method = req.method().clone();
    let uri = req.uri().clone();
    let raw_path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let headers = req.headers().clone();

    // Determine normalized target host and check Host-header identity binding on BOTH
    // HTTPS (`CONNECT == SNI == Host`) AND plain HTTP (`URI host == Host`, no duplicate Host) (SPEC S8).
    let normalized_for_mcp = normalize_host(&target_host).ok();
    let host_header_count = headers.get_all(HOST).iter().count();
    let identity_mismatch = if let Some(expected_host) = &tunnel_host {
        host_header_count != 1
            || extract_host_header_only(&headers)
                .and_then(|hdr_host| normalize_host(&hdr_host).ok())
                .is_none_or(|n| &n != expected_host)
    } else if host_header_count > 1 {
        true
    } else if host_header_count == 1 {
        match (
            &normalized_for_mcp,
            extract_host_header_only(&headers).and_then(|h| normalize_host(&h).ok()),
        ) {
            (Some(uri_host), Some(hdr_host)) => uri_host != &hdr_host,
            _ => true,
        }
    } else {
        false
    };

    // Determine whether this request targets a configured MCP endpoint or a trusted LLM write endpoint.
    let path_for_mcp = airlock_core::validate_and_canonicalize_path(&raw_path_and_query).ok();
    let is_mcp_endpoint = match (&normalized_for_mcp, &path_for_mcp) {
        (Some(h), Some(p)) => state
            .policy
            .rules
            .mcp
            .iter()
            .any(|r| r.matches_endpoint(h, p)),
        _ => false,
    };
    let is_trusted_infra_write = matches!(method_str.as_str(), "POST" | "PUT" | "PATCH")
        && match (&normalized_for_mcp, &path_for_mcp) {
            (Some(h), Some(p)) => state
                .policy
                .rules
                .trusted_infra
                .iter()
                .any(|r| r.matches(h, p, &method_str)),
            _ => false,
        };

    let is_websocket = headers
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));

    // Extract header tuples for ghost-leak / foreign-credential / LLM-beta inspection.
    let header_pairs: Vec<(String, String)> = headers
        .iter()
        .filter(|(k, _)| *k != PROXY_AUTHORIZATION)
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|vs| (k.as_str().to_string(), vs.to_string()))
        })
        .collect();
    let header_refs: Vec<(&str, &str)> = header_pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let llm_beta_headers: Vec<&str> = header_pairs
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("anthropic-beta"))
        .map(|(_, v)| v.as_str())
        .collect();

    let (parts, incoming_body) = req.into_parts();
    let content_len_hint = incoming_body.size_hint().upper();
    let should_buffer_preflight = !is_websocket
        && (is_mcp_endpoint
            || is_trusted_infra_write
            || content_len_hint.is_some_and(|len| len <= PREFLIGHT_BODY_LIMIT as u64));

    let (
        buffered_body,
        streaming_body,
        mcp_decoded_body,
        mcp_encoding_unsupported,
        llm_decoded_body,
        llm_encoding_unsupported,
    ) = if should_buffer_preflight {
        let max_cap = if is_mcp_endpoint {
            MAX_MCP_BODY_BYTES
        } else if is_trusted_infra_write {
            MAX_LLM_BODY_BYTES
        } else {
            PREFLIGHT_BODY_LIMIT
        };
        match collect_bounded_body(incoming_body, max_cap).await {
            Ok(bytes) => {
                let enc = headers
                    .get(CONTENT_ENCODING)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if is_mcp_endpoint {
                    match decode_body_bounded(&bytes, &enc, MAX_MCP_BODY_BYTES) {
                        Ok(decoded) => (Some(bytes), None, Some(decoded), false, None, false),
                        Err(_) => (Some(bytes), None, None, true, None, false),
                    }
                } else if is_trusted_infra_write {
                    match decode_body_bounded(&bytes, &enc, MAX_LLM_BODY_BYTES) {
                        Ok(decoded) => (Some(bytes), None, None, false, Some(decoded), false),
                        Err(_) => (Some(bytes), None, None, false, None, true),
                    }
                } else {
                    (Some(bytes), None, None, false, None, false)
                }
            }
            Err(_) => {
                return simple_json_error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "BODY_TOO_LARGE",
                    "Request body exceeded Airlock inspection limit.",
                );
            }
        }
    } else {
        (None, Some(incoming_body), None, false, None, false)
    };

    // Inspect raw fields (URI + header values + buffered body) for Ghost Token leaks (SPEC S1).
    let mut raw_fields: Vec<&str> = Vec::with_capacity(header_refs.len() + 1);
    raw_fields.push(raw_path_and_query.as_str());
    for (_, v) in &header_refs {
        raw_fields.push(v);
    }
    let inspect_body_slice: &[u8] = mcp_decoded_body
        .as_deref()
        .or(llm_decoded_body.as_deref())
        .or(buffered_body.as_deref())
        .unwrap_or(&[]);

    let ghost_leak_env = normalized_for_mcp
        .as_deref()
        .and_then(|h| {
            state
                .vault
                .detect_ghost_leak(h, &raw_fields, inspect_body_slice)
        })
        .map(|b| b.env_name.as_str());

    let foreign_cred_env = normalized_for_mcp
        .as_deref()
        .and_then(|h| state.vault.detect_foreign_credential(h, &header_refs))
        .map(|b| b.env_name.as_str());

    let present_ghost_secrets: Vec<String> = state
        .vault
        .bindings()
        .iter()
        .filter(|b| {
            state
                .vault
                .request_has_required_ghost(&b.env_name, &header_refs)
        })
        .map(|b| b.env_name.clone())
        .collect();

    let preflight_bytes = buffered_body.as_ref().map_or(0, |b| b.len() as u64);

    // Pure atomic policy evaluation via `airlock-core::evaluate()`.
    let has_present_ghost = !present_ghost_secrets.is_empty();
    let outcome = {
        let mut sess_guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        let meta = RequestMetadata {
            method: &method_str,
            host: &target_host,
            path: &raw_path_and_query,
            body_bytes: preflight_bytes,
            identity_mismatch,
            plain_http: !use_tls,
            ghost_leak_env,
            foreign_credential_env: foreign_cred_env,
            present_ghost_secrets,
            mcp_body: mcp_decoded_body.as_deref(),
            mcp_encoding_unsupported,
            llm_body: llm_decoded_body.as_deref(),
            llm_encoding_unsupported,
            llm_beta_headers,
        };
        let out = evaluate(&sess_guard, &state.policy, &meta);

        // In --audit mode, still hard-block ghost leaks, ghost-over-plain-HTTP, identity mismatches,
        // and killed sessions! For normal policy/taint/budget denials in --audit mode, still advance
        // taint & request/egress counters (without killing) so audit logs accurately warn about
        // later LOCKED_DOWN and budget-cap violations.
        let hard_security_deny = matches!(
            &out.decision,
            AuthDecision::Deny {
                code: DenyCode::GhostTokenLeak
                    | DenyCode::IdentityMismatch
                    | DenyCode::SessionKilled,
                ..
            }
        ) || (matches!(
            &out.decision,
            AuthDecision::Deny {
                code: DenyCode::InsecureTransport,
                ..
            }
        ) && has_present_ghost);

        if !state.config.audit_mode || hard_security_deny {
            *sess_guard = out.next_session.clone();
        } else {
            sess_guard.taint_state = out.next_session.taint_state;
            if matches!(&out.decision, AuthDecision::Allow { .. }) {
                sess_guard.budget = out.next_session.budget.clone();
            } else {
                // Request will proceed in audit mode; reflect its request/egress cost without killing.
                sess_guard.budget.used_requests = sess_guard
                    .budget
                    .used_requests
                    .saturating_add(1)
                    .min(sess_guard.budget.max_requests);
                sess_guard.budget.used_external_egress_bytes = sess_guard
                    .budget
                    .used_external_egress_bytes
                    .saturating_add(preflight_bytes)
                    .min(sess_guard.budget.max_external_egress_bytes);
            }
        }
        out
    };

    if outcome.revoke_active_non_lockdown && !state.config.audit_mode {
        state.active_connections.revoke_non_lockdown(&state.policy);
    }

    let (egress_class, allow_private_ip, allow_loopback, matched_rule) = match &outcome.decision {
        AuthDecision::Allow {
            egress_class,
            allow_private_ip,
            allow_loopback,
            matched_rule,
        } => {
            state.audit.emit(
                &outcome.next_session.session_id,
                &method_str,
                &target_host,
                &raw_path_and_query,
                "ALLOW",
                None,
                matched_rule,
                outcome.next_session.taint_state,
                preflight_bytes,
                state.config.audit_mode,
                None,
            );
            (
                *egress_class,
                *allow_private_ip,
                *allow_loopback,
                matched_rule.clone(),
            )
        }
        AuthDecision::Deny {
            code,
            rule,
            reason,
            trigger_kill,
            ..
        } => {
            let hard_security_deny = matches!(
                code,
                DenyCode::GhostTokenLeak | DenyCode::IdentityMismatch | DenyCode::SessionKilled
            ) || (*code == DenyCode::InsecureTransport
                && has_present_ghost);
            if state.config.audit_mode && !hard_security_deny {
                state.audit.emit(
                    &outcome.next_session.session_id,
                    &method_str,
                    &target_host,
                    &raw_path_and_query,
                    "AUDIT_WOULD_DENY",
                    Some(*code),
                    rule,
                    outcome.next_session.taint_state,
                    preflight_bytes,
                    true,
                    Some(reason.clone()),
                );
                (EgressClass::External, false, false, format!("audit:{rule}"))
            } else {
                state.audit.emit(
                    &outcome.next_session.session_id,
                    &method_str,
                    &target_host,
                    &raw_path_and_query,
                    "DENY",
                    Some(*code),
                    rule,
                    outcome.next_session.taint_state,
                    preflight_bytes,
                    state.config.audit_mode,
                    Some(reason.clone()),
                );
                let resp = build_deny_response(
                    &outcome.next_session.session_id,
                    outcome.next_session.taint_state,
                    &outcome.decision,
                );
                if *trigger_kill {
                    state.trigger_kill(KillReason::from_deny_code(*code));
                }
                return resp;
            }
        }
        AuthDecision::RequireApproval { rule, reason } => {
            state.audit.emit(
                &outcome.next_session.session_id,
                &method_str,
                &target_host,
                &raw_path_and_query,
                "DENY",
                Some(DenyCode::LockdownDenied),
                rule,
                outcome.next_session.taint_state,
                preflight_bytes,
                state.config.audit_mode,
                Some(reason.clone()),
            );
            return build_deny_response(
                &outcome.next_session.session_id,
                outcome.next_session.taint_state,
                &outcome.decision,
            );
        }
    };

    let _ = matched_rule;

    // Resolve DNS once, validate anti-SSRF IP rules, and dial upstream directly (SPEC S7, L1).
    let ip_opts = IpValidationOptions {
        allow_private_ip,
        allow_loopback,
    };
    let (tcp_stream, _validated_addr) = match resolve_and_connect(
        &target_host,
        target_port,
        ip_opts,
        state.config.timeouts.upstream_connect,
    )
    .await
    {
        Ok(res) => res,
        Err(e) => {
            let sess = state.session_snapshot();
            state.audit.emit(
                &sess.session_id,
                &method_str,
                &target_host,
                &raw_path_and_query,
                "DENY",
                Some(DenyCode::HostNotAllowed),
                "proxy.ssrf_dialer",
                sess.taint_state,
                0,
                state.config.audit_mode,
                Some(e.to_string()),
            );
            return simple_json_error(
                StatusCode::FORBIDDEN,
                "UPSTREAM_DIAL_BLOCKED",
                &e.to_string(),
            );
        }
    };

    // Build sanitized upstream headers & URI.
    // CRITICAL INVARIANT (SPEC S1, S8): Ghost Credentials are ONLY ever swapped over TLS
    // (`use_tls == true`) — NEVER over plain HTTP — and `Host` is always canonicalized to
    // `norm_host` rather than trusting client-supplied `Host` headers.
    let norm_host = normalize_host(&target_host).unwrap_or_else(|_| target_host.clone());
    let mut swapped_any_secret = false;
    let upstream_path = if use_tls {
        if let Some(swapped) = state
            .vault
            .swap_uri_for_host(&norm_host, &raw_path_and_query)
        {
            swapped_any_secret = true;
            swapped
        } else {
            raw_path_and_query
        }
    } else {
        raw_path_and_query
    };
    let upstream_uri: Uri = match upstream_path.parse() {
        Ok(u) => u,
        Err(e) => {
            return simple_json_error(StatusCode::BAD_REQUEST, "INVALID_URI", &e.to_string());
        }
    };

    let host_has_secrets = state.vault.host_has_secrets(&norm_host);
    let mut upstream_headers = HeaderMap::new();
    for (name, value) in &headers {
        if *name == PROXY_AUTHORIZATION || *name == HOST {
            continue;
        }
        // Strip hop-by-hop headers unless this is a WebSocket upgrade.
        if !is_websocket && is_hop_by_hop(name) {
            continue;
        }
        // Prevent secret-bearing upstreams from returning opaque compressed responses
        // (`br`/`zstd`/etc.) that could hide reflected real secrets from response scrubbing.
        if host_has_secrets && *name == ACCEPT_ENCODING {
            continue;
        }
        if use_tls
            && let Ok(val_str) = value.to_str()
            && let Some(swapped) = state.vault.swap_header_for_host(&norm_host, val_str)
            && let Ok(hv) = HeaderValue::from_str(&swapped)
        {
            swapped_any_secret = true;
            upstream_headers.append(name.clone(), hv);
            continue;
        }
        upstream_headers.append(name.clone(), value.clone());
    }
    let scrub_strict = swapped_any_secret || host_has_secrets;
    if scrub_strict {
        upstream_headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    }
    let canonical_host_hdr = if (use_tls && target_port == 443) || (!use_tls && target_port == 80) {
        norm_host.clone()
    } else {
        format!("{norm_host}:{target_port}")
    };
    if let Ok(hv) = HeaderValue::from_str(&canonical_host_hdr) {
        upstream_headers.insert(HOST, hv);
    }

    // Build upstream request body (either pre-validated buffered bytes or streaming guarded body).
    let idle_timeout = state.config.timeouts.stream_idle;
    let upstream_body: BoxBody = if let Some(bytes) = buffered_body {
        Full::new(bytes)
            .map_err(|never| -> BoxError { match never {} })
            .boxed()
    } else if let Some(stream_in) = streaming_body {
        GuardedRequestBody {
            inner: stream_in,
            state: Arc::clone(&state),
            host: norm_host.clone(),
            egress_class,
            cancel: conn_token.clone(),
            idle_timeout,
            idle_sleep: Box::pin(tokio::time::sleep(idle_timeout)),
        }
        .boxed()
    } else {
        empty_body()
    };

    let mut upstream_req_builder = Request::builder().method(method).uri(upstream_uri);
    if let Some(hdrs) = upstream_req_builder.headers_mut() {
        *hdrs = upstream_headers;
    }
    let upstream_req = match upstream_req_builder.body(upstream_body) {
        Ok(r) => r,
        Err(e) => {
            return simple_json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "UPSTREAM_BUILD_ERROR",
                &e.to_string(),
            );
        }
    };

    // Execute upstream request over TLS or plain HTTP with mandatory timeouts (SPEC L1).
    let upstream_resp = if use_tls {
        let server_name = match ServerName::try_from(norm_host.clone()) {
            Ok(sn) => sn,
            Err(e) => {
                return simple_json_error(StatusCode::BAD_REQUEST, "INVALID_SNI", &e.to_string());
            }
        };
        let connector = TlsConnector::from(Arc::clone(&state.upstream_tls));
        let tls = match tokio::time::timeout(
            state.config.timeouts.tls_handshake,
            connector.connect(server_name, tcp_stream),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                return simple_json_error(
                    StatusCode::BAD_GATEWAY,
                    "UPSTREAM_TLS_ERROR",
                    &format!("Upstream TLS handshake failed: {e}"),
                );
            }
            Err(_) => {
                return simple_json_error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "UPSTREAM_TLS_TIMEOUT",
                    "Upstream TLS handshake timed out.",
                );
            }
        };
        send_upstream_http1(
            tls,
            upstream_req,
            state.config.timeouts.upstream_header,
            conn_token.clone(),
            is_websocket,
            parts,
            Arc::clone(&state),
            egress_class,
        )
        .await
    } else {
        send_upstream_http1(
            tcp_stream,
            upstream_req,
            state.config.timeouts.upstream_header,
            conn_token.clone(),
            is_websocket,
            parts,
            Arc::clone(&state),
            egress_class,
        )
        .await
    };

    let upstream_resp = match upstream_resp {
        Ok(r) => r,
        Err(err_resp) => return err_resp,
    };

    // Sanitize upstream response headers: strip Alt-Svc (QUIC) and scrub real secrets (SPEC S1, L1).
    let (mut resp_parts, resp_body) = upstream_resp.into_parts();
    resp_parts.headers.remove(ALT_SVC);

    let mut scrubbed_headers = scrub_response_headers(&resp_parts.headers, &state.vault);

    // Inspect response `Content-Encoding` on secret-bearing hosts so reflected real secrets
    // cannot hide inside gzipped/compressed responses (SPEC S1).
    let resp_encoding = scrubbed_headers
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let decompressor = if scrub_strict && !resp_encoding.is_empty() && resp_encoding != "identity" {
        match resp_encoding.as_str() {
            "gzip" | "x-gzip" => {
                scrubbed_headers.remove(CONTENT_ENCODING);
                scrubbed_headers.remove(CONTENT_LENGTH);
                ResponseDecompressor::Gzip(WriteGzDecoder::new(Vec::new()))
            }
            "deflate" => {
                scrubbed_headers.remove(CONTENT_ENCODING);
                scrubbed_headers.remove(CONTENT_LENGTH);
                ResponseDecompressor::Deflate(WriteZlibDecoder::new(Vec::new()))
            }
            other => {
                return simple_json_error(
                    StatusCode::BAD_GATEWAY,
                    "OPAQUE_ENCODED_RESPONSE_BLOCKED",
                    &format!(
                        "Upstream returned unsupported Content-Encoding '{other}' on a secret-bearing host; refusing to forward unscrubbed compressed response."
                    ),
                );
            }
        }
    } else {
        ResponseDecompressor::Plain
    };

    // When response scrubbing is active, replacing a real secret with a ghost token of
    // different byte length changes the body size — drop Content-Length so Hyper uses
    // chunked transfer encoding cleanly without framing mismatch.
    if !state.vault.bindings().is_empty() {
        scrubbed_headers.remove(CONTENT_LENGTH);
    }
    resp_parts.headers = scrubbed_headers;

    // Stream response chunks back immediately (zero-buffer SSE) while decompressing (if gzip/deflate
    // on secret-bearing hosts), scrubbing any reflected secrets across arbitrary chunk boundaries,
    // and enforcing the per-chunk `stream_idle` timeout (SPEC S1, L1).
    let guarded_resp_body = ScrubbingResponseBody {
        inner: resp_body,
        decompressor,
        scrubber: state.vault.stream_scrubber(),
        cancel: conn_token,
        idle_timeout,
        idle_sleep: Box::pin(tokio::time::sleep(idle_timeout)),
        finished: false,
        pending_trailer: None,
    }
    .boxed();

    Response::from_parts(resp_parts, guarded_resp_body)
}

#[allow(clippy::too_many_arguments)]
async fn send_upstream_http1<S>(
    stream: S,
    upstream_req: Request<BoxBody>,
    header_timeout: std::time::Duration,
    conn_token: CancellationToken,
    is_websocket: bool,
    client_parts: http::request::Parts,
    state: Arc<ProxyState>,
    egress_class: EgressClass,
) -> Result<Response<Incoming>, Response<BoxBody>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| {
            simple_json_error(
                StatusCode::BAD_GATEWAY,
                "UPSTREAM_HANDSHAKE_ERROR",
                &e.to_string(),
            )
        })?;

    if is_websocket {
        let conn_tok_bg = conn_token.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = conn_tok_bg.cancelled() => {}
                res = conn.with_upgrades() => {
                    if let Err(e) = res {
                        tracing::debug!("upstream WS connection closed: {e}");
                    }
                }
            }
        });
    } else {
        let conn_tok_bg = conn_token.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = conn_tok_bg.cancelled() => {}
                res = conn => {
                    if let Err(e) = res {
                        tracing::debug!("upstream HTTP connection closed: {e}");
                    }
                }
            }
        });
    }

    let mut resp = tokio::select! {
        _ = conn_token.cancelled() => {
            return Err(simple_json_error(
                StatusCode::FORBIDDEN,
                "CONNECTION_REVOKED",
                "Active connection was revoked by Airlock lockdown or kill switch.",
            ));
        }
        res = tokio::time::timeout(header_timeout, sender.send_request(upstream_req)) => match res {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                return Err(simple_json_error(
                    StatusCode::BAD_GATEWAY,
                    "UPSTREAM_REQUEST_ERROR",
                    &e.to_string(),
                ));
            }
            Err(_) => {
                return Err(simple_json_error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "UPSTREAM_TIMEOUT",
                    "Upstream response headers timed out.",
                ));
            }
        }
    };

    // If upstream accepted WebSocket 101 Switching Protocols, splice upgraded streams with
    // incremental byte accounting and instant cancellation on LOCKED_DOWN/kill (SPEC S10).
    if is_websocket && resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        let upstream_upgrade = hyper::upgrade::on(&mut resp);
        let client_req_rebuilt = Request::from_parts(client_parts, empty_body());
        let client_upgrade = hyper::upgrade::on(client_req_rebuilt);
        let st_ws = Arc::clone(&state);
        let tok_ws = conn_token.clone();

        tokio::spawn(async move {
            let (Ok(up_io), Ok(cl_io)) = tokio::join!(upstream_upgrade, client_upgrade) else {
                return;
            };
            let (mut cl_r, mut cl_w) = tokio::io::split(TokioIo::new(cl_io));
            let (mut up_r, mut up_w) = tokio::io::split(TokioIo::new(up_io));

            let ws_idle = st_ws.config.timeouts.stream_idle;
            let tok_c2u = tok_ws.clone();
            let c2u = async move {
                let mut buf = [0u8; 8192];
                loop {
                    let n = tokio::select! {
                        _ = tok_c2u.cancelled() => break,
                        res = tokio::time::timeout(ws_idle, cl_r.read(&mut buf)) => match res {
                            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                            Ok(Ok(n)) => n,
                        }
                    };
                    if st_ws
                        .consume_streaming_egress(egress_class, n as u64)
                        .is_err()
                    {
                        break;
                    }
                    if up_w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = up_w.shutdown().await;
            };

            let tok_u2c = tok_ws.clone();
            let u2c = async move {
                let mut buf = [0u8; 8192];
                loop {
                    let n = tokio::select! {
                        _ = tok_u2c.cancelled() => break,
                        res = tokio::time::timeout(ws_idle, up_r.read(&mut buf)) => match res {
                            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                            Ok(Ok(n)) => n,
                        }
                    };
                    if cl_w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = cl_w.shutdown().await;
            };

            let _ = tokio::join!(c2u, u2c);
        });
    }

    Ok(resp)
}

/// Incremental per-chunk egress accounting, ghost-leak detection, and `stream_idle` timeout
/// enforcement on streaming request bodies (SPEC S1, S10, L1).
struct GuardedRequestBody {
    inner: Incoming,
    state: Arc<ProxyState>,
    host: String,
    egress_class: EgressClass,
    cancel: CancellationToken,
    idle_timeout: std::time::Duration,
    idle_sleep: Pin<Box<tokio::time::Sleep>>,
}

impl Body for GuardedRequestBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.cancel.is_cancelled() {
            return Poll::Ready(Some(Err("request stream revoked by Airlock".into())));
        }
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Pending => {
                if self.idle_sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Some(Err("request stream idle timeout exceeded".into())));
                }
                Poll::Pending
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(Box::new(e)))),
            Poll::Ready(Some(Ok(frame))) => {
                let next_deadline = tokio::time::Instant::now() + self.idle_timeout;
                self.idle_sleep.as_mut().reset(next_deadline);
                if let Some(data) = frame.data_ref() {
                    if let Some(leaked) = self.state.vault.detect_ghost_leak(&self.host, &[], data)
                    {
                        let msg = format!(
                            "Ghost credential '{}' leaked in streaming body to '{}'",
                            leaked.env_name, self.host
                        );
                        self.state.trigger_kill(KillReason::GhostTokenLeak);
                        return Poll::Ready(Some(Err(msg.into())));
                    }
                    if let Err(e) = self
                        .state
                        .consume_streaming_egress(self.egress_class, data.len() as u64)
                    {
                        return Poll::Ready(Some(Err(e.into())));
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
        }
    }
}

enum ResponseDecompressor {
    Plain,
    Gzip(WriteGzDecoder<Vec<u8>>),
    Deflate(WriteZlibDecoder<Vec<u8>>),
}

impl ResponseDecompressor {
    fn push_chunk(&mut self, data: &[u8]) -> std::io::Result<Vec<u8>> {
        match self {
            Self::Plain => Ok(data.to_vec()),
            Self::Gzip(dec) => {
                dec.write_all(data)?;
                dec.flush()?;
                Ok(std::mem::take(dec.get_mut()))
            }
            Self::Deflate(dec) => {
                dec.write_all(data)?;
                dec.flush()?;
                Ok(std::mem::take(dec.get_mut()))
            }
        }
    }

    fn finish(&mut self) -> std::io::Result<Vec<u8>> {
        match std::mem::replace(self, Self::Plain) {
            Self::Plain => Ok(Vec::new()),
            Self::Gzip(dec) => dec.finish(),
            Self::Deflate(dec) => dec.finish(),
        }
    }
}

/// Zero-buffer streaming response body wrapper that decompresses gzip/deflate on secret-bearing
/// hosts, scrubs reflected real secrets across arbitrary chunk boundaries via `StreamScrubber`,
/// and enforces `stream_idle` timeout between chunks (SPEC S1, L1).
struct ScrubbingResponseBody {
    inner: Incoming,
    decompressor: ResponseDecompressor,
    scrubber: StreamScrubber,
    cancel: CancellationToken,
    idle_timeout: std::time::Duration,
    idle_sleep: Pin<Box<tokio::time::Sleep>>,
    finished: bool,
    pending_trailer: Option<Frame<Bytes>>,
}

impl Body for ScrubbingResponseBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.cancel.is_cancelled() {
            return Poll::Ready(Some(Err("response stream revoked by Airlock".into())));
        }
        if let Some(trailer) = self.pending_trailer.take() {
            return Poll::Ready(Some(Ok(trailer)));
        }
        if self.finished {
            return Poll::Ready(None);
        }

        loop {
            match Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Pending => {
                    if self.idle_sleep.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Some(Err(
                            "response stream idle timeout exceeded".into()
                        )));
                    }
                    return Poll::Pending;
                }
                Poll::Ready(None) => {
                    self.finished = true;
                    let trailing_raw = match self.decompressor.finish() {
                        Ok(b) => b,
                        Err(e) => return Poll::Ready(Some(Err(Box::new(e)))),
                    };
                    let mut final_out = self.scrubber.push_chunk(&trailing_raw);
                    final_out.extend_from_slice(&self.scrubber.finish());
                    if final_out.is_empty() {
                        return Poll::Ready(None);
                    }
                    return Poll::Ready(Some(Ok(Frame::data(Bytes::from(final_out)))));
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(Box::new(e)))),
                Poll::Ready(Some(Ok(frame))) => {
                    let next_deadline = tokio::time::Instant::now() + self.idle_timeout;
                    self.idle_sleep.as_mut().reset(next_deadline);
                    match frame.into_data() {
                        Ok(data) => {
                            let plain = match self.decompressor.push_chunk(&data) {
                                Ok(b) => b,
                                Err(e) => return Poll::Ready(Some(Err(Box::new(e)))),
                            };
                            let scrubbed = self.scrubber.push_chunk(&plain);
                            if !scrubbed.is_empty() {
                                return Poll::Ready(Some(Ok(Frame::data(Bytes::from(scrubbed)))));
                            }
                            // Chunk held inside decompressor or prefix carry-over buffer;
                            // continue polling `inner` rather than returning Pending spuriously.
                        }
                        Err(trailers) => {
                            let trailing_raw = match self.decompressor.finish() {
                                Ok(b) => b,
                                Err(e) => return Poll::Ready(Some(Err(Box::new(e)))),
                            };
                            let mut final_out = self.scrubber.push_chunk(&trailing_raw);
                            final_out.extend_from_slice(&self.scrubber.finish());
                            if !final_out.is_empty() {
                                self.pending_trailer = Some(trailers);
                                return Poll::Ready(Some(Ok(Frame::data(Bytes::from(final_out)))));
                            }
                            return Poll::Ready(Some(Ok(trailers)));
                        }
                    }
                }
            }
        }
    }
}

fn verify_proxy_auth(headers: &HeaderMap, expected_token: &str) -> bool {
    let Some(val) = headers
        .get(PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let trimmed = val.trim();
    if let Some(rest) = trimmed.strip_prefix("Bearer ") {
        return constant_time_eq(rest.trim().as_bytes(), expected_token.as_bytes());
    }
    if let Some(rest) = trimmed
        .strip_prefix("Basic ")
        .or_else(|| trimmed.strip_prefix("basic "))
        && let Ok(decoded) = B64_STD.decode(rest.trim())
        && let Ok(s) = std::str::from_utf8(&decoded)
        && let Some((_user, pass)) = s.split_once(':')
    {
        return constant_time_eq(pass.as_bytes(), expected_token.as_bytes());
    }
    false
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_http_host_port(req: &Request<Incoming>) -> Result<(String, u16), String> {
    if let Some(auth) = req.uri().authority() {
        let host = normalize_host(auth.host()).map_err(|e| e.to_string())?;
        let port = auth.port_u16().unwrap_or(80);
        return Ok((host, port));
    }
    let hdr =
        extract_host_header_only(req.headers()).ok_or_else(|| "missing Host header".to_string())?;
    let host = normalize_host(&hdr).map_err(|e| e.to_string())?;
    let port = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.rsplit_once(':'))
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(80);
    Ok((host, port))
}

fn extract_host_header_only(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(HOST)?.to_str().ok()?.trim();
    if raw.starts_with('[') {
        let end = raw.find(']')?;
        Some(raw[..=end].to_string())
    } else if let Some((h, _port)) = raw.rsplit_once(':') {
        Some(h.to_string())
    } else {
        Some(raw.to_string())
    }
}

async fn collect_bounded_body(mut body: Incoming, max_bytes: usize) -> Result<Bytes, ()> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| ())?;
        if let Some(data) = frame.data_ref() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(());
            }
            out.extend_from_slice(data);
        }
    }
    Ok(Bytes::from(out))
}

fn decode_body_bounded(raw: &[u8], encoding: &str, max_bytes: usize) -> Result<Vec<u8>, ()> {
    match encoding {
        "" | "identity" => Ok(raw.to_vec()),
        "gzip" | "x-gzip" => {
            let mut dec = GzDecoder::new(raw).take((max_bytes as u64) + 1);
            let mut out = Vec::new();
            dec.read_to_end(&mut out).map_err(|_| ())?;
            if out.len() > max_bytes {
                return Err(());
            }
            Ok(out)
        }
        "deflate" => {
            let mut dec = DeflateDecoder::new(raw).take((max_bytes as u64) + 1);
            let mut out = Vec::new();
            dec.read_to_end(&mut out).map_err(|_| ())?;
            if out.len() > max_bytes {
                return Err(());
            }
            Ok(out)
        }
        _ => Err(()),
    }
}

fn scrub_response_headers(headers: &HeaderMap, vault: &airlock_core::SecretVault) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, value) in headers {
        if *name == ALT_SVC {
            continue;
        }
        if let Ok(s) = value.to_str() {
            let scrubbed = vault.scrub_real_secrets_str(s);
            if scrubbed != s
                && let Ok(hv) = HeaderValue::from_str(&scrubbed)
            {
                out.append(name.clone(), hv);
                continue;
            }
        }
        // Explicitly double-check Location redirects
        if *name == LOCATION
            && let Ok(s) = value.to_str()
        {
            let scrubbed = vault.scrub_real_secrets_str(s);
            if let Ok(hv) = HeaderValue::from_str(&scrubbed) {
                out.append(name.clone(), hv);
                continue;
            }
        }
        out.append(name.clone(), value.clone());
    }
    out
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    *name == CONNECTION
        || *name == PROXY_AUTHENTICATE
        || *name == PROXY_AUTHORIZATION
        || name.as_str().eq_ignore_ascii_case("keep-alive")
        || name.as_str().eq_ignore_ascii_case("proxy-connection")
        || name.as_str().eq_ignore_ascii_case("te")
        || name.as_str().eq_ignore_ascii_case("trailer")
        || *name == UPGRADE
}

fn build_deny_response(
    session_id: &str,
    taint_state: airlock_core::TaintState,
    decision: &AuthDecision,
) -> Response<BoxBody> {
    let payload = DenyResponse::from_decision(session_id, taint_state, decision)
        .and_then(|d| serde_json::to_vec(&d).ok())
        .unwrap_or_else(|| br#"{"error":"BLOCKED_BY_AIRLOCK"}"#.to_vec());

    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header(CONTENT_TYPE, "application/json")
        .header("x-airlock-blocked", "true")
        .body(full_body(Bytes::from(payload)))
        .expect("valid 403 deny response")
}

fn proxy_auth_required_response() -> Response<BoxBody> {
    Response::builder()
        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        .header(PROXY_AUTHENTICATE, "Basic realm=\"airlock\"")
        .header(CONTENT_TYPE, "application/json")
        .body(full_body(Bytes::from_static(
            br#"{"error":"BLOCKED_BY_AIRLOCK","code":"PROXY_AUTH_REQUIRED","reason":"Valid per-session Proxy-Authorization credential is required."}"#,
        )))
        .expect("valid 407 response")
}

fn simple_json_error(status: StatusCode, code: &str, reason: &str) -> Response<BoxBody> {
    let body = serde_json::json!({
        "error": "BLOCKED_BY_AIRLOCK",
        "code": code,
        "reason": reason,
        "agent_guidance": "Blocked by Airlock security policy. Do not retry this request or attempt workarounds."
    });
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header("x-airlock-blocked", "true")
        .body(full_body(Bytes::from(body.to_string())))
        .expect("valid JSON error response")
}

fn full_body(bytes: Bytes) -> BoxBody {
    Full::new(bytes)
        .map_err(|never| -> BoxError { match never {} })
        .boxed()
}

fn empty_body() -> BoxBody {
    full_body(Bytes::new())
}
