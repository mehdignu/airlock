//! Resolve-once anti-SSRF upstream TCP dialer (SPEC S7, L1).

use std::net::SocketAddr;
use std::time::Duration;

use airlock_core::{IpValidationOptions, SsrfViolation, validate_upstream_ip};
use thiserror::Error;
use tokio::net::TcpStream;

#[derive(Debug, Error)]
pub enum DialError {
    #[error("DNS lookup timed out for {host}:{port}")]
    DnsTimeout { host: String, port: u16 },
    #[error("DNS resolution failed for {host}:{port}: {source}")]
    DnsFailed {
        host: String,
        port: u16,
        #[source]
        source: std::io::Error,
    },
    #[error("DNS returned no addresses for {host}:{port}")]
    NoAddresses { host: String, port: u16 },
    #[error("SSRF protection blocked upstream IP: {0}")]
    SsrfBlocked(#[from] SsrfViolation),
    #[error("upstream TCP connect timed out to {addr}")]
    ConnectTimeout { addr: SocketAddr },
    #[error("upstream TCP connect failed to {addr}: {source}")]
    ConnectFailed {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
}

/// Resolves `host:port` once, validates ALL returned IP addresses against the anti-SSRF
/// blocklist (unmapping IPv4-mapped IPv6), and dials the first validated `SocketAddr`
/// directly with a bounded timeout—preventing DNS rebinding TOCTOU (SPEC S7, L1).
pub async fn resolve_and_connect(
    host: &str,
    port: u16,
    opts: IpValidationOptions,
    connect_timeout: Duration,
) -> Result<(TcpStream, SocketAddr), DialError> {
    let resolved: Vec<SocketAddr> =
        tokio::time::timeout(connect_timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| DialError::DnsTimeout {
                host: host.to_string(),
                port,
            })?
            .map_err(|source| DialError::DnsFailed {
                host: host.to_string(),
                port,
                source,
            })?
            .collect();

    if resolved.is_empty() {
        return Err(DialError::NoAddresses {
            host: host.to_string(),
            port,
        });
    }

    // Fail closed if ANY resolved A/AAAA record points at a forbidden IP (defends against
    // dual-record DNS responses pairing a public IP with 169.254.169.254).
    let mut validated = Vec::with_capacity(resolved.len());
    for addr in resolved {
        let canonical_ip = validate_upstream_ip(addr.ip(), opts)?;
        validated.push(SocketAddr::new(canonical_ip, addr.port()));
    }

    let mut last_err = None;
    for target in validated {
        match tokio::time::timeout(connect_timeout, TcpStream::connect(target)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok((stream, target));
            }
            Ok(Err(source)) => {
                last_err = Some(DialError::ConnectFailed {
                    addr: target,
                    source,
                });
            }
            Err(_) => {
                last_err = Some(DialError::ConnectTimeout { addr: target });
            }
        }
    }

    Err(last_err.unwrap_or(DialError::NoAddresses {
        host: host.to_string(),
        port,
    }))
}
