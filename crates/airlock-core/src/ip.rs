//! Anti-SSRF & DNS rebinding IP address validation (SPEC S7).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;

/// Policy options governing which non-public IP ranges may be dialed upstream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IpValidationOptions {
    /// Permits RFC1918, CGNAT (`100.64.0.0/10`), and IPv6 ULA (`fc00::/7`).
    pub allow_private_ip: bool,
    /// Permits loopback (`127.0.0.0/8`, `::1`), typically for explicit local dev/tests.
    pub allow_loopback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SsrfViolation {
    #[error("link-local or cloud metadata IP is forbidden: {0}")]
    LinkLocalOrMetadata(IpAddr),
    #[error("loopback IP is forbidden: {0}")]
    Loopback(IpAddr),
    #[error("private network IP is forbidden without allow_private_ip: {0}")]
    PrivateNetwork(IpAddr),
    #[error("non-routable special IP is forbidden: {0}")]
    SpecialRange(IpAddr),
}

/// Validates a resolved upstream IP address after unmapping IPv4-mapped IPv6
/// addresses (e.g. `::ffff:169.254.169.254` -> `169.254.169.254`).
pub fn validate_upstream_ip(
    ip: IpAddr,
    opts: IpValidationOptions,
) -> Result<IpAddr, SsrfViolation> {
    let canonical = ip.to_canonical();
    match canonical {
        IpAddr::V4(v4) => validate_v4(v4, opts)?,
        IpAddr::V6(v6) => validate_v6(v6, opts)?,
    }
    Ok(canonical)
}

fn validate_v4(ip: Ipv4Addr, opts: IpValidationOptions) -> Result<(), SsrfViolation> {
    let o = ip.octets();

    // Link-local / cloud metadata (169.254.0.0/16) is ALWAYS forbidden.
    if ip.is_link_local() {
        return Err(SsrfViolation::LinkLocalOrMetadata(IpAddr::V4(ip)));
    }

    // Loopback (127.0.0.0/8).
    if ip.is_loopback() {
        if opts.allow_loopback {
            return Ok(());
        }
        return Err(SsrfViolation::Loopback(IpAddr::V4(ip)));
    }

    // Unspecified (0.0.0.0/8), broadcast, multicast, reserved (240.0.0.0/4),
    // documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24),
    // IETF protocol assignments (192.0.0.0/24), benchmarking (198.18.0.0/15).
    let is_this_network = o[0] == 0;
    let is_ietf_protocol = o[0] == 192 && o[1] == 0 && o[2] == 0;
    let is_benchmarking = o[0] == 198 && (o[1] & 0xfe) == 18;
    let is_reserved = o[0] >= 240;

    if is_this_network
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || is_ietf_protocol
        || is_benchmarking
        || is_reserved
    {
        return Err(SsrfViolation::SpecialRange(IpAddr::V4(ip)));
    }

    // RFC1918 private networks + RFC6598 CGNAT (100.64.0.0/10).
    let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
    if ip.is_private() || is_cgnat {
        if opts.allow_private_ip {
            return Ok(());
        }
        return Err(SsrfViolation::PrivateNetwork(IpAddr::V4(ip)));
    }

    Ok(())
}

fn validate_v6(ip: Ipv6Addr, opts: IpValidationOptions) -> Result<(), SsrfViolation> {
    let segs = ip.segments();

    // Link-local (fe80::/10) and AWS/cloud metadata ULA (fd00:ec2::254).
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    let is_aws_imds_v6 = ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
    if is_link_local || is_aws_imds_v6 {
        return Err(SsrfViolation::LinkLocalOrMetadata(IpAddr::V6(ip)));
    }

    if ip.is_loopback() {
        if opts.allow_loopback {
            return Ok(());
        }
        return Err(SsrfViolation::Loopback(IpAddr::V6(ip)));
    }

    // Unspecified (::), multicast (ff00::/8), documentation (2001:db8::/32),
    // IPv4-compatible/NAT64 well-known prefix (64:ff9b::/96 -> embed IPv4 check!).
    let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;
    let is_discard = segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
    if ip.is_unspecified() || ip.is_multicast() || is_doc || is_discard {
        return Err(SsrfViolation::SpecialRange(IpAddr::V6(ip)));
    }

    // NAT64 well-known prefix (64:ff9b::/96) embeds an IPv4 address in the lower 32 bits.
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return validate_v4(embedded, opts);
    }

    // Unique Local Address (fc00::/7).
    let is_ula = (segs[0] & 0xfe00) == 0xfc00;
    if is_ula {
        if opts.allow_private_ip {
            return Ok(());
        }
        return Err(SsrfViolation::PrivateNetwork(IpAddr::V6(ip)));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_cloud_metadata_v4_v6_and_mapped() {
        let strict = IpValidationOptions {
            allow_private_ip: true,
            allow_loopback: true,
        };
        assert!(validate_upstream_ip("169.254.169.254".parse().unwrap(), strict).is_err());
        assert!(validate_upstream_ip("::ffff:169.254.169.254".parse().unwrap(), strict).is_err());
        assert!(validate_upstream_ip("fd00:ec2::254".parse().unwrap(), strict).is_err());
        assert!(validate_upstream_ip("64:ff9b::169.254.169.254".parse().unwrap(), strict).is_err());
        assert!(validate_upstream_ip("fe80::1".parse().unwrap(), strict).is_err());
    }

    #[test]
    fn blocks_loopback_and_private_by_default() {
        let default = IpValidationOptions::default();
        assert!(validate_upstream_ip("127.0.0.1".parse().unwrap(), default).is_err());
        assert!(validate_upstream_ip("::1".parse().unwrap(), default).is_err());
        assert!(validate_upstream_ip("::ffff:127.0.0.1".parse().unwrap(), default).is_err());
        assert!(validate_upstream_ip("10.0.0.5".parse().unwrap(), default).is_err());
        assert!(validate_upstream_ip("172.16.1.1".parse().unwrap(), default).is_err());
        assert!(validate_upstream_ip("192.168.1.1".parse().unwrap(), default).is_err());
        assert!(validate_upstream_ip("100.64.0.1".parse().unwrap(), default).is_err());
        assert!(validate_upstream_ip("fc00::1".parse().unwrap(), default).is_err());
    }

    #[test]
    fn allows_public_ips_and_opt_in_private_ips() {
        let default = IpValidationOptions::default();
        assert!(validate_upstream_ip("140.82.121.6".parse().unwrap(), default).is_ok());
        assert!(
            validate_upstream_ip("2606:4700:4700::1111".parse().unwrap(), default).is_ok()
        );

        let private_ok = IpValidationOptions {
            allow_private_ip: true,
            allow_loopback: false,
        };
        assert!(validate_upstream_ip("10.0.0.5".parse().unwrap(), private_ok).is_ok());
        assert!(validate_upstream_ip("127.0.0.1".parse().unwrap(), private_ok).is_err());
    }
}
