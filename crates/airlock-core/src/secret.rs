//! Ghost Credentials vault, leak detection, foreign-credential rejection,
//! Basic Auth swapping, and response scrubbing (SPEC S1, S5, S9).

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::path::host_matches_pattern;
use crate::policy::SecretRule;

/// Secret string stored strictly in host RAM, zeroized on drop, and redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretValue(String);

impl SecretValue {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Binding between a child environment variable, its generated ghost token,
/// and the real host secret value.
#[derive(Clone)]
pub struct SecretBinding {
    pub env_name: String,
    pub ghost_token: String,
    real_value: SecretValue,
    pub rule: SecretRule,
}

impl fmt::Debug for SecretBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBinding")
            .field("env_name", &self.env_name)
            .field("ghost_prefix", &self.rule.ghost_prefix)
            .field("allowed_hosts", &self.rule.allowed_hosts)
            .field("real_value", &"[REDACTED]")
            .finish()
    }
}

impl SecretBinding {
    pub fn new(
        env_name: String,
        ghost_token: String,
        real_value: SecretValue,
        rule: SecretRule,
    ) -> Self {
        Self {
            env_name,
            ghost_token,
            real_value,
            rule,
        }
    }

    pub fn host_allowed(&self, normalized_host: &str) -> bool {
        self.rule
            .allowed_hosts
            .iter()
            .any(|pattern| host_matches_pattern(normalized_host, pattern))
    }

    pub fn real_secret(&self) -> &str {
        self.real_value.expose()
    }
}

/// Pure Ghost Token generator taking 24 bytes from the caller's OS CSPRNG (`getrandom`).
/// Keeping entropy passed in explicitly preserves `airlock-core` purity and fork-safety (SPEC S5).
pub fn generate_ghost_token(prefix: &str, random_bytes: &[u8; 24]) -> String {
    let mut token = String::with_capacity(prefix.len() + 48);
    token.push_str(prefix);
    for b in random_bytes {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        token.push(HEX[(b >> 4) as usize] as char);
        token.push(HEX[(b & 0x0f) as usize] as char);
    }
    token
}

/// Host-RAM vault holding all active `SecretBinding`s for a session.
#[derive(Debug, Default, Clone)]
pub struct SecretVault {
    bindings: Vec<SecretBinding>,
}

impl SecretVault {
    pub fn new(bindings: Vec<SecretBinding>) -> Self {
        Self { bindings }
    }

    pub fn bindings(&self) -> &[SecretBinding] {
        &self.bindings
    }

    pub fn find_by_env_name(&self, env_name: &str) -> Option<&SecretBinding> {
        self.bindings.iter().find(|b| b.env_name == env_name)
    }

    /// Checks whether ANY ghost token (raw, URL-encoded, Base64, Basic Auth, or hex)
    /// appears in a request targeting a host NOT permitted by that secret's `allowed_hosts` (SPEC S1).
    pub fn detect_ghost_leak(
        &self,
        normalized_host: &str,
        raw_fields: &[&str],
        body: &[u8],
    ) -> Option<&SecretBinding> {
        let body_lossy = String::from_utf8_lossy(body);

        for binding in &self.bindings {
            if binding.host_allowed(normalized_host) {
                continue;
            }
            if contains_encoded_token(&binding.ghost_token, raw_fields, &body_lossy) {
                return Some(binding);
            }
        }
        None
    }

    /// Checks whether a request to a secret-protected host carries a foreign (non-ghost)
    /// credential when `reject_foreign_credentials` is enabled (SPEC S9).
    pub fn detect_foreign_credential(
        &self,
        normalized_host: &str,
        headers: &[(&str, &str)],
    ) -> Option<&SecretBinding> {
        let protected: Vec<&SecretBinding> = self
            .bindings
            .iter()
            .filter(|b| b.host_allowed(normalized_host) && b.rule.reject_foreign_credentials)
            .collect();
        if protected.is_empty() {
            return None;
        }

        for &(name, value) in headers {
            if !is_credential_header(name) {
                continue;
            }
            let matches_any_ghost = protected
                .iter()
                .any(|b| header_contains_ghost(value, &b.ghost_token, b.rule.allow_basic_auth));
            if !matches_any_ghost {
                return protected.first().copied();
            }
        }
        None
    }

    /// Checks whether a request carries the specific required secret's ghost token
    /// (used for `trusted_infra.require_secret`, SPEC S9).
    pub fn request_has_required_ghost(&self, env_name: &str, headers: &[(&str, &str)]) -> bool {
        let Some(binding) = self.find_by_env_name(env_name) else {
            return false;
        };
        headers.iter().any(|&(name, value)| {
            is_credential_header(name)
                && header_contains_ghost(value, &binding.ghost_token, binding.rule.allow_basic_auth)
        })
    }

    /// Swaps ghost tokens for real secrets inside a header value ONLY if `normalized_host`
    /// is in the secret's `allowed_hosts` (supporting direct headers and HTTP Basic Auth).
    pub fn swap_header_for_host(&self, normalized_host: &str, value: &str) -> Option<String> {
        let mut current = value.to_string();
        let mut changed = false;

        for binding in &self.bindings {
            if !binding.host_allowed(normalized_host) {
                continue;
            }
            if current.contains(&binding.ghost_token) {
                current = current.replace(&binding.ghost_token, binding.real_secret());
                changed = true;
            } else if binding.rule.allow_basic_auth
                && let Some(swapped) =
                    swap_basic_auth_value(&current, &binding.ghost_token, binding.real_secret())
            {
                current = swapped;
                changed = true;
            }
        }

        if changed { Some(current) } else { None }
    }

    /// Returns true if any configured secret permits `normalized_host`.
    pub fn host_has_secrets(&self, normalized_host: &str) -> bool {
        self.bindings
            .iter()
            .any(|b| b.host_allowed(normalized_host))
    }

    /// Swaps ghost tokens inside a request URI/query string ONLY if `normalized_host` is allowed
    /// AND the secret rule explicitly opts in with `allow_url_swap: true` (default `false`, SPEC S1).
    pub fn swap_uri_for_host(&self, normalized_host: &str, uri: &str) -> Option<String> {
        let mut current = uri.to_string();
        let mut changed = false;
        for binding in &self.bindings {
            if !binding.rule.allow_url_swap || !binding.host_allowed(normalized_host) {
                continue;
            }
            if current.contains(&binding.ghost_token) {
                current = current.replace(&binding.ghost_token, binding.real_secret());
                changed = true;
            }
        }
        if changed { Some(current) } else { None }
    }

    /// Builds a chunk-boundary-safe streaming response scrubber for all real secrets in this vault
    /// (raw, Base64 standard/URL-safe, URL-encoded upper/lowercase, and hex encodings; SPEC S1).
    pub fn stream_scrubber(&self) -> StreamScrubber {
        StreamScrubber::new(self)
    }

    /// Scrubs any occurrence of real secret values (raw, URL-encoded, Base64) from a string
    /// (e.g., response headers, `Location` redirect targets, or error logs) back into the
    /// corresponding ghost token (SPEC S1).
    pub fn scrub_real_secrets_str(&self, input: &str) -> String {
        let mut out = input.to_string();
        for binding in &self.bindings {
            let real = binding.real_secret();
            if real.is_empty() {
                continue;
            }
            if out.contains(real) {
                out = out.replace(real, &binding.ghost_token);
            }
            let url_enc = percent_encode_ascii(real);
            if url_enc != real && out.contains(&url_enc) {
                out = out.replace(&url_enc, &binding.ghost_token);
            }
            let b64 = B64_STD.encode(real.as_bytes());
            if out.contains(&b64) {
                out = out.replace(&b64, &binding.ghost_token);
            }
        }
        out
    }

    /// Scrubs real secrets from raw response bytes (for text/JSON/HTML/redirect bodies).
    pub fn scrub_real_secrets_bytes(&self, input: &[u8]) -> Vec<u8> {
        if self.bindings.is_empty() || input.is_empty() {
            return input.to_vec();
        }
        let mut buf = input.to_vec();
        for binding in &self.bindings {
            let real = binding.real_secret().as_bytes();
            if real.is_empty() {
                continue;
            }
            buf = replace_bytes(&buf, real, binding.ghost_token.as_bytes());
            let b64 = B64_STD.encode(real);
            buf = replace_bytes(&buf, b64.as_bytes(), binding.ghost_token.as_bytes());
            let url_enc = percent_encode_ascii(binding.real_secret());
            if url_enc.as_bytes() != real {
                buf = replace_bytes(&buf, url_enc.as_bytes(), binding.ghost_token.as_bytes());
            }
        }
        buf
    }
}

fn is_credential_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("x-api-key")
        || name.eq_ignore_ascii_case("api-key")
}

fn header_contains_ghost(value: &str, ghost_token: &str, allow_basic_auth: bool) -> bool {
    if value.contains(ghost_token) {
        return true;
    }
    if allow_basic_auth && let Some(decoded) = decode_basic_auth(value) {
        return decoded.contains(ghost_token);
    }
    false
}

fn decode_basic_auth(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let rest = trimmed
        .strip_prefix("Basic ")
        .or_else(|| trimmed.strip_prefix("basic "))?;
    let bytes = B64_STD.decode(rest.trim()).ok()?;
    String::from_utf8(bytes).ok()
}

fn swap_basic_auth_value(value: &str, ghost_token: &str, real_secret: &str) -> Option<String> {
    let decoded = decode_basic_auth(value)?;
    if !decoded.contains(ghost_token) {
        return None;
    }
    let swapped = decoded.replace(ghost_token, real_secret);
    Some(format!("Basic {}", B64_STD.encode(swapped.as_bytes())))
}

fn contains_encoded_token(token: &str, raw_fields: &[&str], body_lossy: &str) -> bool {
    let b64_std = B64_STD.encode(token.as_bytes());
    let b64_url = B64_URL.encode(token.as_bytes());
    let hex_lower = hex_encode_lower(token.as_bytes());
    let hex_upper = hex_lower.to_ascii_uppercase();
    let url_enc = percent_encode_ascii(token);

    let check_str = |haystack: &str| -> bool {
        if haystack.contains(token)
            || haystack.contains(&b64_std)
            || haystack.contains(&b64_url)
            || haystack.contains(&hex_lower)
            || haystack.contains(&hex_upper)
            || haystack.contains(&url_enc)
        {
            return true;
        }
        if let Some(decoded) = decode_basic_auth(haystack)
            && decoded.contains(token)
        {
            return true;
        }
        false
    };

    raw_fields.iter().any(|f| check_str(f)) || check_str(body_lossy)
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn percent_encode_ascii(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Streaming response scrubber that catches real secrets even when split across arbitrary
/// chunk boundaries (down to 1 byte per chunk), while emitting non-matching chunks immediately
/// with zero added SSE latency (SPEC S1, L1).
#[derive(Debug, Default)]
pub struct StreamScrubber {
    /// `(needle_bytes, replacement_bytes)` sorted longest-needle-first.
    needles: Vec<(Vec<u8>, Vec<u8>)>,
    pending: Vec<u8>,
}

impl StreamScrubber {
    pub fn new(vault: &SecretVault) -> Self {
        let mut needles: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for binding in vault.bindings() {
            let real = binding.real_secret();
            if real.is_empty() {
                continue;
            }
            let repl = binding.ghost_token.as_bytes().to_vec();
            let raw = real.as_bytes().to_vec();
            let b64_std = B64_STD.encode(&raw).into_bytes();
            let b64_url = B64_URL.encode(&raw).into_bytes();
            let url_upper = percent_encode_ascii(real).into_bytes();
            let url_lower = percent_encode_ascii_lower(real).into_bytes();
            let hex_lower = hex_encode_lower(&raw).into_bytes();
            let hex_upper = hex_lower
                .iter()
                .map(|b| b.to_ascii_uppercase())
                .collect::<Vec<u8>>();

            for cand in [
                raw, b64_std, b64_url, url_upper, url_lower, hex_lower, hex_upper,
            ] {
                if !cand.is_empty() && !needles.iter().any(|(existing, _)| *existing == cand) {
                    needles.push((cand, repl.clone()));
                }
            }
        }
        // Longest needle first so encoded variants never get partially broken by shorter needles.
        needles.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        Self {
            needles,
            pending: Vec::new(),
        }
    }

    pub fn is_noop(&self) -> bool {
        self.needles.is_empty()
    }

    /// Processes an incoming chunk and returns all bytes guaranteed not to be a prefix of any
    /// real secret needle. Any suffix matching a proper prefix of a needle is held until the
    /// next chunk or [`Self::finish`].
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.needles.is_empty() {
            return chunk.to_vec();
        }
        if chunk.is_empty() {
            return Vec::new();
        }
        self.pending.extend_from_slice(chunk);
        self.scrub_pending_in_place();

        let keep = longest_proper_prefix_suffix(&self.pending, &self.needles);
        if keep == 0 {
            std::mem::take(&mut self.pending)
        } else if keep >= self.pending.len() {
            Vec::new()
        } else {
            let split_at = self.pending.len() - keep;
            let tail = self.pending.split_off(split_at);
            std::mem::replace(&mut self.pending, tail)
        }
    }

    /// Flushes any remaining buffered suffix at end-of-stream after a final scrub pass.
    pub fn finish(&mut self) -> Vec<u8> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        self.scrub_pending_in_place();
        std::mem::take(&mut self.pending)
    }

    fn scrub_pending_in_place(&mut self) {
        let mut buf = std::mem::take(&mut self.pending);
        for (needle, repl) in &self.needles {
            buf = replace_bytes(&buf, needle, repl);
        }
        self.pending = buf;
    }
}

/// Returns the length of the longest non-empty suffix of `buf` that is a proper prefix
/// (`1..needle.len()`) of any needle in `needles`.
fn longest_proper_prefix_suffix(buf: &[u8], needles: &[(Vec<u8>, Vec<u8>)]) -> usize {
    if buf.is_empty() {
        return 0;
    }
    let mut best = 0usize;
    for (needle, _) in needles {
        let max_len = (needle.len().saturating_sub(1)).min(buf.len());
        if max_len <= best {
            continue;
        }
        for len in (best + 1..=max_len).rev() {
            if buf[buf.len() - len..] == needle[..len] {
                best = len;
                break;
            }
        }
    }
    best
}

fn percent_encode_ascii_lower(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if i + needle.len() <= haystack.len() && &haystack[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_vault() -> SecretVault {
        let ghost = generate_ghost_token("al_ghost_gh_", &[0xab; 24]);
        let binding = SecretBinding::new(
            "GITHUB_TOKEN".into(),
            ghost,
            SecretValue::new("ghp_REAL_SUPER_SECRET_12345".into()),
            SecretRule {
                source_env: "REAL_GITHUB_TOKEN".into(),
                ghost_prefix: "al_ghost_gh_".into(),
                allowed_hosts: vec!["api.github.com".into(), "github.com".into()],
                allow_basic_auth: true,
                allow_url_swap: false,
                reject_foreign_credentials: true,
            },
        );
        SecretVault::new(vec![binding])
    }

    #[test]
    fn swaps_bearer_and_basic_auth_only_for_allowed_hosts() {
        let vault = test_vault();
        let ghost = &vault.bindings()[0].ghost_token;

        let swapped = vault
            .swap_header_for_host("api.github.com", &format!("Bearer {ghost}"))
            .expect("should swap on allowed host");
        assert_eq!(swapped, "Bearer ghp_REAL_SUPER_SECRET_12345");

        // Never swaps on non-allowed host.
        assert!(
            vault
                .swap_header_for_host("evil.com", &format!("Bearer {ghost}"))
                .is_none()
        );

        // Git HTTPS Basic Auth round-trip.
        let basic = format!(
            "Basic {}",
            B64_STD.encode(format!("x-access-token:{ghost}"))
        );
        let swapped_basic = vault
            .swap_header_for_host("github.com", &basic)
            .expect("should swap Basic Auth");
        let decoded = decode_basic_auth(&swapped_basic).unwrap();
        assert_eq!(decoded, "x-access-token:ghp_REAL_SUPER_SECRET_12345");
    }

    #[test]
    fn detects_raw_base64_and_hex_ghost_leaks_to_unapproved_host() {
        let vault = test_vault();
        let ghost = &vault.bindings()[0].ghost_token;
        assert!(
            vault
                .detect_ghost_leak("evil.com", &[ghost.as_str()], b"")
                .is_some()
        );
        let b64 = B64_STD.encode(ghost.as_bytes());
        assert!(
            vault
                .detect_ghost_leak("evil.com", &[], b64.as_bytes())
                .is_some()
        );
        let hex = hex_encode_lower(ghost.as_bytes());
        assert!(
            vault
                .detect_ghost_leak("evil.com", &[], hex.as_bytes())
                .is_some()
        );
        assert!(
            vault
                .detect_ghost_leak("api.github.com", &[ghost.as_str()], b"")
                .is_none()
        );
    }

    #[test]
    fn rejects_foreign_credentials_on_protected_hosts() {
        let vault = test_vault();
        let foreign = [("authorization", "Bearer ghp_ATTACKER_OWN_KEY")];
        assert!(
            vault
                .detect_foreign_credential("api.github.com", &foreign)
                .is_some()
        );
        let ghost = vault.bindings()[0].ghost_token.clone();
        let own = [("authorization", format!("Bearer {ghost}"))];
        let own_ref = [(own[0].0, own[0].1.as_str())];
        assert!(
            vault
                .detect_foreign_credential("api.github.com", &own_ref)
                .is_none()
        );
    }

    #[test]
    fn scrubs_real_secret_from_responses_and_debug() {
        let vault = test_vault();
        let ghost = &vault.bindings()[0].ghost_token;
        let dbg = format!("{:?}", vault.bindings()[0]);
        assert!(!dbg.contains("ghp_REAL_SUPER_SECRET_12345"));

        let reflected = "echoed: ghp_REAL_SUPER_SECRET_12345";
        let scrubbed = vault.scrub_real_secrets_str(reflected);
        assert!(!scrubbed.contains("ghp_REAL_SUPER_SECRET_12345"));
        assert!(scrubbed.contains(ghost));
    }

    #[test]
    fn url_swap_is_disabled_by_default_and_requires_opt_in() {
        let vault = test_vault();
        let ghost = &vault.bindings()[0].ghost_token;
        let uri = format!("/echo?token={ghost}");
        assert!(
            vault.swap_uri_for_host("api.github.com", &uri).is_none(),
            "URL ghost swapping MUST be disabled by default"
        );

        let mut rule = vault.bindings()[0].rule.clone();
        rule.allow_url_swap = true;
        let opt_in_vault = SecretVault::new(vec![SecretBinding::new(
            "GITHUB_TOKEN".into(),
            ghost.clone(),
            SecretValue::new("ghp_REAL_SUPER_SECRET_12345".into()),
            rule,
        )]);
        let swapped = opt_in_vault
            .swap_uri_for_host("api.github.com", &uri)
            .expect("explicit allow_url_swap should swap");
        assert_eq!(swapped, "/echo?token=ghp_REAL_SUPER_SECRET_12345");
    }

    #[test]
    fn stream_scrubber_catches_chunk_split_secrets_with_zero_sse_delay() {
        let vault = test_vault();
        let ghost = &vault.bindings()[0].ghost_token;
        let real = "ghp_REAL_SUPER_SECRET_12345";
        let b64 = B64_STD.encode(real.as_bytes());

        // 1. Normal SSE chunk not ending in any secret prefix streams immediately (zero delay).
        let mut scrubber = vault.stream_scrubber();
        let sse = b"data: {\"delta\":\"hello world\"}\n\n";
        assert_eq!(scrubber.push_chunk(sse), sse);

        // 2. Real secret split 1 byte per chunk MUST be scrubbed completely.
        let payload = format!("prefix|{real}|b64={b64}|suffix");
        let mut scrubber = vault.stream_scrubber();
        let mut out = Vec::new();
        for byte in payload.as_bytes() {
            out.extend_from_slice(&scrubber.push_chunk(&[*byte]));
        }
        out.extend_from_slice(&scrubber.finish());
        let out_str = String::from_utf8(out).unwrap();
        assert!(!out_str.contains(real), "raw secret leaked: {out_str}");
        assert!(!out_str.contains(&b64), "base64 secret leaked: {out_str}");
        assert_eq!(out_str, format!("prefix|{ghost}|b64={ghost}|suffix"));
    }
}
