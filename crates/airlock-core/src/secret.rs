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

    /// Swaps ghost tokens inside a request URI/query string ONLY if `normalized_host` is allowed.
    pub fn swap_uri_for_host(&self, normalized_host: &str, uri: &str) -> Option<String> {
        let mut current = uri.to_string();
        let mut changed = false;
        for binding in &self.bindings {
            if !binding.host_allowed(normalized_host) {
                continue;
            }
            if current.contains(&binding.ghost_token) {
                current = current.replace(&binding.ghost_token, binding.real_secret());
                changed = true;
            }
        }
        if changed { Some(current) } else { None }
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
}
