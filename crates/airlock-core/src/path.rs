//! Strict host normalization and RFC 3986 path canonicalization (SPEC S8).

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PathError {
    #[error("invalid hostname: {0}")]
    InvalidHost(String),
    #[error("invalid or unsafe request path: {0}")]
    InvalidPath(String),
}

/// Normalizes a hostname: lowercases ASCII, strips a single optional trailing dot,
/// and rejects whitespace, slashes, null bytes, or control characters.
pub fn normalize_host(raw: &str) -> Result<String, PathError> {
    if raw.is_empty() {
        return Err(PathError::InvalidHost("empty host".into()));
    }
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() {
        return Err(PathError::InvalidHost("dot-only host".into()));
    }
    for b in trimmed.bytes() {
        let valid =
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']');
        if !valid {
            return Err(PathError::InvalidHost(format!(
                "disallowed byte 0x{b:02x} in host"
            )));
        }
    }
    if trimmed.contains("..") {
        return Err(PathError::InvalidHost("consecutive dots in host".into()));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates and canonicalizes a request path before policy matching (SPEC S8).
///
/// Rejects:
/// - paths not starting with `/`
/// - control characters (`<= 0x1f`, `0x7f`) or backslashes (`\`)
/// - percent-encoded traversal/separator/null tokens (`%2e`, `%2f`, `%5c`, `%00`)
/// - dot segments (`.` or `..`)
///
/// Strips any query string (`?...`) or fragment (`#...`) before returning the
/// canonicalized path with collapsed consecutive slashes.
pub fn validate_and_canonicalize_path(raw: &str) -> Result<String, PathError> {
    if !raw.starts_with('/') {
        return Err(PathError::InvalidPath("path must start with '/'".into()));
    }

    // Separate path portion from query/fragment, but still reject NUL/control chars everywhere.
    for b in raw.bytes() {
        if b <= 0x1f || b == 0x7f {
            return Err(PathError::InvalidPath("control character in path".into()));
        }
    }

    let path_only = raw
        .split_once('#')
        .map_or(raw, |(p, _)| p)
        .split_once('?')
        .map_or_else(|| raw.split_once('#').map_or(raw, |(p, _)| p), |(p, _)| p);

    if path_only.contains('\\') {
        return Err(PathError::InvalidPath("backslash in path".into()));
    }

    // Reject encoded dots (%2e), encoded slashes (%2f), encoded backslashes (%5c),
    // encoded nulls (%00), and malformed percent-encodings.
    let bytes = path_only.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(PathError::InvalidPath("truncated percent-encoding".into()));
            }
            let hi = hex_val(bytes[i + 1])
                .ok_or_else(|| PathError::InvalidPath("invalid hex in percent-encoding".into()))?;
            let lo = hex_val(bytes[i + 2])
                .ok_or_else(|| PathError::InvalidPath("invalid hex in percent-encoding".into()))?;
            let decoded = (hi << 4) | lo;
            if decoded <= 0x1f || decoded == 0x7f || matches!(decoded, b'.' | b'/' | b'\\') {
                return Err(PathError::InvalidPath(format!(
                    "forbidden percent-encoded byte %{:02x}",
                    decoded
                )));
            }
            i += 3;
        } else {
            i += 1;
        }
    }

    let mut segments = Vec::new();
    let trailing_slash = path_only.len() > 1 && path_only.ends_with('/');
    for seg in path_only.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(PathError::InvalidPath(format!(
                "dot segment '{seg}' forbidden"
            )));
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        return Ok("/".to_string());
    }

    let mut out = String::with_capacity(path_only.len());
    for seg in segments {
        out.push('/');
        out.push_str(seg);
    }
    if trailing_slash {
        out.push('/');
    }
    Ok(out)
}

/// Checks whether `canonical_path` matches `prefix` on a path segment boundary.
///
/// For example:
/// - prefix `/repos/my-org/` matches `/repos/my-org/app`, NOT `/repos/my-org-evil/app`.
/// - prefix `/v1/messages` matches `/v1/messages` and `/v1/messages/count_tokens`,
///   NOT `/v1/messages_evil`.
pub fn path_matches_prefix(canonical_path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return canonical_path.starts_with('/');
    }
    if prefix.ends_with('/') {
        let bare = prefix.trim_end_matches('/');
        canonical_path == bare || canonical_path.starts_with(prefix)
    } else {
        canonical_path == prefix
            || canonical_path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Checks whether `canonical_path` matches `suffix` on a leading path segment boundary.
///
/// For example:
/// - suffix `/git-upload-pack` matches `/my-org/repo.git/git-upload-pack` and `/git-upload-pack`,
///   NOT `/my-org/repo.git/evil-git-upload-pack` or `/my-org/repo.git/git-upload-pack/extra`.
pub fn path_matches_suffix(canonical_path: &str, suffix: &str) -> bool {
    let bare_suffix = suffix.trim_end_matches('/');
    if bare_suffix.is_empty() || !bare_suffix.starts_with('/') {
        return false;
    }
    let bare_path = if canonical_path.len() > 1 {
        canonical_path.trim_end_matches('/')
    } else {
        canonical_path
    };
    bare_path == bare_suffix || bare_path.ends_with(bare_suffix)
}

/// Matches a normalized hostname against a policy pattern (`*`, `*.example.com`, or exact host).
pub fn host_matches_pattern(normalized_host: &str, pattern: &str) -> bool {
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if pat == "*" {
        return true;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        // `*.example.com` matches `api.example.com`, NOT `evil-example.com` or bare `example.com`.
        return normalized_host.len() > suffix.len() + 1
            && normalized_host.ends_with(suffix)
            && normalized_host.as_bytes()[normalized_host.len() - suffix.len() - 1] == b'.';
    }
    normalized_host == pat
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_encoded_separators() {
        for bad in [
            "/repos/my-org/../../evil/repo",
            "/repos/my-org/%2e%2e/evil",
            "/repos/my-org/%2E%2E/evil",
            "/repos/my-org/%2f../evil",
            "/repos/my-org/./secret",
            "/repos\\my-org",
            "/repos/my-org%5cevil",
            "/repos/my-org%00",
            "relative/path",
        ] {
            assert!(
                validate_and_canonicalize_path(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn path_prefix_respects_segment_boundaries() {
        assert!(path_matches_prefix("/v1/messages", "/v1/messages"));
        assert!(path_matches_prefix(
            "/v1/messages/count_tokens",
            "/v1/messages"
        ));
        assert!(!path_matches_prefix("/v1/messages_evil", "/v1/messages"));
        assert!(path_matches_prefix(
            "/repos/my-org/app/issues",
            "/repos/my-org/"
        ));
        assert!(!path_matches_prefix(
            "/repos/my-org-evil/app",
            "/repos/my-org/"
        ));
    }

    #[test]
    fn path_suffix_respects_segment_boundaries() {
        assert!(path_matches_suffix(
            "/my-org/app.git/git-upload-pack",
            "/git-upload-pack"
        ));
        assert!(path_matches_suffix("/git-upload-pack", "/git-upload-pack"));
        assert!(!path_matches_suffix(
            "/my-org/app.git/evil-git-upload-pack",
            "/git-upload-pack"
        ));
        assert!(!path_matches_suffix(
            "/my-org/app.git/git-receive-pack",
            "/git-upload-pack"
        ));
        assert!(!path_matches_suffix(
            "/my-org/app.git/git-upload-pack/extra",
            "/git-upload-pack"
        ));
    }

    #[test]
    fn wildcard_host_matching_respects_dot_boundary() {
        assert!(host_matches_pattern("api.github.com", "*.github.com"));
        assert!(!host_matches_pattern("evilgithub.com", "*.github.com"));
        assert!(!host_matches_pattern("github.com", "*.github.com"));
        assert!(host_matches_pattern("anything.dev", "*"));
    }
}
