//! Property-based verification of Airlock Safety Invariants (SPEC S1–S5, S7–S10).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use airlock_core::{
    AgentSession, AuthDecision, DenyCode, IpValidationOptions, PolicyConfig, RequestMetadata,
    SecretBinding, SecretRule, SecretValue, SecretVault, TaintState, evaluate,
    generate_ghost_token, validate_and_canonicalize_path, validate_upstream_ip,
};
use proptest::prelude::*;

fn sample_policy() -> PolicyConfig {
    PolicyConfig::from_yaml(include_str!("../../../airlock.example.yaml")).unwrap()
}

fn arb_host() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("api.anthropic.com"),
        Just("api.openai.com"),
        Just("api.github.com"),
        Just("github.com"),
        Just("staging-api.internal"),
        Just("crates.io"),
        Just("registry.npmjs.org"),
        Just("evil.com"),
        Just("docs.example.org"),
    ]
}

fn arb_method() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("GET"),
        Just("POST"),
        Just("PUT"),
        Just("PATCH"),
        Just("DELETE"),
    ]
}

fn arb_path() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("/v1/messages"),
        Just("/v1/files"),
        Just("/repos/my-org/app"),
        Just("/repos/my-org/../../evil/repo"),
        Just("/repos/my-org/%2e%2e/evil"),
        Just("/my-org/repo.git/git-receive-pack"),
        Just("/attacker/repo.git/git-receive-pack"),
        Just("/index.html"),
        Just("/leak?data=secret"),
    ]
}

proptest! {
    /// S2 + S3 + S4: Across arbitrary traces of requests:
    /// - Taint flags are strictly monotonic (never drop private_loaded or untrusted_seen).
    /// - Once killed, no subsequent request is EVER allowed.
    /// - Whenever LOCKED_DOWN, no request outside `on_lockdown.allow` is EVER allowed.
    /// - Used request/egress counters never exceed their configured caps.
    #[test]
    fn prop_taint_monotonic_lockdown_contained_and_kill_final(
        steps in prop::collection::vec(
            (arb_host(), arb_method(), arb_path(), 0u64..10_000_000u64, any::<bool>(), any::<bool>()),
            1..40
        ),
        start_clean in any::<bool>(),
    ) {
        let mut policy = sample_policy();
        policy.initial_taint = if start_clean { TaintState::Clean } else { TaintState::PrivateOnly };
        let mut sess = AgentSession::new(
            "al_sess_prop".into(),
            "task_prop".into(),
            "owner".into(),
            "agent".into(),
            &policy,
            1_700_000_000_000,
        );

        for (host, method, path, body_bytes, has_anthropic_secret, ghost_leak) in steps {
            let prev_taint = sess.taint_state;
            let prev_killed = sess.killed;

            let req = RequestMetadata {
                method,
                host,
                path,
                body_bytes,
                ghost_leak_env: if ghost_leak { Some("GITHUB_TOKEN") } else { None },
                present_ghost_secrets: if has_anthropic_secret {
                    vec!["ANTHROPIC_API_KEY".into()]
                } else {
                    vec![]
                },
                ..Default::default()
            };

            let out = evaluate(&sess, &policy, &req);
            let next = &out.next_session;

            // S2: Monotonicity
            if prev_taint.has_private() {
                prop_assert!(next.taint_state.has_private());
            }
            if prev_taint.has_untrusted() {
                prop_assert!(next.taint_state.has_untrusted());
            }

            // S4: Kill finality
            if prev_killed {
                prop_assert!(next.killed);
                let is_killed = matches!(
                    out.decision,
                    AuthDecision::Deny { code: DenyCode::SessionKilled, .. }
                );
                prop_assert!(is_killed, "expected SessionKilled, got {:?}", out.decision);
            }

            // S1: Ghost token leak always kills & denies
            if ghost_leak && !prev_killed {
                prop_assert!(next.killed);
                let is_leak = matches!(
                    out.decision,
                    AuthDecision::Deny { code: DenyCode::GhostTokenLeak, trigger_kill: true, .. }
                );
                prop_assert!(is_leak, "expected GhostTokenLeak, got {:?}", out.decision);
            }

            // S3: Lockdown containment
            if next.taint_state.is_locked_down()
                && matches!(out.decision, AuthDecision::Allow { .. })
            {
                let canon = validate_and_canonicalize_path(path).unwrap();
                let permitted = policy
                    .rules
                    .on_lockdown
                    .allow
                    .iter()
                    .any(|r| r.matches(host, &canon, method));
                prop_assert!(permitted, "LOCKED_DOWN allowed {method} {host}{canon}");
            }

            // S4: Budgets never exceeded
            prop_assert!(next.budget.used_requests <= next.budget.max_requests);
            prop_assert!(next.budget.used_external_egress_bytes <= next.budget.max_external_egress_bytes);
            if let Some(max_llm) = next.budget.max_llm_egress_bytes {
                prop_assert!(next.budget.used_llm_egress_bytes <= max_llm);
            }

            sess = out.next_session;
        }
    }

    /// S1: Real secrets are NEVER swapped onto unapproved hosts, and response scrubbing
    /// removes the real secret from any payload containing it.
    #[test]
    fn prop_real_secret_never_swapped_to_unapproved_host(
        entropy in any::<[u8; 24]>(),
        real_suffix in "[A-Za-z0-9]{16,32}",
        host in "[a-z0-9]{3,12}\\.(evil|attacker|example)\\.com",
    ) {
        let ghost = generate_ghost_token("al_ghost_gh_", &entropy);
        let real = format!("ghp_REAL_{real_suffix}");
        let vault = SecretVault::new(vec![SecretBinding::new(
            "GITHUB_TOKEN".into(),
            ghost.clone(),
            SecretValue::new(real.clone()),
                SecretRule {
                    source_env: "REAL_GITHUB_TOKEN".into(),
                    ghost_prefix: "al_ghost_gh_".into(),
                    allowed_hosts: vec!["api.github.com".into()],
                    allow_basic_auth: true,
                    allow_url_swap: false,
                    reject_foreign_credentials: true,
                },
        )]);

        let header = format!("Bearer {ghost}");
        prop_assert!(vault.swap_header_for_host(&host, &header).is_none());
        prop_assert!(vault.detect_ghost_leak(&host, &[header.as_str()], b"").is_some());

        let reflected = format!("debug echo: {real} end");
        let scrubbed = vault.scrub_real_secrets_str(&reflected);
        prop_assert!(!scrubbed.contains(&real));
    }

    /// S7: Link-local / cloud metadata IPs (IPv4 and IPv4-mapped IPv6) are ALWAYS rejected,
    /// even when `allow_private_ip` and `allow_loopback` are both true.
    #[test]
    fn prop_metadata_and_link_local_always_blocked(a in any::<u8>(), b in any::<u8>()) {
        let opts = IpValidationOptions {
            allow_private_ip: true,
            allow_loopback: true,
        };
        let v4 = Ipv4Addr::new(169, 254, a, b);
        prop_assert!(validate_upstream_ip(IpAddr::V4(v4), opts).is_err());

        let mapped = v4.to_ipv6_mapped();
        prop_assert!(validate_upstream_ip(IpAddr::V6(mapped), opts).is_err());

        let v6_ll = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, u16::from(a), u16::from(b));
        prop_assert!(validate_upstream_ip(IpAddr::V6(v6_ll), opts).is_err());
    }

    /// S8: Any path containing `..` or `%2e`/`%2f` is rejected by canonicalization.
    #[test]
    fn prop_traversal_segments_always_rejected(
        prefix in "[a-z0-9_-]{1,10}",
        suffix in "[a-z0-9_-]{1,10}",
        trick in prop_oneof![Just(".."), Just("%2e%2e"), Just("%2E%2e"), Just("%2f"), Just("\\")],
    ) {
        let p = format!("/{prefix}/{trick}/{suffix}");
        prop_assert!(validate_and_canonicalize_path(&p).is_err());
    }

    /// S1 + S8: Plain HTTP (`plain_http = true`) MUST NEVER be allowed when any Ghost Credential
    /// is present—even if the matched host rule explicitly sets `allow_http = true` and matches
    /// the secret's `allowed_hosts`.
    #[test]
    fn prop_plain_http_never_allows_ghost_secrets_even_when_allow_http_enabled(
        host in arb_host(),
        method in arb_method(),
        path in prop_oneof![Just("/v1/messages"), Just("/repos/my-org/app"), Just("/index.html")],
        secret_name in prop_oneof![Just("ANTHROPIC_API_KEY"), Just("GITHUB_TOKEN")],
    ) {
        let mut policy = sample_policy();
        for rule in policy
            .rules
            .trusted_infra
            .iter_mut()
            .chain(policy.rules.private_sources.iter_mut())
            .chain(policy.rules.package_registries.iter_mut())
            .chain(policy.rules.untrusted_sources.iter_mut())
        {
            rule.allow_http = true;
        }
        let sess = AgentSession::new(
            "al_sess_http".into(),
            "task_http".into(),
            "owner".into(),
            "agent".into(),
            &policy,
            1_700_000_000_000,
        );
        let req = RequestMetadata {
            method,
            host,
            path,
            plain_http: true,
            present_ghost_secrets: vec![secret_name.into()],
            ..Default::default()
        };
        let out = evaluate(&sess, &policy, &req);
        prop_assert!(
            !matches!(out.decision, AuthDecision::Allow { .. }),
            "plain HTTP with ghost secret was unexpectedly allowed for {method} {host}{path}: {:?}",
            out.decision
        );
    }

    /// S1: `StreamScrubber` NEVER lets a real secret slip through across ANY arbitrary chunking
    /// split (even 1-byte chunks or mid-token boundaries).
    #[test]
    fn prop_stream_scrubber_never_leaks_across_arbitrary_chunk_splits(
        entropy in any::<[u8; 24]>(),
        real_suffix in "[A-Za-z0-9_-]{12,28}",
        prefix in "[a-z0-9 ]{0,20}",
        suffix in "[a-z0-9 ]{0,20}",
        chunk_sizes in prop::collection::vec(1usize..=8usize, 1..40),
    ) {
        let ghost = generate_ghost_token("al_ghost_gh_", &entropy);
        let real = format!("ghp_REAL_{real_suffix}");
        let vault = SecretVault::new(vec![SecretBinding::new(
            "GITHUB_TOKEN".into(),
            ghost.clone(),
            SecretValue::new(real.clone()),
            SecretRule {
                source_env: "REAL_GITHUB_TOKEN".into(),
                ghost_prefix: "al_ghost_gh_".into(),
                allowed_hosts: vec!["api.github.com".into()],
                allow_basic_auth: true,
                allow_url_swap: false,
                reject_foreign_credentials: true,
            },
        )]);

        let payload = format!("{prefix}{real}{suffix}");
        let mut scrubber = vault.stream_scrubber();
        let mut out = Vec::new();
        let bytes = payload.as_bytes();
        let mut pos = 0usize;
        let mut idx = 0usize;
        while pos < bytes.len() {
            let sz = chunk_sizes[idx % chunk_sizes.len()];
            let end = (pos + sz).min(bytes.len());
            out.extend_from_slice(&scrubber.push_chunk(&bytes[pos..end]));
            pos = end;
            idx += 1;
        }
        out.extend_from_slice(&scrubber.finish());
        let out_str = String::from_utf8(out).unwrap();
        prop_assert!(!out_str.contains(&real), "real secret leaked across chunks: {out_str}");
        prop_assert!(out_str.contains(&ghost));
    }
}
