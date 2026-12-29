//! Symmetric 4-state taint lattice (SPEC S2).

use serde::{Deserialize, Serialize};

/// Symmetric 4-state taint lattice derived from two monotonic flags:
/// `(private_loaded, untrusted_seen)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaintState {
    /// Neither private data nor untrusted input has been observed.
    #[default]
    Clean,
    /// Private data has been loaded, but no untrusted external input yet.
    PrivateOnly,
    /// Untrusted external input has been observed, but no private data yet.
    UntrustedOnly,
    /// Both private data and untrusted external input have occurred in this session.
    LockedDown,
}

/// Taint contribution of a single request or MCP tool invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaintKind {
    /// Does not alter session taint (e.g., `trusted_infra` LLM calls).
    #[default]
    None,
    /// Marks `private_loaded = true`.
    Private,
    /// Marks `untrusted_seen = true`.
    Untrusted,
    /// Marks both `private_loaded = true` and `untrusted_seen = true`.
    Both,
}

impl TaintState {
    /// Constructs a `TaintState` from the two underlying monotonic flags.
    #[inline]
    pub const fn from_flags(private_loaded: bool, untrusted_seen: bool) -> Self {
        match (private_loaded, untrusted_seen) {
            (false, false) => Self::Clean,
            (true, false) => Self::PrivateOnly,
            (false, true) => Self::UntrustedOnly,
            (true, true) => Self::LockedDown,
        }
    }

    /// Returns `true` if private data has been loaded in this session.
    #[inline]
    pub const fn has_private(self) -> bool {
        matches!(self, Self::PrivateOnly | Self::LockedDown)
    }

    /// Returns `true` if untrusted external input has been seen in this session.
    #[inline]
    pub const fn has_untrusted(self) -> bool {
        matches!(self, Self::UntrustedOnly | Self::LockedDown)
    }

    /// Returns `true` if the session is in `LOCKED_DOWN`.
    #[inline]
    pub const fn is_locked_down(self) -> bool {
        matches!(self, Self::LockedDown)
    }

    /// Monotonically merges a new taint observation into the current state (SPEC S2).
    #[inline]
    pub const fn record(self, kind: TaintKind) -> Self {
        let private = self.has_private() || matches!(kind, TaintKind::Private | TaintKind::Both);
        let untrusted =
            self.has_untrusted() || matches!(kind, TaintKind::Untrusted | TaintKind::Both);
        Self::from_flags(private, untrusted)
    }

    /// Lattice join of two taint states.
    #[inline]
    pub const fn join(self, other: Self) -> Self {
        Self::from_flags(
            self.has_private() || other.has_private(),
            self.has_untrusted() || other.has_untrusted(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_transitions_reach_lockdown() {
        let a = TaintState::Clean
            .record(TaintKind::Private)
            .record(TaintKind::Untrusted);
        let b = TaintState::Clean
            .record(TaintKind::Untrusted)
            .record(TaintKind::Private);
        assert_eq!(a, TaintState::LockedDown);
        assert_eq!(b, TaintState::LockedDown);
    }

    #[test]
    fn none_does_not_change_state() {
        for state in [
            TaintState::Clean,
            TaintState::PrivateOnly,
            TaintState::UntrustedOnly,
            TaintState::LockedDown,
        ] {
            assert_eq!(state.record(TaintKind::None), state);
        }
    }

    #[test]
    fn locked_down_is_absorbing() {
        for kind in [
            TaintKind::None,
            TaintKind::Private,
            TaintKind::Untrusted,
            TaintKind::Both,
        ] {
            assert_eq!(TaintState::LockedDown.record(kind), TaintState::LockedDown);
        }
    }

    #[test]
    fn join_is_commutative_and_combines_flags() {
        assert_eq!(TaintState::Clean.join(TaintState::Clean), TaintState::Clean);
        assert_eq!(
            TaintState::PrivateOnly.join(TaintState::Clean),
            TaintState::PrivateOnly
        );
        assert_eq!(
            TaintState::Clean.join(TaintState::UntrustedOnly),
            TaintState::UntrustedOnly
        );
        assert_eq!(
            TaintState::PrivateOnly.join(TaintState::UntrustedOnly),
            TaintState::LockedDown
        );
        assert_eq!(
            TaintState::UntrustedOnly.join(TaintState::PrivateOnly),
            TaintState::LockedDown
        );
    }
}
