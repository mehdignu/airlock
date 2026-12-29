//! Autonomy budgets and retry-loop circuit breaker (SPEC S4, S10).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Distinguishes general external egress from trusted LLM context traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EgressClass {
    /// Non-LLM external traffic counted against `max_external_egress_bytes`.
    External,
    /// Trusted LLM API traffic counted against `max_llm_egress_bytes`.
    TrustedLlm,
}

/// Specific autonomy budget limit exceeded by a request or streaming chunk.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BudgetViolation {
    #[error("request budget exceeded ({used}/{max})")]
    MaxRequests { used: u64, max: u64 },
    #[error("external egress budget exceeded ({used}/{max} bytes)")]
    MaxExternalEgressBytes { used: u64, max: u64 },
    #[error("LLM egress budget exceeded ({used}/{max} bytes)")]
    MaxLlmEgressBytes { used: u64, max: u64 },
    #[error("cost budget exceeded ({used_micros}/{max_micros} USD micros)")]
    MaxCost { used_micros: u64, max_micros: u64 },
}

/// Per-session autonomy budget state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutonomyBudget {
    pub max_requests: u64,
    pub used_requests: u64,
    pub max_external_egress_bytes: u64,
    pub used_external_egress_bytes: u64,
    pub max_llm_egress_bytes: Option<u64>,
    pub used_llm_egress_bytes: u64,
    pub max_consecutive_denies: u32,
    pub consecutive_denies: u32,
    pub max_cost_usd_micros: Option<u64>,
    pub used_cost_usd_micros: u64,
}

impl AutonomyBudget {
    /// Attempts to consume one request slot. Uses checked arithmetic to prevent overflow bypasses.
    pub fn try_consume_request(&mut self) -> Result<(), BudgetViolation> {
        let next = self.used_requests.saturating_add(1);
        if next > self.max_requests {
            return Err(BudgetViolation::MaxRequests {
                used: self.used_requests,
                max: self.max_requests,
            });
        }
        self.used_requests = next;
        Ok(())
    }

    /// Incrementally consumes egress bytes for either external or trusted LLM traffic (SPEC S10).
    pub fn try_consume_egress(
        &mut self,
        class: EgressClass,
        bytes: u64,
    ) -> Result<(), BudgetViolation> {
        match class {
            EgressClass::External => {
                let next = self.used_external_egress_bytes.saturating_add(bytes);
                if next > self.max_external_egress_bytes {
                    return Err(BudgetViolation::MaxExternalEgressBytes {
                        used: next,
                        max: self.max_external_egress_bytes,
                    });
                }
                self.used_external_egress_bytes = next;
            }
            EgressClass::TrustedLlm => {
                let next = self.used_llm_egress_bytes.saturating_add(bytes);
                if let Some(max) = self.max_llm_egress_bytes
                    && next > max
                {
                    return Err(BudgetViolation::MaxLlmEgressBytes { used: next, max });
                }
                self.used_llm_egress_bytes = next;
            }
        }
        Ok(())
    }

    /// Attempts to record cost in USD micros (1_000_000 = $1.00).
    pub fn try_consume_cost(&mut self, micros: u64) -> Result<(), BudgetViolation> {
        let next = self.used_cost_usd_micros.saturating_add(micros);
        if let Some(max_micros) = self.max_cost_usd_micros
            && next > max_micros
        {
            return Err(BudgetViolation::MaxCost {
                used_micros: next,
                max_micros,
            });
        }
        self.used_cost_usd_micros = next;
        Ok(())
    }

    /// Resets the consecutive-deny counter on an allowed request.
    #[inline]
    pub fn record_allow(&mut self) {
        self.consecutive_denies = 0;
    }

    /// Increments the consecutive-deny counter and returns `true` when the
    /// retry-loop circuit breaker trips (SPEC S4).
    #[inline]
    pub fn record_deny(&mut self) -> bool {
        self.consecutive_denies = self.consecutive_denies.saturating_add(1);
        self.max_consecutive_denies > 0 && self.consecutive_denies >= self.max_consecutive_denies
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_budget() -> AutonomyBudget {
        AutonomyBudget {
            max_requests: 3,
            used_requests: 0,
            max_external_egress_bytes: 100,
            used_external_egress_bytes: 0,
            max_llm_egress_bytes: Some(500),
            used_llm_egress_bytes: 0,
            max_consecutive_denies: 3,
            consecutive_denies: 0,
            max_cost_usd_micros: Some(1_000),
            used_cost_usd_micros: 0,
        }
    }

    #[test]
    fn external_and_llm_egress_are_tracked_independently() {
        let mut b = sample_budget();
        assert!(b.try_consume_egress(EgressClass::TrustedLlm, 400).is_ok());
        assert_eq!(b.used_external_egress_bytes, 0);
        assert_eq!(b.used_llm_egress_bytes, 400);
        assert!(b.try_consume_egress(EgressClass::External, 100).is_ok());
        assert!(b.try_consume_egress(EgressClass::External, 1).is_err());
    }

    #[test]
    fn retry_loop_circuit_breaker_trips_and_resets() {
        let mut b = sample_budget();
        assert!(!b.record_deny());
        assert!(!b.record_deny());
        b.record_allow();
        assert_eq!(b.consecutive_denies, 0);
        assert!(!b.record_deny());
        assert!(!b.record_deny());
        assert!(b.record_deny());
    }

    #[test]
    fn saturating_egress_prevents_overflow_bypass() {
        let mut b = sample_budget();
        b.used_external_egress_bytes = 50;
        assert!(
            b.try_consume_egress(EgressClass::External, u64::MAX)
                .is_err()
        );
    }

    #[test]
    fn exact_boundaries_for_requests_llm_egress_cost_and_disabled_breaker() {
        let mut b = sample_budget();
        // Requests: 1, 2, 3 succeed; 4th fails (exact boundary).
        assert!(b.try_consume_request().is_ok());
        assert!(b.try_consume_request().is_ok());
        assert!(b.try_consume_request().is_ok());
        assert!(b.try_consume_request().is_err());
        assert_eq!(b.used_requests, 3);

        // LLM egress: exact max (500) succeeds; 501 fails; 502 fails.
        assert!(b.try_consume_egress(EgressClass::TrustedLlm, 500).is_ok());
        assert!(b.try_consume_egress(EgressClass::TrustedLlm, 1).is_err());
        assert!(b.try_consume_egress(EgressClass::TrustedLlm, 50).is_err());

        // Cost: exact max (1000) succeeds; 1001 fails; 1500 fails.
        assert!(b.try_consume_cost(400).is_ok());
        assert!(b.try_consume_cost(600).is_ok());
        assert_eq!(b.used_cost_usd_micros, 1_000);
        assert!(b.try_consume_cost(1).is_err());
        assert!(b.try_consume_cost(500).is_err());

        // Disabled retry-loop breaker (`max_consecutive_denies == 0`) never trips.
        b.max_consecutive_denies = 0;
        b.consecutive_denies = 0;
        assert!(!b.record_deny());
        assert!(!b.record_deny());
    }
}
