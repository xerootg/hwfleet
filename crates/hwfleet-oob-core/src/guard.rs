//! Compile-time enforced double opt-in safety guard for OOB power changes.

use crate::error::OobError;
use crate::types::{PowerAction, TargetName};

/// Per-target power-control policy loaded from configuration.
///
/// Defaults to read-only (`allow_power_control = false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PowerPolicy {
    allow_power_control: bool,
}

impl PowerPolicy {
    /// Returns a read-only policy that forbids all power changes.
    #[must_use]
    pub const fn read_only() -> Self {
        Self {
            allow_power_control: false,
        }
    }

    /// Creates a policy with the given explicit `allow_power_control` flag.
    #[must_use]
    pub const fn new(allow_power_control: bool) -> Self {
        Self {
            allow_power_control,
        }
    }

    /// Reports whether power-changing operations are permitted on this target.
    #[must_use]
    pub const fn allows_power_control(self) -> bool {
        self.allow_power_control
    }
}

/// Unvalidated power-change request submitted by a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerRequest {
    /// Target machine identifier.
    pub target: TargetName,
    /// Requested power transition.
    pub action: PowerAction,
    /// Explicit caller confirmation (`true` required).
    pub confirm: bool,
    /// Caller identity recorded in the audit log.
    pub caller: String,
}

/// Unforgeable proof that [`SafetyGuard::authorize`] approved a power change.
///
/// Drivers accept `&PowerPermit` so no code path can invoke `RequestPowerStateChange`
/// without passing both the per-target configuration gate and caller confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerPermit {
    target: TargetName,
    action: PowerAction,
    caller: String,
}

impl PowerPermit {
    /// Target approved by this permit.
    #[must_use]
    pub fn target(&self) -> &TargetName {
        &self.target
    }

    /// Power action approved by this permit.
    #[must_use]
    pub fn action(&self) -> PowerAction {
        self.action
    }

    /// Caller recorded on this permit.
    #[must_use]
    pub fn caller(&self) -> &str {
        &self.caller
    }
}

/// Stateless gatekeeper enforcing the double opt-in invariant for power mutations.
#[derive(Debug, Clone, Copy, Default)]
pub struct SafetyGuard;

impl SafetyGuard {
    /// Authorizes `request` against `policy`, returning a [`PowerPermit`] only when
    /// `policy.allows_power_control()` is `true` AND `request.confirm` is `true`.
    pub fn authorize(policy: PowerPolicy, request: PowerRequest) -> Result<PowerPermit, OobError> {
        if !policy.allows_power_control() {
            return Err(OobError::PowerControlDisabled {
                target: request.target,
            });
        }
        if !request.confirm {
            return Err(OobError::ConfirmationRequired {
                target: request.target,
                action: request.action,
            });
        }
        let caller = if request.caller.trim().is_empty() {
            "unknown".to_owned()
        } else {
            request.caller
        };
        Ok(PowerPermit {
            target: request.target,
            action: request.action,
            caller,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), OobError>;

    #[test]
    fn default_policy_denies_even_when_confirmed() -> TestResult {
        let target = TargetName::parse("node-a")?;
        let req = PowerRequest {
            target: target.clone(),
            action: PowerAction::Reset,
            confirm: true,
            caller: "test-agent".to_owned(),
        };
        let res = SafetyGuard::authorize(PowerPolicy::default(), req);
        assert_eq!(res, Err(OobError::PowerControlDisabled { target }));
        Ok(())
    }

    #[test]
    fn enabled_policy_denies_without_confirm() -> TestResult {
        let target = TargetName::parse("node-a")?;
        let req = PowerRequest {
            target: target.clone(),
            action: PowerAction::OffGraceful,
            confirm: false,
            caller: "test-agent".to_owned(),
        };
        let res = SafetyGuard::authorize(PowerPolicy::new(true), req);
        assert_eq!(
            res,
            Err(OobError::ConfirmationRequired {
                target,
                action: PowerAction::OffGraceful,
            })
        );
        Ok(())
    }

    #[test]
    fn enabled_policy_and_confirm_issues_permit() -> TestResult {
        let target = TargetName::parse("node-a")?;
        let req = PowerRequest {
            target: target.clone(),
            action: PowerAction::On,
            confirm: true,
            caller: "operator".to_owned(),
        };
        let permit = SafetyGuard::authorize(PowerPolicy::new(true), req)?;
        assert_eq!(permit.target(), &target);
        assert_eq!(permit.action(), PowerAction::On);
        assert_eq!(permit.caller(), "operator");
        Ok(())
    }
}
