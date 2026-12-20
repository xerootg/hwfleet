//! Error types for pure OOB domain validation and safety gates.

use thiserror::Error;

use crate::types::{PowerAction, TargetName};

/// Domain and safety policy errors returned by `hwfleet-oob-core`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum OobError {
    /// Target name failed syntax validation.
    #[error("invalid target name {name:?}: {reason}")]
    InvalidTargetName {
        /// The rejected input string.
        name: String,
        /// Human-readable reason for rejection.
        reason: &'static str,
    },

    /// A required secret value was empty or whitespace-only.
    #[error("secret {field} must not be empty")]
    EmptySecret {
        /// Name of the empty secret field (never the value).
        field: String,
    },

    /// Power-changing action string did not match any known action.
    #[error("unknown power action {0:?}")]
    UnknownPowerAction(String),

    /// Target configuration has not enabled power control (`allow_power_control: false`).
    #[error("power control is disabled in configuration for target {target}")]
    PowerControlDisabled {
        /// The target whose policy forbade the action.
        target: TargetName,
    },

    /// Caller did not explicitly confirm a power-changing action (`confirm: true`).
    #[error("explicit confirm=true is required for power action {action} on target {target}")]
    ConfirmationRequired {
        /// The target of the requested action.
        target: TargetName,
        /// The action that lacked confirmation.
        action: PowerAction,
    },
}
