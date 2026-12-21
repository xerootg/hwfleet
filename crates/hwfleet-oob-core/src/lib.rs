//! Pure out-of-band management domain types and power-safety guards.
//!
//! This crate has no Kubernetes, serialization, async runtime, or network dependencies.
//! Subsystem boundaries rely on [`TargetName`], [`Secret`], and [`PowerPermit`] so invalid
//! identifiers, unredacted credentials, and unapproved power mutations cannot cross crate
//! boundaries.

#![forbid(unsafe_code)]

mod error;
mod guard;
mod types;

pub use error::OobError;
pub use guard::{PowerPermit, PowerPolicy, PowerRequest, SafetyGuard};
pub use types::{
    BiosInfo, ChassisInfo, ComputerSystemInfo, FanInfo, HardwareInventory, IdentifyInfo,
    MemoryModuleInfo, PowerAction, PowerChangeReceipt, PowerState, PowerStatus, ProcessorInfo,
    Secret, SensorReading, TargetName,
};
