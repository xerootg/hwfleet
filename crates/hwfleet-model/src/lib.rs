//! Pure fleet domain model shared by collectors, drift, metrics, and the API layer.
//!
//! This crate carries the host-side vocabulary: machine identity (never serial
//! numbers), typed versions, capability levels, safety guards, and the fact
//! structures that collectors fill and drift/metrics consume.
//!
//! Firewall: no Kubernetes, no serialization, no async, no I/O. Facts carry no
//! secrets; identity is limited to what profiles match on (DMI vendor/product,
//! machine-id, MAC set). Unreadable state is [`Tristate::Unknown`], never
//! "clean".

#![forbid(unsafe_code)]

mod capability;
mod error;
mod facts;
mod guard;
mod guid;
mod identity;
mod name;
mod tristate;
mod version;

pub use capability::{Capability, CapabilityAttribute, Level, Provider, Reliability};
pub use error::ModelError;
pub use facts::{
    BiosStoreFacts, BondFacts, Cmdline, DkmsBuild, DkmsFacts, DkmsModuleFacts, DmiFacts,
    EfiBinaryFacts, EsrtEntryFacts, EsrtFirmwareKind, EsrtVersion, FactSet, FileExpectationFact,
    FileFacts, FirmwareFacts, FwupdDeviceFacts, FwupdDeviceState, HsiAttributeFacts, KernelFacts,
    LeftoverFact, LinkFacts, LockdownMode, LockupPolicyFacts, NetworkFacts, OutOfTreeModuleFacts,
    PendingRebootFacts, SecureBootFacts, ShimFacts, WatchdogFacts,
};
pub use guard::Guard;
pub use guid::Guid;
pub use identity::{DmiProduct, DmiVendor, MacAddress, MachineId, MachineIdentity};
pub use name::{Fingerprint, HostPath, Label, Name};
pub use tristate::Tristate;
pub use version::{BiosVersion, FirmwareVersion, KernelRelease};
