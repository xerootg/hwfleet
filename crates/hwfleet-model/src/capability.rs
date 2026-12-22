//! Capability levels, providers, and reliability.
//!
//! Discovery matches on DMI and proposes levels; probing may only lower a
//! level, never raise it.

/// What a capability names. Consumers match exhaustively, so a new attribute
/// cannot pass silently; adding a variant is a compile-time event for every
/// consumer in the workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityAttribute {
    BiosSettings,
    SecureBootChain,
    FirmwareInventory,
    FirmwareUpdate,
    Watchdog,
    KernelLockupPolicy,
    LinkSpeed,
    RebootRequest,
    Console,
    Power,
}

/// How much a capability can do, ordered from nothing to fully automated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Level {
    #[default]
    None,
    Read,
    ReadNeedsReboot,
    Diff,
    ApplyConsoleOnly,
    ApplyKvmDriven,
    ApplyAutomated,
}

impl Level {
    /// The conservative merge of two sources. Used so a probe result can only
    /// lower what discovery proposed.
    pub fn lower_of(self, other: Self) -> Self {
        if self <= other { self } else { other }
    }
}

/// How well a capability's behaviour is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Reliability {
    #[default]
    Untested,
    Verified,
    Unreliable,
}

/// Which subsystem answers a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Agent,
    Fwupd,
    Efivarfs,
    Esrt,
    Mei,
    Ethtool,
    Kernel,
    ShellReboot,
    Kvm,
    Dash,
}

/// One thing a machine can do, at a level, through a provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    pub attribute: CapabilityAttribute,
    pub provider: Provider,
    pub level: Level,
    pub reliability: Reliability,
}

#[cfg(test)]
mod tests {
    use super::Level;

    #[test]
    fn lower_of_takes_the_pessimistic_side() {
        assert_eq!(Level::Diff.lower_of(Level::Read), Level::Read);
        assert_eq!(Level::None.lower_of(Level::ApplyAutomated), Level::None);
        assert_eq!(Level::Read.lower_of(Level::Read), Level::Read);
    }
}
