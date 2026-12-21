//! Policy guards carried by hardware profiles (design §3).
//!
//! Guards gate maintenance actions. v1 only reports them; the plan engine in a
//! later phase evaluates them against hard refusals.

use crate::name::Name;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Guard {
    /// No power-off verb may ever run on this machine.
    ForbidPoweroff,
    /// Only warm reboots; no power transitions.
    WarmRebootOnly,
    /// Actions only inside the configured night window.
    NightWindowOnly,
    /// Actions only against a pre-planned and owner-approved plan.
    PreplannedOnly,
    /// These machines are maintained as one unit.
    CouplingGroup(Name),
    /// Disk encryption is bound to TPM PCR7; any key or firmware change needs
    /// a console-reachable passphrase step typed by the owner.
    Pcr7BoundLuks,
    /// The watchdog must be disarmed before firmware setup and re-armed after.
    WatchdogDisarmBeforeFirmwareSetup,
    /// Report only; the machine is on loan or otherwise untouchable.
    TelemetryOnly,
    /// A named critical workload runs here; its impact must be acknowledged.
    ProductionNode(Name),
    /// Someone must be physically present; approval alone is not enough.
    PhysicallyPresentRequired,
    /// A specific BIOS setting value is denied even with approval.
    DenyListedSettingValue { setting: Name, value: u64 },
}
