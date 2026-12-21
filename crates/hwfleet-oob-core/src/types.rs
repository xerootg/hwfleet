//! Core OOB domain types with parse-don't-validate constructors and secret redaction.

use std::fmt;

use crate::error::OobError;

/// Validated identifier for a managed OOB target (e.g. `node-a`).
///
/// Restricted to 1..=63 ASCII characters starting with an alphanumeric character and
/// containing only `[A-Za-z0-9._-]` so target names are safe in URLs, logs, and Prometheus labels.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TargetName(String);

impl TargetName {
    /// Validates and constructs a [`TargetName`].
    pub fn parse(raw: impl Into<String>) -> Result<Self, OobError> {
        let name = raw.into();
        if name.is_empty() {
            return Err(OobError::InvalidTargetName {
                name,
                reason: "must not be empty",
            });
        }
        if name.len() > 63 {
            return Err(OobError::InvalidTargetName {
                name,
                reason: "must be at most 63 characters",
            });
        }
        let mut bytes = name.bytes();
        if !bytes.next().is_some_and(|b| b.is_ascii_alphanumeric()) {
            return Err(OobError::InvalidTargetName {
                name,
                reason: "must start with an ASCII letter or digit",
            });
        }
        if !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
            return Err(OobError::InvalidTargetName {
                name,
                reason: "may contain only ASCII letters, digits, '-', '_', and '.'",
            });
        }
        Ok(Self(name))
    }

    /// Returns the validated name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TargetName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A secret string that always formats as `<redacted>` in [`fmt::Debug`] and [`fmt::Display`].
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// Constructs a non-empty [`Secret`], trimming trailing CR/LF (common in mounted secret files).
    pub fn new(field: impl Into<String>, raw: impl Into<String>) -> Result<Self, OobError> {
        let trimmed = raw.into().trim_end_matches(['\r', '\n']).to_owned();
        if trimmed.trim().is_empty() {
            return Err(OobError::EmptySecret {
                field: field.into(),
            });
        }
        Ok(Self(trimmed))
    }

    /// Exposes the raw secret value at the narrow boundary where authentication headers are built.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// DMTF CIM `CIM_AssociatedPowerManagementService.PowerState` values (DSP1027).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PowerState {
    /// CIM code 2: System is powered on.
    On,
    /// CIM code 3: Sleep - Light.
    SleepLight,
    /// CIM code 4: Sleep - Deep.
    SleepDeep,
    /// CIM code 5: Power Cycle (Off - Soft).
    PowerCycleSoft,
    /// CIM code 6: Off - Hard.
    OffHard,
    /// CIM code 7: Hibernate (Off - Soft).
    Hibernate,
    /// CIM code 8: Off - Soft.
    OffSoft,
    /// CIM code 9: Power Cycle (Off - Hard).
    PowerCycleHard,
    /// CIM code 10: Master Bus Reset.
    MasterBusReset,
    /// CIM code 11: Diagnostic Interrupt (NMI).
    DiagnosticInterrupt,
    /// CIM code 12: Off - Soft Graceful.
    OffSoftGraceful,
    /// CIM code 13: Off - Hard Graceful.
    OffHardGraceful,
    /// CIM code 14: Master Bus Reset Graceful.
    MasterBusResetGraceful,
    /// CIM code 15: Power Cycle (Off - Soft Graceful).
    PowerCycleSoftGraceful,
    /// CIM code 16: Power Cycle (Off - Hard Graceful).
    PowerCycleHardGraceful,
    /// Unrecognized non-zero CIM power state code reported by firmware.
    Other(u16),
    /// Unknown or unreadable power state (exported as `-1` in metrics).
    Unknown,
}

impl PowerState {
    /// Maps a DMTF CIM `PowerState` integer code to [`PowerState`].
    #[must_use]
    pub fn from_cim_code(code: u16) -> Self {
        match code {
            // CIM code 0 is "Unknown"; code 1 is "Other" (vendor-specific), kept as its raw code.
            0 => Self::Unknown,
            1 => Self::Other(1),
            2 => Self::On,
            3 => Self::SleepLight,
            4 => Self::SleepDeep,
            5 => Self::PowerCycleSoft,
            6 => Self::OffHard,
            7 => Self::Hibernate,
            8 => Self::OffSoft,
            9 => Self::PowerCycleHard,
            10 => Self::MasterBusReset,
            11 => Self::DiagnosticInterrupt,
            12 => Self::OffSoftGraceful,
            13 => Self::OffHardGraceful,
            14 => Self::MasterBusResetGraceful,
            15 => Self::PowerCycleSoftGraceful,
            16 => Self::PowerCycleHardGraceful,
            other => Self::Other(other),
        }
    }

    /// Returns the numeric code for metrics export (`-1` when [`PowerState::Unknown`]).
    #[must_use]
    pub fn metric_value(self) -> i32 {
        match self {
            Self::On => 2,
            Self::SleepLight => 3,
            Self::SleepDeep => 4,
            Self::PowerCycleSoft => 5,
            Self::OffHard => 6,
            Self::Hibernate => 7,
            Self::OffSoft => 8,
            Self::PowerCycleHard => 9,
            Self::MasterBusReset => 10,
            Self::DiagnosticInterrupt => 11,
            Self::OffSoftGraceful => 12,
            Self::OffHardGraceful => 13,
            Self::MasterBusResetGraceful => 14,
            Self::PowerCycleSoftGraceful => 15,
            Self::PowerCycleHardGraceful => 16,
            Self::Other(code) => i32::from(code),
            Self::Unknown => -1,
        }
    }

    /// Returns a stable lowercase label for display and metrics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::SleepLight => "sleep_light",
            Self::SleepDeep => "sleep_deep",
            Self::PowerCycleSoft => "power_cycle_soft",
            Self::OffHard => "off_hard",
            Self::Hibernate => "hibernate",
            Self::OffSoft => "off_soft",
            Self::PowerCycleHard => "power_cycle_hard",
            Self::MasterBusReset => "master_bus_reset",
            Self::DiagnosticInterrupt => "diagnostic_interrupt",
            Self::OffSoftGraceful => "off_soft_graceful",
            Self::OffHardGraceful => "off_hard_graceful",
            Self::MasterBusResetGraceful => "master_bus_reset_graceful",
            Self::PowerCycleSoftGraceful => "power_cycle_soft_graceful",
            Self::PowerCycleHardGraceful => "power_cycle_hard_graceful",
            Self::Other(_) => "other",
            Self::Unknown => "unknown",
        }
    }

    /// Returns `true` only when the controller reports CIM `PowerState = 2` (On).
    #[must_use]
    pub fn is_on(self) -> bool {
        matches!(self, Self::On)
    }
}

impl fmt::Display for PowerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Other(code) => write!(f, "other({code})"),
            _ => f.write_str(self.as_str()),
        }
    }
}

/// DMTF DSP1027 `CIM_PowerManagementService.RequestPowerStateChange` actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PowerAction {
    /// Power on (CIM code 2).
    On,
    /// Power cycle off-soft (CIM code 5).
    PowerCycle,
    /// Graceful power cycle off-soft (CIM code 15).
    PowerCycleGraceful,
    /// Hard power cycle (CIM code 9).
    PowerCycleHard,
    /// Master bus reset (CIM code 10).
    Reset,
    /// Graceful master bus reset (CIM code 14).
    ResetGraceful,
    /// Graceful soft power off (CIM code 12).
    OffGraceful,
    /// Soft power off (CIM code 8).
    OffSoft,
    /// Hard power off (CIM code 6).
    OffHard,
}

impl PowerAction {
    /// Returns the DMTF CIM `PowerState` argument value for `RequestPowerStateChange`.
    #[must_use]
    pub fn cim_code(self) -> u16 {
        match self {
            Self::On => 2,
            Self::PowerCycle => 5,
            Self::OffHard => 6,
            Self::OffSoft => 8,
            Self::PowerCycleHard => 9,
            Self::Reset => 10,
            Self::OffGraceful => 12,
            Self::ResetGraceful => 14,
            Self::PowerCycleGraceful => 15,
        }
    }

    /// Returns the canonical lowercase action name used in logs, metrics, and MCP tools.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "power_on",
            Self::PowerCycle => "power_cycle",
            Self::PowerCycleGraceful => "power_cycle_graceful",
            Self::PowerCycleHard => "power_cycle_hard",
            Self::Reset => "reset",
            Self::ResetGraceful => "reset_graceful",
            Self::OffGraceful => "off_graceful",
            Self::OffSoft => "off_soft",
            Self::OffHard => "off_hard",
        }
    }

    /// Parses a canonical action name into [`PowerAction`].
    pub fn parse(raw: &str) -> Result<Self, OobError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "on" | "power_on" => Ok(Self::On),
            "cycle" | "power_cycle" => Ok(Self::PowerCycle),
            "cycle_graceful" | "power_cycle_graceful" => Ok(Self::PowerCycleGraceful),
            "cycle_hard" | "power_cycle_hard" => Ok(Self::PowerCycleHard),
            "reset" => Ok(Self::Reset),
            "reset_graceful" => Ok(Self::ResetGraceful),
            "off_graceful" | "graceful_off" | "graceful" => Ok(Self::OffGraceful),
            "off_soft" | "soft_off" | "soft" => Ok(Self::OffSoft),
            "off_hard" | "hard_off" | "hard" => Ok(Self::OffHard),
            other => Err(OobError::UnknownPowerAction(other.to_owned())),
        }
    }
}

impl fmt::Display for PowerAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Response from WS-Management `Identify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentifyInfo {
    /// WS-Management protocol version URI.
    pub protocol_version: String,
    /// Controller vendor name.
    pub product_vendor: String,
    /// Controller firmware version string.
    pub product_version: String,
    /// DMTF DASH specification version (e.g. `1.2.0`).
    pub dash_version: String,
    /// Advertised WS-Man security profile URIs.
    pub security_profiles: Vec<String>,
}

/// Current and available power states from `CIM_AssociatedPowerManagementService`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerStatus {
    /// Current host power state.
    pub power_state: PowerState,
    /// Most recently requested power state, if reported.
    pub requested_power_state: Option<PowerState>,
    /// Power states the controller reports as currently requestable.
    pub available_requested_states: Vec<PowerState>,
}

/// Basic `CIM_ComputerSystem` summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputerSystemInfo {
    /// CIM creation class name.
    pub creation_class_name: String,
    /// System name reported by the controller.
    pub name: String,
    /// Human-readable element name.
    pub element_name: String,
    /// CIM `HealthState` code, if reported.
    pub health_state: Option<u16>,
    /// CIM `EnabledState` code, if reported.
    pub enabled_state: Option<u16>,
}

/// `CIM_Chassis` summary (serial numbers are intentionally excluded from identity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChassisInfo {
    /// Chassis manufacturer.
    pub manufacturer: String,
    /// Human-readable element name.
    pub element_name: String,
    /// Chassis version string.
    pub version: String,
}

/// `CIM_BIOSElement` summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BiosInfo {
    /// BIOS vendor.
    pub manufacturer: String,
    /// BIOS product name.
    pub name: String,
    /// BIOS version string.
    pub version: String,
}

/// `CIM_Processor` summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessorInfo {
    /// CIM device ID.
    pub device_id: String,
    /// Processor model/stepping string.
    pub model: String,
    /// Current clock speed in MHz.
    pub current_clock_mhz: Option<u32>,
    /// Maximum clock speed in MHz.
    pub max_clock_mhz: Option<u32>,
    /// CIM `HealthState` code.
    pub health_state: Option<u16>,
}

/// `CIM_PhysicalMemory` summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryModuleInfo {
    /// CIM tag identifier.
    pub tag: String,
    /// DIMM/channel bank label.
    pub bank_label: String,
    /// Module capacity in bytes.
    pub capacity_bytes: Option<u64>,
    /// Memory manufacturer.
    pub manufacturer: String,
    /// Memory model string.
    pub model: String,
    /// Part number.
    pub part_number: String,
    /// Configured speed in MHz.
    pub speed_mhz: Option<u32>,
}

/// `CIM_NumericSensor` reading.
#[derive(Debug, Clone, PartialEq)]
pub struct SensorReading {
    /// CIM device ID.
    pub device_id: String,
    /// Human-readable sensor name.
    pub name: String,
    /// CIM `SensorType` code (2 = temperature, 5 = tachometer, etc.).
    pub sensor_type: Option<u16>,
    /// CIM `BaseUnits` code (2 = degrees C, 19 = RPM, etc.).
    pub base_units: Option<u16>,
    /// Power-of-ten unit modifier applied to `raw_reading`.
    pub unit_modifier: i32,
    /// Unscaled reading as reported by firmware.
    pub raw_reading: Option<i64>,
    /// Scaled value (`raw_reading * 10^unit_modifier`) when reading and state are usable.
    pub scaled_value: Option<f64>,
    /// Firmware-reported `CurrentState` string (e.g. `Normal`, `Unknown`).
    pub current_state: String,
    /// CIM `HealthState` code.
    pub health_state: Option<u16>,
}

/// `CIM_Fan` summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FanInfo {
    /// CIM device ID.
    pub device_id: String,
    /// Human-readable fan name.
    pub name: String,
    /// Whether the fan provides active cooling.
    pub active_cooling: Option<bool>,
    /// Whether the fan supports variable speed.
    pub variable_speed: Option<bool>,
    /// CIM `HealthState` code.
    pub health_state: Option<u16>,
}

/// Aggregated hardware inventory read from a DASH controller.
#[derive(Debug, Clone, PartialEq)]
pub struct HardwareInventory {
    /// WS-Man `Identify` metadata.
    pub identify: IdentifyInfo,
    /// Managed computer system summary, if present.
    pub system: Option<ComputerSystemInfo>,
    /// Chassis summary, if present.
    pub chassis: Option<ChassisInfo>,
    /// BIOS summary, if present.
    pub bios: Option<BiosInfo>,
    /// Enumerated processors.
    pub processors: Vec<ProcessorInfo>,
    /// Enumerated physical memory modules.
    pub memory: Vec<MemoryModuleInfo>,
    /// Enumerated numeric sensors.
    pub sensors: Vec<SensorReading>,
    /// Enumerated fans.
    pub fans: Vec<FanInfo>,
}

impl HardwareInventory {
    /// Sums reported capacities across all memory modules in bytes.
    #[must_use]
    pub fn total_memory_bytes(&self) -> u64 {
        self.memory
            .iter()
            .filter_map(|m| m.capacity_bytes)
            .fold(0u64, u64::saturating_add)
    }
}

/// Result returned by a controller after an authorized `RequestPowerStateChange`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerChangeReceipt {
    /// Target on which the power change was requested.
    pub target: TargetName,
    /// Power action sent to the controller.
    pub action: PowerAction,
    /// CIM `ReturnValue` (`0` = Completed with No Error, `4096` = Method Parameters Checked - Job Started).
    pub return_value: u32,
    /// Optional CIM concrete job reference returned when `return_value == 4096`.
    pub job_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_name_validation() {
        assert!(TargetName::parse("node-a").is_ok());
        assert!(TargetName::parse("node_01.lab").is_ok());
        assert!(TargetName::parse("").is_err());
        assert!(TargetName::parse("-leading-dash").is_err());
        assert!(TargetName::parse("has space").is_err());
        assert!(TargetName::parse("bad/slash").is_err());
        assert!(TargetName::parse("a".repeat(64)).is_err());
    }

    #[test]
    fn secret_redacts_in_debug_and_display() -> Result<(), OobError> {
        let secret = Secret::new("password", "hunter2\n")?;
        assert_eq!(secret.expose(), "hunter2");
        assert_eq!(format!("{secret}"), "<redacted>");
        assert_eq!(format!("{secret:?}"), "<redacted>");
        assert!(Secret::new("password", "   \n").is_err());
        Ok(())
    }

    #[test]
    fn power_state_codes_and_unknown_metric() {
        assert_eq!(PowerState::from_cim_code(2), PowerState::On);
        assert!(PowerState::On.is_on());
        assert_eq!(PowerState::On.metric_value(), 2);
        assert_eq!(PowerState::from_cim_code(0), PowerState::Unknown);
        assert_eq!(PowerState::Unknown.metric_value(), -1);
        // CIM code 1 is "Other": the raw code is kept so metrics report 1, not -1.
        assert_eq!(PowerState::from_cim_code(1), PowerState::Other(1));
        assert_eq!(PowerState::Other(1).metric_value(), 1);
        assert_eq!(PowerState::from_cim_code(12), PowerState::OffSoftGraceful);
        assert_eq!(PowerState::from_cim_code(99), PowerState::Other(99));
    }

    #[test]
    fn power_action_round_trip() {
        for action in [
            PowerAction::On,
            PowerAction::PowerCycle,
            PowerAction::PowerCycleGraceful,
            PowerAction::PowerCycleHard,
            PowerAction::Reset,
            PowerAction::ResetGraceful,
            PowerAction::OffGraceful,
            PowerAction::OffSoft,
            PowerAction::OffHard,
        ] {
            let parsed = PowerAction::parse(action.as_str());
            assert_eq!(parsed, Ok(action));
        }
        assert!(PowerAction::parse("explode").is_err());
    }
}
