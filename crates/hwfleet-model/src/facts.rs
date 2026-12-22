//! The fact vocabulary: what collectors observe and drift/metrics consume.
//!
//! Every structure is read-only observed state. Fields use [`Tristate`] or
//! `Option` where the source can be missing; nothing here is inferred to be
//! "good". Raw BIOS store payloads are carried for local decode and diff;
//! their `Debug` output stays bounded so logs never dump varstore contents.

use std::fmt;
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::guid::Guid;
use crate::identity::MachineIdentity;
use crate::name::{Fingerprint, HostPath, Label, Name};
use crate::tristate::Tristate;
use crate::version::{BiosVersion, FirmwareVersion, KernelRelease};

/// Everything a collector pass observed about one machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactSet {
    pub identity: MachineIdentity,
    pub dmi: DmiFacts,
    pub secure_boot: SecureBootFacts,
    pub kernel: KernelFacts,
    pub pending_reboot: PendingRebootFacts,
    pub dkms: DkmsFacts,
    pub watchdog: WatchdogFacts,
    pub lockup_policy: LockupPolicyFacts,
    pub network: NetworkFacts,
    pub firmware: FirmwareFacts,
    pub bios_stores: Vec<BiosStoreFacts>,
    pub files: FileFacts,
}

/// DMI-reported firmware identity.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DmiFacts {
    pub bios_vendor: Option<Label>,
    pub bios_version: Option<BiosVersion>,
    /// Legacy BIOS release number, e.g. `5.29`.
    pub bios_release: Option<Label>,
}

/// Secure Boot chain of trust.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SecureBootFacts {
    pub enabled: Tristate,
    /// Setup Mode / Custom Mode: when true, the owner may install a new PK.
    pub setup_mode: Tristate,
    pub platform_key: Vec<KeyFacts>,
    pub key_exchange_key: Vec<KeyFacts>,
    pub signature_db: Vec<KeyFacts>,
    /// The `dbx` revocation store.
    pub forbidden_db: Vec<KeyFacts>,
    /// Enrolled machine-owner keys, by fingerprint and subject.
    pub mok_enrolled: Vec<KeyFacts>,
    /// A MOK import request is staged and MokManager will prompt at boot.
    pub mok_import_pending: Tristate,
    pub shim: Option<ShimFacts>,
    /// Signer facts for each executable on the ESP.
    pub boot_binaries: Vec<EfiBinaryFacts>,
}

/// One key certificate, reduced to what the fleet needs: subject and SHA-256
/// fingerprint. Certificate bodies never enter the fact set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFacts {
    pub subject: Label,
    pub fingerprint: Fingerprint,
}

/// shim-loader facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShimFacts {
    pub version: FirmwareVersion,
    /// The SBAT level the shim enforces, when readable.
    pub sbat_level: Option<Name>,
}

/// An executable on the ESP and whether the current db lets it run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EfiBinaryFacts {
    pub path: HostPath,
    pub signer: Option<Label>,
    pub signer_fingerprint: Option<Fingerprint>,
    pub allowed_by_db: Tristate,
}

/// Kernel facts, including the pending-reboot signals of both OS families.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KernelFacts {
    pub release: Option<KernelRelease>,
    /// Raw kernel command line. `Debug` never prints it; drift reads it
    /// through [`Cmdline::as_str`].
    pub cmdline: Option<Cmdline>,
    pub lockdown: LockdownMode,
    /// Numeric taint value from `/proc/sys/kernel/taint`.
    pub taint: Option<u64>,
    /// A module tree exists for the running release.
    pub running_modules_tree: Tristate,
    /// The kernel release the next boot would run, as ordered by the
    /// collector. Absent when nothing newer than the running release is
    /// installed.
    pub pending_kernel: Option<KernelRelease>,
}

/// Raw kernel command line. `Debug` redacts it (command lines can carry
/// secrets); [`Cmdline::as_str`] is the controlled read for drift checks.
#[derive(Clone, PartialEq, Eq)]
pub struct Cmdline(String);

impl Cmdline {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Cmdline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cmdline(<{} bytes, redacted>)", self.0.len())
    }
}

impl fmt::Display for Cmdline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Kernel lockdown mode, as advertised by securityfs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LockdownMode {
    #[default]
    Unknown,
    None,
    Integrity,
    Confidentiality,
}

/// Pending-reboot detection (Ubuntu `reboot-required`, kernel skew where the
/// running module tree is older than what is installed).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PendingRebootFacts {
    pub required: Tristate,
    /// Age of the oldest reboot indicator still present.
    pub indicator_age: Option<Duration>,
}

/// DKMS matrix and out-of-tree modules.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DkmsFacts {
    pub modules: Vec<DkmsModuleFacts>,
    /// Every kernel release with an installed module tree and headers known
    /// to DKMS.
    pub installed_kernels: Vec<KernelRelease>,
    /// Out-of-tree modules found on disk, with signer facts.
    pub out_of_tree: Vec<OutOfTreeModuleFacts>,
}

/// One DKMS module: every (source version, kernel) pair that is built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkmsModuleFacts {
    pub name: Name,
    pub builds: Vec<DkmsBuild>,
}

/// One DKMS build of one module version for one kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkmsBuild {
    pub version: Name,
    pub kernel: KernelRelease,
}

/// An out-of-tree module on disk, bound to the kernel tree it lives under.
/// `signer` is whoever signed the `.ko`, not necessarily an enrolled key;
/// drift decides whether that is a problem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutOfTreeModuleFacts {
    pub name: Name,
    pub kernel: KernelRelease,
    pub signer: Option<Label>,
    pub signer_fingerprint: Option<Fingerprint>,
    pub loaded: Tristate,
}

/// Watchdog facts for the in-band recovery layer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WatchdogFacts {
    /// A watchdog device exists and is active.
    pub active: Tristate,
    /// The active driver is a hardware timer (not `softdog`).
    pub hardware: Tristate,
    pub driver: Option<Name>,
    pub timeout: Option<Duration>,
}

/// Kernel lockup policy sysctls: a detected lockup should panic into a
/// reboot instead of freezing the box.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LockupPolicyFacts {
    pub softlockup_panic: Tristate,
    pub hardlockup_panic: Tristate,
    pub hung_task_panic: Tristate,
    /// `kernel.panic`: seconds before an automatic reboot after a panic.
    pub panic_reboot_delay: Option<u32>,
}

/// Bonds and links. Expected roles and speeds live in the baseline; this is
/// observed state only.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetworkFacts {
    pub bonds: Vec<BondFacts>,
    pub links: Vec<LinkFacts>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BondFacts {
    pub name: Name,
    pub primary: Option<Name>,
    pub active: Option<Name>,
    pub link_failures: Option<u64>,
    pub slaves: Vec<Name>,
}

/// One link, including ethtool driver and firmware identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkFacts {
    pub name: Name,
    pub speed_mbps: Option<u64>,
    pub driver: Option<Name>,
    pub driver_version: Option<FirmwareVersion>,
    pub firmware_version: Option<FirmwareVersion>,
}

/// Firmware facts: ESRT, fwupd inventory, and the dbx version.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FirmwareFacts {
    pub esrt_entries: Vec<EsrtEntryFacts>,
    pub fwupd_devices: Vec<FwupdDeviceFacts>,
    /// Installed dbx revision, when reported by fwupd or efivars.
    pub dbx_version: Option<FirmwareVersion>,
    /// fwupd Host Security ID attributes.
    pub hsi: Vec<HsiAttributeFacts>,
}

/// One ESRT resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EsrtEntryFacts {
    pub resource: Guid,
    pub kind: EsrtFirmwareKind,
    pub version: Option<EsrtVersion>,
    pub last_attempt_status: Option<u32>,
    pub last_attempt_version: Option<EsrtVersion>,
}

/// ESRT firmware type (`EFI_SYSTEM_RESOURCE_ENTRY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EsrtFirmwareKind {
    #[default]
    Unknown,
    System,
    Device,
    UefiDriver,
}

impl EsrtFirmwareKind {
    pub fn from_u32(value: u32) -> Self {
        match value {
            1 => EsrtFirmwareKind::System,
            2 => EsrtFirmwareKind::Device,
            3 => EsrtFirmwareKind::UefiDriver,
            _ => EsrtFirmwareKind::Unknown,
        }
    }
}

/// ESRT firmware version word. The layout is vendor-specific; it is reported
/// verbatim and rendered as hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EsrtVersion(pub u32);

impl fmt::Display for EsrtVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:08x}", self.0)
    }
}

/// One fwupd device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FwupdDeviceFacts {
    pub id: Name,
    pub name: Label,
    pub version: Option<FirmwareVersion>,
    pub latest_version: Option<FirmwareVersion>,
    pub state: FwupdDeviceState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FwupdDeviceState {
    /// An update is applicable.
    Available,
    UpToDate,
    /// The device exists but fwupd cannot currently handle it.
    Unavailable,
    #[default]
    Unknown,
}

/// One fwupd HSI attribute (AppStream ID plus its outcome level).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HsiAttributeFacts {
    pub id: Name,
    pub level: u32,
}

/// A BIOS setup varstore, with its raw payload for local decode and diff.
/// The payload fingerprint is computed here, so a store can never disagree
/// with its own hash.
#[derive(Clone, PartialEq, Eq)]
pub struct BiosStoreFacts {
    name: Name,
    guid: Guid,
    fingerprint: Fingerprint,
    payload: Vec<u8>,
}

impl BiosStoreFacts {
    pub fn new(name: Name, guid: Guid, payload: Vec<u8>) -> Self {
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        Self {
            name,
            guid,
            fingerprint: Fingerprint::from_digest32(digest),
            payload,
        }
    }

    pub fn name(&self) -> &Name {
        &self.name
    }

    pub fn guid(&self) -> &Guid {
        &self.guid
    }

    /// SHA-256 of the payload, lowercase hex.
    pub fn fingerprint(&self) -> &Fingerprint {
        &self.fingerprint
    }

    /// The varstore payload without the efivarfs attribute header.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Payload size in bytes.
    pub fn size(&self) -> u32 {
        u32::try_from(self.payload.len()).unwrap_or(u32::MAX)
    }
}

impl fmt::Debug for BiosStoreFacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BiosStoreFacts")
            .field("name", &self.name)
            .field("guid", &self.guid)
            .field("size", &self.size())
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

/// Host file expectations and leftover findings.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileFacts {
    pub expectations: Vec<FileExpectationFact>,
    pub leftovers: Vec<LeftoverFact>,
    /// Entries in `/var/lib/systemd/pstore` (or the pstore mount).
    pub pstore_entries: Option<u64>,
    /// `/etc/crypttab` exists (its contents are never reported).
    pub crypttab_present: Tristate,
}

/// The result of one baseline file expectation rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileExpectationFact {
    pub rule: Name,
    pub path: HostPath,
    pub present: Tristate,
    /// Content matches the rule's hash or pattern; [`Tristate::Unknown`] when
    /// the rule checks presence only.
    pub content_matches: Tristate,
}

/// A file present on the host that no baseline rule expects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftoverFact {
    pub kind: Name,
    pub path: HostPath,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ModelError;

    #[test]
    fn bios_store_computes_and_hides_payload() -> Result<(), ModelError> {
        let store = BiosStoreFacts::new(
            Name::try_new("Setup")?,
            Guid::parse("ec87d643-eba4-4bb5-a1e5-3f3e36b20da9")?,
            vec![0xde, 0xad],
        );
        let text = format!("{store:?}");
        assert!(!text.contains("dead"));
        assert!(text.contains("size: 2"));
        assert_eq!(store.payload(), &[0xde, 0xad]);
        assert_eq!(store.size(), 2);
        // The fingerprint is the real SHA-256 of the payload, computed here.
        assert_eq!(
            store.fingerprint().as_str(),
            "59ca84fb79f2a7447b9e82c7412df58c688910cba202b7d4e9bf329ce07f931c"
        );
        // Two payloads with one differing byte get different fingerprints.
        let other = BiosStoreFacts::new(
            Name::try_new("Setup")?,
            Guid::parse("ec87d643-eba4-4bb5-a1e5-3f3e36b20da9")?,
            vec![0xde, 0xad, 0x01],
        );
        assert_ne!(store.fingerprint(), other.fingerprint());
        Ok(())
    }

    #[test]
    fn cmdline_debug_is_redacted() -> Result<(), ModelError> {
        let cmdline = Cmdline::new("root=/dev/nvme0n1p2 quiet");
        let text = format!("{cmdline:?}");
        assert!(!text.contains("nvme0n1p2"));
        assert!(text.contains("redacted"));
        assert_eq!(cmdline.as_str(), "root=/dev/nvme0n1p2 quiet");
        Ok(())
    }

    #[test]
    fn fwupd_state_defaults_to_unknown() {
        assert_eq!(FwupdDeviceState::default(), FwupdDeviceState::Unknown);
    }

    #[test]
    fn esrt_kind_decodes_spec_values() {
        assert_eq!(EsrtFirmwareKind::from_u32(1), EsrtFirmwareKind::System);
        assert_eq!(EsrtFirmwareKind::from_u32(2), EsrtFirmwareKind::Device);
        assert_eq!(EsrtFirmwareKind::from_u32(3), EsrtFirmwareKind::UefiDriver);
        assert_eq!(EsrtFirmwareKind::from_u32(9), EsrtFirmwareKind::Unknown);
    }
}
