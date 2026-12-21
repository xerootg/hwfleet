//! The map type: which varstore bytes have names, on which BIOS versions.

use std::collections::BTreeSet;

use hwfleet_model::{BiosVersion, DmiProduct, Guid, Name};

use crate::error::BiosMapError;

/// Named access width for one setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingSize {
    Byte,
    Word,
    Dword,
}

impl SettingSize {
    pub fn byte_len(self) -> u8 {
        match self {
            SettingSize::Byte => 1,
            SettingSize::Word => 2,
            SettingSize::Dword => 4,
        }
    }

    pub fn from_byte_len(len: u8) -> Option<Self> {
        match len {
            1 => Some(SettingSize::Byte),
            2 => Some(SettingSize::Word),
            4 => Some(SettingSize::Dword),
            _ => None,
        }
    }
}

/// One named byte range in one varstore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingSpec {
    pub name: Name,
    pub store: Name,
    pub offset: u16,
    pub size: SettingSize,
    /// Known encodings, value to display meaning.
    pub options: Vec<SettingOption>,
    /// The value the platform ships with, when known.
    pub default: Option<u64>,
    /// BIOS versions on which this offset was cross-checked live. Only on
    /// these versions does the setting decode to a named value.
    pub verified_on: Vec<BiosVersion>,
    /// The byte changes at runtime by itself (timers, counters); drift must
    /// never report it.
    pub volatile: bool,
    /// Present in the vendor UI but not maintained; informational.
    pub hidden: bool,
    /// Writing this value is refused by policy, in every phase.
    pub denied: bool,
}

/// One encoding of a setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingOption {
    pub value: u64,
    pub meaning: Name,
}

/// A byte that is known to move or is unexplained, with the reason it is not
/// named. Volatile timers and vendor scratch bytes live here instead of in
/// `settings`, so drift never reports them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoreRule {
    pub store: Name,
    pub offset: u16,
    pub size: u8,
    pub reason: String,
}

/// One varstore in the map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreSpec {
    pub name: Name,
    pub guid: Guid,
    pub size: u32,
}

/// A complete map for one DMI product at one BIOS version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BiosSettingsMap {
    pub product: DmiProduct,
    pub bios_version: BiosVersion,
    pub stores: Vec<StoreSpec>,
    pub settings: Vec<SettingSpec>,
    pub ignore: Vec<IgnoreRule>,
}

impl BiosSettingsMap {
    /// Validates structural invariants: every setting and ignore rule points
    /// at a store in this map, ranges stay inside their store, names are
    /// unique, every setting lists at least one verified version, and ignore
    /// rules never overlap a named setting.
    pub fn try_new(
        product: DmiProduct,
        bios_version: BiosVersion,
        stores: Vec<StoreSpec>,
        settings: Vec<SettingSpec>,
        ignore: Vec<IgnoreRule>,
    ) -> Result<Self, BiosMapError> {
        let store_sizes: BTreeSet<Name> = stores.iter().map(|s| s.name.clone()).collect();
        let size_of = |store: &Name| -> u32 {
            stores
                .iter()
                .find(|s| s.name == *store)
                .map(|s| s.size)
                .unwrap_or(0)
        };
        let mut seen_names = BTreeSet::new();
        for setting in &settings {
            let name = setting.name.as_str();
            if !store_sizes.contains(&setting.store) {
                return Err(BiosMapError::UnknownStore {
                    setting: name.to_owned(),
                    store: setting.store.to_string(),
                });
            }
            let end = u32::from(setting.offset) + u32::from(setting.size.byte_len());
            if end > size_of(&setting.store) {
                return Err(BiosMapError::OffsetOutsideStore {
                    setting: name.to_owned(),
                    store: setting.store.to_string(),
                    offset: setting.offset,
                    size: setting.size.byte_len(),
                    store_size: size_of(&setting.store),
                });
            }
            if setting.verified_on.is_empty() {
                return Err(BiosMapError::EmptyVerifiedOn {
                    setting: name.to_owned(),
                });
            }
            if !seen_names.insert(setting.name.clone()) {
                return Err(BiosMapError::DuplicateSetting {
                    setting: name.to_owned(),
                });
            }
        }
        for rule in &ignore {
            if !store_sizes.contains(&rule.store) {
                return Err(BiosMapError::UnknownIgnoreStore {
                    store: rule.store.to_string(),
                    offset: rule.offset,
                });
            }
            let overlaps_setting = settings.iter().any(|setting| {
                setting.store == rule.store
                    && setting.offset < rule.offset + u16::from(rule.size)
                    && rule.offset < setting.offset + u16::from(setting.size.byte_len())
            });
            if overlaps_setting {
                return Err(BiosMapError::IgnoreOverlapsSetting {
                    store: rule.store.to_string(),
                    offset: rule.offset,
                });
            }
        }
        Ok(Self {
            product,
            bios_version,
            stores,
            settings,
            ignore,
        })
    }

    pub fn store(&self, name: &Name) -> Option<&StoreSpec> {
        self.stores.iter().find(|s| &s.name == name)
    }
}
