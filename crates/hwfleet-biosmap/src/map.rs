//! The map type: which varstore bytes have names, on which BIOS versions.
//!
//! A map targets one DMI product at one exact BIOS version. Its fields are
//! private and validated at construction: consumers can read the map but
//! cannot push a setting, move an offset, or clear the ignore list after the
//! checks have run. The decoder obtained through
//! [`BiosSettingsMap::decoder`] refuses a running BIOS the map does not
//! target; per-setting `verified_on` then decides which of the map's named
//! settings decode on that BIOS.
//!
//! Varstore width is bounded (`MAX_STORE_SIZE`): real setup varstores are a
//! few KiB and efivarfs variables max out well below the bound, and the
//! bound keeps every offset calculation far inside `u32`.

use std::collections::BTreeSet;

use hwfleet_model::{BiosVersion, DmiProduct, Guid, Name};

use crate::decode::StoreDecoder;
use crate::error::BiosMapError;

/// Upper bound for one mapped varstore, in bytes.
pub const MAX_STORE_SIZE: u32 = 65_536;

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
    /// these versions does the setting decode to a named value. A map targets
    /// one BIOS version; a setting is named only when the running BIOS is in
    /// this list.
    pub verified_on: Vec<BiosVersion>,
    /// The byte changes at runtime by itself (timers, counters); drift must
    /// never report it as a difference.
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
    pub meaning: hwfleet_model::Label,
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
    product: DmiProduct,
    bios_version: BiosVersion,
    stores: Vec<StoreSpec>,
    settings: Vec<SettingSpec>,
    ignore: Vec<IgnoreRule>,
}

impl BiosSettingsMap {
    /// Validates structural invariants: the store width is bounded; store
    /// names and GUIDs are unique; every setting and ignore rule points at a
    /// store in this map and stays inside it (arithmetic in `u32`, so no
    /// overflow path exists); setting names are unique; every setting lists
    /// at least one verified version; every ignore rule carries a reason and
    /// never overlaps a named setting.
    pub fn try_new(
        product: DmiProduct,
        bios_version: BiosVersion,
        stores: Vec<StoreSpec>,
        settings: Vec<SettingSpec>,
        ignore: Vec<IgnoreRule>,
    ) -> Result<Self, BiosMapError> {
        let mut seen_names = BTreeSet::new();
        let mut seen_guids = BTreeSet::new();
        for store in &stores {
            if store.size > MAX_STORE_SIZE {
                return Err(BiosMapError::StoreTooLarge {
                    store: store.name.to_string(),
                    size: store.size,
                    max: MAX_STORE_SIZE,
                });
            }
            if !seen_names.insert(store.name.clone()) {
                return Err(BiosMapError::DuplicateStore {
                    store: store.name.to_string(),
                });
            }
            if !seen_guids.insert(store.guid) {
                return Err(BiosMapError::DuplicateStoreGuid {
                    guid: store.guid.to_string(),
                });
            }
        }
        let store_names: BTreeSet<Name> = stores.iter().map(|s| s.name.clone()).collect();
        let size_of = |store: &Name| -> u32 {
            stores
                .iter()
                .find(|s| &s.name == store)
                .map(|s| s.size)
                .unwrap_or(0)
        };
        let mut seen_settings = BTreeSet::new();
        for setting in &settings {
            let name = setting.name.as_str();
            if !store_names.contains(&setting.store) {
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
            if !seen_settings.insert(setting.name.clone()) {
                return Err(BiosMapError::DuplicateSetting {
                    setting: name.to_owned(),
                });
            }
        }
        for rule in &ignore {
            if !store_names.contains(&rule.store) {
                return Err(BiosMapError::UnknownIgnoreStore {
                    store: rule.store.to_string(),
                    offset: rule.offset,
                });
            }
            let store_size = size_of(&rule.store);
            let end = u32::from(rule.offset) + u32::from(rule.size);
            if end > store_size {
                return Err(BiosMapError::IgnoreOutsideStore {
                    store: rule.store.to_string(),
                    offset: rule.offset,
                    size: rule.size,
                    store_size,
                });
            }
            if rule.reason.trim().is_empty() {
                return Err(BiosMapError::IgnoreEmptyReason {
                    store: rule.store.to_string(),
                    offset: rule.offset,
                });
            }
            let overlaps_setting = settings.iter().any(|setting| {
                setting.store == rule.store
                    && u32::from(setting.offset) < end
                    && u32::from(rule.offset)
                        < u32::from(setting.offset) + u32::from(setting.size.byte_len())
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

    pub fn product(&self) -> &DmiProduct {
        &self.product
    }

    /// The exact BIOS version this map targets.
    pub fn bios_version(&self) -> &BiosVersion {
        &self.bios_version
    }

    pub fn stores(&self) -> &[StoreSpec] {
        &self.stores
    }

    pub fn settings(&self) -> &[SettingSpec] {
        &self.settings
    }

    pub fn ignore(&self) -> &[IgnoreRule] {
        &self.ignore
    }

    pub fn store(&self, name: &Name) -> Option<&StoreSpec> {
        self.stores.iter().find(|s| &s.name == name)
    }

    /// Builds a decoder for a machine of `product` running `running`.
    /// Refuses a product or BIOS this map does not target: a map built from
    /// one machine's variable layout must never name bytes on another.
    pub fn decoder<'s, 'r>(
        &'s self,
        product: &DmiProduct,
        running: &'r BiosVersion,
    ) -> Result<StoreDecoder<'s, 'r>, BiosMapError> {
        if product != &self.product {
            return Err(BiosMapError::MapProductMismatch {
                map_product: self.product.to_string(),
                product: product.to_string(),
            });
        }
        if running != &self.bios_version {
            return Err(BiosMapError::MapVersionMismatch {
                map_version: self.bios_version.to_string(),
                running: running.to_string(),
            });
        }
        Ok(StoreDecoder { map: self, running })
    }
}
