//! Decoding varstore payloads through a map, against the running BIOS.

use hwfleet_model::{BiosVersion, Label, Name, Tristate};

use crate::map::{BiosSettingsMap, SettingSpec};

/// A store as decoded: either readable, with named settings and an unmapped
/// byte count, or unreadable for a stated reason. Unreadable is never clean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreRead {
    Readable {
        settings: Vec<NamedSetting>,
        unmapped_bytes: u32,
    },
    Unreadable(StoreUnreadable),
}

/// Why a store could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreUnreadable {
    /// The variable was absent.
    Absent,
    /// The variable exists but its size differs from the mapped store size.
    SizeMismatch { expected: u32, actual: usize },
    /// The map has no store by this name.
    NotInMap,
}

/// One store as decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedStore {
    pub store: Name,
    pub read: StoreRead,
}

impl DecodedStore {
    pub fn readable(&self) -> bool {
        matches!(self.read, StoreRead::Readable { .. })
    }

    /// Named settings; empty when the store was unreadable.
    pub fn settings(&self) -> &[NamedSetting] {
        match &self.read {
            StoreRead::Readable { settings, .. } => settings,
            StoreRead::Unreadable(_) => &[],
        }
    }

    /// Bytes not covered by settings verified on the running BIOS plus
    /// ignore rules. `None` when the store was unreadable: no byte count
    /// claims coverage over data that was never read.
    pub fn unmapped_bytes(&self) -> Option<u32> {
        match &self.read {
            StoreRead::Readable { unmapped_bytes, .. } => Some(*unmapped_bytes),
            StoreRead::Unreadable(_) => None,
        }
    }

    /// Why the store was unreadable, when it was.
    pub fn unreadable(&self) -> Option<&StoreUnreadable> {
        match &self.read {
            StoreRead::Readable { .. } => None,
            StoreRead::Unreadable(reason) => Some(reason),
        }
    }
}

/// One named setting read from a readable payload. The spec's policy flags
/// travel with the value so drift can honour them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedSetting {
    pub name: Name,
    pub offset: u16,
    pub size: u8,
    pub value: u64,
    /// The matching option meaning, when the value encodes one.
    pub meaning: Option<Label>,
    /// Whether this exact value equals the map's documented default.
    pub at_default: Tristate,
    /// The byte changes on its own; drift must not report it.
    pub volatile: bool,
    /// Present in the vendor UI but not maintained; informational.
    pub hidden: bool,
    /// Writing this value is refused by policy.
    pub denied: bool,
}

/// Reads varstores through a map, for one running BIOS version. Build one
/// through [`BiosSettingsMap::decoder`](crate::map::BiosSettingsMap::decoder),
/// which refuses a BIOS the map does not target.
#[derive(Debug)]
pub struct StoreDecoder<'map, 'run> {
    pub(crate) map: &'map BiosSettingsMap,
    pub(crate) running: &'run BiosVersion,
}

impl<'map, 'run> StoreDecoder<'map, 'run> {
    /// The BIOS version this decoder names settings for.
    pub fn running(&self) -> &BiosVersion {
        self.running
    }

    /// A setting is named only on BIOS versions it was cross-checked on.
    pub(crate) fn is_verified(&self, setting: &SettingSpec) -> bool {
        setting
            .verified_on
            .iter()
            .any(|version| version == self.running)
    }

    /// Decodes one store payload. `payload` is `None` when the variable was
    /// absent; a size mismatch marks the store unreadable with its reason
    /// instead of collapsing into a blanket "unknown".
    pub fn decode_store(&self, store: &Name, payload: Option<&[u8]>) -> DecodedStore {
        let Some(spec) = self.map.store(store) else {
            return DecodedStore {
                store: store.clone(),
                read: StoreRead::Unreadable(StoreUnreadable::NotInMap),
            };
        };
        let Some(bytes) = payload else {
            return DecodedStore {
                store: store.clone(),
                read: StoreRead::Unreadable(StoreUnreadable::Absent),
            };
        };
        let expected = spec.size;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != u64::from(expected) {
            return DecodedStore {
                store: store.clone(),
                read: StoreRead::Unreadable(StoreUnreadable::SizeMismatch {
                    expected,
                    actual: bytes.len(),
                }),
            };
        }
        let mut settings = Vec::new();
        for setting in self
            .map
            .settings()
            .iter()
            .filter(|setting| &setting.store == store && self.is_verified(setting))
        {
            let len = setting.size.byte_len() as usize;
            let start = setting.offset as usize;
            if start + len > bytes.len() {
                continue;
            }
            let mut word = [0u8; 8];
            word[..len].copy_from_slice(&bytes[start..start + len]);
            let value = u64::from_le_bytes(word);
            let meaning = setting
                .options
                .iter()
                .find(|option| option.value == value)
                .map(|option| option.meaning.clone());
            let at_default = match setting.default {
                Some(default) => Tristate::from_bool(default == value),
                None => Tristate::Unknown,
            };
            settings.push(NamedSetting {
                name: setting.name.clone(),
                offset: setting.offset,
                size: setting.size.byte_len(),
                value,
                meaning,
                at_default,
                volatile: setting.volatile,
                hidden: setting.hidden,
                denied: setting.denied,
            });
        }
        DecodedStore {
            store: store.clone(),
            read: StoreRead::Readable {
                unmapped_bytes: self.unmapped_bytes(store).unwrap_or(0),
                settings,
            },
        }
    }

    /// Bytes of one mapped store not covered by settings verified on the
    /// running BIOS or by ignore rules. `None` when the store is not in the
    /// map: nothing is known about it.
    pub fn unmapped_bytes(&self, store: &Name) -> Option<u32> {
        let spec = self.map.store(store)?;
        let mut covered = vec![false; spec.size as usize];
        for setting in self
            .map
            .settings()
            .iter()
            .filter(|setting| &setting.store == store && self.is_verified(setting))
        {
            let start = setting.offset as usize;
            let end = (start + setting.size.byte_len() as usize).min(covered.len());
            for cell in covered.iter_mut().take(end).skip(start) {
                *cell = true;
            }
        }
        for rule in self.map.ignore().iter().filter(|rule| &rule.store == store) {
            let start = rule.offset as usize;
            let end = (start + rule.size as usize).min(covered.len());
            for cell in covered.iter_mut().take(end).skip(start) {
                *cell = true;
            }
        }
        Some(covered.iter().filter(|seen| !**seen).count() as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::BiosMapError;
    use crate::map::{IgnoreRule, SettingOption, SettingSize, SettingSpec, StoreSpec};
    use hwfleet_model::{BiosVersion, DmiProduct};

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    const SETUP_GUID: &str = "ec87d643-eba4-4bb5-a1e5-3f3e36b20da9";

    fn option(value: u64, meaning: &str) -> TestResult<SettingOption> {
        Ok(SettingOption {
            value,
            meaning: Label::try_new(meaning)?,
        })
    }

    fn test_map() -> TestResult<BiosSettingsMap> {
        let store = Name::try_new("Setup")?;
        let on_0025 = BiosVersion::try_new("0025")?;
        let on_0033 = BiosVersion::try_new("0033")?;
        let product = DmiProduct::try_new("node-a")?;
        let spec = StoreSpec {
            name: store.clone(),
            guid: SETUP_GUID.parse()?,
            size: 16,
        };
        let settings = vec![
            SettingSpec {
                name: Name::try_new("m2-slot-1")?,
                store: store.clone(),
                offset: 1,
                size: SettingSize::Byte,
                options: vec![option(0, "Disabled")?, option(1, "Enabled")?],
                default: Some(1),
                verified_on: vec![on_0025.clone()],
                volatile: false,
                hidden: false,
                denied: false,
            },
            SettingSpec {
                name: Name::try_new("scratch-counter")?,
                store: store.clone(),
                offset: 2,
                size: SettingSize::Byte,
                options: Vec::new(),
                default: None,
                verified_on: vec![on_0025.clone()],
                volatile: true,
                hidden: false,
                denied: false,
            },
            SettingSpec {
                name: Name::try_new("pcie-aspm")?,
                store: store.clone(),
                offset: 4,
                size: SettingSize::Byte,
                options: vec![option(0, "Disabled")?, option(1, "Enabled")?],
                default: Some(1),
                verified_on: vec![on_0025.clone()],
                volatile: false,
                hidden: false,
                denied: false,
            },
            SettingSpec {
                name: Name::try_new("cross-checked-on-0033-only")?,
                store: store.clone(),
                offset: 8,
                size: SettingSize::Byte,
                options: Vec::new(),
                default: None,
                verified_on: vec![on_0033],
                volatile: false,
                hidden: false,
                denied: false,
            },
        ];
        let ignore = vec![IgnoreRule {
            store: store.clone(),
            offset: 12,
            size: 1,
            reason: "vendor scratch byte, changes at runtime".to_owned(),
        }];
        Ok(BiosSettingsMap::try_new(
            product,
            on_0025,
            vec![spec],
            settings,
            ignore,
        )?)
    }

    #[test]
    fn decodes_only_verified_settings_and_carries_flags() -> TestResult<()> {
        let map = test_map()?;
        let running = BiosVersion::try_new("0025")?;
        let product = DmiProduct::try_new("node-a")?;
        let decoder = map.decoder(&product, &running)?;
        let mut payload = [0u8; 16];
        payload[1] = 1;
        payload[4] = 0;
        let decoded = decoder.decode_store(&Name::try_new("Setup")?, Some(&payload));
        let StoreRead::Readable {
            settings,
            unmapped_bytes,
        } = decoded.read
        else {
            return Err("store should decode as readable".into());
        };
        let names: Vec<&str> = settings.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["m2-slot-1", "scratch-counter", "pcie-aspm"]);
        let first = &settings[0];
        assert_eq!(first.value, 1);
        assert_eq!(first.meaning.as_ref().map(|m| m.as_str()), Some("Enabled"));
        assert_eq!(first.at_default, Tristate::True);
        assert!(settings[1].volatile);
        // Covered: 3 verified settings (1+1+1) + 1 ignored byte = 4 of 16.
        assert_eq!(unmapped_bytes, 12);
        Ok(())
    }

    #[test]
    fn unverified_settings_stay_unmapped_bytes() -> TestResult<()> {
        let map = test_map()?;
        let running = BiosVersion::try_new("0025")?;
        let product = DmiProduct::try_new("node-a")?;
        let decoder = map.decoder(&product, &running)?;
        let payload = [0u8; 16];
        let decoded = decoder.decode_store(&Name::try_new("Setup")?, Some(&payload));
        // The 0033-only setting must not appear on a 0025 machine.
        assert!(
            !decoded
                .settings()
                .iter()
                .any(|s| s.name.as_str() == "cross-checked-on-0033-only")
        );
        assert_eq!(decoded.unmapped_bytes(), Some(12));
        Ok(())
    }

    #[test]
    fn unreadable_stores_state_their_reason() -> TestResult<()> {
        let map = test_map()?;
        let running = BiosVersion::try_new("0025")?;
        let product = DmiProduct::try_new("node-a")?;
        let decoder = map.decoder(&product, &running)?;
        let store = Name::try_new("Setup")?;
        let decoded = decoder.decode_store(&store, None);
        assert_eq!(decoded.unreadable(), Some(&StoreUnreadable::Absent));
        assert_eq!(decoded.unmapped_bytes(), None);
        let decoded = decoder.decode_store(&store, Some(&[0u8; 8]));
        assert_eq!(
            decoded.unreadable(),
            Some(&StoreUnreadable::SizeMismatch {
                expected: 16,
                actual: 8
            })
        );
        Ok(())
    }

    #[test]
    fn store_not_in_map_is_not_in_map_never_clean() -> TestResult<()> {
        let map = test_map()?;
        let running = BiosVersion::try_new("0025")?;
        let product = DmiProduct::try_new("node-a")?;
        let decoder = map.decoder(&product, &running)?;
        let decoded = decoder.decode_store(&Name::try_new("AbsentStore")?, Some(&[0u8; 4]));
        assert_eq!(decoded.unreadable(), Some(&StoreUnreadable::NotInMap));
        assert_eq!(decoded.unmapped_bytes(), None);
        Ok(())
    }

    #[test]
    fn decoder_refuses_a_bios_the_map_does_not_target() -> TestResult<()> {
        let map = test_map()?;
        let product = DmiProduct::try_new("node-a")?;
        let wrong = BiosVersion::try_new("0033")?;
        let error = match map.decoder(&product, &wrong) {
            Ok(_) => return Err("mismatched BIOS must be refused".into()),
            Err(error) => error,
        };
        assert!(matches!(error, BiosMapError::MapVersionMismatch { .. }));
        Ok(())
    }

    #[test]
    fn decoder_refuses_another_product() -> TestResult<()> {
        let map = test_map()?;
        let running = BiosVersion::try_new("0025")?;
        let other = DmiProduct::try_new("node-b")?;
        let error = match map.decoder(&other, &running) {
            Ok(_) => return Err("a foreign product must be refused".into()),
            Err(error) => error,
        };
        assert!(matches!(error, BiosMapError::MapProductMismatch { .. }));
        Ok(())
    }

    #[test]
    fn map_rejects_bad_rules_and_duplicate_stores() -> TestResult<()> {
        let on_0025 = BiosVersion::try_new("0025")?;
        let product = DmiProduct::try_new("node-a")?;
        let store = Name::try_new("Setup")?;
        let spec = StoreSpec {
            name: store.clone(),
            guid: SETUP_GUID.parse()?,
            size: 16,
        };
        // Out-of-range ignore rule, checked in u32 so no overflow path.
        let bad = vec![IgnoreRule {
            store: store.clone(),
            offset: 16,
            size: 2,
            reason: "past the end".to_owned(),
        }];
        assert!(
            BiosSettingsMap::try_new(
                product.clone(),
                on_0025.clone(),
                vec![spec.clone()],
                Vec::new(),
                bad
            )
            .is_err()
        );
        // Empty reason.
        let bad = vec![IgnoreRule {
            store: store.clone(),
            offset: 12,
            size: 1,
            reason: "  ".to_owned(),
        }];
        assert!(
            BiosSettingsMap::try_new(
                product.clone(),
                on_0025.clone(),
                vec![spec.clone()],
                Vec::new(),
                bad
            )
            .is_err()
        );
        // Duplicate store name.
        assert!(
            BiosSettingsMap::try_new(
                product.clone(),
                on_0025.clone(),
                vec![spec.clone(), spec.clone()],
                Vec::new(),
                Vec::new()
            )
            .is_err()
        );
        // Store over the width bound.
        let huge = StoreSpec {
            name: store.clone(),
            guid: SETUP_GUID.parse()?,
            size: 65_537,
        };
        assert!(
            BiosSettingsMap::try_new(product, on_0025, vec![huge], Vec::new(), Vec::new()).is_err()
        );
        Ok(())
    }
}
