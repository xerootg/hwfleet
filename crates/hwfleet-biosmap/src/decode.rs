//! Decoding varstore payloads through a map, against the running BIOS.

use hwfleet_model::{BiosVersion, Name, Tristate};

use crate::map::BiosSettingsMap;

/// Reads one varstore through a map, for one running BIOS version.
#[derive(Debug)]
pub struct StoreDecoder<'a> {
    map: &'a BiosSettingsMap,
    running: &'a BiosVersion,
}

/// A store as decoded: readable stores carry named values; anything else is
/// unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedStore {
    pub store: Name,
    /// The payload was present and matched the mapped store size.
    pub readable: Tristate,
    pub settings: Vec<NamedSetting>,
    /// Bytes not covered by settings verified on the running BIOS (ignoring
    /// mapped and ignore-listed bytes).
    pub unmapped_bytes: u32,
}

/// One named setting read from the payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedSetting {
    pub name: Name,
    pub offset: u16,
    pub size: u8,
    /// `None` when the store was unreadable.
    pub value: Option<u64>,
    /// The matching option meaning, when the value encodes one.
    pub meaning: Option<Name>,
    /// Whether this exact value equals the map's documented default.
    pub at_default: Tristate,
}

impl<'a> StoreDecoder<'a> {
    pub fn new(map: &'a BiosSettingsMap, running: &'a BiosVersion) -> Self {
        Self { map, running }
    }

    /// Settings are named only on BIOS versions they were cross-checked on.
    pub fn is_verified(&self, setting_offset: usize) -> bool {
        self.map
            .settings
            .get(setting_offset)
            .is_some_and(|setting| setting.verified_on.iter().any(|v| v == self.running))
    }

    /// Decodes one store payload. `payload` is `None` when the variable was
    /// absent; a size mismatch marks the store unreadable.
    pub fn decode_store(&self, store: &Name, payload: Option<&[u8]>) -> DecodedStore {
        let spec = self.map.store(store);
        let (readable, payload) = match (spec, payload) {
            (Some(spec), Some(bytes)) => (bytes.len() as u32 == spec.size, Some(bytes)),
            _ => (false, None),
        };
        let mut settings = Vec::new();
        if let Some(bytes) = payload.filter(|_| readable) {
            for (index, setting) in self.map.settings.iter().enumerate() {
                if &setting.store != store || !self.is_verified(index) {
                    continue;
                }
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
                    value: Some(value),
                    meaning,
                    at_default,
                });
            }
        }
        DecodedStore {
            store: store.clone(),
            readable: Tristate::from_bool(readable),
            settings,
            unmapped_bytes: self.unmapped_bytes(store),
        }
    }

    /// Bytes of one store not covered by settings verified on the running
    /// BIOS or by ignore rules. When the store is not in the map, the count
    /// is zero: nothing is known about it.
    pub fn unmapped_bytes(&self, store: &Name) -> u32 {
        let Some(spec) = self.map.store(store) else {
            return 0;
        };
        let mut covered = vec![false; spec.size as usize];
        for (index, setting) in self.map.settings.iter().enumerate() {
            if &setting.store != store || !self.is_verified(index) {
                continue;
            }
            let start = setting.offset as usize;
            let end = (start + setting.size.byte_len() as usize).min(covered.len());
            for cell in covered.iter_mut().take(end).skip(start) {
                *cell = true;
            }
        }
        for rule in &self.map.ignore {
            if &rule.store != store {
                continue;
            }
            let start = rule.offset as usize;
            let end = (start + rule.size as usize).min(covered.len());
            for cell in covered.iter_mut().take(end).skip(start) {
                *cell = true;
            }
        }
        covered.iter().filter(|seen| !**seen).count() as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::map::{SettingOption, SettingSize, SettingSpec, StoreSpec};
    use hwfleet_model::{BiosVersion, DmiProduct, Name};

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    const SETUP_GUID: &str = "ec87d643-eba4-4bb5-a1e5-3f3e36b20da9";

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
        let enabled_disabled = vec![
            SettingOption {
                value: 0,
                meaning: Name::try_new("Disabled")?,
            },
            SettingOption {
                value: 1,
                meaning: Name::try_new("Enabled")?,
            },
        ];
        let settings = vec![
            SettingSpec {
                name: Name::try_new("m2-slot-1")?,
                store: store.clone(),
                offset: 1,
                size: SettingSize::Byte,
                options: enabled_disabled.clone(),
                default: Some(1),
                verified_on: vec![on_0025.clone()],
                volatile: false,
                hidden: false,
                denied: false,
            },
            SettingSpec {
                name: Name::try_new("pcie-aspm")?,
                store: store.clone(),
                offset: 4,
                size: SettingSize::Byte,
                options: enabled_disabled,
                default: Some(1),
                verified_on: vec![on_0025.clone()],
                volatile: false,
                hidden: false,
                denied: false,
            },
            SettingSpec {
                name: Name::try_new("future-knob")?,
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
        let ignore = vec![crate::map::IgnoreRule {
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
    fn decodes_only_verified_settings() -> TestResult<()> {
        let map = test_map()?;
        let running = BiosVersion::try_new("0025")?;
        let decoder = StoreDecoder::new(&map, &running);
        let mut payload = [0u8; 16];
        payload[1] = 1;
        payload[4] = 0;
        let decoded = decoder.decode_store(&Name::try_new("Setup")?, Some(&payload));
        assert_eq!(decoded.readable, Tristate::True);
        let names: Vec<&str> = decoded.settings.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["m2-slot-1", "pcie-aspm"]);
        let first = &decoded.settings[0];
        assert_eq!(first.value, Some(1));
        assert_eq!(first.meaning.as_ref().map(|m| m.as_str()), Some("Enabled"));
        assert_eq!(first.at_default, Tristate::True);
        Ok(())
    }

    #[test]
    fn unverified_settings_stay_unmapped_bytes() -> TestResult<()> {
        let map = test_map()?;
        let running = BiosVersion::try_new("0025")?;
        let decoder = StoreDecoder::new(&map, &running);
        let payload = [0u8; 16];
        let decoded = decoder.decode_store(&Name::try_new("Setup")?, Some(&payload));
        // future-knob (verified only on 0033) must not appear.
        assert!(
            !decoded
                .settings
                .iter()
                .any(|s| s.name.as_str() == "future-knob")
        );
        // Covered: 2 verified settings (1+1) + 1 ignored byte = 3 of 16.
        assert_eq!(decoded.unmapped_bytes, 13);
        Ok(())
    }

    #[test]
    fn missing_payload_is_unreadable_never_clean() -> TestResult<()> {
        let map = test_map()?;
        let running = BiosVersion::try_new("0025")?;
        let decoder = StoreDecoder::new(&map, &running);
        let decoded = decoder.decode_store(&Name::try_new("Setup")?, None);
        assert_eq!(decoded.readable, Tristate::False);
        assert!(decoded.settings.is_empty());
        Ok(())
    }

    #[test]
    fn size_mismatch_is_unreadable() -> TestResult<()> {
        let map = test_map()?;
        let running = BiosVersion::try_new("0025")?;
        let decoder = StoreDecoder::new(&map, &running);
        let decoded = decoder.decode_store(&Name::try_new("Setup")?, Some(&[0u8; 8]));
        assert_eq!(decoded.readable, Tristate::False);
        Ok(())
    }
}
