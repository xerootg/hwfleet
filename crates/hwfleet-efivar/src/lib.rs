//! efivarfs reading with an injectable root.
//!
//! Variables are read whole, never in slices: partial reads (`od -j`-style
//! offsets) report stale data on efivarfs. The leading 4-byte attribute word
//! is stripped and checked, the payload size is bounded, and the parsed GUID
//! round-trips the efivarfs file-name form.

#![forbid(unsafe_code)]

mod error;

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use hwfleet_model::Guid;

pub use error::EfivarError;

/// efivarfs attribute flags (UEFI specification, `EFI_VARIABLE_*`).
pub const ATTR_NON_VOLATILE: u32 = 0x0000_0001;
pub const ATTR_BOOTSERVICE: u32 = 0x0000_0002;
pub const ATTR_RUNTIME: u32 = 0x0000_0004;

/// The leading attribute word every efivarfs file carries.
pub const ATTRIBUTE_HEADER_LEN: u64 = 4;

/// Upper bound for a single variable payload. Vendor setup varstores are a
/// few KiB; anything larger is a misread, not a variable.
pub const MAX_PAYLOAD_BYTES: u64 = 1024 * 1024;

/// The `EFI_VARIABLE_*` attribute word of one variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EfivarAttributes(u32);

impl EfivarAttributes {
    pub fn from_u32(value: u32) -> Self {
        Self(value)
    }

    pub fn as_u32(self) -> u32 {
        self.0
    }

    pub fn non_volatile(self) -> bool {
        self.0 & ATTR_NON_VOLATILE != 0
    }

    pub fn boot_service(self) -> bool {
        self.0 & ATTR_BOOTSERVICE != 0
    }

    pub fn runtime_access(self) -> bool {
        self.0 & ATTR_RUNTIME != 0
    }
}

impl fmt::Display for EfivarAttributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<&str> = Vec::new();
        if self.non_volatile() {
            parts.push("NV");
        }
        if self.boot_service() {
            parts.push("BS");
        }
        if self.runtime_access() {
            parts.push("RT");
        }
        if parts.is_empty() {
            f.write_str("0")
        } else {
            f.write_str(&parts.join("+"))
        }
    }
}

/// One variable read whole: attributes plus the payload behind the header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EfivarContent {
    pub attributes: EfivarAttributes,
    payload: Vec<u8>,
}

impl EfivarContent {
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

/// Strips the 4-byte attribute header from raw efivarfs bytes.
///
/// Pure so the header contract is testable without a filesystem: a file
/// shorter than the header, or one whose payload is empty, is an error, not
/// an empty varstore.
pub fn strip_attributes(raw: &[u8]) -> Result<(EfivarAttributes, &[u8]), EfivarError> {
    if raw.len() < ATTRIBUTE_HEADER_LEN as usize {
        return Err(EfivarError::TooShort {
            path: PathBuf::from("<bytes>"),
            len: raw.len() as u64,
        });
    }
    let mut word = [0u8; 4];
    word.copy_from_slice(&raw[..4]);
    let attributes = EfivarAttributes::from_u32(u32::from_le_bytes(word));
    let payload = &raw[4..];
    if payload.is_empty() {
        return Err(EfivarError::EmptyPayload {
            path: PathBuf::from("<bytes>"),
        });
    }
    Ok((attributes, payload))
}

/// Reads one variable whole from `<root>/<Name>-<GUID>`.
pub fn read(root: &Path, name: &str, guid: &Guid) -> Result<EfivarContent, EfivarError> {
    let path = variable_path(root, name, guid);
    read_file(&path)
}

/// Reads one variable by its efivarfs file path.
pub fn read_file(path: &Path) -> Result<EfivarContent, EfivarError> {
    let metadata = fs::metadata(path).map_err(|source| EfivarError::Io {
        path: path.to_owned(),
        source,
    })?;
    if metadata.len() < ATTRIBUTE_HEADER_LEN {
        return Err(EfivarError::TooShort {
            path: path.to_owned(),
            len: metadata.len(),
        });
    }
    if metadata.len() - ATTRIBUTE_HEADER_LEN > MAX_PAYLOAD_BYTES {
        return Err(EfivarError::TooLarge {
            path: path.to_owned(),
            max: MAX_PAYLOAD_BYTES,
        });
    }
    let raw = fs::read(path).map_err(|source| EfivarError::Io {
        path: path.to_owned(),
        source,
    })?;
    let (attributes, payload) = strip_attributes(&raw).map_err(|mut err| {
        if let EfivarError::TooShort {
            path: ref mut p, ..
        } = err
        {
            *p = path.to_owned();
        } else if let EfivarError::EmptyPayload { path: ref mut p } = err {
            *p = path.to_owned();
        }
        err
    })?;
    Ok(EfivarContent {
        attributes,
        payload: payload.to_vec(),
    })
}

/// Lists the variables under `root` as `(name, GUID)` pairs, parsed from the
/// `Name-GUID` file names. Unparsable names are skipped: efivarfs carries
/// test/quirk entries with nonstandard names.
pub fn list(root: &Path) -> Result<Vec<(String, Guid)>, EfivarError> {
    let entries = fs::read_dir(root).map_err(|source| EfivarError::Io {
        path: root.to_owned(),
        source,
    })?;
    let mut variables = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        if let Some(variable) = parse_variable_name(&file_name) {
            variables.push(variable);
        }
    }
    variables.sort();
    Ok(variables)
}

/// Parses an efivarfs file name into `(name, GUID)`. The GUID is the final
/// 36 characters; the name is everything before the separating dash and may
/// itself contain dashes.
pub fn parse_variable_name(file_name: &str) -> Option<(String, Guid)> {
    if file_name.len() <= 36 {
        return None;
    }
    let (name, guid_text) = file_name.split_at(file_name.len() - 36);
    let guid = Guid::parse(guid_text).ok()?;
    Some((name.strip_suffix('-')?.to_owned(), guid))
}

/// The efivarfs path for one variable.
pub fn variable_path(root: &Path, name: &str, guid: &Guid) -> PathBuf {
    root.join(format!("{name}-{guid}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn header_is_stripped_and_attributes_decoded() -> TestResult {
        let raw = [1u8, 0, 0, 0, 0xde, 0xad];
        let (attributes, payload) = strip_attributes(&raw)?;
        assert!(attributes.non_volatile());
        assert!(!attributes.boot_service());
        assert_eq!(payload, &[0xde, 0xad]);
        assert_eq!(attributes.to_string(), "NV");
        Ok(())
    }

    #[test]
    fn short_and_empty_inputs_are_errors_not_clean() {
        assert!(strip_attributes(&[1, 0, 0]).is_err());
        assert!(strip_attributes(&[1, 0, 0, 0]).is_err());
    }

    #[test]
    fn read_round_trips_whole_file() -> TestResult {
        let root = tempfile::tempdir()?;
        let guid: Guid = "ec87d643-eba4-4bb5-a1e5-3f3e36b20da9".parse()?;
        let path = root.path().join(format!("Setup-{guid}"));
        fs::write(&path, [7u8, 0, 0, 0, 1, 2, 3])?;
        let content = read(root.path(), "Setup", &guid)?;
        assert_eq!(content.payload(), &[1, 2, 3]);
        assert_eq!(content.attributes.as_u32(), 7);
        Ok(())
    }

    #[test]
    fn rejects_short_file_and_empty_payload() -> TestResult {
        let root = tempfile::tempdir()?;
        let guid: Guid = "ec87d643-eba4-4bb5-a1e5-3f3e36b20da9".parse()?;
        fs::write(root.path().join(format!("Short-{guid}")), [1u8, 0])?;
        fs::write(root.path().join(format!("Empty-{guid}")), [1u8, 0, 0, 0])?;
        assert!(matches!(
            read(root.path(), "Short", &guid),
            Err(EfivarError::TooShort { .. })
        ));
        assert!(matches!(
            read(root.path(), "Empty", &guid),
            Err(EfivarError::EmptyPayload { .. })
        ));
        Ok(())
    }

    #[test]
    fn lists_and_parses_names_with_dashes() -> TestResult {
        let root = tempfile::tempdir()?;
        let setup: Guid = "ec87d643-eba4-4bb5-a1e5-3f3e36b20da9".parse()?;
        let mok: Guid = "4570b7f1-add8-4b7d-ae7f-6f3e4b2a1d05".parse()?;
        fs::write(
            root.path().join(format!("Setup-{setup}")),
            [1u8, 0, 0, 0, 9],
        )?;
        fs::write(
            root.path().join(format!("Some-Name-{mok}")),
            [1u8, 0, 0, 0, 9],
        )?;
        fs::write(root.path().join("not-a-variable"), [1u8, 0, 0, 0, 9])?;
        let variables = list(root.path())?;
        assert_eq!(variables.len(), 2);
        assert_eq!(variables[0].0, "Setup");
        assert_eq!(variables[1].0, "Some-Name");
        assert_eq!(variables[1].1, mok);
        Ok(())
    }

    #[test]
    fn missing_variable_is_io_error() -> TestResult {
        let root = tempfile::tempdir()?;
        let guid: Guid = "ec87d643-eba4-4bb5-a1e5-3f3e36b20da9".parse()?;
        assert!(matches!(
            read(root.path(), "Absent", &guid),
            Err(EfivarError::Io { .. })
        ));
        Ok(())
    }
}
