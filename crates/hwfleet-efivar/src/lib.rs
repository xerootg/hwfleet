//! efivarfs reading with an injectable root.
//!
//! Variables are read whole, never in slices: partial reads (`od -j`-style
//! offsets) report stale data on efivarfs. The leading 4-byte attribute word
//! is stripped and checked, the payload size is bounded, and the parsed GUID
//! round-trips the efivarfs file-name form. Names arrive from firmware and
//! are arbitrary byte sequences in principle, so nothing here may panic on
//! an unusual name; unparsable names are reported, not silently dropped.

#![forbid(unsafe_code)]

mod error;

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use hwfleet_model::Guid;

pub use error::{EfivarError, HeaderError};

/// efivarfs attribute flags (UEFI `EFI_VARIABLE_*`).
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
        match parts.is_empty() {
            true if self.0 == 0 => f.write_str("0"),
            true => write!(f, "0x{:x}", self.0),
            false => f.write_str(&parts.join("+")),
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
/// an empty varstore. Errors here carry no path; the filesystem layer wraps
/// them with one.
pub fn strip_attributes(raw: &[u8]) -> Result<(EfivarAttributes, &[u8]), HeaderError> {
    if raw.len() < ATTRIBUTE_HEADER_LEN as usize {
        return Err(HeaderError::TooShort { len: raw.len() });
    }
    let mut word = [0u8; 4];
    word.copy_from_slice(&raw[..4]);
    let attributes = EfivarAttributes::from_u32(u32::from_le_bytes(word));
    let payload = &raw[4..];
    if payload.is_empty() {
        return Err(HeaderError::EmptyPayload);
    }
    Ok((attributes, payload))
}

/// Reads one variable whole from `<root>/<Name>-<GUID>`.
pub fn read(root: &Path, name: &str, guid: &Guid) -> Result<EfivarContent, EfivarError> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err(EfivarError::InvalidName {
            name: name.to_owned(),
        });
    }
    read_file(&variable_path(root, name, guid))
}

/// Reads one variable by its efivarfs file path. The read itself is bounded
/// by a size check on the directory listing first — a file that claims to be
/// huge is refused before any allocation — and every bound is re-checked on
/// the bytes actually read, because efivarfs entries can change underneath.
pub fn read_file(path: &Path) -> Result<EfivarContent, EfivarError> {
    let declared = fs::metadata(path).map_err(|source| EfivarError::Io {
        path: path.to_owned(),
        source,
    })?;
    if declared.len() < ATTRIBUTE_HEADER_LEN {
        return Err(EfivarError::TooShort {
            path: path.to_owned(),
            len: declared.len(),
        });
    }
    if declared.len() - ATTRIBUTE_HEADER_LEN > MAX_PAYLOAD_BYTES {
        return Err(EfivarError::TooLarge {
            path: path.to_owned(),
            max: MAX_PAYLOAD_BYTES,
        });
    }
    let raw = fs::read(path).map_err(|source| EfivarError::Io {
        path: path.to_owned(),
        source,
    })?;
    if raw.len() < ATTRIBUTE_HEADER_LEN as usize {
        return Err(EfivarError::TooShort {
            path: path.to_owned(),
            len: raw.len() as u64,
        });
    }
    if raw.len() as u64 - ATTRIBUTE_HEADER_LEN > MAX_PAYLOAD_BYTES {
        return Err(EfivarError::TooLarge {
            path: path.to_owned(),
            max: MAX_PAYLOAD_BYTES,
        });
    }
    let (attributes, payload) = strip_attributes(&raw).map_err(|err| match err {
        HeaderError::TooShort { len } => EfivarError::TooShort {
            path: path.to_owned(),
            len: len as u64,
        },
        HeaderError::EmptyPayload => EfivarError::EmptyPayload {
            path: path.to_owned(),
        },
    })?;
    Ok(EfivarContent {
        attributes,
        payload: payload.to_vec(),
    })
}

/// The result of listing one efivarfs directory. `unparsable` holds the
/// names that did not parse as `Name-GUID`, so a caller can report an
/// inventory that is knowingly partial instead of silently complete.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VariableListing {
    pub variables: Vec<(String, Guid)>,
    pub unparsable: Vec<String>,
}

/// Lists the variables under `root` from the `Name-GUID` file names.
pub fn list(root: &Path) -> Result<VariableListing, EfivarError> {
    let entries = fs::read_dir(root).map_err(|source| EfivarError::Io {
        path: root.to_owned(),
        source,
    })?;
    let mut listing = VariableListing::default();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        match parse_variable_name(&file_name) {
            Some(variable) => listing.variables.push(variable),
            None => listing.unparsable.push(file_name.into_owned()),
        }
    }
    listing.variables.sort();
    listing.unparsable.sort();
    Ok(listing)
}

/// Parses an efivarfs file name into `(name, GUID)`. The GUID is the final
/// 36 characters; the name is everything before the separating dash and may
/// itself contain dashes. Names are not guaranteed to be ASCII or to sit on
/// char boundaries, so every slice is boundary-checked and unparsable input
/// yields `None`, never a panic.
pub fn parse_variable_name(file_name: &str) -> Option<(String, Guid)> {
    if file_name.len() <= 36 {
        return None;
    }
    let split = file_name.len() - 36;
    let name = file_name.get(..split)?;
    let guid_text = file_name.get(split..)?;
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
        assert!(matches!(
            strip_attributes(&[1, 0, 0]),
            Err(HeaderError::TooShort { len: 3 })
        ));
        assert!(matches!(
            strip_attributes(&[1, 0, 0, 0]),
            Err(HeaderError::EmptyPayload)
        ));
    }

    #[test]
    fn unknown_attribute_bits_are_not_silently_zero() {
        assert_eq!(EfivarAttributes::from_u32(0).to_string(), "0");
        assert_eq!(EfivarAttributes::from_u32(0x20).to_string(), "0x20");
        assert_eq!(
            EfivarAttributes::from_u32(ATTR_NON_VOLATILE | ATTR_RUNTIME).to_string(),
            "NV+RT"
        );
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
    fn oversize_payload_is_refused() -> TestResult {
        let root = tempfile::tempdir()?;
        let guid: Guid = "ec87d643-eba4-4bb5-a1e5-3f3e36b20da9".parse()?;
        let path = root.path().join(format!("Huge-{guid}"));
        let mut raw = vec![1u8, 0, 0, 0];
        raw.resize(4 + MAX_PAYLOAD_BYTES as usize + 1, 0);
        fs::write(&path, &raw)?;
        assert!(matches!(
            read_file(&path),
            Err(EfivarError::TooLarge { .. })
        ));
        Ok(())
    }

    #[test]
    fn rejects_names_that_leave_the_root() -> TestResult {
        let root = tempfile::tempdir()?;
        let guid: Guid = "ec87d643-eba4-4bb5-a1e5-3f3e36b20da9".parse()?;
        assert!(matches!(
            read(root.path(), "../escape", &guid),
            Err(EfivarError::InvalidName { .. })
        ));
        assert!(matches!(
            read(root.path(), "", &guid),
            Err(EfivarError::InvalidName { .. })
        ));
        Ok(())
    }

    #[test]
    fn lists_and_reports_unparsable_names() -> TestResult {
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
        let listing = list(root.path())?;
        assert_eq!(listing.variables.len(), 2);
        assert_eq!(listing.variables[0].0, "Setup");
        assert_eq!(listing.variables[1].0, "Some-Name");
        assert_eq!(listing.variables[1].1, mok);
        assert_eq!(listing.unparsable, vec!["not-a-variable".to_owned()]);
        Ok(())
    }

    #[test]
    fn parse_survives_names_off_char_boundaries() {
        // 1 + 2 + 35 bytes: the split index (len - 36) lands inside the
        // two-byte 'é', where slicing would panic.
        let tricky = "a\u{e9}xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
        assert_eq!(tricky.len(), 38);
        assert!(parse_variable_name(tricky).is_none());
        // A correct ASCII name still parses, and dashes inside names survive.
        let guid_text = "ec87d643-eba4-4bb5-a1e5-3f3e36b20da9";
        let named = format!("Some-Name-{guid_text}");
        let parsed = parse_variable_name(&named);
        assert_eq!(
            parsed,
            Some((
                "Some-Name".to_owned(),
                guid_text
                    .parse()
                    .unwrap_or_else(|_| Guid::from_bytes([0; 16]))
            ))
        );
        assert!(parse_variable_name("short").is_none());
    }

    #[test]
    fn fake_host_variables_read_through_the_real_reader() -> TestResult {
        let host = hwfleet_testkit::FakeHost::new()?;
        let guid: Guid = "ec87d643-eba4-4bb5-a1e5-3f3e36b20da9".parse()?;
        host.write_efivar("Setup", &guid, ATTR_NON_VOLATILE | ATTR_RUNTIME, &[9, 8, 7])?;
        let content = read(&host.efivars(), "Setup", &guid)?;
        assert_eq!(content.attributes.to_string(), "NV+RT");
        assert_eq!(content.payload(), &[9, 8, 7]);
        Ok(())
    }
}
