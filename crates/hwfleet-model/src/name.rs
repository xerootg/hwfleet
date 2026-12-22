//! Shared validated text and identifier types.

use std::fmt;
use std::fmt::Write as _;

use crate::error::{Bounded, ModelError};

/// A strict, non-empty printable identifier without spaces: machine names,
/// store names, setting names, rule names, kernel driver names, group names.
///
/// Validation lives here so every other type stores a `Name` without
/// re-checking it (parse-don't-validate). For firmware or vendor text that
/// legitimately contains spaces, use [`Label`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(String);

impl Name {
    pub fn try_new(value: impl AsRef<str>) -> Result<Self, ModelError> {
        let value = value.as_ref();
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(ModelError::new("name", Bounded(value), "empty"));
        }
        if trimmed.len() > 128 {
            return Err(ModelError::new(
                "name",
                Bounded(value),
                "longer than 128 chars",
            ));
        }
        if !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(ModelError::new(
                "name",
                Bounded(value),
                "not printable ASCII",
            ));
        }
        Ok(Self(trimmed.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Human-readable text from firmware or vendors: DMI strings, certificate
/// subjects, device names, setting meanings. Unlike [`Name`], spaces and
/// periods are allowed; it is still single-line printable ASCII, trimmed,
/// and bounded.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label(String);

impl Label {
    pub fn try_new(value: impl AsRef<str>) -> Result<Self, ModelError> {
        let value = value.as_ref();
        let trimmed = value.trim();
        let reject = |reason| ModelError::new("label", Bounded(value), reason);
        if trimmed.is_empty() {
            return Err(reject("empty"));
        }
        if trimmed.len() > 256 {
            return Err(reject("longer than 256 chars"));
        }
        if trimmed.bytes().any(|b| !(0x20..=0x7e).contains(&b)) {
            return Err(reject("not printable ASCII"));
        }
        Ok(Self(trimmed.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// SHA-256 fingerprint of a certificate or a BIOS store payload, lowercase
/// hex.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fingerprint(String);

impl Fingerprint {
    pub fn try_new(value: impl AsRef<str>) -> Result<Self, ModelError> {
        let value = value.as_ref();
        let lower = value.trim().to_ascii_lowercase();
        if lower.len() == 64 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(Self(lower))
        } else {
            Err(ModelError::new(
                "fingerprint",
                Bounded(value),
                "not 64 hex chars",
            ))
        }
    }

    /// Builds from a raw 32-byte digest. The text form is always valid
    /// lowercase hex, so this cannot fail.
    pub fn from_digest32(bytes: [u8; 32]) -> Self {
        let mut text = String::with_capacity(64);
        for byte in bytes {
            let _ = write!(text, "{byte:02x}");
        }
        Self(text)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A logical host path as the agent mounts it (`/sys/...`, `/etc/...`).
///
/// Absolute, no parent traversal, no NUL. Relative to the host root the agent
/// is configured with, not to any container path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostPath(String);

impl HostPath {
    pub fn try_new(value: impl AsRef<str>) -> Result<Self, ModelError> {
        let value = value.as_ref();
        let reject = |reason| ModelError::new("host path", Bounded(value), reason);
        if !value.starts_with('/') {
            return Err(reject("not absolute"));
        }
        if value.contains('\0') {
            return Err(reject("contains NUL"));
        }
        if value.split('/').any(|segment| segment == "..") {
            return Err(reject("contains parent traversal"));
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HostPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn name_rejects_spaces_and_unprintable() -> TestResult {
        assert!(Name::try_new("").is_err());
        assert!(Name::try_new("   ").is_err());
        assert!(Name::try_new("setup\tvar").is_err());
        assert!(Name::try_new("System Firmware").is_err());
        Name::try_new("Setup")?;
        Ok(())
    }

    #[test]
    fn label_takes_firmware_shaped_text() -> TestResult {
        let vendor = Label::try_new("American Megatrends International, LLC.")?;
        assert_eq!(vendor.as_str(), "American Megatrends International, LLC.");
        Label::try_new("CN=Example Corp Module Signing")?;
        Label::try_new("To Be Filled By O.E.M.")?;
        assert!(Label::try_new("").is_err());
        assert!(Label::try_new("two\nlines").is_err());
        Ok(())
    }

    #[test]
    fn fingerprint_is_normalized_to_lowercase_hex() -> TestResult {
        let fp = Fingerprint::try_new(
            "ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234",
        )?;
        assert_eq!(
            fp.as_str(),
            "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234"
        );
        assert!(Fingerprint::try_new("zz").is_err());
        Ok(())
    }

    #[test]
    fn digest32_builds_the_same_fingerprint_as_text() -> TestResult {
        let bytes = [0xabu8; 32];
        let from_digest = Fingerprint::from_digest32(bytes);
        let from_text = Fingerprint::try_new(
            "abababababababababababababababababababababababababababababababab",
        )?;
        assert_eq!(from_digest, from_text);
        Ok(())
    }

    #[test]
    fn host_path_rejects_traversal() -> TestResult {
        assert!(HostPath::try_new("etc/passwd").is_err());
        assert!(HostPath::try_new("/etc/../secrets").is_err());
        HostPath::try_new("/etc/lockup-panic.conf")?;
        Ok(())
    }
}
