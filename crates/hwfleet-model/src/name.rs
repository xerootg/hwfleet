//! Shared validated identifier types.

use std::fmt;

use crate::error::{Bounded, ModelError, is_visible_ascii};

/// A non-empty, printable identifier: machine names, store names, setting
/// names, signer subjects, coupling groups.
///
/// Validation lives here so every other type stores a `Name` without
/// re-checking it (parse-don't-validate).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(String);

impl Name {
    pub fn try_new(value: impl Into<String>) -> Result<Self, ModelError> {
        let value = value.into();
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(ModelError::new("name", Bounded(&value), "empty"));
        }
        if trimmed.len() > 128 {
            return Err(ModelError::new(
                "name",
                Bounded(&value),
                "longer than 128 chars",
            ));
        }
        if !is_visible_ascii(trimmed) {
            return Err(ModelError::new(
                "name",
                Bounded(&value),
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

/// SHA-256 fingerprint of a certificate or a BIOS store payload, lowercase hex.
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

    #[test]
    fn name_rejects_empty_and_unprintable() -> Result<(), ModelError> {
        assert!(name("").is_err());
        assert!(name("   ").is_err());
        assert!(name("setup\tvar").is_err());
        name("Setup")?;
        Ok(())
    }

    #[test]
    fn fingerprint_is_normalized_to_lowercase_hex() -> Result<(), ModelError> {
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
    fn host_path_rejects_traversal() -> Result<(), ModelError> {
        assert!(HostPath::try_new("etc/passwd").is_err());
        assert!(HostPath::try_new("/etc/../secrets").is_err());
        HostPath::try_new("/etc/lockup-panic.conf")?;
        Ok(())
    }

    fn name(value: &str) -> Result<Name, ModelError> {
        Name::try_new(value)
    }
}
