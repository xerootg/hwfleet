//! One crate-level error for identifier and version parsing.

use std::fmt;

/// Failures from parse-don't-validate constructors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {kind}: {input:?} ({reason})")]
pub struct ModelError {
    kind: &'static str,
    input: String,
    reason: &'static str,
}

impl ModelError {
    pub fn new(kind: &'static str, input: impl fmt::Display, reason: &'static str) -> Self {
        Self {
            kind,
            input: input.to_string(),
            reason,
        }
    }

    /// Which constructor family failed (`name`, `GUID`, ...).
    pub fn kind(&self) -> &str {
        self.kind
    }

    /// The rejected input, bounded for logs.
    pub fn input(&self) -> &str {
        &self.input
    }

    /// Why the input was rejected.
    pub fn reason(&self) -> &str {
        self.reason
    }
}

/// Long input values are truncated in error text so logs stay readable.
pub(crate) struct Bounded<'a>(pub &'a str);

impl fmt::Display for Bounded<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const MAX: usize = 64;
        if self.0.len() <= MAX {
            f.write_str(self.0)
        } else {
            let mut end = MAX;
            while !self.0.is_char_boundary(end) {
                end -= 1;
            }
            write!(f, "{}…", &self.0[..end])
        }
    }
}
