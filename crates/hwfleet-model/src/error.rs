//! One crate-level error for identifier and version parsing.

use std::fmt;

/// Failures from parse-don't-validate constructors.
#[derive(Debug, thiserror::Error)]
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

pub(crate) fn is_visible_ascii(value: &str) -> bool {
    value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}
