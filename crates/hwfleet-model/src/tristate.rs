//! Three-state facts. "Unreadable" means unknown, never clean.

/// A boolean fact that may be unreadable.
///
/// Collectors report [`Tristate::Unknown`] when the source is missing or malformed; no
/// consumer may treat [`Tristate::Unknown`] as a pass. Drift items derived from unknown
/// facts stay "observed" until classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tristate {
    True,
    False,
    #[default]
    Unknown,
}

impl Tristate {
    pub fn from_bool(value: bool) -> Self {
        if value {
            Tristate::True
        } else {
            Tristate::False
        }
    }

    pub fn is_true(self) -> bool {
        self == Tristate::True
    }

    pub fn is_false(self) -> bool {
        self == Tristate::False
    }

    pub fn is_unknown(self) -> bool {
        self == Tristate::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::Tristate;

    #[test]
    fn defaults_to_unknown() {
        assert!(Tristate::default().is_unknown());
        assert!(Tristate::from_bool(true).is_true());
        assert!(Tristate::from_bool(false).is_false());
    }
}
