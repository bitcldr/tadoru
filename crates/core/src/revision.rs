//! The revision of the configuration: the number that each committed change of it takes.

use core::fmt;

use serde::{Deserialize, Serialize};

/// The revision of the configuration. Each change of the configuration that commits takes the next
/// one, and the server runs at revision 0 until it loads its first.
///
/// A revision is not a cache [`Generation`](crate::Generation), though both are numbers that grow.
/// A generation moves where the meaning of a cached answer changes, which a revision does not say.
/// So neither stands in for the other:
///
/// ```compile_fail
/// use tadoru_core::{Generation, Revision};
/// fn takes(_: Revision) {}
/// takes(Generation::new(1));
/// ```
///
/// ```compile_fail
/// use tadoru_core::{Generation, Revision};
/// fn takes(_: Generation) {}
/// takes(Revision::new(1));
/// ```
///
/// ```compile_fail
/// use tadoru_core::{Generation, Revision};
/// let _ = Revision::new(1) == Generation::new(1);
/// ```
///
/// A bare number becomes a revision only through [`Revision::new`]:
///
/// ```compile_fail
/// use tadoru_core::Revision;
/// fn takes(_: Revision) {}
/// takes(1_u64);
/// ```
///
/// The same lines with the right types build:
///
/// ```
/// use tadoru_core::{Generation, Revision};
/// fn takes(_: Revision) {}
/// fn takes_generation(_: Generation) {}
/// takes(Revision::new(1));
/// takes_generation(Generation::new(1));
/// assert!(Revision::new(1) == Revision::new(1));
/// ```
///
/// A revision equals a plain `u64` with the same value, in both directions, so a test or a reader
/// of a stored number compares with no conversion. Serde writes and reads it as a plain number.
/// `Display` and `Debug` both write the plain number.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Revision(u64);

impl Revision {
    /// The revision with this number. Every `u64` is a revision.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The number of the revision, for a store, a log field, a gauge or a JSON body.
    pub const fn value(self) -> u64 {
        self.0
    }
}

impl PartialEq<u64> for Revision {
    fn eq(&self, other: &u64) -> bool {
        self.0 == *other
    }
}

impl PartialEq<Revision> for u64 {
    fn eq(&self, other: &Revision) -> bool {
        *self == other.0
    }
}

impl fmt::Display for Revision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// The plain number, as `Display`, so a `{:?}` of a value that holds a revision reads as before.
impl fmt::Debug for Revision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn serde_writes_and_reads_a_plain_number() {
        assert_eq!(serde_json::to_string(&Revision::new(7)).unwrap(), "7");
        assert_eq!(
            serde_json::from_str::<Revision>("7").unwrap(),
            Revision::new(7)
        );
        assert_eq!(
            serde_json::to_string(&Revision::new(u64::MAX)).unwrap(),
            "18446744073709551615"
        );
    }

    #[test]
    fn serde_refuses_text_and_a_negative_number() {
        assert!(serde_json::from_str::<Revision>("\"7\"").is_err());
        assert!(serde_json::from_str::<Revision>("-1").is_err());
    }

    #[test]
    fn display_and_debug_write_the_plain_number() {
        assert_eq!(format!("{}", Revision::new(42)), "42");
        assert_eq!(format!("{:?}", Revision::new(42)), "42");
        assert_eq!(format!("{:?}", Some(Revision::new(42))), "Some(42)");
    }

    #[test]
    fn a_revision_equals_a_plain_number_both_ways() {
        assert!(Revision::new(3) == 3_u64);
        assert!(3_u64 == Revision::new(3));
        assert!(Revision::new(3) != 4_u64);
        assert!(4_u64 != Revision::new(3));
    }

    #[test]
    fn the_default_is_revision_zero_and_the_order_is_the_order_of_the_numbers() {
        assert_eq!(Revision::default().value(), 0);
        assert!(Revision::new(1) < Revision::new(2));
        assert!(Revision::new(u64::MAX) > Revision::new(0));
        assert_eq!(Revision::new(9).value(), 9);
    }
}
