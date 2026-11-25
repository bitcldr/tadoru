//! A name in ASCII lower case, and its suffixes, for a lookup keyed by the lower case wire form.

use crate::Name;

/// The wire bytes of a name in ASCII lower case, on the stack.
///
/// A name means the same in any case (RFC 1035 section 2.3.3, RFC 4343), so an index of names keys
/// each name by these bytes. One fold then serves every probe of a walk of the suffixes of a name.
/// Only `A` to `Z` change. A length byte is 63 at most, so it never changes, and a byte of 0x80 or
/// more stays as it is, as the equality of [`Name`] reads it.
#[derive(Debug, Clone)]
pub struct LowercaseName {
    bytes: [u8; Name::MAX_WIRE],
    /// How many bytes of `bytes` hold the name.
    len: u8,
}

impl LowercaseName {
    /// The wire bytes of `name`, in lower case.
    ///
    /// A [`Name`] holds 255 wire bytes at most, so it always fits. A name that did not fit has no
    /// suffix, so it is under nothing.
    pub fn of(name: &Name<'_>) -> Self {
        let mut bytes = [0u8; Name::MAX_WIRE];
        let wire = name.wire();
        let len = match bytes.get_mut(..wire.len()) {
            Some(slot) => {
                slot.copy_from_slice(wire);
                slot.make_ascii_lowercase();
                u8::try_from(wire.len()).unwrap_or(0)
            }
            None => 0,
        };
        Self { bytes, len }
    }

    /// Each suffix of the name at a label boundary, the whole name first and the root last.
    pub fn suffixes(&self) -> Suffixes<'_> {
        Suffixes {
            rest: self.bytes.get(..usize::from(self.len)).unwrap_or_default(),
        }
    }
}

/// The suffixes of a [`LowercaseName`], longest first.
///
/// A copy goes on from where this one is, so a second walk can start part way along the first one
/// with no new fold.
#[derive(Debug, Clone)]
pub struct Suffixes<'a> {
    /// The suffix that comes next, and every suffix of it.
    rest: &'a [u8],
}

impl<'a> Iterator for Suffixes<'a> {
    type Item = LowercaseSuffix<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let suffix = self.rest;
        let length = usize::from(*suffix.first()?);
        // Past the length byte and its label is the next suffix up. The root has none above it.
        self.rest = match length {
            0 => &[],
            _ => suffix.get(1 + length..).unwrap_or_default(),
        };
        Some(LowercaseSuffix(suffix))
    }
}

/// One suffix of a name: its wire bytes in lower case, from a length byte to the root.
///
/// Only [`Suffixes`] makes one, so the bytes are always a name in lower case that starts at a
/// label of the name it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LowercaseSuffix<'a>(&'a [u8]);

impl<'a> LowercaseSuffix<'a> {
    /// The wire bytes, in lower case, which is the key of an index of names.
    pub fn bytes(self) -> &'a [u8] {
        self.0
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn suffixes(text: &str) -> Vec<Vec<u8>> {
        let name = Name::from_text(text).unwrap();
        LowercaseName::of(&name)
            .suffixes()
            .map(|suffix| suffix.bytes().to_vec())
            .collect()
    }

    #[test]
    fn each_suffix_starts_at_a_label_and_reads_in_lower_case() {
        assert_eq!(
            suffixes("WwW.ExAmPle.COM"),
            [
                b"\x03www\x07example\x03com\x00".to_vec(),
                b"\x07example\x03com\x00".to_vec(),
                b"\x03com\x00".to_vec(),
                b"\x00".to_vec(),
            ]
        );
        // A byte inside a label that reads as a length starts no suffix.
        assert_eq!(
            suffixes("x\\004Home.lan"),
            [
                b"\x06x\x04home\x03lan\x00".to_vec(),
                b"\x03lan\x00".to_vec(),
                b"\x00".to_vec(),
            ]
        );
        // `home.lan` is no suffix of `xhome.lan`: no suffix starts inside a label.
        assert_eq!(
            suffixes("XHome.lan"),
            [
                b"\x05xhome\x03lan\x00".to_vec(),
                b"\x03lan\x00".to_vec(),
                b"\x00".to_vec(),
            ]
        );
    }

    #[test]
    fn the_root_is_its_one_suffix() {
        let root = LowercaseName::of(&Name::root());
        let all: Vec<&[u8]> = root.suffixes().map(LowercaseSuffix::bytes).collect();
        assert_eq!(all, [b"\x00".as_slice()]);
    }

    /// A dot inside a label is a byte of the label, and only the letters `A` to `Z` fold: the
    /// bytes just outside them (`@` and `[`) and a byte past ASCII stay.
    #[test]
    fn only_the_ascii_letters_fold_and_a_dot_in_a_label_stays_in_it() {
        assert_eq!(
            suffixes("A\\.B.C"),
            [
                b"\x03a.b\x01c\x00".to_vec(),
                b"\x01c\x00".to_vec(),
                b"\x00".to_vec(),
            ]
        );
        assert_eq!(
            suffixes("\\064Z\\091\\196.x")[0],
            b"\x04@z[\xc4\x01x\x00".to_vec()
        );
    }

    #[test]
    fn a_name_at_its_bound_gives_every_suffix() {
        let text = format!(
            "{a}.{a}.{a}.{b}.Fwd.Test",
            a = "A".repeat(63),
            b = "b".repeat(52)
        );
        let name = Name::from_text(&text).unwrap();
        assert_eq!(name.wire_len(), 255);
        let all = suffixes(&text);
        assert_eq!(all.len(), 7, "six labels and the root");
        assert_eq!(all[0].len(), 255);
        assert_eq!(all[0], name.wire().to_ascii_lowercase());
        assert_eq!(all[4], b"\x03fwd\x04test\x00".to_vec());
    }

    /// A copy of the walk goes on from where the walk is.
    #[test]
    fn a_copy_of_the_walk_goes_on_from_its_place() {
        let name = LowercaseName::of(&Name::from_text("a.b.c").unwrap());
        let mut walk = name.suffixes();
        walk.next();
        let rest: Vec<&[u8]> = walk.clone().map(LowercaseSuffix::bytes).collect();
        assert_eq!(rest, [b"\x01b\x01c\x00".as_slice(), b"\x01c\x00", b"\x00"]);
        assert_eq!(walk.count(), 3);
    }
}
