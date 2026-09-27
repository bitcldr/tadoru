//! The canonical form and the canonical order of RFC 4034 section 6.
//!
//! A signature is over bytes, so the signer and the validator must write a record the same way.
//! Section 6 says how: every name in full, every ASCII letter of the owner and of some payload names
//! in lowercase, and the records of a set in one order. This is wire format with no crypto, so it
//! lives here. Phase 11 signs the same bytes that phase 07 checks.
//!
//! See `docs/07-dnssec-validation/02-signature-validation.md`.

use core::cmp::Ordering;

use crate::name::Name;

impl Name<'_> {
    /// The name with every ASCII letter in lowercase, written in full (RFC 4034 section 6.2).
    ///
    /// The length bytes go through the same fold and come out as they went in. A label is at most
    /// 63 bytes long, and the fold changes only the bytes `A` to `Z`, 65 to 90.
    pub fn write_canonical(&self, out: &mut Vec<u8>) {
        out.extend(self.wire().iter().map(u8::to_ascii_lowercase));
    }

    /// The canonical order of RFC 4034 section 6.1.
    ///
    /// The labels are compared from the right, each one as a string of bytes with its ASCII letters
    /// in lowercase. A label that is a prefix of another sorts first, and so does a name whose labels
    /// are the rightmost labels of another. Two names are `Equal` exactly where `==` says they are
    /// the same name. No allocation for bytes that read as labels, which
    /// the bytes of every `Name` do: the label starts sit in an array on the stack.
    pub fn canonical_cmp(&self, other: &Name<'_>) -> Ordering {
        let fold = |wire: &[u8]| wire.iter().map(u8::to_ascii_lowercase).collect::<Vec<u8>>();
        let (Some(mine), Some(theirs)) = (Starts::of(self.wire()), Starts::of(other.wire())) else {
            // A `Name` is validated when it is built, so its bytes always read as labels. Where
            // they do not, the folded bytes decide. That order is wrong for DNSSEC, but it agrees
            // with `==` still, and it cannot panic.
            return fold(self.wire()).cmp(&fold(other.wire()));
        };
        for (at, from) in mine.rightmost_first().zip(theirs.rightmost_first()) {
            let label = mine.label(at).iter().map(u8::to_ascii_lowercase);
            let against = theirs.label(from).iter().map(u8::to_ascii_lowercase);
            match label.cmp(against) {
                Ordering::Equal => {}
                unequal => return unequal,
            }
        }
        mine.count.cmp(&theirs.count)
    }
}

/// Where each label of one name starts, so the labels can be read from the right.
///
/// A name is at most 255 bytes, and each label takes two at least, so 127 starts hold any name.
struct Starts<'a> {
    wire: &'a [u8],
    at: [u8; 127],
    count: usize,
}

impl<'a> Starts<'a> {
    /// The starts of each label, or `None` where the bytes do not read as a name: a label runs
    /// past the end, the root byte is missing, or there are more labels than a name can hold.
    fn of(wire: &'a [u8]) -> Option<Self> {
        let mut starts = Self {
            wire,
            at: [0; 127],
            count: 0,
        };
        let mut pos = 0;
        loop {
            let length = usize::from(*wire.get(pos)?);
            if length == 0 {
                return (pos + 1 == wire.len()).then_some(starts);
            }
            if pos + 1 + length > wire.len() {
                return None;
            }
            *starts.at.get_mut(starts.count)? = u8::try_from(pos).ok()?;
            starts.count += 1;
            pos += 1 + length;
        }
    }

    /// The label starts, the rightmost label first.
    fn rightmost_first(&self) -> impl Iterator<Item = usize> + '_ {
        self.at[..self.count]
            .iter()
            .rev()
            .map(|&start| usize::from(start))
    }

    /// The label at `start`, without its length byte. `of` proved that every label fits.
    fn label(&self, start: usize) -> &'a [u8] {
        let length = self
            .wire
            .get(start)
            .map_or(0, |&length| usize::from(length));
        self.wire
            .get(start + 1..start + 1 + length)
            .unwrap_or_default()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).expect("a name this test wrote")
    }

    /// The example order of RFC 4034 section 6.1, as the RFC prints it.
    const ORDER: [&str; 9] = [
        "example",
        "a.example",
        "yljkjljk.a.example",
        "Z.a.example",
        "zABC.a.EXAMPLE",
        "z.example",
        "\\001.z.example",
        "*.z.example",
        "\\200.z.example",
    ];

    #[test]
    fn the_example_order_of_rfc_4034() {
        let names: Vec<Name<'static>> = ORDER.iter().map(|text| name(text)).collect();
        for (i, one) in names.iter().enumerate() {
            for (j, other) in names.iter().enumerate() {
                assert_eq!(one.canonical_cmp(other), i.cmp(&j), "{one} against {other}");
            }
        }
        let mut shuffled = names.clone();
        shuffled.reverse();
        shuffled.sort_by(Name::canonical_cmp);
        assert!(shuffled.iter().zip(&names).all(|(a, b)| a.eq_exact(b)));
    }

    /// The order agrees with equality: `Equal` exactly where `==` holds, whatever the case.
    #[test]
    fn the_order_agrees_with_equality() {
        let pairs = [
            ("Example.COM", "example.com", true),
            ("example.com", "example.com.", true),
            ("a.example.com", "example.com", false),
            ("example.com", "example.org", false),
            (".", ".", true),
            ("ab.example", "a.example", false),
        ];
        for (one, other, same) in pairs {
            let (one, other) = (name(one), name(other));
            assert_eq!(
                one.canonical_cmp(&other) == Ordering::Equal,
                same,
                "{one} {other}"
            );
            assert_eq!(one == other, same);
        }
    }

    /// The root sorts before every other name, and a name before the names below it.
    #[test]
    fn a_name_sorts_before_the_names_below_it() {
        assert_eq!(name(".").canonical_cmp(&name("com")), Ordering::Less);
        assert_eq!(name("com").canonical_cmp(&name("a.com")), Ordering::Less);
        assert_eq!(
            name("b.com").canonical_cmp(&name("a.a.com")),
            Ordering::Greater
        );
    }

    /// Only the letters fold. A byte above the ASCII range compares as it is, so `\200` sorts after
    /// `z`. The bytes `[` and `_` sit between the two cases. Unfolded, `_` sorts after `A`. Folded,
    /// `A` is `a`, and `_` sorts before it.
    #[test]
    fn only_ascii_letters_fold() {
        assert_eq!(name("\\200").canonical_cmp(&name("z")), Ordering::Greater);
        assert_eq!(name("_tcp").canonical_cmp(&name("A")), Ordering::Less);
        assert_eq!(name("[").canonical_cmp(&name("Z")), Ordering::Less);
        assert_eq!(name("\\065").canonical_cmp(&name("\\097")), Ordering::Equal);
        assert_eq!(
            name("\\192").canonical_cmp(&name("\\224")),
            Ordering::Less,
            "no fold above ASCII"
        );
    }

    /// Over the seeds of the `name_parse` fuzz target, the example names and a case variant of each,
    /// `Equal` holds exactly where `==` does, and the order is a total order: each pair compares
    /// the opposite way round.
    #[test]
    fn the_order_agrees_with_equality_over_the_seeds() {
        let seeds = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/seeds/name_parse");
        let mut names: Vec<Name<'static>> = std::fs::read_dir(seeds)
            .expect("the seed directory")
            .filter_map(|entry| std::fs::read(entry.ok()?.path()).ok())
            .filter_map(|bytes| Some(Name::parse(&bytes, 0).ok()?.0.into_owned()))
            .collect();
        assert!(!names.is_empty(), "no seed parsed");
        names.extend(ORDER.iter().map(|text| name(text)));
        let upper: Vec<Name<'static>> = names
            .iter()
            .map(|one| name(&one.to_string().to_ascii_uppercase()))
            .collect();
        names.extend(upper);
        for one in &names {
            for other in &names {
                let order = one.canonical_cmp(other);
                assert_eq!(
                    order == Ordering::Equal,
                    one == other,
                    "{one} against {other}"
                );
                assert_eq!(
                    order,
                    other.canonical_cmp(one).reverse(),
                    "{one} against {other}"
                );
            }
        }
    }

    /// Bytes that do not read as a name fall back to the folded bytes, which still agree with `==`.
    #[test]
    fn broken_bytes_read_as_no_labels() {
        assert!(Starts::of(b"\x03www\x00").is_some());
        assert!(Starts::of(b"\x05www\x00").is_none(), "a label past the end");
        assert!(Starts::of(b"\x03www").is_none(), "no root byte");
        assert!(
            Starts::of(b"\x03www\x00\x00").is_none(),
            "bytes after the root"
        );
        assert!(Starts::of(b"").is_none());
    }

    #[test]
    fn the_canonical_name_is_in_lowercase_and_in_full() {
        let mut out = Vec::new();
        name("WWW.Example.COM").write_canonical(&mut out);
        assert_eq!(out, b"\x03www\x07example\x03com\x00");
        out.clear();
        name("\\200Z.\\065").write_canonical(&mut out);
        assert_eq!(
            out, b"\x02\xc8z\x01a\x00",
            "a byte above ASCII stays as it is"
        );
    }

    /// The longest name there is: 127 labels of one byte and the root.
    #[test]
    fn the_longest_name_orders() {
        let long = vec!["a"; 127].join(".");
        let longer_label = format!("b.{}", vec!["a"; 126].join("."));
        assert_eq!(name(&long).canonical_cmp(&name(&long)), Ordering::Equal);
        assert_eq!(
            name(&long).canonical_cmp(&name(&longer_label)),
            Ordering::Less
        );
    }
}
