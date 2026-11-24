//! Domain names and compression pointers (RFC 1035 sections 2.3.1, 3.1, 4.1.4).
//!
//! This is the most attacked parser in a DNS server. Compression pointers have
//! produced loops, out-of-bounds reads, and decompression bombs in most
//! implementations that have shipped one. The defenses live here, not in the
//! callers.

use core::fmt::{self, Write as _};
use std::borrow::Cow;

use crate::ProtoError;
use crate::compress::NameOffsets;

/// Limits from RFC 1035 section 2.3.4, plus one of our own.
mod limit {
    /// Longest single label, in bytes.
    pub const LABEL: usize = 63;
    /// Longest whole name on the wire, counting length bytes and the root byte.
    pub const NAME: usize = 255;
    /// Most compression pointers we will follow for one name. Backwards-only
    /// pointers already make loops impossible, so this only bounds absurd
    /// chains; no real encoder comes close.
    pub const JUMPS: usize = 64;
}

/// The two high bits of a length byte select what it means.
pub(crate) mod label_kind {
    /// A plain length byte: 00 followed by six length bits.
    pub const PLAIN: u8 = 0b0000_0000;
    /// A compression pointer: 11 followed by fourteen offset bits.
    pub const POINTER: u8 = 0b1100_0000;
    /// Mask selecting the two high bits.
    pub const MASK: u8 = 0b1100_0000;
}

/// A domain name, stored decompressed in wire form.
///
/// The bytes are a sequence of length-prefixed labels that ends with a zero
/// byte, as they appear on the wire with every compression pointer resolved. DNS
/// names are always absolute, so the trailing root byte is always present.
///
/// A name that arrived without pointers borrows the packet buffer. Only a
/// reassembled name allocates, and that is the uncommon case on the hot path.
/// The question section of a query is never compressed.
#[derive(Debug, Clone)]
pub struct Name<'a> {
    /// Validated: every label within limits, total length within limits,
    /// terminated by a root byte.
    bytes: Cow<'a, [u8]>,
}

impl<'a> Name<'a> {
    /// The longest a name is on the wire, counting length bytes and the root byte.
    ///
    /// RFC 1035 section 2.3.4. Public because a reader that walks a name into a buffer of its own
    /// needs to size it, and a copy of this number somewhere else is a copy that drifts. The zone
    /// index in `crates/zone` is the reader this exists for.
    pub const MAX_WIRE: usize = limit::NAME;

    /// The root name, a single zero byte.
    pub fn root() -> Self {
        Self {
            bytes: Cow::Borrowed(&[0]),
        }
    }

    /// Build a name from presentation format (RFC 1035 section 5.1), which is what
    /// [`Display`](fmt::Display) writes.
    ///
    /// The text is labels joined by dots. Two escapes are read, both from RFC 1035
    /// section 5.1: `\X` is the character `X` with no special meaning, for any `X` that
    /// is not a digit, and `\DDD` is one byte as exactly three decimal digits. So `\.`
    /// is a dot inside a label and `\\` is a backslash, and `\q` is the letter `q`. A
    /// single trailing dot is optional, because the name this returns is absolute
    /// either way. A caller that has to tell a relative name from an absolute one looks
    /// for that dot itself, before it calls here.
    ///
    /// `None` for empty text, an empty label, a label over 63 bytes, a name over 255
    /// bytes, a backslash at the end of the text, and `\DDD` that is not three digits
    /// or is over 255. The caller says which line the text came from, because this
    /// function cannot know.
    ///
    /// This reads what [`Display`](fmt::Display) writes, and a name written and read
    /// again is the same name. The other direction normalizes rather than repeats:
    /// `a\q` and `aq` are one name, and writing it gives `aq.`. `Display` escapes only
    /// what it has to.
    pub fn from_text(text: &str) -> Option<Name<'static>> {
        if text == "." {
            return Some(Name::<'static>::root());
        }
        let raw = text.as_bytes();
        if raw.is_empty() {
            return None;
        }

        // A name holds 255 bytes, so text longer than that cannot make one. Reserving the
        // text's length would hand an allocation of any size to whoever wrote the text.
        let mut bytes = Vec::with_capacity((raw.len() + 1).min(limit::NAME));
        let mut pos = 0;
        while pos < raw.len() {
            // The length byte is written after the label, which is the only point its
            // value is known. Reserve the space now so the label lands behind it.
            let length_at = bytes.len();
            bytes.push(0);
            while pos < raw.len() && raw[pos] != b'.' {
                let byte = match raw[pos] {
                    b'\\' => {
                        let next = *raw.get(pos + 1)?;
                        if next.is_ascii_digit() {
                            let digits = raw.get(pos + 1..pos + 4)?;
                            if !digits.iter().all(u8::is_ascii_digit) {
                                return None;
                            }
                            let value = digits
                                .iter()
                                .fold(0u16, |sum, digit| sum * 10 + u16::from(digit - b'0'));
                            pos += 4;
                            u8::try_from(value).ok()?
                        } else {
                            pos += 2;
                            next
                        }
                    }
                    plain => {
                        pos += 1;
                        plain
                    }
                };
                bytes.push(byte);
                // Inside the loop, so a megabyte of text without a dot in it stops after 64
                // bytes rather than allocating the megabyte first. Review found that.
                if bytes.len() - length_at - 1 > limit::LABEL {
                    return None;
                }
            }

            let label = bytes.len() - length_at - 1;
            if label == 0 {
                return None;
            }
            bytes[length_at] = u8::try_from(label).ok()?;
            // Checked per label rather than at the end, so long text cannot make a
            // long name before anything notices. The root byte is still to come.
            if bytes.len() + 1 > limit::NAME {
                return None;
            }

            if pos < raw.len() {
                // Step over the dot. Text that ends there ended in the root.
                pos += 1;
            }
        }

        bytes.push(0);
        Some(Name {
            bytes: Cow::Owned(bytes),
        })
    }

    /// Read a name starting at `start` in `message`.
    ///
    /// Returns the name and the offset just past it **in the original stream**.
    /// For a name that ended in a compression pointer, that is the offset after
    /// the two pointer bytes, not after wherever the pointer led. A mistake here
    /// desynchronizes the rest of the message, so it has its own test.
    pub fn parse(message: &'a [u8], start: usize) -> Result<(Self, usize), ProtoError> {
        Self::parse_within(message, start, message.len())
    }

    /// Like [`Name::parse`], but the bytes read *in the enclosing stream* cannot
    /// pass `stream_end`.
    ///
    /// Only the run of bytes before the first compression pointer is bounded,
    /// because that is the only part that belongs to the enclosing structure.
    /// After a pointer the name continues elsewhere in the message by design, and
    /// the whole message is fair game.
    ///
    /// A record's RDATA needs this. Without it, a name whose length byte lies
    /// about its size walks into the *next* record. The error then comes from
    /// that record's bytes.
    pub(crate) fn parse_within(
        message: &'a [u8],
        start: usize,
        stream_end: usize,
    ) -> Result<(Self, usize), ProtoError> {
        // Bytes of the decompressed name accumulated so far. Stays `None` while
        // the name is contiguous, which lets the common case borrow.
        let mut assembled: Option<Vec<u8>> = None;
        // Start of the run of bytes we are currently walking.
        let mut segment_start = start;
        let mut pos = start;
        // Set the first time we follow a pointer.
        let mut end_in_stream: Option<usize> = None;
        let mut jumps = 0usize;
        // Length of the decompressed name, checked as we go so a bomb cannot
        // expand before we notice.
        let mut total = 0usize;
        // How far reading can go. Starts at the caller's limit, widens to the
        // whole message once a pointer takes us out of the enclosing structure.
        let mut bound = stream_end.min(message.len());

        loop {
            let byte = match message.get(pos) {
                Some(byte) if pos < bound => *byte,
                _ => {
                    return Err(ProtoError::UnexpectedEnd {
                        offset: pos,
                        needed: 1,
                        available: bound.saturating_sub(pos),
                    });
                }
            };

            match byte & label_kind::MASK {
                label_kind::PLAIN if byte == 0 => {
                    total += 1;
                    if total > limit::NAME {
                        return Err(ProtoError::NameTooLong { offset: start });
                    }

                    let segment_end = pos + 1;
                    let bytes = match assembled {
                        Some(mut owned) => {
                            owned.extend_from_slice(&message[segment_start..segment_end]);
                            Cow::Owned(owned)
                        }
                        None => Cow::Borrowed(&message[segment_start..segment_end]),
                    };

                    return Ok((Self { bytes }, end_in_stream.unwrap_or(segment_end)));
                }

                label_kind::PLAIN => {
                    let len = byte as usize;
                    if len > limit::LABEL {
                        return Err(ProtoError::LabelTooLong { offset: pos, len });
                    }

                    let label_end = pos + 1 + len;
                    if label_end > bound {
                        return Err(ProtoError::UnexpectedEnd {
                            offset: pos,
                            needed: 1 + len,
                            available: bound.saturating_sub(pos),
                        });
                    }

                    total += 1 + len;
                    if total > limit::NAME {
                        return Err(ProtoError::NameTooLong { offset: start });
                    }

                    pos = label_end;
                }

                label_kind::POINTER => {
                    // Both pointer bytes belong to the enclosing structure, so
                    // both are inside `bound`.
                    let low = match message.get(pos + 1) {
                        Some(low) if pos + 1 < bound => *low,
                        _ => {
                            return Err(ProtoError::UnexpectedEnd {
                                offset: pos,
                                needed: 2,
                                available: bound.saturating_sub(pos),
                            });
                        }
                    };
                    let target = (((byte & !label_kind::MASK) as usize) << 8) | low as usize;

                    // The name ends here as far as the enclosing message is
                    // concerned, no matter how far the pointer chain runs.
                    if end_in_stream.is_none() {
                        end_in_stream = Some(pos + 2);
                    }

                    // Backwards only. This is stricter than the RFC and is what
                    // makes loops impossible: every jump lowers `pos`.
                    if target >= pos {
                        return Err(ProtoError::ForwardPointer {
                            offset: pos,
                            target,
                        });
                    }
                    // Unreachable while the rule above holds: `pos` is a valid
                    // index, so a target below it is inside the message. Kept as
                    // defence in depth if that rule is ever relaxed.
                    if target >= message.len() {
                        return Err(ProtoError::PointerOutOfRange {
                            offset: pos,
                            target,
                        });
                    }

                    jumps += 1;
                    if jumps > limit::JUMPS {
                        return Err(ProtoError::TooManyPointerJumps {
                            offset: start,
                            limit: limit::JUMPS,
                        });
                    }

                    // Flush what we walked before the pointer, then continue at
                    // the target. From here the name lives outside the enclosing
                    // structure, so the caller's limit no longer applies.
                    assembled
                        .get_or_insert_with(Vec::new)
                        .extend_from_slice(&message[segment_start..pos]);
                    pos = target;
                    segment_start = target;
                    bound = message.len();
                }

                _ => {
                    return Err(ProtoError::ReservedLabelType { offset: pos, byte });
                }
            }
        }
    }

    /// Append the name in full, with no pointer.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.bytes);
    }

    /// Append the name, as a pointer to an earlier copy where there is one
    /// ([`NameOffsets::write_compressed`]).
    pub(crate) fn write_compressed(&self, out: &mut Vec<u8>, offsets: &mut NameOffsets) {
        offsets.write_compressed(out, self);
    }

    /// Append the name in full, and record where its labels landed
    /// ([`NameOffsets::write_uncompressed`]).
    pub(crate) fn write_uncompressed(&self, out: &mut Vec<u8>, offsets: &mut NameOffsets) {
        offsets.write_uncompressed(out, self);
    }

    /// An upper bound on the heap that this name holds: its block, at its capacity, where it owns
    /// its octets, and 0 where it borrows them ([`crate::heap_block`]).
    pub fn heap_bound(&self) -> usize {
        crate::heap::bytes_bound(&self.bytes)
    }

    /// Wire length, counting length bytes and the root byte.
    pub fn wire_len(&self) -> usize {
        self.bytes.len()
    }

    /// The name as it goes on the wire: length-prefixed labels, ending in the root byte.
    ///
    /// Decompressed, validated and absolute, which is what this type holds. So a suffix of a name is
    /// a subslice of this starting at a label boundary, and a reader that walks the suffixes of a
    /// name needs no buffer of its own.
    ///
    /// Case is as it arrived. Two names that differ only in case are the same name (RFC 1035 section
    /// 2.3.3), so a caller comparing these bytes lowercases them first. [`Name`]'s own `Hash` and
    /// `PartialEq` do that already, and the zone index in `crates/zone` is the reader this exists for.
    pub fn wire(&self) -> &[u8] {
        &self.bytes
    }

    pub fn is_root(&self) -> bool {
        self.bytes.as_ref() == [0]
    }

    /// The labels, outermost first, without their length bytes. The root byte
    /// is not a label and is not yielded.
    pub fn labels(&self) -> Labels<'_> {
        Labels {
            bytes: &self.bytes,
            pos: 0,
        }
    }

    pub fn label_count(&self) -> usize {
        self.labels().count()
    }

    /// The label count that the Labels field of an RRSIG record gives for this owner: every label,
    /// less a first `*` label (RFC 4034 section 3.1.3). A count below it shows that a wildcard made
    /// the owner.
    pub fn rrsig_label_count(&self) -> usize {
        let count = self.label_count();
        match self.labels().next() {
            Some(b"*") => count - 1,
            _ => count,
        }
    }

    /// The name of the rightmost `count` labels of this one. That is the closest encloser where a
    /// wildcard made this name and `count` is the Labels field of its RRSIG record (RFC 4035
    /// section 5.3.2). The name itself where it has `count` labels or fewer.
    pub fn rightmost(&self, count: usize) -> Name<'static> {
        let mut at = self.clone().into_owned();
        while at.label_count() > count {
            match at.parent() {
                Some(parent) => at = parent.into_owned(),
                None => break,
            }
        }
        at
    }

    /// The name `*` in front of this one, which is the source of synthesis where this name is a
    /// closest encloser (RFC 4592 section 3.3.1). `None` where the result passes the 255 octets of
    /// a name.
    pub fn wildcard_child(&self) -> Option<Name<'static>> {
        let wire = [b"\x01*".as_slice(), self.wire()].concat();
        Some(Name::parse(&wire, 0).ok()?.0.into_owned())
    }

    /// The name one label up, or `None` for the root.
    ///
    /// A name's suffixes are names in their own right, so this is the bytes after the
    /// first label. Walking up is how a lookup finds the name that holds a zone, and
    /// how a zone learns which of its names exist only because something below them
    /// does.
    pub fn parent(&self) -> Option<Name<'_>> {
        if self.is_root() {
            return None;
        }
        // A name that is not the root holds at least one label, so this stays inside
        // the bytes. Both reads rely on the construction-time validation.
        let above = 1 + usize::from(self.bytes[0]);
        Some(Name {
            bytes: Cow::Borrowed(&self.bytes[above..]),
        })
    }

    /// True when `self` is `other` or sits beneath it. Comparison ignores ASCII
    /// case, as RFC 1035 section 2.3.3 requires.
    pub fn is_subdomain_of(&self, other: &Name<'_>) -> bool {
        let mine = self.label_count();
        let theirs = other.label_count();
        if theirs > mine {
            return false;
        }
        self.labels()
            .skip(mine - theirs)
            .zip(other.labels())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// What a DNAME owned by `owner`, and pointing at `target`, makes of this name.
    ///
    /// RFC 6672 section 2.2 keeps the labels of this name below the owner and replaces the
    /// owner's labels with the target's. It is built in the wire form, so no label is escaped and
    /// read back on the way. The labels kept keep their case, which is what the answer carries.
    ///
    /// No IO and no record here: only the name arithmetic, which the pipeline's answer scrub, the
    /// walk of the iterative resolver and the chain check of `zone` need. `RData::Dname` holds the
    /// target.
    pub fn rewritten(&self, owner: &Name<'_>, target: &Name<'_>) -> Rewrite {
        // A DNAME rewrites the names strictly below its owner and never the owner itself.
        if self == owner || !self.is_subdomain_of(owner) {
            return Rewrite::NotBelow;
        }
        let kept = self.wire_len() - owner.wire_len();
        if kept + target.wire_len() > Self::MAX_WIRE {
            return Rewrite::TooLong;
        }
        // The kept labels are whole labels of a valid name, and the target is a valid name, so the
        // result is a valid name of at most 255 bytes.
        let mut bytes = self.bytes[..kept].to_vec();
        target.write(&mut bytes);
        Rewrite::Into(Name {
            bytes: Cow::Owned(bytes),
        })
    }

    /// Whether these two names hold the same bytes, case included.
    ///
    /// `PartialEq` is the DNS comparison and folds case (RFC 4343), which is right everywhere but
    /// here. The case is the carrier for the case randomization of queries, so this one reads the
    /// bytes. A name that is `==` another can still differ here, and that difference is the whole
    /// point of it.
    pub fn eq_exact(&self, other: &Name<'_>) -> bool {
        self.bytes.as_ref() == other.bytes.as_ref()
    }

    /// Take ownership so the name can outlive the packet buffer, for example to
    /// go into a cache entry.
    pub fn into_owned(self) -> Name<'static> {
        Name {
            bytes: Cow::Owned(self.bytes.into_owned()),
        }
    }

    /// The same name, borrowing these bytes rather than copying them. A lookup builds its key
    /// from it, so a name that the cache owns or the packet holds is read without an allocation.
    pub fn borrowed(&self) -> Name<'_> {
        Name {
            bytes: Cow::Borrowed(&self.bytes),
        }
    }
}

/// What a DNAME makes of one name. See [`Name::rewritten`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rewrite {
    /// The name is the owner, or not below it, so the DNAME says nothing about it.
    NotBelow,
    /// The name the DNAME turns it into.
    Into(Name<'static>),
    /// The result passes 255 bytes. A server answers such a question with YXDOMAIN (RFC 6672
    /// section 2.2) rather than a longer name.
    TooLong,
}

/// Iterator over a name's labels.
pub struct Labels<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        // The name was validated on construction, so every length byte here is
        // in range and the slice cannot run short.
        let len = *self.bytes.get(self.pos)? as usize;
        if len == 0 {
            return None;
        }
        let start = self.pos + 1;
        let label = self.bytes.get(start..start + len)?;
        self.pos = start + len;
        Some(label)
    }
}

/// Case-insensitive for ASCII letters, as the DNS requires (RFC 4343). The original bytes are
/// preserved for the 0x20 randomization check of the resolver, so only comparison folds case, never
/// storage. [`Name::eq_exact`] is the one comparison that does not fold, and it exists for that
/// check alone.
impl PartialEq for Name<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes.len() == other.bytes.len()
            && self
                .bytes
                .iter()
                .zip(other.bytes.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }
}

impl Eq for Name<'_> {}

/// Must agree with `PartialEq`, so hash the case-folded bytes: `to_ascii_lowercase` folds the same
/// letters that `eq_ignore_ascii_case` folds, and no other byte.
///
/// The bytes are folded into a buffer on the stack and go to the hasher in one `write`. A write for
/// each byte cost a call into the hasher for each byte, and the cache hashes the name of each
/// query. A name is never longer than the buffer, so the loop runs once. The chunks keep each slice
/// inside the buffer whatever the length, so no index can panic. Two names that are `==` have the
/// same length, so they give the hasher the same writes. No length goes first, because the wire
/// form ends in the root byte and so no name is the start of another.
impl core::hash::Hash for Name<'_> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        let mut folded = [0u8; limit::NAME];
        for chunk in self.bytes.chunks(limit::NAME) {
            let out = &mut folded[..chunk.len()];
            for (to, from) in out.iter_mut().zip(chunk) {
                *to = from.to_ascii_lowercase();
            }
            state.write(out);
        }
    }
}

/// Presentation format (RFC 1035 section 5.1): labels joined by dots, each
/// written by [`Name::fmt_label`]. Always ends in a dot because names are
/// absolute.
impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
            return f.write_str(".");
        }
        for label in self.labels() {
            Self::fmt_label(f, label)?;
            f.write_char('.')?;
        }
        Ok(())
    }
}

impl Name<'_> {
    /// One label in presentation format (RFC 1035 section 5.1): a dot, a
    /// backslash and the bytes outside printable ASCII escaped.
    ///
    /// The bytes a master file reads as something else are escaped too: a
    /// quote, a parenthesis, a semicolon, and `@` and `$`. So a name written
    /// here reads back as the same name from a zone file.
    pub fn fmt_label(out: &mut impl fmt::Write, label: &[u8]) -> fmt::Result {
        for &byte in label {
            match byte {
                b'.' => out.write_str("\\.")?,
                b'\\' => out.write_str("\\\\")?,
                b'"' | b'(' | b')' | b';' | b'@' | b'$' => {
                    out.write_char('\\')?;
                    out.write_char(char::from(byte))?;
                }
                0x21..=0x7E => out.write_char(char::from(byte))?,
                other => write!(out, "\\{other:03}")?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// `example.com` with no compression, then a byte that must be left alone.
    const SIMPLE: &[u8] = b"\x07example\x03com\x00!";

    /// Folding the presentation form to ASCII lower case is folding the bytes of the name, for
    /// every byte: no escape holds a letter, so a byte outside A to Z, `\195` among them, keeps its
    /// form. The query log folds the text it stores this way.
    /// Break: write an escape with a letter, such as `\x{byte:02X}`, in `fmt_label`.
    #[test]
    fn the_text_in_lower_case_is_the_name_in_lower_case() {
        for byte in 0..=u8::MAX {
            let lowered = if (0x41..=0x5A).contains(&byte) {
                byte + 0x20
            } else {
                byte
            };
            let text = |byte: u8| {
                let wire = [2, b'x', byte, 0];
                Name::parse(&wire, 0).unwrap().0.to_string()
            };
            assert_eq!(text(byte).to_ascii_lowercase(), text(lowered), "{byte}");
        }
    }

    /// The labels below the owner stay, with their case, and the owner's labels become the target's.
    /// `eq_exact` refuses a pair that `==` accepts, which is the whole difference between them.
    #[test]
    fn eq_exact_reads_the_case_and_eq_does_not() {
        let mixed = Name::from_text("WwW.eXamPLe.CoM").unwrap();
        let lower = Name::from_text("www.example.com").unwrap();
        assert_eq!(mixed, lower);
        assert!(!mixed.eq_exact(&lower));
        assert!(mixed.eq_exact(&mixed.clone()));
    }

    /// The Labels count of an RRSIG leaves out a first `*`, and a `*` further down counts. The
    /// wildcard child puts `*` in front, and a name of 255 octets has no room for it.
    #[test]
    fn a_wildcard_is_counted_and_made_as_rrsig_labels_say() {
        let name = |text| Name::from_text(text).unwrap();
        assert_eq!(name("*.example.com").rrsig_label_count(), 2);
        assert_eq!(name("a.*.example.com").rrsig_label_count(), 4);
        assert_eq!(name("a.example.com").rrsig_label_count(), 3);
        assert_eq!(Name::root().rrsig_label_count(), 0);

        assert_eq!(
            name("example.com").wildcard_child(),
            Some(name("*.example.com"))
        );
        assert_eq!(Name::root().wildcard_child(), Some(name("*")));
        let long = [format!("{}.", "a".repeat(62)).repeat(4), "a".into()].concat();
        let long = name(&long);
        assert_eq!(long.wire_len(), 255);
        assert_eq!(long.wildcard_child(), None);

        assert_eq!(name("a.b.example.com").rightmost(2), name("example.com"));
        assert_eq!(name("example.com").rightmost(2), name("example.com"));
        assert_eq!(name("example.com").rightmost(0), Name::root());
    }

    #[test]
    fn a_dname_rewrites_the_names_below_its_owner() {
        let name = Name::from_text("WWW.example.com").unwrap();
        let owner = Name::from_text("example.com").unwrap();
        let target = Name::from_text("example.net").unwrap();

        let Rewrite::Into(rewritten) = name.rewritten(&owner, &target) else {
            panic!("a name below the owner is rewritten");
        };
        assert_eq!(rewritten.to_string(), "WWW.example.net.");
        assert_eq!(
            owner.rewritten(&owner, &target),
            Rewrite::NotBelow,
            "never the owner"
        );
        let beside = Name::from_text("example.org").unwrap();
        assert_eq!(beside.rewritten(&owner, &target), Rewrite::NotBelow);
    }

    /// The owner matches whatever its case, and a result of exactly 255 bytes is still a name.
    #[test]
    fn a_dname_rewrite_matches_any_case_and_reaches_255_bytes() {
        let label = "a".repeat(63);
        // 64 + 64 + 64 + 2 bytes kept below `X`, then a target of 58 + 2 + 1 bytes: 255 in all.
        let name = Name::from_text(&format!("{label}.{label}.{label}.b.X")).unwrap();
        let owner = Name::from_text("x").unwrap();
        let target = Name::from_text(&format!("{}.c", "c".repeat(57))).unwrap();

        let Rewrite::Into(rewritten) = name.rewritten(&owner, &target) else {
            panic!("a result of 255 bytes is a name");
        };
        assert_eq!(rewritten.wire_len(), Name::MAX_WIRE);
    }

    /// A DNAME can point at the root, which leaves the labels below its owner as a name of their own.
    #[test]
    fn a_dname_to_the_root_keeps_the_labels_below_its_owner() {
        let name = Name::from_text("www.example.com").unwrap();
        let owner = Name::from_text("example.com").unwrap();

        let rewritten = name.rewritten(&owner, &Name::root());

        assert_eq!(rewritten, Rewrite::Into(Name::from_text("www").unwrap()));
    }

    /// A result past 255 bytes is not a name, and RFC 6672 section 2.2 makes it YXDOMAIN.
    #[test]
    fn a_dname_result_past_255_bytes_is_too_long() {
        let label = "a".repeat(63);
        let name = Name::from_text(&format!("{label}.{label}.{label}.x")).unwrap();
        let owner = Name::from_text("x").unwrap();
        let target = Name::from_text(&format!("{label}.b")).unwrap();

        assert_eq!(name.rewritten(&owner, &target), Rewrite::TooLong);
    }

    #[test]
    fn parses_an_uncompressed_name() {
        let (name, end) = Name::parse(SIMPLE, 0).unwrap();
        assert_eq!(name.to_string(), "example.com.");
        assert_eq!(end, 13, "just past the root byte, not past the trailing !");
        assert_eq!(name.wire_len(), 13);
        assert_eq!(
            name.labels().collect::<Vec<_>>(),
            vec![b"example".as_slice(), b"com".as_slice()]
        );
    }

    #[test]
    fn an_uncompressed_name_borrows_the_packet() {
        let (name, _) = Name::parse(SIMPLE, 0).unwrap();
        assert!(
            matches!(name.bytes, Cow::Borrowed(_)),
            "the common case must not allocate"
        );
    }

    /// A borrowed view of an owned name reads the bytes of that name, case included, and copies
    /// none of them.
    #[test]
    fn a_borrowed_name_reads_the_bytes_it_borrows() {
        let owned = Name::parse(b"\x07ExAmPlE\x03com\x00", 0)
            .unwrap()
            .0
            .into_owned();
        let view = owned.borrowed();
        assert!(matches!(view.bytes, Cow::Borrowed(_)));
        assert!(std::ptr::eq(view.wire(), owned.wire()));
        assert!(view.eq_exact(&owned));
    }

    #[test]
    fn parses_the_root_name() {
        let (name, end) = Name::parse(b"\x00", 0).unwrap();
        assert!(name.is_root());
        assert_eq!(name.to_string(), ".");
        assert_eq!(end, 1);
        assert_eq!(name.label_count(), 0);
    }

    /// `mail.example.com` encoded as one new label plus a pointer to the
    /// `example.com` already in the message, exactly as a real server writes it.
    #[test]
    fn follows_a_compression_pointer() {
        // 0                     13
        // \x07example\x03com\x00 \x04mail\xC0\x00
        let mut message = b"\x07example\x03com\x00".to_vec();
        message.extend_from_slice(b"\x04mail\xC0\x00");

        let (name, end) = Name::parse(&message, 13).unwrap();
        assert_eq!(name.to_string(), "mail.example.com.");
        assert_eq!(
            end, 20,
            "past the two pointer bytes, not past where they led"
        );
        assert!(
            matches!(name.bytes, Cow::Owned(_)),
            "a reassembled name owns its bytes"
        );
    }

    #[test]
    fn follows_a_chain_of_pointers() {
        // "com" at 0, "example" + pointer at 4, "mail" + pointer at 13.
        let mut message = b"\x03com\x00".to_vec(); // 0..5
        message.extend_from_slice(b"\x07example\xC0\x00"); // 5..15
        message.extend_from_slice(b"\x04mail\xC0\x05"); // 15..22

        let (name, end) = Name::parse(&message, 15).unwrap();
        assert_eq!(name.to_string(), "mail.example.com.");
        assert_eq!(end, 22);
    }

    #[test]
    fn compressed_and_uncompressed_encodings_are_equal() {
        let mut message = b"\x07example\x03com\x00".to_vec();
        message.extend_from_slice(b"\xC0\x00");

        let (direct, _) = Name::parse(&message, 0).unwrap();
        let (via_pointer, _) = Name::parse(&message, 13).unwrap();
        assert_eq!(direct, via_pointer);
        assert_eq!(direct.to_string(), via_pointer.to_string());
    }

    // ---- hostile input ----

    #[test]
    fn rejects_a_self_pointer() {
        // A pointer at offset 0 aiming at offset 0.
        let error = Name::parse(b"\xC0\x00", 0).unwrap_err();
        assert_eq!(
            error,
            ProtoError::ForwardPointer {
                offset: 0,
                target: 0
            }
        );
    }

    #[test]
    fn rejects_a_forward_pointer() {
        // Offset 0 points at offset 4, which is where the real name sits. A loop
        // needs at least one forward jump, so refusing them ends the whole class.
        let message = b"\xC0\x04\x00\x00\x03com\x00";
        let error = Name::parse(message, 0).unwrap_err();
        assert_eq!(
            error,
            ProtoError::ForwardPointer {
                offset: 0,
                target: 4
            }
        );
    }

    #[test]
    fn rejects_a_two_step_loop() {
        // 0: pointer to 4. 4: pointer to 0. The first jump is forward, so this
        // cannot even start.
        let message = b"\xC0\x04\x00\x00\xC0\x00";
        assert!(matches!(
            Name::parse(message, 0),
            Err(ProtoError::ForwardPointer { .. })
        ));
    }

    #[test]
    fn rejects_a_pointer_past_the_end() {
        // Aims at 0x3FFF, far beyond this two-byte message. The backwards rule
        // catches it first, which is why the range check below is unreachable.
        assert_eq!(
            Name::parse(b"\xFF\xFF", 0).unwrap_err(),
            ProtoError::ForwardPointer {
                offset: 0,
                target: 0x3FFF
            }
        );
    }

    /// The backwards-only rule makes the range check redundant. A target below
    /// the pointer's own position is below the message length by construction.
    ///
    /// The check stays as defence in depth. This test records why it never fires
    /// today, so a future relaxation of the rule has to confront it.
    #[test]
    fn a_backwards_pointer_is_always_in_range() {
        // A pointer near the end of a long message, aiming backwards at a root
        // byte. Nothing here can be out of range.
        let mut message = vec![0u8; 300];
        message[298] = 0xC0;
        message[299] = 0x00;

        let (name, end) = Name::parse(&message, 298).unwrap();
        assert!(name.is_root());
        assert_eq!(end, 300);
    }

    #[test]
    fn rejects_an_oversized_label() {
        // 0x40 has the reserved 01 bit pattern, so a 64-byte label cannot even be
        // expressed. A length byte of 64 is a reserved type, not an oversized
        // label. That is worth knowing when you read the error.
        let error = Name::parse(b"\x40aaaa", 0).unwrap_err();
        assert_eq!(
            error,
            ProtoError::ReservedLabelType {
                offset: 0,
                byte: 0x40
            }
        );
    }

    #[test]
    fn rejects_both_reserved_label_types() {
        for byte in [0x40u8, 0x80] {
            let message = [byte, b'a'];
            assert_eq!(
                Name::parse(&message, 0).unwrap_err(),
                ProtoError::ReservedLabelType { offset: 0, byte }
            );
        }
    }

    #[test]
    fn accepts_the_longest_legal_label() {
        let mut message = vec![63u8];
        message.extend(std::iter::repeat_n(b'a', 63));
        message.push(0);

        let (name, end) = Name::parse(&message, 0).unwrap();
        assert_eq!(name.labels().next().unwrap().len(), 63);
        assert_eq!(end, 65);
    }

    #[test]
    fn rejects_a_name_longer_than_255_bytes() {
        // Four-byte labels ("\x03abc") repeated: 64 of them is 256 bytes before
        // the root byte.
        let mut message = Vec::new();
        for _ in 0..64 {
            message.extend_from_slice(b"\x03abc");
        }
        message.push(0);

        assert_eq!(
            Name::parse(&message, 0).unwrap_err(),
            ProtoError::NameTooLong { offset: 0 }
        );
    }

    /// The decompression bomb: a small packet whose pointers expand past the
    /// limit. The length check must fire while following pointers, not after.
    #[test]
    fn rejects_a_decompression_bomb() {
        // Each entry appends a 10-byte label and points at the previous entry.
        // The decompressed length grows by 10 per link. The packet grows by 13.
        let mut message = b"\x0Aaaaaaaaaaa\x00".to_vec();
        let mut previous = 0usize;
        for _ in 0..40 {
            let here = message.len();
            message.extend_from_slice(b"\x0Aaaaaaaaaaa");
            // A pointer is fourteen bits across two bytes. Only the low byte
            // works until the target passes 255. Past that it aims into the
            // middle of a label, which is how this test was wrong at first.
            assert!(previous <= 0x3FFF, "offset must fit a pointer");
            message.push(0xC0 | (previous >> 8) as u8);
            message.push((previous & 0xFF) as u8);
            previous = here;
        }

        let error = Name::parse(&message, previous).unwrap_err();
        assert_eq!(error, ProtoError::NameTooLong { offset: previous });
    }

    #[test]
    fn rejects_a_truncated_label() {
        // Claims seven bytes but only four follow.
        let error = Name::parse(b"\x07exam", 0).unwrap_err();
        assert_eq!(
            error,
            ProtoError::UnexpectedEnd {
                offset: 0,
                needed: 8,
                available: 5,
            }
        );
    }

    #[test]
    fn rejects_a_name_with_no_terminator() {
        let error = Name::parse(b"\x03com", 0).unwrap_err();
        assert!(matches!(error, ProtoError::UnexpectedEnd { .. }));
    }

    #[test]
    fn rejects_a_half_written_pointer() {
        let error = Name::parse(b"\x03com\xC0", 0).unwrap_err();
        assert_eq!(
            error,
            ProtoError::UnexpectedEnd {
                offset: 4,
                needed: 2,
                available: 1,
            }
        );
    }

    /// Any offset into any buffer must either parse or return an error, never
    /// panic and never loop.
    #[test]
    fn never_panics_on_arbitrary_input() {
        let corpus: &[&[u8]] = &[
            b"",
            b"\x00",
            b"\xC0",
            b"\xC0\x00",
            b"\xFF\xFF\xFF\xFF",
            b"\x3F",
            b"\x07example\x03com\x00\xC0\x00\xC0\x0D",
            &[0xC0, 0x02, 0xC0, 0x00],
            &[0x01, b'a', 0xC0, 0x00],
        ];

        for message in corpus {
            for start in 0..=message.len() {
                let _ = Name::parse(message, start);
            }
        }
    }

    // ---- comparison and presentation ----

    #[test]
    fn comparison_ignores_ascii_case() {
        let (lower, _) = Name::parse(b"\x07example\x03com\x00", 0).unwrap();
        let (mixed, _) = Name::parse(b"\x07ExAmPlE\x03COM\x00", 0).unwrap();
        assert_eq!(lower, mixed);
    }

    #[test]
    fn hashing_agrees_with_equality() {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let hash_of = |bytes: &[u8]| {
            let (name, _) = Name::parse(bytes, 0).unwrap();
            let mut hasher = DefaultHasher::new();
            name.hash(&mut hasher);
            hasher.finish()
        };

        assert_eq!(
            hash_of(b"\x07example\x03com\x00"),
            hash_of(b"\x07EXAMPLE\x03Com\x00")
        );
    }

    /// The hash of `name` under a hasher with a fixed key.
    fn fixed_hash(name: &Name<'_>) -> u64 {
        use std::hash::{BuildHasher, BuildHasherDefault};
        BuildHasherDefault::<std::collections::hash_map::DefaultHasher>::default().hash_one(name)
    }

    /// Every pair of names of one label of one byte, all 65,536 of them: two that are `==` hash
    /// the same. The equal pairs are each byte with itself and the 26 letters with their other
    /// case both ways, 256 + 52, so the loop checks each pair that the folding makes equal.
    /// Break: fold `A..Z` without `Z` in the hash.
    #[test]
    fn equal_names_hash_the_same_for_every_pair_of_bytes() {
        let names: Vec<Name<'static>> = (0..=u8::MAX)
            .map(|byte| Name::parse(&[1, byte, 0], 0).unwrap().0.into_owned())
            .collect();
        let hashes: Vec<u64> = names.iter().map(fixed_hash).collect();
        let mut equal = 0;
        for (one, one_hash) in names.iter().zip(&hashes) {
            for (two, two_hash) in names.iter().zip(&hashes) {
                if one == two {
                    equal += 1;
                    assert_eq!(one_hash, two_hash, "{one} and {two} are equal");
                }
            }
        }
        assert_eq!(equal, 308);
    }

    /// Names of random labels, with every byte value and up to the limit of 255 bytes, each beside
    /// a copy with the case of some of its letters flipped: the two are `==` and hash the same.
    /// Break: hash the raw bytes, with no fold.
    #[test]
    fn equal_names_hash_the_same_over_mixed_case() {
        // xorshift64, from a fixed seed, so a failure repeats.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut flipped = 0;
        for _ in 0..20_000 {
            let mut wire = Vec::new();
            let room = 1 + (next() % 254) as usize;
            while wire.len() + 2 <= room {
                let length = (1 + next() % 63) as usize;
                let length = length.min(room - wire.len() - 1);
                wire.push(length as u8);
                wire.extend((0..length).map(|_| next() as u8));
            }
            wire.push(0);
            let mut other = wire.clone();
            let mut at = 0;
            while other[at] != 0 {
                let end = at + 1 + usize::from(other[at]);
                for byte in &mut other[at + 1..end] {
                    if byte.is_ascii_alphabetic() && next() % 2 == 0 {
                        *byte ^= 0x20;
                    }
                }
                at = end;
            }
            if other != wire {
                flipped += 1;
            }
            let (one, _) = Name::parse(&wire, 0).unwrap();
            let (two, _) = Name::parse(&other, 0).unwrap();
            assert_eq!(one, two, "{one} and {two}");
            assert_eq!(fixed_hash(&one), fixed_hash(&two), "{one} and {two}");
        }
        assert!(
            flipped > 10_000,
            "only {flipped} names had a letter flipped"
        );
    }

    /// A hasher that keeps each write it was given.
    #[derive(Default)]
    struct Writes(Vec<Vec<u8>>);

    impl std::hash::Hasher for Writes {
        fn write(&mut self, bytes: &[u8]) {
            self.0.push(bytes.to_vec());
        }

        fn finish(&self) -> u64 {
            0
        }
    }

    fn writes_of(name: &Name<'_>) -> Vec<Vec<u8>> {
        use std::hash::Hash;
        let mut writes = Writes::default();
        name.hash(&mut writes);
        writes.0
    }

    /// The hasher gets the wire form in lower case, in one write, from the root to a name of 255
    /// bytes. Break: the loop of one `write_u8` for each byte.
    #[test]
    fn a_name_hashes_its_folded_bytes_in_one_write() {
        let mixed = Name::from_text("ExAmPlE.COM.").unwrap();
        assert_eq!(writes_of(&mixed), [b"\x07example\x03com\x00".to_vec()]);
        assert_eq!(writes_of(&Name::root()), [vec![0]]);
        let label = "A".repeat(63);
        let longest =
            Name::from_text(&format!("{label}.{label}.{label}.{}.", "B".repeat(61))).unwrap();
        assert_eq!(longest.wire_len(), 255);
        let writes = writes_of(&longest);
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0], longest.wire().to_ascii_lowercase());
    }

    #[test]
    fn storage_preserves_the_original_case() {
        // Needed for the 0x20 randomization check of the resolver. We must see the case the peer
        // sent back, even though comparison folds it.
        let (name, _) = Name::parse(b"\x07ExAmPlE\x03com\x00", 0).unwrap();
        assert_eq!(name.labels().next().unwrap(), b"ExAmPlE");
        assert_eq!(name.to_string(), "ExAmPlE.com.");
    }

    #[test]
    fn recognizes_subdomains() {
        let parse = |bytes: &'static [u8]| Name::parse(bytes, 0).unwrap().0;

        let com = parse(b"\x03com\x00");
        let example = parse(b"\x07example\x03com\x00");
        let mail = parse(b"\x04mail\x07example\x03com\x00");
        let other = parse(b"\x07example\x03net\x00");

        assert!(mail.is_subdomain_of(&example));
        assert!(mail.is_subdomain_of(&com));
        assert!(example.is_subdomain_of(&com));
        // A name is a subdomain of itself, which is what zone lookup wants.
        assert!(example.is_subdomain_of(&example));
        assert!(!com.is_subdomain_of(&example));
        assert!(!other.is_subdomain_of(&example));
        // Everything sits under the root.
        assert!(mail.is_subdomain_of(&Name::root()));
    }

    #[test]
    fn subdomain_check_ignores_case() {
        let (mail, _) = Name::parse(b"\x04mail\x07EXAMPLE\x03com\x00", 0).unwrap();
        let (example, _) = Name::parse(b"\x07example\x03COM\x00", 0).unwrap();
        assert!(mail.is_subdomain_of(&example));
    }

    #[test]
    fn subdomain_check_does_not_match_partial_labels() {
        let (evil, _) = Name::parse(b"\x0Anotexample\x03com\x00", 0).unwrap();
        let (example, _) = Name::parse(b"\x07example\x03com\x00", 0).unwrap();
        assert!(!evil.is_subdomain_of(&example));
    }

    #[test]
    fn display_escapes_dots_backslashes_and_unprintable_bytes() {
        // A label containing a literal dot, a backslash, and a control byte.
        let message = b"\x05a.b\\c\x03com\x00";
        let (name, _) = Name::parse(message, 0).unwrap();
        assert_eq!(name.to_string(), "a\\.b\\\\c.com.");

        let message = b"\x02a\x09\x03com\x00";
        let (name, _) = Name::parse(message, 0).unwrap();
        assert_eq!(name.to_string(), "a\\009.com.");
    }

    #[test]
    fn write_reproduces_the_decompressed_bytes() {
        let mut message = b"\x07example\x03com\x00".to_vec();
        message.extend_from_slice(b"\x04mail\xC0\x00");

        let (name, _) = Name::parse(&message, 13).unwrap();
        let mut out = Vec::new();
        name.write(&mut out);

        assert_eq!(out, b"\x04mail\x07example\x03com\x00");
        // And what we wrote parses back to the same name.
        let (reparsed, end) = Name::parse(&out, 0).unwrap();
        assert_eq!(reparsed, name);
        assert_eq!(end, out.len());
    }

    #[test]
    fn into_owned_outlives_the_packet() {
        let owned = {
            let message = b"\x07example\x03com\x00".to_vec();
            let (name, _) = Name::parse(&message, 0).unwrap();
            name.into_owned()
        };
        assert_eq!(owned.to_string(), "example.com.");
    }

    #[test]
    fn reads_a_name_from_text() {
        let name = Name::from_text("example.com").unwrap();
        assert_eq!(name.wire_len(), 13);
        assert_eq!(
            name.labels().collect::<Vec<_>>(),
            vec![b"example".as_slice(), b"com".as_slice()]
        );
        assert_eq!(
            name,
            Name::from_text("example.com.").unwrap(),
            "the trailing dot is optional, because the name is absolute either way"
        );
    }

    #[test]
    fn a_name_written_and_read_again_is_the_same_name() {
        // A literal dot, a backslash, and a control byte, which are what Display escapes.
        for wire in [
            b"\x07example\x03com\x00".as_slice(),
            b"\x05a.b\\c\x03com\x00".as_slice(),
            b"\x02a\x09\x03com\x00".as_slice(),
            b"\x00".as_slice(),
        ] {
            let (name, _) = Name::parse(wire, 0).unwrap();
            let round = Name::from_text(&name.to_string())
                .unwrap_or_else(|| panic!("what Display wrote: {name}"));
            assert_eq!(round.wire_len(), name.wire_len());
            assert_eq!(round, name, "{name}");
        }
    }

    /// The other direction normalizes. `\q` is the letter `q` (RFC 1035 section 5.1), so the
    /// two spellings are one name and writing it gives the shorter one. Review asked for this,
    /// because the doc comment claimed an exact inverse in both directions.
    #[test]
    fn text_that_escapes_what_it_need_not_reads_as_the_plain_name() {
        let escaped = Name::from_text("a\\q.example.").unwrap();
        assert_eq!(escaped, Name::from_text("aq.example.").unwrap());
        assert_eq!(escaped.to_string(), "aq.example.");
    }

    /// A label is refused inside the loop that reads it, so the allocation stays small.
    /// Without that, text of any length became a Vec of that length before anything looked.
    #[test]
    fn a_label_of_a_million_bytes_is_refused() {
        assert!(Name::from_text(&"a".repeat(1_000_000)).is_none());
    }

    #[test]
    fn text_refuses_what_is_not_a_name() {
        for text in [
            "",       // no name at all
            "a..b",   // an empty label
            ".a",     // an empty label at the front
            "a\\",    // an escape with nothing after it
            "a\\1",   // a digit escape needs three digits
            "a\\12",  // and still three
            "a\\256", // a byte escape past 255
            "a\\1x2", // digits that are not digits
            "a.b..",  // an empty label before the root
        ] {
            assert!(Name::from_text(text).is_none(), "{text:?}");
        }

        let label = "a".repeat(64);
        assert!(Name::from_text(&label).is_none(), "a 64 byte label");
        let long = vec!["a".repeat(63); 5].join(".");
        assert!(Name::from_text(&long).is_none(), "320 bytes of name");
    }

    #[test]
    fn text_reads_the_root_and_the_longest_legal_name() {
        assert!(Name::from_text(".").unwrap().is_root());

        // Four 49 byte labels and one 48 byte label: 5 length bytes, 244 label bytes
        // and the root byte make 250.
        let mut labels = vec!["a".repeat(49); 4];
        labels.push("a".repeat(48));
        let name = Name::from_text(&labels.join(".")).unwrap();
        assert_eq!(name.wire_len(), 250);
        assert_eq!(name.label_count(), 5);
    }

    #[test]
    fn a_name_walks_up_to_the_root() {
        let (name, _) = Name::parse(b"\x04mail\x07example\x03com\x00", 0).unwrap();
        let parent = name.parent().unwrap();
        assert_eq!(parent.to_string(), "example.com.");
        let grandparent = parent.parent().unwrap();
        assert_eq!(grandparent.to_string(), "com.");
        assert!(grandparent.parent().unwrap().is_root());
        assert!(Name::root().parent().is_none(), "nothing is above the root");
    }

    /// The bytes a master file reads as something else are escaped, and the text reads back as
    /// the same name.
    #[test]
    fn a_name_writes_what_a_master_file_reads_back() {
        let written = r#"a\;b\(c\)\"d\@\$\001\.e.example."#;
        let name = Name::from_text(written).unwrap();
        let first: Vec<u8> = name.labels().next().unwrap().to_vec();
        assert_eq!(first, b"a;b(c)\"d@$\x01.e");
        assert_eq!(name.to_string(), written);
    }
}
