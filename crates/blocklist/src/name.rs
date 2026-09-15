//! A name a rule is about, and the name a request asks for.
//!
//! Both are stored the same way: the labels in reverse order, each one with its length in
//! front of it. `ads.example.com` is `\x03com\x07example\x03ads`. Two reasons for that
//! shape, and a set of names in `set.rs` is what needs it.
//!
//! Reversed, because the subtree question is about ancestors. `ads.example.com` sits under
//! `example.com`, and reversing makes the ancestor a prefix of the name. A sorted set
//! answers a prefix question with a binary search.
//!
//! Length-prefixed, because a DNS label is bytes and one of the bytes it can hold is a
//! dot. The name whose third label is the two bytes `a.b` is not the name with the two
//! labels `a` and `b`. Joining labels with dots makes those two the same bytes. With the
//! length in front they differ at the first byte, so a byte comparison is a label
//! comparison.
//!
//! See `docs/04-blocking-and-first-deploy/01-blocklist-engine.md`.

/// Why some text is not a name this server can look up.
///
/// A detail enum, not the crate error: the crate has one error type (`BlocklistError`),
/// which wraps this. A reader turns it into a count, and the command line turns it into a
/// message about one line of a file, so it carries the numbers and a `Display`
/// (`06-rust-style.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameProblem {
    /// Nothing, or nothing but a trailing dot.
    Empty,
    /// Longer than a name can be.
    TooLong { bytes: usize, limit: usize },
    /// One label longer than a label can be.
    LabelTooLong { bytes: usize, limit: usize },
    /// Two dots together, or a leading dot.
    EmptyLabel,
    /// More labels than a name can carry.
    TooManyLabels { limit: usize },
    /// A byte a name cannot hold.
    Character { byte: u8 },
    /// A byte outside ASCII.
    ///
    /// Its own answer, rather than one of `Character`, because the way to a name is
    /// different: such a name needs the A-label form, which is IDNA and is not in this
    /// build. The widely used lists publish the A-label form already.
    NotAscii,
}

impl core::fmt::Display for NameProblem {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => write!(out, "it is empty"),
            Self::TooLong { bytes, limit } => {
                write!(out, "it is {bytes} bytes, and a name holds {limit}")
            }
            Self::LabelTooLong { bytes, limit } => {
                write!(out, "a label is {bytes} bytes, and a label holds {limit}")
            }
            Self::EmptyLabel => write!(
                out,
                "it has an empty label, so two dots are together or the first one starts it"
            ),
            Self::TooManyLabels { limit } => write!(out, "it has more than {limit} labels"),
            Self::Character { byte } => write!(
                out,
                "it holds the byte {byte:#04x}, and a name holds letters, digits, - and _"
            ),
            Self::NotAscii => write!(
                out,
                "it is not ASCII, and this build does not turn such a name into its A-label form"
            ),
        }
    }
}

/// The longest text form of a name, in bytes (RFC 1035 section 2.3.4).
const MAX_TEXT: usize = 253;

/// The longest label, in bytes.
const MAX_LABEL: usize = 63;

/// The most labels a name of `MAX_TEXT` bytes can hold, at one byte each.
const MAX_LABELS: usize = 127;

/// The longest encoded name: every label byte, plus one length byte per label.
///
/// The dots go and the length bytes arrive, so this is the text limit plus one. A name of
/// one 253 byte label is 254 bytes encoded, and so is `a.a.a...` of the same length.
const MAX_ENCODED: usize = MAX_TEXT + 1;

/// One name from a source or from the configuration, normalized and encoded.
///
/// Normalized means lower case with a trailing dot taken off. Both are spellings of one
/// name rather than rules about which names are allowed, so this does them rather than
/// refusing the text.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name {
    /// The reversed length-prefixed labels, and nothing after them.
    encoded: Box<[u8]>,
}

impl Name {
    /// The longest text form, in bytes.
    pub const MAX_TEXT: usize = MAX_TEXT;

    /// The longest label, in bytes.
    pub const MAX_LABEL: usize = MAX_LABEL;

    /// The longest encoded form, in bytes.
    pub const MAX_ENCODED: usize = MAX_ENCODED;

    /// Read one name, normalize it, and encode it.
    pub fn new(text: &[u8]) -> Result<Self, NameProblem> {
        let mut buffer = [0u8; MAX_ENCODED];
        let written = encode(text, &mut buffer)?;
        Ok(Self {
            encoded: Box::from(&buffer[..written]),
        })
    }

    /// The reversed length-prefixed labels.
    pub fn encoded(&self) -> &[u8] {
        &self.encoded
    }

    /// The labels, innermost first, which is the order they are stored in.
    pub fn labels(&self) -> Labels<'_> {
        labels(&self.encoded)
    }
}

/// The labels of an encoded name, innermost first, without their length bytes.
///
/// It takes the bytes rather than a `Name`, because a set holds the bytes and a matched
/// rule is read back out of one.
pub fn labels(encoded: &[u8]) -> Labels<'_> {
    Labels { encoded, at: 0 }
}

/// An encoded name as somebody wrote it: outermost label first, dots between.
///
/// Every byte of an encoded name passed the character rules, so this is ASCII. Bytes that
/// did not come from this crate print as the replacement character rather than panicking.
pub fn text_of(encoded: &[u8]) -> String {
    let mut labels: Vec<&[u8]> = labels(encoded).collect();
    labels.reverse();
    let mut out = String::with_capacity(encoded.len());
    for (at, label) in labels.iter().enumerate() {
        if at > 0 {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(label));
    }
    out
}

impl core::fmt::Display for Name {
    /// The name as somebody wrote it: outermost label first, dots between.
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str(&text_of(&self.encoded))
    }
}

/// The labels of an encoded name, innermost first, without their length bytes.
pub struct Labels<'a> {
    encoded: &'a [u8],
    at: usize,
}

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let length = usize::from(*self.encoded.get(self.at)?);
        let from = self.at + 1;
        let label = self.encoded.get(from..from + length)?;
        self.at = from + length;
        Some(label)
    }
}

/// The name a request asks about, encoded once for every set it is tested against.
///
/// It holds its bytes inline, so a request allocates nothing. A group with five sources
/// reverses the name once and searches five sets with it.
#[derive(Debug, Clone, Copy)]
pub struct Key {
    buffer: [u8; MAX_ENCODED],
    written: usize,
    /// Where each label ends, from the shortest prefix to the whole name, and how many there
    /// are. Computed once here rather than once per set: a request with three sources asked for
    /// the ancestors eight times, and each call walked the name again. Found by review.
    ends: [u8; MAX_LABELS],
    labels: usize,
}

impl Key {
    /// The key for a name whose labels arrive outermost first, as they do on the wire.
    ///
    /// Every ASCII letter goes to lower case on the way in, because a DNS name is
    /// case-insensitive (RFC 1035 section 2.3.3) and a rule is stored in lower case.
    /// `None` where the labels are not a name: too many of them, one of them too long, or
    /// too many bytes together. A query name is checked before it reaches here, so `None`
    /// is a caller that built one by hand.
    pub fn new<'a>(labels: impl IntoIterator<Item = &'a [u8]>) -> Option<Self> {
        let mut seen: [&[u8]; MAX_LABELS] = [b""; MAX_LABELS];
        let mut count = 0;
        for label in labels {
            if label.is_empty() || label.len() > MAX_LABEL || count == MAX_LABELS {
                return None;
            }
            seen[count] = label;
            count += 1;
        }

        let mut buffer = [0u8; MAX_ENCODED];
        let mut ends = [0u8; MAX_LABELS];
        let mut written = 0;
        for (at, label) in seen[..count].iter().rev().enumerate() {
            let end = written + 1 + label.len();
            if end > MAX_ENCODED {
                return None;
            }
            buffer[written] = u8::try_from(label.len()).ok()?;
            for (byte_at, byte) in label.iter().enumerate() {
                buffer[written + 1 + byte_at] = byte.to_ascii_lowercase();
            }
            written = end;
            // Every prefix that ends on a label boundary, in the order they are written, which
            // is shortest first.
            ends[at] = u8::try_from(written).ok()?;
        }
        Some(Self {
            buffer,
            written,
            ends,
            labels: count,
        })
    }

    /// The reversed length-prefixed labels.
    pub fn encoded(&self) -> &[u8] {
        &self.buffer[..self.written]
    }

    /// This name and every name above it, longest first.
    ///
    /// An ancestor is a prefix of the encoded form, so this yields prefixes. For
    /// `ads.example.com` it yields the whole name, then `example.com`, then `com`. The
    /// longest comes first, so the first set that answers answers with its most specific
    /// rule.
    pub fn ancestors(&self) -> Ancestors<'_> {
        Ancestors {
            encoded: self.encoded(),
            ends: (self.ends, self.labels),
            at: 0,
        }
    }
}

impl From<&Name> for Key {
    /// The same bytes, so this changes nothing about the name.
    ///
    /// It is here for a test and for the command line, where a rule and a question are the
    /// same text. The query path builds a key from a wire name's labels instead.
    fn from(name: &Name) -> Self {
        let mut buffer = [0u8; MAX_ENCODED];
        let encoded = name.encoded();
        let written = encoded.len().min(MAX_ENCODED);
        buffer[..written].copy_from_slice(&encoded[..written]);

        // The boundaries of the bytes just copied, so the ancestors are ready without walking
        // the name again.
        let mut ends = [0u8; MAX_LABELS];
        let mut labels = 0;
        let mut at = 0;
        while at < written && labels < MAX_LABELS {
            let length = usize::from(buffer[at]);
            at = at + 1 + length;
            if at > written {
                break;
            }
            match u8::try_from(at) {
                Ok(end) => ends[labels] = end,
                Err(_) => break,
            }
            labels += 1;
        }

        Self {
            buffer,
            written,
            ends,
            labels,
        }
    }
}

/// A name and every name above it, longest first.
pub struct Ancestors<'a> {
    encoded: &'a [u8],
    ends: ([u8; MAX_LABELS], usize),
    at: usize,
}

impl<'a> Iterator for Ancestors<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let (ends, count) = self.ends;
        if self.at >= count {
            return None;
        }
        // Counted from the shortest prefix, walked from the longest.
        let end = usize::from(ends[count - 1 - self.at]);
        self.at += 1;
        self.encoded.get(..end)
    }
}

/// Write `text` as reversed length-prefixed labels, normalized, into `out`.
///
/// Returns how many bytes it wrote. Nothing here allocates: the label positions go in one
/// fixed array, because a name of 253 bytes holds at most 127 labels.
fn encode(text: &[u8], out: &mut [u8; MAX_ENCODED]) -> Result<usize, NameProblem> {
    // One trailing dot is a spelling of the same name. Two is an empty label, which the
    // loop below refuses.
    let text = match text.strip_suffix(b".") {
        Some(shorter) => shorter,
        None => text,
    };
    if text.is_empty() {
        return Err(NameProblem::Empty);
    }
    if text.len() > MAX_TEXT {
        return Err(NameProblem::TooLong {
            bytes: text.len(),
            limit: MAX_TEXT,
        });
    }

    let mut labels: [(usize, usize); MAX_LABELS] = [(0, 0); MAX_LABELS];
    let mut count = 0;
    let mut from = 0;
    for at in 0..=text.len() {
        let boundary = at == text.len() || text[at] == b'.';
        if !boundary {
            continue;
        }
        let label = &text[from..at];
        if label.is_empty() {
            return Err(NameProblem::EmptyLabel);
        }
        if label.len() > MAX_LABEL {
            return Err(NameProblem::LabelTooLong {
                bytes: label.len(),
                limit: MAX_LABEL,
            });
        }
        for byte in label {
            check(*byte)?;
        }
        if count == MAX_LABELS {
            return Err(NameProblem::TooManyLabels { limit: MAX_LABELS });
        }
        labels[count] = (from, at);
        count += 1;
        from = at + 1;
    }

    let mut written = 0;
    for (from, to) in labels[..count].iter().rev() {
        let label = &text[*from..*to];
        // The text fits `MAX_TEXT`, and this is that with the dots turned into length
        // bytes and one more length byte, which is `MAX_ENCODED`.
        let length = u8::try_from(label.len()).map_err(|_| NameProblem::LabelTooLong {
            bytes: label.len(),
            limit: MAX_LABEL,
        })?;
        if written + 1 + label.len() > MAX_ENCODED {
            return Err(NameProblem::TooLong {
                bytes: text.len(),
                limit: MAX_TEXT,
            });
        }
        out[written] = length;
        for (at, byte) in label.iter().enumerate() {
            out[written + 1 + at] = byte.to_ascii_lowercase();
        }
        written += 1 + label.len();
    }
    Ok(written)
}

/// Whether one byte belongs in a name.
pub(crate) fn allowed(byte: u8) -> bool {
    byte.is_ascii()
        && (byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_')
}

/// Whether these bytes are one name as this crate stores one.
///
/// The rules `Name::new` applies, over the encoded form rather than the text: a run of
/// length-prefixed labels that ends where the bytes end, every label inside `MAX_LABEL`, at most
/// `MAX_LABELS` of them, the whole thing inside `MAX_ENCODED`, and every byte one a name can hold.
/// Lower case only, because that is what the encoder writes and what a lookup builds.
///
/// It exists for the artifact, which reads sets off a disk. An entry that is not a name this build
/// would have accepted is a rule nothing can ever match, and one that is not lower case is a rule
/// that silently blocks nothing. Found by review.
pub(crate) fn is_stored_name(encoded: &[u8]) -> bool {
    if encoded.is_empty() || encoded.len() > MAX_ENCODED {
        return false;
    }
    let mut at = 0;
    let mut count = 0;
    while at < encoded.len() {
        let Some(length) = encoded.get(at).copied().map(usize::from) else {
            return false;
        };
        if length == 0 || length > MAX_LABEL {
            return false;
        }
        let Some(to) = at.checked_add(1 + length) else {
            return false;
        };
        let Some(label) = encoded.get(at + 1..to) else {
            return false;
        };
        if !label.iter().copied().all(allowed) {
            return false;
        }
        count += 1;
        if count > MAX_LABELS {
            return false;
        }
        at = to;
    }
    at == encoded.len()
}

fn check(byte: u8) -> Result<(), NameProblem> {
    if !byte.is_ascii() {
        return Err(NameProblem::NotAscii);
    }
    if byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' {
        return Ok(());
    }
    Err(NameProblem::Character { byte })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name {
        Name::new(text.as_bytes()).expect("a name")
    }

    /// The encoding is written out by hand here rather than taken from the code, because a
    /// round trip proves the two halves agree and not that either one is right.
    #[test]
    fn a_name_is_stored_with_its_labels_reversed_and_measured() {
        assert_eq!(
            name("ads.example.com").encoded(),
            b"\x03com\x07example\x03ads"
        );
        assert_eq!(name("com").encoded(), b"\x03com");
        assert_eq!(name("a.b").encoded(), b"\x01b\x01a");
    }

    /// A trailing dot and upper case are two spellings of one name.
    #[test]
    fn a_name_is_normalized_rather_than_refused() {
        assert_eq!(
            name("Ads.Example.COM.").encoded(),
            name("ads.example.com").encoded()
        );
        assert_eq!(name("EXAMPLE.com").to_string(), "example.com");
    }

    /// The text form comes back out, which an export and a report need.
    #[test]
    fn a_name_prints_the_way_somebody_wrote_it() {
        assert_eq!(name("ads.example.com").to_string(), "ads.example.com");
        assert_eq!(name("_dmarc.example.com").to_string(), "_dmarc.example.com");
    }

    /// `_` is in a real name, so it is in the alphabet.
    #[test]
    fn an_underscore_is_a_name_byte() {
        assert!(Name::new(b"_dmarc.example.com").is_ok());
    }

    /// Nothing refuses a name for being short. `com` blocks every commercial domain, and
    /// an operator who writes it means it.
    #[test]
    fn one_label_is_a_name() {
        assert!(Name::new(b"com").is_ok());
    }

    #[test]
    fn what_is_not_a_name() {
        assert_eq!(Name::new(b""), Err(NameProblem::Empty));
        assert_eq!(Name::new(b"."), Err(NameProblem::Empty));
        assert_eq!(Name::new(b".."), Err(NameProblem::EmptyLabel));
        assert_eq!(Name::new(b".example.com"), Err(NameProblem::EmptyLabel));
        assert_eq!(Name::new(b"a..b"), Err(NameProblem::EmptyLabel));
        assert_eq!(
            Name::new(b"ads example.com"),
            Err(NameProblem::Character { byte: b' ' })
        );
        assert_eq!(
            Name::new("ads.exämple.com".as_bytes()),
            Err(NameProblem::NotAscii)
        );
        assert_eq!(
            Name::new(b"xn--80ak6aa92e.com").map(|name| name.to_string()),
            Ok(String::from("xn--80ak6aa92e.com")),
            "the A-label form is ASCII and is a name"
        );
    }

    #[test]
    fn a_label_and_a_name_have_lengths() {
        let label = vec![b'a'; MAX_LABEL];
        assert!(Name::new(&label).is_ok());

        let long = vec![b'a'; MAX_LABEL + 1];
        assert_eq!(
            Name::new(&long),
            Err(NameProblem::LabelTooLong {
                bytes: MAX_LABEL + 1,
                limit: MAX_LABEL
            })
        );

        // Labels of 63 bytes with dots between them, up to the limit and one past it.
        let longest: String = std::iter::repeat_n("a".repeat(63), 4)
            .collect::<Vec<_>>()
            .join(".");
        assert_eq!(longest.len(), 255);
        assert!(matches!(
            Name::new(longest.as_bytes()),
            Err(NameProblem::TooLong { bytes: 255, .. })
        ));
        assert!(Name::new(&longest.as_bytes()[..MAX_TEXT]).is_ok());
    }

    /// The encoded form of the longest name fits the buffer, which is what `MAX_ENCODED`
    /// is for.
    ///
    /// Encoding takes the dots out and puts one length byte per label in, so it is always
    /// the text length plus one, whatever the labels are. The longest name is 253 bytes of
    /// text, so the buffer holds 254.
    #[test]
    fn the_longest_name_fits_the_encoded_limit() {
        let longest = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(longest.len(), MAX_TEXT);
        let name = Name::new(longest.as_bytes()).expect("253 bytes of labels is a name");
        assert_eq!(name.encoded().len(), MAX_ENCODED);

        let one = Name::new(b"a").expect("one label of one byte");
        assert_eq!(one.encoded().len(), 2);
    }

    /// A key is the same bytes as the rule it is tested against, and lower case.
    #[test]
    fn a_key_holds_what_a_name_holds() {
        let key = Key::new([b"Ads".as_slice(), b"Example", b"COM"]).expect("a key");
        assert_eq!(key.encoded(), name("ads.example.com").encoded());
        assert_eq!(Key::from(&name("ads.example.com")).encoded(), key.encoded());
    }

    /// The ancestors are the prefixes, longest first, and the whole name is one of them.
    #[test]
    fn a_key_walks_itself_and_then_upwards() {
        let key = Key::from(&name("img.ads.example.com"));
        let walked: Vec<Vec<u8>> = key.ancestors().map(<[u8]>::to_vec).collect();
        assert_eq!(
            walked,
            vec![
                b"\x03com\x07example\x03ads\x03img".to_vec(),
                b"\x03com\x07example\x03ads".to_vec(),
                b"\x03com\x07example".to_vec(),
                b"\x03com".to_vec(),
            ]
        );
    }

    /// A key from labels that are not a name says so rather than holding half of one.
    #[test]
    fn a_key_refuses_what_is_not_a_name() {
        assert!(Key::new([b"".as_slice()]).is_none());
        let long = vec![b'a'; MAX_LABEL + 1];
        assert!(Key::new([long.as_slice()]).is_none());
        let label = vec![b'a'; MAX_LABEL];
        let many: Vec<&[u8]> = std::iter::repeat_n(label.as_slice(), 5).collect();
        assert!(
            Key::new(many).is_none(),
            "five labels of 63 bytes are more bytes than a name holds"
        );
    }

    /// The root name is no labels. A key for it is empty, walks to nothing, and matches no
    /// rule, which is right: nobody blocks the root. It must not panic.
    #[test]
    fn the_root_is_an_empty_key_that_matches_nothing() {
        let root = Key::new(core::iter::empty::<&[u8]>()).expect("no labels is the root");
        assert!(root.encoded().is_empty());
        assert_eq!(root.ancestors().count(), 0);

        // A source rule of `.` is refused, because it would block everything and nobody
        // publishes one.
        assert_eq!(Name::new(b"."), Err(NameProblem::Empty));
    }

    /// A label holding a dot is one label, and it is not the two labels around it. This is
    /// what the length prefix buys.
    #[test]
    fn a_dot_inside_a_label_is_not_a_boundary() {
        let joined = Key::new([b"a.b".as_slice(), b"example", b"com"]).expect("a key");
        let separate = Key::new([b"a".as_slice(), b"b", b"example", b"com"]).expect("a key");
        assert_ne!(joined.encoded(), separate.encoded());
    }
}
