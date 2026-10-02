//! The compiled set as bytes, so a restart does not fetch every source again.
//!
//! One file per source holds the four sets, the counts, and what the body it was compiled from
//! was. The format is in `04-blocking-and-first-deploy/02-atomic-list-compilation.md`, and this
//! module is the only place that writes or reads it.
//!
//! Nothing here touches a file. Encoding is bytes in and bytes out, which is what keeps this
//! crate pure: `blocklist-sources` writes what this produces and hands back what it read.
//!
//! Two rules the decoder keeps, because the file is on disk where anything can happen to it.
//!
//! The trailing checksum is verified before a single length inside is believed. A length is a
//! number somebody else wrote, and allocating from one before the hash is checked is how a
//! crafted file exhausts a machine.
//!
//! A checksum that matches says the file is one this server wrote. It says nothing about the
//! shape inside, because this server can have written a set with a bug in it. So every offset
//! is checked against the buffer, the offsets have to ascend, the last one has to be the buffer
//! length, every entry has to be a run of length-prefixed labels that ends where the entry ends,
//! and the entries have to be in the order a binary search needs. The matcher's safety rests on
//! the first four, and its answers rest on the last one.

use crate::compile::{Checksum, Compiled, Counts, Exceptions, Rules, SourceId};
use crate::set::Names;

/// What the file starts with, so a file that is not one is refused before anything else.
pub const MAGIC: [u8; 4] = *b"ARBL";

/// The format this build writes.
///
/// A file of another version is not read. It is not an error either: the body beside it is
/// compiled again, which costs a sort and no network request.
pub const VERSION: u16 = 2;

/// The most an artifact this build reads can be.
///
/// A gate refuses a compiled set above `max_compiled_bytes`, 256 mebibytes
/// (`02-atomic-list-compilation.md`). The offsets add about a sixth of the buffer and the header
/// is small, so 320 mebibytes holds anything this server wrote with room to spare.
///
/// The number is a quarter over the gate rather than double it, because reading one costs the file
/// and the sets it becomes at the same moment. Twice the gate meant a peak of a gibibyte to read a
/// file this server would never write. Found by review.
pub const MAX_BYTES: u64 = 320 * 1024 * 1024;

/// How many sets an artifact holds: block exact, block subtree, allow exact, allow subtree.
const SETS: usize = 4;

/// Why an artifact was not read.
///
/// A detail enum, the same way `Invalid` carries why a line is not a rule. The caller turns
/// one of these into a log line and a fetch, because an artifact that does not read is a body
/// to compile again rather than a reason to stop.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArtifactProblem {
    /// Not a file this build writes at all.
    #[error("does not start with {:?}", MAGIC)]
    NotAnArtifact,
    /// A version this build does not read. The body beside it is compiled again.
    #[error("is version {found}, and this build reads version {VERSION}")]
    Version { found: u16 },
    /// The file ends inside a field.
    #[error("ends after {read} bytes, inside a field that needs {wanted} more")]
    Short { read: usize, wanted: usize },
    /// The trailing checksum is not the one over the bytes in front of it.
    #[error("does not match its own checksum, so it is not the file this server wrote")]
    Checksum,
    /// Bytes past the last thing the format describes.
    #[error("holds {extra} bytes past its last set, and nothing describes them")]
    Trailing { extra: usize },
    /// A field that has to be text is not.
    #[error("holds a {field} that is not text")]
    NotText { field: &'static str },
    /// Text this server will not put in a record or a log line.
    ///
    /// What the fetch path accepted was bounded by what hyper accepts in a header, and a file on
    /// disk is bounded by nothing. Review found the read applying fewer rules than the fetch, and
    /// then found one message standing for two reasons.
    #[error("holds a {field} that {why}")]
    UnusableText {
        field: &'static str,
        why: TextProblem,
    },
    /// The id in the file is not one this build accepts.
    #[error("names a source id this build refuses: {problem}")]
    Id { problem: crate::compile::IdProblem },
    /// One set's offsets do not describe its buffer.
    #[error("set {set} is not a set: {why}")]
    Set { set: usize, why: SetProblem },
}

/// Why a text field is not text this server keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TextProblem {
    /// More bytes than the field holds.
    #[error("is {bytes} bytes, and one field holds {limit}")]
    TooLong { bytes: usize, limit: usize },
    /// A byte outside printable ASCII. A control byte is an escape sequence somebody wrote to
    /// move a terminal cursor, and anything above ASCII is not what a URL or an HTTP header value
    /// is made of. Review named the second half: a control byte alone left `"café"` accepted here
    /// and refused by the request builder later.
    #[error("holds a byte that is not printable ASCII")]
    NotPrintable,
}

/// Why one set's bytes are not a set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SetProblem {
    /// No offsets at all. Even an empty set carries the sentinel.
    #[error("carries no offsets, and an empty set still carries the one that ends it")]
    NoSentinel,
    /// An offset past the end of the buffer.
    #[error("offset {at} is {offset}, and the buffer is {bytes} bytes")]
    OutOfBuffer {
        at: usize,
        offset: u32,
        bytes: usize,
    },
    /// Two offsets in the wrong order, or a name of no bytes.
    #[error("offset {at} is {offset}, which is not past the {before} in front of it")]
    NotAscending { at: usize, offset: u32, before: u32 },
    /// The last offset is not the buffer length, so the buffer holds bytes no name claims.
    #[error("ends at {offset}, and its buffer is {bytes} bytes")]
    ShortSentinel { offset: u32, bytes: usize },
    /// One entry is not a run of length-prefixed labels ending where the entry ends.
    #[error("entry {at} is not a run of labels that ends where the entry does")]
    NotLabels { at: usize },
    /// Two entries in the wrong order, which a binary search cannot answer over.
    #[error("entry {at} sorts before the one in front of it, and a search needs them in order")]
    Unsorted { at: usize },
}

/// A `path` source's validators, which are what it has instead of an entity tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Local {
    pub bytes: u64,
    /// Seconds since the epoch, as the filesystem reported them.
    pub modified: i64,
}

/// The shapes inside `unsupported`, for the report `03-abp-syntax.md` needs.
///
/// One number called `unsupported` cannot answer "nine modifier rules and 22 regular
/// expressions", and that is the answer an operator wants when a list stops working. Every one
/// of these is zero until that feature reads Adblock Plus syntax. The fields are here now
/// How many lines of each shape a body held, as the artifact writes them.
///
/// The reader's own tally (`crate::line::UnreadCounts`), under the name this format has used since
/// version 1. One type rather than two that hold the same seven numbers: the counts an operator reads
/// and the counts on disk are the same counts (`03-abp-syntax.md`).
pub type Unread = crate::line::UnreadCounts;

/// What the artifact says about the body it was compiled from.
///
/// The content-bound half of a source's record. The attempt half is a separate file, because
/// nothing here changes when a fetch fails (`02-atomic-list-compilation.md`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Record {
    /// The URL, or the path inside the config root. Recorded beside the fingerprint and not
    /// part of it: the compiled bytes do not depend on where the body came from, and a URL
    /// somebody corrected has to leave the old content serving.
    pub url: String,
    /// The entity tag of the body this was compiled from, for a conditional request.
    pub etag: Option<String>,
    /// The origin's own `Last-Modified`. Never a local time: a local time asks a question
    /// about somebody else's clock.
    pub modified: Option<String>,
    /// How the stored body is encoded, which is often gzip. A reader that guesses is a reader
    /// that fails after a publisher changes something.
    pub encoding: Option<String>,
    /// A `path` source's size and modification time.
    pub local: Option<Local>,
    /// When this server fetched the body, in seconds since the epoch.
    pub fetched: i64,
    /// The body as fetched, hashed. The artifact and the body are a matched pair or they are
    /// not, and this is what says which.
    pub body: Checksum,
    /// The breakdown of what the reader did not read.
    pub unread: Unread,
    /// The count the publisher declared in the body's own header.
    ///
    /// Zero on disk means the header declared nothing, so `Some(0)` reads back as `None`. A
    /// publisher who writes `# Entries: 0` is declaring an empty list, which the floor gate
    /// refuses before this is ever written. The reader that fills this field maps a declared zero
    /// to `None` for that reason (`02-atomic-list-compilation.md`).
    pub declared: Option<u32>,
    /// The expiry the publisher declared, in minutes. Zero on disk means none, the same way.
    pub expires: Option<u32>,
    /// The list's own title, in the publisher's words. Empty on disk means none.
    pub title: Option<String>,
    /// The list's own version, in the publisher's words. Empty on disk means none.
    pub listver: Option<String>,
}

/// One artifact, read back.
///
/// The scope is not in the file. It is a configuration value, and the fingerprint is what says
/// the file was compiled under the configuration a revision names, so the caller supplies it
/// from the source it is loading. Putting it in the file would let the two disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    pub id: SourceId,
    pub inputs: Checksum,
    pub rules: Rules,
    pub counts: Counts,
    pub record: Record,
}

impl Artifact {
    /// This artifact as a compiled set, under the scope the configuration names.
    #[must_use]
    pub fn compiled(self, scope: Exceptions) -> Compiled {
        Compiled {
            id: self.id,
            rules: self.rules,
            scope,
            counts: self.counts,
            inputs: self.inputs,
        }
    }
}

/// One compiled set and its record, as the bytes of a file.
///
/// The scope of the compiled set is not written. It is covered by the fingerprint, so a scope
/// this build is not running makes the whole artifact stale rather than making one field wrong.
#[must_use]
pub fn encode(compiled: &Compiled, record: &Record) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(compiled.inputs.as_bytes());
    text(&mut out, compiled.id.as_str());
    text(&mut out, &record.url);
    text(&mut out, record.etag.as_deref().unwrap_or_default());
    text(&mut out, record.modified.as_deref().unwrap_or_default());
    text(&mut out, record.encoding.as_deref().unwrap_or_default());

    let local = record.local.unwrap_or_default();
    out.extend_from_slice(&local.bytes.to_le_bytes());
    out.extend_from_slice(&local.modified.to_le_bytes());
    out.extend_from_slice(&record.fetched.to_le_bytes());
    out.extend_from_slice(record.body.as_bytes());

    let counts = &compiled.counts;
    for number in [
        counts.lines,
        counts.candidates,
        counts.rules,
        counts.duplicates,
        counts.ignored,
        counts.unsupported,
        counts.invalid,
        // Version 2 added these two. A `$badfilter` line is a rule the publisher wrote that removes
        // another rule they wrote, so a record of what a body held has to say how many went
        // (`03-abp-syntax.md`).
        counts.cancelled,
        counts.cancels_unmatched,
    ] {
        out.extend_from_slice(&number.to_le_bytes());
    }
    let unread = &record.unread;
    for number in [
        unread.modifier,
        unread.regex,
        unread.wildcard,
        unread.leading_dot,
        unread.cosmetic,
        unread.url,
        unread.other,
    ] {
        out.extend_from_slice(&number.to_le_bytes());
    }
    out.extend_from_slice(&record.declared.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&record.expires.unwrap_or(0).to_le_bytes());
    text(&mut out, record.title.as_deref().unwrap_or_default());
    text(&mut out, record.listver.as_deref().unwrap_or_default());

    for set in compiled.rules.sets() {
        let (buffer, offsets) = set.parts();
        // The number of names rather than the number of offsets. The sentinel is not a name,
        // and a reader that has to remember to subtract one is a reader that forgets.
        //
        // Neither of these two numbers can saturate. `Names` refuses a buffer that outgrows a
        // `u32` when it is built (`BlocklistError::TooManyBytes`), and a name takes at least two
        // bytes, so a set that fits a `u32` of bytes holds fewer than `u32::MAX` names. The
        // saturation is here because the conversion has to answer something, and a `Result` on
        // this function would push an impossible case onto every caller. Found by review asking
        // what a wrong length would write.
        let entries = u32::try_from(set.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&entries.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(buffer.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for offset in offsets {
            out.extend_from_slice(&offset.to_le_bytes());
        }
        out.extend_from_slice(buffer);
    }

    let checksum = blake3::hash(&out);
    out.extend_from_slice(checksum.as_bytes());
    out
}

/// The bytes of a file, read back as a set and a record.
///
/// The order is the point: the checksum first, over everything else, and only then the fields.
pub fn decode(bytes: &[u8]) -> Result<Artifact, ArtifactProblem> {
    // The trailing checksum, and the bytes it is over. A file shorter than the header and the
    // checksum together is not one of ours, and saying so is cheaper than reading it.
    let (body, found) = bytes
        .len()
        .checked_sub(32)
        .map(|at| bytes.split_at(at))
        .ok_or(ArtifactProblem::Short {
            read: bytes.len(),
            wanted: 32 - bytes.len().min(32),
        })?;
    if body.len() < MAGIC.len() + 2 {
        return Err(ArtifactProblem::NotAnArtifact);
    }
    if body[..MAGIC.len()] != MAGIC {
        return Err(ArtifactProblem::NotAnArtifact);
    }
    if blake3::hash(body).as_bytes() != found {
        return Err(ArtifactProblem::Checksum);
    }

    let mut read = Reader::new(body);
    read.take(MAGIC.len())?;
    let version = u16::from_le_bytes(read.array::<2>()?);
    if version != VERSION {
        return Err(ArtifactProblem::Version { found: version });
    }

    let inputs = Checksum::new(read.array::<32>()?);
    let id = crate::compile::SourceId::new(read.text("id")?)
        .map_err(|problem| ArtifactProblem::Id { problem })?;
    let url = read.text("url")?.to_string();
    let etag = read.some("etag")?;
    let modified = read.some("modified")?;
    let encoding = read.some("encoding")?;

    let local = Local {
        bytes: u64::from_le_bytes(read.array::<8>()?),
        modified: i64::from_le_bytes(read.array::<8>()?),
    };
    let fetched = i64::from_le_bytes(read.array::<8>()?);
    let body_hash = Checksum::new(read.array::<32>()?);

    let mut counts = Counts {
        unread: Unread::default(),
        lines: read.number()?,
        candidates: read.number()?,
        rules: read.number()?,
        duplicates: read.number()?,
        ignored: read.number()?,
        unsupported: read.number()?,
        invalid: read.number()?,
        cancelled: read.number()?,
        cancels_unmatched: read.number()?,
    };
    let unread = Unread {
        modifier: read.number()?,
        regex: read.number()?,
        wildcard: read.number()?,
        leading_dot: read.number()?,
        cosmetic: read.number()?,
        url: read.number()?,
        other: read.number()?,
    };
    // The breakdown belongs to the counts as well as to the record: one tally, read once. A reader of
    // the counts alone would otherwise see a total with no shapes behind it.
    counts.unread = unread;
    let declared = read.number()?;
    let expires = read.number()?;
    let title = read.some("title")?;
    let listver = read.some("listver")?;

    let mut sets = Vec::with_capacity(SETS);
    for at in 0..SETS {
        sets.push(read.set(at)?);
    }
    let extra = read.left();
    if extra > 0 {
        return Err(ArtifactProblem::Trailing { extra });
    }
    let [block_exact, block_subtree, allow_exact, allow_subtree] = <[Names; SETS]>::try_from(sets)
        .map_err(|_| ArtifactProblem::Short {
            read: body.len(),
            wanted: 0,
        })?;

    Ok(Artifact {
        id,
        inputs,
        rules: Rules::from_sets(block_exact, block_subtree, allow_exact, allow_subtree),
        counts,
        record: Record {
            url,
            etag,
            modified,
            encoding,
            // Zero means a URL source, which has no size and no modification time of its own.
            local: match local == Local::default() {
                true => None,
                false => Some(local),
            },
            fetched,
            body: body_hash,
            unread,
            // Zero means the publisher declared nothing, which is not a refusal.
            declared: (declared > 0).then_some(declared),
            expires: (expires > 0).then_some(expires),
            title,
            listver,
        },
    })
}

/// One length-prefixed string, written.
fn text(out: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// The most one text field of an artifact holds.
///
/// A URL, a source id, and three values from HTTP headers. `config` refuses a source URL over
/// 2048 bytes and the fetch path drops a header value over 1024, so this is above both: what this
/// server writes always reads back. Review pointed out that a bound below either one turns a long
/// URL into a cache nothing can load.
const MAX_FIELD: usize = 4096;

/// A cursor over the bytes, which refuses rather than panicking at the end of them.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    /// How many bytes are left, which is what says whether anything is unaccounted for.
    fn left(&self) -> usize {
        self.bytes.len().saturating_sub(self.at)
    }

    /// The next `wanted` bytes, or a refusal naming how far this got.
    fn take(&mut self, wanted: usize) -> Result<&'a [u8], ArtifactProblem> {
        let to = self.at.checked_add(wanted).ok_or(ArtifactProblem::Short {
            read: self.at,
            wanted,
        })?;
        let piece = self.bytes.get(self.at..to).ok_or(ArtifactProblem::Short {
            read: self.at,
            wanted,
        })?;
        self.at = to;
        Ok(piece)
    }

    /// The next `N` bytes as an array, for a field of a fixed width.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], ArtifactProblem> {
        let piece = self.take(N)?;
        <[u8; N]>::try_from(piece).map_err(|_| ArtifactProblem::Short {
            read: self.at,
            wanted: N,
        })
    }

    /// One `u32`, little-endian.
    fn number(&mut self) -> Result<u32, ArtifactProblem> {
        Ok(u32::from_le_bytes(self.array::<4>()?))
    }

    /// One length-prefixed string.
    ///
    /// The length is checked against what is left before anything is copied, so a length field
    /// of four billion is a refusal rather than an allocation.
    fn text(&mut self, field: &'static str) -> Result<&'a str, ArtifactProblem> {
        let bytes = usize::try_from(self.number()?).unwrap_or(usize::MAX);
        let piece = self.take(bytes)?;
        let text = core::str::from_utf8(piece).map_err(|_| ArtifactProblem::NotText { field })?;
        // The same two rules the rest of this crate puts on text that reaches a record or a log
        // line (`header.rs`). A control byte in a field is an escape sequence somebody wrote to
        // move a terminal cursor, and a field of a megabyte is memory nothing asked for. The
        // fetch path took these from a header, where hyper refuses both for it. A file on disk
        // has nobody doing that, so the read does it. Found by review.
        if text.len() > MAX_FIELD {
            return Err(ArtifactProblem::UnusableText {
                field,
                why: TextProblem::TooLong {
                    bytes: text.len(),
                    limit: MAX_FIELD,
                },
            });
        }
        if !text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
        {
            return Err(ArtifactProblem::UnusableText {
                field,
                why: TextProblem::NotPrintable,
            });
        }
        Ok(text)
    }

    /// One length-prefixed string, where nothing written means nothing was there.
    fn some(&mut self, field: &'static str) -> Result<Option<String>, ArtifactProblem> {
        let text = self.text(field)?;
        Ok(match text.is_empty() {
            true => None,
            false => Some(text.to_string()),
        })
    }

    /// One set: the counts, the offsets, the buffer, and every check over them.
    fn set(&mut self, set: usize) -> Result<Names, ArtifactProblem> {
        let entries = usize::try_from(self.number()?).unwrap_or(usize::MAX);
        let bytes = usize::try_from(self.number()?).unwrap_or(usize::MAX);

        // One offset per name and one to end the last one, and neither the addition nor the
        // multiplication is allowed to wrap. On a 64-bit target a `u32` plus one cannot, and on a
        // 32-bit one it can: `usize::try_from` of `u32::MAX` succeeds there. A saturating pair
        // gives a length no file can satisfy, so `take` refuses it.
        let offsets = self.take(entries.saturating_add(1).saturating_mul(size_of::<u32>()))?;
        let (pieces, _) = offsets.as_chunks::<{ size_of::<u32>() }>();
        let offsets: Vec<u32> = pieces
            .iter()
            .map(|piece| u32::from_le_bytes(*piece))
            .collect();
        let buffer = self.take(bytes)?;

        Names::from_parts(buffer.to_vec(), offsets).map_err(|why| ArtifactProblem::Set { set, why })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::compile::{Compiler, Exceptions};
    use crate::line::Reading;
    use crate::{Line, Name};

    /// A compiled set holding these names, blocked as subtrees.
    fn compiled(names: &[&str]) -> Compiled {
        let mut compiler = Compiler::new(Reading::default());
        for name in names {
            compiler
                .add(Line::Block {
                    name: Name::new(name.as_bytes()).unwrap(),
                    subtree: true,
                })
                .unwrap();
        }
        // One allow rule, so a round trip covers a set that is not the first one.
        compiler
            .add(Line::Allow {
                name: Name::new(b"good.example.com").unwrap(),
                subtree: false,
            })
            .unwrap();
        let (rules, counts) = compiler.finish();
        Compiled {
            id: SourceId::new("ours").unwrap(),
            rules,
            scope: Exceptions::Source,
            counts,
            inputs: Checksum::new([7u8; 32]),
        }
    }

    fn record() -> Record {
        Record {
            url: String::from("https://lists.example.com/names.txt"),
            etag: Some(String::from("\"abc123\"")),
            modified: Some(String::from("Mon, 15 Sep 2026 08:23:00 GMT")),
            encoding: Some(String::from("gzip")),
            local: None,
            fetched: 1_789_000_000,
            body: Checksum::new([9u8; 32]),
            unread: Unread::default(),
            declared: Some(224_572),
            expires: Some(480),
            title: Some(String::from("HaGeZi's Multi PRO")),
            listver: Some(String::from("2026.0915.0823.41")),
        }
    }

    /// Text this server will not put in a record or a log line is refused on the way in.
    ///
    /// The writer trusts its caller, so these files are made by encoding a record this crate
    /// built. The reader trusts nothing: a file on disk can be damaged or edited, and the fetch
    /// path's own rules came from hyper refusing a header. Found by review.
    #[test]
    fn text_with_a_control_character_or_no_end_is_refused() {
        let compiled = compiled(&["ads.example.com"]);

        // An escape sequence in a header value, which moves a terminal cursor in a log line.
        let sneaky = Record {
            etag: Some(String::from("\u{1b}[2Jgone")),
            ..record()
        };
        let bytes = encode(&compiled, &sneaky);
        assert_eq!(
            decode(&bytes).expect_err("a control character in a field"),
            ArtifactProblem::UnusableText {
                field: "etag",
                why: TextProblem::NotPrintable
            }
        );

        // And anything above ASCII, which a URL and an HTTP header value are not made of. A
        // control byte alone left this accepted here and refused by the request builder later,
        // which review found.
        let wide = Record {
            etag: Some(String::from("\"café\"")),
            ..record()
        };
        assert_eq!(
            decode(&encode(&compiled, &wide)).expect_err("bytes above ASCII"),
            ArtifactProblem::UnusableText {
                field: "etag",
                why: TextProblem::NotPrintable
            }
        );

        // And a field longer than any real one.
        let long = "x".repeat(MAX_FIELD + 1);
        let huge = Record {
            etag: Some(long.clone()),
            ..record()
        };
        let bytes = encode(&compiled, &huge);
        assert_eq!(
            decode(&bytes).expect_err("a field nothing would send"),
            ArtifactProblem::UnusableText {
                field: "etag",
                why: TextProblem::TooLong {
                    bytes: long.len(),
                    limit: MAX_FIELD
                }
            }
        );

        // The ordinary record still reads back, so the bound is not one a real file meets.
        assert!(decode(&encode(&compiled, &record())).is_ok());
    }

    /// What was written reads back as the same set and the same record.
    #[test]
    fn an_artifact_reads_back_as_what_was_written() {
        let compiled = compiled(&["ads.example.com", "more.example.net", "z.example.org"]);
        let record = record();
        let bytes = encode(&compiled, &record);

        let read = decode(&bytes).expect("what this build wrote");
        assert_eq!(read.id, compiled.id);
        assert_eq!(read.inputs, compiled.inputs);
        assert_eq!(read.counts, compiled.counts);
        assert_eq!(read.record, record);
        assert_eq!(read.rules, compiled.rules);

        // And the scope comes from the caller rather than from the file.
        let back = read.compiled(Exceptions::Global);
        assert_eq!(back.scope, Exceptions::Global);
        assert_eq!(back.rules, compiled.rules);
    }

    /// A record whose optional fields are all absent reads back absent.
    ///
    /// The format writes a length of zero for each of them, and zero for the two numbers. A
    /// decoder that read those back as `Some("")` would put an empty entity tag on the next
    /// conditional request.
    #[test]
    fn a_record_of_nothing_reads_back_as_nothing() {
        let compiled = compiled(&["ads.example.com"]);
        let record = Record {
            url: String::from("blocklists/ours.txt"),
            local: Some(Local {
                bytes: 4096,
                modified: 1_789_000_001,
            }),
            fetched: 1_789_000_002,
            body: Checksum::new([1u8; 32]),
            ..Record::default()
        };
        let read = decode(&encode(&compiled, &record)).expect("a round trip");
        assert_eq!(read.record, record);
        assert_eq!(read.record.etag, None);
        assert_eq!(read.record.declared, None);
        assert_eq!(read.record.expires, None);
        assert_eq!(read.record.title, None);
    }

    /// An empty set round trips, because a source can hold only allow rules.
    #[test]
    fn a_set_of_nothing_round_trips() {
        let mut compiler = Compiler::new(Reading::default());
        compiler
            .add(Line::Allow {
                name: Name::new(b"good.example.com").unwrap(),
                subtree: true,
            })
            .unwrap();
        let (rules, counts) = compiler.finish();
        let compiled = Compiled {
            id: SourceId::new("theirs").unwrap(),
            rules,
            scope: Exceptions::Source,
            counts,
            inputs: Checksum::default(),
        };
        let read = decode(&encode(&compiled, &Record::default())).expect("a round trip");
        assert_eq!(read.rules, compiled.rules);
        assert_eq!(read.rules.block_rules(), 0);
    }

    /// Every way the bytes can be wrong, and what each one says.
    #[test]
    fn a_file_that_is_not_one_is_refused() {
        let good = encode(&compiled(&["ads.example.com"]), &record());

        assert!(matches!(
            decode(b"").expect_err("nothing is not a file"),
            ArtifactProblem::Short { .. }
        ));
        assert!(matches!(
            decode(&[0u8; 40]).expect_err("zeroes are not a file"),
            ArtifactProblem::NotAnArtifact
        ));

        // The magic, changed.
        let mut wrong = good.clone();
        wrong[0] = b'X';
        assert_eq!(
            decode(&wrong).expect_err("not an artifact"),
            ArtifactProblem::NotAnArtifact
        );

        // The version, changed. The checksum has to be redone, or this reports the checksum
        // instead and proves nothing about the version.
        let mut wrong = good.clone();
        wrong[4] = 9;
        reseal(&mut wrong);
        assert_eq!(
            decode(&wrong).expect_err("another version"),
            ArtifactProblem::Version { found: 9 }
        );

        // One byte of the body, changed.
        let mut wrong = good.clone();
        let at = wrong.len() - 40;
        wrong[at] ^= 0xff;
        assert_eq!(
            decode(&wrong).expect_err("a changed byte"),
            ArtifactProblem::Checksum
        );

        // Cut short, with the checksum redone over what is left.
        let mut wrong = good.clone();
        wrong.truncate(wrong.len() - 64);
        reseal(&mut wrong);
        assert!(
            matches!(
                decode(&wrong).expect_err("cut short"),
                ArtifactProblem::Short { .. } | ArtifactProblem::Set { .. }
            ),
            "{:?}",
            decode(&wrong)
        );

        // Bytes past the last set.
        let mut wrong = good.clone();
        let checksum = wrong.split_off(wrong.len() - 32);
        let _ = checksum;
        wrong.extend_from_slice(b"more");
        reseal_appended(&mut wrong);
        assert_eq!(
            decode(&wrong).expect_err("trailing bytes"),
            ArtifactProblem::Trailing { extra: 4 }
        );
    }

    /// A set whose offsets do not describe its buffer is refused, one way at a time.
    ///
    /// Every one of these is a file this server could have written with a bug in it, so the
    /// checksum is redone each time. The matcher binary searches these bytes and reads them as
    /// labels, so this is the check its safety rests on.
    #[test]
    fn a_set_that_is_not_a_set_is_refused() {
        // A set of two names, so there is an order to get wrong.
        let good = encode(
            &compiled(&["ads.example.com", "more.example.net"]),
            &record(),
        );

        // Where the first set's own bytes begin: after the header, which the round trip proves
        // this reads. Rather than counting bytes here, the fields are found by looking for the
        // offsets of the first set, which follow the two counts.
        let at = sets_at(&good);

        // The sentinel taken away, so the offsets are one short.
        let mut wrong = good.clone();
        let entries = u32::from_le_bytes([wrong[at], wrong[at + 1], wrong[at + 2], wrong[at + 3]]);
        assert_eq!(
            entries, 0,
            "the first set is the exact block set, which is empty"
        );

        // The offsets of the second set, which holds the two names.
        let second = at + 8 + 4;
        let entries = u32::from_le_bytes([
            wrong[second],
            wrong[second + 1],
            wrong[second + 2],
            wrong[second + 3],
        ]);
        assert_eq!(entries, 2, "the subtree block set holds both names");

        // An offset past the end of the buffer.
        let first_offset = second + 8;
        wrong[first_offset + 4..first_offset + 8].copy_from_slice(&999u32.to_le_bytes());
        reseal(&mut wrong);
        assert!(
            matches!(
                decode(&wrong).expect_err("an offset past the buffer"),
                ArtifactProblem::Set {
                    why: SetProblem::OutOfBuffer { .. } | SetProblem::NotAscending { .. },
                    ..
                }
            ),
            "{:?}",
            decode(&wrong)
        );

        // Two offsets in the wrong order.
        let mut wrong = good.clone();
        wrong[first_offset + 4..first_offset + 8].copy_from_slice(&0u32.to_le_bytes());
        reseal(&mut wrong);
        assert!(
            matches!(
                decode(&wrong).expect_err("offsets out of order"),
                ArtifactProblem::Set {
                    why: SetProblem::NotAscending { .. },
                    ..
                }
            ),
            "{:?}",
            decode(&wrong)
        );
    }

    /// The bytes of a set, changed so the labels no longer end where the entry does.
    #[test]
    fn an_entry_that_is_not_labels_is_refused() {
        let good = encode(&compiled(&["ads.example.com"]), &record());
        let at = sets_at(&good);
        // The subtree block set: past the exact set's two counts and its sentinel.
        let second = at + 8 + 4;
        let buffer_at = second + 8 + 8;

        let mut wrong = good.clone();
        // A label length that runs past the entry.
        wrong[buffer_at] = 200;
        reseal(&mut wrong);
        assert!(
            matches!(
                decode(&wrong).expect_err("a label past the entry"),
                ArtifactProblem::Set {
                    why: SetProblem::NotLabels { .. },
                    ..
                }
            ),
            "{:?}",
            decode(&wrong)
        );

        // A label length of zero, which ends nothing.
        let mut wrong = good.clone();
        wrong[buffer_at] = 0;
        reseal(&mut wrong);
        assert!(
            matches!(
                decode(&wrong).expect_err("a label of no bytes"),
                ArtifactProblem::Set {
                    why: SetProblem::NotLabels { .. },
                    ..
                }
            ),
            "{:?}",
            decode(&wrong)
        );
    }

    /// A length field of four billion is a refusal rather than an allocation.
    ///
    /// The checksum is redone, so this is the file this server wrote with a wrong number in it
    /// rather than a file somebody else made. Nothing here should allocate from the number.
    #[test]
    fn a_length_nobody_could_have_written_is_refused() {
        let good = encode(&compiled(&["ads.example.com"]), &record());

        // The id's length, which is the first length field after the fingerprint.
        let at = MAGIC.len() + 2 + 32;
        let mut wrong = good.clone();
        wrong[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        reseal(&mut wrong);
        assert!(matches!(
            decode(&wrong).expect_err("a length past the file"),
            ArtifactProblem::Short { .. }
        ));

        // And one set's buffer length.
        let sets = sets_at(&good);
        let mut wrong = good.clone();
        wrong[sets + 4..sets + 8].copy_from_slice(&u32::MAX.to_le_bytes());
        reseal(&mut wrong);
        assert!(matches!(
            decode(&wrong).expect_err("a buffer past the file"),
            ArtifactProblem::Short { .. }
        ));
    }

    /// Two entries in the wrong order are refused, offsets and all.
    ///
    /// A binary search over entries that are not in order answers "not listed" for a name that
    /// is listed. Nothing crashes and a name stops being blocked, which is the worse of the two
    /// to find out about. The two names here encode to the same length, so swapping their bytes
    /// leaves every offset right and only the order wrong.
    #[test]
    fn two_entries_in_the_wrong_order_are_refused() {
        let good = encode(
            &compiled(&["aaa.example.com", "zzz.example.com"]),
            &record(),
        );
        let (offsets_at, buffer_at) = set_at(&good, 1);
        let entries = u32::from_le_bytes([
            good[offsets_at - 8],
            good[offsets_at - 7],
            good[offsets_at - 6],
            good[offsets_at - 5],
        ]);
        assert_eq!(entries, 2, "the subtree block set holds both names");

        let first = u32::from_le_bytes([
            good[offsets_at],
            good[offsets_at + 1],
            good[offsets_at + 2],
            good[offsets_at + 3],
        ]) as usize;
        let middle = u32::from_le_bytes([
            good[offsets_at + 4],
            good[offsets_at + 5],
            good[offsets_at + 6],
            good[offsets_at + 7],
        ]) as usize;
        let end = u32::from_le_bytes([
            good[offsets_at + 8],
            good[offsets_at + 9],
            good[offsets_at + 10],
            good[offsets_at + 11],
        ]) as usize;
        assert_eq!(
            middle - first,
            end - middle,
            "the two names encode to the same length, which is what lets this swap them"
        );

        let mut wrong = good.clone();
        let one = good[buffer_at + first..buffer_at + middle].to_vec();
        let two = good[buffer_at + middle..buffer_at + end].to_vec();
        wrong[buffer_at + first..buffer_at + middle].copy_from_slice(&two);
        wrong[buffer_at + middle..buffer_at + end].copy_from_slice(&one);
        reseal(&mut wrong);

        assert!(
            matches!(
                decode(&wrong).expect_err("entries out of order"),
                ArtifactProblem::Set {
                    why: SetProblem::Unsorted { .. },
                    ..
                }
            ),
            "{:?}",
            decode(&wrong)
        );
    }

    /// Write the fuzz seeds for the decoder, where somebody asks for them.
    ///
    /// A binary format cannot have hand-written seeds the way a line reader can, so the seeds are
    /// made by the encoder. That also means a change to the format has one command to refresh
    /// them: `ARIADNE_WRITE_FUZZ_SEEDS=1 cargo test -p blocklist seeds`. Without the variable
    /// this writes nothing, so a plain test run changes no file.
    #[test]
    fn seeds_for_the_decoder() {
        if std::env::var("ARIADNE_WRITE_FUZZ_SEEDS").is_err() {
            return;
        }
        let to =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/artifact_decode");
        std::fs::create_dir_all(&to).expect("a place for the seeds");

        // The first byte is the target's own choice of whether to seal the rest, and a whole
        // artifact needs no sealing.
        let write = |name: &str, bytes: &[u8]| {
            let mut seed = vec![0u8];
            seed.extend_from_slice(bytes);
            std::fs::write(to.join(name), seed).expect("a seed");
        };

        write(
            "full.bin",
            &encode(
                &compiled(&["ads.example.com", "more.example.net"]),
                &record(),
            ),
        );
        write(
            "empty-record.bin",
            &encode(&compiled(&["ads.example.com"]), &Record::default()),
        );
        let mut compiler = Compiler::new(Reading::default());
        compiler
            .add(Line::Allow {
                name: Name::new(b"good.example.com").unwrap(),
                subtree: true,
            })
            .unwrap();
        let (rules, counts) = compiler.finish();
        write(
            "allow-only.bin",
            &encode(
                &Compiled {
                    id: SourceId::new("theirs").unwrap(),
                    rules,
                    scope: Exceptions::Source,
                    counts,
                    inputs: Checksum::default(),
                },
                &Record::default(),
            ),
        );

        // And one that is not an artifact at all, so the fuzzer starts with a refusal as well.
        std::fs::write(to.join("nothing.bin"), [0u8; 8]).expect("a seed");
    }

    /// Where one set's offsets and buffer begin, by walking the sets in front of it.
    fn set_at(bytes: &[u8], which: usize) -> (usize, usize) {
        let mut at = sets_at(bytes);
        for _ in 0..which {
            let (offsets, buffer, over) = one_set(bytes, at);
            let _ = (offsets, buffer);
            at = over;
        }
        let (offsets, buffer, _) = one_set(bytes, at);
        (offsets, buffer)
    }

    /// One set's offsets position, buffer position, and where the set after it starts.
    fn one_set(bytes: &[u8], at: usize) -> (usize, usize, usize) {
        let number = |from: usize| {
            u32::from_le_bytes([
                bytes[from],
                bytes[from + 1],
                bytes[from + 2],
                bytes[from + 3],
            ]) as usize
        };
        let entries = number(at);
        let buffer_bytes = number(at + 4);
        let offsets = at + 8;
        let buffer = offsets + (entries + 1) * size_of::<u32>();
        (offsets, buffer, buffer + buffer_bytes)
    }

    /// Where the four sets start in a file this module wrote.
    ///
    /// Worked out from the header rather than written down as a number, so a field added to the
    /// header does not turn these tests into tests of the wrong bytes.
    fn sets_at(bytes: &[u8]) -> usize {
        let mut at = MAGIC.len() + 2 + 32;
        // The five strings of the header, each length-prefixed.
        for _ in 0..5 {
            let len = u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
            at += 4 + len as usize;
        }
        // `local`, `fetched`, the body checksum, the nine counts, the seven unread counts, and the
        // two numbers the header declares.
        at += 8 + 8 + 8 + 32 + (9 * 4) + (7 * 4) + 4 + 4;
        // The title and the version.
        for _ in 0..2 {
            let len = u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
            at += 4 + len as usize;
        }
        at
    }

    /// Put the checksum back over the bytes in front of it.
    fn reseal(bytes: &mut [u8]) {
        let at = bytes.len() - 32;
        let checksum = blake3::hash(&bytes[..at]);
        bytes[at..].copy_from_slice(checksum.as_bytes());
    }

    /// The same, where bytes were appended and the checksum is not at the end yet.
    fn reseal_appended(bytes: &mut Vec<u8>) {
        let checksum = blake3::hash(bytes);
        bytes.extend_from_slice(checksum.as_bytes());
    }
}
