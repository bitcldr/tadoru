//! The entity tag of a read of the configuration, and the `If-Match` of a change.
//!
//! A read whose body is the configuration answers with the revision that it is from and the
//! record of that revision in its `ETag`: `"<revision>.<record>"`, where `<record>` is 32
//! lowercase hexadecimal digits of the identity of the record
//! ([`config::ConfigGeneration::identity`]). A restore puts the ledger of its archive back, so a
//! revision number can come again for other files. The record of that number then has another
//! nonce, so a tag from before the restore does not match after it.
//!
//! `If-Match` is read as RFC 9110 section 13.1.1 writes it: `*`, or a list of entity tags over
//! one or more field lines, as bytes. The applier compares the tags strongly with the tag of the
//! running revision under its lock ([`config::Against`]). A weak tag, a revision alone, a tag
//! whose revision is not written as this server writes it, and a tag of another server never
//! match. A list of no tag, such as an empty field line or `,`, matches no revision either. The
//! route of the records of a zone reads it the same way.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use tadoru_core::Revision;

use axum::http::{HeaderMap, header};
use config::{Against, RecordTag};

use crate::ApiState;
use crate::problem::Problem;

/// The tag as the `ETag` header carries it, in its quotes.
pub(crate) fn header(tag: &RecordTag) -> String {
    let mut text = format!("\"{}.", tag.revision);
    for byte in tag.record {
        let _ = write!(text, "{byte:02x}");
    }
    text.push('"');
    text
}

/// The tag of the opaque bytes of a strong entity tag, without its quotes, or `None` where they are
/// not the bytes that [`header`] writes for a revision and its record. A strong comparison compares
/// the bytes, so a revision with a leading zero is another tag.
fn record_tag(opaque: &[u8]) -> Option<RecordTag> {
    let text = std::str::from_utf8(opaque).ok()?;
    let (revision, record) = text.split_once('.')?;
    let number = decimal(revision)?;
    if number.to_string() != revision || record.len() != 32 {
        return None;
    }
    let mut bytes = [0; 16];
    let (pairs, _) = record.as_bytes().as_chunks::<2>();
    for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
        *byte = (nibble(*high)? << 4) | nibble(*low)?;
    }
    Some(RecordTag {
        revision: Revision::new(number),
        record: bytes,
    })
}

/// A revision in decimal digits alone.
fn decimal(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// The value of one lowercase hexadecimal digit.
pub(crate) fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

/// One entity tag of an `If-Match` list.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Listed {
    /// `"…"`, with its opaque bytes.
    Strong(Vec<u8>),
    /// `W/"…"`, with its opaque bytes.
    Weak(Vec<u8>),
}

/// What an `If-Match` asks for, as RFC 9110 section 13.1.1 reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum IfMatch {
    /// No field, or `*`: whatever is current.
    Any,
    /// A list of entity tags. It is empty where the list holds empty elements alone, and then it
    /// matches no revision.
    Tags(Vec<Listed>),
}

/// `bytes` with the optional whitespace of RFC 9110, a space or a tab, taken off its start.
fn skip_space(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| *byte != b' ' && *byte != b'\t')
        .unwrap_or(bytes.len());
    &bytes[start..]
}

/// Read every field line of `If-Match` as one list, or `None` where it does not parse. A bare `*`
/// stands alone, so a `*` beside an empty element does not parse. `"*"` is an entity tag like any
/// other, and it matches no tag of this server. Empty elements alone, such as an empty field line,
/// are a list of no tag (RFC 9110 section 5.6.1, and `#entity-tag` in section 13.1.1).
fn read(lines: &[&[u8]]) -> Option<IfMatch> {
    if lines.is_empty() {
        return Some(IfMatch::Any);
    }
    let joined = lines.join(&b","[..]);
    let trimmed = skip_space(&joined);
    let end = trimmed
        .iter()
        .rposition(|byte| *byte != b' ' && *byte != b'\t')
        .map_or(0, |last| last + 1);
    if &trimmed[..end] == b"*" {
        return Some(IfMatch::Any);
    }
    let mut tags = Vec::new();
    let mut rest = joined.as_slice();
    loop {
        rest = skip_space(rest);
        if rest.is_empty() {
            break;
        }
        if let Some(after) = rest.strip_prefix(b",") {
            // An empty element of a list, which a recipient accepts (RFC 9110 section 5.6.1).
            rest = after;
            continue;
        }
        let (weak, quoted) = match rest.strip_prefix(b"W/") {
            Some(quoted) => (true, quoted),
            None => (false, rest),
        };
        let opened = quoted.strip_prefix(b"\"")?;
        let end = opened.iter().position(|byte| *byte == b'"')?;
        let opaque = &opened[..end];
        // etagc: %x21 / %x23-7E / obs-text, so no space, no control and no quote.
        if !opaque
            .iter()
            .all(|byte| *byte == 0x21 || (0x23..=0x7e).contains(byte) || *byte >= 0x80)
        {
            return None;
        }
        tags.push(match weak {
            true => Listed::Weak(opaque.to_vec()),
            false => Listed::Strong(opaque.to_vec()),
        });
        rest = skip_space(&opened[end + 1..]);
        match rest.strip_prefix(b",") {
            Some(after) => rest = after,
            None if rest.is_empty() => break,
            None => return None,
        }
    }
    Some(IfMatch::Tags(tags))
}

/// The words of a refusal for one entity tag of the list.
fn said_of(listed: &Listed) -> String {
    match listed {
        Listed::Weak(opaque) => format!(
            "W/\"{}\", a weak tag, which If-Match never matches, because it compares tags strongly",
            String::from_utf8_lossy(opaque)
        ),
        Listed::Strong(opaque) => {
            let shown = String::from_utf8_lossy(opaque);
            let number = std::str::from_utf8(opaque).ok().and_then(decimal);
            match (record_tag(opaque), number) {
                (Some(_), _) => format!("\"{shown}\""),
                (None, Some(revision)) => format!(
                    "\"{shown}\", revision {revision} alone, as a server before this one gave it, \
                     which names no record"
                ),
                (None, None) => format!("\"{shown}\", which is no tag that this server gives"),
            }
        }
    }
}

/// What the `If-Match` of a change asks for, where the tag is of a thing with no revision.
pub(crate) struct Wanted(IfMatch);

impl Wanted {
    /// Whether the change goes on where `tag`, a strong tag with its quotes, is the one of now. The
    /// comparison is strong, so a weak tag and a list of no tag match nothing.
    pub(crate) fn takes(&self, tag: &str) -> bool {
        match &self.0 {
            IfMatch::Any => true,
            IfMatch::Tags(listed) => listed.iter().any(|listed| match listed {
                Listed::Strong(opaque) => {
                    tag.as_bytes()
                        .strip_prefix(b"\"")
                        .and_then(|rest| rest.strip_suffix(b"\""))
                        == Some(opaque.as_slice())
                }
                Listed::Weak(_) => false,
            }),
        }
    }
}

/// The `If-Match` of `headers` for a tag that names no revision. A field that is not a list of entity
/// tags is a 400, as for each other route.
pub(crate) fn wanted(headers: &HeaderMap) -> Result<Wanted, Problem> {
    asked_of(headers).map(Wanted)
}

/// The `If-Match` of `headers`, or the 400 of a field that does not parse.
fn asked_of(headers: &HeaderMap) -> Result<IfMatch, Problem> {
    let lines: Vec<&[u8]> = headers
        .get_all(header::IF_MATCH)
        .iter()
        .map(axum::http::HeaderValue::as_bytes)
        .collect();
    read(&lines).ok_or_else(|| {
        let sent: Vec<String> = lines
            .iter()
            .map(|line| String::from_utf8_lossy(line).into_owned())
            .collect();
        Problem::bad_request(format!(
            "If-Match has to be `*` or a list of entity tags, such as the ETag of a read. {:?} \
             is neither",
            sent.join(", ")
        ))
    })
}

/// What the `If-Match` of `headers` asks for: `None` for whatever is current, or the tags that name
/// a revision and its record, with the words of what was sent. The bytes of every field line are
/// read, so a tab and obs-text are read as RFC 9110 allows them. A field that is not a list of
/// entity tags is a 400. A weak tag and a tag that names no record stay in the words, and match
/// nothing. A list of no tag matches nothing too. So every route answers it as a stale tag. The
/// route of the records of a zone does the same.
pub(crate) fn against(headers: &HeaderMap) -> Result<Option<Against>, Problem> {
    let asked = asked_of(headers)?;
    let IfMatch::Tags(listed) = asked else {
        return Ok(None);
    };
    let tags = listed
        .iter()
        .filter_map(|listed| match listed {
            Listed::Strong(opaque) => record_tag(opaque),
            Listed::Weak(_) => None,
        })
        .collect();
    let named_strong = listed
        .iter()
        .any(|listed| matches!(listed, Listed::Strong(_)));
    let said = match listed.is_empty() {
        true => String::from("an If-Match that is an empty list, which matches no revision"),
        false => format!(
            "If-Match {}",
            listed.iter().map(said_of).collect::<Vec<_>>().join(", ")
        ),
    };
    Ok(Some(Against {
        tags,
        said,
        named_strong,
    }))
}

/// The revision whose record last did not read, so the log says it once for each revision.
static UNTAGGED: AtomicU64 = AtomicU64::new(0);

/// The entity tag of `revision`: from the last zone view, or from the ledger on a blocking
/// thread. `None` where its record does not read, which the log says once for each revision.
pub(crate) async fn tag_of(state: &ApiState, revision: u64) -> Option<RecordTag> {
    let identity = match state
        .config
        .zones()
        .viewed_identity(Revision::new(revision))
    {
        Some(identity) => Ok(Some(identity)),
        None => {
            let config = std::sync::Arc::clone(&state.config);
            match tokio::task::spawn_blocking(move || {
                config.record_identity(Revision::new(revision))
            })
            .await
            {
                // The summary of the error, which quotes no text of the record.
                Ok(read) => read.map_err(|error| error.logged().to_string()),
                Err(error) => Err(crate::problem::ended(&error).to_string()),
            }
        }
    };
    match identity {
        Ok(Some(identity)) => Some(RecordTag::of(Revision::new(revision), &identity)),
        Ok(None) | Err(_) if UNTAGGED.swap(revision, Ordering::Relaxed) == revision => None,
        Ok(None) => {
            tracing::warn!(
                revision,
                "the running revision has no record, so a read carries no tag"
            );
            None
        }
        Err(error) => {
            tracing::warn!(
                %error,
                revision,
                "the record of the running revision does not read, so a read carries no tag"
            );
            None
        }
    }
}

/// The entity tag of `revision` as a read of `manager` gives it, in its quotes, for a test.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) fn tag_of_for_tests(manager: &config::ConfigManager, revision: u64) -> String {
    let identity = manager
        .record_identity(Revision::new(revision))
        .unwrap()
        .expect("a record of the revision");
    header(&RecordTag::of(Revision::new(revision), &identity))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A record of a revision whose TOML does not read is logged by the summary of the error, in
    /// the text form and the JSON form, and never by the message of the parser, which quotes the
    /// value of the record. The note of the last revision that did not read is cleared before each
    /// form, because the log says it once for each revision. The line is there, so the capture
    /// reads it. Break: the `CommandError` formatted whole.
    #[cfg(debug_assertions)]
    #[tokio::test(flavor = "current_thread")]
    async fn a_record_that_does_not_read_is_logged_by_its_summary() {
        let (dir, state, manager, _token) = crate::testing::served();
        // The record of a revision before the one that runs, which the view of the zones does
        // not hold, so the read goes to the ledger.
        let revision = manager.generations().current().unwrap().unwrap();
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("a-later-revision").unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: config::Payload::Set {
                        path: std::path::PathBuf::from("server.toml"),
                        setting: String::from("max_retries"),
                        value: String::from("4"),
                    },
                },
                tadoru_core::UnixSeconds::new(200),
            )
            .unwrap();
        let record: String = b"revision = \"hunter2-revision\"\n"
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let ledger = state::state_file::testing::control(&dir.path().join("state")).unwrap();
        ledger
            .lock_for_tests()
            .execute(
                &format!(
                    "UPDATE commands SET generation = X'{record}' WHERE revision = {revision}"
                ),
                [],
            )
            .unwrap();
        drop(ledger);
        assert!(state.config.zones().viewed_identity(revision).is_none());
        for json in [false, true] {
            // The note of the last revision that did not read, so each form logs its line.
            UNTAGGED.store(0, Ordering::Relaxed);
            let (kept, guard) = crate::testing::capture_as(json);
            assert_eq!(tag_of(&state, revision.value()).await, None);
            drop(guard);
            let said = kept.text();
            assert!(
                said.contains("does not read, so a read carries no tag"),
                "{said}"
            );
            assert!(said.contains("refused"), "{json}: {said}");
            assert!(!said.contains("hunter2"), "{json}: {said}");
        }
    }

    fn identity() -> [u8; 32] {
        let mut identity = [0; 32];
        for (index, byte) in identity.iter_mut().enumerate() {
            *byte = u8::try_from(index * 7 + 3).unwrap();
        }
        identity
    }

    fn against_of(lines: &[&[u8]]) -> Result<Option<Against>, Problem> {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(
                header::IF_MATCH,
                axum::http::HeaderValue::from_bytes(line).unwrap(),
            );
        }
        against(&headers)
    }

    fn of(lines: &[&str]) -> Result<Option<Against>, Problem> {
        let bytes: Vec<&[u8]> = lines.iter().map(|line| line.as_bytes()).collect();
        against_of(&bytes)
    }

    /// `named_strong` says whether `If-Match` names a strong tag, also one that names no record of
    /// this server, so the gate of a weaker channel tells it from weak tags alone, which name
    /// nothing either. `*` and no header are no precondition at all. Breaks: a weak tag counted as
    /// strong; a strong tag that names no record taken as none.
    #[test]
    fn a_strong_tag_is_named_apart_from_weak_tags() {
        let tag = header(&RecordTag::of(Revision::new(12), &identity()));
        for (lines, strong, tags) in [
            (vec!["W/\"12.00\""], false, 0),
            (vec!["W/\"1\", W/\"2\""], false, 0),
            (vec!["\"1\""], true, 0),
            (vec!["W/\"1\", \"2\""], true, 0),
            (vec![tag.as_str()], true, 1),
        ] {
            let read = of(&lines).expect("a list").expect("a precondition");
            assert_eq!(read.named_strong, strong, "{lines:?}");
            assert_eq!(read.tags.len(), tags, "{lines:?}");
        }
        assert_eq!(of(&["*"]).expect("a field"), None);
        assert_eq!(of(&[]).expect("no field"), None);
    }

    /// A tag reads back as the tag that it was written from, and its form is the revision, a dot
    /// and 32 lowercase hexadecimal digits, in quotes.
    #[test]
    fn a_tag_reads_back_as_written() {
        for revision in [0, 1, 12, u64::MAX] {
            let tag = RecordTag::of(Revision::new(revision), &identity());
            let text = header(&tag);
            let (number, record) = text.trim_matches('"').split_once('.').unwrap();
            assert_eq!(number, revision.to_string());
            assert_eq!(record.len(), 32);
            assert!(
                record
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            );
            assert!(text.starts_with('"') && text.ends_with('"'), "{text}");
            let read = of(&[&text]).unwrap().unwrap();
            assert_eq!(read.tags, vec![tag]);
        }
    }

    /// Each of the 32 digits of the record part changed gives another tag.
    #[test]
    fn a_tag_with_one_digit_changed_is_another_tag() {
        let tag = RecordTag::of(Revision::new(12), &identity());
        let text = header(&tag);
        let start = text.find('.').unwrap() + 1;
        for position in start..start + 32 {
            let mut bytes = text.clone().into_bytes();
            bytes[position] = if bytes[position] == b'0' { b'1' } else { b'0' };
            let changed = String::from_utf8(bytes).unwrap();
            let read = of(&[&changed]).unwrap().unwrap();
            assert_eq!(read.tags.len(), 1, "{changed}");
            assert_eq!(read.tags[0].revision, 12);
            assert_ne!(read.tags[0], tag, "{changed}");
        }
    }

    /// A bare `*` is whatever is current, alone or as one field line of its own. `"*"` is a tag
    /// like any other, which names no record, so it is stale rather than a wildcard.
    #[test]
    fn a_bare_star_is_whatever_is_current_and_a_quoted_one_is_a_tag() {
        assert_eq!(of(&[]).unwrap(), None);
        assert_eq!(of(&["*"]).unwrap(), None);
        assert_eq!(of(&[" * "]).unwrap(), None);
        assert_eq!(of(&["\t*\t"]).unwrap(), None);
        let quoted = of(&["\"*\""]).unwrap().expect("a tag");
        assert!(quoted.tags.is_empty());
        assert!(
            quoted.said.contains("no tag that this server gives"),
            "{}",
            quoted.said
        );
        for refused in [vec!["*", "\"1\""], vec!["*, \"1\""], vec!["*, *"]] {
            assert!(of(&refused).is_err(), "{refused:?}");
        }
    }

    /// Every field line counts, in either order, and a list matches where one of its tags does. A
    /// weak tag, a revision alone and a tag of another server stay in the words and match nothing.
    #[test]
    fn every_line_and_every_tag_of_a_list_counts() {
        let tag = header(&RecordTag::of(Revision::new(12), &identity()));
        let listed = format!("\"11\", {tag}");
        let weak_first = format!("W/{tag}, , {tag}");
        for lines in [
            vec![tag.as_str(), "\"11\""],
            vec!["\"11\"", tag.as_str()],
            vec![listed.as_str()],
            vec![weak_first.as_str()],
        ] {
            let read = of(&lines).unwrap().unwrap();
            assert_eq!(
                read.tags,
                vec![RecordTag::of(Revision::new(12), &identity())],
                "{lines:?}"
            );
        }
        let weak = of(&[&format!("W/{tag}")]).unwrap().unwrap();
        assert!(weak.tags.is_empty());
        assert!(weak.said.contains("a weak tag"), "{}", weak.said);
        let bare = of(&["\"12\""]).unwrap().unwrap();
        assert!(bare.tags.is_empty());
        assert!(bare.said.contains("names no record"), "{}", bare.said);
    }

    /// A tab is whitespace between the tags, and obs-text is a byte of a tag, on any field line: a
    /// tag with obs-text matches nothing, and the tag of the record beside it still counts.
    #[test]
    fn a_tab_and_obs_text_are_read_as_bytes() {
        let tag = header(&RecordTag::of(Revision::new(12), &identity()));
        let mut tabbed = format!("\t{tag}\t,\t\"x").into_bytes();
        tabbed.extend_from_slice(b"\xc3\"");
        let read = against_of(&[&tabbed]).unwrap().unwrap();
        assert_eq!(
            read.tags,
            vec![RecordTag::of(Revision::new(12), &identity())]
        );
        let obs: &[u8] = b"\"\xff\xfe\"";
        for lines in [vec![obs, tag.as_bytes()], vec![tag.as_bytes(), obs]] {
            let read = against_of(&lines).unwrap().unwrap();
            assert_eq!(
                read.tags,
                vec![RecordTag::of(Revision::new(12), &identity())]
            );
        }
        let alone = against_of(&[obs]).unwrap().unwrap();
        assert!(alone.tags.is_empty());
    }

    /// What does not read as `*` or a list of entity tags is a 400. An empty field is a list, of
    /// no tag (`an_empty_list_matches_no_revision`).
    #[test]
    fn what_is_no_list_of_tags_is_refused() {
        let record = "0123456789abcdef0123456789abcdef";
        for refused in [
            String::from("12"),
            String::from("\""),
            String::from("\"12"),
            String::from("12\""),
            format!("\"12.{record}\"x"),
            format!("\"12.{record}\" \"13.{record}\""),
            String::from("\"a b\""),
            String::from("W/12"),
        ] {
            assert!(of(&[&refused]).is_err(), "{refused:?}");
        }
        // A tag of another form is a tag, which matches no record. A revision with a leading zero
        // is not the tag that this server writes, and a strong comparison compares the bytes.
        for other in [
            format!("\"12.{}\"", &record[1..]),
            format!("\"12.{}\"", record.to_uppercase()),
            format!("\"-1.{record}\""),
            format!("\"012.{record}\""),
            format!("\"00.{record}\""),
            String::from("\"18446744073709551616\""),
        ] {
            let read = of(&[&other]).unwrap().unwrap();
            assert!(read.tags.is_empty(), "{other}");
        }
        let zero = of(&[&format!("\"0.{record}\"")]).unwrap().unwrap();
        assert_eq!(zero.tags.len(), 1, "revision 0 is written 0");
    }

    /// Empty elements alone are a list of no tag, on one field line or on several. That list
    /// matches no revision, and its words say so. A tag beside empty elements still counts. A `*`
    /// beside an empty element is a 400, as on the route of the records of a zone. A `*` alone is
    /// whatever is current (RFC 9110 section 13.1.1).
    #[test]
    fn an_empty_list_matches_no_revision() {
        for lines in [
            vec![""],
            vec!["", ""],
            vec![","],
            vec![", ,"],
            vec![" \t, ", ","],
        ] {
            let read = of(&lines).expect("a list").expect("a precondition");
            assert_eq!(
                read,
                Against {
                    tags: Vec::new(),
                    said: String::from(
                        "an If-Match that is an empty list, which matches no revision"
                    ),
                    named_strong: false,
                },
                "{lines:?}"
            );
        }
        let tag = header(&RecordTag::of(Revision::new(12), &identity()));
        for lines in [vec!["", tag.as_str()], vec![tag.as_str(), ", ,"]] {
            let read = of(&lines).unwrap().unwrap();
            assert_eq!(
                read.tags,
                vec![RecordTag::of(Revision::new(12), &identity())],
                "{lines:?}"
            );
        }
        for refused in [
            vec!["*", ""],
            vec!["", "*"],
            vec!["*,"],
            vec![", *"],
            vec!["*, ,"],
        ] {
            assert!(of(&refused).is_err(), "{refused:?}");
        }
        assert_eq!(of(&["*"]).unwrap(), None);
    }

    /// A field is a list of no tag exactly where it holds only commas, spaces and tabs. The test
    /// reads every string of up to three bytes from a set of the bytes that the reader looks at.
    /// It reads each string on one field line, and split over two.
    #[test]
    fn only_commas_and_blanks_are_a_list_of_no_tag() {
        let alphabet: [u8; 10] = [b',', b' ', b'\t', b'*', b'"', b'W', b'/', b'a', b'.', 0xff];
        let mut texts = vec![Vec::new()];
        for _ in 0..3 {
            let longer: Vec<Vec<u8>> = texts
                .iter()
                .filter(|text| text.len() == texts.last().map_or(0, Vec::len))
                .flat_map(|text| {
                    alphabet.iter().map(move |byte| {
                        let mut longer = text.clone();
                        longer.push(*byte);
                        longer
                    })
                })
                .collect();
            texts.extend(longer);
        }
        assert_eq!(texts.len(), 1 + 10 + 100 + 1000);
        let none = Some(IfMatch::Tags(Vec::new()));
        for text in &texts {
            let blank = text.iter().all(|byte| matches!(byte, b',' | b' ' | b'\t'));
            assert_eq!(read(&[text]) == none, blank, "{text:?}");
            let (first, second) = text.split_at(text.len() / 2);
            assert_eq!(read(&[first, second]) == none, blank, "{text:?}");
        }
    }

    /// The problem of `answer`, with `sent`, the words of what the request sent, taken out of its
    /// detail, so that the answers of two requests that sent other things compare.
    fn without_sent(answer: &str, sent: &str) -> serde_json::Value {
        let mut problem: serde_json::Value = serde_json::from_str(answer).unwrap();
        let Some(detail) = problem["detail"].as_str().map(str::to_owned) else {
            panic!("{answer} is no problem document");
        };
        assert!(detail.contains(sent), "{sent} is not in {detail}");
        problem["detail"] = serde_json::Value::from(detail.replacen(sent, "SENT", 1));
        problem
    }

    /// Every route of the configuration that reads `If-Match` answers an empty list as it answers
    /// a stale tag. The answer is a 409 with the same problem and the same current revision. Its
    /// detail names the empty list where the other names the tag. A key keeps the refusal. So the
    /// key sent again with the running tag gets the stored refusal, as for a stale tag. Without a
    /// key, the ledger names a change by its body and its `If-Match`. So the same request again is
    /// the repeat of a refused change, and it gets what a stale tag sent twice gets. Nothing
    /// applies. A `*` beside an empty element is a 400 of the reader on each route.
    #[tokio::test]
    async fn every_route_answers_an_empty_list_as_a_stale_tag() {
        use axum::http::StatusCode;

        use crate::zones::tests::{call, four_zones_as};

        let (_dir, router, manager) = four_zones_as(tadoru_core::Role::Admin);
        let current = manager.generations().current().unwrap().unwrap();
        let stale = tag_of_for_tests(&manager, current.value() - 1);
        let master = "$TTL 300\n@ IN SOA ns admin ( 8 3600 600 604800 300 )\n@ IN NS ns\n\
                      ns IN A 192.0.2.1\n";
        let json = "application/json";
        let routes = [
            ("PATCH", "/api/server", json, r#"{"max_retries":5}"#),
            ("PATCH", "/api/node", json, r#"{"udp_workers":4}"#),
            ("PUT", "/api/server", "text/plain", "max_retries = 5\n"),
            ("PUT", "/api/node", "text/plain", "udp_workers = 4\n"),
            ("POST", "/api/revisions/1/rollback", "", ""),
            (
                "POST",
                "/api/zones",
                json,
                r#"{"id":"new-zone","name":"new.test"}"#,
            ),
            (
                "PATCH",
                "/api/zones/static-zone",
                json,
                r#"{"enabled":false}"#,
            ),
            ("DELETE", "/api/zones/static-zone", "", ""),
            ("PUT", "/api/zones/static-zone/import", "", master),
        ];
        let send = |(method, path, kind, body): (&str, &str, &str, &str),
                    lines: &[&str],
                    key: Option<String>| {
            let mut request = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
            if !kind.is_empty() {
                request = request.header("content-type", kind);
            }
            if let Some(key) = key {
                request = request.header("idempotency-key", key);
            }
            for line in lines {
                request = request.header("if-match", *line);
            }
            request
                .body(axum::body::Body::from(body.to_owned()))
                .unwrap()
        };
        let running = tag_of_for_tests(&manager, current.value());
        let words = "an If-Match that is an empty list, which matches no revision";
        let stale_words = format!("If-Match {stale}");
        let forms = [
            vec![""],
            vec!["", ""],
            vec![","],
            vec![", ,"],
            vec![" , ", ","],
        ];
        for (index, route) in routes.into_iter().enumerate() {
            let (method, path, _, _) = route;
            let at = format!("{method} {path}");
            let (status, _, answer) = call(&router, send(route, &[stale.as_str()], None)).await;
            assert_eq!(status, StatusCode::CONFLICT, "{at}: {answer}");
            let expected = without_sent(&answer, &stale_words);
            assert_eq!(expected["type"], "/problems/stale-revision", "{at}");
            assert_eq!(expected["current_revision"], current.value(), "{at}");
            let (status, _, answer) = call(&router, send(route, &[""], None)).await;
            assert_eq!(status, StatusCode::CONFLICT, "{at}: {answer}");
            assert_eq!(without_sent(&answer, words), expected, "{at}");
            // Without a key, a repeat of a refused change is judged again, so it is stale again
            // rather than `already-refused`.
            if index == 0 {
                let (_, _, again) = call(&router, send(route, &[stale.as_str()], None)).await;
                assert_eq!(
                    without_sent(&again, &stale_words),
                    expected,
                    "{at}: {again}"
                );
                let (_, _, again) = call(&router, send(route, &[""], None)).await;
                assert_eq!(without_sent(&again, words), expected, "{at}: {again}");
            }
            let key = Some(format!("stale-{index}"));
            let (_, _, answer) = call(&router, send(route, &[stale.as_str()], key.clone())).await;
            assert_eq!(without_sent(&answer, &stale_words), expected, "{at}");
            let (_, _, again) = call(&router, send(route, &[running.as_str()], key)).await;
            let stored = without_sent(&again, &stale_words);
            assert_eq!(stored["type"], "/problems/already-refused", "{at}: {again}");
            for (form, lines) in forms.iter().enumerate() {
                let key = Some(format!("empty-{index}-{form}"));
                let (status, _, answer) = call(&router, send(route, lines, key.clone())).await;
                let said = format!("{at} {lines:?}");
                assert_eq!(status, StatusCode::CONFLICT, "{said}: {answer}");
                assert_eq!(without_sent(&answer, words), expected, "{said}");
                let (_, _, again) = call(&router, send(route, &[running.as_str()], key)).await;
                assert_eq!(without_sent(&again, words), stored, "{said}: {again}");
            }
            for lines in [vec!["*", ""], vec![", *"]] {
                let (status, _, answer) = call(&router, send(route, &lines, None)).await;
                let said = format!("{method} {path} {lines:?}");
                assert_eq!(status, StatusCode::BAD_REQUEST, "{said}: {answer}");
                assert!(answer.contains("If-Match has to be"), "{said}: {answer}");
            }
        }
        assert_eq!(manager.generations().current().unwrap(), Some(current));
    }

    /// No text makes the reader panic: every string of up to two bytes from a set that holds each
    /// kind of byte the reader looks at, and mutations of a tag.
    #[test]
    fn no_text_makes_the_reader_panic() {
        let alphabet: [u8; 16] = [
            b'0', b'9', b'a', b'f', b'g', b'A', b'.', b'"', b'*', b' ', b'\t', b'W', b'/', b'-',
            b',', 0xff,
        ];
        for first in alphabet {
            let _ = read(&[&[first]]);
            for second in alphabet {
                let _ = read(&[&[first, second]]);
            }
        }
        let tag = header(&RecordTag::of(Revision::new(12), &identity())).into_bytes();
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..20_000 {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let mut bytes = tag.clone();
            let at = usize::try_from(seed >> 33).unwrap() % bytes.len();
            let with = alphabet[usize::try_from(seed >> 20).unwrap() % alphabet.len()];
            match seed % 3 {
                0 => bytes[at] = with,
                1 => bytes.insert(at, with),
                _ => {
                    bytes.remove(at);
                }
            }
            let _ = read(&[&bytes]);
            let _ = read(&[&bytes, &tag]);
        }
    }
}
