//! The command of a change of records through the API, and the bytes that
//! name it.
//!
//! The route reads a request into the lines of `zone::Lists`, and [`RecordSubmission::new`] checks
//! them alone with `zone::Edit::new`, before any lock. Each line keeps its text as sent beside its
//! item, so a stored refusal quotes the line it names. [`Payload::RecordChange`](crate::command::Payload)
//! holds the four things of the command, and the submission holds the rest of the request, which a
//! command does not name.
//!
//! The merge of a zone file is a change of records too. [`RecordSubmission::import`] names it by
//! the text of the file, before any parse, and [`RecordSubmission::read_import`] reads the file
//! against the apex of the zone, outside the lock. Its fingerprint is [`import_fingerprint`].

use std::sync::Arc;
use tadoru_core::Acting;
use tadoru_core::rights::Authority;

use sha2::Digest as _;

/// The most octets of a caller id and of an idempotency key.
pub const MAX_KEY_OCTETS: usize = 255;
/// The most octets of the precondition, the field lines of `If-Match` joined with `, `.
pub const MAX_PRECONDITION: usize = 1024;

/// The caller id of a change, which never changes: the account id, or `uid:<n>` for a peer of the
/// socket. 1 to [`MAX_KEY_OCTETS`] octets with no NUL, as the row keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerId(String);

impl CallerId {
    /// `None` for no octet, for more than [`MAX_KEY_OCTETS`], or for a NUL.
    pub fn new(text: impl Into<String>) -> Option<Self> {
        let text = text.into();
        ((1..=MAX_KEY_OCTETS).contains(&text.len()) && !text.contains('\0')).then_some(Self(text))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The `Idempotency-Key` of a request: text of 1 to [`MAX_KEY_OCTETS`] octets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    /// `None` for no octet, or for more than [`MAX_KEY_OCTETS`].
    pub fn new(text: impl Into<String>) -> Option<Self> {
        let text = text.into();
        (1..=MAX_KEY_OCTETS)
            .contains(&text.len())
            .then_some(Self(text))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The precondition of a request: the field lines of `If-Match` joined with `, `, 1 to
/// [`MAX_PRECONDITION`] octets of visible ASCII with a space or a tab between, and a visible octet
/// first and last, as the row of the change keeps it. The bound counts the joined form, separators
/// included, so a request that passes it fits the row. The text reads as RFC 9110
/// section 13.1.1 writes `If-Match`: a bare `*`, or a list of entity tags, so a field that is
/// neither makes no precondition, and the route answers it `400` with no row.
/// A list of no tag is a list too (`#entity-tag`), which holds for no version, and the row keeps
/// it as `,`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Precondition {
    text: String,
    asked: Asked,
}

/// What a precondition asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Asked {
    /// `*`: whatever is current, as no `If-Match` asks.
    Any,
    /// A list of entity tags, as the opaque text of each strong one. `If-Match` compares tags
    /// strongly, so a weak tag of the list matches nothing, and none is kept.
    Tags(Vec<String>),
    /// A list of no entity tag, only empty elements, which holds for no version (RFC 9110 section
    /// 13.1.1 reads `If-Match` as `"*" / #entity-tag`, and `#` takes an empty list).
    Empty,
}

/// `bytes` with the optional whitespace of RFC 9110, a space or a tab, taken off its start.
fn skip_blanks(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|octet| !matches!(octet, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    &bytes[start..]
}

/// What `text` asks for, or `None` where it is not a bare `*` or a list of entity tags. The list
/// takes the empty elements that RFC 9110 section 5.6.1 lets a recipient accept, a list of them
/// alone included, and `"*"` in its quotes is a tag like any other.
fn asked(text: &str) -> Option<Asked> {
    if text == "*" {
        return Some(Asked::Any);
    }
    let (mut strong, mut tags) = (Vec::new(), 0_usize);
    let mut rest = text.as_bytes();
    loop {
        rest = skip_blanks(rest);
        if rest.is_empty() {
            break;
        }
        if let Some(after) = rest.strip_prefix(b",") {
            rest = after;
            continue;
        }
        let (weak, quoted) = match rest.strip_prefix(b"W/") {
            Some(quoted) => (true, quoted),
            None => (false, rest),
        };
        let opened = quoted.strip_prefix(b"\"")?;
        let end = opened.iter().position(|octet| *octet == b'"')?;
        let opaque = &opened[..end];
        // etagc of visible ASCII: no space, no control and no quote.
        if !opaque
            .iter()
            .all(|octet| *octet == 0x21 || (0x23..=0x7e).contains(octet))
        {
            return None;
        }
        tags += 1;
        if !weak {
            strong.push(std::str::from_utf8(opaque).ok()?.to_owned());
        }
        rest = skip_blanks(&opened[end + 1..]);
        match rest.strip_prefix(b",") {
            Some(after) => rest = after,
            None if rest.is_empty() => break,
            None => return None,
        }
    }
    Some(match tags {
        0 => Asked::Empty,
        _ => Asked::Tags(strong),
    })
}

impl Precondition {
    /// The precondition of the field lines `lines` of `If-Match`, joined with `, ` and with the
    /// blanks at both ends trimmed, or `None` where that form is one that the row does not keep,
    /// or no `If-Match`. Where nothing is left, as for one empty field line or several, it is `,`,
    /// the empty list, which the row keeps.
    pub fn from_lines(lines: &[&str]) -> Option<Self> {
        if lines.is_empty() {
            return None;
        }
        let joined = lines.join(", ");
        let kept = joined.trim_matches(|letter| matches!(letter, ' ' | '\t'));
        Self::new(if kept.is_empty() { "," } else { kept })
    }

    /// `None` for text that the row does not keep, and for text that is not a bare `*` or a list
    /// of entity tags.
    pub fn new(text: impl Into<String>) -> Option<Self> {
        let text = text.into();
        let visible = |octet: &u8| octet.is_ascii_graphic();
        let fits = text.len() <= MAX_PRECONDITION
            && text.as_bytes().first().is_some_and(visible)
            && text.as_bytes().last().is_some_and(visible)
            && text
                .bytes()
                .all(|octet| octet.is_ascii_graphic() || matches!(octet, b' ' | b'\t'));
        if !fits {
            return None;
        }
        let asked = asked(&text)?;
        Some(Self { text, asked })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether this is a bare `*`, which holds for whatever is current, a version not known now
    /// included.
    pub fn is_any(&self) -> bool {
        self.asked == Asked::Any
    }

    /// Whether this is a list of no entity tag, which holds for no version, so the gate needs no
    /// version to refuse it.
    pub fn is_empty_list(&self) -> bool {
        self.asked == Asked::Empty
    }

    /// Whether this holds for the current version `version` of the records, its 32 hex digits:
    /// a bare `*`, or a strong tag of the list whose
    /// opaque text is `version`. A weak tag, `"*"` in its quotes and any other tag never match.
    pub fn holds(&self, version: &str) -> bool {
        match &self.asked {
            Asked::Any => true,
            Asked::Tags(strong) => strong.iter().any(|opaque| opaque == version),
            Asked::Empty => false,
        }
    }
}

/// Which quotas a change counts against: the zone and the server for an operator, or the caller
/// alone for an admin and for a peer of the socket. The route sets it from the caller, so `config`
/// never reads a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaScope {
    Shared,
    CallerOnly,
}

/// The command of a change of records: the zone, the caller, the work and the fingerprint. Only
/// [`RecordSubmission::new`] and [`RecordSubmission::import`] make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordChange {
    zone: zone::ZoneId,
    caller: CallerId,
    work: RecordWork,
    fingerprint: [u8; 32],
}

/// What a change of records does: the checked lines of a request, or a zone file to merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordWork {
    /// The lines of a request, checked alone.
    Lines(zone::Edit),
    /// A zone file that the route did not read, because the snapshot that it read held no zone
    /// of the id. The gates answer `not-held` first, and a zone that came since is a `503`.
    FileUnread { text: Arc<str>, replace: bool },
    /// A zone file, read against the apex of the zone.
    File(ImportWork),
}

/// A zone file to merge, read and checked alone against the apex of the zone as the route found it.
/// Only [`ImportWork::read`] makes one, so the text, the apex, `replace` and the parse always
/// describe one file. Under the lock, an apex that is not the apex of the zone now is a `503`, so a
/// retry reads the file again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportWork {
    text: Arc<str>,
    apex: dns_proto::Name<'static>,
    replace: bool,
    import: zone::RecordImport,
}

impl ImportWork {
    /// Read `text` against `apex`, with `replace`, as `zone::RecordImport::read` does, or the
    /// refusal of the file alone, which no row keeps, with the excerpt of its line.
    pub fn read(
        text: Arc<str>,
        apex: dns_proto::Name<'static>,
        replace: bool,
    ) -> Result<Self, ImportRefused> {
        match zone::RecordImport::read(&text, &apex, replace) {
            Ok(import) => Ok(Self {
                text,
                apex,
                replace,
                import,
            }),
            Err(error) => Err(ImportRefused {
                excerpt: error.line().and_then(|line| line_excerpt(&text, line)),
                error,
            }),
        }
    }

    /// The text of the file, as sent.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The apex that the file was read against.
    pub fn apex(&self) -> &dns_proto::Name<'static> {
        &self.apex
    }

    pub fn import(&self) -> &zone::RecordImport {
        &self.import
    }
}

/// The refusal of a zone file alone, before any lock, which no row keeps,
/// with the excerpt of the line that it names, where it names one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRefused {
    pub error: zone::ImportRefusal,
    pub excerpt: Option<String>,
}

/// Line `line` of `text`, from 1, without its line end, LF or CRLF, cut at the last character
/// boundary at or before [`state::MAX_EXCERPT`] octets, as the excerpt of a line of a request.
/// `None` for line 0 and past the end of the text.
pub fn line_excerpt(text: &str, line: usize) -> Option<String> {
    let found = text.split('\n').nth(line.checked_sub(1)?)?;
    let found = found.strip_suffix('\r').unwrap_or(found);
    Some(excerpt(found))
}

impl RecordChange {
    pub fn zone(&self) -> &zone::ZoneId {
        &self.zone
    }

    pub fn caller(&self) -> &CallerId {
        &self.caller
    }

    pub fn work(&self) -> &RecordWork {
        &self.work
    }

    /// The route of the change, which its row keeps.
    pub fn kind(&self) -> state::RecordKind {
        match self.work {
            RecordWork::Lines(_) => state::RecordKind::Change,
            RecordWork::FileUnread { .. } | RecordWork::File(_) => state::RecordKind::Import,
        }
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// The change into the hash of its command: the zone, the caller and the fingerprint, which
    /// names every line.
    pub(in crate::command) fn hash(&self, hasher: &mut sha2::Sha256) {
        hasher.update(b"record-change");
        field(self.zone.as_str().as_bytes(), hasher);
        field(self.caller.as_str().as_bytes(), hasher);
        hasher.update(self.fingerprint);
    }

    /// The summary of the row of the command, with the first octets of the fingerprint.
    pub(in crate::command) fn summary(&self) -> String {
        let digest: String = self.fingerprint[..8]
            .iter()
            .map(|octet| format!("{octet:02x}"))
            .collect();
        match self.kind() {
            state::RecordKind::Change => {
                format!("change the records of zone {} ({digest})", self.zone)
            }
            state::RecordKind::Import => {
                format!(
                    "merge a file into the records of zone {} ({digest})",
                    self.zone
                )
            }
        }
    }
}

/// The refusal of a request alone, before any lock, which no row keeps, with
/// the excerpt of the line that caused it where one did. No row keeps this excerpt,
/// so it is the line cut at the last character boundary at or before
/// [`state::MAX_EXCERPT`] octets, a NUL included, which the JSON of the answer escapes. A line
/// with a NUL is refused for it, and its answer quotes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestRefusal {
    pub error: zone::RequestError,
    pub excerpt: Option<String>,
}

/// `text` as the excerpt of a refusal of its line that no row keeps: cut at the last character
/// boundary at or before [`state::MAX_EXCERPT`] octets, as [`RequestRefusal`] cuts its excerpt, so
/// the route quotes every line by one rule.
pub fn excerpt(text: &str) -> String {
    let end = (0..=text.len().min(state::MAX_EXCERPT))
        .rev()
        .find(|end| text.is_char_boundary(*end))
        .unwrap_or(0);
    text.get(..end).unwrap_or_default().to_owned()
}

/// `text` cut at the last character boundary at or before `limit` octets.
fn cut(mut text: String, limit: usize) -> String {
    if text.len() > limit {
        let mut end = limit;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// The text of `line` of `lists`, as `zone::Edit::text` gives it.
fn text_of(lists: &zone::Lists, line: zone::EditLine) -> Option<String> {
    lists.text(line).map(std::borrow::Cow::into_owned)
}

/// A change of records as the route submits it: the command, and what the request carries that
/// the command does not name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordSubmission {
    change: RecordChange,
    key: state::RecordKey,
    precondition: Option<Precondition>,
    user: String,
    /// On whose word the records change. It is in no fingerprint and in no key, so a request again on a
    /// word with fewer rights is the same request, and is refused for the right.
    authority: Authority,
    /// Who asks, for the audit. It is in no fingerprint and in no key either.
    acting: Acting,
    scope: QuotaScope,
}

impl RecordSubmission {
    /// The submission of `lists` for zone `zone` by `caller` under `key`, or the refusal of the
    /// request alone, which no row keeps, with the excerpt of its line. `user` is the
    /// audit name: the account name, or `uid:<n>` for a peer of the socket. It takes no lock.
    pub fn new(
        zone: zone::ZoneId,
        caller: CallerId,
        key: &IdempotencyKey,
        lists: zone::Lists,
        precondition: Option<Precondition>,
        (user, authority, acting): (String, Authority, Acting),
        scope: QuotaScope,
    ) -> Result<Self, RequestRefusal> {
        // The lines go into the edit, so a refusal quotes its line from a copy, made only for a
        // request of 1 to 1,000 lines and items, all seven lists counted. A request of no line or
        // of more names no line.
        let count = lists.add.len()
            + lists.remove.len()
            + lists.turn_off.len()
            + lists.turn_on.len()
            + lists.set_ttl.len()
            + lists.replace.len()
            + lists.notes.len();
        let sent = (1..=state::MAX_RECORD_LINES)
            .contains(&count)
            .then(|| lists.clone());
        let edit = zone::Edit::new(lists).map_err(|error| RequestRefusal {
            excerpt: error
                .line()
                .zip(sent.as_ref())
                .and_then(|(line, sent)| text_of(sent, line))
                .map(|text| cut(text, state::MAX_EXCERPT)),
            error,
        })?;
        let fingerprint = fingerprint(&zone, &edit);
        let key = key_id(&caller, key);
        Ok(Self {
            change: RecordChange {
                zone,
                caller,
                work: RecordWork::Lines(edit),
                fingerprint,
            },
            key,
            precondition,
            user,
            authority,
            acting,
            scope,
        })
    }

    /// The submission of the merge of the zone file `text` into zone `zone` by `caller` under
    /// `key`, with `replace`, named by the text as sent before any parse, so a retry finds its row
    /// whatever the zone is now. The file is unread: the route reads it next with
    /// [`RecordSubmission::read_import`], where it finds the zone. It takes no lock.
    pub fn import(
        zone: zone::ZoneId,
        caller: CallerId,
        key: &IdempotencyKey,
        (text, replace): (Arc<str>, bool),
        precondition: Option<Precondition>,
        (user, authority, acting): (String, Authority, Acting),
        scope: QuotaScope,
    ) -> Self {
        let fingerprint = import_fingerprint(&zone, replace, &text);
        let key = key_id(&caller, key);
        Self {
            change: RecordChange {
                zone,
                caller,
                work: RecordWork::FileUnread { text, replace },
                fingerprint,
            },
            key,
            precondition,
            user,
            authority,
            acting,
            scope,
        }
    }

    /// This submission with its zone file read against `apex`, or the refusal of the file alone.
    /// The fingerprint and the key stay. A submission that holds no unread file stays as it is.
    pub fn read_import(self, apex: dns_proto::Name<'static>) -> Result<Self, ImportRefused> {
        let RecordWork::FileUnread { text, replace } = self.change.work else {
            return Ok(self);
        };
        let work = ImportWork::read(text, apex, replace)?;
        Ok(Self {
            change: RecordChange {
                work: RecordWork::File(work),
                ..self.change
            },
            ..self
        })
    }

    pub fn change(&self) -> &RecordChange {
        &self.change
    }

    pub fn key(&self) -> state::RecordKey {
        self.key
    }

    pub fn precondition(&self) -> Option<&Precondition> {
        self.precondition.as_ref()
    }

    pub fn user(&self) -> &str {
        &self.user
    }

    /// Who asks and on whose word, as a command of the API names them.
    pub(in crate::command) fn by(&self) -> super::super::By {
        let user = self.user.clone();
        (
            tadoru_core::ChangeOrigin::Api { user },
            self.authority.clone(),
            self.acting.clone(),
        )
    }

    pub fn acting(&self) -> &Acting {
        &self.acting
    }

    pub fn scope(&self) -> QuotaScope {
        self.scope
    }
}

/// The length of `octets` as a `u64` little-endian, then `octets`: `field` of the fingerprint.
fn field(octets: &[u8], hasher: &mut sha2::Sha256) {
    hasher.update((octets.len() as u64).to_le_bytes());
    hasher.update(octets);
}

/// The fingerprint. Where `replace` and `notes` are both empty, it is
/// `SHA-256("tadoru/record-change/v3" ‖ field(zone id) ‖ L(add) ‖ L(remove) ‖ L(turn_off) ‖
/// L(turn_on) ‖ L(set_ttl))`, the fingerprint of a build before the two lists, so a repeat across
/// the upgrade still matches. Otherwise it is `SHA-256("tadoru/record-change/v4" ‖ field(zone id)`
/// and `L` of each of the seven lists in the order of `zone::EditList::ALL`. `L` is the count as a
/// `u64` little-endian, then `field` of the octets of each line in the order sent, as
/// `zone::Edit::octets` gives them.
pub fn fingerprint(zone: &zone::ZoneId, edit: &zone::Edit) -> [u8; 32] {
    let v4 = !(edit.octets(zone::EditList::Replace).is_empty()
        && edit.octets(zone::EditList::Notes).is_empty());
    let (tag, lists): (&[u8], &[zone::EditList]) = match v4 {
        true => (b"tadoru/record-change/v4", &zone::EditList::ALL),
        false => (b"tadoru/record-change/v3", &zone::EditList::V3),
    };
    let mut hasher = sha2::Sha256::new();
    hasher.update(tag);
    field(zone.as_str().as_bytes(), &mut hasher);
    for list in lists {
        let lines = edit.octets(*list);
        hasher.update((lines.len() as u64).to_le_bytes());
        for line in lines {
            field(line, &mut hasher);
        }
    }
    hasher.finalize().into()
}

/// The fingerprint of the merge of a zone file: `SHA-256("tadoru/record-import/v1" ‖ field(zone id)
/// ‖ replace as one octet, 0 or 1 ‖ field(text))`, of the text as sent, before any parse. Its
/// prefix is not the prefix of a change of lines, so a key that one route used and the other sends
/// again is `key-reused` both ways.
pub fn import_fingerprint(zone: &zone::ZoneId, replace: bool, text: &str) -> [u8; 32] {
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"tadoru/record-import/v1");
    field(zone.as_str().as_bytes(), &mut hasher);
    hasher.update([u8::from(replace)]);
    field(text.as_bytes(), &mut hasher);
    hasher.finalize().into()
}

/// The key id: the first 16 octets of `SHA-256("tadoru/record-change-key/v1" ‖ field(caller id) ‖
/// field(key))`. So one caller and one key name one row, whatever the body.
pub fn key_id(caller: &CallerId, key: &IdempotencyKey) -> state::RecordKey {
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"tadoru/record-change-key/v1");
    field(caller.as_str().as_bytes(), &mut hasher);
    field(key.as_str().as_bytes(), &mut hasher);
    let digest: [u8; 32] = hasher.finalize().into();
    let mut octets = [0; 16];
    octets.copy_from_slice(&digest[..16]);
    state::RecordKey::new(octets)
}

/// The reader of the edit of a change that the tests of this crate take.
#[cfg(test)]
mod testing {
    use super::{RecordChange, RecordWork};

    impl RecordChange {
        /// The edit of a change of lines. A test alone reads it, of a change that it made of
        /// lines.
        pub fn edit(&self) -> &zone::Edit {
            match &self.work {
                RecordWork::Lines(edit) => edit,
                other => panic!("a merge of a file has no edit of its own: {other:?}"),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Name, RData, RecordType, Ttl};
    use tadoru_core::Revision;
    use tadoru_core::UnixSeconds;

    // The known answers come from Python's hashlib, built apart from this code:
    //
    //     import hashlib, struct, ipaddress
    //     def name(text, lower=True):
    //         out = b''
    //         for label in text.rstrip('.').split('.'):
    //             out += bytes([len(label)]) + (label.lower() if lower else label).encode()
    //         return out + b'\x00'
    //     def record(owner, rtype, ttl, data):
    //         return name(owner) + struct.pack('>HHIH', rtype, 1, ttl, len(data)) + data
    //     def field(x):
    //         return struct.pack('<Q', len(x)) + x
    //     v4 = lambda text: ipaddress.IPv4Address(text).packed
    //     v6 = lambda text: ipaddress.IPv6Address(text).packed
    //     NONE = 0xFFFFFFFF
    //     lists = [
    //         [record('WWW.Example.COM.', 1, 300, v4('192.0.2.1')),
    //          record('mail.example.com.', 1, NONE, v4('192.0.2.25'))],
    //         [record('www.example.com.', 1, NONE, v4('192.0.2.2')),
    //          record('old.example.com.', 1, NONE, v4('192.0.2.3'))],
    //         [record('example.com.', 15, NONE,
    //                 struct.pack('>H', 10) + name('MAIL.Example.com.')),
    //          record('example.com.', 65, NONE,
    //                 struct.pack('>H', 1) + name('SVC.Example.com.', lower=False))],
    //         [record('lab.example.com.', 1, NONE, v4('192.0.2.40')),
    //          record('lab.example.com.', 28, NONE, v6('2001:db8::40'))],
    //         [name('MAIL.Example.com.') + struct.pack('<H', 1) + struct.pack('<I', 600),
    //          name('lab.example.com.') + struct.pack('<H', 28) + struct.pack('<I', 900)],
    //     ]
    //     h = hashlib.sha256(b'tadoru/record-change/v3' + field(b'example-test'))
    //     for items in lists:
    //         h.update(struct.pack('<Q', len(items)))
    //         for item in items:
    //             h.update(field(item))
    //     h.hexdigest()
    //     key = 'ключ-🔑'.encode()
    //     k = hashlib.sha256(b'tadoru/record-change-key/v1' + field(b'acct-1')
    //                        + field(key)).digest()[:16]
    //     'records:' + k.hex() + ':' + '5a' * 16
    const FINGERPRINT: &str = "72f56774b7f60969b955a26f6bd1541cba14e94761cb100f5f87e9c2c38e7fca";
    const OCTETS: [&str; 10] = [
        "03777777076578616d706c6503636f6d00000100010000012c0004c0000201",
        "046d61696c076578616d706c6503636f6d0000010001ffffffff0004c0000219",
        "03777777076578616d706c6503636f6d0000010001ffffffff0004c0000202",
        "036f6c64076578616d706c6503636f6d0000010001ffffffff0004c0000203",
        "076578616d706c6503636f6d00000f0001ffffffff0014000a046d61696c076578616d706c6503636f6d00",
        "076578616d706c6503636f6d0000410001ffffffff0013000103535643074578616d706c6503636f6d00",
        "036c6162076578616d706c6503636f6d0000010001ffffffff0004c0000228",
        "036c6162076578616d706c6503636f6d00001c0001ffffffff001020010db8000000000000000000000040",
        "046d61696c076578616d706c6503636f6d00010058020000",
        "036c6162076578616d706c6503636f6d001c0084030000",
    ];
    const KEY_ID: &str = "dfea17787ed4f67a2bfcdefb74fa479f";
    const KEY_ID_SOCKET: &str = "43070b94ccece8de927841f70fd6b9ef";
    const COMMAND: &str =
        "records:dfea17787ed4f67a2bfcdefb74fa479f:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn hex(octets: &[u8]) -> String {
        octets.iter().map(|octet| format!("{octet:02x}")).collect()
    }

    fn sent<T>(item: T, text: &str) -> zone::Sent<T> {
        zone::Sent {
            item,
            text: text.to_owned(),
        }
    }

    fn address(owner: &str, last: u8) -> zone::Item {
        zone::Item::new(
            name(owner),
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, last)),
        )
    }

    /// The lines of the known answers, two in each list: an add with a lifetime and one without,
    /// two removals, a turn off of an MX whose exchange is in another case and of an HTTPS record
    /// whose target keeps its case, two turns on, and two set_ttl items, one with its owner in
    /// another case.
    fn lists() -> zone::Lists {
        let https =
            dns_proto::ServiceBinding::new(1, name("SVC.Example.com."), Vec::new()).unwrap();
        zone::Lists {
            add: vec![
                sent(
                    zone::Add {
                        item: address("WWW.Example.COM.", 1),
                        lifetime: Ttl::new(300),
                    },
                    "WWW.Example.COM. 300 IN A 192.0.2.1",
                ),
                sent(
                    zone::Add {
                        item: address("mail.example.com.", 25),
                        lifetime: None,
                    },
                    "mail.example.com. IN A 192.0.2.25",
                ),
            ],
            remove: vec![
                sent(
                    address("www.example.com.", 2),
                    "www.example.com. IN A 192.0.2.2",
                ),
                sent(
                    address("old.example.com.", 3),
                    "old.example.com. IN A 192.0.2.3",
                ),
            ],
            turn_off: vec![
                sent(
                    zone::Item::new(
                        name("example.com."),
                        RData::Mx {
                            preference: 10,
                            exchange: name("MAIL.Example.com."),
                        },
                    ),
                    "example.com. IN MX 10 MAIL.Example.com.",
                ),
                sent(
                    zone::Item::new(name("example.com."), RData::Https(https)),
                    "example.com. IN HTTPS 1 SVC.Example.com.",
                ),
            ],
            turn_on: vec![
                sent(
                    address("lab.example.com.", 40),
                    "lab.example.com. IN A 192.0.2.40",
                ),
                sent(
                    zone::Item::new(
                        name("lab.example.com."),
                        RData::Aaaa("2001:db8::40".parse().unwrap()),
                    ),
                    "lab.example.com. IN AAAA 2001:db8::40",
                ),
            ],
            set_ttl: vec![
                zone::SetTtl {
                    owner: name("MAIL.Example.com."),
                    rtype: RecordType::A,
                    ttl: Ttl::new(600).unwrap(),
                },
                zone::SetTtl {
                    owner: name("lab.example.com."),
                    rtype: RecordType::AAAA,
                    ttl: Ttl::new(900).unwrap(),
                },
            ],
            ..zone::Lists::default()
        }
    }

    fn submit(zone: &str, caller: &str, key: &str, lists: zone::Lists) -> RecordSubmission {
        RecordSubmission::new(
            zone::ZoneId::new(zone).unwrap(),
            CallerId::new(caller).unwrap(),
            &IdempotencyKey::new(key).unwrap(),
            lists,
            None,
            (
                String::from("operator"),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            QuotaScope::Shared,
        )
        .unwrap()
    }

    fn submission(caller: &str, key: &str) -> RecordSubmission {
        submit("example-test", caller, key, lists())
    }

    /// The octets of each line, the fingerprint, the key id and the command id are the ones that
    /// Python's hashlib gives. RDLENGTH is in the octets of a record, a line
    /// with no lifetime writes `0xFFFFFFFF`, a name in an owner, in a set_ttl item and in the data
    /// of an MX is in lowercase, the target of an HTTPS record, a type off the list of RFC 4034
    /// section 6.2, keeps its case, and the key of several octets per character is hashed by its
    /// octets.
    #[test]
    fn the_bytes_are_the_known_answers() {
        let first = submission("acct-1", "ключ-🔑");
        let edit = first.change().edit();
        let octets: Vec<String> = zone::EditList::ALL
            .into_iter()
            .flat_map(|list| edit.octets(list).iter().map(|line| hex(line)))
            .collect();
        assert_eq!(octets, OCTETS);
        assert_eq!(hex(&first.change().fingerprint()), FINGERPRINT);
        assert_eq!("ключ-🔑".len(), 13, "octets, not characters");
        assert_eq!("ключ-🔑".chars().count(), 6);
        assert_eq!(hex(&first.key().octets()), KEY_ID);
        let command = first.key().command([0x5a; 16]).unwrap();
        assert_eq!(command.as_str(), COMMAND);
        assert_eq!(command.as_str().len(), 73);
        let socket = submission("uid:1000", "run-1");
        assert_eq!(hex(&socket.key().octets()), KEY_ID_SOCKET);
        assert_eq!(
            socket.change().fingerprint(),
            first.change().fingerprint(),
            "the fingerprint names the lines, not the caller"
        );
    }

    /// The fingerprint names the zone, each item of each list and their order in each list, and
    /// the key id names the caller and the key alone.
    #[test]
    fn the_fingerprint_and_the_key_name_what_they_say() {
        let first = submission("acct-1", "k");
        let print = |lists: zone::Lists| submit("example-test", "acct-1", "k", lists);
        assert_ne!(
            submit("other-zone", "acct-1", "k", lists())
                .change()
                .fingerprint(),
            first.change().fingerprint(),
            "another zone"
        );
        let swaps: [fn(&mut zone::Lists); 5] = [
            |lists| lists.add.reverse(),
            |lists| lists.remove.reverse(),
            |lists| lists.turn_off.reverse(),
            |lists| lists.turn_on.reverse(),
            |lists| lists.set_ttl.reverse(),
        ];
        for (at, swap) in swaps.iter().enumerate() {
            let mut swapped = lists();
            swap(&mut swapped);
            let swapped = print(swapped);
            assert_ne!(
                swapped.change().fingerprint(),
                first.change().fingerprint(),
                "the order of list {at}"
            );
            assert_eq!(swapped.key(), first.key(), "the body does not name the key");
        }
        let mut other = lists();
        other.turn_on[1] = sent(
            zone::Item::new(
                name("lab.example.com."),
                RData::Aaaa("2001:db8::41".parse().unwrap()),
            ),
            "lab.example.com. IN AAAA 2001:db8::41",
        );
        assert_ne!(
            print(other).change().fingerprint(),
            first.change().fingerprint(),
            "another item of turn_on, at the same count"
        );
        assert_ne!(submission("acct-2", "k").key(), first.key());
        assert_ne!(submission("acct-1", "k2").key(), first.key());
    }

    // The known answers of `v4`, from Python's hashlib on the lines of `lists`
    // and the two lists of `seven`, as for `v3` above, with:
    //
    //     replace = [name('WWW.Example.COM.') + struct.pack('<H', 1),
    //                name('example.com.') + struct.pack('<H', 15)]
    //     notes = [record('www.example.com.', 1, NONE, v4('192.0.2.1'))
    //                  + b'\x02' + field('the web'.encode()) + b'\x00',
    //              record('mail.example.com.', 1, NONE, v4('192.0.2.25'))
    //                  + b'\x01' + b'\x02' + struct.pack('<Q', 1796083200)]
    //     h = hashlib.sha256(b'tadoru/record-change/v4' + field(b'example-test'))
    //     ... each of the seven lists in the order of EditList::ALL, as above ...
    const FINGERPRINT_V4: &str = "b4737b943a1887302ba6af8551b475614aff4c435852d2ee85b89a3b23a86174";
    const OCTETS_V4: [&str; 4] = [
        "03777777076578616d706c6503636f6d000100",
        "076578616d706c6503636f6d000f00",
        "03777777076578616d706c6503636f6d0000010001ffffffff0004c00002010207000000000000007468652077656200",
        "046d61696c076578616d706c6503636f6d0000010001ffffffff0004c00002190102000e0e6b00000000",
    ];

    /// The lines of `lists`, and two replace items and two notes: a note that sets a comment and
    /// keeps the time, and one that clears the comment and sets a time. So all seven lists hold
    /// lines.
    fn seven() -> zone::Lists {
        zone::Lists {
            replace: vec![
                zone::Replace {
                    owner: name("WWW.Example.COM."),
                    rtype: RecordType::A,
                },
                zone::Replace {
                    owner: name("example.com."),
                    rtype: RecordType::MX,
                },
            ],
            notes: vec![
                zone::Note {
                    item: address("www.example.com.", 1),
                    comment: zone::NoteField::Set(String::from("the web")),
                    expires_at: zone::NoteField::Keep,
                },
                zone::Note {
                    item: address("mail.example.com.", 25),
                    comment: zone::NoteField::Clear,
                    expires_at: zone::NoteField::Set(1_796_083_200),
                },
            ],
            ..lists()
        }
    }

    /// With `replace` or `notes`, the fingerprint is `v4` over all seven lists, the known answer of
    /// Python's hashlib, and the octets of the two new lists are those that it writes: a tag alone
    /// for a field that keeps or clears, a tag and a `field` for a comment that a note sets, and a
    /// tag and eight octets for a time.
    #[test]
    fn the_bytes_of_v4_are_the_known_answers() {
        let first = submit("example-test", "acct-1", "k", seven());
        let edit = first.change().edit();
        let octets: Vec<String> = [zone::EditList::Replace, zone::EditList::Notes]
            .into_iter()
            .flat_map(|list| edit.octets(list).iter().map(|line| hex(line)))
            .collect();
        assert_eq!(octets, OCTETS_V4);
        assert_eq!(hex(&first.change().fingerprint()), FINGERPRINT_V4);
        // A request with no line in either list keeps `v3`, the known answer above.
        let none = submit("example-test", "acct-1", "k", lists());
        assert_eq!(hex(&none.change().fingerprint()), FINGERPRINT);
    }

    /// A change of the lists that a test names.
    type Change = (&'static str, fn(&mut zone::Lists));

    /// Under `v4` the fingerprint names each of the seven lists: the order of each, each list cut
    /// by its last item, and each field of a note changed at the same count.
    #[test]
    fn the_fingerprint_v4_names_each_list() {
        let first = submit("example-test", "acct-1", "k", seven());
        let print = |lists: zone::Lists| {
            submit("example-test", "acct-1", "k", lists)
                .change()
                .fingerprint()
        };
        let changes: [Change; 14] = [
            ("the order of add", |lists| lists.add.reverse()),
            ("the order of remove", |lists| lists.remove.reverse()),
            ("the order of turn_off", |lists| lists.turn_off.reverse()),
            ("the order of turn_on", |lists| lists.turn_on.reverse()),
            ("the order of set_ttl", |lists| lists.set_ttl.reverse()),
            ("the order of replace", |lists| lists.replace.reverse()),
            ("the order of notes", |lists| lists.notes.reverse()),
            ("one add fewer", |lists| {
                lists.add.pop();
            }),
            ("one removal fewer", |lists| {
                lists.remove.pop();
            }),
            ("one turn off fewer", |lists| {
                lists.turn_off.pop();
            }),
            ("one turn on fewer", |lists| {
                lists.turn_on.pop();
            }),
            ("one set_ttl item fewer", |lists| {
                lists.set_ttl.pop();
            }),
            ("one replace item fewer", |lists| {
                lists.replace.pop();
            }),
            ("another comment", |lists| {
                lists.notes[0].comment = zone::NoteField::Set(String::from("the web2"));
            }),
        ];
        for (what, change) in changes {
            let mut changed = seven();
            change(&mut changed);
            assert_ne!(print(changed), first.change().fingerprint(), "{what}");
        }
        let fields: [Change; 4] = [
            ("a clear of the time in place of a keep", |lists| {
                lists.notes[0].expires_at = zone::NoteField::Clear;
            }),
            ("a keep of the time in place of a set", |lists| {
                lists.notes[1].expires_at = zone::NoteField::Keep;
            }),
            ("another time", |lists| {
                lists.notes[1].expires_at = zone::NoteField::Set(1_796_083_201);
            }),
            ("one note fewer", |lists| {
                lists.notes.pop();
            }),
        ];
        for (what, change) in fields {
            let mut changed = seven();
            change(&mut changed);
            assert_ne!(print(changed), first.change().fingerprint(), "{what}");
        }
        // The last note out and the replace items out leaves `v3` once both lists are empty.
        let mut bare = seven();
        bare.replace.clear();
        bare.notes.clear();
        assert_eq!(hex(&print(bare)), FINGERPRINT);
    }

    /// A refusal of the request alone keeps no row, and gives the excerpt of the line that caused
    /// it, in each list: the second of two lines that name one record, or one set. A line that
    /// holds a NUL is quoted with it, because no row keeps this excerpt and JSON escapes the NUL.
    /// A request of no line or of more than 1,000 names no line.
    #[test]
    fn a_refusal_of_the_request_alone_quotes_its_line() {
        let refuse = |lists: zone::Lists| {
            RecordSubmission::new(
                zone::ZoneId::new("example-test").unwrap(),
                CallerId::new("acct-1").unwrap(),
                &IdempotencyKey::new("k").unwrap(),
                lists,
                None,
                (
                    String::from("operator"),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                QuotaScope::Shared,
            )
            .unwrap_err()
        };
        let empty = refuse(zone::Lists::default());
        assert_eq!(
            (empty.error, empty.excerpt),
            (zone::RequestError::Empty, None)
        );
        let pair = || {
            vec![
                sent(
                    address("www.example.com.", 2),
                    "www.example.com. IN A 192.0.2.2",
                ),
                sent(
                    address("WWW.example.com.", 2),
                    "WWW.example.com. IN A 192.0.2.2",
                ),
            ]
        };
        let adds = || {
            pair()
                .into_iter()
                .map(|line| {
                    sent(
                        zone::Add {
                            item: line.item,
                            lifetime: None,
                        },
                        &line.text,
                    )
                })
                .collect()
        };
        let cases = [
            (
                zone::Lists {
                    add: adds(),
                    ..zone::Lists::default()
                },
                zone::EditList::Add,
            ),
            (
                zone::Lists {
                    remove: pair(),
                    ..zone::Lists::default()
                },
                zone::EditList::Remove,
            ),
            (
                zone::Lists {
                    turn_off: pair(),
                    ..zone::Lists::default()
                },
                zone::EditList::TurnOff,
            ),
            (
                zone::Lists {
                    turn_on: pair(),
                    ..zone::Lists::default()
                },
                zone::EditList::TurnOn,
            ),
        ];
        for (lists, list) in cases {
            let refused = refuse(lists);
            assert_eq!(refused.error.rule(), Some("named-twice"), "{list:?}");
            assert_eq!(refused.error.line(), Some(zone::EditLine::new(list, 1)));
            assert_eq!(
                refused.excerpt.as_deref(),
                Some("WWW.example.com. IN A 192.0.2.2"),
                "{list:?}"
            );
        }
        let lifetimes = zone::Lists {
            set_ttl: vec![
                zone::SetTtl {
                    owner: name("www.example.com."),
                    rtype: RecordType::A,
                    ttl: Ttl::new(600).unwrap(),
                },
                zone::SetTtl {
                    owner: name("WWW.example.com."),
                    rtype: RecordType::A,
                    ttl: Ttl::new(900).unwrap(),
                },
            ],
            ..zone::Lists::default()
        };
        let refused = refuse(lifetimes);
        assert_eq!(
            refused.error.line(),
            Some(zone::EditLine::new(zone::EditList::SetTtl, 1))
        );
        assert_eq!(refused.excerpt.as_deref(), Some("WWW.example.com. A 900"));
        let nul = zone::Lists {
            add: vec![sent(
                zone::Add {
                    item: address("www.example.com.", 2),
                    lifetime: None,
                },
                "www.example.com. IN A 192.0.2.2\0",
            )],
            ..zone::Lists::default()
        };
        let refused = refuse(nul);
        assert!(
            matches!(refused.error, zone::RequestError::Nul { .. }),
            "{:?}",
            refused.error
        );
        assert_eq!(
            refused.excerpt.as_deref(),
            Some("www.example.com. IN A 192.0.2.2\0")
        );
        let many = zone::Lists {
            add: (0..1001)
                .map(|at| {
                    sent(
                        zone::Add {
                            item: address(&format!("h{at}.example.com."), 2),
                            lifetime: None,
                        },
                        "h",
                    )
                })
                .collect(),
            ..zone::Lists::default()
        };
        let refused = refuse(many);
        assert!(
            matches!(refused.error, zone::RequestError::TooManyLines { .. }),
            "{:?}",
            refused.error
        );
        assert_eq!(refused.excerpt, None);
    }

    /// A caller id and a key are 1 to 255 octets, and a caller id holds no NUL, as the row keeps
    /// it. A precondition is 1 to 1,024 octets of visible ASCII with blanks between, counted on
    /// the field lines joined with `, `.
    #[test]
    fn each_text_holds_its_bounds() {
        for (text, holds) in [
            (String::new(), false),
            ("a".repeat(255), true),
            ("a".repeat(256), false),
            ("я".repeat(127), true),
            ("я".repeat(128), false),
        ] {
            assert_eq!(CallerId::new(text.clone()).is_some(), holds, "{text}");
            assert_eq!(IdempotencyKey::new(text.clone()).is_some(), holds, "{text}");
        }
        assert_eq!(CallerId::new("a\0b"), None, "a NUL");
        let tag = |letter: &str, octets: usize| format!("\"{}\"", letter.repeat(octets - 2));
        for (text, holds) in [
            (String::from("*"), true),
            (String::from("\"a\",\t\"b\""), true),
            (tag("a", 1024), true),
            (tag("a", 1025), false),
            (String::new(), false),
            (String::from(" \"a\""), false),
            (String::from("\"a\" "), false),
            (String::from("\"é\""), false),
            (String::from("\"a\"\n"), false),
        ] {
            assert_eq!(Precondition::new(text.clone()).is_some(), holds, "{text:?}");
        }
        let (left, right) = (tag("a", 511), tag("b", 511));
        let joined = Precondition::from_lines(&[&left, &right]).expect("1,024 octets joined");
        assert_eq!(joined.as_str().len(), 1024);
        assert_eq!(joined.as_str(), format!("{left}, {right}"));
        let longer = tag("b", 512);
        assert_eq!(Precondition::from_lines(&[&left, &longer]), None, "1,025");
        assert_eq!(
            Precondition::from_lines(&["\"x\""]).map(|one| one.as_str().to_owned()),
            Some(String::from("\"x\""))
        );
    }

    /// A precondition reads as RFC 9110 writes `If-Match`: a bare `*`, or a list of entity tags,
    /// strong or weak, with blanks and empty elements between them. `*` in a list and a token
    /// that is no tag make no precondition, so the route answers them `400` and no row starts.
    /// It holds for a bare `*` and for a strong tag of the version alone.
    #[test]
    fn a_precondition_reads_as_if_match() {
        let version = "0f".repeat(16);
        let tag = format!("\"{version}\"");
        for (text, holds) in [
            (String::from("*"), true),
            (tag.clone(), true),
            (format!("\"other\", {tag}"), true),
            (format!("\"other\",\t{tag}"), true),
            (format!("W/\"x\",{tag}"), true),
            (format!(",\"other\", , {tag},"), true),
            (format!("W/{tag}"), false),
            (format!("\"other\", W/{tag}"), false),
            (String::from("\"*\""), false),
            (String::from("\"00\""), false),
            (format!("\"{}\"", version.to_uppercase()), false),
        ] {
            let precondition = Precondition::new(text.clone()).expect(&text);
            assert_eq!(precondition.holds(&version), holds, "{text}");
            assert_eq!(precondition.is_any(), text == "*", "{text}");
            assert_eq!(precondition.as_str(), text, "kept as sent");
        }
        for refused in [
            format!("*, {tag}"),
            format!("{tag}, *"),
            String::from("*,*"),
            String::from("**"),
            format!("garbage, {tag}"),
            version.clone(),
            format!("{tag} \"other\""),
            format!("{tag}x"),
            String::from("\"a"),
            String::from("\"a b\""),
            String::from("w/\"a\""),
            String::from("W/ \"a\""),
        ] {
            assert_eq!(Precondition::new(refused.clone()), None, "{refused}");
        }
        let lines = Precondition::from_lines(&["\"other\"", &tag]).expect("two lines");
        assert!(lines.holds(&version));
        assert_eq!(
            Precondition::from_lines(&["*", &tag]),
            None,
            "* beside a tag"
        );
    }

    /// A list of no tag is a list (RFC 9110 section 13.1.1, `#entity-tag`) that holds for no
    /// version, and the row keeps it: an empty field line, two of them, and empty elements alone
    /// are `,` once the blanks at both ends are trimmed. A tag before an empty line reads, and the
    /// bound counts the form kept. No field line is no precondition.
    #[test]
    fn an_empty_list_holds_for_no_version() {
        let version = "0f".repeat(16);
        for text in [",", ", ,", ",\t,"] {
            let empty = Precondition::new(text).expect(text);
            assert!(empty.is_empty_list() && !empty.is_any(), "{text}");
            assert!(!empty.holds(&version), "{text}");
            assert_eq!(empty.as_str(), text, "kept as sent");
        }
        for (lines, kept) in [
            (&[""][..], ","),
            (&["", ""], ","),
            (&[" \t"], ","),
            (&[",", ""], ",,"),
        ] {
            let empty = Precondition::from_lines(lines).expect("an empty list");
            assert_eq!(empty.as_str(), kept, "{lines:?}");
            assert!(empty.is_empty_list(), "{lines:?}");
        }
        assert_eq!(Precondition::from_lines(&[]), None, "no If-Match");
        let tag = format!("\"{version}\"");
        let before = Precondition::from_lines(&[&tag, ""]).expect("a tag before an empty line");
        assert_eq!(before.as_str(), format!("{tag},"));
        assert!(before.holds(&version) && !before.is_empty_list());
        let weak = Precondition::new(format!("W/{tag}")).unwrap();
        assert!(
            !weak.is_empty_list() && !weak.holds(&version),
            "a weak tag is a tag"
        );
        let long = |octets: usize| format!("\"{}\"", "a".repeat(octets - 2));
        let fits = Precondition::from_lines(&["", &long(1022)]).expect("1,024 octets kept");
        assert_eq!(fits.as_str().len(), 1024);
        assert_eq!(Precondition::from_lines(&["", &long(1023)]), None, "1,025");
        let trimmed = Precondition::from_lines(&[&long(1023), ""]).expect("the blank goes");
        assert_eq!(
            trimmed.as_str().len(),
            1024,
            "the bound counts the form kept"
        );
        assert_eq!(
            Precondition::from_lines(&[&long(1024), ""]),
            None,
            "1,025 with its comma"
        );
    }

    /// A revision, a batch, a thaw that holds one, `submit_if_changed`, `refuse_on` and
    /// `submit_update` refuse a change of records by name, with no row and no revision:
    /// `submit_record_change` alone takes it. The summary of its row names
    /// the zone and the first octets of the fingerprint, and the hash of its command names the
    /// zone, the caller and the lines.
    #[test]
    fn only_its_own_entry_takes_a_record_change() {
        let (_dir, manager) = crate::command::tests::manager();
        let change = submission("acct-1", "k").change().clone();
        let command = |name: &str, payload: crate::Payload| crate::Command {
            id: tadoru_core::CommandId::new(name).unwrap(),
            origin: tadoru_core::ChangeOrigin::Api {
                user: String::from("operator"),
            },
            authority: tadoru_core::rights::Authority::Socket,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload,
        };
        manager
            .submit(
                command(
                    "seed",
                    crate::Payload::ReplaceFile {
                        path: std::path::PathBuf::from("server.toml"),
                        content: String::from("# a revision to run\n"),
                    },
                ),
                UnixSeconds::new(50),
            )
            .unwrap();
        let before = manager.generations.current().unwrap();
        assert!(before.is_some());
        let thaw = crate::generation::ThawRecord {
            zone: String::from("example-test"),
            sequence: 2,
            serial_before: dns_proto::Serial::new(1),
            serial_after: dns_proto::Serial::new(1),
            time: 100,
            command: [0; 16],
            bumped_from: None,
        };
        let held = crate::Payload::RecordChange(change.clone());
        let payloads = [
            held.clone(),
            crate::Payload::Batch(vec![held.clone()]),
            crate::Payload::Thaw {
                zone: change.zone().clone(),
                files: vec![held.clone()],
                thaw: thaw.clone(),
            },
            crate::Payload::Batch(vec![crate::Payload::Thaw {
                zone: change.zone().clone(),
                files: vec![held.clone()],
                thaw,
            }]),
        ];
        for (at, payload) in payloads.into_iter().enumerate() {
            let id = format!("c{at}");
            let refused = manager
                .submit(command(&id, payload.clone()), UnixSeconds::new(100))
                .expect_err("no revision takes it");
            assert!(
                refused.to_string().contains("submit_record_change"),
                "{refused}"
            );
            let refused = manager
                .submit_if_changed(
                    command(&format!("i{at}"), payload.clone()),
                    UnixSeconds::new(100),
                )
                .expect_err("not already applied");
            assert!(
                refused.to_string().contains("submit_record_change"),
                "{refused}"
            );
            let refused = manager
                .refuse_on(
                    Some(&command(&format!("r{at}"), payload.clone())),
                    None,
                    None,
                    "refused",
                    before.unwrap_or_default(),
                    UnixSeconds::new(100),
                )
                .expect_err("no refusal row of it");
            assert!(
                refused.to_string().contains("submit_record_change"),
                "{refused}"
            );
            // `submit_on` refuses it by name first, at the base that runs and at a stale one,
            // whether or not it asks for a change.
            let running = before.unwrap_or_default();
            for (base, if_changed) in [
                (running, false),
                (running, true),
                (Revision::new(running.value() + 7), false),
                (Revision::new(running.value() + 7), true),
            ] {
                let refused = manager
                    .submit_on(
                        command(&format!("o{at}"), payload.clone()),
                        base,
                        if_changed,
                        UnixSeconds::new(100),
                    )
                    .expect_err("no revision takes it");
                assert!(
                    refused.to_string().contains("submit_record_change"),
                    "{base} {if_changed}: {refused}"
                );
            }
            for prefix in ["c", "i", "r", "o"] {
                let id = tadoru_core::CommandId::new(format!("{prefix}{at}")).unwrap();
                assert!(manager.control.get(&id).unwrap().is_none(), "no row");
            }
        }
        assert_eq!(manager.generations.current().unwrap(), before);
        let refused = manager
            .zones()
            .submit_update(command("u1", held), UnixSeconds::new(100))
            .expect_err("no update takes it");
        assert!(
            refused.to_string().contains("submit_record_change"),
            "{refused}"
        );
        let summary = crate::command::ids::summarize(&crate::Payload::RecordChange(change.clone()));
        assert_eq!(
            summary,
            format!(
                "change the records of zone example-test ({})",
                &FINGERPRINT[..16]
            )
        );
        let digest = |change: &RecordChange| {
            let mut hasher = sha2::Sha256::new();
            crate::command::ids::hash_payload(
                &crate::Payload::RecordChange(change.clone()),
                &mut hasher,
            );
            hasher.finalize()
        };
        let mut swapped = lists();
        swapped.add.reverse();
        let lines = submit("example-test", "acct-1", "k", swapped)
            .change()
            .clone();
        let zone = submit("other-zone", "acct-1", "k", lists())
            .change()
            .clone();
        let caller = submission("acct-2", "k").change().clone();
        let again = submission("acct-1", "another key").change().clone();
        assert_ne!(digest(&change), digest(&lines), "other lines");
        assert_ne!(digest(&change), digest(&zone), "another zone");
        assert_ne!(digest(&change), digest(&caller), "another caller");
        assert_eq!(
            digest(&change),
            digest(&again),
            "another key, the same command"
        );
    }

    /// The submission of a merge of `text` into zone example-test by acct-1 under the key `k`,
    /// unread.
    fn unread(text: &str, replace: bool) -> RecordSubmission {
        RecordSubmission::import(
            zone::ZoneId::new("example-test").unwrap(),
            CallerId::new("acct-1").unwrap(),
            &IdempotencyKey::new("k").unwrap(),
            (Arc::from(text), replace),
            None,
            (
                String::from("operator"),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            QuotaScope::Shared,
        )
    }

    /// The fingerprint of a merge is the known answer of Python's hashlib, over the text as sent:
    /// another zone, `replace`, a blank and a line end each change it, and the read of the file
    /// keeps it and the key. Its command is another command than the change of a line of the
    /// same key, and its summary says it merges. Break: the octet of `replace` left out, or the
    /// text hashed after the parse.
    #[test]
    fn the_fingerprint_of_a_merge_is_the_known_answer() {
        //     def fp(zone, replace, text):
        //         return hashlib.sha256(b'tadoru/record-import/v1' + field(zone.encode())
        //             + bytes([replace]) + field(text.encode())).hexdigest()
        let text = "new 300 IN A 192.0.2.9\n";
        let zone = |name: &str| zone::ZoneId::new(name).unwrap();
        let cases = [
            (
                zone("example-test"),
                false,
                text,
                "3f4627dd8b5bf4b09b3ad18bf57481a6e930f41d82430db7e2ce365d49858569",
            ),
            (
                zone("example-test"),
                true,
                text,
                "53e484ee5ef00f265588f458d6f3d3c835e5bb9c61c1b23d77a58e4953291be9",
            ),
            (
                zone("other-test"),
                false,
                text,
                "99e63fd9f2138707beea41e6a699d479b9c76a2f6e93e47124c00851a4117ffa",
            ),
            (
                zone("example-test"),
                false,
                "new 300 IN A 192.0.2.9 \n",
                "897f048942baecd039e4d091026cb889afaa44e1bcf13ab4f6aca35005422903",
            ),
            (
                zone("example-test"),
                false,
                "new 300 IN A 192.0.2.9\r\n",
                "b5c336ee0aa6263fb0ecff90547a1328513629dad56fc722289b1627762ae6d9",
            ),
            (
                zone("example-test"),
                false,
                "",
                "fe35d24c68aa7e6717fa8669ddca539e80470729ae46b934988037230efcd18a",
            ),
        ];
        for (zone, replace, text, expected) in &cases {
            assert_eq!(
                hex(&import_fingerprint(zone, *replace, text)),
                *expected,
                "{text:?}"
            );
        }
        let sent = unread(text, false);
        assert_eq!(hex(&sent.change().fingerprint()), cases[0].3);
        assert_eq!(sent.change().kind(), state::RecordKind::Import);
        let key = sent.key();
        let read = sent
            .read_import(dns_proto::Name::from_text("example.test.").unwrap())
            .unwrap();
        assert_eq!(hex(&read.change().fingerprint()), cases[0].3);
        assert_eq!(read.key(), key);
        assert!(matches!(read.change().work(), RecordWork::File(_)));
        assert_eq!(read.change().kind(), state::RecordKind::Import);
        assert!(
            read.change()
                .summary()
                .starts_with("merge a file into the records of zone example-test (")
        );
        // The key of a change of lines is the same key id, and its fingerprint another.
        let lines = submit("example-test", "acct-1", "k", lists());
        assert_eq!(lines.key(), key);
        assert_ne!(lines.change().fingerprint(), read.change().fingerprint());
    }

    /// A file that does not read is refused with the excerpt of its line, without its line end,
    /// and a file of a zone that the route did not find stays unread. Break: the excerpt taken
    /// with its CR, or line 1 read as the second line.
    #[test]
    fn a_file_that_does_not_read_is_refused_with_its_line() {
        let apex = || dns_proto::Name::from_text("example.test.").unwrap();
        let refused = unread("ok 300 IN A 192.0.2.1\r\nbad 300 IN A nowhere\r\n", false)
            .read_import(apex())
            .unwrap_err();
        assert_eq!(refused.error.line(), Some(2));
        assert_eq!(refused.error.rule(), Some("invalid-import"));
        assert_eq!(refused.excerpt.as_deref(), Some("bad 300 IN A nowhere"));
        let none = unread("$TTL 300\n", false).read_import(apex()).unwrap_err();
        assert_eq!((none.error.line(), none.excerpt), (None, None));
    }

    /// The excerpt of a line of a file: from line 1, without LF or CRLF, a CR inside the line
    /// kept, cut at the last character boundary at or before octet 200, and none for line 0 or
    /// past the end. A text that ends with a line end has an empty line after it.
    #[test]
    fn the_excerpt_of_a_line_of_a_file() {
        let long = format!("{}é", "a".repeat(199));
        let text = format!("one\r\ntwo\rhalf\n{long}\nlast");
        assert_eq!(line_excerpt(&text, 0), None);
        assert_eq!(line_excerpt(&text, 1).as_deref(), Some("one"));
        assert_eq!(line_excerpt(&text, 2).as_deref(), Some("two\rhalf"));
        assert_eq!(line_excerpt(&text, 3), Some("a".repeat(199)));
        assert_eq!(line_excerpt(&text, 4).as_deref(), Some("last"));
        assert_eq!(line_excerpt(&text, 5), None);
        assert_eq!(line_excerpt("one\n", 2).as_deref(), Some(""));
    }
}
