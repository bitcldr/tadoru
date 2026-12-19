//! The reader of an answer of the routes of the TSIG keys, for `online`.
//!
//! The answer of an add can hold a secret, and an answer can hold what a process on the socket was
//! sent back, so no part of it may be copied where nothing wipes it. The body is in a wiped buffer,
//! and this reads it in place:
//!
//! - `json` finds the values of the answer as slices of it, and decodes and copies none. No other
//!   parser sees the answer, and a value of the wrong type, or text that does not read, is only
//!   `None`, with no words that hold it.
//! - Each word is matched here by hand, as a slice. A name is decoded, from its JSON escapes and
//!   then from its presentation form, into wiped buffers of a fixed size, by the rules of a name,
//!   and written again in the form of this command into a wiped buffer, so a name that does not
//!   read leaves no copy, and no control byte reaches the terminal. A zone of a use is kept only
//!   where it is a zone id, and a setting only where it is one of the forms that name a key, so no
//!   other text of the server is printed.

use tadoru_core::{TsigAlgorithm, TsigFileFault, TsigKey};
use zeroize::Zeroizing;

use super::json::{self, Json};

/// A JSON string, as the slice between its quotes, with its escapes still in it.
fn string<'a>(value: &Json<'a>) -> Option<&'a str> {
    match value {
        Json::String(text) => Some(text),
        _ => None,
    }
}

/// A JSON string with no backslash at all, of printable ASCII.
fn word<'a>(value: &Json<'a>) -> Option<&'a str> {
    string(value).filter(|text| {
        text.bytes()
            .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b'\\')
    })
}

fn flag(value: &Json<'_>) -> Option<bool> {
    match value {
        Json::Scalar("true") => Some(true),
        Json::Scalar("false") => Some(false),
        _ => None,
    }
}

fn number(value: &Json<'_>) -> Option<u64> {
    let Json::Scalar(text) = value else {
        return None;
    };
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// The octets of a label at most.
const LABEL_MAX: usize = 63;

/// The longest text of a key name in the form of this command: under four bytes for each octet of
/// the name, as `\DDD` and the dots take.
const NAME_TEXT_MAX: usize = 4 * TsigKey::NAME_MAX;

/// The name of a key, as the routes write it, in the form of this command, or `None` where it is
/// not a name, is the root, or is longer than a key name takes. Every buffer here is wiped and of
/// a fixed size, so a name that does not read leaves no copy.
fn name(value: &Json<'_>) -> Option<Zeroizing<String>> {
    let text = string(value)?;
    if text.len() > 2 * NAME_TEXT_MAX {
        return None;
    }
    // The JSON escapes: `json` lets only `\\` and `\"` through.
    let mut presentation = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        presentation.push(match byte {
            b'\\' => bytes.next()?,
            other => other,
        });
    }
    shown(&wire_of(&presentation)?)
}

/// The wire form of the name in presentation form `text`, in lower case and without its root, by
/// the rules of `Name::from_text`, or `None` where it is no name, is the root, or takes more than
/// [`TsigKey::NAME_MAX`] octets with its root.
fn wire_of(text: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if text.is_empty() || text == b"." {
        return None;
    }
    // A label is refused where it passes its bound, and a name where it passes its own, so the
    // buffer never grows.
    let mut wire = Zeroizing::new(Vec::with_capacity(TsigKey::NAME_MAX + LABEL_MAX + 2));
    let mut at = 0;
    while at < text.len() {
        let length_at = wire.len();
        wire.push(0);
        while at < text.len() && text[at] != b'.' {
            let byte = match text[at] {
                b'\\' => {
                    let next = *text.get(at + 1)?;
                    if next.is_ascii_digit() {
                        let digits = text.get(at + 1..at + 4)?;
                        if !digits.iter().all(u8::is_ascii_digit) {
                            return None;
                        }
                        let value = digits
                            .iter()
                            .fold(0u16, |sum, digit| sum * 10 + u16::from(digit - b'0'));
                        at += 4;
                        u8::try_from(value).ok()?
                    } else {
                        at += 2;
                        next
                    }
                }
                plain => {
                    at += 1;
                    plain
                }
            };
            wire.push(byte.to_ascii_lowercase());
            if wire.len() - length_at - 1 > LABEL_MAX {
                return None;
            }
        }
        let label = wire.len() - length_at - 1;
        if label == 0 {
            return None;
        }
        wire[length_at] = u8::try_from(label).ok()?;
        if wire.len() + 1 > TsigKey::NAME_MAX {
            return None;
        }
        if at < text.len() {
            at += 1;
        }
    }
    Some(wire)
}

/// The name of the wire form `wire`, without its root, in presentation form with no last dot, as
/// `Name::fmt_label` writes each label, into a wiped buffer that does not grow.
fn shown(wire: &[u8]) -> Option<Zeroizing<String>> {
    const DIGITS: &[u8; 10] = b"0123456789";
    let mut text = Zeroizing::new(String::with_capacity(NAME_TEXT_MAX));
    let mut at = 0;
    while at < wire.len() {
        let length = usize::from(wire[at]);
        if at > 0 {
            text.push('.');
        }
        for &byte in wire.get(at + 1..at + 1 + length)? {
            match byte {
                b'.' | b'\\' | b'"' | b'(' | b')' | b';' | b'@' | b'$' => {
                    text.push('\\');
                    text.push(char::from(byte));
                }
                0x21..=0x7e => text.push(char::from(byte)),
                other => {
                    text.push('\\');
                    for digit in [other / 100, other / 10 % 10, other % 10] {
                        text.push(char::from(DIGITS[usize::from(digit)]));
                    }
                }
            }
        }
        at += 1 + length;
    }
    Some(text)
}

fn algorithm(value: &Json<'_>) -> Option<TsigAlgorithm> {
    TsigAlgorithm::from_name(word(value)?)
}

/// One setting that names a key: the zone, or `None` for `server.toml`, and the setting. The zone
/// is in a wiped buffer, as a zone id can hold the hex of a secret. Its `Debug` holds no text of
/// the answer.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Use {
    pub(super) zone: Option<Zeroizing<String>>,
    pub(super) setting: String,
}

impl std::fmt::Debug for Use {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Use")
            .field("zone", &self.zone.as_ref().map(|_| "<redacted>"))
            .field("setting", &"<redacted>")
            .finish()
    }
}

/// Whether `text` is a zone id: 1 to `ZoneId::MAX` bytes of lower case letters, digits and `-`,
/// checked in place, with no copy.
fn zone_id(text: &str) -> bool {
    (1..=zone::ZoneId::MAX).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// The uses of `value`, an array of objects with a `setting` and, for a zone, a `zone`. Each use is
/// checked whole in place before its zone is copied, and only into a wiped buffer.
fn uses(value: &Json<'_>) -> Option<Vec<Use>> {
    value
        .array()?
        .iter()
        .map(|used| {
            if !matches!(used, Json::Object(_)) {
                return None;
            }
            let zone = match used.member("zone") {
                None => None,
                Some(zone) => Some(word(zone).filter(|id| zone_id(id))?),
            };
            let setting = setting(word(used.member("setting")?)?, zone.is_some())?;
            Some(Use {
                zone: zone.map(|id| {
                    let mut kept = Zeroizing::new(String::with_capacity(id.len()));
                    kept.push_str(id);
                    kept
                }),
                setting: setting.to_owned(),
            })
        })
        .collect()
}

/// `text`, where it is a setting that names a key: `notify_key` or `primary_key` in `zone.toml`, or
/// the `key` of a rule of `transfer.allow`, `update.allow` or `update.forward` there, as in
/// `transfer.allow[0].key`, or one name of it, as in `transfer.allow[0].key[1]`. A secondary
/// catalog zone names them in `[member]` and in a profile too, as in `member.primary_key` or
/// `group[1].transfer.allow[0].key[2]`, with the index of a profile and of a rule of 0 to 15 and
/// no rules of updates. In `server.toml`, where `in_zone` is false, only `zones.notify_key` and
/// the `key` of `zones.transfer.allow` name one. Anything else is `None`, so no other text of the
/// server is printed.
fn setting(text: &str, in_zone: bool) -> Option<&str> {
    if in_zone && let Some(rest) = profile_rest(text) {
        if rest == "notify_key" || rest == "primary_key" {
            return Some(text);
        }
        let after = rest.strip_prefix("transfer.allow[")?;
        let (_, after) = small_index(after, 15)?;
        return key_rest(after).then_some(text);
    }
    let rest = match in_zone {
        true => text,
        false => text.strip_prefix("zones.")?,
    };
    if rest == "notify_key" || (in_zone && rest == "primary_key") {
        return Some(text);
    }
    let rules: &[&str] = match in_zone {
        true => &["transfer.allow", "update.allow", "update.forward"],
        false => &["transfer.allow"],
    };
    let (list, after) = rest.split_once('[')?;
    if !rules.contains(&list) {
        return None;
    }
    key_rest(index(after)?).then_some(text)
}

/// What follows the table of a setting of `[member]` or of a profile, as in `primary_key` of
/// `member.primary_key` or of `group[3].primary_key`, or `None` where `text` names no such table.
fn profile_rest(text: &str) -> Option<&str> {
    if let Some(rest) = text.strip_prefix("member.") {
        return Some(rest);
    }
    let after = text.strip_prefix("group[")?;
    let (_, rest) = small_index(after, 15)?;
    rest.strip_prefix('.')
}

/// The number of `text` up to `]`, of 0 to `most`, with no zero before another digit, and what
/// follows the `]`.
fn small_index(text: &str, most: usize) -> Option<(usize, &str)> {
    let (digits, rest) = text.split_once(']')?;
    let good = !digits.is_empty()
        && digits.len() <= 2
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'));
    let value: usize = digits.parse().ok().filter(|_| good)?;
    (value <= most).then_some((value, rest))
}

/// Whether `text`, what follows the index of a rule, is `.key` or `.key[N]`: a rule names 1 to 8
/// keys, so the index of one name is a digit of 0 to 7.
fn key_rest(text: &str) -> bool {
    match text.strip_prefix(".key") {
        Some("") => true,
        Some(rest) => rest
            .strip_prefix('[')
            .and_then(|rest| small_index(rest, 7))
            .is_some_and(|(_, rest)| rest.is_empty()),
        None => false,
    }
}

/// The most digits of the index of a rule. A file of a zone holds fewer rules than `u32::MAX`, the
/// largest number of ten digits that it reaches: a rule takes more than one octet of the 4 MiB of
/// a file. The rules of updates have no cap of their own, so their index can pass five digits.
pub(super) const INDEX_DIGITS: usize = 10;

/// What follows `N]`, where `text` begins with an index: a number with no zero before it, of at
/// most [`INDEX_DIGITS`] digits.
fn index(text: &str) -> Option<&str> {
    let (digits, rest) = text.split_once(']')?;
    let good = !digits.is_empty()
        && digits.len() <= INDEX_DIGITS
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'));
    good.then_some(rest)
}

/// One key of the list, in the words of this command. Its `Debug` holds no text of the answer.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Key {
    pub(super) name: Zeroizing<String>,
    pub(super) algorithm: TsigAlgorithm,
    pub(super) secret_octets: usize,
    pub(super) made: bool,
    pub(super) created_at: u64,
    pub(super) used_by: Vec<Use>,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Key")
            .field("name", &"<redacted>")
            .field("algorithm", &self.algorithm)
            .field("secret_octets", &self.secret_octets)
            .field("made", &self.made)
            .field("created_at", &self.created_at)
            .field("used_by", &self.used_by)
            .finish()
    }
}

/// The list: its keys, and the fault of the key file where it does not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct List {
    pub(super) keys: Vec<Key>,
    pub(super) fault: Option<TsigFileFault>,
}

/// The list, or `None` where a member of it does not read, or holds a word that this command does
/// not know.
pub(super) fn list(body: &[u8]) -> Option<List> {
    let answer = json::object(body)?;
    let fault = match answer.member("fault")? {
        Json::Scalar("null") => None,
        fault => {
            let word = word(fault)?;
            Some(
                TsigFileFault::ALL
                    .into_iter()
                    .find(|fault| fault.word() == word)?,
            )
        }
    };
    let keys = answer
        .member("keys")?
        .array()?
        .iter()
        .map(|key| {
            if !matches!(key, Json::Object(_)) {
                return None;
            }
            Some(Key {
                name: name(key.member("name")?)?,
                algorithm: algorithm(key.member("algorithm")?)?,
                secret_octets: usize::try_from(number(key.member("secret_octets")?)?).ok()?,
                made: flag(key.member("made")?)?,
                created_at: number(key.member("created_at")?)?,
                used_by: uses(key.member("used_by")?)?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(List { keys, fault })
}

/// What a 201 of an add says. `name` is in the form of this command. `secret` is the base64 of a
/// made secret, a slice of the wiped answer, checked to be the canonical base64 of `secret_octets`
/// octets.
#[derive(PartialEq, Eq)]
pub(super) struct Added<'a> {
    pub(super) name: Zeroizing<String>,
    pub(super) algorithm: TsigAlgorithm,
    pub(super) secret_octets: usize,
    pub(super) made: bool,
    pub(super) durable: bool,
    pub(super) secret: Option<&'a str>,
}

impl std::fmt::Debug for Added<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Added")
            .field("name", &"<redacted>")
            .field("algorithm", &self.algorithm)
            .field("secret_octets", &self.secret_octets)
            .field("made", &self.made)
            .field("durable", &self.durable)
            .field("secret", &self.secret.map(|_| "<redacted>"))
            .finish()
    }
}

/// The answer of an add, or `None` where it does not read.
pub(super) fn added(body: &[u8]) -> Option<Added<'_>> {
    let answer = json::object(body)?;
    let secret_octets = usize::try_from(number(answer.member("secret_octets")?)?).ok()?;
    let secret = match answer.member("secret_base64") {
        None => None,
        Some(secret) => {
            let text = word(secret)?;
            if !canonical(text, secret_octets) {
                return None;
            }
            Some(text)
        }
    };
    Some(Added {
        name: name(answer.member("name")?)?,
        algorithm: algorithm(answer.member("algorithm")?)?,
        secret_octets,
        made: flag(answer.member("made")?)?,
        durable: flag(answer.member("durable")?)?,
        secret,
    })
}

/// Whether `text` is the canonical base64 of `octets` octets, decoded into a buffer that is wiped.
fn canonical(text: &str, octets: usize) -> bool {
    use base64::Engine as _;
    if octets > TsigKey::SECRET_MAX {
        return false;
    }
    let mut decoded = Zeroizing::new(vec![0u8; octets + 3]);
    base64::engine::general_purpose::STANDARD
        .decode_slice(text.as_bytes(), &mut decoded[..])
        .is_ok_and(|length| length == octets)
}

/// Whether the answer of a remove says that the key `shown`, in the form of this command, is gone.
pub(super) fn removed(body: &[u8], shown: &str) -> bool {
    let Some(answer) = json::object(body) else {
        return false;
    };
    answer.member("removed").and_then(flag) == Some(true)
        && answer
            .member("name")
            .and_then(name)
            .is_some_and(|name| name.as_str() == shown)
}

/// The kinds of problem of the routes of the TSIG keys that this command words itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    NotFound,
    Unknown,
    Exists,
    InUse,
    Full,
    Name,
    Algorithm,
    Secret,
    Busy,
    Unreadable,
    Unwritten,
    Uncertain,
    Unavailable,
    /// A problem of another kind.
    Other,
}

/// The kind of a problem document, from its `type` alone, or `None` where the answer is not one.
/// Its `detail` is never read.
pub(super) fn kind(body: &[u8]) -> Option<Kind> {
    let problem = json::object(body)?;
    Some(match word(problem.member("type")?)? {
        "/problems/not-found" => Kind::NotFound,
        "/problems/tsig-key-unknown" => Kind::Unknown,
        "/problems/tsig-key-exists" => Kind::Exists,
        "/problems/tsig-key-in-use" => Kind::InUse,
        "/problems/tsig-keys-full" => Kind::Full,
        "/problems/tsig-key-name" => Kind::Name,
        "/problems/tsig-algorithm" => Kind::Algorithm,
        "/problems/tsig-secret" => Kind::Secret,
        "/problems/busy" => Kind::Busy,
        "/problems/tsig-keys-unreadable" => Kind::Unreadable,
        "/problems/tsig-keys-unwritten" => Kind::Unwritten,
        "/problems/tsig-keys-uncertain" => Kind::Uncertain,
        "/problems/unavailable" => Kind::Unavailable,
        _ => Kind::Other,
    })
}

/// The settings of a `tsig-key-in-use`, or `None` where they do not read.
pub(super) fn in_use(body: &[u8]) -> Option<Vec<Use>> {
    uses(json::object(body)?.member("used_by")?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "../tests/tsig_reply.rs"]
mod tests;
