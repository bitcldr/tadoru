//! `tadoru tsig list`, `add` and `remove` against a running server, over the socket.
//!
//! The command sends no credential: the kernel's word on the socket proves it, and the routes of
//! the TSIG keys take root and the user of the server there as an admin. The process that answers
//! was checked before anything goes out (`secret::online`): it is of the owner of the state root and
//! holds its lock. Every request goes over that one connection.
//!
//! The body of an add is built in one wiped buffer of its largest size, and a given secret goes in
//! it as base64, encoded in place, whatever form its file had. So no secret text needs a JSON escape,
//! and no other copy of it is made here. An answer is read by `reply`, for its closed words alone:
//! the words of this command never hold the `detail` of a problem, which could hold what the server
//! was sent.

use std::os::fd::BorrowedFd;

use base64::Engine as _;
use hyper::Method;
use tadoru_core::TsigAlgorithm;
use zeroize::Zeroizing;

use super::reply::{self, Kind, Use};
use super::{KeyName, Told, added, clause, listed, not_known_added, unreadable, write_all};
use crate::cli::secret::Stop;
use crate::cli::secret::online::Online;
use crate::socket::held::{ANSWER_LIMIT, Answered, Unanswered};

/// The route of the list and of an add.
const ROUTE: &str = "/api/tsig-keys";

/// The most answer that a list, or a refusal of a remove with the settings that name a key, reads.
/// The keys of the largest list take under 256 KiB: 256 keys, each with a name of 128 octets that
/// are each written `\DDD`, and so `\\DDD` in JSON, in 640 bytes, and its other members in under
/// 256. The settings of `used_by` take at most [`MOST_USES`] of [`USE_BYTES`] each.
pub(super) const LIST_LIMIT: usize = 8 * 1024 * 1024;

/// The bytes of the keys of the largest list, without their settings.
pub(super) const KEYS_BYTES: usize = 256 * 1024;

/// The most settings that the uses of every key of one list hold together: one for each name of a
/// key in each rule of transfers, in `server.toml` and in the `zone.toml` of each zone, in each
/// rule of updates with `key` of each zone, in each rule of `[[update.forward]]` of each zone, one
/// for the `notify_key` of each file, and one for the `primary_key` of each zone. Each zone can be
/// a secondary catalog zone too, whose `[member]` and profiles name the keys of their rules, at
/// most `MAX_PROFILE_KEYS` together, and a `notify_key` and a `primary_key` each.
pub(super) const MOST_USES: usize =
    (zone::MAX_ZONES + 1) * zone::TransferRules::MAX_RULES * zone::TransferRule::MAX_KEYS
        + zone::MAX_ZONES * zone::UpdatePolicy::MAX_KEYED_RULES * zone::UpdateRule::MAX_KEYS
        + zone::MAX_ZONES * zone::UpdateForward::MAX_RULES * zone::TransferRule::MAX_KEYS
        + (zone::MAX_ZONES + 1)
        + zone::MAX_ZONES
        + zone::MAX_ZONES
            * (settings::zones::MAX_PROFILE_KEYS + 2 * (1 + settings::zones::MAX_PROFILES));

/// The longest setting that names a key: a rule of a profile of a secondary catalog zone. A setting
/// of the rules of updates, whose index has up to [`super::reply::INDEX_DIGITS`] digits, is no
/// longer.
const LONGEST_SETTING: &str = "group[15].transfer.allow[15].key";

const _: () = assert!(
    "update.allow[".len() + super::reply::INDEX_DIGITS + "].key".len() <= LONGEST_SETTING.len()
);

/// The most bytes of one setting of `used_by` in JSON: the longest zone id and the longest
/// setting, with the comma after it.
pub(super) const USE_BYTES: usize =
    r#"{"zone":"","setting":""},"#.len() + LONGEST_SETTING.len() + zone::ZoneId::MAX;

const _: () = assert!(KEYS_BYTES + MOST_USES * USE_BYTES <= LIST_LIMIT);

/// What a refusal is about, for its words.
#[derive(Clone, Copy)]
enum About<'a> {
    List,
    Add { shown: &'a str, made: bool },
    Remove { shown: &'a str },
}

impl About<'_> {
    fn nothing(self) -> &'static str {
        match self {
            Self::List => "",
            Self::Add { .. } | Self::Remove { .. } => "nothing changed: ",
        }
    }

    fn command(self) -> String {
        match self {
            Self::List => String::from("tadoru tsig list"),
            Self::Add { shown, .. } => format!("tadoru tsig add {shown}"),
            Self::Remove { shown } => format!("tadoru tsig remove {shown}"),
        }
    }

    /// The words of a change whose result is not known, with why.
    fn not_known(self, why: &str) -> String {
        match self {
            Self::List => why.to_owned(),
            Self::Add { shown, made } => not_known_added(shown, made, why),
            Self::Remove { shown } => not_known_removed(shown, why),
        }
    }
}

/// The words of a remove whose result is not known.
fn not_known_removed(shown: &str, why: &str) -> String {
    format!(
        "it is not known whether the key {shown} was removed: {why}. Run this again: the same \
         change run again ends in the same state"
    )
}

/// `tadoru tsig list` over the socket: one line for each key.
pub(super) fn list(mut online: Online) -> Told {
    let answered = online.ask(Method::GET, ROUTE, None, LIST_LIMIT);
    online.close();
    let answered = match answered {
        Ok(answered) if answered.status == 200 => answered,
        Ok(answered) => return Err(Stop::failed(refused(&answered, About::List))),
        Err(Unanswered::NotSent(why) | Unanswered::MayHaveLeft(why)) => {
            return Err(Stop::failed(format!(
                "the list of the TSIG keys did not come: {why}"
            )));
        }
    };
    let listed_keys = reply::list(&answered.body).ok_or_else(|| {
        Stop::failed(
            "the server answered the list with an answer that does not read. A server newer than \
             this command can hold words that it does not know",
        )
    })?;
    if let Some(fault) = listed_keys.fault {
        return Err(Stop::failed(format!(
            "{}. Each change of the keys refuses until the file reads again",
            unreadable(fault)
        )));
    }
    if listed_keys.keys.is_empty() {
        return Ok(Some(String::from("no TSIG key")));
    }
    Ok(Some(
        listed_keys
            .keys
            .iter()
            .map(|key| {
                let mut line = listed(
                    &key.name,
                    key.algorithm,
                    key.secret_octets,
                    key.made,
                    key.created_at,
                );
                for used in &key.used_by {
                    line.push_str(&format!(", used by {}", place(used)));
                }
                line
            })
            .collect::<Vec<_>>()
            .join("\n"),
    ))
}

/// Where a setting that names a key is.
fn place(used: &Use) -> String {
    super::placed(used.zone.as_ref().map(|zone| zone.as_str()), &used.setting)
}

/// `tadoru tsig add` over the socket. `given` is the secret that a file gave, and `None` asks the
/// server to make one, whose clause goes to `out`.
pub(super) fn add(
    mut online: Online,
    name: &KeyName,
    algorithm: TsigAlgorithm,
    given: Option<&[u8]>,
    out: BorrowedFd<'_>,
) -> Told {
    let shown = name.presented();
    let made = given.is_none();
    let about = About::Add {
        shown: &shown,
        made,
    };
    let answered = online.ask(
        Method::POST,
        ROUTE,
        Some(body_of(&shown, algorithm, given)),
        ANSWER_LIMIT,
    );
    online.close();
    let answered = match answered {
        Ok(answered) => answered,
        Err(Unanswered::NotSent(why)) => {
            return Err(Stop::failed(format!(
                "nothing changed: the request did not reach the server: {why}. Run this again"
            )));
        }
        Err(Unanswered::MayHaveLeft(why)) => return Err(Stop::failed(about.not_known(&why))),
    };
    if answered.status != 201 {
        return Err(Stop::failed(refused(&answered, about)));
    }
    // A 201 that does not name this key, with this algorithm and a secret of the length asked,
    // is no word that it was added: the server may be of another release, or not the server.
    let octets = given.map_or(algorithm.output_len(), <[u8]>::len);
    let answer = reply::added(&answered.body).filter(|answer| {
        answer.name.as_str() == shown
            && answer.algorithm == algorithm
            && answer.made == made
            && answer.secret.is_some() == made
            && answer.secret_octets == octets
    });
    let Some(answer) = answer else {
        return Err(Stop::failed(about.not_known(
            "the server answered 201 with an answer that does not read, or that does not match \
             what was asked",
        )));
    };
    let line = match answer.secret {
        Some(secret) => {
            if let Err(error) = write_all(out, &clause(&shown, algorithm, secret)) {
                return Err(Stop::failed(format!(
                    "the key {shown} is added, and its secret did not reach standard output: \
                     {error}. Remove the key and make it again"
                )));
            }
            None
        }
        None => Some(added(&shown, algorithm, answer.secret_octets)),
    };
    match answer.durable {
        true => Ok(line),
        false => Err(Stop::failed(format!(
            "the key {shown} is in place and serves, and the server could not sync it, so a crash \
             can still lose it. After a crash, `tadoru tsig list` shows whether it is there. \
             Where it is gone, add it again"
        ))),
    }
}

/// `tadoru tsig remove` over the socket.
pub(super) fn remove(mut online: Online, name: &KeyName) -> Told {
    let shown = name.presented();
    let about = About::Remove { shown: &shown };
    let answered = online.ask(
        Method::DELETE,
        &format!("{ROUTE}/{}", percent_encoded(&shown)),
        None,
        LIST_LIMIT,
    );
    online.close();
    let answered = match answered {
        Ok(answered) => answered,
        Err(Unanswered::NotSent(why)) => {
            return Err(Stop::failed(format!(
                "nothing changed: the request did not reach the server: {why}. Run this again"
            )));
        }
        Err(Unanswered::MayHaveLeft(why)) => return Err(Stop::failed(about.not_known(&why))),
    };
    match answered.status {
        200 if reply::removed(&answered.body, &shown) => {
            Ok(Some(format!("the key {shown} is removed")))
        }
        200 => Err(Stop::failed(about.not_known(
            "the server answered 200 with an answer that does not read, or that does not name \
             this key",
        ))),
        _ => Err(Stop::failed(refused(&answered, about))),
    }
}

/// The body of an add, `{"name":"...","algorithm":"..."}` with `"secret_base64":"..."` where a
/// secret is given, in one buffer that is wiped at its drop. It is made at its largest size first,
/// and the base64 is encoded straight into it, so no growth and no other buffer leaves a copy.
pub(crate) fn body_of(
    shown: &str,
    algorithm: TsigAlgorithm,
    given: Option<&[u8]>,
) -> Zeroizing<Vec<u8>> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let encoded = given.map_or(0, |octets| {
        base64::encoded_len(octets.len(), true).unwrap_or(0)
    });
    let room = 64 + 6 * shown.len() + algorithm.name().len() + encoded;
    let mut body = Zeroizing::new(Vec::with_capacity(room));
    body.extend_from_slice(b"{\"name\":\"");
    // A name in presentation form is printable ASCII, so only `"` and `\` need an escape. The
    // control bytes are escaped too, as JSON asks of any string.
    for &byte in shown.as_bytes() {
        match byte {
            b'"' => body.extend_from_slice(b"\\\""),
            b'\\' => body.extend_from_slice(b"\\\\"),
            0x00..=0x1f => {
                body.extend_from_slice(b"\\u00");
                body.push(HEX[usize::from(byte >> 4)]);
                body.push(HEX[usize::from(byte & 0x0f)]);
            }
            other => body.push(other),
        }
    }
    body.extend_from_slice(b"\",\"algorithm\":\"");
    body.extend_from_slice(algorithm.name().as_bytes());
    body.push(b'"');
    if let Some(octets) = given {
        body.extend_from_slice(b",\"secret_base64\":\"");
        let start = body.len();
        body.resize(start + encoded, 0);
        let written = base64::engine::general_purpose::STANDARD
            .encode_slice(octets, &mut body[start..])
            .unwrap_or(0);
        body.truncate(start + written);
        body.push(b'"');
    }
    body.push(b'}');
    body
}

/// `shown` with each byte outside `A-Z a-z 0-9 - . _ ~` percent-encoded, for the path of a remove.
pub(crate) fn percent_encoded(shown: &str) -> String {
    let mut path = String::with_capacity(3 * shown.len());
    for byte in shown.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                path.push(char::from(byte));
            }
            other => path.push_str(&format!("%{other:02X}")),
        }
    }
    path
}

/// The words of an answer that is not the one of success, from its status and the kind of its
/// problem alone.
fn refused(answered: &Answered, about: About<'_>) -> String {
    let nothing = about.nothing();
    let status = answered.status;
    let kind = reply::kind(&answered.body);
    match (status, kind, about) {
        (401, _, _) => format!(
            "{nothing}the server proved nobody for this. For the TSIG keys, it takes the word of \
             root and of its own user on the socket. Run this as one of them, as in `sudo -u \
             tadoru {}`, or update the server",
            about.command()
        ),
        (404, Some(Kind::NotFound), _) => format!(
            "{nothing}the running server has no routes of the TSIG keys: it is older than this \
             command"
        ),
        (_, Some(Kind::Unknown), About::Remove { shown }) => format!(
            "nothing changed: no key has the name {shown}, in any case. `tadoru tsig list` names \
             each key"
        ),
        (_, Some(Kind::Exists), About::Add { shown, .. }) => format!(
            "nothing changed: a key of the name {shown} is in place, in some case. Remove it \
             first to replace it"
        ),
        (_, Some(Kind::InUse), About::Remove { shown }) => {
            let places = reply::in_use(&answered.body)
                .filter(|uses| !uses.is_empty())
                .map_or_else(
                    || String::from("settings that the answer does not name"),
                    |uses| uses.iter().map(place).collect::<Vec<_>>().join(", "),
                );
            format!(
                "nothing changed: the revision in force names the key {shown}, at {places}. Take \
                 the key out of each setting first"
            )
        }
        (_, Some(Kind::Full), _) => format!(
            "nothing changed: the server holds {} keys, the most it takes. Remove one first",
            tadoru_core::TsigKeys::MAX
        ),
        (_, Some(Kind::Name | Kind::Algorithm | Kind::Secret), _) => format!(
            "nothing changed: the server refused the {} of the key, by a rule that this command \
             does not know. The server may be of another release than this command",
            match kind {
                Some(Kind::Name) => "name",
                Some(Kind::Algorithm) => "algorithm",
                _ => "secret",
            }
        ),
        (429, _, _) | (_, Some(Kind::Busy), _) => format!(
            "{nothing}another change of a TSIG key is running on the server. Run this again once \
             it ends"
        ),
        (_, Some(Kind::Unreadable), _) => String::from(
            "nothing changed: the key file of the server does not read, so a change would replace \
             keys that it cannot see. `tadoru tsig list` and `tadoru health` name why",
        ),
        (_, Some(Kind::Unwritten), _) => String::from(
            "nothing changed: the server did not make the change: a step before it failed, or the \
             server is stopping, or its writer was busy. The log of the server says which",
        ),
        (_, Some(Kind::Unavailable), _) => format!(
            "{nothing}nothing on the server answers the routes of the TSIG keys, as while it stops"
        ),
        (_, Some(Kind::Uncertain), _) => about.not_known(
            "the server does not know whether the change took, or whether it lasts a crash",
        ),
        (400..=499, Some(_), _) => {
            format!("{nothing}the server refused this with status {status}")
        }
        (_, kind, about) => {
            let why = match kind {
                Some(_) => format!("the server answered {status}"),
                None => format!("the server answered {status} with an answer that does not read"),
            };
            about.not_known(&why)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "../tests/tsig_online.rs"]
mod tests;
