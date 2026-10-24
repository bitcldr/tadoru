//! The reading of a change of records alone, before any lock (ADR-095 Decisions 2 to 4). Each
//! refusal here records nothing and gives the same answer each time, so no row keeps it.
//!
//! The checks run in a fixed order: the key, then `If-Match`, then the body. So a request with no
//! key is refused before its body becomes lines.

use axum::http::{HeaderMap, StatusCode, header};
use config::command::record_answer::title;
use config::command::record_change::{
    CallerId, IdempotencyKey, MAX_KEY_OCTETS, MAX_PRECONDITION, Precondition, QuotaScope,
    RecordSubmission, RequestRefusal, excerpt,
};
use dns_proto::{RecordType, Ttl};
use serde::Deserialize;
use tadoru_core::Role;
use zone::{EditList, Line, RequestError};

use super::RecordProblem;
use crate::auth;

/// The most lines and `set_ttl` items of one request, all lists together (ADR-095 Decision 3).
pub const MAX_LINES: usize = state::MAX_RECORD_LINES;

/// The body of a change of records: the records that the operator wants, in five lists. Each line
/// is one record in the form that `GET /api/zones/{id}/records` gives in `record`, every name
/// absolute. An absent list is empty, and any other field is a `400`.
#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(example = json!({"add": ["www.example.com. 300 IN A 192.0.2.10", "api.example.com. IN A 192.0.2.11"], "remove": ["old.example.com. 300 IN A 192.0.2.9"], "turn_off": ["test.example.com. 300 IN A 192.0.2.7"], "turn_on": [], "set_ttl": [{"owner": "www.example.com.", "type": "A", "ttl": 600}]}))]
pub struct RecordChange {
    /// Records to add. A line with no lifetime takes the lifetime of its set; a line with one must
    /// have the lifetime of its set.
    #[serde(default)]
    #[schema(value_type = Vec<String>)]
    pub add: Lines<String>,
    /// Records to remove, with or without their lifetime.
    #[serde(default)]
    #[schema(value_type = Vec<String>)]
    pub remove: Lines<String>,
    /// Records to turn off: the zone keeps each as an `;off` line and serves nothing of it.
    #[serde(default)]
    #[schema(value_type = Vec<String>)]
    pub turn_off: Lines<String>,
    /// Records turned off to serve again, at the lifetime of their set.
    #[serde(default)]
    #[schema(value_type = Vec<String>)]
    pub turn_on: Lines<String>,
    /// The lifetime of a whole set, the one way to change the lifetime of a record that the zone
    /// serves.
    #[serde(default)]
    #[schema(value_type = Vec<SetTtl>)]
    pub set_ttl: Lines<SetTtl>,
}

/// The lifetime of the set of `owner` and `type`.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetTtl {
    /// The owner of the set, an absolute name.
    pub owner: String,
    /// The type of the set, such as `A`, or `TYPE65280`.
    #[serde(rename = "type")]
    pub rtype: String,
    /// The lifetime in seconds, at most 2,147,483,647 (RFC 2181 section 8).
    pub ttl: u64,
}

/// One list of a request as it reads: it keeps one item past [`MAX_LINES`] and passes over the
/// rest with no copy, so a body of many short items holds no more than that, and the count is a
/// `413` all the same.
#[derive(Debug)]
pub struct Lines<T>(Vec<T>);

impl<T> Default for Lines<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Lines<T> {
    fn deserialize<D: serde::Deserializer<'de>>(reader: D) -> Result<Self, D::Error> {
        struct Bounded<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Bounded<T> {
            type Value = Lines<T>;
            fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.write_str("a list")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Lines<T>, A::Error> {
                let mut items = Vec::new();
                while items.len() <= MAX_LINES {
                    match seq.next_element()? {
                        Some(item) => items.push(item),
                        None => return Ok(Lines(items)),
                    }
                }
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(Lines(items))
            }
        }
        reader.deserialize_seq(Bounded(std::marker::PhantomData))
    }
}

/// The request of a change of records of zone `zone` by `caller`, read alone, in the order of the
/// checks: the key, `If-Match`, the type of the body, the JSON, the count of the lines, the form
/// of each line and item in the order of the lists, `aname` and `signer-type`, and then the rules
/// of the request alone (`zone::Edit::new`). Each refusal records nothing (ADR-095 Decision 3).
pub fn read(
    zone: zone::ZoneId,
    headers: &HeaderMap,
    body: &[u8],
    caller: &auth::Caller,
) -> Result<RecordSubmission, RecordProblem> {
    let key = key_of(headers)?;
    let precondition = precondition_of(headers)?;
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(crate::problem::says_json);
    if !json {
        return Err(RecordProblem::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "wrong-content-type",
            "This route takes application/json",
            "send content-type: application/json with the body",
        ));
    }
    let sent: RecordChange = serde_json::from_slice(body)
        .map_err(|error| RecordProblem::unreadable(error.to_string()))?;
    let lists = lists_of(sent)?;
    let id = caller_of(caller)?;
    RecordSubmission::new(
        zone,
        id,
        &key,
        lists,
        precondition,
        caller.name.clone(),
        scope_of(caller),
    )
    .map_err(refusal_of)
}

/// The `413` of a request of `count` lines and items, or more.
fn too_many(count: usize) -> RecordProblem {
    RecordProblem::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "too-many-lines",
        "The request holds too many lines",
        format!(
            "the request holds {count} lines and set_ttl items or more, and a request holds \
             {MAX_LINES} at most. Send the change in more requests"
        ),
    )
}

/// The `422` of `rule` for line `index` of `list`, a line that no change of records takes.
fn not_taken(rule: &str, list: EditList, index: usize, text: &str) -> RecordProblem {
    let detail = match rule {
        "aname" => {
            "an ANAME changes through an edit of the zone file: freeze the zone, edit its \
                    file, and thaw it"
        }
        _ => "records of this type come from signing a zone, and a change of records takes none",
    };
    RecordProblem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        rule,
        title(rule).unwrap_or("The change is refused"),
        detail,
    )
    .with_rule()
    .with_line(list.label(), index, excerpt(text))
}

/// The lists of `sent` as the engine takes them. A line or an item of another form is a `400` with
/// its line, and the first that does not read in the order of the lists answers. Only after every
/// line reads does the first ANAME line or line of a type that a signer makes answer its `422`.
fn lists_of(sent: RecordChange) -> Result<zone::Lists, RecordProblem> {
    let count = [
        sent.add.0.len(),
        sent.remove.0.len(),
        sent.turn_off.0.len(),
        sent.turn_on.0.len(),
        sent.set_ttl.0.len(),
    ]
    .iter()
    .sum::<usize>();
    if count == 0 {
        return Err(RecordProblem::unreadable("the request names no line"));
    }
    if count > MAX_LINES {
        return Err(too_many(count));
    }
    let mut taken: Option<RecordProblem> = None;
    let mut read = |list: EditList, lines: Vec<String>| {
        let mut items = Vec::with_capacity(lines.len());
        for (index, text) in lines.into_iter().enumerate() {
            let refused = |error: zone::LineError| {
                RecordProblem::unreadable(error.to_string()).with_line(
                    list.label(),
                    index,
                    excerpt(&text),
                )
            };
            match zone::read_line(&text).map_err(refused)? {
                Line::Record {
                    owner,
                    lifetime,
                    rdata,
                } => items.push((zone::Item::new(owner, rdata), lifetime, text)),
                Line::Aname | Line::Signed(_) if taken.is_some() => {}
                Line::Aname => taken = Some(not_taken("aname", list, index, &text)),
                Line::Signed(_) => taken = Some(not_taken("signer-type", list, index, &text)),
            }
        }
        Ok::<_, RecordProblem>(items)
    };
    let sent_of = |items: Vec<(zone::Item, Option<Ttl>, String)>| -> Vec<zone::Sent<zone::Item>> {
        items
            .into_iter()
            .map(|(item, _, text)| zone::Sent { item, text })
            .collect()
    };
    let add = read(EditList::Add, sent.add.0)?
        .into_iter()
        .map(|(item, lifetime, text)| zone::Sent {
            item: zone::Add { item, lifetime },
            text,
        })
        .collect();
    let remove = sent_of(read(EditList::Remove, sent.remove.0)?);
    let turn_off = sent_of(read(EditList::TurnOff, sent.turn_off.0)?);
    let turn_on = sent_of(read(EditList::TurnOn, sent.turn_on.0)?);
    let mut set_ttl = Vec::with_capacity(sent.set_ttl.0.len());
    for (index, item) in sent.set_ttl.0.into_iter().enumerate() {
        let text = format!("{} {} {}", item.owner, item.rtype, item.ttl);
        let refused = |detail: String| {
            RecordProblem::unreadable(detail).with_line("set_ttl", index, excerpt(&text))
        };
        let owner = zone::read_owner(&item.owner).map_err(|error| refused(error.to_string()))?;
        if item.rtype.eq_ignore_ascii_case("ANAME") {
            taken.get_or_insert_with(|| not_taken("aname", EditList::SetTtl, index, &text));
            continue;
        }
        let rtype = RecordType::parse(&item.rtype)
            .ok_or_else(|| refused(format!("{} is not a record type", item.rtype)))?;
        let ttl = u32::try_from(item.ttl)
            .ok()
            .and_then(Ttl::new)
            .ok_or_else(|| {
                refused(format!(
                    "{} is not a lifetime: a lifetime is 2147483647 seconds at most",
                    item.ttl
                ))
            })?;
        set_ttl.push(zone::SetTtl { owner, rtype, ttl });
    }
    if let Some(problem) = taken {
        return Err(problem);
    }
    Ok(zone::Lists {
        add,
        remove,
        turn_off,
        turn_on,
        set_ttl,
    })
}

/// The answer of a refusal of the request alone by `zone::Edit::new`: a `413` past the count, a
/// `422` with its rule, or a `400` of a line of another form, each with its line where one caused
/// it.
fn refusal_of(refused: RequestRefusal) -> RecordProblem {
    let line = refused.error.line();
    let problem = match &refused.error {
        RequestError::TooManyLines { lines, .. } => too_many(*lines),
        error => match error.rule() {
            Some(rule) => RecordProblem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                rule,
                title(rule).unwrap_or("The change is refused"),
                error.to_string(),
            )
            .with_rule(),
            None => RecordProblem::unreadable(error.to_string()),
        },
    };
    match (line, refused.excerpt) {
        (Some(line), Some(text)) => problem.with_line(line.list().label(), line.index(), text),
        _ => problem,
    }
}

/// The `Idempotency-Key` of a request: one field line of visible ASCII, 1 to 255 octets, taken as
/// it is sent, as the other routes of the API take it. A request needs one (ADR-095 Decision 4).
/// The key is never echoed in an answer, so no answer here quotes it.
pub fn key_of(headers: &HeaderMap) -> Result<IdempotencyKey, RecordProblem> {
    let mut lines = headers.get_all("idempotency-key").iter();
    let Some(line) = lines.next() else {
        return Err(RecordProblem::bad_request(
            "this route needs an Idempotency-Key: text of 1 to 255 octets that names the change, so \
             that a retry gets the first answer",
        ));
    };
    if lines.next().is_some() {
        return Err(RecordProblem::bad_request(
            "the request holds more than one Idempotency-Key, and the route takes one",
        ));
    }
    let Ok(text) = line.to_str() else {
        return Err(RecordProblem::bad_request(
            "the Idempotency-Key holds an octet outside visible ASCII",
        ));
    };
    IdempotencyKey::new(text).ok_or_else(|| {
        RecordProblem::bad_request(format!(
            "the Idempotency-Key holds {} octets, and the route takes 1 to {MAX_KEY_OCTETS}",
            text.len()
        ))
    })
}

/// The precondition of the `If-Match` of a request, or `None` where it sends none (ADR-095
/// Decision 4, ADR-160). A field line of an octet outside visible ASCII, a joined form past 1,024
/// octets, and a field that is neither `*` nor a list of entity tags are each a `400`. A list of no
/// tag is a precondition that holds for no version.
pub fn precondition_of(headers: &HeaderMap) -> Result<Option<Precondition>, RecordProblem> {
    let mut lines = Vec::new();
    for line in headers.get_all(header::IF_MATCH) {
        let Ok(text) = line.to_str() else {
            return Err(RecordProblem::bad_request(
                "If-Match holds an octet outside visible ASCII, and the versions of this server \
                 are hex",
            ));
        };
        lines.push(text);
    }
    if lines.is_empty() {
        return Ok(None);
    }
    if let Some(precondition) = Precondition::from_lines(&lines) {
        return Ok(Some(precondition));
    }
    let joined = lines.join(", ");
    let kept = joined.trim_matches(|letter| matches!(letter, ' ' | '\t'));
    Err(RecordProblem::bad_request(
        match kept.len() > MAX_PRECONDITION {
            true => format!(
                "If-Match holds {} octets in all its field lines, joined with \", \", and the route \
             takes {MAX_PRECONDITION} at most",
                kept.len()
            ),
            false => String::from(
                "If-Match has to be * or a list of entity tags, such as the ETag of GET \
             /api/zones/{id}/records",
            ),
        },
    ))
}

/// The caller id of `caller`, which never changes: the account id, or `uid:<n>` for a peer of the
/// socket (ADR-095 Decision 1). An account id that a row cannot keep is a defect of this server.
pub fn caller_of(caller: &auth::Caller) -> Result<CallerId, RecordProblem> {
    CallerId::new(caller.id.clone()).ok_or_else(|| {
        RecordProblem::new(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The change could not be applied",
            "the id of the caller is no caller id that a row of a change of records keeps",
        )
    })
}

/// Which quotas a change of `caller` counts against: a caller of the socket and an account with
/// the role `admin` count against their own quotas alone, never against a zone or the server
/// (ADR-095 Decision 10).
pub fn scope_of(caller: &auth::Caller) -> QuotaScope {
    match (caller.how, caller.role) {
        (auth::How::Local, _) | (_, Role::Admin) => QuotaScope::CallerOnly,
        _ => QuotaScope::Shared,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
