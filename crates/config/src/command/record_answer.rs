//! The answers of a change of records through the API, in the bytes that a row keeps and the
//! route sends (ADR-095 Decisions 4 and 6), and the classifier of a repeat of a key.
//!
//! Every body is JSON with its fields in a fixed order, and no field that its class does not name.
//! A row keeps the body of a settled answer, so the bytes are permanent once a row holds them.

use tadoru_core::CommandId;

/// The most octets of the detail of a problem, cut at a character boundary.
pub const MAX_DETAIL: usize = 1024;

/// The title of each rule of a problem: one fixed sentence, which is part of the bytes of a
/// stored answer. `None` for a token that names no rule.
pub fn title(rule: &str) -> Option<&'static str> {
    Some(match rule {
        "not-held" => "This server holds no such zone",
        "kind" => "The zone takes no change of records",
        "zone-off" => "The zone is turned off",
        "zone-frozen" => "The zone is frozen",
        "version-moved" => "The records moved",
        "zone-listed" => "Nothing says which updates the files of the zone hold",
        "journal-lost" => "The journal of the zone is lost",
        "too-large" => "The zone would pass one master file",
        "cross-file" => "The change breaks a rule across files",
        "change-too-large" => "The change is too large for one transaction",
        "unreplayable" => "The change does not replay",
        "outside-zone" => "The line names a record outside the zone",
        "turned-off" => "The zone holds the record turned off",
        "absent" => "The zone holds no such record or set",
        "two-lifetimes" => "The request states two lifetimes for one set",
        "lifetime-differs" => "The lifetime of the add is not the lifetime of its set",
        "replaces-record" => "The line replaces a record that the zone serves",
        "cname-beside-data" => "A CNAME and other data never share a name",
        "data-at-cname" => "A name that holds a CNAME holds no other data",
        "last-apex-ns" => "The apex keeps one NS record at least",
        "apex-ns-expiry" => "The apex keeps one NS record with no expiry time",
        "comment-form" => "The comment of a note has another form",
        "expiry-off" => "The zone takes no expiry time",
        "expiry-time" => "The expiry time is outside the allowed range",
        "broken" => "The zone after the change breaks a rule of a zone",
        "soa" => "The serial moves by the scheme of the zone",
        "signer-type" => "A signer makes records of this type",
        "aname" => "An ANAME changes through an edit of the zone file",
        "named-twice" => "The request names one record or one set in two lines",
        "replaces-itself" => "Two lines of the request replace each other",
        "key-reused" => "The key names another request",
        "append-refused" => "The journal took no change",
        "not-in-journal" => "The journal holds no change",
        "unknown" => "The outcome of the change is not known",
        _ => return None,
    })
}

/// `text` cut at the last character boundary at or before `limit` octets.
fn cut(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// `text` as a JSON string, escaped as RFC 8259 section 7 asks: a quote, a backslash and each
/// control character, with the short forms where JSON has one.
fn string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for letter in text.chars() {
        match letter {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            control if u32::from(control) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", u32::from(control)));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// The body of a stored problem (`404`, `409`, `422` and `500`):
/// `{"type","title","status","detail","rule","command"}`, and `"list"`, `"index"` and `"excerpt"`
/// where one line of a list caused it, or `"list":"file"`, `"line"` and `"excerpt"` where one line
/// of an imported file did. `None` for a rule with no title. The line is the one that the row
/// keeps, so the body and the row quote one excerpt, cut to 200 octets.
pub fn problem_body(
    rule: &str,
    status: u16,
    detail: &str,
    command: &CommandId,
    line: Option<&state::RefusedLine>,
) -> Option<Vec<u8>> {
    let title = title(rule)?;
    let mut out = format!(
        "{{\"type\":{},\"title\":{},\"status\":{status},\"detail\":{},\"rule\":{},\"command\":{}",
        string(&format!("/problems/{rule}")),
        string(title),
        string(cut(detail, MAX_DETAIL)),
        string(rule),
        string(command.as_str()),
    );
    if let Some(line) = line {
        let place = match line.place() {
            state::LinePlace::List { list, index } => {
                format!(",\"list\":{},\"index\":{index}", string(list.label()))
            }
            state::LinePlace::File { line } => format!(",\"list\":\"file\",\"line\":{line}"),
        };
        out.push_str(&format!(
            "{place},\"excerpt\":{}",
            string(line.excerpt().as_str())
        ));
    }
    out.push('}');
    Some(out.into_bytes())
}

/// The result of a change that is in effect, with the version of the records after it: it landed,
/// where a recovery can have no version, or it was in effect already, which always has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeResult<'a> {
    Applied { version: Option<&'a str> },
    Unchanged { version: &'a str },
}

/// The body of a change (`200`): `{"command","result","version","serial","outcomes"}`, the version
/// left out where the recovery had none. The outcomes hold one array for each list, in the order
/// of the fingerprint, of `"applied"` or `"in_effect"` in the order sent. The five lists of a build
/// before `replace` and `notes` are always there, an empty one as `[]`. `replace` and then `notes`
/// follow `set_ttl`, each only where the change holds a line of it, so the body of a change with
/// neither keeps the octets of that build (ADR-334 point 8).
///
/// The body of a merge of a zone file, whose outcomes are its counts, is `RecordsImported`:
/// `{"command","result","version","serial","added","removed","in_effect","skipped"}`. So each
/// writer of a body, the recovery included, writes the body of the route of the row from what the
/// row keeps.
pub fn change_body(
    command: &CommandId,
    result: ChangeResult<'_>,
    outcomes: &state::RecordOutcomes,
) -> Vec<u8> {
    let (result, version) = match result {
        ChangeResult::Applied { version } => ("applied", version),
        ChangeResult::Unchanged { version } => ("unchanged", Some(version)),
    };
    let mut out = format!(
        "{{\"command\":{},\"result\":{}",
        string(command.as_str()),
        string(result)
    );
    if let Some(version) = version {
        out.push_str(&format!(",\"version\":{}", string(version)));
    }
    if let Some(counts) = outcomes.counts() {
        out.push_str(&format!(
            ",\"serial\":{},\"added\":{},\"removed\":{},\"in_effect\":{},\"skipped\":{}}}",
            outcomes.serial(),
            counts.added,
            counts.removed,
            counts.in_effect,
            counts.skipped
        ));
        return out.into_bytes();
    }
    out.push_str(&format!(
        ",\"serial\":{},\"outcomes\":{{",
        outcomes.serial()
    ));
    let held = |list: state::RecordList| outcomes.lines().iter().any(|line| line.list == list);
    let lists = [
        state::RecordList::Add,
        state::RecordList::Remove,
        state::RecordList::TurnOff,
        state::RecordList::TurnOn,
        state::RecordList::SetTtl,
    ]
    .into_iter()
    .chain(
        [state::RecordList::Replace, state::RecordList::Notes]
            .into_iter()
            .filter(|list| held(*list)),
    );
    for (at, list) in lists.enumerate() {
        if at > 0 {
            out.push(',');
        }
        let lines: Vec<&str> = outcomes
            .lines()
            .iter()
            .filter(|line| line.list == list)
            .map(|line| match line.acted {
                true => "\"applied\"",
                false => "\"in_effect\"",
            })
            .collect();
        out.push_str(&format!("{}:[{}]", string(list.label()), lines.join(",")));
    }
    out.push_str("}}");
    out.into_bytes()
}

/// What the first request of a key answered, which a `key-reused` problem carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirstAnswer {
    Settled { status: u16, body: Vec<u8> },
    Pending,
}

/// The body of `key-reused` (`422`, stored nowhere): the command of the first request, and its
/// status and its body as a JSON value, or `"pending"`. It has no `rule` member, because the key
/// and not the request is at fault. [`repeat_of`] gives a stored body only where it is one JSON
/// object, so it goes in as it is.
pub fn key_reused_body(command: &CommandId, first: &FirstAnswer) -> Vec<u8> {
    let rule = "key-reused";
    let mut out = format!(
        "{{\"type\":{},\"title\":{},\"status\":422,\"detail\":{},\"command\":{},\"first\":",
        string(&format!("/problems/{rule}")),
        string(title(rule).unwrap_or_default()),
        string(
            "The idempotency key names a request with other lines. Send this one under a new key"
        ),
        string(command.as_str()),
    )
    .into_bytes();
    match first {
        FirstAnswer::Settled { status, body } => {
            out.extend_from_slice(format!("{{\"status\":{status},\"body\":").as_bytes());
            out.extend_from_slice(body);
            out.push(b'}');
        }
        FirstAnswer::Pending => out.extend_from_slice(b"\"pending\""),
    }
    out.push(b'}');
    out
}

/// A stored answer, as a row keeps it: its status, its entity tag where the change is in effect,
/// and its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub status: u16,
    pub etag: Option<String>,
    pub body: Vec<u8>,
}

/// What the row of a key says of a request of `caller` with `fingerprint` (ADR-095 Decision 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Repeat {
    /// No row answers: the request is new.
    New,
    /// The same request, settled: the stored answer.
    Settled(Stored),
    /// The same request, still pending, under this command.
    Pending(CommandId),
    /// Another request under the key: `key-reused`, with the first answer.
    Reused {
        command: CommandId,
        first: FirstAnswer,
    },
    /// A row of another caller. The key id hashes the caller, so only a collision of 128 bits
    /// makes this, and the answer shows nothing of the row.
    OtherCaller,
    /// A settled row whose body is not one JSON object, which no answer of this build writes: the
    /// row does not read, and the answer is `row-unread`, with why.
    Unread(String),
}

/// Whether `body` is one complete JSON object, as every stored answer is, from its `{` to its `}`
/// with nothing around it.
pub fn one_object(body: &[u8]) -> bool {
    body.first() == Some(&b'{')
        && body.last() == Some(&b'}')
        && serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(body).is_ok()
}

/// The entity tag of a version, as a strong tag.
fn tag_of(version: &state::RecordsVersion) -> String {
    let hex: String = version
        .octets()
        .iter()
        .map(|octet| format!("{octet:02x}"))
        .collect();
    format!("\"{hex}\"")
}

/// The stored answer of a settled row.
fn stored_of(body: &state::AnswerBody, settled: &state::RecordSettled) -> Stored {
    let etag = match settled {
        state::RecordSettled::Applied { version, .. } => version.as_ref().map(tag_of),
        state::RecordSettled::Unchanged { version, .. } => Some(tag_of(version)),
        _ => None,
    };
    Stored {
        status: settled.status(),
        etag,
        body: body.as_bytes().to_vec(),
    }
}

/// The repeat that `row`, the row of the key where one answers, says of a request of `caller` with
/// `fingerprint`. The caller first, so a row of another caller shows nothing, then the fingerprint.
pub fn repeat_of(row: Option<&state::RecordChange>, caller: &str, fingerprint: [u8; 32]) -> Repeat {
    let Some(row) = row else {
        return Repeat::New;
    };
    if row.caller() != caller {
        return Repeat::OtherCaller;
    }
    let first = match row.result() {
        state::RecordResult::Pending { .. } => None,
        state::RecordResult::Settled { body, .. } if !one_object(body.as_bytes()) => {
            return Repeat::Unread(format!(
                "the stored answer of command {} is not one JSON object",
                row.command()
            ));
        }
        state::RecordResult::Settled { body, settled, .. } => Some(stored_of(body, settled)),
    };
    if row.fingerprint() != fingerprint {
        return Repeat::Reused {
            command: row.command().clone(),
            first: first.map_or(FirstAnswer::Pending, |stored| FirstAnswer::Settled {
                status: stored.status,
                body: stored.body,
            }),
        };
    }
    match first {
        Some(stored) => Repeat::Settled(stored),
        None => Repeat::Pending(row.command().clone()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn command() -> CommandId {
        CommandId::new(format!("records:{}:{}", "ab".repeat(16), "5a".repeat(16))).unwrap()
    }

    fn outcomes(lines: &[(state::RecordList, bool)], serial: u32) -> state::RecordOutcomes {
        state::RecordOutcomes::new(
            lines
                .iter()
                .map(|(list, acted)| state::RecordOutcome {
                    list: *list,
                    acted: *acted,
                })
                .collect(),
            serial,
        )
        .unwrap()
    }

    /// Each rule and its title, written out apart from the code: the table is part of the bytes of
    /// a stored answer.
    const TITLES: &str = "\
not-held This server holds no such zone
kind The zone takes no change of records
zone-off The zone is turned off
zone-frozen The zone is frozen
version-moved The records moved
zone-listed Nothing says which updates the files of the zone hold
journal-lost The journal of the zone is lost
too-large The zone would pass one master file
cross-file The change breaks a rule across files
change-too-large The change is too large for one transaction
unreplayable The change does not replay
outside-zone The line names a record outside the zone
turned-off The zone holds the record turned off
absent The zone holds no such record or set
two-lifetimes The request states two lifetimes for one set
lifetime-differs The lifetime of the add is not the lifetime of its set
replaces-record The line replaces a record that the zone serves
cname-beside-data A CNAME and other data never share a name
data-at-cname A name that holds a CNAME holds no other data
last-apex-ns The apex keeps one NS record at least
apex-ns-expiry The apex keeps one NS record with no expiry time
comment-form The comment of a note has another form
expiry-off The zone takes no expiry time
expiry-time The expiry time is outside the allowed range
broken The zone after the change breaks a rule of a zone
soa The serial moves by the scheme of the zone
signer-type A signer makes records of this type
aname An ANAME changes through an edit of the zone file
named-twice The request names one record or one set in two lines
replaces-itself Two lines of the request replace each other
key-reused The key names another request
append-refused The journal took no change
not-in-journal The journal holds no change
unknown The outcome of the change is not known";

    /// The title of `rule` in [`TITLES`].
    fn written(rule: &str) -> &'static str {
        TITLES
            .lines()
            .find_map(|line| line.strip_prefix(rule)?.strip_prefix(' '))
            .unwrap()
    }

    /// The title of each rule is the one written out, and no other rule has one.
    #[test]
    fn each_rule_has_its_title() {
        for line in TITLES.lines() {
            let (rule, title_of) = line.split_once(' ').unwrap();
            assert_eq!(title(rule), Some(title_of), "{rule}");
        }
        assert_eq!(TITLES.lines().count(), 34);
        assert_eq!(title("no-such-rule"), None);
    }

    /// The golden bytes of the bodies of a merge of a zone file: `RecordsImported` applied, applied
    /// with no version as a recovery can have it, and unchanged, and a problem of a line of the
    /// file, with `"list":"file"` and `"line"` and no `"index"`. Break: the counts written in
    /// another order, or the index of a list written for a line of a file.
    #[test]
    fn the_bodies_of_a_merge_have_their_bytes() {
        let id = command();
        let ids = id.as_str();
        let version = "0f".repeat(16);
        let counts = |added, removed| state::RecordCounts {
            added,
            removed,
            in_effect: 4,
            skipped: 4294967295,
        };
        let applied = change_body(
            &id,
            ChangeResult::Applied {
                version: Some(&version),
            },
            &state::RecordOutcomes::counted(counts(3, 1), 7),
        );
        assert_eq!(
            String::from_utf8(applied).unwrap(),
            format!(
                "{{\"command\":\"{ids}\",\"result\":\"applied\",\"version\":\"{version}\",\
                 \"serial\":7,\"added\":3,\"removed\":1,\"in_effect\":4,\"skipped\":4294967295}}"
            )
        );
        let recovered = change_body(
            &id,
            ChangeResult::Applied { version: None },
            &state::RecordOutcomes::counted(counts(0, 0), 1),
        );
        assert_eq!(
            String::from_utf8(recovered).unwrap(),
            format!(
                "{{\"command\":\"{ids}\",\"result\":\"applied\",\"serial\":1,\"added\":0,\
                 \"removed\":0,\"in_effect\":4,\"skipped\":4294967295}}"
            )
        );
        let unchanged = change_body(
            &id,
            ChangeResult::Unchanged { version: &version },
            &state::RecordOutcomes::counted(counts(0, 0), 9),
        );
        assert_eq!(
            String::from_utf8(unchanged).unwrap(),
            format!(
                "{{\"command\":\"{ids}\",\"result\":\"unchanged\",\"version\":\"{version}\",\
                 \"serial\":9,\"added\":0,\"removed\":0,\"in_effect\":4,\"skipped\":4294967295}}"
            )
        );
        let refused = state::RefusedLine::in_file(
            70_000,
            state::Excerpt::new("www 300 IN A 192.0.2.1").unwrap(),
        )
        .unwrap();
        let line = problem_body("lifetime-differs", 422, "a test", &id, Some(&refused)).unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            format!(
                "{{\"type\":\"/problems/lifetime-differs\",\"title\":\"The lifetime of the add \
                 is not the lifetime of its set\",\"status\":422,\"detail\":\"a test\",\"rule\":\
                 \"lifetime-differs\",\"command\":\"{ids}\",\"list\":\"file\",\"line\":70000,\
                 \"excerpt\":\"www 300 IN A 192.0.2.1\"}}"
            )
        );
    }

    /// The golden bytes of each class of body: a change applied, one applied with no version as a
    /// recovery can have it, and one unchanged; a problem of a line with an excerpt of several
    /// octets per character and a control character; each problem of a whole request, with its
    /// title written out; and `key-reused` settled and pending. Each is one JSON object.
    #[test]
    fn each_body_has_its_bytes() {
        let id = command();
        let ids = id.as_str();
        let version = "0f".repeat(16);
        let applied = change_body(
            &id,
            ChangeResult::Applied {
                version: Some(&version),
            },
            &outcomes(
                &[
                    (state::RecordList::Add, true),
                    (state::RecordList::Add, false),
                    (state::RecordList::SetTtl, true),
                ],
                7,
            ),
        );
        assert_eq!(
            String::from_utf8(applied).unwrap(),
            format!(
                "{{\"command\":\"{ids}\",\"result\":\"applied\",\"version\":\"{version}\",\
                 \"serial\":7,\"outcomes\":{{\"add\":[\"applied\",\"in_effect\"],\"remove\":[],\
                 \"turn_off\":[],\"turn_on\":[],\"set_ttl\":[\"applied\"]}}}}"
            )
        );
        // `replace` and then `notes` after `set_ttl`, each only where the change holds a line of it,
        // and the five arrays of before always there (review RL14-P-003, the plan of task 14, Q3).
        let lists = change_body(
            &id,
            ChangeResult::Applied {
                version: Some(&version),
            },
            &outcomes(
                &[
                    (state::RecordList::Add, true),
                    (state::RecordList::Replace, true),
                    (state::RecordList::Notes, false),
                    (state::RecordList::Notes, true),
                ],
                8,
            ),
        );
        assert_eq!(
            String::from_utf8(lists).unwrap(),
            format!(
                "{{\"command\":\"{ids}\",\"result\":\"applied\",\"version\":\"{version}\",\
                 \"serial\":8,\"outcomes\":{{\"add\":[\"applied\"],\"remove\":[],\"turn_off\":[],\
                 \"turn_on\":[],\"set_ttl\":[],\"replace\":[\"applied\"],\
                 \"notes\":[\"in_effect\",\"applied\"]}}}}"
            )
        );
        let notes_alone = change_body(
            &id,
            ChangeResult::Unchanged { version: &version },
            &outcomes(&[(state::RecordList::Notes, false)], 8),
        );
        assert_eq!(
            String::from_utf8(notes_alone).unwrap(),
            format!(
                "{{\"command\":\"{ids}\",\"result\":\"unchanged\",\"version\":\"{version}\",\
                 \"serial\":8,\"outcomes\":{{\"add\":[],\"remove\":[],\"turn_off\":[],\
                 \"turn_on\":[],\"set_ttl\":[],\"notes\":[\"in_effect\"]}}}}"
            )
        );
        let recovered = change_body(
            &id,
            ChangeResult::Applied { version: None },
            &outcomes(&[(state::RecordList::TurnOn, true)], 1),
        );
        assert_eq!(
            String::from_utf8(recovered).unwrap(),
            format!(
                "{{\"command\":\"{ids}\",\"result\":\"applied\",\"serial\":1,\"outcomes\":{{\
                 \"add\":[],\"remove\":[],\"turn_off\":[],\"turn_on\":[\"applied\"],\
                 \"set_ttl\":[]}}}}"
            )
        );
        let unchanged = change_body(
            &id,
            ChangeResult::Unchanged { version: &version },
            &outcomes(&[(state::RecordList::Remove, false)], 4294967295),
        );
        assert_eq!(
            String::from_utf8(unchanged).unwrap(),
            format!(
                "{{\"command\":\"{ids}\",\"result\":\"unchanged\",\"version\":\"{version}\",\
                 \"serial\":4294967295,\"outcomes\":{{\"add\":[],\"remove\":[\"in_effect\"],\
                 \"turn_off\":[],\"turn_on\":[],\"set_ttl\":[]}}}}"
            )
        );
        let refused = state::RefusedLine::new(
            state::RecordList::TurnOn,
            3,
            state::Excerpt::new("név.example. IN A 192.0.2.1\u{7}").unwrap(),
        )
        .unwrap();
        let line = problem_body(
            "absent",
            422,
            "the zone holds no such record",
            &id,
            Some(&refused),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            format!(
                "{{\"type\":\"/problems/absent\",\"title\":\"The zone holds no such record or \
                 set\",\"status\":422,\"detail\":\"the zone holds no such record\",\"rule\":\
                 \"absent\",\"command\":\"{ids}\",\"list\":\"turn_on\",\"index\":3,\"excerpt\":\
                 \"név.example. IN A 192.0.2.1\\u0007\"}}"
            )
        );
        for (rule, status) in [
            ("not-held", 404),
            ("kind", 422),
            ("zone-off", 409),
            ("zone-frozen", 409),
            ("version-moved", 409),
            ("zone-listed", 409),
            ("journal-lost", 409),
            ("too-large", 422),
            ("cross-file", 422),
            ("change-too-large", 422),
            ("last-apex-ns", 422),
            ("apex-ns-expiry", 422),
            ("broken", 422),
            ("unreplayable", 500),
            ("append-refused", 500),
            ("not-in-journal", 500),
            ("unknown", 500),
        ] {
            let title_of = written(rule);
            let body = problem_body(rule, status, "why", &id, None).unwrap();
            assert_eq!(
                String::from_utf8(body).unwrap(),
                format!(
                    "{{\"type\":\"/problems/{rule}\",\"title\":\"{title_of}\",\"status\":{status},\
                     \"detail\":\"why\",\"rule\":\"{rule}\",\"command\":\"{ids}\"}}"
                )
            );
        }
        assert_eq!(problem_body("no-such-rule", 422, "why", &id, None), None);
        let first = FirstAnswer::Settled {
            status: 404,
            body: b"{\"a\":1}".to_vec(),
        };
        let reused = format!(
            "{{\"type\":\"/problems/key-reused\",\"title\":\"The key names another request\",\
             \"status\":422,\"detail\":\"The idempotency key names a request with other lines. \
             Send this one under a new key\",\"command\":\"{ids}\",\"first\":"
        );
        assert_eq!(
            String::from_utf8(key_reused_body(&id, &first)).unwrap(),
            format!("{reused}{{\"status\":404,\"body\":{{\"a\":1}}}}}}")
        );
        assert_eq!(
            String::from_utf8(key_reused_body(&id, &FirstAnswer::Pending)).unwrap(),
            format!("{reused}\"pending\"}}")
        );
        for body in [
            key_reused_body(&id, &first),
            key_reused_body(&id, &FirstAnswer::Pending),
            problem_body("absent", 422, "why", &id, Some(&refused)).unwrap(),
        ] {
            assert!(one_object(&body), "{}", String::from_utf8_lossy(&body));
        }
    }

    /// The detail is cut at a character boundary to 1,024 octets, so a stored body stays bounded.
    #[test]
    fn a_detail_is_cut_at_a_character_boundary() {
        let id = command();
        let long = format!("{}é", "a".repeat(MAX_DETAIL - 1));
        let body = problem_body("broken", 422, &long, &id, None).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["detail"], "a".repeat(MAX_DETAIL - 1));
    }

    /// The excerpt of the body is the one that the row keeps, cut once to 200 octets at a
    /// character boundary: a character of two octets across octet 200 is left out of both. A
    /// problem whose detail and line are as long as they come, each octet a control character
    /// that JSON writes in six, still fits a stored answer of 16 KiB.
    #[test]
    fn an_excerpt_is_cut_once_for_the_body_and_the_row() {
        let id = command();
        let text = format!("{}é{}", "a".repeat(199), "b".repeat(100));
        assert_eq!(text.len(), 301);
        let line = state::RefusedLine::new(
            state::RecordList::Add,
            999,
            state::Excerpt::new(&text).unwrap(),
        )
        .unwrap();
        assert_eq!(line.excerpt().as_str(), "a".repeat(199));
        let body = problem_body("absent", 422, "why", &id, Some(&line)).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["excerpt"], line.excerpt().as_str());
        assert_eq!(value["index"], 999);

        let controls = "\u{1}".repeat(16 * 1024);
        let line = state::RefusedLine::new(
            state::RecordList::SetTtl,
            0,
            state::Excerpt::new(&controls).unwrap(),
        )
        .unwrap();
        let body = problem_body("replaces-record", 422, &controls, &id, Some(&line)).unwrap();
        assert!(
            body.len() > 6 * (MAX_DETAIL + state::MAX_EXCERPT),
            "{}",
            body.len()
        );
        assert!(
            state::AnswerBody::new(body.clone()).is_some(),
            "{}",
            body.len()
        );
        assert!(one_object(&body));
    }

    /// A stored answer reads only where it is one JSON object, from its `{` to its `}`.
    #[test]
    fn a_stored_answer_is_one_json_object() {
        for (body, one) in [
            (&b"{}"[..], true),
            (b"{\"a\":[1,{\"b\":null}]}", true),
            (b"]", false),
            (b"", false),
            (b"{\"a\":1", false),
            (b"\"x\"", false),
            (b"1", false),
            (b"[{}]", false),
            (b"{}{}", false),
            (b"{} ", false),
            (b" {}", false),
            (b"{\"a\":1}x", false),
            (b"{\"a\":\xff}", false),
        ] {
            assert_eq!(one_object(body), one, "{}", String::from_utf8_lossy(body));
        }
        let deep = format!("{{\"a\":{}{}}}", "[".repeat(200), "]".repeat(200));
        assert!(
            !one_object(deep.as_bytes()),
            "past the depth that JSON reads"
        );
    }
}
