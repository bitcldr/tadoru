//! `health.json`: the health of the server by an allowlist. A field with no row stays out and is
//! counted, and no row copies a text.

use serde_json::{Map, Value};
use settings::shareable::{Named, StandIns};

/// One field of an object, by its key.
#[derive(Debug, Clone, Copy)]
pub(super) struct Row {
    pub(super) key: &'static str,
    pub(super) rule: Rule,
}

/// How a field goes out. A list goes out entry by entry, except under [`Rule::Count`].
#[derive(Debug, Clone, Copy)]
pub(super) enum Rule {
    Number,
    /// A time in seconds, as the start of its day. The exact end of a public certificate finds its
    /// names in the public logs of certificates.
    Day,
    Flag,
    /// A word of this closed set of the document of the API, and `other` for another text.
    Word(&'static str),
    /// One of these words, and `other` for another text.
    OneOf(&'static [&'static str]),
    /// A name, or the number of a device.
    Named(Named),
    /// This word, or a name.
    WordOr(&'static str, Named),
    /// The number of entries of a list.
    Count,
    /// Only that the field is there: `set`.
    Set,
    /// An object, or a list of objects, by rows of its own.
    Table(&'static [Row]),
    /// Nothing at all: free text.
    Out,
}

const fn row(key: &'static str, rule: Rule) -> Row {
    Row { key, rule }
}

const ZONE: Row = row("zone", Rule::Named(Named::Zone));
const PROBLEM: Row = row("problem", Rule::Out);
const WORDS: Row = row("words", Rule::Out);
/// A fact that is only there or not, with words for a person.
const NOTED: Rule = Rule::Table(&[PROBLEM]);

/// The answer of `GET /api/health`.
pub(super) const HEALTH: &[Row] = &[
    row("live", Rule::Flag),
    row("revision", Rule::Number),
    row("listen", Rule::Named(Named::Address)),
    row("upstreams", Rule::Number),
    row(
        "last_failure",
        Rule::Table(&[
            row("at", Rule::Number),
            row("revision", Rule::Number),
            PROBLEM,
        ]),
    ),
    row("blocking", Rule::Table(BLOCKING)),
    row(
        "blocking_disabled",
        Rule::Table(&[
            row("enabled", Rule::Flag),
            row("in_force", Rule::Word("BlockingSwitch")),
            row("remaining_seconds", Rule::Number),
            row("state", Rule::Word("BlockingSwitch")),
        ]),
    ),
    row("dnssec", Rule::Table(DNSSEC)),
    row(
        "clock",
        Rule::Table(&[
            row("state", Rule::Word("ClockHealthState")),
            row("floor", Rule::Number),
            row("now", Rule::Number),
            row("grace", Rule::Flag),
            row("grace_left", Rule::Number),
            row("graced", Rule::Number),
            row("refused", Rule::Number),
            row("witnessed", Rule::Flag),
        ]),
    ),
    row(
        "certificates",
        Rule::Table(&[
            row("state", Rule::Word("CertificateHealthState")),
            row("ok", Rule::Flag),
            row("expires_at", Rule::Day),
            row(
                "file",
                Rule::OneOf(&["pki/acme/current", "pki/self-signed/current"]),
            ),
            // A fingerprint finds a server on the internet.
            row("fingerprints", Rule::Out),
            PROBLEM,
        ]),
    ),
    row("discovery", Rule::Table(DISCOVERY)),
    row(
        "zones",
        Rule::Table(&[
            ZONE,
            row("state", Rule::Word("ZoneHealthState")),
            row("key_change", Rule::Word("KeyChangeCode")),
            row("witness_stop", Rule::Word("WitnessStopCode")),
            row("reason", Rule::Out),
            row("note", Rule::Out),
        ]),
    ),
    // The names stay out: no other part of the bundle has them.
    row(
        "withheld_names",
        Rule::Table(&[
            row("name", Rule::Out),
            row("reason", Rule::Word("SigningStopCode")),
        ]),
    ),
    row(
        "signing_clock",
        Rule::Table(&[
            row("state", Rule::Word("SigningClockState")),
            row("way_out", Rule::Out),
        ]),
    ),
    row("catalogs", Rule::Table(CATALOGS)),
    row("expiry", Rule::Table(EXPIRY)),
    row(
        "exposure",
        Rule::Table(&[
            row("setting", Rule::Word("ExposureSetting")),
            row("reason", Rule::Word("ExposureReason")),
            row("address", Rule::Named(Named::Address)),
            row("range", Rule::Named(Named::Address)),
        ]),
    ),
    // The names of the accounts stay out.
    row("guessed_codes", Rule::Count),
    row("guessed_accounts", Rule::Count),
    row("tokens_resting_soon", Rule::Count),
    row("listener_devices", Rule::Table(LISTENER_DEVICES)),
    row("local_root", Rule::Table(LOCAL_ROOT)),
    row("query_log", Rule::Word("QueryLogHealth")),
    row(
        "secrets",
        Rule::Table(&[
            row("name", Rule::Word("UnreadableSecret")),
            row("reason", Rule::Word("SecretHealthReason")),
        ]),
    ),
    row(
        "sign_in",
        Rule::Table(&[row("reason", Rule::Word("SignInReason"))]),
    ),
    row("telemetry", Rule::Table(TELEMETRY)),
    row("tokens_ending_soon", Rule::Number),
    row(
        "transfer_identity",
        Rule::Table(&[
            row("state", Rule::Word("TransferIdentityHealthState")),
            row("reason", Rule::Out),
        ]),
    ),
    row(
        "tsig_keys",
        Rule::Table(&[row("reason", Rule::Word("TsigKeysReason"))]),
    ),
];

const BLOCKING: &[Row] = &[
    row("ok", Rule::Flag),
    row("sources", Rule::Number),
    row("serving", Rule::Number),
    row(
        "empty",
        Rule::Table(&[
            row("id", Rule::Named(Named::List)),
            row("state", Rule::Word("AttemptState")),
            row("unreached", Rule::Word("UnreachedKind")),
            PROBLEM,
        ]),
    ),
];

const DNSSEC: &[Row] = &[
    row("ok", Rule::Flag),
    row(
        "signatures_stripped",
        Rule::WordOr("upstreams", Named::Suffix),
    ),
    row("no_answer", Rule::WordOr("upstreams", Named::Suffix)),
    row(
        "negative_trust_anchors",
        Rule::Table(&[
            row("suffix", Rule::Named(Named::Suffix)),
            row("state", Rule::Word("NegativeTrustAnchorState")),
            row("until", Rule::Set),
            row("note", Rule::Out),
        ]),
    ),
    row(
        "anchors",
        Rule::Table(&[
            row("ok", Rule::Flag),
            row("trusted", Rule::Number),
            row(
                "pending",
                Rule::Table(&[row("tag", Rule::Number), row("trusted_from", Rule::Number)]),
            ),
            row("last_success", Rule::Number),
            row("stale_at", Rule::Number),
            row("damaged", Rule::Flag),
            row("deleted", Rule::Flag),
            PROBLEM,
        ]),
    ),
];

const DISCOVERY: &[Row] = &[
    row("ok", Rule::Flag),
    row("name", Rule::Named(Named::Host)),
    row("sets", Rule::Named(Named::Address)),
    row("local_answer", Rule::Named(Named::Address)),
    row("problems", Rule::Count),
    row(
        "certificate",
        Rule::Table(&[
            row("valid_for_name", Rule::Flag),
            row(
                "addresses",
                Rule::Table(&[
                    row("address", Rule::Named(Named::Address)),
                    row("upgrade", Rule::Word("DiscoveryUpgradeKind")),
                ]),
            ),
            row(
                "answered",
                Rule::Table(&[
                    row("address", Rule::Named(Named::Address)),
                    row("answers", Rule::Flag),
                ]),
            ),
        ]),
    ),
];

const CATALOGS: &[Row] = &[
    ZONE,
    row("state", Rule::Word("CatalogHealthState")),
    row("frees_at", Rule::Number),
    row(
        "held",
        Rule::Table(&[
            row("adds", Rule::Number),
            row("changes", Rule::Number),
            row("members", Rule::Number),
            row("removes", Rule::Number),
            row("reason", Rule::OneOf(&["removals", "changed-elsewhere"])),
        ]),
    ),
    WORDS,
];

const EXPIRY: &[Row] = &[
    row("checked_at", Rule::Number),
    row("gate", Rule::Word("GateWord")),
    row(
        "clock",
        Rule::Table(&[
            row("state", Rule::Word("ZoneClockState")),
            row("ends", Rule::Word("HoldEndWord")),
            row("unwritten", Rule::Word("UnwrittenStep")),
            row("way_out", Rule::Out),
        ]),
    ),
    row(
        "zones",
        Rule::Table(&[
            ZONE,
            row("blocked", Rule::Word("BlockedReason")),
            row("retry_at", Rule::Number),
        ]),
    ),
];

const SOCKETS: Row = row(
    "sockets",
    Rule::Table(&[row("tcp", Rule::Number), row("udp", Rule::Number)]),
);

const LISTENER_DEVICES: &[Row] = &[
    row("setting", Rule::Word("ListenSetting")),
    row("listener", Rule::Named(Named::Address)),
    row("restart", Rule::Named(Named::Address)),
    SOCKETS,
    row(
        "states",
        Rule::Table(&[
            row("state", Rule::Word("ListenerDeviceState")),
            row("index", Rule::Named(Named::Scope)),
            row("named", Rule::Named(Named::Scope)),
            row("name", Rule::Named(Named::Device)),
            SOCKETS,
        ]),
    ),
];

const LOCAL_ROOT: &[Row] = &[
    ZONE,
    row(
        "not_in_use",
        Rule::Table(&[
            row("reason", Rule::Word("LocalRootReason")),
            row("since", Rule::Number),
            WORDS,
        ]),
    ),
    row(
        "serial_old",
        Rule::Table(&[
            row("days", Rule::Number),
            row("serial", Rule::Number),
            WORDS,
        ]),
    ),
];

const TELEMETRY: &[Row] = &[
    row(
        "requested",
        Rule::Table(&[
            row("storage", Rule::Word("TelemetryStorage")),
            row("memory_mib", Rule::Number),
        ]),
    ),
    row(
        "effective",
        Rule::Table(&[
            row("storage", Rule::Word("TelemetryStorage")),
            row("memory_mib", Rule::Number),
            row("directory", Rule::Out),
        ]),
    ),
    row(
        "off",
        Rule::Table(&[
            row("reason", Rule::Word("OffReason")),
            row(
                "unfit",
                Rule::Table(&[
                    row("days", Rule::Number),
                    row("days_that_fit", Rule::Number),
                    row("room_needed_mib", Rule::Number),
                ]),
            ),
            PROBLEM,
        ]),
    ),
    row(
        "full",
        Rule::Table(&[row("reason", Rule::Word("FullReason")), PROBLEM]),
    ),
    row(
        "emptied",
        Rule::Table(&[row("reason", Rule::Word("EmptiedReason")), PROBLEM]),
    ),
    row(
        "unmeasured",
        Rule::Table(&[row("call", Rule::Out), PROBLEM]),
    ),
    row(
        "old_copy",
        Rule::Table(&[
            row("state", Rule::Word("OldCopyState")),
            row("storage", Rule::Word("TelemetryStorage")),
            row("bytes", Rule::Number),
            row("files", Rule::Number),
            row("boot_unknown", Rule::Flag),
            row("directory", Rule::Out),
            PROBLEM,
        ]),
    ),
    row(
        "damaged",
        Rule::Table(&[
            row("kind", Rule::Word("DamageKind")),
            row("place", Rule::Number),
            row(
                "range",
                Rule::Table(&[row("from", Rule::Number), row("to", Rule::Number)]),
            ),
            row("rows", Rule::Number),
            row("path", Rule::Out),
        ]),
    ),
    row(
        "damaged_more",
        Rule::Table(&[row("count", Rule::Number), row("may_repeat", Rule::Flag)]),
    ),
    row(
        "set_aside",
        Rule::Table(&[
            row("reason", Rule::Word("AsideReason")),
            row("path", Rule::Out),
            row("new_name", Rule::Out),
            PROBLEM,
        ]),
    ),
    row(
        "set_aside_room",
        Rule::Table(&[
            row("state", Rule::Word("AsideRoomState")),
            row("bound", Rule::Number),
            row("busy", Rule::Flag),
            row("charged", Rule::Number),
            row("deleted", Rule::Count),
            row("failed", Rule::Count),
            row("held", Rule::Number),
            row("left", Rule::Number),
            PROBLEM,
        ]),
    ),
    row(
        "uncounted",
        Rule::Table(&[
            row("bound", Rule::Word("UncountedBound")),
            row("from", Rule::Number),
            row("through", Rule::Number),
            row("questions", Rule::Number),
        ]),
    ),
    row(
        "retention",
        Rule::Table(&[
            row("bound", Rule::Word("RetentionBound")),
            row("oldest", Rule::Number),
        ]),
    ),
    row(
        "lists_owed",
        Rule::Table(&[
            row("days", Rule::Number),
            row("first_day", Rule::Number),
            row("held", Rule::Flag),
        ]),
    ),
    row("lag", Rule::Number),
    row("writes_behind", Rule::Number),
    row("writes_stopped", NOTED),
    row("rollups_from", Rule::Set),
    row("rollups_stopped", NOTED),
    row("rollups_waits", NOTED),
    row("redaction_restarts", Rule::Number),
    row("redaction_stopped", NOTED),
    row("redaction_waits", NOTED),
];

/// The most entries of one list that go out.
const MAX_ENTRIES: usize = 256;

/// The fields of `object` that `rows` names, each by its rule, and `unlisted` with the count of the
/// others. A fact whose words stay out goes out as an empty object.
pub(super) fn shared(rows: &[Row], object: &Value, stand_ins: &mut StandIns) -> Value {
    let Value::Object(fields) = object else {
        return Value::from("other");
    };
    let mut shown = Map::new();
    for Row { key, rule } in rows {
        // A field that is null says the same as one that is not there.
        let value = fields.get(*key).filter(|value| !value.is_null());
        if let Some(value) = value.and_then(|value| field(*rule, value, stand_ins)) {
            shown.insert((*key).to_owned(), value);
        }
    }
    let unlisted = fields
        .keys()
        .filter(|key| !rows.iter().any(|row| row.key == key.as_str()))
        .count();
    if unlisted > 0 {
        shown.insert(String::from("unlisted"), unlisted.into());
    }
    shown.into()
}

/// One field by `rule`, or `None` where the rule keeps it out.
fn field(rule: Rule, value: &Value, stand_ins: &mut StandIns) -> Option<Value> {
    match (rule, value) {
        (Rule::Out, _) => None,
        (Rule::Set, _) => Some("set".into()),
        (Rule::Count, Value::Array(entries)) => Some(entries.len().into()),
        (_, Value::Array(entries)) => {
            let mut shown: Vec<_> = entries
                .iter()
                .take(MAX_ENTRIES)
                .map(|entry| one(rule, entry, stand_ins))
                .collect();
            if let Some(left_out) = entries.len().checked_sub(MAX_ENTRIES).filter(|&n| n > 0) {
                shown.push(serde_json::json!({"left_out": left_out}));
            }
            Some(shown.into())
        }
        (_, value) => Some(one(rule, value, stand_ins)),
    }
}

/// One value that is no list. A value that its rule does not expect gives `other`.
fn one(rule: Rule, value: &Value, stand_ins: &mut StandIns) -> Value {
    match (rule, value) {
        (Rule::Number, Value::Number(_)) | (Rule::Flag, Value::Bool(_)) => value.clone(),
        (Rule::Day, Value::Number(at)) => at
            .as_i64()
            .map_or_else(|| "other".into(), |at| day_of(at).into()),
        (Rule::Named(Named::Scope), Value::Number(number)) => {
            stand_ins.shown(Named::Scope, &number.to_string()).into()
        }
        (Rule::Table(rows), Value::Object(_)) => shared(rows, value, stand_ins),
        (Rule::Word(set), Value::String(text)) => word(set, text),
        (Rule::OneOf(words), Value::String(text)) if words.contains(&text.as_str()) => {
            value.clone()
        }
        (Rule::WordOr(word, _), Value::String(text)) if text == word => value.clone(),
        (Rule::Named(named) | Rule::WordOr(_, named), Value::String(text)) => {
            stand_ins.shown(named, text).into()
        }
        _ => "other".into(),
    }
}

/// The start of the day of the time `at`, both in seconds.
pub(super) fn day_of(at: i64) -> i64 {
    at.saturating_sub(at.rem_euclid(86_400))
}

/// `text` where the closed set `set` of the document of the API holds it, else `other`.
pub(super) fn word(set: &str, text: &str) -> Value {
    match api::reference::words(set).iter().any(|word| word == text) {
        true => text.into(),
        false => "other".into(),
    }
}
