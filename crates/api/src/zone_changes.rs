//! The routes that change the zones of an operator:
//! the creation of a primary zone from the defaults or of a stub zone, a change of its
//! `zone.toml`, and the deletion of a zone or of a stub zone.
//!
//! Each one is a command of the configuration, through the write path of every other file:
//! `If-Match` as the revision,
//! `Idempotency-Key` as the identity, and one revision for the whole change. The applier decides
//! under its lock whether the zone is frozen, and a frozen zone is a `409`.
//!
//! A request with a key is first looked up in the ledger, and a repeat of a command that the
//! ledger holds gets its first answer, whatever the zones are now. Only then does the route check
//! what it can against the view of the zones: a zone that is not there, a zone that exists, the
//! defaults. It submits, or refuses, on the revision of that view, under the lock of the applier,
//! beside the revision of `If-Match` where the request names one. Where the revision of the view
//! moved, nothing is recorded, and the route checks again, three times at most. A refusal of a
//! request without a key records nothing. A refusal of a request with a key records one failed row
//! under its command, so a retry of the key gets the same refusal.
//!
//! The caller needs the role `operator` or `admin`. The kernel's word on the socket proves an
//! operator here too, for the server's own uid and root, and a credential that arrives wins over
//! it.

use crate::guard::Needs;
use std::path::{Path as FilePath, PathBuf};
use std::sync::Arc;
use tadoru_core::Revision;
use tadoru_core::rights::{Level, Section};

use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse as _;

use crate::guard::Charge;
use crate::problem::Problem;
use crate::routes::{Step, now_seconds};
use crate::{ApiState, auth};

// The defaults are those of an authoritative zone.
/// A new zone: a primary, whose `records.zone` comes from `[zones]` of `server.toml`, a stub zone,
/// whose servers the request names or whose primaries it learns them from, a catalog zone, or a
/// secondary zone, which copies its records from its primaries.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewZone {
    /// The id of the zone, the name of its directory under `zones/`: lower-case letters, digits
    /// and hyphens, 40 at most.
    #[schema(example = "home-arpa")]
    pub id: String,
    /// The apex of the zone, an absolute name in ASCII. A label outside ASCII is written as its
    /// A-label, which starts with `xn--`.
    #[schema(example = "home.arpa")]
    pub name: String,
    /// `primary`, the default, `stub`, `catalog`, `secondary`, `local_root` or
    /// `secondary_catalog`. A catalog zone takes `id` and `name` alone, a secondary zone `id`,
    /// `name`, `primaries`, `zonemd`, `primary_key`, `primary_pins` and
    /// `primary_client_certificate` alone, a local root `id`, the name `.` and `primaries` alone,
    /// and a secondary catalog zone `id`, `name`, `primaries`, `zonemd`, `primary_key`,
    /// `primary_pins`, `primary_client_certificate`, `member_names` and `max_members` alone: those
    /// of a secondary and its own two.
    #[serde(default)]
    pub kind: NewZoneKind,
    /// The name server of the NS set of a primary, an absolute name in ASCII. Left out,
    /// `zones.name_server` of `server.toml`.
    #[serde(default)]
    #[schema(example = "ns.home.arpa")]
    pub name_server: Option<String>,
    /// The addresses of the name server of a primary, where it is inside the zone, and only then.
    /// Sixteen at most. A stub takes no `addresses`, not even an empty list.
    #[serde(default)]
    #[schema(value_type = Option<Vec<String>>, example = json!(["192.168.1.2"]))]
    pub addresses: Option<Vec<std::net::IpAddr>>,
    /// The primaries of a stub that learns its servers from them, or of a secondary zone that
    /// copies its records from them, as `primaries` of `zone.toml` takes them: an address, with a
    /// port after it or without one for 53. One to eight. A secondary zone also takes encrypted
    /// entries, every entry or none: `tls://NAME[:PORT] (ADDRESS)` or `tls://ADDRESS[:PORT]`, and
    /// the same with `quic://`, at port 853 where the entry names none. A stub takes `primaries`
    /// or `servers`, not both, a secondary zone needs `primaries`, and a primary takes neither, not
    /// even an empty list.
    #[serde(default)]
    #[schema(example = json!(["10.0.0.53"]))]
    pub primaries: Option<Vec<String>>,
    /// The servers of a static stub, which its `records.zone` keeps: the NS set of its apex, and
    /// the addresses of each server inside the zone. One to eight.
    #[serde(default)]
    pub servers: Option<Vec<NewStubServer>>,
    /// How the server moves the serial of a primary, as `serial` of its `zone.toml`. The first
    /// serial is the step of this scheme from 0. Left out, `zones.serial` of `server.toml`, and
    /// `zone.toml` names none. A stub moves no serial, so it takes no `serial`.
    #[serde(default)]
    pub serial: Option<SerialScheme>,
    /// What a copy of a secondary zone needs of its ZONEMD record to load, as `zonemd` of its
    /// `zone.toml`: `off`, `verify` or `require`. Left out, or `null`, `zones.zonemd` of
    /// `server.toml`, and `zone.toml` names none. A secondary zone alone takes it: the other kinds
    /// copy nothing.
    #[serde(default)]
    #[schema(value_type = Option<crate::zone_secondary::ZonemdPolicy>)]
    pub zonemd: Option<String>,
    /// The name of the TSIG key that a secondary zone shares with its primaries, as `primary_key`
    /// of its `zone.toml`: the name alone, never the secret, which `POST /api/tsig-keys` takes. The
    /// key signs each request to the primaries, from the first one on. A key that this server does
    /// not hold is taken with a warning, and the zone sends nothing until the server holds it. Left
    /// out, or `null`, the requests to the primaries go unsigned. A secondary zone alone takes it, a
    /// secondary catalog zone included.
    #[serde(default)]
    #[schema(value_type = Option<String>, example = "xfr.corp.example")]
    pub primary_key: Option<serde_json::Value>,
    /// The pins of the certificates of the primaries of a secondary zone over TLS or QUIC, as
    /// `primary_pins` of its `zone.toml`: 1 to 8, each the SHA-256 of a SubjectPublicKeyInfo in
    /// padded standard base64. Left out, or `null`, the certificate of a primary is checked by its
    /// chain. A secondary zone alone takes it. A value of a wrong shape is refused with fixed
    /// words that repeat no part of it.
    #[serde(default)]
    #[schema(value_type = Option<Vec<String>>)]
    pub primary_pins: Option<serde_json::Value>,
    /// Whether a secondary zone shows the client identity of this node to its primaries over TLS
    /// or QUIC, as `primary_client_certificate` of its `zone.toml`. `false` is written as `false`.
    /// Left out, or `null`, the file names none. A secondary zone alone takes it.
    #[serde(default)]
    #[schema(value_type = Option<bool>)]
    pub primary_client_certificate: Option<serde_json::Value>,
    /// The names under which a secondary catalog zone makes its members, as `member_names` of
    /// its `zone.toml`: 1 to 64 names, each once, and `"."` takes every name. Required on a
    /// secondary catalog zone, and refused on every other kind, `null` too.
    #[serde(default, deserialize_with = "sent")]
    #[schema(value_type = Option<Vec<String>>, example = json!(["partner.example"]))]
    pub member_names: Sent<Vec<String>>,
    /// The most members that a secondary catalog zone makes, as `max_members` of its
    /// `zone.toml`: 1 to 200. Left out, 50. Refused on every other kind, and `null` on any kind.
    #[serde(default, deserialize_with = "sent")]
    #[schema(value_type = Option<u32>, example = 50)]
    pub max_members: Sent<u32>,
    /// Refused on every kind, `null` too: only the sync of a secondary catalog zone writes it.
    #[serde(default, deserialize_with = "sent")]
    #[schema(ignore)]
    pub member_of: Sent<serde_json::Value>,
    /// Refused on every kind, `null` too: only the sync of a secondary catalog zone writes it.
    #[serde(default, deserialize_with = "sent")]
    #[schema(ignore)]
    pub member_label: Sent<serde_json::Value>,
    /// Refused on every kind, `null` too: only the sync of a secondary catalog zone writes it.
    #[serde(default, deserialize_with = "sent")]
    #[schema(ignore)]
    pub member_groups: Sent<serde_json::Value>,
}

/// A key of a body that a request can send as a value or as `null`, apart from a key that it
/// leaves out: each is an answer of its own.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Sent<T> {
    /// The body leaves the key out.
    #[default]
    Absent,
    /// The body sends the key as `null`.
    Null,
    /// The body sends the key with this value.
    Value(T),
}

impl<T> Sent<T> {
    /// Whether the body holds the key, as a value or as `null`.
    pub(crate) fn is_sent(&self) -> bool {
        !matches!(self, Self::Absent)
    }

    /// The same key, with a reference to its value.
    pub(crate) fn as_ref(&self) -> Sent<&T> {
        match self {
            Self::Absent => Sent::Absent,
            Self::Null => Sent::Null,
            Self::Value(value) => Sent::Value(value),
        }
    }
}

/// Read a key that the body holds into [`Sent`]: `null` is [`Sent::Null`]. A key that the body
/// leaves out takes the default, [`Sent::Absent`], and never reaches this.
fn sent<'de, D, T>(reader: D) -> Result<Sent<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    Ok(
        match <Option<T> as serde::Deserialize>::deserialize(reader)? {
            Some(value) => Sent::Value(value),
            None => Sent::Null,
        },
    )
}

/// How the server moves the serial of a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum SerialScheme {
    /// The old serial plus 1. The first serial is 1.
    Increment,
    /// The Unix time in seconds, where it is ahead of the old serial.
    UnixTime,
    /// `YYYYMMDD00` for the day in UTC, where it is ahead of the old serial.
    Date,
}

impl From<SerialScheme> for zone::SerialScheme {
    fn from(scheme: SerialScheme) -> Self {
        match scheme {
            SerialScheme::Increment => Self::Increment,
            SerialScheme::UnixTime => Self::UnixTime,
            SerialScheme::Date => Self::Date,
        }
    }
}

/// What kind of zone `POST /api/zones` makes, or a convert of a zone turns it into.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum NewZoneKind {
    /// A zone whose records this server holds.
    #[default]
    Primary,
    /// A zone of another server, whose servers the walk starts at.
    Stub,
    /// A catalog zone (RFC 9432). The server builds its records from the zones that name it, and
    /// other servers transfer it to learn the list. Only `POST /api/zones` makes one: a convert
    /// refuses it.
    Catalog,
    /// A zone whose records this server copies from its primaries by zone transfer. `POST
    /// /api/zones` makes one, and a convert makes one of a primary or a stub.
    Secondary,
    /// The local root: a copy of the root zone that the walk of this server reads in place of the
    /// root servers. Its name is `.`, and it takes `primaries` alone, 1 to 16, or none for the
    /// built-in list. Only `POST /api/zones` makes one: a convert refuses it.
    #[serde(rename = "local_root")]
    LocalRoot,
    /// A secondary catalog zone (RFC 9432): a secondary whose records are a catalog zone of another
    /// server, from which this server makes its members. Only `POST /api/zones` makes one, with
    /// `primaries` and `member_names`: a convert refuses it.
    #[serde(rename = "secondary_catalog")]
    SecondaryCatalog,
}

/// One server of a new static stub.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewStubServer {
    /// The name of the server, as the NS set names it: an absolute name in ASCII, with an A-label
    /// for a label outside ASCII. It is never read under the apex, so `dc1` is the name `dc1.`
    /// and not a server of the zone.
    #[schema(example = "dc1.corp.example")]
    pub name: String,
    /// Its addresses, where it is inside the zone, and only then. Eight at most.
    #[serde(default)]
    #[schema(value_type = Vec<String>, example = json!(["10.0.0.53"]))]
    pub addresses: Vec<std::net::IpAddr>,
}

/// Make a zone in one revision. A primary gets its `zone.toml` and a `records.zone` of the
/// defaults, with the SOA, the NS set of one name server and the addresses of that server where it
/// is inside the zone. With `serial`, its `zone.toml` names that scheme, and its first serial is
/// the step of the scheme from 0. A stub with `servers` gets its `zone.toml` and a `records.zone`
/// of those servers. A stub with `primaries` gets its `zone.toml` alone, and learns its servers
/// from them. A catalog zone gets its `zone.toml` alone, and the server builds its records from
/// the zones that name it. A secondary zone gets its `zone.toml` alone, with its primaries, and
/// its `zonemd` and its `primary_key` where the request names them. It holds no copy until the first
/// transfer from them, which `primary_key` signs.
/// The local root gets its `zone.toml` alone, with the name `.` and its `primaries` where the request
/// names them, and the walk reads its copy once a transfer of the root loads.
/// A secondary catalog zone gets its `zone.toml` alone, with its primaries, its `member_names`, and
/// its `max_members`, `zonemd` and `primary_key` where the request names them. `primary_key` signs
/// the transfer of its own copy. Its sync makes its members once its first copy loads.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones`, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/zones",
    tag = "zones",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = NewZone,
        description = "The zone to make. A key this route does not know is refused",
        example = json!({"id": "home-arpa", "name": "home.arpa", "name_server": "ns.home.arpa", "addresses": ["192.168.1.2"], "serial": "date"}),
    ),
    responses(
        (status = 200, body = crate::routes::Applied, description = "Made, with the revision it became. A repeat of a request with its key gets this answer of its first try", example = json!({"revision": 7, "command": "api:9f31c0a7de54b18e2b7ac641", "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body that is not JSON, or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A zone of this id exists, the local root included (`zone-exists`, with `setting` `id`), a revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), or a change already refused. A request with a key keeps its first refusal, the 404, 409 and 422 of the checks of this route included, so it goes again with a new key, or with none"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A value of the body does not read (`unreadable-body`), with its place in `setting`, such as `addresses[1]` for the second address, `servers[0].addresses[1]`, or `max_members`. A key that this route does not know, a key that is missing and a key sent twice are refused with the same type and no `setting`, and the place never holds text of the request. Or the body names no zone this server can make (`invalid-zone`), with the key of the body in `setting`: an `id` that is not an id (`setting` `id`), a name that does not read or is not in ASCII (`name`, or `name_server`, or `servers[2].name` for the third server of a stub), a list past its bound, a key of a primary on a stub, `serial` included, or of a stub on a primary (an empty list counts as a key), or a stub with both `primaries` and `servers`, with neither, or with an empty one. A catalog zone takes `id`, `name` and `kind` alone, so any other key is refused, an empty list included, with the key in `setting`. A secondary zone takes `id`, `name`, `kind`, one to eight `primaries`, `zonemd`, `primary_key`, `primary_pins` and `primary_client_certificate`, so a key of another kind or a wrong count of primaries is refused, with the key in `setting`. The local root takes `id`, the name `.`, `kind` and one to sixteen `primaries`, or none for the built-in list: a key of another kind, `zonemd` included, or an empty list is refused with the key in `setting`. A `name` that is not `.` with `kind` `local_root`, and the name `.` with another kind, are refused with `setting` `name`. `zonemd` on a zone of another kind, or a `zonemd` that is not `off`, `verify` or `require`, is refused with `setting` `zonemd`. A secondary catalog zone takes `id`, `name`, `kind`, one to eight `primaries`, `zonemd`, `primary_key`, `primary_pins`, `primary_client_certificate`, one to 64 `member_names` and `max_members`: those of a secondary and its own two. Its `primaries` over TLS or QUIC take its copy over TLS or QUIC, with its `primary_pins` and `primary_client_certificate`. So a key of another kind, no `member_names`, an empty list, or `max_members` as `null` is refused, with the key in `setting`. `member_names` and `max_members` on another kind, `null` too, are refused with the key in `setting`. `member_of`, `member_label` and `member_groups`, which only the sync of a secondary catalog zone writes, are refused on every kind, `null` too, with the key in `setting`. `primary_key`, `primary_pins` and `primary_client_certificate` on another kind than a secondary zone or a secondary catalog zone are refused with the key in `setting`. A `primary_key` that is no name of a TSIG key is refused (`invalid-configuration`, `setting` `primary_key`), as `PATCH /api/zones/{id}` refuses it. A value of one of these three keys of a wrong shape, such as a pin that is no string, is refused (`invalid-configuration`) at its place, such as `primary_pins[1]`, with fixed words that repeat no part of it, before any key of the request is recorded. Where the text of the body names `primary_pins`, `client_certificate` or `transfer`, every refusal of this route has fixed words that repeat no part of the body, with its status and its type. Or the defaults write no zone for it (`new-zone`, with `setting` `name_server` for a missing or unusable name server, `addresses` for an address that is missing, outside the zone, given twice or past 16, and `name` for an RNAME past 255 bytes), or the configuration with the zone would not be valid (`invalid-configuration`), such as a primary that is no address, addresses given for a name server outside the zone, or a second local root (`setting` `kind`)."),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, other changes landed each time this one was checked (`configuration-moving`), the change did not settle inside the write timeout, the server is stopping, or too many changes wait (`too-many-changes`). Or the request ran out of time with nothing of it recorded (`out-of-time`), which is safe to send again, or the ledger did not answer for its key in time (`ledger-unread`), so send it again with the same key"),
    ),
)]
pub async fn create(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // The identity and the payload are made of the body, so each task that holds them keeps its
    // charge until it ends, also past the answer.
    let charge = charge.map(|axum::Extension(charge)| charge);
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::Zones),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    // A value of a wrong shape is refused before the identity is made, with the fixed words of
    // the walk.
    let asked: NewZone = match crate::problem::placed_json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };
    for (key, value) in [
        ("primary_key", &asked.primary_key),
        ("primary_pins", &asked.primary_pins),
        (
            "primary_client_certificate",
            &asked.primary_client_certificate,
        ),
    ] {
        let wrong = value.as_ref().and_then(|value| match key {
            "primary_key" => {
                (!value.is_string()).then(|| (String::from(key), crate::pin_shape::KEY_NAME))
            }
            key => crate::pin_shape::wrong_shape(key, value),
        });
        if let Some((place, sentence)) = wrong {
            let problem = Problem {
                file: None,
                ..Problem::invalid(&settings::ConfigError::invalid(
                    FilePath::new(settings::zones::META),
                    &place,
                    sentence,
                ))
            };
            return problem.into_response();
        }
    }
    let identity = new_zone_identity(&asked);
    let deadline = tokio::time::Instant::now() + crate::WRITE_TIMEOUT;
    for _ in 0..ATTEMPTS {
        if let Some(answer) = repeated(
            &state,
            &headers,
            &identity,
            &caller,
            deadline,
            crate::routes::Warned::Listed,
        )
        .await
        {
            return answer;
        }
        let Some(view) = state.config.zones().zone_view() else {
            return unpublished();
        };
        let base = view.snapshot.revision;
        // The words of a refusal of the defaults can hold a value of `server.toml`. The ledger keeps them.
        let hide = !caller.covers(Needs::view(Section::Resolver));
        let now = std::time::SystemTime::now();
        let step = match new_zone(&asked, &view.snapshot, (now, hide)) {
            Err(problem) => {
                // Only the words of the defaults: every other refusal keeps the ones of its answer,
                // which can be fixed for the row too.
                let full = || {
                    let full = new_zone(&asked, &view.snapshot, (now, false)).err()?;
                    (full.detail != problem.detail).then_some(full.detail)
                };
                let refusal = crate::routes::Refused {
                    reason: hide.then(full).flatten(),
                    identity: &identity,
                    summary: None,
                    caller: &caller,
                    problem,
                    base: base.value(),
                    deadline,
                    keep: charge.clone(),
                    warned: crate::routes::Warned::Listed,
                };
                crate::routes::refuse_keyed_as(&state, &headers, refusal).await
            }
            Ok(payload) => {
                let change = crate::routes::Change {
                    payload,
                    identity: Some(&identity),
                    caller: &caller,
                    turned_off: Vec::new(),
                    refine: |error| match error {
                        config::CommandError::Exists(inner) => Some(Problem {
                            setting: Some(String::from("id")),
                            ..zone_exists(&zone_of(&inner.file))
                        }),
                        _ => None,
                    },
                    base: Some(base.value()),
                    deadline: Some(deadline),
                    keep: charge.clone(),
                    warned: crate::routes::Warned::Listed,
                };
                crate::routes::change_on(&state, &headers, change).await
            }
        };
        if let Step::Answer(answer) = step {
            return answer;
        }
    }
    crate::routes::moving().into_response()
}

/// How many times a route checks the zones and submits, where each time another revision landed
/// between its check and its submit.
pub(crate) const ATTEMPTS: usize = 3;

/// The answer before the applier published its first view of the zones.
pub(crate) fn unpublished() -> axum::response::Response {
    Problem::unavailable("the state of the zones is not published yet").into_response()
}

/// The payload of the zone that `asked` makes, checked against `snapshot`, the revision that it
/// will be applied on, or the refusal: the bound of the addresses, an id, a name or a name server
/// that does not read, an id that a zone or a stub holds, and a refusal of the defaults of that
/// revision. The first serial of a primary is the step of its scheme from 0 at `now`.
///
/// Where `hide` is true, a refusal says nothing of the values of those defaults.
fn new_zone(
    asked: &NewZone,
    snapshot: &settings::Snapshot,
    (now, hide): (std::time::SystemTime, bool),
) -> Result<config::Payload, Problem> {
    let unusable = |detail: String| {
        Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-zone",
            "That is not a zone this server can make",
            detail,
        )
    };
    // The kind first, from which keys are there, so each refusal speaks of the kind asked for.
    // Each refusal of the body names its key in `setting`, on every kind.
    // The keys that the sync of a secondary catalog zone writes in each member first, on every
    // kind and as `null` too: no request makes a member.
    for (key, sent) in [
        ("member_of", asked.member_of.is_sent()),
        ("member_label", asked.member_label.is_sent()),
        ("member_groups", asked.member_groups.is_sent()),
    ] {
        if sent {
            return Err(Problem {
                setting: Some(key.to_owned()),
                ..unusable(format!(
                    "{key} is a key that the sync of a secondary catalog zone writes in each member \
                     that it makes, so no request makes a zone with it. Leave the key out"
                ))
            });
        }
    }
    let made = KindKeys::of_new(asked).made().map_err(|refusal| Problem {
        setting: Some(refusal.key.to_owned()),
        ..unusable(refusal.words)
    })?;
    // `zonemd` next, a key of a secondary alone, named in `setting` on every kind.
    let zonemd = zonemd_of(made, asked.zonemd.as_deref()).map_err(|words| Problem {
        setting: Some(String::from("zonemd")),
        ..unusable(words)
    })?;
    // The three keys that say how a secondary asks its primaries, named in `setting` on every other
    // kind.
    if let Some(key) = channel_refused(made, asked) {
        return Err(Problem {
            setting: Some(key.to_owned()),
            ..unusable(format!(
                "{key} is a key of a secondary zone. Leave the key out"
            ))
        });
    }
    // Then the bounds of the lists of that kind, before anything reads them. Too many addresses
    // of a primary are a refusal of the defaults here, as they were before the convert.
    match bound_of(made) {
        Some(Bound::Addresses(count)) => {
            return Err(named_by_key(
                &settings::zone_defaults::NewZoneError::TooManyAddresses { count },
            ));
        }
        Some(bound) => {
            return Err(Problem {
                setting: Some(bound.key().to_owned()),
                ..unusable(bound.words())
            });
        }
        None => {}
    }
    let named = |key: &str, problem: Problem| Problem {
        setting: Some(key.to_owned()),
        ..problem
    };
    let id = zone::ZoneId::new(&asked.id).map_err(|why| {
        named(
            "id",
            unusable(format!("{:?} is not the id of a zone: {why}", asked.id)),
        )
    })?;
    // The local root is the name `.` alone, as `zone.toml` judges it, named in `setting`. Before
    // the read of the name, so a name that does not read is this refusal too.
    if asked.kind == NewZoneKind::LocalRoot && asked.name != "." {
        return Err(Problem {
            setting: Some(String::from("name")),
            ..unusable(String::from(
                "a local root is a copy of the root zone, so its name is \".\"",
            ))
        });
    }
    let apex = name_of("", &asked.name).map_err(|words| named("name", unusable(words)))?;
    // The name `.` is the local root alone.
    if asked.kind != NewZoneKind::LocalRoot && apex.is_root() {
        return Err(Problem {
            setting: Some(String::from("name")),
            ..unusable(String::from(
                "name is the root. A zone for the root answers every name, so nothing would be \
                 resolved. Name the zone you serve, such as home.arpa",
            ))
        });
    }
    let name_server = match asked.name_server.as_deref() {
        None => None,
        Some(text) => Some(
            name_of("the name server ", text)
                .map_err(|words| named("name_server", unusable(words)))?,
        ),
    };
    // A zone of this id: a primary, a stub or the local root. A race with another writer is
    // decided under the lock, where the file exists.
    if held_id(snapshot, &id) {
        return Err(named("id", zone_exists(id.as_str())));
    }
    let directory = FilePath::new(zone_store::zones::DIR).join(id.as_str());
    let file = |name: &str, content: String| config::Payload::CreateFile {
        path: directory.join(name),
        content,
    };
    let files = match made {
        Made::Primary { addresses } => {
            let records = snapshot
                .server
                .zone_defaults()
                .new_zone_text(
                    &apex,
                    name_server.as_ref(),
                    addresses,
                    asked.serial.map(Into::into),
                    now,
                )
                .map_err(
                    |error| match hide && error.reads_defaults(name_server.is_some()) {
                        true => defaults_withheld(),
                        false => named_by_key(&error),
                    },
                )?;
            vec![
                file(
                    settings::zones::META,
                    meta_text(&asked.name, "primary", asked.serial),
                ),
                file(settings::zones::RECORDS, records),
            ]
        }
        // The applier checks each primary as `zone.toml` takes it, with the whole configuration.
        Made::Learned(primaries) => vec![file(
            settings::zones::META,
            format!(
                "{}primaries = {}\n",
                meta_text(&asked.name, "stub", None),
                toml_edit::Value::from(toml_edit::Array::from_iter(primaries.iter()))
            ),
        )],
        Made::Static(servers) => {
            // The name of each server first, so a refusal names the place of its entry.
            for (at, server) in servers.iter().enumerate() {
                name_of("the server ", &server.name)
                    .map_err(|words| named(&format!("servers[{at}].name"), unusable(words)))?;
            }
            vec![
                file(settings::zones::META, meta_text(&asked.name, "stub", None)),
                file(
                    settings::zones::RECORDS,
                    static_records(snapshot, &apex, servers).map_err(unusable)?,
                ),
            ]
        }
        // The applier checks the name of a catalog zone and builds its records.
        Made::Catalog => vec![file(
            settings::zones::META,
            meta_text(&asked.name, "catalog", None),
        )],
        // The applier checks each source as `zone.toml` takes it, a second local root, and
        // whether this build serves the kind.
        Made::LocalRoot(primaries) => vec![file(
            settings::zones::META,
            match primaries {
                Some(primaries) => format!(
                    "{}primaries = {}\n",
                    meta_text(&asked.name, "local_root", None),
                    toml_edit::Value::from(toml_edit::Array::from_iter(primaries.iter()))
                ),
                None => meta_text(&asked.name, "local_root", None),
            },
        )],
        // The applier checks each primary as `zone.toml` takes it, and whether this build serves
        // the kind.
        Made::Secondary(primaries) => vec![file(
            settings::zones::META,
            format!(
                "{}primaries = {}\n{}{}",
                meta_text(&asked.name, "secondary", None),
                toml_edit::Value::from(toml_edit::Array::from_iter(primaries.iter())),
                channel_lines(asked),
                zonemd.map_or_else(String::new, |policy| format!(
                    "zonemd = \"{}\"\n",
                    policy.as_str()
                )),
            ),
        )],
        // The applier checks each primary, each name and the bound as `zone.toml` takes them.
        Made::SecondaryCatalog {
            primaries,
            member_names,
            max_members,
        } => vec![file(
            settings::zones::META,
            format!(
                "{}primaries = {}\n{}member_names = {}\n{}{}",
                meta_text(&asked.name, settings::zones::SECONDARY_CATALOG, None),
                toml_edit::Value::from(toml_edit::Array::from_iter(primaries.iter())),
                channel_lines(asked),
                toml_edit::Value::from(toml_edit::Array::from_iter(member_names.iter())),
                max_members.map_or_else(String::new, |max| format!("max_members = {max}\n")),
                zonemd.map_or_else(String::new, |policy| format!(
                    "zonemd = \"{}\"\n",
                    policy.as_str()
                )),
            ),
        )],
    };
    Ok(config::Payload::Batch(files))
}

/// The refusal of the defaults for `error`, with the key of the body that it is about in
/// `setting`. Only `POST /api/zones` names it: the import and the convert of a zone share
/// [`new_zone_refused`], and their bodies have other keys.
fn named_by_key(error: &settings::zone_defaults::NewZoneError) -> Problem {
    use settings::zone_defaults::NewZoneError as Error;
    let key = match error {
        Error::TooManyAddresses { .. }
        | Error::NoAddress { .. }
        | Error::AddressOutside { .. }
        | Error::AddressTwice { .. } => "addresses",
        Error::NotAHost { .. } | Error::NoNameServer => "name_server",
        // The RNAME is the `responsible` of `[zones]` on the apex, so a long apex makes it too
        // long. The words say both.
        Error::LongRname { .. } => "name",
    };
    Problem {
        setting: Some(key.to_owned()),
        ..new_zone_refused(error)
    }
}

/// The pins of `asked`, each a string once the walk of its shape passed, or `None` where the body
/// leaves the key out or sends `null`.
fn sent_pins(asked: &NewZone) -> Option<Vec<&str>> {
    let pins = asked.primary_pins.as_ref()?.as_array()?;
    Some(pins.iter().filter_map(serde_json::Value::as_str).collect())
}

/// The `primary_client_certificate` of `asked`, or `None` where the body leaves it out or sends
/// `null`.
fn sent_flag(asked: &NewZone) -> Option<bool> {
    asked.primary_client_certificate.as_ref()?.as_bool()
}

/// The `primary_key` of `asked`, a string once its shape passed, or `None` where the body leaves it
/// out or sends `null`.
fn sent_key(asked: &NewZone) -> Option<&str> {
    asked.primary_key.as_ref()?.as_str()
}

/// The lines of the `zone.toml` of a secondary for the keys that say how it asks its primaries:
/// `primary_key`, `primary_pins` and `primary_client_certificate`, each where `asked` sends it.
/// The applier checks the values as `zone.toml` takes them.
fn channel_lines(asked: &NewZone) -> String {
    let mut lines = String::new();
    if let Some(key) = sent_key(asked) {
        lines.push_str(&format!("primary_key = {}\n", toml_edit::Value::from(key)));
    }
    if let Some(pins) = sent_pins(asked) {
        lines.push_str(&format!(
            "primary_pins = {}\n",
            toml_edit::Value::from(toml_edit::Array::from_iter(pins))
        ));
    }
    if let Some(flag) = sent_flag(asked) {
        lines.push_str(&format!("primary_client_certificate = {flag}\n"));
    }
    lines
}

/// The key of [`channel_lines`] that `asked` sends for a zone that `made` makes, where that zone is
/// neither a secondary nor a secondary catalog zone, so it takes none of them. `None` where it
/// takes them or the body sends none.
fn channel_refused(made: Made<'_>, asked: &NewZone) -> Option<&'static str> {
    let key = match (sent_key(asked), sent_pins(asked), sent_flag(asked)) {
        (Some(_), ..) => "primary_key",
        (None, Some(_), _) => "primary_pins",
        (None, None, Some(_)) => "primary_client_certificate",
        (None, None, None) => return None,
    };
    (!matches!(made, Made::Secondary(_) | Made::SecondaryCatalog { .. })).then_some(key)
}

/// The `zonemd` of a new zone that `made` makes, where `word`, the `zonemd` of the request, names
/// one, or the words of its refusal: a key on a zone of a kind that copies nothing, or a word that
/// is not one of the values.
fn zonemd_of(
    made: Made<'_>,
    word: Option<&str>,
) -> Result<Option<settings::zones::ZonemdPolicy>, String> {
    let Some(word) = word else {
        return Ok(None);
    };
    let kind = match made {
        Made::Secondary(_) | Made::SecondaryCatalog { .. } => {
            return settings::zones::ZonemdPolicy::parse(word)
                .map(Some)
                .ok_or_else(|| {
                    format!(
                        "zonemd is {word:?}, and the values are {}",
                        settings::zones::ZonemdPolicy::WORDS.join(", ")
                    )
                });
        }
        Made::LocalRoot(_) => {
            return Err(String::from(
                "a local root always verifies ZONEMD, so it takes no zonemd. Leave the key out",
            ));
        }
        Made::Primary { .. } => "a primary zone",
        Made::Learned(_) | Made::Static(_) => "a stub zone",
        Made::Catalog => "a catalog zone",
    };
    Err(format!(
        "zonemd is a key of a secondary zone, and {kind} takes no copy, so it has no ZONEMD to \
         check. Leave the key out, or set \"kind\": \"secondary\""
    ))
}

/// The `records.zone` of a static stub of `apex` with `servers`, from the defaults of `snapshot`:
/// the NS set of the apex, and the addresses of each server. Or why a server is no name.
pub(crate) fn static_records(
    snapshot: &settings::Snapshot,
    apex: &dns_proto::Name<'_>,
    servers: &[NewStubServer],
) -> Result<String, String> {
    let defaults = snapshot.server.zone_defaults();
    let ttl = defaults.default_ttl();
    // The NS set at `ns_ttl` where `[zones]` names one, and else at `$TTL`, as before the key. The
    // addresses keep `default_ttl`.
    let ns = defaults
        .ns_ttl()
        .map_or_else(String::new, |ttl| format!(" {ttl}"));
    let mut records = format!("$TTL {ttl}\n");
    for server in servers {
        let name = name_of("the server ", &server.name)?;
        records.push_str(&format!("{apex}{ns} IN NS {name}\n"));
        for address in &server.addresses {
            let rtype = if address.is_ipv4() { "A" } else { "AAAA" };
            records.push_str(&format!("{name} IN {rtype} {address}\n"));
        }
    }
    Ok(records)
}

/// The name of `text`, absolute, or why it is none, its words after `what`. A name outside ASCII
/// is refused rather than written as its octets: a label outside ASCII is an A-label in the DNS,
/// and this server does not convert one.
pub(crate) fn name_of(what: &str, text: &str) -> Result<dns_proto::Name<'static>, String> {
    if !text.is_ascii() {
        return Err(format!(
            "{what}{text:?} holds a character outside ASCII. Write each label outside ASCII as \
             its A-label, which starts with xn--"
        ));
    }
    dns_proto::Name::from_text(text).ok_or_else(|| format!("{what}{text:?} is not a domain name"))
}

/// Which zone a request makes, from the keys it holds, with the lists of its kind.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Made<'a> {
    /// A primary, from the defaults, with the addresses of its name server.
    Primary { addresses: &'a [std::net::IpAddr] },
    /// A stub that learns its servers from these primaries.
    Learned(&'a [String]),
    /// A stub whose `records.zone` keeps these servers.
    Static(&'a [NewStubServer]),
    /// A catalog zone, whose `zone.toml` alone the request writes.
    Catalog,
    /// A secondary zone that copies its records from these primaries, whose `zone.toml` alone the
    /// request writes.
    Secondary(&'a [String]),
    /// The local root, which copies the root zone from these sources, or from the built-in list
    /// where the request names none, and whose `zone.toml` alone the request writes.
    LocalRoot(Option<&'a [String]>),
    /// A secondary catalog zone that copies its catalog from `primaries` and makes its members
    /// under `member_names`, at most `max_members` where the request names it, whose `zone.toml`
    /// alone the request writes.
    SecondaryCatalog {
        primaries: &'a [String],
        member_names: &'a [String],
        max_members: Option<u32>,
    },
}

/// The keys of a body that say what kind of zone it makes, for `POST /api/zones` and for a
/// convert. Each body fills it by hand: `#[serde(flatten)]` does not work with
/// `deny_unknown_fields`. A key is `Some` where the body holds it, an empty list included.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KindKeys<'a> {
    pub(crate) kind: NewZoneKind,
    pub(crate) name_server: Option<&'a str>,
    pub(crate) addresses: Option<&'a [std::net::IpAddr]>,
    pub(crate) primaries: Option<&'a [String]>,
    pub(crate) servers: Option<&'a [NewStubServer]>,
    pub(crate) serial: Option<SerialScheme>,
    /// The keys of a secondary catalog zone, which a convert never holds.
    pub(crate) member_names: Sent<&'a Vec<String>>,
    pub(crate) max_members: Sent<&'a u32>,
}

impl<'a> KindKeys<'a> {
    /// The keys of `asked`.
    fn of_new(asked: &'a NewZone) -> Self {
        Self {
            kind: asked.kind,
            name_server: asked.name_server.as_deref(),
            addresses: asked.addresses.as_deref(),
            primaries: asked.primaries.as_deref(),
            servers: asked.servers.as_deref(),
            serial: asked.serial,
            member_names: asked.member_names.as_ref(),
            max_members: asked.max_members.as_ref(),
        }
    }

    /// The zone that these keys make, or why they make none. A key counts where it is there, an
    /// empty list included: a key of a stub on a primary, a key of a primary on a stub, a stub with
    /// both `primaries` and `servers` or with neither, and an empty list of a stub. Each refusal
    /// names its key: of keys of another kind, the first that is there in the order of the fields
    /// of this struct; `primaries` where both lists are there, and `kind` where neither is. A
    /// secondary zone takes `primaries` alone, one at least, so it names a key of another kind
    /// first, then `primaries` where they are not there or hold no address.
    pub(crate) fn made(&self) -> Result<Made<'a>, KindRefusal> {
        let refused = |key: &'static str, words: &str| {
            Err(KindRefusal {
                key,
                words: words.to_owned(),
            })
        };
        let stub_key = match (self.primaries, self.servers) {
            (Some(_), _) => Some("primaries"),
            (None, Some(_)) => Some("servers"),
            (None, None) => None,
        };
        let primary_key = match (self.name_server, self.addresses) {
            (Some(_), _) => Some("name_server"),
            (None, Some(_)) => Some("addresses"),
            (None, None) => None,
        };
        // The first key in the order of the fields: name_server, addresses, primaries, servers,
        // serial.
        let catalog_key = primary_key
            .or(stub_key)
            .or(self.serial.is_some().then_some("serial"));
        // The keys of a secondary catalog zone on another kind, `null` too, named whatever the
        // kind: they are new, so no refusal of before keeps its words.
        let consumer_key = match (self.member_names.is_sent(), self.max_members.is_sent()) {
            (true, _) => Some("member_names"),
            (false, true) => Some("max_members"),
            (false, false) => None,
        };
        if let Some(key) = consumer_key.filter(|_| self.kind != NewZoneKind::SecondaryCatalog) {
            return refused(
                key,
                &format!(
                    "{key} is a key of a secondary catalog zone, and this zone is {}. Leave the \
                     key out, or set \"kind\": \"secondary_catalog\"",
                    match self.kind {
                        NewZoneKind::Primary => "a primary",
                        NewZoneKind::Stub => "a stub",
                        NewZoneKind::Catalog => "a catalog zone",
                        NewZoneKind::Secondary | NewZoneKind::SecondaryCatalog =>
                            "a secondary zone",
                        NewZoneKind::LocalRoot => "the local root",
                    }
                ),
            );
        }
        match (self.kind, stub_key, primary_key) {
            (NewZoneKind::LocalRoot, ..) => {
                let other = primary_key
                    .or(self.servers.is_some().then_some("servers"))
                    .or(self.serial.is_some().then_some("serial"));
                match (other, self.primaries) {
                    (Some(key), _) => refused(
                        key,
                        &format!(
                            "{key} is a key of a primary or a stub, and a local root takes id, the \
                             name \".\" and primaries alone. Leave the key out"
                        ),
                    ),
                    (None, Some([])) => refused(
                        "primaries",
                        "its primaries hold no address. Name one to sixteen, or leave the key \
                         out to take the built-in list",
                    ),
                    (None, primaries) => Ok(Made::LocalRoot(primaries)),
                }
            }
            (NewZoneKind::SecondaryCatalog, ..) => {
                let other = primary_key
                    .or(self.servers.is_some().then_some("servers"))
                    .or(self.serial.is_some().then_some("serial"));
                match (other, self.primaries, self.member_names, self.max_members) {
                    (Some(key), ..) => refused(
                        key,
                        &format!(
                            "{key} is a key of a primary or a stub, and a secondary catalog zone \
                             takes id, name, primaries, member_names, max_members and zonemd \
                             alone. Leave the key out"
                        ),
                    ),
                    (None, None, ..) => refused(
                        "primaries",
                        "it names no primaries, and a secondary catalog zone needs one to eight: \
                         the servers that it copies its catalog from",
                    ),
                    (None, Some([]), ..) => refused(
                        "primaries",
                        "its primaries hold no address, and a secondary catalog zone needs one",
                    ),
                    (None, Some(_), Sent::Absent | Sent::Null, _) => refused(
                        "member_names",
                        "it names no member_names, and a secondary catalog zone needs 1 to 64 \
                         names: it makes a member only at or below one of them",
                    ),
                    (None, Some(_), Sent::Value(names), _) if names.is_empty() => refused(
                        "member_names",
                        "its member_names hold no name, and a secondary catalog zone needs one",
                    ),
                    (None, Some(_), _, Sent::Null) => refused(
                        "max_members",
                        "max_members is null. Leave it out for 50, or name 1 to 200",
                    ),
                    (None, Some(primaries), Sent::Value(names), max) => {
                        Ok(Made::SecondaryCatalog {
                            primaries,
                            member_names: names,
                            max_members: match max {
                                Sent::Value(max) => Some(*max),
                                Sent::Absent | Sent::Null => None,
                            },
                        })
                    }
                }
            }
            (NewZoneKind::Catalog, ..) => match catalog_key {
                Some(key) => refused(
                    key,
                    &format!(
                        "{key} is a key of a primary or a stub, and a catalog zone takes id and \
                         name alone: the server builds its records from the zones that name it. \
                         Leave the key out"
                    ),
                ),
                None => Ok(Made::Catalog),
            },
            (NewZoneKind::Secondary, ..) => {
                let other = primary_key
                    .or(self.servers.is_some().then_some("servers"))
                    .or(self.serial.is_some().then_some("serial"));
                match (other, self.primaries) {
                    (Some(key), _) => refused(
                        key,
                        &format!(
                            "{key} is a key of a primary or a stub, and a secondary zone takes id, \
                             name, primaries and zonemd alone. Leave the key out"
                        ),
                    ),
                    (None, None) => refused(
                        "primaries",
                        "it names no primaries, and a secondary zone needs one to eight: the \
                         servers that it copies its records from",
                    ),
                    (None, Some([])) => refused(
                        "primaries",
                        "its primaries hold no address, and a secondary zone needs one",
                    ),
                    (None, Some(primaries)) => Ok(Made::Secondary(primaries)),
                }
            }
            (NewZoneKind::Primary, Some(key), _) => refused(
                key,
                "it names primaries or servers, the keys of a stub, and the zone is a primary. \
                 Set \"kind\": \"stub\", or leave them out",
            ),
            (NewZoneKind::Primary, None, _) => Ok(Made::Primary {
                addresses: self.addresses.unwrap_or_default(),
            }),
            (NewZoneKind::Stub, _, Some(key)) => refused(
                key,
                "it names name_server or addresses, the keys of a primary, and the zone is a \
                 stub. Write the servers of the stub in servers, or its primaries in primaries",
            ),
            (NewZoneKind::Stub, _, None) if self.serial.is_some() => refused(
                "serial",
                "it names serial, a key of a primary, and a stub moves no serial. Leave it out",
            ),
            (NewZoneKind::Stub, _, None) => match (self.primaries, self.servers) {
                (Some([]), None) => refused(
                    "primaries",
                    "its primaries hold no address, and a stub that learns its servers needs one",
                ),
                (None, Some([])) => refused(
                    "servers",
                    "its servers hold no server, and a static stub needs one",
                ),
                (Some(primaries), None) => Ok(Made::Learned(primaries)),
                (None, Some(servers)) => Ok(Made::Static(servers)),
                (Some(_), Some(_)) => refused(
                    "primaries",
                    "it names both primaries and servers, and a stub either learns its servers \
                     from its primaries or keeps them in records.zone",
                ),
                (None, None) => refused(
                    "kind",
                    "it names no primaries and no servers, and a stub needs one of them: the \
                     primaries to learn its servers from, or the servers to keep",
                ),
            },
        }
    }
}

/// Why the keys of a body make no zone of their kind: the key that the refusal is about, as
/// `setting` of a convert and of `POST /api/zones` of a catalog zone names it, and the words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KindRefusal {
    pub(crate) key: &'static str,
    pub(crate) words: String,
}

/// A list of a zone that passes its bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Bound {
    /// This many addresses of the name server of a primary, past
    /// [`settings::zone_defaults::MAX_ADDRESSES`].
    Addresses(usize),
    /// This many primaries of a stub, or of a secondary zone where `secondary` is set, past
    /// [`settings::Server::MAX_DESTINATIONS`].
    Primaries { count: usize, secondary: bool },
    /// This many servers of a stub, past [`zone::MAX_STUB_SERVERS`].
    Servers(usize),
    /// This many sources of a local root, past [`settings::zones::MAX_SOURCES`].
    Sources(usize),
    /// The server `name` of a stub with `count` addresses, past [`zone::MAX_STUB_ADDRESSES`].
    ServerAddresses { name: String, count: usize },
}

impl Bound {
    /// The key of the list, as `setting` of a convert names it.
    pub(crate) fn key(&self) -> &'static str {
        match self {
            Self::Addresses(_) => "addresses",
            Self::Primaries { .. } | Self::Sources(_) => "primaries",
            Self::Servers(_) | Self::ServerAddresses { .. } => "servers",
        }
    }

    /// The words of the refusal.
    pub(crate) fn words(&self) -> String {
        match self {
            Self::Addresses(count) => {
                settings::zone_defaults::NewZoneError::TooManyAddresses { count: *count }
                    .to_string()
            }
            Self::Primaries { count, secondary } => format!(
                "it names {count} primaries, and a {} holds {}",
                match secondary {
                    true => "secondary zone",
                    false => "stub",
                },
                settings::Server::MAX_DESTINATIONS
            ),
            Self::Servers(count) => format!(
                "it names {count} servers, and a stub holds {}",
                zone::MAX_STUB_SERVERS
            ),
            Self::Sources(count) => format!(
                "it names {count} primaries, and a local root holds {}",
                settings::zones::MAX_SOURCES
            ),
            Self::ServerAddresses { name, count } => format!(
                "the server {name:?} has {count} addresses, and a server of a stub has {}",
                zone::MAX_STUB_ADDRESSES
            ),
        }
    }
}

/// The first list of `made` that passes its bound, or `None`. It runs before anything reads the
/// lists, the text of the defaults included.
pub(crate) fn bound_of(made: Made<'_>) -> Option<Bound> {
    match made {
        Made::Primary { addresses } if addresses.len() > settings::zone_defaults::MAX_ADDRESSES => {
            Some(Bound::Addresses(addresses.len()))
        }
        Made::Learned(primaries) if primaries.len() > settings::Server::MAX_DESTINATIONS => {
            Some(Bound::Primaries {
                count: primaries.len(),
                secondary: false,
            })
        }
        Made::Secondary(primaries) | Made::SecondaryCatalog { primaries, .. }
            if primaries.len() > settings::Server::MAX_DESTINATIONS =>
        {
            Some(Bound::Primaries {
                count: primaries.len(),
                secondary: true,
            })
        }
        Made::LocalRoot(Some(primaries)) if primaries.len() > settings::zones::MAX_SOURCES => {
            Some(Bound::Sources(primaries.len()))
        }
        Made::Static(servers) if servers.len() > zone::MAX_STUB_SERVERS => {
            Some(Bound::Servers(servers.len()))
        }
        Made::Static(servers) => servers
            .iter()
            .find(|server| server.addresses.len() > zone::MAX_STUB_ADDRESSES)
            .map(|server| Bound::ServerAddresses {
                name: server.name.clone(),
                count: server.addresses.len(),
            }),
        Made::Primary { .. }
        | Made::Learned(_)
        | Made::Catalog
        | Made::Secondary(_)
        | Made::LocalRoot(_)
        | Made::SecondaryCatalog { .. } => None,
    }
}

/// The `zone.toml` of a new zone of kind `kind` at `name`, the text of the request as one TOML
/// string, so no text of the request becomes a key of the file, and `serial` where the request
/// names a scheme.
fn meta_text(name: &str, kind: &str, serial: Option<SerialScheme>) -> String {
    let mut text = format!(
        "name = {}\nkind = \"{kind}\"\n",
        toml_edit::Value::from(name)
    );
    if let Some(scheme) = serial {
        text.push_str(&format!(
            "serial = \"{}\"\n",
            settings::zone_defaults::serial_word(scheme.into())
        ));
    }
    text
}

/// What names the command of a new zone: the request in a canonical text with a form number,
/// each field on its own line with its length first, rather than the text of the defaults. The
/// serial of the defaults can come from the clock, and the same request with its key must be the
/// same command. Each text is the text of the request, so a request that does not read has a
/// command too, under which its refusal is recorded. Each address is in its standard form.
///
/// A request of a primary with none of the keys of a stub keeps form 2, the text it had before
/// stubs, so a key sent before an upgrade names the same command after it. A request with
/// `serial` takes form 4, which is form 3 with the scheme on a line of its own at the end. A
/// request with `zonemd` takes form 5, which is form 3 with the scheme where there is one, then
/// the word of `zonemd` on a line of its own at the end. A request with any of `member_names`,
/// `max_members`, `member_of`, `member_label` and `member_groups`, as a value or `null`, on any
/// kind, takes form 6, which is form 5 with a line for each of the five keys at the end, so a key
/// sent as `null` and a key left out are two commands. Every other request takes form 3, which
/// holds every key that is there, an empty list included, whatever the kind. So a valid and an
/// invalid request under one key are never one command, and a request of the build before
/// `serial` or `zonemd` keeps its command. Review found a primary with `primaries` named as the
/// primary without them.
///
/// A request that sends `primary_pins` or `primary_client_certificate` as a value, on any kind,
/// takes form 7: each line of form 6 in both of its states, then a line for the count of the pins
/// and one for each pin in the order of the body, then a line for the flag. Its shape is checked
/// before, so a request with `null` for both keys keeps its form of before.
///
/// A request that sends `primary_key` as a value, on any kind, takes form 8: each line of form 7 in
/// both of its states, then a line for the key.
pub(crate) fn new_zone_identity(asked: &NewZone) -> config::Payload {
    fn field(text: &mut String, key: &str, value: &str) {
        text.push_str(&format!("{key} {} {value}\n", value.len()));
    }
    fn count(text: &mut String, key: &str, list: Option<usize>) {
        match list {
            Some(length) => text.push_str(&format!("{key} {length}\n")),
            None => text.push_str(&format!("no {key}\n")),
        }
    }
    // Any key of a secondary catalog zone, `null` too, on any kind, takes form 6: form 5 with a
    // line for each of the five keys at the end.
    let consumer = asked.member_names.is_sent()
        || asked.max_members.is_sent()
        || asked.member_of.is_sent()
        || asked.member_label.is_sent()
        || asked.member_groups.is_sent();
    let key = sent_key(asked);
    // Form 8 holds each line of form 7.
    let pinned = key.is_some() || sent_pins(asked).is_some() || sent_flag(asked).is_some();
    let legacy = asked.kind == NewZoneKind::Primary
        && asked.primaries.is_none()
        && asked.servers.is_none()
        && asked.serial.is_none()
        && asked.zonemd.is_none()
        && !consumer
        && !pinned;
    let mut text = String::from(match (legacy, consumer, asked.serial, &asked.zonemd) {
        _ if key.is_some() => "tadoru new zone, form 8\n",
        _ if pinned => "tadoru new zone, form 7\n",
        (true, ..) => "tadoru new zone, form 2\n",
        (false, true, ..) => "tadoru new zone, form 6\n",
        (false, false, _, Some(_)) => "tadoru new zone, form 5\n",
        (false, false, None, None) => "tadoru new zone, form 3\n",
        (false, false, Some(_), None) => "tadoru new zone, form 4\n",
    });
    if !legacy {
        text.push_str(match asked.kind {
            NewZoneKind::Primary => "kind primary\n",
            NewZoneKind::Stub => "kind stub\n",
            NewZoneKind::Catalog => "kind catalog\n",
            NewZoneKind::Secondary => "kind secondary\n",
            NewZoneKind::LocalRoot => "kind local_root\n",
            NewZoneKind::SecondaryCatalog => "kind secondary_catalog\n",
        });
    }
    field(&mut text, "id", &asked.id);
    field(&mut text, "name", &asked.name);
    match asked.name_server.as_deref() {
        Some(server) => field(&mut text, "name_server", server),
        None => text.push_str("no name_server\n"),
    }
    if !legacy {
        count(
            &mut text,
            "addresses",
            asked.addresses.as_ref().map(Vec::len),
        );
    }
    for address in asked.addresses.iter().flatten() {
        field(&mut text, "address", &address.to_string());
    }
    if !legacy {
        count(
            &mut text,
            "primaries",
            asked.primaries.as_ref().map(Vec::len),
        );
        for primary in asked.primaries.iter().flatten() {
            field(&mut text, "primary", primary);
        }
        count(&mut text, "servers", asked.servers.as_ref().map(Vec::len));
        for server in asked.servers.iter().flatten() {
            field(&mut text, "server", &server.name);
            count(&mut text, "server_addresses", Some(server.addresses.len()));
            for address in &server.addresses {
                field(&mut text, "server_address", &address.to_string());
            }
        }
    }
    match asked.serial {
        Some(scheme) => field(
            &mut text,
            "serial",
            settings::zone_defaults::serial_word(scheme.into()),
        ),
        None if pinned => text.push_str("no serial\n"),
        None => {}
    }
    match asked.zonemd.as_deref() {
        Some(word) => field(&mut text, "zonemd", word),
        None if pinned => text.push_str("no zonemd\n"),
        None => {}
    }
    if consumer || pinned {
        match &asked.member_names {
            Sent::Absent => text.push_str("no member_names\n"),
            Sent::Null => text.push_str("member_names null\n"),
            Sent::Value(names) => {
                count(&mut text, "member_names", Some(names.len()));
                for name in names {
                    field(&mut text, "member_name", name);
                }
            }
        }
        match asked.max_members {
            Sent::Absent => text.push_str("no max_members\n"),
            Sent::Null => text.push_str("max_members null\n"),
            Sent::Value(max) => field(&mut text, "max_members", &max.to_string()),
        }
        for (key, sent) in [
            ("member_of", &asked.member_of),
            ("member_label", &asked.member_label),
            ("member_groups", &asked.member_groups),
        ] {
            match sent {
                Sent::Absent => text.push_str(&format!("no {key}\n")),
                Sent::Null => text.push_str(&format!("{key} null\n")),
                Sent::Value(value) => field(&mut text, key, &value.to_string()),
            }
        }
    }
    if pinned {
        let pins = sent_pins(asked);
        count(&mut text, "primary_pins", pins.as_ref().map(Vec::len));
        for pin in pins.iter().flatten() {
            field(&mut text, "primary_pin", pin);
        }
        match sent_flag(asked) {
            Some(flag) => text.push_str(&format!("primary_client_certificate {flag}\n")),
            None => text.push_str("no primary_client_certificate\n"),
        }
    }
    if let Some(key) = key {
        field(&mut text, "primary_key", key);
    }
    config::Payload::CreateFile {
        path: PathBuf::from(zone_store::zones::DIR),
        content: text,
    }
}

/// The answer to a refusal of the defaults.
pub(crate) fn new_zone_refused(error: &settings::zone_defaults::NewZoneError) -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "new-zone",
        "The defaults write no zone for this",
        error.to_string(),
    )
}

/// The answer to a refusal of the defaults for a caller who cannot view them.
pub(crate) fn defaults_withheld() -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "new-zone",
        "The defaults write no zone for this",
        "the defaults of `[zones]`, which this account cannot view, write no zone for this request. \
         Name a name server, with its address where it is inside the zone, or ask an account that can \
         view `resolver`",
    )
}

/// The answer to a zone of id `id` that exists.
pub(crate) fn zone_exists(id: &str) -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "zone-exists",
        "A zone of this id exists",
        format!("zone {id} exists. Delete it first, or choose another id"),
    )
}

/// The id of the zone of `file`, a path under `zones/`, as text, or the path where it is none.
pub(crate) fn zone_of(file: &FilePath) -> String {
    let mut parts = file.components().rev().skip(1);
    parts
        .next()
        .and_then(|part| part.as_os_str().to_str())
        .map_or_else(|| file.display().to_string(), str::to_owned)
}

/// The first answer of the command that `identity` names under the key of the request, where the
/// request has a key and the ledger holds that command. `warned` says whether its `Applied` lists
/// the warnings: a convert reads the answer back and gives its own, so it asks for none.
pub(crate) async fn repeated(
    state: &ApiState,
    headers: &HeaderMap,
    identity: &config::Payload,
    caller: &auth::Caller,
    deadline: tokio::time::Instant,
    warned: crate::routes::Warned,
) -> Option<axum::response::Response> {
    match crate::routes::keyed_id(headers, identity, caller) {
        // The read of the ledger waits for its connection, so it waits until the deadline of the
        // route at most, as the tries do.
        Ok(Some(id)) => {
            let command = caller.command(id, None, identity.clone());
            let read = crate::routes::repeat_answer(state, caller, command, warned);
            tokio::time::timeout_at(deadline, read)
                .await
                .unwrap_or_else(|_| Some(crate::routes::ledger_unread().into_response()))
        }
        Ok(None) => None,
        Err(problem) => Some(problem.into_response()),
    }
}

/// Delete a zone: its `zone.toml`, its `records.zone` and every other file of its directory, in
/// one revision. Deleting the local root takes its copy out of the walk, and the refresh task
/// deletes the files of its copy. Its journal stays in the state root, as for a zone deleted by hand. A stub zone
/// is deleted the same way: its `zone.toml`, and its `records.zone` where it is a static stub. The
/// `stub.zone` of a learned stub goes as it goes when a stub leaves the configuration. A secondary
/// catalog zone goes with each member that it made, the zones whose `member_of` names it, in the
/// same revision. A member of one is not deleted here: the next sync of its catalog makes it again.
///
/// Role: `operator` or `admin`, or the right `delete` on `zones` or on this zone, or the server's own uid or root on the socket.
#[utoipa::path(
    delete,
    path = "/api/zones/{id}",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 200, body = crate::routes::Applied, description = "Deleted, with the revision it became. `dropped_freeze` is there where the zone was frozen and stopped, and it gives the serial of the freeze that went with the zone. A repeat of a request with its key gets this answer of its first try, without `dropped_freeze`. An account whose right is on this zone alone gets `404` for the repeat, because the zone is not there any more", example = json!({"revision": 7, "command": "api:9f31c0a7de54b18e2b7ac641", "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account lacks the right that the route needs (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator, no stub zone and no local root with this id. A zone that the account cannot view answers the same"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The zone is frozen (`zone-frozen`): thaw it first. A frozen zone that is stopped takes no thaw, so it is deleted. Zones name this catalog zone in `catalog` or `catalog_leaving` (`catalog-in-use`, with their ids in `zones`): take the key out of each first. A secondary catalog zone lists the zone (`catalog-member`): remove it at the producer of the catalog, or remove the catalog. Or a revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), or a change already refused. A request with a key keeps its first refusal, the 404, 409 and 422 of the checks of this route included, so it goes again with a new key, or with none"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The configuration without the zone would not be valid"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, reading the credential failed, or the files of the zone could not be listed, in which case nothing was submitted"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, other changes landed each time this one was checked (`configuration-moving`), the change did not settle inside the write timeout, the server is stopping, or too many changes wait (`too-many-changes`). Or the request ran out of time with nothing of it recorded (`out-of-time`), which is safe to send again, or the ledger did not answer for its key in time (`ledger-unread`), so send it again with the same key"),
    ),
)]
pub async fn delete(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::Zone(Level::Delete),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let id = match crate::zones::zone_for(&state, &caller, path, Needs::Zone(Level::Delete)) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    // The deletion of the zone, whatever files it holds: a retry of its key after the zone was
    // made again under the id answers the first deletion rather than deleting the new zone.
    let directory = FilePath::new(zone_store::zones::DIR).join(id.as_str());
    let identity = config::Payload::DeleteFile {
        path: directory.clone(),
    };
    let deadline = tokio::time::Instant::now() + crate::WRITE_TIMEOUT;
    for _ in 0..ATTEMPTS {
        if let Some(answer) = repeated(
            &state,
            &headers,
            &identity,
            &caller,
            deadline,
            crate::routes::Warned::Listed,
        )
        .await
        {
            return answer;
        }
        let Some(view) = state.config.zones().zone_view() else {
            return unpublished();
        };
        let base = view.snapshot.revision;
        #[cfg(test)]
        crate::zone_consumer::before_the_delete();
        // Again, for the view that the answers below come from.
        if let Err(problem) = caller.zone_in(&state, &view.snapshot, &id, (Level::Delete, true)) {
            return problem.into_response();
        }
        // A zone of an operator, a stub zone or the local root. A zone of this server is a 404,
        // and nothing reaches the applier for it but the refusal of a key.
        if !held_id(&view.snapshot, &id) {
            let missing = crate::zones::no_zone(&view.snapshot, &id);
            let step = crate::routes::refuse_keyed(
                &state,
                &headers,
                &identity,
                &caller,
                missing,
                base.value(),
                deadline,
            )
            .await;
            match step {
                Step::Answer(answer) => return answer,
                Step::Again => continue,
            }
        }
        // A catalog zone that zones name stays: a revision without it refuses each of them. The
        // change carries the base, so a zone that names it after this view moves the revision,
        // and the route checks again.
        let members = crate::zone_catalog::members_of(&view.snapshot, &id);
        if !members.is_empty() {
            let full = crate::zone_catalog::in_use(&id, members.clone());
            let seen = |member: &String| {
                let member = zone::ZoneId::new(member).ok();
                member.is_some_and(|member| caller.sees(&view.snapshot, &member))
            };
            let told = match members.iter().all(seen) {
                true => full.clone(),
                false => crate::zone_catalog::in_use_unnamed(&id),
            };
            let refusal = crate::routes::Refused {
                identity: &identity,
                summary: None,
                caller: &caller,
                problem: told,
                reason: Some(full.detail),
                base: base.value(),
                deadline,
                keep: None,
                warned: crate::routes::Warned::Listed,
            };
            let step = crate::routes::refuse_keyed_as(&state, &headers, refusal).await;
            match step {
                Step::Answer(answer) => return answer,
                Step::Again => continue,
            }
        }
        // A member of a secondary catalog zone stays: the next sync of its catalog makes it again.
        if let Some((catalog, full)) = crate::zone_consumer::member_refusal(&view.snapshot, &id) {
            let told = match caller.sees(&view.snapshot, &catalog) {
                true => full.clone(),
                false => crate::zone_consumer::member_refusal_unnamed(&id),
            };
            let refusal = crate::routes::Refused {
                identity: &identity,
                summary: None,
                caller: &caller,
                problem: told,
                reason: Some(full.detail),
                base: base.value(),
                deadline,
                keep: None,
                warned: crate::routes::Warned::Listed,
            };
            let step = crate::routes::refuse_keyed_as(&state, &headers, refusal).await;
            match step {
                Step::Answer(answer) => return answer,
                Step::Again => continue,
            }
        }
        // A secondary catalog zone goes with its members, the zones of this view that name it in
        // `member_of`. The change carries the base, so a sync or another change of its members
        // after this view sends the route back to read them again.
        let directories: Vec<PathBuf> = std::iter::once(directory.clone())
            .chain(
                crate::zone_consumer::made_by(&view.snapshot, &id)
                    .into_iter()
                    .map(|member| FilePath::new(zone_store::zones::DIR).join(member.as_str())),
            )
            .collect();
        // The files that the revision of the check holds, which the applier deletes only where
        // that revision still runs.
        let files: Vec<PathBuf> = match recorded_files(&state, base.value(), deadline).await {
            Ok(Ok(Some(paths))) => paths
                .into_iter()
                .filter(|path| {
                    path.parent()
                        .is_some_and(|parent| directories.iter().any(|dir| dir == parent))
                })
                .collect(),
            Ok(Ok(None)) => {
                return unlisted(&format!("revision {base} has no record that reads"));
            }
            Ok(Err(error)) => return unlisted(&caller.reason(&error)),
            Err(answer) => return answer,
        };
        let payload = config::Payload::Batch(
            files
                .into_iter()
                .map(|path| config::Payload::DeleteFile { path })
                .collect(),
        );
        // Before the change, because the freeze goes with the zone.
        let dropped = state.config.zones().freeze_that_a_deletion_drops(&id);
        let dropped = dropped.map(dns_proto::Serial::value);
        let change = crate::routes::Change {
            payload,
            identity: Some(&identity),
            caller: &caller,
            turned_off: Vec::new(),
            refine: |error| match error {
                config::CommandError::Missing(inner) => Some(Problem::not_found(format!(
                    "no zone {}",
                    zone_of(&inner.file)
                ))),
                _ => None,
            },
            base: Some(base.value()),
            deadline: Some(deadline),
            keep: None,
            warned: crate::routes::Warned::Deleted(dropped),
        };
        if let Step::Answer(answer) = crate::routes::change_on(&state, &headers, change).await {
            return answer;
        }
    }
    crate::routes::moving().into_response()
}

/// Whether `snapshot` holds `id` as a zone of an operator, a stub zone or the local root: an id
/// that a new zone cannot take.
pub(crate) fn held_id(snapshot: &settings::Snapshot, id: &zone::ZoneId) -> bool {
    operator_zone(snapshot, id)
        || stub_zone(snapshot, id)
        || crate::zone_local_root::is_local_root(snapshot, id)
}

/// Whether `snapshot` holds `id` as a stub zone.
pub(crate) fn stub_zone(snapshot: &settings::Snapshot, id: &zone::ZoneId) -> bool {
    snapshot.stubs.iter().any(|stub| stub.id() == id)
}

/// Whether `snapshot` holds `id` as a zone of an operator.
pub(crate) fn operator_zone(snapshot: &settings::Snapshot, id: &zone::ZoneId) -> bool {
    snapshot
        .zones
        .iter()
        .any(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
}

/// Every file that the record of revision `base` holds, read on a blocking thread by `deadline`,
/// as the ledger answers: `None` where no record of `base` reads. A read that runs out of time, or
/// whose task ends without an answer, is its own answer.
pub(crate) async fn recorded_files(
    state: &ApiState,
    base: u64,
    deadline: tokio::time::Instant,
) -> Result<Result<Option<Vec<PathBuf>>, config::CommandError>, axum::response::Response> {
    let config = std::sync::Arc::clone(&state.config);
    let listing = tokio::task::spawn_blocking(move || config.recorded_files(Revision::new(base)));
    match tokio::time::timeout_at(deadline, listing).await {
        Ok(Ok(listed)) => Ok(listed),
        Ok(Err(error)) => Err(unlisted(&crate::problem::ended(&error).to_string())),
        Err(_) => Err(crate::routes::out_of_time().into_response()),
    }
}

/// The answer where the files of a zone cannot be listed: a 500, and nothing is submitted. A
/// guess at the files could delete less than the zone.
pub(crate) fn unlisted(why: &str) -> axum::response::Response {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage",
        "The files of the zone could not be listed",
        format!(
            "the record of the running revision does not say which files the zone holds: {why}"
        ),
    )
    .into_response()
}

/// Change settings of the `zone.toml` of a zone, one at a time. Anything left out is left alone.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones`, or the server's own uid or root on the socket.
#[utoipa::path(
    patch,
    path = "/api/zones/{id}",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409. A change that weakens how a secondary asks its primaries needs a strong tag here, and with no header, `*` or weak tags alone it is refused with 428 before the check of the tag. A 409 of a stale tag is kept under the key, so send the change again with the tag of a new read and a new key"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = Object,
        description = "The settings of `zone.toml` to change, such as `enabled` and `default_ttl`. A key of a table goes by its dotted name, and a key sent as `null` is taken out of the file, so its default applies. `name` and `kind`, however the key spells them, are refused, also as `null`: a zone with another apex is another zone, so delete it and make it again, and `POST /api/zones/{id}/convert` changes the kind. `transfer.allow` takes the rules of zone transfers as a list of objects, each with `from`, `key` or `client_certificate`, one of them at least, such as `{\"from\": [...]}`, `{\"key\": [...]}` or a rule of pins alone, `{\"client_certificate\": [...]}`, and `encrypted` beside them to ask for TLS or QUIC, written as `[[transfer.allow]]` blocks: `[]` keeps a `[transfer]` table with no rule, which closes the zone, and `null` takes the table out, so the zone takes the rules of `[zones]`. The table `transfer` is not sent by its own name. A primary zone takes the rules of updates the same way: `update.allow` as a list of objects in the shape of `allow` of `update` in `GET /api/zones/{id}`, each with `names` and `types`, `from`, `key` or both, and `udp` where it is set, each key named once, written as `[[update.allow]]` blocks. A list that checks to the rules of the file is no change, and without an `idempotency-key` it spends no revision. `[]` and `null` take the blocks out, and an `[update]` header with nothing else under it goes with them, so the zone takes no update. `update.aging.no_refresh_interval` and `update.aging.refresh_interval` each take a time, such as `\"7d\"`, and `null` takes the key out, so the interval of 7 days applies. `update.aging` sent as `null` takes the table out whole. A zone with `[update.aging]` takes no update with no rule, so `[]` or `null` of `update.allow` alone is refused there with 422 and `setting` `update.allow`: send `{\"update.allow\": [], \"update.aging\": null}` to close it in one revision. A rule that the check refuses names its place, such as `update.allow[0].from`. The table `update` is not sent by its own name. A body that names one member twice in one object, or two names of one setting such as `update.allow` and `'update'.allow`, is refused with 400. A stub zone takes the keys of a stub, such as `enabled`, `primaries`, `dnssec` and `rebind_protection`. A setting of a primary that the file of a stub would then hold is refused with 422, `transfer.allow` as a list or `[]` among them. A catalog zone takes `enabled`, `query_from`, `notify`, `notify_key` and `transfer.allow`. A secondary zone takes `enabled`, `primaries`, `notify_from`, `primary_key`, `min_refresh`, `max_refresh`, `min_retry`, `max_retry`, `zonemd`, `query_from`, `notify`, `notify_key` and `transfer.allow`. A secondary zone over TLS or QUIC also takes `primary_pins` and `primary_client_certificate`, and `null` takes each out of the file. The check refuses either key, `false` too, on plain primaries, so a move to plain primaries sends both as `null`, and a move to pins sends `primaries` and `primary_pins` in one `PATCH`. A value of a wrong shape of `primary_pins`, `primary_client_certificate`, `client_certificate` or `transfer.allow`, at any depth, `member` and `group` too, is refused with 422 at its place with fixed words that repeat no part of it, and nothing is recorded. Where the text of the body names `primary_pins`, `client_certificate` or `transfer`, every refusal of the body has fixed words that repeat no part of it, with its status and its type. `notify_key` names the TSIG key that signs the NOTIFY of the zone, and `null` takes it out, so the zone takes `zones.notify_key`, and a member of a secondary catalog zone first the key of its profile or of `member` of its catalog. A secondary zone also takes `primary_key`, the TSIG key of its primaries, and `null` takes it out, so its checks and its transfers go unsigned and it takes a NOTIFY signed or not. A member of a secondary catalog zone takes `primary_key` in its own file too, and `null` there takes it out of the file, so the member takes the key of its first profile or of `member` of its catalog again, or none. It never takes the catalog's own key. Its `zonemd` takes `off`, `verify` or `require`, and `null` takes it out of the file, so the zone takes `zonemd` of `[zones]`. A primary or a secondary zone names its catalog zone with `catalog`, `catalog_groups`, `catalog_leaving` and `catalog_epoch`, and the read of that catalog zone shows the change. The local root takes `enabled` and `primaries`, one to sixteen, and `primaries` sent as `null` takes the built-in list. Any other key of a local root is refused with 422 and the key in `setting`, and `member_names`, `max_members`, `member` and `group` also as `null` or `[]`. A secondary catalog zone takes the keys of a secondary zone, `primary_key` included, which signs its own copy, and `member_names` and `max_members`, and `member` and `group` whole, in the shape that `catalog` of `GET /api/zones/{id}` gives them: `member` one object, `group` a list of objects, each with its rules as `transfer` with `allow`, a list of `{\"from\": [...]}` or `{\"key\": [...]}`, and `primary_key` and `notify_key`. A table sent whole that leaves out a `primary_key`, a `notify_key`, or a `transfer` with a rule of `key`, that the same table of the file holds, is refused with 422 and the place in `setting`, such as `member.primary_key` or `group[1].transfer`, where 1 is the place of the profile in the body: send the setting with its value to keep it, or as `null` to take it out. A profile is matched by its `name`, wherever it stands in the list. A profile that the list leaves out goes, a profile sent under another `name` is a new profile with the keys that it sends, and a sent `transfer` replaces the rules whole, a rule that keeps `from` and loses `key` included. `taken_out` is no key of a table, and a body that sends it is refused with 400. `transfer` with no rule closes the transfers of a member, and a table with no `transfer` takes the rules of a later place. `null` takes the table out, and `[]` every profile. A key inside either, such as `member.query_from`, is refused (`zone-key`). A table whose layout in the file was written by hand, such as another table between a profile and its rules, is refused with `invalid-configuration`: send the whole file. A member of one takes `enabled` and the member settings, and `null` takes a member setting out of its file, so the member takes the one of its catalog again. A member whose own file writes no `primaries` takes the list of its catalog, so that list sent back as a read shows it writes nothing: the member keeps taking it, and with no `idempotency-key` the change spends no revision. A key that the file does not hold, sent as `null`, changes nothing",
        example = json!({"enabled": false, "default_ttl": 600}),
    ),
    responses(
        (status = 200, body = crate::routes::Applied, description = "Applied, with the revision it became. A repeat of a request with its key gets this answer of its first try", example = json!({"revision": 7, "command": "api:9f31c0a7de54b18e2b7ac641", "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, a body that is not a JSON object of settings, a member or a setting that the body names twice, or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account lacks the right that the route needs (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator, no stub zone and no local root with this id. A zone that the account cannot view answers the same"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The zone is frozen (`zone-frozen`): edit the files in the configuration root, then thaw it. Or a revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), or a change already refused. A request with a key keeps its first refusal, the 404, 409 and 422 of the checks of this route included, so it goes again with a new key, or with none. A `428` of a weaker channel is not kept: it records nothing, so the same key goes again with the tag of a read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 428, body = Problem, content_type = "application/problem+json", description = "The change weakens how a secondary asks its primaries, or how a later member of a secondary catalog zone would ask them by the tables of its catalog, a catalog with no member or one that is off included, from TLS or QUIC to plain DNS, or from pins to the chain of a certificate, whatever key of the body causes it, and the request names no strong entity tag (`channel-downgrade`). `If-Match` absent, `*` or weak tags alone confirm nothing. Nothing is recorded, so the same change with the same key goes again with `If-Match` of a read of the configuration. A stale tag then gets the `409`, which the key keeps, so the change goes again with a new key"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "`name` or `kind` (`zone-key`), or `member_of`, `member_label` or `member_groups`, which only the sync of a secondary catalog zone writes (`zone-key`, with the key in `setting`), a key that does not read as a key of TOML (`unreadable-key`), or a setting the server cannot use, such as a key of a primary on a stub zone or of a stub on a primary, a key of a primary or of a stub on a secondary zone, or a `zonemd` that is not `off`, `verify` or `require`. Or `record_expiry` turned on where the zone, with the changes of its journal, holds an expiry time at or before now (`expiry-past-on`), or turned off while it holds one (`expiry-held`), each with `setting` `record_expiry` and the records in `detail`. A turn on while the clock gate does not trust the clock, or over a zone stopped for its journal, is `invalid-configuration` with the same `setting`. A turn on over files whose every NS record of the apex has an expiry time is `apex-ns-expiry`, with `setting` `zones` and the file `records.zone`. A stub zone that holds the journal of a primary zone under its id takes no change of its settings, not even one that changes nothing; a stub made again under that id holds the same journal, and keeps the settings that it was made with"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, other changes landed each time this one was checked (`configuration-moving`), the change did not settle inside the write timeout, the server is stopping, or too many changes wait (`too-many-changes`). Or the request ran out of time with nothing of it recorded (`out-of-time`), which is safe to send again, or the ledger did not answer for its key in time (`ledger-unread`), so send it again with the same key"),
    ),
)]
pub async fn patch(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // The payload is made of the body, so each task that holds it keeps its charge until it ends,
    // also past the answer.
    let charge = charge.map(|axum::Extension(charge)| charge);
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::OfZone(Level::Modify),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let id = match crate::zones::zone_for(&state, &caller, path, Needs::OfZone(Level::Modify)) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    let text = match crate::problem::text_of(&body) {
        Ok(text) => text,
        Err(problem) => return problem.into_response(),
    };
    let payload = match crate::routes::settings_payload(&headers, &meta_path(&id), &text) {
        Ok(payload) => payload,
        Err(problem) => return problem.into_response(),
    };
    let deadline = tokio::time::Instant::now() + crate::WRITE_TIMEOUT;
    for _ in 0..ATTEMPTS {
        if let Some(answer) = repeated(
            &state,
            &headers,
            &payload,
            &caller,
            deadline,
            crate::routes::Warned::Listed,
        )
        .await
        {
            return answer;
        }
        #[cfg(test)]
        tests::VIEW_READS.with(|reads| reads.set(reads.get() + 1));
        let Some(view) = state.config.zones().zone_view() else {
            return unpublished();
        };
        let base = view.snapshot.revision;
        // A zone of an operator, a stub zone or the local root. The kind is the applier's to
        // judge, on the files that land under its lock, and the base sends the change back here
        // where another writer moved the revision.
        let step = match refused_in_view(&view.snapshot, &id, &payload) {
            Some(problem) => {
                let refusal = crate::routes::Refused {
                    reason: None,
                    identity: &payload,
                    summary: None,
                    caller: &caller,
                    problem,
                    base: base.value(),
                    deadline,
                    keep: charge.clone(),
                    warned: crate::routes::Warned::Listed,
                };
                crate::routes::refuse_keyed_as(&state, &headers, refusal).await
            }
            None => {
                let change = crate::routes::Change {
                    payload: payload.clone(),
                    identity: None,
                    caller: &caller,
                    turned_off: Vec::new(),
                    refine: |_| None,
                    base: Some(base.value()),
                    deadline: Some(deadline),
                    keep: charge.clone(),
                    warned: crate::routes::Warned::Listed,
                };
                crate::routes::change_on(&state, &headers, change).await
            }
        };
        if let Step::Answer(answer) = step {
            return answer;
        }
    }
    crate::routes::moving().into_response()
}

/// The `zone.toml` of zone `id`, relative to the config root: the file that `PATCH` and its check
/// change.
pub(crate) fn meta_path(id: &zone::ZoneId) -> String {
    format!(
        "{}/{}/{}",
        zone_store::zones::DIR,
        id.as_str(),
        settings::zones::META
    )
}

/// The refusal of `payload`, a change of the settings of zone `id`, that `snapshot` gives before
/// any write: a key that the server owns ([`keep_owned_keys`]) first, then an id that holds no zone
/// of an operator, no stub zone and no local root. `PATCH` and its check both judge it here, so the
/// two answer one rule.
pub(crate) fn refused_in_view(
    snapshot: &settings::Snapshot,
    id: &zone::ZoneId,
    payload: &config::Payload,
) -> Option<Problem> {
    match keep_owned_keys(snapshot, id, payload) {
        Err(problem) => Some(problem),
        Ok(()) if !held_id(snapshot, id) => Some(crate::zones::no_zone(snapshot, id)),
        Ok(()) => None,
    }
}

/// Refuse each `Set` and each `Unset` of `payload` whose key, read as the applier reads it, is
/// `name` or `kind`, or a table under either, and each key that does not read. The applier reads a
/// key as a TOML key path, so `"name"`, `'name'` and ` name` are all `name`. Review found the
/// quoted spellings past a check of the text. The keys that the sync of a secondary catalog zone
/// writes, `member_of`, `member_label` and `member_groups`, are refused on every zone of
/// `snapshot` the same way. The keys of a secondary catalog zone, `member_names`, `max_members`,
/// `member` and `group`, are refused on the local root in every form, `null` and `[]` too. Every
/// variant is named, so a new one says here whether it can reach a key.
fn keep_owned_keys(
    snapshot: &settings::Snapshot,
    id: &zone::ZoneId,
    payload: &config::Payload,
) -> Result<(), Problem> {
    fn settings<'p>(payload: &'p config::Payload, into: &mut Vec<&'p str>) {
        match payload {
            config::Payload::Set { setting, .. } | config::Payload::Unset { setting, .. } => {
                into.push(setting);
            }
            config::Payload::Batch(members) => {
                for member in members {
                    settings(member, into);
                }
            }
            // `settings_payload` makes none of them, and none names a key of `zone.toml`.
            config::Payload::ReplaceFile { .. }
            | config::Payload::CreateFile { .. }
            | config::Payload::ReplaceBytes { .. }
            | config::Payload::CreateBytes { .. }
            | config::Payload::DeleteFile { .. }
            | config::Payload::Rollback { .. }
            | config::Payload::Checkpoint { .. }
            | config::Payload::Thaw { .. }
            | config::Payload::Adopt
            | config::Payload::ZoneUpdate { .. }
            | config::Payload::AcmeRecord(_)
            | config::Payload::RecordChange(_)
            | config::Payload::SerialMove { .. }
            | config::Payload::RecordExpiry { .. } => {}
            // A convert names no key of zone.toml here: it changes the kind through a route of its
            // own, and PATCH still refuses kind.
            config::Payload::ConvertZone(_) => {}
            // The sync of a catalog zone is no request of a route.
            config::Payload::CatalogSync { .. } => {}
        }
    }
    let mut named = Vec::new();
    settings(payload, &mut named);
    for setting in named {
        let path = toml_edit::Key::parse(setting).map_err(|error| {
            Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unreadable-key",
                "That key does not read",
                format!("{setting:?} does not read as a key of zone.toml: {error}"),
            )
        })?;
        // `member` and `group` of a secondary catalog zone go whole, with their rules, so a key
        // inside either is refused: a part of a table would leave the rest of it as it was.
        // A key inside a setting of transfers over TLS shows by that setting alone, such as
        // `member.transfer`.
        if path.len() > 1
            && let Some(table @ ("member" | "group")) = path.first().map(toml_edit::Key::get)
        {
            let shown = settings::xot_input::shown_setting(setting);
            return Err(Problem {
                setting: Some(shown.to_string()),
                ..Problem::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "zone-key",
                    "PATCH does not change this setting",
                    format!(
                        "{shown} is a key inside {table}, which PATCH replaces whole with its \
                         rules. Send {table} whole, as GET /api/zones/{id} gives it in catalog"
                    ),
                )
            });
        }
        // The keys of a secondary catalog zone on the local root, in every form: `null` of a key
        // that the file does not hold and `[]` of `group` would change nothing, so the check of
        // the revision would not see them.
        if let Some(key @ ("member_names" | "max_members" | "member" | "group")) =
            path.first().map(toml_edit::Key::get)
            && crate::zone_local_root::is_local_root(snapshot, id)
        {
            return Err(Problem {
                setting: Some(key.to_owned()),
                ..Problem::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid-configuration",
                    "The configuration would not be valid",
                    format!(
                        "{key} is a key of a secondary catalog zone, and zone {id} is the local \
                         root, which takes enabled and primaries alone. Leave the key out"
                    ),
                )
            });
        }
        // No route changes an apex, so `name` keeps the way out of a new zone. A convert changes
        // the kind.
        let detail = match path.first().map(toml_edit::Key::get) {
            Some("name") => format!(
                "name decides what zone {id} is, so it does not change here. Delete the zone and \
                 make it again"
            ),
            Some("kind") => format!(
                "kind decides what zone {id} is, so PATCH does not change it. Change the kind \
                 with POST /api/zones/{id}/convert"
            ),
            Some(key @ ("member_of" | "member_label" | "member_groups")) => {
                let catalog = snapshot
                    .zones
                    .iter()
                    .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
                    .and_then(|zone| zone.overrides().consumer())
                    .map(|consumer| consumer.catalog().clone());
                let detail = match catalog {
                    Some(catalog) => format!(
                        "the catalog zone {catalog} writes this key, so PATCH does not change it. \
                         Change the member at the producer of the catalog"
                    ),
                    None => format!(
                        "only the sync of a secondary catalog zone writes {key}, in each member \
                         that it makes, so PATCH does not change it"
                    ),
                };
                return Err(Problem {
                    setting: Some(key.to_owned()),
                    ..Problem::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "zone-key",
                        "PATCH does not change this setting",
                        detail,
                    )
                });
            }
            _ => continue,
        };
        return Err(Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "zone-key",
            "PATCH does not change this setting",
            detail,
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/transfer_tests.rs"]
mod transfer_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/transfer_key_tests.rs"]
mod transfer_key_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/notify_key_tests.rs"]
mod notify_key_tests;

// The fixture of a secondary is built in a debug build alone.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/primary_key_tests.rs"]
mod primary_key_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/stub_tests.rs"]
mod stub_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/serial_tests.rs"]
mod serial_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/kind_keys_tests.rs"]
mod kind_keys_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/new_zone_setting_tests.rs"]
mod new_zone_setting_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/update_tests.rs"]
mod update_tests;

#[cfg(test)]
pub(crate) mod tests;

// The tests make a manager that takes a secondary, through a hook of `config` that a build with
// debug assertions alone holds.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/secondary_tests.rs"]
mod secondary_tests;

// The server of these tests takes a secondary through a hook of `config` that a build with debug
// assertions alone holds.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/downgrade_tests.rs"]
mod downgrade_tests;

// The tests make a manager that takes a secondary, through a hook of `config` that a build with
// debug assertions alone holds.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/zonemd_tests.rs"]
mod zonemd_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/local_root_tests.rs"]
mod local_root_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/transfer_channel_tests.rs"]
mod transfer_channel_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/transfer_plain_copy_tests.rs"]
mod transfer_plain_copy_tests;

// The server of these tests takes a secondary through a hook of `config` that a build with debug
// assertions alone holds.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/xot_tests.rs"]
mod xot_tests;

// The server of these tests takes a secondary through a hook of `config` that a build with debug
// assertions alone holds.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/member_echo_tests.rs"]
mod member_echo_tests;

// The choke point of the refusals of a settings body, on each route that takes one, through the
// server of `xot_tests`.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/xot_choke_tests.rs"]
mod xot_choke_tests;

// A secondary catalog zone whose own copy goes over TLS, through the server of `xot_tests`.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/catalog_xot_tests.rs"]
mod catalog_xot_tests;

// A value of the wrong type of each kind of setting through each settings route, through the
// server of `xot_tests`.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_changes/decode_words_tests.rs"]
mod decode_words_tests;
