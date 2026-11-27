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

use std::path::{Path as FilePath, PathBuf};
use std::sync::Arc;

use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse as _;

use crate::guard::Charge;
use crate::problem::Problem;
use crate::routes::{Step, now_seconds};
use crate::{ApiState, auth};

// The defaults are those of an authoritative zone.
/// A new zone: a primary, whose `records.zone` comes from `[zones]` of `server.toml`, or a stub
/// zone, whose servers the request names or whose primaries it learns them from.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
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
    /// `primary`, the default, or `stub`.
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
    /// The primaries of a stub that learns its servers from them, as `primaries` of `zone.toml`
    /// takes them: an address, with a port after it or without one for 53. One to eight. A stub
    /// takes `primaries` or `servers`, not both, and a primary takes neither, not even an empty
    /// list.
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
/// from them.
///
/// Role: `operator` or `admin`, or the server's own uid or root on the socket.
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
        (status = 200, body = crate::routes::Applied, description = "Made, with the revision it became. A repeat of a request with its key gets this answer of its first try", example = json!({"revision": 7, "command": "api:9f31c0a7de54b18e2b7ac641"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body that is not JSON, or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A zone of this id exists (`zone-exists`), a revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), or a change already refused. A request with a key keeps its first refusal, the 404, 409 and 422 of the checks of this route included, so it goes again with a new key, or with none"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The body names no zone this server can make (`invalid-zone`): a name that does not read or is not in ASCII, a list past its bound, a key of a primary on a stub, `serial` included, or of a stub on a primary (an empty list counts as a key), or a stub with both `primaries` and `servers`, with neither, or with an empty one. Or the defaults write no zone for it (`new-zone`), or the configuration with the zone would not be valid, such as a primary that is no address or a server outside the zone with an address"),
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
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let asked: NewZone = match crate::problem::json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };
    let identity = new_zone_identity(&asked);
    let deadline = tokio::time::Instant::now() + crate::WRITE_TIMEOUT;
    for _ in 0..ATTEMPTS {
        if let Some(answer) = repeated(&state, &headers, &identity, &caller, deadline).await {
            return answer;
        }
        let Some(view) = state.config.zone_view() else {
            return unpublished();
        };
        let base = view.snapshot.revision;
        let step = match new_zone(&asked, &view.snapshot, std::time::SystemTime::now()) {
            Err(problem) => {
                let refusal = crate::routes::Refused {
                    identity: &identity,
                    summary: None,
                    caller: &caller,
                    problem,
                    base,
                    deadline,
                    keep: charge.clone(),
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
                        config::CommandError::Exists(inner) => {
                            Some(zone_exists(&zone_of(&inner.file)))
                        }
                        _ => None,
                    },
                    base: Some(base),
                    deadline: Some(deadline),
                    keep: charge.clone(),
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
fn new_zone(
    asked: &NewZone,
    snapshot: &config::Snapshot,
    now: std::time::SystemTime,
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
    let made = KindKeys::of_new(asked)
        .made()
        .map_err(|refusal| unusable(refusal.words))?;
    // Then the bounds of the lists of that kind, before anything reads them. Too many addresses
    // of a primary are a refusal of the defaults here, as they were before the convert.
    match bound_of(made) {
        Some(Bound::Addresses(count)) => {
            return Err(new_zone_refused(
                &config::zone_defaults::NewZoneError::TooManyAddresses { count },
            ));
        }
        Some(bound) => return Err(unusable(bound.words())),
        None => {}
    }
    let id = zone::ZoneId::new(&asked.id)
        .map_err(|why| unusable(format!("{:?} is not the id of a zone: {why}", asked.id)))?;
    let apex = name_of("", &asked.name).map_err(unusable)?;
    let name_server = match asked.name_server.as_deref() {
        None => None,
        Some(text) => Some(name_of("the name server ", text).map_err(unusable)?),
    };
    // A zone of this id, a primary or a stub. A race with another writer is decided under the
    // lock, where the file exists.
    let held = snapshot
        .zones
        .iter()
        .any(|zone| zone.origin() == zone::Origin::Operator && zone.id() == &id)
        || snapshot.stubs.iter().any(|stub| stub.id() == &id);
    if held {
        return Err(zone_exists(id.as_str()));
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
                .map_err(|error| new_zone_refused(&error))?;
            vec![
                file(
                    config::zones::META,
                    meta_text(&asked.name, "primary", asked.serial),
                ),
                file(config::zones::RECORDS, records),
            ]
        }
        // The applier checks each primary as `zone.toml` takes it, with the whole configuration.
        Made::Learned(primaries) => vec![file(
            config::zones::META,
            format!(
                "{}primaries = {}\n",
                meta_text(&asked.name, "stub", None),
                toml_edit::Value::from(toml_edit::Array::from_iter(primaries.iter()))
            ),
        )],
        Made::Static(servers) => vec![
            file(config::zones::META, meta_text(&asked.name, "stub", None)),
            file(
                config::zones::RECORDS,
                static_records(snapshot, &apex, servers).map_err(unusable)?,
            ),
        ],
    };
    Ok(config::Payload::Batch(files))
}

/// The `records.zone` of a static stub of `apex` with `servers`, from the defaults of `snapshot`:
/// the NS set of the apex, and the addresses of each server. Or why a server is no name.
pub(crate) fn static_records(
    snapshot: &config::Snapshot,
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
        }
    }

    /// The zone that these keys make, or why they make none. A key counts where it is there, an
    /// empty list included: a key of a stub on a primary, a key of a primary on a stub, a stub with
    /// both `primaries` and `servers` or with neither, and an empty list of a stub. Each refusal
    /// names its key: of keys of another kind, the first that is there in the order of the fields
    /// of this struct; `primaries` where both lists are there, and `kind` where neither is.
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
        match (self.kind, stub_key, primary_key) {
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
/// `setting` of a convert names it, and the words. `POST /api/zones` answers the words alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KindRefusal {
    pub(crate) key: &'static str,
    pub(crate) words: String,
}

/// A list of a zone that passes its bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Bound {
    /// This many addresses of the name server of a primary, past
    /// [`config::zone_defaults::MAX_ADDRESSES`].
    Addresses(usize),
    /// This many primaries of a stub, past [`config::Server::MAX_DESTINATIONS`].
    Primaries(usize),
    /// This many servers of a stub, past [`zone::MAX_STUB_SERVERS`].
    Servers(usize),
    /// The server `name` of a stub with `count` addresses, past [`zone::MAX_STUB_ADDRESSES`].
    ServerAddresses { name: String, count: usize },
}

impl Bound {
    /// The key of the list, as `setting` of a convert names it.
    pub(crate) fn key(&self) -> &'static str {
        match self {
            Self::Addresses(_) => "addresses",
            Self::Primaries(_) => "primaries",
            Self::Servers(_) | Self::ServerAddresses { .. } => "servers",
        }
    }

    /// The words of the refusal.
    pub(crate) fn words(&self) -> String {
        match self {
            Self::Addresses(count) => {
                config::zone_defaults::NewZoneError::TooManyAddresses { count: *count }.to_string()
            }
            Self::Primaries(count) => format!(
                "it names {count} primaries, and a stub holds {}",
                config::Server::MAX_DESTINATIONS
            ),
            Self::Servers(count) => format!(
                "it names {count} servers, and a stub holds {}",
                zone::MAX_STUB_SERVERS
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
        Made::Primary { addresses } if addresses.len() > config::zone_defaults::MAX_ADDRESSES => {
            Some(Bound::Addresses(addresses.len()))
        }
        Made::Learned(primaries) if primaries.len() > config::Server::MAX_DESTINATIONS => {
            Some(Bound::Primaries(primaries.len()))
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
        Made::Primary { .. } | Made::Learned(_) => None,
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
            config::zone_defaults::serial_word(scheme.into())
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
/// `serial` takes form 4, which is form 3 with the scheme on a line of its own at the end. Every
/// other request takes form 3, which holds every key that is there, an empty list included,
/// whatever the kind. So a valid and an invalid request under one key are never one command, and
/// a request of the build before `serial` keeps its command. Review found a primary with
/// `primaries` named as the primary without them.
fn new_zone_identity(asked: &NewZone) -> config::Payload {
    fn field(text: &mut String, key: &str, value: &str) {
        text.push_str(&format!("{key} {} {value}\n", value.len()));
    }
    fn count(text: &mut String, key: &str, list: Option<usize>) {
        match list {
            Some(length) => text.push_str(&format!("{key} {length}\n")),
            None => text.push_str(&format!("no {key}\n")),
        }
    }
    let legacy = asked.kind == NewZoneKind::Primary
        && asked.primaries.is_none()
        && asked.servers.is_none()
        && asked.serial.is_none();
    let mut text = String::from(match (legacy, asked.serial) {
        (true, _) => "tadoru new zone, form 2\n",
        (false, None) => "tadoru new zone, form 3\n",
        (false, Some(_)) => "tadoru new zone, form 4\n",
    });
    if !legacy {
        text.push_str(match asked.kind {
            NewZoneKind::Primary => "kind primary\n",
            NewZoneKind::Stub => "kind stub\n",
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
    if let Some(scheme) = asked.serial {
        field(
            &mut text,
            "serial",
            config::zone_defaults::serial_word(scheme.into()),
        );
    }
    config::Payload::CreateFile {
        path: PathBuf::from(zone_store::zones::DIR),
        content: text,
    }
}

/// The answer to a refusal of the defaults.
pub(crate) fn new_zone_refused(error: &config::zone_defaults::NewZoneError) -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "new-zone",
        "The defaults write no zone for this",
        error.to_string(),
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
/// request has a key and the ledger holds that command.
pub(crate) async fn repeated(
    state: &ApiState,
    headers: &HeaderMap,
    identity: &config::Payload,
    caller: &auth::Caller,
    deadline: tokio::time::Instant,
) -> Option<axum::response::Response> {
    match crate::routes::keyed_id(headers, identity, caller) {
        // The read of the ledger waits for its connection, so it waits until the deadline of the
        // route at most, as the tries do.
        Ok(Some(id)) => tokio::time::timeout_at(deadline, crate::routes::repeat_answer(state, id))
            .await
            .unwrap_or_else(|_| Some(crate::routes::ledger_unread().into_response())),
        Ok(None) => None,
        Err(problem) => Some(problem.into_response()),
    }
}

/// Delete a zone: its `zone.toml`, its `records.zone` and every other file of its directory, in
/// one revision. Its journal stays in the state root, as for a zone deleted by hand. A stub zone
/// is deleted the same way: its `zone.toml`, and its `records.zone` where it is a static stub. The
/// `stub.zone` of a learned stub goes as it goes when a stub leaves the configuration.
///
/// Role: `operator` or `admin`, or the server's own uid or root on the socket.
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
        (status = 200, body = crate::routes::Applied, description = "Deleted, with the revision it became. A repeat of a request with its key gets this answer of its first try", example = json!({"revision": 7, "command": "api:9f31c0a7de54b18e2b7ac641"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator and no stub zone with this id"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The zone is frozen (`zone-frozen`): thaw it first. Or a revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), or a change already refused. A request with a key keeps its first refusal, the 404, 409 and 422 of the checks of this route included, so it goes again with a new key, or with none"),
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
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let id = match crate::zones::zone_id(path) {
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
        if let Some(answer) = repeated(&state, &headers, &identity, &caller, deadline).await {
            return answer;
        }
        let Some(view) = state.config.zone_view() else {
            return unpublished();
        };
        let base = view.snapshot.revision;
        // A zone of an operator or a stub zone. A zone of this server is a 404, and nothing
        // reaches the applier for it but the refusal of a key.
        if !operator_zone(&view.snapshot, &id) && !stub_zone(&view.snapshot, &id) {
            let missing = crate::zones::no_zone(&view.snapshot, &id);
            let step = crate::routes::refuse_keyed(
                &state, &headers, &identity, &caller, missing, base, deadline,
            )
            .await;
            match step {
                Step::Answer(answer) => return answer,
                Step::Again => continue,
            }
        }
        // The files that the revision of the check holds, which the applier deletes only where
        // that revision still runs.
        let files: Vec<PathBuf> = match recorded_files(&state, base, deadline).await {
            Ok(Ok(Some(paths))) => paths
                .into_iter()
                .filter(|path| path.parent() == Some(directory.as_path()))
                .collect(),
            Ok(Ok(None)) => {
                return unlisted(&format!("revision {base} has no record that reads"));
            }
            Ok(Err(error)) => return unlisted(&error.to_string()),
            Err(answer) => return answer,
        };
        let payload = config::Payload::Batch(
            files
                .into_iter()
                .map(|path| config::Payload::DeleteFile { path })
                .collect(),
        );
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
            base: Some(base),
            deadline: Some(deadline),
            keep: None,
        };
        if let Step::Answer(answer) = crate::routes::change_on(&state, &headers, change).await {
            return answer;
        }
    }
    crate::routes::moving().into_response()
}

/// Whether `snapshot` holds `id` as a stub zone.
pub(crate) fn stub_zone(snapshot: &config::Snapshot, id: &zone::ZoneId) -> bool {
    snapshot.stubs.iter().any(|stub| stub.id() == id)
}

/// Whether `snapshot` holds `id` as a zone of an operator.
pub(crate) fn operator_zone(snapshot: &config::Snapshot, id: &zone::ZoneId) -> bool {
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
    let listing = tokio::task::spawn_blocking(move || config.recorded_files(base));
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
/// Role: `operator` or `admin`, or the server's own uid or root on the socket.
#[utoipa::path(
    patch,
    path = "/api/zones/{id}",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = Object,
        description = "The settings of `zone.toml` to change, such as `enabled` and `default_ttl`. A key of a table goes by its dotted name, and a key sent as `null` is taken out of the file, so its default applies. `name` and `kind`, however the key spells them, are refused, also as `null`: a zone with another apex is another zone, so delete it and make it again, and `POST /api/zones/{id}/convert` changes the kind. `transfer.allow` takes the rules of zone transfers as a list of objects, each `{\"from\": [...]}`, written as `[[transfer.allow]]` blocks: `[]` keeps a `[transfer]` table with no rule, which closes the zone, and `null` takes the table out, so the zone takes the rules of `[zones]`. The table `transfer` is not sent by its own name. A stub zone takes the keys of a stub, such as `enabled`, `primaries`, `dnssec` and `rebind_protection`. A setting of a primary that the file of a stub would then hold is refused with 422, `transfer.allow` as a list or `[]` among them. A key that the file does not hold, sent as `null`, changes nothing",
        example = json!({"enabled": false, "default_ttl": 600}),
    ),
    responses(
        (status = 200, body = crate::routes::Applied, description = "Applied, with the revision it became. A repeat of a request with its key gets this answer of its first try", example = json!({"revision": 7, "command": "api:9f31c0a7de54b18e2b7ac641"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, a body that is not a JSON object of settings, or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator and no stub zone with this id"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The zone is frozen (`zone-frozen`): edit the files in the configuration root, then thaw it. Or a revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), or a change already refused. A request with a key keeps its first refusal, the 404, 409 and 422 of the checks of this route included, so it goes again with a new key, or with none"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "`name` or `kind` (`zone-key`), a key that does not read as a key of TOML (`unreadable-key`), or a setting the server cannot use, such as a key of a primary on a stub zone or of a stub on a primary. Or `record_expiry` turned on where the zone, with the changes of its journal, holds an expiry time at or before now (`expiry-past-on`), or turned off while it holds one (`expiry-held`), each with `setting` `record_expiry` and the records in `detail`. A turn on while the clock gate does not trust the clock, or over a zone stopped for its journal, is `invalid-configuration` with the same `setting`. A turn on over files whose every NS record of the apex has an expiry time is `apex-ns-expiry`, with `setting` `zones` and the file `records.zone`. A stub zone that holds the journal of a primary zone under its id takes no change of its settings, not even one that changes nothing; a stub made again under that id holds the same journal, and keeps the settings that it was made with"),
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
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let id = match crate::zones::zone_id(path) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    let text = match crate::problem::text_of(&body) {
        Ok(text) => text,
        Err(problem) => return problem.into_response(),
    };
    let file = format!(
        "{}/{}/{}",
        zone_store::zones::DIR,
        id.as_str(),
        config::zones::META
    );
    let payload = match crate::routes::settings_payload(&headers, &file, &text) {
        Ok(payload) => payload,
        Err(problem) => return problem.into_response(),
    };
    let deadline = tokio::time::Instant::now() + crate::WRITE_TIMEOUT;
    for _ in 0..ATTEMPTS {
        if let Some(answer) = repeated(&state, &headers, &payload, &caller, deadline).await {
            return answer;
        }
        #[cfg(test)]
        tests::VIEW_READS.with(|reads| reads.set(reads.get() + 1));
        let Some(view) = state.config.zone_view() else {
            return unpublished();
        };
        let base = view.snapshot.revision;
        // A zone of an operator or a stub zone. The kind is the applier's to judge, on the files
        // that land under its lock, and the base sends the change back here where another writer
        // moved the revision.
        let refusal = match keep_name_and_kind(&id, &payload) {
            Err(problem) => Some(problem),
            Ok(()) if !operator_zone(&view.snapshot, &id) && !stub_zone(&view.snapshot, &id) => {
                Some(crate::zones::no_zone(&view.snapshot, &id))
            }
            Ok(()) => None,
        };
        let step = match refusal {
            Some(problem) => {
                let refusal = crate::routes::Refused {
                    identity: &payload,
                    summary: None,
                    caller: &caller,
                    problem,
                    base,
                    deadline,
                    keep: charge.clone(),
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
                    base: Some(base),
                    deadline: Some(deadline),
                    keep: charge.clone(),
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

/// Refuse each `Set` and each `Unset` of `payload` whose key, read as the applier reads it, is
/// `name` or `kind`, or a table under either, and each key that does not read. The applier reads a
/// key as a TOML key path, so `"name"`, `'name'` and ` name` are all `name`. Review found the
/// quoted spellings past a check of the text. Every variant is named, so a new one says here
/// whether it can reach a key.
fn keep_name_and_kind(id: &zone::ZoneId, payload: &config::Payload) -> Result<(), Problem> {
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
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tadoru_core::Role;

    use crate::zones::tests::{call, four_zones_as, get};

    thread_local! {
        /// How many times `patch` read the view of the zones on this thread, so a test can tell
        /// a try again after the revision moved from a change made on its first read.
        pub(super) static VIEW_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// A request with the token of the test server, and these headers.
    pub(super) fn send(
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Request<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(Body::from(body.to_owned())).unwrap()
    }

    async fn ids(router: &Router) -> Vec<String> {
        let (status, _, body) = call(router, get("/api/zones")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: serde_json::Value = serde_json::from_str(&body).unwrap();
        rows.as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap().to_owned())
            .collect()
    }

    /// A deletion takes the zone out in one revision, a static zone and one with a journal alike,
    /// and the zone is then a 404.
    #[tokio::test]
    async fn a_deleted_zone_is_gone_in_one_revision() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        for zone in ["static-zone", "dynamic-zone"] {
            let before = manager.generations().current().unwrap().unwrap();
            let path = format!("/api/zones/{zone}");
            let (status, _, body) = call(&router, send("DELETE", &path, &[], "")).await;
            assert_eq!(status, StatusCode::OK, "{zone}: {body}");
            let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(applied["revision"], before + 1, "{zone}");
            assert!(!ids(&router).await.contains(&zone.to_owned()), "{zone}");
            let (status, _, _) = call(&router, get(&path)).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{zone}");
        }
    }

    /// A frozen zone is a 409 that names the freeze, decided under the lock of the applier, and
    /// the zone stays.
    #[tokio::test]
    async fn a_frozen_zone_is_a_conflict_and_stays() {
        let (_dir, router, _manager) = four_zones_as(Role::Operator);
        let (status, _, body) =
            call(&router, send("DELETE", "/api/zones/frozen-zone", &[], "")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["type"], "/problems/zone-frozen", "{body}");
        assert!(
            problem["detail"]
                .as_str()
                .unwrap()
                .contains("thaw it first")
        );
        assert!(ids(&router).await.contains(&String::from("frozen-zone")));
    }

    /// A zone that the revision does not hold is a 404. Without a key nothing is recorded. With a
    /// key the refusal is recorded, so the same key again is the 409 `already-refused`. A deletion
    /// sent again with its key answers with its first outcome.
    #[tokio::test]
    async fn a_missing_zone_is_a_404_and_a_repeat_answers_once() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap().unwrap();
        let rows = || manager.audit(0, 1000).unwrap().len();
        let recorded = rows();
        let (status, _, body) =
            call(&router, send("DELETE", "/api/zones/nothing-here", &[], "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(rows(), recorded);
        let keyed = [("idempotency-key", "nothing-here")];
        let (status, _, body) = call(
            &router,
            send("DELETE", "/api/zones/nothing-here", &keyed, ""),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(rows(), recorded + 1);
        let (status, _, body) = call(
            &router,
            send("DELETE", "/api/zones/nothing-here", &keyed, ""),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/already-refused"), "{body}");
        assert_eq!(rows(), recorded + 1);
        assert_eq!(manager.generations().current().unwrap(), Some(before));
        let keyed = [("idempotency-key", "delete-static")];
        let (status, _, first) = call(
            &router,
            send("DELETE", "/api/zones/static-zone", &keyed, ""),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let (status, _, again) = call(
            &router,
            send("DELETE", "/api/zones/static-zone", &keyed, ""),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{again}");
        let first: serde_json::Value = serde_json::from_str(&first).unwrap();
        let again: serde_json::Value = serde_json::from_str(&again).unwrap();
        assert_eq!(first["revision"], again["revision"]);
        assert_eq!(first["command"], again["command"]);
        assert_eq!(
            manager.generations().current().unwrap(),
            first["revision"].as_u64()
        );
    }

    /// A deletion written against a revision that moved is a 409 with the current one, and the
    /// zone stays.
    #[tokio::test]
    async fn a_stale_revision_is_a_conflict() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let current = manager.generations().current().unwrap().unwrap();
        let stale = crate::entity_tag::tag_of_for_tests(&manager, current - 1);
        let (status, _, body) = call(
            &router,
            send(
                "DELETE",
                "/api/zones/static-zone",
                &[("if-match", &stale)],
                "",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(ids(&router).await.contains(&String::from("static-zone")));
    }

    /// A viewer may not delete, a caller with no credential meets 401 whatever the path, and a
    /// path that is no id is a 400 for a writer.
    #[tokio::test]
    async fn a_deletion_needs_a_writer_before_the_path() {
        let (_dir, viewer, _manager) = four_zones_as(Role::Viewer);
        let (status, _, body) =
            call(&viewer, send("DELETE", "/api/zones/static-zone", &[], "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let anonymous = Request::builder()
            .method("DELETE")
            .uri("/api/zones/%FF")
            .body(Body::empty())
            .unwrap();
        let (status, _, body) = call(&viewer, anonymous).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        let (_dir, writer, _manager) = four_zones_as(Role::Operator);
        let (status, _, body) = call(&writer, send("DELETE", "/api/zones/%FF", &[], "")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(ids(&writer).await.contains(&String::from("static-zone")));
    }

    /// A manager whose `[zones]` names `ns1.example.net` and moves serials by `scheme`.
    pub(super) fn with_defaults(manager: &config::ConfigManager, scheme: &str) {
        let path = manager.roots().config.path.join("server.toml");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("zone-defaults").unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: std::path::PathBuf::from("server.toml"),
                        content: format!(
                            "{text}\n[zones]\nname_server = \"ns1.example.net\"\nserial = \"{scheme}\"\n"
                        ),
                    },
                },
                250,
            )
            .unwrap();
    }

    pub(super) fn post(body: &str, headers: &[(&str, &str)]) -> Request<Body> {
        let mut all = vec![("content-type", "application/json")];
        all.extend_from_slice(headers);
        send("POST", "/api/zones", &all, body)
    }

    use crate::testing::Hold;
    use std::sync::atomic::Ordering::SeqCst;

    /// Clears the hold of a held write path when the test ends, on a failure too, so no blocking
    /// task waits on it for ever.
    struct Release(std::sync::Arc<Hold>);

    impl Drop for Release {
        fn drop(&mut self) {
            self.0.held.store(false, SeqCst);
        }
    }

    /// Run the runtime until `ready` holds, a bounded number of times. The clock is paused and a
    /// blocking task stops it from moving by itself, so this waits on the fact and not on time.
    async fn until(ready: impl Fn() -> bool) {
        for _ in 0..2000 {
            if ready() {
                return;
            }
            tokio::task::yield_now().await;
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(ready(), "the state the test waits for never came");
    }

    /// A served router whose write path a test can hold, with the zone defaults set, and how many
    /// times a change entered the held check so far.
    fn holding() -> (
        tempfile::TempDir,
        Router,
        std::sync::Arc<config::ConfigManager>,
        std::sync::Arc<tokio::sync::Semaphore>,
        std::sync::Arc<Hold>,
        usize,
        query_log::Writer,
    ) {
        let hold = std::sync::Arc::new(Hold::default());
        let (dir, state, manager, _token, writer) =
            crate::testing::served_holding(Role::Operator, std::sync::Arc::clone(&hold));
        with_defaults(&manager, "increment");
        let writing = std::sync::Arc::clone(&state.writing);
        let entered = hold.entered.load(SeqCst);
        (
            dir,
            crate::testing::router(state, crate::Door::Socket),
            manager,
            writing,
            hold,
            entered,
            writer,
        )
    }

    fn spawned(
        router: &Router,
        request: Request<Body>,
    ) -> tokio::task::JoinHandle<(StatusCode, Option<String>, String)> {
        let router = router.clone();
        tokio::spawn(async move { call(&router, request).await })
    }

    /// The tries of a zone change share one deadline. A held change keeps the lock, so the first
    /// try of a second change waits behind it, and meets `Moved` when the held change lands. Its
    /// second try then meets a held write path again, and the change answers `still-writing` at
    /// `WRITE_TIMEOUT` after it began, not `WRITE_TIMEOUT` after its second try. Found by review.
    #[tokio::test(start_paused = true)]
    async fn the_tries_of_a_change_share_one_deadline() {
        let (_dir, router, manager, writing, hold, entered, _writer) = holding();
        let _release = Release(std::sync::Arc::clone(&hold));
        let before = manager.generations().current().unwrap();
        hold.held.store(true, SeqCst);

        let first = spawned(
            &router,
            post(r#"{"id": "first", "name": "first.test"}"#, &[]),
        );
        // The first change holds the lock of the applier, in the held check.
        until(|| hold.entered.load(SeqCst) == entered + 1).await;
        let start = tokio::time::Instant::now();
        let second = spawned(
            &router,
            post(r#"{"id": "second", "name": "second.test"}"#, &[]),
        );
        until(|| writing.available_permits() == crate::WRITING_AT_ONCE - 2).await;

        // 15 seconds into the second change, the first lands, and the second meets `Moved`. The
        // wait sleeps without yielding, so the second change does not start its next try before
        // the hold is back.
        tokio::time::advance(std::time::Duration::from_secs(15)).await;
        hold.held.store(false, SeqCst);
        let landed = || {
            manager.generations().current().unwrap() != before
                && writing.available_permits() == crate::WRITING_AT_ONCE
        };
        for _ in 0..2000 {
            if landed() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(landed(), "the first change never landed");
        hold.held.store(true, SeqCst);
        // The second try of the second change enters the held check.
        until(|| hold.entered.load(SeqCst) == entered + 2).await;

        tokio::time::advance(crate::WRITE_TIMEOUT - std::time::Duration::from_secs(15)).await;
        until(|| second.is_finished()).await;
        let (status, _, body) = second.await.unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains("still-writing"), "{body}");
        assert_eq!(start.elapsed(), crate::WRITE_TIMEOUT);
        until(|| first.is_finished()).await;
        let (status, _, body) = first.await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "the first change landed inside its own deadline: {body}"
        );
        hold.held.store(false, SeqCst);
        until(|| writing.available_permits() == crate::WRITING_AT_ONCE).await;
    }

    /// A keyed refusal waits for the lock of the applier, so it takes a place among the changes
    /// that wait, and it answers by its deadline. While a held change keeps the lock, seven keyed
    /// refusals fill the places, the next one is refused at once, and the seven answer that they
    /// have not settled. Once the hold goes, the held change still lands, and the refusals, whose
    /// revision it moved, record nothing: a retry of their keys is decided again. Found by review.
    #[tokio::test(start_paused = true)]
    async fn a_keyed_refusal_takes_a_place_and_answers_by_its_deadline() {
        let (_dir, router, manager, writing, hold, entered, _writer) = holding();
        let _release = Release(std::sync::Arc::clone(&hold));
        let before = manager.generations().current().unwrap();
        let rows = manager.audit(0, 1000).unwrap().len();
        hold.held.store(true, SeqCst);
        let held = spawned(
            &router,
            post(r#"{"id": "home-arpa", "name": "home.arpa"}"#, &[]),
        );
        until(|| hold.entered.load(SeqCst) == entered + 1).await;
        let refusal = |n: usize| {
            let key = format!("refusal-{n}");
            send(
                "DELETE",
                &format!("/api/zones/missing-{n}"),
                &[("idempotency-key", &key)],
                "",
            )
        };
        let waiting: Vec<_> = (0..(crate::WRITING_AT_ONCE - 1))
            .map(|n| spawned(&router, refusal(n)))
            .collect();
        until(|| writing.available_permits() == 0).await;
        let one_more = spawned(&router, refusal(99));
        until(|| one_more.is_finished()).await;
        let (status, _, body) = one_more.await.unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains("too-many-changes"), "{body}");

        tokio::time::advance(crate::WRITE_TIMEOUT).await;
        until(|| waiting.iter().all(tokio::task::JoinHandle::is_finished)).await;
        for one in waiting {
            let (status, _, body) = one.await.unwrap();
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
            assert!(body.contains("still-writing"), "{body}");
        }
        until(|| held.is_finished()).await;
        let (status, _, body) = held.await.unwrap();
        assert!(body.contains("still-writing"), "{status}: {body}");

        // The work that the answers gave up on still runs once the hold goes: the change lands,
        // and the refusals meet the revision that it made, so they record nothing.
        hold.held.store(false, SeqCst);
        until(|| writing.available_permits() == crate::WRITING_AT_ONCE).await;
        assert_ne!(manager.generations().current().unwrap(), before);
        assert_eq!(manager.audit(0, 1000).unwrap().len(), rows + 1);
    }

    /// A refusal with no key is answered once the applier decided it: with the lock held, a stale
    /// `If-Match` on a zone that is not there is not answered 404 at the deadline, but `out-of-time`,
    /// which is safe to send again. Found by review.
    #[tokio::test(start_paused = true)]
    async fn an_undecided_refusal_is_not_answered_as_one() {
        let (_dir, router, _manager, writing, hold, entered, _writer) = holding();
        let _release = Release(std::sync::Arc::clone(&hold));
        hold.held.store(true, SeqCst);
        let held = spawned(
            &router,
            post(r#"{"id": "home-arpa", "name": "home.arpa"}"#, &[]),
        );
        until(|| hold.entered.load(SeqCst) == entered + 1).await;
        let stale = spawned(
            &router,
            send("DELETE", "/api/zones/missing", &[("if-match", "\"1\"")], ""),
        );
        until(|| writing.available_permits() == crate::WRITING_AT_ONCE - 2).await;
        tokio::time::advance(crate::WRITE_TIMEOUT).await;
        until(|| stale.is_finished()).await;
        let (status, _, body) = stale.await.unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains("out-of-time"), "{body}");
        hold.held.store(false, SeqCst);
        until(|| writing.available_permits() == crate::WRITING_AT_ONCE && held.is_finished()).await;
    }

    /// A try that starts with its deadline gone is not started: it answers `out-of-time`, and
    /// records nothing, neither a revision nor a row of the ledger. Found by review.
    #[tokio::test]
    async fn a_try_with_no_time_left_records_nothing() {
        let (_dir, state, manager, _) = crate::testing::served_as(Role::Operator);
        let before = manager.generations().current().unwrap();
        let rows = manager.audit(0, 1000).unwrap().len();
        let caller = crate::auth::Caller {
            id: String::from("test"),
            name: String::from("test"),
            role: Role::Operator,
            how: crate::auth::How::Token,
        };
        let payload = config::Payload::ReplaceFile {
            path: std::path::PathBuf::from("server.toml"),
            content: String::from("max_retries = 3\n"),
        };
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("idempotency-key", "late".parse().unwrap());
        let change = crate::routes::Change {
            payload,
            identity: None,
            caller: &caller,
            turned_off: Vec::new(),
            refine: |_| None,
            base: None,
            deadline: Some(tokio::time::Instant::now()),
            keep: None,
        };
        let crate::routes::Step::Answer(answer) =
            crate::routes::change_on(&state, &headers, change).await
        else {
            panic!("a try with no time left went again");
        };
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("out-of-time"));
        assert_eq!(manager.generations().current().unwrap(), before);
        assert_eq!(manager.audit(0, 1000).unwrap().len(), rows);
    }

    /// A zone made from a name alone gets the SOA and the NS set of the defaults, in one revision
    /// with both of its files, and it is listed and served.
    #[tokio::test]
    async fn a_created_zone_gets_the_defaults_in_one_revision() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, "increment");
        let before = manager.generations().current().unwrap().unwrap();
        let (status, _, body) = call(
            &router,
            post(r#"{"id": "home-arpa", "name": "home.arpa"}"#, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(applied["revision"], before + 1);
        assert!(ids(&router).await.contains(&String::from("home-arpa")));
        let (status, _, text) = call(&router, get("/api/zones/home-arpa/export")).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert!(text.contains("ns1.example.net."), "{text}");
        assert!(
            text.contains(" NS ") || text.contains("\tNS\t") || text.contains("IN NS"),
            "{text}"
        );
        let served = manager.live().unwrap().snapshot();
        assert!(
            served
                .zones
                .iter()
                .any(|zone| zone.id().as_str() == "home-arpa")
        );
    }

    /// The refusals of the defaults are a 422 that says why: no name server in the request or in
    /// `server.toml`, and a name server inside the zone without its address. With the address, the
    /// zone holds it beside the NS set.
    #[tokio::test]
    async fn the_refusals_of_the_defaults_say_why() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let (status, _, body) = call(
            &router,
            post(r#"{"id": "home-arpa", "name": "home.arpa"}"#, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(
            body.contains("/problems/new-zone") && body.contains("zones.name_server"),
            "{body}"
        );
        let inside = r#"{"id": "home-arpa", "name": "home.arpa", "name_server": "ns.home.arpa"}"#;
        let (status, _, body) = call(&router, post(inside, &[])).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("inside the zone"), "{body}");
        let with = r#"{"id": "home-arpa", "name": "home.arpa", "name_server": "ns.home.arpa",
                       "addresses": ["192.168.1.2"]}"#;
        let (status, _, body) = call(&router, post(with, &[])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, _, text) = call(&router, get("/api/zones/home-arpa/export")).await;
        assert!(text.contains("192.168.1.2"), "{text}");
        assert!(manager.generations().current().unwrap().is_some());
    }

    /// An id that a zone holds is a 409, with a key or without one, and nothing changes. A body
    /// that names no zone this server can make is a 422, and a key the body does not know too.
    #[tokio::test]
    async fn an_existing_id_is_a_conflict_and_a_bad_body_is_refused() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, "increment");
        let before = manager.generations().current().unwrap();
        let body = r#"{"id": "static-zone", "name": "other.test"}"#;
        let rows = || manager.audit(0, 1000).unwrap().len();
        let recorded = rows();
        for (headers, more) in [(&[][..], 0), (&[("idempotency-key", "again")][..], 1)] {
            let (status, _, answer) = call(&router, post(body, headers)).await;
            assert_eq!(status, StatusCode::CONFLICT, "{headers:?}: {answer}");
            assert!(answer.contains("/problems/zone-exists"), "{answer}");
            // A key keeps its refusal; without one nothing is recorded.
            assert_eq!(rows(), recorded + more, "{headers:?}");
        }
        assert_eq!(manager.generations().current().unwrap(), before);
        for body in [
            r#"{"id": "Home_Arpa", "name": "home.arpa"}"#,
            r#"{"id": "home-arpa", "name": "home..arpa"}"#,
            r#"{"id": "home-arpa", "name": "home.arpa", "kind": "stub"}"#,
        ] {
            let (status, _, answer) = call(&router, post(body, &[])).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        }
        let text = send(
            "POST",
            "/api/zones",
            &[],
            r#"{"id": "a", "name": "a.test"}"#,
        );
        let (status, _, answer) = call(&router, text).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{answer}");
        assert_eq!(manager.generations().current().unwrap(), before);
    }

    /// The name of the request goes into `zone.toml` as one TOML string, whatever it holds: a name
    /// with a quote, a backslash or a line break in a label either is refused, or reads back as the
    /// apex it names, and the zone stays a primary. No text of the request becomes a key of the
    /// file.
    #[tokio::test]
    async fn a_name_cannot_write_a_key_of_zone_toml() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, "increment");
        for (at, name) in [
            r#"a\".test"#,
            r#"a\\.test"#,
            "a\\010kind.test",
            "a\"\nkind = \"stub\"\nx = \".test",
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("odd-{at}");
            let body = serde_json::json!({"id": id, "name": name}).to_string();
            let (status, _, answer) = call(&router, post(&body, &[])).await;
            let meta = manager
                .roots()
                .config
                .path
                .join("zones")
                .join(&id)
                .join("zone.toml");
            match status {
                StatusCode::OK => {
                    let text = std::fs::read_to_string(&meta).unwrap();
                    let table: toml_edit::DocumentMut = text.parse().unwrap();
                    assert_eq!(table["name"].as_str(), Some(name), "{text}");
                    assert_eq!(table["kind"].as_str(), Some("primary"), "{text}");
                    assert_eq!(table.len(), 2, "{text}");
                }
                StatusCode::UNPROCESSABLE_ENTITY => assert!(!meta.exists(), "{answer}"),
                other => panic!("{name:?}: {other}: {answer}"),
            }
        }
    }

    /// A creation sent again with its key answers with its first outcome, though the serial of the
    /// defaults moved with the clock in between: the command is named by the request.
    #[tokio::test]
    async fn a_repeat_of_a_creation_answers_once_though_the_clock_moved() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, "unixtime");
        let body = r#"{"id": "home-arpa", "name": "home.arpa"}"#;
        let keyed = [("idempotency-key", "make-home")];
        let (status, _, first) = call(&router, post(body, &keyed)).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let (status, _, again) = call(&router, post(body, &keyed)).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        let first: serde_json::Value = serde_json::from_str(&first).unwrap();
        let again: serde_json::Value = serde_json::from_str(&again).unwrap();
        assert_eq!(first["command"], again["command"]);
        assert_eq!(
            manager.generations().current().unwrap(),
            first["revision"].as_u64()
        );
    }

    /// A viewer may not make a zone, and a caller with no credential meets 401 before the body.
    #[tokio::test]
    async fn a_creation_needs_a_writer_before_the_body() {
        let (_dir, viewer, manager) = four_zones_as(Role::Viewer);
        with_defaults(&manager, "increment");
        let (status, _, body) = call(
            &viewer,
            post(r#"{"id": "home-arpa", "name": "home.arpa"}"#, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let anonymous = Request::builder()
            .method("POST")
            .uri("/api/zones")
            .body(Body::from("not json"))
            .unwrap();
        let (status, _, body) = call(&viewer, anonymous).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(!ids(&viewer).await.contains(&String::from("home-arpa")));
    }

    /// The files of the zone `id` under the configuration root: `zone.toml`, and `records.zone`
    /// where there is one.
    pub(super) fn files_of(
        manager: &config::ConfigManager,
        id: &str,
    ) -> (Option<String>, Option<String>) {
        let directory = manager.roots().config.path.join("zones").join(id);
        let read = |name: &str| std::fs::read_to_string(directory.join(name)).ok();
        (read("zone.toml"), read("records.zone"))
    }

    /// A stub with `servers` gets a `zone.toml` of kind `stub` and a `records.zone` that holds the
    /// NS set of its apex and the addresses of its servers inside the zone, in one revision. It is
    /// served as a static stub, and the list shows it.
    #[tokio::test]
    async fn a_static_stub_is_made_with_its_servers() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap().unwrap();
        let body = r#"{"id": "corp-example", "name": "corp.example", "kind": "stub",
                       "servers": [{"name": "dc1.corp.example", "addresses": ["10.0.0.53", "fd00::53"]},
                                   {"name": "ns.example.net"}]}"#;
        let (status, _, answer) = call(&router, post(body, &[])).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let applied: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(applied["revision"], before + 1);
        let (meta, records) = files_of(&manager, "corp-example");
        assert_eq!(
            meta.as_deref(),
            Some("name = \"corp.example\"\nkind = \"stub\"\n")
        );
        assert_eq!(
            records.as_deref(),
            Some(
                "$TTL 3600\ncorp.example. IN NS dc1.corp.example.\n\
                 dc1.corp.example. IN A 10.0.0.53\ndc1.corp.example. IN AAAA fd00::53\n\
                 corp.example. IN NS ns.example.net.\n"
            )
        );
        let snapshot = manager.live().unwrap().snapshot();
        assert!(
            snapshot
                .stubs
                .iter()
                .any(|stub| stub.id().as_str() == "corp-example")
        );
        let (status, _, row) = call(&router, get("/api/zones/corp-example")).await;
        assert_eq!(status, StatusCode::OK, "{row}");
        let row: serde_json::Value = serde_json::from_str(&row).unwrap();
        assert_eq!(row["kind"], "stub");
        assert_eq!(row["stub"]["source"], "static", "{row}");
    }

    /// A static stub takes `ns_ttl` of `[zones]` for its NS set, and its addresses keep
    /// `default_ttl`. The control is `a_static_stub_is_made_with_its_servers`, with no key.
    #[tokio::test]
    async fn a_static_stub_takes_ns_ttl_for_its_ns_set() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let path = manager.roots().config.path.join("server.toml");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("ns-ttl").unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: std::path::PathBuf::from("server.toml"),
                        content: format!("{text}\n[zones]\nns_ttl = 86400\n"),
                    },
                },
                250,
            )
            .unwrap();
        let body = r#"{"id": "corp-example", "name": "corp.example", "kind": "stub",
                       "servers": [{"name": "dc1.corp.example", "addresses": ["10.0.0.53"]}]}"#;
        let (status, _, answer) = call(&router, post(body, &[])).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let (_, records) = files_of(&manager, "corp-example");
        assert_eq!(
            records.as_deref(),
            Some(
                "$TTL 3600\ncorp.example. 86400 IN NS dc1.corp.example.\n\
                 dc1.corp.example. IN A 10.0.0.53\n"
            )
        );
    }

    /// `ns_ttl` of the read of one zone: a zone that inherits has `set` null and `in_force` from the
    /// chain, an override has both at its key, and a `PATCH` with `null` clears the key, so the zone
    /// reads as inherited again. The chain is read at each level: `[zones].default_ttl`, then
    /// `[zones].ns_ttl`, then `default_ttl` of the zone, then `ns_ttl` of the zone, and the zone
    /// that sets `default_ttl` alone leaves `set` null. Breaks: `set` read from `[zones]`, a
    /// `in_force` that skips `[zones].ns_ttl` or the `default_ttl` of the zone, a `set` that stays
    /// after the `null`, and the field left out.
    #[tokio::test]
    async fn the_read_of_a_zone_gives_its_ns_ttl_set_and_in_force() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let ns = |value: serde_json::Value| {
            (
                value["ns_ttl"]["set"].clone(),
                value["ns_ttl"]["in_force"].clone(),
            )
        };
        // `[zones]` names nothing: the NS set takes the built-in `default_ttl`.
        let built_in = row(&router, "static-zone").await;
        assert_eq!(
            built_in["ns_ttl"]["set"],
            serde_json::json!(null),
            "{built_in}"
        );
        assert_eq!(
            built_in["ns_ttl"]["in_force"],
            serde_json::json!(3600),
            "{built_in}"
        );
        // The list carries none.
        let (_, _, list) = call(&router, get("/api/zones")).await;
        assert!(!list.contains("ns_ttl"), "{list}");
        // `default_ttl` of `[zones]` is the last link.
        written(
            &manager,
            "zones-ttl",
            "server.toml",
            "[zones]\ndefault_ttl = 600\n",
        );
        assert_eq!(
            ns(row(&router, "static-zone").await),
            (serde_json::json!(null), serde_json::json!(600))
        );
        // `ns_ttl` of `[zones]` comes before it, and is not `set`.
        written(
            &manager,
            "zones-ns",
            "server.toml",
            "[zones]\ndefault_ttl = 600\nns_ttl = 7200\n",
        );
        assert_eq!(
            ns(row(&router, "static-zone").await),
            (serde_json::json!(null), serde_json::json!(7200))
        );
        // `default_ttl` of the zone comes before `ns_ttl` of `[zones]`.
        let (status, _, answer) = call(
            &router,
            patch("static-zone", r#"{"default_ttl": 900}"#, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(
            ns(row(&router, "static-zone").await),
            (serde_json::json!(null), serde_json::json!(7200))
        );
        // `ns_ttl` of the zone wins and is `set`. Another zone still inherits.
        let (status, _, answer) =
            call(&router, patch("static-zone", r#"{"ns_ttl": 86400}"#, &[])).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(
            ns(row(&router, "static-zone").await),
            (serde_json::json!(86400), serde_json::json!(86400))
        );
        assert_eq!(
            ns(row(&router, "dynamic-zone").await),
            (serde_json::json!(null), serde_json::json!(7200))
        );
        // `null` clears the key, and the zone reads as inherited.
        let (status, _, answer) =
            call(&router, patch("static-zone", r#"{"ns_ttl": null}"#, &[])).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(
            ns(row(&router, "static-zone").await),
            (serde_json::json!(null), serde_json::json!(7200))
        );
        // Without `[zones].ns_ttl`, the `default_ttl` of the zone is the lifetime.
        written(
            &manager,
            "zones-plain",
            "server.toml",
            "[zones]\ndefault_ttl = 600\n",
        );
        assert_eq!(
            ns(row(&router, "static-zone").await),
            (serde_json::json!(null), serde_json::json!(900))
        );
    }

    /// A stub takes no `ns_ttl` in `zone.toml`, so the read of a stub gives no `ns_ttl` at all, and a
    /// `PATCH` of it is a 422. Break: give a stub the field with the chain.
    #[tokio::test]
    async fn the_read_of_a_stub_has_no_ns_ttl() {
        let (_dir, router, _manager) = four_zones_as(Role::Operator);
        let body = r#"{"id": "corp-example", "name": "corp.example", "kind": "stub",
                       "servers": [{"name": "dc1.corp.example", "addresses": ["10.0.0.53"]}]}"#;
        let (status, _, answer) = call(&router, post(body, &[])).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let stub = row(&router, "corp-example").await;
        assert_eq!(stub["kind"], "stub", "{stub}");
        assert!(stub.get("ns_ttl").is_none(), "{stub}");
        let (status, _, answer) =
            call(&router, patch("corp-example", r#"{"ns_ttl": 60}"#, &[])).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    }

    /// `record_expiry` of the read of one zone: `false` where `zone.toml` names none, and the key
    /// once a `PATCH` writes it, so the console knows whether to offer the field. The list and a stub
    /// carry none. Breaks: read the key from `[zones]` or give it a stub.
    #[tokio::test]
    async fn the_read_of_a_zone_gives_its_record_expiry() {
        let (_dir, router, _manager) = four_zones_as(Role::Operator);
        let key = |value: &serde_json::Value| value["record_expiry"].clone();
        assert_eq!(
            key(&row(&router, "static-zone").await),
            serde_json::json!(false)
        );
        let (_, _, list) = call(&router, get("/api/zones")).await;
        assert!(!list.contains("record_expiry"), "{list}");
        let (status, _, answer) = call(
            &router,
            patch("static-zone", r#"{"record_expiry": true}"#, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(
            key(&row(&router, "static-zone").await),
            serde_json::json!(true)
        );
        assert_eq!(
            key(&row(&router, "dynamic-zone").await),
            serde_json::json!(false),
            "another zone keeps its own key"
        );
        let (status, _, answer) = call(
            &router,
            patch("static-zone", r#"{"record_expiry": null}"#, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(
            key(&row(&router, "static-zone").await),
            serde_json::json!(false)
        );

        let body = r#"{"id": "corp-example", "name": "corp.example", "kind": "stub",
                       "servers": [{"name": "dc1.corp.example", "addresses": ["10.0.0.53"]}]}"#;
        let (status, _, answer) = call(&router, post(body, &[])).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let stub = row(&router, "corp-example").await;
        assert!(stub.get("record_expiry").is_none(), "{stub}");
        let (status, _, answer) = call(
            &router,
            patch("corp-example", r#"{"record_expiry": false}"#, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    }

    /// The type of the problem of a `PATCH` of `record_expiry` of `static-zone` to `value`, with its
    /// `setting` and its `detail`, where it is refused, and `None` where it is taken.
    async fn expiry_refusal(router: &Router, value: &str) -> Option<(String, String, String)> {
        let (status, _, answer) = call(
            router,
            patch(
                "static-zone",
                &format!(r#"{{"record_expiry": {value}}}"#),
                &[],
            ),
        )
        .await;
        match status {
            StatusCode::OK => None,
            status => {
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
                let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
                let field = |name: &str| problem[name].as_str().unwrap_or_default().to_owned();
                Some((field("type"), field("setting"), field("detail")))
            }
        }
    }

    /// A `PATCH` that turns `record_expiry` on over a mark that has passed is a 422 of its own type,
    /// `/problems/expiry-past-on`, which names the key, so the console tells it from the other
    /// refusals of the key. The read stays `false`. The control: the refusal of the
    /// key on a stub keeps `invalid-configuration`. Break: give every refusal of the configuration
    /// the type `invalid-configuration` in `Problem::invalid`.
    #[tokio::test]
    async fn a_turn_on_over_a_mark_that_has_passed_is_its_own_problem() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        // A mark of the year 2000, the text of a comment while the key is off.
        written(
            &manager,
            "past-mark",
            "zones/static-zone/records.zone",
            "$TTL 300\n@ IN SOA ns admin ( 8 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.1\nwww IN A 192.0.2.8 ;expires=2000-01-01T00:00:00Z\n",
        );
        let (kind, setting, detail) = expiry_refusal(&router, "true").await.expect("refused");
        assert_eq!(kind, "/problems/expiry-past-on");
        assert_eq!(setting, "record_expiry");
        assert!(
            detail.contains("www.static.test. 300 IN A 192.0.2.8 expires at 2000-01-01T00:00:00Z"),
            "{detail}"
        );
        assert_eq!(
            row(&router, "static-zone").await["record_expiry"],
            serde_json::json!(false)
        );
        let body = r#"{"id": "corp-example", "name": "corp.example", "kind": "stub",
                       "servers": [{"name": "dc1.corp.example", "addresses": ["10.0.0.53"]}]}"#;
        let (status, _, answer) = call(&router, post(body, &[])).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let (status, _, answer) = call(
            &router,
            patch("corp-example", r#"{"record_expiry": true}"#, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert!(
            answer.contains("/problems/invalid-configuration"),
            "{answer}"
        );
    }

    /// A `PATCH` that turns `record_expiry` off while a mark of the files holds a time is a 422 of
    /// its own type, `/problems/expiry-held`, with `null` too, and the key stays on. Break: give
    /// the turn off the type of the turn on.
    #[tokio::test]
    async fn a_turn_off_over_an_expiry_time_is_its_own_problem() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        written(
            &manager,
            "later-mark",
            "zones/static-zone/records.zone",
            "$TTL 300\n@ IN SOA ns admin ( 8 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.1\nwww IN A 192.0.2.8 ;expires=2099-01-01T00:00:00Z\n",
        );
        assert_eq!(expiry_refusal(&router, "true").await, None);
        for value in ["false", "null"] {
            let (kind, setting, detail) = expiry_refusal(&router, value).await.expect(value);
            assert_eq!(kind, "/problems/expiry-held", "{value}");
            assert_eq!(setting, "record_expiry");
            assert!(
                detail.contains(
                    "www.static.test. 300 IN A 192.0.2.8 expires at 2099-01-01T00:00:00Z"
                ),
                "{detail}"
            );
        }
        assert_eq!(
            row(&router, "static-zone").await["record_expiry"],
            serde_json::json!(true)
        );
    }

    /// A stub with `primaries` gets a `zone.toml` alone, with its primaries, in one revision, and
    /// it is a learned stub. Each primary goes in as one TOML string.
    #[tokio::test]
    async fn a_learned_stub_is_made_with_its_primaries() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap().unwrap();
        let body = r#"{"id": "corp-example", "name": "corp.example", "kind": "stub",
                       "primaries": ["10.0.0.53", "10.0.0.54:5353"]}"#;
        let (status, _, answer) = call(&router, post(body, &[])).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(manager.generations().current().unwrap(), Some(before + 1));
        let (meta, records) = files_of(&manager, "corp-example");
        assert_eq!(
            meta.as_deref(),
            Some(
                "name = \"corp.example\"\nkind = \"stub\"\n\
                 primaries = [\"10.0.0.53\", \"10.0.0.54:5353\"]\n"
            )
        );
        assert_eq!(records, None, "a learned stub holds no records.zone");
        let (status, _, row) = call(&router, get("/api/zones/corp-example")).await;
        assert_eq!(status, StatusCode::OK, "{row}");
        let row: serde_json::Value = serde_json::from_str(&row).unwrap();
        assert_eq!(row["kind"], "stub");
        assert_eq!(row["stub"]["source"], "learned", "{row}");
    }

    /// The keys of a request that make no zone are a 422 `invalid-zone`, and nothing is written:
    /// a stub with neither list or with both, a key of a primary on a stub, a key of a stub on a
    /// primary, a list past its bound, and a server that is no name. A stub that the
    /// configuration refuses is a 422 too: a primary over TLS, and an address of a server outside
    /// the zone.
    #[tokio::test]
    async fn a_request_that_makes_no_stub_is_refused_and_writes_nothing() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap();
        let primaries = |count: usize| {
            let list: Vec<String> = (0..count).map(|n| format!("10.0.0.{n}")).collect();
            serde_json::json!({"id": "corp", "name": "corp.example", "kind": "stub",
                               "primaries": list})
            .to_string()
        };
        let servers = |count: usize, addresses: usize| {
            let addresses: Vec<String> = (0..addresses).map(|n| format!("10.0.0.{n}")).collect();
            let list: Vec<serde_json::Value> = (0..count)
                .map(|n| {
                    serde_json::json!({"name": format!("ns{n}.corp.example"),
                                            "addresses": addresses})
                })
                .collect();
            serde_json::json!({"id": "corp", "name": "corp.example", "kind": "stub",
                               "servers": list})
            .to_string()
        };
        let one = r#"[{"name": "dc1.corp.example", "addresses": ["10.0.0.53"]}]"#;
        for (body, kind) in [
            (r#"{"id": "corp", "name": "corp.example", "kind": "stub"}"#.to_owned(), "invalid-zone"),
            (
                format!(r#"{{"id": "corp", "name": "corp.example", "kind": "stub", "primaries": ["10.0.0.53"], "servers": {one}}}"#),
                "invalid-zone",
            ),
            (
                r#"{"id": "corp", "name": "corp.example", "kind": "stub", "primaries": ["10.0.0.53"], "name_server": "ns.corp.example"}"#.to_owned(),
                "invalid-zone",
            ),
            (
                r#"{"id": "corp", "name": "corp.example", "kind": "stub", "primaries": ["10.0.0.53"], "addresses": ["10.0.0.1"]}"#.to_owned(),
                "invalid-zone",
            ),
            (
                r#"{"id": "corp", "name": "corp.example", "primaries": ["10.0.0.53"]}"#.to_owned(),
                "invalid-zone",
            ),
            (
                format!(r#"{{"id": "corp", "name": "corp.example", "kind": "primary", "servers": {one}}}"#),
                "invalid-zone",
            ),
            (primaries(9), "invalid-zone"),
            (servers(9, 1), "invalid-zone"),
            (servers(1, 9), "invalid-zone"),
            (
                r#"{"id": "corp", "name": "corp.example", "kind": "stub", "servers": [{"name": "dc1..corp"}]}"#.to_owned(),
                "invalid-zone",
            ),
            (
                r#"{"id": "corp", "name": "corp.example", "kind": "stub", "primaries": ["tls://10.0.0.53"]}"#.to_owned(),
                "",
            ),
            (
                r#"{"id": "corp", "name": "corp.example", "kind": "stub", "servers": [{"name": "ns.example.net", "addresses": ["192.0.2.1"]}]}"#.to_owned(),
                "",
            ),
            (
                r#"{"id": "corp", "name": "corp.example", "kind": "secondary"}"#.to_owned(),
                "",
            ),
            // An empty list is a key that is there.
            (
                r#"{"id": "corp", "name": "corp.example", "kind": "stub", "primaries": ["10.0.0.53"], "servers": []}"#.to_owned(),
                "invalid-zone",
            ),
            (
                r#"{"id": "corp", "name": "corp.example", "kind": "stub", "primaries": ["10.0.0.53"], "addresses": []}"#.to_owned(),
                "invalid-zone",
            ),
            (
                r#"{"id": "corp", "name": "corp.example", "servers": []}"#.to_owned(),
                "invalid-zone",
            ),
            (
                r#"{"id": "corp", "name": "corp.example", "kind": "stub", "primaries": []}"#.to_owned(),
                "invalid-zone",
            ),
            (
                r#"{"id": "corp", "name": "corp.example", "kind": "stub", "servers": []}"#.to_owned(),
                "invalid-zone",
            ),
        ] {
            let (status, _, answer) = call(&router, post(&body, &[])).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
            assert!(answer.contains(&format!("/problems/{kind}")), "{body}: {answer}");
            assert_eq!(files_of(&manager, "corp"), (None, None), "{body}");
            assert_eq!(manager.generations().current().unwrap(), before, "{body}");
        }
        // The kind comes before the bounds, so each refusal speaks of the kind asked for: a stub
        // with too many addresses names the keys of a primary, and a primary with too many
        // primaries names the keys of a stub.
        let addresses: Vec<String> = (0..17).map(|n| format!("10.0.0.{n}")).collect();
        let list: Vec<String> = (0..9).map(|n| format!("10.0.0.{n}")).collect();
        for (body, words) in [
            (
                serde_json::json!({"id": "corp", "name": "corp.example", "kind": "stub",
                                   "primaries": ["10.0.0.53"], "addresses": addresses}),
                "the keys of a primary",
            ),
            (
                serde_json::json!({"id": "corp", "name": "corp.example", "primaries": list}),
                "the keys of a stub",
            ),
        ] {
            let (status, _, answer) = call(&router, post(&body.to_string(), &[])).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
            assert!(
                answer.contains("/problems/invalid-zone") && answer.contains(words),
                "{answer}"
            );
        }
        // The bounds themselves pass.
        // A refusal of the configuration spends the number of its revision, which runs nowhere.
        let (status, _, answer) = call(&router, post(&primaries(8), &[])).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let applied: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(
            manager.generations().current().unwrap(),
            applied["revision"].as_u64()
        );
        assert!(files_of(&manager, "corp").0.is_some());
    }

    /// A primary over the text of `zone.toml` either is refused or reads back as the list of the
    /// request: a quote, a backslash or a line break in a primary writes no key of the file.
    #[tokio::test]
    async fn a_primary_cannot_write_a_key_of_zone_toml() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        for (at, primary) in [
            "10.0.0.53\"]\nkind = \"primary",
            "10.0.0.53\", \"10.0.0.99",
            "10.0.0.53\\",
            "10.0.0.53\n",
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("odd-{at}");
            let body = serde_json::json!({"id": id, "name": "corp.example", "kind": "stub",
                                          "primaries": [primary]})
            .to_string();
            let (status, _, answer) = call(&router, post(&body, &[])).await;
            let (meta, records) = files_of(&manager, &id);
            assert_eq!(records, None, "{primary:?}");
            match status {
                StatusCode::OK => {
                    let text = meta.unwrap();
                    let table: toml_edit::DocumentMut = text.parse().unwrap();
                    assert_eq!(table["kind"].as_str(), Some("stub"), "{text}");
                    assert_eq!(table.len(), 3, "{text}");
                    let written: Vec<&str> = table["primaries"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(toml_edit::Value::as_str)
                        .collect();
                    assert_eq!(written, [primary], "{text}");
                }
                StatusCode::UNPROCESSABLE_ENTITY => assert_eq!(meta, None, "{answer}"),
                other => panic!("{primary:?}: {other}: {answer}"),
            }
        }
    }

    /// A viewer may not make a stub, and a caller with no credential meets 401. Neither writes a
    /// file, a revision or a row of the ledger.
    #[tokio::test]
    async fn a_stub_needs_a_writer_and_a_refusal_writes_nothing() {
        let (_dir, viewer, manager) = four_zones_as(Role::Viewer);
        let before = manager.generations().current().unwrap();
        let rows = manager.audit(0, 1000).unwrap().len();
        for body in [
            r#"{"id": "corp", "name": "corp.example", "kind": "stub", "primaries": ["10.0.0.53"]}"#,
            r#"{"id": "corp", "name": "corp.example", "kind": "stub", "servers": [{"name": "ns.example.net"}]}"#,
        ] {
            let keyed = [("idempotency-key", "make-corp")];
            let (status, _, answer) = call(&viewer, post(body, &keyed)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
            let anonymous = Request::builder()
                .method("POST")
                .uri("/api/zones")
                .header("content-type", "application/json")
                .header("idempotency-key", "make-corp")
                .body(Body::from(body))
                .unwrap();
            let (status, _, answer) = call(&viewer, anonymous).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
        }
        assert_eq!(files_of(&manager, "corp"), (None, None));
        assert_eq!(manager.generations().current().unwrap(), before);
        assert_eq!(manager.audit(0, 1000).unwrap().len(), rows);
    }

    /// The command of a primary is named by the text it had before stubs, with `kind` or without
    /// it, so a key sent before an upgrade names the same command after it. Every other request
    /// takes form 3, with every key that is there, an empty list included, whatever the kind: a
    /// primary with `primaries` is another command than the primary without them.
    #[test]
    fn a_primary_keeps_the_identity_it_had() {
        let read = |body: &str| -> super::NewZone { serde_json::from_str(body).unwrap() };
        let text = |asked: &super::NewZone| match super::new_zone_identity(asked) {
            config::Payload::CreateFile { content, .. } => content,
            other => panic!("{other:?}"),
        };
        let bare = text(&read(
            r#"{"id": "home-arpa", "name": "home.arpa", "addresses": ["192.168.1.2"]}"#,
        ));
        assert_eq!(
            bare,
            "tadoru new zone, form 2\nid 9 home-arpa\nname 9 home.arpa\nno name_server\n\
             address 11 192.168.1.2\n"
        );
        let named = text(&read(
            r#"{"id": "home-arpa", "name": "home.arpa", "kind": "primary", "addresses": ["192.168.1.2"]}"#,
        ));
        assert_eq!(named, bare);
        let with_primaries = text(&read(
            r#"{"id": "home-arpa", "name": "home.arpa", "addresses": ["192.168.1.2"], "primaries": []}"#,
        ));
        assert_eq!(
            with_primaries,
            "tadoru new zone, form 3\nkind primary\nid 9 home-arpa\nname 9 home.arpa\n\
             no name_server\naddresses 1\naddress 11 192.168.1.2\nprimaries 0\nno servers\n"
        );
        let learned = text(&read(
            r#"{"id": "corp", "name": "corp.example", "kind": "stub", "primaries": ["10.0.0.53"]}"#,
        ));
        assert_eq!(
            learned,
            "tadoru new zone, form 3\nkind stub\nid 4 corp\nname 12 corp.example\n\
             no name_server\nno addresses\nprimaries 1\nprimary 9 10.0.0.53\nno servers\n"
        );
        let with_addresses = text(&read(
            r#"{"id": "corp", "name": "corp.example", "kind": "stub", "primaries": ["10.0.0.53"], "addresses": []}"#,
        ));
        assert_ne!(with_addresses, learned);
        let kept = text(&read(
            r#"{"id": "corp", "name": "corp.example", "kind": "stub", "servers": [{"name": "ns.example.net", "addresses": []}]}"#,
        ));
        assert_eq!(
            kept,
            "tadoru new zone, form 3\nkind stub\nid 4 corp\nname 12 corp.example\n\
             no name_server\nno addresses\nno primaries\nservers 1\nserver 14 ns.example.net\n\
             server_addresses 0\n"
        );
    }

    /// Under one key, a valid and an invalid request are two commands, in either order. The first
    /// answer stands for its own request alone: the second gets the answer of its own body, a 422
    /// after a success, and a success after a 422.
    #[tokio::test]
    async fn one_key_with_a_valid_and_an_invalid_body_is_two_commands() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, "increment");
        // Each pair: a valid body, and the same body with a key that makes it invalid, for the
        // id that takes the place of `{id}`.
        let pairs = [
            (
                r#"{"id": "{id}", "name": "{id}.arpa"}"#,
                r#"{"id": "{id}", "name": "{id}.arpa", "primaries": ["10.0.0.53"]}"#,
            ),
            (
                r#"{"id": "{id}", "name": "{id}.example", "kind": "stub", "primaries": ["10.0.0.53"]}"#,
                r#"{"id": "{id}", "name": "{id}.example", "kind": "stub", "primaries": ["10.0.0.53"], "servers": []}"#,
            ),
        ];
        for (at, (valid, invalid)) in pairs.into_iter().enumerate() {
            for (order, valid_first) in [("valid-first", true), ("invalid-first", false)] {
                let id = format!("{order}-{at}");
                let (valid, invalid) = (valid.replace("{id}", &id), invalid.replace("{id}", &id));
                let keyed = [("idempotency-key", id.as_str())];
                let mut sends = [
                    (valid.as_str(), StatusCode::OK),
                    (invalid.as_str(), StatusCode::UNPROCESSABLE_ENTITY),
                ];
                if !valid_first {
                    sends.reverse();
                }
                for (body, expected) in sends {
                    let (status, _, answer) = call(&router, post(body, &keyed)).await;
                    assert_eq!(status, expected, "{order}: {body}: {answer}");
                }
            }
        }
    }

    /// The kernel's word on the socket proves an operator for a stub of each kind too, and the
    /// ledger records the uid of the peer as the actor. On a TCP door, the same request
    /// with no credential is a 401 and writes nothing: an account alone proves a caller there.
    #[tokio::test]
    async fn the_socket_proves_an_operator_for_a_stub_and_a_tcp_door_does_not() {
        let json = [("content-type", "application/json")];
        let bodies = [
            r#"{"id": "corp", "name": "corp.example", "kind": "stub", "primaries": ["10.0.0.53"]}"#,
            r#"{"id": "lab", "name": "lab.example", "kind": "stub", "servers": [{"name": "ns.lab.example", "addresses": ["10.0.0.9"]}]}"#,
        ];
        let (_dir, state, manager) = crate::zones::tests::four_zones_state(Role::Viewer);
        let tcp = crate::testing::router(state, crate::Door::Api);
        let before = manager.generations().current().unwrap();
        for body in bodies {
            let (status, _, answer) =
                call(&tcp, from_socket("POST", "/api/zones", &json, body)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}: {answer}");
        }
        assert_eq!(manager.generations().current().unwrap(), before);
        assert_eq!(files_of(&manager, "corp"), (None, None));

        let (_dir, router, manager) = four_zones_as(Role::Viewer);
        for body in bodies {
            let (status, _, answer) =
                call(&router, from_socket("POST", "/api/zones", &json, body)).await;
            assert_eq!(status, StatusCode::OK, "{body}: {answer}");
        }
        let actors: Vec<String> = manager
            .audit(0, 2)
            .unwrap()
            .into_iter()
            .map(|row| row.origin.to_string())
            .collect();
        assert_eq!(actors.len(), 2);
        assert!(
            actors.iter().all(|actor| actor.contains("uid:998")),
            "{actors:?}"
        );
        assert!(files_of(&manager, "corp").0.is_some() && files_of(&manager, "lab").1.is_some());
    }

    /// A name outside ASCII is a 422 that writes nothing, for the apex and for a server: a label
    /// outside ASCII is an A-label in the DNS, and the route converts none. The A-label of the same
    /// server makes the stub.
    #[tokio::test]
    async fn a_name_outside_ascii_is_refused_and_its_a_label_is_taken() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap();
        for body in [
            r#"{"id": "corp", "name": "münchen.example", "kind": "stub", "primaries": ["10.0.0.53"]}"#,
            r#"{"id": "corp", "name": "corp.example", "kind": "stub", "servers": [{"name": "münchen.corp.example", "addresses": ["10.0.0.53"]}]}"#,
        ] {
            let (status, _, answer) = call(&router, post(body, &[])).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
            assert!(answer.contains("outside ASCII"), "{answer}");
            assert_eq!(files_of(&manager, "corp"), (None, None), "{body}");
        }
        assert_eq!(manager.generations().current().unwrap(), before);
        let body = r#"{"id": "corp", "name": "corp.example", "kind": "stub",
                       "servers": [{"name": "xn--mnchen-3ya.corp.example", "addresses": ["10.0.0.53"]}]}"#;
        let (status, _, answer) = call(&router, post(body, &[])).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let records = files_of(&manager, "corp").1.unwrap();
        assert!(
            records.contains("IN NS xn--mnchen-3ya.corp.example."),
            "{records}"
        );
    }

    pub(super) fn patch(zone: &str, body: &str, headers: &[(&str, &str)]) -> Request<Body> {
        let mut all = vec![("content-type", "application/json")];
        all.extend_from_slice(headers);
        send("PATCH", &format!("/api/zones/{zone}"), &all, body)
    }

    async fn row(router: &Router, zone: &str) -> serde_json::Value {
        let (status, _, body) = call(router, get(&format!("/api/zones/{zone}"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        serde_json::from_str(&body).unwrap()
    }

    /// Submit `path` with `content` as a change of the configuration, as a person who edits the file.
    pub(super) fn written(manager: &config::ConfigManager, id: &str, path: &str, content: &str) {
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new(id).unwrap(),
                    origin: tadoru_core::ChangeOrigin::Api {
                        user: "tester".into(),
                    },
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: std::path::PathBuf::from(path),
                        content: content.to_string(),
                    },
                },
                400,
            )
            .unwrap();
    }

    /// `PATCH /api/server` writes `zones.notify` as one key: a list, `[]` and `null`, each read back
    /// from `GET /api/server` and from the revision that runs. The same list again spends no
    /// revision, and its control, another list, spends one.
    #[tokio::test]
    async fn a_patch_of_the_server_writes_its_notify_list() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let server = |body: &str| {
            send(
                "PATCH",
                "/api/server",
                &[("content-type", "application/json")],
                body,
            )
        };
        let list = r#"{"zones.notify": ["192.0.2.53", "[2001:db8::53]:5300"]}"#;
        for (body, answered, running) in [
            (
                list,
                serde_json::json!(["192.0.2.53:53", "[2001:db8::53]:5300"]),
                vec!["192.0.2.53:53", "[2001:db8::53]:5300"],
            ),
            (r#"{"zones.notify": []}"#, serde_json::json!([]), vec![]),
            (
                list,
                serde_json::json!(["192.0.2.53:53", "[2001:db8::53]:5300"]),
                vec!["192.0.2.53:53", "[2001:db8::53]:5300"],
            ),
            (r#"{"zones.notify": null}"#, serde_json::json!([]), vec![]),
        ] {
            let before = manager.generations().current().unwrap().unwrap();
            let (status, _, answer) = call(&router, server(body)).await;
            assert_eq!(status, StatusCode::OK, "{body}: {answer}");
            assert_eq!(
                manager.generations().current().unwrap(),
                Some(before + 1),
                "{body}"
            );
            let (status, _, read) = call(&router, get("/api/server")).await;
            assert_eq!(status, StatusCode::OK, "{read}");
            let read: serde_json::Value = serde_json::from_str(&read).unwrap();
            assert_eq!(read["zones"]["notify"], answered, "{body}");
            let snapshot = manager.live().unwrap().snapshot();
            let targets: Vec<String> = snapshot
                .server
                .zone_defaults()
                .notify()
                .targets()
                .iter()
                .map(ToString::to_string)
                .collect();
            assert_eq!(targets, running, "{body}");
        }
        let text =
            std::fs::read_to_string(manager.roots().config.path.join("server.toml")).unwrap();
        assert!(
            !text.contains("\nnotify ="),
            "null takes the key out: {text}"
        );
        // The same list twice: the first write spends a revision, and the second finds the file
        // as it would leave it.
        let before = manager.generations().current().unwrap().unwrap();
        let (status, _, answer) = call(&router, server(list)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let held = manager.generations().current().unwrap();
        assert_eq!(held, Some(before + 1));
        let (status, _, answer) = call(&router, server(list)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(manager.generations().current().unwrap(), held);
        // A read sent back: the file writes each entry without its port, and the read answers it
        // with its port. The PATCH of that answer leaves the file and the revision as they were.
        // The control above, another list, spends a revision.
        let file = manager.roots().config.path.join("server.toml");
        let text = "[zones]\nnotify = [\"192.0.2.53\", \"2001:db8::53\"]\n";
        written(&manager, "notify-bare", "server.toml", text);
        let held = manager.generations().current().unwrap();
        let (_, _, read) = call(&router, get("/api/server")).await;
        let read: serde_json::Value = serde_json::from_str(&read).unwrap();
        let answer = &read["zones"]["notify"];
        assert_eq!(
            answer,
            &serde_json::json!(["192.0.2.53:53", "[2001:db8::53]:53"])
        );
        let body = serde_json::json!({ "zones.notify": answer }).to_string();
        let (status, _, reply) = call(&router, server(&body)).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
        assert_eq!(manager.generations().current().unwrap(), held);
    }

    /// `PATCH /api/zones/{id}` writes `notify` as one key. `[zones]` names A. A list names B in
    /// place of A, `[]` names nobody, and `null` takes the key out, so the zone notifies A again.
    /// Each is read back from the file and from the revision that runs. The same list again spends
    /// no revision.
    #[tokio::test]
    async fn a_patch_of_a_zone_writes_its_notify_list() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        written(
            &manager,
            "notify-table",
            "server.toml",
            "[zones]\nnotify = [\"192.0.2.53\"]\n",
        );
        let a = "192.0.2.53:53";
        let b = "198.51.100.53:5300";
        for (body, line, own, wanted) in [
            (
                r#"{"notify": ["198.51.100.53:5300"]}"#,
                Some("notify = [\"198.51.100.53:5300\"]"),
                true,
                vec![b],
            ),
            (r#"{"notify": []}"#, Some("notify = []"), true, vec![]),
            (r#"{"notify": null}"#, None, false, vec![a]),
        ] {
            let before = manager.generations().current().unwrap().unwrap();
            let (status, _, answer) = call(&router, patch("static-zone", body, &[])).await;
            assert_eq!(status, StatusCode::OK, "{body}: {answer}");
            assert_eq!(
                manager.generations().current().unwrap(),
                Some(before + 1),
                "{body}"
            );
            let file = files_of(&manager, "static-zone").0.unwrap();
            match line {
                Some(line) => assert!(file.contains(line), "{body}: {file}"),
                None => assert!(!file.contains("notify"), "{body}: {file}"),
            }
            let snapshot = manager.live().unwrap().snapshot();
            let zone = snapshot
                .zones
                .covering(&dns_proto::Name::from_text("static.test").unwrap())
                .unwrap();
            assert_eq!(zone.overrides().notify().is_some(), own, "{body}");
            let targets: Vec<String> =
                config::notify::targets_of(zone, snapshot.server.zone_defaults())
                    .targets()
                    .iter()
                    .map(ToString::to_string)
                    .collect();
            assert_eq!(targets, wanted, "{body}");
        }
        let list = r#"{"notify": ["198.51.100.53:5300"]}"#;
        let before = manager.generations().current().unwrap().unwrap();
        let (status, _, answer) = call(&router, patch("static-zone", list, &[])).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let held = manager.generations().current().unwrap();
        assert_eq!(held, Some(before + 1));
        let (status, _, answer) = call(&router, patch("static-zone", list, &[])).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(manager.generations().current().unwrap(), held);
        // The list as `GET /api/zones/{id}` answers it, each entry with its port, sent back to a
        // file that writes the entry without one, leaves the file and the revision as they were.
        let text = "name = \"static.test\"\nkind = \"primary\"\nnotify = [\"198.51.100.53\"]\n";
        written(
            &manager,
            "notify-zone-bare",
            "zones/static-zone/zone.toml",
            text,
        );
        let held = manager.generations().current().unwrap();
        let answer = row(&router, "static-zone").await["replication"]["notify"].clone();
        assert_eq!(answer, serde_json::json!(["198.51.100.53:53"]));
        let body = serde_json::json!({ "notify": answer }).to_string();
        let (status, _, reply) = call(&router, patch("static-zone", &body, &[])).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        assert_eq!(files_of(&manager, "static-zone").0.as_deref(), Some(text));
        assert_eq!(manager.generations().current().unwrap(), held);
    }

    /// A change of `zone.toml` lands as one revision: a static zone turned off, and a zone with an
    /// update policy whose lifetime moves, which takes the change because its apex stays.
    #[tokio::test]
    async fn a_change_of_zone_toml_lands_in_one_revision() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap().unwrap();
        let (status, _, body) =
            call(&router, patch("static-zone", r#"{"enabled": false}"#, &[])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(applied["revision"], before + 1);
        assert_eq!(row(&router, "static-zone").await["enabled"], false);
        let (status, _, body) = call(
            &router,
            patch("dynamic-zone", r#"{"default_ttl": 600}"#, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(row(&router, "dynamic-zone").await["state"], "dynamic");
    }

    /// A frozen zone is a 409 that names the freeze, a zone that is not held is a 404, `name` and
    /// `kind` are a 422, and a stale revision is a 409. None of them changes anything.
    #[tokio::test]
    async fn a_change_of_zone_toml_is_refused_where_it_cannot_land() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap().unwrap();
        let (status, _, body) =
            call(&router, patch("frozen-zone", r#"{"enabled": false}"#, &[])).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/zone-frozen"), "{body}");
        let (status, _, body) =
            call(&router, patch("nothing-here", r#"{"enabled": false}"#, &[])).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        for body in [r#"{"name": "other.test"}"#, r#"{"kind": "stub"}"#] {
            let (status, _, answer) = call(&router, patch("static-zone", body, &[])).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
            assert!(answer.contains("/problems/zone-key"), "{answer}");
        }
        let (status, _, body) =
            call(&router, patch("static-zone", r#"{"no_such_key": 1}"#, &[])).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let stale = crate::entity_tag::tag_of_for_tests(&manager, before - 1);
        let (status, _, body) = call(
            &router,
            patch(
                "static-zone",
                r#"{"enabled": false}"#,
                &[("if-match", &stale)],
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(row(&router, "static-zone").await["enabled"], true);
        assert_eq!(row(&router, "frozen-zone").await["enabled"], true);
    }

    /// A viewer may not change a zone, and a caller with no credential meets 401 whatever the path.
    #[tokio::test]
    async fn a_change_of_zone_toml_needs_a_writer_before_the_path() {
        let (_dir, viewer, _manager) = four_zones_as(Role::Viewer);
        let (status, _, body) =
            call(&viewer, patch("static-zone", r#"{"enabled": false}"#, &[])).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let anonymous = Request::builder()
            .method("PATCH")
            .uri("/api/zones/%FF")
            .body(Body::from("{}"))
            .unwrap();
        let (status, _, body) = call(&viewer, anonymous).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }

    /// A request from the socket with no credential, with these headers.
    fn from_socket(
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Request<Body> {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut request = request.body(Body::from(body.to_owned())).unwrap();
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        request
    }

    /// A static stub `lab` of `lab.example`, which holds `zone.toml` and `records.zone` as a
    /// primary does.
    fn with_stub(manager: &config::ConfigManager) {
        let file = |name: &str, content: &str| config::Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/lab/{name}")),
            content: content.into(),
        };
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("lab-stub").unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::Batch(vec![
                        file("zone.toml", "name = \"lab.example\"\nkind = \"stub\"\n"),
                        file(
                            "records.zone",
                            "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.9\n",
                        ),
                    ]),
                },
                260,
            )
            .unwrap();
    }

    fn holds_stub(manager: &config::ConfigManager) -> bool {
        let snapshot = manager.live().unwrap().snapshot();
        snapshot
            .stubs
            .iter()
            .any(|stub| stub.id().as_str() == "lab")
    }

    /// A static stub is deleted in one revision: its `zone.toml` and its `records.zone` go, and the
    /// live snapshot holds no stub of its id. Its key sent again answers the first deletion, and a
    /// deletion with no key after it is a 404, because the id names nothing now.
    #[tokio::test]
    async fn a_static_stub_is_deleted_with_its_files() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_stub(&manager);
        assert!(holds_stub(&manager));
        assert!(files_of(&manager, "lab").1.is_some());
        let before = manager.generations().current().unwrap().unwrap();
        let keyed = [("idempotency-key", "drop-lab")];
        let (status, _, first) = call(&router, send("DELETE", "/api/zones/lab", &keyed, "")).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let applied: serde_json::Value = serde_json::from_str(&first).unwrap();
        assert_eq!(applied["revision"], before + 1);
        assert!(!holds_stub(&manager));
        assert_eq!(files_of(&manager, "lab"), (None, None));
        let (status, _, again) = call(&router, send("DELETE", "/api/zones/lab", &keyed, "")).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        let again: serde_json::Value = serde_json::from_str(&again).unwrap();
        assert_eq!(again["command"], applied["command"]);
        assert_eq!(manager.generations().current().unwrap(), Some(before + 1));
        let (status, _, gone) = call(&router, send("DELETE", "/api/zones/lab", &[], "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{gone}");
        assert!(gone.contains("no zone lab"), "{gone}");
    }

    /// A learned stub is deleted in one revision with its `zone.toml`, its one file, and the live
    /// snapshot holds no stub of its id. Its `stub.zone` in the state root is the task of the
    /// learned stubs, which deletes it when the stub leaves the revision
    /// (`a_stub_that_changes_forgets_its_servers` in the binary).
    #[tokio::test]
    async fn a_learned_stub_is_deleted_with_its_file() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let body =
            r#"{"id": "corp", "name": "corp.example", "kind": "stub", "primaries": ["10.0.0.53"]}"#;
        let (status, _, answer) = call(&router, post(body, &[])).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert!(files_of(&manager, "corp").0.is_some());
        let made = manager.generations().current().unwrap().unwrap();
        let (status, _, answer) = call(&router, send("DELETE", "/api/zones/corp", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(manager.generations().current().unwrap(), Some(made + 1));
        assert_eq!(files_of(&manager, "corp"), (None, None));
        let snapshot = manager.live().unwrap().snapshot();
        assert!(
            !snapshot
                .stubs
                .iter()
                .any(|stub| stub.id().as_str() == "corp")
        );
    }

    /// A viewer may not delete a stub, and a caller with no credential meets 401, with a key or
    /// without one. Neither writes a file, a revision or a row of the ledger, and the stub stays.
    #[tokio::test]
    async fn a_stub_deletion_needs_a_writer_and_a_refusal_writes_nothing() {
        let (_dir, viewer, manager) = four_zones_as(Role::Viewer);
        with_stub(&manager);
        let before = manager.generations().current().unwrap();
        let rows = manager.audit(0, 1000).unwrap().len();
        for headers in [&[][..], &[("idempotency-key", "drop-lab")][..]] {
            let (status, _, answer) =
                call(&viewer, send("DELETE", "/api/zones/lab", headers, "")).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{headers:?}: {answer}");
            let mut anonymous = Request::builder().method("DELETE").uri("/api/zones/lab");
            for (name, value) in headers {
                anonymous = anonymous.header(*name, *value);
            }
            let (status, _, answer) = call(&viewer, anonymous.body(Body::empty()).unwrap()).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{headers:?}: {answer}");
        }
        assert!(holds_stub(&manager));
        assert!(files_of(&manager, "lab").1.is_some());
        assert_eq!(manager.generations().current().unwrap(), before);
        assert_eq!(manager.audit(0, 1000).unwrap().len(), rows);
    }

    /// The key of a deletion answers its first deletion when the id names a zone of another kind
    /// now: a primary deleted and made again as a stub, and a stub deleted and made again as a
    /// primary. The repeat gives the first command and revision, and the new zone keeps every file.
    #[tokio::test]
    async fn a_repeat_of_a_deletion_keeps_a_zone_of_another_kind() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, "increment");
        for (id, first, then) in [
            (
                "static-zone",
                None,
                r#"{"id": "static-zone", "name": "static.test", "kind": "stub", "primaries": ["192.0.2.9"]}"#,
            ),
            (
                "corp",
                Some(
                    r#"{"id": "corp", "name": "corp.example", "kind": "stub", "primaries": ["10.0.0.53"]}"#,
                ),
                r#"{"id": "corp", "name": "corp.example"}"#,
            ),
        ] {
            if let Some(first) = first {
                let (status, _, answer) = call(&router, post(first, &[])).await;
                assert_eq!(status, StatusCode::OK, "{answer}");
            }
            let key = format!("drop-{id}");
            let keyed = [("idempotency-key", key.as_str())];
            let path = format!("/api/zones/{id}");
            let (status, _, deleted) = call(&router, send("DELETE", &path, &keyed, "")).await;
            assert_eq!(status, StatusCode::OK, "{deleted}");
            let (status, _, answer) = call(&router, post(then, &[])).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            let made = manager.generations().current().unwrap();
            let files = files_of(&manager, id);
            assert!(files.0.is_some(), "{id}");
            let (status, _, again) = call(&router, send("DELETE", &path, &keyed, "")).await;
            assert_eq!(status, StatusCode::OK, "{again}");
            let deleted: serde_json::Value = serde_json::from_str(&deleted).unwrap();
            let again: serde_json::Value = serde_json::from_str(&again).unwrap();
            assert_eq!(again, deleted, "{id}");
            assert_eq!(manager.generations().current().unwrap(), made, "{id}");
            assert_eq!(files_of(&manager, id), files, "{id}");
        }
    }

    /// The kernel's word on the socket deletes a stub, as it deletes a zone, and the ledger records
    /// the uid of the peer. On a TCP door the same request is a 401 that writes nothing.
    #[tokio::test]
    async fn the_socket_deletes_a_stub_and_a_tcp_door_does_not() {
        let (_dir, state, manager) = crate::zones::tests::four_zones_state(Role::Viewer);
        with_stub(&manager);
        let tcp = crate::testing::router(state, crate::Door::Api);
        let before = manager.generations().current().unwrap();
        let (status, _, answer) =
            call(&tcp, from_socket("DELETE", "/api/zones/lab", &[], "")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
        assert_eq!(manager.generations().current().unwrap(), before);
        assert!(holds_stub(&manager));

        let (_dir, router, manager) = four_zones_as(Role::Viewer);
        with_stub(&manager);
        let (status, _, answer) =
            call(&router, from_socket("DELETE", "/api/zones/lab", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert!(!holds_stub(&manager));
        let actor = manager.audit(0, 1).unwrap()[0].origin.to_string();
        assert!(actor.contains("uid:998"), "{actor}");
    }

    /// A deletion is one command whatever files its zone holds: a zone with an `$INCLUDE` file is
    /// deleted, a zone is made again under its id, and the old key answers the first deletion and
    /// deletes nothing. Review found the retry deleting the new zone.
    #[tokio::test]
    async fn a_repeat_of_a_deletion_does_not_delete_a_zone_made_again() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let make = |name: &str, files: &[(&str, &str)]| {
            let payload = config::Payload::Batch(
                files
                    .iter()
                    .map(|(file, content)| config::Payload::CreateFile {
                        path: std::path::PathBuf::from(format!("zones/split-zone/{file}")),
                        content: (*content).into(),
                    })
                    .collect(),
            );
            manager
                .submit(
                    config::Command {
                        id: config::CommandId::new(name).unwrap(),
                        origin: tadoru_core::ChangeOrigin::Filesystem,
                        revision: None,
                        payload,
                    },
                    270,
                )
                .unwrap();
        };
        let meta = "name = \"split.test\"\nkind = \"primary\"\n";
        let soa = "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n";
        make(
            "split",
            &[
                ("zone.toml", meta),
                ("records.zone", &format!("{soa}$INCLUDE hosts.zone\n")),
                ("hosts.zone", "ns.split.test. IN A 192.0.2.1\n"),
            ],
        );
        let keyed = [("idempotency-key", "drop-split")];
        let (status, _, first) =
            call(&router, send("DELETE", "/api/zones/split-zone", &keyed, "")).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        make(
            "split-again",
            &[
                ("zone.toml", meta),
                ("records.zone", &format!("{soa}ns IN A 192.0.2.1\n")),
            ],
        );
        let made = manager.generations().current().unwrap();
        let (status, _, again) =
            call(&router, send("DELETE", "/api/zones/split-zone", &keyed, "")).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        let first: serde_json::Value = serde_json::from_str(&first).unwrap();
        let again: serde_json::Value = serde_json::from_str(&again).unwrap();
        assert_eq!(first["command"], again["command"]);
        assert_eq!(first["revision"], again["revision"]);
        assert_eq!(manager.generations().current().unwrap(), made);
        assert!(ids(&router).await.contains(&String::from("split-zone")));
    }

    /// A creation for the id of a stub is a 409 `zone-exists`, not the 422 of a file that exists.
    #[tokio::test]
    async fn a_creation_for_the_id_of_a_stub_is_a_conflict() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_stub(&manager);
        with_defaults(&manager, "increment");
        let (status, _, body) =
            call(&router, post(r#"{"id": "lab", "name": "other.test"}"#, &[])).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/zone-exists"), "{body}");
        assert!(holds_stub(&manager));
    }

    /// A change of `zone.toml` sent again with its key after its zone was deleted gets its first
    /// answer. Review found it refused by the check of the zone before the ledger.
    #[tokio::test]
    async fn a_repeat_of_a_change_gets_its_first_answer_after_the_zone_is_gone() {
        let (_dir, router, _manager) = four_zones_as(Role::Operator);
        let keyed = [("idempotency-key", "turn-off")];
        let (status, _, first) = call(
            &router,
            patch("static-zone", r#"{"enabled": false}"#, &keyed),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let (status, _, body) =
            call(&router, send("DELETE", "/api/zones/static-zone", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, again) = call(
            &router,
            patch("static-zone", r#"{"enabled": false}"#, &keyed),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{again}");
        let first: serde_json::Value = serde_json::from_str(&first).unwrap();
        let again: serde_json::Value = serde_json::from_str(&again).unwrap();
        assert_eq!(first["command"], again["command"]);
    }

    /// A creation sent again with its key after the defaults lost their name server gets its
    /// first answer. Review found it refused by the defaults before the ledger.
    #[tokio::test]
    async fn a_repeat_of_a_creation_gets_its_first_answer_after_the_defaults_moved() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, "increment");
        let keyed = [("idempotency-key", "make-home")];
        let body = r#"{"id": "home-arpa", "name": "home.arpa"}"#;
        let (status, _, first) = call(&router, post(body, &keyed)).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let path = manager.roots().config.path.join("server.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("no-name-server").unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: std::path::PathBuf::from("server.toml"),
                        content: text.replace("name_server = \"ns1.example.net\"\n", ""),
                    },
                },
                400,
            )
            .unwrap();
        let (status, _, again) = call(&router, post(body, &keyed)).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        let first: serde_json::Value = serde_json::from_str(&first).unwrap();
        let again: serde_json::Value = serde_json::from_str(&again).unwrap();
        assert_eq!(first["command"], again["command"]);
    }

    /// A key of `name` or `kind` in any spelling that TOML reads as that key is a 422 `zone-key`,
    /// a key that does not read is a 422 `unreadable-key`, and the revision stays. Review found the
    /// quoted spellings written as `name`.
    #[tokio::test]
    async fn a_key_of_name_or_kind_in_any_spelling_is_refused() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap();
        for body in [
            r#"{"\"name\"": "other.test"}"#,
            r#"{"'kind'": "stub"}"#,
            r#"{" name": "other.test"}"#,
            r#"{"name.inner": 1}"#,
        ] {
            let (status, _, answer) = call(&router, patch("static-zone", body, &[])).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
            assert!(answer.contains("/problems/zone-key"), "{body}: {answer}");
        }
        let (status, _, answer) = call(&router, patch("static-zone", r#"{"a b": 1}"#, &[])).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert!(answer.contains("/problems/unreadable-key"), "{answer}");
        assert_eq!(manager.generations().current().unwrap(), before);
    }

    /// `null` takes a key out of `zone.toml`, so its default applies, and meets the guards of a
    /// value: `name` and `kind` in any spelling are a 422 `zone-key`, also beside a value, a key
    /// that `zone.toml` cannot hold is the 422 of an unknown key, and a key of a frozen zone is a
    /// 409 `zone-frozen`. A refusal changes nothing.
    #[tokio::test]
    async fn a_null_of_a_zone_meets_the_guards_of_a_value() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let meta = || {
            let revision = manager.generations().current().unwrap().unwrap();
            let files = manager.files_of(revision).unwrap();
            String::from_utf8_lossy(
                &files[&std::path::PathBuf::from("zones/static-zone/zone.toml")].0,
            )
            .into_owned()
        };
        let made = meta();
        let before = manager.generations().current().unwrap();
        for body in [
            r#"{"kind": null}"#,
            r#"{"name": null}"#,
            r#"{"'kind'": null}"#,
            r#"{"default_ttl": 600, "name": null}"#,
        ] {
            let (status, _, answer) = call(&router, patch("static-zone", body, &[])).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
            assert!(answer.contains("/problems/zone-key"), "{body}: {answer}");
        }
        assert_eq!(manager.generations().current().unwrap(), before);
        let (status, _, answer) = call(
            &router,
            patch("static-zone", r#"{"zones.retry": null}"#, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert!(
            answer.contains("/problems/invalid-configuration"),
            "{answer}"
        );
        assert!(answer.contains("unknown field"), "{answer}");
        // The frozen zone holds `name` and `kind` alone. A key it cannot hold meets the freeze
        // first, as a value of it does, and a key it does not hold changes nothing.
        let (status, _, answer) = call(
            &router,
            patch("frozen-zone", r#"{"nosuch.key": null}"#, &[]),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{answer}");
        assert!(answer.contains("/problems/zone-frozen"), "{answer}");
        let (status, _, answer) =
            call(&router, patch("frozen-zone", r#"{"enabled": null}"#, &[])).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(manager.generations().current().unwrap(), before);
        assert_eq!(meta(), made);
        for body in [r#"{"default_ttl": 600}"#, r#"{"default_ttl": null}"#] {
            let (status, _, answer) = call(&router, patch("static-zone", body, &[])).await;
            assert_eq!(status, StatusCode::OK, "{body}: {answer}");
        }
        assert_eq!(meta(), made);
    }

    /// `zone.toml` takes no list of tables in a `PATCH`, so a list of objects for `update.allow`
    /// is a 400 and spends no revision, rather than an inline list that nobody designed.
    #[tokio::test]
    async fn a_list_of_objects_for_a_zone_is_refused() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let before = manager.generations().current().unwrap();
        let body = r#"{"update.allow": [{"from": ["192.0.2.1"], "types": ["A"]}]}"#;
        let (status, _, answer) = call(&router, patch("static-zone", body, &[])).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
        assert!(answer.contains("takes no tables"), "{answer}");
        assert_eq!(manager.generations().current().unwrap(), before);
    }

    /// A change of a frozen zone with a key that `zone.toml` cannot hold meets the freeze first: a
    /// 409 `zone-frozen` rather than the 422 of the file.
    #[tokio::test]
    async fn a_frozen_zone_answers_the_freeze_before_the_file() {
        let (_dir, router, _manager) = four_zones_as(Role::Operator);
        let (status, _, body) =
            call(&router, patch("frozen-zone", r#"{"nosuch.key": 1}"#, &[])).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/zone-frozen"), "{body}");
    }

    /// The identifier of a creation with a key is a digest of the canonical form of the request,
    /// which does not move with the build: this one stays this one.
    #[test]
    fn the_identity_of_a_creation_is_stable() {
        let identity = super::new_zone_identity(&super::NewZone {
            id: String::from("home-arpa"),
            name: String::from("home.arpa"),
            name_server: Some(String::from("ns.home.arpa")),
            addresses: Some(vec![
                "192.168.1.2".parse().unwrap(),
                "2001:db8::2".parse().unwrap(),
            ]),
            kind: super::NewZoneKind::Primary,
            primaries: None,
            servers: None,
            serial: None,
        });
        let config::Payload::CreateFile { content, .. } = &identity else {
            panic!("{identity:?}");
        };
        assert_eq!(
            content,
            "tadoru new zone, form 2\nid 9 home-arpa\nname 9 home.arpa\n\
             name_server 12 ns.home.arpa\naddress 11 192.168.1.2\naddress 11 2001:db8::2\n"
        );
        let id = config::command_id_for_key("api", "account-1:make-home", &identity);
        assert_eq!(id.as_str(), GOLDEN);
    }

    const GOLDEN: &str = "api:e70c088e16c7f5f9ef31c24f";

    /// The kernel's word on the socket proves an operator on the three write routes: each writes
    /// with no credential, and the audit records the actor as the uid of the peer. The
    /// reads are in `zones.rs`.
    #[tokio::test]
    async fn the_socket_proves_an_operator_on_the_zone_writes() {
        let (_dir, router, manager) = four_zones_as(Role::Viewer);
        with_defaults(&manager, "increment");
        let json = [("content-type", "application/json")];
        for (method, path, body) in [
            (
                "POST",
                "/api/zones",
                r#"{"id": "home-arpa", "name": "home.arpa"}"#,
            ),
            ("PATCH", "/api/zones/home-arpa", r#"{"enabled": false}"#),
            ("DELETE", "/api/zones/static-zone", ""),
        ] {
            let (status, _, answer) = call(&router, from_socket(method, path, &json, body)).await;
            assert_eq!(status, StatusCode::OK, "{method} {path}: {answer}");
        }
        let actors: Vec<String> = manager
            .audit(0, 3)
            .unwrap()
            .into_iter()
            .map(|row| row.origin.to_string())
            .collect();
        assert!(
            actors.iter().all(|actor| actor.contains("uid:998")),
            "{actors:?}"
        );
    }

    /// A credential that arrives wins over the kernel's word: a viewer's token on the socket is a
    /// viewer, so a write is a 403. A session in a second `Cookie` header counts as the session.
    /// Off the socket, no credential is a 401.
    #[tokio::test]
    async fn a_credential_wins_over_the_socket() {
        let (_dir, router, manager) = four_zones_as(Role::Viewer);
        let bearer = format!("Bearer {}", crate::testing::TOKEN);
        let json = ("content-type", "application/json");
        let request = from_socket(
            "PATCH",
            "/api/zones/static-zone",
            &[json, ("authorization", &bearer)],
            r#"{"enabled": false}"#,
        );
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        let login = Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"user": "tester", "password": "a long enough passphrase"})
                    .to_string(),
            ))
            .unwrap();
        let response = tower::ServiceExt::oneshot(router.clone(), login)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let jar = response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let identity: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let csrf = identity["csrf"].as_str().unwrap().to_owned();
        let request = from_socket(
            "PATCH",
            "/api/zones/static-zone",
            &[
                json,
                ("cookie", "theme=dark"),
                ("cookie", &jar),
                ("x-csrf-token", &csrf),
            ],
            r#"{"enabled": false}"#,
        );
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        let off = Request::builder()
            .method("DELETE")
            .uri("/api/zones/static-zone")
            .body(Body::empty())
            .unwrap();
        let (status, _, body) = call(&router, off).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(ids(&router).await.contains(&String::from("static-zone")));
        assert_eq!(row(&router, "static-zone").await["enabled"], true);
        drop(manager);
    }

    /// A key keeps the refusal of what its route checked, so the same key after the state changed
    /// is the 409 `already-refused` and never applies: a deletion of a missing zone after the zone
    /// is made, a change of a missing zone after it is made, and a creation over an existing id
    /// after the zone is deleted. Review found the retry deleting the new zone.
    #[tokio::test]
    async fn a_key_keeps_the_refusal_of_its_check() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        with_defaults(&manager, "increment");
        let make = r#"{"id": "home-arpa", "name": "home.arpa"}"#;
        let delete = [("idempotency-key", "drop-home")];
        let off = [("idempotency-key", "turn-home-off")];
        let (status, _, body) =
            call(&router, send("DELETE", "/api/zones/home-arpa", &delete, "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let (status, _, body) =
            call(&router, patch("home-arpa", r#"{"enabled": false}"#, &off)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let (status, _, body) = call(&router, post(make, &[])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, body) =
            call(&router, send("DELETE", "/api/zones/home-arpa", &delete, "")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/already-refused"), "{body}");
        let (status, _, body) =
            call(&router, patch("home-arpa", r#"{"enabled": false}"#, &off)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/already-refused"), "{body}");
        assert_eq!(row(&router, "home-arpa").await["enabled"], true);

        let over = [("idempotency-key", "make-over")];
        let (status, _, body) = call(&router, post(make, &over)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/zone-exists"), "{body}");
        let (status, _, body) =
            call(&router, send("DELETE", "/api/zones/home-arpa", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, body) = call(&router, post(make, &over)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/already-refused"), "{body}");
        assert!(!ids(&router).await.contains(&String::from("home-arpa")));
    }

    /// Put back a view of the zones from before the last change, as a route that read the view
    /// just before another writer landed sees it.
    #[cfg(debug_assertions)]
    pub(super) fn stale_view(
        manager: &config::ConfigManager,
        view: &config::command::view::ZoneView,
    ) {
        manager.publish_view_for_tests(config::command::view::ZoneView::for_tests(
            std::sync::Arc::clone(&view.snapshot),
            view.zones().cloned().map_err(Clone::clone),
            None,
        ));
    }

    /// Replace the primary `static-zone` with a learned stub of the same id, as another writer can
    /// between the check of a route and its submit. The stub holds `zone.toml` alone, so a list of
    /// the files of the primary is not the list of the stub: a deletion that submitted the list it
    /// checked would ask for a `records.zone` that is gone.
    #[cfg(debug_assertions)]
    fn turn_into_a_stub(manager: &config::ConfigManager) {
        let path = |name: &str| std::path::PathBuf::from(format!("zones/static-zone/{name}"));
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("static-to-stub").unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::Batch(vec![
                        config::Payload::ReplaceFile {
                            path: path("zone.toml"),
                            content: "name = \"static.test\"\nkind = \"stub\"\n\
                                      primaries = [\"192.0.2.9\"]\n"
                                .into(),
                        },
                        config::Payload::DeleteFile {
                            path: path("records.zone"),
                        },
                    ]),
                },
                280,
            )
            .unwrap();
    }

    #[cfg(debug_assertions)]
    fn stub_of_static(manager: &config::ConfigManager) -> bool {
        let snapshot = manager.live().unwrap().snapshot();
        snapshot
            .stubs
            .iter()
            .any(|stub| stub.id().as_str() == "static-zone")
    }

    /// A route that checked a primary against a revision that another writer moved, so that the
    /// zone is now a learned stub, checks again rather than submitting what it checked. A deletion,
    /// which takes a stub too, deletes the stub by the files of the revision that runs, `zone.toml`
    /// alone. A deletion that submitted the list it checked, with no revision under it, would ask
    /// for the `records.zone` of the primary and fail. Review found the stub deleted or changed by
    /// a check made before it. A change lands on the stub as the applier judges its files: `enabled`
    /// turns the stub off and brings no `records.zone` back, and `default_ttl`, a key of a primary,
    /// is a 422. These check the kind of the files that land; the try again
    /// itself is held by `a_change_tries_again_where_the_revision_moved`.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_change_that_lands_after_the_check_is_checked_again() {
        for (method, body) in [
            ("DELETE", ""),
            ("PATCH", r#"{"enabled": false}"#),
            ("PATCH", r#"{"default_ttl": 600}"#),
        ] {
            let (_dir, router, manager) = four_zones_as(Role::Operator);
            let before = manager.zone_view().unwrap();
            turn_into_a_stub(&manager);
            assert!(stub_of_static(&manager));
            let revision = manager.generations().current().unwrap().unwrap();
            stale_view(&manager, &before);
            let json = [("content-type", "application/json")];
            let (status, _, answer) =
                call(&router, send(method, "/api/zones/static-zone", &json, body)).await;
            let stub = || {
                manager
                    .live()
                    .unwrap()
                    .snapshot()
                    .stubs
                    .iter()
                    .find(|stub| stub.id().as_str() == "static-zone")
                    .cloned()
            };
            match (method, body.contains("enabled")) {
                ("DELETE", _) => {
                    assert_eq!(status, StatusCode::OK, "{answer}");
                    assert!(!stub_of_static(&manager));
                    assert_eq!(files_of(&manager, "static-zone"), (None, None));
                    let applied: serde_json::Value = serde_json::from_str(&answer).unwrap();
                    assert_eq!(
                        manager.generations().current().unwrap(),
                        applied["revision"].as_u64()
                    );
                }
                (_, true) => {
                    assert_eq!(status, StatusCode::OK, "{body}: {answer}");
                    let applied: serde_json::Value = serde_json::from_str(&answer).unwrap();
                    assert_eq!(applied["revision"], revision + 1, "{body}");
                    assert!(!stub().unwrap().enabled(), "{body}");
                    let (meta, records) = files_of(&manager, "static-zone");
                    assert!(meta.unwrap().contains("enabled = false"), "{body}");
                    assert_eq!(records, None, "{body}");
                }
                (_, false) => {
                    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
                    assert!(answer.contains("is a key of a primary zone"), "{answer}");
                    assert_eq!(manager.generations().current().unwrap(), Some(revision));
                    assert!(stub().unwrap().enabled(), "{body}");
                }
            }
        }
    }

    /// A request that names the newest revision in `If-Match` is still held to the view that its
    /// route checked: with `Live` at the revision that turned the primary into a learned stub and
    /// the view of the zones a revision behind, a change that names the newest revision checks
    /// again and lands on the stub, and a deletion that names it checks again too, and deletes the
    /// stub by the files of the revision that runs. Review found `If-Match` dropping the base.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn if_match_does_not_skip_the_revision_of_the_check() {
        for (method, body) in [("DELETE", ""), ("PATCH", r#"{"enabled": false}"#)] {
            let (_dir, router, manager) = four_zones_as(Role::Operator);
            let before = manager.zone_view().unwrap();
            turn_into_a_stub(&manager);
            let revision = manager.generations().current().unwrap().unwrap();
            stale_view(&manager, &before);
            let newest = crate::entity_tag::tag_of_for_tests(&manager, revision);
            let headers = [
                ("content-type", "application/json"),
                ("if-match", newest.as_str()),
            ];
            VIEW_READS.with(|reads| reads.set(0));
            let (status, _, answer) = call(
                &router,
                send(method, "/api/zones/static-zone", &headers, body),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{method}: {answer}");
            if method == "DELETE" {
                assert!(!stub_of_static(&manager));
                assert_eq!(files_of(&manager, "static-zone"), (None, None));
                continue;
            }
            assert_eq!(VIEW_READS.with(std::cell::Cell::get), 2, "a try again");
            let applied: serde_json::Value = serde_json::from_str(&answer).unwrap();
            assert_eq!(applied["revision"], revision + 1);
            assert!(stub_of_static(&manager));
            assert_eq!(files_of(&manager, "static-zone").1, None);
        }
    }

    /// A change whose first read of the view is a revision behind the one that runs tries again:
    /// the applier refuses the base that moved, and the route reads the view again before it
    /// submits, so `patch` reads the view twice. Where the zone is gone after the read, the try
    /// again is the plain 404 of no zone, and nothing is written. Break: the change
    /// submitted with no base, which lands on its first read. Control: a change on a view that
    /// runs reads it once.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_change_tries_again_where_the_revision_moved() {
        let json = [("content-type", "application/json")];
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        VIEW_READS.with(|reads| reads.set(0));
        let (status, _, answer) = call(
            &router,
            send(
                "PATCH",
                "/api/zones/static-zone",
                &json,
                r#"{"enabled": false}"#,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(VIEW_READS.with(std::cell::Cell::get), 1, "the control");

        let (_dir, router, manager) = {
            drop((router, manager));
            four_zones_as(Role::Operator)
        };
        let before = manager.zone_view().unwrap();
        turn_into_a_stub(&manager);
        let revision = manager.generations().current().unwrap().unwrap();
        stale_view(&manager, &before);
        VIEW_READS.with(|reads| reads.set(0));
        let (status, _, answer) = call(
            &router,
            send(
                "PATCH",
                "/api/zones/static-zone",
                &json,
                r#"{"rebind_protection": false}"#,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(VIEW_READS.with(std::cell::Cell::get), 2, "a try again");
        let applied: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(applied["revision"], revision + 1);

        // The zone deleted after the read: the try again finds no zone.
        let (_dir, router, manager) = {
            drop((router, manager));
            four_zones_as(Role::Operator)
        };
        let before = manager.zone_view().unwrap();
        let (status, _, answer) =
            call(&router, send("DELETE", "/api/zones/static-zone", &[], "")).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let revision = manager.generations().current().unwrap();
        let rows = manager.audit(0, 10_000).unwrap().len();
        stale_view(&manager, &before);
        VIEW_READS.with(|reads| reads.set(0));
        let (status, _, answer) = call(
            &router,
            send(
                "PATCH",
                "/api/zones/static-zone",
                &json,
                r#"{"enabled": false}"#,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
        let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(problem["detail"], "no zone static-zone", "{answer}");
        assert_eq!(VIEW_READS.with(std::cell::Cell::get), 2);
        assert_eq!(manager.generations().current().unwrap(), revision);
        assert_eq!(manager.audit(0, 10_000).unwrap().len(), rows);
        assert_eq!(files_of(&manager, "static-zone"), (None, None));
    }

    /// A refusal of a check meets `If-Match` first: a stale one is the 409 of a revision that moved,
    /// and one that does not read is a 400, before the 404 of a zone that is not there.
    #[tokio::test]
    async fn a_refusal_meets_if_match_first() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let current = manager.generations().current().unwrap().unwrap();
        let stale = crate::entity_tag::tag_of_for_tests(&manager, current - 1);
        let (status, _, body) = call(
            &router,
            send(
                "DELETE",
                "/api/zones/nothing-here",
                &[("if-match", &stale)],
                "",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("/problems/stale-revision"), "{body}");
        let (status, _, body) = call(
            &router,
            send(
                "DELETE",
                "/api/zones/nothing-here",
                &[("if-match", "many")],
                "",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

        // A bare revision, and the running revision with another record, meet the applier under its
        // lock on this path too, with a key and without one. A keyed refusal is recorded, so a
        // retry of its key gets the same answer.
        let running = crate::entity_tag::tag_of_for_tests(&manager, current);
        let mut other = running.clone().into_bytes();
        let last = other.len() - 2;
        other[last] = if other[last] == b'0' { b'1' } else { b'0' };
        let other = String::from_utf8(other).unwrap();
        let bare = format!("\"{current}\"");
        for (sent, key) in [
            (bare.as_str(), None),
            (other.as_str(), None),
            (bare.as_str(), Some("bare-refusal")),
            (other.as_str(), Some("other-refusal")),
        ] {
            let mut headers = vec![("if-match", sent)];
            if let Some(key) = key {
                headers.push(("idempotency-key", key));
            }
            for _ in 0..2 {
                let (status, _, body) = call(
                    &router,
                    send("DELETE", "/api/zones/nothing-here", &headers, ""),
                )
                .await;
                assert_eq!(status, StatusCode::CONFLICT, "{sent} {key:?}: {body}");
            }
        }
        assert_eq!(manager.generations().current().unwrap(), Some(current));
    }

    /// Two requests with one key that race both get the first answer, whatever the order in which
    /// they meet the ledger and the applier: two creations and two deletions.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_requests_with_one_key_that_race_get_one_answer() {
        for round in 0..4 {
            let (_dir, router, manager) = four_zones_as(Role::Operator);
            with_defaults(&manager, "increment");
            let key = format!("race-{round}");
            let keyed = [("idempotency-key", key.as_str())];
            let make = r#"{"id": "home-arpa", "name": "home.arpa"}"#;
            let (one, two) = tokio::join!(
                call(&router, post(make, &keyed)),
                call(&router, post(make, &keyed))
            );
            for (status, _, body) in [&one, &two] {
                assert_eq!(*status, StatusCode::OK, "{round}: {body}");
            }
            let first: serde_json::Value = serde_json::from_str(&one.2).unwrap();
            let again: serde_json::Value = serde_json::from_str(&two.2).unwrap();
            assert_eq!(first["command"], again["command"], "{round}");
            let (one, two) = tokio::join!(
                call(&router, send("DELETE", "/api/zones/home-arpa", &keyed, "")),
                call(&router, send("DELETE", "/api/zones/home-arpa", &keyed, ""))
            );
            for (status, _, body) in [&one, &two] {
                assert_eq!(*status, StatusCode::OK, "{round}: {body}");
            }
            let first: serde_json::Value = serde_json::from_str(&one.2).unwrap();
            let again: serde_json::Value = serde_json::from_str(&two.2).unwrap();
            assert_eq!(first["command"], again["command"], "{round}");
        }
    }

    /// Where the record of the revision that the route checked does not say which files the zone
    /// holds, the deletion is a 500 and nothing is submitted or recorded.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_deletion_whose_files_cannot_be_listed_submits_nothing() {
        let (_dir, router, manager) = four_zones_as(Role::Operator);
        let view = manager.zone_view().unwrap();
        let mut snapshot = (*view.snapshot).clone();
        snapshot.revision = 999;
        manager.publish_view_for_tests(config::command::view::ZoneView::for_tests(
            std::sync::Arc::new(snapshot),
            view.zones().cloned().map_err(Clone::clone),
            None,
        ));
        let rows = manager.audit(0, 1000).unwrap().len();
        let revision = manager.generations().current().unwrap();
        for headers in [&[][..], &[("idempotency-key", "drop-unlisted")][..]] {
            let (status, _, body) = call(
                &router,
                send("DELETE", "/api/zones/static-zone", headers, ""),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{headers:?}: {body}"
            );
        }
        assert_eq!(manager.audit(0, 1000).unwrap().len(), rows);
        assert_eq!(manager.generations().current().unwrap(), revision);
        assert!(ids(&router).await.contains(&String::from("static-zone")));
    }

    /// A session cookie with no value is a credential that arrived, so a peer of the socket that
    /// sends it is refused with 401 rather than taken for the local operator, and nothing changes.
    #[tokio::test]
    async fn a_bare_session_cookie_is_a_credential_on_the_socket() {
        let (_dir, router, manager) = four_zones_as(Role::Viewer);
        let rows = manager.audit(0, 1000).unwrap().len();
        let revision = manager.generations().current().unwrap();
        let request = from_socket(
            "PATCH",
            "/api/zones/static-zone",
            &[
                ("content-type", "application/json"),
                ("cookie", "tadoru_session"),
            ],
            r#"{"enabled": false}"#,
        );
        let (status, _, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(manager.audit(0, 1000).unwrap().len(), rows);
        assert_eq!(manager.generations().current().unwrap(), revision);
    }
}
