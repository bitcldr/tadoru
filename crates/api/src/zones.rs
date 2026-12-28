//! The routes that read the zones of an operator: the
//! list, one zone, the records of a zone in pages, and its export. Each reads the revision that the
//! server runs, with the zones that its updates published since, and writes nothing. The list and
//! one zone hold the stub zones too, and one stub zone gives where its servers come from and where
//! its last refresh stands. One zone with ANAME records gives where the set of each owner stands.
//!
//! A credential with the right to view the zones reads them. The kernel's word on the socket proves a caller here too,
//! for the server's own uid and root, and a credential that arrives wins over it.

use crate::guard::Needs;
use std::sync::Arc;
use tadoru_core::rights::Level;

use axum::Json;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse as _;
use dns_proto::Serial;
use serde::Serialize;
use tadoru_core::UnixSeconds;

use crate::problem::Problem;
use crate::routes::{ZoneState, now_seconds, tagged};
use crate::unsigned::unsigned_seconds;
use crate::{ApiState, auth};

/// The cause of a stop of the serial witness, as a code. `GET /api/zones` and `GET /api/health`
/// give it beside `reason`, whose words can change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WitnessStopCode {
    /// The serial of the zone is at or past the bound of its history.
    Bound,
    /// The row of the zone in the serial witness came from a restore.
    Fenced,
    /// The serial witness was lost, so nothing says which serials the zone used.
    HistoryLost,
    /// The zone waits for the serial witness: a write of it failed, or its serial is behind the
    /// serial that the witness holds.
    Waits,
    /// A journal of the zone does not read to its end, so a freeze that was made is not known.
    FreezeUncertain,
    /// A secondary zone whose copy is behind the serial that the witness holds.
    Behind,
}

/// Each word that starts a reason of a stop of the serial witness, the reason that a stopped zone
/// can carry, and the code that the zone shows. The reason of the compound stop comes after
/// another stop.
#[cfg(test)]
pub(crate) const WITNESS_STOP_CASES: [(&str, &str, &str); 7] = [
    ("witness-bound", "witness-bound: why", "bound"),
    ("witness-fenced", "witness-fenced: why", "fenced"),
    (
        "witness-history-lost",
        "witness-history-lost: why",
        "history_lost",
    ),
    ("witness", "witness: why", "waits"),
    (
        "freeze-uncertain",
        "freeze-uncertain: why",
        "freeze_uncertain",
    ),
    ("witness-behind", "witness-behind: why", "behind"),
    (
        "witness-fenced",
        "the journal does not read. The serial witness stops it too: witness-fenced: why",
        "fenced",
    ),
];

impl WitnessStopCode {
    /// The code of the stop that `reason`, the reason of a stopped zone, names, or `None` where
    /// the serial witness does not stop the zone.
    pub(crate) fn of(reason: &str) -> Option<Self> {
        Some(match config::WitnessStop::of(reason)? {
            config::WitnessStop::Bound => Self::Bound,
            config::WitnessStop::Fenced => Self::Fenced,
            config::WitnessStop::HistoryLost => Self::HistoryLost,
            config::WitnessStop::Waits => Self::Waits,
            config::WitnessStop::FreezeUncertain => Self::FreezeUncertain,
            config::WitnessStop::Behind => Self::Behind,
        })
    }
}

/// One zone of an operator, as the server runs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ZoneRow {
    /// The id of the zone, the name of its directory under `zones/`.
    pub id: String,
    /// The apex of the zone, with its final dot.
    pub name: String,
    /// What kind of zone it is.
    pub kind: ZoneKind,
    /// Whether `zone.toml` turns the zone on. A zone turned off answers no name.
    pub enabled: bool,
    /// How the records of the zone change.
    pub state: ZoneEdits,
    /// Whether the zone serves a signed version now. It is also true for a secondary zone whose
    /// primary signs it. It is false for a zone that asks for a signature and serves none, for a held
    /// name, and for a zone turned off or stopped.
    pub signed: bool,
    /// `true` where this server can sign the zone: a primary zone, on `GET /api/zones/{id}` alone.
    /// Absent where the server does not sign zones, and for each other kind. It says nothing of
    /// what stands in the way of this zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub can_sign: Option<bool>,
    /// When the freeze was made, in seconds since 1970. Present for a frozen zone alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>)]
    pub frozen_since: Option<UnixSeconds>,
    /// What the zone answers where it is not served as usual: turned off, stopped for its
    /// journal, at its files, or unsettled, and for a secondary zone with no copy or whose copy
    /// expired. Absent where the zone answers from its records and takes the changes that its
    /// state says. It follows the stop that the server published: a copy whose deadline passed
    /// answers until its stop is published, a moment later.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub serving: Option<ZoneState>,
    /// Why the zone is not served as usual, in plain words. Present with `serving` alone. An account
    /// that cannot view every zone reads fixed words where the reason can name another zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The cause of the stop, where the serial witness stops the zone: a code that a client reads
    /// in place of the words of `reason`. Absent for every other state and for every other stop.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub witness_stop: Option<WitnessStopCode>,
    /// The serial of the SOA record of the zone. Absent for a stub zone, which serves no SOA of
    /// its own, and for a secondary zone that holds no copy yet.
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "settings::serial_number::option"
    )]
    #[schema(nullable = false, value_type = Option<u32>)]
    pub serial: Option<Serial>,
    /// How many records the zone holds: the records that it serves, or for a zone turned off the
    /// records that it serves once it is turned on. Absent for a zone stopped for its journal,
    /// because the server keeps the name of such a zone alone until a start replays it, and for a
    /// secondary zone that holds no copy or that is stopped, as one whose copy expired is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub records: Option<usize>,
    /// How many records `;off` lines turn off, counted as `records` is, and absent where it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub records_off: Option<usize>,
    /// Where the servers of a stub zone come from, and where its last refresh stands. Present for
    /// a stub zone on `GET /api/zones/{id}` alone, so the list stays small.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub stub: Option<StubRow>,
    /// Where a secondary zone copies its records from, and where its copy and its tries stand.
    /// Present for a secondary zone on `GET /api/zones/{id}` alone, so the list stays small.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub secondary: Option<crate::zone_secondary::SecondaryRow>,
    /// Each ANAME owner of the zone, in the canonical order of its names, with where its set
    /// stands. Present for a zone with ANAME records on `GET /api/zones/{id}` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub anames: Option<Vec<AnameRow>>,
    /// What `zone.toml` of the zone names for zone transfers and NOTIFY, in place of `[zones]` of
    /// `server.toml`. Present for a primary, a catalog and a secondary zone on `GET
    /// /api/zones/{id}` alone, so the list stays small. A stub zone takes none of these keys, so it
    /// has none. Where it is absent, it says nothing of the rules of the zone: it does not mean
    /// that the zone takes those of `[zones]`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub replication: Option<ReplicationRow>,
    /// The last serial that the apex of the zone served, from its row in the serial witness. A
    /// zone of the apex never serves a serial behind it. The value is the last copy of the rows
    /// that the witness published, so a write in flight can leave it behind the row on the disk
    /// for a moment. It can be ahead of `serial`: the row is written before the zone serves its new
    /// serial, and a zone that the witness stops can hold a serial behind its row until its serial
    /// moves. Present on `GET /api/zones/{id}` alone, for a zone whose apex has a row, fenced or
    /// past the bound too, and absent for a secondary zone that holds no copy yet, whatever row
    /// stands at its apex. A row stays after its zone goes, so a zone made again at the apex, under
    /// any id, counts from it.
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "settings::serial_number::option"
    )]
    #[schema(nullable = false, value_type = Option<u32>)]
    pub served_serial: Option<Serial>,
    /// The first serial of the history of the apex in the serial witness: every serial that the
    /// apex serves lies less than 2^31 past it. From the same copy as `served_serial`, and present
    /// with it alone, so absent for a secondary zone that holds no copy yet.
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "settings::serial_number::option"
    )]
    #[schema(nullable = false, value_type = Option<u32>)]
    pub first_serial: Option<Serial>,
    /// The lifetime of a new NS set, one that the zone does not serve, where an add names none,
    /// with the key of `zone.toml` that sets it. Present for a primary zone on
    /// `GET /api/zones/{id}` alone: the list leaves it out to stay small, and a stub zone takes no
    /// such key.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub ns_ttl: Option<NsTtlRow>,
    /// Whether the records of the zone take an expiry time: `record_expiry` of its `zone.toml`,
    /// `false` where the file names none. Only such a zone reads the mark `;expires=` of its
    /// files, and in any other zone that text is a comment. Present for a primary zone on
    /// `GET /api/zones/{id}` alone: the list leaves it out to stay small, and a stub zone takes no
    /// such key.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub record_expiry: Option<bool>,
    /// The lifetime of a record that an add gives where it names none, with the key of
    /// `zone.toml` that sets it. Present for a primary zone on `GET /api/zones/{id}` alone: the
    /// list leaves it out to stay small, and a stub zone takes no such key.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub default_ttl: Option<DefaultTtlRow>,
    /// How the server moves the serial of the zone, with the key `serial` of `zone.toml` that sets
    /// it. Present for a primary zone on `GET /api/zones/{id}` alone, as `default_ttl` is. It is
    /// not the serial number, which is `serial`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub serial_scheme: Option<SerialSchemeRow>,
    /// The `[update]` table of `zone.toml`, as the file writes it: who can change the zone with an
    /// RFC 2136 update, and the intervals of aging. `PATCH` writes it by its keys, `update.allow`
    /// as a list of objects in the shape of `allow`, and `update.aging.no_refresh_interval` and
    /// `update.aging.refresh_interval`, so the parts of a read go back as they came. Present for a
    /// primary zone on `GET /api/zones/{id}` alone, with both parts `null` where the file has no
    /// table. Absent where the file did not read, or the server could not read it now (no free
    /// place, or past 2 s). A line of the log says which, and the rest of the row answers as
    /// before.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub update: Option<crate::zone_update::UpdateRow>,
    /// What blocks the removal of the records of the zone at their expiry times: the next due
    /// time, and why a group past its time is still there. Present for a primary zone with
    /// `record_expiry` on `GET /api/zones/{id}` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub expiry: Option<crate::expiry::ZoneExpiryRow>,
    /// Whether the id of the zone holds a trace of a journal: a journal file, a row of the ledger,
    /// a statement of a freeze state, or history of a journal tied to it. A convert that keeps the
    /// id, or that moves another zone to it, is refused while it holds one, so a client asks for a
    /// new id first. `true` also where the look failed, did not end within 2 seconds, or found no
    /// free place, so it errs on the side of a new id. A change can land after the read, and the
    /// convert decides again. A primary that is frozen, or whose freeze state is in doubt or not read
    /// yet, takes no convert at any id, whatever this says. History of a journal that no zone is
    /// tied to counts under every id, so then every id reads `true`. Present on
    /// `GET /api/zones/{id}` alone, for a primary zone and a stub zone: the list leaves it out,
    /// because each look reads the ledger and the state root.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub journal: Option<bool>,
    /// On a catalog zone, the object with its members, as its build lists them, each with its
    /// label and its salt. On a primary or a secondary zone that names a catalog zone, the id of
    /// that catalog zone, the `catalog` of its `zone.toml`. Present on `GET /api/zones/{id}` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub catalog: Option<crate::zone_catalog::CatalogField>,
    /// The id of the catalog zone of this server that lists the zone, the `catalog` of its
    /// `zone.toml`. Absent for a zone that names none, and where the account cannot view the catalog
    /// zone: `catalog`, `catalog_groups` and `catalog_epoch` are then absent too. The catalog zone can be off or stopped, and
    /// it still lists the zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub member_of: Option<String>,
    /// The `catalog_groups` that the `zone.toml` of a primary or a secondary zone writes, which can
    /// be an empty list. Absent where it writes none. Present on `GET /api/zones/{id}` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub catalog_groups: Option<Vec<String>>,
    /// The `catalog_leaving` that the `zone.toml` of a primary or a secondary zone writes: the id
    /// of the catalog zone that the zone leaves, which lists it with a `coo`. Absent where it writes none,
    /// and where the account cannot view that catalog zone.
    /// Present on `GET /api/zones/{id}` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub catalog_leaving: Option<String>,
    /// The `catalog_epoch` that the `zone.toml` of a primary or a secondary zone writes, which can
    /// be 0. Absent where it writes none, and the label then takes the epoch 0. Present on
    /// `GET /api/zones/{id}` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub catalog_epoch: Option<u16>,
    /// The `query_from` that the `zone.toml` of a primary, a catalog or a secondary zone writes, as
    /// networks. Absent where it writes none, and then `[zones]` decides for a primary and a
    /// secondary, and loopback alone for a catalog zone. Present on `GET /api/zones/{id}` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub query_from: Option<Vec<String>>,
    /// For the local root: whether the walk reads its copy now, and why not. The list gives
    /// `in_use` and `reason` alone. `GET /api/zones/{id}` adds where the copy comes from, its
    /// serial, and the withdraw of the walk.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub local_root: Option<crate::zone_local_root::LocalRootField>,
    /// The id of the secondary catalog zone of this server that made the zone, the `member_of` of
    /// its `zone.toml`. Absent for a zone that no secondary catalog zone made, and where
    /// the account cannot view that catalog zone, and `member` is then absent too. `member_of` names
    /// the catalog zone that lists the zone, a key apart: a member can be in both.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub made_by: Option<String>,
    /// What a member of a secondary catalog zone is to its catalog: its label, its groups, its
    /// profile, and the member settings that its own `zone.toml` writes. Present on
    /// `GET /api/zones/{id}` of a member alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub member: Option<crate::zone_consumer::MemberRow>,
}

impl ZoneRow {
    /// The row of the local root `zone`, with none of the fields of its copy or its use. A local
    /// root that `zone.toml` turns off says so in `serving`.
    pub(crate) fn local_root(zone: &settings::zones::LocalRootZone) -> Self {
        Self {
            id: zone.id().as_str().to_owned(),
            name: String::from("."),
            kind: ZoneKind::LocalRoot,
            enabled: zone.enabled(),
            state: ZoneEdits::Static,
            signed: false,
            can_sign: None,
            frozen_since: None,
            serving: (!zone.enabled()).then_some(ZoneState::Off),
            reason: (!zone.enabled()).then(|| String::from(crate::zone_local_root::OFF_WORDS)),
            witness_stop: None,
            serial: None,
            records: None,
            records_off: None,
            stub: None,
            secondary: None,
            anames: None,
            replication: None,
            served_serial: None,
            first_serial: None,
            ns_ttl: None,
            record_expiry: None,
            default_ttl: None,
            serial_scheme: None,
            update: None,
            expiry: None,
            journal: None,
            catalog: None,
            member_of: None,
            catalog_groups: None,
            catalog_leaving: None,
            catalog_epoch: None,
            query_from: None,
            local_root: None,
            made_by: None,
            member: None,
        }
    }
}

/// The lifetime of an NS set of a primary zone: the key of `zone.toml`, and the value that applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct NsTtlRow {
    /// The `ns_ttl` of `zone.toml`, in seconds. `null` where the file names none, so the zone
    /// inherits. Sent back as `ns_ttl` of `PATCH /api/zones/{id}`, it changes nothing, and `null`
    /// clears it.
    #[schema(required = true)]
    pub set: Option<u32>,
    /// The lifetime of a new NS set, one that the zone does not serve, where an add names none,
    /// in seconds: `set`, else `ns_ttl` of `[zones]`, else the `default_ttl` of the zone, else
    /// `default_ttl` of `[zones]`. An add to a served NS set, the apex included, keeps the
    /// lifetime of that set.
    pub in_force: u32,
}

/// The lifetime of a record that an add gives a primary zone where it names none: the key of
/// `zone.toml`, and the value that applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct DefaultTtlRow {
    /// The `default_ttl` of `zone.toml`, in seconds. `null` where the file names none, so the zone
    /// inherits. Sent back as `default_ttl` of `PATCH /api/zones/{id}`, it changes nothing, and
    /// `null` clears it.
    #[schema(required = true)]
    pub set: Option<u32>,
    /// The lifetime that an add gives a record that names none, in seconds: `set`, else
    /// `default_ttl` of `[zones]`.
    pub in_force: u32,
}

/// The words of the schemes of a serial, as `serial` of `zone.toml` writes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum SerialSchemeWord {
    /// The old serial plus 1.
    Increment,
    /// The Unix time in seconds, where it is ahead of the old serial.
    Unixtime,
    /// `YYYYMMDD00` for the day in UTC, where it is ahead of the old serial.
    Date,
}

impl From<zone::SerialScheme> for SerialSchemeWord {
    fn from(scheme: zone::SerialScheme) -> Self {
        match scheme {
            zone::SerialScheme::Increment => Self::Increment,
            zone::SerialScheme::UnixTime => Self::Unixtime,
            zone::SerialScheme::Date => Self::Date,
        }
    }
}

/// How the server moves the serial of a primary zone: the key of `zone.toml`, and the scheme that
/// applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SerialSchemeRow {
    /// The `serial` of `zone.toml`. `null` where the file names none, so the zone inherits. Sent
    /// back as `serial` of `PATCH /api/zones/{id}`, it changes nothing, and `null` clears it.
    #[schema(required = true)]
    pub set: Option<SerialSchemeWord>,
    /// The scheme that moves the serial at a change of the zone: `set`, else `serial` of `[zones]`,
    /// else `increment`.
    pub in_force: SerialSchemeWord,
}

/// What `zone.toml` of a primary zone names for zone transfers and NOTIFY. Each field replaces the
/// same key of `[zones]` of `server.toml` whole. A field is `null` where `zone.toml` names nothing
/// for it, so the zone takes what `[zones]` names, which `GET /api/server` answers. `null` is not
/// an empty value: a table with no rule, or an empty list, names nobody, whatever `[zones]` names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ReplicationRow {
    /// Who can transfer the zone: the `[transfer]` table of `zone.toml`. `null` where the file
    /// holds no `[transfer]` table, so the zone takes `zones.transfer` of `server.toml`, or, for a
    /// member of a secondary catalog zone, the rules of its catalog first.
    #[schema(required = true)]
    pub transfer: Option<TransferRow>,
    /// The secondaries that the zone notifies when its serial changes: the `notify` list of
    /// `zone.toml`, in the order of the file, each an address with its port, such as
    /// `192.0.2.53:53` or `[2001:db8::53]:5300`. `null` where the file names no `notify`, so the
    /// zone notifies the list of `[zones]`, or a member of a secondary catalog zone the list of its
    /// catalog first. An empty list where the file names `notify = []`, so
    /// the zone notifies nobody. Sent back as `notify` of `PATCH /api/zones/{id}`, the list
    /// changes nothing.
    #[schema(required = true)]
    pub notify: Option<Vec<String>>,
    /// The TSIG key that signs the NOTIFY of the zone: the `notify_key` of `zone.toml`, in lower
    /// case and without its last dot, such as `notify.example.com`. `null` where the file names
    /// none. The zone then takes `zones.notify_key` of `server.toml`, and a member of a secondary
    /// catalog zone first the key of its profile or of `member` of its catalog. Its NOTIFY goes
    /// unsigned where no place names one. A zone whose key the server does not hold sends no
    /// NOTIFY. A member shows the key of its own file alone, not the key that it takes from its
    /// catalog, so the row sent back writes no key there.
    #[schema(required = true)]
    pub notify_key: Option<String>,
    /// The TSIG key of the primaries of a secondary zone: the `primary_key` of `zone.toml`, in
    /// lower case and without its last dot, such as `xfr.example.com`. The zone signs its checks
    /// and its transfers with it, and takes a NOTIFY only where it signed it. `null` where the file
    /// names none, and for a zone of another kind. A secondary catalog zone shows the key of its
    /// own copy. A member of one shows the key of its own file alone, not the key that it takes
    /// from `member` or a profile of its catalog, so the row sent back writes no key there.
    #[schema(required = true)]
    pub primary_key: Option<String>,
}

/// The `[transfer]` table of the `zone.toml` of a zone: who can transfer it, in place of the rules
/// of `[zones]` whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TransferRow {
    /// The `[[transfer.allow]]` rules, in the order of the file. An empty list where the table
    /// holds no rule, which closes the zone to every client. One rule that allows a client is
    /// enough. The client also needs to be inside the `query_from` of the zone, and inside the
    /// `query_from` of each zone of this server below it.
    pub allow: Vec<TransferRuleRow>,
}

/// One `[[transfer.allow]]` rule of a zone. A client that matches each condition of the rule can
/// transfer the zone. A rule has `from`, `key`, `client_certificate`, or more than one of them.
/// Send it back as it reads, `encrypted` and `client_certificate` included, and the rule stays as
/// it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TransferRuleRow {
    /// The networks that a client comes from, in the order of the file: 1 to 64, each an address
    /// alone or an address with its prefix length, such as `192.0.2.53` or `198.51.100.0/28`.
    /// Absent where the rule names no network, so a client of any address matches it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub from: Option<Vec<String>>,
    /// The TSIG keys that sign the request, in the order of the file: 1 to 8 names, each in lower
    /// case without its last dot. Absent where the rule names no key, so an unsigned request
    /// matches it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub key: Option<Vec<String>>,
    /// Whether the request must come over DNS over TLS on TLS 1.3, or over DNS over QUIC. Always
    /// present.
    pub encrypted: bool,
    /// The pins of the client certificates that the rule takes, in the order of the file: 1 to 8,
    /// each the SHA-256 of the SubjectPublicKeyInfo of a certificate in padded standard base64.
    /// Absent where the rule names none. A rule with pins needs TLS or QUIC whatever `encrypted`
    /// says.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub client_certificate: Option<Vec<String>>,
}

/// One ANAME owner of a zone, and where its set stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct AnameRow {
    /// The owner, with its final dot. A wildcard owner is written as one.
    pub owner: String,
    /// Where its set stood at the last sample of the flattening task, which runs at each revision
    /// and every ten seconds, as `dns_aname_sets` counts it.
    pub state: AnameState,
    /// When a lookup last wrote its set, in seconds since 1970, since the server started or the
    /// ANAME records of the owner changed. Absent before the first.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub succeeded: Option<UnixSeconds>,
    /// When the sample that gives `state` was taken, in seconds since 1970. Absent where no
    /// sample holds the owner yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub checked: Option<UnixSeconds>,
}

/// Where the set of an ANAME owner stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnameState {
    /// Within its lifetime, or past it and waiting for a lookup that has not failed.
    Fresh,
    /// Past its lifetime after a failed lookup, or a wait that ran out, and before its stale
    /// limit of a day. It answers with a lifetime of 30 seconds.
    Stale,
    /// No set: none was read yet, a rule of the zone dropped it, or it passed its stale limit. An
    /// owner that the task looks up answers SERVFAIL then. An owner that it does not look up, as in
    /// a zone turned off or an owner that a narrower zone holds, gets whatever answers its name
    /// instead.
    Missing,
    /// The report of the flattening task comes from another revision than this answer, as for a
    /// moment after a change of the configuration. Read the zone again.
    Pending,
}

/// What kind of zone it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ZoneKind {
    /// The records are in `records.zone` of this server.
    Primary,
    /// A stub zone: no answer of its own, only the servers that the walk starts at for the names
    /// under it. It takes no update and no change of records, so its `state` is
    /// `static`.
    Stub,
    /// A catalog zone (RFC 9432): the server builds its records from the zones that name it in
    /// `catalog` of their `zone.toml`, and other servers transfer it to learn the list. It takes
    /// no update and no change of records, so its `state` is `static`.
    Catalog,
    /// A secondary zone: the server copies its records from its primaries by zone transfer. It
    /// takes no update and no change of records, so its `state` is `static`.
    Secondary,
    /// The local root: a copy of the root zone that the walk of this server reads in place of the
    /// root servers. It answers no client, takes no update and no change of records, and no route
    /// reads its records, so its `state` is `static`.
    LocalRoot,
    /// A secondary catalog zone (RFC 9432): a secondary whose records are a catalog zone of
    /// another server, from which this server makes a member, a secondary zone, for each zone that
    /// it lists. It takes no update and no change of records, so its `state` is `static`.
    SecondaryCatalog,
}

/// The servers of a stub zone, and where its last refresh stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct StubRow {
    /// Where the servers come from.
    pub source: StubKind,
    /// The `dnssec` setting of this stub in `zone.toml`: `validate` where the file has no such
    /// key. It is a setting, not the whole effect: an insecure `[[forward]]` or stub above this
    /// one turns validation off for the names below it, whatever this says.
    pub dnssec: StubDnssec,
    /// The `rebind_protection` setting of this stub in `zone.toml`: `true` where the file has no
    /// such key. It has effect only while the rebinding check of `server.toml` is on.
    pub rebind_protection: bool,
    /// The primaries that a learned stub asks, as `zone.toml` names them. Empty for a static
    /// stub.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub primaries: Vec<String>,
    /// The primaries that the servers below were learned from. They differ from `primaries` for a
    /// moment after a revision changes them, until the refresh task forgets the old servers.
    /// Empty where `refreshed` is absent.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub learned_from: Vec<String>,
    /// Where the last refresh of the route in force stands now, read from the clock at each
    /// request, or `pending` for a stub whose route is not in force yet. Absent for a static stub
    /// whose route is in force, and for a stub that `zone.toml` turns off, which has no route and
    /// no refresh.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub state: Option<StubState>,
    /// When the last refresh that worked was, in seconds since 1970. Absent before the first, and
    /// for a static stub.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub refreshed: Option<UnixSeconds>,
    /// The timers of the last refresh, from the SOA of the primary, held to their bounds. Absent
    /// where `refreshed` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub timers: Option<StubTimersRow>,
    /// The servers that the walk starts at: the NS set and the addresses. Empty for a learned
    /// stub before its first refresh, for a stub whose route is not in force, and for a stub that
    /// is off.
    pub servers: Vec<StubServerRow>,
    /// The last try of a learned stub that is on and that the refresh task follows, from its
    /// report. Absent before the first try of this run of the server, and for a static stub.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub last_try: Option<LastTryRow>,
    /// Whether a try of the stub runs. Absent where the refresh task does not follow the stub,
    /// and for a static stub.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub running: Option<bool>,
    /// The first time, in seconds since 1970, from which `POST /api/zones/{id}/refresh` can start
    /// a try: a minute after the start of the last try, whatever started it. After the wall clock
    /// moved back past that start, it reads the time of this read, while an ask can still meet
    /// the minute for up to a minute. Absent where `last_try` and `running` are, and before the
    /// first try starts.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub next_refresh_at: Option<UnixSeconds>,
}

/// The last try of a learned stub that ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct LastTryRow {
    /// When the try ended, in seconds since 1970.
    #[schema(value_type = u64)]
    pub at: UnixSeconds,
    /// How it ended.
    pub outcome: TryOutcome,
    /// The words of the server, at most 512 bytes: the primary that answered and the servers that
    /// it taught, or each primary and why it failed, such as a refusal or a timeout.
    pub detail: String,
}

/// How a try of a learned stub ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TryOutcome {
    /// A primary answered, and the stub keeps what it learned.
    Succeeded,
    /// No primary taught the stub anything, or what it learned was not kept.
    Failed,
}

/// Where the servers of a stub zone come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StubKind {
    /// The NS set and the addresses that `records.zone` holds.
    Static,
    /// Learned from the primaries of `zone.toml`, and refreshed on the timers of their SOA.
    Learned,
}

/// The `dnssec` setting of a stub zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StubDnssec {
    /// The stub asks for validation, as for every other name. An insecure `[[forward]]` or stub
    /// above it still turns validation off.
    Validate,
    /// The operator says that the chain to the root is absent or broken under this stub, so its
    /// answers are not validated.
    Insecure,
}

/// Where the last refresh of a learned stub stands at one time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StubState {
    /// Within the refresh of its last refresh.
    Fresh,
    /// Past the refresh and within the expire: a refresh is due, and the servers are still used.
    /// A refresh later than the clock, after the clock moved back, is due too.
    Due,
    /// Past the expire: the walk under the stub answers SERVFAIL until a refresh succeeds.
    Expired,
    /// No refresh worked yet, so the walk under the stub answers SERVFAIL.
    Unlearned,
    /// The routes in force come from another revision than this answer, as for a moment after a
    /// change of the configuration. Read the zone again.
    Pending,
}

/// The timers of the last refresh of a learned stub, in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct StubTimersRow {
    /// How long the servers are good before the server asks a primary again.
    pub refresh: u64,
    /// How long it waits after a refresh that failed.
    pub retry: u64,
    /// How long the servers stay usable without a refresh that works.
    pub expire: u64,
}

/// One server of a stub zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct StubServerRow {
    /// The name of the server, with its final dot.
    pub name: String,
    /// Its addresses where the stub holds them. Empty for a server outside the zone, whose
    /// addresses come from the ordinary path.
    pub addresses: Vec<String>,
}

/// How the records of a zone change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ZoneEdits {
    /// `zone.toml` names an update policy, so dynamic updates change the records, and a hand edit
    /// of its files waits for a freeze.
    Dynamic,
    /// The zone is frozen: it takes no update and no change through the API, and an edit of its
    /// files waits for the thaw.
    Frozen,
    /// No update policy: the records change through the files alone. A catalog zone is static
    /// too: its records change with the zones that name it. A secondary zone is static too: its
    /// records change with each copy from its primaries.
    Static,
}

/// The zones of an operator, by id.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `zones` or on one zone, or the server's own uid or root on the socket. The list holds
/// the zones that the caller can view.
#[utoipa::path(
    get,
    path = "/api/zones",
    tag = "zones",
    responses(
        (
            status = 200,
            body = Vec<ZoneRow>,
            description = "Each zone of an operator that the running revision holds and that the account can view, by id, the local root among them with `in_use` and `reason` in `local_root`. A zone that the server holds itself, such as `localhost`, is not listed",
            example = json!([{"id": "example-net", "name": "example.net.", "kind": "primary", "enabled": true, "state": "dynamic", "serial": 2026101801, "records": 12, "records_off": 1}, {"id": "lab-test", "name": "lab.test.", "kind": "primary", "enabled": true, "state": "frozen", "frozen_since": 1789137404, "serial": 7, "records": 3, "records_off": 0}]),
        ),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account has no right to view this (`forbidden`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The read of the zones did not finish"),
    ),
)]
pub async fn list(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    let caller =
        match auth::reader_or_socket(&state, &headers, local, client, Needs::Zones, now_seconds)
            .await
        {
            Ok(caller) => caller,
            Err(problem) => return problem.into_response(),
        };
    let listed = view_of(&state).and_then(|view| {
        let mut rows = rows_in(&state, &view, None)?;
        shown_to(&state, &caller, &view.snapshot, &mut rows);
        Ok(rows)
    });
    match listed {
        Ok(rows) => Json(rows).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// One zone of an operator.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `zones` or on this zone, or the server's own uid or root on the socket.
#[utoipa::path(
    get,
    path = "/api/zones/{id}",
    tag = "zones",
    params(("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`")),
    responses(
        (
            status = 200,
            body = ZoneRow,
            description = "The zone, as the list shows it. A stub zone adds `stub`: where its servers come from, its `dnssec` and `rebind_protection` settings, and where its last refresh stands. A secondary zone adds `secondary`: its primaries, its `notify_from`, the bounds of its timers, where its copy stands as `state`, the copy it holds with its `serial`, the primary that sent it as `from`, the end of its transfer as `transferred`, its last check that found it current as `checked`, and its `expires`, the timers of that copy, and its last try with the times of the next check and of the next ask. It names the `zonemd` of its `zone.toml`, or `null` where it takes `zones.zonemd`, and the last ZONEMD verification of a copy as `verification`. A secondary zone with no copy yet, or whose copy expired, names that in `serving`, as `unloaded` or `expired`, and carries no `records` count. A zone with ANAME records adds `anames`: where the set of each owner stands. A primary, a catalog or a secondary zone adds `replication`: what its `zone.toml` names for zone transfers and NOTIFY, with `null` for a key that it leaves to `[zones]`. A primary zone also adds `ns_ttl`: the `ns_ttl` of its `zone.toml` or null, and the lifetime of a new NS set. A primary zone also adds `record_expiry`: whether its records take an expiry time. A primary zone also adds `default_ttl` and `serial_scheme`, each with the key of its `zone.toml` as `set` (null where the file names none) and the value that applies as `in_force`, and `update`: its `[update]` table as the file writes it, which `PATCH` writes by `update.allow` and the two keys of `update.aging`, with `allow` and `aging` null where the file has none, and absent where the file did not read, or the server could not read it now (no free place, or past 2 s), and a line of the log says which. A catalog zone adds `catalog`: an object with each member that it lists, with its label, its groups, its `coo` and its salt, and takes none of `ns_ttl`, `record_expiry`, `default_ttl`, `serial_scheme` and `update`. A primary, a catalog or a secondary zone adds `query_from` where its `zone.toml` writes it. A primary that names a catalog zone adds `catalog`, the id of that catalog zone, and each of `catalog_groups`, `catalog_leaving` and `catalog_epoch` that its `zone.toml` writes. A secondary catalog zone adds `catalog` as an object of its own: its `member_names` and `max_members`, its `member` table and its `group` profiles in the shape that `PATCH` takes, its members, the members that its last plan refused, a plan that waits, its last sync, and its `state`, `pending` until the refresh task plans it. A member of a secondary catalog zone adds `made_by`, the id of that catalog zone, and `member`: its label, its groups, its profile and the member settings that its own `zone.toml` writes. Each of these keys is absent where it does not apply, never null. A zone whose apex has a row in the serial witness adds `served_serial` and `first_serial`: the last serial that the apex served, and the first serial of its history. Every zone adds `journal`: whether its id holds a trace of a journal, which a convert that keeps the id refuses. The local root adds `secondary`, with its sources in `primaries`, `notify_from` `null` and `zonemd` `require`, and `local_root`: whether the walk reads its copy now (`in_use`), why not (`reason`), where the copy comes from (`sources`), its `serial`, and the `withdrawn` of the walk. Until the refresh task follows this local root, `reason` is `pending` and no field of the tries shows. The `expires` of its copy is the deadline of the SOA timers: the walk also stops at the end of the signatures over the apex, and `reason` says `expired` then",
            headers(
                ("etag" = String, description = "The revision this answer is from, with its record, which `If-Match` of `PATCH` and `DELETE` takes. The stub state and the ANAME states move with no new revision"),
                ("cache-control" = String, description = "`no-store`, because the states move with no new revision"),
            ),
            example = json!({"id": "corp-example", "name": "corp.example.", "kind": "stub", "enabled": true, "state": "static", "stub": {"source": "learned", "dnssec": "validate", "rebind_protection": true, "primaries": ["10.0.0.53:53"], "state": "fresh", "refreshed": 1789137404, "timers": {"refresh": 3600, "retry": 600, "expire": 604800}, "servers": [{"name": "dc1.corp.example.", "addresses": ["10.0.0.53"]}]}}),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone: lower-case letters, digits and hyphens, 40 at most"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account has no right to view this (`forbidden`)"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator and no local root with this id. A zone that the account cannot view answers the same"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The read of the zones did not finish"),
    ),
)]
pub async fn one(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
) -> axum::response::Response {
    let need = Needs::Zone(Level::View);
    let caller =
        match auth::reader_or_socket(&state, &headers, local, client, need, now_seconds).await {
            Ok(caller) => caller,
            Err(problem) => return problem.into_response(),
        };
    let id = match zone_for(&state, &caller, path, need) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    let view = match seen_by(&state, &caller, &id) {
        Ok(view) => view,
        Err(problem) => return problem.into_response(),
    };
    // The local root has a read of its own: no set of zones holds it.
    if let Some(local) = view
        .snapshot
        .local_root
        .as_ref()
        .filter(|zone| zone.id() == &id)
    {
        if let Err(problem) = statuses_of(&view) {
            return problem.into_response();
        }
        let journal = journal_of(&state, &id).await;
        // Both clocks are read once, so the gate judges the wall clock that the age counts from.
        let at = (std::time::SystemTime::now(), std::time::Instant::now());
        let mut row = crate::zone_local_root::one_of(&state, &view.snapshot, local, at);
        row.journal = Some(journal);
        let answer = tagged(&state, view.snapshot.revision.value(), Json(row)).await;
        return ([(axum::http::header::CACHE_CONTROL, "no-store")], answer).into_response();
    }
    match rows_in(&state, &view, Some(&id)) {
        Ok(rows) => match rows.into_iter().next() {
            Some(mut row) => {
                let revision = view.snapshot.revision;
                // The look of the journal first, so no guard of a published state is held while
                // it waits on its blocking thread.
                row.journal = Some(journal_of(&state, &id).await);
                // The `zone.toml` of a secondary, for its bounds, on a blocking thread too.
                let secondary = view.snapshot.secondaries.contains(&id);
                let settings = match secondary {
                    true => crate::zone_secondary::settings_of(&state, &view.snapshot, &id).await,
                    false => None,
                };
                row.stub = view
                    .snapshot
                    .stubs
                    .iter()
                    .find(|stub| stub.id() == &id)
                    .map(|stub| {
                        let rule = view
                            .snapshot
                            .stub_rules
                            .iter()
                            .find(|rule| rule.apex() == stub.apex());
                        let in_force = state.stubs_in_force.load();
                        let route = (in_force.revision == revision)
                            .then(|| in_force.stubs.get(&id))
                            .flatten();
                        let now = std::time::SystemTime::now();
                        let mut row = stub_row(stub, rule, route, now);
                        let tries = state.stub_refresh.as_ref().map(|refresh| refresh.tries());
                        let tried = tries.as_ref().and_then(|tries| tries.stubs.get(&id));
                        with_tries(&mut row, stub, tried, now);
                        row
                    });
                let zone = view
                    .snapshot
                    .zones
                    .iter()
                    .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == &id);
                row.anames = zone
                    .map(|zone| aname_rows(zone, &state.anames.load(), revision.value()))
                    .filter(|rows| !rows.is_empty());
                row.replication = zone.map(|zone| replication_row(zone.overrides()));
                row.secondary = zone.filter(|_| secondary).map(|zone| {
                    let tries = state
                        .secondary_refresh
                        .as_ref()
                        .map(crate::CopyRefresh::tries);
                    crate::zone_secondary::row_of(
                        zone,
                        settings.as_ref(),
                        view.snapshot.encrypted_secondaries.get(&id),
                        tries.as_deref().map(|tries| &**tries),
                        std::time::SystemTime::now(),
                    )
                });
                // A catalog zone lists its members, and takes none of the keys of the records of a
                // primary below.
                let catalog =
                    zone.filter(|zone| crate::zone_catalog::is_catalog(&view.snapshot, zone.id()));
                // A secondary catalog zone gives its scope, its settings and its last plan. A zone
                // that names a catalog zone of this server gives its id, from its own key.
                let member = zone.and_then(|zone| zone.overrides().member());
                let consumer = crate::zone_consumer::consumer_row(
                    &view.snapshot,
                    &id,
                    state.secondary_refresh.as_ref(),
                );
                row.catalog = match (catalog, consumer) {
                    (Some(catalog), _) => crate::zone_catalog::catalog_row(&view.snapshot, catalog)
                        .map(crate::zone_catalog::CatalogField::Members),
                    (None, Some(consumer)) => Some(crate::zone_catalog::CatalogField::Consumer(
                        Box::new(consumer),
                    )),
                    (None, None) => member.map(|member| {
                        crate::zone_catalog::CatalogField::Of(member.catalog().as_str().to_owned())
                    }),
                };
                row.member = zone
                    .and_then(|zone| zone.overrides().consumer())
                    .map(crate::zone_consumer::MemberRow::of);
                row.catalog_groups =
                    member.and_then(|member| member.groups().map(<[String]>::to_vec));
                row.catalog_leaving = member
                    .and_then(zone::Member::leaving)
                    .map(|leaving| leaving.as_str().to_owned());
                row.catalog_epoch = member.and_then(zone::Member::epoch);
                row.query_from = zone
                    .and_then(|zone| zone.overrides().query_from_written())
                    .map(|nets| nets.iter().map(ToString::to_string).collect());
                // A secondary takes none of the keys of the records of a primary either.
                let primary = zone.filter(|_| catalog.is_none() && !secondary);
                row.ns_ttl = primary.map(|zone| NsTtlRow {
                    set: zone.overrides().ns_ttl(),
                    in_force: view
                        .snapshot
                        .server
                        .zone_defaults()
                        .ns_lifetime(zone.overrides()),
                });
                row.record_expiry = primary.map(zone::Zone::record_expiry);
                row.can_sign = primary
                    .filter(|_| settings::zones::signing_is_open())
                    .map(|_| true);
                row.default_ttl = primary.map(|zone| {
                    let defaults = view.snapshot.server.zone_defaults();
                    DefaultTtlRow {
                        set: zone.overrides().default_ttl(),
                        in_force: zone
                            .overrides()
                            .default_ttl()
                            .unwrap_or_else(|| defaults.default_ttl()),
                    }
                });
                row.serial_scheme = primary.map(|zone| {
                    let defaults = view.snapshot.server.zone_defaults();
                    SerialSchemeRow {
                        set: zone.overrides().serial().map(SerialSchemeWord::from),
                        in_force: zone
                            .overrides()
                            .serial()
                            .unwrap_or_else(|| defaults.serial())
                            .into(),
                    }
                });
                // The raw file of the revision, on a blocking thread: the checked policy is not
                // what the file says.
                if let Some(id) = primary.map(|zone| zone.id().clone()) {
                    row.update = crate::zone_update::update_of(&state, revision.value(), &id).await;
                }
                // From the zone that the route serves, and the report of the scheduler where it
                // read the zone at the same version.
                let report = state.expiry.as_ref().map(crate::Published::load);
                row.expiry = primary.filter(|zone| zone.record_expiry()).map(|zone| {
                    crate::expiry::row_of(
                        zone,
                        view.records_version(&id).as_deref(),
                        report.as_deref().map(std::convert::AsRef::as_ref),
                        UnixSeconds::new(now_seconds()),
                    )
                });
                // The row of the apex, from the copy that the witness stores at each change of
                // its rows, so the read takes no lock that a writer holds through its sync.
                if let Some((first, served)) = zone
                    .filter(|zone| zone.held_soa().is_some())
                    .and_then(|zone| state.config.witness().witness_serials(zone.apex()))
                {
                    row.first_serial = Some(first);
                    row.served_serial = Some(served);
                }
                let mut shown = vec![row];
                shown_to(&state, &caller, &view.snapshot, &mut shown);
                let Some(row) = shown.pop() else {
                    return absent(&id).into_response();
                };
                // The stub state moves with the clock and the ANAME states with each sample, with
                // no new revision, so no cache keeps the answer. The entity tag is the revision
                // and its record, which `If-Match` of a change takes.
                let answer = tagged(&state, revision.value(), Json(row)).await;
                ([(axum::http::header::CACHE_CONTROL, "no-store")], answer).into_response()
            }
            None => absent(&id).into_response(),
        },
        Err(problem) => problem.into_response(),
    }
}

/// How long the look for a trace of a journal under an id may take, for `journal` in the read of
/// one zone. The read has no deadline of its own below the bound of every request, so the look has
/// this one, and a look past it reads as a trace.
const JOURNAL_LOOK: std::time::Duration = std::time::Duration::from_secs(2);

/// Whether the id `id` holds a trace of a journal, for `journal` in the read of one zone: the look
/// that every writer meets, on a blocking thread, with a place of [`crate::LOOKING_AT_ONCE`] and in
/// [`JOURNAL_LOOK`]. It takes no lock of the applier. With no place free it does not wait. A look
/// that fails, that runs out of time or whose task ends without an answer reads as a trace, as the
/// convert counts a look that fails. The look keeps its place until it ends, past its time too.
pub(crate) async fn journal_of(state: &ApiState, id: &zone::ZoneId) -> bool {
    let Ok(place) = Arc::clone(&state.looking).try_acquire_owned() else {
        return true;
    };
    let config = Arc::clone(&state.config);
    let id = id.clone();
    let look = tokio::task::spawn_blocking(move || {
        let _place = place;
        config.zones().holds_journal_trace(&id)
    });
    !matches!(
        tokio::time::timeout(JOURNAL_LOOK, look).await,
        Ok(Ok(false))
    )
}

/// Leave in `rows` what `caller` can view of `snapshot`: the zones, and in each row no id of a catalog
/// zone that is hidden from the caller.
fn shown_to(
    state: &ApiState,
    caller: &auth::Caller,
    snapshot: &settings::Snapshot,
    rows: &mut Vec<ZoneRow>,
) {
    if caller.views_every_zone() {
        return;
    }
    let sees = |id: &str| zone::ZoneId::new(id).is_ok_and(|id| caller.sees(snapshot, &id));
    rows.retain(|row| sees(&row.id));
    for row in rows {
        let waits = row.serving == Some(ZoneState::Unsettled);
        row.reason = row
            .reason
            .take()
            .map(|reason| caller.state_reason(state, waits, reason));
        // What the zone is to a hidden catalog zone goes with the id of that zone.
        if row.made_by.take_if(|id| !sees(id)).is_some() {
            row.member = None;
        }
        if row.member_of.take_if(|id| !sees(id)).is_some() {
            row.catalog = None;
            row.catalog_groups = None;
            row.catalog_epoch = None;
        }
        row.catalog_leaving.take_if(|id| !sees(id));
        if let Some(crate::zone_catalog::CatalogField::Consumer(consumer)) = &mut row.catalog {
            consumer.withhold();
        }
    }
}

/// The tries of the learned stub `stub` that is on, from `tried`, the report of the refresh task,
/// into `row`, with the time of the next refresh judged at `now`.
fn with_tries(
    row: &mut StubRow,
    stub: &zone::StubZone,
    tried: Option<&zone::StubTry>,
    now: std::time::SystemTime,
) {
    let learned = matches!(stub.source(), zone::StubSource::Learned { .. });
    let Some(tried) = tried.filter(|_| learned && stub.enabled()) else {
        return;
    };
    row.last_try = tried.last_try.as_ref().map(|last| LastTryRow {
        at: UnixSeconds::of(last.at()),
        outcome: match last.outcome() {
            zone::TryOutcome::Succeeded => TryOutcome::Succeeded,
            zone::TryOutcome::Failed => TryOutcome::Failed,
        },
        detail: last.detail().to_owned(),
    });
    row.running = Some(tried.running);
    row.next_refresh_at = tried
        .next_refresh_at(now)
        .map(crate::zone_refresh::seconds_up);
}

/// The rows of `view`, or of the one zone `only`: the zones of an operator, the stub zones and the local
/// root, by id. The view is one pointer with no lock, and its snapshot and its states belong to one
/// moment. A view whose states do not read, such as one whose revision has no record that reads, is a 503
/// rather than a zone that reads as healthy. The row of the local root reads the look of its slot through `state`.
fn rows_in(
    state: &ApiState,
    view: &config::command::view::ZoneView,
    only: Option<&zone::ZoneId>,
) -> Result<Vec<ZoneRow>, Problem> {
    let statuses = statuses_of(view)?;
    let mut rows: Vec<ZoneRow> = view
        .snapshot
        .zones
        .iter()
        .filter(|zone| zone.origin() == zone::Origin::Operator)
        .filter(|zone| only.is_none_or(|only| zone.id() == only))
        .map(|zone| {
            let serving = statuses
                .get(zone.id())
                .and_then(|status| status.serving.as_ref());
            let kind = match (
                crate::zone_catalog::is_catalog(&view.snapshot, zone.id()),
                crate::zone_consumer::is_secondary_catalog(&view.snapshot, zone.id()),
                view.snapshot.secondaries.contains(zone.id()),
            ) {
                (true, ..) => ZoneKind::Catalog,
                (false, true, _) => ZoneKind::SecondaryCatalog,
                (false, false, true) => ZoneKind::Secondary,
                (false, false, false) => ZoneKind::Primary,
            };
            row_of(
                zone,
                kind,
                serving.map(|(state, reason)| (*state, reason.as_ref())),
            )
        })
        .collect();
    rows.extend(
        view.snapshot
            .stubs
            .iter()
            .filter(|stub| only.is_none_or(|only| stub.id() == only))
            .map(stub_row_of),
    );
    rows.extend(
        view.snapshot
            .local_root
            .iter()
            .filter(|zone| only.is_none_or(|only| zone.id() == only))
            .map(|zone| {
                crate::zone_local_root::row_of(
                    state,
                    &view.snapshot,
                    zone,
                    std::time::SystemTime::now(),
                )
            }),
    );
    rows.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(rows)
}

/// The row of the stub zone `stub`. A stub takes no update, so its state is `static`, and it has
/// no serial and no records of its own. A stub that `zone.toml` turns off is `off`.
fn stub_row_of(stub: &zone::StubZone) -> ZoneRow {
    ZoneRow {
        id: stub.id().as_str().to_owned(),
        name: stub.apex().to_string(),
        kind: ZoneKind::Stub,
        enabled: stub.enabled(),
        state: ZoneEdits::Static,
        signed: false,
        can_sign: None,
        frozen_since: None,
        serving: (!stub.enabled()).then_some(ZoneState::Off),
        reason: (!stub.enabled()).then(|| {
            String::from("`zone.toml` turns the stub zone off, so no walk starts at its servers")
        }),
        witness_stop: None,
        serial: None,
        records: None,
        records_off: None,
        stub: None,
        secondary: None,
        anames: None,
        replication: None,
        served_serial: None,
        first_serial: None,
        ns_ttl: None,
        record_expiry: None,
        default_ttl: None,
        serial_scheme: None,
        update: None,
        expiry: None,
        journal: None,
        catalog: None,
        member_of: None,
        catalog_groups: None,
        catalog_leaving: None,
        catalog_epoch: None,
        query_from: None,
        local_root: None,
        made_by: None,
        member: None,
    }
}

/// What `overrides`, the values of the `zone.toml` of a zone, name for zone transfers and NOTIFY.
/// Each is `None` where the file names none, and the value of the file where it names one, a table
/// with no rule and an empty list included: the value of `zone.toml` alone, never what `[zones]`
/// gives the zone. A member of a secondary catalog zone shows only what its own file writes, not
/// what it takes from its catalog, so the row sent back as a `PATCH` writes nothing into the file
/// of the member.
fn replication_row(overrides: &zone::Overrides) -> ReplicationRow {
    ReplicationRow {
        transfer: overrides.transfer_written().map(transfer_row),
        notify: overrides
            .notify_written()
            .map(|list| list.targets().iter().map(ToString::to_string).collect()),
        notify_key: overrides
            .notify_key_written()
            .map(settings::transfer::shown_key),
        primary_key: overrides
            .primary_key_written()
            .map(settings::transfer::shown_key),
    }
}

/// The `[transfer]` table of `rules`, each rule with its networks, the names of its keys, its
/// channel and its pins.
pub(crate) fn transfer_row(rules: &zone::TransferRules) -> TransferRow {
    TransferRow {
        allow: rules
            .rules()
            .iter()
            .map(|rule| TransferRuleRow {
                from: (!rule.networks().is_empty())
                    .then(|| rule.networks().iter().map(ToString::to_string).collect()),
                key: (!rule.keys().is_empty()).then(|| {
                    rule.keys()
                        .iter()
                        .map(|key| settings::transfer::shown_key(key))
                        .collect()
                }),
                encrypted: rule.encrypted(),
                client_certificate: (!rule.client_keys().is_empty())
                    .then(|| rule.client_keys().iter().map(ToString::to_string).collect()),
            })
            .collect(),
    }
}

/// Each ANAME owner of `zone`, in the canonical order of RFC 4034 section 6.1, with where its set
/// stands in `report`, which is of the revision `revision` of the view or is pending. An owner
/// that the report does not hold has no set: the task did not look it up yet, or does not look it
/// up, as for a zone turned off.
fn aname_rows(
    zone: &zone::Zone,
    report: &tadoru_core::AnameReport,
    revision: u64,
) -> Vec<AnameRow> {
    let mut owners = zone.anames();
    owners.sort_by(|left, right| left.name().canonical_cmp(right.name()));
    owners
        .into_iter()
        .map(|owner| {
            // A report of another revision says nothing of the owners of this one: an owner whose
            // targets changed keeps its name, and its old set is gone.
            if report.revision != revision {
                return AnameRow {
                    owner: owner.name().to_string(),
                    state: AnameState::Pending,
                    succeeded: None,
                    checked: None,
                };
            }
            let key = (zone.id().as_str().to_owned(), owner.name().clone());
            let held = report.owners.get(&key);
            AnameRow {
                owner: owner.name().to_string(),
                state: held.map_or(AnameState::Missing, |held| match held.state {
                    tadoru_core::AnameSetState::Fresh => AnameState::Fresh,
                    tadoru_core::AnameSetState::Stale => AnameState::Stale,
                    tadoru_core::AnameSetState::Missing => AnameState::Missing,
                }),
                succeeded: held.and_then(|held| held.succeeded).map(UnixSeconds::of),
                checked: held.and(report.sampled).map(UnixSeconds::of),
            }
        })
        .collect()
}

/// Where the servers of `stub` come from, with its settings from `rule`, which the defaults stand
/// for where no rule is held, and with `route`, its route in force where the routes
/// come from the revision of the view, read at `now`. The route says what a learned stub starts
/// at, so these are the servers that the walk starts at. A stub that is on with no such route, or
/// one at another apex, static or learned, is `pending`, with no server: the routes in force are
/// of another revision. A stub that is off has no route, so it has no state and no server. Review
/// found a static stub shown with its servers before its route was in force.
fn stub_row(
    stub: &zone::StubZone,
    rule: Option<&tadoru_core::StubRule>,
    route: Option<&zone::StubInForce>,
    now: std::time::SystemTime,
) -> StubRow {
    let dnssec = match rule.map(tadoru_core::StubRule::dnssec) {
        Some(tadoru_core::Dnssec::Insecure { .. }) => StubDnssec::Insecure,
        Some(tadoru_core::Dnssec::Validate) | None => StubDnssec::Validate,
    };
    let rebind_protection = rule.is_none_or(tadoru_core::StubRule::rebind_protection);
    let servers = |servers: &zone::StubServers| {
        servers
            .servers()
            .iter()
            .map(|server| StubServerRow {
                name: server.name().to_string(),
                addresses: server.addresses().iter().map(ToString::to_string).collect(),
            })
            .collect()
    };
    let (source, primaries) = match stub.source() {
        zone::StubSource::Static(_) => (StubKind::Static, Vec::new()),
        zone::StubSource::Learned { primaries } => (
            StubKind::Learned,
            primaries.iter().map(ToString::to_string).collect(),
        ),
    };
    let row = |state: Option<StubState>| StubRow {
        source,
        dnssec,
        rebind_protection,
        primaries,
        learned_from: Vec::new(),
        state,
        refreshed: None,
        timers: None,
        servers: Vec::new(),
        last_try: None,
        running: None,
        next_refresh_at: None,
    };
    if !stub.enabled() {
        return row(None);
    }
    let Some(route) = route.filter(|route| route.apex == *stub.apex()) else {
        return row(Some(StubState::Pending));
    };
    let learned = match stub.source() {
        // The route of the revision of the view, at its apex, starts at the servers of the view.
        zone::StubSource::Static(held) => {
            return StubRow {
                servers: servers(held),
                ..row(None)
            };
        }
        zone::StubSource::Learned { .. } => route.learned.as_deref(),
    };
    let Some(learned) = learned else {
        return row(Some(StubState::Unlearned));
    };
    let timers = learned.timers();
    StubRow {
        learned_from: learned
            .primaries()
            .iter()
            .map(ToString::to_string)
            .collect(),
        refreshed: Some(UnixSeconds::of(learned.refreshed())),
        timers: Some(StubTimersRow {
            refresh: timers.refresh().as_secs(),
            retry: timers.retry().as_secs(),
            expire: timers.expire().as_secs(),
        }),
        servers: servers(learned.servers()),
        ..row(Some(match learned.state(now) {
            zone::StubState::Fresh => StubState::Fresh,
            zone::StubState::Due => StubState::Due,
            zone::StubState::Expired => StubState::Expired,
        }))
    }
}

/// The 404 of a route that serves zones with records alone, for zone `id` that `snapshot` does not
/// hold as such a zone. A stub zone, which the list holds, is named as one, so a client does not
/// read it as a zone that is gone.
pub(crate) fn no_zone(snapshot: &settings::Snapshot, id: &zone::ZoneId) -> Problem {
    match snapshot.stubs.iter().any(|stub| stub.id() == id) {
        true => Problem::not_found(format!(
            "{id} is a stub zone, which holds no records, and this route serves zones with records \
             alone"
        )),
        false => absent(id),
    }
}

/// The 404 of a zone that is not there, and of one that the caller cannot view.
pub(crate) fn absent(id: &zone::ZoneId) -> Problem {
    Problem::not_found(format!("no zone {id}"))
}

/// The id that `path` names, once `caller` has what `need` names for that zone
/// ([`auth::Caller::zone`]). Each route of one zone gets its id here, before it looks at anything else
/// of the request.
pub(crate) fn zone_for(
    state: &ApiState,
    caller: &auth::Caller,
    path: Result<Path<String>, PathRejection>,
    need: Needs,
) -> Result<zone::ZoneId, Problem> {
    let id = zone_id(path)?;
    caller.zone(state, &id, need)?;
    Ok(id)
}

/// The view of the zones that the applier last published, or a 503 before the first.
fn view_of(state: &ApiState) -> Result<Arc<config::command::view::ZoneView>, Problem> {
    state
        .config
        .zones()
        .zone_view()
        .ok_or_else(|| Problem::unavailable("the state of the zones is not published yet"))
}

/// The view that a read of zone `id` answers from, where `caller` can view the zone in it: the zone can
/// have got another name since the first question.
pub(crate) fn seen_by(
    state: &ApiState,
    caller: &auth::Caller,
    id: &zone::ZoneId,
) -> Result<Arc<config::command::view::ZoneView>, Problem> {
    let view = view_of(state)?;
    caller.zone_in(state, &view.snapshot, id, (Level::View, true))?;
    Ok(view)
}

/// The state of each zone of `view`, or a 503 that says why the states do not read.
fn statuses_of(
    view: &config::command::view::ZoneView,
) -> Result<&std::collections::BTreeMap<zone::ZoneId, config::command::view::ZoneStatus>, Problem> {
    view.zones()
        .map_err(|why| Problem::unavailable(format!("the state of the zones is not known: {why}")))
}

/// The row of `zone`, of the kind `kind`, with the state that the journal or `zone.toml` gives it
/// where it is not served as usual. A secondary zone stopped with no copy or with a copy that
/// expired names that stop, with words of its own in place of the word of the stop.
fn row_of(
    zone: &zone::Zone,
    kind: ZoneKind,
    serving: Option<(config::ZoneState, &str)>,
) -> ZoneRow {
    let frozen = zone.frozen();
    let state = match (frozen, zone.policy()) {
        (Some(_), _) => ZoneEdits::Frozen,
        (None, Some(_)) => ZoneEdits::Dynamic,
        (None, None) => ZoneEdits::Static,
    };
    let stop = serving
        .filter(|(state, _)| kind == ZoneKind::Secondary && *state == config::ZoneState::Stopped)
        .and_then(|(_, reason)| crate::zone_secondary::SecondaryStop::of(reason));
    ZoneRow {
        id: zone.id().as_str().to_owned(),
        name: zone.apex().to_string(),
        kind,
        enabled: zone.enabled(),
        state,
        signed: zone.enabled() && zone.stopped().is_none() && zone.signed().is_some(),
        can_sign: None,
        frozen_since: frozen.map(|frozen| unsigned_seconds(frozen.since)),
        serving: serving.map(|(state, _)| match (state, stop) {
            (_, Some(crate::zone_secondary::SecondaryStop::Unloaded)) => ZoneState::Unloaded,
            (_, Some(crate::zone_secondary::SecondaryStop::Expired)) => ZoneState::Expired,
            (config::ZoneState::Off, None) => ZoneState::Off,
            (config::ZoneState::Stopped, None) => ZoneState::Stopped,
            (config::ZoneState::AtFiles, None) => ZoneState::AtFiles,
            (config::ZoneState::Unsettled, None) => ZoneState::Unsettled,
        }),
        reason: serving.map(|(_, reason)| match stop {
            Some(stop) => stop.words().to_owned(),
            None => reason.to_owned(),
        }),
        witness_stop: serving
            .filter(|(state, _)| *state == config::ZoneState::Stopped)
            .and_then(|(_, reason)| WitnessStopCode::of(reason)),
        serial: zone.held_soa().map(|soa| soa.serial),
        records: zone.stopped().is_none().then(|| zone.records()),
        records_off: zone.stopped().is_none().then(|| zone.turned_off().len()),
        stub: None,
        secondary: None,
        anames: None,
        replication: None,
        served_serial: None,
        first_serial: None,
        ns_ttl: None,
        record_expiry: None,
        default_ttl: None,
        serial_scheme: None,
        update: None,
        expiry: None,
        journal: None,
        catalog: None,
        member_of: zone
            .overrides()
            .member()
            .map(|member| member.catalog().as_str().to_owned()),
        catalog_groups: None,
        catalog_leaving: None,
        catalog_epoch: None,
        query_from: None,
        local_root: None,
        made_by: zone
            .overrides()
            .consumer()
            .map(|consumer| consumer.catalog().as_str().to_owned()),
        member: None,
    }
}

/// The most records one page of `GET /api/zones/{id}/records` carries.
pub const MAX_RECORDS_PAGE: usize = 1000;

/// Which page of the records of a zone, and which lines. All five are optional query parameters.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RecordsAt {
    /// Where the page starts: `next` of the page before. Left out, the first page. A page after
    /// the first names the `version` of the page before too.
    #[param(example = 1000)]
    pub from: Option<usize>,
    /// How many records at most. A thousand by default, which is also the most one page carries.
    #[param(example = 100)]
    pub limit: Option<usize>,
    /// The version of the page before, so this page comes from the same records. A version that
    /// moved since is a 409, and the reader starts again from the first page. Left out, the page
    /// is of the records as they stand, which only the first page can be.
    #[param(example = "5f0c6a8d21e94b7a8c3f1d2e4b6a9c0d")]
    pub version: Option<String>,
    /// The owner name that the lines hold, relative to the zone (`www`, `@` for the apex) or
    /// absolute with its last dot (`www.home.arpa.`), in any case. Left out, every owner. A name
    /// that does not read, or an absolute name outside the zone, is a 400 with `setting` `name`.
    /// A page after the first sends the same filter with `version`, as `from` and `next` count the
    /// lines that the filter holds.
    #[param(example = "www")]
    pub name: Option<String>,
    /// The type that the lines hold, by its mnemonic (`AAAA`) or in the form `TYPE28` of RFC 3597,
    /// in any case. An ANAME line is the type `ANAME`. Left out, every type. A type that does not
    /// read is a 400 with `setting` `type`.
    #[serde(rename = "type")]
    #[param(rename = "type", example = "AAAA")]
    pub kind: Option<String>,
}

/// The type of a filter: an ANAME line is no record type of `dns-proto`, so it has a case of its
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KindFilter {
    Aname,
    Record(dns_proto::RecordType),
}

/// The filter of a page: the lines that hold both the owner and the type that it names.
#[derive(Debug, Default)]
struct RecordFilter {
    name: Option<dns_proto::Name<'static>>,
    kind: Option<KindFilter>,
}

/// A 400 about the query parameter `setting`.
fn bad_filter(setting: &str, detail: String) -> Problem {
    let mut problem = Problem::bad_request(detail);
    problem.setting = Some(setting.to_owned());
    problem
}

impl RecordFilter {
    /// The type of the filter, read before the zone is. The owner name needs the apex.
    fn kind_of(asked: &RecordsAt) -> Result<Option<KindFilter>, Problem> {
        let Some(text) = asked.kind.as_deref() else {
            return Ok(None);
        };
        if text.eq_ignore_ascii_case("ANAME") {
            return Ok(Some(KindFilter::Aname));
        }
        dns_proto::RecordType::parse(text)
            .map(|kind| Some(KindFilter::Record(kind)))
            .ok_or_else(|| {
                bad_filter(
                    "type",
                    String::from(
                        "the type is a mnemonic such as AAAA, or TYPE28 as RFC 3597 writes it",
                    ),
                )
            })
    }

    /// The owner name of the filter in the zone of `apex`, where the zone is known. A name with
    /// its last dot is absolute and must lie in the zone. Any other text is relative to it, and
    /// `@` is the apex. Without an apex (a secondary with no copy), the text must read alone.
    fn name_of(
        asked: &RecordsAt,
        apex: Option<&dns_proto::Name<'_>>,
    ) -> Result<Option<dns_proto::Name<'static>>, Problem> {
        let Some(text) = asked.name.as_deref() else {
            return Ok(None);
        };
        let unread = || bad_filter("name", String::from("the name does not read as a DNS name"));
        let name = match (apex, text.ends_with('.')) {
            (_, true) | (None, false) => dns_proto::Name::from_text(text).ok_or_else(unread)?,
            (Some(apex), false) if text == "@" => apex.clone().into_owned(),
            (Some(apex), false) => {
                dns_proto::Name::from_text(&format!("{text}.{apex}")).ok_or_else(unread)?
            }
        };
        if let Some(apex) = apex
            && !name.is_subdomain_of(apex)
        {
            return Err(bad_filter(
                "name",
                format!("the name is outside the zone {apex}"),
            ));
        }
        Ok(Some(name))
    }

    /// Whether `line` holds the owner and the type that the filter names.
    fn holds(&self, line: &Line<'_>) -> bool {
        let (owner, kind) = match line.of {
            LineOf::Record(record) => {
                (&record.name, KindFilter::Record(record.rdata.record_type()))
            }
            LineOf::Aname(owner, _) => (owner.name(), KindFilter::Aname),
        };
        self.name.as_ref().is_none_or(|name| owner == name)
            && self.kind.is_none_or(|wanted| wanted == kind)
    }
}

/// One page of the records of a zone at its head, with the version they belong to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RecordsPage {
    /// The id of the zone.
    pub zone: String,
    /// The version of the inputs of the zone, opaque to a client: the files of its directory and
    /// the head of its journal. A page after the first names it, so the page
    /// comes from the same records. Two equal versions of one zone name the same records. A change
    /// of that zone moves it, and so does an edit of its directory that changes no record. A change
    /// of another zone does not. The entity tag carries the same value, and a change of the
    /// records through the API will take it as `If-Match`.
    pub version: String,
    /// The records of the page, in the order of the zone: owner, type, then the text.
    pub records: Vec<RecordLine>,
    /// Where the next page starts, as `from`. Absent on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub next: Option<usize>,
}

/// One record of a zone, as a line of the master file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RecordLine {
    /// The record: owner, lifetime, class, type and data, with every name absolute. The data is in
    /// the text form where the reader of a zone file takes it, and in the generic form of RFC 3597
    /// otherwise, so the line reads back into the same record.
    pub record: String,
    /// Whether an `;off` line turns the record off, so the zone keeps it and serves nothing of it.
    pub off: bool,
    /// When the record last changed on this server, in seconds since 1970: added, given another
    /// lifetime, turned off or turned on. A note for a person, outside the version and the entity
    /// tag. Absent where the time is not known, such as for a record from before this build, after
    /// a restore, or where the server could not keep the time exact. Each machine keeps its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false, example = 1_793_534_400)]
    pub modified_at: Option<UnixSeconds>,
    /// The time of the `;refreshed=` mark of a record that ages, in seconds since 1970.
    /// Absent on a record that does not age, and on a record that is turned off. A refresh moves
    /// it and leaves `modified_at`. The mark is part of the files of the zone, so a refresh moves
    /// the version and the entity tag, and one version gives one `refreshed_at`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false, example = 1_793_534_400)]
    pub refreshed_at: Option<UnixSeconds>,
    /// The comment of the record, served or turned off, as the zone keeps it. Absent where it has
    /// none. It comes from the files and the journal of the zone, so it is inside the version and
    /// the entity tag, unlike `modified_at`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, example = "the web server")]
    pub comment: Option<String>,
    /// The expiry time of the record, in seconds since 1970, after which the server removes it.
    /// Absent where it has none, and in a zone without `record_expiry`. Inside the version and the
    /// entity tag, as `comment` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false, example = 1_796_083_200)]
    pub expires_at: Option<UnixSeconds>,
}

/// The records of a zone at its head, in pages.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `zones` or on this zone, or the server's own uid or root on the socket.
#[utoipa::path(
    get,
    path = "/api/zones/{id}/records",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        RecordsAt,
    ),
    responses(
        (
            status = 200,
            body = RecordsPage,
            description = "One page of the records the zone serves and the records it turns off, with every update applied, the comment and the expiry time of each record that has one, the time that each record last changed on this server where it is known, and the time of the last refresh of a record that ages. The comment, the expiry time and the time of a refresh come from the files and the journal. The entity tag is the version of the records, which a change of the records through the API will take as `If-Match`. `modified_at` alone is outside the version and the entity tag, and two reads of one version can give different values of it: a rollback or a hand edit that brings back the same records gives them new times, and a failed write of the times, a failure that stops the times or a restart takes times away. So a client never keeps `modified_at` by the version or the entity tag. `refreshed_at`, `comment` and `expires_at` are inside the version. A catalog zone gives the records that the server builds for it, and its version moves with each change of a zone that it lists too. A secondary zone gives the records of the copy that it holds, and its version moves with each new copy. A secondary zone with no copy yet gives one empty page",
            headers(("etag" = String, description = "The version of the records of this zone, opaque. Only a change of this zone moves it, for a catalog zone also a change of a zone that it lists, and for a secondary zone a new copy. One version names one set of records. The cursor of the pages takes it, and a change of the records through the API will take it as `If-Match`. It names the records, not the times of their changes")),
            example = json!({"zone": "example-net", "version": "5f0c6a8d21e94b7a8c3f1d2e4b6a9c0d", "records": [{"record": "example.net. 3600 IN NS ns.example.net.", "off": false}, {"record": "www.example.net. 300 IN A 192.0.2.9", "off": true, "modified_at": 1793534400}, {"record": "pc.example.net. 3600 IN A 192.0.2.30", "off": false, "modified_at": 1793534400, "refreshed_at": 1793620800, "comment": "the laptop of the office", "expires_at": 1796083200}], "next": 2}),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, the page asks for no record, a page after the first names no version, or the filter does not read: a `name` that is no DNS name or an absolute name outside the zone (`setting` `name`), or a `type` that is no type (`setting` `type`)"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The page names a version that moved, so it cannot come from the same records as the page before. Or the zone is the local root, whose records no route reads (`zone-kind`, with `setting` `kind`): the root zone is published by IANA"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account has no right to view this (`forbidden`)"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id, or the id is that of a stub zone, which this route does not serve. A zone that the account cannot view answers the same"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The records of the zone are not known: the zone is stopped for its journal, its last update did not settle, a secondary zone is stopped or its copy passed its deadline, or the state of the zones does not read or lacks an input of the version of the zone"),
    ),
)]
pub async fn records(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    asked: Result<axum::extract::Query<RecordsAt>, QueryRejection>,
) -> axum::response::Response {
    let need = Needs::Zone(Level::View);
    let caller =
        match auth::reader_or_socket(&state, &headers, local, client, need, now_seconds).await {
            Ok(caller) => caller,
            Err(problem) => return problem.into_response(),
        };
    let id = match zone_for(&state, &caller, path, need) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request(
            "the page is asked with `from` and `limit`, two numbers, and `version`",
        )
        .into_response();
    };
    let limit = asked
        .limit
        .unwrap_or(MAX_RECORDS_PAGE)
        .min(MAX_RECORDS_PAGE);
    if limit == 0 {
        return Problem::bad_request("a page of no record").into_response();
    }
    let from = asked.from.unwrap_or(0);
    let kind = match RecordFilter::kind_of(&asked) {
        Ok(kind) => kind,
        Err(problem) => return problem.into_response(),
    };
    // A page after the first must come from the records of the first, which only a version says.
    if from > 0 && asked.version.is_none() {
        return Problem::bad_request("a page after the first names the version of the page before")
            .into_response();
    }
    let view = match seen_by(&state, &caller, &id) {
        Ok(view) => view,
        Err(problem) => return problem.into_response(),
    };
    let (version, zone) = match at_head((&state, &caller), &view, &id, std::time::SystemTime::now())
    {
        Ok(Head::Records(version, zone)) => (version, Some(zone)),
        // A secondary with no copy holds no record: one empty page.
        Ok(Head::Unloaded) => (crate::zone_secondary::unloaded_version(), None),
        Err(problem) => return problem.into_response(),
    };
    let filter = match RecordFilter::name_of(&asked, zone.map(zone::Zone::apex)) {
        Ok(name) => RecordFilter { name, kind },
        Err(problem) => return problem.into_response(),
    };
    if let Some(asked) = asked.version
        && asked != version
    {
        return Problem::new(
            axum::http::StatusCode::CONFLICT,
            "version-moved",
            "The records moved",
            format!(
                "the records are at version {version}, not {asked}. Read again from the first \
                 page"
            ),
        )
        .into_response();
    }
    let (records, next) = match zone {
        Some(zone) => {
            // The filter runs before the cut of the page, so `from` and `next` count its lines.
            let mut lines = lines_of(zone);
            lines.retain(|line| filter.holds(line));
            let next = (from.saturating_add(limit) < lines.len()).then(|| from + limit);
            // The times of the changes come from the view of the version, so a page never takes a
            // time from other records. They are outside the version and the entity tag, unlike
            // the notes and the refresh marks, which the zone of the version holds.
            let times = view.times_of(&id);
            let records: Vec<RecordLine> = lines
                .into_iter()
                .skip(from)
                .take(limit)
                .map(|line| line.timed(zone, times))
                .collect();
            (records, next)
        }
        None => (Vec::new(), None),
    };
    let page = RecordsPage {
        zone: id.as_str().to_owned(),
        version: version.clone(),
        records,
        next,
    };
    entity(&version, Json(page))
}

/// The zone at its head as a master file.
///
/// The text is the one that BIND and Knot read, with every record turned off as its `;off` line.
/// A record with a refresh time ends its line with its `;refreshed=` mark, which another server
/// reads as a comment. ANAME lines are the exception: only this server reads them, and another
/// server refuses them.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `zones` or on this zone, or the server's own uid or root on the socket.
#[utoipa::path(
    get,
    path = "/api/zones/{id}/export",
    tag = "zones",
    params(("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`")),
    responses(
        (
            status = 200,
            body = String,
            content_type = "text/dns",
            description = "The zone as master file text, with every update applied, the records that the server builds for a catalog zone, or the copy that a secondary zone holds. It reads back into the same zone. The entity tag is the version of the records that the pages of the records give, which a change of the records through the API will take as `If-Match`",
            headers(("etag" = String, description = "The version of the records that the text holds, opaque: the version that the pages of the records give. Only a change of this zone moves it, for a catalog zone a change of a zone that it lists, and for a secondary zone a new copy. A change of the records through the API will take it as `If-Match`")),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account has no right to view this (`forbidden`)"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id, or the id is that of a stub zone, which this route does not serve. A zone that the account cannot view answers the same"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "`zone-unloaded`: a secondary zone that holds no copy yet, so there is no record to export. Or the zone is the local root, whose records no route reads (`zone-kind`, with `setting` `kind`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The records of the zone are not known: the zone is stopped for its journal, its last update did not settle, a secondary zone is stopped or its copy passed its deadline, or the state of the zones does not read or lacks an input of the version of the zone"),
    ),
)]
pub async fn export(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
) -> axum::response::Response {
    let need = Needs::Zone(Level::View);
    let caller =
        match auth::reader_or_socket(&state, &headers, local, client, need, now_seconds).await {
            Ok(caller) => caller,
            Err(problem) => return problem.into_response(),
        };
    let id = match zone_for(&state, &caller, path, need) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    let view = match seen_by(&state, &caller, &id) {
        Ok(view) => view,
        Err(problem) => return problem.into_response(),
    };
    match at_head((&state, &caller), &view, &id, std::time::SystemTime::now()) {
        Ok(Head::Records(version, zone)) => entity(
            &version,
            (
                [(axum::http::header::CONTENT_TYPE, "text/dns")],
                zone.export(),
            ),
        ),
        Ok(Head::Unloaded) => Problem::new(
            axum::http::StatusCode::CONFLICT,
            "zone-unloaded",
            "The secondary zone holds no copy",
            format!(
                "zone {id} is a secondary zone that holds no copy yet, so there is no record to \
                 export. Read it again once a copy from its primaries loads"
            ),
        )
        .into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// The id of the zone that `path` names, or the problem that says why it names none. The id names
/// a directory, so nothing uses it before this. A caller asks for the credential first, so a path
/// that does not read tells a stranger nothing.
pub(crate) fn zone_id(path: Result<Path<String>, PathRejection>) -> Result<zone::ZoneId, Problem> {
    let Ok(Path(text)) = path else {
        return Err(Problem::bad_request(
            "the path does not read as the id of a zone",
        ));
    };
    zone::ZoneId::new(&text)
        .map_err(|why| Problem::bad_request(format!("{text:?} is not the id of a zone: {why}")))
}

/// What the records of a zone are at its head.
enum Head<'v> {
    /// The version of the records, and the zone, borrowed from the view.
    Records(String, &'v zone::Zone),
    /// A secondary zone that holds no copy, so no record.
    Unloaded,
}

/// The version of the records of zone `id` in `view`, and the zone at its head, borrowed from the
/// view. A zone that the view does not hold as a zone of an operator is a 404. A zone whose records
/// are not known is a 503: one stopped for its journal holds no record, and one whose last update
/// did not settle serves records that nothing names. The version of a catalog zone covers its
/// build too, which the zones that name it change, and the version of a copy covers its records.
///
/// A secondary zone with no copy is [`Head::Unloaded`]. One that is stopped, as for a copy that
/// expired, is a 503 that says so. So is one whose copy passed its deadline at `now` before the
/// stop is published, so no read serves records that the zone no longer answers by.
///
/// The reason of a stop is in the words that `caller` can read.
fn at_head<'v>(
    (state, caller): (&ApiState, &auth::Caller),
    view: &'v config::command::view::ZoneView,
    id: &zone::ZoneId,
    now: std::time::SystemTime,
) -> Result<Head<'v>, Problem> {
    statuses_of(view)?;
    // The local root holds no zone of the set, and no route reads its records.
    if crate::zone_local_root::is_local_root(&view.snapshot, id)
        && let Some(problem) = crate::zone_kind::refused(&view.snapshot, id)
    {
        return Err(problem);
    }
    let Some(zone) = view
        .snapshot
        .zones
        .iter()
        .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
    else {
        return Err(no_zone(&view.snapshot, id));
    };
    let secondary = view.snapshot.secondaries.contains(id);
    if secondary {
        if zone.held_soa().is_none() {
            return Ok(Head::Unloaded);
        }
        let expired = || {
            Problem::unavailable(format!(
                "zone {id} is a secondary zone whose copy expired, so it serves no record until a \
                 check of its primaries works or a new copy loads"
            ))
        };
        match zone.stopped() {
            Some(config::STOP_EXPIRED) => return Err(expired()),
            Some(reason) => {
                let reason = caller.state_reason(state, false, reason.to_owned());
                return Err(Problem::unavailable(format!(
                    "zone {id} is a secondary zone that is stopped, so it serves no record: \
                     {reason}"
                )));
            }
            None => {}
        }
        if zone
            .copy_deadline()
            .is_some_and(|deadline| deadline.expired(now))
        {
            return Err(expired());
        }
    }
    if let Some(reason) = zone.stopped() {
        let reason = caller.state_reason(state, false, reason.to_owned());
        return Err(Problem::unavailable(format!(
            "zone {id} is stopped for its journal, so its records are not known: {reason}"
        )));
    }
    let version = view.records_version(id).ok_or_else(|| {
        let unsettled = view
            .zones()
            .ok()
            .and_then(|zones| zones.get(id))
            .is_some_and(|status| status.head == config::command::view::ZoneHead::Unsettled);
        Problem::unavailable(match unsettled {
            true => format!(
                "the last update of zone {id} did not settle, so its records are not known \
                 until the next start"
            ),
            false => format!(
                "the version of the records of zone {id} is not known, because the state of the \
                 zones lacks one of its inputs. The next change builds that state again"
            ),
        })
    })?;
    let version = match (
        crate::zone_catalog::is_catalog(&view.snapshot, id),
        secondary,
    ) {
        (true, _) => crate::zone_catalog::records_version(&version, zone),
        (false, true) => crate::zone_secondary::records_version(&version, zone),
        (false, false) => version,
    };
    Ok(Head::Records(version, zone))
}

/// An answer with `version` as its entity tag.
fn entity(version: &str, body: impl axum::response::IntoResponse) -> axum::response::Response {
    ([(axum::http::header::ETAG, format!("\"{version}\""))], body).into_response()
}

/// One line of a page before its time: the line, and the record that the line is of.
struct Line<'z> {
    line: RecordLine,
    of: LineOf<'z>,
}

/// The record of a line of a page, which names it among the times of the records.
enum LineOf<'z> {
    Record(&'z dns_proto::Record<'static>),
    /// An ANAME line, by its owner and its target. It has the lifetime of the set of its owner.
    Aname(&'z zone::AnameOwner, &'z dns_proto::Name<'static>),
}

impl Line<'_> {
    /// The line with the time of its record in `times`, where `times` holds a row of the record
    /// with its lifetime and its off flag, and the notes of its record in
    /// the zone: its comment, and its expiry time where the zone has `record_expiry`. A page reads
    /// the notes of its own lines alone.
    fn timed(
        self,
        zone: &zone::Zone,
        times: Option<&config::command::record_times::KnownTimes>,
    ) -> RecordLine {
        // The mark of a record that ages is a time of the zone, so it needs no check of a version.
        let refreshed_at = match self.of {
            // A record turned off is not served, so the zone holds no time for it.
            LineOf::Record(record) => zone.time_of(record).map(zone::Refreshed::get),
            LineOf::Aname(..) => None,
        };
        let modified_at = times.and_then(|times| match self.of {
            LineOf::Record(record) => {
                times.modified_at(zone::RecordIdentity::of(record), record.ttl, self.line.off)
            }
            LineOf::Aname(owner, target) => times.modified_at(
                zone::RecordIdentity::of_aname(owner.name(), target),
                owner.ttl(),
                false,
            ),
        });
        let (comment, expires_at) = match self.of {
            LineOf::Record(record) => (
                zone.comment_of(record)
                    .map(|comment| comment.as_str().to_owned()),
                zone.record_expiry()
                    .then(|| zone.expiry_of(record))
                    .flatten()
                    .map(zone::Expiry::get),
            ),
            // An ANAME is no record of the notes, which name a record by its identity.
            LineOf::Aname(..) => (None, None),
        };
        RecordLine {
            modified_at,
            refreshed_at: refreshed_at.map(unsigned_seconds),
            comment,
            expires_at: expires_at.map(unsigned_seconds),
            ..self.line
        }
    }
}

/// Every record of `zone`, served and turned off, its ANAME records included, in the order of a
/// page: owner, type, then the text. Each line has no time yet: a page reads the times of its own
/// lines alone ([`Line::timed`]).
fn lines_of(zone: &zone::Zone) -> Vec<Line<'_>> {
    let mut keyed: Vec<(String, String, Line<'_>)> = Vec::new();
    let line = |owner: &dns_proto::Name<'_>, rtype: String, record: String, off: bool, of| {
        let line = RecordLine {
            record,
            off,
            modified_at: None,
            refreshed_at: None,
            comment: None,
            expires_at: None,
        };
        (
            owner.to_string().to_ascii_lowercase(),
            rtype,
            Line { line, of },
        )
    };
    for record in zone.holds() {
        keyed.push(line(
            &record.name,
            record.rdata.record_type().to_string(),
            zone::Zone::master_line(record),
            false,
            LineOf::Record(record),
        ));
    }
    for record in zone.turned_off() {
        keyed.push(line(
            &record.name,
            record.rdata.record_type().to_string(),
            zone::Zone::master_line(record),
            true,
            LineOf::Record(record),
        ));
    }
    for owner in zone.anames() {
        for target in owner.targets() {
            keyed.push(line(
                owner.name(),
                String::from("ANAME"),
                format!("{} {} IN ANAME {target}", owner.name(), owner.ttl()),
                false,
                LineOf::Aname(owner, target),
            ));
        }
    }
    keyed.sort_by(|a, b| (&a.0, &a.1, &a.2.line.record).cmp(&(&b.0, &b.1, &b.2.line.record)));
    keyed.into_iter().map(|(_, _, line)| line).collect()
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod stub_settings_tests;

#[cfg(test)]
mod settings_tests;

#[cfg(test)]
mod filter_tests;

#[cfg(test)]
mod journal_tests;

// The tests make a manager that takes a secondary, through the server of the tests of the
// secondary zones, which a build with debug assertions alone holds.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod member_tests;
