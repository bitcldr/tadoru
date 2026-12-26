//! The secondary zones in the read of a zone: the object `secondary` of `GET /api/zones/{id}`,
//! the words of the two stops of a secondary that the read and the health report name, and the
//! version of the records of a copy.
//!
//! Each value comes from what is published, with no lock of the applier: the zone of the set,
//! which holds the serial of its copy and the cell of its deadline, the report of the tries that
//! the refresh task publishes, and the `zone.toml` of the revision, read on a blocking thread for
//! the bounds of the timers and the value of `zonemd`.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use dns_proto::Serial;
use serde::Serialize;
use tadoru_core::UnixSeconds;
use zone::copy::{
    CopyBounds, CopyOutcome, CopyState, CopyTimers, CopyTransferKind, CopyTries, CopyTry,
};

use crate::{ApiState, Published};

pub(crate) mod zonemd;

pub use zonemd::{ZonemdPolicy, ZonemdReason, ZonemdVerificationOutcome, ZonemdVerificationRow};

/// The words of a secondary zone that holds no copy, as `reason` of a zone row and of the health
/// report give them. No address and no serial, because every caller on the socket reads the
/// health report.
pub const UNLOADED_WORDS: &str = "the secondary zone holds no copy yet, so it answers SERVFAIL for \
                                  every name until a copy from its primaries loads";

/// The words of a secondary zone whose copy expired, as `reason` of a zone row and of the health
/// report give them.
pub const EXPIRED_WORDS: &str = "the copy of the secondary zone passed its deadline with no check \
                                 of its primaries that worked, so it answers SERVFAIL for every \
                                 name until a check works or a new copy loads";

/// How long the read of the `zone.toml` of a secondary may take, for `bounds`.
const SETTINGS_LOOK: Duration = Duration::from_secs(2);

/// The context from which BLAKE3 derives the version of the records of a copy.
const VERSION_CONTEXT: &str = "tadoru 2026-12-06 secondary zone records version 1";

/// The report of no task: empty, so each secondary reads `pending`.
static NO_REPORT: std::sync::LazyLock<arc_swap::ArcSwap<CopyTries>> =
    std::sync::LazyLock::new(arc_swap::ArcSwap::default);

/// The API's ends of the refresh task of the secondary zones: the asks of a refresh on demand, and
/// the report of the tries that the task publishes, which a route reads and never writes.
#[derive(Clone)]
pub struct CopyRefresh {
    asks: tokio::sync::mpsc::Sender<zone::RefreshAsk>,
    tries: Published<CopyTries>,
    /// The look of the slot of the local root, which the binary hands in with the slot that the
    /// task installs into. `None` where nothing looks, and the local root then reads `pending`.
    local_root: Option<Arc<dyn crate::zone_local_root::LocalRootLook>>,
    /// The ends of the sync of the secondary catalog zones, where the binary hands them in.
    catalogs: Option<crate::CatalogEnds>,
}

impl std::fmt::Debug for CopyRefresh {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("CopyRefresh")
            .field("asks", &self.asks)
            .field("tries", &self.tries)
            .field("local_root", &self.local_root.is_some())
            .field("catalogs", &self.catalogs.is_some())
            .finish_non_exhaustive()
    }
}

impl CopyRefresh {
    /// The ends over `asks`, whose receiver the task holds, and `tries`, which it stores.
    pub fn new(
        asks: tokio::sync::mpsc::Sender<zone::RefreshAsk>,
        tries: Published<CopyTries>,
    ) -> Self {
        Self {
            asks,
            tries,
            local_root: None,
            catalogs: None,
        }
    }

    /// The same ends, with `look`, the look of the slot of the local root that the task installs
    /// into.
    #[must_use]
    pub fn with_local_root(self, look: Arc<dyn crate::zone_local_root::LocalRootLook>) -> Self {
        Self {
            local_root: Some(look),
            ..self
        }
    }

    /// The look of the slot of the local root, where the binary handed one in.
    pub(crate) fn local_root(&self) -> Option<&dyn crate::zone_local_root::LocalRootLook> {
        self.local_root.as_deref()
    }

    /// The report that the task published last, whether or not it still reads its asks, and
    /// whether it still reads them. A closed queue keeps the last report, which says what the task
    /// followed last. Two samples hold the same report where the task published none between.
    pub(crate) fn sample(&self) -> (Arc<CopyTries>, bool) {
        let open = !self.asks.is_closed();
        (arc_swap::Guard::into_inner(self.tries.load()), open)
    }

    /// The same ends, with `catalogs`, the ends of the sync of the secondary catalog zones that
    /// the same task runs.
    #[must_use]
    pub fn with_catalogs(self, catalogs: crate::CatalogEnds) -> Self {
        Self {
            catalogs: Some(catalogs),
            ..self
        }
    }

    /// The report of the secondary catalog zones that the task published last, while it reads its
    /// queue of asks, and `None` once it no longer does, or where the binary handed in no ends.
    pub(crate) fn catalog_reports(
        &self,
    ) -> Option<arc_swap::Guard<Arc<zone::catalog::CatalogReports>>> {
        self.catalogs
            .as_ref()
            .filter(|_| !self.asks.is_closed())
            .map(crate::CatalogEnds::reports)
    }

    /// The ends of the sync of the secondary catalog zones, where the binary handed them in.
    pub(crate) fn catalogs(&self) -> Option<&crate::CatalogEnds> {
        self.catalogs.as_ref()
    }

    /// The report of the tries that the task published last. Once the task no longer reads its
    /// queue of asks, its loop ended, and its last report no longer says where a copy stands. So
    /// a closed queue reads as an empty report, and each secondary reads `pending`.
    pub fn tries(&self) -> arc_swap::Guard<Arc<CopyTries>> {
        match self.asks.is_closed() {
            true => NO_REPORT.load(),
            false => self.tries.load(),
        }
    }

    /// Hand the ask for `zone`, with `full`, the token `root` of the local root that the route
    /// found there and the `apex` that the caller was asked for, to the task, and wait [`crate::zone_refresh::ANSWER_WAIT`] at most for its
    /// answer.
    pub(crate) async fn ask(
        &self,
        zone: zone::ZoneId,
        full: bool,
        (root, apex): (Option<u64>, Option<dns_proto::Name<'static>>),
    ) -> Result<zone::RefreshAsked, crate::zone_refresh::Unanswered> {
        crate::zone_refresh::asked(&self.asks, zone, full, (root, apex)).await
    }
}

/// A stop of a secondary zone that the read names on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecondaryStop {
    /// No copy yet.
    Unloaded,
    /// The copy passed its deadline.
    Expired,
}

impl SecondaryStop {
    /// The stop of a secondary zone whose stop reason is `reason`, where it is one of the two.
    /// Every other stop, such as one of the serial witness, keeps its own reason.
    pub(crate) fn of(reason: &str) -> Option<Self> {
        match reason {
            zone::Zone::UNLOADED => Some(Self::Unloaded),
            config::STOP_EXPIRED => Some(Self::Expired),
            _ => None,
        }
    }

    /// The words of the stop.
    pub(crate) const fn words(self) -> &'static str {
        match self {
            Self::Unloaded => UNLOADED_WORDS,
            Self::Expired => EXPIRED_WORDS,
        }
    }
}

/// Where a secondary zone copies its records from, and where its copy and its tries stand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SecondaryRow {
    /// The primaries, in the order of `zone.toml`, each an address with its port, such as
    /// `10.0.0.53:53` or `[2001:db8::53]:5300`. Where the `zone.toml` of the revision did not
    /// read, each in its canonical form: an IPv4 address in its mapped IPv6 form as the IPv4
    /// address. A zone that takes its copy over TLS or QUIC shows each entry in its written form,
    /// such as `tls://ns1.corp.example (10.0.0.53)` or `quic://[2001:db8::53]:8853`, also where
    /// its `zone.toml` did not read. A member of a secondary catalog zone shows the primaries in
    /// force: its own, else those of its profile, of `[member]` or of its catalog. A `PATCH` that
    /// sends back the list that a member takes from its catalog writes nothing, so the member keeps
    /// taking it.
    pub primaries: Vec<String>,
    /// The pins of `primary_pins` of `zone.toml`, in the order of the file, each the SHA-256 of
    /// the SubjectPublicKeyInfo of a certificate in 44 characters of padded standard base64.
    /// `null` where the zone names none, so the certificate of a primary is checked by its chain,
    /// and for plain primaries. Read from the revision, also where its `zone.toml` did not read. A
    /// `PATCH` with no `Idempotency-Key` that sends the list back as it reads spends no revision.
    /// Under a fresh key it spends one, as each save under a key does, and only a replay of the
    /// same key answers its first outcome and spends none.
    #[schema(required = true)]
    pub primary_pins: Option<Vec<String>>,
    /// Whether the zone shows the client identity of this node to its primaries over TLS or QUIC:
    /// `primary_client_certificate` of `zone.toml`. `false` where the file names none, and for
    /// plain primaries.
    pub primary_client_certificate: bool,
    /// The `notify_from` of `zone.toml`: the networks that can notify the zone beside its
    /// primaries. `null` where the file names none, so the zone takes `zones.notify_from` of
    /// `server.toml`. The primaries can always notify it. A member of a secondary catalog zone
    /// shows the list in force: its own, else that of its profile or of `[member]`.
    #[schema(required = true)]
    pub notify_from: Option<Vec<String>>,
    /// The `[[update.forward]]` rules of `zone.toml`, in the order of the file: the clients whose
    /// signed updates the zone forwards to its primaries. `null` where the file names none, and an
    /// empty list where it writes `forward = []`; either way the zone forwards no update. A member
    /// of a secondary catalog zone shows the rules of its own file. A signed update that a rule
    /// takes goes to plain primaries. A zone whose primaries are encrypted, over TLS or QUIC alone,
    /// forwards no update, and answers each one as a zone with no forward does.
    /// `PATCH /api/zones/{id}` does not take this key. `null` for the local root.
    #[schema(required = true)]
    pub update_forward: Option<Vec<ForwardRuleRow>>,
    /// The bounds of the timers of the copy in force: each key of `zone.toml`, else the key of
    /// `[zones]`. Absent where the read of the `zone.toml` of the revision failed or did not end
    /// within 2 seconds, and where the server already reads as many files at once as it lets
    /// itself, so that the read does not start. A member of a secondary catalog zone takes each
    /// bound that its own file leaves out from its profile or `[member]` first.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub bounds: Option<CopyBoundsRow>,
    /// The `zonemd` of `zone.toml`: what a copy needs of its ZONEMD record to load. `null` where
    /// the file names none, so the zone takes `zones.zonemd` of `server.toml`. Absent where
    /// `bounds` is: the read of the `zone.toml` of the revision failed, did not end within 2
    /// seconds, or did not start.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<ZonemdPolicy>, nullable = true)]
    pub zonemd: Option<Option<ZonemdPolicy>>,
    /// The last ZONEMD verification of a copy, by a try or by the start, from the report of the
    /// refresh task. Absent before the first verification of this run of the server, where the
    /// `zonemd` in force is `off`, and where the task does not follow the zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub verification: Option<ZonemdVerificationRow>,
    /// Where the copy stands, from the report of the refresh task. `pending` where the task does
    /// not follow the zone yet, as for a moment after a revision, or where no task reports.
    /// Absent for a zone that `zone.toml` turns off: the task does not follow it. `idle` for a
    /// local root while the resolver forwards or does not check its answers by DNSSEC.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub state: Option<SecondaryState>,
    /// The copy that the zone holds. Absent before the first copy. A copy that stopped, as one
    /// that expired, keeps its `serial`, `from`, `transferred` and `checked`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub copy: Option<CopyRow>,
    /// The timers of the SOA of the copy, held to `bounds`. Absent where `copy` or `bounds` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub timers: Option<CopyTimersRow>,
    /// When the timers start the next try, in seconds since 1970. A time that passed means that
    /// the try waits for a place. Absent while a try runs, and where the task does not follow the
    /// zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub next_check_at: Option<UnixSeconds>,
    /// The last try that ended. Absent before the first try of this run of the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub last_try: Option<CopyLastTryRow>,
    /// Whether a try of the zone runs. Absent where the task does not follow the zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub running: Option<bool>,
    /// The first time, in seconds since 1970, from which an ask can start a try: a minute after the
    /// start of the last try, whatever started it. After the wall clock moved back past that
    /// start, it reads the time of this read. Absent before the first try starts, and where the
    /// task does not follow the zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub next_refresh_at: Option<UnixSeconds>,
}

/// One `[[update.forward]]` rule of a secondary zone. A signed update that matches each condition
/// of the rule forwards. A rule has `from`, `key` or both. An update signed by a key that this
/// server holds forwards only by a rule that names the key, signed again by the key of the
/// primaries. An update signed by a key that this server does not hold forwards as it came, only by
/// a rule with `from`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ForwardRuleRow {
    /// The networks that a client comes from, in the order of the file: 1 to 64, each an address
    /// alone or an address with its prefix length, such as `192.0.2.53` or `198.51.100.0/28`.
    /// Absent where the rule names no network.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub from: Option<Vec<String>>,
    /// The TSIG keys that sign the update, in the order of the file: 1 to 8 names, each in lower
    /// case without its last dot. Absent where the rule names no key.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub key: Option<Vec<String>>,
}

/// The bounds of the timers of a secondary zone, in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct CopyBoundsRow {
    pub min_refresh: u64,
    pub max_refresh: u64,
    pub min_retry: u64,
    pub max_retry: u64,
}

/// The copy that a secondary zone holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct CopyRow {
    /// The serial of the SOA record of the copy.
    #[serde(with = "settings::serial_number")]
    #[schema(value_type = u32)]
    pub serial: Serial,
    /// The form of the chain that proves in the answers of a signed copy that a name or a type does
    /// not exist. Absent for a copy with no signature and for the local root. A stopped zone shows it
    /// too.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub denial: Option<CopyDenial>,
    /// When the last good signature of a set of the signed copy ends, for the first set that loses it, in
    /// seconds since 1970. After it, a resolver that validates refuses the answers with that set. The
    /// DNSKEY set counts once for each of its keys. Only the primary can sign the zone again, and a new
    /// copy brings the new signatures. The zone goes on answering after it. Absent for a copy with no
    /// signature and for the local root. A stopped zone shows it too.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub signatures_end: Option<UnixSeconds>,
    /// The primary that sent the copy, as an address and a port. A later check of another
    /// primary does not change it: `last_try` names the primary of the last try.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub from: Option<String>,
    /// When the transfer of the copy ended, in seconds since 1970. A whole transfer that brings
    /// the same serial and the same records keeps the copy, so this stays, and `checked` moves.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub transferred: Option<UnixSeconds>,
    /// The last check of the primaries that found the copy current, in seconds since 1970, or its
    /// transfer where no check came after it. A check moves it after `expires`, so a read while a
    /// check ends can show the `expires` of that check beside the `checked` of the check before.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub checked: Option<UnixSeconds>,
    /// The deadline of the copy, in seconds since 1970: a check of its primaries that works before
    /// it moves it, and past it the zone answers SERVFAIL. Absent where the zone is stopped, as a
    /// copy that expired is: `serving` then says why.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub expires: Option<UnixSeconds>,
}

/// The form of the denial of existence of a signed copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CopyDenial {
    /// NSEC records (RFC 4034).
    Nsec,
    /// NSEC3 records (RFC 5155).
    Nsec3,
}

impl From<zone::signed_file::Denial> for CopyDenial {
    fn from(denial: zone::signed_file::Denial) -> Self {
        match denial {
            zone::signed_file::Denial::Nsec => Self::Nsec,
            zone::signed_file::Denial::Nsec3 => Self::Nsec3,
        }
    }
}

/// The timers of the copy of a secondary zone, in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct CopyTimersRow {
    /// How long the copy is fresh before the server checks its primaries again.
    pub refresh: u64,
    /// How long it waits after a try that failed with every primary.
    pub retry: u64,
    /// How long the copy answers with no check that works.
    pub expire: u64,
}

/// The last try of a secondary zone that ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct CopyLastTryRow {
    /// When the try ended, in seconds since 1970.
    #[schema(value_type = u64)]
    pub at: UnixSeconds,
    /// How it ended.
    pub outcome: CopyTryOutcome,
    /// The transfer that it asked for last.
    pub transfer: CopyTransfer,
    /// The words of the server, at most 512 bytes: the primary and the serial, and the reason of
    /// each primary that failed.
    pub detail: String,
}

/// How a try of a secondary zone ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CopyTryOutcome {
    /// A new copy loaded.
    Loaded,
    /// A primary holds the serial of the copy, so the copy is current and its deadline moved.
    Current,
    /// Every primary failed, or the try ended before one answered.
    Failed,
}

/// The transfer of a try of a secondary zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CopyTransfer {
    /// The try only checked the serial.
    None,
    /// An incremental transfer (RFC 1995).
    Ixfr,
    /// A whole transfer (RFC 5936).
    Axfr,
}

/// Where the copy of a secondary zone stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecondaryState {
    /// No copy: the zone answers SERVFAIL for every name.
    Unloaded,
    /// A load or a check worked, inside the refresh of the copy.
    Fresh,
    /// The refresh passed, and a try waits for a place or runs.
    Due,
    /// The last try failed with every primary, and the next one waits for the retry.
    Retrying,
    /// The deadline of the copy passed: the zone answers SERVFAIL for every name. The copy stays
    /// on the disk and in memory.
    Expired,
    /// The refresh task does not follow the zone yet, as for a moment after a revision, or no task
    /// reports. The zone answers as the zone in force answers.
    Pending,
    /// A local root that the task does not follow because the resolver forwards, or does not check
    /// its answers by DNSSEC: it takes no copy.
    Idle,
}

impl SecondaryState {
    pub(crate) fn of(state: CopyState) -> Self {
        match state {
            CopyState::Unloaded => Self::Unloaded,
            CopyState::Fresh => Self::Fresh,
            CopyState::Due => Self::Due,
            CopyState::Retrying => Self::Retrying,
            CopyState::Expired => Self::Expired,
            CopyState::Pending => Self::Pending,
        }
    }
}

/// The secondary zone `id` of `snapshot` as its `zone.toml` gives it, read on a blocking thread
/// with a place of [`crate::LOOKING_AT_ONCE`] and in [`SETTINGS_LOOK`]. `None` where no place is
/// free, the read fails, runs out of time, or its task ends without an answer.
pub(crate) async fn settings_of(
    state: &ApiState,
    snapshot: &Arc<settings::Snapshot>,
    id: &zone::ZoneId,
) -> Option<settings::zones::SecondaryZone> {
    let place = Arc::clone(&state.looking).try_acquire_owned().ok()?;
    let config = Arc::clone(&state.config);
    let snapshot = Arc::clone(snapshot);
    let id = id.clone();
    let look = tokio::task::spawn_blocking(move || {
        let _place = place;
        config.zones().secondary(&snapshot, &id)
    });
    match tokio::time::timeout(SETTINGS_LOOK, look).await {
        Ok(Ok(Ok(found))) => found,
        _ => None,
    }
}

/// The object `secondary` of `zone`, a secondary zone, with `settings`, its `zone.toml` where that
/// read, `encrypted`, its encrypted primaries in the snapshot of the request, and `tries`, the
/// report of the refresh task where one reports, read at `now`.
///
/// An encrypted zone lists each primary in its written form, such as
/// `tls://ns1.corp.example (10.0.0.53)`, from the snapshot, also where the settings did not read.
/// So a client that sends the list back makes the same zone, never a plain one at port 853.
pub(crate) fn row_of(
    zone: &zone::Zone,
    settings: Option<&settings::zones::SecondaryZone>,
    encrypted: Option<&settings::zones::EncryptedPrimaries>,
    tries: Option<&CopyTries>,
    now: SystemTime,
) -> SecondaryRow {
    let notifiers = zone.overrides().notifiers();
    let primaries = match (encrypted, settings) {
        (Some(encrypted), _) => encrypted
            .entries()
            .iter()
            .map(ToString::to_string)
            .collect(),
        (None, Some(settings)) => settings
            .primaries()
            .iter()
            .map(ToString::to_string)
            .collect(),
        (None, None) => notifiers
            .map(|notifiers| {
                notifiers
                    .primaries()
                    .iter()
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default(),
    };
    let notify_from = notifiers
        .and_then(zone::Notifiers::from)
        .map(|nets| nets.iter().map(ToString::to_string).collect());
    let update_forward = zone.overrides().update_forward().map(forward_rows);
    let bounds = settings.map(settings::zones::SecondaryZone::bounds);
    let zonemd = settings.map(|settings| settings.written_zonemd().map(ZonemdPolicy::from));
    // The report can hold a verification of the value before a revision to `off` for a moment, so
    // the value in force, from `zone.toml` or `[zones]`, hides it too, where the file read.
    let verifies =
        settings.is_none_or(|settings| settings.zonemd() != settings::zones::ZonemdPolicy::Off);
    // A check moves the deadline first and the last check next, with no lock. The last check is
    // read first, with acquire order, so a read that shows the last check of a check shows its
    // deadline too, and a read while a check ends shows at most its deadline beside the last check
    // before it.
    let copy = zone.held_soa().map(|soa| {
        let stamp = zone.copy_stamp();
        let checked = stamp.map(|stamp| UnixSeconds::of(stamp.checked()));
        let expires = zone
            .copy_deadline()
            .map(|deadline| UnixSeconds::of(deadline.at()));
        CopyRow {
            serial: soa.serial,
            denial: zone.copy_denial().map(CopyDenial::from),
            signatures_end: zone
                .copy_signatures_end(now)
                .map(|end| UnixSeconds::of(end.at)),
            from: stamp.map(|stamp| stamp.from().to_string()),
            transferred: stamp.map(|stamp| UnixSeconds::of(stamp.transferred())),
            checked,
            expires,
        }
    });
    let timers = zone
        .held_soa()
        .zip(bounds)
        .map(|(soa, bounds)| timers_row(&CopyTimers::of(soa, bounds)));
    // A zone that is off is not followed: it has no state and no try.
    let followed = zone.enabled();
    let tried = tries
        .filter(|_| followed)
        .and_then(|tries| tries.zones.get(zone.id()));
    let primary_pins = encrypted
        .map(settings::zones::EncryptedPrimaries::pins)
        .filter(|pins| !pins.is_empty())
        .map(|pins| pins.iter().map(ToString::to_string).collect());
    let mut row = SecondaryRow {
        primaries,
        primary_pins,
        primary_client_certificate: encrypted
            .is_some_and(settings::zones::EncryptedPrimaries::shows_client_certificate),
        notify_from,
        update_forward,
        bounds: bounds.map(bounds_row),
        zonemd,
        verification: None,
        state: followed.then(|| {
            SecondaryState::of(tries.map_or(CopyState::Pending, |tries| tries.state_of(zone.id())))
        }),
        copy,
        timers,
        next_check_at: None,
        last_try: None,
        running: None,
        next_refresh_at: None,
    };
    if let Some(tried) = tried {
        with_tries(&mut row, tried, now);
        row.verification = tried
            .verification
            .as_ref()
            .filter(|_| verifies)
            .map(zonemd::verification_row);
    }
    row
}

/// The rules of `rules`, each with its networks and the names of its keys.
fn forward_rows(rules: &zone::UpdateForward) -> Vec<ForwardRuleRow> {
    rules
        .rules()
        .iter()
        .map(|rule| ForwardRuleRow {
            from: (!rule.networks().is_empty())
                .then(|| rule.networks().iter().map(ToString::to_string).collect()),
            key: (!rule.keys().is_empty()).then(|| {
                rule.keys()
                    .iter()
                    .map(|key| settings::transfer::shown_key(key))
                    .collect()
            }),
        })
        .collect()
}

/// The tries of `tried` into `row`, with the time of the next refresh judged at `now`.
pub(crate) fn with_tries(row: &mut SecondaryRow, tried: &CopyTry, now: SystemTime) {
    row.next_check_at = tried.next_check_at.map(crate::zone_refresh::seconds_up);
    row.last_try = tried.last_try.as_ref().map(|last| CopyLastTryRow {
        at: UnixSeconds::of(last.at()),
        outcome: match last.outcome() {
            CopyOutcome::Loaded => CopyTryOutcome::Loaded,
            CopyOutcome::Current => CopyTryOutcome::Current,
            CopyOutcome::Failed => CopyTryOutcome::Failed,
        },
        transfer: match last.transfer() {
            CopyTransferKind::None => CopyTransfer::None,
            CopyTransferKind::Ixfr => CopyTransfer::Ixfr,
            CopyTransferKind::Axfr => CopyTransfer::Axfr,
        },
        detail: last.detail().to_owned(),
    });
    row.running = Some(tried.running);
    row.next_refresh_at = tried
        .next_refresh_at(now)
        .map(crate::zone_refresh::seconds_up);
}

pub(crate) fn bounds_row(bounds: CopyBounds) -> CopyBoundsRow {
    CopyBoundsRow {
        min_refresh: bounds.min_refresh().as_secs(),
        max_refresh: bounds.max_refresh().as_secs(),
        min_retry: bounds.min_retry().as_secs(),
        max_retry: bounds.max_retry().as_secs(),
    }
}

pub(crate) fn timers_row(timers: &CopyTimers) -> CopyTimersRow {
    CopyTimersRow {
        refresh: timers.refresh().as_secs(),
        retry: timers.retry().as_secs(),
        expire: timers.expire().as_secs(),
    }
}

/// The version of the records of the copy that `zone` serves: `files`, the version of the files of
/// its directory, with the digest of the zone. A new copy changes the zone and leaves its one
/// `zone.toml` as it was, so the version covers both. 16 octets in hex, as every version of
/// records.
pub(crate) fn records_version(files: &str, zone: &zone::Zone) -> String {
    let mut hasher = blake3::Hasher::new_derive_key(VERSION_CONTEXT);
    hasher.update(&[1]);
    hasher.update(&(files.len() as u64).to_be_bytes());
    hasher.update(files.as_bytes());
    hasher.update(&zone.digest().octets());
    hex16(&hasher)
}

/// The version of the records of a secondary zone that holds no copy: one value, never the
/// version of a copy, which the octet of its form keeps apart.
pub(crate) fn unloaded_version() -> String {
    let mut hasher = blake3::Hasher::new_derive_key(VERSION_CONTEXT);
    hasher.update(&[0]);
    hex16(&hasher)
}

fn hex16(hasher: &blake3::Hasher) -> String {
    hasher
        .finalize()
        .as_bytes()
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

// The tests make a manager that takes a secondary, through a hook of `config` that a build with
// debug assertions alone holds.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests;
