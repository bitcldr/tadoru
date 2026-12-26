//! The local root in the zone routes: its row in the list, the objects `secondary` and
//! `local_root` of `GET /api/zones/{id}`, and its warning in the health report.
//!
//! The local root is a copy of the root zone that the walk of this server reads, and no set of
//! zones holds it. Whether the walk reads the copy now is known to the slot of the walk alone, in
//! `resolver`, which this crate does not name. So the binary hands the look of the slot in as a
//! [`LocalRootLook`], with the anchors and the clock gate of the walk, and the read asks it at the
//! time of the request.
//!
//! The report of the refresh task says which local root the task follows, by its id and its token.
//! Until it names this local root, the read says `pending` and shows no field of the slot or of
//! the tries, so a field of another zone, or of a local root at another id or made again at this
//! one, never shows under this id. Where the task no longer reads its asks, the read keeps what the
//! slot says of the use, because the walk still reads the slot.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use dns_proto::Serial;
use serde::Serialize;
use tadoru_core::UnixSeconds;
use zone::copy::{CopyTimers, CopyTries, RootFollowed};

use tadoru_core::serial_date::SERIAL_AGE_WARNING;

use crate::ApiState;
use crate::zone_secondary::{CopyRow, SecondaryRow, SecondaryState, ZonemdPolicy};

/// How long a local root that is on and not idle stays out of use before the health report warns.
pub const NOT_IN_USE_WARNING: Duration = Duration::from_secs(15 * 60);

/// The words of the warning of an old serial, with no address, as for `not_in_use`.
fn serial_old_words() -> String {
    format!(
        "the serial of the copy of the local root names a date more than {SERIAL_AGE_WARNING} days \
         back, so no new copy came. This warning changes nothing of the use of the copy. Check \
         that a source of the root answers, and ask for a refresh with full"
    )
}

/// The look of the slot that the walk reads the copy of the root from, which the binary
/// implements over the slot, the trust anchors and the clock gate of the walk.
///
/// Each call is a look at the time of the clock: `at` is the wall clock of the read, and the look
/// also counts how long the copy has been out of use.
pub trait LocalRootLook: Send + Sync {
    /// What the slot says at `at`. `usable` is the token of the use, the generation of the local
    /// root, where the revision in force makes it usable, and `None` where it is off or idle: a
    /// reason of a revision before that the slot still holds then counts as time out of use, and
    /// another token starts the count again.
    fn look(&self, at: SystemTime, usable: Option<u64>) -> LocalRootSeen;
}

impl<F> LocalRootLook for F
where
    F: Fn(SystemTime, Option<u64>) -> LocalRootSeen + Send + Sync,
{
    fn look(&self, at: SystemTime, usable: Option<u64>) -> LocalRootSeen {
        self(at, usable)
    }
}

/// What the slot says of the copy at one moment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalRootSeen {
    /// Why the walk does not read the copy, or `None` where it does. Never
    /// [`LocalRootReason::Pending`], which is a reason of the read.
    pub unused: Option<LocalRootReason>,
    /// The serial of the copy in force, or of the copy that the walk withdrew.
    pub serial: Option<Serial>,
    /// When and why the walk withdrew the copy, where no copy was installed since.
    pub withdrawn: Option<SlotWithdrawn>,
    /// Since when the copy is out of use for a fault, and for how long by the monotonic clock.
    pub out_of_use: Option<OutOfUse>,
}

/// When and why the walk withdrew the copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotWithdrawn {
    pub at: SystemTime,
    pub detail: String,
}

/// Since when the copy is out of use for a fault: the wall clock of the first look that found it
/// so, and how long since then by the monotonic clock, which a jump of the wall clock does not move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutOfUse {
    pub since: SystemTime,
    pub lasted: Duration,
}

/// Why the walk does not read the copy of the root now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum LocalRootReason {
    /// `zone.toml` turns the zone off.
    Off,
    /// The resolver forwards, so the zone is idle.
    Forwarding,
    /// The resolver does not check its answers by DNSSEC, so the zone is idle.
    NotValidating,
    /// No copy is in force yet.
    Unloaded,
    /// The deadline of the copy passed, or the signatures over its apex ended.
    Expired,
    /// A set that the root signed failed from the copy, and no copy loaded since.
    Withdrawn,
    /// The trust anchors hold no key, so nothing can check a reply of the copy.
    NoAnchor,
    /// The clock gate does not trust the wall clock, so an old copy could look current.
    Clock,
    /// The refresh task does not follow this local root yet, as for a moment after a change. The
    /// copy of the revision before stays as it was.
    Pending,
}

impl LocalRootReason {
    /// Whether the reason is a fault, which the health report warns of: not a choice of the
    /// configuration, and not a moment after a change.
    const fn fault(self) -> bool {
        match self {
            Self::Unloaded | Self::Expired | Self::Withdrawn | Self::NoAnchor | Self::Clock => true,
            Self::Off | Self::Forwarding | Self::NotValidating | Self::Pending => false,
        }
    }

    /// The words of the health report: fixed for each reason, with no address, no serial and no
    /// detail of a withdraw, because every caller on the socket reads the report.
    const fn words(self) -> &'static str {
        match self {
            Self::Unloaded => {
                "the local root holds no copy in force, so the walk asks the root servers. Check \
                 that a source of the root answers a transfer"
            }
            Self::Expired => {
                "the copy of the local root passed its deadline or the end of its signatures, so \
                 the walk asks the root servers until a check of a source works"
            }
            Self::Withdrawn => {
                "a set that the root signed failed from the copy of the local root, so the walk \
                 withdrew it and asks the root servers until a new copy loads"
            }
            Self::NoAnchor => {
                "the trust anchors of the root hold no key, so the walk reads no copy of the root"
            }
            Self::Clock => {
                "the server does not trust its clock, so the walk reads no copy of the root"
            }
            Self::Off | Self::Forwarding | Self::NotValidating | Self::Pending => "",
        }
    }
}

/// Where a local root copies the root zone from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum LocalRootSources {
    /// `zone.toml` names no `primaries`, so the built-in list of the servers that offer the root.
    BuiltIn,
    /// The `primaries` of `zone.toml`.
    Listed,
}

/// The local root in a row of `GET /api/zones`: whether the walk reads the copy, and why not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct LocalRootBrief {
    /// Whether the walk answers from the copy now.
    pub in_use: bool,
    /// Why not, where `in_use` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub reason: Option<LocalRootReason>,
}

/// The local root in `GET /api/zones/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct LocalRootRow {
    /// Whether the walk answers from the copy now. While the refresh task does not follow this
    /// local root yet, it is what the slot of the walk says, and the copy of the revision before
    /// stays as it was.
    pub in_use: bool,
    /// Why not, where `in_use` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub reason: Option<LocalRootReason>,
    /// Where the copy comes from.
    pub sources: LocalRootSources,
    /// The serial of the copy in force, of the copy that the walk withdrew, or of the copy that
    /// the server holds. Absent with no copy.
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "settings::serial_number::option"
    )]
    #[schema(nullable = false, value_type = Option<u32>)]
    pub serial: Option<Serial>,
    /// When and why the walk withdrew the copy. Absent where it withdrew none, or where a copy
    /// loaded since.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub withdrawn: Option<LocalRootWithdrawn>,
    /// The days between the date that `serial` names, as the operator of the root writes it
    /// (`YYYYMMDDnn`), and the date of the wall clock, both in UTC. A date one day ahead counts 0.
    /// Absent where no serial shows, where it names no date or one further ahead, and where the
    /// server does not trust its clock.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub serial_age_days: Option<u32>,
}

/// When and why the walk withdrew the copy of the root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct LocalRootWithdrawn {
    /// When, in seconds since 1970.
    #[schema(value_type = u64)]
    pub at: UnixSeconds,
    /// The set that failed and why, at most 512 bytes.
    pub detail: String,
}

/// The key `local_root` of a zone row: [`LocalRootBrief`] in the list, and [`LocalRootRow`] in the
/// read of one zone. The two have no tag: the read holds `sources`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(untagged)]
pub enum LocalRootField {
    /// In the list.
    Brief(LocalRootBrief),
    /// In the read of one zone.
    Whole(LocalRootRow),
}

/// `local_root` of a zone row is [`LocalRootBrief`] in the list and [`LocalRootRow`] in the read of
/// one zone. The derive gives the untagged pair as `oneOf`, and every `LocalRootRow` also matches
/// `LocalRootBrief`, so a client that checks `oneOf` would refuse every read of the local root. So
/// the document gives `anyOf`.
pub struct LocalRootFieldIsEither;

impl utoipa::Modify for LocalRootFieldIsEither {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::schema::{AnyOfBuilder, Schema};
        use utoipa::openapi::{Ref, RefOr};
        let Some(schema) = openapi
            .components
            .as_mut()
            .and_then(|components| components.schemas.get_mut("LocalRootField"))
        else {
            return;
        };
        *schema = RefOr::T(Schema::AnyOf(
            AnyOfBuilder::new()
                .item(Ref::from_schema_name("LocalRootBrief"))
                .item(Ref::from_schema_name("LocalRootRow"))
                .description(Some(
                    "The key `local_root` of a zone row: `LocalRootBrief` in the list, and \
                     `LocalRootRow`, which holds `sources`, in the read of one zone",
                ))
                .build(),
        ));
    }
}

/// The local root in the health report.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct LocalRootHealth {
    /// The id of the zone.
    pub zone: String,
    /// The warning of a copy that is out of use for more than 15 minutes for a fault. Absent
    /// while the walk reads the copy, and for a moment after a change.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub not_in_use: Option<NotInUse>,
    /// The warning of a copy whose serial names a date more than 2 days back, as
    /// `serial_age_days` of `GET /api/zones/{id}` counts it. This warning changes nothing of the
    /// use of the copy. Absent otherwise, and where the server does not trust its clock.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub serial_old: Option<SerialOld>,
}

/// The serial of the copy of the root names a date more than 2 days back.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SerialOld {
    /// The serial of the copy.
    #[schema(value_type = u32)]
    #[serde(with = "settings::serial_number")]
    pub serial: Serial,
    /// Its age in days, as `serial_age_days` counts it.
    pub days: u32,
    /// What it means, in plain words.
    pub words: String,
}

/// Why the walk has not read the copy of the root for more than 15 minutes.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct NotInUse {
    pub reason: LocalRootReason,
    /// When the server first saw the copy out of use, in seconds since 1970, by the wall clock of
    /// that moment.
    #[schema(value_type = u64)]
    pub since: UnixSeconds,
    /// What it means, in plain words.
    pub words: String,
}

/// The words of `reason` of a local root that `zone.toml` turns off.
pub(crate) const OFF_WORDS: &str =
    "`zone.toml` turns the local root off, so the walk asks the root servers";

/// What the read makes of the local root `zone` of `snapshot` at `now`.
pub(crate) struct Judged {
    pub(crate) in_use: bool,
    pub(crate) reason: Option<LocalRootReason>,
    /// The look of the slot, where its fields may show: the read proved that they are of this
    /// local root.
    pub(crate) slot: Option<LocalRootSeen>,
    /// The report of the task that the read proved, where its fields may show: an open report
    /// that follows this local root, the same before and after the look of the slot.
    pub(crate) report: Option<Arc<CopyTries>>,
    /// The state of the local root that the read judged by, read once, where it is of the
    /// revision of the answer. `None` where it is of another revision, as after a revision that
    /// deleted the local root and made it again at the same id while the read waited: then
    /// nothing of its book, its slot or its tries shows.
    pub(crate) local: Option<Arc<settings::local_root_state::LocalRootState>>,
    /// The state of `secondary`, absent for a zone that is off.
    pub(crate) state: Option<SecondaryState>,
    /// The time out of use of the look, for the health report.
    pub(crate) out_of_use: Option<OutOfUse>,
}

/// Judge the local root `zone` of `snapshot` at `now`, by these steps in their order:
///
/// 1. `zone.toml` turns it off: `off`.
/// 2. The resolver forwards or does not validate: `forwarding` or `not-validating`.
/// 3. No end of the refresh task, or no look of the slot: `pending`. An open report of the task
///    that does not follow this local root: the `in_use` of the slot, with `pending` where it is
///    false, and no field of the slot or of the tries. A closed queue skips this step.
/// 4. The look of the slot. A reason of a revision that the slot still holds, where the revision
///    in force makes the root usable, is `withdrawn` where the slot holds a withdraw, and else
///    `pending`.
///
/// The report of the task and the state of the local root are each read once before the look of
/// the slot and once after it. Where either moved, or the queue closed between, the look can be of
/// another local root than the proof, so the read gives what the slot says of the use alone, as at
/// step 3.
pub(crate) fn judge(
    state: &ApiState,
    snapshot: &settings::Snapshot,
    zone: &settings::zones::LocalRootZone,
    now: SystemTime,
) -> Judged {
    let local = state.live.local_root();
    // The state of the local root must be of the revision of the answer: the read can wait after
    // it took its view, and the root can be deleted and made again at the same id meanwhile.
    let current = local.revision() == snapshot.revision;
    let revised = |reason: LocalRootReason, secondary: Option<SecondaryState>| Judged {
        in_use: false,
        reason: Some(reason),
        slot: None,
        report: None,
        local: current.then(|| Arc::clone(&local)),
        state: secondary,
        out_of_use: None,
    };
    match settings::local_root_state::RootUse::of(zone, &snapshot.server) {
        settings::local_root_state::RootUse::Off => return revised(LocalRootReason::Off, None),
        settings::local_root_state::RootUse::Forwarding => {
            return revised(LocalRootReason::Forwarding, Some(SecondaryState::Idle));
        }
        settings::local_root_state::RootUse::NotValidating => {
            return revised(LocalRootReason::NotValidating, Some(SecondaryState::Idle));
        }
        settings::local_root_state::RootUse::Usable => {}
    }
    let pending = revised(LocalRootReason::Pending, Some(SecondaryState::Pending));
    if !current {
        return pending;
    }
    let Some(refresh) = state.secondary_refresh.as_ref() else {
        return pending;
    };
    let Some(look) = refresh.local_root() else {
        return pending;
    };
    let (before, open) = refresh.sample();
    let seen = look.look(now, Some(local.generation().value()));
    let (after, open_after) = refresh.sample();
    let steady = Arc::ptr_eq(&before, &after)
        && open == open_after
        && Arc::ptr_eq(&local, &state.live.local_root());
    // A closed queue: the task no longer reads its asks, and the walk still reads the slot. Its
    // last report says which local root it followed last.
    let followed = steady && follows(&before, &local, zone.id());
    let in_use = seen.unused.is_none();
    if !followed && (open || !steady) {
        return Judged {
            in_use,
            reason: (!in_use).then_some(LocalRootReason::Pending),
            slot: None,
            report: None,
            local: Some(local),
            state: Some(SecondaryState::Pending),
            out_of_use: None,
        };
    }
    let reason = seen.unused.map(|unused| match unused {
        LocalRootReason::Off | LocalRootReason::Forwarding | LocalRootReason::NotValidating => {
            match seen.withdrawn {
                Some(_) => LocalRootReason::Withdrawn,
                None => LocalRootReason::Pending,
            }
        }
        other => other,
    });
    let secondary = match open {
        true => SecondaryState::of(before.state_of(zone.id())),
        false => SecondaryState::Pending,
    };
    Judged {
        in_use,
        reason,
        out_of_use: seen.out_of_use,
        slot: followed.then_some(seen),
        report: open.then_some(before),
        local: Some(local),
        state: Some(secondary),
    }
}

/// Whether `report` follows the local root `id` that `local` names, with the token of `local`, and
/// holds its row.
fn follows(
    report: &CopyTries,
    local: &settings::local_root_state::LocalRootState,
    id: &zone::ZoneId,
) -> bool {
    let named = local.zone().is_some_and(|zone| zone.id() == id);
    let root = RootFollowed {
        id: id.clone(),
        since: local.since().value(),
    };
    named && report.root.as_ref() == Some(&root) && report.zones.contains_key(id)
}

/// The copy of the book of `local`, where the read holds it, and where it is the local root `id`.
fn book_of<'l>(
    local: Option<&'l Arc<settings::local_root_state::LocalRootState>>,
    id: &zone::ZoneId,
) -> Option<&'l settings::local_root_state::HeldRoot> {
    let local = local?;
    local
        .zone()
        .filter(|zone| zone.id() == id)
        .and(local.copy())
}

/// The row of the local root `zone` of `snapshot` in the list, judged at `now`.
pub(crate) fn row_of(
    state: &ApiState,
    snapshot: &settings::Snapshot,
    zone: &settings::zones::LocalRootZone,
    now: SystemTime,
) -> crate::zones::ZoneRow {
    row_with(zone, &judge(state, snapshot, zone, now))
}

/// The row of the list of the local root `zone`, as `judged`.
fn row_with(zone: &settings::zones::LocalRootZone, judged: &Judged) -> crate::zones::ZoneRow {
    let book = book_of(judged.local.as_ref(), zone.id());
    let mut row = crate::zones::ZoneRow::local_root(zone);
    row.serial = book.map(settings::local_root_state::HeldRoot::serial);
    row.records = book.map(|held| held.records().received_len());
    row.records_off = book.map(|_| 0);
    row.local_root = Some(LocalRootField::Brief(LocalRootBrief {
        in_use: judged.in_use,
        reason: judged.reason,
    }));
    row
}

/// The row of the local root `zone` of `snapshot` in the read of one zone, at `now`: the row of the
/// list, with the objects `secondary` and `local_root`, and the rows of the serial witness of `.`.
pub(crate) fn one_of(
    state: &ApiState,
    snapshot: &settings::Snapshot,
    zone: &settings::zones::LocalRootZone,
    (now, instant): (SystemTime, Instant),
) -> crate::zones::ZoneRow {
    let judged = judge(state, snapshot, zone, now);
    let book = book_of(judged.local.as_ref(), zone.id());
    let mut row = row_with(zone, &judged);
    let slot = judged.slot.as_ref();
    let serial = shown_serial(&judged, zone);
    row.local_root = Some(LocalRootField::Whole(LocalRootRow {
        in_use: judged.in_use,
        reason: judged.reason,
        sources: match zone.sources() {
            settings::zones::RootSources::BuiltIn => LocalRootSources::BuiltIn,
            settings::zones::RootSources::Listed(_) => LocalRootSources::Listed,
        },
        serial,
        withdrawn: slot
            .and_then(|seen| seen.withdrawn.as_ref())
            .map(|withdrawn| LocalRootWithdrawn {
                at: UnixSeconds::of(withdrawn.at),
                detail: withdrawn.detail.clone(),
            }),
        serial_age_days: serial.and_then(|serial| age_of(state, serial, (now, instant))),
    }));
    row.secondary = Some(secondary_row(zone, book, &judged, now));
    if book.is_some()
        && let Some((first, served)) = state
            .config
            .witness()
            .witness_serials(&dns_proto::Name::root())
    {
        row.first_serial = Some(first);
        row.served_serial = Some(served);
    }
    row
}

/// The object `secondary` of the local root `zone`, with `book`, its copy of the book, and the
/// fields of the tries where `judged` lets them show.
fn secondary_row(
    zone: &settings::zones::LocalRootZone,
    book: Option<&settings::local_root_state::HeldRoot>,
    judged: &Judged,
    now: SystemTime,
) -> SecondaryRow {
    let bounds = zone.bounds();
    // The last check is read before the deadline, as for a secondary.
    let copy = book.map(|held| {
        let stamp = held.stamp();
        let checked = UnixSeconds::of(stamp.checked());
        CopyRow {
            serial: held.serial(),
            denial: None,
            signatures_end: None,
            from: Some(stamp.from().to_string()),
            transferred: Some(UnixSeconds::of(stamp.transferred())),
            checked: Some(checked),
            expires: Some(UnixSeconds::of(held.deadline().at())),
        }
    });
    let mut row = SecondaryRow {
        primaries: zone.sources().iter().map(ToString::to_string).collect(),
        primary_pins: None,
        primary_client_certificate: false,
        notify_from: None,
        update_forward: None,
        bounds: Some(crate::zone_secondary::bounds_row(bounds)),
        zonemd: Some(Some(ZonemdPolicy::Require)),
        verification: None,
        state: judged.state,
        copy,
        timers: book.map(|held| {
            crate::zone_secondary::timers_row(&CopyTimers::of(held.records().soa(), bounds))
        }),
        next_check_at: None,
        last_try: None,
        running: None,
        next_refresh_at: None,
    };
    // The fields of the tries come from the report that the read proved, and from no later one.
    if judged.slot.is_some()
        && let Some(report) = judged.report.as_ref()
        && let Some(tried) = report.zones.get(zone.id())
    {
        crate::zone_secondary::with_tries(&mut row, tried, now);
        row.verification = tried
            .verification
            .as_ref()
            .map(crate::zone_secondary::zonemd::verification_row);
    }
    row
}

/// The local root of `snapshot` in the health report, judged at `now`: absent where there is none
/// or where it is off or idle.
pub(crate) fn health_of(
    state: &ApiState,
    snapshot: &settings::Snapshot,
    (now, instant): (SystemTime, Instant),
) -> Option<LocalRootHealth> {
    let zone = snapshot.local_root.as_ref()?;
    if settings::local_root_state::RootUse::of(zone, &snapshot.server)
        != settings::local_root_state::RootUse::Usable
    {
        return None;
    }
    let judged = judge(state, snapshot, zone, now);
    let not_in_use = judged
        .reason
        .filter(|reason| reason.fault())
        .zip(judged.out_of_use)
        .filter(|(_, out)| out.lasted > NOT_IN_USE_WARNING)
        .map(|(reason, out)| NotInUse {
            reason,
            since: UnixSeconds::of(out.since),
            words: reason.words().to_owned(),
        });
    let serial_old = shown_serial(&judged, zone)
        .and_then(|serial| Some((serial, age_of(state, serial, (now, instant))?)))
        .filter(|(_, days)| *days > SERIAL_AGE_WARNING)
        .map(|(serial, days)| SerialOld {
            serial,
            days,
            words: serial_old_words(),
        });
    Some(LocalRootHealth {
        zone: zone.id().as_str().to_owned(),
        not_in_use,
        serial_old,
    })
}

/// The serial that the read of `zone` shows, as `judged`: the serial of the look of the slot where
/// the read proved it of this local root, else the serial of the copy of the book.
fn shown_serial(judged: &Judged, zone: &settings::zones::LocalRootZone) -> Option<Serial> {
    judged
        .slot
        .as_ref()
        .and_then(|seen| seen.serial)
        .or_else(|| {
            book_of(judged.local.as_ref(), zone.id())
                .map(settings::local_root_state::HeldRoot::serial)
        })
}

/// The age of `serial` in days at `(now, instant)`, where the clock gate of `state` trusts the
/// wall clock: a witness, or a grace window that ended with the clock past its floor. A state with
/// no gate, which only a test builds, trusts no clock.
fn age_of(state: &ApiState, serial: Serial, (now, instant): (SystemTime, Instant)) -> Option<u32> {
    let gate = state.clock.as_ref()?;
    match gate.clock(now, instant) {
        tadoru_core::clock::Clock::Synchronized | tadoru_core::clock::Clock::Assumed => {
            tadoru_core::serial_date::serial_age_days(serial.value(), now)
        }
        tadoru_core::clock::Clock::Wrong | tadoru_core::clock::Clock::Unconfirmed => None,
    }
}

/// Whether `snapshot` holds `id` as its local root.
pub(crate) fn is_local_root(snapshot: &settings::Snapshot, id: &zone::ZoneId) -> bool {
    snapshot
        .local_root
        .as_ref()
        .is_some_and(|zone| zone.id() == id)
}

/// An end of the look for a test: a closure, which the trait takes through its blanket impl.
#[cfg(test)]
pub(crate) fn look_of(
    seen: impl Fn(SystemTime, Option<u64>) -> LocalRootSeen + Send + Sync + 'static,
) -> Arc<dyn LocalRootLook> {
    Arc::new(seen)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests;
