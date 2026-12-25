//! The secondary catalog zones of this server in the zone routes (RFC 9432), the consumer side:
//! the object `catalog` of the read of a secondary catalog zone, the object `member` of a member
//! that one made, the entries of the health report, the members that a deletion of a catalog takes
//! with it, the refusal of a deletion of a member, and the release of a plan that waits
//! (`release`).
//!
//! The configuration comes from the snapshot: each secondary catalog zone as its `zone.toml` says,
//! and what each member is to its catalog. What the last plan of a catalog found comes from the
//! report that the refresh task publishes, read with no lock. A catalog that no report names yet
//! reads `pending`.

use std::sync::Arc;

use serde::Serialize;
use tadoru_core::UnixSeconds;
use zone::catalog::{CatalogReport, CatalogReports, CatalogState, Held, LastSync, SyncOutcome};

use crate::Published;

pub mod release;

/// The API's ends of the sync of the secondary catalog zones: the report that the refresh task
/// publishes, and the queue of the releases that it answers.
#[derive(Debug, Clone)]
pub struct CatalogEnds {
    reports: Published<CatalogReports>,
    releases: tokio::sync::mpsc::Sender<config::CatalogRelease>,
}

impl CatalogEnds {
    /// The ends over `reports`, which the task stores, and `releases`, whose receiver it holds.
    pub fn new(
        reports: Published<CatalogReports>,
        releases: tokio::sync::mpsc::Sender<config::CatalogRelease>,
    ) -> Self {
        Self { reports, releases }
    }

    /// The report that the task published last.
    pub(crate) fn reports(&self) -> arc_swap::Guard<Arc<CatalogReports>> {
        self.reports.load()
    }

    /// The queue of the releases.
    pub(crate) fn releases(&self) -> &tokio::sync::mpsc::Sender<config::CatalogRelease> {
        &self.releases
    }
}

/// Whether `snapshot` holds `id` as a secondary catalog zone.
pub(crate) fn is_secondary_catalog(snapshot: &settings::Snapshot, id: &zone::ZoneId) -> bool {
    snapshot.secondary_catalogs.contains_key(id)
}

/// The ids of the zones of `snapshot` that the secondary catalog zone `id` made: each zone whose
/// `member_of` names it, sorted. The key that names a produced catalog zone plays no part.
pub(crate) fn made_by(snapshot: &settings::Snapshot, id: &zone::ZoneId) -> Vec<zone::ZoneId> {
    let mut ids: Vec<zone::ZoneId> = snapshot
        .zones
        .iter()
        .filter(|zone| zone.origin() == zone::Origin::Operator)
        .filter(|zone| {
            zone.overrides()
                .consumer()
                .is_some_and(|consumer| consumer.catalog() == id)
        })
        .map(|zone| zone.id().clone())
        .collect();
    ids.sort();
    ids
}

/// The `409 catalog-member` of a deletion of the zone `id`, where `snapshot` holds it as a member
/// of a secondary catalog zone, whatever the state of its catalog: the next sync would make it
/// again. The id of that catalog zone comes with it.
pub(crate) fn member_refusal(
    snapshot: &settings::Snapshot,
    id: &zone::ZoneId,
) -> Option<(zone::ZoneId, crate::problem::Problem)> {
    let catalog = snapshot
        .zones
        .iter()
        .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)?
        .overrides()
        .consumer()?
        .catalog()
        .clone();
    let words = format!(
        "the catalog zone {catalog} lists zone {id}, and its next sync would make the zone \
         again. Remove it at the producer of the catalog, or remove the catalog"
    );
    Some((catalog, listed(words)))
}

/// [`member_refusal`] for a caller who cannot view the catalog zone, so it names none.
pub(crate) fn member_refusal_unnamed(id: &zone::ZoneId) -> crate::problem::Problem {
    listed(format!(
        "a catalog zone that this account cannot view lists zone {id}, and its next sync would make \
         the zone again. Remove it at the producer of the catalog"
    ))
}

fn listed(words: String) -> crate::problem::Problem {
    crate::problem::Problem::new(
        axum::http::StatusCode::CONFLICT,
        "catalog-member",
        "A catalog zone lists this zone",
        words,
    )
}

#[cfg(test)]
thread_local! {
    /// What a test runs in a deletion of a zone, right after the read of the view and before each check
    /// of it: a change of another writer that lands in between.
    pub(crate) static BEFORE_THE_DELETE: std::cell::RefCell<Vec<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(Vec::new());
}

/// Run the first step that a test put in [`BEFORE_THE_DELETE`], where it put one.
#[cfg(test)]
pub(crate) fn before_the_delete() {
    let step = BEFORE_THE_DELETE.with(|steps| {
        let mut steps = steps.borrow_mut();
        (!steps.is_empty()).then(|| steps.remove(0))
    });
    if let Some(step) = step {
        step();
    }
}

/// The report of the secondary catalog zone `id` that the task published last, where it still
/// reads its asks.
fn report_of(refresh: Option<&crate::CopyRefresh>, id: &zone::ZoneId) -> Option<CatalogReport> {
    let reports = refresh?.catalog_reports()?;
    reports.catalogs.get(id).cloned()
}

/// The object `catalog` of a secondary catalog zone of this server: its scope, the settings that
/// it gives its members in the shape that `PATCH /api/zones/{id}` takes, its members, and what
/// the last plan of it found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConsumerRow {
    /// `member_names`: the names under which the catalog makes its members, each absolute.
    pub member_names: Vec<String>,
    /// `max_members`: the most members that the catalog makes.
    pub max_members: u32,
    /// The name of each zone that this server can answer itself, such as `10.in-addr.arpa.`, each
    /// absolute. The list is the same whatever `local_zones` says. With it, a client can count the
    /// members that a change of `member_names` removes. A member stays only where three things are
    /// true. First, a name of `member_names` is the name of the member or a name above it, and `.`
    /// is above every name. Second, the member is not above a zone of this list. Third, where the
    /// member is at or below a zone of this list, one of the names of the first condition is also
    /// at or below that zone. So `10.in-addr.arpa` keeps the member `5.10.in-addr.arpa`, and
    /// `in-addr.arpa` and `.` do not. Such a count is a help alone: the server decides at the next
    /// sync, which has more rules.
    #[schema(example = json!(["localhost.", "10.in-addr.arpa."]))]
    pub built_in_zones: Vec<String>,
    /// `[member]`: the settings that each member takes where its own `zone.toml` and its profile
    /// write none, in the shape that `member` of `PATCH /api/zones/{id}` takes. An empty object
    /// where the catalog writes none. Sent back unchanged, it changes nothing.
    pub member: MemberSettingsRow,
    /// `[[group]]`: the profiles of the catalog in the order of the file, in the shape that
    /// `group` of `PATCH /api/zones/{id}` takes. A member takes the first profile that names one
    /// of its groups. Sent back unchanged, the list changes nothing.
    pub group: Vec<ProfileRow>,
    /// Where the catalog stands: what its last plan found. `pending` where the refresh task has
    /// not planned it yet, as for a moment after a revision, or where no task reports.
    pub state: ConsumerState,
    /// Why, in the words of the log, for every state but `valid`, `off` and `pending`. For `failed` and
    /// `over-limit`, an account that cannot view every zone reads fixed words.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub reason: Option<String>,
    /// The serial of the copy of the catalog that the last plan read. Absent where no copy read.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub serial: Option<u32>,
    /// Each member that the catalog made, in the order of the labels: the zones whose
    /// `member_of` names it.
    pub members: Vec<ConsumerMemberRow>,
    /// The first 100 members that the last plan refused, in its order.
    pub refused: Vec<RefusedRow>,
    /// How many more members the last plan refused. Absent where it refused no more.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub refused_more: Option<usize>,
    /// The plan that waits for the operator, which `POST /api/zones/{id}/catalog/release`
    /// releases. `null` where no plan waits.
    #[schema(required = true)]
    pub held: Option<HeldRow>,
    /// The last sync of the catalog. Absent before the first one.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub last_sync: Option<LastSyncRow>,
    /// Where the catalog is `paced`: when its bound of the day frees, in seconds since 1970.
    /// Absent in every other state, and where the moment is not known yet, as before the server
    /// trusts its clock.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, value_type = Option<i64>)]
    pub frees_at: Option<UnixSeconds>,
}

/// Where a secondary catalog zone stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ConsumerState {
    /// The copy reads as a catalog, and its plan applied or changes nothing.
    Valid,
    /// The copy is not a valid catalog (RFC 9432 section 5.1), so its members stay as they are.
    Broken,
    /// The copy passed its deadline, so its members stay as they are.
    Expired,
    /// No copy yet.
    Unloaded,
    /// A start or the serial witness stopped the catalog. `reason` names the way out.
    Stopped,
    /// `zone.toml` turns the catalog off, so no plan runs.
    Off,
    /// The plan passes `max_members` or the bound of the zones of a server, so nothing changes.
    OverLimit,
    /// The plan waits for the operator.
    Held,
    /// The plan waits for a bound of the day, or for the server to trust its clock.
    Paced,
    /// The checks of a revision refused the last sync.
    Failed,
    /// The refresh task has not planned the catalog yet, or no task reports.
    Pending,
}

impl ConsumerState {
    fn of(state: CatalogState) -> Self {
        match state {
            CatalogState::Valid => Self::Valid,
            CatalogState::Broken => Self::Broken,
            CatalogState::Expired => Self::Expired,
            CatalogState::Unloaded => Self::Unloaded,
            CatalogState::Stopped => Self::Stopped,
            CatalogState::Off => Self::Off,
            CatalogState::OverLimit => Self::OverLimit,
            CatalogState::Held => Self::Held,
            CatalogState::Paced => Self::Paced,
            CatalogState::Failed => Self::Failed,
        }
    }
}

/// The settings of `[member]` or of one `[[group]]` of a secondary catalog zone, each absent where
/// the table writes none, in the shape that `PATCH /api/zones/{id}` takes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct MemberSettingsRow {
    /// The primaries of a member, each an address with its port, or each entry in its written form
    /// where the table writes encrypted primaries, such as `tls://ns1.corp.example (10.0.0.53)`. So
    /// a table sent back unchanged keeps its transport.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub primaries: Option<Vec<String>>,
    /// The pins of `primary_pins` of the table, each the SHA-256 of the SubjectPublicKeyInfo of a
    /// certificate in 44 characters of padded standard base64. Absent where the table writes none.
    /// A `PATCH` that leaves it out of a table that holds it is refused: send it as `null` to take
    /// it out.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub primary_pins: Option<Vec<String>>,
    /// The networks whose clients get answers from a member.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub query_from: Option<Vec<String>>,
    /// The secondaries that a member notifies, each an address with its port.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub notify: Option<Vec<String>>,
    /// Who can transfer a member, as `replication.transfer` shows rules: each with its networks
    /// and the names of its keys. A rule of a profile names no channel and no client certificate
    /// in this build, so its row has neither.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub transfer: Option<ProfileTransferRow>,
    /// Who, beside its primaries, can notify a member.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub notify_from: Option<Vec<String>>,
    /// The TSIG key of the primaries of a member: it signs the checks and the transfers, and a
    /// NOTIFY in must carry it. In lower case without the last dot. A `PATCH` that leaves it out of
    /// a table that holds it is refused: send it as `null` to take it out.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub primary_key: Option<String>,
    /// The TSIG key that signs the NOTIFY of a member, in lower case without the last dot. A `PATCH`
    /// that leaves it out of a table that holds it is refused: send it as `null` to take it out.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub notify_key: Option<String>,
    /// `min_refresh` of a member, in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub min_refresh: Option<u32>,
    /// `max_refresh` of a member, in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub max_refresh: Option<u32>,
    /// `min_retry` of a member, in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub min_retry: Option<u32>,
    /// `max_retry` of a member, in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub max_retry: Option<u32>,
}

impl MemberSettingsRow {
    fn of(settings: &settings::zones::MemberSettings) -> Self {
        let strings = |nets: &[dns_proto::IpNet]| nets.iter().map(ToString::to_string).collect();
        let [min_refresh, max_refresh, min_retry, max_retry] = settings.bounds();
        let primaries = match settings.channel().encrypted() {
            Some(encrypted) => Some(
                encrypted
                    .entries()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            None => settings
                .primaries()
                .map(|primaries| primaries.iter().map(ToString::to_string).collect()),
        };
        let primary_pins = settings
            .channel()
            .encrypted()
            .map(settings::zones::EncryptedPrimaries::pins)
            .filter(|pins| !pins.is_empty())
            .map(|pins| pins.iter().map(ToString::to_string).collect());
        Self {
            primaries,
            primary_pins,
            query_from: settings.query_from().map(strings),
            notify: settings
                .notify()
                .map(|list| list.targets().iter().map(ToString::to_string).collect()),
            transfer: settings.transfer().map(ProfileTransferRow::of),
            notify_from: settings.notify_from().map(strings),
            primary_key: settings.primary_key().map(settings::transfer::shown_key),
            notify_key: settings.notify_key().map(settings::transfer::shown_key),
            min_refresh,
            max_refresh,
            min_retry,
            max_retry,
        }
    }
}

/// The `[transfer]` table of `[member]` or of a `[[group]]`: who can transfer a member that takes
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ProfileTransferRow {
    /// The `[[transfer.allow]]` rules of the profile, in the order of the file. An empty list where
    /// the table holds no rule, which closes each member that takes it.
    pub allow: Vec<ProfileRuleRow>,
}

/// One `[[transfer.allow]]` rule of `[member]` or of a `[[group]]`: `from`, `key` or both. Unlike
/// the rule of a zone, it has no `encrypted` and no `client_certificate`, which a profile refuses
/// in this build, so a profile sent back as it reads is taken.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ProfileRuleRow {
    /// The networks that a client comes from, in the order of the file. Absent where the rule names
    /// no network.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub from: Option<Vec<String>>,
    /// The TSIG keys that sign the request, in lower case without the last dot. Absent where the
    /// rule names no key.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub key: Option<Vec<String>>,
}

impl ProfileTransferRow {
    /// The rules of a profile. A profile refuses `encrypted` and `client_certificate` in this
    /// build, so no rule here carries either.
    fn of(rules: &zone::TransferRules) -> Self {
        let full = crate::zones::transfer_row(rules);
        Self {
            allow: full
                .allow
                .into_iter()
                .map(|rule| ProfileRuleRow {
                    from: rule.from,
                    key: rule.key,
                })
                .collect(),
        }
    }
}

/// One `[[group]]` profile of a secondary catalog zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ProfileRow {
    /// The value of `group` that the profile is for.
    pub name: String,
    /// Whether a member of the group is made.
    pub take: bool,
    /// The settings that a member of the group takes.
    #[serde(flatten)]
    pub settings: MemberSettingsRow,
}

/// One member that a secondary catalog zone made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ConsumerMemberRow {
    /// The id of the member zone.
    pub zone: String,
    /// The name of the member zone, with its final dot.
    pub name: String,
    /// The label of the member in the catalog, its `member_label`.
    pub label: String,
    /// The groups of the member that name a profile of the catalog, its `member_groups`.
    pub groups: Vec<String>,
    /// The profile that the member takes its settings from, or `null`.
    #[schema(required = true)]
    pub profile: Option<String>,
    /// The catalog zone that the member moves to, where this catalog gives it a `coo`, and `null`
    /// elsewhere.
    #[schema(required = true)]
    pub leaving_to: Option<String>,
}

/// One member that the last plan of a secondary catalog zone refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RefusedRow {
    /// The name of the member, with its final dot.
    pub name: String,
    /// Its label in the catalog.
    pub label: String,
    /// Why: `reserved`, `out-of-scope`, `not-taken`, `clash`, `below-zone`, `below-forward`,
    /// `above-forward`, `above-stub`, `below-dname`, `id-taken` or `witness-budget`. `withheld` where
    /// the member meets something of this server and the account cannot view every zone.
    pub reason: String,
}

impl ConsumerRow {
    /// Take out what tells of zones that the caller cannot view. The members, and the catalog zone that
    /// one of them moves to, are the content of the catalog zone and stay. A member that was refused for
    /// a zone or a rule of this server tells that it is there. So can the words of a sync that failed,
    /// and those of a bound of all zones.
    pub(crate) fn withhold(&mut self) {
        for refused in &mut self.refused {
            // The reasons that the content of the catalog and its own settings give.
            if !matches!(
                refused.reason.as_str(),
                "reserved" | "out-of-scope" | "not-taken" | "witness-budget"
            ) {
                refused.reason = String::from("withheld");
            }
        }
        if matches!(self.state, ConsumerState::Failed | ConsumerState::OverLimit) {
            self.reason = self.reason.take().map(|_| {
                String::from(
                    "the reason can name a zone that this account cannot view, so ask an operator",
                )
            });
        }
    }
}

/// A plan of a secondary catalog zone that waits for the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct HeldRow {
    /// `removals`: it removes at least 3 members and more than half of them. `changed-elsewhere`:
    /// the members in force differ from those that the last sync wrote.
    pub reason: String,
    /// The serial of the copy that the plan read.
    pub serial: u32,
    /// The digest of the plan, 64 hex characters, which a release names.
    pub digest: String,
    /// The members that the plan adds.
    pub adds: usize,
    /// The members that it removes.
    pub removes: usize,
    /// The members that it changes.
    pub changes: usize,
    /// The members in force.
    pub members: usize,
}

impl HeldRow {
    pub(crate) fn of(held: &Held) -> Self {
        Self {
            reason: held.reason().word().to_owned(),
            serial: held.serial().value(),
            digest: held.digest().to_string(),
            adds: held.adds(),
            removes: held.removes(),
            changes: held.changes(),
            members: held.members(),
        }
    }
}

/// The last sync of a secondary catalog zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct LastSyncRow {
    /// When it ended, in seconds since 1970.
    #[schema(value_type = i64)]
    pub at: UnixSeconds,
    /// `applied`, `unchanged`, `held`, `paced`, `failed` or `unknown`. `unknown` is a sync whose
    /// outcome is not known: its revision can run or not.
    pub outcome: String,
    /// The revision that an applied sync made, and `null` for any other outcome.
    #[schema(required = true)]
    pub revision: Option<u64>,
    /// The members that it added.
    pub added: usize,
    /// The members that it removed.
    pub removed: usize,
    /// The members that it changed.
    pub changed: usize,
}

impl LastSyncRow {
    pub(crate) fn of(last: &LastSync) -> Self {
        Self {
            at: UnixSeconds::of(last.at),
            outcome: last.outcome.word().to_owned(),
            revision: last
                .revision
                .filter(|_| last.outcome == SyncOutcome::Applied),
            added: last.added,
            removed: last.removed,
            changed: last.changed,
        }
    }
}

/// The object `catalog` of the secondary catalog zone `id` of `snapshot`, with the report of
/// `refresh`. `None` where `id` is no secondary catalog zone.
pub(crate) fn consumer_row(
    snapshot: &settings::Snapshot,
    id: &zone::ZoneId,
    refresh: Option<&crate::CopyRefresh>,
) -> Option<ConsumerRow> {
    let catalog = snapshot.secondary_catalogs.get(id)?;
    let report = report_of(refresh, id);
    let leaving_to = |member: &zone::ZoneId| {
        report.as_ref().and_then(|report| {
            report
                .leaving
                .iter()
                .find(|moving| moving.id() == member)
                .map(|moving| moving.to().to_string())
        })
    };
    let mut members: Vec<ConsumerMemberRow> = snapshot
        .zones
        .iter()
        .filter(|zone| zone.origin() == zone::Origin::Operator)
        .filter_map(|zone| {
            let consumer = zone
                .overrides()
                .consumer()
                .filter(|consumer| consumer.catalog() == id)?;
            Some(ConsumerMemberRow {
                zone: zone.id().as_str().to_owned(),
                name: zone.apex().to_string(),
                label: consumer.label().to_owned(),
                groups: consumer.groups().to_vec(),
                profile: consumer.profile().map(str::to_owned),
                leaving_to: leaving_to(zone.id()),
            })
        })
        .collect();
    members.sort_by(|a, b| (&a.label, &a.zone).cmp(&(&b.label, &b.zone)));
    let state = report.as_ref().map_or(ConsumerState::Pending, |report| {
        ConsumerState::of(report.state)
    });
    Some(ConsumerRow {
        member_names: catalog
            .member_names()
            .iter()
            .map(ToString::to_string)
            .collect(),
        max_members: catalog.max_members(),
        built_in_zones: zone::served::apexes()
            .iter()
            .map(ToString::to_string)
            .collect(),
        member: MemberSettingsRow::of(catalog.member()),
        group: catalog
            .groups()
            .iter()
            .map(|profile| ProfileRow {
                name: profile.name().as_str().to_owned(),
                take: profile.take(),
                settings: MemberSettingsRow::of(profile.settings()),
            })
            .collect(),
        state,
        reason: report
            .as_ref()
            .and_then(|report| report.reason.clone())
            .filter(|_| !matches!(state, ConsumerState::Valid | ConsumerState::Off)),
        serial: report
            .as_ref()
            .and_then(|report| report.serial)
            .map(dns_proto::Serial::value),
        members,
        refused: report.as_ref().map_or_else(Vec::new, |report| {
            report
                .refused
                .iter()
                .map(|refused| RefusedRow {
                    name: refused.name().to_string(),
                    label: refused.label().to_string(),
                    reason: refused.reason().word().to_owned(),
                })
                .collect()
        }),
        refused_more: report
            .as_ref()
            .map(|report| report.refused_more)
            .filter(|more| *more > 0),
        held: report
            .as_ref()
            .and_then(|report| report.held.as_ref())
            .map(HeldRow::of),
        last_sync: report
            .as_ref()
            .and_then(|report| report.last_sync.as_ref())
            .map(LastSyncRow::of),
        frees_at: report
            .as_ref()
            .filter(|_| state == ConsumerState::Paced)
            .and_then(|report| report.frees_at)
            .map(UnixSeconds::of),
    })
}

/// The object `member` of a member of a secondary catalog zone: its keys in its catalog, its
/// profile, and the member settings that its own `zone.toml` writes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct MemberRow {
    /// `member_label`: the label of the member in its catalog.
    pub label: String,
    /// `member_groups`: its groups that name a profile of its catalog.
    pub groups: Vec<String>,
    /// The profile of its catalog that it takes its settings from, or `null`.
    #[schema(required = true)]
    pub profile: Option<String>,
    /// The member settings that its own `zone.toml` writes, such as `query_from`. Each other one
    /// comes from its profile, then `[member]` of its catalog, then `[zones]`.
    pub set_here: Vec<String>,
}

impl MemberRow {
    pub(crate) fn of(consumer: &zone::Consumer) -> Self {
        Self {
            label: consumer.label().to_owned(),
            groups: consumer.groups().to_vec(),
            profile: consumer.profile().map(str::to_owned),
            set_here: consumer
                .set_here()
                .iter()
                .map(|key| (*key).to_owned())
                .collect(),
        }
    }
}

/// One secondary catalog zone of the health report: a state that asks for a look, with fixed
/// words and its numbers. The words of the log and the names that the catalog lists stay in the
/// read of the zone, which needs a credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct CatalogHealth {
    /// The id of the secondary catalog zone.
    pub zone: String,
    /// `broken`, `held`, `paced`, `over-limit` or `failed`.
    pub state: CatalogHealthState,
    /// What the state means, in fixed words for each state.
    pub words: String,
    /// Where it is `paced` and the moment is known: when its bound of the day frees, in seconds
    /// since 1970.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, value_type = Option<i64>)]
    pub frees_at: Option<UnixSeconds>,
    /// Where it is `held`: the counts of the plan that waits.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub held: Option<HeldCounts>,
}

/// The state of a secondary catalog zone that the health report names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CatalogHealthState {
    /// The copy is not a valid catalog.
    Broken,
    /// A plan waits for the operator.
    Held,
    /// A plan waits for a bound of the day, or for the server to trust its clock.
    Paced,
    /// The catalog lists more members than it can take.
    OverLimit,
    /// The checks of a revision refused the last sync.
    Failed,
}

/// The counts of a plan that waits, for the health report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct HeldCounts {
    /// `removals` or `changed-elsewhere`.
    pub reason: String,
    /// The members that the plan adds.
    pub adds: usize,
    /// The members that it removes.
    pub removes: usize,
    /// The members that it changes.
    pub changes: usize,
    /// The members in force.
    pub members: usize,
}

/// The words of `paced`, where the moment that the bound frees is not known: the bound of the
/// day, or a clock that the server does not trust yet.
pub(crate) const PACED_UNKNOWN: &str = "the catalog zone waits for a daily bound of its syncs, or \
                                        for the server to trust its clock";

impl CatalogHealthState {
    /// The fixed words of the state.
    fn words(self, frees_at: Option<UnixSeconds>) -> &'static str {
        match (self, frees_at) {
            (Self::Broken, _) => {
                "the copy of the catalog zone is not a valid catalog, so its members stay as \
                 they are. Read the zone for the reason"
            }
            (Self::Held, _) => {
                "a plan of the catalog zone waits for the operator. Read the zone, and release \
                 the plan or change the catalog"
            }
            (Self::Paced, Some(_)) => "the catalog zone waits for a daily bound of its syncs",
            (Self::Paced, None) => PACED_UNKNOWN,
            (Self::OverLimit, _) => {
                "the catalog zone lists more members than it can take, so its members stay as \
                 they are"
            }
            (Self::Failed, _) => {
                "the last sync of the catalog zone was refused. Read the zone for the reason"
            }
        }
    }
}

/// The `catalogs` list of the health report: each secondary catalog zone of `snapshot` whose
/// report, from `refresh`, asks for a look, in the order of the ids. No text of the report goes
/// in it: the reason of a broken catalog can hold names that its producer wrote.
pub(crate) fn health_of(
    snapshot: &settings::Snapshot,
    refresh: Option<&crate::CopyRefresh>,
) -> Vec<CatalogHealth> {
    let Some(reports) = refresh.and_then(crate::CopyRefresh::catalog_reports) else {
        return Vec::new();
    };
    snapshot
        .secondary_catalogs
        .keys()
        .filter_map(|id| {
            let report = reports.catalogs.get(id)?;
            let state = match report.state {
                CatalogState::Broken => CatalogHealthState::Broken,
                CatalogState::Held => CatalogHealthState::Held,
                CatalogState::Paced => CatalogHealthState::Paced,
                CatalogState::OverLimit => CatalogHealthState::OverLimit,
                CatalogState::Failed => CatalogHealthState::Failed,
                CatalogState::Valid
                | CatalogState::Expired
                | CatalogState::Unloaded
                | CatalogState::Stopped
                | CatalogState::Off => return None,
            };
            let frees_at = report
                .frees_at
                .filter(|_| state == CatalogHealthState::Paced)
                .map(UnixSeconds::of);
            Some(CatalogHealth {
                zone: id.as_str().to_owned(),
                state,
                words: state.words(frees_at).to_owned(),
                frees_at,
                held: report
                    .held
                    .as_ref()
                    .filter(|_| state == CatalogHealthState::Held)
                    .map(|held| HeldCounts {
                        reason: held.reason().word().to_owned(),
                        adds: held.adds(),
                        removes: held.removes(),
                        changes: held.changes(),
                        members: held.members(),
                    }),
            })
        })
        .collect()
}

// The tests make a manager that takes a secondary, through the server of the tests of the
// secondary zones, which a build with debug assertions alone holds.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod channel_tests;
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod key_tests;
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod patch_tests;
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod read_tests;
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod release_tests;
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tls_tests;
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod write_tests;
