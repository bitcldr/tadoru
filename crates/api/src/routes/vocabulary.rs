//! The closed sets of words that the answers of the health, blocking, history, account, client and
//! query log routes and of the blocking search carry, as enums of the schema.
//!
//! A caller that generates a client from `/api/openapi.json` gets each set as an enum rather than a
//! `string`. Each enum is built from the type that decides the word, and writes the word that the
//! label of that type gives, so the JSON of every route stays as it was, byte for byte. The one
//! exception is `AccountChangeAction::Unknown`, which stands for a stored word that this build does
//! not know. The tests below hold each word to a literal, and to the label.

use serde::Serialize;

/// What a client that found this server by one plain address can do, by the certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryUpgradeKind {
    Verified,
    Opportunistic,
    None,
}

impl From<tadoru_core::Upgrade> for DiscoveryUpgradeKind {
    fn from(upgrade: tadoru_core::Upgrade) -> Self {
        match upgrade {
            tadoru_core::Upgrade::Verified => Self::Verified,
            tadoru_core::Upgrade::Opportunistic => Self::Opportunistic,
            tadoru_core::Upgrade::None => Self::None,
        }
    }
}

/// Where a certificate that the encrypted listeners serve stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CertificateHealthState {
    Ok,
    ExpiresSoon,
    ReloadFailed,
    RenewalFailing,
    WaitingForAcme,
    WaitingForFiles,
    Expired,
}

impl From<tadoru_core::CertificateState> for CertificateHealthState {
    fn from(state: tadoru_core::CertificateState) -> Self {
        use tadoru_core::CertificateState as State;
        match state {
            State::Ok => Self::Ok,
            State::ExpiresSoon => Self::ExpiresSoon,
            State::ReloadFailed => Self::ReloadFailed,
            State::RenewalFailing => Self::RenewalFailing,
            State::WaitingForAcme => Self::WaitingForAcme,
            State::WaitingForFiles => Self::WaitingForFiles,
            State::Expired => Self::Expired,
        }
    }
}

/// How far the server trusts the wall clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClockHealthState {
    Wrong,
    Unconfirmed,
    Synchronized,
    Assumed,
}

impl From<tadoru_core::Clock> for ClockHealthState {
    fn from(clock: tadoru_core::Clock) -> Self {
        match clock {
            tadoru_core::Clock::Wrong => Self::Wrong,
            tadoru_core::Clock::Unconfirmed => Self::Unconfirmed,
            tadoru_core::Clock::Synchronized => Self::Synchronized,
            tadoru_core::Clock::Assumed => Self::Assumed,
        }
    }
}

/// Where an entry of `negative_trust_anchors.toml` stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NegativeTrustAnchorState {
    Waiting,
    Active,
    Lifted,
    Expired,
}

impl From<tadoru_core::NegativeAnchorState> for NegativeTrustAnchorState {
    fn from(state: tadoru_core::NegativeAnchorState) -> Self {
        use tadoru_core::NegativeAnchorState as State;
        match state {
            State::Waiting => Self::Waiting,
            State::Active => Self::Active,
            State::Lifted => Self::Lifted,
            State::Expired => Self::Expired,
        }
    }
}

/// What the last pass over one blocklist source ended as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AttemptState {
    Read,
    Unchanged,
    Recompiled,
    Refused,
    Unreachable,
    Failed,
}

impl From<blocklist::record::State> for AttemptState {
    fn from(state: blocklist::record::State) -> Self {
        use blocklist::record::State;
        match state {
            State::Read => Self::Read,
            State::Unchanged => Self::Unchanged,
            State::Recompiled => Self::Recompiled,
            State::Refused => Self::Refused,
            State::Unreachable => Self::Unreachable,
            State::Failed => Self::Failed,
        }
    }
}

/// What one blocklist source is serving.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SourceReportState {
    Ok,
    Refused,
    Empty,
}

/// What a rule does: `block` or `allow`, the words of `action` on a pattern rule. The answers name
/// with it the rules of one blocklist source and a rule of the blocking search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SourceAction {
    Block,
    Allow,
}

impl From<blocklist::Action> for SourceAction {
    fn from(action: blocklist::Action) -> Self {
        match action {
            blocklist::Action::Block => Self::Block,
            blocklist::Action::Allow => Self::Allow,
        }
    }
}

/// What one rule that covers the name did in a blocking search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SearchEffect {
    Decides,
    Cancelled,
    Cancels,
    Unused,
}

impl From<blocklist::Effect> for SearchEffect {
    fn from(effect: blocklist::Effect) -> Self {
        use blocklist::Effect;
        match effect {
            Effect::Decides => Self::Decides,
            Effect::Cancelled => Self::Cancelled,
            Effect::Cancels => Self::Cancels,
            Effect::Unused => Self::Unused,
        }
    }
}

/// On or off: the switch in memory, or blocking in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlockingSwitch {
    On,
    Off,
}

/// Where a change of the configuration came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RevisionOrigin {
    Api,
    Filesystem,
    Cluster,
    DynamicUpdate,
    Acme,
    Witness,
    /// An expiry sweep, which never makes a revision, so no revision of the history has it.
    Expiry,
    /// A sync of the members of a secondary catalog zone, with the catalog as its actor.
    Catalog,
    /// A change of the keys of a signed zone by the server, which never makes a revision, so no
    /// revision of the history has it.
    Signing,
}

impl From<&tadoru_core::ChangeOrigin> for RevisionOrigin {
    fn from(origin: &tadoru_core::ChangeOrigin) -> Self {
        use tadoru_core::ChangeOrigin as Origin;
        match origin {
            Origin::Api { .. } => Self::Api,
            Origin::Filesystem => Self::Filesystem,
            Origin::Cluster { .. } => Self::Cluster,
            Origin::DynamicUpdate { .. } => Self::DynamicUpdate,
            Origin::Acme { .. } => Self::Acme,
            Origin::Witness { .. } => Self::Witness,
            Origin::Expiry { .. } => Self::Expiry,
            Origin::Catalog { .. } => Self::Catalog,
            Origin::Signing { .. } => Self::Signing,
        }
    }
}

/// Where a change of the configuration got to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RevisionState {
    Received,
    Staged,
    Activated,
    Failed,
}

impl From<tadoru_core::CommandState> for RevisionState {
    fn from(state: tadoru_core::CommandState) -> Self {
        use tadoru_core::CommandState as State;
        match state {
            State::Received => Self::Received,
            State::Staged => Self::Staged,
            State::Activated => Self::Activated,
            State::Failed => Self::Failed,
        }
    }
}

/// The role of an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccountRole {
    Admin,
    Operator,
    Viewer,
    /// Its own account alone.
    Limited,
}

impl From<tadoru_core::Role> for AccountRole {
    fn from(role: tadoru_core::Role) -> Self {
        match role {
            tadoru_core::Role::Admin => Self::Admin,
            tadoru_core::Role::Operator => Self::Operator,
            tadoru_core::Role::Viewer => Self::Viewer,
            tadoru_core::Role::Limited => Self::Limited,
        }
    }
}

/// What one change of the account history did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AccountChangeAction {
    Create,
    Rename,
    Role,
    Display,
    Password,
    Delete,
    Token,
    RevokeToken,
    GroupCreate,
    GroupRename,
    GroupRole,
    GroupDelete,
    MemberAdd,
    MemberRemove,
    Right,
    GroupRight,
    Disable,
    Enable,
    TotpOff,
    TotpOn,
    RecoveryCodes,
    GroupMap,
    GroupUnmap,
    LinkRemove,
    LinkAdd,
    ProviderGroups,
    /// A word of a newer build, which this one does not know.
    Unknown,
}

impl From<Option<state::AccountAction>> for AccountChangeAction {
    fn from(action: Option<state::AccountAction>) -> Self {
        use state::AccountAction as Action;
        match action {
            Some(Action::Create) => Self::Create,
            Some(Action::Rename) => Self::Rename,
            Some(Action::Role) => Self::Role,
            Some(Action::Display) => Self::Display,
            Some(Action::Password) => Self::Password,
            Some(Action::Delete) => Self::Delete,
            Some(Action::Token) => Self::Token,
            Some(Action::RevokeToken) => Self::RevokeToken,
            Some(Action::GroupCreate) => Self::GroupCreate,
            Some(Action::GroupRename) => Self::GroupRename,
            Some(Action::GroupRole) => Self::GroupRole,
            Some(Action::GroupDelete) => Self::GroupDelete,
            Some(Action::MemberAdd) => Self::MemberAdd,
            Some(Action::MemberRemove) => Self::MemberRemove,
            Some(Action::Right) => Self::Right,
            Some(Action::GroupRight) => Self::GroupRight,
            Some(Action::Disable) => Self::Disable,
            Some(Action::Enable) => Self::Enable,
            Some(Action::FactorOff) => Self::TotpOff,
            Some(Action::FactorOn) => Self::TotpOn,
            Some(Action::RecoveryCodes) => Self::RecoveryCodes,
            Some(Action::GroupMap) => Self::GroupMap,
            Some(Action::GroupUnmap) => Self::GroupUnmap,
            Some(Action::LinkRemove) => Self::LinkRemove,
            Some(Action::LinkAdd) => Self::LinkAdd,
            Some(Action::ProviderGroups) => Self::ProviderGroups,
            None => Self::Unknown,
        }
    }
}

/// What the `sources` of a client group wrote: every enabled source, or a list of ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GroupSources {
    All,
    Named,
}

impl From<&settings::clients::Selection> for GroupSources {
    fn from(selection: &settings::clients::Selection) -> Self {
        match selection {
            settings::clients::Selection::AllEnabled => Self::All,
            settings::clients::Selection::Only(_) => Self::Named,
        }
    }
}

/// The shape of a blocked answer, as `mode` writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum BlockedMode {
    Zero,
    NoData,
    NxDomain,
    Address,
}

impl From<tadoru_core::Blocked> for BlockedMode {
    fn from(blocked: tadoru_core::Blocked) -> Self {
        use tadoru_core::Blocked;
        match blocked {
            Blocked::Zero => Self::Zero,
            Blocked::NoData => Self::NoData,
            Blocked::NxDomain => Self::NxDomain,
            Blocked::V4(_) | Blocked::V6(_) | Blocked::Both(..) => Self::Address,
        }
    }
}

/// What a client group does about the start-up names of Apple Private Relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PrivateRelay {
    Allow,
    Block,
}

impl PrivateRelay {
    /// The word of `private_relay` for a group that blocks the names or not.
    pub fn of(blocked: bool) -> Self {
        match blocked {
            true => Self::Block,
            false => Self::Allow,
        }
    }
}

impl From<query_log::Source> for super::QuerySource {
    fn from(source: query_log::Source) -> Self {
        match source {
            query_log::Source::Cache => Self::Cache,
            query_log::Source::Stale => Self::Stale,
            query_log::Source::Synthesized => Self::Synthesized,
            query_log::Source::Forwarded => Self::Forwarded,
            query_log::Source::Recursed => Self::Recursed,
            query_log::Source::Local => Self::Local,
            query_log::Source::Blocked => Self::Blocked,
        }
    }
}

impl From<query_log::PolicyState> for super::QueryPolicy {
    fn from(policy: query_log::PolicyState) -> Self {
        use query_log::PolicyState;
        match policy {
            PolicyState::Applied => Self::Applied,
            PolicyState::Bypassed => Self::Bypassed,
            PolicyState::Disabled => Self::Disabled,
            PolicyState::GroupOff => Self::GroupOff,
        }
    }
}

/// Which kind of rule blocked a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum QueryBlockOrigin {
    Source,
    Baseline,
    Group,
    Regex,
    Canary,
    PrivateRelay,
}

impl From<query_log::BlockOrigin> for QueryBlockOrigin {
    fn from(origin: query_log::BlockOrigin) -> Self {
        use query_log::BlockOrigin;
        match origin {
            BlockOrigin::Source => Self::Source,
            BlockOrigin::Baseline => Self::Baseline,
            BlockOrigin::Group => Self::Group,
            BlockOrigin::Regex => Self::Regex,
            BlockOrigin::Canary => Self::Canary,
            BlockOrigin::PrivateRelay => Self::PrivateRelay,
        }
    }
}

/// What kind of request a row of the query log records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum QueryKind {
    Query,
    Update,
}

impl From<query_log::Kind> for QueryKind {
    fn from(kind: query_log::Kind) -> Self {
        match kind {
            query_log::Kind::Query => Self::Query,
            query_log::Kind::Update => Self::Update,
        }
    }
}

/// A column of the query log that a privacy setting covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum QueryColumn {
    Name,
    Client,
}

impl From<query_log::Column> for QueryColumn {
    fn from(column: query_log::Column) -> Self {
        match column {
            query_log::Column::Name => Self::Name,
            query_log::Column::Client => Self::Client,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The JSON that `value` writes, which is a string for every enum here.
    fn word(value: impl Serialize) -> String {
        match serde_json::to_value(value).unwrap() {
            serde_json::Value::String(word) => word,
            other => panic!("not a word: {other}"),
        }
    }

    /// The words of the enum `name` in the schema document, in its order.
    fn listed(name: &str) -> Vec<String> {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
        document["components"]["schemas"][name]["enum"]
            .as_array()
            .unwrap_or_else(|| panic!("{name} is an enum of the schema"))
            .iter()
            .map(|value| value.as_str().unwrap().to_owned())
            .collect()
    }

    /// Each pair is a value of the type that decides the word, and the word an answer gave for it
    /// before the enum, written by hand. The enum writes that word, the label still gives it, and
    /// the schema lists every word of the set, in order.
    #[test]
    fn every_word_is_the_word_of_its_label() {
        use tadoru_core::{CertificateState, ChangeOrigin, Clock, CommandState};
        use tadoru_core::{NegativeAnchorState, Upgrade};

        let upgrades = [
            (Upgrade::Verified, "verified"),
            (Upgrade::Opportunistic, "opportunistic"),
            (Upgrade::None, "none"),
        ];
        for (upgrade, literal) in upgrades {
            assert_eq!(word(DiscoveryUpgradeKind::from(upgrade)), literal);
            assert_eq!(upgrade.word(), literal);
        }
        assert_eq!(listed("DiscoveryUpgradeKind"), upgrades.map(|(_, w)| w));

        let certificates = [
            (CertificateState::Ok, "ok"),
            (CertificateState::ExpiresSoon, "expires_soon"),
            (CertificateState::ReloadFailed, "reload_failed"),
            (CertificateState::RenewalFailing, "renewal_failing"),
            (CertificateState::WaitingForAcme, "waiting_for_acme"),
            (CertificateState::WaitingForFiles, "waiting_for_files"),
            (CertificateState::Expired, "expired"),
        ];
        for (state, literal) in certificates {
            assert_eq!(word(CertificateHealthState::from(state)), literal);
            assert_eq!(state.label(), literal);
        }
        assert_eq!(
            listed("CertificateHealthState"),
            certificates.map(|(_, w)| w)
        );

        let clocks = [
            (Clock::Wrong, "wrong"),
            (Clock::Unconfirmed, "unconfirmed"),
            (Clock::Synchronized, "synchronized"),
            (Clock::Assumed, "assumed"),
        ];
        assert_eq!(clocks.map(|(clock, _)| clock), Clock::ALL);
        for (clock, literal) in clocks {
            assert_eq!(word(ClockHealthState::from(clock)), literal);
            assert_eq!(clock.as_str(), literal);
        }
        assert_eq!(listed("ClockHealthState"), clocks.map(|(_, w)| w));

        let anchors = [
            (NegativeAnchorState::Waiting, "waiting"),
            (NegativeAnchorState::Active, "active"),
            (NegativeAnchorState::Lifted, "lifted"),
            (NegativeAnchorState::Expired, "expired"),
        ];
        for (state, literal) in anchors {
            assert_eq!(word(NegativeTrustAnchorState::from(state)), literal);
            assert_eq!(state.as_str(), literal);
        }
        assert_eq!(listed("NegativeTrustAnchorState"), anchors.map(|(_, w)| w));

        use blocklist::record::State;
        let attempts = [
            (State::Read, "read"),
            (State::Unchanged, "unchanged"),
            (State::Recompiled, "recompiled"),
            (State::Refused, "refused"),
            (State::Unreachable, "unreachable"),
            (State::Failed, "failed"),
        ];
        for (state, literal) in attempts {
            assert_eq!(word(AttemptState::from(state)), literal);
            assert_eq!(state.label(), literal);
        }
        assert_eq!(listed("AttemptState"), attempts.map(|(_, w)| w));

        let origins = [
            (ChangeOrigin::Api { user: "u".into() }, "api"),
            (ChangeOrigin::Filesystem, "filesystem"),
            (ChangeOrigin::Cluster { node: "n".into() }, "cluster"),
            (
                ChangeOrigin::DynamicUpdate { zone: "z".into() },
                "dynamic-update",
            ),
            (ChangeOrigin::Acme { zone: "z".into() }, "acme"),
            (ChangeOrigin::Witness { zone: "z".into() }, "witness"),
            (ChangeOrigin::Expiry { zone: "z".into() }, "expiry"),
            (ChangeOrigin::Catalog { zone: "z".into() }, "catalog"),
            (ChangeOrigin::Signing { zone: "z".into() }, "signing"),
        ];
        for (origin, literal) in &origins {
            assert_eq!(word(RevisionOrigin::from(origin)), *literal);
            assert_eq!(origin.label(), *literal);
        }
        assert_eq!(listed("RevisionOrigin"), origins.map(|(_, w)| w));

        let commands = [
            (CommandState::Received, "received"),
            (CommandState::Staged, "staged"),
            (CommandState::Activated, "activated"),
            (CommandState::Failed, "failed"),
        ];
        for (state, literal) in commands {
            assert_eq!(word(RevisionState::from(state)), literal);
            assert_eq!(state.label(), literal);
        }
        assert_eq!(listed("RevisionState"), commands.map(|(_, w)| w));

        let actions = [
            (blocklist::Action::Block, "block"),
            (blocklist::Action::Allow, "allow"),
        ];
        assert_eq!(actions.map(|(action, _)| action), blocklist::Action::ALL);
        for (action, literal) in actions {
            assert_eq!(word(SourceAction::from(action)), literal);
            assert_eq!(action.word(), literal);
        }
        assert_eq!(listed("SourceAction"), actions.map(|(_, w)| w));

        use blocklist::Effect;
        let effects = [
            (Effect::Decides, "decides"),
            (Effect::Cancelled, "cancelled"),
            (Effect::Cancels, "cancels"),
            (Effect::Unused, "unused"),
        ];
        assert_eq!(effects.map(|(effect, _)| effect), Effect::ALL);
        for (effect, literal) in effects {
            assert_eq!(word(SearchEffect::from(effect)), literal);
            assert_eq!(effect.word(), literal);
        }
        assert_eq!(listed("SearchEffect"), effects.map(|(_, w)| w));
    }

    /// Each word that the schema lists reads back to the value of the source type whose label is
    /// that word, and that value writes the word. So the schema holds no word the source type
    /// does not give, and the source type gives none the schema leaves out.
    fn held<T: Copy + std::fmt::Debug, E: Serialize>(
        name: &str,
        all: &[T],
        label: fn(T) -> &'static str,
        wire: fn(T) -> E,
    ) {
        let listed = listed(name);
        assert_eq!(
            listed.len(),
            all.len(),
            "{name}: {listed:?} against {all:?}"
        );
        for written in &listed {
            let value = all
                .iter()
                .copied()
                .find(|value| label(*value) == written)
                .unwrap_or_else(|| panic!("{name}: no value has the label {written}"));
            assert_eq!(word(wire(value)), *written, "{name}: {value:?}");
        }
    }

    /// Each word of the schema reads back to its source type, through the reader of its labels
    /// where the type has one, and through its `ALL` where it does not.
    #[test]
    fn every_listed_word_reads_back_to_its_source() {
        use tadoru_core::{CertificateState, ChangeOrigin, Clock, CommandState};
        use tadoru_core::{NegativeAnchorState, Upgrade};

        held(
            "DiscoveryUpgradeKind",
            &Upgrade::ALL,
            Upgrade::word,
            DiscoveryUpgradeKind::from,
        );
        held(
            "CertificateHealthState",
            &CertificateState::ALL,
            CertificateState::label,
            CertificateHealthState::from,
        );
        held(
            "ClockHealthState",
            &Clock::ALL,
            Clock::as_str,
            ClockHealthState::from,
        );
        held(
            "NegativeTrustAnchorState",
            &NegativeAnchorState::ALL,
            NegativeAnchorState::as_str,
            NegativeTrustAnchorState::from,
        );
        held(
            "AttemptState",
            &blocklist::record::State::ALL,
            blocklist::record::State::label,
            AttemptState::from,
        );
        held(
            "SearchEffect",
            &blocklist::Effect::ALL,
            blocklist::Effect::word,
            SearchEffect::from,
        );
        for written in listed("RevisionState") {
            let state = CommandState::from_label(&written)
                .unwrap_or_else(|| panic!("no command state is {written}"));
            assert_eq!(word(RevisionState::from(state)), written);
        }
        for written in listed("RevisionOrigin") {
            let origin = ChangeOrigin::from_parts(&written, Some("someone"))
                .unwrap_or_else(|| panic!("no origin is {written}"));
            assert_eq!(word(RevisionOrigin::from(&origin)), written);
        }
    }

    /// The two sets that no other type decides: their words, by hand.
    #[test]
    fn the_words_of_a_source_and_of_the_switch() {
        let sources = [
            (SourceReportState::Ok, "ok"),
            (SourceReportState::Refused, "refused"),
            (SourceReportState::Empty, "empty"),
        ];
        for (state, literal) in sources {
            assert_eq!(word(state), literal);
        }
        assert_eq!(listed("SourceReportState"), sources.map(|(_, w)| w));
        let switches = [(BlockingSwitch::On, "on"), (BlockingSwitch::Off, "off")];
        for (switch, literal) in switches {
            assert_eq!(word(switch), literal);
        }
        assert_eq!(listed("BlockingSwitch"), switches.map(|(_, w)| w));
    }

    /// Each word of the account, client and query log answers reads back to its source type, as
    /// `every_listed_word_reads_back_to_its_source` holds the first set.
    #[test]
    fn every_listed_word_of_an_account_a_group_and_a_row_reads_back_to_its_source() {
        use query_log::{BlockOrigin, Column, Kind, PolicyState};
        use tadoru_core::{Blocked, Role};

        fn back<T, E: Serialize>(name: &str, read: fn(&str) -> Option<T>, wire: fn(T) -> E) {
            for written in listed(name) {
                let value =
                    read(&written).unwrap_or_else(|| panic!("{name}: no value is {written}"));
                assert_eq!(word(wire(value)), written, "{name}");
            }
        }
        back("AccountRole", Role::from_label, AccountRole::from);
        back(
            "QuerySource",
            query_log::Source::from_label,
            super::super::QuerySource::from,
        );
        back(
            "QueryPolicy",
            PolicyState::from_label,
            super::super::QueryPolicy::from,
        );
        back(
            "QueryBlockOrigin",
            BlockOrigin::from_label,
            QueryBlockOrigin::from,
        );
        back("QueryKind", Kind::from_label, QueryKind::from);
        back("QueryColumn", Column::from_label, QueryColumn::from);

        // `Blocked` carries its addresses, so it has no `ALL`: one value of each shape stands in.
        let four = std::net::Ipv4Addr::new(192, 0, 2, 1);
        let six = std::net::Ipv6Addr::LOCALHOST;
        let shapes = [
            Blocked::Zero,
            Blocked::NoData,
            Blocked::NxDomain,
            Blocked::V4(four),
            Blocked::V6(six),
            Blocked::Both(four, six),
        ];
        for written in listed("BlockedMode") {
            let shape = shapes
                .into_iter()
                .find(|shape| shape.mode() == written)
                .unwrap_or_else(|| panic!("no shape of Blocked is {written}"));
            assert_eq!(word(BlockedMode::from(shape)), written);
        }
    }

    /// The words of the account, client and query log answers, held as the first set is.
    #[test]
    fn every_word_of_an_account_a_group_and_a_row_is_the_word_of_its_label() {
        use query_log::{BlockOrigin, Column, Kind, PolicyState};
        use tadoru_core::{Blocked, Role};

        let roles = [
            (Role::Admin, "admin"),
            (Role::Operator, "operator"),
            (Role::Viewer, "viewer"),
            (Role::Limited, "limited"),
        ];
        assert_eq!(roles.map(|(role, _)| role).as_slice(), Role::ALL);
        for (role, literal) in roles {
            assert_eq!(word(AccountRole::from(role)), literal);
            assert_eq!(role.label(), literal);
        }
        assert_eq!(listed("AccountRole"), roles.map(|(_, w)| w));

        let named = settings::clients::Selection::Only(Vec::new());
        let selections = [
            (settings::clients::Selection::AllEnabled, "all"),
            (named, "named"),
        ];
        for (selection, literal) in &selections {
            assert_eq!(word(GroupSources::from(selection)), *literal);
        }
        assert_eq!(listed("GroupSources"), ["all", "named"]);

        let four = std::net::Ipv4Addr::new(192, 0, 2, 1);
        let six = std::net::Ipv6Addr::LOCALHOST;
        let modes = [
            (Blocked::Zero, "zero"),
            (Blocked::NoData, "nodata"),
            (Blocked::NxDomain, "nxdomain"),
            (Blocked::V4(four), "address"),
            (Blocked::V6(six), "address"),
            (Blocked::Both(four, six), "address"),
        ];
        for (blocked, literal) in modes {
            assert_eq!(word(BlockedMode::from(blocked)), literal);
            assert_eq!(blocked.mode(), literal);
        }
        assert_eq!(
            listed("BlockedMode"),
            ["zero", "nodata", "nxdomain", "address"]
        );

        assert_eq!(word(PrivateRelay::of(true)), "block");
        assert_eq!(word(PrivateRelay::of(false)), "allow");
        assert_eq!(listed("PrivateRelay"), ["allow", "block"]);

        let sources = [
            (query_log::Source::Cache, "cache"),
            (query_log::Source::Stale, "stale"),
            (query_log::Source::Synthesized, "synthesized"),
            (query_log::Source::Forwarded, "forwarded"),
            (query_log::Source::Recursed, "recursed"),
            (query_log::Source::Local, "local"),
            (query_log::Source::Blocked, "blocked"),
        ];
        assert_eq!(sources.map(|(source, _)| source), query_log::Source::ALL);
        for (source, literal) in sources {
            assert_eq!(word(super::super::QuerySource::from(source)), literal);
            assert_eq!(source.label(), literal);
        }

        let policies = [
            (PolicyState::Applied, "applied"),
            (PolicyState::Bypassed, "bypassed"),
            (PolicyState::Disabled, "disabled"),
            (PolicyState::GroupOff, "group-off"),
        ];
        assert_eq!(policies.map(|(policy, _)| policy), PolicyState::ALL);
        for (policy, literal) in policies {
            assert_eq!(word(super::super::QueryPolicy::from(policy)), literal);
            assert_eq!(policy.label(), literal);
        }

        let origins = [
            (BlockOrigin::Source, "source"),
            (BlockOrigin::Baseline, "baseline"),
            (BlockOrigin::Group, "group"),
            (BlockOrigin::Regex, "regex"),
            (BlockOrigin::Canary, "canary"),
            (BlockOrigin::PrivateRelay, "private-relay"),
        ];
        for (origin, literal) in origins {
            assert_eq!(word(QueryBlockOrigin::from(origin)), literal);
            assert_eq!(origin.label(), literal);
        }
        assert_eq!(listed("QueryBlockOrigin"), origins.map(|(_, w)| w));

        let kinds = [(Kind::Query, "query"), (Kind::Update, "update")];
        for (kind, literal) in kinds {
            assert_eq!(word(QueryKind::from(kind)), literal);
            assert_eq!(kind.label(), literal);
        }
        assert_eq!(listed("QueryKind"), kinds.map(|(_, w)| w));

        let columns = [(Column::Name, "name"), (Column::Client, "client")];
        for (column, literal) in columns {
            assert_eq!(word(QueryColumn::from(column)), literal);
            assert_eq!(column.label(), literal);
        }
        assert_eq!(listed("QueryColumn"), columns.map(|(_, w)| w));
    }

    /// Each action of the account history writes the word that the store holds, and a word this
    /// build does not know writes `unknown`, the last word of the schema.
    #[test]
    fn every_word_of_an_account_change_is_the_word_of_the_store() {
        use state::AccountAction;

        let actions = [
            (AccountAction::Create, "create"),
            (AccountAction::Rename, "rename"),
            (AccountAction::Role, "role"),
            (AccountAction::Display, "display"),
            (AccountAction::Password, "password"),
            (AccountAction::Delete, "delete"),
            (AccountAction::Token, "token"),
            (AccountAction::RevokeToken, "revoke-token"),
            (AccountAction::GroupCreate, "group-create"),
            (AccountAction::GroupRename, "group-rename"),
            (AccountAction::GroupRole, "group-role"),
            (AccountAction::GroupDelete, "group-delete"),
            (AccountAction::MemberAdd, "member-add"),
            (AccountAction::MemberRemove, "member-remove"),
            (AccountAction::Right, "right"),
            (AccountAction::GroupRight, "group-right"),
            (AccountAction::Disable, "disable"),
            (AccountAction::Enable, "enable"),
            (AccountAction::FactorOff, "totp-off"),
            (AccountAction::FactorOn, "totp-on"),
            (AccountAction::RecoveryCodes, "recovery-codes"),
            (AccountAction::GroupMap, "group-map"),
            (AccountAction::GroupUnmap, "group-unmap"),
            (AccountAction::LinkRemove, "link-remove"),
            (AccountAction::LinkAdd, "link-add"),
            (AccountAction::ProviderGroups, "provider-groups"),
        ];
        assert_eq!(actions.map(|(action, _)| action), AccountAction::ALL);
        for (action, literal) in actions {
            assert_eq!(word(AccountChangeAction::from(Some(action))), literal);
            assert_eq!(action.label(), literal);
            assert_eq!(AccountAction::from_label(literal), Some(action));
        }
        assert_eq!(word(AccountChangeAction::from(None)), "unknown");
        assert_eq!(AccountAction::from_label("unknown"), None);
        let mut words = actions.map(|(_, word)| word).to_vec();
        words.push("unknown");
        assert_eq!(listed("AccountChangeAction"), words);
    }
}
