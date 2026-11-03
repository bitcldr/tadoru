//! The closed sets of words that the answers of the health, blocking and history routes carry, as
//! enums of the schema (`03-config-store-and-api/09-http-api.md`).
//!
//! A caller that generates a client from `/api/openapi.json` gets each set as an enum rather than a
//! `string`. Each enum is built from the type that decides the word, and writes the word that the
//! label of that type gives, so the JSON of every route stays as it was, byte for byte. The tests
//! below hold each word to a literal, and to the label.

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

/// Whether blocking is on.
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
}
