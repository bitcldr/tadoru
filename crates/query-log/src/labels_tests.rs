//! The words of the root types of the log, and their switches: each label reads back as its value,
//! the manual names every source, and the metric names follow the rule of the server. Moved from
//! the tests of the store of before, with the half that read a row through the new store.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::testing as t;

const fn named(source: Source) -> bool {
    match source {
        Source::Cache
        | Source::Stale
        | Source::Synthesized
        | Source::Forwarded
        | Source::Recursed
        | Source::Local
        | Source::Blocked => true,
    }
}

/// Every `Source` value reads back from its label, `synthesized` among them.
#[test]
fn every_source_reads_back_from_its_label() {
    assert_eq!(Source::Synthesized.label(), "synthesized");
    for source in Source::ALL {
        assert!(named(source));
        assert_eq!(Source::from_label(source.label()), Some(source));
    }
    assert_eq!(Source::from_label(""), None);
}

/// `manual/server/query-log.md` names every source a row can hold, so a new one cannot go unnamed.
#[test]
fn the_manual_names_every_source() {
    let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("the workspace root is two directories up")
        .join("manual/server/query-log.md");
    let text = std::fs::read_to_string(&page).expect("the manual page is there");
    for source in Source::ALL {
        let word = format!("`{}`", source.label());
        assert!(text.contains(&word), "the manual does not name {word}");
    }
}

/// Every `BlockOrigin` value reads back as itself, and a word this build does not know is
/// refused rather than read as an unblocked query.
#[test]
fn a_block_origin_reads_back_as_itself() {
    // The words themselves, and not only the round trip. Two labels swapped in both
    // directions still round trip, and an operator reads this column as text.
    assert_eq!(BlockOrigin::Source.label(), "source");
    assert_eq!(BlockOrigin::Baseline.label(), "baseline");
    assert_eq!(BlockOrigin::Group.label(), "group");
    assert_eq!(BlockOrigin::Regex.label(), "regex");
    assert_eq!(BlockOrigin::Canary.label(), "canary");
    assert_eq!(BlockOrigin::PrivateRelay.label(), "private-relay");
    for origin in [
        BlockOrigin::Source,
        BlockOrigin::Baseline,
        BlockOrigin::Group,
        BlockOrigin::Regex,
        BlockOrigin::Canary,
        BlockOrigin::PrivateRelay,
    ] {
        assert_eq!(BlockOrigin::from_label(origin.label()), Some(origin));
    }
    assert_eq!(
        BlockOrigin::from_label("cname"),
        None,
        "a later feature's word"
    );
    assert_eq!(BlockOrigin::from_label(""), None);

    // The words go into a frame of the log and come back from it. Two text fields that hold a
    // different word each are where a swapped field shows.
    let stored = t::stored(t::row(QueryFacts {
        block_origin: Some(BlockOrigin::Group),
        block_rule: Some(String::from("*.ads.example.com")),
        client_name: Some(t::client("kids-tablet")),
        client: Some("192.0.2.10".parse().unwrap()),
        name: Some(t::name("ads.example.com")),
        ..t::facts(1_000, 1, 0, Source::Blocked)
    }));
    assert_eq!(stored.block_origin, Some(BlockOrigin::Group));
    assert_eq!(stored.client_name.as_deref(), Some("kids-tablet"));
    assert_eq!(stored.block_rule.as_deref(), Some("*.ads.example.com"));
}

/// The names follow the rule `pipeline::telemetry` sets, which this crate
/// cannot depend on and must not contradict.
#[test]
fn every_metric_name_follows_the_convention() {
    for name in [
        telemetry::ROWS,
        telemetry::DROPPED,
        telemetry::BYTES,
        telemetry::SEGMENTS,
        telemetry::FRAMES,
        telemetry::SYNC_SECONDS,
        telemetry::WAL_BYTES,
        telemetry::SCRUB_PENDING,
        telemetry::SCRUBS,
    ] {
        assert!(name.starts_with("dns_"), "{name} lacks the prefix");
        assert!(
            name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
            "{name} is not lowercase with underscores"
        );
    }
    assert!(telemetry::ROWS.ends_with("_total"), "a counter says so");
    assert!(telemetry::DROPPED.ends_with("_total"), "a counter says so");
    assert!(!telemetry::BYTES.ends_with("_total"), "a gauge does not");
    assert!(!telemetry::SEGMENTS.ends_with("_total"), "a gauge does not");
    assert!(telemetry::FRAMES.ends_with("_total"), "a counter says so");
    assert!(
        telemetry::SYNC_SECONDS.ends_with("_seconds"),
        "a histogram of time says its unit"
    );
    assert!(
        !telemetry::WAL_BYTES.ends_with("_total"),
        "a gauge does not"
    );
    assert!(
        !telemetry::SCRUB_PENDING.ends_with("_total"),
        "a gauge does not"
    );
    assert!(telemetry::SCRUBS.ends_with("_total"), "a counter says so");
}

/// The switches give back each of the four values of `Privacy` that they were set to, from
/// one read, and say that a generation spoke. Breaks: swap the two bits in `set`, and the two
/// values with one switch on fail.
#[test]
fn the_switches_give_back_the_privacy_they_were_set_to() {
    let switches = Switches::default();
    assert!(!switches.known(), "the switches start closed");
    for (store_names, store_clients) in [(true, true), (true, false), (false, true), (false, false)]
    {
        let privacy = Privacy {
            store_names,
            store_clients,
        };
        switches.set(privacy);
        assert_eq!(switches.reading(), privacy);
        assert!(switches.known());
    }
}

/// A column label this build does not know is refused rather than guessed at.
#[test]
fn a_column_this_build_does_not_know_is_refused() {
    assert_eq!(Column::from_label("name"), Some(Column::Name));
    assert_eq!(Column::from_label("client"), Some(Column::Client));
    assert_eq!(Column::from_label("qtype"), None);
    assert_eq!(Column::from_label(""), None);
}

/// Every `PolicyState` value reads back as itself.
///
/// A value added without its label writes a row this build cannot read afterwards, and the
/// row becomes `unreadable` rather than a policy nobody recognizes. The match below fails to
/// build when somebody adds a variant, so `PolicyState::ALL` and both matches gain it.
#[test]
fn every_policy_survives_its_label() {
    for policy in PolicyState::ALL {
        // A new value stops this match from building, so `PolicyState::ALL` gains it too.
        match policy {
            PolicyState::Applied
            | PolicyState::Bypassed
            | PolicyState::Disabled
            | PolicyState::GroupOff => {}
        }
        assert_eq!(
            PolicyState::from_label(policy.label()),
            Some(policy),
            "{} did not read back",
            policy.label()
        );
    }
    assert_eq!(PolicyState::from_label("group off"), None);
}
