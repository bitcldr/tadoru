//! The settings of the query log in `server.toml`: `keep_one_row_in`, and the retention that waits
//! for a restart.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::super::Server;
use crate::raw;

fn read(text: &str) -> Result<Server, crate::ConfigError> {
    let raw: raw::Server = toml::from_str(text).unwrap();
    Server::validate(raw, Path::new("server.toml"))
}

/// Absent is one in 1, every question a row; 1 and 1,000 are taken; 0 and 1,001 are refused with
/// the name of the setting. Break: take the range of `retention_days`, and 1,001 is taken.
#[test]
fn keep_one_row_in_takes_1_to_1000() {
    assert_eq!(read("").unwrap().keep_one_row_in(), 1);
    assert_eq!(read("keep_one_row_in = 1").unwrap().keep_one_row_in(), 1);
    assert_eq!(
        read("keep_one_row_in = 1000").unwrap().keep_one_row_in(),
        1000
    );
    for refused in ["keep_one_row_in = 0", "keep_one_row_in = 1001"] {
        let error = read(refused).unwrap_err().to_string();
        assert!(error.contains("keep_one_row_in"), "{refused}: {error}");
    }
}

/// What a process serves whose query log started with the default retention, `None` before the
/// start asks for its place.
fn serving(retention: Option<tadoru_core::RetentionServed>) -> tadoru_core::Serving {
    tadoru_core::Serving {
        metrics: None,
        udp_workers: std::collections::BTreeMap::new(),
        devices: std::collections::BTreeMap::new(),
        clock_grace: std::time::Duration::from_secs(600),
        telemetry: None,
        retention,
    }
}

/// The retention of the default `server.toml`: 30 days, 1024 MiB and 1826 days of counts.
const STARTED: tadoru_core::RetentionServed = tadoru_core::RetentionServed {
    days: 30,
    mib: 1024,
    stats_days: 1826,
};

/// Each of the three settings of the retention waits for a restart alone where its value is not
/// the one that the query log started with, and all three come in the order of the rules. The
/// retention of the revision that started waits for nothing, and before the start asks nothing
/// waits. Breaks: name `retention_days` for a change of `retention_mib`; compare with the
/// defaults in place of what runs.
#[test]
fn each_setting_of_the_retention_waits_alone() {
    let running = serving(Some(STARTED));
    assert_eq!(read("").unwrap().retention_served(), STARTED);
    assert!(read("").unwrap().waits_for_restart(&running).is_empty());
    for (text, setting) in [
        ("retention_days = 31", "retention_days"),
        ("retention_mib = 2048", "retention_mib"),
        ("stats_retention_days = 365", "stats_retention_days"),
    ] {
        assert_eq!(
            read(text).unwrap().waits_for_restart(&running),
            [setting],
            "{text}"
        );
    }
    let all = read("stats_retention_days = 30\nretention_mib = 64\nretention_days = 1").unwrap();
    assert_eq!(
        all.waits_for_restart(&running),
        ["retention_days", "retention_mib", "stats_retention_days"]
    );
    assert!(all.waits_for_restart(&serving(None)).is_empty());
    // A start with other values: the defaults wait against it, and its own values do not.
    let other = tadoru_core::RetentionServed {
        days: 7,
        mib: 128,
        stats_days: 90,
    };
    assert_eq!(
        read("").unwrap().waits_for_restart(&serving(Some(other))),
        ["retention_days", "retention_mib", "stats_retention_days"]
    );
    let own = read("retention_days = 7\nretention_mib = 128\nstats_retention_days = 90").unwrap();
    assert!(own.waits_for_restart(&serving(Some(other))).is_empty());
}

/// The rules of `server.toml` that wait for a restart are the three of the retention, the names
/// that `Server::waits_for_restart` gives, so the schema marks each one with `x-restart`. Break:
/// leave the mark off `stats_retention_days`.
#[test]
fn the_rules_that_wait_are_the_three_of_the_retention() {
    let waiting: Vec<&str> = Server::RULES
        .iter()
        .filter(|rule| rule.applies == crate::rules::Applies::SometimesAfterRestart)
        .map(|rule| rule.setting)
        .collect();
    assert_eq!(
        waiting,
        ["retention_days", "retention_mib", "stats_retention_days"]
    );
}
