//! The local root in the read routes and the health report: the row of the list, the objects
//! `secondary` and `local_root`, the proof that the report of the task follows this local root,
//! and the warning of a copy out of use. Each server here loads its copy through the load of the
//! applier. The look of the slot is a closure
//! over a value that each test sets, and the report of the task is a value that each test stores.

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::Value;
use tadoru_core::Role;
use zone::copy::{CopyLastTry, CopyOutcome, CopyState, CopyTransferKind, CopyTries, CopyTry};

use super::{LocalRootReason, LocalRootSeen, OutOfUse, SlotWithdrawn};
use crate::zones::tests::call;

pub(crate) mod harness;
mod serial_age;

use harness::{During, ROOT_META, Rooted, root_id, rooted, secs};

/// A report of the task that follows the local root at its token now, with `state` in its row.
fn following(rooted: &Rooted, state: CopyState) -> CopyTries {
    let mut tries = CopyTries::default();
    tries.zones.insert(root_id(), tried(state));
    tries.root = Some(zone::copy::RootFollowed {
        id: root_id(),
        since: (rooted.state.live.local_root().since()).value(),
    });
    tries
}

/// A row of the report of a try that loaded by AXFR.
fn tried(state: CopyState) -> CopyTry {
    let now = secs(harness::now_seconds());
    CopyTry {
        state,
        last_try: Some(CopyLastTry::new(
            now,
            CopyOutcome::Loaded,
            CopyTransferKind::Axfr,
            "192.0.2.53:53 gave serial 5",
        )),
        running: false,
        next_check_at: Some(now + Duration::from_secs(1_800)),
        started: Some(now - Duration::from_secs(2)),
        verification: None,
    }
}

/// The look of a slot with a copy of `serial` in force.
fn in_use(serial: u32) -> LocalRootSeen {
    LocalRootSeen {
        unused: None,
        serial: Some(dns_proto::Serial::new(serial)),
        withdrawn: None,
        out_of_use: None,
    }
}

/// The look of a slot out of use for `reason`, since a time `lasted` ago.
fn out(reason: LocalRootReason, lasted: Duration) -> LocalRootSeen {
    LocalRootSeen {
        unused: Some(reason),
        serial: None,
        withdrawn: None,
        out_of_use: Some(OutOfUse {
            since: secs(1_795_000_000),
            lasted,
        }),
    }
}

/// The list names the local root `local_root` and `static`, with `in_use` and `reason` alone, and
/// the serial and the records of the copy of the book once a copy loads. Break: the row of the
/// local root left out of the list.
#[tokio::test]
async fn the_list_names_the_local_root_with_its_use() {
    let rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    rooted.report(following(&rooted, CopyState::Unloaded));
    rooted.look(out(LocalRootReason::Unloaded, Duration::ZERO));
    let row = rooted.listed().await;
    assert_eq!(row["kind"], "local_root", "{row}");
    assert_eq!(row["name"], ".", "{row}");
    assert_eq!(row["state"], "static", "{row}");
    assert_eq!(row["enabled"], true, "{row}");
    assert!(row.get("serial").is_none(), "{row}");
    assert!(row.get("records").is_none(), "{row}");
    assert_eq!(
        row["local_root"],
        serde_json::json!({"in_use": false, "reason": "unloaded"})
    );
    rooted.load(2_026_121_501);
    rooted.report(following(&rooted, CopyState::Fresh));
    rooted.look(in_use(2_026_121_501));
    let row = rooted.listed().await;
    assert_eq!(row["serial"], 2_026_121_501u32, "{row}");
    assert_eq!(row["records"], 4, "{row}");
    assert_eq!(row["records_off"], 0, "{row}");
    assert_eq!(row["local_root"], serde_json::json!({"in_use": true}));
    assert!(row.get("secondary").is_none(), "{row}");
}

/// The read of one local root by a viewer: `secondary` with each field, the built-in sources in
/// their order, `notify_from` null and `zonemd` `require`, and `local_root` with its sources and
/// serial. Break: `zonemd` null, as a file that names none.
#[tokio::test]
async fn a_viewer_reads_the_local_root_with_each_field() {
    let rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    let from = rooted.load(2_026_121_501);
    rooted.report(following(&rooted, CopyState::Fresh));
    rooted.look(in_use(2_026_121_501));
    let read = rooted.one().await;
    assert_eq!(read["kind"], "local_root", "{read}");
    let secondary = &read["secondary"];
    let built_in: Vec<String> = zone::copy::ROOT_SOURCES
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(secondary["primaries"], serde_json::json!(built_in));
    assert_eq!(secondary["notify_from"], Value::Null, "{secondary}");
    assert_eq!(secondary["zonemd"], "require", "{secondary}");
    assert_eq!(secondary["state"], "fresh", "{secondary}");
    assert_eq!(secondary["copy"]["serial"], 2_026_121_501u32, "{secondary}");
    assert_eq!(secondary["copy"]["from"], from.as_str(), "{secondary}");
    for key in ["transferred", "checked", "expires"] {
        assert!(secondary["copy"][key].is_u64(), "{key}: {secondary}");
    }
    assert_eq!(
        secondary["timers"],
        serde_json::json!({"refresh": 1800, "retry": 900, "expire": 604800})
    );
    assert!(secondary["bounds"]["min_refresh"].is_u64(), "{secondary}");
    assert_eq!(secondary["last_try"]["outcome"], "loaded", "{secondary}");
    assert_eq!(secondary["running"], false, "{secondary}");
    let local = &read["local_root"];
    assert_eq!(
        *local,
        serde_json::json!({"in_use": true, "sources": "built-in", "serial": 2_026_121_501u32})
    );
    assert_eq!(read["served_serial"], 2_026_121_501u32, "{read}");
    assert_eq!(read["first_serial"], 2_026_121_501u32, "{read}");
    assert!(read["journal"].is_boolean(), "{read}");
}

/// A listed local root names its sources in the order of `zone.toml`. Break: the built-in list for
/// a local root that lists its own.
#[tokio::test]
async fn a_listed_local_root_names_its_sources_in_their_order() {
    let meta =
        "name = \".\"\nkind = \"local_root\"\nprimaries = [\"192.0.2.54\", \"192.0.2.53\"]\n";
    let rooted = rooted(Role::Viewer, meta, harness::RECURSE);
    let read = rooted.one().await;
    assert_eq!(
        read["secondary"]["primaries"],
        serde_json::json!(["192.0.2.54:53", "192.0.2.53:53"])
    );
    assert_eq!(read["local_root"]["sources"], "listed", "{read}");
}

/// Each reason of a revision comes first, whatever the slot and the report say: `off` with no
/// state, then `forwarding` and `not-validating`, each `idle`. Break: the look of the slot read
/// before the use of the revision.
#[tokio::test]
async fn the_use_of_the_revision_comes_first() {
    for (meta, server, reason, state) in [
        (
            "name = \".\"\nkind = \"local_root\"\nenabled = false\n",
            harness::RECURSE,
            "off",
            None,
        ),
        (
            ROOT_META,
            "resolution = \"forward\"\n",
            "forwarding",
            Some("idle"),
        ),
        (
            ROOT_META,
            "resolution = \"recurse\"\ndnssec_validation = false\n",
            "not-validating",
            Some("idle"),
        ),
    ] {
        let rooted = rooted(Role::Viewer, meta, server);
        rooted.report(following(&rooted, CopyState::Fresh));
        rooted.look(in_use(7));
        let read = rooted.one().await;
        assert_eq!(read["local_root"]["in_use"], false, "{reason}: {read}");
        assert_eq!(read["local_root"]["reason"], reason, "{read}");
        assert!(read["local_root"].get("serial").is_none(), "{read}");
        match state {
            Some(state) => assert_eq!(read["secondary"]["state"], state, "{read}"),
            None => assert!(read["secondary"].get("state").is_none(), "{read}"),
        }
        assert!(read["secondary"].get("last_try").is_none(), "{read}");
        if reason == "off" {
            assert_eq!(read["serving"], "off", "{read}");
            assert_eq!(read["reason"], super::OFF_WORDS, "{read}");
        }
    }
}

/// Each reason of the look, at the fourth step: each word, and `withdrawn` with its object. A
/// reason of a revision that the slot still holds, under a revision that makes the root usable, is
/// `withdrawn` with the mark of a withdraw and `pending` without. Break: the reason of a revision
/// in the slot given as it is.
#[tokio::test]
async fn each_reason_of_the_slot_has_its_word() {
    let rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    rooted.report(following(&rooted, CopyState::Fresh));
    for (reason, word) in [
        (LocalRootReason::Unloaded, "unloaded"),
        (LocalRootReason::Expired, "expired"),
        (LocalRootReason::NoAnchor, "no-anchor"),
        (LocalRootReason::Clock, "clock"),
        (LocalRootReason::Forwarding, "pending"),
        (LocalRootReason::Off, "pending"),
    ] {
        rooted.look(out(reason, Duration::ZERO));
        let read = rooted.one().await;
        assert_eq!(read["local_root"]["reason"], word, "{reason:?}: {read}");
        assert_eq!(read["local_root"]["in_use"], false, "{read}");
    }
    for reason in [LocalRootReason::Withdrawn, LocalRootReason::NotValidating] {
        rooted.look(LocalRootSeen {
            unused: Some(reason),
            serial: Some(dns_proto::Serial::new(9)),
            withdrawn: Some(SlotWithdrawn {
                at: secs(1_795_683_600),
                detail: String::from("com. DS: the RRSIG does not verify"),
            }),
            out_of_use: None,
        });
        let read = rooted.one().await;
        assert_eq!(
            read["local_root"]["withdrawn"],
            serde_json::json!({"at": 1_795_683_600u64, "detail": "com. DS: the RRSIG does not verify"})
        );
        assert_eq!(read["local_root"]["reason"], "withdrawn", "{read}");
        assert_eq!(read["local_root"]["serial"], 9, "{read}");
    }
}

/// With no end of the task, or no look, the read says `pending` and not in use. Break: a read with
/// no look that says the slot is unloaded.
#[tokio::test]
async fn no_task_and_no_look_read_pending() {
    let mut rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    rooted.state.secondary_refresh = Some(crate::CopyRefresh::new(
        tokio::sync::mpsc::channel(1).0,
        crate::Published::default(),
    ));
    let read = rooted.one().await;
    assert_eq!(
        read["local_root"],
        serde_json::json!({"in_use": false, "reason": "pending", "sources": "built-in"})
    );
    rooted.state.secondary_refresh = None;
    let read = rooted.one().await;
    assert_eq!(read["local_root"]["reason"], "pending", "{read}");
    assert_eq!(read["secondary"]["state"], "pending", "{read}");
}

/// An open report that names no local root: the `in_use` of the slot stays, `pending` where it is
/// false, and no field of the slot or of the tries shows. Break: `in_use` false at `pending`.
#[tokio::test]
async fn an_open_report_with_no_root_keeps_the_use_of_the_slot() {
    let rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    rooted.load(2_026_121_501);
    let mut tries = CopyTries::default();
    tries.zones.insert(root_id(), tried(CopyState::Fresh));
    rooted.report(tries);
    rooted.look(in_use(2_026_121_400));
    let read = rooted.one().await;
    assert_eq!(read["local_root"]["in_use"], true, "{read}");
    assert!(read["local_root"].get("reason").is_none(), "{read}");
    // The serial is the one of the book, not of the slot.
    assert_eq!(read["local_root"]["serial"], 2_026_121_501u32, "{read}");
    assert_eq!(read["secondary"]["state"], "pending", "{read}");
    assert!(read["secondary"].get("last_try").is_none(), "{read}");
    rooted.look(LocalRootSeen {
        withdrawn: Some(SlotWithdrawn {
            at: secs(1_795_683_600),
            detail: String::from("of another root"),
        }),
        ..out(LocalRootReason::Withdrawn, Duration::from_secs(3_600))
    });
    let read = rooted.one().await;
    assert_eq!(read["local_root"]["reason"], "pending", "{read}");
    assert!(read["local_root"].get("withdrawn").is_none(), "{read}");
    let health = rooted.health().await;
    assert_eq!(health["local_root"], serde_json::json!({"zone": "root"}));
}

/// The row of an old secondary at the id of the local root, in a report that follows the local
/// root at another id: `pending`, with no field of the tries or of the slot. Break: the root
/// proven by its row alone.
#[tokio::test]
async fn the_row_of_another_zone_at_the_id_shows_nothing() {
    let rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    let mut tries = following(&rooted, CopyState::Fresh);
    tries.root = Some(zone::copy::RootFollowed {
        id: zone::ZoneId::new("old-root").unwrap(),
        since: (rooted.state.live.local_root().since()).value(),
    });
    let mut old = tried(CopyState::Retrying);
    old.verification = Some(zone::copy::CopyVerification {
        at: secs(1_795_000_000),
        serial: dns_proto::Serial::new(3),
        outcome: zone::copy::VerificationOutcome::Verified,
        pair: Some((1, 1)),
        dnssec: false,
        detail: String::from("of the old secondary"),
    });
    tries.zones.insert(root_id(), old);
    rooted.report(tries);
    rooted.look(LocalRootSeen {
        serial: Some(dns_proto::Serial::new(77)),
        ..out(LocalRootReason::Expired, Duration::from_secs(3_600))
    });
    let read = rooted.one().await;
    assert_eq!(read["local_root"]["reason"], "pending", "{read}");
    assert!(read["local_root"].get("serial").is_none(), "{read}");
    for key in ["last_try", "verification", "running", "next_check_at"] {
        assert!(read["secondary"].get(key).is_none(), "{key}: {read}");
    }
    assert_eq!(read["secondary"]["state"], "pending", "{read}");
}

/// A local root deleted and made again at the same id: the report still names the id with the old
/// token. The read says `pending` with no field of the slot or of the tries until the token
/// matches too. Break: the token not compared.
#[tokio::test]
async fn a_report_of_the_same_id_with_another_token_shows_nothing() {
    let rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    let since = rooted.state.live.local_root().since();
    let mut tries = following(&rooted, CopyState::Fresh);
    tries.root = Some(zone::copy::RootFollowed {
        id: root_id(),
        since: (tadoru_core::Revision::new(since.value().wrapping_sub(1))).value(),
    });
    rooted.report(tries);
    rooted.look(LocalRootSeen {
        serial: Some(dns_proto::Serial::new(77)),
        ..out(LocalRootReason::Expired, Duration::from_secs(3_600))
    });
    let read = rooted.one().await;
    assert_eq!(read["local_root"]["reason"], "pending", "{read}");
    assert!(read["local_root"].get("serial").is_none(), "{read}");
    assert!(read["secondary"].get("last_try").is_none(), "{read}");
    rooted.report(following(&rooted, CopyState::Expired));
    let read = rooted.one().await;
    assert_eq!(read["local_root"]["reason"], "expired", "{read}");
    assert_eq!(read["local_root"]["serial"], 77, "{read}");
    assert_eq!(read["secondary"]["last_try"]["outcome"], "loaded", "{read}");
}

/// A closed queue with a copy in force reads `in_use` true from the slot, with the serial of the
/// slot, which is not the serial of the copy of the book, because the last report named this
/// local root. It shows no field of the tries. Breaks: the closed queue read as `pending`;
/// the serial of the book before the serial of the slot.
#[tokio::test]
async fn a_closed_queue_keeps_the_look_of_the_slot() {
    let mut rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    rooted.load(2_026_121_501);
    rooted.report(following(&rooted, CopyState::Fresh));
    rooted.look(in_use(2_026_121_400));
    rooted.close();
    let read = rooted.one().await;
    assert_eq!(read["local_root"]["in_use"], true, "{read}");
    assert_eq!(read["local_root"]["serial"], 2_026_121_400u32, "{read}");
    assert_eq!(read["secondary"]["state"], "pending", "{read}");
    assert!(read["secondary"].get("last_try").is_none(), "{read}");
}

/// A closed queue with a copy that expired an hour ago reads `expired`, and the health report
/// warns. Break: the closed queue read as `pending`.
#[tokio::test]
async fn a_closed_queue_with_an_expired_copy_warns() {
    let mut rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    rooted.report(following(&rooted, CopyState::Expired));
    rooted.look(out(LocalRootReason::Expired, Duration::from_secs(3_600)));
    rooted.close();
    let read = rooted.one().await;
    assert_eq!(read["local_root"]["reason"], "expired", "{read}");
    let health = rooted.health().await;
    assert_eq!(
        health["local_root"]["not_in_use"]["reason"], "expired",
        "{health}"
    );
}

/// A closed queue whose last report followed the local root at another id: the read keeps the use
/// and the reason of the slot, and shows no serial of the slot and no withdraw, which can be of the
/// root at the other id. With a last report of this root, both show. Break: the fields of the slot
/// shown on a closed queue with no proof.
#[tokio::test]
async fn a_closed_queue_shows_the_fields_of_the_slot_only_with_proof() {
    let mut rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    let mut tries = following(&rooted, CopyState::Fresh);
    tries.root = Some(zone::copy::RootFollowed {
        id: zone::ZoneId::new("root-a").unwrap(),
        since: 1,
    });
    rooted.report(tries);
    let withdrawn = LocalRootSeen {
        serial: Some(dns_proto::Serial::new(2_026_121_400)),
        withdrawn: Some(SlotWithdrawn {
            at: secs(1_795_683_600),
            detail: String::from("net. DS: the copy of root-a"),
        }),
        ..out(LocalRootReason::Withdrawn, Duration::from_secs(60))
    };
    rooted.look(withdrawn);
    rooted.close();
    let read = rooted.one().await;
    assert_eq!(read["local_root"]["in_use"], false, "{read}");
    assert_eq!(read["local_root"]["reason"], "withdrawn", "{read}");
    assert!(read["local_root"].get("serial").is_none(), "{read}");
    assert!(read["local_root"].get("withdrawn").is_none(), "{read}");
    rooted.report(following(&rooted, CopyState::Fresh));
    let read = rooted.one().await;
    assert_eq!(read["local_root"]["serial"], 2_026_121_400u32, "{read}");
    assert_eq!(
        read["local_root"]["withdrawn"]["detail"],
        "net. DS: the copy of root-a"
    );
}

/// The health report: no warning while in use, pending, off or idle. Out of use for exactly 15
/// minutes, none. For 15 minutes and a second, one, with its reason, its time and its words.
/// Break: `>` as `>=`.
#[tokio::test]
async fn the_health_report_warns_after_15_minutes_out_of_use() {
    let rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    rooted.report(following(&rooted, CopyState::Expired));
    rooted.look(in_use(5));
    let health = rooted.health().await;
    assert_eq!(health["local_root"], serde_json::json!({"zone": "root"}));
    rooted.look(out(LocalRootReason::Expired, super::NOT_IN_USE_WARNING));
    let health = rooted.health().await;
    assert_eq!(health["local_root"], serde_json::json!({"zone": "root"}));
    rooted.look(out(
        LocalRootReason::Expired,
        super::NOT_IN_USE_WARNING + Duration::from_secs(1),
    ));
    let health = rooted.health().await;
    assert_eq!(
        health["local_root"],
        serde_json::json!({"zone": "root", "not_in_use": {
            "reason": "expired",
            "since": 1_795_000_000u64,
            "words": LocalRootReason::Expired.words(),
        }})
    );
    // A reason of a revision left in the slot is `pending`, which warns of nothing.
    rooted.look(out(LocalRootReason::Off, Duration::from_secs(3_600)));
    let health = rooted.health().await;
    assert_eq!(health["local_root"], serde_json::json!({"zone": "root"}));
    for (meta, server) in [
        (
            "name = \".\"\nkind = \"local_root\"\nenabled = false\n",
            harness::RECURSE,
        ),
        (ROOT_META, "resolution = \"forward\"\n"),
    ] {
        let idle = rooted_with_look(meta, server);
        let health = idle.health().await;
        assert!(health.get("local_root").is_none(), "{health}");
    }
}

/// A server with a local root of `meta` under `server`, whose slot is an hour out of use.
fn rooted_with_look(meta: &str, server: &str) -> Rooted {
    let rooted = rooted(Role::Viewer, meta, server);
    rooted.report(following(&rooted, CopyState::Expired));
    rooted.look(out(LocalRootReason::Expired, Duration::from_secs(3_600)));
    rooted
}

/// The words of the warning, for each reason that warns, name no address, no serial and no detail
/// of a withdraw, because every caller on the socket reads the report. And a TCP door with no
/// credential gets the liveness answer alone. Break: the detail of the withdraw in the
/// words.
#[tokio::test]
async fn the_warning_names_nothing_of_the_copy() {
    let rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    rooted.report(following(&rooted, CopyState::Expired));
    for reason in [
        LocalRootReason::Unloaded,
        LocalRootReason::Expired,
        LocalRootReason::Withdrawn,
        LocalRootReason::NoAnchor,
        LocalRootReason::Clock,
    ] {
        rooted.look(LocalRootSeen {
            serial: Some(dns_proto::Serial::new(2_026_121_501)),
            withdrawn: Some(SlotWithdrawn {
                at: secs(1_795_683_600),
                detail: String::from("com. DS from 192.0.2.53"),
            }),
            ..out(reason, Duration::from_secs(3_600))
        });
        let health = rooted.health().await;
        let warning = &health["local_root"]["not_in_use"];
        let words = warning["words"].as_str().unwrap();
        assert!(!words.is_empty(), "{reason:?}");
        let text = warning.to_string();
        for leak in ["192.0.2", "2026121501", "com. DS"] {
            assert!(!text.contains(leak), "{reason:?}: {text}");
        }
    }
    let tcp = crate::testing::router(rooted.state.clone(), crate::Door::Api);
    let request = Request::builder()
        .uri("/api/health")
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = call(&tcp, request).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, r#"{"live":true}"#)
    );
}

/// The words of the reasons, each once, as the slot of the walk names them. Break: two words
/// swapped.
#[test]
fn each_reason_serializes_to_its_word() {
    for (reason, word) in [
        (LocalRootReason::Off, "off"),
        (LocalRootReason::Forwarding, "forwarding"),
        (LocalRootReason::NotValidating, "not-validating"),
        (LocalRootReason::Unloaded, "unloaded"),
        (LocalRootReason::Expired, "expired"),
        (LocalRootReason::Withdrawn, "withdrawn"),
        (LocalRootReason::NoAnchor, "no-anchor"),
        (LocalRootReason::Clock, "clock"),
        (LocalRootReason::Pending, "pending"),
    ] {
        assert_eq!(serde_json::to_value(reason).unwrap(), word);
    }
}

/// The look of the slot of a withdrawn copy, out of use for an hour.
fn withdrawn_an_hour() -> LocalRootSeen {
    LocalRootSeen {
        serial: Some(dns_proto::Serial::new(77)),
        withdrawn: Some(SlotWithdrawn {
            at: secs(1_795_683_600),
            detail: String::from("com. DS: of the copy before"),
        }),
        ..out(LocalRootReason::Withdrawn, Duration::from_secs(3_600))
    }
}

/// The task publishes a report while the read looks at the slot: the proof read before the look is
/// not the one after it, so the look can be of another local root. The read keeps the use of the
/// slot and shows no field of the slot or of the tries. The next read, with no publication between,
/// shows them. Break: the proof read before the look alone.
#[tokio::test]
async fn a_report_published_during_the_look_shows_nothing_of_the_slot() {
    let rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    rooted.report(following(&rooted, CopyState::Fresh));
    rooted.look(withdrawn_an_hour());
    rooted.during_look(During::Publish(following(&rooted, CopyState::Retrying)));
    let read = rooted.one().await;
    assert_eq!(read["local_root"]["in_use"], false, "{read}");
    assert_eq!(read["local_root"]["reason"], "pending", "{read}");
    assert!(read["local_root"].get("serial").is_none(), "{read}");
    assert!(read["local_root"].get("withdrawn").is_none(), "{read}");
    assert!(read["secondary"].get("last_try").is_none(), "{read}");
    assert_eq!(read["secondary"]["state"], "pending", "{read}");
    let read = rooted.one().await;
    assert_eq!(read["local_root"]["reason"], "withdrawn", "{read}");
    assert_eq!(read["local_root"]["serial"], 77, "{read}");
    assert_eq!(read["secondary"]["state"], "retrying", "{read}");
}

/// The queue of the asks closes while the read looks at the slot: the read keeps the use of the
/// slot and shows no field of the slot. The next read of the closed queue shows them, because the
/// last report names this local root. Break: the closed queue not compared across the
/// look.
#[tokio::test]
async fn a_queue_closed_during_the_look_shows_nothing_of_the_slot() {
    let rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    rooted.report(following(&rooted, CopyState::Fresh));
    rooted.look(withdrawn_an_hour());
    rooted.during_look(During::Close);
    let read = rooted.one().await;
    assert_eq!(read["local_root"]["reason"], "pending", "{read}");
    assert!(read["local_root"].get("withdrawn").is_none(), "{read}");
    let read = rooted.one().await;
    assert_eq!(read["local_root"]["reason"], "withdrawn", "{read}");
    assert_eq!(
        read["local_root"]["withdrawn"]["detail"],
        "com. DS: of the copy before"
    );
}

/// A slot that still holds the reason of a revision before, with the mark of a withdraw, under a
/// revision that makes the root usable: the read says `withdrawn`, and the health report warns
/// after 15 minutes of it. The look is told that the revision is usable. Break: the
/// look told that the revision is not usable.
#[tokio::test]
async fn a_reason_of_a_revision_before_warns_under_a_usable_revision() {
    let rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    rooted.report(following(&rooted, CopyState::Fresh));
    rooted.look(LocalRootSeen {
        unused: Some(LocalRootReason::Forwarding),
        ..withdrawn_an_hour()
    });
    let health = rooted.health().await;
    assert_eq!(
        health["local_root"]["not_in_use"]["reason"], "withdrawn",
        "{health}"
    );
    assert!(rooted.looks_usable().iter().all(Option::is_some));
    assert!(!rooted.looks_usable().is_empty());
}

/// The document gives `local_root` of a zone row as `anyOf` of its two shapes, never `oneOf`, which
/// a read of one zone would match twice. Break: the modifier taken out of the list.
#[tokio::test]
async fn the_document_gives_local_root_as_any_of() {
    let rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    let (status, _, body) = call(
        &rooted.router(),
        crate::zones::tests::get("/api/openapi.json"),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    let document: Value = serde_json::from_str(&body).unwrap();
    let field = &document["components"]["schemas"]["LocalRootField"];
    assert!(field.get("oneOf").is_none(), "{field}");
    assert_eq!(
        field["anyOf"],
        serde_json::json!([
            {"$ref": "#/components/schemas/LocalRootBrief"},
            {"$ref": "#/components/schemas/LocalRootRow"}
        ])
    );
}

/// The local root is deleted and made again at the same id after the read took its view, and the
/// new one loads its own copy, before the first sample of the read. The answer of the old view
/// shows nothing of the book, the slot or the tries of the new root: the state of the local root
/// is of another revision, so the read says `pending`. The health report of the old view warns of
/// nothing. Break: the state of the local root not compared with the revision of the answer.
#[tokio::test]
async fn a_root_made_again_before_the_first_sample_shows_nothing_of_it() {
    let rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    rooted.load(2_026_121_501);
    let old = std::sync::Arc::clone(&rooted.manager.zones().zone_view().unwrap().snapshot);
    rooted.remake("name = \".\"\nkind = \"local_root\"\nprimaries = [\"192.0.2.54\"]\n");
    rooted.load(2_026_121_600);
    rooted.report(following(&rooted, CopyState::Fresh));
    rooted.look(LocalRootSeen {
        serial: Some(dns_proto::Serial::new(2_026_121_600)),
        ..out(LocalRootReason::Expired, Duration::from_secs(3_600))
    });
    let zone = old.local_root.as_ref().unwrap();
    let row = super::one_of(
        &rooted.state,
        &old,
        zone,
        (std::time::SystemTime::now(), std::time::Instant::now()),
    );
    let read = serde_json::to_value(&row).unwrap();
    assert_eq!(read["local_root"]["reason"], "pending", "{read}");
    assert!(read["local_root"].get("serial").is_none(), "{read}");
    assert!(read.get("serial").is_none(), "{read}");
    assert!(read["secondary"].get("copy").is_none(), "{read}");
    assert!(read["secondary"].get("last_try").is_none(), "{read}");
    let health = super::health_of(
        &rooted.state,
        &old,
        (std::time::SystemTime::now(), std::time::Instant::now()),
    )
    .unwrap();
    assert_eq!(health.not_in_use, None);
    // The control: the view of now shows the new root.
    let read = rooted.one().await;
    assert_eq!(read["local_root"]["serial"], 2_026_121_600u32, "{read}");
}

/// The local root turned off and on again at its id keeps its token of the follow, and moves the
/// token of the use that the read gives the look: the look before the off and the look after the
/// on are under two tokens, so the slot counts the time out of use again from the on. Break: the
/// look given one token whatever the use.
#[tokio::test]
async fn a_root_turned_off_and_on_again_looks_under_another_token() {
    let rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    rooted.report(following(&rooted, CopyState::Fresh));
    rooted.look(withdrawn_an_hour());
    rooted.one().await;
    let enabled = |name: &str, value: bool| {
        rooted.submit(
            name,
            config::Payload::Set {
                path: std::path::PathBuf::from("zones/root/zone.toml"),
                setting: String::from("enabled"),
                value: value.to_string(),
            },
        );
    };
    enabled("off", false);
    let read = rooted.one().await;
    assert_eq!(read["local_root"]["reason"], "off", "{read}");
    enabled("on", true);
    rooted.report(following(&rooted, CopyState::Fresh));
    rooted.one().await;
    let looks = rooted.looks_usable();
    assert_eq!(looks.len(), 2, "{looks:?}");
    assert!(looks.iter().all(Option::is_some), "{looks:?}");
    assert_ne!(looks[0], looks[1], "{looks:?}");
}
