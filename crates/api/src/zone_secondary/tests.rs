//! A secondary zone in the read routes: the row of the list and of `GET /api/zones/{id}` with its
//! object `secondary`, the records and the export of its copy, and the health report. Each server
//! here takes the kind secondary through the hook of `config`, loads its copies through the load
//! of the applier, and expires them through the expiry of the applier, so the zone that a route
//! reads is the zone that the server serves.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tadoru_core::Role;
use utoipa::OpenApi as _;
use zone::copy::{CopyLastTry, CopyOutcome, CopyState, CopyTransferKind, CopyTries, CopyTry};

use crate::zones::tests::{call, get};

/// A week, the EXPIRE of the SOA of each copy.
const WEEK: u64 = 604_800;

/// The `zone.toml` of `copy.test`: two primaries, one with a port, its own `notify_from`, and two
/// bounds of its own beside those of `[zones]`.
const META: &str = "name = \"copy.test\"\nkind = \"secondary\"\n\
                    primaries = [\"192.0.2.53\", \"[2001:db8::53]:5300\"]\n\
                    notify_from = [\"198.51.100.0/24\"]\nmin_refresh = 600\nmax_retry = 1800\n";

/// The `zone.toml` of `copy.test` with one primary and no key beside it.
pub(crate) const PLAIN_META: &str =
    "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n";

pub(crate) fn copy_id() -> zone::ZoneId {
    zone::ZoneId::new("copy-test").unwrap()
}

fn whole(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A server over its own roots, beside the auth store of a server of the tests.
pub(crate) struct Served {
    _auth: tempfile::TempDir,
    own: tempfile::TempDir,
    pub(crate) state: crate::ApiState,
    pub(crate) manager: Arc<config::ConfigManager>,
    tries: Arc<arc_swap::ArcSwap<CopyTries>>,
    /// The other end of the asks of `state.secondary_refresh`, which no task reads.
    pub(crate) copy_asks: tokio::sync::mpsc::Receiver<zone::RefreshAsk>,
}

/// A server whose caller is of `role`, whose first revision holds the primary `plain.test` and,
/// for each `(id, text)` of `secondaries`, the `zone.toml` of a secondary. It starts with its
/// witness, as the binary starts, and its report of the tries is empty. Its end of the refresh of
/// the secondaries queues each ask in `copy_asks`.
pub(crate) fn served_with(role: Role, secondaries: &[(&str, &str)]) -> Served {
    let (auth, mut state, _manager, _token) = crate::testing::served_as(role);
    let own = tempfile::tempdir().unwrap();
    let decided = |name: &str| config::Decided {
        path: own.path().join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let now = i64::try_from(now_seconds()).unwrap();
    let file = |path: String, content: String| config::Payload::CreateFile {
        path: std::path::PathBuf::from(path),
        content,
    };
    let mut files = vec![
        file(
            String::from("zones/plain-test/zone.toml"),
            String::from("name = \"plain.test\"\nkind = \"primary\"\n"),
        ),
        file(
            String::from("zones/plain-test/records.zone"),
            String::from(
                "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                 ns IN A 192.0.2.7\n",
            ),
        ),
    ];
    for (id, text) in secondaries {
        files.push(file(format!("zones/{id}/zone.toml"), (*text).to_owned()));
    }
    let writer = config::ConfigManager::open(&roots).unwrap();
    writer
        .submit(
            config::Command {
                id: config::CommandId::new("secondaries").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(files),
            },
            UnixSeconds::new(now - 100),
        )
        .unwrap();
    drop(writer);
    let live = Arc::new(settings::Live::starting());
    let manager = config::ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    manager
        .witness()
        .open_witness(UnixSeconds::new(now))
        .unwrap();
    manager.recover(UnixSeconds::new(now)).unwrap();
    let running = manager.verified_current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    let manager = Arc::new(manager);
    let tries = Arc::<arc_swap::ArcSwap<CopyTries>>::default();
    state.config = Arc::clone(&manager);
    state.live = live;
    let (sender, copy_asks) = tokio::sync::mpsc::channel(16);
    state.secondary_refresh = Some(crate::CopyRefresh::new(
        sender,
        crate::Published::new(Arc::clone(&tries)),
    ));
    Served {
        _auth: auth,
        own,
        state,
        manager,
        tries,
        copy_asks,
    }
}

/// [`served_with`] for a viewer, with `copy-test` of [`META`].
fn served() -> Served {
    served_with(Role::Viewer, &[("copy-test", META)])
}

/// The copy of `copy.test` at `serial`, whose SOA asks a refresh of 30 seconds and a retry of
/// 7200, which the bounds hold, with `lines` beside its SOA, its NS and the address of `ns`.
fn copy_of(serial: u32, lines: &str) -> zone::copy::Copy {
    let text = format!(
        ";tadoru secondary copy, form 1\n;serial={serial}\n;from=192.0.2.53:53\n\
         ;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
         copy.test. 300 IN SOA ns.copy.test. admin.copy.test. {serial} 30 7200 604800 300\n\
         copy.test. 300 IN NS ns.copy.test.\nns.copy.test. 300 IN A 192.0.2.5\n{lines}"
    );
    zone::copy::Copy::read(
        copy_id(),
        dns_proto::Name::from_text("copy.test").unwrap(),
        &text,
    )
    .unwrap()
    .1
}

impl Served {
    pub(crate) fn router(&self) -> axum::Router {
        crate::testing::router(self.state.clone(), crate::Door::Socket)
    }

    /// Load the copy at `serial` with `lines` through the load of the applier, transferred now
    /// with the deadline of a week. The deadline, in seconds since 1970.
    pub(crate) fn load(&self, serial: u32, lines: &str) -> u64 {
        let now = now_seconds();
        let from: SocketAddr = "192.0.2.53:53".parse().unwrap();
        self.load_with(serial, lines, from, now, config::CopyTransfer::Whole);
        now + WEEK
    }

    /// Load the copy at `serial` with `lines` through the load of the applier, from `from` by
    /// `transfer`, transferred at `now` with the deadline of a week, and give what the load did.
    pub(crate) fn load_with(
        &self,
        serial: u32,
        lines: &str,
        from: SocketAddr,
        now: u64,
        transfer: config::CopyTransfer,
    ) -> config::CopyLoaded {
        self.load_copy(copy_of(serial, lines), from, now, transfer)
    }

    /// [`Served::load_with`] of `copy`.
    fn load_copy(
        &self,
        copy: zone::copy::Copy,
        from: SocketAddr,
        now: u64,
        transfer: config::CopyTransfer,
    ) -> config::CopyLoaded {
        let expires = now + WEEK;
        let snapshot = Arc::clone(&self.manager.zones().zone_view().unwrap().snapshot);
        let zonemd = self
            .manager
            .zones()
            .secondary(&snapshot, &copy_id())
            .unwrap()
            .unwrap()
            .zonemd();
        let staged = zone_store::secondary_copies::stage(
            &self.own.path().join("state"),
            &copy_id(),
            &copy,
            from,
            whole(now),
            whole(expires),
            zone::copy::CopyMark::Off,
        )
        .unwrap();
        self.manager
            .zones()
            .load_copy(
                config::CopyLoad {
                    id: copy_id(),
                    copy,
                    staged,
                    from,
                    transferred: whole(now),
                    expires: whole(expires),
                    transfer,
                    deadline: Instant::now() + Duration::from_secs(600),
                    zonemd,
                },
                UnixSeconds::new(i64::try_from(now_seconds()).unwrap()),
            )
            .unwrap()
    }

    /// The zone `copy-test` that the view serves.
    fn served_zone(&self) -> Arc<zone::Zone> {
        let view = self.manager.zones().zone_view().unwrap();
        view.snapshot
            .zones
            .iter()
            .find(|zone| zone.id() == &copy_id() && zone.origin() == zone::Origin::Operator)
            .map(|zone| Arc::new(zone.clone()))
            .unwrap()
    }

    /// Expire the copy of `copy-test` through the expiry of the applier, at its deadline.
    fn expire(&self) {
        let deadline = self.served_zone().copy_deadline().unwrap().at();
        assert_eq!(
            self.manager.zones().expire_copy(&copy_id(), deadline),
            config::CopyExpired::Stopped
        );
    }

    /// Publish `tries` as the report of the refresh task.
    fn report(&self, tries: CopyTries) {
        self.tries.store(Arc::new(tries));
    }

    async fn one(&self) -> Value {
        let (status, _, body) = call(&self.router(), get("/api/zones/copy-test")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        serde_json::from_str(&body).unwrap()
    }
}

/// The report of a zone that loaded a copy by AXFR at `at` and that waits for its next check.
fn fresh_try(at: u64) -> CopyTry {
    CopyTry {
        state: CopyState::Fresh,
        last_try: Some(CopyLastTry::new(
            whole(at),
            CopyOutcome::Loaded,
            CopyTransferKind::Axfr,
            "192.0.2.53:53 gave serial 5",
        )),
        running: false,
        next_check_at: Some(whole(at + 600)),
        started: Some(whole(at - 2)),
        verification: None,
    }
}

/// Each outcome and each transfer of the last try by literal, each value once, so that a swap of
/// two values in either map moves an answer. Break: `None` and `Ixfr` swapped in the map of the
/// transfer.
#[tokio::test]
async fn each_outcome_and_transfer_of_a_try_is_named_by_literal() {
    let served = served();
    let now = now_seconds();
    for (outcome, transfer, named) in [
        (
            CopyOutcome::Loaded,
            CopyTransferKind::Ixfr,
            ["loaded", "ixfr"],
        ),
        (
            CopyOutcome::Current,
            CopyTransferKind::None,
            ["current", "none"],
        ),
        (
            CopyOutcome::Failed,
            CopyTransferKind::Axfr,
            ["failed", "axfr"],
        ),
    ] {
        let mut tried = fresh_try(now);
        tried.last_try = Some(CopyLastTry::new(whole(now), outcome, transfer, "a try"));
        served.report(report_of(&copy_id(), tried));
        let read = served.one().await;
        let last = &read["secondary"]["last_try"];
        assert_eq!(last["outcome"], named[0], "{last}");
        assert_eq!(last["transfer"], named[1], "{last}");
        assert_eq!(last["detail"], "a try", "{last}");
    }
}

fn report_of(id: &zone::ZoneId, tried: CopyTry) -> CopyTries {
    let mut tries = CopyTries::default();
    tries.zones.insert(id.clone(), tried);
    tries
}

/// The list names a secondary `secondary` and `static`, and leaves out its object `secondary` and
/// every key of a primary. A primary beside it stays `primary`. Break: `ZoneKind::Primary` for a
/// secondary.
#[tokio::test]
async fn a_secondary_is_listed_with_its_kind() {
    let served = served();
    let (status, _, body) = call(&served.router(), get("/api/zones")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let list: Value = serde_json::from_str(&body).unwrap();
    let row = |id: &str| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .unwrap()
            .clone()
    };
    let secondary = row("copy-test");
    assert_eq!(secondary["kind"], "secondary", "{secondary}");
    assert_eq!(secondary["state"], "static", "{secondary}");
    assert_eq!(secondary["serving"], "unloaded", "{secondary}");
    for key in ["secondary", "ns_ttl", "record_expiry", "expiry"] {
        assert!(secondary.get(key).is_none(), "{key}: {secondary}");
    }
    assert_eq!(row("plain-test")["kind"], "primary");
}

/// Each field of `secondary` of a secondary with a copy, by literal: the primaries in the order of
/// the file with their ports, its own `notify_from`, the bounds of the file over those of
/// `[zones]`, the state of the report, the copy, the timers of its SOA held to the bounds, and the
/// try. Break: the timers from the SOA as it is, the bounds of `[zones]` alone, `notify_from`
/// dropped, or the outcomes swapped.
#[tokio::test]
async fn one_secondary_with_a_copy_gives_each_field() {
    let served = served();
    let expires = served.load(5, "www.copy.test. 300 IN A 192.0.2.80\n");
    let at = now_seconds();
    served.report(report_of(&copy_id(), fresh_try(at)));
    let row = served.one().await;
    assert_eq!(row["kind"], "secondary", "{row}");
    assert_eq!(row["serial"], 5, "{row}");
    assert_eq!(row["records"], 4, "{row}");
    assert!(row.get("serving").is_none(), "{row}");
    assert_eq!(
        row["secondary"],
        json!({
            "primaries": ["192.0.2.53:53", "[2001:db8::53]:5300"],
            "primary_pins": null,
            "primary_client_certificate": false,
            "notify_from": ["198.51.100.0/24"],
            "update_forward": null,
            "bounds": {"min_refresh": 600, "max_refresh": 86400, "min_retry": 60, "max_retry": 1800},
            "zonemd": null,
            "state": "fresh",
            "copy": {
                "serial": 5,
                "from": "192.0.2.53:53",
                "transferred": expires - WEEK,
                "checked": expires - WEEK,
                "expires": expires,
            },
            "timers": {"refresh": 600, "retry": 600, "expire": WEEK},
            "next_check_at": at + 600,
            "last_try": {
                "at": at,
                "outcome": "loaded",
                "transfer": "axfr",
                "detail": "192.0.2.53:53 gave serial 5",
            },
            "running": false,
            "next_refresh_at": at - 2 + 60,
        }),
        "{row}"
    );
}

/// A secondary takes no key of a primary in its read, though it has a copy. Break: the filter of a
/// primary that leaves the secondary in.
#[tokio::test]
async fn a_secondary_takes_no_key_of_a_primary_in_its_read() {
    let served = served();
    served.load(5, "");
    let row = served.one().await;
    for key in ["ns_ttl", "record_expiry", "expiry", "catalog", "stub"] {
        assert!(row.get(key).is_none(), "{key}: {row}");
    }
    // The replication of its `zone.toml` stays, as for a primary.
    assert!(row.get("replication").is_some(), "{row}");
}

/// `notify_from` is `null`, and present, where the zone takes that of `[zones]`. Break:
/// `skip_serializing_if` on it.
#[tokio::test]
async fn notify_from_is_null_where_the_zone_takes_that_of_zones() {
    let served = served_with(Role::Viewer, &[("copy-test", PLAIN_META)]);
    let row = served.one().await;
    let secondary = row["secondary"].as_object().unwrap();
    assert_eq!(secondary.get("notify_from"), Some(&Value::Null), "{row}");
    assert_eq!(secondary["primaries"], json!(["192.0.2.53:53"]), "{row}");
}

/// A secondary with no copy is served `unloaded` with the words of a secondary, and shows no
/// serial, no count, no copy and no timers. Its state comes from the report. Break: an unloaded
/// zone named `stopped`.
#[tokio::test]
async fn an_unloaded_secondary_has_no_copy_and_no_timers() {
    let served = served();
    served.report(report_of(
        &copy_id(),
        CopyTry {
            state: CopyState::Unloaded,
            last_try: None,
            running: true,
            next_check_at: None,
            started: None,
            verification: None,
        },
    ));
    let row = served.one().await;
    assert_eq!(row["serving"], "unloaded", "{row}");
    assert_eq!(
        row["reason"],
        crate::zone_secondary::UNLOADED_WORDS,
        "{row}"
    );
    for key in ["serial", "records", "records_off"] {
        assert!(row.get(key).is_none(), "{key}: {row}");
    }
    let secondary = &row["secondary"];
    for key in [
        "copy",
        "timers",
        "next_check_at",
        "last_try",
        "next_refresh_at",
    ] {
        assert!(secondary.get(key).is_none(), "{key}: {secondary}");
    }
    assert_eq!(secondary["state"], "unloaded", "{secondary}");
    assert_eq!(secondary["running"], true, "{secondary}");
    assert!(secondary.get("bounds").is_some(), "{secondary}");
}

/// A copy that the expiry of the applier stopped keeps its serial and its timers, and loses its
/// deadline and its counts: `serving` says why. Before the expiry the same read has the deadline
/// and no `serving`. Break: `copy` dropped for a stopped zone, or taken from the deadline alone.
#[tokio::test]
async fn a_copy_read_after_a_real_expiry_keeps_its_serial_and_timers() {
    let served = served();
    let expires = served.load(7, "");
    let before = served.one().await;
    assert!(before.get("serving").is_none(), "{before}");
    let stamp =
        json!({"from": "192.0.2.53:53", "transferred": expires - WEEK, "checked": expires - WEEK});
    assert_eq!(
        before["secondary"]["copy"],
        json!({"serial": 7, "from": stamp["from"], "transferred": stamp["transferred"], "checked": stamp["checked"], "expires": expires}),
        "{before}"
    );
    served.expire();
    let row = served.one().await;
    assert_eq!(row["serving"], "expired", "{row}");
    assert_eq!(row["reason"], crate::zone_secondary::EXPIRED_WORDS, "{row}");
    assert_eq!(row["serial"], 7, "{row}");
    assert!(row.get("records").is_none(), "{row}");
    let secondary = &row["secondary"];
    assert_eq!(
        secondary["copy"],
        json!({"serial": 7, "from": stamp["from"], "transferred": stamp["transferred"], "checked": stamp["checked"]}),
        "{secondary}"
    );
    assert_eq!(
        secondary["timers"],
        json!({"refresh": 600, "retry": 600, "expire": WEEK}),
        "{secondary}"
    );
    assert_eq!(secondary["bounds"]["min_refresh"], 600, "{secondary}");
}

/// The records and the export of a copy that expired are a 503 with the words of a secondary.
/// Break: the words of a zone stopped for its journal.
#[tokio::test]
async fn the_records_of_an_expired_copy_are_a_503_that_says_so() {
    let served = served();
    served.load(7, "");
    served.expire();
    for route in ["records", "export"] {
        let path = format!("/api/zones/copy-test/{route}");
        let (status, _, body) = call(&served.router(), get(&path)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
        let problem: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            problem["detail"],
            "zone copy-test is a secondary zone whose copy expired, so it serves no record until \
             a check of its primaries works or a new copy loads",
            "{path}"
        );
    }
}

/// A secondary stopped by the serial witness stays `stopped` with its reason, and keeps the serial
/// of its copy with no deadline. Its records are a 503 that names the stop. Break: every stop of a
/// secondary named `expired`.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_witness_behind_stop_stays_stopped_and_keeps_its_copy() {
    let served = served();
    let expires = served.load(7, "");
    let view = served.manager.zones().zone_view().unwrap();
    let mut statuses = view.zones().unwrap().clone();
    let reason: Arc<str> = Arc::from(config::STOP_WITNESS_BEHIND);
    let status = statuses.get_mut(&copy_id()).unwrap();
    status.stopped = true;
    status.serving = Some((config::ZoneState::Stopped, Arc::clone(&reason)));
    let mut snapshot = (*view.snapshot).clone();
    snapshot.zones = Arc::new(
        snapshot
            .zones
            .with_stopped(&[(copy_id(), Arc::clone(&reason))]),
    );
    config::publish_view_for_tests(
        &served.manager,
        config::command::view::ZoneView::for_tests(Arc::new(snapshot), Ok(statuses), Some(&view)),
    );
    let row = served.one().await;
    assert_eq!(row["serving"], "stopped", "{row}");
    assert_eq!(row["reason"], config::STOP_WITNESS_BEHIND, "{row}");
    let transferred = expires - WEEK;
    assert_eq!(
        row["secondary"]["copy"],
        json!({"serial": 7, "from": "192.0.2.53:53", "transferred": transferred, "checked": transferred}),
        "{row}"
    );
    let (status, _, body) = call(&served.router(), get("/api/zones/copy-test/records")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let problem: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        problem["detail"],
        format!(
            "zone copy-test is a secondary zone that is stopped, so it serves no record: {}",
            config::STOP_WITNESS_BEHIND
        )
    );
}

/// A zone that the serial witness stops names the cause in `witness_stop`, as a code, for each
/// word of a stop and for a stop that comes after another one. A secondary with no copy, and one
/// whose copy expired, name no cause, and neither does a stopped zone whose reason holds no word
/// of the witness. Break: no code for a word, a code from the first stop alone, or a code for each
/// stop.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_stop_of_the_witness_names_its_cause_in_its_own_field() {
    let cases = crate::zones::WITNESS_STOP_CASES
        .iter()
        .map(|(_, reason, code)| (*reason, Some(*code)))
        .chain([
            (zone::Zone::UNLOADED, None),
            (config::STOP_EXPIRED, None),
            ("the journal of zone copy-test does not read", None),
        ]);
    for (text, code) in cases {
        let served = served();
        served.load(7, "");
        let view = served.manager.zones().zone_view().unwrap();
        let mut statuses = view.zones().unwrap().clone();
        let reason: Arc<str> = Arc::from(text);
        let status = statuses.get_mut(&copy_id()).unwrap();
        status.stopped = true;
        status.serving = Some((config::ZoneState::Stopped, Arc::clone(&reason)));
        let mut snapshot = (*view.snapshot).clone();
        snapshot.zones = Arc::new(
            snapshot
                .zones
                .with_stopped(&[(copy_id(), Arc::clone(&reason))]),
        );
        config::publish_view_for_tests(
            &served.manager,
            config::command::view::ZoneView::for_tests(
                Arc::new(snapshot),
                Ok(statuses),
                Some(&view),
            ),
        );
        let row = served.one().await;
        assert_eq!(
            row["serving"] == "stopped",
            code.is_some() || text.contains("journal"),
            "{text}: {row}"
        );
        match code {
            Some(code) => assert_eq!(row["witness_stop"], code, "{text}: {row}"),
            None => assert!(row.get("witness_stop").is_none(), "{text}: {row}"),
        }
    }
}

/// A secondary is `pending` where no report is wired, and where the report does not hold it.
/// Break: `unloaded` as the state of a zone that nothing reports.
#[tokio::test]
async fn a_secondary_with_no_report_is_pending() {
    let mut served = served();
    served.report(report_of(
        &zone::ZoneId::new("other-test").unwrap(),
        fresh_try(now_seconds()),
    ));
    assert_eq!(served.one().await["secondary"]["state"], "pending");
    served.state.secondary_refresh = None;
    let row = served.one().await;
    assert_eq!(row["secondary"]["state"], "pending", "{row}");
    for key in ["last_try", "running", "next_check_at", "next_refresh_at"] {
        assert!(row["secondary"].get(key).is_none(), "{key}: {row}");
    }
}

/// A report stays in its pointer after the loop of the task ends, and then says nothing of where
/// a copy stands. Once the task's end of the asks is gone, the zone reads `pending`, with no try.
/// The control: the same report reads `fresh` while the task's end stands. Break: read the
/// pointer whatever the queue of asks.
#[tokio::test]
async fn a_secondary_whose_task_ended_is_pending() {
    let mut served = served();
    served.report(report_of(&copy_id(), fresh_try(now_seconds())));
    assert_eq!(served.one().await["secondary"]["state"], "fresh");
    drop(std::mem::replace(
        &mut served.copy_asks,
        tokio::sync::mpsc::channel(1).1,
    ));
    let row = served.one().await;
    assert_eq!(row["secondary"]["state"], "pending", "{row}");
    for key in ["last_try", "running", "next_check_at", "next_refresh_at"] {
        assert!(row["secondary"].get(key).is_none(), "{key}: {row}");
    }
}

/// A secondary that `zone.toml` turns off has no state and no try, though the report holds it.
/// The same report gives a secondary that is on its state and its try. Break: the filter of a zone
/// that is off dropped.
#[tokio::test]
async fn a_secondary_that_is_off_has_no_state_and_no_tries() {
    let off_meta = "name = \"off.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\nenabled = false\n";
    let served = served_with(
        Role::Viewer,
        &[("copy-test", PLAIN_META), ("off-test", off_meta)],
    );
    let at = now_seconds();
    let mut tries = report_of(&copy_id(), fresh_try(at));
    tries
        .zones
        .insert(zone::ZoneId::new("off-test").unwrap(), fresh_try(at));
    served.report(tries);
    let (status, _, body) = call(&served.router(), get("/api/zones/off-test")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let off: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(off["serving"], "off", "{off}");
    assert_eq!(off["enabled"], false, "{off}");
    for key in [
        "state",
        "last_try",
        "running",
        "next_check_at",
        "next_refresh_at",
    ] {
        assert!(off["secondary"].get(key).is_none(), "{key}: {off}");
    }
    let on = served.one().await;
    for key in [
        "state",
        "last_try",
        "running",
        "next_check_at",
        "next_refresh_at",
    ] {
        assert!(on["secondary"].get(key).is_some(), "{key}: {on}");
    }
}

/// Where the `zone.toml` of the revision does not read, the read has no bounds and no timers, and
/// the rest of the object stays, the primaries from the zone that serves. Break: the read of the
/// file unwrapped, or the read of the zone a 503.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_bounds_are_absent_where_the_file_does_not_read() {
    let served = served();
    served.load(5, "");
    let view = served.manager.zones().zone_view().unwrap();
    let mut snapshot = (*view.snapshot).clone();
    // A revision that the store holds no record of, so the file of the zone does not read.
    snapshot.revision = Revision::new(9_999);
    config::publish_view_for_tests(
        &served.manager,
        config::command::view::ZoneView::for_tests(
            Arc::new(snapshot),
            Ok(view.zones().unwrap().clone()),
            Some(&view),
        ),
    );
    let row = served.one().await;
    let secondary = &row["secondary"];
    assert!(secondary.get("bounds").is_none(), "{secondary}");
    assert!(secondary.get("timers").is_none(), "{secondary}");
    assert_eq!(
        secondary["primaries"],
        json!(["192.0.2.53:53", "[2001:db8::53]:5300"]),
        "{secondary}"
    );
    assert_eq!(secondary["copy"]["serial"], 5, "{secondary}");
}

/// The records of a copy read in pages under one version, and a new copy, with the same files of
/// its directory, has another version: a page asked with the version of the copy before is a
/// 409. Break: the version from the files alone.
#[tokio::test]
async fn two_copies_have_two_versions() {
    let served = served();
    served.load(5, "www.copy.test. 300 IN A 192.0.2.80\n");
    let router = served.router();
    let (status, tag, body) = call(&router, get("/api/zones/copy-test/records?limit=2")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let first: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(first["records"].as_array().unwrap().len(), 2, "{first}");
    assert_eq!(first["next"], 2, "{first}");
    let version = first["version"].as_str().unwrap().to_owned();
    assert_eq!(tag.as_deref(), Some(format!("\"{version}\"").as_str()));
    let (status, _, body) = call(
        &router,
        get(&format!(
            "/api/zones/copy-test/records?from=2&limit=2&version={version}"
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let second: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(second["records"].as_array().unwrap().len(), 2, "{second}");
    assert!(second.get("next").is_none(), "{second}");
    let (_, export_tag, text) = call(&router, get("/api/zones/copy-test/export")).await;
    assert_eq!(export_tag, tag);
    assert!(text.contains("192.0.2.80"), "{text}");

    served.load(6, "www.copy.test. 300 IN A 192.0.2.81\n");
    let (status, _, body) = call(
        &router,
        get(&format!(
            "/api/zones/copy-test/records?from=2&limit=2&version={version}"
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (_, _, body) = call(&router, get("/api/zones/copy-test/records")).await;
    let after: Value = serde_json::from_str(&body).unwrap();
    assert_ne!(after["version"], version.as_str(), "{after}");
}

/// A secondary with no copy gives one empty page under the version of an empty secondary, and a
/// page after the first with that version reads empty too. Break: the 503 of a stopped zone.
#[tokio::test]
async fn an_unloaded_secondary_has_an_empty_page() {
    let served = served();
    let router = served.router();
    let (status, tag, body) = call(&router, get("/api/zones/copy-test/records")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(page["records"], json!([]), "{page}");
    assert!(page.get("next").is_none(), "{page}");
    let version = crate::zone_secondary::unloaded_version();
    assert_eq!(page["version"], version.as_str(), "{page}");
    assert_eq!(tag.as_deref(), Some(format!("\"{version}\"").as_str()));
    let (status, _, body) = call(
        &router,
        get(&format!(
            "/api/zones/copy-test/records?from=5&version={version}"
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The version of an empty secondary is never that of a copy.
    served.load(5, "");
    let (_, _, body) = call(&router, get("/api/zones/copy-test/records")).await;
    let loaded: Value = serde_json::from_str(&body).unwrap();
    assert_ne!(loaded["version"], version.as_str(), "{loaded}");
}

/// The export of a secondary with no copy is `409 zone-unloaded`. Break: the 503 of a stopped
/// zone.
#[tokio::test]
async fn the_export_of_an_unloaded_secondary_is_409_zone_unloaded() {
    let served = served();
    let (status, _, body) = call(&served.router(), get("/api/zones/copy-test/export")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let problem: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(problem["type"], "/problems/zone-unloaded", "{problem}");
    assert_eq!(
        problem["title"], "The secondary zone holds no copy",
        "{problem}"
    );
    assert_eq!(
        problem["detail"],
        "zone copy-test is a secondary zone that holds no copy yet, so there is no record to \
         export. Read it again once a copy from its primaries loads",
        "{problem}"
    );
}

/// A copy whose deadline passed, with no stop published yet, serves no record: the first page, a
/// page after the first with the version of a page read before the deadline, and the export are
/// each a 503 with the words of an expired copy, never a page and never a 409. With the deadline
/// an hour ahead, each is a 200. The time is set in the cell of the deadline, which the zone of
/// the set shares. Break: the published stop alone, or the version compared before the deadline.
#[tokio::test]
async fn a_copy_past_its_deadline_with_no_stop_serves_no_records() {
    let served = served();
    served.load(5, "www.copy.test. 300 IN A 192.0.2.80\n");
    let deadline = served.served_zone().copy_deadline().unwrap().clone();
    deadline.set(SystemTime::now() + Duration::from_secs(3600));
    let router = served.router();
    let (status, _, body) = call(&router, get("/api/zones/copy-test/records?limit=2")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let version = serde_json::from_str::<Value>(&body).unwrap()["version"]
        .as_str()
        .unwrap()
        .to_owned();
    let later = format!("/api/zones/copy-test/records?from=2&limit=2&version={version}");
    let paths = [
        String::from("/api/zones/copy-test/records?limit=2"),
        later,
        String::from("/api/zones/copy-test/export"),
    ];
    for path in &paths {
        let (status, _, body) = call(&router, get(path)).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }
    deadline.set(SystemTime::now() - Duration::from_secs(10));
    for path in &paths {
        let (status, _, body) = call(&router, get(path)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
        let problem: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            problem["detail"],
            "zone copy-test is a secondary zone whose copy expired, so it serves no record until \
             a check of its primaries works or a new copy loads",
            "{path}"
        );
    }
}

/// The health report names a secondary with no copy `unloaded` and one whose copy expired
/// `expired`, each with the words of a secondary, on the socket with no credential and on a TCP
/// door with one. On a TCP door with no credential it is the liveness answer alone. Break: both
/// named `stopped`, or the zones given to a caller on TCP with no credential.
#[tokio::test]
async fn the_health_report_names_unloaded_and_expired() {
    let other_meta = "name = \"other.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n";
    let served = served_with(
        Role::Viewer,
        &[("copy-test", PLAIN_META), ("other-test", other_meta)],
    );
    served.load(7, "");
    served.expire();
    let expected = json!([
        {"zone": "copy-test", "state": "expired", "reason": crate::zone_secondary::EXPIRED_WORDS},
        {"zone": "other-test", "state": "unloaded", "reason": crate::zone_secondary::UNLOADED_WORDS},
    ]);
    let health = || {
        Request::builder()
            .uri("/api/health")
            .body(Body::empty())
            .unwrap()
    };
    let (status, _, body) = call(&served.router(), health()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let report: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(report["zones"], expected, "{body}");

    let tcp = crate::testing::router(served.state.clone(), crate::Door::Api);
    let (status, _, body) = call(&tcp, get("/api/health")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let report: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(report["zones"], expected, "{body}");
    let (status, _, body) = call(&tcp, health()).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, r#"{"live":true}"#)
    );
}

/// A caller on the socket with no credential reads a secondary, as it reads every zone.
#[tokio::test]
async fn a_caller_on_the_socket_reads_a_secondary() {
    let served = served();
    let mut request = Request::builder()
        .uri("/api/zones/copy-test")
        .body(Body::empty())
        .unwrap();
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let (status, _, body) = call(&served.router(), request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("\"secondary\":{"), "{body}");
}

/// A viewer reads a secondary, its object `secondary` too: the read takes any role.
#[tokio::test]
async fn a_viewer_reads_a_secondary() {
    let served = served_with(Role::Viewer, &[("copy-test", META)]);
    let row = served.one().await;
    assert!(row["secondary"].is_object(), "{row}");
}

/// The words of each new value, by literal, in the answers and in the OpenAPI document.
#[test]
fn the_values_of_a_secondary_are_named_by_literal() {
    let words = |value: Value| value.as_str().unwrap().to_owned();
    assert_eq!(
        words(serde_json::to_value(crate::zones::ZoneKind::Secondary).unwrap()),
        "secondary"
    );
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let schemas = &document["components"]["schemas"];
    for (schema, values) in [
        (
            "ZoneKind",
            json!([
                "primary",
                "stub",
                "catalog",
                "secondary",
                "local_root",
                "secondary_catalog"
            ]),
        ),
        (
            "ZoneState",
            json!([
                "off",
                "stopped",
                "at_files",
                "unsettled",
                "unloaded",
                "expired"
            ]),
        ),
        (
            "ZoneHealthState",
            json!([
                "off",
                "stopped",
                "at_files",
                "unsettled",
                "unloaded",
                "expired",
                "frozen",
                "zonemd_off",
                "signatures_end_soon",
                "signatures_ended",
                "zone_signatures_ended",
                "signatures_from_the_future",
                "renewal_failing",
                "not_renewed",
                "expire_too_long",
                "no_room_for_rollover",
                "rollover_waits",
                "key_change_waits"
            ]),
        ),
        (
            "SecondaryState",
            json!([
                "unloaded", "fresh", "due", "retrying", "expired", "pending", "idle"
            ]),
        ),
        ("CopyTryOutcome", json!(["loaded", "current", "failed"])),
        ("CopyTransfer", json!(["none", "ixfr", "axfr"])),
    ] {
        assert_eq!(
            schemas[schema]["enum"], values,
            "{schema}: {}",
            schemas[schema]
        );
    }
    let row = &schemas["SecondaryRow"];
    let required: Vec<&str> = row["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key.as_str().unwrap())
        .collect();
    assert_eq!(
        required,
        [
            "primaries",
            "primary_pins",
            "primary_client_certificate",
            "notify_from",
            "update_forward"
        ],
        "{row}"
    );
    assert_eq!(
        schemas["CopyRow"]["required"],
        json!(["serial"]),
        "{}",
        schemas["CopyRow"]
    );
}

mod encrypted;
mod forward;
mod signed;
mod stamp;
mod zonemd;
