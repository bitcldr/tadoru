//! A member of a secondary catalog zone that the sync of the catalog resets at its id: the task
//! drops its follow and follows it again as a new zone, with a whole transfer.

use super::*;
use tadoru_core::UnixSeconds;

/// The member `example.com`, whose two labels `x699065` and `x903718` give one id.
const APEX: &str = "example.com";

fn member() -> ZoneId {
    id("example-com-ojqaajpr")
}

fn catalog() -> ZoneId {
    id("catalog-test")
}

/// A server whose first revision holds the secondary catalog zone `catalog.test` from `primary`,
/// started with its witness and the refresh task, as [`boot`] starts it.
fn started_catalog(primary: SocketAddr) -> Running {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots(&dir);
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let writer = ConfigManager::open(&roots).unwrap();
    let meta = format!(
        "name = \"catalog.test\"\nkind = \"secondary_catalog\"\nprimaries = [\"{primary}\"]\n\
         member_names = [\"{APEX}\"]\n"
    );
    let file = Payload::CreateFile {
        path: PathBuf::from("zones/catalog-test/zone.toml"),
        content: meta,
    };
    writer
        .submit(command("catalog", file), UnixSeconds::new(NOW))
        .unwrap();
    drop(writer);

    let now = NOW + 10;
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots)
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
    let shared = Arc::new(Shared {
        parents: None,
        manager: Arc::downgrade(&manager),
        state_root: dir.path().join("state"),
        places: Places::default(),
        wall: Wall {
            paused: Some((wall_start(), tokio::time::Instant::now())),
        },
        incarnations: std::sync::Mutex::default(),
        stop: Stop::default(),
        hooks: Hooks::default(),
    });
    let tries = Arc::<arc_swap::ArcSwap<CopyTries>>::default();
    let (asks, asking) = tokio::sync::mpsc::channel(crate::learned::ASKS);
    let (notifies, wake) = pipeline::Notifies::new();
    let ended = run(
        &live,
        Arc::clone(&shared),
        Asks::new(asking, Arc::clone(&tries), zone::REFRESH_FLOOR).with_notifies(wake),
        |_| resolver::UpstreamClient::new(),
    );
    Running {
        _dir: dir,
        manager,
        live,
        tries,
        ended,
        shared,
        asks,
        notifies: std::sync::Mutex::new(Some(notifies)),
        clock: AtomicUsize::new(100),
    }
}

/// The seconds since 1970 of the wall of the task now.
fn wall_seconds(running: &Running) -> i64 {
    super::super::seconds(running.shared.wall.now())
}

/// Load the copy of the catalog at `serial` that lists the member at `label`, by hand, as a
/// transfer of the catalog from `from` loads it.
fn list(running: &Running, from: SocketAddr, serial: u32, label: &str) {
    let text = format!(
        "$TTL 0\n@ IN SOA invalid. invalid. {serial} 3600 600 604800 0\n@ IN NS invalid.\n\
         version IN TXT \"2\"\n{label}.zones IN PTR {APEX}.\n"
    );
    let apex = primary::name("catalog.test");
    let zone = zone::Zone::read(catalog(), apex.clone(), &text).unwrap();
    let copy = zone::copy::Copy::whole(catalog(), apex, zone.holds().cloned().collect()).unwrap();
    let transferred = running.shared.wall.now();
    let expires = transferred + Duration::from_secs(604_800);
    let staged = zone_store::secondary_copies::stage(
        &running.shared.state_root,
        &catalog(),
        &copy,
        from,
        transferred,
        expires,
        zone::copy::CopyMark::Off,
    )
    .unwrap();
    let load = config::CopyLoad {
        id: catalog(),
        copy,
        staged,
        from,
        transferred,
        expires,
        transfer: config::CopyTransfer::Whole,
        deadline: std::time::Instant::now() + Duration::from_secs(600),
        zonemd: settings::zones::ZonemdPolicy::Verify,
    };
    running
        .manager
        .zones()
        .load_copy(load, UnixSeconds::new(wall_seconds(running)))
        .unwrap();
}

/// Sync the members of the catalog as its try `attempt`, and give its plan.
fn sync(running: &Running, attempt: u32) -> zone::catalog::Planned {
    let sync = config::SyncTry {
        catalog: catalog(),
        release: None,
        attempt,
    };
    let now = wall_seconds(running);
    match running
        .manager
        .zones()
        .submit_catalog_sync(sync, 0, UnixSeconds::new(now))
    {
        Ok(config::Synced::Applied { planned, .. }) => planned,
        other => panic!("the sync did not apply: {other:?}"),
    }
}

/// The serial of the copy that the revision in force serves for the member.
fn served(running: &Running) -> Option<u32> {
    let snapshot = running.live.snapshot();
    snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &member())
        .and_then(|zone| zone.held_soa().map(|soa| soa.serial.value()))
}

/// The transfers of the member over TCP, in order.
fn transfers(primary: &Primary) -> Vec<RecordType> {
    primary
        .asked_of(APEX)
        .into_iter()
        .filter(|(over, _)| *over == "tcp")
        .map(|(_, qtype)| qtype)
        .collect()
}

/// Test 12. The task follows a member with a loaded copy. A sync resets it at its id, so the task
/// drops its follow and follows it again under a new incarnation. The new incarnation stands while
/// the second transfer is held at the primary, so it comes before the transfer ends. The primary
/// sees AXFR twice and no IXFR, but the dropped copy alone gives that AXFR, so the incarnation is
/// what shows the reset. Break: the generation of a reset member not renewed, so the task keeps
/// its incarnation.
#[tokio::test(start_paused = true)]
async fn a_reset_member_takes_a_whole_transfer() {
    let primary = Primary::new(&[(APEX, Served::at(10))]).await;
    let running = started_catalog(primary.address);
    list(&running, primary.address, 1, "x699065");
    let first = sync(&running, 1);
    assert_eq!(first.add().len(), 1, "{first:?}");
    running
        .until("the first copy", Duration::from_secs(600), |running| {
            served(running) == Some(10)
        })
        .await;
    let before = running
        .shared
        .incarnation_of(&member())
        .expect("the task follows the member");
    assert_eq!(transfers(&primary), [RecordType::AXFR]);

    let gate = Arc::clone(&primary.gate)
        .acquire_many_owned(primary::GATE)
        .await
        .unwrap();
    list(&running, primary.address, 2, "x903718");
    let reset = sync(&running, 2);
    assert_eq!(reset.reset(), [member()]);
    assert_eq!(served(&running), None, "the member is unloaded");
    running
        .until(
            "the second transfer, held at the primary",
            Duration::from_secs(600),
            |_| transfers(&primary).len() == 2,
        )
        .await;
    assert_eq!(transfers(&primary), [RecordType::AXFR, RecordType::AXFR]);
    assert_eq!(primary.open.load(Ordering::SeqCst), 1, "the transfer waits");
    let after = running.shared.incarnation_of(&member());
    assert!(
        after.is_some_and(|after| after != before),
        "{before} then {after:?}"
    );
    assert_eq!(served(&running), None, "the transfer has not ended");

    drop(gate);
    running
        .until(
            "the copy after the reset",
            Duration::from_secs(600),
            |running| served(running) == Some(10),
        )
        .await;
    assert_eq!(running.shared.incarnation_of(&member()), after);
    assert_eq!(transfers(&primary), [RecordType::AXFR, RecordType::AXFR]);
}

/// A sync that resets a member fails after it deleted the files at the id of the member, while the first transfer of
/// that member waits with its temporary file for the lock of the applier. The old revision stays in force, so the
/// try still holds: its load finds no file, serves nothing and ends the try as a failure. The next try of the same
/// member loads the copy. Break: no try after a load whose file went.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn a_member_loads_after_a_failed_reset_took_the_file_of_its_try() {
    let primary = Primary::new(&[(APEX, Served::at(10))]).await;
    let running = started_catalog(primary.address);
    let hooks = &running.shared.hooks;
    // Held on purpose across the waits: the load waits on it on its blocking thread.
    let loading = hooks.before_load.lock().unwrap();
    list(&running, primary.address, 1, "x699065");
    assert_eq!(sync(&running, 1).add().len(), 1);
    until_stopped("the load before its call of the applier", || {
        hooks.loads.load(Ordering::SeqCst) == 1
    })
    .await;
    let staged = || {
        let copy = zone_store::secondary_copies::path(&running.shared.state_root, &member());
        std::fs::read_dir(copy.parent().unwrap()).is_ok_and(|mut names| {
            names.any(|name| {
                name.is_ok_and(|name| name.file_name().to_string_lossy().ends_with(".tmp"))
            })
        })
    };
    assert!(staged(), "the try has its temporary file");
    let incarnation = running.shared.incarnation_of(&member());

    let ledger =
        rusqlite::Connection::open(running.shared.state_root.join("state.sqlite")).unwrap();
    ledger
        .execute_batch(
            "CREATE TRIGGER refuse_staged BEFORE UPDATE OF state ON commands \
             WHEN new.state = 'staged' BEGIN SELECT RAISE(ABORT, 'a test refuses the mark'); END",
        )
        .unwrap();
    list(&running, primary.address, 2, "x903718");
    let reset = config::SyncTry {
        catalog: catalog(),
        release: None,
        attempt: 2,
    };
    let now = UnixSeconds::new(wall_seconds(&running));
    let failed = running.manager.zones().submit_catalog_sync(reset, 0, now);
    assert!(failed.is_err(), "{failed:?}");
    ledger.execute_batch("DROP TRIGGER refuse_staged").unwrap();
    assert!(!staged(), "the sync deleted the file of the try");
    assert_eq!(running.shared.incarnation_of(&member()), incarnation);

    drop(loading);
    let ended = |running: &Running| {
        let zones = &running.tries.load().zones;
        zones.get(&member()).and_then(|zone| zone.last_try.clone())
    };
    running
        .until("the end of the try", Duration::from_secs(60), |running| {
            ended(running).is_some()
        })
        .await;
    let first = ended(&running).unwrap();
    assert_eq!(first.outcome(), CopyOutcome::Failed, "{first:?}");
    assert_eq!(served(&running), None);
    running
        .until(
            "the copy of the next try",
            Duration::from_secs(600),
            |running| served(running) == Some(10),
        )
        .await;
    assert_eq!(running.shared.incarnation_of(&member()), incarnation);
    assert_eq!(transfers(&primary), [RecordType::AXFR, RecordType::AXFR]);
}
