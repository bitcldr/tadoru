//! A member of a secondary catalog zone that the sync of the catalog resets at its id: the task
//! drops its follow and follows it again as a new zone, with a whole transfer. A manager takes a
//! secondary catalog zone through a switch that a build with debug assertions alone holds.

use super::*;

/// The member `example.com`, whose two labels `x699065` and `x903718` give one id.
const APEX: &str = "example.com";

fn member() -> ZoneId {
    id("example-com-ojqaajpr")
}

fn catalog() -> ZoneId {
    id("catalog-test")
}

/// A server whose first revision holds the secondary catalog zone `catalog.test` from `primary`,
/// started with its witness and the refresh task, as [`boot`] starts it, with the switch of the
/// kind on.
fn started_catalog(primary: SocketAddr) -> Running {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots(&dir);
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let writer = config::secondary_catalogs_for_tests(ConfigManager::open(&roots).unwrap());
    let meta = format!(
        "name = \"catalog.test\"\nkind = \"secondary_catalog\"\nprimaries = [\"{primary}\"]\n\
         member_names = [\"{APEX}\"]\n"
    );
    let file = Payload::CreateFile {
        path: PathBuf::from("zones/catalog-test/zone.toml"),
        content: meta,
    };
    writer.submit(command("catalog", file), NOW).unwrap();
    drop(writer);

    let now = NOW + 10;
    let live = Arc::new(Live::starting());
    let manager = config::secondary_catalogs_for_tests(
        ConfigManager::open(&roots)
            .unwrap()
            .with_live(Arc::clone(&live)),
    );
    manager.witness().open_witness(now).unwrap();
    manager.recover(now).unwrap();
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
        Asks::new(asking, Arc::clone(&tries)).with_notifies(wake),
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
        zonemd: config::zones::ZonemdPolicy::Verify,
    };
    running
        .manager
        .zones()
        .load_copy(load, wall_seconds(running))
        .unwrap();
}

/// Sync the members of the catalog as the command `name`, and give its plan.
fn sync(running: &Running, name: &str) -> zone::catalog::Planned {
    let sync = config::Command {
        id: config::CommandId::new(name).unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        revision: None,
        payload: Payload::CatalogSync {
            catalog: catalog(),
            release: None,
        },
    };
    let now = wall_seconds(running);
    match running.manager.zones().submit_catalog_sync(sync, 0, now) {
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
    let first = sync(&running, "first");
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
    let reset = sync(&running, "reset");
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
