//! The tests of a manager after its close.

use super::*;

/// Each writer of a closed applier refuses before it reads or writes anything: no row, no
/// revision, no file of the config root and no record of what this server wrote.
#[test]
fn a_closed_manager_writes_nothing() {
    let (dir, manager) = manager();
    manager
        .submit(
            command("c1", replace("server.toml", "# one\n")),
            UnixSeconds::new(100),
        )
        .unwrap();
    let revision = manager.generations.current().unwrap();
    let unserved = manager.snapshot_of(revision.unwrap()).unwrap();
    let rows = manager.audit(UnixSeconds::new(0), 1_000).unwrap().len();
    let root = dir.path().join("config/server.toml");
    let text = std::fs::read(&root).unwrap();
    let state = dir.path().join("state").join(crate::projected::FILE);
    let record = std::fs::read(&state).unwrap();
    manager.close();

    let stopping = |site: &str, outcome: Result<(), CommandError>| {
        assert!(
            matches!(outcome, Err(CommandError::Stopping)),
            "{site}: {outcome:?}"
        );
    };
    let zone = zone::ZoneId::new("example-test").unwrap();
    stopping(
        "submit",
        manager
            .submit(
                command("s", replace("server.toml", "# s\n")),
                UnixSeconds::new(200),
            )
            .map(drop),
    );
    stopping(
        "submit_if_changed",
        manager
            .submit_if_changed(
                command("i", replace("server.toml", "# i\n")),
                UnixSeconds::new(200),
            )
            .map(drop),
    );
    stopping(
        "apply_all",
        manager
            .apply_all(
                |_| -> Result<(Vec<Command>, ()), CommandError> {
                    panic!("a closed applier decided")
                },
                200,
            )
            .map(drop),
    );
    stopping("reproject", manager.reproject().map(drop));
    stopping(
        "restore_missing",
        manager
            .restore_missing(&[PathBuf::from("server.toml")])
            .map(drop),
    );
    stopping("recover", manager.recover(UnixSeconds::new(200)).map(drop));
    stopping(
        "checkpoint",
        manager
            .zones()
            .checkpoint(
                &zone,
                (
                    by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(200),
            )
            .map(drop),
    );
    stopping(
        "replay_and_publish",
        manager
            .zones()
            .replay_and_publish(unserved, |_| -> Result<(), CommandError> {
                panic!("a closed applier published")
            })
            .map(drop),
    );
    let update = manager.zones().submit_update_while(
        command("u", replace("server.toml", "# u\n")),
        UnixSeconds::new(200),
        crate::Client::OF_THE_SERVER,
        &|| UnixSeconds::new(200),
    );
    assert!(
        matches!(&update, Err(UpdateFailed::Command(CommandError::Stopping))),
        "{update:?}"
    );
    assert_eq!(update.unwrap_err().rcode(), dns_proto::Rcode::SERVFAIL);
    crate::note_due_for_tests(&manager, &zone);
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(200), std::time::Instant::now(), false)
            .is_none()
    );

    assert_eq!(
        manager.audit(UnixSeconds::new(0), 1_000).unwrap().len(),
        rows,
        "a row was written"
    );
    assert_eq!(manager.generations.current().unwrap(), revision);
    assert_eq!(std::fs::read(&root).unwrap(), text);
    assert_eq!(std::fs::read(&state).unwrap(), record);
}
