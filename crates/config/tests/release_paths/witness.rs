//! The paths of production code that cross the hooks of the serial witness
//! (`command::witness::hooks`), in a build of `config` with neither `cfg(test)` nor debug
//! assertions, where each hook is its fallback.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use config::{
    ChangeOrigin, Command, CommandId, ConfigManager, DifferenceLists, MoveOutcome, Payload, Roots,
    WitnessCommandError, WitnessListing,
};
use dns_proto::Serial;
use tadoru_core::UnixSeconds;

use super::roots_in;

/// The apex of the primary zone of these tests.
const APEX: &str = "example.test";

/// The `zone.toml` of [`APEX`], which lets the address `192.0.2.1` update it.
const META: &str = "name = \"example.test\"\nkind = \"primary\"\n\
                    query_from = [\"0.0.0.0/0\", \"::/0\"]\n\
                    [[update.allow]]\nfrom = [\"192.0.2.1\"]\n\
                    names = [\"example.test\", \"*.example.test\"]\ntypes = [\"*\"]\n";

/// The `zone.toml` of `edit.test`, which takes no update, so an operator edits its records.
const EDITED: &str = "name = \"edit.test\"\nkind = \"primary\"\n";

/// The `zone.toml` of the secondary `copy.test`, whose primary no task asks.
const SECONDARY: &str = "name = \"copy.test\"\nkind = \"secondary\"\n\
                         primaries = [\"127.0.0.1:53\"]\nzonemd = \"off\"\n";

/// The `records.zone` of `apex` at `serial`, with `extra` lines.
fn records(apex: &str, serial: u32, extra: &str) -> String {
    format!(
        "$TTL 300\n\
         @  IN SOA ns.{apex}. admin.{apex}. ( {serial} 3600 600 604800 300 )\n\
         @  IN NS  ns.{apex}.\n\
         ns IN A   192.0.2.1\n{extra}"
    )
}

/// A command `name` of the operator with `payload`.
fn operator_command(name: &str, payload: Payload) -> Command {
    Command {
        id: CommandId::new(name).unwrap(),
        origin: ChangeOrigin::Api {
            user: String::from("operator"),
        },
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    }
}

/// An update of [`APEX`] from `192.0.2.1` that adds `www.example.test A 192.0.2.9`.
fn add_host(name: &str) -> Command {
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    bytes.extend_from_slice(b"\x03www\x07example\x04test\x00");
    bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 9]);
    let zone = zone::ZoneId::new("example-test").unwrap();
    Command {
        id: CommandId::new(name).unwrap(),
        origin: ChangeOrigin::DynamicUpdate {
            zone: zone.as_str().into(),
        },
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ZoneUpdate {
            zone,
            update: dns_proto::Update::parse(&bytes).unwrap().into_owned(),
            sender: zone::Sender::new(
                std::net::IpAddr::from([192, 0, 2, 1]),
                zone::Transport::Stream,
            ),
            transport: tadoru_core::Transport::Tcp,
        },
    }
}

/// The manager of `roots` started as the binary starts one: over the ledger of the step of the
/// state file, its witness open from that step, recovered, and the snapshot of its running
/// revision replayed and published into `live`, with the lists of the differences kept.
fn started(roots: &Roots, live: &Arc<settings::live::Live>, now: i64) -> ConfigManager {
    let mut opened = state::state_file::open_at_start(&roots.state.path, &mut |_| {}).unwrap();
    let manager = config::open_started(roots, opened.control().unwrap())
        .unwrap()
        .with_live(Arc::clone(live))
        .with_difference_lists(DifferenceLists::Kept);
    manager
        .witness()
        .open_started(&mut opened, UnixSeconds::new(now))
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
    manager
}

/// The first and the last serial of the row of `apex` that `manager` holds.
fn row_of(manager: &ConfigManager, apex: &str) -> Option<(u32, u32)> {
    let apex = dns_proto::Name::from_text(apex).unwrap();
    manager
        .witness()
        .witness_serials(&apex)
        .map(|(first, last)| (first.value(), last.value()))
}

/// A first start with two primary zones and a secondary with no copy, an update of one zone, an
/// edit of the records of the other that keeps its served serial, a listing, and with the server
/// stopped a reset of a zone, a reset of the secondary with no row, a raise of the secondary and
/// its reset, cross the hooks of the serial witness: the hooks of the seed and its stop before the
/// mark, the bounds that the text that the edit moves past its row meets, the refusal of a publish
/// of the lists and the count of the owners of a change, the crashes of the update after its row
/// and after its append, the take of the lock by the listing and the point after its last read,
/// the stops and the faults of the steps of each audited command, the stop before the delete of the
/// copy of a secondary, and the fault of that delete. With each fallback, the start seeds the rows
/// at serial 1, the update moves its zone to 2 and publishes its difference, the edit moves the
/// serial of the other to 2, the listing reads the rows, the reset of a zone settles its audited
/// command, the reset of the secondary with no row deletes nothing and is refused, and the reset
/// after the raise forgets its row and finds no copy to delete.
/// Not reached: the count of the owners of a loaded copy (`owners_built` for a copy), which only
/// the publish of a copy of a secondary reaches, and the faults of the steps of a restore
/// (`fault`), which only a restore of an archive reaches. The crashes of a move are in the next
/// test.
/// Reached, with no break that shows: the fault of a batch of the seed and the faults of the steps
/// of an audited command, which the store of a release build cannot make, the count of the owners
/// of a change, and the point after the last read of the listing. A fallback of each that panics
/// fails this test, so each is crossed.
/// Break: a fallback of `stops_before_mark` that gives an error fails the start, one of
/// `publish_refused` that refuses publishes the update with no difference, one of
/// `lowered_file_bound` or of `lowered_total_bound` of 0 refuses the edit, one of
/// `writer_crashes_after` that says yes abandons the update, one of `take_existing` that gives an
/// error fails the listing, one of `crash_here` that gives an error fails the reset, one of it
/// that gives an error at `BeforeCopyCleanup` alone fails the reset after the raise, and one of
/// `copy_cleanup_fails` that gives words makes the reset of the secondary end with a failed delete
/// in place of its refusal.
#[test]
fn a_start_an_edit_an_update_a_listing_and_resets_go_through_the_fallbacks_of_the_witness() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    // The lock file of the state root, as a start makes it, for the listing and the commands.
    drop(state::Owner::take(&roots.state.path).unwrap());
    // Hosts enough that the difference of one update is smaller than the whole zone, so its list
    // keeps it.
    let padding: String = (0..24u8)
        .map(|host| format!("h{host:02} IN A 192.0.2.{}\n", 100 + host))
        .collect();
    let file = |path: &str, content: String| Payload::CreateFile {
        path: PathBuf::from(path),
        content,
    };
    ConfigManager::open(&roots)
        .unwrap()
        .submit(
            operator_command(
                "add-zones",
                Payload::Batch(vec![
                    file("zones/example-test/zone.toml", META.to_owned()),
                    file(
                        "zones/example-test/records.zone",
                        records(APEX, 1, &padding),
                    ),
                    file("zones/edit-test/zone.toml", EDITED.to_owned()),
                    file("zones/edit-test/records.zone", records("edit.test", 1, "")),
                    file("zones/copy-test/zone.toml", SECONDARY.to_owned()),
                ]),
            ),
            UnixSeconds::new(100),
        )
        .unwrap();

    let live = Arc::new(settings::live::Live::starting());
    let manager = started(&roots, &live, 200);
    assert_eq!(
        row_of(&manager, APEX),
        Some((1, 1)),
        "the seed writes the row"
    );
    assert_eq!(row_of(&manager, "edit.test"), Some((1, 1)), "and the other");

    manager
        .zones()
        .submit_update(add_host("u1"), UnixSeconds::new(300))
        .unwrap();
    assert_eq!(
        row_of(&manager, APEX),
        Some((1, 2)),
        "the update moves to 2"
    );
    // The update publishes its difference beside the zone that serves, for the answers of IXFR.
    let differences = live.load().zones.differences_count();
    assert!(differences > 0, "the update keeps its difference");

    // Other records at the serial of the row: the gate moves the serial in the text.
    manager
        .submit(
            operator_command(
                "edit-records",
                Payload::ReplaceFile {
                    path: PathBuf::from("zones/edit-test/records.zone"),
                    content: records("edit.test", 1, "mail IN A 192.0.2.7\n"),
                },
            ),
            UnixSeconds::new(400),
        )
        .unwrap();
    assert_eq!(
        row_of(&manager, "edit.test"),
        Some((1, 2)),
        "the edit moves to 2"
    );
    let moved =
        std::fs::read_to_string(roots.config.path.join("zones/edit-test/records.zone")).unwrap();
    assert!(
        moved.contains("mail IN A") && moved.contains("( 2 "),
        "{moved}"
    );
    drop(manager);

    await_free(&roots.state.path.join(state::owner::FILE));
    let listing = config::witness_list(&roots).unwrap();
    let WitnessListing::Read { rows, .. } = listing else {
        panic!("the listing reads the store: {listing:?}");
    };
    let wire = dns_proto::Name::from_text(APEX).unwrap().wire().to_vec();
    let row = rows.rows.iter().find(|row| row.apex == wire).unwrap();
    assert_eq!((row.first, row.serial), (Serial::new(1), Serial::new(2)));

    // With the server stopped, as the command line runs them.
    let _claim = state::owner::testing::take_existing(&roots.state.path).unwrap();
    let manager = ConfigManager::open(&roots).unwrap();
    let done = manager
        .witness()
        .reset_witness(APEX, "uid:0", UnixSeconds::new(500))
        .unwrap();
    assert!(done.command.is_some(), "an audited command: {done:?}");
    assert!(done.unsettled.is_none(), "{:?}", done.unsettled);
    assert!(done.unread.is_none(), "{:?}", done.unread);
    assert!(done.copy.is_none(), "{:?}", done.copy);
    let refused = manager
        .witness()
        .reset_witness("copy.test", "uid:0", UnixSeconds::new(520))
        .unwrap_err();
    assert!(
        matches!(&refused, WitnessCommandError::Refused(why) if why.contains("holds no row")),
        "{refused}"
    );
    // A raise with its expire gives the secondary with no copy a row, so its reset forgets the row
    // and then deletes the copy, which is not there.
    manager
        .witness()
        .raise_witness(
            "copy.test",
            Serial::new(5),
            Some(86_400),
            None,
            "uid:0",
            UnixSeconds::new(550),
        )
        .unwrap();
    let done = manager
        .witness()
        .reset_witness("copy.test", "uid:0", UnixSeconds::new(600))
        .unwrap();
    assert!(done.command.is_some(), "an audited command: {done:?}");
    let copy = done.copy.expect("the delete of the copy runs");
    assert_eq!(format!("{:?}", copy.deleted), "Gone(false)", "{copy:?}");
}

/// The records of `lab.test` at `serial`, with the host `ns` at `192.0.2.<host>`.
fn lab_records(serial: u32, host: u8) -> String {
    format!(
        "$TTL 300\n@ IN SOA ns.lab.test. admin.lab.test. ({serial} 3600 600 604800 300)\n\
         @ IN NS ns.lab.test.\nns IN A 192.0.2.{host}\n"
    )
}

/// A zone whose records change at the serial of its row while the server is stopped waits for a
/// move of its serial at the next start, and the move crosses the crashes of a move
/// (`move_crashes`) of `command::witness::hooks` after each of its steps. With the fallback, the
/// move serves serial 2 and the row follows it.
/// Break: a fallback of `move_crashes` that gives a failed move ends the move as `Failed`.
#[test]
fn a_move_of_a_serial_goes_through_the_fallback_of_its_crashes() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    drop(state::Owner::take(&roots.state.path).unwrap());
    ConfigManager::open(&roots)
        .unwrap()
        .submit(
            operator_command(
                "add-lab",
                Payload::Batch(vec![
                    Payload::CreateFile {
                        path: PathBuf::from("zones/lab-test/zone.toml"),
                        content: String::from(
                            "name = \"lab.test\"\nkind = \"primary\"\nserial = \"increment\"\n",
                        ),
                    },
                    Payload::CreateFile {
                        path: PathBuf::from("zones/lab-test/records.zone"),
                        content: lab_records(1, 7),
                    },
                ]),
            ),
            UnixSeconds::new(100),
        )
        .unwrap();
    let manager = started(&roots, &Arc::new(settings::live::Live::starting()), 200);
    assert_eq!(row_of(&manager, "lab.test"), Some((1, 1)));
    drop(manager);

    // Other records at serial 1, with the server stopped and no witness open.
    let offline = ConfigManager::open(&roots).unwrap();
    offline.recover(UnixSeconds::new(300)).unwrap();
    offline
        .submit(
            operator_command(
                "edit-lab",
                Payload::ReplaceFile {
                    path: PathBuf::from("zones/lab-test/records.zone"),
                    content: lab_records(1, 9),
                },
            ),
            UnixSeconds::new(300),
        )
        .unwrap();
    drop(offline);

    let manager = started(&roots, &Arc::new(settings::live::Live::starting()), 400);
    let moves = manager.witness().run_serial_moves(UnixSeconds::new(500));
    assert!(
        matches!(
            moves.as_slice(),
            [(_, MoveOutcome::Moved { from, to, .. })]
                if (from.value(), to.value()) == (1, 2)
        ),
        "{moves:?}"
    );
    assert_eq!(row_of(&manager, "lab.test"), Some((1, 2)));
}

/// The variable that makes a run of the test binary the second process that holds the state root
/// of the test below: it names that state root.
const HOLD: &str = "TADORU_RELEASE_WITNESS_HOLD";

/// How long a step of the two processes waits for the other one.
const WAIT: Duration = Duration::from_secs(60);

/// Wait until `path` stands, for at most [`WAIT`].
fn wait_for(path: &Path) {
    let deadline = Instant::now() + WAIT;
    while !path.exists() {
        assert!(Instant::now() < deadline, "{} never came", path.display());
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Wait until nothing holds the lock file at `path`.
///
/// The kernel keeps a `flock` until the last copy of its open file closes. A child process that
/// another test starts has a copy of each open file until it runs its program. So a lock that a test
/// let go can stay held for that moment, and a take with no wait then finds it busy. This takes the
/// lock and lets it go with an unlock, which a copy cannot hold back.
///
/// Call it only where no hold of the lock is alive: it waits for such a hold too, and then panics.
fn await_free(path: &Path) {
    let Ok(file) = std::fs::File::open(path) else {
        return;
    };
    let started = std::time::Instant::now();
    while let Err(error) = file.try_lock() {
        assert!(
            matches!(error, std::fs::TryLockError::WouldBlock),
            "{}: {error}",
            path.display()
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "{} stays held",
            path.display()
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    file.unlock().unwrap();
}

/// A listing while a second process holds the state root refuses with `Held`, and names the stop of
/// the server, through the fallback of the take of the lock (`take_existing`) of
/// `command::witness::hooks`. The control: once the second process ends, the same listing reads.
/// The second process is this test binary again, which takes the lock, says so with a file, and
/// lets the lock go when the first one makes a second file.
/// Break: a fallback of `take_existing` that gives another error than `Owned` fails the check of
/// `Held`.
#[test]
fn a_listing_refuses_while_a_second_process_holds_the_state_root() {
    if let Ok(root) = std::env::var(HOLD) {
        let root = PathBuf::from(root);
        let _held = state::Owner::take_existing(&root).unwrap();
        std::fs::write(root.with_extension("held"), b"").unwrap();
        wait_for(&root.with_extension("free"));
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    drop(state::Owner::take(&roots.state.path).unwrap());

    let mut second = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "witness::a_listing_refuses_while_a_second_process_holds_the_state_root",
            "--test-threads=1",
        ])
        .env(HOLD, &roots.state.path)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    wait_for(&roots.state.path.with_extension("held"));
    let refused = config::witness_list(&roots);
    std::fs::write(roots.state.path.with_extension("free"), b"").unwrap();
    assert!(second.wait().unwrap().success());
    let refused = refused.unwrap_err();
    assert!(matches!(refused, WitnessCommandError::Held(_)), "{refused}");
    assert!(refused.to_string().contains("Stop the server"), "{refused}");

    // The state file of a test holds the part, and no start wrote its mark.
    let listing = config::witness_list(&roots).unwrap();
    assert!(
        matches!(listing, WitnessListing::FirstStartUnfinished),
        "{listing:?}"
    );
}
