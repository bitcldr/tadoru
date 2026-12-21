//! The read of the syncs of the secondary catalog zones from the ledger, which the refresh task
//! counts against the bounds of a day: which rows count, from when, and with how many new names.
//! Each test names its planted break.

use super::fixture::{Server, catalog_copy, catalog_id};
use super::window::PAGE;
use super::{Ran, SyncSeen};
use crate::command::Payload;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

/// The rows of the syncs that `server` reads since `since`.
fn since(server: &Server, since: i64) -> Vec<SyncSeen> {
    server
        .manager()
        .zones()
        .catalog_syncs(UnixSeconds::new(since))
        .unwrap()
        .rows
}

/// The row of `revision` among `rows`.
fn row(rows: &[SyncSeen], revision: u64) -> Option<&SyncSeen> {
    rows.iter().find(|row| row.revision == revision)
}

/// The revision of the newest row of the ledger.
fn newest(server: &Server) -> u64 {
    server
        .manager()
        .control
        .newest_revision()
        .unwrap()
        .unwrap()
        .value()
}

/// Load a catalog copy at `serial` that lists `count` new names, and sync it as `name`.
fn listed(server: &Server, serial: u32, count: usize, name: &str) -> Result<u64, String> {
    let labels: Vec<(String, String)> = (0..count)
        .map(|at| {
            (
                format!("s{serial}m{at}"),
                format!("n{at}.s{serial}.partner.example"),
            )
        })
        .collect();
    let members: Vec<(&str, &str, &[&str])> = labels
        .iter()
        .map(|(label, name)| (label.as_str(), name.as_str(), &[][..]))
        .collect();
    server
        .load(&catalog_id(), catalog_copy(serial, &members))
        .unwrap();
    match server.sync_as(name) {
        Ok(super::Synced::Applied { applied, .. }) => Ok(applied.revision.value()),
        Ok(other) => Err(format!("{other:?}")),
        Err(error) => Err(error.to_string()),
    }
}

/// An activated sync counts by its `finished_at`, with the new names of its record, and a sync
/// that finished before `since` does not count. A revision of another origin never counts. Breaks:
/// `at` taken from `received_at`; a row of another origin kept.
#[test]
fn an_activated_sync_counts_by_its_finish_inside_the_window() {
    let server = Server::new("");
    crate::command::record_times::FINISHED_LATER.with(|later| later.set(5));
    let first = listed(&server, 1, 2, "first").unwrap();
    crate::command::record_times::FINISHED_LATER.with(|later| later.set(0));
    let finished = since(&server, 0);
    let seen = row(&finished, first).expect("the sync counts");
    assert_eq!(seen.ran, Ran::Certainly);
    assert_eq!(seen.new_names, 2);
    let at = seen.at.expect("an activated row has a time");
    assert!(
        row(&since(&server, at.value()), first).is_some(),
        "at the finish"
    );
    assert!(
        row(&since(&server, at.value() + 1), first).is_none(),
        "after it"
    );
    assert!(
        row(&since(&server, at.value() - 4), first).is_some(),
        "the finish, not the receipt, is the time"
    );
    let operator = server
        .revise(Payload::CreateFile {
            path: std::path::PathBuf::from("zones/other/zone.toml"),
            content: String::from(
                "name = \"other.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.1\"]\n",
            ),
        })
        .unwrap();
    assert!(row(&since(&server, 0), operator.value()).is_none());
}

/// A sync that a check refused writes a `failed` row, which never counts. The read above a
/// revision gives it as [`Ran::Not`]. Break: a failed row kept as possibly run.
#[test]
fn a_refused_sync_never_counts() {
    let server = Server::new("");
    let before = newest(&server);
    super::refuse_catalog_syncs_for_tests(server.manager(), 1);
    assert!(listed(&server, 1, 1, "refused").is_err());
    let refused = newest(&server);
    assert!(row(&since(&server, 0), refused).is_none());
    let after = server
        .manager()
        .zones()
        .catalog_syncs_after(Revision::new(before))
        .unwrap();
    assert_eq!(after.newest, Some(Revision::new(refused)));
    let seen = row(&after.rows, refused).expect("the row of the sync");
    assert_eq!(seen.ran, Ran::Not);
}

/// A sync whose write of `activated` failed after the publish stays `staged`: it counts as
/// possibly run, with no time, whatever `since` says. A start then activates it by a clock that
/// nothing trusted, so it counts with no time, whatever `since` says, until the refresh task
/// stamps it. Then it counts by the stamp. Breaks: a staged row filtered by its time; the
/// activation of the start read by its time; a stamp that leaves the row with no time.
#[test]
fn a_staged_sync_counts_from_now_and_its_activation_by_the_start() {
    let mut server = Server::new("");
    super::fail_next_activation_for_tests(server.manager());
    assert!(listed(&server, 1, 3, "staged").is_err(), "the write fails");
    let staged = newest(&server);
    let seen = since(&server, i64::MAX - 1);
    let seen = row(&seen, staged).expect("a staged row counts whatever its time");
    assert_eq!(
        (seen.ran, seen.at, seen.new_names),
        (Ran::Possibly, None, 3)
    );
    let received = server
        .manager()
        .control
        .by_revision(tadoru_core::Revision::new(staged))
        .unwrap()
        .unwrap()
        .received_at
        .value();
    for _ in 0..30 {
        server.now();
    }
    server.restart();
    let rows = since(&server, i64::MAX - 1);
    let seen = row(&rows, staged).expect("the start activates it, and it counts whatever its time");
    assert_eq!((seen.ran, seen.at), (Ran::Certainly, None));
    let stamp = received + 1_000;
    let stamped = server
        .manager()
        .zones()
        .settle_catalog_syncs(UnixSeconds::new(stamp))
        .unwrap();
    assert_eq!(stamped, 1);
    let seen = since(&server, stamp);
    let seen = row(&seen, staged).expect("a stamped row counts by its stamp");
    assert_eq!(
        (seen.ran, seen.at),
        (Ran::Certainly, Some(tadoru_core::UnixSeconds::new(stamp)))
    );
    assert!(
        row(&since(&server, stamp + 1), staged).is_none(),
        "the day of the stamp ends"
    );
    let again = server
        .manager()
        .zones()
        .settle_catalog_syncs(UnixSeconds::new(stamp + 5))
        .unwrap();
    assert_eq!(again, 0, "a stamped row keeps its stamp");
}

/// A staged sync that a later revision overtakes is written off by the start with the words of
/// [`super::OVERTAKEN`]. Its revision can have run, and the time of the start says nothing, so it
/// counts with no time until the refresh task stamps it, and then by its stamp. Breaks: the
/// overtaken row read as failed; an overtaken row that the stamp drops.
#[test]
fn an_overtaken_sync_counts_from_the_start_that_wrote_it_off() {
    let mut server = Server::new("");
    super::fail_next_activation_for_tests(server.manager());
    assert!(listed(&server, 1, 4, "staged").is_err());
    let staged = newest(&server);
    server
        .revise(Payload::CreateFile {
            path: std::path::PathBuf::from("zones/later/zone.toml"),
            content: String::from(
                "name = \"later.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.1\"]\n",
            ),
        })
        .unwrap();
    server.restart();
    let rows = since(&server, i64::MAX - 1);
    let seen = row(&rows, staged).expect("the overtaken sync counts whatever its time");
    assert_eq!(
        (seen.ran, seen.at, seen.new_names),
        (Ran::Possibly, None, 4)
    );
    let stamp = server.now();
    server
        .manager()
        .zones()
        .settle_catalog_syncs(UnixSeconds::new(stamp))
        .unwrap();
    let seen = since(&server, stamp);
    let seen = row(&seen, staged).expect("a stamped overtaken row counts");
    assert_eq!(
        (seen.ran, seen.at),
        (Ran::Possibly, Some(tadoru_core::UnixSeconds::new(stamp)))
    );
}

/// The read goes through every page, in pages of one row here, and stops at no row by its time: a
/// newer revision whose time is older than `since` comes between rows inside the window. Break:
/// the read takes the first page alone.
#[test]
fn the_read_goes_through_every_page_with_times_out_of_order() {
    let server = Server::new("");
    crate::command::record_times::FINISHED_LATER.with(|later| later.set(10_000));
    let late = listed(&server, 1, 1, "late").unwrap();
    crate::command::record_times::FINISHED_LATER.with(|later| later.set(0));
    let early = listed(&server, 2, 1, "early").unwrap();
    crate::command::record_times::FINISHED_LATER.with(|later| later.set(10_000));
    let later = listed(&server, 3, 1, "later").unwrap();
    crate::command::record_times::FINISHED_LATER.with(|later| later.set(0));
    let cut = server.now() + 5_000;
    PAGE.with(|page| page.set(Some(1)));
    let rows = since(&server, cut);
    PAGE.with(|page| page.set(None));
    let revisions: Vec<u64> = rows.iter().map(|row| row.revision.value()).collect();
    assert_eq!(revisions, [later, late], "and not {early}");
}

/// A row whose record does not read counts the whole bound of new names, so the bound holds.
/// Break: such a row left out.
#[test]
fn a_row_whose_record_does_not_read_counts_the_whole_bound() {
    let server = Server::new("");
    super::fail_next_activation_for_tests(server.manager());
    assert!(listed(&server, 1, 1, "forged").is_err());
    let staged = newest(&server);
    server
        .manager()
        .control
        .stage_again_for_tests(&server.named("forged"), b"not a record");
    let rows = since(&server, 0);
    let seen = row(&rows, staged).expect("the row counts");
    assert_eq!(
        seen.new_names,
        u32::try_from(zone::catalog::NEW_APEXES).unwrap()
    );
}
