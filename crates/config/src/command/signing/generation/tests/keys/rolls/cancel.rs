//! The cancel of a rollover of the ZSK: what it needs, and what it leaves.

use state::GoalChoice;

use super::named::needs_another;
use super::*;

/// Whether the ZSK of the zone is as old as a rollover needs.
fn is_due(server: &Server) -> bool {
    !matches!(server.begin(), Err(NotRolled::NotDue))
}

/// A person cancels the rollover that this server started. The new ZSK signed nothing, so it goes at once.
/// The old one is due again after its whole time only, or the next look starts the same rollover. A start of
/// the server changes none of that.
/// Breaks: the end is that of another key, so the old ZSK is due. The start leaves no mark, so the cancel
/// waits.
#[test]
fn a_cancel_of_the_own_start_takes_the_new_zsk_away() {
    let (zone, server) = begun();
    let doubled = zone.file();
    let old = signer::active_zsk(&doubled);
    server.age(&doubled, 91);
    let ready = server.served().ds_ready;
    server.choose(GoalChoice::Cancel);
    let look = server.whole_look(&doubled);
    assert_eq!(look.waits, []);
    server.step(&look).unwrap();
    drop(server);
    let server = zone.start();
    let now = zone.file();
    assert_eq!(zone.stage(), RolloverStage::Idle);
    assert_eq!((now.keys().len(), signer::active_zsk(&now)), (2, old));
    let served = server.served();
    assert_eq!((served.ds_ready, served.started), (ready, None));
    assert!(!is_due(&server));
    let rows = server.on_basis(|store, _| store.read_all()).signing;
    assert!(rows.rollovers.is_empty() && rows.waits.is_empty());
    let (command, _) = zone.steps().pop().unwrap();
    let row = KeysRow::of(&server.row(&command)).unwrap();
    assert_eq!(row.kind, KeysKind::ZskRollover);
    assert_eq!(row.what, "take the new ZSK away");
    assert!(row.retired.is_some());
    zone.is_clean("a cancel");
}

/// Where nothing says that this server made the start, such as after a restore, a cache can hold a record
/// that the new ZSK signed. So the cancel waits for each signature of it, and ends as the other one does.
/// Breaks: the caller says that the key is unused. The cancel needs no wait.
#[test]
fn a_cancel_with_no_mark_of_the_start_waits_for_the_signatures() {
    let (zone, server) = begun();
    let doubled = zone.file();
    server.age(&doubled, 91);
    server.choose(GoalChoice::Cancel);
    let mut look = server.whole_look(&doubled);
    let file = state_root(&zone.disk.dir).join(state::STATE_FILE);
    let store = rusqlite::Connection::open(file).unwrap();
    let forget = "UPDATE served_signed SET started = NULL";
    assert_eq!(store.execute(forget, []).unwrap(), 1);
    needs_another(&zone, &server, &look, "no wait");
    look = server.whole_look(&doubled);
    let [wait] = &look.waits[..] else {
        panic!("one wait");
    };
    let week = 7 * 24 * 60 * 60 * 1_000;
    assert_eq!((wait.kind, wait.needed_ms), (WaitKind::Signature, week));
    server.step(&look).unwrap();
    assert_eq!(zone.stage(), RolloverStage::Idle);
    assert!(!is_due(&server));
}

/// The next step takes the mark of the start away. So the key file of the start, copied back by hand, does
/// not say that its new ZSK is unused.
/// Break: the second step leaves a mark.
#[test]
fn the_second_step_ends_the_mark_of_the_start() {
    let (zone, server) = begun();
    let of_start = *zone.file().identity().octets();
    assert_eq!(server.served().started, Some(of_start));
    server.step(&server.look(&zone.file())).unwrap();
    assert_eq!(zone.stage(), RolloverStage::ZskReplaced);
    assert_eq!(server.served().started, None);
}
