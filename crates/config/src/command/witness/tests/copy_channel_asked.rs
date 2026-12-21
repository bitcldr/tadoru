//! The grant of the channel turn of a secondary to a try: the book gives the turn of the cell only
//! to a try whose channel is the one noted for the zone, and only where no publish that unwound
//! left the zone unsettled. A try that read its snapshot before a publish that changed the
//! channel gets a turn that no cell holds, also where the zone stays encrypted.

use super::copies::*;
use super::copy_channel::{panicking_commit, unwound};
use super::*;

/// The revision that writes the `zone.toml` of `copy.test` with `primaries` and `lines`.
fn meta_of(primaries: &str, lines: &str) -> Payload {
    Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
        content: format!(
            "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"{primaries}\"]\n{lines}"
        ),
    }
}

/// The pins of the third form: one pin that no revision before named.
fn pins() -> String {
    format!("primary_pins = [\"{}\"]\n", dns_proto::KeyPin::new([7; 32]))
}

/// The three forms of a publish that keeps `copy.test` encrypted and changes its channel: other
/// pins, other entries, and the flag of the client certificate turned. Each is the name of the
/// revision, its primaries and its lines.
fn forms() -> [(&'static str, &'static str, String); 3] {
    [
        ("other-pins", "tls://192.0.2.53", pins()),
        ("other-entries", "tls://192.0.2.54", String::new()),
        (
            "client-flag",
            "tls://192.0.2.53",
            String::from("primary_client_certificate = true\n"),
        ),
    ]
}

/// Whether a try that follows `snapshot`, and asks over the channel of `copy.test` in it, gets the
/// turn that its cell holds.
fn granted(manager: &ConfigManager, snapshot: &settings::Snapshot) -> bool {
    let book = manager
        .zones()
        .secondary_book(
            snapshot,
            &copy_id(),
            snapshot.encrypted_secondaries.get(&copy_id()),
        )
        .unwrap();
    book.channel_turn == book.channel_cell.now()
}

/// In each form, a snapshot S1 of the encrypted zone, then a publish of S2 that changes its
/// channel: the read of S1 with the channel of S1 gets a turn that no cell holds, and the read of
/// S2 with the channel of S2 gets the turn of the cell. Breaks: a compare of the pins alone fails
/// the forms of the entries and of the flag; a grant with no compare fails all three.
#[test]
fn a_try_of_a_channel_that_a_publish_changed_gets_no_turn() {
    // The forms whose read of S1 after the publish got the turn of the cell, so each form shows
    // in the result of a break.
    let mut sent = Vec::new();
    for (name, primaries, lines) in forms() {
        let (_dir, manager, live) = secondary();
        generation(
            &manager,
            "to-tls",
            meta_of("tls://192.0.2.53", ""),
            NOW + 200,
        );
        let before = live.snapshot();
        assert!(before.encrypted_secondaries.contains(&copy_id()));
        assert!(granted(&manager, &before), "{name}: S1 before the publish");
        generation(&manager, name, meta_of(primaries, &lines), NOW + 300);
        let after = live.snapshot();
        assert_ne!(
            before.encrypted_secondaries.get(&copy_id()),
            after.encrypted_secondaries.get(&copy_id()),
            "{name}: the publish kept the channel"
        );
        if granted(&manager, &before) {
            sent.push(name);
        }
        assert!(granted(&manager, &after), "{name}: S2");
    }
    assert!(
        sent.is_empty(),
        "S1 after the publish got its turn: {sent:?}"
    );
}

/// A publish of other pins whose commit hook panics leaves the encrypted `copy.test`
/// unsettled, while `Live` keeps the revision before. A try of that revision asks over the
/// channel that the notes still hold, and gets a turn that no cell holds all the same. A later
/// publish that works settles the zone. Break: the grant drops "not unsettled".
#[test]
fn a_try_of_an_unsettled_zone_gets_no_turn_with_the_noted_channel() {
    let (dir, manager, _live) = secondary();
    generation(
        &manager,
        "to-tls",
        meta_of("tls://192.0.2.53", ""),
        NOW + 200,
    );
    drop(manager);
    let (manager, live, armed) = panicking_commit(&dir);
    let in_force = live.snapshot();
    assert!(
        granted(&manager, &in_force),
        "the control before the unwind"
    );
    armed.store(true, std::sync::atomic::Ordering::SeqCst);
    unwound(&manager, "pins", "tls://192.0.2.53", &pins(), NOW + 300);
    assert_eq!(live.revision(), in_force.revision, "the revision moved");
    assert!(
        !granted(&manager, &live.snapshot()),
        "a try of the unsettled zone may send"
    );
    generation(
        &manager,
        "pins-again",
        meta_of("tls://192.0.2.53", &pins()),
        NOW + 400,
    );
    assert!(
        granted(&manager, &live.snapshot()),
        "the publish that worked"
    );
}
