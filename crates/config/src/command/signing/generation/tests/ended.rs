//! The end of the hold of a name by what its parent shows, with a zone of a public name.

use dns_proto::{Algorithm, DigestType, Ds};
use signer::{DsSet, ParentEvidence};
use zone_store::zone_clock::{Ask, WaitLook};

use super::looks::{PUBLIC, forward, looked_at, public, public_id, rows};
use super::*;
use crate::command::signing::guard::tests::name;
use crate::command::signing::hold_evidence::parent_lines;
use crate::command::signing::preview::cut;
use crate::command::signing::rollover::hooks::{BEFORE_END, OLD_AT};

/// The public zone, held with the word of this node.
struct Held {
    disk: Disk,
    /// The DS of its key file, and one that is of no key of it.
    own: Ds<'static>,
    other: Ds<'static>,
}

fn held() -> Held {
    let disk = public();
    let server = disk.start(T0);
    let file = looked_at(&server).file;
    let ds = |apex: &str| file.keys()[0].key().ds(&name(apex)).unwrap();
    let (own, other) = (ds(PUBLIC), ds("other.org"));
    drop(server);
    let apex = name(PUBLIC);
    let wire = crate::command::witness::apex_key(&apex);
    let store = rusqlite::Connection::open(state_root(&disk.dir).join(state::STATE_FILE)).unwrap();
    let held = store.execute(
        "INSERT INTO signing_holds (apex, name, word, restore_id, since)
         VALUES (?1, ?2, 'node', NULL, 1)",
        rusqlite::params![wire, PUBLIC],
    );
    assert_eq!(held.unwrap(), 1);
    Held { disk, own, other }
}

/// What a parent with the one record `ds` shows.
fn shows(ds: &Ds<'static>) -> ParentEvidence {
    ParentEvidence::Names(DsSet::new(vec![ds.clone()]).unwrap())
}

fn now(server: &Server) -> WaitLook {
    let clock = server.manager.signing_clock.get().unwrap();
    let look = clock.with_signing_time(Ask::default(), |moment| moment.wait);
    look.unwrap()
}

fn end(server: &Server, seen: &ParentEvidence, at: WaitLook) -> Result<bool, String> {
    let signing = server.manager.zones().signing();
    let ended = signing.release_by_evidence(&name(PUBLIC), seen, at);
    ended.map_err(|error| error.to_string())
}

/// The audit rows of the overrides, each with who asked, what was shown and how it ended.
fn audits(server: &Server) -> Vec<(String, String, String)> {
    let store = rusqlite::Connection::open(server.manager.control.path()).unwrap();
    let mut read = store
        .prepare("SELECT actor, shown, state FROM signing_overrides")
        .unwrap();
    let rows = read.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)));
    rows.unwrap().map(Result::unwrap).collect()
}

/// A parent that shows the keys of this node ends the hold, and the zone serves signed. The audit row
/// names the server and says what the parent showed.
/// Breaks: the hold stays. No row says who ended it, or what was shown.
#[test]
fn a_parent_that_shows_the_keys_of_this_node_ends_the_hold() {
    let Held { disk, own, .. } = held();
    let server = disk.start(T0);
    assert_ne!(answers(&server.live, PUBLIC), "serves");
    let at = now(&server);
    assert_eq!(end(&server, &shows(&own), at), Ok(true));
    assert_eq!(answers(&server.live, PUBLIC), "serves");
    assert!(rows(&disk).holds.is_empty());
    let audits = audits(&server);
    let [(actor, shown, state)] = audits.as_slice() else {
        panic!("{audits:?}");
    };
    assert_eq!((actor.as_str(), state.as_str()), ("server", "applied"));
    let said = format!(
        "The parent shows these DS records of {}:\nIN DS {own}\n",
        name(PUBLIC)
    );
    assert!(shown.starts_with(&said), "{shown}");
    assert!(!shown.contains("did not see"), "{shown}");
    assert_eq!(end(&server, &shows(&own), at), Ok(false));
}

/// What does not admit an end leaves the hold, and writes nothing: a set of other keys, a parent with
/// no DS, a look that is one hour old, a clock that lets no wait end, and a route over the parent.
/// Breaks: any of these is not asked.
#[test]
fn a_hold_stands_where_the_look_admits_no_end() {
    for case in ["other keys", "absent", "old", "held clock", "routed"] {
        let Held { disk, own, other } = held();
        let server = disk.start(T0);
        let at = now(&server);
        let mut seen = shows(&own);
        match case {
            "other keys" => seen = shows(&other),
            "absent" => seen = ParentEvidence::Absent,
            "old" => OLD_AT.set(1),
            "held clock" => server.hands.wall.store(T0 - 86_400, Ordering::SeqCst),
            _ => forward(&server, "route", "org"),
        }
        assert_eq!(end(&server, &seen, at), Ok(false), "{case}");
        OLD_AT.set(0);
        assert_eq!(rows(&disk).holds.len(), 1, "{case}");
        assert_eq!(audits(&server), [], "{case}");
    }
}

/// The age of the look is asked again for the release, and again in the transaction of its write.
/// Break: the age is asked where the end is judged first, and nowhere after it.
#[test]
fn a_look_that_gets_old_on_the_way_ends_no_hold() {
    for question in [2, 3] {
        let Held { disk, own, .. } = held();
        let server = disk.start(T0);
        let at = now(&server);
        OLD_AT.set(question);
        let ended = end(&server, &shows(&own), at);
        OLD_AT.set(0);
        assert!(ended.is_err(), "{question}: {ended:?}");
        assert_eq!(rows(&disk).holds.len(), 1, "{question}");
        assert_ne!(answers(&server.live, PUBLIC), "serves", "{question}");
    }
}

/// What changes after the audit row and before the write stops the end: the clock that lets no wait
/// end, and another key file in place. The hold stays, and the row says that the end failed.
/// Breaks: the write does not ask the clock. It does not ask the key file.
#[test]
fn what_changes_right_before_the_write_stops_the_end() {
    for case in ["clock", "key file"] {
        let Held { disk, own, .. } = held();
        let server = disk.start(T0);
        let at = now(&server);
        let keys = disk.keys.clone();
        let hands = Arc::clone(&server.hands);
        BEFORE_END.set(Some(Box::new(move || match case {
            "clock" => hands.assumed.store(true, Ordering::SeqCst),
            _ => keys.put(&public_id(), &key(PUBLIC).0),
        })));
        let ended = end(&server, &shows(&own), at);
        assert!(BEFORE_END.take().is_none(), "{case}");
        assert!(ended.is_err(), "{case}: {ended:?}");
        assert_eq!(rows(&disk).holds.len(), 1, "{case}");
        let audits = audits(&server);
        let states: Vec<&str> = audits.iter().map(|(.., state)| state.as_str()).collect();
        assert_eq!(states, ["failed"], "{case}");
    }
}

/// With the longest name and the largest set that an end admits, each digest stands whole in the text of
/// the audit row.
/// Break: each record has the owner before it.
#[test]
fn the_largest_set_of_the_longest_name_is_whole_in_the_audit_text() {
    let octet = "\\001";
    let longest = [63, 63, 63, 61]
        .map(|octets| octet.repeat(octets))
        .join(".");
    let apex = name(&longest);
    // Eight keys with three digests each, all of the longest digest here.
    let records = (0..24)
        .map(|tag| {
            Ds::new(
                65_535 - tag,
                Algorithm::ECDSAP384SHA384,
                DigestType::SHA384,
                vec![0xab; 48],
            )
        })
        .collect();
    let set = DsSet::new(records).unwrap();
    let mut lines = parent_lines(&apex, &set);
    lines.push("x".repeat(4_096));
    let kept = cut(lines.join("\n"));
    assert!(kept.len() <= 4_096);
    for ds in set.records() {
        assert!(
            kept.contains(&format!("IN DS {ds}\n")),
            "{}: {kept}",
            ds.key_tag()
        );
    }
}
