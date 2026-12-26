use std::path::Path;

use tadoru_core::UnixSeconds;

use super::*;
use crate::command::Payload;
use crate::command::journal::updates::tests::note;
use crate::command::signing::guard::tests::{META, adopted, signed_meta};
use crate::command::tests::{command, replace};
use crate::command::witness::tests::{NOW, offline, state_root};
use crate::walk::{Point, hook};

const PLAIN: &str = "name = \"example.test\"\nkind = \"primary\"\n";

/// Run the statements `sql` on the state file of `root`.
fn by_hand(root: &Path, sql: &str) {
    let file = root.join(state::STATE_FILE);
    let file = rusqlite::Connection::open(file).unwrap();
    file.execute_batch(sql).unwrap();
}

/// Take the part of the serial witness out of the state file.
fn without_the_witness(root: &Path) {
    let file = rusqlite::Connection::open(root.join(state::STATE_FILE)).unwrap();
    let mut sql = String::from("PRAGMA foreign_keys = OFF; BEGIN;");
    for table in [
        "store",
        "witness",
        "applied",
        "quarantine",
        "uncovered",
        "rekey_pending",
        "signing_targets",
        "signing_decisions",
        "signing_waits",
        "signing_holds",
        "served_signed",
    ] {
        sql.push_str(&format!("DROP TABLE IF EXISTS \"{table}\";"));
    }
    sql.push_str("DELETE FROM schema_parts WHERE part = 'serials'; COMMIT;");
    file.execute_batch(&sql).unwrap();
}

/// What stands where a command with the server stopped looks for the facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Store {
    Reads,
    Lost,
    Damaged,
    /// From before the tables of the signing, or from a later build.
    AtVersion(u32),
    /// Gone from a server that had one.
    Gone,
    NeverMade,
}

const STORES: [(Store, Option<&str>); 7] = [
    (Store::Reads, None),
    (Store::Lost, Some("the facts of the signing are lost")),
    (Store::Damaged, Some("served_signed")),
    (Store::AtVersion(7), None),
    (Store::AtVersion(99), Some("99")),
    (Store::Gone, Some("it is gone")),
    (Store::NeverMade, None),
];

impl Store {
    fn lay(self, root: &Path) {
        match self {
            Self::Reads => {}
            Self::Lost => by_hand(root, "UPDATE store SET signing_lost = 7"),
            Self::Damaged => by_hand(root, "DROP TABLE served_signed"),
            Self::AtVersion(version) => by_hand(
                root,
                &format!("UPDATE schema_parts SET version = {version} WHERE part = 'serials'"),
            ),
            Self::Gone => without_the_witness(root),
            Self::NeverMade => {
                without_the_witness(root);
                by_hand(root, "DELETE FROM witness_since");
            }
        }
    }
}

/// What stands at the place of the key files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Keys {
    None,
    /// A directory of a zone, though of another one than the one that changes.
    OfAZone,
    /// A name that no zone can have.
    OfNoZone,
    /// A file, so the list of the directories fails.
    Unread,
    /// A link that leads to nothing, in place of the directory of the keys or of the one above it.
    Dangling,
    DanglingAbove,
}

impl Keys {
    const ALL: [Self; 6] = [
        Self::None,
        Self::OfAZone,
        Self::OfNoZone,
        Self::Unread,
        Self::Dangling,
        Self::DanglingAbove,
    ];

    /// Whether a zone can have a key there.
    fn can_be(self) -> bool {
        !matches!(self, Self::None | Self::OfNoZone)
    }
}

impl Keys {
    fn lay(self, root: &Path) {
        let place = root.join(KEYS_DIR);
        match self {
            Self::None => {}
            Self::OfAZone => std::fs::create_dir_all(place.join("lab-test")).unwrap(),
            Self::OfNoZone => std::fs::create_dir_all(place.join("(old)")).unwrap(),
            Self::Unread => {
                std::fs::create_dir_all(place.parent().unwrap()).unwrap();
                std::fs::write(place, "").unwrap();
            }
            Self::Dangling => {
                std::fs::create_dir_all(place.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink("/nowhere/dnssec", place).unwrap();
            }
            Self::DanglingAbove => {
                let above = place.parent().unwrap();
                if above.exists() {
                    std::fs::rename(above, root.join("aside")).unwrap();
                }
                std::os::unix::fs::symlink("/nowhere/secrets", above).unwrap();
            }
        }
    }
}

/// With the server stopped, a change of a zone is refused where nothing says which names were served
/// signed, unless no zone has a policy or a key. A server that signed nothing takes each change as
/// before.
/// Breaks: a store that does not read counts as an empty one. The mark of the loss is not read. A list
/// of the keys that fails counts as an empty one. A store that is gone counts as one that was never
/// made. Only the directory of the zone itself counts. A link that leads to nothing counts as no key.
#[test]
fn a_stopped_server_changes_no_zone_that_can_be_a_signed_one() {
    let _open = settings::open_signing_for_tests();
    for (store, why) in STORES {
        for keys in Keys::ALL {
            // What the link means does not depend on why the facts are not known.
            let is_link = matches!(keys, Keys::Dangling | Keys::DanglingAbove);
            if is_link && !matches!(store, Store::Lost | Store::NeverMade) {
                continue;
            }
            for policy in [false, true] {
                let what = format!("{store:?}, {keys:?}, {policy}");
                let meta = match policy {
                    true => signed_meta(),
                    false => String::from(PLAIN),
                };
                let dir = adopted(&meta, &[]);
                let root = state_root(&dir);
                store.lay(&root);
                keys.lay(&root);
                // A store that was never made says so only where there is no key.
                let has_keys = keys.can_be();
                let why = match (why, store) {
                    (None, Store::NeverMade) if has_keys => Some("it is gone"),
                    (why, _) => why,
                };
                let refused = why.filter(|_| has_keys || policy);
                offline(&dir, NOW + 5, |manager| {
                    let before = manager.generations.current().unwrap();
                    let payload = replace(META, &format!("# y\n{PLAIN}"));
                    let made = manager.submit(command("edit", payload), UnixSeconds::new(NOW + 5));
                    match refused {
                        None => drop(made.expect(&what)),
                        Some(why) => {
                            let error = made.expect_err(&what).to_string();
                            assert!(error.contains(why), "{what}: {error}");
                            assert!(error.contains("Start the server once"), "{what}: {error}");
                            assert!(error.contains("the log of that start"), "{what}: {error}");
                            assert_eq!(manager.generations.current().unwrap(), before, "{what}");
                        }
                    }
                });
            }
        }
    }
}

/// A change of no zone passes in each case, because it takes no zone away.
/// Break: an unknown fact refuses each change.
#[test]
fn a_change_of_no_zone_asks_no_fact() {
    let _open = settings::open_signing_for_tests();
    for (store, _) in STORES {
        let dir = adopted(&signed_meta(), &[]);
        let root = state_root(&dir);
        store.lay(&root);
        Keys::OfAZone.lay(&root);
        offline(&dir, NOW + 5, |manager| {
            let note = note();
            let made = manager.submit(command("note", note), UnixSeconds::new(NOW + 5));
            assert!(made.is_ok(), "{store:?}: {made:?}");
        });
    }
}

/// With the server stopped and no word of the facts, the policy of one zone bars each change of every
/// other zone, because a server that signed one zone can have signed that one too.
/// Break: only the policy of the zone that changes is asked.
#[test]
fn a_policy_of_another_zone_bars_a_change() {
    const OTHER: &str = "zones/other-test/zone.toml";
    const ZONE: &str = "zones/other-test/records.zone";
    let _open = settings::open_signing_for_tests();
    for policy in [true, false] {
        let meta = match policy {
            true => signed_meta(),
            false => String::from(PLAIN),
        };
        let records = "@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
                       @ IN NS ns.example.\n";
        let records = format!("$TTL 300\n{records}");
        let other = PLAIN.replace("example.test", "other.test");
        let dir = adopted(&meta, &[(OTHER, &other), (ZONE, &records)]);
        Store::Lost.lay(&state_root(&dir));
        offline(&dir, NOW + 5, |manager| {
            let files = [OTHER, ZONE].map(|path| Payload::DeleteFile { path: path.into() });
            let payload = Payload::Batch(files.into());
            let made = manager.submit(command("delete", payload), UnixSeconds::new(NOW + 5));
            assert_eq!(made.is_err(), policy, "{made:?}");
        });
    }
}

/// Where another process puts a link in place of a directory while the guard lists the keys, nothing
/// says that there is no key, so the change is refused.
/// Breaks: the names are not looked at again after the list. Each part is looked up by its whole path.
#[test]
fn a_directory_that_is_replaced_while_it_is_listed_is_no_proof() {
    let _open = settings::open_signing_for_tests();
    for (has_key, point) in [(false, Point::Listed), (true, Point::Directory)] {
        let dir = adopted(PLAIN, &[]);
        let root = state_root(&dir);
        Store::NeverMade.lay(&root);
        let keys = root.join(KEYS_DIR);
        std::fs::create_dir_all(&keys).unwrap();
        if has_key {
            Keys::OfAZone.lay(&root);
        }
        offline(&dir, NOW + 5, |manager| {
            let above = keys.parent().unwrap().to_path_buf();
            let mut is_done = false;
            let _hooked = hook(move |path, at| {
                if !is_done && at == point && path.ends_with(KEYS_DIR) {
                    is_done = true;
                    std::fs::rename(&above, above.with_file_name("moved")).unwrap();
                    std::os::unix::fs::symlink("/nowhere/secrets", &above).unwrap();
                }
            });
            let payload = replace(META, &format!("# y\n{PLAIN}"));
            let made = manager.submit(command("edit", payload), UnixSeconds::new(NOW + 5));
            let error = made.expect_err("a list that changed").to_string();
            assert!(error.contains("it is gone"), "{error}");
        });
    }
}
