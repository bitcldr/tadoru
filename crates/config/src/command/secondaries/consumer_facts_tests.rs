//! What the snapshot of a revision keeps of each secondary catalog zone and of each member, for
//! the readers of the routes: the catalogs by their ids, what each member is to its catalog, and
//! which of `notify` and `transfer` a member's own file writes.

use std::sync::Arc;
use tadoru_core::UnixSeconds;

use tadoru_core::ChangeOrigin;

use crate::command::tests::{id, manager};
use crate::command::{Command, ConfigManager, Payload};
use settings::live::{Live, Snapshot};

const NOW: i64 = 1_791_374_400;

/// The secondary catalog zone `catalog`, with two profiles in this order, `[member]` with a notify
/// list and a transfer rule, and the profile `fast` with a bound.
const CATALOG: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                       primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n\
                       [member]\nnotify = [\"192.0.2.80\"]\n\
                       [[member.transfer.allow]]\nfrom = [\"10.1.0.0/16\"]\n\
                       [[group]]\nname = \"slow\"\nmin_refresh = 3600\n\
                       [[group]]\nname = \"fast\"\nmin_refresh = 60\n";

/// The `zone.toml` of a member of `catalog` at `name`, with `lines` after its member keys.
fn member(name: &str, lines: &str) -> String {
    format!(
        "name = {name:?}\nkind = \"secondary\"\nmember_of = \"catalog\"\nmember_label = \
         \"xcagvnti\"\n{lines}"
    )
}

fn made(path: &str, content: &str) -> Payload {
    Payload::CreateFile {
        path: std::path::PathBuf::from(path),
        content: String::from(content),
    }
}

/// A manager that serves to a live pointer, with the catalog and three members: `shop-a`, which
/// writes its own `notify`, `transfer` and `primaries`; `shop-b`, which writes none of them and
/// names the groups `fast` and `slow` in that order; and `shop-c`, of a group that no profile
/// names. Beside them, the plain secondary `plain`.
fn served() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    let batch = Payload::Batch(vec![
        made("zones/catalog/zone.toml", CATALOG),
        made(
            "zones/shop-a/zone.toml",
            &member(
                "a.partner.example",
                "primaries = [\"10.0.0.1\"]\nnotify = [\"192.0.2.81\"]\n\
                 min_refresh = 900\n[[transfer.allow]]\nfrom = [\"10.2.0.0/16\"]\n",
            ),
        ),
        made(
            "zones/shop-b/zone.toml",
            &member(
                "b.partner.example",
                "member_groups = [\"fast\", \"slow\"]\n",
            ),
        ),
        made(
            "zones/shop-c/zone.toml",
            &member("c.partner.example", "member_groups = [\"other\"]\n"),
        ),
        made(
            "zones/plain/zone.toml",
            "name = \"plain.example\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.9\"]\n",
        ),
    ]);
    manager
        .submit(
            Command {
                id: id("members"),
                origin: ChangeOrigin::Api {
                    user: String::from("operator"),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: batch,
            },
            UnixSeconds::new(NOW),
        )
        .expect("a catalog and its members");
    (dir, manager, live)
}

/// The zone `id` of `snapshot`.
fn zone<'s>(snapshot: &'s Snapshot, id: &str) -> &'s zone::Zone {
    snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == id)
        .expect("the zone is served")
}

/// The snapshot keeps each secondary catalog zone by its id, with its scope, and no plain
/// secondary, also after a restart that reads the revision again. Break: the map filled from the
/// ids of every secondary.
#[test]
fn the_snapshot_keeps_each_secondary_catalog() {
    let (dir, manager, live) = served();
    let ids = |snapshot: &Snapshot| -> Vec<String> {
        snapshot
            .secondary_catalogs
            .keys()
            .map(ToString::to_string)
            .collect()
    };
    let snapshot = live.snapshot();
    assert_eq!(ids(&snapshot), ["catalog"]);
    assert!(
        snapshot
            .secondaries
            .contains(&zone::ZoneId::new("plain").unwrap())
    );
    let catalog = &snapshot.secondary_catalogs[&zone::ZoneId::new("catalog").unwrap()];
    assert_eq!(catalog.max_members(), 50);
    assert_eq!(catalog.member_names()[0].to_string(), "partner.example.");
    let running = manager.verified_current().unwrap().unwrap();
    drop(manager);
    let again = crate::ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let read: Vec<String> = again
        .snapshot_of(running)
        .unwrap()
        .secondary_catalogs
        .keys()
        .map(ToString::to_string)
        .collect();
    assert_eq!(read, ["catalog"]);
}

/// Each member keeps what it is to its catalog: the catalog, the label, the stored groups, the
/// first profile in the order of the catalog's file, and the member settings that its own file
/// writes. A plain secondary and the catalog have none. Breaks: the profile picked in the order of
/// `member_groups` (gives `fast`); `set_here` that counts every key of the file (gives `name`).
#[test]
fn each_member_keeps_what_it_is_to_its_catalog() {
    let (_dir, _manager, live) = served();
    let snapshot = live.snapshot();
    let consumer = |id: &str| zone(&snapshot, id).overrides().consumer().cloned();
    let a = consumer("shop-a").expect("a member");
    assert_eq!(a.catalog().as_str(), "catalog");
    assert_eq!(a.label(), "xcagvnti");
    assert_eq!(a.profile(), None);
    assert_eq!(
        a.set_here(),
        ["primaries", "notify", "transfer", "min_refresh"]
    );
    let b = consumer("shop-b").expect("a member");
    assert_eq!(b.groups(), ["fast", "slow"]);
    assert_eq!(
        b.profile(),
        Some("slow"),
        "the order of the profiles in the file"
    );
    assert!(b.set_here().is_empty());
    assert_eq!(consumer("shop-c").expect("a member").profile(), None);
    assert_eq!(consumer("plain"), None);
    assert_eq!(consumer("catalog"), None);
}

/// A member that takes `notify` and `transfer` from `[member]` of its catalog has them in force,
/// and its own file writes neither. A member whose own file writes them has them as its own. A
/// plain secondary that writes them has them as its own. Breaks: the mark of `notify` never set;
/// the mark of `transfer` never set.
#[test]
fn a_member_writes_only_the_notify_and_transfer_of_its_file() {
    let (_dir, _manager, live) = served();
    let snapshot = live.snapshot();
    let b = zone(&snapshot, "shop-b").overrides();
    let targets = |list: &zone::NotifyTargets| -> Vec<String> {
        list.targets().iter().map(ToString::to_string).collect()
    };
    assert_eq!(
        b.notify().map(targets),
        Some(vec![String::from("192.0.2.80:53")])
    );
    assert_eq!(b.notify_written(), None);
    assert_eq!(b.transfer().map(|rules| rules.rules().len()), Some(1));
    assert_eq!(b.transfer_written(), None);
    let a = zone(&snapshot, "shop-a").overrides();
    assert_eq!(
        a.notify_written().map(targets),
        Some(vec![String::from("192.0.2.81:53")])
    );
    let networks = |rules: &zone::TransferRules| -> Vec<String> {
        rules.rules()[0]
            .networks()
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    assert_eq!(
        a.transfer_written().map(networks),
        Some(vec![String::from("10.2.0.0/16")])
    );
}
