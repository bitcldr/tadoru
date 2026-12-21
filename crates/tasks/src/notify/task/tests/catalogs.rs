//! Catalog zones among the zones that send. Each revision builds its catalog zone through
//! `settings::zones::assemble`, from the text of the `zone.toml` of the catalog and of its members,
//! as the manager builds a revision. The serial witness of the tests holds the row that the serve
//! gate writes for each build that serves, so the next build judges its records against it, and
//! moves its serial only where they changed. As in the gate, a catalog zone that is off gets no
//! row: it serves nothing. The serve gate itself does not run here, so a stop of the witness is
//! not tested: a stopped zone sends nothing whatever its kind.

use std::collections::HashSet;
use std::path::Path;
use tadoru_core::Revision;

use settings::zones::Catalogs;
use zone::{ContentDigest, RowState, Witnessed};

use super::*;

/// One file of a revision: its path under the config root, and its text.
type File = (String, String);

/// `zone.toml` of the catalog zone `catalog` at `catalog.invalid.`, with `lines` after its name and
/// its kind.
fn catalog(lines: &str) -> File {
    (
        String::from("zones/catalog/zone.toml"),
        format!("name = \"catalog.invalid\"\nkind = \"catalog\"\n{lines}"),
    )
}

/// The two files of the primary `id` at `id.test.`, a member of the catalog zone `catalog`, at
/// `serial`, with `lines` after the key of its catalog.
fn member(id: &str, serial: u32, lines: &str) -> [File; 2] {
    [
        (
            format!("zones/{id}/zone.toml"),
            format!("name = \"{id}.test\"\ncatalog = \"catalog\"\n{lines}"),
        ),
        (
            format!("zones/{id}/records.zone"),
            format!(
                "$TTL 300\n@ IN SOA ns.{id}.test. admin.{id}.test. ( {serial} 3600 900 604800 300 )\n\
                 @ IN NS ns.{id}.test.\nns IN A 192.0.2.2\n"
            ),
        ),
    ]
}

/// The files of a revision: the catalog zone with `lines`, and `members`.
fn files(lines: &str, members: &[[File; 2]]) -> Vec<File> {
    std::iter::once(catalog(lines))
        .chain(members.iter().flatten().cloned())
        .collect()
}

/// The key `notify` that names `target`.
fn notify(target: SocketAddr) -> String {
    format!("notify = [\"{target}\"]\n")
}

/// The catalog zone of `zones`.
fn catalog_of(zones: &Zones) -> &Zone {
    zones
        .iter()
        .find(|zone| zone.id().as_str() == "catalog")
        .expect("the set holds the catalog zone")
}

/// The serial of the catalog zone of `zones`.
fn serial_of(zones: &Zones) -> u32 {
    catalog_of(zones).soa().serial.value()
}

/// The serial witness of the one catalog zone of these tests.
#[derive(Default)]
struct Witness {
    row: Option<Witnessed>,
}

impl Witness {
    /// The zones of `files`, built at the row of the catalog zone, as a revision builds them. Where
    /// the catalog zone is on, the row then names the build, as the serve gate writes it before the
    /// publish. A catalog zone that is off keeps the row as it was, as the gate writes no row for
    /// a zone that serves nothing.
    fn serve(&mut self, files: &[File]) -> Arc<Zones> {
        let mut parts = BTreeMap::new();
        for (path, text) in files {
            settings::zones::collect(Path::new(path), text, &mut parts).expect("a file of a zone");
        }
        let apex = Name::from_text("catalog.invalid.").unwrap();
        let row = self.row;
        let rows = move |asked: &Name<'_>| (*asked == apex).then_some(row).flatten();
        let zones = settings::zones::assemble(
            Path::new(""),
            parts,
            zone::Served::Upstream,
            &Catalogs::default().with_rows(&rows),
        )
        .expect("a set that builds");
        let built = catalog_of(&zones);
        if !built.enabled() {
            return Arc::new(zones);
        }
        let serial = built.soa().serial;
        let first = self.row.map_or(serial, |row| row.first());
        self.row = Some(
            Witnessed::new(
                first,
                serial,
                Some(built.digest()),
                ContentDigest::VERSION,
                RowState::Served,
            )
            .expect("a row inside the bound"),
        );
        Arc::new(zones)
    }
}

/// The revision `revision` of the zones `zones`, with the ids of its catalog zones, under a
/// `[zones]` that notifies nobody.
fn revision(revision: u64, zones: Arc<Zones>) -> settings::Snapshot {
    let catalogs = HashSet::from([ZoneId::new("catalog").unwrap()]);
    settings::Snapshot::new(
        Revision::new(revision),
        settings::Node::default(),
        settings::Server::default(),
        settings::Blocking::default(),
        Default::default(),
        BTreeMap::new(),
        zones,
    )
    .with_catalogs(Arc::new(catalogs))
}

/// The apex and the serial of each NOTIFY of `got`.
fn notified(got: Vec<Got>) -> Vec<(String, Option<u32>)> {
    got.into_iter().map(|got| (got.apex, got.serial)).collect()
}

/// A change of the members of a catalog zone moves its serial in the build, and sends one round of
/// the new serial to the list of the catalog: a zone that joins, then a zone that leaves. The
/// start round of the first serial goes before them. The members name no list, and `[zones]` names
/// none, so they send nothing. Break: build a catalog at the serial of its row whatever its
/// records, and the change sends nothing.
#[tokio::test(start_paused = true)]
async fn a_change_of_the_members_sends_a_round() {
    let mut secondary = Secondary::new(true).await;
    let list = notify(secondary.address);
    let mut witness = Witness::default();
    let first = witness.serve(&files(&list, &[member("alpha", 1, "")]));
    let at_start = serial_of(&first);
    let live = Arc::new(settings::Live::new(revision(1, first)));
    let _task = started(&live);
    pass(5).await;
    let apex = String::from("catalog.invalid.");
    assert_eq!(
        notified(secondary.got()),
        [(apex.clone(), Some(at_start))],
        "the start round"
    );

    let joined = witness.serve(&files(
        &list,
        &[member("alpha", 1, ""), member("beta", 1, "")],
    ));
    let after_join = serial_of(&joined);
    assert_ne!(after_join, at_start, "a new member moves the serial");
    live.publish(revision(2, joined));
    pass(60).await;
    assert_eq!(
        notified(secondary.got()),
        [(apex.clone(), Some(after_join))],
        "the round of the member that joined"
    );

    let left = witness.serve(&files(&list, &[member("beta", 1, "")]));
    let after_leave = serial_of(&left);
    assert_ne!(
        after_leave, after_join,
        "a member that leaves moves the serial"
    );
    live.publish(revision(3, left));
    pass(60).await;
    assert_eq!(
        notified(secondary.got()),
        [(apex, Some(after_leave))],
        "the round of the member that left"
    );
}

/// A revision that keeps the serial of a catalog zone sends no round to its list: a change of its
/// `query_from` alone, and a change of the records of a member. The member sends the round of its
/// own serial to its own list, and the catalog adds nothing to it. Control: the next change of the
/// members sends one round. Break: build a catalog past the serial of its row at every revision,
/// and the first revision sends a round.
#[tokio::test(start_paused = true)]
async fn a_revision_that_keeps_the_serial_sends_none() {
    let mut secondary = Secondary::new(true).await;
    let mut own = Secondary::new(true).await;
    let list = notify(secondary.address);
    let own_list = notify(own.address);
    let alpha = |serial| member("alpha", serial, &own_list);
    let mut witness = Witness::default();
    let first = witness.serve(&files(&list, &[alpha(1)]));
    let at_start = serial_of(&first);
    let live = Arc::new(settings::Live::new(revision(1, first)));
    let _task = started(&live);
    pass(60).await;
    assert_eq!(secondary.got().len(), 1, "the start round of the catalog");
    assert_eq!(own.got().len(), 1, "the start round of the member");

    let wider = format!("{list}query_from = [\"127.0.0.0/8\", \"192.0.2.0/24\"]\n");
    let kept = witness.serve(&files(&wider, &[alpha(2)]));
    assert_eq!(
        serial_of(&kept),
        at_start,
        "the records of the catalog are the same"
    );
    live.publish(revision(2, kept));
    pass(200).await;
    assert!(
        secondary.got().is_empty(),
        "the serial of the catalog did not move"
    );
    assert_eq!(
        notified(own.got()),
        [(String::from("alpha.test."), Some(2))],
        "the member sends its own serial to its own list"
    );

    let joined = witness.serve(&files(&wider, &[alpha(2), member("beta", 1, "")]));
    let after_join = serial_of(&joined);
    live.publish(revision(3, joined));
    pass(60).await;
    assert_eq!(
        notified(secondary.got()),
        [(String::from("catalog.invalid."), Some(after_join))],
        "the control: a new member"
    );
    assert!(
        own.got().is_empty(),
        "the serial of the member did not move"
    );
}

/// A catalog zone that is off sends nothing, though a change of its members moves its serial, as
/// the catalog lists its members whatever its `enabled`. The sequence of the serve gate: the
/// catalog serves on, and gets its row. It is turned off with a new member, so its build moves past
/// the row, and no row is written. It is turned on again, and its build moves past the row once
/// more. Control: the start round of its first serial, and the start round of the serial that it
/// serves when it is turned on. Break: leave out the check of `enabled`, and the catalog that is
/// off sends the round of its new serial.
#[tokio::test(start_paused = true)]
async fn a_catalog_that_is_off_sends_none() {
    let mut secondary = Secondary::new(true).await;
    let list = notify(secondary.address);
    let off = format!("{list}enabled = false\n");
    let apex = String::from("catalog.invalid.");
    let mut witness = Witness::default();
    let first = witness.serve(&files(&list, &[member("alpha", 1, "")]));
    let at_start = serial_of(&first);
    let live = Arc::new(settings::Live::new(revision(1, first)));
    let _task = started(&live);
    pass(60).await;
    assert_eq!(
        notified(secondary.got()),
        [(apex.clone(), Some(at_start))],
        "the start round of the catalog that is on"
    );

    let both = [member("alpha", 1, ""), member("beta", 1, "")];
    let joined = witness.serve(&files(&off, &both));
    assert!(!catalog_of(&joined).enabled(), "the catalog is off");
    assert_ne!(
        serial_of(&joined),
        at_start,
        "the new member moves the serial"
    );
    live.publish(revision(2, joined));
    pass(200).await;
    assert!(
        secondary.got().is_empty(),
        "a catalog that is off, after a change of its members"
    );

    let on = witness.serve(&files(&list, &both));
    let turned_on = serial_of(&on);
    assert_ne!(
        turned_on, at_start,
        "the build moves past the row once more"
    );
    live.publish(revision(3, on));
    pass(60).await;
    assert_eq!(
        notified(secondary.got()),
        [(apex, Some(turned_on))],
        "the catalog turned on"
    );
}

/// A catalog zone that writes no `query_from` answers loopback alone, so a target on a private
/// network, which the `query_from` of `[zones]` takes in, gets its NOTIFY with no SOA. A target on
/// loopback gets the SOA. Control: a `query_from` that names the private network gives it the SOA.
/// Break: give a catalog zone with no `query_from` the list of `[zones]`, and the private target
/// gets the SOA.
#[test]
fn a_catalog_with_no_query_from_sends_a_private_target_no_soa() {
    let private: SocketAddr = "10.0.0.53:53".parse().unwrap();
    let local: SocketAddr = "127.0.0.1:5353".parse().unwrap();
    let list = format!("notify = [\"{private}\", \"{local}\"]\n");
    let aim = |target| Aim {
        zone: ZoneId::new("catalog").unwrap(),
        apex: Name::from_text("catalog.invalid.").unwrap(),
        target,
    };
    let snapshot = revision(
        1,
        Witness::default().serve(&files(&list, &[member("alpha", 1, "")])),
    );
    let sending = senders(&snapshot);
    let zones: Vec<_> = sending.iter().map(|sender| sender.zone.as_str()).collect();
    assert_eq!(zones, ["catalog"], "the member names no list");
    assert_eq!(sending[0].targets, vec![private, local]);
    assert!(
        soa_for(&snapshot, &aim(private)).is_none(),
        "loopback alone"
    );
    assert!(soa_for(&snapshot, &aim(local)).is_some());

    let wider = format!("{list}query_from = [\"10.0.0.0/8\", \"127.0.0.0/8\"]\n");
    let snapshot = revision(
        1,
        Witness::default().serve(&files(&wider, &[member("alpha", 1, "")])),
    );
    assert!(soa_for(&snapshot, &aim(private)).is_some(), "the control");
}
