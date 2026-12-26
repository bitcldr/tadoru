//! The room of the whole set for the zones that a save signs: what counts, and before which step.

use signer::{KeyFile, KeyMode, KeyRole, NewKeyAlgorithm, RolloverState, StoredKey};

use super::rounds::create;
use super::*;

const NEW: &str = "zones/new-test/zone.toml";

/// The octets of a key file of `example.test` in the middle of a rollover, where two keys sign.
fn two_keys() -> Vec<u8> {
    let made =
        |state| StoredKey::generate(NewKeyAlgorithm::EcdsaP256Sha256, KeyRole::Csk, state).unwrap();
    let keys = vec![made(RolloverState::Active), made(RolloverState::Incoming)];
    let apex = dns_proto::Name::from_text(APEX).unwrap();
    let algorithm = NewKeyAlgorithm::EcdsaP256Sha256.into();
    let file = KeyFile::new(1, &apex, algorithm, KeyMode::Csk, keys).unwrap();
    let held = tempfile::NamedTempFile::new().unwrap();
    file.write_to(held.as_file()).unwrap();
    std::fs::read(held.path()).unwrap()
}

/// Leave room for `records` in the whole set.
fn leave(server: &Server, records: usize) {
    let reserve = server.live.record_reserve();
    reserve.set(zone::MAX_SET_RECORDS - records);
}

fn refused(server: &Server, name: &str, payload: Payload) {
    let looks = server.looks();
    let refused = server.save(name, payload).unwrap_err();
    assert!(refused.to_string().contains("no room"), "{name}: {refused}");
    assert_eq!(server.looks(), looks, "{name}: no signature is made");
}

/// The records of `example.test` with `hosts` more names, and another address at each serial.
fn grown(serial: u32, hosts: usize) -> Payload {
    let mut records = records_at(APEX, serial, u8::try_from(serial).unwrap());
    for host in 0..hosts {
        records.push_str(&format!("h{host} IN A 192.0.2.7\n"));
    }
    replace(RECORDS, &records)
}

/// Two zones that fit one by one and not together are refused together, before the first look at
/// the clock. At the last record that fits, both are signed.
/// Breaks: each zone is asked alone. The size is asked after the versions.
#[test]
fn the_zones_of_a_save_share_the_room() {
    let plain = "name = \"new.test\"\nkind = \"primary\"\n";
    let with = |policies: [bool; 2]| {
        let meta = replace(META, &signed_for(14));
        let other = replace(NEW, &format!("{plain}[signing]\nenabled = true\n"));
        let both = policies.into_iter().zip([meta, other]);
        Payload::Batch(
            both.filter_map(|(is_signed, one)| is_signed.then_some(one))
                .collect(),
        )
    };
    let start = || {
        let disk = Disk::new();
        disk.keys
            .put(&ZoneId::new("new-test").unwrap(), &key("new.test").0);
        let server = disk.start(T0);
        let files = vec![
            create(NEW, plain),
            create("zones/new-test/records.zone", &records_at("new.test", 1, 5)),
        ];
        server.save("new", Payload::Batch(files)).unwrap();
        (disk, server)
    };
    let (_disk, server) = start();
    server.save("both", with([true, true])).unwrap();
    let all = server.spent();

    for alone in [[true, false], [false, true]] {
        let (_disk, server) = start();
        leave(&server, all - 1);
        refused(&server, "both", with([true, true]));
        server.save("alone", with(alone)).unwrap();
        assert!(server.spent() < all);
    }
    let (_disk, server) = start();
    leave(&server, all);
    server.save("both", with([true, true])).unwrap();
    assert_eq!(server.spent(), all);
}

/// A node that is full, with no room for a rollover, takes an edit of a record, a deletion of
/// records, and the delete of an unsigned zone. An edit that adds a record is refused.
/// Break: the peak of a rollover counts in the place of the keys of now.
#[test]
fn a_full_node_takes_each_edit_that_does_not_grow_it() {
    let disk = Disk::new();
    let server = disk.start(T0);
    let first = Payload::Batch(vec![replace(META, &signed_for(14)), grown(2, 2)]);
    server.save("policy", first).unwrap();
    leave(&server, server.spent());
    let octets = disk.keys.octets(&id()).unwrap();
    let apex = dns_proto::Name::from_text(APEX).unwrap();
    let keys = KeyFile::read_from(&apex, &mut &octets[..]).unwrap();
    let set = server.live.snapshot().zones.clone();
    let past = set.rollover_room(|zone| {
        let policy = zone.overrides().signing()?;
        Some((keys.shape(), policy.denial()))
    });
    assert!(matches!(&past[..], [(own, _)] if *own == id()), "{past:?}");
    // A look gives the same count from the keys that the zone serves.
    let mut seen = crate::command::SeenVersions::default();
    let looked =
        (server.manager.zones().signing()).renewals(&mut seen, system_time(T0.cast_signed()));
    let rollover = looked.iter().find_map(|renewal| renewal.rollover);
    assert_eq!(rollover, Some((past[0].1, zone::MAX_SET_RECORDS)));

    let before = server.serves().unwrap();
    server.save("edit", grown(3, 2)).unwrap();
    refused(&server, "grown", grown(4, 3));
    let edited = server.serves().unwrap();
    assert!(edited > before);
    server.save("smaller", grown(5, 1)).unwrap();
    assert!(server.serves().unwrap() > edited);
    leave(&server, server.spent());
    let lab = Payload::Batch(vec![
        Payload::DeleteFile {
            path: "zones/lab-test/zone.toml".into(),
        },
        Payload::DeleteFile {
            path: "zones/lab-test/records.zone".into(),
        },
    ]);
    server.save("delete", lab).unwrap();
}

/// While two keys sign, an edit counts the signatures of both, and both sign the new version.
/// Break: the shape comes from the policy, which knows one key.
#[test]
fn an_edit_counts_the_signatures_of_two_keys() {
    let disk = Disk::new();
    disk.keys.put(&id(), &two_keys());
    let server = disk.start(T0);
    let first = Payload::Batch(vec![replace(META, &signed_for(14)), grown(2, 1)]);
    server.save("policy", first).unwrap();
    let small = server.spent();
    // The name has its record, its NSEC and two signatures for each of the two.
    leave(&server, small + 5);
    refused(&server, "past", grown(3, 2));
    leave(&server, small + 6);
    server.save("fits", grown(4, 2)).unwrap();
    assert_eq!(server.spent(), small + 6);
}
