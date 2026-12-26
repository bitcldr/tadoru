//! Which prepared version goes with the command that made it, and which one stays.

use std::path::PathBuf;

use dns_proto::{
    Algorithm, Class, Dnskey, DnskeyFlags, Name, RData, Record, RecordType, Rrsig, Serial, Ttl,
};
use zone::Zone;
use zone::signed_file::{Base, Denial, Encoded, Header, Made, Policy};

use super::*;

fn id() -> ZoneId {
    ZoneId::new("corp").unwrap()
}

fn command() -> CommandId {
    CommandId::new("own").unwrap()
}

fn small() -> Zone {
    let text = "$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n";
    Zone::read(id(), Name::from_text("corp.test").unwrap(), text).unwrap()
}

/// A signed version of `zone` at `serial`, whose signatures verify against nothing.
fn encoded(zone: &Zone, serial: u32) -> Encoded {
    let apex = zone.apex().clone();
    let mut soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .unwrap()
        .clone();
    let RData::Soa(fields) = &mut soa.rdata else {
        panic!("no SOA");
    };
    fields.serial = Serial::new(serial);
    let key = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![1; 64],
    );
    let tag = key.key_tag();
    let signature = Rrsig::new(
        RecordType::SOA,
        Algorithm::ECDSAP256SHA256,
        2,
        300,
        2_000_000_000,
        1_900_000_000,
        tag,
        apex.clone(),
        vec![2; 64],
    );
    let record = |ttl, rdata| Record::new(apex.clone(), Class::IN, Ttl::new(ttl).unwrap(), rdata);
    let mut overlay = vec![
        record(3_600, RData::Dnskey(key)),
        record(300, RData::Rrsig(signature)),
    ];
    overlay.extend(zone::fixtures::signed_chain(zone, tag, 2));
    Encoded::of(&zone.clone().with_signed(soa, overlay).unwrap()).unwrap()
}

/// Prepare a signed version of `zone` at `serial`, which `change` made with the key file `key`.
pub(in crate::command::signing) fn prepare_version(
    state_root: &Path,
    zone: &Zone,
    serial: u32,
    key: [u8; 32],
    change: Change,
) -> Header {
    prepare_on(state_root, zone, serial, key, (Base::NoRow, change))
}

/// [`prepare_version`] on the row `base`.
pub(in crate::command::signing) fn prepare_on(
    state_root: &Path,
    zone: &Zone,
    serial: u32,
    key: [u8; 32],
    (base, change): (Base, Change),
) -> Header {
    let made = Made {
        key,
        policy: Policy {
            algorithm: Algorithm::ECDSAP256SHA256,
            split_keys: false,
            denial: Denial::Nsec,
            signature_days: 30,
        },
        base,
        change,
    };
    let encoded = encoded(zone, serial);
    zone_store::signed_zones::prepare(state_root, zone.id(), &encoded, &made).unwrap()
}

thread_local! {
    /// The zone whose prepared version does not read on this thread.
    pub(in crate::command::signing) static UNREAD: std::cell::RefCell<Option<ZoneId>> =
        const { std::cell::RefCell::new(None) };
    /// How many of the next deletes on this thread end with a directory that did not sync.
    pub(in crate::command::signing) static UNSYNCED: std::cell::Cell<u32> =
        const { std::cell::Cell::new(0) };
}

fn no_disk(path: PathBuf) -> SignedUnread {
    let source = std::io::Error::from_raw_os_error(5);
    SignedUnread::Place(PlaceError::Io { path, source })
}

/// The error of a read of the prepared version of `id`, where a test asked for one.
pub(in crate::command::signing) fn unread(id: &ZoneId) -> Option<SignedUnread> {
    let is_unread = UNREAD.with(|zone| zone.borrow().as_ref() == Some(id));
    is_unread.then(|| no_disk(PathBuf::from(id.as_str())))
}

/// Delete the prepared version of `id` and give the error of the sync after it, where a test asked
/// for one.
pub(in crate::command::signing) fn unsynced(
    state_root: &Path,
    id: &ZoneId,
) -> Option<SignedUnread> {
    let left = UNSYNCED.get();
    if left == 0 {
        return None;
    }
    UNSYNCED.set(left - 1);
    let directory = state_root.join(crate::ZONES_DIR).join(id.as_str());
    let _ = std::fs::remove_file(directory.join(Which::Next.name()));
    Some(no_disk(directory))
}

/// A state root with a prepared version that `change` made, and the path of the version.
fn prepared(change: Change) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    prepare_version(dir.path(), &small(), 6, [3; 32], change);
    let path = dir.path().join("zones/corp/signed.next");
    assert!(path.is_file());
    (dir, path)
}

fn decision(command: &str) -> Change {
    Change::Decision {
        command: String::from(command),
    }
}

/// The version of the command goes, and a second call, which finds nothing, works too.
#[test]
fn the_version_of_the_command_goes() {
    let (dir, path) = prepared(decision("own"));
    for _ in 0..2 {
        let done = discard_own(dir.path(), &id(), &command()).unwrap();
        assert_eq!(done, Prepared::Gone);
        assert!(!path.exists());
    }
    let nothing = tempfile::tempdir().unwrap();
    let done = discard_own(nothing.path(), &id(), &command()).unwrap();
    assert_eq!(done, Prepared::Gone);
}

/// A version of another command, or one that no decision made, stays with its octets. Break: the
/// delete with no look at the command, or one that takes each decision.
#[test]
fn the_version_of_another_change_stays() {
    for change in [decision("own-2"), decision("other"), Change::Renewal] {
        let (dir, path) = prepared(change.clone());
        let before = std::fs::read(&path).unwrap();
        let done = discard_own(dir.path(), &id(), &command()).unwrap();
        assert!(matches!(done, Prepared::Stays(_)), "{change:?}: {done:?}");
        assert_eq!(std::fs::read(&path).unwrap(), before, "{change:?}");
    }
}

/// A file with a head that does not read, and a link, do not say whose they are, so they stay and
/// the end goes on. Break: take a damaged file as one of the command, or as a read that failed.
#[test]
fn what_does_not_say_whose_it_is_stays() {
    let (dir, path) = prepared(decision("own"));
    let mut octets = std::fs::read(&path).unwrap();
    octets[0] ^= 1;
    std::fs::write(&path, &octets).unwrap();
    let done = discard_own(dir.path(), &id(), &command()).unwrap();
    assert!(matches!(done, Prepared::Stays(_)), "{done:?}");
    assert_eq!(std::fs::read(&path).unwrap(), octets);

    let aside = dir.path().join("aside");
    std::fs::rename(&path, &aside).unwrap();
    std::os::unix::fs::symlink(&aside, &path).unwrap();
    let done = discard_own(dir.path(), &id(), &command()).unwrap();
    assert!(matches!(done, Prepared::Stays(_)), "{done:?}");
    assert!(path.is_symlink() && aside.is_file());
}

/// A place that does not give the file proves nothing, so the caller asks again. Break: a failed
/// look counts as a file that is gone.
#[test]
fn a_look_that_failed_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("zones")).unwrap();
    std::fs::write(dir.path().join("zones/corp"), "").unwrap();
    discard_own(dir.path(), &id(), &command()).unwrap_err();
}
