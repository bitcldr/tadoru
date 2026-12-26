//! The task that renews signatures, in the binary: a zone that no command signs is signed all the
//! same.

use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::Path;
use std::time::Duration;

use dns_proto::{Name, RData, Rcode, RecordType};

use crate::server::{Over, Root, Whole};

pub const META: &str = "name = \"example.test\"\nkind = \"primary\"\n\n[signing]\nenabled = true\n";
pub const RECORDS: &str =
    "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n";

/// Give the state root `state` a key file of `example.test`.
pub fn put_key(state: &Path) {
    let apex = Name::from_text("example.test").expect("a name");
    let (octets, _) = config::key_file_for_tests(&apex);
    let zone = state.join("secrets/dnssec/example-test");
    let mut directories = std::fs::DirBuilder::new();
    directories.recursive(true).mode(0o700);
    directories
        .create(&zone)
        .expect("the directory of the key file");
    let path = zone.join("keys.toml");
    std::fs::write(&path, octets).expect("the key file");
    let mode = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(path, mode).expect("the mode of the key file");
}

/// The serial that `server` serves for `example.test`, where the zone is signed: the answer holds
/// its key. `None` where it is not within 10 seconds.
pub fn signed_serial(server: &Whole<'_>) -> Option<u32> {
    (0..200).find_map(|_| {
        let keys = server.ask(Over::Udp, "example.test", RecordType::DNSKEY);
        if keys.rcode() != Rcode::NOERROR || keys.answers.len() != 1 {
            std::thread::sleep(Duration::from_millis(50));
            return None;
        }
        let soa = server.ask(Over::Udp, "example.test", RecordType::SOA);
        soa.answers.iter().find_map(|record| match &record.rdata {
            RData::Soa(soa) => Some(soa.serial.value()),
            _ => None,
        })
    })
}

/// The zone waits for its signature at the start, and the task gives it one. The stop of the server
/// ends the task. After a restart the same version serves again: the clock refuses then, because no
/// file says that it is synchronized, so nothing can sign the zone another time.
/// Breaks: the binary does not start the task. The task does not look before the first wake. The
/// start serves the zone without the version that it keeps.
#[test]
fn a_zone_that_waits_for_its_signature_gets_one() {
    let witness = tempfile::NamedTempFile::new().expect("a file");
    let line = format!("clock_synchronized_file = {:?}\n", witness.path());
    let files = [
        ("zones/example-test/zone.toml", META),
        ("zones/example-test/records.zone", RECORDS),
    ];
    let mut root = Root::new(&line, &files);
    root.variable("TADORU_TEST_SIGNING", String::from("1"));
    put_key(&root.state());
    let server = root.start();
    let first = signed_serial(&server).expect("the first version");
    server.stop();
    witness.close().expect("the clock is not synchronized now");
    let server = root.start();
    assert_eq!(signed_serial(&server), Some(first));
    server.stop();
}
