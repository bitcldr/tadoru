//! The tests of the locks of the ports of `testing::free_address`.

use crate::listeners::testing::free_address;
use crate::listeners::testing::free_port::lock;

#[test]
fn a_port_that_another_process_holds_is_never_given() {
    // A lock of a port that this test makes beside the real ones: another open file of the same
    // path conflicts with it, as a second process does.
    let directory = std::env::temp_dir().join(format!("tadoru-port-lock-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    assert!(lock(&directory, 20_000), "the first take of a port holds");
    assert!(
        !lock(&directory, 20_000),
        "a second take of a held port is refused"
    );
    assert!(lock(&directory, 20_001), "another port is not affected");
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn each_address_asked_for_is_a_new_port() {
    let ports: std::collections::BTreeSet<u16> = (0..50).map(|_| free_address().port()).collect();
    assert_eq!(ports.len(), 50);
    assert!(ports.iter().all(|port| (20_000..32_000).contains(port)));
}
