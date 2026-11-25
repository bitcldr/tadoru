//! A loopback address for a test that must name its port before the server binds it.
//!
//! A test that writes a listen address into a snapshot cannot bind port 0 and read the port
//! back, because the snapshot is built first and later revisions name the same address again. So
//! the port comes from here, and no other test run takes it while this process holds it.
//!
//! Each port has a lock file under the temporary folder. A process takes a port by holding an
//! exclusive lock on its file until the process ends, so two processes of two runs never take
//! one port, and a port of a process that died is free at once. The lock holds across processes
//! and is not a bind: a program outside the tests can still hold a port, so a port is also tried
//! over TCP and UDP at the time of the take.

use std::fs::{File, OpenOptions, TryLockError};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

/// The first port that a test takes. The ports run below the ranges that Linux (from 32768) and
/// macOS (from 49152) lend out by default to a socket that asks for any port.
const FIRST: u32 = 20_000;

/// How many ports from `FIRST` a test can take.
const COUNT: u32 = 12_000;

/// The locks of this process, held to its end.
static HELD: Mutex<Vec<File>> = Mutex::new(Vec::new());

/// The next step of this process in the walk over the ports.
static NEXT: AtomicU32 = AtomicU32::new(0);

/// The folder of the lock files, one for all the runs of one machine.
fn folder() -> PathBuf {
    std::env::temp_dir().join("tadoru-test-ports")
}

/// Take the lock of `port` for this process: false where another process holds it. A folder or a
/// file that cannot be used stops the test at once with the path and the error, because every
/// port would fail the same way.
fn lock(directory: &std::path::Path, port: u32) -> bool {
    let path = directory.join(port.to_string());
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .unwrap_or_else(|error| {
            panic!("the lock file {} cannot be opened: {error}", path.display())
        });
    match file.try_lock() {
        Ok(()) => {
            HELD.lock().unwrap().push(file);
            true
        }
        Err(TryLockError::WouldBlock) => false,
        Err(TryLockError::Error(error)) => {
            panic!("the lock file {} cannot be locked: {error}", path.display())
        }
    }
}

/// A loopback address that no other test run takes while this process lives, and that is free over
/// TCP and UDP now, because a listener binds both.
pub(crate) fn free_address() -> SocketAddr {
    let directory = folder();
    std::fs::create_dir_all(&directory).expect("the folder of the port locks");
    // Each process starts at a place of its own, so two runs seldom reach for the same lock.
    let start = std::process::id().wrapping_mul(2_654_435_761) % COUNT;
    for _ in 0..COUNT {
        let step = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = FIRST + (start + step) % COUNT;
        if !lock(&directory, port) {
            continue;
        }
        let address = SocketAddr::from(([127, 0, 0, 1], u16::try_from(port).unwrap()));
        if std::net::TcpListener::bind(address).is_ok()
            && std::net::UdpSocket::bind(address).is_ok()
        {
            return address;
        }
    }
    panic!(
        "no port from {FIRST} to {} is free over TCP and UDP",
        FIRST + COUNT - 1
    );
}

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
