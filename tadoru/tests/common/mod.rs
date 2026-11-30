//! What the tests that run the built binary share. A directory with a `mod.rs`, so cargo builds no
//! test target of its own from it.

use std::fs::{File, OpenOptions};
use std::net::{TcpListener, UdpSocket};
use std::sync::Mutex;

/// The leases of the ports that this process took, held until it ends.
static LEASES: Mutex<Vec<File>> = Mutex::new(Vec::new());

/// A port for a server to listen on, leased to this process until it ends, and free over UDP and
/// TCP when it was leased.
///
/// The ports are from 10000 to 19999. That is below the ports that the kernel gives a socket bound
/// to port 0 (`ip_local_port_range`, from 32768 by default), so no such socket takes one. It is also
/// below the ports from 20000 that the tests of `crates/front/src/listeners.rs` take. A port that the
/// kernel lent to a socket bound to port 0, and that the test then let go, could go to another test
/// before the server bound it. The server ended on "Address already in use", and the test failed as
/// a timeout, one run in 25 of `cache_snapshot` beside the other test binaries.
///
/// The lease is an exclusive lock on a file named after the port, under the temporary directory.
/// Another test process, of this checkout or of another one, finds the lock held and takes the
/// next port, and so does another thread of this process, because each lease opens the file anew.
/// The system lets the locks go when the process ends, however it ends. Review found that ports
/// that each process picked from an offset of its own still overlapped between processes.
pub fn port() -> u16 {
    let dir = std::env::temp_dir().join("tadoru-test-ports");
    std::fs::create_dir_all(&dir).expect("the directory of the port leases");
    // A start that differs per process, so that processes seldom try the same ports first.
    let start = u16::try_from(std::process::id() % 10_000).unwrap_or(0);
    for step in 0..10_000 {
        let candidate = 10_000 + (start + step) % 10_000;
        let lease = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(candidate.to_string()))
            .expect("a port lease file");
        if lease.try_lock().is_err() {
            continue;
        }
        if UdpSocket::bind(("127.0.0.1", candidate)).is_ok()
            && TcpListener::bind(("127.0.0.1", candidate)).is_ok()
        {
            LEASES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(lease);
            return candidate;
        }
    }
    panic!("no port between 10000 and 19999 is free and unleased");
}
