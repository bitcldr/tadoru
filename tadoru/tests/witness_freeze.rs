//! The freeze state of a zone through the built binary (task 16c of
//! `12-zone-replication/01-serial-witness.md`, ADR-309, ADR-315). A remake of a damaged journal
//! cannot read what it replaced, so the next start stops the zone with `freeze-uncertain`, and
//! `tadoru zone journal settle-freeze --not-frozen` with the server stopped lets the start after it
//! serve the zone.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod witness;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use witness::*;

/// The rule of `zone.toml` that lets 127.0.0.1 add an A record below `lab.test`.
const UPDATES: &str =
    "[[update.allow]]\nfrom = [\"127.0.0.1\"]\nnames = [\"*.lab.test\"]\ntypes = [\"A\"]\n";

/// Send an update that adds `a.lab.test A 192.0.2.<last>` over TCP, and give the code of the
/// answer.
fn update(listen: &str, last: u8) -> u8 {
    let mut message = vec![0x51, 0x52, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    message.extend_from_slice(APEX);
    message.extend_from_slice(&[0, 6, 0, 1]);
    message.extend_from_slice(b"\x01a");
    message.extend_from_slice(APEX);
    message.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last]);
    let mut stream = TcpStream::connect(listen).expect("the server takes a connection");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let length = u16::try_from(message.len()).expect("a short message");
    stream
        .write_all(&length.to_be_bytes())
        .expect("the length goes out");
    stream.write_all(&message).expect("the update goes out");
    let mut prefix = [0u8; 2];
    stream
        .read_exact(&mut prefix)
        .expect("an answer comes back");
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut answer).expect("the whole answer");
    assert_eq!(answer[..2], [0x51, 0x52], "the answer of the update");
    answer[3] & 0x0f
}

/// Whether `serial` is ahead of `past` in serial arithmetic (RFC 1982).
fn ahead(serial: u32, past: u32) -> bool {
    (1..1 << 31).contains(&serial.wrapping_sub(past))
}

/// The words of the line of a remake that could not read the journal that it replaced.
const NOT_CERTAIN: &str = "the freeze state of zone lab-test is not certain";

/// Task 16c. An update makes the journal of `lab.test` and serves serial 2. With the server
/// stopped, the last octet of the journal is damaged, and `zone journal remake` says that the
/// freeze state of the zone is not certain and names `settle-freeze`. The next start answers
/// SERVFAIL and logs `freeze-uncertain`. `settle-freeze --not-frozen` with the server stopped, and
/// the start after it serves the zone ahead of 2. The control: a remake of a zone that had no
/// journal reads all that it replaced, prints no such line, and the next start serves at once.
/// Break: a remake that records `read` over a damaged journal, and the start serves with no
/// statement.
#[test]
fn a_remake_over_a_damaged_journal_stops_its_zone_until_a_statement() {
    for damaged in [true, false] {
        let dir = tempfile::tempdir().expect("a temporary directory");
        std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root can be made");
        a_zone_in(dir.path(), "lab-test", "lab.test", UPDATES, 1);
        let (server, listen) = started(dir.path(), 1);
        if damaged {
            assert_eq!(update(&listen, 9), 0, "{}", logged(dir.path(), 1));
            assert_eq!(soa(&listen), (0, Some(2)));
        }
        stop(server);
        let journal = dir.path().join("state/zones/lab-test/updates.jnl");
        if damaged {
            let mut bytes = std::fs::read(&journal).expect("the journal of the update");
            *bytes.last_mut().expect("a frame") ^= 1;
            std::fs::write(&journal, &bytes).expect("the journal can be written");
        }

        let remade = command(dir.path(), &["zone", "journal", "remake", "lab-test"]);
        assert!(remade.status.success(), "{}", said(&remade));
        assert_eq!(
            said(&remade).contains(NOT_CERTAIN),
            damaged,
            "{}",
            said(&remade)
        );
        let (server, _) = started_on(dir.path(), 2, Some(&listen));
        let (code, serial) = soa(&listen);
        stop(server);
        if !damaged {
            assert_eq!((code, serial), (0, Some(1)), "{}", logged(dir.path(), 2));
            continue;
        }
        assert!(
            said(&remade).contains("`tadoru zone journal settle-freeze lab-test --not-frozen`"),
            "{}",
            said(&remade)
        );
        assert_eq!(code, 2, "SERVFAIL: {}", logged(dir.path(), 2));
        assert!(
            logged(dir.path(), 2).contains("freeze-uncertain"),
            "{}",
            logged(dir.path(), 2)
        );

        let stated = command(
            dir.path(),
            &[
                "zone",
                "journal",
                "settle-freeze",
                "lab-test",
                "--not-frozen",
            ],
        );
        assert!(stated.status.success(), "{}", said(&stated));
        let (server, _) = started_on(dir.path(), 3, Some(&listen));
        let (code, serial) = soa(&listen);
        stop(server);
        let serial = serial.expect("a serial");
        assert!(
            code == 0 && ahead(serial, 2),
            "{serial}: {}",
            logged(dir.path(), 3)
        );
    }
}
