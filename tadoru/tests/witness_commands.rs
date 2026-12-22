//! The commands of `tadoru zone witness` through the built binary. A lost witness stops every zone.
//! A `raise` lifts one apex, and `accept` the rest, after which a start moves nothing. Each command
//! refuses while the server runs, the actor of an audited command is the uid of the process, and an
//! `accept` that leaves a zone out exits 1.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod witness;

use witness::*;

/// The two zones beside `lab.test` in these tests, by their directory and their name.
#[cfg(debug_assertions)]
const OTHERS: [(&str, &str); 2] = [("one-test", "one.test"), ("two-test", "two.test")];

/// `name` as it goes on the wire.
#[cfg(debug_assertions)]
fn wire(name: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    for label in name.split('.') {
        wire.push(u8::try_from(label.len()).expect("a short label"));
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    wire
}

/// A data directory with `lab.test` and the [`OTHERS`], each at serial 7.
#[cfg(debug_assertions)]
fn three_zones() -> tempfile::TempDir {
    let dir = a_zone_at(7);
    for (id, name) in OTHERS {
        a_zone_in(dir.path(), id, name, "", 7);
    }
    dir
}

/// The SOA answer of each of the [`OTHERS`].
#[cfg(debug_assertions)]
fn others(listen: &str) -> Vec<(u8, Option<u32>)> {
    OTHERS
        .iter()
        .map(|(_, name)| soa_of(listen, &wire(name)))
        .collect()
}

/// Whether `serial` is ahead of `past` in serial arithmetic (RFC 1982).
#[cfg(debug_assertions)]
fn ahead(serial: u32, past: u32) -> bool {
    (1..1 << 31).contains(&serial.wrapping_sub(past))
}

/// After the part of the witness is dropped, a start stops every zone. A `raise` of `lab.test`
/// lifts that apex alone: the next start serves it past the raise, and the others still answer
/// SERVFAIL. `accept` lifts the rest, and the start after it serves each zone. The control: a
/// further start moves nothing, and keeps the rows and the revision. Break: an `accept` that also
/// rewrites a served row, and the serial of `lab.test` goes back.
#[cfg(debug_assertions)]
#[test]
fn a_raise_lifts_one_apex_and_accept_lifts_the_rest() {
    let dir = three_zones();
    let (server, listen) = started(dir.path(), 1);
    assert_eq!(soa(&listen), (0, Some(7)), "{}", logged(dir.path(), 1));
    assert_eq!(others(&listen), [(0, Some(7)); 2]);
    stop(server);

    state::testing::witness_dropped(&dir.path().join("state")).expect("the witness goes");
    let (server, _) = started_on(dir.path(), 2, Some(&listen));
    assert_eq!(soa(&listen).0, 2, "SERVFAIL: {}", logged(dir.path(), 2));
    assert_eq!(others(&listen), [(2, None); 2], "{}", logged(dir.path(), 2));
    stop(server);

    let raised = command(dir.path(), &["zone", "witness", "raise", "lab.test", "10"]);
    assert!(raised.status.success(), "{}", said(&raised));
    let (server, _) = started_on(dir.path(), 3, Some(&listen));
    let (code, lab) = soa(&listen);
    let lab = lab.expect("lab.test serves");
    assert!(
        code == 0 && ahead(lab, 10),
        "{lab}: {}",
        logged(dir.path(), 3)
    );
    assert_eq!(others(&listen), [(2, None); 2], "{}", logged(dir.path(), 3));
    stop(server);

    let accepted = command(dir.path(), &["zone", "witness", "accept"]);
    assert!(accepted.status.success(), "{}", said(&accepted));
    for (_, name) in OTHERS {
        assert!(
            said(&accepted).contains(&format!("{name}.: ")),
            "{}",
            said(&accepted)
        );
    }
    assert!(
        !said(&accepted).contains("lab.test.: "),
        "{}",
        said(&accepted)
    );
    let (server, _) = started_on(dir.path(), 4, Some(&listen));
    assert_eq!(soa(&listen), (0, Some(lab)), "{}", logged(dir.path(), 4));
    assert_eq!(
        others(&listen),
        [(0, Some(7)); 2],
        "{}",
        logged(dir.path(), 4)
    );
    stop(server);

    let (rows, pointer) = (listed(dir.path()), revision(dir.path()));
    let (server, _) = started_on(dir.path(), 5, Some(&listen));
    assert_eq!(soa(&listen), (0, Some(lab)), "{}", logged(dir.path(), 5));
    assert_eq!(others(&listen), [(0, Some(7)); 2]);
    stop(server);
    assert_eq!(
        listed(dir.path()),
        rows,
        "the start after accept moved a row"
    );
    assert_eq!(revision(dir.path()), pointer);
}

/// Each command of the witness, and `settle-freeze`, as words of the command line.
const EACH: [&[&str]; 5] = [
    &["zone", "witness", "list"],
    &["zone", "witness", "accept"],
    &[
        "zone",
        "witness",
        "raise",
        "other.test",
        "40",
        "--max-expire",
        "3600",
    ],
    &["zone", "witness", "reset", "lab.test"],
    &[
        "zone",
        "journal",
        "settle-freeze",
        "lab-test",
        "--not-frozen",
    ],
];

/// While the server runs, each command refuses with the way out, and changes no row: once the
/// server stopped, `list` shows no row of `other.test`. The control: the same `raise` with the
/// server stopped lands. Break: a command that does not take the lock of the state root.
#[test]
fn each_command_refuses_while_the_server_runs() {
    let dir = a_zone_at(7);
    let (server, _) = started(dir.path(), 1);
    for words in EACH {
        let refused = command(dir.path(), words);
        assert!(!refused.status.success(), "{words:?}: {}", said(&refused));
        assert!(
            said(&refused).contains("Stop the server, run this again"),
            "{words:?}: {}",
            said(&refused)
        );
    }
    stop(server);
    assert!(!listed(dir.path()).contains("other.test"));
    let raised = command(dir.path(), EACH[2]);
    assert!(raised.status.success(), "{}", said(&raised));
    assert!(listed(dir.path()).contains("other.test"));
}

/// The command id that the last line of an audited command names.
fn landed(output: &std::process::Output) -> [u8; 16] {
    let text = String::from_utf8_lossy(&output.stdout);
    let hex = text
        .lines()
        .rev()
        .find_map(|line| line.split_once(" landed as command "))
        .map(|(_, hex)| hex.trim().to_owned())
        .unwrap_or_else(|| panic!("no command landed: {}", said(output)));
    let mut id = [0u8; 16];
    for (at, octet) in id.iter_mut().enumerate() {
        *octet = u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).expect("hex");
    }
    id
}

/// The audit row of a `raise` names the real uid of the process, and no name that the environment
/// sets: `USER` and `LOGNAME` say another name here. The control: the audit row is found by the id
/// that the command printed. Break: take the actor from `$USER`.
#[test]
fn the_audit_row_names_the_uid_of_the_process() {
    let dir = a_zone_at(7);
    let (server, _) = started(dir.path(), 1);
    stop(server);
    let raised = std::process::Command::new(BINARY)
        .args(EACH[2])
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(dir.path().join("run"))
        .env("USER", "somebody-else")
        .env("LOGNAME", "somebody-else")
        .output()
        .expect("the command runs");
    assert!(raised.status.success(), "{}", said(&raised));
    let control =
        state::state_file::testing::control(&dir.path().join("state")).expect("the ledger opens");
    let audit = control
        .witness_command(landed(&raised))
        .expect("the ledger reads")
        .expect("the audit row of the raise");
    assert_eq!(
        audit.actor,
        format!("uid:{}", rustix::process::getuid().as_raw())
    );
}

/// Fence the row of `name` in the witness of `dir`, with the server stopped, as a merge of two
/// histories leaves it. With `other`, the row names other records at its serial than its zone.
#[cfg(debug_assertions)]
fn fenced(dir: &std::path::Path, name: &str, other: bool) {
    let store = state::testing::witness(&dir.join("state")).expect("the witness opens");
    let mut row = store
        .read_all()
        .expect("the rows read")
        .rows
        .into_iter()
        .find(|row| row.apex == wire(name))
        .expect("the row of the zone");
    row.state = state::WitnessState::Fenced;
    if other {
        row.digest = Some([9; 32]);
    }
    store.write_row_as_is(&row).expect("the row is written");
}

/// `accept` over a fenced row that names other records at the serial that its zone serves leaves
/// that zone out with its reason, writes the other one, and exits 1. The control: with only the
/// other zone fenced, it exits 0. Break: exit 0 where a zone is left out.
#[cfg(debug_assertions)]
#[test]
fn an_accept_that_leaves_a_zone_out_exits_1() {
    for left_out in [true, false] {
        let dir = a_zone_at(7);
        a_zone_in(dir.path(), "one-test", "one.test", "", 7);
        let (server, _) = started(dir.path(), 1);
        stop(server);
        fenced(dir.path(), "one.test", false);
        if left_out {
            fenced(dir.path(), "lab.test", true);
        }
        let accepted = command(dir.path(), &["zone", "witness", "accept"]);
        let rows = listed(dir.path());
        assert!(
            rows.lines()
                .any(|line| line.starts_with("one.test.: ") && line.contains(", served,")),
            "{rows}"
        );
        match left_out {
            true => {
                assert_eq!(accepted.status.code(), Some(1), "{}", said(&accepted));
                assert!(
                    said(&accepted).contains("zone lab-test is left out: "),
                    "{}",
                    said(&accepted)
                );
                assert!(
                    rows.lines()
                        .any(|line| line.starts_with("lab.test.: ") && line.contains(", fenced,")),
                    "{rows}"
                );
            }
            false => assert_eq!(accepted.status.code(), Some(0), "{}", said(&accepted)),
        }
    }
}
