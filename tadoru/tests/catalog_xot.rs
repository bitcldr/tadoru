//! A secondary catalog zone over TLS through the built binary: a node S copies a catalog zone of a
//! node P over a pinned `tls://` primary, with mutual TLS by the client identity of S, and the
//! members that the catalog lists come over TLS too, through `[member]`. No octet that S sends
//! shows a zone in clear, and nothing reaches the port of UDP beside the relay. A restart of S
//! takes a whole transfer of the catalog at once, and no member changes.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod witness;

#[path = "common/xot.rs"]
mod xot;

#[path = "common/xot_secondary.rs"]
mod xot_secondary;

use std::time::Duration;

use xot::{Primary, lines_with, sent_lines};
use xot_secondary::{Secondary, TcpRelay, Trap, command_at, shows, wire};

/// How long the catalog and its members may take to load on S.
const LOAD: Duration = Duration::from_secs(60);

/// The catalog zone of P, and its two members.
const CATALOG: &str = "cat.example";
const ONE: &str = "one.partner.example";
const TWO: &str = "two.partner.example";

/// The rule of P that takes the client whose key is `pin`, over TLS or QUIC.
fn pinned(pin: &str) -> String {
    format!("[[transfer.allow]]\nclient_certificate = [\"{pin}\"]\n")
}

/// P with the catalog zone `catalog` and the two members of it, each under `rules`.
fn primary(rules: &str) -> Primary {
    let dir = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root");
    for (id, apex) in [("one", ONE), ("two", TWO)] {
        witness::a_zone_in(
            dir.path(),
            id,
            apex,
            &format!("catalog = \"catalog\"\n{rules}"),
            100,
        );
    }
    let catalog = dir.path().join("config/zones/catalog");
    std::fs::create_dir_all(&catalog).expect("the catalog directory");
    std::fs::write(
        catalog.join("zone.toml"),
        format!("name = \"{CATALOG}\"\nkind = \"catalog\"\n{rules}"),
    )
    .expect("zone.toml of the catalog");
    Primary::start_in(dir)
}

/// The `zone.toml` of the secondary catalog zone of S over `entry` with the pin of P, which shows
/// the identity of S on its own list and in `[member]`.
fn consumer(entry: &str, primary: &Primary) -> String {
    let keys = format!(
        "primaries = [\"{entry}\"]\nprimary_pins = [\"{}\"]\nprimary_client_certificate = true\n",
        primary.leaf_pin
    );
    format!(
        "name = \"{CATALOG}\"\nkind = \"secondary_catalog\"\n{keys}\
         member_names = [\"partner.example\"]\n[member]\n{keys}"
    )
}

/// The headers of the copies on the disk of S, each the text of its file to the first line that is
/// not a comment.
fn headers(s: &Secondary) -> Vec<String> {
    let Ok(zones) = std::fs::read_dir(s.state().join("zones")) else {
        return Vec::new();
    };
    zones
        .filter_map(|zone| {
            let path = zone.ok()?.path().join("secondary.zone");
            let text = std::fs::read_to_string(path).ok()?;
            Some(
                text.lines()
                    .take_while(|line| line.starts_with(';'))
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
        })
        .collect()
}

/// The transfers of the catalog that P logged.
fn catalog_transfers(p: &Primary) -> usize {
    lines_with(
        &p.log(),
        &["sent a zone transfer", &format!("apex={CATALOG}.")],
    )
    .len()
}

/// S copies the catalog of P over pinned TLS, shows its identity, and makes both members, which
/// load over TLS from `[member]`. The header of each copy names TLS, P logs each transfer over TLS
/// with the pin of S as `client_key` and none over TCP, the relay sees no name of a zone in clear,
/// and the trap of UDP sees nothing. After a restart, P logs one more transfer of the catalog at
/// once, and the members stay. Breaks: the catalog's own list refused, the flag of a table that no
/// reader of the identity counts, and a start that does not make the catalog due at once.
#[test]
fn a_catalog_over_tls_brings_its_members_over_tls() {
    let mut s = Secondary::new();
    s.start(&[]);
    let (status, body) = s.request("POST", "/api/node/transfer-identity", "{}");
    assert!(matches!(status, 200 | 201), "{status}: {body}");
    let pin = s.pin();
    s.stop();
    let p = primary(&pinned(&pin));
    let relay = TcpRelay::start(p.tls, None);
    let trap = Trap::udp(relay.port);
    let entry = format!("tls://127.0.0.1:{}", relay.port);
    s.zone("catalog", &consumer(&entry, &p));
    s.start(&[]);
    s.eventually("the members", LOAD, |s| {
        s.serial(&wire(ONE)) == Some(100) && s.serial(&wire(TWO)) == Some(100)
    });
    s.eventually("three copies over TLS", LOAD, |s| {
        let headers = headers(s);
        headers.len() == 3 && headers.iter().all(|header| header.contains(";over=tls"))
    });
    p.eventually("P logs the three transfers", |_| {
        sent_lines(&p.log(), "tls") >= 3
    });
    let log = p.log();
    let keyed = lines_with(
        &log,
        &["sent a zone transfer", &format!("client_key={pin}")],
    );
    assert!(keyed.len() >= 3, "{log}");
    assert_eq!(sent_lines(&log, "tcp"), 0, "a plain transfer: {log}");
    let sent = relay.sent();
    for apex in [CATALOG, ONE, TWO] {
        assert!(!shows(&sent, apex), "{apex} in clear");
    }
    assert!(!trap.sprung(), "a datagram reached the port of the relay");
    let before = catalog_transfers(&p);
    s.stop();
    s.start(&[]);
    p.eventually("the transfer of the catalog at the start", |_| {
        catalog_transfers(&p) > before
    });
    s.eventually("the members after a restart", LOAD, |s| {
        s.serial(&wire(ONE)) == Some(100) && s.serial(&wire(TWO)) == Some(100)
    });
    assert_eq!(headers(&s).len(), 3, "a member changed");
    assert_eq!(sent_lines(&p.log(), "tcp"), 0, "a plain transfer");
    s.stop();
}

/// The `zone.toml` of a secondary catalog zone of S that is on, whose own primary over plain DNS
/// answers nothing, so it makes no member, and whose `[member]` alone shows the client identity.
fn table_only() -> String {
    format!(
        "name = \"{CATALOG}\"\nkind = \"secondary_catalog\"\nprimaries = [\"127.0.0.1:9\"]\n\
         member_names = [\"partner.example\"]\nmin_retry = 3600\nmax_retry = 3600\n[member]\n\
         primaries = [\"tls://127.0.0.1:9\"]\nprimary_pins = [\"{}\"]\n\
         primary_client_certificate = true\n",
        dns_proto::KeyPin::new([9; 32])
    )
}

/// The identity of S is in force, and the health names no problem of it.
fn made(s: &Secondary) -> bool {
    s.store().join("current").exists() && s.health_identity().is_null()
}

/// A start of S over an empty store of the identity, with an enabled catalog whose `[member]`
/// alone shows the identity and no member, makes the identity, and the health names nothing. A
/// backup with a passphrase, restored over an empty state root with no passphrase, leaves the
/// sealed identity out, and the next start makes a new one. Break: `needing_identity` that skips
/// the tables.
#[test]
fn a_flagged_table_with_no_member_makes_the_identity_at_a_start_and_after_a_restore() {
    let mut s = Secondary::new();
    s.zone("catalog", &table_only());
    assert!(!s.store().exists(), "a store before the first start");
    s.start(&[]);
    s.eventually("the identity of the first start", LOAD, made);
    let first = s.pin();
    let archive = s.dir.path().join("backup.tar.gz");
    let archive_path = archive.to_str().expect("a path");
    let passphrase = s.dir.path().join("passphrase");
    std::fs::write(&passphrase, "a passphrase of the test\n").expect("the passphrase file");
    let words = [
        "backup",
        "--output",
        archive_path,
        "--passphrase-file",
        passphrase.to_str().expect("a path"),
    ];
    let (ok, said) = command_at(s.dir.path(), &words);
    assert!(ok, "the backup was refused: {said}");
    s.stop();
    let _ = std::fs::remove_file(s.dir.path().join("run/api.sock"));
    std::fs::remove_dir_all(s.state()).expect("the state root goes");
    std::fs::remove_dir_all(s.dir.path().join("config")).expect("the config root goes");
    let (ok, said) = command_at(s.dir.path(), &["restore", archive_path, "--yes"]);
    assert!(ok, "the restore was refused: {said}");
    assert!(
        !s.store().join("current").exists(),
        "the restore brought the identity back"
    );
    s.start(&[]);
    s.eventually("the identity after the restore", LOAD, made);
    assert_ne!(s.pin(), first, "the identity of before");
    s.stop();
}

/// S makes the identity at its first start for an enabled catalog whose `[member]` alone shows it,
/// with no member. Then S stops, the store of the identity alone is cleared, and S starts again
/// with the same revision: the start makes a new identity, and the health names nothing. Break:
/// `needing_identity` that skips the tables.
#[test]
fn a_flagged_table_with_no_member_makes_the_identity_at_a_restart() {
    let mut s = Secondary::new();
    s.zone("catalog", &table_only());
    s.start(&[]);
    s.eventually("the identity of the first start", LOAD, made);
    let first = s.pin();
    let revision = witness::revision(s.dir.path());
    s.stop();
    std::fs::remove_dir_all(s.store()).expect("the store of the identity goes");
    s.start(&[]);
    s.eventually("the identity after the restart", LOAD, made);
    assert_ne!(s.pin(), first, "the identity of before");
    assert_eq!(witness::revision(s.dir.path()), revision, "a revision ran");
    s.stop();
}
