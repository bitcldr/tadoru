//! The way out that the commands of the witness give a secondary whose primaries are encrypted: the
//! read of the serial over the transport that the zone names, and never a plain `dig soa`. The
//! transport comes from the validated revision, so a read of the settings that fails changes
//! nothing of it.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use std::net::SocketAddr;

use super::commands::stopped;
use super::copies::*;
use super::*;
use crate::command::copies::CopyTransfer;
use crate::command::witness::command::secondaries::{PrimaryRead, raise_way};

/// The primary `example.test`, and the secondary `copy.test` over TLS from 192.0.2.53 with no
/// copy, started at `NOW + 100` with the witness seeded.
fn encrypted() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, _live) = serving();
    drop(manager);
    let writer = ConfigManager::open(&roots_of(&dir)).unwrap();
    writer.recover(UnixSeconds::new(NOW)).unwrap();
    generation(
        &writer,
        "secondary",
        copy_meta(&["tls://192.0.2.53"]),
        NOW + 10,
    );
    drop(writer);
    let (manager, live) = start(&dir, NOW + 100);
    (dir, manager, live)
}

/// Assert that `words` give the read over TLS, and no plain query.
fn read_over_tls(words: &str) {
    assert!(
        words.contains("read over DNS over TLS from tls://192.0.2.53, as the zone takes its copy"),
        "{words}"
    );
    assert!(
        words.contains("`tadoru dig --server 'tls://192.0.2.53 (192.0.2.53)' copy.test. SOA`"),
        "{words}"
    );
    assert!(
        words.contains("so ask no primary of it over plain DNS"),
        "{words}"
    );
    assert!(!words.contains("dig soa"), "{words}");
}

/// After a lost witness, `accept` leaves out an encrypted secondary with no copy, and names the read
/// over TLS. Break: a plain read.
#[test]
fn accept_names_the_read_over_tls() {
    let (dir, manager, _live) = encrypted();
    drop(manager);
    state::testing::witness_dropped(&state_root(&dir)).unwrap();
    let (manager, _live) = start(&dir, NOW + 300);
    drop(manager);
    let accepted = stopped(&dir)
        .witness()
        .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 400))
        .unwrap();
    let why = accepted
        .left_out
        .iter()
        .find(|(id, _)| id == &copy_id())
        .map(|(_, why)| why.clone())
        .expect("copy-test is left out");
    read_over_tls(&why);
}

/// After a lost witness, `reset` of an encrypted secondary deletes its copy and prints the raise
/// with the read over TLS. Break: a plain read.
#[test]
fn reset_names_the_read_over_tls() {
    let (dir, manager, _live) = encrypted();
    let from: SocketAddr = "192.0.2.53:853".parse().unwrap();
    let load = load_from(
        &manager,
        copy_of(5, ""),
        from,
        CopyTransfer::Whole,
        NOW + 200,
    );
    manager
        .zones()
        .load_copy(load, UnixSeconds::new(NOW + 200))
        .unwrap();
    drop(manager);
    state::testing::witness_dropped(&state_root(&dir)).unwrap();
    let (manager, _live) = start(&dir, NOW + 300);
    drop(manager);
    let done = stopped(&dir)
        .witness()
        .reset_witness("copy.test", "uid:1000", UnixSeconds::new(NOW + 400))
        .unwrap();
    read_over_tls(&done.lines().join("\n"));
}

/// A reset where the record of the running revision is gone from the ledger: the files of the
/// revision still read, so the zone reads as encrypted, while the revision with its journals, and
/// so the settings of the zone, do not read. With no row and no copy, the reset refuses with the
/// raise, which names the read over TLS from the validated revision. Break: the transport from the
/// settings alone, which are then missing and give a plain read.
#[test]
fn a_reset_with_no_record_of_the_revision_names_the_read_over_tls() {
    let (dir, manager, _live) = encrypted();
    drop(manager);
    state::testing::witness_dropped(&state_root(&dir)).unwrap();
    let (manager, live) = start(&dir, NOW + 300);
    let revision = i64::try_from(live.revision().value()).unwrap();
    drop(manager);
    let cleared = rusqlite::Connection::open(state_root(&dir).join("state.sqlite"))
        .unwrap()
        .execute(
            "UPDATE commands SET generation = NULL WHERE revision = ?1",
            [revision],
        )
        .unwrap();
    assert_eq!(cleared, 1);
    match stopped(&dir).witness().reset_witness(
        "copy.test",
        "uid:1000",
        UnixSeconds::new(NOW + 400),
    ) {
        Err(WitnessCommandError::Refused(words)) => read_over_tls(&words),
        other => panic!(
            "not a refusal with the raise: {:?}",
            other.map(|done| done.lines())
        ),
    }
}

/// The read of an encrypted zone comes from the revision where the settings did not read, and a
/// plain zone with no settings names no address. Each form and transport has its words, and pins
/// name a client that checks them. Breaks: the transport from the settings alone; the address
/// form without its list for `tadoru dig`.
#[test]
fn the_read_follows_the_revision_and_each_form() {
    let encrypted_of = |primaries: &str, lines: &str| {
        let text = format!(
            "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [{primaries}]\n{lines}"
        );
        let raw: settings::raw::Zone = toml::from_str(&text).unwrap();
        let meta = settings::zones::validate_meta(&raw, std::path::Path::new("zone.toml")).unwrap();
        let settings::zones::ZoneKind::Secondary(secondary) = meta.kind() else {
            panic!("a secondary");
        };
        secondary.channel().encrypted().unwrap().clone()
    };
    let named = encrypted_of("\"tls://ns1.copy.test (192.0.2.53)\"", "");
    let words = raise_way("copy.test.", &PrimaryRead::of(Some(&named), None));
    assert!(
        words.contains("`tadoru dig --server 'tls://ns1.copy.test (192.0.2.53)' copy.test. SOA`"),
        "{words}"
    );
    let quic = encrypted_of("\"quic://[2001:db8::53]:8853\"", "");
    let words = raise_way("copy.test.", &PrimaryRead::of(Some(&quic), None));
    assert!(
        words.contains("read over DNS over QUIC from quic://[2001:db8::53]:8853"),
        "{words}"
    );
    assert!(
        words.contains(
            "`tadoru dig --server 'quic://[2001:db8::53]:8853 (2001:db8::53)' copy.test. SOA`"
        ),
        "{words}"
    );
    let pins = format!("primary_pins = [\"{}\"]\n", dns_proto::KeyPin::new([1; 32]));
    let pinned = encrypted_of("\"tls://192.0.2.53\"", &pins);
    let words = raise_way("copy.test.", &PrimaryRead::of(Some(&pinned), None));
    assert!(
        words.contains("Use a client that checks a pin of primary_pins"),
        "{words}"
    );
    let plain = raise_way("copy.test.", &PrimaryRead::of(None, None));
    assert!(plain.contains("`dig soa @<primary> copy.test.`"), "{plain}");
}
