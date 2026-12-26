//! The secondary side of zone transfers over TLS and QUIC through the built binary (RFC 9103): a
//! server S whose secondary zones take their copies from a primary P of this server over
//! `tls://` and `quic://` entries, with mutual TLS by the client identity of S. Each check that lets
//! a zone through has its refusal beside it: a pin of another key and a name that the certificate
//! does not hold load nothing. A store of the identity that does not open at the start opens again
//! by itself, and the zone loads with no revision.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod witness;

#[path = "common/xot.rs"]
mod xot;

#[path = "common/xot_secondary.rs"]
mod xot_secondary;

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::Duration;

use dns_proto::KeyPin;
use xot::{HOST, Primary, lines_with, sent_lines};
use xot_secondary::{Secondary, secondary, wire};

/// How long a zone of S may take to load.
const LOAD: Duration = Duration::from_secs(45);

/// The rules of P that take each client over TLS or QUIC from loopback, and ask each client for a
/// certificate, since a rule names one.
fn anyone_encrypted() -> String {
    format!(
        "[[transfer.allow]]\nclient_certificate = [\"{}\"]\n\n\
         [[transfer.allow]]\nfrom = [\"127.0.0.0/8\"]\nencrypted = true\n",
        KeyPin::new([9; 32])
    )
}

/// The rule of P that takes the client whose key is `pin`, over TLS or QUIC.
fn pinned(pin: &str) -> String {
    format!("[[transfer.allow]]\nclient_certificate = [\"{pin}\"]\n")
}

/// P with `lab.test` at serial 100 and `lab2.test` at serial 200, both under `rules`.
fn primary(rules: &str) -> Primary {
    let dir = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root");
    witness::a_zone_in(dir.path(), "lab-test", "lab.test", rules, 100);
    witness::a_zone_in(dir.path(), "lab2-test", "lab2.test", rules, 200);
    Primary::start_in(dir)
}

/// The entry of P over TLS by the name on its certificate.
fn by_name(primary: &Primary, name: &str) -> String {
    format!("tls://{name}:{} (127.0.0.1)", primary.tls.port())
}

/// The entry of P over QUIC by its address.
fn quic(primary: &Primary) -> String {
    format!("quic://127.0.0.1:{}", primary.quic.port())
}

/// The entry of P over TLS by its address.
fn tls(primary: &Primary) -> String {
    format!("tls://127.0.0.1:{}", primary.tls.port())
}

/// The lines of a zone that pins the key of P and shows the client identity.
fn pins_of(primary: &Primary) -> String {
    format!(
        "primary_pins = [\"{}\"]\nprimary_client_certificate = true\n",
        primary.leaf_pin
    )
}

/// The variable of the trust store of S: the authority of the certificate of P alone.
fn trusting(primary: &Primary) -> [(&'static str, &Path); 1] {
    [("SSL_CERT_FILE", primary.ca_file.as_path())]
}

/// Two nodes of this server take a zone over TLS and a zone over QUIC with mutual TLS. S makes
/// its identity with `POST {}`, and the rule of P names its pin. S trusts P by the name on its
/// certificate over TLS, through a trust store that holds the authority of P alone, and by the pin
/// of P over QUIC. Both copies load, P logs each transfer with its transport and the pin of S as
/// `client_key`, and no transfer over plain TCP. After a restart, S serves both copies. Breaks:
/// the refresh task gets no clients (`tls-unserved`); the clients over an empty store of roots
/// (`tls-certificate` for the zone by name); `clients()` gives new clients (no key shown).
#[test]
fn two_nodes_take_a_zone_over_tls_and_quic_with_mutual_tls() {
    let mut s = Secondary::new();
    s.start(&[]);
    let (status, body) = s.request("POST", "/api/node/transfer-identity", "{}");
    assert!(matches!(status, 200 | 201), "{status}: {body}");
    let pin = s.pin();
    s.stop();
    let p = primary(&pinned(&pin));
    s.zone(
        "lab-test",
        &secondary(
            "lab.test",
            &[by_name(&p, HOST)],
            "primary_client_certificate = true\n",
        ),
    );
    s.zone(
        "lab2-test",
        &secondary("lab2.test", &[quic(&p)], &pins_of(&p)),
    );
    s.start(&trusting(&p));
    s.eventually("both copies", LOAD, |s| {
        s.serial(&wire("lab.test")) == Some(100) && s.serial(&wire("lab2.test")) == Some(200)
    });
    p.eventually("P logs both transfers", |_| {
        let log = p.log();
        sent_lines(&log, "tls") >= 1 && sent_lines(&log, "quic") >= 1
    });
    let log = p.log();
    let keyed = lines_with(
        &log,
        &["sent a zone transfer", &format!("client_key={pin}")],
    );
    assert!(keyed.len() >= 2, "{log}");
    assert_eq!(sent_lines(&log, "tcp"), 0, "a plain transfer: {log}");
    s.stop();
    s.start(&trusting(&p));
    s.eventually("the copies after a restart", LOAD, |s| {
        s.serial(&wire("lab.test")) == Some(100) && s.serial(&wire("lab2.test")) == Some(200)
    });
    s.stop();
}

/// The first revision that names `primary_client_certificate = true` makes the identity with
/// no `POST`, and the first try shows it: P logs the pin that `GET` of S names. Break: no show
/// in `prepare` after `ensure` is caught by the unit test of the binary alone, because the settle job of the
/// publication shows the key too.
#[test]
fn the_first_zone_makes_the_identity_with_no_post() {
    let p = primary(&anyone_encrypted());
    let mut s = Secondary::new();
    s.zone("lab-test", &secondary("lab.test", &[tls(&p)], &pins_of(&p)));
    s.start(&[]);
    s.eventually("the copy", LOAD, |s| {
        s.serial(&wire("lab.test")) == Some(100)
    });
    let pin = s.pin();
    p.eventually("P logs the pin of S", |_| {
        !lines_with(
            &p.log(),
            &["sent a zone transfer", &format!("client_key={pin}")],
        )
        .is_empty()
    });
    s.stop();
}

/// A pin of another key gives `tls-pin`, also by the name that the certificate of P holds, which
/// the chain alone would take. A name that the certificate of P does not hold gives
/// `tls-certificate`, through a trust store that holds the authority of P. Neither loads, and
/// P sends nothing. Control: the test of two nodes loads with the right pin and name.
#[test]
fn a_wrong_pin_and_a_wrong_name_load_nothing() {
    let p = primary(&anyone_encrypted());
    let mut s = Secondary::new();
    s.zone(
        "lab-test",
        &secondary(
            "lab.test",
            &[by_name(&p, HOST)],
            &format!("primary_pins = [\"{}\"]\n", KeyPin::new([7; 32])),
        ),
    );
    s.zone(
        "lab2-test",
        &secondary("lab2.test", &[by_name(&p, "ns9.lab.test")], ""),
    );
    s.start(&trusting(&p));
    s.eventually("both tries", LOAD, |s| {
        s.last_try("lab-test")
            .is_some_and(|detail| detail.contains("tls-pin"))
            && s.last_try("lab2-test")
                .is_some_and(|detail| detail.contains("tls-certificate"))
    });
    assert_eq!(s.serial(&wire("lab.test")), None);
    assert_eq!(s.serial(&wire("lab2.test")), None);
    let log = p.log();
    assert_eq!(
        sent_lines(&log, "tls") + sent_lines(&log, "tcp"),
        0,
        "{log}"
    );
    s.stop();
}

/// An identity that does not read, here a chain of two certificates, keeps the start: the
/// health names it `unreadable`, and the try of the zone fails `tls-no-identity` with no transfer
/// at P.
#[test]
fn an_unreadable_identity_keeps_the_start_and_fails_each_try() {
    let p = primary(&anyone_encrypted());
    let mut s = Secondary::new();
    // The first run makes the identity for a zone that is off, which needs it in force.
    s.zone(
        "lab-test",
        &secondary(
            "lab.test",
            &[tls(&p)],
            &format!("{}enabled = false\n", pins_of(&p)),
        ),
    );
    s.start(&[]);
    s.eventually("the identity", LOAD, |s| s.store().join("current").exists());
    s.stop();
    let serial = std::fs::read_to_string(s.store().join("current")).expect("current");
    let chain = s.store().join(serial.trim()).join("chain.pem");
    let text = std::fs::read_to_string(&chain).expect("the chain");
    std::fs::write(&chain, format!("{text}{text}")).expect("a chain of two");
    s.zone("lab-test", &secondary("lab.test", &[tls(&p)], &pins_of(&p)));
    s.start(&[]);
    s.eventually("the health names it", LOAD, |s| {
        s.health_identity()["state"] == "unreadable"
    });
    s.eventually("a try failed", LOAD, |s| {
        s.last_try("lab-test")
            .is_some_and(|detail| detail.contains("tls-no-identity"))
    });
    assert_eq!(s.serial(&wire("lab.test")), None);
    assert_eq!(
        sent_lines(&p.log(), "tls"),
        0,
        "a transfer with no identity"
    );
    s.stop();
}

/// A store of the identity of a wrong mode at the start: the health names `unopened`, and the
/// first try of the zone, which waits an hour for its retry, fails `tls-no-identity` with no
/// transfer at P. With the mode right again, the server opens the store by itself, the health
/// names nothing, and the zone loads with no revision and no read of the identity. Breaks: no
/// show at the end of a round of the settle job; the job runs one round; the task ignores
/// the wake of the identity; the health names `unreadable` alone.
#[test]
fn a_store_that_does_not_open_at_the_start_opens_again_by_itself() {
    let p = primary(&anyone_encrypted());
    let mut s = Secondary::new();
    // The first run makes the identity for a zone that is off, which needs it in force.
    s.zone(
        "lab-test",
        &secondary(
            "lab.test",
            &[tls(&p)],
            &format!("{}enabled = false\n", pins_of(&p)),
        ),
    );
    s.start(&[]);
    s.eventually("the identity", LOAD, |s| s.store().join("current").exists());
    s.stop();
    std::fs::set_permissions(s.store(), std::fs::Permissions::from_mode(0o755)).expect("0755");
    s.zone(
        "lab-test",
        &secondary(
            "lab.test",
            &[tls(&p)],
            &format!("{}min_retry = 3600\nmax_retry = 7200\n", pins_of(&p)),
        ),
    );
    s.start(&[]);
    s.eventually("the health names the store", LOAD, |s| {
        s.health_identity()["state"] == "unopened"
    });
    s.eventually("a try failed", LOAD, |s| {
        s.last_try("lab-test")
            .is_some_and(|detail| detail.contains("tls-no-identity"))
    });
    assert_eq!(
        sent_lines(&p.log(), "tls"),
        0,
        "a transfer with no identity"
    );
    let revision = witness::revision(s.dir.path());
    std::fs::set_permissions(s.store(), std::fs::Permissions::from_mode(0o700)).expect("0700");
    s.eventually("the copy", LOAD, |s| {
        s.serial(&wire("lab.test")) == Some(100)
    });
    assert!(s.health_identity().is_null(), "{}", s.health_identity());
    assert_eq!(witness::revision(s.dir.path()), revision, "a revision ran");
    s.stop();
}

/// Encrypted zones of a generation in force transfer at the first start of this build. The test
/// commits the generation offline, with the configuration of S, as an earlier build left it: a zone
/// that is on and one that is off. The start keeps the revision in force, the zone that is on loads
/// over TLS, and P sends nothing for the zone that is off.
#[test]
fn encrypted_zones_of_a_generation_in_force_transfer_at_the_first_start() {
    let p = primary(&anyone_encrypted());
    let mut s = Secondary::new();
    s.start(&[]);
    s.stop();
    let decided = |name: &str| config::Decided {
        path: s.dir.path().join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    let files = [
        ("lab-test", secondary("lab.test", &[tls(&p)], &pins_of(&p))),
        (
            "lab2-test",
            secondary(
                "lab2.test",
                &[quic(&p)],
                &format!("{}enabled = false\n", pins_of(&p)),
            ),
        ),
    ]
    .into_iter()
    .map(|(id, text)| config::Payload::CreateFile {
        path: Path::new("zones").join(id).join("zone.toml"),
        content: text,
    })
    .collect();
    let manager = config::ConfigManager::open(&roots).expect("the manager opens");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a time")
        .as_secs();
    manager
        .submit(
            config::Command {
                id: config::CommandId::new("earlier").expect("an id"),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::Batch(files),
            },
            tadoru_core::UnixSeconds::new(i64::try_from(now).expect("a time")),
        )
        .expect("the generation commits");
    drop(manager);
    let revision = witness::revision(s.dir.path());
    s.start(&[]);
    s.eventually("the copy", LOAD, |s| {
        s.serial(&wire("lab.test")) == Some(100)
    });
    assert_eq!(
        witness::revision(s.dir.path()),
        revision,
        "the start made a revision"
    );
    assert_eq!(s.serial(&wire("lab2.test")), None);
    let log = p.log();
    assert_eq!(sent_lines(&log, "quic"), 0, "the zone that is off: {log}");
    s.stop();
}
