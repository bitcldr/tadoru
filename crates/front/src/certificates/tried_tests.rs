//! Two passwords on one read of a PKCS #12 file: one open for both, the owner and the mode as a
//! restore places the file, and each kind of try.

use std::path::Path;

use super::*;
use crate::certificates::testing::{fixture, placed};
use tadoru_core::{Secret, SecretFault};

fn set(value: &str) -> Held {
    Held::Set {
        value: Secret::new(value),
        changed_at: None,
    }
}

/// One open of the file serves both passwords, as the probe of each open of a source counts.
/// Break: open the file once per password, and the count is 2.
#[test]
fn both_passwords_take_one_open_of_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = placed(dir.path(), "server.p12", &fixture("p256.p12"), 0o600);
    let opens = std::rc::Rc::new(std::cell::Cell::new(0));
    let counted = std::rc::Rc::clone(&opens);
    let _hook = crate::certificates::tests::on_open(move |_| counted.set(counted.get() + 1));
    let read = pkcs12_tried(&path, None, [&set("secret"), &set("other")]);
    assert_eq!(
        read,
        FileRead::Read {
            tries: [Tried::Accepted, Tried::Refused]
        }
    );
    assert_eq!(opens.get(), 1);
}

/// With the mode of a placement, a file of mode 0644 is judged as the restore leaves it, at 0600,
/// and reads. Without it, the mode of the file now refuses it. Break: ignore `placed`, and the
/// first read is `Unread(Mode)`.
#[test]
fn a_placed_file_is_judged_with_the_mode_of_the_placement() {
    let dir = tempfile::tempdir().unwrap();
    let path = placed(dir.path(), "server.p12", &fixture("p256.p12"), 0o644);
    let passwords = [&set("secret"), &set("other")];
    assert_eq!(
        pkcs12_tried(&path, Some(0o600), passwords),
        FileRead::Read {
            tries: [Tried::Accepted, Tried::Refused]
        }
    );
    assert_eq!(
        pkcs12_tried(&path, None, passwords),
        FileRead::Unread(FileFault::Mode)
    );
}

/// Each kind: a password that opens, one that the MAC refuses, a file that is no PKCS #12 file, a
/// password that does not read, no file, and a directory. A file whose MAC opens with `secret` and
/// that holds no key is `Malformed` for `secret` and
/// `Refused` for another password. An unset password is the empty one. Break: map `Refused` to
/// `Malformed`, and the second password of the first case is `Malformed`.
#[test]
fn each_kind_of_try_and_of_read() {
    let dir = tempfile::tempdir().unwrap();
    let good = placed(dir.path(), "good.p12", &fixture("p256.p12"), 0o600);
    let bytes = placed(dir.path(), "bytes.p12", b"no PKCS #12 file", 0o600);
    let empty = placed(dir.path(), "empty.p12", &fixture("p256-empty.p12"), 0o600);
    let unreadable = Held::Unreadable(SecretFault::WrongMode);
    let cases: [(&Path, [&Held; 2], FileRead); 6] = [
        (
            &good,
            [&set("secret"), &set("other")],
            FileRead::Read {
                tries: [Tried::Accepted, Tried::Refused],
            },
        ),
        (
            &bytes,
            [&set("secret"), &Held::Unset],
            FileRead::Read {
                tries: [Tried::Malformed, Tried::Malformed],
            },
        ),
        (
            &good,
            [&unreadable, &set("secret")],
            FileRead::Read {
                tries: [Tried::NotTried, Tried::Accepted],
            },
        ),
        (
            &empty,
            [&Held::Unset, &set("secret")],
            FileRead::Read {
                tries: [Tried::Accepted, Tried::Refused],
            },
        ),
        (
            &dir.path().join("missing.p12"),
            [&Held::Unset, &Held::Unset],
            FileRead::Absent,
        ),
        (
            dir.path(),
            [&Held::Unset, &Held::Unset],
            FileRead::Unread(FileFault::NotAFile),
        ),
    ];
    for (path, passwords, expected) in cases {
        assert_eq!(pkcs12_tried(path, None, passwords), expected, "{path:?}");
    }

    let made = tempfile::tempdir().unwrap();
    std::fs::write(made.path().join("c.pem"), fixture("p256.crt")).unwrap();
    let output = std::process::Command::new("openssl")
        .args(["pkcs12", "-export", "-nokeys", "-in", "c.pem"])
        .args(["-passout", "pass:secret", "-out", "x.p12"])
        .current_dir(made.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let broken = placed(
        dir.path(),
        "broken.p12",
        &std::fs::read(made.path().join("x.p12")).unwrap(),
        0o600,
    );
    assert_eq!(
        pkcs12_tried(&broken, None, [&set("secret"), &set("other")]),
        FileRead::Read {
            tries: [Tried::Malformed, Tried::Refused]
        }
    );
}
