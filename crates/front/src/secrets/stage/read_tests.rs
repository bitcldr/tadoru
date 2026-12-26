//! Which passwords each read of a PKCS #12 file tries, by the stage of the book.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tadoru_core::{CommandId, Secret};

use super::Staging;
use super::tests::{Node, book_with, staged_book};
use crate::certificates::{Password, Tries, tries_for};
use crate::secrets::Book;

/// What a read tries, by its words: `stage`, `in place`, `both` or `refused`.
fn tried(book: &Book, path: &str, command: Option<&str>) -> &'static str {
    let command = command.map(|id| CommandId::new(id).unwrap());
    match tries_for(book, Path::new(path), command.as_ref()) {
        Tries::One(Password::Set(value)) if value.expose() == "other" => "stage",
        Tries::One(_) => "in place",
        Tries::StageThen(..) => "both",
        Tries::Pinned(..) => "pinned",
        Tries::NotDurable => "refused",
    }
}
/// Each row of the table of reads. O1 and O2, the save and the recovery of the command of the
/// stage, try the stage alone. Once that command is in force, a read of its file tries both. While
/// a promote is not durable, a read of another file is refused, and one of its own file takes the
/// password in place. Every other read takes the password in place. Break: in `tries_for`, try the
/// password in place first for O1, or let every revision go on while promoting.
#[test]
fn each_read_takes_its_passwords() {
    let book = staged_book("/srv/b.p12", "pair", None);
    assert_eq!(tried(&book, "/srv/b.p12", Some("pair")), "stage");
    assert_eq!(tried(&book, "/srv/other.p12", Some("pair")), "stage");
    assert_eq!(tried(&book, "/srv/b.p12", Some("another")), "in place");
    assert_eq!(tried(&book, "/srv/b.p12", None), "in place");
    let activated = staged_book("/srv/b.p12", "pair", Some(5));
    assert_eq!(tried(&activated, "/srv/b.p12", None), "both");
    assert_eq!(tried(&activated, "/srv/b.p12", Some("another")), "both");
    assert_eq!(tried(&activated, "/srv/a.p12", None), "in place");
    let promoting = book_with(
        Some("placed"),
        Staging::Promoting {
            path: PathBuf::from("/srv/b.p12"),
            unlinked_unsynced: false,
        },
    );
    assert_eq!(tried(&promoting, "/srv/a.p12", None), "refused");
    assert_eq!(tried(&promoting, "/srv/b.p12", None), "in place");
    assert_eq!(
        tried(
            &book_with(Some("secret"), Staging::None),
            "/srv/b.p12",
            None
        ),
        "in place"
    );
}

/// O1 refuses a file at the path of the stage that opens with the password in place alone, so the
/// revision of a pair is proven to open with the new password. A read of both runs on one opened
/// file. Break: fall back to the password in place in the O1 arm of `tries_for`, or open the file
/// again for the second try.
#[test]
fn the_save_of_the_pair_reads_with_the_stage_alone_and_once() {
    let node = Node::new();
    let old = node.p12("p256.p12");
    let new = node.p12("p256-other.p12");
    let book = staged_book(new.to_str().unwrap(), "pair", None);
    let pair = CommandId::new("pair").unwrap();
    let seen = |path: &Path, book: &Book, command: Option<&CommandId>| {
        crate::certificates::see_source(
            crate::certificates::Source::Pkcs12(path),
            book,
            command,
            None,
        )
        .loaded
    };
    assert!(seen(&new, &book, Some(&pair)).is_ok());
    let refused = seen(&old, &book, Some(&pair)).unwrap_err();
    assert!(refused.by_password(), "{refused}");
    assert!(
        seen(&old, &book, None).is_ok(),
        "the password in place opens it"
    );

    let activated = staged_book(old.to_str().unwrap(), "pair", Some(3));
    let opens = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&opens);
    let _hook = crate::certificates::tests::on_open(move |_| {
        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    });
    assert!(
        seen(&old, &activated, None).is_ok(),
        "the second try opens it"
    );
    assert_eq!(opens.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// An unreadable stage is offered to no read: every read takes the password in place. Break: read
/// an unreadable stage as a stage in `Staging::of`.
#[test]
fn an_unreadable_stage_is_offered_to_no_read() {
    let node = Node::new();
    let record = node.record("pair", Path::new("/srv/b.p12"));
    node.files
        .write_stage(&record, &Secret::new("other"))
        .unwrap();
    let record_path = node.node().join(".tls_pkcs12_password.pair");
    std::fs::write(&record_path, vec![b'0'; 9_001]).unwrap();
    let staging = Staging::of(&node.files.look_stage().found);
    assert!(matches!(staging, Staging::Unreadable(_)));
    let book = book_with(Some("secret"), staging);
    assert!(matches!(
        tries_for(&book, Path::new("/srv/b.p12"), Some(&record.command)),
        Tries::One(Password::Set(value)) if value.expose() == "secret"
    ));
}
