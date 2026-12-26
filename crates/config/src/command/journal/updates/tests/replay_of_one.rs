//! The warnings of the replay of one zone (`replay_one`), each with its level and its exact
//! target, and the exits of that replay that no other test reaches.

use super::*;

/// The target of the warnings of the replay of one zone: the module that logs them today.
const TARGET: &str = "config::command::journal::updates";

/// One event as a subscriber sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Event {
    level: tracing::Level,
    target: String,
    message: String,
    /// The other fields, each as `name=value`.
    fields: Vec<String>,
}

/// The events that `run` logs on this thread, at every level.
fn events(run: impl FnOnce()) -> Vec<Event> {
    use tracing_subscriber::layer::SubscriberExt;

    #[derive(Clone, Default)]
    struct Kept(Arc<std::sync::Mutex<Vec<Event>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Kept {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            #[derive(Default)]
            struct Fields {
                message: String,
                fields: Vec<String>,
            }
            impl tracing::field::Visit for Fields {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        self.message = format!("{value:?}");
                    } else {
                        self.fields.push(format!("{}={value:?}", field.name()));
                    }
                }
            }
            let mut fields = Fields::default();
            event.record(&mut fields);
            let metadata = event.metadata();
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(Event {
                    level: *metadata.level(),
                    target: metadata.target().to_string(),
                    message: fields.message,
                    fields: fields.fields,
                });
        }
    }

    // A second dispatcher alive for the whole test binary, so a callsite that another test
    // thread meets first still reads as wanted here (`crate::testing::capture` says why).
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let subscriber = tracing_subscriber::registry().with(kept.clone());
    tracing::subscriber::with_default(subscriber, run);
    kept.0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// The one event of `events` with `message`: a warning of [`TARGET`] about `example-test`,
/// whose other fields are named `fields`.
fn one_warning(events: &[Event], message: &str, fields: &[&str]) {
    let found: Vec<&Event> = events
        .iter()
        .filter(|event| event.message == message)
        .collect();
    assert_eq!(found.len(), 1, "{message}: {events:?}");
    let event = found[0];
    assert_eq!(event.level, tracing::Level::WARN, "{event:?}");
    assert_eq!(event.target, TARGET, "{event:?}");
    let names: Vec<&str> = event
        .fields
        .iter()
        .map(|field| field.split('=').next().unwrap())
        .collect();
    assert_eq!(names, fields, "{event:?}");
    assert_eq!(event.fields[0], "zone=example-test", "{event:?}");
}

/// A ledger that cannot give the chain of a zone whose file holds its journal is a warning, and
/// the zone keeps the rules without an anchor. Here the journal is past its end, and those rules
/// stop it as a failure.
#[cfg(debug_assertions)]
#[test]
fn a_chain_that_the_ledger_cannot_give_is_a_warning() {
    let (dir, first) = marked();
    let manager = stopped(&dir);
    manager
        .control
        .lock_for_tests()
        .execute_batch(&format!(
            "UPDATE journal_highest SET sequence = 9 WHERE journal = x'{}';
             DROP TABLE journal_links",
            first
                .iter()
                .map(|octet| format!("{octet:02x}"))
                .collect::<String>()
        ))
        .unwrap();
    let mut reading = None;
    let events = events(|| reading = Some(reading_of(&manager)));
    assert!(
        matches!(reading, Some(Err(Stop::Failed(_)))),
        "the links are unread"
    );
    one_warning(
        &events,
        "the ledger cannot give the chain of the zone",
        &["zone", "error"],
    );
}

/// A ledger that cannot say which commands wait is a warning, and reads as one where a command
/// waits. A journal lost past its end is a stop for the journal all the same.
#[cfg(debug_assertions)]
#[test]
fn waiting_commands_that_the_ledger_cannot_name_are_a_warning() {
    let (dir, first) = marked();
    let manager = stopped(&dir);
    manager
        .control
        .record_without_revision(
            &id("u0"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(260),
        )
        .unwrap();
    let ledger = manager.control.lock_for_tests();
    ledger
        .execute(
            "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
            [first.as_slice()],
        )
        .unwrap();
    ledger.execute_batch("DROP TABLE command_zones").unwrap();
    drop(ledger);
    let mut reading = None;
    let events = events(|| reading = Some(reading_of(&manager)));
    assert!(
        matches!(reading, Some(Err(Stop::Journal(_)))),
        "lost past its end"
    );
    one_warning(
        &events,
        "the ledger cannot say which commands wait",
        &["zone", "error"],
    );
}

/// A header cut short of a journal that the ledger does not record in place is moved aside at
/// the start, with a warning.
#[test]
fn a_header_cut_short_moved_aside_is_a_warning() {
    let short = |zones: &std::path::Path, header: &Header, _: &[u8]| {
        let mut bytes = Vec::new();
        header.write(&mut bytes);
        let directory = zones.join(header.zone.as_str());
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(FILE), &bytes[..20]).unwrap();
    };
    let (dir, _, _ledger) = remade(false, short);
    let manager = stopped(&dir);
    let mut reading = None;
    let events = events(|| reading = Some(reading_of(&manager)));
    let reading = reading.unwrap().unwrap();
    assert_eq!(reading.cut, Some("a header cut short, moved aside"));
    one_warning(
        &events,
        "a header cut short of a journal not in place, moved aside",
        &["zone"],
    );
}

/// A ledger that cannot give the first revision of a journal that no revision marks is a
/// warning, and the zone stops as a failure.
#[cfg(debug_assertions)]
#[test]
fn a_first_revision_that_the_ledger_cannot_give_is_a_warning() {
    let (dir, manager, _live) = serving();
    hand_made_journal(&dir);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let manager = stopped(&dir);
    manager
        .control
        .lock_for_tests()
        .execute(
            "ALTER TABLE journal_first_revision RENAME TO journal_first_revision_gone",
            [],
        )
        .unwrap();
    let mut reading = None;
    let events = events(|| reading = Some(reading_of(&manager)));
    match reading {
        Some(Err(Stop::Failed(reason))) => assert_eq!(
            reason,
            "the ledger cannot say whether the journal was made while this revision was served"
        ),
        _ => panic!("the first revision is unread"),
    }
    one_warning(
        &events,
        "the ledger cannot give a first revision",
        &["zone", "error"],
    );
}

/// Make `directory` read-only and give whether that holds: a user that the mode does not stop,
/// such as root, can still write in it, and then the mode is put back.
#[cfg(unix)]
fn read_only(directory: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o555)).unwrap();
    let probe = directory.join("probe");
    if std::fs::write(&probe, b"").is_ok() {
        std::fs::remove_file(probe).unwrap();
        writable_again(directory);
        return false;
    }
    true
}

#[cfg(unix)]
fn writable_again(directory: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A header cut short of a journal not in place, under an anchor, that cannot be moved aside
/// stops the zone as a failure, and the file stays.
#[cfg(unix)]
#[test]
fn a_header_cut_short_under_an_anchor_that_cannot_be_moved_aside_fails() {
    let short = |zones: &std::path::Path, header: &Header, _: &[u8]| {
        let mut bytes = Vec::new();
        header.write(&mut bytes);
        let directory = zones.join(header.zone.as_str());
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(FILE), &bytes[..20]).unwrap();
    };
    let (dir, _, _ledger) = remade(false, short);
    let directory = journal(&dir).parent().unwrap().to_path_buf();
    let manager = stopped(&dir);
    if !read_only(&directory) {
        return;
    }
    let reading = reading_of(&manager);
    writable_again(&directory);
    match reading {
        Err(Stop::Failed(reason)) => assert!(
            reason.starts_with("a header cut short cannot be moved aside: "),
            "{reason}"
        ),
        other => panic!("{:?}", other.err()),
    }
    assert!(journal(&dir).exists(), "the file stays");
}

/// A header cut short that nothing names, and that cannot be moved aside, stops the zone as a
/// failure, and the file stays.
#[cfg(unix)]
#[test]
fn a_header_cut_short_that_nothing_names_and_cannot_be_moved_aside_fails() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let path = journal(&dir);
    let directory = path.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(&path, b"TADORUJ1").unwrap();
    let manager = stopped(&dir);
    if !read_only(&directory) {
        return;
    }
    let reading = reading_of(&manager);
    writable_again(&directory);
    match reading {
        Err(Stop::Failed(reason)) => assert!(
            reason.starts_with("a header cut short cannot be moved aside: "),
            "{reason}"
        ),
        other => panic!("{:?}", other.err()),
    }
    assert_eq!(std::fs::read(&path).unwrap(), b"TADORUJ1");
}

/// A listed journal that cannot be read stops the zone, and the stop says that nothing is proven of
/// the journal. Break: it is a stop for a journal that is wrong.
#[cfg(unix)]
#[test]
fn a_listed_journal_that_cannot_be_read_stops_the_zone() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    // The records of a dynamic zone, edited by hand, so the revision lists the zone.
    crate::command::hand_edit::uncheck_hand_edits();
    with_records(&manager, "host IN A 192.0.2.80\n");
    drop(manager);
    let path = journal(&dir);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&path).is_ok() {
        // A user that the mode does not stop, such as root, cannot run this test.
        return;
    }
    let reading = reading_of(&stopped(&dir));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    match reading {
        Err(Stop::Unread(reason)) => assert!(
            reason.starts_with("the journal cannot be read: "),
            "{reason}"
        ),
        other => panic!("{:?}", other.err()),
    }
}

/// A listed journal whose row the ledger cannot read stops the zone as a failure, at the check
/// of its base.
#[cfg(debug_assertions)]
#[test]
fn a_listed_journal_whose_row_is_unread_fails() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    // The records of a dynamic zone, edited by hand, so the revision lists the zone.
    crate::command::hand_edit::uncheck_hand_edits();
    with_records(&manager, "host IN A 192.0.2.80\n");
    drop(manager);
    let manager = stopped(&dir);
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TABLE journals")
        .unwrap();
    let mut reading = None;
    let events = events(|| reading = Some(reading_of(&manager)));
    match reading {
        Some(Err(Stop::Failed(reason))) => {
            assert!(reason.contains("no such table: journals"), "{reason}");
        }
        _ => panic!("the row is unread"),
    }
    one_warning(
        &events,
        "the ledger cannot give the chain of the zone",
        &["zone", "error"],
    );
}

/// A journal that no revision marks or lists, whose row the ledger cannot read, stops the zone
/// as a failure, at the check of its base.
#[cfg(debug_assertions)]
#[test]
fn an_unplaced_journal_whose_row_is_unread_fails() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let manager = stopped(&dir);
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TABLE journals")
        .unwrap();
    let mut reading = None;
    let events = events(|| reading = Some(reading_of(&manager)));
    match reading {
        Some(Err(Stop::Failed(reason))) => {
            assert!(reason.contains("no such table: journals"), "{reason}");
        }
        _ => panic!("the row is unread"),
    }
    one_warning(
        &events,
        "the ledger cannot give the chain of the zone",
        &["zone", "error"],
    );
}

/// Each way that a journal at its place did not read, with the stop that it gives: only what stands
/// there in its stead is proven. Break: a read with no memory for the file is damage.
#[test]
fn only_what_stands_in_place_of_a_journal_is_proven() {
    use zone_store::journal::held::Unread;
    let at = || std::path::PathBuf::from("updates.jnl");
    let source = std::io::Error::other("a fault");
    let cases = [
        (Unread::Link(at()), true),
        (Unread::NotRegular(at()), true),
        (Unread::DirectoryLink(at()), true),
        (Unread::NotDirectory(at()), true),
        (Unread::Changed(at()), false),
        (
            Unread::NoRoom {
                path: at(),
                length: 9,
            },
            false,
        ),
        (Unread::Io { path: at(), source }, false),
    ];
    for (unread, proven) in cases {
        let stop = super::super::replay::place_stop(&unread, false);
        let fits = match proven {
            true => matches!(stop, Stop::Journal(_)),
            false => matches!(stop, Stop::Unread(_)),
        };
        assert!(fits, "{unread}: {stop:?}");
        let stop = super::super::replay::place_stop(&unread, true);
        assert!(matches!(stop, Stop::Failed(_)), "{unread}: {stop:?}");
    }
}
