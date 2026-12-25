//! The lines that the commands of `tadoru zone witness` print,
//! and the exit status of `accept`.

use dns_proto::Serial;
use state::{PastBoundRow, QuarantineRow, SettledCommand, WitnessFile, WitnessRows};
use tadoru_core::UnixSeconds;

use super::commands::{listed, lost_pair, stopped};
use super::*;
use crate::command::witness::lines::utc_text;
use crate::command::witness::{WitnessListing, command_settle_line, restore_settle_line};

/// A time is the date and the time of day in UTC, worked out by the calendar: the start of the
/// epoch, two leap days, the last second of a year and of the year 9999. Out of range, it is given
/// in seconds. Break: count a year of 365 days in every year, and the leap days move.
#[test]
fn a_time_is_given_in_utc_by_the_calendar() {
    for (at, text) in [
        (0, "1970-01-01 00:00:00 UTC"),
        (951_782_400, "2000-02-29 00:00:00 UTC"),
        (1_709_164_800, "2024-02-29 00:00:00 UTC"),
        (1_735_689_599, "2024-12-31 23:59:59 UTC"),
        (NOW, "2026-10-07 12:00:00 UTC"),
        (253_402_300_799, "9999-12-31 23:59:59 UTC"),
        (-1, "-1 seconds since 1970"),
        (253_402_300_800, "253402300800 seconds since 1970"),
    ] {
        assert_eq!(utc_text(at), text, "{at}");
    }
}

/// Each case of `list` gives its own words, with its way out where it has one. A store that reads
/// gives its store row, each row with its fields, the mark of a spent history, a row past the
/// bound with the reset, and the whole-zone time of each quarantine row. The control: an empty
/// store says that it holds no row. Break: print a fenced row as served, or leave out the mark.
#[test]
fn each_case_of_list_gives_its_words() {
    let lost = |cause: &str| WitnessListing::Lost {
        cause: String::from(cause),
    };
    let first_line = |listing: &WitnessListing| listing.lines().remove(0);
    assert_eq!(
        first_line(&WitnessListing::NotMade),
        "the serial witness does not exist yet: no start of the server made it"
    );
    assert!(first_line(&WitnessListing::FirstStartUnfinished).contains("The next start finishes"));
    assert!(first_line(&WitnessListing::Older { version: 3 }).contains("version 3 of its schema"));
    assert_eq!(
        first_line(&lost("state/state.sqlite is gone")),
        "the serial witness is lost: state/state.sqlite is gone. The next start makes it again \
         with the mark of a lost history"
    );
    let unmarked = first_line(&WitnessListing::UnmarkedLoss {
        cause: String::from("the part serials of state/state.sqlite does not read"),
    });
    assert!(
        unmarked.starts_with("the part serials of state/state.sqlite does not read, and the mark")
            && unmarked.contains("Start the server first"),
        "{unmarked}"
    );

    let file = WitnessFile {
        made_at: UnixSeconds::new(NOW),
        lineage: [0xab; 16],
        history_lost: Some(UnixSeconds::new(NOW + 60)),
    };
    let served = WitnessRow {
        apex: wire("home.arpa"),
        first: Serial::new(1),
        serial: Serial::new(106),
        digest: Some([7; 32]),
        digest_version: 1,
        state: WitnessState::Served,
        zone_id: Some(String::from("home-arpa")),
        served_at: UnixSeconds::new(NOW),
        max_expire: Some(604_800),
        spent_at: None,
    };
    let fenced = WitnessRow {
        apex: wire("lab.test"),
        first: Serial::new(40),
        serial: Serial::new(2_147_483_687),
        digest: None,
        state: WitnessState::Fenced,
        zone_id: None,
        max_expire: None,
        spent_at: Some(UnixSeconds::new(NOW + 120)),
        ..served.clone()
    };
    let listing = WitnessListing::Read {
        signed: false,
        copies: Ok(Vec::new()),
        file,
        rows: WitnessRows {
            rows: vec![served, fenced],
            past_bound: vec![PastBoundRow {
                apex: wire("old.test"),
                first: Serial::new(0),
                serial: Serial::new(1 << 31),
            }],
            quarantine: vec![QuarantineRow {
                apex: wire("gone.test"),
                until: UnixSeconds::new(NOW + 604_800),
                max_expire: Some(604_800),
                command: [1; 16],
                old: state::OldSerials::EVERY,
            }],
            uncovered: Vec::new(),
            rekey_pending: Vec::new(),
            signing: Box::default(),
        },
    };
    assert_eq!(
        listing.lines(),
        [
            "the serial witness was made at 2026-10-07 12:00:00 UTC, lineage \
             abababababababababababababababab",
            "its history was lost at 2026-10-07 12:01:00 UTC: each zone at an apex with no row \
             stops until `tadoru zone witness accept` or `tadoru zone witness raise`",
            "home.arpa.: first 1, serial 106, served, digest, zone home-arpa, at 2026-10-07 \
             12:00:00 UTC, max-expire 604800",
            "lab.test.: first 40, serial 2147483687, fenced, no digest, zone -, at 2026-10-07 \
             12:00:00 UTC, max-expire unknown, history spent at 2026-10-07 12:02:00 UTC: its \
             zone stops until `tadoru zone witness reset lab.test.`",
            "old.test.: first 0, serial 2147483648, at or past 2^31 from its first serial: its \
             zone stops until `tadoru zone witness reset old.test.`",
            "gone.test.: its whole-zone time ends at 2026-10-14 12:00:00 UTC (max-expire 604800) \
             and once `tadoru zone witness raise` with `--old-serials` names the serials that its \
             secondaries can hold and it serves past them, since the serials of its old history \
             are not known: until then, no IXFR answer of this node sends differences of the apex",
        ]
    );
    let empty = WitnessListing::Read {
        signed: false,
        copies: Ok(Vec::new()),
        file: WitnessFile {
            history_lost: None,
            ..file
        },
        rows: WitnessRows::default(),
    };
    assert_eq!(empty.lines()[1..], ["it holds no row"]);
}

/// The line of a quarantine row names the serials that pass its arc of old serials, and names
/// `raise` with `--old-serials` for an arc that no serial passes: of 2^31 - 1 steps, of 2^31 steps,
/// and every serial. The controls: an arc of 2^31 - 2 steps names its one passing serial, and an
/// arc of one serial and one of 10 steps name the serials ahead of them. Break: work out the
/// serials ahead of an arc with no check that one is, and the long arcs name serials that do not
/// pass them.
#[test]
fn the_line_of_a_quarantine_row_names_what_passes_its_arc() {
    let half = 1_u32 << 31;
    let line = |old: state::OldSerials| {
        let listing = WitnessListing::Read {
            signed: false,
            copies: Ok(Vec::new()),
            file: WitnessFile {
                made_at: UnixSeconds::new(NOW),
                lineage: [0xab; 16],
                history_lost: None,
            },
            rows: WitnessRows {
                quarantine: vec![QuarantineRow {
                    apex: wire("home.arpa"),
                    until: UnixSeconds::new(NOW),
                    max_expire: Some(60),
                    command: [1; 16],
                    old,
                }],
                ..WitnessRows::default()
            },
        };
        let lines = listing.lines();
        let text = lines.last().unwrap();
        let head = "home.arpa.: its whole-zone time ends at 2026-10-07 12:00:00 UTC (max-expire \
                    60) and once ";
        let tail = ": until then, no IXFR answer of this node sends differences of the apex";
        assert!(text.starts_with(head) && text.ends_with(tail), "{text}");
        text[head.len()..text.len() - tail.len()].to_string()
    };
    let raise = "`tadoru zone witness raise` with `--old-serials` names the serials that its \
                 secondaries can hold and it serves past them, since";
    for span in [half - 1, half] {
        let words = line(state::OldSerials::new(
            Serial::new(5),
            Serial::new(5_u32.wrapping_add(span)),
        ));
        assert_eq!(
            words,
            format!(
                "{raise} its old serials from 5 to {} span 2^31 - 1 steps or more, and no serial \
                 is ahead of them",
                5_u32.wrapping_add(span)
            )
        );
    }
    assert_eq!(
        line(state::OldSerials::EVERY),
        format!("{raise} the serials of its old history are not known")
    );
    assert_eq!(
        line(state::OldSerials::new(
            Serial::new(5),
            Serial::new(5 + half - 2)
        )),
        format!(
            "it serves serial {}, the one serial ahead of every serial from 5 to {}",
            5 + half - 1,
            5 + half - 2
        )
    );
    assert_eq!(
        line(state::OldSerials::one(Serial::new(200))),
        format!(
            "it serves a serial from 201 to {}, ahead of 200",
            200 + half - 1
        )
    );
    assert_eq!(
        line(state::OldSerials::new(Serial::new(100), Serial::new(110))),
        format!(
            "it serves a serial from 111 to {}, ahead of every serial from 100 to 110",
            100 + half - 1
        )
    );
}

/// A `raise` prints its row after and before, the end of the whole-zone time of its apex, and its
/// command, and `list` then gives the row with no digest and the quarantine row. A raise names no
/// fresh transfer, which a reset alone needs. Break: print the line of a secondary for every kind.
#[test]
fn a_raise_prints_its_row_and_list_gives_it_after() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let done = stopped(&dir)
        .witness()
        .raise_witness(
            "example.test",
            Serial::new(9),
            Some(3600),
            None,
            "uid:1000",
            UnixSeconds::new(NOW + 10),
        )
        .unwrap();
    let lines = done.lines();
    let command: String = done
        .command
        .unwrap()
        .iter()
        .map(|o| format!("{o:02x}"))
        .collect();
    assert_eq!(
        lines,
        [
            String::from("example.test.: first 1, serial 9, served, was first 1, serial 1, served"),
            String::from(
                "example.test.: its whole-zone time ends at 2026-10-14 12:00:10 UTC (max-expire \
                 604800) and once `tadoru zone witness raise` with `--old-serials` names the \
                 serials that its secondaries can hold and it serves past them, since the serials \
                 of its old history are not known: until then, no IXFR answer of this node sends \
                 differences of the apex"
            ),
            format!("raise landed as command {command}"),
        ]
    );
    let listed = listed(&dir).unwrap().lines();
    assert!(
        listed.iter().any(|line| line.starts_with(
            "example.test.: first 1, serial 9, served, no digest, zone example-test, at \
             2026-10-07 12:00:10 UTC, max-expire 604800"
        )),
        "{listed:?}"
    );
    assert!(
        listed
            .iter()
            .any(|line| line.contains("whole-zone time ends at 2026-10-14 12:00:10 UTC")),
        "{listed:?}"
    );
}

/// A `reset` of an apex with a zone prints its new first serial, and one of an apex with no zone
/// prints that the row is gone and its quarantine row stays. Each names what a secondary of the
/// apex then needs, with the end of its whole-zone time. Break: leave the line of a secondary out
/// of a reset with no zone.
#[test]
fn a_reset_prints_what_a_secondary_needs_with_a_zone_and_without() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    {
        let store = state::testing::witness(&state_root(&dir)).unwrap();
        let template = row(&store.read_all().unwrap(), "example.test")
            .unwrap()
            .clone();
        for serial in [40, 45] {
            store
                .record(&[state::WitnessWrite::Serve(WitnessRow {
                    apex: wire("gone.test"),
                    first: Serial::new(40),
                    serial: Serial::new(serial),
                    ..template.clone()
                })])
                .unwrap();
        }
        store
            .record(&[state::WitnessWrite::Serve(WitnessRow {
                serial: Serial::new(5),
                digest: Some([3; 32]),
                ..template
            })])
            .unwrap();
    }
    let secondary = |apex: &str| {
        format!(
            "a secondary of {apex} that holds a serial of its history before the reset can take \
             the next serials for older ones. Where a secondary transfers the zone from this node, \
             start a fresh transfer of the whole zone on it, or wait until its copy expires, by \
             2026-10-14 12:00:10 UTC at the latest"
        )
    };
    let kept = stopped(&dir)
        .witness()
        .reset_witness("example.test", "uid:1000", UnixSeconds::new(NOW + 10))
        .unwrap()
        .lines();
    assert_eq!(
        kept[0],
        "example.test.: first 5, serial 5, served, was first 1, serial 5, served"
    );
    assert!(kept.contains(&secondary("example.test.")), "{kept:?}");
    let gone = stopped(&dir)
        .witness()
        .reset_witness("gone.test", "uid:1000", UnixSeconds::new(NOW + 10))
        .unwrap()
        .lines();
    assert_eq!(
        gone[0],
        "gone.test.: the row is gone, since no zone of the running revision serves the apex, and \
         its quarantine row stays. It was first 40, serial 45, served"
    );
    assert!(gone.contains(&secondary("gone.test.")), "{gone:?}");
    assert!(gone.last().unwrap().starts_with("reset landed as command "));
}

/// A command never makes the witness: over a lost one it refuses with the way out, a start, and
/// writes no line of a remake. The control: a command over a part that reads lands, and its first
/// line is its row. Break: make the part again in the command.
#[test]
fn a_command_over_a_lost_witness_refuses_and_names_the_start() {
    for lost in [false, true] {
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        drop(manager);
        if lost {
            state::testing::witness_dropped(&state_root(&dir)).unwrap();
        }
        let raised = stopped(&dir).witness().raise_witness(
            "example.test",
            Serial::new(9),
            None,
            None,
            "uid:1000",
            UnixSeconds::new(NOW + 10),
        );
        match lost {
            true => {
                let refused = raised.unwrap_err();
                assert!(
                    refused.to_string().contains("Start the server once"),
                    "{refused}"
                );
                assert!(!super::commands::store_stands(&dir));
            }
            false => {
                let lines = raised.unwrap().lines();
                assert!(lines[0].starts_with("example.test.: first 1"), "{lines:?}");
            }
        }
    }
}

/// An `accept` that leaves a zone out names it with its reason and exits 1. The control: an
/// `accept` that finds no zone stopped writes no audit row, says that it has nothing to write, and
/// exits 0, and one that wrote every zone exits 0. Breaks: exit 0 on a zone left out; write an
/// empty audited command where none is stopped.
#[test]
fn accept_exits_1_where_it_left_a_zone_out_and_0_otherwise() {
    let audit_rows = |dir: &tempfile::TempDir| -> i64 {
        ControlStore::open(&state_root(dir))
            .unwrap()
            .lock_for_tests()
            .query_row("SELECT COUNT(*) FROM witness_commands", [], |row| {
                row.get(0)
            })
            .unwrap()
    };
    // A fenced row whose zone serves other records at its serial is left out.
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    {
        let store = state::testing::witness(&state_root(&dir)).unwrap();
        let mut held = row(&store.read_all().unwrap(), "example.test")
            .unwrap()
            .clone();
        held.state = WitnessState::Fenced;
        held.digest = Some([9; 32]);
        store.write_row_as_is(&held).unwrap();
    }
    let accepted = stopped(&dir)
        .witness()
        .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 20))
        .unwrap();
    assert_eq!(accepted.exit(), 1);
    let lines = accepted.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("zone example-test is left out: ")
            && lines[0].contains("witness raise"),
        "{lines:?}"
    );
    // The raise lifts it, and an accept then finds none stopped.
    stopped(&dir)
        .witness()
        .raise_witness(
            "example.test",
            Serial::new(5),
            None,
            None,
            "uid:1000",
            UnixSeconds::new(NOW + 30),
        )
        .unwrap();
    let before = audit_rows(&dir);
    let none = stopped(&dir)
        .witness()
        .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 40))
        .unwrap();
    assert_eq!(none.exit(), 0);
    assert_eq!(
        none.lines(),
        [
            "no zone of the running revision is stopped by a fenced row or a lost history, so \
          accept has nothing to write"
        ]
    );
    assert_eq!(audit_rows(&dir), before);

    // Every zone written after a lost witness.
    let dir = lost_pair();
    let all = stopped(&dir)
        .witness()
        .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 20))
        .unwrap();
    assert_eq!(all.exit(), 0);
    let lines = all.lines();
    assert!(
        lines
            .last()
            .unwrap()
            .starts_with("accept landed as command "),
        "{lines:?}"
    );
    assert!(!lines.iter().any(|line| line.contains("left out")));
}

/// The settle line of a command says the command settled it, and the one of a restore keeps the
/// words of the restore, for each state and for an entry whose audit row is gone. Break: let the
/// line of a command say "the restore".
#[test]
fn a_command_and_a_restore_each_name_who_settled() {
    let settled = |state: AuditState, summary: Option<&str>| SettledCommand {
        command: [0x0f; 16],
        state,
        summary: summary.map(String::from),
    };
    let id = "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f";
    for (state, summary) in [
        (AuditState::Applied, Some("raise example.test. to 9")),
        (AuditState::Failed, Some("raise example.test. to 9")),
        (AuditState::Unknown, Some("raise example.test. to 9")),
        (AuditState::Unknown, None),
    ] {
        let one = settled(state, summary);
        let command = command_settle_line(&one);
        let restore = restore_settle_line(&one);
        assert!(command.starts_with("this command settled "), "{command}");
        assert!(restore.starts_with("the restore settled "), "{restore}");
        assert!(command.contains(id) && restore.contains(id));
    }
    assert_eq!(
        restore_settle_line(&settled(AuditState::Unknown, None)),
        format!(
            "the restore settled entry {id} of the serial witness as unknown: its audit row is \
             gone, so nothing says which rows its command intended. Read the rows of the witness \
             after the restore, and run the command again where they are not what you meant"
        )
    );
    assert_eq!(
        command_settle_line(&settled(
            AuditState::Applied,
            Some("raise example.test. to 9")
        )),
        format!(
            "this command settled command {id} of the serial witness, which did not finish: it \
             landed (raise example.test. to 9)"
        )
    );
}

/// The binary can open the witness while zone transfers stay shut, so no line of a command says
/// that an IXFR answers or that a secondary transfers: the whole-zone time is the deadline that the
/// quarantine row records, and a fresh transfer is named only where a secondary transfers the zone
/// from this node. Break: the words "an IXFR answers with the whole zone" and "Start a fresh
/// transfer".
#[test]
fn no_line_holds_only_while_transfers_are_open() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let mut lines = stopped(&dir)
        .witness()
        .raise_witness(
            "example.test",
            Serial::new(9),
            None,
            None,
            "uid:1000",
            UnixSeconds::new(NOW + 10),
        )
        .unwrap()
        .lines();
    lines.extend(
        stopped(&dir)
            .witness()
            .reset_witness("example.test", "uid:1000", UnixSeconds::new(NOW + 20))
            .unwrap()
            .lines(),
    );
    lines.extend(listed(&dir).unwrap().lines());
    let mentions: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains("IXFR") || line.contains("transfer"))
        .collect();
    assert!(mentions.len() >= 3, "{lines:?}");
    for line in mentions {
        assert!(
            line.contains("no IXFR answer of this node sends differences")
                || line.contains("Where a secondary transfers the zone from this node, start"),
            "{line}"
        );
    }
}
