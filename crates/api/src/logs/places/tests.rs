//! The places of the ring. Each test names the break that it catches.

use super::super::{Epoch, NewLine, Ring, Writer};
use super::*;

const A: Place = Place {
    file: "crates/tasks/src/a.rs",
    line: 7,
};
const B: Place = Place {
    file: "crates/tasks/src/a.rs",
    line: 9,
};

fn push(writer: &mut Writer, level: Level, at_ms: u64, target: &str, place: Option<Place>) {
    writer.push(NewLine {
        at_ms: unsigned_millis(at_ms),
        level,
        target: target.into(),
        place,
        line: Arc::new(b"a marker of an operator\n".to_vec()),
    });
}

/// A place counts the lines of one level, one target and one line of the source, and gives the
/// times of the first and the last of them. The place that logged last comes first. A line at `info`
/// is in no place, and still gives the time that the ring goes back to. Breaks: the level or the
/// line of the source left out of the key, `info` counted, the order turned, the text given.
#[test]
fn each_place_counts_its_warnings_and_errors() {
    let (mut writer, reader) = Ring::open(Epoch::new(7));
    push(&mut writer, Level::Info, 1, "tasks", Some(A));
    push(&mut writer, Level::Warn, 5, "tasks", Some(A));
    push(&mut writer, Level::Error, 6, "tasks", Some(A));
    push(&mut writer, Level::Warn, 7, "tasks", Some(B));
    push(&mut writer, Level::Warn, 8, "http", None);
    // The clock went back before this one.
    push(&mut writer, Level::Warn, 3, "tasks", Some(A));
    let placed = reader.places(1 << 20);
    let of = |level, target: &str, place: Option<Place>, count, first, last| LogPlace {
        level,
        target: target.to_owned(),
        file: place.map(|place| place.file),
        line: place.map(|place| place.line),
        count,
        first_at_ms: unsigned_millis(first),
        last_at_ms: unsigned_millis(last),
    };
    assert_eq!(
        placed,
        Placed {
            places: vec![
                of(LogLevel::Warn, "tasks", Some(A), 2, 3, 5),
                of(LogLevel::Warn, "http", None, 1, 8, 8),
                of(LogLevel::Warn, "tasks", Some(B), 1, 7, 7),
                of(LogLevel::Error, "tasks", Some(A), 1, 6, 6),
            ],
            left_out: 0,
            since_ms: Some(unsigned_millis(1)),
        }
    );
    let json = serde_json::to_string(&placed.places).unwrap();
    assert!(!json.contains("marker"), "{json}");
    assert!(
        json.contains(r#""file":"crates/tasks/src/a.rs","line":7"#),
        "{json}"
    );
}

/// The places stay in the bound as JSON writes them, to the octet, and the ones that logged first
/// go. Breaks: no bound, a bracket or the count left out, the oldest kept.
#[test]
fn the_places_are_cut_at_a_whole_one() {
    let (mut writer, reader) = Ring::open(Epoch::new(7));
    for line in 0..100 {
        let place = Place { line, ..A };
        push(
            &mut writer,
            Level::Warn,
            u64::from(line),
            "tasks",
            Some(place),
        );
    }
    let bound = 1_000;
    let placed = reader.places(bound);
    let kept = placed.places.len();
    assert!(kept > 1 && kept < 100, "{kept}");
    assert_eq!(placed.left_out, 100 - kept);
    let json = serde_json::to_vec(&placed.places).unwrap();
    assert!(json.len() <= bound, "{}", json.len());
    assert_eq!(placed.places[0].line, Some(99));
    assert_eq!(reader.places(json.len()), placed);
    assert_eq!(reader.places(json.len() - 1).places.len(), kept - 1);
}

/// A line that newer lines pushed out of the ring is in no place. Break: a count kept beside the
/// ring.
#[test]
fn a_line_that_left_the_ring_is_in_no_place() {
    let (mut writer, reader) = Ring::open(Epoch::new(7));
    push(&mut writer, Level::Warn, 1, "gone", Some(A));
    for at in 0..Ring::LINES {
        push(&mut writer, Level::Info, 2 + at as u64, "tasks", Some(B));
    }
    assert_eq!(
        reader.places(1 << 20),
        Placed {
            places: vec![],
            left_out: 0,
            since_ms: Some(unsigned_millis(2)),
        }
    );
}
