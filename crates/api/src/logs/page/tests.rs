//! The decode of the query and the page of JSON. Each test names the break that it
//! catches.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::extract::Query as Asked;
use serde_json::Value;

use super::super::{Bounds, Epoch, NewLine, Reader, Ring, Writer};
use super::*;

const EPOCH: Epoch = Epoch::new(7);

/// A ring of `lines` lines, with room enough for the lines of these tests.
fn ring(lines: usize) -> (Writer, Reader) {
    Ring::with_bounds(
        EPOCH,
        Bounds {
            lines,
            bytes: 64 << 20,
            headroom: 256 << 10,
            backlog: 256,
            cut: 64 << 10,
        },
    )
}

/// A line of exactly the octets of `text`, at `level`, at `at_ms`, with the target `t`.
fn line(text: &[u8], level: Level, at_ms: u64) -> NewLine {
    let mut octets = Vec::with_capacity(text.len());
    octets.extend_from_slice(text);
    NewLine {
        at_ms: crate::unsigned::unsigned_millis(at_ms),
        level,
        target: "t".into(),
        place: None,
        line: Arc::new(octets),
    }
}

fn read(reader: &Reader, anchor: Anchor, limit: u16) -> Snapshot {
    reader.read(&Query {
        level: Level::Trace,
        since_ms: None,
        until_ms: None,
        anchor,
        limit: Limit::new(limit).unwrap(),
        source: None,
        text: None,
    })
}

fn cursor(seq: u64) -> String {
    Cursor::new(EPOCH, Seq::new(seq)).text()
}

fn json(paged: &Paged) -> Value {
    serde_json::from_slice(&paged.json).unwrap()
}

fn seqs(page: &Value) -> Vec<u64> {
    page["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line["seq"].as_u64().unwrap())
        .collect()
}

/// The JSON of a page of one line, written by hand: the form of the answer and its order of keys.
/// Break: a field renamed or out of its place.
#[test]
fn a_page_of_one_line_has_the_form_of_the_answer() {
    let (mut writer, reader) = ring(16);
    writer.push(line(b"one\n", Level::Warn, 5));
    let paged = page(&read(&reader, Anchor::Newest, 10)).unwrap();
    assert_eq!(
        std::str::from_utf8(&paged.json).unwrap(),
        concat!(
            r#"{"lines":[{"seq":1,"at_ms":5,"level":"warn","target":"t","line":"one"}],"#,
            r#""newer":"0000000000000007-1","more_newer":false,"reset":false,"gap":0,"#,
            r#""oldest_at_ms":5,"lost":0,"stopped":false}"#
        )
    );
    assert_eq!(paged.lines, 1);
}

/// The pages of an empty ring and of an empty page, written by hand. An empty ring with no cursor
/// leaves out `older`, `newer` and `oldest_at_ms`. A `before` that finds nothing below its cursor
/// leaves out `older` and `newer`, though the ring holds lines. An `after` over an empty ring keeps
/// its cursor in `newer`. Breaks: `newer` from the newest of the ring for `before`; an `after` that
/// loses its cursor where the ring is empty.
#[test]
fn empty_pages_leave_out_what_they_lack() {
    let (_writer, reader) = ring(16);
    let empty = page(&read(&reader, Anchor::Newest, 10)).unwrap();
    assert_eq!(
        std::str::from_utf8(&empty.json).unwrap(),
        r#"{"lines":[],"more_newer":false,"reset":false,"gap":0,"lost":0,"stopped":false}"#
    );
    let after = page(&read(
        &reader,
        Anchor::After(Cursor::new(EPOCH, Seq::new(4))),
        10,
    ))
    .unwrap();
    assert_eq!(
        std::str::from_utf8(&after.json).unwrap(),
        concat!(
            r#"{"lines":[],"newer":"0000000000000007-4","more_newer":false,"reset":false,"#,
            r#""gap":0,"lost":0,"stopped":false}"#
        )
    );

    let (mut writer, reader) = ring(16);
    for _ in 0..3 {
        writer.push(line(b"x\n", Level::Info, 9));
    }
    let before = page(&read(
        &reader,
        Anchor::Before(Cursor::new(EPOCH, Seq::new(1))),
        10,
    ))
    .unwrap();
    assert_eq!(
        std::str::from_utf8(&before.json).unwrap(),
        r#"{"lines":[],"more_newer":false,"reset":false,"gap":0,"oldest_at_ms":9,"lost":0,"stopped":false}"#
    );
}

/// A line of the page has no line end, and a line that is not UTF-8 is read lossily. Break: the
/// line end kept.
#[test]
fn a_line_has_no_line_end() {
    let (mut writer, reader) = ring(16);
    writer.push(line(b"x\n", Level::Info, 1));
    writer.push(line(b"\xffy\n", Level::Info, 1));
    let page = json(&page(&read(&reader, Anchor::Newest, 10)).unwrap());
    assert_eq!(page["lines"][1]["line"], "x");
    assert_eq!(page["lines"][0]["line"], "\u{fffd}y");
}

/// The cut of a page by its whole JSON, swept over each bound from 1 octet to past the whole page,
/// for each anchor, with the longest metadata: a seq of 20 digits, `lost` at `u64::MAX`, the line
/// times and `oldest_at_ms` at the longest the page writes, `i64::MAX`, and a `gap` of 20 digits.
/// At each bound, the page stops at the first line that takes the whole JSON to the bound: each
/// page of `k` lines that the bound cut holds at least `bound` octets, and the page of one line
/// less held fewer. Where the envelope alone reaches the bound, the page holds no line. The cursor
/// names the last line written. Break: the bound counted on the lines alone, with no envelope.
#[test]
fn a_page_counts_its_whole_json() {
    let (mut writer, reader) = ring(16);
    writer.next = u64::MAX - 20;
    for _ in 0..12 {
        writer.push(line(&[b'x'; 40], Level::Info, u64::MAX));
    }
    reader
        .ring
        .lost
        .store(u64::MAX, std::sync::atomic::Ordering::Relaxed);
    let newest = u64::MAX - 9;
    for anchor in [
        Anchor::Newest,
        Anchor::Before(Cursor::new(EPOCH, Seq::new(u64::MAX))),
        Anchor::After(Cursor::new(EPOCH, Seq::new(1))),
    ] {
        let snapshot = read(&reader, anchor, 1000);
        let n = snapshot.lines().len();
        assert_eq!(n, 12, "{anchor:?}");
        let whole = page_within(&snapshot, usize::MAX).unwrap().json.len();
        // The size of a cut page of `k` lines, as the sweep finds it.
        let mut cut_sizes: Vec<Option<usize>> = vec![None; n + 1];
        for bound in 1..whole + 10 {
            let paged = page_within(&snapshot, bound).unwrap();
            let page = json(&paged);
            let k = paged.lines;
            assert_eq!(seqs(&page).len(), k, "{anchor:?} {bound}");
            if k < n {
                assert!(paged.json.len() >= bound, "{anchor:?} {bound}");
                match cut_sizes[k] {
                    None => cut_sizes[k] = Some(paged.json.len()),
                    Some(size) => assert_eq!(size, paged.json.len()),
                }
                if k > 0
                    && let Some(fewer) = cut_sizes[k - 1]
                {
                    assert!(
                        fewer < bound,
                        "{anchor:?} {bound}: {fewer} with one line less"
                    );
                }
                if k == 0
                    && let Anchor::After(asked) = anchor
                {
                    assert_eq!(page["newer"].as_str(), Some(asked.text().as_str()));
                }
                if let Some(&last) = seqs(&page).last() {
                    let named = match anchor {
                        Anchor::After(_) => &page["newer"],
                        _ => &page["older"],
                    };
                    assert_eq!(
                        named.as_str(),
                        Some(cursor(last).as_str()),
                        "{anchor:?} {bound}"
                    );
                }
            } else {
                assert!(cut_sizes[n - 1].is_none_or(|fewer| fewer < bound));
            }
        }
        // Each count of lines was reached, so the sweep met every step of the cut.
        assert!(cut_sizes[1..n].iter().all(Option::is_some), "{anchor:?}");
        if let Anchor::After(_) = anchor {
            let page = json(&page_within(&snapshot, usize::MAX).unwrap());
            assert_eq!(page["gap"].as_u64(), Some(u64::MAX - 20 - 1 - 1));
            assert_eq!(page["newer"].as_str(), Some(cursor(newest).as_str()));
        }
    }
}

/// A page of long lines stops by the JSON after its escapes: 40 lines of 32,000 control octets
/// each take 192,000 octets of JSON and more, so 5 lines are under 1 MiB and the sixth takes the
/// page past it. Break: the bound measured on the octets of the lines, and the page holds every
/// line of the snapshot, 32 of them.
#[test]
fn a_page_of_long_lines_stops_at_the_escapes() {
    let (mut writer, reader) = ring(64);
    for _ in 0..40 {
        writer.push(line(&[1; 32_000], Level::Info, 1));
    }
    let snapshot = read(&reader, Anchor::Newest, 1000);
    assert!(snapshot.lines().len() > 6);
    let paged = page(&snapshot).unwrap();
    assert_eq!(paged.lines, 6);
    assert!(paged.json.len() >= PAGE_BYTES);
    assert!(paged.json.len() < PAGE_BYTES + 6 * 65_664 + 1000);
    let page = json(&paged);
    assert_eq!(page["older"].as_str(), Some(cursor(35).as_str()));
}

/// The page is one buffer of exactly its size, and a page of `limit=1000` over long lines holds no
/// more lines than the bound of a snapshot lets the reader copy. The ring of the server keeps the
/// newest 60 of 1000 lines of 65,535 octets and their line ends, seqs 941 to
/// 1000. Each costs 65,536 with its target, so the reader stops at 16 lines (1,048,576 octets),
/// seqs 1000 down to 985. Each line object is 56 octets and its seq around its 65,535 octets:
/// 16 x 65,591, the digits 15 x 3 + 4, and 15 commas, 1,049,520. The envelope with `older` at
/// seq 985 and `newer` at seq 1000 is 158 octets: 1,049,678 in all. That is past 1 MiB, so the
/// sixteenth line is the one that crossed it. The unwrap of `page` is the check that the buffer
/// is exactly its size. Breaks: a read that collects every line asked, and the snapshot holds 60;
/// a buffer that grows, and `page` answers `Miscounted`.
#[test]
fn a_page_is_one_buffer_of_its_size() {
    let (mut writer, reader) = Ring::open(EPOCH);
    for _ in 0..1000 {
        writer.push(line(&[b'y'; 65_535], Level::Info, 1));
    }
    let snapshot = read(&reader, Anchor::Newest, 1000);
    assert_eq!(snapshot.lines().len(), 16);
    let paged = page(&snapshot).unwrap();
    assert_eq!(paged.lines, 16);
    assert_eq!(paged.json.len(), 1_049_678);
    let page = json(&paged);
    assert_eq!(page["older"].as_str(), Some(cursor(985).as_str()));
    assert_eq!(page["newer"].as_str(), Some(cursor(1000).as_str()));
}

/// A cursor of another run reads as the newest page, and its page takes the rules of the newest
/// page in both directions, also where the bound cuts it: `newer` is the newest line of the ring,
/// which a read at `info` did not take. Breaks: the page built from the anchor that was asked, and
/// `newer` names the oldest line of a cut poll, or the newest line of the page for `before`.
#[test]
fn a_reset_page_takes_the_newest_rules() {
    let (mut writer, reader) = ring(64);
    for _ in 0..10 {
        writer.push(line(&[1; 400], Level::Info, 1));
    }
    // The newest line of the ring is one that a read at `info` does not take.
    writer.push(line(b"quiet\n", Level::Debug, 1));
    let other = Epoch::new(8);
    for anchor in [
        Anchor::Before(Cursor::new(other, Seq::new(4))),
        Anchor::After(Cursor::new(other, Seq::new(4))),
    ] {
        let snapshot = reader.read(&Query {
            level: Level::Info,
            since_ms: None,
            until_ms: None,
            anchor,
            limit: Limit::new(1000).unwrap(),
            source: None,
            text: None,
        });
        let paged = page_within(&snapshot, 5_000).unwrap();
        let page = json(&paged);
        assert!(paged.lines < 10, "{anchor:?}: the bound cut the page");
        assert_eq!(page["reset"], true);
        let seqs = seqs(&page);
        assert_eq!(seqs[0], 10, "{anchor:?}: newest first");
        // The rule of the newest page: `newer` is the newest line of the ring, the quiet one too.
        // A page of `before` would name its own newest line, 10.
        assert_eq!(
            page["newer"].as_str(),
            Some(cursor(11).as_str()),
            "{anchor:?}"
        );
        assert_eq!(
            page["older"].as_str(),
            Some(cursor(*seqs.last().unwrap()).as_str()),
            "{anchor:?}"
        );
        assert_eq!(page["more_newer"], false, "{anchor:?}");
    }
}

/// A poll that the bound cuts names its last line in `newer`, not the newest of the ring, and says
/// that more newer lines match. Break: `newer` from the snapshot alone.
#[test]
fn a_cut_poll_names_the_last_line_written() {
    let (mut writer, reader) = ring(64);
    for _ in 0..10 {
        writer.push(line(&[1; 400], Level::Info, 1));
    }
    let snapshot = read(
        &reader,
        Anchor::After(Cursor::new(EPOCH, Seq::new(2))),
        1000,
    );
    let paged = page_within(&snapshot, 5_000).unwrap();
    let page = json(&paged);
    let seqs = seqs(&page);
    assert_eq!(seqs[0], 3);
    assert!(seqs.len() < 8);
    assert_eq!(page["more_newer"], true);
    assert_eq!(
        page["newer"].as_str(),
        Some(cursor(*seqs.last().unwrap()).as_str())
    );
    assert!(page.get("older").is_none());
}

/// A poll filtered by its level across 20,000 lines that it does not take moves its cursor past
/// them, and never sees a gap. Break: `newer` as the last line that matched.
#[test]
fn a_filtered_poll_gives_no_false_gap() {
    let (mut writer, reader) = ring(10_000);
    writer.push(line(b"w\n", Level::Warn, 1));
    let mut after = Cursor::new(EPOCH, Seq::new(1));
    for round in 1..=20_u64 {
        for _ in 0..1000 {
            writer.push(line(b"i\n", Level::Info, 1));
        }
        let snapshot = reader.read(&Query {
            level: Level::Warn,
            since_ms: None,
            until_ms: None,
            anchor: Anchor::After(after),
            limit: Limit::new(200).unwrap(),
            source: None,
            text: None,
        });
        let page = json(&page(&snapshot).unwrap());
        assert!(seqs(&page).is_empty(), "round {round}");
        assert_eq!(page["gap"], 0, "round {round}");
        let newer = page["newer"].as_str().unwrap();
        assert_eq!(newer, cursor(1 + round * 1000), "round {round}");
        after = Cursor::read(newer).unwrap();
    }
}

/// A small generator of the property test, seeded so a failure repeats: xorshift64*, as the
/// property tests of the cursors use.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
}

/// The values that the property test of the decode tries, by key.
const LEVELS: [&str; 9] = [
    "error", "warn", "info", "debug", "trace", "WARN", "loud", "", "info ",
];
const NUMBERS: [&str; 13] = [
    "0",
    "1",
    "999",
    "1000",
    "1001",
    "200",
    "18446744073709551615",
    "18446744073709551616",
    "-1",
    "+1",
    " 1",
    "",
    "1e3",
];
const CURSORS: [&str; 6] = [
    "0000000000000007-12",
    "0000000000000008-3",
    "0000000000000007-012",
    "0000000000000007-0",
    "000000000000007-1",
    "x",
];

/// The value that the model decodes for one key: the level, the seconds in ms, a cursor or a
/// limit, or `None` for a refusal.
fn model_level(text: &str) -> Option<Level> {
    match text {
        "error" => Some(Level::Error),
        "warn" => Some(Level::Warn),
        "info" => Some(Level::Info),
        "debug" => Some(Level::Debug),
        "trace" => Some(Level::Trace),
        _ => None,
    }
}

/// A number of the model: the values of the list that read, written out by hand.
fn model_number(text: &str) -> Option<u64> {
    match text {
        "0" => Some(0),
        "1" => Some(1),
        "999" => Some(999),
        "1000" => Some(1000),
        "1001" => Some(1001),
        "200" => Some(200),
        "18446744073709551615" => Some(u64::MAX),
        _ => None,
    }
}

/// A cursor of the model: the entries of [`CURSORS`] that read, with their epoch and seq written
/// out by hand.
fn model_cursor(text: &str) -> Option<Cursor> {
    let (epoch, seq) = match text {
        "0000000000000007-12" => (7, 12),
        "0000000000000008-3" => (8, 3),
        _ => return None,
    };
    Some(Cursor::new(Epoch::new(epoch), Seq::new(seq)))
}

/// The values of `source` and `text`: empty, mixed case, a letter outside ASCII, and signs.
const WORDS: [&str; 6] = ["", "Refused", "tadoru::listeners", "\u{c4}b", "a b+c", "%"];

/// A word of the model, as a source and as a text in lower case, written out by hand, or `None`
/// for the empty word, which is no filter.
fn model_word(text: &str) -> Option<(&'static str, &'static str)> {
    match text {
        "Refused" => Some(("Refused", "refused")),
        "tadoru::listeners" => Some(("tadoru::listeners", "tadoru::listeners")),
        "\u{c4}b" => Some(("\u{c4}b", "\u{c4}b")),
        "a b+c" => Some(("a b+c", "a b+c")),
        "%" => Some(("%", "%")),
        _ => None,
    }
}

/// The source of the model: its text as it is.
fn model_source(text: &str) -> Source {
    let source = Source::new(text).unwrap();
    assert_eq!(source.as_str(), text);
    source
}

/// The text of the model, given in lower case already.
fn model_text(lower: &str) -> Text {
    let text = Text::new(lower).unwrap();
    assert_eq!(text.as_str(), lower);
    text
}

/// `text` written plain, or each octet percent-encoded. A text with a space, `+`, `%` or an octet
/// outside ASCII is always encoded, so its plain form is not read as something else.
fn encoded(text: &str, random: &mut Seeded) -> String {
    let plain = text
        .bytes()
        .all(|octet| octet.is_ascii_graphic() && octet != b'+' && octet != b'%');
    if plain && random.below(2) == 0 {
        return text.to_string();
    }
    text.bytes().map(|octet| format!("%{octet:02X}")).collect()
}

/// The whole decode, from the text of the query through the extractor of axum and [`decode`],
/// follows a model written apart over 4096 random queries: each key, unknown keys, duplicate keys,
/// percent-encoded values, numbers at and past each bound, both orders of `since` and `until`, and
/// cursors that read, that do not and of another epoch. Each accepted query is the model's, each
/// refusal names the key that the model refuses first, and the extractor refuses the duplicates.
/// The model reads no cursor through the code under test. Breaks: `until` taken as inclusive of
/// `since` (a `since` past `until` read); both cursors read; a duplicate key read; a limit of 1001
/// read.
#[test]
fn the_whole_decode_follows_its_model() {
    let keys = [
        "level", "since", "until", "before", "after", "limit", "source", "text", "other",
    ];
    let mut accepted = 0;
    let mut refused = 0;
    for seed in 1..=4096_u64 {
        let mut random = Seeded(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut pairs: Vec<(&str, &str)> = Vec::new();
        for _ in 0..random.below(5) {
            let key = keys[random.below(keys.len())];
            let value = match key {
                "level" => random.pick(&LEVELS),
                "before" | "after" => random.pick(&CURSORS),
                "source" | "text" => random.pick(&WORDS),
                _ => random.pick(&NUMBERS),
            };
            pairs.push((key, value));
        }
        let text: Vec<String> = pairs
            .iter()
            .map(|(key, value)| format!("{key}={}", encoded(value, &mut random)))
            .collect();
        let uri: axum::http::Uri = format!("http://door/api/logs?{}", text.join("&"))
            .parse()
            .unwrap();
        let extracted = Asked::<LogsQuery>::try_from_uri(&uri);
        let duplicate = keys[..8]
            .iter()
            .any(|key| pairs.iter().filter(|(asked, _)| asked == key).count() > 1);
        let Ok(Asked(asked)) = extracted else {
            assert!(duplicate, "seed {seed}: {uri} refused by the extractor");
            refused += 1;
            continue;
        };
        assert!(!duplicate, "seed {seed}: {uri} read a duplicate key");
        let value = |key: &str| {
            pairs
                .iter()
                .find(|(asked, _)| *asked == key)
                .map(|pair| pair.1)
        };
        // The model gives the query, or the key that the decode refuses first: the level, the
        // times, their order, the cursors, the limit.
        let model: Result<Query, &str> = (|| {
            let level = value("level")
                .map_or(Some(Level::Info), model_level)
                .ok_or("level")?;
            let since = match value("since") {
                None => None,
                Some(text) => Some(model_number(text).ok_or("since")?),
            };
            let until = match value("until") {
                None => None,
                Some(text) => Some(model_number(text).ok_or("until")?),
            };
            if since.zip(until).is_some_and(|(since, until)| since > until) {
                return Err("since");
            }
            let anchor = match (value("before"), value("after")) {
                (Some(_), Some(_)) => return Err("before"),
                (Some(text), None) => Anchor::Before(model_cursor(text).ok_or("before")?),
                (None, Some(text)) => Anchor::After(model_cursor(text).ok_or("after")?),
                (None, None) => Anchor::Newest,
            };
            let limit = match value("limit") {
                None => 200,
                Some(text) => model_number(text)
                    .filter(|limit| (1..=1000).contains(limit))
                    .ok_or("limit")?,
            };
            Ok(Query {
                level,
                since_ms: since.map(|seconds| unsigned_millis(seconds.saturating_mul(1000))),
                until_ms: until.map(|seconds| unsigned_millis(seconds.saturating_mul(1000))),
                anchor,
                limit: Limit::new(u16::try_from(limit).unwrap()).unwrap(),
                source: value("source")
                    .and_then(model_word)
                    .map(|word| model_source(word.0)),
                text: value("text")
                    .and_then(model_word)
                    .map(|word| model_text(word.1)),
            })
        })();
        match (decode(&asked), model) {
            (Ok(query), Ok(expected)) => {
                assert_eq!(query, expected, "seed {seed}: {uri}");
                accepted += 1;
            }
            (Err(refusal), Err(key)) => {
                assert_eq!(refusal.parameter(), key, "seed {seed}: {uri}: {refusal}");
                let detail = refusal.to_string();
                assert_eq!(
                    detail.split(':').next(),
                    Some(key),
                    "seed {seed}: {uri}: {detail}"
                );
                refused += 1;
            }
            (decoded, expected) => panic!("seed {seed}: {uri}: {decoded:?} against {expected:?}"),
        }
    }
    assert!(
        accepted > 500 && refused > 500,
        "{accepted} accepted, {refused} refused"
    );
}

/// Each refusal of the decode reads as the detail of its `400`, which starts with the parameter
/// that it names. Breaks: name `after` for a bad `before`, or change a word of one text.
#[test]
fn each_refusal_of_the_decode_reads_as_its_detail() {
    for (refusal, parameter, detail) in [
        (
            LogsQueryError::Level,
            "level",
            "level: write error, warn, info, debug or trace",
        ),
        (
            LogsQueryError::Seconds(TimeParameter::Since),
            "since",
            "since: write the seconds since 1970, in decimal digits",
        ),
        (
            LogsQueryError::Seconds(TimeParameter::Until),
            "until",
            "until: write the seconds since 1970, in decimal digits",
        ),
        (
            LogsQueryError::Order,
            "since",
            "since: the time is past until",
        ),
        (
            LogsQueryError::Cursor(CursorParameter::Before),
            "before",
            "before: this is not a cursor of the log",
        ),
        (
            LogsQueryError::Cursor(CursorParameter::After),
            "after",
            "after: this is not a cursor of the log",
        ),
        (
            LogsQueryError::BothSides,
            "before",
            "before: give before or after, not both",
        ),
        (
            LogsQueryError::Limit,
            "limit",
            "limit: write a number of lines from 1 to 1000",
        ),
    ] {
        assert_eq!(refusal.parameter(), parameter, "{refusal:?}");
        assert_eq!(refusal.to_string(), detail, "{refusal:?}");
    }
    let asked = |before: &str| LogsQuery {
        level: None,
        since: None,
        until: None,
        before: Some(before.to_owned()),
        after: None,
        limit: None,
        source: None,
        text: None,
    };
    assert_eq!(
        decode(&asked("no cursor")),
        Err(LogsQueryError::Cursor(CursorParameter::Before))
    );
}
