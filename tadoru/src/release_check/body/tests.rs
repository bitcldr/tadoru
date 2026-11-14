//! The reader of a page and the bounded read of a body, with no network.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use hyper::body::Frame;

use super::*;

fn tags(page: &Page) -> Vec<String> {
    page.releases
        .iter()
        .map(|release| release.version().to_string())
        .collect()
}

fn read_page(text: &str) -> Result<Page, Reason> {
    page(text.as_bytes()).map_err(|failure| failure.reason())
}

const GOOD: &str = r#"{"tag_name":"v1.2.0","draft":false,"prerelease":false}"#;

#[test]
fn an_entry_that_does_not_read_is_skipped_and_the_page_reads() {
    let text = format!(
        r#"[
        {{"tag_name":"v0.9.0","draft":true,"prerelease":false,"published_at":null}},
        {{"tag_name":5,"draft":false,"prerelease":false}},
        {{"tag_name":"v0.8.0","draft":"no","prerelease":false}},
        {{"tag_name":"v0.7.0","draft":false}},
        {{"tag_name":"v0.6.0","tag_name":"v0.6.1","draft":false,"prerelease":false}},
        {{"tag_name":null,"draft":false,"prerelease":false}},
        {{"tag_name":"v0.5.0+build","draft":false,"prerelease":false}},
        {{"tag_name":"v0.4.0","draft":false,"prerelease":false}},
        17, "text", null, [], true,
        {GOOD}
    ]"#
    );
    let read = page(text.as_bytes()).unwrap();
    assert_eq!(read.elements, 14);
    assert_eq!(tags(&read), ["0.9.0", "0.4.0", "1.2.0"]);
    assert!(
        read.releases[0].draft(),
        "the draft is kept, and the choice skips it"
    );
}

#[test]
fn each_flag_reads_on_its_own() {
    let text = r#"[
        {"tag_name":"v1.0.0","draft":true,"prerelease":false},
        {"tag_name":"v1.1.0","draft":false,"prerelease":true},
        {"tag_name":"v1.2.0","draft":false,"prerelease":false}
    ]"#;
    let flags: Vec<(bool, bool)> = page(text.as_bytes())
        .unwrap()
        .releases
        .iter()
        .map(|release| (release.draft(), release.prerelease()))
        .collect();
    assert_eq!(flags, [(true, false), (false, true), (false, false)]);
}

#[test]
fn an_ignored_value_builds_nothing_and_fails_nothing() {
    // An array of 2 million small values in a field that is not read.
    let many = vec!["0"; 2_000_000].join(",");
    let text =
        format!(r#"[{{"assets":[{many}],"tag_name":"v1.2.0","draft":false,"prerelease":false}}]"#);
    assert_eq!(tags(&page(text.as_bytes()).unwrap()), ["1.2.0"]);
    // A number past the range of a float, in a field that is not read, and as a tag.
    let text = format!(
        r#"[{{"id":1e400,"tag_name":"v1.2.0","draft":false,"prerelease":false}},{{"tag_name":1e400,"draft":false,"prerelease":false}},1e400,{GOOD}]"#
    );
    let read = page(text.as_bytes()).unwrap();
    assert_eq!(
        (read.elements, tags(&read)),
        (4, vec![String::from("1.2.0"), String::from("1.2.0")])
    );
}

#[test]
fn a_page_holds_at_most_30_elements() {
    let page_of = |count: usize| format!("[{}]", vec!["0"; count].join(","));
    assert_eq!(read_page(&page_of(30)).unwrap().elements, 30);
    assert_eq!(read_page(&page_of(31)), Err(Reason::Body));
    let failure = page(page_of(31).as_bytes()).unwrap_err();
    assert!(failure.message().contains("31 elements"), "{failure}");
}

#[test]
fn the_nesting_is_bounded() {
    let nested = |depth: usize| {
        format!(
            r#"[{{"x":{}0{},"tag_name":"v1.0.0","draft":false,"prerelease":false}}]"#,
            "[".repeat(depth - 2),
            "]".repeat(depth - 2)
        )
    };
    assert_eq!(
        tags(&page(nested(DEPTH_MAX).as_bytes()).unwrap()),
        ["1.0.0"]
    );
    assert_eq!(read_page(&nested(DEPTH_MAX + 1)), Err(Reason::Body));
    // Brackets and an escaped quote in a string do not count.
    let text = format!(
        r#"[{{"x":"\"{}","tag_name":"v1.0.0","draft":false,"prerelease":false}}]"#,
        "[{".repeat(40)
    );
    assert_eq!(tags(&page(text.as_bytes()).unwrap()), ["1.0.0"]);
    assert!(too_deep("[".repeat(DEPTH_MAX + 1).as_bytes()));
    assert!(!too_deep("[]".repeat(DEPTH_MAX * 4).as_bytes()));
}

#[test]
fn a_body_that_is_not_an_array_fails_with_no_byte_of_it() {
    for text in [
        r#"{"message":"marker"}"#,
        r#""marker""#,
        "marker",
        "[marker]",
        "",
        "[1,",
        "[] marker",
    ] {
        let failure = page(text.as_bytes()).unwrap_err();
        assert_eq!(failure.reason(), Reason::Body, "{text}");
        assert!(!failure.message().contains("marker"), "{failure}");
    }
    let failure = page(b"[\"\xff\"]").unwrap_err();
    assert_eq!(failure.reason(), Reason::Body);
    assert_eq!(
        read_page("[]").unwrap(),
        Page {
            elements: 0,
            releases: Vec::new()
        }
    );
}

/// A body of frames that a test lists, which counts the frames that a read polls.
struct Frames {
    left: VecDeque<Result<Frame<Bytes>, &'static str>>,
    polled: Arc<Mutex<usize>>,
    /// The size that the body says it has, as hyper says it from a length.
    length: Option<u64>,
}

impl Body for Frames {
    type Data = Bytes;
    type Error = &'static str;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        *self.polled.lock().unwrap() += 1;
        Poll::Ready(self.left.pop_front())
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.length.map_or_else(
            hyper::body::SizeHint::default,
            hyper::body::SizeHint::with_exact,
        )
    }
}

fn frames(sizes: &[usize]) -> (Frames, Arc<Mutex<usize>>) {
    let polled = Arc::default();
    let left = sizes
        .iter()
        .map(|size| Ok(Frame::data(Bytes::from(vec![b' '; *size]))))
        .collect();
    (
        Frames {
            left,
            polled: Arc::clone(&polled),
            length: None,
        },
        polled,
    )
}

#[tokio::test]
async fn the_read_stops_at_the_frame_that_passes_the_bound() {
    const MIB: usize = 1024 * 1024;
    let (body, polled) = frames(&[MIB; 10]);
    let failure = read(body).await.unwrap_err();
    assert_eq!(failure.reason(), Reason::Body);
    assert_eq!(
        *polled.lock().unwrap(),
        5,
        "a frame past the bound was polled"
    );
    // Exactly the bound reads, with the end of the body polled last.
    let (body, polled) = frames(&[MIB, MIB, MIB, MIB - 1, 1]);
    assert_eq!(read(body).await.unwrap().len(), 4 * MIB);
    assert_eq!(*polled.lock().unwrap(), 6);
    let (body, _) = frames(&[4 * MIB, 1]);
    assert!(read(body).await.is_err());
    // A length past the bound polls no frame at all (review UF-001).
    let (mut body, polled) = frames(&[10]);
    body.length = Some(5_000_000);
    assert_eq!(read(body).await.unwrap_err().reason(), Reason::Body);
    assert_eq!(
        *polled.lock().unwrap(),
        0,
        "a body past its length was polled"
    );
    let (mut body, _) = frames(&[10]);
    body.length = Some(4 * 1024 * 1024);
    assert_eq!(read(body).await.unwrap().len(), 10);
    // A frame that fails is a body that broke.
    let (mut body, _) = frames(&[10]);
    body.left.push_back(Err("broken"));
    assert_eq!(read(body).await.unwrap_err().reason(), Reason::Body);
    // Trailers are not data.
    let (mut body, _) = frames(&[3]);
    body.left
        .push_back(Ok(Frame::trailers(hyper::HeaderMap::new())));
    assert_eq!(read(body).await.unwrap().len(), 3);
}

/// A generator of the property tests, xorshift, so each seed gives one run.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
}

/// A release as a plain reader keeps it: its tag, `draft` and `prerelease`.
type Plain = (String, bool, bool);

/// What a drawn field is, for the reference.
#[derive(Clone, Copy, PartialEq)]
enum Drawn<T> {
    Absent,
    Good(T),
    Other,
}

/// One drawn entry.
struct DrawnEntry {
    text: String,
    /// What a plain reader keeps of it.
    plain: Option<Plain>,
    /// The deepest nesting in it, the array of the page counted.
    depth: usize,
}

/// A key as JSON: plain, or with a letter written as an escape, which the reader decodes.
fn written(draws: &mut Draws, name: &str) -> String {
    match draws.below(3) {
        0 => {
            let at = draws.below(name.len());
            let (head, rest) = name.split_at(at);
            let mut letters = rest.chars();
            let letter = letters.next().map_or(0, u32::from);
            format!("\"{head}\\u{letter:04x}{}\"", letters.as_str())
        }
        _ => format!("\"{name}\""),
    }
}

/// One drawn entry: its text, what a plain reader makes of it, and its depth.
fn draw_entry(draws: &mut Draws) -> DrawnEntry {
    if draws.below(8) == 0 {
        let text = draws.pick(&["17", "\"v1.0.0\"", "null", "[]", "true", "1e400", "-0.5e-3"]);
        let depth = if text == "[]" { 2 } else { 1 };
        return DrawnEntry {
            text: String::from(text),
            plain: None,
            depth,
        };
    }
    let mut depth = 2;
    let mut parts = Vec::new();
    let mut twice = false;
    let tag_text = draws.pick(&[
        "v1.0.0",
        "v2.3.4-rc.1",
        "v0.0.1",
        "v01.0.0",
        "1.0.0",
        "v1.0.0+b",
        "v9.9.9",
    ]);
    let mut tag = Drawn::Absent;
    let mut draft = Drawn::Absent;
    let mut prerelease = Drawn::Absent;
    let values = ["\"text\"", "1", "1e400", "null", "{}", "[true]", "\"true\""];
    for _ in 0..draws.below(6) + 1 {
        match draws.below(5) {
            0 => {
                let (value, drawn) = match draws.below(3) {
                    0 => (
                        format!("\"{tag_text}\""),
                        Drawn::Good(String::from(tag_text)),
                    ),
                    _ => (String::from(draws.pick(&values[1..])), Drawn::Other),
                };
                twice |= tag != Drawn::Absent;
                tag = drawn;
                depth = depth.max(2 + usize::from(value.starts_with(['{', '['])));
                parts.push(format!("{}:{value}", written(draws, "tag_name")));
            }
            key @ (1 | 2) => {
                let (value, drawn) = match draws.below(3) {
                    0 => ("true", Drawn::Good(true)),
                    1 => ("false", Drawn::Good(false)),
                    _ => (draws.pick(&values), Drawn::Other),
                };
                let (slot, name) = match key {
                    1 => (&mut draft, "draft"),
                    _ => (&mut prerelease, "prerelease"),
                };
                twice |= *slot != Drawn::Absent;
                *slot = drawn;
                depth = depth.max(2 + usize::from(value.starts_with(['{', '['])));
                parts.push(format!("{}:{value}", written(draws, name)));
            }
            _ => {
                let (value, deep) = match draws.below(8) {
                    // A nesting from 31 to 33 deep, the page and the entry counted.
                    0 => {
                        let brackets = 29 + draws.below(3);
                        let value = format!("{}0{}", "[".repeat(brackets), "]".repeat(brackets));
                        (value, 2 + brackets)
                    }
                    // A large value that is not read: a long string, or many numbers.
                    1 => (format!("\"{}\"", "x".repeat(4_000)), 2),
                    2 => (format!("[{}]", vec!["1e400"; 500].join(",")), 3),
                    _ => {
                        let inner = draws.pick(&values);
                        let deep = 5 + usize::from(inner.starts_with(['{', '[']));
                        (format!("{{\"a\":[{inner},{{\"b\":null}}]}}"), deep)
                    }
                };
                depth = depth.max(deep);
                // A key that only looks like a field is another key.
                let name = draws.pick(&["other", "Tag_name", "drafts", "tag_name_"]);
                parts.push(format!("\"{name}\":{value}"));
            }
        }
    }
    let reference = match (twice, tag, draft, prerelease) {
        (false, Drawn::Good(tag), Drawn::Good(draft), Drawn::Good(prerelease)) => {
            Some((tag, draft, prerelease))
        }
        _ => None,
    };
    DrawnEntry {
        text: format!("{{{}}}", parts.join(",")),
        plain: reference,
        depth,
    }
}

/// The releases that a plain reader keeps of the drawn entries: an entry with all three fields
/// read once, whose tag passes the grammar. A page of more than 30 entries, or one that nests
/// more than 32 deep, is refused.
fn reference(entries: &[DrawnEntry]) -> Result<Vec<Plain>, ()> {
    if entries.len() > PER_PAGE || entries.iter().any(|entry| entry.depth > DEPTH_MAX) {
        return Err(());
    }
    Ok(entries
        .iter()
        .filter_map(|entry| entry.plain.as_ref())
        .filter_map(|(tag, draft, prerelease)| {
            let release = Release::new(
                tag,
                ReleaseFlags {
                    draft: *draft,
                    prerelease: *prerelease,
                },
            )
            .ok()?;
            Some((
                release.version().to_string(),
                release.draft(),
                release.prerelease(),
            ))
        })
        .collect())
}

/// The first 300 bytes of a drawn page, which is ASCII.
fn shown(text: &str) -> &str {
    text.get(..300).unwrap_or(text)
}

/// The first seed where `reader` disagrees with the reference, over 10,000 drawn pages.
fn first_disagreement(reader: impl Fn(&[u8]) -> Result<Page, Failure>) -> Option<String> {
    let mut draws = Draws(0x9e37_79b9_7f4a_7c15);
    // Each outcome must be met: a page that reads, one refused for its count, one for its depth.
    let (mut read, mut long, mut deep) = (0, 0, 0);
    for case in 0..10_000 {
        // Counts from 29 to 31 a quarter of the time, so the bound of 30 is met often.
        let count = match draws.below(4) {
            0 => 29 + draws.below(3),
            _ => draws.below(31),
        };
        let drawn: Vec<DrawnEntry> = (0..count).map(|_| draw_entry(&mut draws)).collect();
        let text = format!(
            "[{}]",
            drawn
                .iter()
                .map(|entry| entry.text.as_str())
                .collect::<Vec<_>>()
                .join(",")
        );
        let want = reference(&drawn);
        let got: Result<Vec<Plain>, ()> = match reader(text.as_bytes()) {
            Ok(page) if page.elements == drawn.len() => Ok(page
                .releases
                .iter()
                .map(|release| {
                    (
                        release.version().to_string(),
                        release.draft(),
                        release.prerelease(),
                    )
                })
                .collect()),
            Err(failure) if failure.reason() == Reason::Body => Err(()),
            other => return Some(format!("case {case}: {}: {other:?}", shown(&text))),
        };
        if got != want {
            return Some(format!(
                "case {case}: {}: {got:?} != {want:?}",
                shown(&text)
            ));
        }
        match (
            drawn.len() > PER_PAGE,
            drawn.iter().any(|entry| entry.depth > DEPTH_MAX),
        ) {
            (false, false) => read += 1,
            (true, _) => long += 1,
            (false, true) => deep += 1,
        }
    }
    if read == 0 || long == 0 || deep == 0 {
        return Some(format!(
            "the draws missed an outcome: {read} read, {long} long, {deep} deep"
        ));
    }
    None
}

#[test]
fn the_reader_agrees_with_a_plain_reference() {
    assert_eq!(first_disagreement(page), None);
}

#[test]
fn the_property_finds_a_reader_that_reads_text_as_a_flag() {
    // A broken reader: the text "true" reads as the flag true.
    let broken = |bytes: &[u8]| {
        let text = String::from_utf8_lossy(bytes).replace("\"true\"", "true");
        page(text.as_bytes())
    };
    assert!(first_disagreement(broken).is_some());
}

#[test]
fn the_reader_never_panics_on_arbitrary_bytes() {
    let mut draws = Draws(0x2545_f491_4f6c_dd1d);
    let pieces: [&[u8]; 14] = [
        b"[",
        b"]",
        b"{",
        b"}",
        b",",
        b":",
        b"\"tag_name\"",
        b"\"v1.0.0\"",
        b"true",
        b"1e400",
        b"\"\\",
        b"\xff",
        b" ",
        b"null",
    ];
    for _ in 0..10_000 {
        let mut bytes = Vec::new();
        for _ in 0..draws.below(40) {
            match draws.below(4) {
                0 => bytes.push(u8::try_from(draws.below(256)).unwrap()),
                _ => bytes.extend_from_slice(pieces[draws.below(pieces.len())]),
            }
        }
        match page(&bytes) {
            Ok(read) => {
                assert!(read.elements <= PER_PAGE);
                assert!(read.releases.len() <= read.elements);
            }
            Err(failure) => assert_eq!(failure.reason(), Reason::Body),
        }
    }
}
