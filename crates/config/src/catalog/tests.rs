//! The rules of the table that a test can hold (`11-console-parity/02-allow-and-block-lists.md`,
//! "The catalog"). `faults` is the check, and each rule has a broken entry that it refuses.
//!
//! The test of the public forwarders reads the same rules of a page, a date and a rival name, so
//! those helpers are `pub(super)`.

use std::net::Ipv6Addr;
use std::path::Path;
use std::time::SystemTime;

use blocklist::{Action, Format};

use super::{BLOCKLISTS, KnownList, MAX_LISTS, Topic};
use crate::blocking::{Blocking, Origin};
use crate::raw;

/// The text of `catalog.rs`, comments and all, so the evidence is read as well as the fields.
const FILE: &str = include_str!("../catalog.rs");

/// The text of this file, which the rule on rival names covers too.
const TESTS: &str = include_str!("tests.rs");

/// How a rival name is found in a text.
#[derive(Debug, Clone, Copy)]
pub(super) enum Match {
    /// Inside a word, or across two words that a space, a hyphen or a digit splits.
    Inside,
    /// As a whole word alone, because it is a word of English too.
    Word,
}

/// The rival products that the maintainer named, each letter one on (`a` is written `b`). So this
/// file does not spell them either: AGENTS.md says that no text names them, tests included.
pub(super) const RIVALS: &[(&str, Match)] = &[
    ("ufdiojujvn", Match::Inside),
    ("qjipmf", Match::Inside),
    ("behvbse", Match::Inside),
    ("eotnbtr", Match::Inside),
    ("lopueot", Match::Inside),
    ("lopusftpmwfs", Match::Inside),
    ("vocpvoe", Match::Word),
    ("lopu", Match::Word),
    ("cjoe", Match::Word),
];

/// The name of `RIVALS[index]`, in lower case.
pub(super) fn rival(index: usize) -> String {
    RIVALS[index]
        .0
        .chars()
        .map(|c| char::from(c as u8 - 1))
        .collect()
}

/// A rule that an entry, or the table, breaks.
#[derive(Debug, PartialEq, Eq)]
enum Fault {
    /// The check of `blocking.toml` refuses the `[[source]]` of the entry.
    NotASource(&'static str),
    IdTwice(&'static str),
    UrlTwice(&'static str),
    NotHttps {
        id: &'static str,
        field: &'static str,
    },
    /// The title or the publisher is empty, after a trim.
    Empty {
        id: &'static str,
        field: &'static str,
    },
    NoLicense(&'static str),
    NoNames(&'static str),
    NotADate(&'static str),
    /// `as_of` is after today.
    Ahead(&'static str),
    /// The topic is `fixes` and the action is not `allow`, or the other way.
    TopicAction(&'static str),
    /// `RIVALS[index]` is in a field or in the text of the file.
    Rival(usize),
    TooMany(usize),
}

/// The `[[source]]` that the console proposes for `list`.
fn raw_source(list: &KnownList) -> raw::Source {
    let format = match list.format {
        Format::Auto => "auto",
        Format::Abp => "abp",
    };
    raw::Source {
        id: Some(list.id.to_owned()),
        url: Some(list.url.to_owned()),
        action: Some(list.action.word().to_owned()),
        subtree: Some(list.subtree),
        format: Some(format.to_owned()),
        ..raw::Source::default()
    }
}

/// `list` as the one source of a `blocking.toml`, checked.
fn checked(list: &KnownList) -> Result<Blocking, crate::ConfigError> {
    let raw = raw::Blocking {
        source: Some(vec![raw_source(list)]),
        ..raw::Blocking::default()
    };
    Blocking::validate(raw, Path::new("blocking.toml"))
}

/// Whether `text` is an address of `https` with a host: no space, after `https://` a name or an
/// IPv6 address in brackets, and a port of 1 to 65535 where it names one.
pub(super) fn https(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("https://") else {
        return false;
    };
    if text.contains(char::is_whitespace) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host, port) = match authority.strip_prefix('[') {
        Some(inner) => {
            let Some((address, after)) = inner.split_once(']') else {
                return false;
            };
            let port = match after {
                "" => None,
                _ => match after.strip_prefix(':') {
                    Some(port) => Some(port),
                    None => return false,
                },
            };
            (address.parse::<Ipv6Addr>().is_ok(), port)
        }
        None => {
            let (name, port) = match authority.rsplit_once(':') {
                Some((name, port)) => (name, Some(port)),
                None => (authority, None),
            };
            let part = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.';
            let first = name
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric());
            (first && name.chars().all(part), port)
        }
    };
    host && port.is_none_or(|port| {
        port.bytes().all(|byte| byte.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|number| number > 0)
    })
}

/// Today, `YYYY-MM-DD` in UTC.
pub(super) fn today() -> String {
    crate::moment::to_datetime(SystemTime::now())
        .date
        .map(|date| format!("{:04}-{:02}-{:02}", date.year, date.month, date.day))
        .unwrap_or_default()
}

/// Whether `text` is a real date, `YYYY-MM-DD`.
pub(super) fn real_date(text: &str) -> bool {
    let number = |at: std::ops::Range<usize>| {
        text.get(at)
            .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|digits| digits.parse::<u32>().ok())
    };
    let shape = text.len() == 10 && text.get(4..5) == Some("-") && text.get(7..8) == Some("-");
    let (Some(year), Some(month), Some(day)) = (number(0..4), number(5..7), number(8..10)) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let last = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    shape && year >= 1970 && (1..=last).contains(&day)
}

/// The index of each rival name in `text`.
pub(super) fn rivals_in(text: &str) -> Vec<usize> {
    let lower = text.to_lowercase();
    // A run of letters and a run of digits are two words, so a name with a version after it is
    // found.
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .flat_map(|run| {
            let mut words = Vec::new();
            let mut start = 0;
            for (at, pair) in run.as_bytes().windows(2).enumerate() {
                if pair[0].is_ascii_digit() != pair[1].is_ascii_digit() {
                    words.push(&run[start..=at]);
                    start = at + 1;
                }
            }
            words.push(&run[start..]);
            words
        })
        .filter(|word| !word.is_empty())
        .collect();
    let pairs: Vec<String> = words.windows(2).map(|pair| pair.concat()).collect();
    (0..RIVALS.len())
        .filter(|&index| {
            let name = rival(index);
            match RIVALS[index].1 {
                Match::Inside => words
                    .iter()
                    .copied()
                    .chain(pairs.iter().map(String::as_str))
                    .any(|word| word.contains(&name)),
                Match::Word => words.contains(&name.as_str()),
            }
        })
        .collect()
}

/// Every rule that `table` breaks, with `file` as the text of the table.
fn faults(table: &[KnownList], file: &str) -> Vec<Fault> {
    let mut faults = Vec::new();
    let today = today();
    if table.len() > MAX_LISTS {
        faults.push(Fault::TooMany(table.len()));
    }
    for (at, list) in table.iter().enumerate() {
        if checked(list).is_err() {
            faults.push(Fault::NotASource(list.id));
        }
        let before = table.get(..at).unwrap_or_default();
        if before.iter().any(|other| other.id == list.id) {
            faults.push(Fault::IdTwice(list.id));
        }
        if before.iter().any(|other| other.url == list.url) {
            faults.push(Fault::UrlTwice(list.url));
        }
        for (field, text) in [("url", list.url), ("homepage", list.homepage)] {
            if !https(text) {
                faults.push(Fault::NotHttps { id: list.id, field });
            }
        }
        for (field, text) in [("title", list.title), ("publisher", list.publisher)] {
            if text.trim().is_empty() {
                faults.push(Fault::Empty { id: list.id, field });
            }
        }
        if list.license.trim().is_empty() {
            faults.push(Fault::NoLicense(list.id));
        }
        if list.names == 0 {
            faults.push(Fault::NoNames(list.id));
        }
        if !real_date(list.as_of) {
            faults.push(Fault::NotADate(list.id));
        } else if list.as_of > today.as_str() {
            faults.push(Fault::Ahead(list.id));
        }
        if (list.topic == Topic::Fixes) != (list.action == Action::Allow) {
            faults.push(Fault::TopicAction(list.id));
        }
        let fields = [
            list.id,
            list.title,
            list.publisher,
            list.url,
            list.homepage,
            list.license,
            list.as_of,
        ];
        for text in fields {
            faults.extend(rivals_in(text).into_iter().map(Fault::Rival));
        }
    }
    faults.extend(rivals_in(file).into_iter().map(Fault::Rival));
    faults
}

/// An entry that breaks no rule, for the tests to break one field of.
const GOOD: KnownList = KnownList {
    id: "example-ads",
    title: "Example ads list",
    publisher: "example.org",
    url: "https://lists.example.org/ads.txt",
    homepage: "https://example.org",
    license: "MIT",
    topic: Topic::Ads,
    action: Action::Block,
    format: Format::Auto,
    subtree: true,
    names: 220_000,
    as_of: "2026-10-01",
};

pub(super) fn leak(text: String) -> &'static str {
    text.leak()
}

#[test]
fn the_table_holds_every_rule() {
    assert_eq!(faults(BLOCKLISTS, FILE), []);
    assert_eq!(rivals_in(TESTS), Vec::<usize>::new());
    assert_eq!(faults(&[GOOD], ""), []);
}

#[test]
fn each_entry_becomes_the_source_that_it_names() {
    // The entries of the table take the defaults of a source, so one entry takes none of them.
    let other = KnownList {
        topic: Topic::Fixes,
        action: Action::Allow,
        format: Format::Abp,
        subtree: false,
        ..GOOD
    };
    for list in BLOCKLISTS.iter().chain([&other]) {
        let blocking = checked(list).unwrap_or_else(|error| panic!("{}: {error}", list.id));
        let [source] = blocking.sources() else {
            panic!("{}: not one source", list.id);
        };
        assert_eq!(source.id().as_str(), list.id());
        assert_eq!(source.origin(), &Origin::Url(list.url().to_owned()));
        assert_eq!(source.action(), list.action());
        assert_eq!(source.format(), list.format());
        assert_eq!(source.subtree(), list.subtree());
    }
}

#[test]
fn an_entry_that_the_check_of_blocking_toml_refuses_is_refused() {
    // An id that a source cannot take, and an allow list in a dialect that is fine: the control.
    let bad = KnownList {
        id: "Example Ads",
        ..GOOD
    };
    assert_eq!(faults(&[bad], ""), [Fault::NotASource("Example Ads")]);
    let allow = KnownList {
        topic: Topic::Fixes,
        action: Action::Allow,
        format: Format::Abp,
        subtree: false,
        ..GOOD
    };
    assert_eq!(faults(&[allow], ""), []);
}

#[test]
fn an_id_or_an_address_twice_is_refused() {
    let same_id = KnownList {
        url: "https://lists.example.org/other.txt",
        ..GOOD
    };
    assert_eq!(
        faults(&[GOOD, same_id], ""),
        [Fault::IdTwice("example-ads")]
    );
    let same_url = KnownList {
        id: "example-other",
        ..GOOD
    };
    assert_eq!(
        faults(&[GOOD, same_url], ""),
        [Fault::UrlTwice("https://lists.example.org/ads.txt")]
    );
}

#[test]
fn an_address_or_a_home_page_without_https_is_refused() {
    let plain = KnownList {
        url: "http://lists.example.org/ads.txt",
        ..GOOD
    };
    assert_eq!(
        faults(&[plain], ""),
        [
            Fault::NotASource("example-ads"),
            Fault::NotHttps {
                id: "example-ads",
                field: "url"
            },
        ]
    );
    for homepage in [
        "http://example.org",
        "https://",
        "example.org",
        " https://x",
        "https://?query",
        "https://#fragment",
        "https://example.org:99999/",
        "https://example.org:0/",
        "https://example.org:/",
        "https://example.org:8a/",
        "https://[::1/",
        "https://[not-v6]/",
        "https://[::1]8443/",
        "https://user@example.org/",
        "https://.example.org/",
        "https://exa mple.org/",
    ] {
        let list = KnownList { homepage, ..GOOD };
        assert_eq!(
            faults(&[list], ""),
            [Fault::NotHttps {
                id: "example-ads",
                field: "homepage"
            }],
            "{homepage:?}"
        );
    }
    // The control: a port, an IPv6 address, and a query or a fragment after a host.
    for homepage in [
        "https://example.org:8443/",
        "https://[2001:db8::1]/",
        "https://[2001:db8::1]:443",
        "https://example.org?x=1",
        "https://example.org#top",
        "https://example.org:65535",
    ] {
        assert_eq!(
            faults(&[KnownList { homepage, ..GOOD }], ""),
            [],
            "{homepage:?}"
        );
    }
}

#[test]
fn an_empty_title_or_publisher_or_no_names_is_refused() {
    for title in ["", " "] {
        assert_eq!(
            faults(&[KnownList { title, ..GOOD }], ""),
            [Fault::Empty {
                id: "example-ads",
                field: "title"
            }]
        );
    }
    for publisher in ["", "\t"] {
        assert_eq!(
            faults(&[KnownList { publisher, ..GOOD }], ""),
            [Fault::Empty {
                id: "example-ads",
                field: "publisher"
            }]
        );
    }
    assert_eq!(
        faults(&[KnownList { names: 0, ..GOOD }], ""),
        [Fault::NoNames("example-ads")]
    );
    assert_eq!(faults(&[KnownList { names: 1, ..GOOD }], ""), []);
}

#[test]
fn the_topic_fixes_goes_with_an_allow_list_alone() {
    let fixes_that_block = KnownList {
        topic: Topic::Fixes,
        ..GOOD
    };
    assert_eq!(
        faults(&[fixes_that_block], ""),
        [Fault::TopicAction("example-ads")]
    );
    let ads_that_allow = KnownList {
        action: Action::Allow,
        ..GOOD
    };
    assert_eq!(
        faults(&[ads_that_allow], ""),
        [Fault::TopicAction("example-ads")]
    );
    let fixes_that_allow = KnownList {
        topic: Topic::Fixes,
        action: Action::Allow,
        ..GOOD
    };
    assert_eq!(faults(&[fixes_that_allow], ""), []);
}

#[test]
fn a_date_after_today_is_refused() {
    let today = today();
    let year: u32 = today
        .get(..4)
        .and_then(|year| year.parse().ok())
        .unwrap_or_default();
    let next_year = leak(format!("{}-01-01", year + 1));
    assert_eq!(
        faults(
            &[KnownList {
                as_of: next_year,
                ..GOOD
            }],
            ""
        ),
        [Fault::Ahead("example-ads")]
    );
    assert_eq!(
        faults(
            &[KnownList {
                as_of: leak(today),
                ..GOOD
            }],
            ""
        ),
        []
    );
}

#[test]
fn an_entry_without_a_license_is_refused() {
    for license in ["", "  "] {
        let list = KnownList { license, ..GOOD };
        assert_eq!(faults(&[list], ""), [Fault::NoLicense("example-ads")]);
    }
}

#[test]
fn a_date_that_is_not_real_is_refused() {
    for as_of in [
        "2026-02-29",
        "2026-13-01",
        "2026-04-31",
        "2026-00-10",
        "2026-01-00",
        "2026-9-15",
        "15-09-2026",
        "2026/09/15",
        "1969-12-31",
        "2026-09-15 ",
        "",
    ] {
        let list = KnownList { as_of, ..GOOD };
        assert_eq!(
            faults(&[list], ""),
            [Fault::NotADate("example-ads")],
            "{as_of:?}"
        );
    }
    // A leap day of a leap year, and the last day of a month of 31. A year of a hundred is not a
    // leap year unless four hundred divides it.
    for as_of in ["2024-02-29", "2000-02-29", "2025-12-31"] {
        assert_eq!(faults(&[KnownList { as_of, ..GOOD }], ""), [], "{as_of:?}");
    }
    assert_eq!(
        faults(
            &[KnownList {
                as_of: "2100-02-29",
                ..GOOD
            }],
            ""
        ),
        [Fault::NotADate("example-ads")]
    );
}

#[test]
fn a_rival_name_in_any_text_field_is_refused() {
    for index in 0..RIVALS.len() {
        let name = rival(index);
        let lists = [
            KnownList {
                id: leak(format!("{name}-list")),
                ..GOOD
            },
            KnownList {
                title: leak(format!("The {} list", name.to_uppercase())),
                ..GOOD
            },
            KnownList {
                publisher: leak(name.clone()),
                ..GOOD
            },
            KnownList {
                url: leak(format!("https://lists.example.org/{name}/ads.txt")),
                ..GOOD
            },
            KnownList {
                homepage: leak(format!("https://{name}.example")),
                ..GOOD
            },
            KnownList {
                license: leak(format!("The license of {name}")),
                ..GOOD
            },
        ];
        for list in lists {
            assert_eq!(faults(&[list], ""), [Fault::Rival(index)], "{list:?}");
        }
    }
}

#[test]
fn a_rival_name_in_a_comment_of_the_file_is_refused() {
    for index in 0..RIVALS.len() {
        let file = format!("// The evidence, read from {}.\n", rival(index));
        assert_eq!(faults(&[GOOD], &file), [Fault::Rival(index)]);
    }
}

#[test]
fn a_rival_name_split_by_a_hyphen_or_a_space_is_refused() {
    for (index, (_, how)) in RIVALS.iter().enumerate() {
        let name = rival(index);
        let (head, tail) = name.split_at(2);
        for split in [format!("{head}-{tail}"), format!("{head} {tail}")] {
            let found = faults(&[GOOD], &split);
            match how {
                Match::Inside => assert_eq!(found, [Fault::Rival(index)], "{split}"),
                Match::Word => assert_eq!(found, [], "{split}"),
            }
        }
        // A name of English is a word alone, so a longer word that holds it passes.
        let longer = format!("{name}ed");
        match how {
            Match::Inside => assert_eq!(faults(&[GOOD], &longer), [Fault::Rival(index)]),
            Match::Word => assert_eq!(faults(&[GOOD], &longer), []),
        }
    }
}

#[test]
fn a_rival_name_with_a_version_or_as_one_word_is_refused() {
    let index_of = |shifted: &str| {
        RIVALS
            .iter()
            .position(|(name, _)| *name == shifted)
            .unwrap_or(usize::MAX)
    };
    let word = index_of("cjoe");
    let versioned = format!("{}9", rival(word).to_uppercase());
    assert_eq!(faults(&[GOOD], &versioned), [Fault::Rival(word)]);
    let short = rival(index_of("lopu"));
    let (head, tail) = short.split_at(1);
    let joined = format!("{}{tail}DNS", head.to_uppercase());
    assert_eq!(
        faults(&[GOOD], &joined),
        [Fault::Rival(index_of("lopueot"))]
    );
}

#[test]
fn more_than_forty_entries_are_refused() {
    let table = |count: usize| -> Vec<KnownList> {
        (0..count)
            .map(|at| KnownList {
                id: leak(format!("list-{at}")),
                url: leak(format!("https://lists.example.org/{at}.txt")),
                ..GOOD
            })
            .collect()
    };
    // Literal counts, so a smaller bound than the design's 40 fails as a larger one does.
    assert_eq!(faults(&table(40), ""), []);
    assert_eq!(faults(&table(41), ""), [Fault::TooMany(41)]);
}

#[test]
fn each_topic_has_its_word() {
    let words: Vec<&str> = [
        Topic::Ads,
        Topic::Privacy,
        Topic::Security,
        Topic::Adult,
        Topic::Gambling,
        Topic::Social,
        Topic::Fixes,
    ]
    .into_iter()
    .map(Topic::word)
    .collect();
    assert_eq!(
        words,
        [
            "ads", "privacy", "security", "adult", "gambling", "social", "fixes"
        ]
    );
}
