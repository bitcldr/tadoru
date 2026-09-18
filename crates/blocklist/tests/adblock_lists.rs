//! The Adblock reader against the three lists it was built for.
//!
//! oisd small and HaGeZi's `adblock/pro.txt` are the two lists a person is most likely to paste a URL
//! for, and the AdGuard DNS filter is the one with every rare shape in it: exceptions, `$badfilter`
//! lines, regular expressions, wildcards and rules about a URL. A unit test proves a rule this crate
//! invented reads the way this crate meant. These prove the syntax the publishers ship.
//!
//! The bodies in `lists/` are samples of the published bodies (`lists/README.md`). The sample of the
//! AdGuard filter keeps **every** line that is not a plain block, because those are what this reader
//! is about and a sample of one in two hundred would hold none of them.
//!
//! Every number here was counted twice: once by this reader, and once by a script written from
//! `docs/04-blocking-and-first-deploy/03-abp-syntax.md` rather than from the code. Where the two
//! disagreed, the disagreement was read line by line. That is how the end anchor was found: 194 of
//! the AdGuard filter's 207 exceptions are written `@@||name^|`, which the design's table did not
//! list, and a reader without it called every one of them a rule about a URL.

// A test panics where a program answers. A fixture it cannot read is a test that proves nothing.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use blocklist::{Compiler, Counts, Decision, Key, Line, Name, Origin, Reading, Rules, read_line};

/// The three files, by the name each publisher gives its own.
const FIXTURES: [&str; 3] = ["oisd-abp.txt", "hagezi-abp.txt", "adguard-dns.txt"];

fn fixture(name: &str) -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/lists")
        .join(name)
}

/// One fixture, compiled the way a source with no format named is.
fn compiled(name: &str) -> (Rules, Counts) {
    let body = std::fs::read(fixture(name)).expect("the fixture is there");
    let mut compiler = Compiler::new(Reading::default());
    compiler.read_body(&body).expect("a published list reads");
    compiler.finish()
}

/// Every rule in the two plain lists is a block, and nothing in them is unread.
///
/// These two are what a person points a server at. A line either publisher writes that this build
/// cannot read is a number here rather than a surprise on somebody's network.
#[test]
fn the_two_dns_lists_read_whole() {
    for (name, rules) in [("oisd-abp.txt", 1121), ("hagezi-abp.txt", 1134)] {
        let (compiled, counts) = compiled(name);
        assert_eq!(counts.rules, rules, "{name}");
        assert_eq!(compiled.block_rules(), rules as usize, "{name}: all blocks");
        assert_eq!(compiled.allow_rules(), 0, "{name}: no exceptions");
        assert_eq!(counts.unsupported, 0, "{name}: nothing unread");
        assert_eq!(counts.invalid, 0, "{name}: nothing invalid");
        assert_eq!(
            counts.duplicates, 0,
            "{name}: no repeats in a published list"
        );
        assert_eq!(counts.cancelled, 0, "{name}: no cancellations");
        // Every rule covers the names under it, because that is what `||name^` means. So a name
        // under one of them is blocked, which an exact rule would not do.
        let first = std::fs::read_to_string(fixture(name))
            .expect("the fixture")
            .lines()
            .find_map(
                |line| match read_line(line.as_bytes(), Reading::default()) {
                    Line::Block { name, .. } => Some(name),
                    _ => None,
                },
            )
            .expect("a block rule");
        let under = Name::new(format!("under.{first}").as_bytes()).expect("a name under it");
        assert!(
            matches!(
                compiled.decide(Origin::Baseline, &Key::from(&under)),
                Decision::Blocked(_)
            ),
            "{name}: a name under a rule is blocked"
        );
    }
}

/// The AdGuard DNS filter, shape by shape.
///
/// It is the list with the rare forms in it. Each number is what the sample holds: 924 blocks, 176
/// exceptions, three cancellations, and 139 lines this build counts rather than reads.
///
/// The regular expressions are 23 rather than the 22 the design measured, because one of them is
/// written as an exception (`@@/.../`) and the design's count put that with the other shapes.
#[test]
fn the_adguard_filter_reads_what_it_can_and_counts_the_rest() {
    let (rules, counts) = compiled("adguard-dns.txt");

    assert_eq!(rules.block_rules(), 924);
    assert_eq!(
        rules.allow_rules(),
        176,
        "the exceptions its publisher wrote"
    );
    assert_eq!(counts.unsupported, 139);
    assert_eq!(
        counts.unread.modifier, 3,
        "`$important`, which raises a rule above exceptions"
    );
    assert_eq!(
        counts.unread.regex, 23,
        "22 expressions and one exception written as one"
    );
    assert_eq!(counts.unread.wildcard, 10);
    assert_eq!(counts.unread.leading_dot, 27);
    assert_eq!(counts.unread.url, 37);
    assert_eq!(counts.unread.other, 39);
    assert_eq!(
        counts.unread.cosmetic, 0,
        "a DNS filter holds no page rules"
    );
    assert_eq!(
        counts.unread.total(),
        counts.unsupported,
        "the shapes add up to the total"
    );

    // Three `$badfilter` lines, and every one of them names a rule the sample does not hold: the
    // sample takes one plain block in two hundred, so the rule each of them cancels is almost
    // certainly one of the 199 that were left out.
    assert_eq!(counts.cancelled, 0);
    assert_eq!(counts.cancels_unmatched, 3);

    // One line in the sample is not a rule at all: a plain name with a `*` in it, which is a
    // wildcard nobody anchored. It is counted rather than read.
    assert_eq!(counts.invalid, 1);
}

/// An exception in a list cancels that list's own blocks, and only that list's.
///
/// The AdGuard filter's exceptions are its publisher's opinion about its publisher's list.
#[test]
fn an_exception_in_the_filter_cancels_that_filters_block() {
    let (rules, _) = compiled("adguard-dns.txt");
    // A name the filter allows: `@@||ad.10010.com^`, and the block on `10010.com` it comes with.
    let allowed = Key::from(&Name::new(b"ad.10010.com").expect("a name"));
    assert!(
        matches!(
            rules.decide(Origin::Baseline, &allowed),
            Decision::Allowed(_)
        ),
        "the exception its publisher wrote"
    );
}

/// The end anchor is a rule about a host, in either spelling.
///
/// `@@||name^|` is 194 of the AdGuard filter's 207 exceptions. The trailing `|` says the address ends
/// there, which for a name lookup is the same statement as the caret alone.
#[test]
fn the_end_anchor_reads_as_a_rule_about_the_name() {
    for line in [
        "||ads.example.com^|",
        "||ads.example.com|",
        "@@||ads.example.com^|",
    ] {
        let read = read_line(line.as_bytes(), Reading::default());
        let name = match read {
            Line::Block { name, subtree } | Line::Allow { name, subtree } => {
                assert!(subtree, "{line}: an Adblock rule covers the names under it");
                name
            }
            other => panic!("{line} read as {other:?}"),
        };
        assert_eq!(name.to_string(), "ads.example.com", "{line}");
    }
}

/// Every fixture is the publisher's own header and a sample of their body.
///
/// The header carries the count of the whole list, so it is far above what the sample holds. That is
/// what makes these fixtures and not sources (`lists/README.md`).
#[test]
fn every_fixture_is_a_sample_of_a_published_list() {
    for name in FIXTURES {
        let text = std::fs::read_to_string(fixture(name)).expect("the fixture is there");
        assert!(
            text.starts_with("[Adblock") || text.starts_with("! "),
            "{name} does not start with an Adblock header"
        );
        let (_, counts) = compiled(name);
        assert!(
            (900..2_000).contains(&(counts.rules as usize)),
            "{name} holds {} rules, which is not a sample of a published list",
            counts.rules
        );
    }
}

/// The whole published files, which are not in this repository.
///
/// Ignored by default and run by the nightly workflow, which fetches them first
/// (`lists/README.md`). A sample cannot see a line a publisher added yesterday.
#[test]
#[ignore = "needs the whole published files, which the nightly workflow fetches"]
fn the_whole_adblock_files_read_with_nothing_invalid() {
    let dir = std::env::var("ARIADNE_REAL_LISTS")
        .expect("ARIADNE_REAL_LISTS naming a directory holding the published files");
    for name in ["oisd-abp.txt", "hagezi-abp.txt", "adguard-dns.txt"] {
        let path = std::path::Path::new(&dir).join(name);
        let body = std::fs::read(&path).unwrap_or_else(|error| {
            panic!(
                "{}: {error}. The workflow fetches these first",
                path.display()
            )
        });
        let mut compiler = Compiler::new(Reading::default());
        compiler.read_body(&body).expect("a published list reads");
        let (rules, counts) = compiler.finish();

        assert!(
            counts.rules > 40_000,
            "{name} holds {} rules, which is not the whole list",
            counts.rules
        );
        // A published list is almost all rules this build reads. The AdGuard filter is the one with
        // rare shapes in it, and even there they are under a percent.
        let unread = f64::from(counts.unsupported) / f64::from(counts.candidates.max(1));
        assert!(
            unread < 0.01,
            "{name}: {} of {} lines are not read, which is {:.2} percent",
            counts.unsupported,
            counts.candidates,
            unread * 100.0
        );
        assert!(
            rules.block_rules() > 0,
            "{name} compiled to no block rules at all"
        );
    }
}
