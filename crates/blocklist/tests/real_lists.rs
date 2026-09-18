//! The reader against the four files it was built for.
//!
//! Two publishers, two spellings each: HaGeZi's `wildcard/pro.txt` and
//! `wildcard/pro-onlydomains.txt`, and oisd small's `domainswild` and `domainswild2`. A unit
//! test proves a rule this crate invented reads the way this crate meant. These prove the
//! formats the publishers ship, so a publisher who changes one breaks a test rather than a
//! house.
//!
//! What runs here and what runs nightly answer different questions. The bodies in `lists/` are
//! samples of the published bodies (`lists/README.md`), and every test but one reads them.
//! `the_whole_published_files_read_with_nothing_invalid` reads the whole files, which are not
//! in the repository, so it is ignored by default and the nightly workflow fetches them and
//! runs it. A sample cannot see a line a publisher added yesterday. A copy of the whole file
//! in the repository cannot either, because it is a copy of one day. So the nightly fetch is
//! what watches the publishers, and the samples are what every run checks.
//!
//! Every number here is counted from the file in front of the test. A count the reader
//! produced cannot check a count the reader produced.

// A test panics where a program answers. A fixture it cannot read is a test that proves
// nothing, and the message says which file failed.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use blocklist::{Compiler, Counts, Decision, Key, Origin, Reading, Rules};

/// The four files, by the name each publisher gives its own.
const FIXTURES: [&str; 4] = [
    "hagezi-pro.txt",
    "hagezi-pro-onlydomains.txt",
    "oisd-domainswild.txt",
    "oisd-domainswild2.txt",
];

/// The two spellings of one publisher's list.
const PAIRS: [(&str, &str); 2] = [
    ("hagezi-pro.txt", "hagezi-pro-onlydomains.txt"),
    ("oisd-domainswild.txt", "oisd-domainswild2.txt"),
];

/// How many rules a sample holds, either side of it.
///
/// The step is fixed and both lists grow slowly, so this is a wide range that a sample of the
/// real thing sits inside and a truncated or half-written file does not. Nothing else pinned
/// the size of these files. Found by review.
const SAMPLE_RULES: std::ops::Range<usize> = 900..2_000;

/// The smallest count a header of one of these lists declares.
///
/// The whole files hold 224,572 and 56,071 today. This is what says a fixture came from a
/// published list rather than from somebody's own short file.
const LEAST_DECLARED: u32 = 40_000;

/// The longest name a DNS name can be, in the text form a list writes.
const MAX_TEXT: usize = 253;

/// Where the samples live.
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/lists")
        .join(name)
}

/// One file compiled, with its counts.
fn compile(path: &Path) -> (Rules, Counts) {
    let body = std::fs::read(path)
        .unwrap_or_else(|error| panic!("{} does not read: {error}", path.display()));
    let mut compiler = Compiler::new(Reading::default());
    compiler
        .read_body(&body)
        .unwrap_or_else(|error| panic!("{} did not fit: {error}", path.display()));
    compiler.finish()
}

/// What the test itself expects of a file, worked out without the crate under test.
struct Expected {
    lines: u32,
    /// Comments and blank lines, which is what a header is made of.
    ignored: u32,
    /// Every name the body names, in the order they appear.
    names: Vec<String>,
    /// Those names without the repeats.
    unique: BTreeSet<String>,
    /// The count the publisher's own header declares, which is the whole file's count.
    declared: u32,
}

fn expected(path: &Path) -> Expected {
    let text = std::fs::read_to_string(path).expect("a file of text");
    let text = text.strip_suffix('\n').unwrap_or(&text);
    let mut ignored = 0;
    let mut lines = 0;
    let mut names = Vec::new();
    let mut declared = None;
    for line in text.split('\n') {
        lines += 1;
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with('#') {
            ignored += 1;
            // Both publishers declare the count, and each spells the key its own way.
            if let Some(after) = line
                .strip_prefix("# Number of entries:")
                .or_else(|| line.strip_prefix("# Entries:"))
                && let Ok(count) = after.trim().parse::<u32>()
            {
                declared = Some(count);
            }
            continue;
        }
        names.push(line.strip_prefix("*.").unwrap_or(line).to_string());
    }
    let unique = names.iter().cloned().collect();
    Expected {
        lines,
        ignored,
        names,
        unique,
        declared: declared.unwrap_or_else(|| panic!("{} declares no count", path.display())),
    }
}

/// Every line of a published body is a rule, and the rule is the name on the line.
///
/// Nothing invalid and nothing unsupported is half of it. The other half is that each name is
/// blocked afterwards: the counts alone pass against a reader that turns every name into a
/// different name, one for one. Found by review.
#[test]
fn every_line_of_a_published_body_is_a_rule() {
    for name in FIXTURES {
        let path = fixture(name);
        let want = expected(&path);
        let (rules, counts) = compile(&path);

        assert_eq!(counts.invalid, 0, "{name} holds a line this build refused");
        assert_eq!(
            counts.unsupported, 0,
            "{name} holds a line this build does not read"
        );
        assert_eq!(counts.lines, want.lines, "{name}");
        assert_eq!(
            counts.ignored, want.ignored,
            "{name}: the header is what is ignored, and nothing else is"
        );
        assert_eq!(
            counts.candidates,
            u32::try_from(want.names.len()).unwrap(),
            "{name}: every line that is not the header is a rule somebody wrote"
        );
        assert_eq!(
            counts.rules,
            u32::try_from(want.unique.len()).unwrap(),
            "{name}"
        );
        assert_eq!(
            counts.duplicates,
            u32::try_from(want.names.len() - want.unique.len()).unwrap(),
            "{name}"
        );

        // Both publishers ship names, not exact entries, so every rule covers the subtree.
        assert_eq!(rules.block_rules(), want.unique.len(), "{name}");
        assert_eq!(rules.allow_rules(), 0, "{name} holds no allow rule");

        // And every one of those names is blocked, which is what the counts do not say.
        for held in &want.unique {
            assert!(
                matches!(
                    rules.decide(Origin::Baseline, &key(held)),
                    Decision::Blocked(_)
                ),
                "{name} holds {held} and does not block it"
            );
        }
    }
}

/// The two spellings of one list compile to the same thing.
///
/// `*.example.com` and `example.com` are one rule written two ways, and a publisher offers
/// both so that every reader has one it takes. A build that read them differently would block
/// different names for two files a publisher calls one list.
#[test]
fn the_two_spellings_of_one_list_hold_the_same_rules() {
    for (wildcard, plain) in PAIRS {
        let (with_star, starred) = compile(&fixture(wildcard));
        let (without, plainly) = compile(&fixture(plain));
        assert_eq!(
            with_star, without,
            "{wildcard} and {plain} are the same rules written two ways"
        );
        assert_eq!(starred.rules, plainly.rules, "{wildcard} and {plain}");
    }
}

/// The promise in oisd's own header holds, in the words the header uses.
///
/// The header states it in one line, with names in quotation marks: the entry, the name under
/// it, and the name that ends the same way and is a different name. The test takes those names
/// out of the line rather than repeating them here, so a publisher who changes the example
/// changes what this proves. Found by review of a version that hard-coded them.
#[test]
fn the_publishers_own_promise_holds() {
    let text = std::fs::read_to_string(fixture("oisd-domainswild2.txt")).expect("a file of text");
    let promise = text
        .lines()
        .find(|line| line.starts_with("# Entry:"))
        .expect("the header line that states the promise");
    let quoted: Vec<&str> = promise
        .split('"')
        .skip(1)
        .step_by(2)
        .filter(|held| held.contains('.'))
        .collect();
    let [entry, itself, under, beside] = quoted.as_slice() else {
        panic!("the promise names {} quoted names: {promise}", quoted.len());
    };
    assert_eq!(
        entry, itself,
        "the promise starts with the entry: {promise}"
    );
    assert!(
        promise.contains(&format!("not \"{beside}\"")),
        "the last name is the one it does not block: {promise}"
    );

    let mut compiler = Compiler::new(Reading::default());
    compiler
        .read_body(format!("{entry}\n").as_bytes())
        .expect("room for it");
    let (rules, _) = compiler.finish();

    assert!(
        matches!(
            rules.decide(Origin::Baseline, &key(itself)),
            Decision::Blocked(_)
        ),
        "{itself} is the entry itself"
    );
    assert!(
        matches!(
            rules.decide(Origin::Baseline, &key(under)),
            Decision::Blocked(_)
        ),
        "{under} is under the entry"
    );
    assert_eq!(
        rules.decide(Origin::Baseline, &key(beside)),
        Decision::Unlisted,
        "{beside} ends the same way and is a different name"
    );
}

/// The names in a real list that a name rule can get wrong, and the shape of the sample.
///
/// A published list is not a list of `example.com`. It holds punycode, a name of a hundred
/// characters and a name of twelve labels, and each of those is a bound this crate enforces.
/// The test takes them out of the file, so a publisher adding a stranger name tests that name
/// too. The counts at the top hold the sample itself to its shape, because a fixture that was
/// refreshed wrongly is a test that passes for the wrong reason. Found by review.
#[test]
fn the_hardest_names_in_a_real_list_are_rules() {
    for name in FIXTURES {
        let path = fixture(name);
        let want = expected(&path);
        let (rules, _) = compile(&path);

        assert!(
            SAMPLE_RULES.contains(&want.unique.len()),
            "{name} holds {} rules, and a sample of a published list holds {SAMPLE_RULES:?}",
            want.unique.len()
        );
        assert!(
            want.declared >= LEAST_DECLARED,
            "{name} declares {} entries, so it is not one of the published lists",
            want.declared
        );

        let punycode: Vec<&String> = want
            .names
            .iter()
            .filter(|held| held.contains("xn--"))
            .collect();
        assert!(
            punycode.len() >= 3,
            "{name}: the sample lost its punycode names"
        );
        let longest = want.names.iter().max_by_key(|held| held.len()).unwrap();
        let deepest = want
            .names
            .iter()
            .max_by_key(|held| held.matches('.').count())
            .unwrap();
        assert!(
            longest.len() >= 60,
            "{name}: the longest name in the sample is {} characters",
            longest.len()
        );
        assert!(
            deepest.matches('.').count() >= 6,
            "{name}: the deepest name in the sample has {} labels",
            deepest.matches('.').count() + 1
        );

        for held in punycode.into_iter().chain([longest, deepest]) {
            assert!(
                matches!(
                    rules.decide(Origin::Baseline, &key(held)),
                    Decision::Blocked(_)
                ),
                "{name} holds {held} and does not block it"
            );

            // And the label boundary holds for a real name as well as for `example.com`. A
            // name under it is blocked, and a name that only shares the bytes is not.
            let under = format!("under.{held}");
            if under.len() <= MAX_TEXT {
                assert!(
                    matches!(
                        rules.decide(Origin::Baseline, &key(&under)),
                        Decision::Blocked(_)
                    ),
                    "{name}: {under} is under a rule"
                );
            }
            let beside = format!("x{held}");
            if beside.len() <= MAX_TEXT && !want.unique.contains(&beside) {
                assert_eq!(
                    rules.decide(Origin::Baseline, &key(&beside)),
                    Decision::Unlisted,
                    "{name}: {beside} is not under {held}"
                );
            }
        }
    }
}

/// What each publisher declares in their own header, read by this build.
///
/// The samples keep the header verbatim, so this is the real thing rather than a header a test
/// wrote. The count is the whole file's, which is what makes the samples a test of the declared
/// count gate as well (`lists/README.md`).
#[test]
fn every_header_declares_what_this_build_reads() {
    for name in FIXTURES {
        let path = fixture(name);
        let body = std::fs::read(&path).expect("the fixture");
        let found = blocklist::header::read(&body);
        let want = expected(&path);

        assert_eq!(
            found.declared,
            Some(want.declared),
            "{name}: the count this build reads is not the one the header declares"
        );
        assert!(
            found.expires.is_some_and(|minutes| minutes >= 60),
            "{name}: both publishers declare an expiry of an hour or more, and this read {:?}",
            found.expires
        );
        let title = found.title.expect("both publishers name their list");
        assert!(!title.is_empty(), "{name}");
        assert!(
            found.version.is_some(),
            "{name}: both publishers version their file"
        );

        // The title is the publisher's own, not a line from somewhere else in the header.
        let named = match name.starts_with("hagezi") {
            true => "HaGeZi",
            false => "oisd",
        };
        assert!(title.contains(named), "{name}: the title reads as {title}");
    }
}

/// The whole published files, held to the count each publisher declares.
///
/// Ignored by default: the four files are eleven megabytes, so they stay out of a repository of
/// three (`lists/README.md`). This is what proves a sample is not hiding a line the reader
/// refuses, and the nightly workflow fetches the files and runs it. By hand:
/// `ARIADNE_REAL_LISTS=/tmp/lists cargo test -p blocklist --test real_lists -- --ignored`
#[test]
#[ignore = "needs the whole published files, which are not in the repository"]
fn the_whole_published_files_read_with_nothing_invalid() {
    let root = std::env::var("ARIADNE_REAL_LISTS")
        .expect("ARIADNE_REAL_LISTS naming a directory holding the four published files");
    let root = Path::new(&root);
    for name in FIXTURES {
        let path = root.join(name);
        let want = expected(&path);
        let (rules, counts) = compile(&path);
        assert_eq!(counts.invalid, 0, "{name}");
        assert_eq!(counts.unsupported, 0, "{name}");

        // The number the publisher wrote in its own header, which is the whole reason to read
        // the whole file. A sample cannot check this.
        assert_eq!(
            counts.rules, want.declared,
            "{name} declares {} entries and this read {}",
            want.declared, counts.rules
        );
        assert_eq!(rules.block_rules(), usize::try_from(want.declared).unwrap());
        println!("{name}: {} rules, nothing invalid", want.declared);
    }

    // And the two spellings of the whole files agree, not only of the samples. Equal counts
    // are not equal rules. Found by review.
    for (wildcard, plain) in PAIRS {
        let (with_star, _) = compile(&root.join(wildcard));
        let (without, _) = compile(&root.join(plain));
        assert_eq!(with_star, without, "{wildcard} and {plain}");
    }
}

/// A key for a name written the way an operator writes it.
///
/// Built from the labels rather than from a `Name`, because `Key::from(&Name)` copies the bytes
/// the compiler already made. Two encoders that share one mistake agree with each other, which
/// is the symmetric test `00-project/06-rust-style.md` refuses. This is the path a query takes:
/// labels off a wire name, encoded here. Found by review.
fn key(text: &str) -> Key {
    Key::new(text.split('.').map(str::as_bytes)).unwrap_or_else(|| panic!("a key for {text}"))
}
