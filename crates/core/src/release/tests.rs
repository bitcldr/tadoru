#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

fn tag(text: &str) -> Version {
    Version::parse_tag(text).unwrap_or_else(|problem| panic!("{text}: {problem}"))
}

fn running(text: &str) -> Version {
    Version::parse(text).unwrap_or_else(|problem| panic!("{text}: {problem}"))
}

/// The flags of a release that the feed marks as neither a draft nor a pre-release.
const NEITHER: ReleaseFlags = ReleaseFlags {
    draft: false,
    prerelease: false,
};
/// The flags of a release that the feed marks `prerelease: true`.
const FLAGGED: ReleaseFlags = ReleaseFlags {
    draft: false,
    prerelease: true,
};
/// The flags of a draft.
const DRAFT: ReleaseFlags = ReleaseFlags {
    draft: true,
    prerelease: false,
};

fn release(text: &str, flags: ReleaseFlags) -> Release {
    Release::new(text, flags).unwrap_or_else(|problem| panic!("{text}: {problem}"))
}

/// Asserts that each version of `chain` comes before every later one, both ways round.
fn assert_in_order(chain: &[&str]) {
    for (at, low) in chain.iter().enumerate() {
        for high in &chain[at + 1..] {
            assert_eq!(tag(low).cmp(&tag(high)), Ordering::Less, "{low} < {high}");
            assert_eq!(
                tag(high).cmp(&tag(low)),
                Ordering::Greater,
                "{high} > {low}"
            );
            assert_ne!(tag(low), tag(high), "{low} != {high}");
        }
    }
}

#[test]
fn the_examples_of_section_11_are_in_order() {
    // Items 2 to 4 of section 11 of Semantic Versioning 2.0.0, joined into one chain.
    assert_in_order(&[
        "v1.0.0-alpha",
        "v1.0.0-alpha.1",
        "v1.0.0-alpha.beta",
        "v1.0.0-beta",
        "v1.0.0-beta.2",
        "v1.0.0-beta.11",
        "v1.0.0-rc.1",
        "v1.0.0",
        "v2.0.0",
        "v2.1.0",
        "v2.1.1",
    ]);
}

#[test]
fn the_rules_of_section_11_hold_beyond_its_examples() {
    // Numbers compare as numbers, not as text.
    assert_in_order(&["v1.9.0", "v1.10.0", "v9999999999999999999.0.0"]);
    assert_in_order(&["v1.0.0-alpha.9", "v1.0.0-alpha.10"]);
    // A numeric identifier comes before an alphanumeric one, even a `-` that is below `0` in ASCII.
    assert_in_order(&["v1.0.0-0", "v1.0.0--", "v1.0.0-A", "v1.0.0-a"]);
    // Alphanumeric identifiers compare in the order of ASCII: `-` (45) before `0` (48).
    assert_in_order(&["v1.0.0-a-", "v1.0.0-a0", "v1.0.0-aa"]);
    // A larger set comes after a smaller one that it starts with.
    assert_in_order(&["v1.0.0-1", "v1.0.0-1.0", "v1.0.0-1.0.0"]);
}

#[test]
fn build_metadata_takes_no_part_in_the_order() {
    // The examples of build metadata of section 10, each against the tag of its version.
    for (text, release) in [
        ("1.0.0+20130313144700", "v1.0.0"),
        ("1.0.0+21AF26D3----117B344092BD", "v1.0.0"),
        ("1.0.0-alpha+001", "v1.0.0-alpha"),
        ("1.0.0-beta+exp.sha.5114f85", "v1.0.0-beta"),
    ] {
        assert_eq!(running(text), tag(release), "{text} = {release}");
        assert_eq!(running(text).cmp(&tag(release)), Ordering::Equal);
        assert_eq!(running(text).to_string(), &release[1..]);
    }
    assert_eq!(running("1.0.0+a"), running("1.0.0+b"));
    // The control: the pre-release part before the `+` does count.
    assert!(running("1.0.0-beta+exp") < tag("v1.0.0"));
}

#[test]
fn the_running_version_of_this_build_reads() {
    let version = running(env!("CARGO_PKG_VERSION"));
    assert_eq!(
        format!("{version}"),
        env!("CARGO_PKG_VERSION").split('+').next().unwrap()
    );
}

#[test]
fn a_tag_outside_the_grammar_or_its_bounds_is_refused() {
    use VersionPart::*;
    use VersionProblem::*;
    let long = format!("v1.0.0-{}", "a".repeat(58));
    let long_pre = format!("v1.0.0-{}", "a".repeat(49));
    let cases: &[(&str, VersionProblem)] = &[
        ("v1.0.0+build", BuildMetadata),
        ("v1.0.0-rc.1+build.5", BuildMetadata),
        ("v+1.0.0", BuildMetadata),
        ("v01.0.0", LeadingZero(Major)),
        ("v1.00.0", LeadingZero(Minor)),
        ("v1.0.00", LeadingZero(Patch)),
        ("v1.0.0-alpha.01", LeadingZero(Pre(1))),
        ("v12345678901234567890.0.0", TooManyDigits(Major)),
        ("v1.0.12345678901234567890", TooManyDigits(Patch)),
        ("v1.0.0-12345678901234567890", TooManyDigits(Pre(0))),
        ("v1.0.0-", Empty(Pre(0))),
        ("v1.0.0-alpha..1", Empty(Pre(1))),
        ("v1.0.0-alpha.", Empty(Pre(1))),
        ("v1..0", Empty(Minor)),
        ("v", Empty(Major)),
        ("v-1.0.0", Empty(Major)),
        ("v1.0.0-\u{e9}", NotAscii { at: 7 }),
        ("v\u{ff11}.0.0", NotAscii { at: 1 }),
        (long.as_str(), TooLong { length: 65 }),
        (long_pre.as_str(), PreTooLong { length: 49 }),
        ("1.0.0", NoPrefix),
        ("V1.0.0", NoPrefix),
        ("v1", Missing(Minor)),
        ("v1.0", Missing(Patch)),
        (
            "v1.0.0.0",
            Unexpected {
                part: Patch,
                found: '.',
            },
        ),
        (
            "v1.0.0 ",
            Unexpected {
                part: Patch,
                found: ' ',
            },
        ),
        (
            "v 1.0.0",
            Unexpected {
                part: Major,
                found: ' ',
            },
        ),
        (
            "vv1.0.0",
            Unexpected {
                part: Major,
                found: 'v',
            },
        ),
        (
            "v1.0.0-al_pha",
            Unexpected {
                part: Pre(0),
                found: '_',
            },
        ),
    ];
    for (text, problem) in cases {
        assert_eq!(Version::parse_tag(text).as_ref(), Err(problem), "{text}");
        assert_eq!(Release::new(text, NEITHER).as_ref(), Err(problem), "{text}");
    }
}

#[test]
fn a_refusal_names_its_part_in_words() {
    use VersionPart::*;
    use VersionProblem::*;
    assert_eq!(Missing(Minor).to_string(), "the minor number is missing");
    assert_eq!(
        Unexpected {
            part: Pre(1),
            found: '_'
        }
        .to_string(),
        "pre-release identifier 2 holds '_', which the grammar does not allow there"
    );
    assert_eq!(
        TooLong { length: 65 }.to_string(),
        "the tag is 65 bytes, and a tag has at most 64"
    );
    assert_eq!(
        Version::parse_tag("v1.0").unwrap_err().to_string(),
        "the patch number is missing"
    );
}

#[test]
fn a_tag_at_its_bounds_reads() {
    // The controls of the refusals: each sits at a bound, or holds what the grammar allows.
    let at_64 = "v1234567890123456789.1234567890123456789.1234567890123456789-abc";
    let pre_48 = format!("v1.0.0-{}", "a".repeat(48));
    for text in [
        at_64,
        &pre_48,
        "v0.0.0",
        "v1.0.0-0",
        "v1.0.0-0a",
        "v1.0.0-alpha-1",
        "v1.0.0---",
        "v1.0.0-9999999999999999999",
    ] {
        assert_eq!(format!("v{}", tag(text)), text);
    }
    assert_eq!(at_64.len(), 64);
}

#[test]
fn the_running_version_reads_its_build_metadata_by_the_grammar() {
    use VersionPart::*;
    use VersionProblem::*;
    for (text, problem) in [
        ("1.0.0+", Empty(Build(0))),
        ("1.0.0+a..b", Empty(Build(1))),
        (
            "1.0.0+a_b",
            Unexpected {
                part: Build(0),
                found: '_',
            },
        ),
        (
            "1.0.0+a+b",
            Unexpected {
                part: Build(0),
                found: '+',
            },
        ),
        ("1.0.0+\u{e9}", NotAscii { at: 6 }),
        (
            "v1.0.0",
            Unexpected {
                part: Major,
                found: 'v',
            },
        ),
    ] {
        assert_eq!(Version::parse(text), Err(problem), "{text}");
    }
    // Build identifiers may have leading zeros.
    assert_eq!(running("1.0.0+001.0a"), tag("v1.0.0"));
}

#[test]
fn either_the_tag_or_the_flag_makes_a_pre_release() {
    assert!(release("v2.0.0-alpha.1", NEITHER).prerelease());
    assert!(release("v2.0.0", FLAGGED).prerelease());
    assert!(release("v2.0.0-alpha.1", FLAGGED).prerelease());
    // The control: neither.
    assert!(!release("v2.0.0", NEITHER).prerelease());
}

fn newest(releases: &[Release], now: &str, prereleases: Prereleases) -> Option<(String, bool)> {
    Newest::of(releases, &running(now), prereleases)
        .map(|newest| (newest.version().to_string(), newest.newer()))
}

#[test]
fn a_pre_release_by_tag_or_by_flag_counts_only_where_pre_releases_count() {
    let set = [
        release("v2.0.0-alpha.1", NEITHER),
        release("v2.1.0", FLAGGED),
        release("v1.5.0", NEITHER),
    ];
    assert_eq!(
        newest(&set, "1.0.0", Prereleases::Skip),
        Some(("1.5.0".to_owned(), true))
    );
    assert_eq!(
        newest(&set, "1.0.0", Prereleases::Count),
        Some(("2.1.0".to_owned(), true))
    );
    // Each mismatch alone: without the other, it is still skipped.
    assert_eq!(newest(&set[..1], "1.0.0", Prereleases::Skip), None);
    assert_eq!(newest(&set[1..2], "1.0.0", Prereleases::Skip), None);
}

/// What `Newest::prerelease` says of the newest of `releases`, counting pre-releases.
fn newest_prerelease(releases: &[Release]) -> Option<bool> {
    Newest::of(releases, &running("1.0.0"), Prereleases::Count).map(|newest| newest.prerelease())
}

#[test]
fn the_newest_says_whether_it_is_a_pre_release_by_tag_or_by_flag() {
    // A plain tag with the flag, and a tag with a part, are pre-releases.
    assert_eq!(newest_prerelease(&[release("v2.0.0", FLAGGED)]), Some(true));
    assert_eq!(
        newest_prerelease(&[release("v2.0.0-rc.1", NEITHER)]),
        Some(true)
    );
    // The control: a plain tag with no flag is not.
    assert_eq!(
        newest_prerelease(&[release("v2.0.0", NEITHER)]),
        Some(false)
    );
    // It reads the flag of the newest, not of another release of the set.
    let set = [release("v2.0.0", NEITHER), release("v1.9.0", FLAGGED)];
    assert_eq!(newest_prerelease(&set), Some(false));
    assert_eq!(newest_prerelease(&[]), None);
}

#[test]
fn a_newer_pre_release_that_is_skipped_leaves_the_stable_one_to_say_false() {
    let set = [release("v2.0.0-rc.1", NEITHER), release("v1.9.0", NEITHER)];
    let prerelease = |prereleases| {
        Newest::of(&set, &running("1.0.0"), prereleases).map(|newest| newest.prerelease())
    };
    assert_eq!(prerelease(Prereleases::Skip), Some(false));
    // The control: counted, the pre-release is the newest.
    assert_eq!(prerelease(Prereleases::Count), Some(true));
}

#[test]
fn a_running_pre_release_counts_pre_releases_with_the_setting_off() {
    let set = [release("v1.0.0-rc.2", NEITHER), release("v0.9.0", NEITHER)];
    assert_eq!(
        newest(&set, "1.0.0-rc.1", Prereleases::from_setting(false)),
        Some(("1.0.0-rc.2".to_owned(), true))
    );
    // The control: a stable running version with the setting off skips it.
    assert_eq!(
        newest(&set, "1.0.0", Prereleases::from_setting(false)),
        Some(("0.9.0".to_owned(), false))
    );
    assert_eq!(
        newest(&set, "1.0.0", Prereleases::from_setting(true)),
        Some(("1.0.0-rc.2".to_owned(), false))
    );
}

#[test]
fn a_draft_never_counts() {
    let set = [release("v3.0.0", DRAFT), release("v2.0.0", NEITHER)];
    // The set keeps the draft, and knows it for one.
    assert!(set[0].draft() && !set[1].draft());
    assert_eq!(
        newest(&set, "1.0.0", Prereleases::Count),
        Some(("2.0.0".to_owned(), true))
    );
    assert_eq!(newest(&set[..1], "1.0.0", Prereleases::Count), None);
    // The control: the same release, not a draft.
    let set = [release("v3.0.0", NEITHER), release("v2.0.0", NEITHER)];
    assert_eq!(
        newest(&set, "1.0.0", Prereleases::Count),
        Some(("3.0.0".to_owned(), true))
    );
}

#[test]
fn a_release_is_newer_only_where_it_is_higher_than_the_running_version() {
    let set = [release("v1.2.0", NEITHER)];
    assert_eq!(
        newest(&set, "1.1.9", Prereleases::Skip),
        Some(("1.2.0".to_owned(), true))
    );
    assert_eq!(
        newest(&set, "1.2.0", Prereleases::Skip),
        Some(("1.2.0".to_owned(), false))
    );
    assert_eq!(
        newest(&set, "1.2.0+build.7", Prereleases::Skip),
        Some(("1.2.0".to_owned(), false))
    );
    assert_eq!(
        newest(&set, "1.2.0-rc.1", Prereleases::Skip),
        Some(("1.2.0".to_owned(), true))
    );
    assert_eq!(newest(&[], "1.0.0", Prereleases::Count), None);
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
        ((self.next() >> 11) % bound as u64) as usize
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
}

const CASES: usize = 10_000;

/// Numbers and identifiers few enough that equal versions are drawn often.
const NUMBERS: &[&str] = &["0", "1", "2", "9", "10", "11", "9999999999999999999"];
const IDENTIFIERS: &[&str] = &[
    "0", "1", "2", "9", "10", "11", "alpha", "beta", "rc", "a", "A", "-", "a-", "a0", "0a",
];

/// The parts of a drawn version as text, which the reference order reads. A drawn version can be
/// longer than a tag, so the order properties read it as the running version.
type Parts = ([String; 3], Vec<String>);

fn draw_version(draws: &mut Draws) -> (String, Parts) {
    let numbers = [(); 3].map(|()| draws.pick(NUMBERS).to_owned());
    let pre: Vec<String> = (0..draws.below(4))
        .map(|_| draws.pick(IDENTIFIERS).to_owned())
        .collect();
    let mut text = numbers.join(".");
    if !pre.is_empty() {
        text = format!("{text}-{}", pre.join("."));
    }
    (text, (numbers, pre))
}

/// Text to read as a tag: arbitrary bytes, a soup of the bytes of the grammar, or a drawn version
/// with a byte changed, a build part or a long tail.
fn draw_text(draws: &mut Draws) -> String {
    match draws.below(4) {
        0 => {
            let bytes: Vec<u8> = (0..draws.below(90)).map(|_| draws.next() as u8).collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        1 => (0..draws.below(90))
            .map(|_| draws.pick(&["v", "0", "1", "9", ".", "-", "+", "a", "Z", "_", "\u{e9}"]))
            .collect(),
        _ => {
            let mut text = format!("v{}", draw_version(draws).0);
            match draws.below(4) {
                0 => text.push_str(&format!(
                    "+{}",
                    draws.pick(&["", "001", "exp.sha", "a.", "a..b", "x-y", "a_b"])
                )),
                1 => text.push_str(&format!(".{}", "a".repeat(draws.below(60)))),
                2 => {
                    let at = draws.below(text.len());
                    text.replace_range(at..=at, draws.pick(&["", "0", "11", ".", "-", "+", "x"]));
                }
                _ => {}
            }
            text
        }
    }
}

type Reader = dyn Fn(&str) -> Result<Version, VersionProblem>;

/// Whether `text` is `MAJOR.MINOR.PATCH` and an optional pre-release part, by the grammar and its
/// bounds, judged on the text alone.
fn holds_the_grammar(text: &str) -> bool {
    let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    let number = |part: &str| {
        !part.is_empty()
            && digits(part)
            && part.len() <= 19
            && (part == "0" || !part.starts_with('0'))
    };
    let identifier = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    };
    let (numbers, pre) = text
        .split_once('-')
        .map_or((text, None), |(a, b)| (a, Some(b)));
    let numbers: Vec<&str> = numbers.split('.').collect();
    numbers.len() == 3
        && numbers.iter().all(|part| number(part))
        && pre.is_none_or(|pre| {
            pre.len() <= 48
                && pre
                    .split('.')
                    .all(|part| identifier(part) && (!digits(part) || number(part)))
        })
}

/// Where a reader refuses `text` that holds a byte that is not ASCII, the refusal names the first
/// such byte.
fn names_the_first_wide_byte(text: &str, refused: &VersionProblem) -> bool {
    match text.bytes().position(|byte| !byte.is_ascii()) {
        Some(at) => *refused == VersionProblem::NotAscii { at },
        None => true,
    }
}

/// Reads drawn text with both readers, and gives the first that takes or refuses a text against
/// the grammar and its bounds, judged on the text alone. The counts are the tags taken, the tags
/// refused, and the running versions taken with build metadata.
fn bounds_hold(tag_reader: &Reader, running_reader: &Reader) -> Result<[usize; 3], String> {
    let mut draws = Draws(0x9e37_79b9_7f4a_7c15);
    let mut counts = [0; 3];
    for case in 0..CASES {
        let text = draw_text(&mut draws);
        match tag_reader(&text) {
            Ok(version) => {
                counts[0] += 1;
                // The tag is the version written back with its `v`, so it holds no build part and
                // no byte that the version does not hold.
                let fits = text.len() <= 64
                    && text.strip_prefix('v').is_some_and(holds_the_grammar)
                    && format!("v{version}") == text;
                if !fits {
                    return Err(format!("case {case}: the tag {text:?} reads as {version}"));
                }
            }
            Err(refused) => {
                counts[1] += 1;
                // A tag of the bounds and of ASCII that holds a `+` is refused for its build part.
                let built = text.len() <= 64
                    && text.is_ascii()
                    && text.starts_with('v')
                    && text.contains('+');
                if (text.len() <= 64 && !names_the_first_wide_byte(&text, &refused))
                    || (built && refused != VersionProblem::BuildMetadata)
                {
                    return Err(format!(
                        "case {case}: the tag {text:?} is refused: {refused}"
                    ));
                }
            }
        }
        let text = text.strip_prefix('v').unwrap_or(&text);
        match running_reader(text) {
            Ok(version) => {
                let (core, build) = text
                    .split_once('+')
                    .map_or((text, None), |(a, b)| (a, Some(b)));
                counts[2] += usize::from(build.is_some());
                let build_holds = build.is_none_or(|build| {
                    build.split('.').all(|part| {
                        !part.is_empty()
                            && part
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                    })
                });
                if !holds_the_grammar(core) || !build_holds || version.to_string() != core {
                    return Err(format!(
                        "case {case}: the version {text:?} reads as {version}"
                    ));
                }
            }
            Err(refused) => {
                if !names_the_first_wide_byte(text, &refused) {
                    return Err(format!(
                        "case {case}: the version {text:?} is refused: {refused}"
                    ));
                }
            }
        }
    }
    Ok(counts)
}

#[test]
fn the_readers_never_panic_and_keep_the_grammar_and_its_bounds() {
    let [taken, refused, built] = bounds_hold(&Version::parse_tag, &Version::parse).unwrap();
    assert!(
        taken > 1_000 && refused > 1_000 && built > 100,
        "{taken} tags taken, {refused} refused, {built} versions taken with build metadata"
    );
}

#[test]
fn the_property_of_the_bounds_finds_a_reader_without_them() {
    // A reader of a tag that takes a build part and any length.
    let loose = |text: &str| {
        text.strip_prefix('v')
            .map_or(Err(VersionProblem::NoPrefix), Version::parse)
    };
    assert!(bounds_hold(&loose, &Version::parse).is_err());
    // A reader of the running version that takes any build part.
    let any_build = |text: &str| Version::parse(text.split('+').next().unwrap_or(text));
    assert!(bounds_hold(&Version::parse_tag, &any_build).is_err());
    // Readers that refuse a byte that is not ASCII with another refusal.
    let unnamed = |text: &str| Version::parse_tag(&text.replace(|c: char| !c.is_ascii(), "_"));
    assert!(bounds_hold(&unnamed, &Version::parse).is_err());
}

/// The order of section 11, part by part, on the text of the parts.
fn reference(one: &Parts, two: &Parts) -> Ordering {
    let number = |text: &str| text.parse::<u64>().unwrap();
    for (a, b) in one.0.iter().zip(&two.0) {
        match number(a).cmp(&number(b)) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    match (one.1.is_empty(), two.1.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    let numeric = |text: &str| text.bytes().all(|byte| byte.is_ascii_digit());
    for (a, b) in one.1.iter().zip(&two.1) {
        let order = match (numeric(a), numeric(b)) {
            (true, true) => number(a).cmp(&number(b)),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => a.as_bytes().cmp(b.as_bytes()),
        };
        if order != Ordering::Equal {
            return order;
        }
    }
    one.1.len().cmp(&two.1.len())
}

type Order = dyn Fn(&Version, &Version) -> Ordering;

/// Three drawn versions, read as the running version. Each after the first is the one before it
/// one time in four, so equal pairs are drawn often. Another time in four it has the numbers of
/// the one before it and a pre-release part of its own, so the parts of pre-release are compared
/// often.
fn draw_case(draws: &mut Draws) -> [(Version, Parts); 3] {
    let mut drawn: Vec<(String, Parts)> = vec![draw_version(draws)];
    for _ in 0..2 {
        let before = drawn[drawn.len() - 1].clone();
        let next = match draws.below(4) {
            0 => before,
            1 => {
                let (_, (_, pre)) = draw_version(draws);
                let numbers = before.1.0;
                let mut text = numbers.join(".");
                if !pre.is_empty() {
                    text = format!("{text}-{}", pre.join("."));
                }
                (text, (numbers, pre))
            }
            _ => draw_version(draws),
        };
        drawn.push(next);
    }
    [0, 1, 2].map(|at| (running(&drawn[at].0), drawn[at].1.clone()))
}

/// Draws three versions a case, and gives the first that `check` finds wrong.
fn first_wrong(
    check: impl Fn(&Order, [&(Version, Parts); 3]) -> Option<String>,
    order: &Order,
) -> Option<String> {
    let mut draws = Draws(0x2545_f491_4f6c_dd1d);
    (0..CASES).find_map(|case| {
        let [a, b, c] = draw_case(&mut draws);
        check(order, [&a, &b, &c]).map(|wrong| format!("case {case}: {wrong}"))
    })
}

fn agrees_with_the_reference(order: &Order, [a, b, _]: [&(Version, Parts); 3]) -> Option<String> {
    let (got, want) = (order(&a.0, &b.0), reference(&a.1, &b.1));
    (got != want).then(|| format!("{} against {}: {got:?}, the reference {want:?}", a.0, b.0))
}

fn is_total(order: &Order, [a, b, c]: [&(Version, Parts); 3]) -> Option<String> {
    let (a, b, c) = (&a.0, &b.0, &c.0);
    if (order(a, b) == Ordering::Equal) != (a == b) {
        return Some(format!("{a} against {b}: {:?}", order(a, b)));
    }
    let at_most = |x, y| order(x, y) != Ordering::Greater;
    (at_most(a, b) && at_most(b, c) && !at_most(a, c))
        .then(|| format!("{a} <= {b} <= {c}, not {a} <= {c}"))
}

fn reverses(order: &Order, [a, b, _]: [&(Version, Parts); 3]) -> Option<String> {
    [(&a.0, &b.0), (&a.0, &a.0)].into_iter().find_map(|(x, y)| {
        (order(y, x) != order(x, y).reverse())
            .then(|| format!("{x} against {y}: {:?}", order(x, y)))
    })
}

#[test]
fn the_order_agrees_with_the_reference_is_total_and_reverses() {
    for check in [agrees_with_the_reference, is_total, reverses] {
        assert_eq!(first_wrong(check, &Version::cmp), None);
    }
    // The draws hold each outcome, equal pairs among them.
    let mut draws = Draws(0x2545_f491_4f6c_dd1d);
    let mut outcomes = [0; 3];
    for _ in 0..CASES {
        let [(a, _), (b, _), _] = draw_case(&mut draws);
        outcomes[(a.cmp(&b) as i8 + 1) as usize] += 1;
    }
    assert!(outcomes.iter().all(|count| *count > 100), "{outcomes:?}");
}

/// `order`, but with numeric identifiers compared as text, so `alpha.10` comes before `alpha.9`.
fn as_text(a: &Version, b: &Version) -> Ordering {
    let text = |version: &Version| -> Vec<Identifier> {
        let pre = version.pre.iter();
        pre.map(|identifier| match identifier {
            Identifier::Numeric(number) => Identifier::Alphanumeric(number.to_string()),
            other => other.clone(),
        })
        .collect()
    };
    let (mut a, mut b) = (a.clone(), b.clone());
    (a.pre, b.pre) = (text(&a), text(&b));
    a.cmp(&b)
}

#[test]
fn each_property_of_the_order_finds_a_broken_order() {
    assert!(tag("v1.0.0-alpha.10") > tag("v1.0.0-alpha.9"));
    assert_eq!(
        as_text(&tag("v1.0.0-alpha.10"), &tag("v1.0.0-alpha.9")),
        Ordering::Less
    );
    assert!(first_wrong(agrees_with_the_reference, &as_text).is_some());
    // An order that forgets the pre-release part calls two versions equal that are not.
    let short =
        |a: &Version, b: &Version| (a.major, a.minor, a.patch).cmp(&(b.major, b.minor, b.patch));
    assert!(first_wrong(is_total, &short).is_some());
    // An order in a circle of the major number modulo 3, which is not transitive.
    let circle = |a: &Version, b: &Version| match (a.major % 3, b.major % 3) {
        (x, y) if x == y => a.cmp(b),
        (x, y) if y == (x + 1) % 3 => Ordering::Less,
        _ => Ordering::Greater,
    };
    assert_eq!(first_wrong(reverses, &circle), None);
    assert!(first_wrong(is_total, &circle).is_some());
    // An order that puts a version before itself.
    let before_itself = |a: &Version, b: &Version| match a.cmp(b) {
        Ordering::Equal => Ordering::Less,
        other => other,
    };
    assert!(first_wrong(reverses, &before_itself).is_some());
}

#[test]
fn a_build_of_main_names_its_run() {
    // The two rows of main of the version table, and the other kinds of pre-release.
    for (declared, want) in [
        ("0.1.0", "0.1.0-dev.42"),
        ("3.0.0-alpha.2", "3.0.0-alpha.2.dev.42"),
        ("3.0.0-beta.3", "3.0.0-beta.3.dev.42"),
        ("3.0.0-rc.1", "3.0.0-rc.1.dev.42"),
    ] {
        assert_eq!(dev_version(declared, "42").unwrap(), want, "{declared}");
        assert_eq!(
            effective_version(declared, Some(want)).unwrap(),
            want,
            "{declared}"
        );
    }
}

#[test]
fn a_tag_names_the_declared_version_byte_for_byte() {
    // The two rows of a tag of the version table, and the other kinds of pre-release.
    for declared in ["3.0.0-alpha.2", "3.0.0", "3.0.0-beta.3", "3.0.0-rc.1"] {
        assert_eq!(
            effective_version(declared, Some(declared)).unwrap(),
            declared
        );
    }
}

#[test]
fn without_a_name_the_declared_version_stands() {
    for declared in ["0.1.0", "3.0.0-alpha.2", "0.1.0+local.1"] {
        assert_eq!(effective_version(declared, None).unwrap(), declared);
    }
}

#[test]
fn a_run_number_is_a_positive_decimal() {
    for run in ["0", "01", "", "-1", "4 2", "42\n", "12345678901234567890"] {
        assert_eq!(
            dev_version("0.1.0", run),
            Err(ReleaseNameProblem::Run {
                run: run.to_owned()
            }),
            "{run:?}"
        );
    }
    // 19 digits is the most a number of a version holds.
    assert_eq!(
        dev_version("0.1.0", "1234567890123456789").unwrap(),
        "0.1.0-dev.1234567890123456789"
    );
}

#[test]
fn a_name_of_another_form_is_refused() {
    for name in ["0.1.0-dev.0", "0.1.0-dev.1.more"] {
        assert!(
            matches!(
                effective_version("0.1.0", Some(name)),
                Err(ReleaseNameProblem::Run { .. })
            ),
            "{name}"
        );
    }
    for name in ["0.1.0-nightly.1", "0.1.0-dev", "0.1.1-dev.1", "0.1.0.dev.1"] {
        let refused = effective_version("0.1.0", Some(name));
        assert!(
            matches!(
                refused,
                Err(ReleaseNameProblem::Mismatch { .. } | ReleaseNameProblem::Tag { .. })
            ),
            "{name}: {refused:?}"
        );
    }
    // A leading zero is outside the grammar of a numeric identifier, so the tag refuses it first.
    for name in [
        "",
        "0.1.0-dev.01",
        "0.1.0-dev.1\n",
        "v0.1.0",
        "0.1.0-dev.1+build",
    ] {
        assert!(
            matches!(
                effective_version("0.1.0", Some(name)),
                Err(ReleaseNameProblem::Tag { .. })
            ),
            "{name:?}"
        );
    }
}

#[test]
fn a_name_cannot_drop_a_suffix_or_change_the_declared_version() {
    for name in [
        "3.0.0",
        "3.0.0-dev.42",
        "3.0.0-alpha.3",
        "3.0.0-alpha.3.dev.42",
        "3.0.1-alpha.2.dev.42",
    ] {
        assert_eq!(
            effective_version("3.0.0-alpha.2", Some(name)),
            Err(ReleaseNameProblem::Mismatch {
                name: name.to_owned(),
                declared: "3.0.0-alpha.2".to_owned(),
                separator: '.',
            }),
            "{name}"
        );
    }
    assert_eq!(
        effective_version("0.1.0", Some("0.2.0"))
            .unwrap_err()
            .to_string(),
        "the release name \"0.2.0\" is neither 0.1.0 nor 0.1.0-dev.N"
    );
}

#[test]
fn build_metadata_is_refused_only_with_a_name() {
    let refused = ReleaseNameProblem::BuildMetadata {
        declared: "0.1.0+local.1".to_owned(),
    };
    assert_eq!(
        effective_version("0.1.0+local.1", None).unwrap(),
        "0.1.0+local.1"
    );
    assert_eq!(
        effective_version("0.1.0+local.1", Some("0.1.0+local.1")),
        Err(refused.clone())
    );
    assert_eq!(
        effective_version("0.1.0+local.1", Some("0.1.0-dev.1")),
        Err(refused.clone())
    );
    assert_eq!(dev_version("0.1.0+local.1", "1"), Err(refused));
}

#[test]
fn a_name_keeps_the_bounds_of_a_tag() {
    // 41 bytes and `.dev.42` make 48, the most of a pre-release part.
    let declared = format!("0.1.0-{}", "a".repeat(41));
    let name = dev_version(&declared, "42").unwrap();
    assert_eq!(effective_version(&declared, Some(&name)).unwrap(), name);
    // 45 bytes and `.dev.42` make 52.
    let declared = format!("0.1.0-{}", "a".repeat(45));
    let refused = Err(ReleaseNameProblem::Tag {
        name: format!("{declared}.dev.42"),
        problem: VersionProblem::PreTooLong { length: 52 },
    });
    assert_eq!(dev_version(&declared, "42"), refused);
    assert_eq!(
        effective_version(&declared, Some(&format!("{declared}.dev.42"))).map(str::to_owned),
        refused
    );
    // A run of 20 digits passes the bound of a number.
    assert!(matches!(
        effective_version("0.1.0", Some("0.1.0-dev.10000000000000000000")),
        Err(ReleaseNameProblem::Tag { .. })
    ));
}

#[test]
fn a_build_of_main_ranks_against_its_declared_version() {
    // Before a release of a version, and after a release of a pre-release. A change of the form of
    // the name that breaks either order fails here.
    let main = |declared: &str| tag(&format!("v{}", dev_version(declared, "42").unwrap()));
    assert!(main("0.1.0") < tag("v0.1.0"));
    assert!(tag("v3.0.0-alpha.2") < main("3.0.0-alpha.2"));
    assert!(main("3.0.0-alpha.2") < tag("v3.0.0-alpha.3"));
    assert!(main("3.0.0-rc.1") < tag("v3.0.0"));
    // A later run ranks higher, by number and not by text.
    assert!(tag(&format!("v{}", dev_version("0.1.0", "9").unwrap())) < main("0.1.0"));
}
