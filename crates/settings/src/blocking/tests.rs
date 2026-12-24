#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use blocklist::{Decision, Key, Name};

fn checked(text: &str) -> Result<Blocking, ConfigError> {
    let raw: raw::Blocking = toml::from_str(text).expect("valid TOML");
    Blocking::validate(raw, Path::new("/etc/tadoru/blocking.toml"))
}

fn key(text: &str) -> Key {
    Key::from(&Name::new(text.as_bytes()).expect("a name"))
}

/// A refused source URL never shows a user, a password, a path or a query, plain or
/// percent-encoded, and names the source. A URL with a userinfo is refused for it before any
/// refusal that shows the URL. Breaks: the scheme checked before the userinfo, and the refusal
/// of `ftp://user:...` shows the whole URL; the URL of a refusal shown whole.
#[test]
fn a_refused_source_url_shows_its_scheme_and_host_alone() {
    let cases = [
        (
            "ftp://user:hunter2@example.test/list",
            "a user or a password",
        ),
        (
            "ftp://example.test/hunter2/list?token=hunter2",
            "names ftp://example.test,",
        ),
        (
            "gopher://exa%6Dple.test/%68unter2",
            "names a URL that does not read,",
        ),
        (
            "https://us%65r:hunter2@example.test/",
            "a user or a password",
        ),
        (
            "http://user:hunter2@example.test/list",
            "a user or a password",
        ),
        (
            "https://example.test:hunter2/list",
            "a port that does not read",
        ),
    ];
    for (url, said) in cases {
        let text = format!("[[source]]\nid = \"home\"\nurl = \"{url}\"\n");
        let refused = checked(&text).unwrap_err().to_string();
        assert!(
            refused.contains(said) && refused.contains("home"),
            "{url}: {refused}"
        );
        assert!(!refused.contains("hunter2"), "{url}: {refused}");
    }
}

/// The bound of a url counts its bytes after the blanks at its ends are trimmed, so a file
/// that loads keeps loading. A url of `MAX_URL` bytes passes with a blank after it, and one
/// byte more is refused.
#[test]
fn the_bound_of_a_url_counts_the_bytes_after_the_trim() {
    let start = "https://lists.example/";
    let url = format!("{start}{}", "a".repeat(MAX_URL - start.len()));
    let source = |url: &str| format!("[[source]]\nid = \"a\"\nurl = \"{url}\"\n");
    checked(&source(&url)).expect("a url of MAX_URL bytes");
    checked(&source(&format!("{url} "))).expect("the same url with a blank after it");
    let error = checked(&source(&format!("{url}a "))).unwrap_err();
    assert_eq!(error.setting.as_deref(), Some("source[0].url"), "{error}");
    assert!(error.to_string().contains(&MAX_URL.to_string()), "{error}");
}

/// The numbers a body is held to: the source's, then the file's, then the kind's default.
#[test]
fn a_threshold_comes_from_the_source_then_the_file_then_the_kind() {
    let file = checked(
        r#"
min_rules = 40
max_invalid_percent = 30

[[source]]
id = "theirs"
url = "https://lists.example.com/l.txt"

[[source]]
id = "strict"
url = "https://lists.example.com/s.txt"
min_rules = 5000
max_invalid_percent = 1

[[source]]
id = "ours"
path = "blocklists/ours.txt"
"#,
    )
    .expect("a checked file");

    let of = |id: &str| {
        let source = file
            .sources()
            .iter()
            .find(|source| source.id().as_str() == id)
            .expect("the source");
        file.limits_for(source)
    };

    // The file's numbers, where the source names none.
    assert_eq!(of("theirs").rules, 40);
    assert_eq!(of("theirs").invalid_percent, 30);
    // And the defaults for everything the file names none of.
    assert_eq!(of("theirs").bytes, blocklist::gate::Limits::BYTES);
    assert_eq!(
        of("theirs").share_percent,
        blocklist::gate::Limits::SHARE_PERCENT
    );

    // The source's own numbers win.
    assert_eq!(of("strict").rules, 5000);
    assert_eq!(of("strict").invalid_percent, 1);

    // A file in the config root is held to the file's numbers the same as anybody else. Its
    // default floor is the one rule of a file somebody typed, and that is a default rather than
    // an exception: a number at the top of the file wins over it. Found by review.
    assert_eq!(of("ours").rules, 40);
    assert_eq!(of("ours").invalid_percent, 30);
    let bare_file = checked(
        r#"
[[source]]
id = "ours"
path = "blocklists/ours.txt"
"#,
    )
    .expect("a checked file");
    assert_eq!(
        bare_file.limits_for(&bare_file.sources()[0]).rules,
        blocklist::gate::Limits::RULES_FROM_A_FILE,
        "a file in the config root is what somebody typed"
    );

    // Nothing named at all is the published defaults.
    let bare = checked(
        r#"
[[source]]
id = "theirs"
url = "https://lists.example.com/l.txt"
"#,
    )
    .expect("a checked file");
    assert_eq!(
        bare.limits_for(&bare.sources()[0]),
        blocklist::gate::Limits::published()
    );
}

/// A threshold outside its bounds is refused, and the message names the source.
#[test]
fn a_threshold_outside_its_bounds_is_refused() {
    let of = |line: &str| {
        checked(&format!(
            "[[source]]\nid = \"theirs\"\nurl = \"https://lists.example.com/l.txt\"\n{line}\n"
        ))
        .expect_err("a number no gate could use")
        .to_string()
    };

    // A percentage above a hundred is a gate nothing passes.
    let said = of("max_invalid_percent = 101");
    assert!(said.contains("theirs"), "{said}");
    assert!(said.contains("101"), "{said}");
    assert!(said.contains("max_invalid_percent"), "{said}");

    // A floor of no rules is a body that can never fail, which is not a floor.
    assert!(of("min_rules = 0").contains("min_rules"));
    // And a floor past every published list is one nothing passes.
    assert!(of("min_rules = 20000000").contains("min_rules"));
    // A body of no bytes, and a body bigger than this machine holds.
    assert!(of("max_source_bytes = 0").contains("max_source_bytes"));
    assert!(of("max_source_bytes = 1099511627776").contains("max_source_bytes"));
    assert!(of("max_compiled_bytes = 0").contains("max_compiled_bytes"));
    assert!(of("min_share_percent = 200").contains("min_share_percent"));
    assert!(of("max_count_drift_percent = 101").contains("max_count_drift_percent"));

    // The file's own numbers are held to the same bounds, and that refusal names no source.
    let said = checked("max_invalid_percent = 101\n").expect_err("the same bound");
    assert!(said.to_string().contains("101"), "{said}");

    // Zero is a number an operator can mean for the two shares. It turns the continuity gate
    // off for a publisher who rewrites their list.
    let file = checked(
        "min_share_percent = 0\n\n[[source]]\nid = \"theirs\"\nurl = \"https://l.example.com/l\"\n",
    )
    .expect("zero is a share somebody means");
    assert_eq!(file.limits_for(&file.sources()[0]).share_percent, 0);
}

/// Each mode word answers a name the way its own name says.
#[test]
fn each_mode_word_answers_the_way_its_name_says() {
    assert_eq!(checked("").unwrap().blocked(), tadoru_core::Blocked::Zero);
    assert_eq!(
        checked("mode = \"zero\"").unwrap().blocked(),
        tadoru_core::Blocked::Zero
    );
    assert_eq!(
        checked("mode = \"nodata\"").unwrap().blocked(),
        tadoru_core::Blocked::NoData
    );
    assert_eq!(
        checked("mode = \"nxdomain\"").unwrap().blocked(),
        tadoru_core::Blocked::NxDomain
    );
    assert_eq!(
        checked("mode = \"address\"\nblock_v4 = \"10.0.0.1\"\n")
            .unwrap()
            .blocked(),
        tadoru_core::Blocked::V4(std::net::Ipv4Addr::new(10, 0, 0, 1))
    );
    assert_eq!(
        checked("mode = \"address\"\nblock_v6 = \"fd00::1\"\n")
            .unwrap()
            .blocked(),
        tadoru_core::Blocked::V6(std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1))
    );
    assert_eq!(
        checked("mode = \"address\"\nblock_v4 = \"10.0.0.1\"\nblock_v6 = \"fd00::1\"\n")
            .unwrap()
            .blocked(),
        tadoru_core::Blocked::Both(
            std::net::Ipv4Addr::new(10, 0, 0, 1),
            std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)
        )
    );
}

/// An address is refused unless the mode is `address`, in both directions: with the mode
/// unset, and with it named as one of the other three.
#[test]
fn an_address_where_the_mode_does_not_call_for_one_is_refused() {
    for mode in [
        "",
        "mode = \"zero\"",
        "mode = \"nodata\"",
        "mode = \"nxdomain\"",
    ] {
        let said = checked(&format!("{mode}\nblock_v4 = \"10.0.0.1\"\n"))
            .expect_err("an address nothing answers with")
            .to_string();
        assert!(said.contains("mode"), "{said}");
        assert!(said.contains("address"), "{said}");
    }
}

/// `address` with neither address set answers nothing, which is `nodata` written the long
/// way round, so the file says which key is missing instead.
#[test]
fn an_address_mode_with_no_address_is_refused() {
    let said = checked("mode = \"address\"\n")
        .expect_err("no address to answer with")
        .to_string();
    assert!(said.contains("mode"), "{said}");
    assert!(said.contains("block_v4"), "{said}");
}

/// An address of the wrong family is refused, and the refusal names the other key.
#[test]
fn an_address_in_the_wrong_family_is_refused() {
    let said = checked("mode = \"address\"\nblock_v4 = \"fd00::1\"\n")
        .expect_err("an IPv6 address in the v4 key")
        .to_string();
    assert!(said.contains("block_v4"), "{said}");
    assert!(said.contains("block_v6"), "{said}");

    let said = checked("mode = \"address\"\nblock_v6 = \"10.0.0.1\"\n")
        .expect_err("an IPv4 address in the v6 key")
        .to_string();
    assert!(said.contains("block_v6"), "{said}");
    assert!(said.contains("block_v4"), "{said}");
}

/// A mode word this build does not know is refused, whatever address settings ride with it.
#[test]
fn an_unrecognized_mode_word_is_refused() {
    let said = checked("mode = \"quiet\"")
        .expect_err("not one of the four words")
        .to_string();
    assert!(said.contains("mode"), "{said}");
    assert!(said.contains("quiet"), "{said}");

    // An invalid mode is reported even when an address error would also apply: the mode is
    // checked first, so one typo does not hide the other.
    let said = checked("mode = \"quiet\"\nblock_v4 = \"not an address\"\n")
        .expect_err("the mode is wrong first")
        .to_string();
    assert!(said.contains("mode"), "{said}");
}

/// `answer_ttl_seconds` takes any second from none to a day, and refuses past it.
#[test]
fn answer_ttl_seconds_is_bounded_to_a_day() {
    assert_eq!(checked("answer_ttl_seconds = 0").unwrap().answer_ttl(), 0);
    assert_eq!(
        checked("answer_ttl_seconds = 86400").unwrap().answer_ttl(),
        86400
    );
    let said = checked("answer_ttl_seconds = 86401")
        .expect_err("a day and a second")
        .to_string();
    assert!(said.contains("answer_ttl_seconds"), "{said}");
    assert!(said.contains("86401"), "{said}");
}

/// Blocking is on unless the file turns it off. The setting reads back as the bool it is, on
/// included. A value that is not a bool is refused with the key.
///
/// Breaks it: read the key with another default, or leave it out of `From`.
#[test]
fn enabled_is_on_by_default() {
    assert!(checked("").unwrap().enabled());
    assert!(checked("enabled = true").unwrap().enabled());
    let off = checked("enabled = false").unwrap();
    assert!(!off.enabled());
    assert_eq!(
        raw::Blocking::from(&off).enabled,
        Some(false),
        "off does not read back as the default"
    );
    assert_eq!(
        raw::Blocking::from(&Blocking::default()).enabled,
        Some(true),
        "on reads back as true"
    );
    let refused = toml::from_str::<raw::Blocking>("enabled = \"no\"")
        .expect_err("a word is not a bool")
        .to_string();
    assert!(refused.contains("enabled"), "{refused}");
}

/// The TXT report is on unless the file turns it off.
#[test]
fn block_report_is_on_by_default() {
    assert!(checked("").unwrap().block_report());
    assert!(checked("block_report = true").unwrap().block_report());
    let off = checked("block_report = false").unwrap();
    assert!(!off.block_report());
    assert_eq!(
        raw::Blocking::from(&off).block_report,
        Some(false),
        "off does not read back as the default"
    );
}

/// The second test is on unless the file turns it off.
#[test]
fn cname_blocking_is_on_by_default() {
    assert!(checked("").unwrap().cname_blocking());
    assert!(checked("cname_blocking = true").unwrap().cname_blocking());
    let off = checked("cname_blocking = false").unwrap();
    assert!(!off.cname_blocking());
    assert_eq!(
        raw::Blocking::from(&off).cname_blocking,
        Some(false),
        "off does not read back as the default"
    );
}

/// The canary is answered unless the file turns it off.
#[test]
fn the_canary_is_on_by_default() {
    assert!(checked("").unwrap().canary());
    assert!(checked("canary = true").unwrap().canary());
    let off = checked("canary = false").unwrap();
    assert!(!off.canary());
    assert_eq!(
        raw::Blocking::from(&off).canary,
        Some(false),
        "off does not read back as the default"
    );
}

/// Private Relay is allowed unless the file asks for it to be refused.
///
/// The file writes a word and the code holds a bool. `private_relay = true` would read as
/// "Private Relay is on", which is the opposite of what the setting does, so the word stays in
/// the file and the field says what it means.
#[test]
fn private_relay_is_allowed_by_default() {
    assert!(!checked("").unwrap().private_relay_blocked());
    assert!(
        !checked("private_relay = \"allow\"")
            .unwrap()
            .private_relay_blocked()
    );
    let blocked = checked("private_relay = \"block\"").unwrap();
    assert!(blocked.private_relay_blocked());
    assert_eq!(
        raw::Blocking::from(&blocked).private_relay.as_deref(),
        Some("block"),
        "the word reads back the way it was written"
    );
    assert_eq!(
        raw::Blocking::from(&checked("").unwrap())
            .private_relay
            .as_deref(),
        Some("allow"),
        "the default reads back as its own word"
    );
}

/// A `private_relay` word this build does not know is refused, and the refusal names both
/// answers rather than only the word that was wrong.
#[test]
fn an_unrecognized_private_relay_word_is_refused() {
    let said = checked("private_relay = \"off\"")
        .expect_err("not one of the two words")
        .to_string();
    assert!(said.contains("private_relay"), "{said}");
    assert!(said.contains("off"), "{said}");
    assert!(said.contains("allow") && said.contains("block"), "{said}");
}

/// `bypass` is empty by default, and it reads an address or a subnet, of either family.
#[test]
fn bypass_reads_an_address_or_a_subnet() {
    assert!(checked("").unwrap().bypass().is_empty());

    let file = checked("bypass = [\"192.168.1.10\", \"192.168.10.0/24\", \"2001:db8:20::/64\"]\n")
        .expect("addresses and subnets");
    assert_eq!(file.bypass().len(), 3);
    assert!(file.bypass()[0].contains("192.168.1.10".parse().unwrap()));
    assert!(!file.bypass()[0].contains("192.168.1.11".parse().unwrap()));
    assert!(file.bypass()[1].contains("192.168.10.200".parse().unwrap()));
    assert!(file.bypass()[2].contains("2001:db8:20::1".parse().unwrap()));

    assert_eq!(
        raw::Blocking::from(&file).bypass,
        Some(vec![
            String::from("192.168.1.10"),
            String::from("192.168.10.0/24"),
            String::from("2001:db8:20::/64"),
        ]),
        "the addresses read back the way they were written"
    );
}

/// An entry that is not an address or a subnet is refused, and the refusal names it.
#[test]
fn a_bypass_entry_that_is_not_an_address_is_refused() {
    let said = checked("bypass = [\"not an address\"]\n")
        .expect_err("not an address or a subnet")
        .to_string();
    assert!(said.contains("bypass"), "{said}");
    assert!(said.contains("not an address"), "{said}");
}

/// A file with every field set reads into the value the server runs on.
#[test]
fn a_file_with_everything_set_validates() {
    let blocking = checked(
        r#"
[[source]]
id = "hagezi-pro"
url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt"

[[source]]
id = "ours"
path = "blocklists/ours.txt"
subtree = false
exceptions = "global"

[[block]]
name = "ads.example.net"
note = "the smart television"

[[allow]]
name = "clicks.example.com"
"#,
    )
    .expect("a good file");

    assert_eq!(blocking.sources().len(), 2);
    let first = &blocking.sources()[0];
    assert_eq!(first.id().as_str(), "hagezi-pro");
    assert!(matches!(first.origin(), Origin::Url(url) if url.ends_with("pro-onlydomains.txt")));
    assert!(
        first.subtree(),
        "subtree is on unless the file says otherwise"
    );
    assert_eq!(first.exceptions(), Exceptions::Source);

    let second = &blocking.sources()[1];
    assert_eq!(
        second.origin(),
        &Origin::Path(PathBuf::from("blocklists/ours.txt"))
    );
    assert!(!second.subtree());
    assert_eq!(second.exceptions(), Exceptions::Global);

    // The entries are compiled, and they cover the names under them.
    let entries = blocking.entries();
    assert!(matches!(
        entries.decide(blocklist::Origin::Baseline, &key("img.ads.example.net")),
        Decision::Blocked(_)
    ));
    assert!(matches!(
        entries.decide(blocklist::Origin::Baseline, &key("clicks.example.com")),
        Decision::Allowed(_)
    ));
    assert_eq!(
        entries.decide(blocklist::Origin::Baseline, &key("example.org")),
        Decision::Unlisted
    );
}

/// The key `action` reads into the source: `block` where it is absent or says so, and `allow`
/// where it says so. The scope of a block source is the key `exceptions`, and an allow source
/// has the global scope and reads its body as allow. Break: a check that leaves every source
/// `block`, a `scope` that gives `exceptions` for an allow source or `Global` for every source,
/// or a `reading` that keeps `block`.
#[test]
fn the_scope_and_the_reading_of_a_source_follow_its_action() {
    let blocking = checked(
        "[[source]]\nid = \"own\"\nurl = \"https://lists.example.com/a.txt\"\n\n\
         [[source]]\nid = \"every\"\nurl = \"https://lists.example.com/b.txt\"\n\
         exceptions = \"global\"\n\n\
         [[source]]\nid = \"said\"\nurl = \"https://lists.example.com/c.txt\"\n\
         action = \"block\"\n\n\
         [[source]]\nid = \"fixes\"\nurl = \"https://lists.example.com/d.txt\"\n\
         action = \"allow\"\n",
    )
    .expect("a good file");
    let got: Vec<(&str, Action, Exceptions, Exceptions, Action)> = blocking
        .sources()
        .iter()
        .map(|source| {
            (
                source.id().as_str(),
                source.action(),
                source.exceptions(),
                source.scope(),
                source.reading().action,
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                "own",
                Action::Block,
                Exceptions::Source,
                Exceptions::Source,
                Action::Block
            ),
            (
                "every",
                Action::Block,
                Exceptions::Global,
                Exceptions::Global,
                Action::Block
            ),
            (
                "said",
                Action::Block,
                Exceptions::Source,
                Exceptions::Source,
                Action::Block
            ),
            (
                "fixes",
                Action::Allow,
                Exceptions::Source,
                Exceptions::Global,
                Action::Allow
            ),
        ]
    );
}

/// An `action` that is neither word is refused, and the refusal names the setting and the
/// source. Break: read any other word as `block`.
#[test]
fn the_action_of_a_source_is_one_of_two_words() {
    let error =
        checked("[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\naction = \"drop\"\n")
            .expect_err("not an action");
    assert_eq!(error.setting.as_deref(), Some("source[0].action"));
    let said = error.to_string();
    assert!(
        said.contains("one: drop is not `block` or `allow`"),
        "{said}"
    );
}

/// `exceptions` on an allow source is refused, whichever word it holds, and the refusal names
/// the setting `exceptions` and the source. The control: a block source takes both words.
/// Break: drop the refusal, or refuse only `global`.
#[test]
fn an_allow_source_takes_no_exceptions() {
    for word in ["source", "global"] {
        let error = checked(&format!(
            "[[source]]\nid = \"fixes\"\nurl = \"https://example.com/a\"\n\
             action = \"allow\"\nexceptions = \"{word}\"\n"
        ))
        .expect_err("an allow source with exceptions");
        assert_eq!(error.setting.as_deref(), Some("source[0].exceptions"));
        let said = error.to_string();
        assert!(said.contains("fixes is an allow source"), "{said}");
        assert!(said.contains("takes no `exceptions`"), "{said}");

        checked(&format!(
            "[[source]]\nid = \"ads\"\nurl = \"https://example.com/a\"\n\
             action = \"block\"\nexceptions = \"{word}\"\n"
        ))
        .expect("a block source takes the key");
    }
}

/// The fingerprint of a block source is the one of the build before the key `action`, for each
/// setting that it hashes, whether the file writes `action = "block"` or nothing. So a stored
/// set of today loads after the upgrade, and nothing is compiled again. The literals are those
/// of the build before the key. An allow source has a fingerprint of its own for each setting.
/// Break: hash the action of a block source too, or leave it out of an allow source.
#[test]
fn the_fingerprint_of_a_block_source_is_the_one_of_the_build_before() {
    let of = |text: &str| {
        checked(text)
            .expect("a good file")
            .sources()
            .first()
            .expect("one source")
            .inputs()
            .to_string()
    };
    let before = [
        (
            "true",
            "source",
            "auto",
            "ab1bd3845f76b4618ec9f6954415095917c2cb0c65040a76b78073360121be26",
        ),
        (
            "true",
            "source",
            "abp",
            "757970969218ffcaaa6b4273a6e3ffcfc147510a73951587d9a259420f5b4819",
        ),
        (
            "true",
            "global",
            "auto",
            "51db86a3fe95e552a97e58628f35ff66374565845b99f1298a31582edc38f1ec",
        ),
        (
            "true",
            "global",
            "abp",
            "63726cf70e400a02f512376234a020d5aa0daca1a98286a8173ebb739c720f46",
        ),
        (
            "false",
            "source",
            "auto",
            "9ae9198ff65eb5beabb62b010bc34ff9424a8b89644ab46b2d3fa624d050cf54",
        ),
        (
            "false",
            "source",
            "abp",
            "53a048ce43f6e695c2754f3c688ef4ba8a2ed5eb7863de1d67ad5f3d448d066c",
        ),
        (
            "false",
            "global",
            "auto",
            "762d4a0708636fbe70e12ff1655a6e916936468628e34e6a3b0b95a5cff4c404",
        ),
        (
            "false",
            "global",
            "abp",
            "133137bfd70273363963ee06d8489c035cdab5fe98f591f02f92410506eef3a6",
        ),
    ];
    let mut allows = std::collections::BTreeSet::new();
    for (subtree, exceptions, format, literal) in before {
        let text = format!(
            "[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\n\
             subtree = {subtree}\nformat = \"{format}\"\n"
        );
        let scoped = format!("{text}exceptions = \"{exceptions}\"\n");
        assert_eq!(of(&scoped), literal, "{subtree} {exceptions} {format}");
        assert_eq!(
            of(&format!("{scoped}action = \"block\"\n")),
            literal,
            "{subtree} {exceptions} {format}, with the key written"
        );
        if exceptions == "source" {
            // The default scope is the one that writes nothing, which is what an allow source
            // holds.
            assert_eq!(of(&text), literal, "{subtree} {format}");
            let allow = of(&format!("{text}action = \"allow\"\n"));
            assert!(
                before.iter().all(|(.., block)| *block != allow),
                "an allow source shares a fingerprint with a block source: {subtree} {format}"
            );
            allows.insert(allow);
        }
    }
    assert_eq!(allows.len(), 4, "two allow sources share a fingerprint");
}

/// What `From<&Blocking>` writes for each action reads back to the same file. An allow source
/// writes `action = "allow"` and no `exceptions`, which it refuses, and a block source writes
/// no `action`, as before the key came. Break: write `exceptions` for an allow source (the text
/// is refused), drop the action of an allow source (it reads back as block), or write
/// `action = "block"`.
#[test]
fn the_written_file_reads_back_with_each_action() {
    let file = checked(
        "[[source]]\nid = \"ads\"\nurl = \"https://example.com/a\"\nexceptions = \"global\"\n\n\
         [[source]]\nid = \"fixes\"\nurl = \"https://example.com/b\"\naction = \"allow\"\n",
    )
    .expect("a good file");
    let written = raw::Blocking::from(&file);
    let sources = written.source.as_deref().expect("the sources");
    assert_eq!(sources[0].action, None);
    assert_eq!(sources[0].exceptions.as_deref(), Some("global"));
    assert_eq!(sources[1].action.as_deref(), Some("allow"));
    assert_eq!(sources[1].exceptions, None);

    let text = toml::to_string(&written).expect("TOML");
    assert_eq!(checked(&text).expect("the written file"), file, "{text}");
}

/// An empty file, and a file that is not there, are the same thing: nothing blocked.
#[test]
fn an_empty_file_blocks_nothing() {
    let blocking = checked("").expect("an empty file is valid");
    assert_eq!(blocking, Blocking::default());
    assert!(blocking.sources().is_empty());
    assert!(blocking.entries().is_empty());
}

#[test]
fn a_file_that_is_not_there_blocks_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let read = Blocking::read(&dir.path().join(FILE)).expect("absent is not an error");
    assert_eq!(read, Blocking::default());
}

/// An id names files and a log column, so it is checked like a name.
#[test]
fn an_id_that_is_a_path_is_refused() {
    let said = checked("[[source]]\nid = \"../../etc\"\nurl = \"https://example.com/l\"\n")
        .expect_err("not an id")
        .to_string();
    assert!(said.contains("../../etc"), "{said}");
    assert!(said.contains("is not an id"), "{said}");
}

#[test]
fn two_sources_cannot_share_an_id() {
    let said = checked(
        "[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\n\
         [[source]]\nid = \"one\"\nurl = \"https://example.com/b\"\n",
    )
    .expect_err("one id names one list")
    .to_string();
    assert!(said.contains("twice"), "{said}");
}

/// A source has one body: a url or a path.
#[test]
fn a_source_names_one_body() {
    let both =
        checked("[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\npath = \"a.txt\"\n")
            .expect_err("both is not one");
    assert!(both.to_string().contains("both"), "{both}");

    let neither = checked("[[source]]\nid = \"one\"\n").expect_err("neither is not one");
    assert!(neither.to_string().contains("neither"), "{neither}");
}

/// A list over plain HTTP is a list anybody on the path can edit, and the message says
/// so rather than saying "invalid".
#[test]
fn a_plain_http_url_is_refused_and_says_why() {
    let said = checked("[[source]]\nid = \"one\"\nurl = \"http://example.com/list\"\n")
        .expect_err("http is refused")
        .to_string();
    assert!(said.contains("https only"), "{said}");
    assert!(said.contains("anybody on the path"), "{said}");
}

#[test]
fn a_url_that_is_not_one_is_refused() {
    for url in ["example.com/list", "https://", "ftp://example.com/l"] {
        let text = format!("[[source]]\nid = \"one\"\nurl = \"{url}\"\n");
        assert!(checked(&text).is_err(), "{url} was accepted");
    }
}

/// The path checks, for the first setting that names a path.
#[test]
fn a_path_stays_inside_the_config_root() {
    for path in ["../outside.txt", "/etc/passwd", "a/../../b.txt", ""] {
        let text = format!("[[source]]\nid = \"one\"\npath = \"{path}\"\n");
        let said = checked(&text)
            .expect_err(&format!("{path} was accepted"))
            .to_string();
        assert!(
            said.contains("config root") || said.contains("is empty"),
            "{path}: {said}"
        );
    }

    // A plain relative path is what this is for.
    let good = checked("[[source]]\nid = \"one\"\npath = \"blocklists/ours.txt\"\n")
        .expect("a relative path inside the root");
    assert_eq!(
        good.sources()[0].origin(),
        &Origin::Path(PathBuf::from("blocklists/ours.txt"))
    );
}

/// A symbolic link inside the root can point anywhere, so the shape of a path proves
/// nothing by itself.
#[cfg(unix)]
#[test]
fn a_path_through_a_symbolic_link_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join("real.txt"), "ads.example.com\n").unwrap();
    std::os::unix::fs::symlink(root.join("real.txt"), root.join("link.txt")).unwrap();
    std::fs::create_dir(root.join("lists")).unwrap();
    std::os::unix::fs::symlink(root, root.join("lists/up")).unwrap();

    let file = root.join(FILE);
    let read = |path: &str| {
        let text = format!("[[source]]\nid = \"one\"\npath = \"{path}\"\n");
        let raw: raw::Blocking = toml::from_str(&text).expect("valid TOML");
        Blocking::validate(raw, &file)
    };

    let said = read("link.txt").expect_err("a link is refused").to_string();
    assert!(said.contains("symbolic link"), "{said}");

    // A link at a directory step, not the last one.
    let said = read("lists/up/real.txt")
        .expect_err("a link on the way is refused")
        .to_string();
    assert!(said.contains("symbolic link"), "{said}");

    // The real file, through no link at all.
    read("real.txt").expect("a real file inside the root");
    // And a file that is not there yet, which a fetch reports later rather than here.
    read("later.txt").expect("a path that does not exist yet is not a refusal");
}

/// A scheme is case-insensitive, so the message never tells somebody to write what they
/// already wrote.
#[test]
fn the_scheme_is_read_whatever_case_it_is_in() {
    let upper = checked("[[source]]\nid = \"one\"\nurl = \"HTTPS://example.com/l\"\n")
        .expect("a scheme in upper case is the same scheme");
    assert!(matches!(upper.sources()[0].origin(), Origin::Url(_)));

    for plain in [
        "http://example.com/l",
        "HTTP://example.com/l",
        "hTtP://example.com/l",
    ] {
        let text = format!("[[source]]\nid = \"one\"\nurl = \"{plain}\"\n");
        let said = checked(&text)
            .expect_err(&format!("{plain} was accepted"))
            .to_string();
        assert!(said.contains("https only"), "{plain}: {said}");
    }
}

/// A control byte in a path is a path nothing can open, and it prints as something else
/// in a message.
#[test]
fn a_path_with_a_control_character_is_refused() {
    let raw: raw::Blocking =
        toml::from_str("[[source]]\nid = \"one\"\npath = \"lists/\\u0000ours.txt\"\n")
            .expect("valid TOML");
    let said = Blocking::validate(raw, Path::new("/etc/tadoru/blocking.toml"))
        .expect_err("a control byte is refused")
        .to_string();
    assert!(said.contains("control character"), "{said}");
}

/// One file has a size, and this file is the one that can reach it.
#[test]
fn a_file_past_the_size_bound_is_refused_before_it_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let entry = "[[block]]\nname = \"a.example.com\"\n";
    let times = (crate::MAX_FILE_BYTES as usize / entry.len()) + 1;
    std::fs::write(&path, entry.repeat(times)).unwrap();

    let said = Blocking::read(&path)
        .expect_err("past the bound")
        .to_string();
    assert!(said.contains("one configuration file holds"), "{said}");
}

/// The fingerprint moves when a setting that decides the compiled bytes moves, and stays
/// where one that does not moves.
#[test]
fn the_fingerprint_follows_the_settings_that_decide_the_bytes() {
    let of = |text: &str| {
        checked(text)
            .expect("a good file")
            .sources()
            .first()
            .expect("one source")
            .inputs()
    };

    let plain = of("[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\n");
    assert_eq!(
        plain,
        of("[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\nsubtree = true\n"),
        "writing out the default is the same source"
    );
    assert_ne!(
        plain,
        of("[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\nsubtree = false\n")
    );
    assert_ne!(
        plain,
        of("[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\nexceptions = \"global\"\n")
    );
    // The URL is not in it. A URL edit has to leave the old content serving while the new
    // address is fetched, and a fingerprint that moved would empty the source at once.
    // Review found this.
    assert_eq!(
        plain,
        of("[[source]]\nid = \"one\"\nurl = \"https://example.com/b\"\n"),
        "a fixed typo in an address emptied the source"
    );
    assert_eq!(
        plain,
        of("[[source]]\nid = \"one\"\npath = \"lists/a.txt\"\n"),
        "where the body comes from is not what the compiled bytes depend on"
    );

    // The id is not in it either: the key a set answers to carries the id beside this
    // (`SourceKey`), so hashing it here says the same thing twice.
    assert_eq!(
        plain,
        of("[[source]]\nid = \"two\"\nurl = \"https://example.com/a\"\n")
    );
}

#[test]
fn an_exceptions_scope_is_one_of_two_words() {
    let said = checked(
        "[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\nexceptions = \"all\"\n",
    )
    .expect_err("not a scope")
    .to_string();
    assert!(said.contains("`source` or `global`"), "{said}");
}

/// A name in an entry that nothing can look up fails the revision here, rather than
/// arriving at the query path as a rule about nothing.
#[test]
fn an_entry_that_is_not_a_name_is_refused() {
    let said = checked("[[block]]\nname = \"ads..example.net\"\n")
        .expect_err("not a name")
        .to_string();
    assert!(said.contains("ads..example.net"), "{said}");
    assert!(said.contains("empty label"), "{said}");
}

/// The bounds of a list, with the count and the limit in the message.
#[test]
fn the_counts_are_bounded_and_the_refusal_names_both_numbers() {
    let mut text = String::new();
    for at in 0..=MAX_SOURCES {
        text.push_str(&format!(
            "[[source]]\nid = \"s{at}\"\nurl = \"https://example.com/{at}\"\n"
        ));
    }
    let said = checked(&text).expect_err("too many sources").to_string();
    assert!(said.contains(&(MAX_SOURCES + 1).to_string()), "{said}");
    assert!(said.contains(&MAX_SOURCES.to_string()), "{said}");

    let mut text = String::new();
    for at in 0..=MAX_ENTRIES {
        text.push_str(&format!("[[block]]\nname = \"n{at}.example.com\"\n"));
    }
    let said = checked(&text).expect_err("too many entries").to_string();
    assert!(said.contains(&(MAX_ENTRIES + 1).to_string()), "{said}");
    assert!(said.contains(&MAX_ENTRIES.to_string()), "{said}");
}

/// A key the server does not know is a typo in one it does, so it is refused rather than
/// ignored.
#[test]
fn an_unknown_key_is_refused() {
    let raw: Result<raw::Blocking, _> = toml::from_str(
        "[[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\nsubtre = true\n",
    );
    assert!(raw.is_err(), "a misspelled key was accepted");
}

/// The shape of the file comes back out of a checked value, entries and notes included.
///
/// A conversion that dropped the entries would erase an operator's own rules the first
/// time a write path used it.
#[test]
fn a_checked_value_turns_back_into_the_shape_of_the_file() {
    let text = "max_invalid_percent = 9\nmin_rules = 7\n\
                [[source]]\nid = \"one\"\nurl = \"https://example.com/a\"\n\
                exceptions = \"global\"\nmin_share_percent = 3\n\
                max_source_bytes = 2048\nmax_compiled_bytes = 4096\n\
                max_count_drift_percent = 11\nmax_invalid_percent = 12\nmin_rules = 13\n\
                [[block]]\nname = \"ads.example.net\"\nnote = \"the television\"\n\
                [[allow]]\nname = \"clicks.example.com\"\n";
    let blocking = checked(text).expect("a good file");
    let raw = raw::Blocking::from(&blocking);

    {
        let source = raw.source.as_ref().expect("one source");
        assert_eq!(source.len(), 1);
        assert_eq!(source[0].id.as_deref(), Some("one"));
        assert_eq!(source[0].exceptions.as_deref(), Some("global"));
        assert_eq!(source[0].path, None);
        // Every number the source named, and nothing it did not. A conversion that wrote a
        // default back would turn "the file decides this" into "this source decides this", and
        // an export of the file would make that permanent. Found by review.
        assert_eq!(source[0].min_share_percent, Some(3));
        assert_eq!(source[0].max_source_bytes, Some(2048));
        assert_eq!(source[0].max_compiled_bytes, Some(4096));
        assert_eq!(source[0].max_count_drift_percent, Some(11));
        assert_eq!(source[0].max_invalid_percent, Some(12));
        assert_eq!(source[0].min_rules, Some(13));

        // And the file's own two, with the four it did not name still absent.
        assert_eq!(raw.max_invalid_percent, Some(9));
        assert_eq!(raw.min_rules, Some(7));
        assert_eq!(raw.max_source_bytes, None);
        assert_eq!(raw.min_share_percent, None);
        assert_eq!(raw.max_compiled_bytes, None);
        assert_eq!(raw.max_count_drift_percent, None);

        let block = raw.block.as_ref().expect("the block entries");
        assert_eq!(block.len(), 1);
        assert_eq!(block[0].name.as_deref(), Some("ads.example.net"));
        assert_eq!(block[0].note.as_deref(), Some("the television"));

        let allow = raw.allow.as_ref().expect("the allow entries");
        assert_eq!(allow.len(), 1);
        assert_eq!(allow[0].name.as_deref(), Some("clicks.example.com"));
        assert_eq!(allow[0].note, None);
    }

    // And it reads back as the same value, so nothing was lost on the way out.
    let again = Blocking::validate(raw, Path::new("/etc/tadoru/blocking.toml"))
        .expect("the shape it wrote is a shape it reads");
    assert_eq!(again, blocking);
}

/// A `blocking.toml` that is not text is refused rather than read as an absent file.
///
/// Absent means nothing is blocked, so treating a damaged file as absent is a server that
/// quietly stops blocking. Found by review.
#[test]
fn a_file_that_is_not_text_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    std::fs::write(&path, [0xff, 0xfe, 0xfd]).unwrap();
    assert!(
        Blocking::read(&path).is_err(),
        "bytes that are not text were read as an empty file"
    );
}

/// A path is bounded before the walk, because the walk is one filesystem call per step.
#[test]
fn a_path_is_bounded_in_length_and_in_depth() {
    let long = "a".repeat(MAX_PATH_BYTES + 1);
    let text = format!("[[source]]\nid = \"one\"\npath = \"{long}\"\n");
    let said = checked(&text).expect_err("too long").to_string();
    assert!(said.contains(&MAX_PATH_BYTES.to_string()), "{said}");

    let deep = "a/".repeat(MAX_PATH_PARTS + 1);
    let text = format!("[[source]]\nid = \"one\"\npath = \"{deep}list.txt\"\n");
    let said = checked(&text).expect_err("too deep").to_string();
    assert!(said.contains(&MAX_PATH_PARTS.to_string()), "{said}");
}

/// A credential in a URL is a secret in configuration, and configuration replicates and
/// goes into every backup.
#[test]
fn a_url_with_a_credential_in_it_is_refused() {
    for url in [
        "https://user:pass@example.com/l",
        "https://token@example.com/l",
    ] {
        let text = format!("[[source]]\nid = \"one\"\nurl = \"{url}\"\n");
        let said = checked(&text)
            .expect_err(&format!("{url} was accepted"))
            .to_string();
        assert!(said.contains("no secrets"), "{url}: {said}");
    }
}

/// A host and a port that are not one are refused, and the ones that are pass.
#[test]
fn a_url_authority_is_read() {
    for url in [
        "https://example.com/l",
        "https://example.com:8443/l",
        "https://[2001:db8::1]/l",
        "https://[2001:db8::1]:8443/l",
    ] {
        let text = format!("[[source]]\nid = \"one\"\nurl = \"{url}\"\n");
        checked(&text).unwrap_or_else(|error| panic!("{url}: {error}"));
    }
    for url in [
        "https://:8443/l",
        "https://example.com:99999/l",
        "https://example.com:port/l",
        "https://./l",
    ] {
        let text = format!("[[source]]\nid = \"one\"\nurl = \"{url}\"\n");
        assert!(checked(&text).is_err(), "{url} was accepted");
    }
}

/// Every field of a `[[regex]]` rule is read into the checked rule.
#[test]
fn a_pattern_rule_is_read_with_every_field() {
    let file = checked(
        r#"
[[regex]]
pattern = "^ad[sx]?[0-9]*\\."

[[regex]]
pattern = "\\.metrics\\.example\\.com$"
action = "allow"
qtype = ["A", "aaaa", "TYPE18"]
invert = true
groups = ["kids", "work"]
note = "the telemetry host"

[[regex]]
pattern = "^ads\\."
mode = "address"
block_v4 = "192.0.2.1"
block_v6 = "2001:db8::1"
"#,
    )
    .expect("a checked file");

    let rules = file.patterns();
    assert_eq!(rules.len(), 3);

    // The first rule names nothing but a pattern, so it blocks, for every type and every
    // group, and it answers what the group answers.
    let first = &rules[0];
    assert_eq!(first.order, 0);
    assert_eq!(first.pattern, r"^ad[sx]?[0-9]*\.");
    assert_eq!(first.action, Action::Block);
    assert_eq!(first.qtype, None);
    assert!(!first.invert);
    assert_eq!(first.mode, None);
    assert_eq!(first.groups, None);
    assert_eq!(first.note, None);

    let second = &rules[1];
    assert_eq!(second.order, 1);
    assert_eq!(second.action, Action::Allow);
    // Any case, and the RFC 3597 form for a type with no name of its own.
    assert_eq!(
        second.qtype,
        Some(vec![RecordType::A, RecordType::AAAA, RecordType::new(18)])
    );
    assert!(second.invert);
    // No answer on an allow rule, which is refused. The rule below carries the answer.
    assert_eq!(second.mode, None);
    let groups = second.groups.as_ref().expect("two groups");
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].as_str(), "kids");
    assert_eq!(second.note.as_deref(), Some("the telemetry host"));

    // The answer of one rule, instead of the group's. One field carries the mode and the
    // addresses together, so `address` with both of them is one value.
    let third = &rules[2];
    assert_eq!(third.order, 2);
    assert_eq!(third.action, Action::Block);
    assert_eq!(
        third.mode,
        Some(tadoru_core::Blocked::Both(
            "192.0.2.1".parse().expect("an address"),
            "2001:db8::1".parse().expect("an address")
        ))
    );
}

/// Each way of writing a rule this server cannot use, and the key the refusal names.
///
/// One test over a table, because every one of these is the same call with one key changed.
/// The key matters as much as the refusal: an operator who wrote sixteen query types has to be
/// sent to `qtype` rather than to the pattern.
#[test]
fn a_rule_this_server_cannot_use_names_the_key() {
    let types = (0..blocklist::pattern::MAX_TYPES + 1)
        .map(|at| format!("\"TYPE{}\"", at + 1))
        .collect::<Vec<_>>()
        .join(", ");
    let long = "a".repeat(blocklist::pattern::MAX_PATTERN_BYTES + 1);
    let cases: [(String, &str, &str); 16] = [
        (
            String::from("[[regex]]\naction = \"block\"\n"),
            "regex[0].pattern",
            "is missing or empty",
        ),
        (
            String::from("[[regex]]\npattern = \"\"\n"),
            "regex[0].pattern",
            "is missing or empty",
        ),
        (
            String::from("[[regex]]\npattern = \"^ads\\\\.\"\naction = \"drop\"\n"),
            "regex[0].action",
            "is drop",
        ),
        (
            String::from("[[regex]]\npattern = \"^ad[s\"\n"),
            "regex[0].pattern",
            "the engine refused it",
        ),
        (
            format!("[[regex]]\npattern = \"{long}\"\n"),
            "regex[0].pattern",
            "bytes long",
        ),
        (
            String::from("[[regex]]\npattern = \"^ads\\\\.\"\nqtype = [\"NOTATYPE\"]\n"),
            "regex[0].qtype",
            "which is not a query type",
        ),
        (
            String::from("[[regex]]\npattern = \"^ads\\\\.\"\nqtype = []\n"),
            "regex[0].qtype",
            "is empty",
        ),
        (
            format!("[[regex]]\npattern = \"^ads\\\\.\"\nqtype = [{types}]\n"),
            "regex[0].qtype",
            "query types, and the limit is",
        ),
        (
            String::from("[[regex]]\npattern = \"^ads\\\\.\"\ngroups = []\n"),
            "regex[0].groups",
            "is empty",
        ),
        (
            String::from("[[regex]]\npattern = \"^ads\\\\.\"\ngroups = [\"Not A Group\"]\n"),
            "regex[0].groups",
            "is not a group name",
        ),
        (
            String::from("[[regex]]\npattern = \"^ads\\\\.\"\nblock_v4 = \"192.0.2.1\"\n"),
            "regex[0].mode",
            "is missing",
        ),
        // The three that `blocked_of` refuses, one per branch of it, so the rewrite of the
        // setting path is held to each rather than to the branch above, which is this
        // function's own. Review found that the rewrite was untested.
        (
            String::from(
                "[[regex]]\npattern = \"^ads\\\\.\"\nmode = \"address\"\nblock_v4 = \"nope\"\n",
            ),
            "regex[0].block_v4",
            "is not an address",
        ),
        (
            String::from(
                "[[regex]]\npattern = \"^ads\\\\.\"\nmode = \"zero\"\nblock_v4 = \"192.0.2.1\"\n",
            ),
            "regex[0].mode",
            "an address is only answered where it is",
        ),
        (
            String::from(
                "[[regex]]\npattern = \"^ads\\\\.\"\nmode = \"drop\"\nblock_v4 = \"192.0.2.1\"\n",
            ),
            "regex[0].mode",
            "is not `zero`",
        ),
        // An allow rule answers nothing, so an answer on one is refused rather than ignored.
        (
            String::from(
                "[[regex]]\npattern = \"^ads\\\\.\"\naction = \"allow\"\nmode = \"nxdomain\"\n",
            ),
            "regex[0].mode",
            "is set on an allow rule",
        ),
        // The address key alone on an allow rule, and a bad one, so the refusal is about the
        // rule being an allow rule rather than about the address. Review found that the order
        // of the two checks decided this.
        (
            String::from(
                "[[regex]]\npattern = \"^ads\\\\.\"\naction = \"allow\"\nblock_v4 = \"nope\"\n",
            ),
            "regex[0].mode",
            "is set on an allow rule",
        ),
    ];

    for (text, key, says) in cases {
        let said = checked(&text)
            .map(|_| ())
            .expect_err(&format!("{text} was accepted"))
            .to_string();
        assert!(said.contains(key), "{text}: {said}");
        assert!(said.contains(says), "{text}: {said}");
    }
}

/// The rule that a refusal names is the rule that is wrong, by its position in the file.
#[test]
fn a_refusal_names_the_rule_by_its_position() {
    let said = checked(
        "[[regex]]\npattern = \"^ads\\\\.\"\n\n[[regex]]\npattern = \"^one\\\\.\"\n\n\
         [[regex]]\npattern = \"^ad[s\"\n",
    )
    .map(|_| ())
    .expect_err("the third rule does not compile")
    .to_string();
    assert!(said.contains("regex[2].pattern"), "{said}");
}

/// A revision past the limit on rules is refused with both numbers.
#[test]
fn too_many_pattern_rules_is_refused() {
    let mut text = String::new();
    for at in 0..blocklist::pattern::MAX_PATTERNS + 1 {
        text.push_str(&format!("[[regex]]\npattern = \"^ads{at}\\\\.\"\n\n"));
    }
    let error = checked(&text).map(|_| ()).expect_err("one rule too many");
    // The setting rather than only the numbers, because a count refusal is about the whole
    // list rather than about a rule, so it names `regex` and no position. Review asked for it.
    assert_eq!(error.setting.as_deref(), Some("regex"));
    let said = error.to_string();
    assert!(
        said.contains(&(blocklist::pattern::MAX_PATTERNS + 1).to_string()),
        "{said}"
    );
    assert!(
        said.contains(&blocklist::pattern::MAX_PATTERNS.to_string()),
        "{said}"
    );

    let mut text = String::new();
    for at in 0..blocklist::pattern::MAX_PATTERNS {
        text.push_str(&format!("[[regex]]\npattern = \"^ads{at}\\\\.\"\n\n"));
    }
    assert_eq!(
        checked(&text).expect("the limit itself").patterns().len(),
        blocklist::pattern::MAX_PATTERNS
    );
}

/// Each limit accepts the number itself, so the refusal is off by nothing.
///
/// The test above writes one past each limit. A check written with the wrong comparison passes
/// that one and refuses the limit itself, which only this can see. Review asked for it.
#[test]
fn a_rule_at_each_limit_is_accepted() {
    let long = "a".repeat(blocklist::pattern::MAX_PATTERN_BYTES);
    let file = checked(&format!("[[regex]]\npattern = \"{long}\"\n")).expect("the limit itself");
    assert_eq!(
        file.patterns()[0].pattern.len(),
        blocklist::pattern::MAX_PATTERN_BYTES
    );

    let types = (1..=blocklist::pattern::MAX_TYPES)
        .map(|at| format!("\"TYPE{at}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let file = checked(&format!(
        "[[regex]]\npattern = \"^ads\\\\.\"\nqtype = [{types}]\n"
    ))
    .expect("the limit itself");
    assert_eq!(
        file.patterns()[0].qtype.as_ref().map(Vec::len),
        Some(blocklist::pattern::MAX_TYPES)
    );
}

/// A key this server does not read is refused rather than dropped.
///
/// `deny_unknown_fields` on the raw shape does it, so this holds that attribute rather than
/// code of this module. A typo would otherwise be a rule that quietly does something else.
#[test]
fn a_rule_with_a_key_this_server_does_not_read_is_refused() {
    let said = Blocking::from_text(
        "[[regex]]\npattern = \"^ads\\\\.\"\nqtypes = [\"A\"]\n",
        Path::new("/etc/tadoru/blocking.toml"),
    )
    .map(|_| ())
    .expect_err("`qtypes` is not a key")
    .to_string();
    assert!(said.contains("qtypes"), "{said}");
}

/// The rules survive the trip out to TOML text and back, so an export keeps them.
///
/// Through the text rather than through `raw::Blocking` alone. Handing the raw value straight
/// back cannot see a pattern this server writes in a way TOML reads differently, and the
/// backslashes of a pattern are exactly where that happens. Review found that.
///
/// Every field that converts in both directions is in here: a type with no name of its own, an
/// address mode, `invert` where the file wrote nothing, and two rules so the order is visible.
#[test]
fn a_pattern_rule_survives_the_write_back() {
    let text = r#"
[[regex]]
pattern = "^ad[sx]?[0-9]*\\."
qtype = ["A", "TYPE18"]
mode = "address"
block_v4 = "192.0.2.1"
block_v6 = "2001:db8::1"

[[regex]]
pattern = "\\.metrics\\.example\\.com$"
action = "allow"
invert = true
groups = ["kids"]
note = "why"
"#;
    let file = checked(text).expect("a checked file");
    let written =
        toml::to_string(&raw::Blocking::from(&file)).expect("the file's shape writes as TOML");
    let again = Blocking::from_text(&written, Path::new("/etc/tadoru/blocking.toml"))
        .unwrap_or_else(|error| panic!("{written}: {error}"));
    assert_eq!(again.patterns(), file.patterns());

    // A file with no rule at all goes out and comes back with no rule. The key itself is
    // written as an empty list, the same as every other list of this file, so what this holds
    // is the trip rather than the absence of the key. Review found the weaker assertion.
    let none = checked("").expect("a file with nothing in it");
    let written = toml::to_string(&raw::Blocking::from(&none)).expect("it writes as TOML");
    assert!(
        Blocking::from_text(&written, Path::new("/etc/tadoru/blocking.toml"))
            .unwrap_or_else(|error| panic!("{written}: {error}"))
            .patterns()
            .is_empty(),
        "{written}"
    );
}
