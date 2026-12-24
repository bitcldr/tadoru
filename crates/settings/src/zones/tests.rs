#![allow(clippy::unwrap_used, clippy::expect_used)]

use dns_proto::Serial;

use super::*;

const META_TEXT: &str = "name = \"home.arpa\"\nkind = \"primary\"\n";
const RECORDS_TEXT: &str = "$TTL 300\n\
     @   IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
     @   IN NS  ns.home.arpa.\n\
     ns  IN A   192.168.1.2\n\
     nas IN A   192.168.1.10\n";

fn set(files: &[(&str, &str)]) -> Result<Zones, ConfigError> {
    let mut parts = BTreeMap::new();
    for (path, text) in files {
        collect(Path::new(path), text, &mut parts)?;
    }
    // The stubs first, as every reader of a set takes them.
    stubs_in(Path::new(""), &parts, Some(&Default::default()))?;
    assemble(Path::new(""), parts, Served::Upstream, &Catalogs::default())
}

/// How many zones a set holds that no operator wrote, so a count test says what it counts.
///
/// Every set holds the special names of RFC 6761, and `Served::Locally` adds the private
/// reverse zones. The zone crate owns both lists, so this asks it rather than repeating them.
fn built_in(served: Served) -> usize {
    Zones::new(Vec::new(), served)
        .expect("the built-in zones alone")
        .len()
}

/// The size of a set holding the one zone these tests write, which is at `home.arpa`.
///
/// The same as the built-in count, because this build serves `home.arpa` itself and an
/// operator's zone at that name replaces the built-in one rather than joining it.
fn with_one_zone(served: Served) -> usize {
    built_in(served)
}

fn pair(id: &str) -> [(String, &'static str); 2] {
    [
        (format!("{DIR}/{id}/{META}"), META_TEXT),
        (format!("{DIR}/{id}/{RECORDS}"), RECORDS_TEXT),
    ]
}

/// `zone.toml` with `name = "corp.example"` and these lines after it.
fn meta_of(lines: &str) -> raw::Zone {
    let text = format!("name = \"corp.example\"\n{lines}");
    toml::from_str(&text).expect("a zone.toml that parses")
}

/// The setting and the text of the refusal of `lines` by [`validate_meta`].
fn refusal_of(lines: &str) -> (Option<String>, String) {
    let refused = validate_meta(&meta_of(lines), Path::new(META)).expect_err("a refusal");
    (refused.setting.clone(), refused.to_string())
}

/// The stub zones of a set are read with the rules of their routes, a static stub from its
/// `records.zone` and one that learns its servers with its primaries, and the primaries of the
/// set are left to the zones.
#[test]
fn the_stubs_of_a_set_are_read_with_their_rules() {
    let files = [
        (
            format!("{DIR}/corp-example/{META}"),
            "name = \"corp.example\"\nkind = \"stub\"\ndnssec = \"insecure\"\n",
        ),
        (
            format!("{DIR}/corp-example/{RECORDS}"),
            "corp.example. 300 IN NS ns.corp.example.\nns.corp.example. 300 IN A 192.0.2.53\n",
        ),
        (
            format!("{DIR}/lab-example/{META}"),
            "name = \"lab.example\"\nkind = \"stub\"\nrebind_protection = false\n",
        ),
        (
            format!("{DIR}/lab-example/{RECORDS}"),
            "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.9\n",
        ),
        (format!("{DIR}/home-arpa/{META}"), META_TEXT),
        (format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT),
    ];
    let mut parts = BTreeMap::new();
    for (path, text) in &files {
        collect(Path::new(path), text, &mut parts).expect("a file of a zone");
    }
    let (stubs, rules) =
        stubs_in(Path::new(""), &parts, Some(&Default::default())).expect("two stubs");
    let apexes: Vec<String> = stubs.iter().map(|stub| stub.apex().to_string()).collect();
    assert_eq!(apexes, ["corp.example.", "lab.example."]);
    assert!(matches!(stubs[0].source(), zone::StubSource::Static(_)));
    assert!(matches!(stubs[1].source(), zone::StubSource::Static(_)));
    assert_eq!(
        rules[0].dnssec(),
        &tadoru_core::Dnssec::Insecure { note: None }
    );
    assert!(rules[0].rebind_protection());
    assert_eq!(rules[1].dnssec(), &tadoru_core::Dnssec::Validate);
    assert!(!rules[1].rebind_protection());
    let learned = format!("{DIR}/lab-example/{META}");
    let mut parts = BTreeMap::new();
    let text = "name = \"lab.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n";
    collect(Path::new(&learned), text, &mut parts).expect("a file of a zone");
    let (stubs, _) =
        stubs_in(Path::new(""), &parts, Some(&Default::default())).expect("a learned stub");
    let primaries: &[std::net::SocketAddr] = match stubs[0].source() {
        zone::StubSource::Learned { primaries } => primaries,
        zone::StubSource::Static(_) => panic!("a static stub"),
    };
    assert_eq!(primaries, ["192.0.2.9:53".parse().unwrap()]);
}

/// A refusal of the set of stubs names the `zone.toml` of the stub it is about.
#[test]
fn a_refusal_of_the_stubs_names_the_stub() {
    let zones = set(&[
        (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
        (&format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT),
    ])
    .expect("a zone");
    let text = "home.arpa. 300 IN NS ns.home.arpa.\nns.home.arpa. 300 IN A 192.0.2.53\n";
    let servers =
        zone::StubServers::read(&Name::from_text("home.arpa").unwrap(), text).expect("a stub");
    let stub = zone::StubZone::new(
        ZoneId::new("home-stub").expect("an id"),
        Name::from_text("home.arpa").unwrap(),
        true,
        zone::StubSource::Static(servers),
    )
    .expect("a stub zone");
    let error = zone::Stubs::new(vec![stub], &zones).expect_err("a stub at a zone");
    let refused = stub_set_refused(Path::new("/config"), &error);
    assert_eq!(
        refused.file,
        Path::new("/config").join(DIR).join("home-stub").join(META)
    );
}

/// `kind` reads as a primary where it is left out or says so, and as a stub where it says so.
/// Another word is refused with the words there are, `secondary` among them. The tests of a
/// secondary are in `secondary_tests.rs`.
#[test]
fn the_kind_of_a_zone_is_read() {
    let kind = |lines: &str| {
        validate_meta(&meta_of(lines), Path::new(META))
            .expect("a kind that reads")
            .kind()
            .clone()
    };
    assert_eq!(kind(""), ZoneKind::Primary);
    assert_eq!(kind("kind = \"primary\"\n"), ZoneKind::Primary);
    assert_eq!(
        kind("kind = \"stub\"\n"),
        ZoneKind::Stub(Stub {
            source: StubSource::Static,
            dnssec: tadoru_core::Dnssec::Validate,
            rebind_protection: true,
        })
    );
    let (setting, said) = refusal_of("kind = \"master\"\n");
    assert_eq!(setting.as_deref(), Some("kind"));
    assert!(
        said.contains("\"local_root\" and \"secondary_catalog\""),
        "{said}"
    );
}

/// The keys of a stub: `primaries` as the addresses of a `[[forward]]`, eight at most,
/// `dnssec` with its two words, and `rebind_protection`. Each mistake names its key.
#[test]
fn the_keys_of_a_stub_are_checked() {
    let stub = |lines: &str| {
        let checked = validate_meta(
            &meta_of(&format!("kind = \"stub\"\n{lines}")),
            Path::new(META),
        )
        .expect("a stub that reads");
        match checked.kind() {
            ZoneKind::Stub(stub) => stub.clone(),
            other => panic!("a stub read as {other:?}"),
        }
    };
    let primaries = |stub: &Stub| -> Vec<std::net::SocketAddr> {
        match stub.source() {
            StubSource::Learned(primaries) => primaries.iter().copied().collect(),
            StubSource::Static => Vec::new(),
        }
    };
    let learned = stub("primaries = [\"10.0.0.53\", \"[2001:db8::53]:5353\"]\n");
    assert_eq!(
        primaries(&learned),
        [
            "10.0.0.53:53".parse::<std::net::SocketAddr>().unwrap(),
            "[2001:db8::53]:5353".parse().unwrap(),
        ]
    );
    let list = |count: u8| {
        (1..=count)
            .map(|n| format!("\"10.0.0.{n}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let eight = stub(&format!("primaries = [{}]\n", list(8)));
    assert_eq!(
        primaries(&eight).len(),
        8,
        "eight is the most, and it reads"
    );
    assert_eq!(
        stub("dnssec = \"insecure\"\nrebind_protection = false\n"),
        Stub {
            source: StubSource::Static,
            dnssec: tadoru_core::Dnssec::Insecure { note: None },
            rebind_protection: false,
        }
    );

    for (lines, key, words) in [
        ("primaries = []\n", "primaries", "holds no address"),
        (
            &format!("primaries = [{}]\n", list(9)) as &str,
            "primaries",
            "holds 9 addresses",
        ),
        (
            "primaries = [\"tls://10.0.0.53\"]\n",
            "primaries[0]",
            "plain DNS",
        ),
        (
            "primaries = [\"10.0.0.53\", \"0.0.0.0\"]\n",
            "primaries[1]",
            "every address",
        ),
        (
            "primaries = [\"10.0.0.53:0\"]\n",
            "primaries[0]",
            "port zero",
        ),
        (
            "primaries = [\"ns.corp.example\"]\n",
            "primaries[0]",
            "is not an address",
        ),
        ("dnssec = \"off\"\n", "dnssec", "validate or insecure"),
        (
            "[update]\n[[update.allow]]\nfrom = [\"192.0.2.1\"]\nnames = [\"corp.example\"]\n",
            "update",
            "takes no update",
        ),
    ] {
        let (setting, said) = refusal_of(&format!("kind = \"stub\"\n{lines}"));
        assert_eq!(setting.as_deref(), Some(key), "{lines}: {said}");
        assert!(said.contains(words), "{lines}: {said}");
    }
}

/// A primary of a stub written as a URL is refused with its scheme and host alone where the
/// scheme is one that an entry of a forwarder takes, in lower case, and as "the entry" for any
/// other text, so a token in the place of a scheme never shows. No user, password, path or
/// query shows. A plain address that does not read keeps its text, which is no URL. Breaks: a
/// URL of another scheme than tls, https and quic left to the check of an address, which quotes
/// it whole; the scheme of any text shown.
#[test]
fn a_stub_primary_url_shows_its_scheme_and_host_alone() {
    for (url, shown) in [
        (
            "tls://user:hunter2@192.0.2.1/hunter2?k=hunter2",
            "tls://192.0.2.1",
        ),
        ("TLS://user:hunter2@192.0.2.1/x", "the entry"),
        ("HTTPS://user:hunter2@ns.example/hunter2", "the entry"),
        (
            "https://user:hunter2@ns.example/hunter2",
            "https://ns.example",
        ),
        (
            "http://user:hunter2@example.test/private?token=hunter2",
            "the entry",
        ),
        ("ftp://example.test/hunter2", "the entry"),
        ("hunter2://example.test", "the entry"),
        (
            "quic://[2001:db8::53]:853/%68unter2",
            "quic://[2001:db8::53]:853",
        ),
        ("gopher://exa%6Dple.test/hunter2", "the entry"),
    ] {
        let (setting, said) = refusal_of(&format!("kind = \"stub\"\nprimaries = [\"{url}\"]\n"));
        assert_eq!(setting.as_deref(), Some("primaries[0]"), "{said}");
        assert!(said.contains(&format!("{shown} is a URL")), "{url}: {said}");
        assert!(!said.contains("hunter2"), "{url}: {said}");
    }
    let (_, said) = refusal_of("kind = \"stub\"\nprimaries = [\"192.0.2.999\"]\n");
    assert!(said.contains("192.0.2.999"), "{said}");
}

/// A key of a stub on a primary is refused, because nothing reads it there.
#[test]
fn a_key_of_a_stub_on_a_primary_is_refused() {
    for (lines, key) in [
        ("primaries = [\"10.0.0.53\"]\n", "primaries"),
        ("dnssec = \"insecure\"\n", "dnssec"),
        ("rebind_protection = false\n", "rebind_protection"),
    ] {
        for kind in ["", "kind = \"primary\"\n"] {
            let (setting, said) = refusal_of(&format!("{kind}{lines}"));
            assert_eq!(setting.as_deref(), Some(key), "{lines}: {said}");
            assert!(said.contains("a key of a stub zone"), "{said}");
        }
    }
}

/// `enabled` is read, on unless set.
#[test]
fn enabled_reads() {
    let checked = |lines: &str| {
        validate_meta(&meta_of(lines), Path::new(META)).expect("a zone.toml that reads")
    };
    assert!(checked("").enabled());
    assert!(checked("enabled = true\n").enabled());
    assert!(!checked("enabled = false\n").enabled());
}

/// The kind decides the files of a zone. A stub that learns its servers holds no `records.zone`
/// and no other master file, and a primary or a static stub holds a `records.zone`. A learned
/// stub with `zone.toml` alone reads, from the set as from `check_file`.
#[test]
fn the_kind_decides_the_files_of_a_zone() {
    let meta = format!("{DIR}/corp/{META}");
    let records = format!("{DIR}/corp/{RECORDS}");
    let included = format!("{DIR}/corp/hosts.zone");
    let refused = |files: &[(&str, &str)]| set(files).expect_err("a refusal");
    let learned = "name = \"corp.example\"\nkind = \"stub\"\nprimaries = [\"10.0.0.53\"]\n";
    let with_records = refused(&[(&meta, learned), (&records, RECORDS_TEXT)]);
    assert_eq!(with_records.file, Path::new(&records));
    assert!(
        with_records.to_string().contains("beside primaries"),
        "{with_records}"
    );
    let with_another = refused(&[(&meta, learned), (&included, "@ IN NS ns\n")]);
    assert_eq!(with_another.file, Path::new(&included), "{with_another}");
    assert!(
        with_another.to_string().contains("is a master file"),
        "{with_another}"
    );
    set(&[(&meta, learned)]).expect("a learned stub with zone.toml alone");
    let missing = refused(&[(&meta, "name = \"corp.example\"\nkind = \"stub\"\n")]);
    assert_eq!(missing.file, Path::new(&records), "{missing}");
    assert!(
        missing
            .to_string()
            .contains("a stub with no primaries keeps"),
        "{missing}"
    );
    let missing = refused(&[(&meta, "name = \"corp.example\"\n")]);
    assert!(
        missing
            .to_string()
            .contains("a zone is zone.toml with records.zone"),
        "{missing}"
    );
    crate::check_file(Path::new(&meta), learned).expect("a learned stub");
}

/// A static stub reads and checks its `records.zone`, and a mistake in it is refused with its
/// line. A master file beside it is refused, as an `$INCLUDE` in it is. A file that reads is a
/// stub of the set, served apart from the zones.
#[test]
fn a_static_stub_is_read_and_checked() {
    let meta = format!("{DIR}/corp/{META}");
    let records = format!("{DIR}/corp/{RECORDS}");
    let stub = "name = \"corp.example\"\nkind = \"stub\"\n";
    let servers = "$TTL 300\n@ IN NS dc1\ndc1 IN A 10.0.0.53\n";
    let refused = |text: &str| set(&[(&meta, stub), (&records, text)]).expect_err("a refusal");

    // Each refusal of a record names the file and the line where the record starts.
    let of_no_server = refused(&format!("{servers}www IN A 10.0.0.80\n"));
    assert_eq!(
        (of_no_server.file.as_path(), of_no_server.line),
        (Path::new(&records), Some(4))
    );
    assert_eq!(
        of_no_server.problem,
        "the stub holds an address of www.corp.example., and no NS record of corp.example. \
         names it. Name it in an NS record, or delete the address"
    );
    let other = refused(&format!("{servers}www IN TXT x\n"));
    assert_eq!(
        (other.file.as_path(), other.line),
        (Path::new(&records), Some(4))
    );
    assert_eq!(
        other.problem,
        "the stub holds a TXT record at www.corp.example., and a stub holds the NS set of its \
         apex and the A and AAAA records of its servers alone"
    );
    let outside = refused(&format!("{servers}ns.elsewhere.example. IN A 192.0.2.1\n"));
    assert_eq!(outside.line, Some(4), "{outside}");
    assert!(outside.problem.contains("outside the zone"), "{outside}");
    let line = refused(&format!("{servers}dc1 IN A 300.0.0.1\n"));
    assert_eq!(
        (line.file.as_path(), line.line),
        (Path::new(&records), Some(4))
    );
    let include = refused(&format!("{servers}$INCLUDE more.zone\n"));
    assert_eq!(include.line, Some(4), "{include}");
    assert!(include.problem.starts_with("a stub holds"), "{include}");
    let beside = set(&[
        (&meta, stub),
        (&records, servers),
        (&format!("{DIR}/corp/more.zone"), servers),
    ])
    .expect_err("a master file beside");
    assert!(beside.to_string().contains("static stub holds"), "{beside}");

    let zones = set(&[(&meta, stub), (&records, servers)]).expect("a static stub is served");
    assert_eq!(
        zones.len(),
        built_in(Served::Upstream),
        "a stub is no zone of the set"
    );
}

/// A zone turned off is read and checked as any zone, and stays in the set turned off: its
/// records are there, and a record that does not read is refused.
#[test]
fn a_zone_turned_off_is_read_and_kept_turned_off() {
    let off = "name = \"home.arpa\"\nenabled = false\n";
    let meta = format!("{DIR}/home/{META}");
    let records = format!("{DIR}/home/{RECORDS}");
    let zones = set(&[(&meta, off), (&records, RECORDS_TEXT)]).expect("a zone turned off");
    let home = zones
        .iter()
        .find(|zone| zone.id().as_str() == "home")
        .expect("the zone stays in the set");
    assert!(!home.enabled());
    assert_eq!(home.records(), 4, "with its records");
    let nas = dns_proto::Name::from_text("nas.home.arpa").expect("a name");
    assert_eq!(
        zones.covering(&nas).map(Zone::origin),
        Some(zone::Origin::BuiltIn),
        "the built-in home.arpa answers"
    );
    let broken = format!("{RECORDS_TEXT}printer IN A 300.1.1.1\n");
    let refused = set(&[(&meta, off), (&records, &broken)]).expect_err("a refusal");
    assert_eq!(refused.file, Path::new(&records), "{refused}");
    assert!(crate::check_file(Path::new(&meta), off).is_ok());
}

/// What `run` logs at the level of a warning and above.
pub(crate) fn logged(run: impl FnOnce()) -> String {
    let (dispatch, read) = capture();
    tracing::dispatcher::with_default(&dispatch, run);
    read()
}

/// A dispatcher that keeps what is logged at the level of a warning and above, for a test that
/// logs from more than one thread, and a reader of what it kept so far.
pub(crate) fn capture() -> (tracing::Dispatch, impl Fn() -> String) {
    use std::sync::{Arc, Mutex};

    /// Somewhere to keep what was logged, so the test can read it.
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    // A second dispatcher alive for the whole test binary. With one dispatcher registered,
    // `tracing` reads the interest of a callsite that it meets for the first time from the
    // default of the thread that meets it. Another test thread, with no subscriber, can meet a
    // callsite of this test first while it logs, and the callsite then reads as never wanted.
    // With two, the interest comes from every dispatcher alive, this one included
    // (`Kept::subscriber` of `crates/tasks/src/aname.rs` holds it the same way).
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_max_level(tracing::Level::WARN)
        .finish();
    let read = move || {
        String::from_utf8_lossy(
            &kept
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        )
        .into_owned()
    };
    (tracing::Dispatch::new(subscriber), read)
}

/// A warning of a zone goes to the log of the read, with the file it is about. The zone is
/// served, so the log is the one place an operator learns of it.
#[test]
fn a_zone_warning_is_logged() {
    // `ns.lab` sits inside the cut with no address, beside a server that a resolver reaches.
    let records = format!("{RECORDS_TEXT}lab IN NS ns.lab\nlab IN NS ns.elsewhere.example.\n");
    let logged = logged(|| {
        set(&[
            (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
            (&format!("{DIR}/home-arpa/{RECORDS}"), &records),
        ])
        .expect("a cut that a resolver can follow");
    });
    assert!(logged.contains("WARN"), "{logged}");
    assert!(logged.contains("ns.lab.home.arpa."), "{logged}");
    assert!(logged.contains(RECORDS), "{logged} names the file");
}

/// The quiet read of a zone gives the zone with its warnings and logs none of them, where the
/// read for the server logs each.
#[test]
fn a_quiet_read_logs_no_warning() {
    let records = format!("{RECORDS_TEXT}note IN TXT a\\");
    let mut parts = BTreeMap::new();
    for (path, text) in [
        (format!("{DIR}/home-arpa/{META}"), META_TEXT),
        (format!("{DIR}/home-arpa/{RECORDS}"), records.as_str()),
    ] {
        collect(Path::new(&path), text, &mut parts).expect("a file of a zone");
    }
    let id = ZoneId::new("home-arpa").expect("an id");
    let parts = &parts[&id];
    let mut quiet = None;
    let logged_quietly = logged(|| quiet = Some(one_quietly(Path::new(""), &id, parts)));
    let warnings = quiet.expect("a read").expect("a zone").warnings().len();
    assert_eq!(warnings, 1);
    assert!(!logged_quietly.contains("WARN"), "{logged_quietly}");
    let logged_aloud = logged(|| {
        one(Path::new(""), &id, parts).expect("a zone");
    });
    assert!(logged_aloud.contains("ends on line 6"), "{logged_aloud}");
}

/// A stub is read once where a set is read, so a warning of its servers is logged once.
#[test]
fn a_warning_of_a_stub_is_logged_once() {
    let logged = logged(|| {
        set(&[
            (
                &format!("{DIR}/corp/{META}"),
                "name = \"corp.example\"\nkind = \"stub\"\n",
            ),
            (
                &format!("{DIR}/corp/{RECORDS}"),
                "$TTL 300\n@ IN NS dc1\n@ IN NS dc2\ndc1 IN A 10.0.0.53\n",
            ),
        ])
        .expect("a static stub");
    });
    assert_eq!(logged.matches("dc2.corp.example.").count(), 1, "{logged}");
}

#[test]
fn the_two_files_of_one_zone_become_one_zone() {
    let zones = set(&[
        (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
        (&format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT),
    ])
    .expect("a zone of two files");
    assert_eq!(zones.len(), with_one_zone(Served::Upstream));
    let zone = zones.iter().next().expect("the one zone");
    assert_eq!(zone.id().as_str(), "home-arpa");
    assert_eq!(zone.apex().to_string(), "home.arpa.");
    assert_eq!(zone.records(), 4);
}

/// The directory is the identity and the field is the name, so the two differ on purpose.
#[test]
fn the_directory_names_the_zone_and_the_field_names_what_it_answers_for() {
    let zones = set(&[
        (&format!("{DIR}/anything/{META}"), "name = \"home.arpa\"\n"),
        (&format!("{DIR}/anything/{RECORDS}"), RECORDS_TEXT),
    ])
    .expect("an id that is not the name");
    let zone = zones.iter().next().expect("the one zone");
    assert_eq!(zone.id().as_str(), "anything");
    assert_eq!(zone.apex().to_string(), "home.arpa.");
}

#[test]
fn a_zone_with_one_of_its_two_files_is_refused() {
    let missing_records = set(&[(&format!("{DIR}/home-arpa/{META}"), META_TEXT)])
        .expect_err("a zone with no records");
    assert!(
        missing_records.to_string().contains(RECORDS),
        "{missing_records}"
    );

    let missing_meta = set(&[(&format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT)])
        .expect_err("records with no zone");
    assert!(missing_meta.to_string().contains(META), "{missing_meta}");
}

#[test]
fn two_zones_with_one_name_are_refused_and_the_message_names_both() {
    let mut files: Vec<(String, &str)> = Vec::new();
    files.extend(pair("home-arpa"));
    files.extend(pair("home-arpa-again"));
    let borrowed: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, text)| (path.as_str(), *text))
        .collect();
    let refused = set(&borrowed).expect_err("one name in two directories");
    let text = refused.to_string();
    assert!(text.contains("home-arpa"), "{text}");
    assert!(text.contains("home-arpa-again"), "{text}");
}

#[test]
fn a_zone_that_is_not_a_name_names_the_setting() {
    let refused = set(&[
        (&format!("{DIR}/home-arpa/{META}"), "name = \"..\"\n"),
        (&format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT),
    ])
    .expect_err("a name that is not one");
    assert_eq!(refused.setting.as_deref(), Some("name"));
}

#[test]
fn a_zone_for_the_root_is_refused() {
    let refused = set(&[
        (&format!("{DIR}/root/{META}"), "name = \".\"\n"),
        (&format!("{DIR}/root/{RECORDS}"), RECORDS_TEXT),
    ])
    .expect_err("a zone for the root");
    assert_eq!(refused.setting.as_deref(), Some("name"));
    assert!(refused.to_string().contains("every name"), "{refused}");
}

/// A zone at `localhost`, or under it, is refused while `zone.toml` is read.
///
/// `Zones::new` refuses it as well, and that refusal names the config root because it is
/// about the set. Review found `tadoru config validate` on the directory passing, because
/// that call checks one zone and never builds the set. The message an operator meets now
/// names the file that holds the mistake, whichever call finds it.
#[test]
fn a_zone_at_localhost_is_refused_by_the_file_it_is_in() {
    for apex in ["localhost", "db.localhost", "LocalHost"] {
        let meta = format!("name = {apex:?}\n");
        let refused = set(&[
            (&format!("{DIR}/mine/{META}"), &meta),
            (&format!("{DIR}/mine/{RECORDS}"), RECORDS_TEXT),
        ])
        .expect_err("a zone at localhost");
        assert_eq!(refused.setting.as_deref(), Some("name"), "{apex}");
        assert!(refused.file.ends_with(META), "{refused}");
        assert!(refused.to_string().contains("loopback"), "{refused}");
    }
}

/// The same refusal reaches `tadoru config validate <directory>`, which builds no set.
/// A zone at `onion` is refused, and the message says where a Tor resolver goes instead.
///
/// RFC 7686 section 2 item 6 says an operator must not configure a server as authoritative for
/// that name. A `[[forward]]` is the way to reach a resolver that speaks Tor, which is what item
/// 4 calls being adapted to it, so the refusal names that instead of leaving the operator stuck.
#[test]
fn a_zone_at_onion_is_refused_and_names_the_forward() {
    for text in ["onion", "shop.onion", "ONION"] {
        let raw = raw::Zone {
            name: Some(String::from(text)),
            ..raw::Zone::default()
        };
        let refused = validate_meta(&raw, Path::new(META)).expect_err("onion is not a zone");
        assert_eq!(refused.setting.as_deref(), Some("name"), "{text}");
        let said = refused.to_string();
        assert!(said.contains("onion"), "{said}");
        assert!(said.contains("[[forward]]"), "{said}");
    }
    // `local` is not refused, because RFC 6762 offers the override a zone there is.
    let raw = raw::Zone {
        name: Some(String::from("printer.local")),
        ..raw::Zone::default()
    };
    assert!(validate_meta(&raw, Path::new(META)).is_ok());
}

/// A zone at `resolver.arpa` or under it is refused, in any case.
#[test]
fn a_zone_at_resolver_arpa_is_refused() {
    for text in ["resolver.arpa", "_dns.resolver.arpa", "Resolver.ARPA"] {
        let raw = raw::Zone {
            name: Some(String::from(text)),
            ..raw::Zone::default()
        };
        let refused =
            validate_meta(&raw, Path::new(META)).expect_err("resolver.arpa is not a zone");
        assert_eq!(refused.setting.as_deref(), Some("name"), "{text}");
        let said = refused.to_string();
        assert!(said.contains("resolver.arpa"), "{said}");
        assert!(said.contains("encrypted endpoints"), "{said}");
    }
    // The rest of `arpa` is not reserved.
    let raw = raw::Zone {
        name: Some(String::from("other.arpa")),
        ..raw::Zone::default()
    };
    assert!(validate_meta(&raw, Path::new(META)).is_ok());
}

/// The rules of the records of a set wait for its check. An MX of `lab.test` at
/// `files.home.arpa`, which `home.arpa` holds as an alias, passes `assemble_unchecked`, and
/// the check refuses it, as `assemble` does. The rules of the names run at once: two zones at
/// one apex are refused by `assemble_unchecked` itself.
#[test]
fn an_unchecked_set_leaves_the_rules_of_the_records_to_its_check() {
    fn parts_of(files: &[(String, String)]) -> BTreeMap<ZoneId, Parts<'_>> {
        let mut parts = BTreeMap::new();
        for (path, text) in files {
            collect(Path::new(path), text, &mut parts).unwrap();
        }
        parts
    }
    let lab_meta = "name = \"lab.test\"\nkind = \"primary\"\n";
    let lab = "$TTL 300\n@ IN SOA ns.lab.test. admin.lab.test. ( 1 3600 600 604800 300 )\n\
               @ IN NS ns.lab.test.\nns IN A 192.168.1.3\n@ IN MX 10 files.home.arpa.\n";
    let files = vec![
        (format!("{DIR}/home-arpa/{META}"), META_TEXT.to_string()),
        (
            format!("{DIR}/home-arpa/{RECORDS}"),
            format!("{RECORDS_TEXT}files IN CNAME nas\n"),
        ),
        (format!("{DIR}/lab-test/{META}"), lab_meta.to_string()),
        (format!("{DIR}/lab-test/{RECORDS}"), lab.to_string()),
    ];
    let (root, built) = (Path::new(""), Catalogs::default());
    let unchecked = assemble_unchecked(root, parts_of(&files), Served::Upstream, &built)
        .expect("the rules of the names pass");
    let refused = unchecked.check().expect_err("an MX at an alias");
    assert!(refused.to_string().contains("is an alias"), "{refused}");
    let whole =
        assemble(root, parts_of(&files), Served::Upstream, &built).expect_err("the same MX");
    assert!(whole.to_string().contains("is an alias"), "{whole}");
    let twin = vec![
        files[0].clone(),
        files[1].clone(),
        (format!("{DIR}/twin/{META}"), META_TEXT.to_string()),
        (format!("{DIR}/twin/{RECORDS}"), RECORDS_TEXT.to_string()),
    ];
    let error = assemble_unchecked(root, parts_of(&twin), Served::Upstream, &built)
        .expect_err("two zones at one apex");
    assert!(error.to_string().contains("home.arpa"), "{error}");
}

#[test]
fn a_zone_with_no_name_is_refused() {
    let refused = set(&[
        (&format!("{DIR}/home-arpa/{META}"), "kind = \"primary\"\n"),
        (&format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT),
    ])
    .expect_err("a zone that does not say what it is called");
    assert_eq!(refused.setting.as_deref(), Some("name"));
}

#[test]
fn a_kind_this_build_does_not_hold_is_refused() {
    let refused = set(&[
        (
            &format!("{DIR}/home-arpa/{META}"),
            "name = \"home.arpa\"\nkind = \"tertiary\"\n",
        ),
        (&format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT),
    ])
    .expect_err("a kind that is refused");
    assert_eq!(refused.setting.as_deref(), Some("kind"));
    assert!(refused.to_string().contains("secondary"), "{refused}");
}

/// A key the build does not know is a typo in one it does, which `deny_unknown_fields` says.
#[test]
fn an_unknown_key_in_the_metadata_is_refused() {
    let refused = set(&[
        (
            &format!("{DIR}/home-arpa/{META}"),
            "name = \"home.arpa\"\nprimary = true\n",
        ),
        (&format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT),
    ])
    .expect_err("a key this build does not read");
    assert!(refused.to_string().contains("primary"), "{refused}");
}

/// Each of the three limits refuses a set here, with its number in the message.
///
/// The numbers are `zone`'s and the refusals are its own. What this holds is that the
/// validation pass reaches all three, so a set past one of them stops a revision rather
/// than the start that follows it.
#[test]
fn each_of_the_three_limits_refuses_a_set() {
    // More zones than this build holds. Each one is its own name, or the pair refusal
    // would fire first.
    // The texts first, because the parts borrow them.
    let texts: Vec<(String, String, String)> = (0..=zone::MAX_ZONES)
        .map(|number| {
            let name = format!("z{number}.test");
            (
                format!("zone-{number}"),
                format!("name = {name:?}\n"),
                format!(
                    "$TTL 300\n\
                     @ IN SOA ns.{name}. admin.{name}. ( 1 3600 600 604800 300 )\n\
                     @ IN NS  ns.{name}.\n"
                ),
            )
        })
        .collect();
    let mut parts = BTreeMap::new();
    for (id, meta, records) in &texts {
        collect(Path::new(&format!("{DIR}/{id}/{META}")), meta, &mut parts).expect("a zone file");
        collect(
            Path::new(&format!("{DIR}/{id}/{RECORDS}")),
            records,
            &mut parts,
        )
        .expect("a records file");
    }
    let refused = assemble(Path::new(""), parts, Served::Upstream, &Catalogs::default())
        .expect_err("one zone past the limit");
    assert!(
        refused.to_string().contains(&zone::MAX_ZONES.to_string()),
        "{refused}"
    );

    // More records in one zone than the limit, and more names than the limit. Both are
    // the master file's own count, so one long file reaches whichever comes first.
    let mut records = String::from(RECORDS_TEXT);
    for number in 0..=zone::MAX_RECORDS {
        records.push_str(&format!("h{number} IN A 192.168.1.1\n"));
    }
    let refused = set(&[
        (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
        (&format!("{DIR}/home-arpa/{RECORDS}"), &records),
    ])
    .expect_err("a zone past the record limit");
    assert!(
        refused.to_string().contains(&zone::MAX_RECORDS.to_string()),
        "{refused}"
    );

    // More names than the limit, from a legal number of records. Every label above an
    // owner is a name of the zone, so a deep file names far more than it writes. Each line
    // below names ten.
    let mut deep = String::from(RECORDS_TEXT);
    for number in 0..=zone::MAX_NAMES / 10 {
        deep.push_str(&format!("a.b.c.d.e.f.g.h.i.j{number} IN A 192.168.1.1\n"));
    }
    let refused = set(&[
        (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
        (&format!("{DIR}/home-arpa/{RECORDS}"), &deep),
    ])
    .expect_err("a zone past the name limit");
    assert!(
        refused.to_string().contains(&zone::MAX_NAMES.to_string()),
        "{refused}"
    );
}

/// The line is what somebody needs to fix the file, so it is a field rather than prose.
#[test]
fn a_refused_line_of_the_master_file_carries_its_line_number() {
    let records = format!("{RECORDS_TEXT}printer IN A not-an-address\n");
    let refused = set(&[
        (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
        (&format!("{DIR}/home-arpa/{RECORDS}"), &records),
    ])
    .expect_err("an address that is not one");
    assert_eq!(refused.line, Some(6));
    assert!(refused.file.ends_with(RECORDS), "{:?}", refused.file);
}

/// A zone of several files, on the path of a file set: `records.zone` includes `iot.zone`, and
/// a refusal in the included file names that file and its own line.
#[test]
fn an_included_file_reads_and_a_refusal_names_it() {
    let records = format!("{RECORDS_TEXT}$INCLUDE iot.zone iot\n");
    let iot = "plug IN A 192.168.2.1\n";
    let zones = set(&[
        (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
        (&format!("{DIR}/home-arpa/{RECORDS}"), &records),
        (&format!("{DIR}/home-arpa/iot.zone"), iot),
    ])
    .expect("a zone of three files");
    let zone = zones.iter().next().expect("the one zone");
    assert_eq!(zone.records(), 5, "the record of iot.zone counts");
    assert!(zone.warnings().is_empty(), "{:?}", zone.warnings());

    let iot = "plug IN A 192.168.2.1\nlamp IN A not-an-address\n";
    let refused = set(&[
        (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
        (&format!("{DIR}/home-arpa/{RECORDS}"), &records),
        (&format!("{DIR}/home-arpa/iot.zone"), iot),
    ])
    .expect_err("an address that is not one");
    assert_eq!(refused.line, Some(2));
    assert!(
        refused.file.ends_with("home-arpa/iot.zone"),
        "{:?}",
        refused.file
    );
}

/// Only a zone with `record_expiry` reads the mark `;expires=` as the expiry time of its
/// record. Without the key, or with the key off, the same text is a comment, with a time that
/// has passed too, so a file of today deletes nothing. Break: read every zone
/// without the key in `read_entry`.
#[test]
fn the_key_decides_whether_the_mark_of_an_expiry_time_reads() {
    let records =
        format!("{RECORDS_TEXT}tv IN A 192.168.1.20 ;expires=2026-01-01T00:00:00Z the old tv\n");
    let tv = |meta: &str| {
        let zones = set(&[
            (&format!("{DIR}/home-arpa/{META}"), meta),
            (&format!("{DIR}/home-arpa/{RECORDS}"), &records),
        ])
        .unwrap();
        let zone = zones.iter().next().expect("the one zone").clone();
        let record = zone
            .holds()
            .find(|record| record.name == Name::from_text("tv.home.arpa").unwrap())
            .expect("the record")
            .clone();
        (
            zone.record_expiry(),
            zone.expiry_of(&record).map(zone::Expiry::get),
            zone.comment_of(&record)
                .map(|comment| comment.as_str().to_owned()),
        )
    };
    assert_eq!(
        tv(&format!("{META_TEXT}record_expiry = true\n")),
        (true, Some(1_767_225_600), Some(String::from("the old tv")))
    );
    let text = Some(String::from("expires=2026-01-01T00:00:00Z the old tv"));
    assert_eq!(tv(META_TEXT), (false, None, text.clone()));
    assert_eq!(
        tv(&format!("{META_TEXT}record_expiry = false\n")),
        (false, None, text)
    );
}

/// `record_expiry` on a primary that an `$INCLUDE` splits is refused, and names the key: the
/// server writes no change into a zone of several files. The controls: the key off over the
/// same files, and the key on over one file. Break: take the check of `zone.split()` out of
/// `read_entry`.
#[test]
fn the_key_of_expiry_times_on_a_zone_that_include_splits_is_refused() {
    let split = format!("{RECORDS_TEXT}$INCLUDE iot.zone iot\n");
    let read = |meta: &str, records: &str| {
        set(&[
            (&format!("{DIR}/home-arpa/{META}"), meta),
            (&format!("{DIR}/home-arpa/{RECORDS}"), records),
            (
                &format!("{DIR}/home-arpa/iot.zone"),
                "plug IN A 192.168.2.1\n",
            ),
        ])
    };
    let on = format!("{META_TEXT}record_expiry = true\n");
    let refused = read(&on, &split).expect_err("a split zone with the key");
    assert_eq!(
        refused.setting.as_deref(),
        Some("record_expiry"),
        "{refused}"
    );
    assert!(refused.file.ends_with("home-arpa/zone.toml"), "{refused}");
    assert!(refused.to_string().contains("$INCLUDE"), "{refused}");
    read(&format!("{META_TEXT}record_expiry = false\n"), &split).unwrap();
    read(&on, RECORDS_TEXT).unwrap();
}

/// A master file that no `$INCLUDE` reads is served by nobody, and the zone says so.
#[test]
fn a_master_file_no_include_reads_is_a_warning() {
    let zones = set(&[
        (&format!("{DIR}/home-arpa/{META}"), META_TEXT),
        (&format!("{DIR}/home-arpa/{RECORDS}"), RECORDS_TEXT),
        (
            &format!("{DIR}/home-arpa/old.zone"),
            "nas IN A 192.168.1.99\n",
        ),
    ])
    .expect("an unread file is no refusal");
    let zone = zones.iter().next().expect("the one zone");
    assert_eq!(zone.records(), 4, "the record of old.zone is not served");
    let warnings: Vec<String> = zone.warnings().iter().map(ToString::to_string).collect();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("old.zone"), "{warnings:?}");
}

#[test]
fn a_file_outside_the_zones_directory_is_not_a_zone_file() {
    assert_eq!(
        placement_of(Path::new("server.toml")).expect("a top level file"),
        Placement::Elsewhere
    );
    assert_eq!(
        placement_of(Path::new("elsewhere/zone.toml")).expect("another directory"),
        Placement::Elsewhere
    );
}

#[test]
fn the_two_names_of_a_zone_are_the_two_parts() {
    let meta = placement_of(Path::new("zones/home-arpa/zone.toml")).expect("the metadata");
    assert_eq!(
        meta,
        Placement::Part(ZoneId::new("home-arpa").unwrap(), Part::Meta)
    );
    let records = placement_of(Path::new("zones/home-arpa/records.zone")).expect("the records");
    assert_eq!(
        records,
        Placement::Part(ZoneId::new("home-arpa").unwrap(), Part::Records)
    );
}

/// A master file beside `records.zone` is a part of the zone, with the bound of a master file.
#[test]
fn another_master_file_is_a_part_of_the_zone() {
    let path = Path::new("zones/home-arpa/iot.zone");
    assert_eq!(
        placement_of(path).expect("a file an include reads"),
        Placement::Part(
            ZoneId::new("home-arpa").unwrap(),
            Part::Included(String::from("iot.zone"))
        )
    );
    assert!(is_zone_file(path));
    assert_eq!(crate::max_bytes_of(path), crate::MAX_ZONE_FILE_BYTES);
}

/// Strict here and lax at the top level, because a file under `zones/` that nothing reads
/// looks like a zone that answers.
#[test]
fn anything_else_under_the_zones_directory_is_refused() {
    for path in [
        "zones/notes.txt",
        "zones/home-arpa",
        "zones/home-arpa/notes.txt",
        "zones/home-arpa/deeper/records.zone",
        "zones/Home_Arpa/zone.toml",
        "zones/home-arpa/.zone",
        "zones/home-arpa/iot.zone.bak",
        "zones/home-arpa/back\\slash.zone",
        "zones/home-arpa/my hosts.zone",
    ] {
        assert!(
            placement_of(Path::new(path)).is_err(),
            "{path} was taken as a zone"
        );
    }
}

/// The whole manual page for zones.
fn manual() -> String {
    let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("the workspace root is two directories up")
        .join("manual/server/zones.md");
    std::fs::read_to_string(&page).expect("manual/server/zones.md is there")
}

/// The manual page names the size a `records.zone` file holds, which this crate sets.
///
/// The lists about a record live in the `zone` crate, and the tests for them live beside them.
/// This one is here because the limit is here.
#[test]
fn the_manual_names_the_file_limit() {
    let said = format!(
        "holds {} MiB at most",
        crate::MAX_ZONE_FILE_BYTES / (1024 * 1024)
    );
    assert!(
        flowed().contains(&said),
        "manual/server/zones.md does not say {said:?}"
    );
}

/// The prose of the page as one line, with every run of spaces and line breaks as one space.
///
/// A sentence of the page wraps where the line ends, so a phrase read from the page as it is
/// written breaks on that wrap. The fenced examples are dropped, because a line inside one is
/// not a claim about the server. Review put the skip rule in a shell comment, changed the
/// prose, and the test passed.
///
/// The `zone` crate reads the same page and does the same two things to it. The two readers
/// stay apart because both are test code, and test code of one crate is not visible from
/// another. A change to the rules here belongs in `crates/zone/src/lib.rs` as well.
fn flowed() -> String {
    let page = manual();
    for shape in ["~~~", "<!--"] {
        assert!(
            !page.contains(shape),
            "manual/server/zones.md holds {shape:?}, which this test cannot read"
        );
    }
    let mut prose = Vec::new();
    let mut fenced = false;
    for line in page.lines() {
        if line.starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        // A link reference definition renders as nothing, so a claim written as one is a claim
        // no reader sees. Refused rather than read, the same as the shapes above. Found by
        // review.
        assert!(
            !(line.starts_with('[') && line.contains("]: ")),
            "manual/server/zones.md hides {line:?} from the reader, so this test refuses to read it"
        );
        prose.push(line);
    }
    assert!(!fenced, "manual/server/zones.md leaves a fence open");
    prose
        .join(" ")
        .split_whitespace()
        .collect::<Vec<&str>>()
        .join(" ")
}

/// Each fenced example of the page, without its fence lines.
///
/// The examples are what an operator copies. A name that appears in the prose alone is not an
/// instruction, so the layout test below reads the examples instead of the whole page. Review
/// found that a page-wide search passes an example which contradicts it.
fn examples() -> Vec<String> {
    let mut out = Vec::new();
    let mut open: Option<String> = None;
    for line in manual().lines() {
        if line.starts_with("```") {
            match open.take() {
                Some(body) => out.push(body),
                None => open = Some(String::new()),
            }
            continue;
        }
        if let Some(body) = open.as_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    assert!(open.is_none(), "manual/server/zones.md leaves a fence open");
    assert!(!out.is_empty(), "manual/server/zones.md has no example");
    out
}

/// The backtick spans of one piece of the page, in the order they are written.
fn spans(text: &str) -> Vec<String> {
    assert!(
        !text.contains("``") && !text.contains("\\`"),
        "manual/server/zones.md holds a backtick span this test cannot read: {text:?}"
    );
    let parts = text.split('`').collect::<Vec<&str>>();
    assert!(
        parts.len() % 2 == 1,
        "manual/server/zones.md leaves a backtick span open: {text:?}"
    );
    parts
        .iter()
        .skip(1)
        .step_by(2)
        .map(|span| String::from(*span))
        .collect()
}

/// The example an operator copies draws the directory, both file names, and the one kind, as
/// this crate spells them.
///
/// Renaming one of the four would leave the page telling an operator to write a file the
/// server ignores. Review found this list unheld, then found the first test for it too loose:
/// it read the whole page, so an example saying something else still passed.
#[test]
fn the_manual_names_the_layout() {
    let examples = examples();
    let at = examples
        .iter()
        .position(|body| body.contains(DIR))
        .unwrap_or_else(|| panic!("no example of manual/server/zones.md draws {DIR:?}"));
    let tree = &examples[at];
    for name in [META, RECORDS] {
        assert!(
            tree.contains(name),
            "the layout example of manual/server/zones.md does not name {name:?}"
        );
    }
    // Every line that sets the kind in the `zone.toml` of the layout, the example right after
    // the tree, and a commented-out line is not one. A layout that sets a second kind and
    // names the right one in a comment reads as correct to this test and wrong to whoever
    // copies it. Review wrote that example. A later example of the page shows a zone file of
    // another kind, such as a secondary, so only the layout is held to the one kind.
    let meta = examples
        .get(at + 1)
        .filter(|body| body.lines().next().is_some_and(|line| line.contains(META)))
        .unwrap_or_else(|| {
            panic!("the layout example of manual/server/zones.md is not followed by its {META}")
        });
    // The key is `kind` as it is written here, because serde takes it from the field name of
    // `raw::Zone`. `the_manual_names_every_setting` holds the key itself to the page that lists
    // the settings, so this test holds the value the one kind takes.
    let set: Vec<&str> = meta
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("kind"))
        .collect();
    assert_eq!(
        set,
        [format!("kind = \"{KIND}\"")],
        "the layout example of manual/server/zones.md sets the kind wrong"
    );
}

/// The manual page names every name shape the server skips, and which end each one matches.
///
/// The page tells an operator that the leftovers of their editor are safe to leave in place. A
/// rule that grew a shape, or lost one, makes that promise wrong in the direction that costs
/// them a refused revision. Review asked for this twice.
#[test]
fn the_manual_names_what_is_skipped() {
    let page = flowed();
    let end = page
        .find("is skipped")
        .expect("manual/server/zones.md does not say that a name is skipped");
    let claim = &page[..end];
    let at = claim
        .rfind("starting with")
        .expect("manual/server/zones.md does not say which name start is skipped");
    let (starts, ends) = claim[at..]
        .split_once("ending with")
        .expect("manual/server/zones.md does not say which name ending is skipped");
    assert_eq!(
        spans(starts),
        crate::skipped::SKIPPED_STARTS,
        "manual/server/zones.md names the wrong name starts"
    );
    assert_eq!(
        spans(ends),
        crate::skipped::SKIPPED_ENDS,
        "manual/server/zones.md names the wrong name endings"
    );
}

/// The rules of `[[update.allow]]` read into the policy of the zone, and each refusal names its
/// key by the place of its rule, such as `update.allow[0].from`: an empty list of rules, a
/// rule with no network or no name, a network that is no range, an IPv4 range in IPv6 form, a
/// link-local address or range, a range of every address, a name outside the zone, a `*` in a
/// name but as the whole first label, `*` with another type, a type that no record has, and a
/// type that a signer makes. Break: a refusal of `from` that names `from` alone.
#[test]
fn the_update_policy_reads_and_refuses_by_key() {
    let apex = Name::from_text("home.arpa").unwrap();
    let read = |toml: &str| {
        let raw: raw::Zone = toml::from_str(&format!("name = \"home.arpa\"\n{toml}")).unwrap();
        policy_of(&raw, Path::new(META), &apex)
    };
    assert_eq!(read("").unwrap(), None, "no [update], no policy");
    let policy = read(
        "[[update.allow]]\nfrom = [\"192.168.1.2/32\"]\nnames = [\"*.dhcp.home.arpa\"]\n\
         types = [\"A\", \"AAAA\", \"TXT\", \"DHCID\"]\nudp = true\n\
         [[update.allow]]\nfrom = [\"192.168.1.0/24\"]\nnames = [\"printer.home.arpa\"]\n\
         types = [\"*\"]\n",
    )
    .unwrap()
    .expect("a policy");
    assert_eq!(policy.rules().len(), 2);
    assert!(policy.rules()[0].udp());
    assert!(!policy.rules()[1].udp(), "udp is off unless set");
    assert_eq!(
        policy.rules()[0].types(),
        &UpdateTypes::Only(vec![
            RecordType::A,
            RecordType::AAAA,
            RecordType::TXT,
            RecordType::DHCID
        ])
    );
    assert_eq!(policy.rules()[1].types(), &UpdateTypes::Every);

    let refused = |toml: &str| read(toml).unwrap_err().setting;
    let rule = |from: &str, names: &str, types: &str| {
        format!("[[update.allow]]\nfrom = [{from}]\nnames = [{names}]\ntypes = [{types}]\n")
    };
    let (net, name, a) = ("\"192.168.1.2\"", "\"x.home.arpa\"", "\"A\"");
    assert_eq!(
        refused("[update]\nallow = []\n").as_deref(),
        Some("update.allow")
    );
    assert_eq!(
        refused(&rule("\"192.168.1.2/16\"", name, a)).as_deref(),
        Some("update.allow[0].from")
    );
    assert_eq!(
        refused(&rule("\"::ffff:192.168.1.0/120\"", name, a)).as_deref(),
        Some("update.allow[0].from")
    );
    assert_eq!(
        refused(&rule(net, "\"x.example.net\"", a)).as_deref(),
        Some("update.allow[0].names")
    );
    assert_eq!(
        refused(&rule(net, "\"a.*.home.arpa\"", a)).as_deref(),
        Some("update.allow[0].names")
    );
    assert_eq!(
        refused(&rule(net, name, "\"*\", \"A\"")).as_deref(),
        Some("update.allow[0].types")
    );
    assert_eq!(
        refused(&rule(net, name, "\"AXFR\"")).as_deref(),
        Some("update.allow[0].types")
    );
    assert_eq!(
        refused(&rule(net, name, "\"TSIG\"")).as_deref(),
        Some("update.allow[0].types")
    );
    assert_eq!(
        refused(&rule(net, name, "")).as_deref(),
        Some("update.allow[0].types")
    );
    let message = |toml: &str| read(toml).unwrap_err().problem;
    assert!(message(&rule(net, name, "\"RRSIG\"")).contains("signing a zone"));
    assert!(message(&rule("\"0.0.0.0/0\"", name, a)).contains("every address"));
    assert!(message(&rule("\"::/0\"", name, a)).contains("every address"));
    assert!(
        message(&rule("\"::192.168.1.0/120\"", name, a)).contains("IPv4 address as an IPv6 one")
    );
    for compatible in ["\"::0.0.0.0/96\"", "\"::/120\"", "\"::/126\""] {
        assert!(
            message(&rule(compatible, name, a)).contains("::/96 or a range inside it"),
            "{compatible}"
        );
    }
    for itself in [
        "\"::\"",
        "\"::1\"",
        "\"::/127\"",
        "\"::/64\"",
        "\"64:ff9b::192.168.1.0/120\"",
    ] {
        assert!(read(&rule(itself, name, a)).is_ok(), "{itself}");
    }
    assert!(message(&rule(net, name, "\"AXFR\"")).contains("not a type that a record has"));
    assert_eq!(
        refused(&rule("\"fe80::1\"", name, a)).as_deref(),
        Some("update.allow[0].from")
    );
    assert_eq!(
        refused(&rule("\"fe80::/64\"", name, a)).as_deref(),
        Some("update.allow[0].from")
    );
    assert_eq!(
        refused(&rule("\"fe00::/8\"", name, a)).as_deref(),
        Some("update.allow[0].from")
    );
    assert_eq!(
        refused(&rule("", name, a)).as_deref(),
        Some("update.allow[0].from")
    );
    assert_eq!(
        refused(&rule(net, "", a)).as_deref(),
        Some("update.allow[0].names")
    );
    assert_eq!(
        refused(&rule(net, "\"host*.home.arpa\"", a)).as_deref(),
        Some("update.allow[0].names")
    );
    let missing = "[[update.allow]]\nnames = [\"x.home.arpa\"]\ntypes = [\"A\"]\n";
    assert_eq!(refused(missing).as_deref(), Some("update.allow[0]"));
}

/// `[update.aging]` reads into the aging of the policy. Each interval is 7 days unless
/// set, and takes the units of a lifetime of a zone file, from 1 hour to 365 days, both ends
/// taken. A time outside them, or a text that is no time, is refused by its key.
#[test]
fn the_aging_of_a_zone_reads_and_refuses_each_bound() {
    let apex = Name::from_text("home.arpa").unwrap();
    let rules = "[[update.allow]]\nfrom = [\"192.168.1.2\"]\nnames = [\"*.dhcp.home.arpa\"]\ntypes = [\"A\"]\n";
    let read = |aging: &str| {
        let raw: raw::Zone =
            toml::from_str(&format!("name = \"home.arpa\"\n{rules}{aging}")).unwrap();
        policy_of(&raw, Path::new(META), &apex)
    };
    let aging_of = |aging: &str| read(aging).unwrap().expect("a policy").aging().copied();
    let hours = |count: u64| std::time::Duration::from_secs(count * 3_600);
    assert_eq!(aging_of(""), None, "no table, no aging");
    let week = Aging::DEFAULT_INTERVAL;
    assert_eq!(aging_of("[update.aging]\n"), Aging::new(week, week));
    for (written, interval) in [
        ("1h", hours(1)),
        ("3600", hours(1)),
        ("36h", hours(36)),
        ("1w", hours(168)),
        ("2d12h", hours(60)),
        ("365d", hours(365 * 24)),
        ("8760H", hours(365 * 24)),
    ] {
        assert_eq!(
            aging_of(&format!(
                "[update.aging]\nno_refresh_interval = \"{written}\"\n"
            )),
            Aging::new(interval, week),
            "{written}"
        );
        assert_eq!(
            aging_of(&format!(
                "[update.aging]\nrefresh_interval = \"{written}\"\n"
            )),
            Aging::new(week, interval),
            "{written}"
        );
    }
    for written in [
        "59m", "3599", "0", "366d", "365d1s", "", "7x", "d7", "7 d", "-1h",
    ] {
        for key in ["no_refresh_interval", "refresh_interval"] {
            let refused =
                read(&format!("[update.aging]\n{key} = \"{written}\"\n")).expect_err(written);
            assert_eq!(
                refused.setting.as_deref(),
                Some(format!("update.aging.{key}").as_str()),
                "{written}"
            );
            assert!(
                refused.to_string().contains("1 hour to 365 days"),
                "{refused}"
            );
        }
    }
    let raw: Result<raw::Zone, _> = toml::from_str(&format!(
        "name = \"home.arpa\"\n{rules}[update.aging]\nlifetime = \"7d\"\n"
    ));
    assert!(raw.is_err(), "a key that aging does not take");
}

/// A stub takes no `[update]`, so no `[update.aging]` either, and a `;refreshed=` mark in the
/// `records.zone` of a static stub is refused at its line: a stub is no primary, and its records
/// never age.
#[test]
fn a_stub_refuses_aging_and_a_mark() {
    let stub = "name = \"corp.example\"\nkind = \"stub\"\n";
    let raw: raw::Zone = toml::from_str(&format!("{stub}[update.aging]\n")).unwrap();
    let refused = validate_meta(&raw, Path::new(META)).unwrap_err();
    assert_eq!(refused.setting.as_deref(), Some("update"), "{refused}");
    let refused = zone::StubServers::read(
        &Name::from_text("corp.example").unwrap(),
        "$TTL 300\n@ IN NS dc1\ndc1 IN A 10.0.0.53 ;refreshed=2026-10-21T12:00:00Z\n",
    )
    .unwrap_err();
    assert_eq!(refused.line(), Some(3));
    assert!(refused.to_string().contains("never age"), "{refused}");
}

/// Each key is held to the bound of the table, and a stub takes none of them. A check of
/// `zone.toml` alone refuses what the read refuses.
#[test]
fn a_wrong_key_of_the_zone_defaults_is_refused() {
    for (lines, key, said) in [
        ("default_ttl = 2147483648\n", "default_ttl", "2147483647"),
        ("ns_ttl = 2147483648\n", "ns_ttl", "2147483647"),
        (
            "kind = \"stub\"\nns_ttl = 86400\n",
            "ns_ttl",
            "a key of a primary zone",
        ),
        (
            "serial = \"weekly\"\n",
            "serial",
            "increment, unixtime, date",
        ),
        (
            "query_from = [\"10.0.0.0/33\"]\n",
            "query_from[0]",
            "10.0.0.0/33",
        ),
        (
            "kind = \"stub\"\nserial = \"date\"\n",
            "serial",
            "set kind = \"primary\"",
        ),
        (
            "kind = \"stub\"\nquery_from = []\n",
            "query_from",
            "a key of a primary zone",
        ),
        (
            "kind = \"stub\"\ndefault_ttl = 60\n",
            "default_ttl",
            "a key of a primary zone",
        ),
        // A stub holds no records of this server, so none of them leaves at a time, with the
        // key off too.
        (
            "kind = \"stub\"\nrecord_expiry = false\n",
            "record_expiry",
            "a key of a primary zone",
        ),
        (
            "kind = \"stub\"\n[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n",
            "transfer",
            "set kind = \"primary\"",
        ),
        (
            "kind = \"stub\"\n[transfer]\nallow = []\n",
            "transfer",
            "a key of a primary zone",
        ),
        // A rule of transfers is a setting of transfers over TLS, so its refusal repeats no
        // part of the entry.
        (
            "[[transfer.allow]]\nfrom = [\"10.0.0.0/33\"]\n",
            "transfer.allow[0].from[0]",
            "is not an address or a subnet. This error repeats no part of the value",
        ),
        // A stub has no serial to notify of, with `[]` too. The control is the same key on a
        // primary, which `the_keys_of_the_zone_defaults_are_read` reads.
        (
            "kind = \"stub\"\nnotify = []\n",
            "notify",
            "is a key of a primary zone, and this zone is \"stub\"",
        ),
        (
            "kind = \"stub\"\nnotify = [\"192.0.2.53\"]\n",
            "notify",
            "set kind = \"primary\"",
        ),
        // The reader of `[zones]` refuses an entry here with the same words, at its place in
        // this file.
        (
            "notify = [\"192.0.2.53\", \"224.0.0.1\"]\n",
            "notify[1]",
            "is a multicast address, and a NOTIFY goes to one secondary",
        ),
        (
            "notify = [\"fe80::53\"]\n",
            "notify[0]",
            "is a link-local address with no link",
        ),
    ] {
        let raw = meta_of(lines);
        let checked = validate_meta(&raw, Path::new(META)).unwrap();
        let refused = overrides_of(&raw, &checked, Path::new(META)).expect_err(lines);
        assert_eq!(refused.setting.as_deref(), Some(key), "{lines}");
        assert!(refused.to_string().contains(said), "{lines}: {refused}");
    }
    let checked = crate::check_file(
        Path::new(META),
        &format!("{META_TEXT}serial = \"weekly\"\n"),
    )
    .unwrap_err();
    assert_eq!(checked.setting.as_deref(), Some("serial"));
}

const CHECKPOINT_META: &str = "name = \"example.test\"\nkind = \"primary\"\n";

fn checkpoint_parts<'a>(records: &'a str, included: &[(&str, &'a str)]) -> Parts<'a> {
    Parts {
        meta: Some(Cow::Borrowed(CHECKPOINT_META)),
        records: Some(Cow::Borrowed(records)),
        included: included
            .iter()
            .map(|(name, text)| (name.to_string(), Cow::Borrowed(*text)))
            .collect(),
    }
}

fn checkpoint_id() -> ZoneId {
    ZoneId::new("example-test").unwrap()
}

/// The text of a checkpoint over `files`, where the zone at the head reads from `head`. The
/// zone at the head is the zone of the files with the change to `head` replayed, as the server
/// holds it, so it keeps the notes of the records that stay. Where no frame
/// gives it, it is `head` as it reads.
fn rewrite(files: &Parts<'_>, head: &str) -> (Option<Rewritten>, zone::Zone) {
    let root = Path::new("");
    let mut at_head = files.clone();
    at_head.records = Some(Cow::Owned(head.to_string()));
    at_head.included.clear();
    let read = one(root, &checkpoint_id(), &at_head).unwrap();
    let at_head = replayed(&one(root, &checkpoint_id(), files).unwrap(), &read);
    let text = checkpoint_text(root, &checkpoint_id(), files, &at_head, u64::MAX)
        .unwrap()
        .map(|(text, _)| text);
    (text, at_head)
}

/// `head` as the zone `at_files` with the change between the two replayed, or `head` where the
/// replay does not give its records. The change carries no note, so the records that stay keep
/// the notes of the files, as a change of records keeps them.
fn replayed(at_files: &zone::Zone, head: &zone::Zone) -> zone::Zone {
    let change = change_between(at_files, head)
        .with_notes(Vec::new())
        .unwrap();
    let serials = (at_files.soa().serial, head.soa().serial);
    zone::journal::Transaction::change(1, serials, 1, [0; 16], &change)
        .ok()
        .and_then(|frame| at_files.replay(&frame).ok())
        .filter(|zone| same_records(zone, head) && zone.times() == head.times())
        .unwrap_or_else(|| head.clone())
}

fn reads_as(files: &Parts<'_>, text: &str, zone: &zone::Zone) -> bool {
    let mut written = files.clone();
    written.records = Some(Cow::Owned(text.to_string()));
    same_records(
        &one(Path::new(""), &checkpoint_id(), &written).unwrap(),
        zone,
    )
}

const FILES: &str = "$TTL 300\n; the house\n\
    @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
    @   IN NS  ns.example.test.\n\
    ns  IN A   192.0.2.1 ; the server\n\
    old IN A   192.0.2.9\n";
const HEAD: &str = "$TTL 300\n\
    @   IN SOA ns.example.test. admin.example.test. ( 3 3600 600 604800 300 )\n\
    @   IN NS  ns.example.test.\n\
    ns  IN A   192.0.2.1\n\
    a   IN A   192.0.2.5\n";

/// A checkpoint writes the change of the zone into its text: the serial in place, a removed
/// record gone, an added one in, and every comment kept. The text reads as the zone at the head.
#[test]
fn a_checkpoint_writes_the_change_into_the_text_and_keeps_its_comments() {
    let files = checkpoint_parts(FILES, &[]);
    let (text, at_head) = rewrite(&files, HEAD);
    let Some(Rewritten::Kept(text)) = text else {
        panic!("the layout is kept: {text:?}");
    };
    assert!(
        text.contains("; the house") && text.contains("; the server"),
        "{text}"
    );
    assert!(
        text.contains("( 3 3600") && !text.contains("192.0.2.9"),
        "{text}"
    );
    assert!(reads_as(&files, &text, &at_head), "{text}");
}

/// A checkpoint of a text with a backslash right before a CRLF line end keeps the text and its
/// comments, and writes the backslash as `\013` in place, so the word keeps the CR. The text
/// reads as the zone at the head, and warns no more.
#[test]
fn a_checkpoint_writes_a_backslash_before_a_crlf_line_end_as_a_decimal_escape() {
    let files_text = format!("{FILES}note IN TXT a\\\r\n");
    let files = checkpoint_parts(&files_text, &[]);
    let (text, at_head) = rewrite(&files, &format!("{HEAD}note IN TXT a\\013\n"));
    let Some(Rewritten::Kept(text)) = text else {
        panic!("the layout is kept: {text:?}");
    };
    assert!(
        text.contains("; the house") && text.contains("; the server"),
        "{text}"
    );
    assert!(text.contains("\nnote IN TXT a\\013\r\n"), "{text:?}");
    assert!(!text.contains("\\\r"), "{text:?}");
    assert!(reads_as(&files, &text, &at_head), "{text}");
    let mut written = files.clone();
    written.records = Some(Cow::Owned(text.clone()));
    let read = one(Path::new(""), &checkpoint_id(), &written).unwrap();
    assert!(read.warnings().is_empty(), "{:?}", read.warnings());
}

/// A kept text longer than the room that the writers counted gives way to the export, which
/// the room holds, and a room as long as the kept text keeps it.
#[test]
fn a_kept_text_past_its_room_gives_way_to_the_export() {
    let files = checkpoint_parts(FILES, &[]);
    let (Some(Rewritten::Kept(kept)), at_head) = rewrite(&files, HEAD) else {
        panic!("the layout is kept");
    };
    let room = u64::try_from(kept.len()).unwrap();
    let text = checkpoint_text(Path::new(""), &checkpoint_id(), &files, &at_head, room - 1);
    let Some((Rewritten::Whole(text), _)) = text.unwrap() else {
        panic!("a kept text past its room is written whole");
    };
    assert_eq!(text, at_head.export());
    let text = checkpoint_text(Path::new(""), &checkpoint_id(), &files, &at_head, room);
    assert_eq!(
        text.unwrap().map(|(text, _)| text),
        Some(Rewritten::Kept(kept))
    );
}

/// A checkpoint keeps the `;off` lines of the text, and the records turned off count toward
/// the zone it must read as: a text that keeps a record turned off that the zone at the head
/// does not hold is written whole instead.
#[test]
fn a_checkpoint_keeps_the_records_turned_off() {
    let off = ";off www IN A 192.0.2.7\n";
    let files_text = format!("{FILES}{off}");
    let files = checkpoint_parts(&files_text, &[]);
    let (text, at_head) = rewrite(&files, &format!("{HEAD}{off}"));
    let Some(Rewritten::Kept(text)) = text else {
        panic!("the layout is kept: {text:?}");
    };
    assert!(text.contains(off), "{text}");
    assert_eq!(at_head.turned_off().len(), 1);
    assert!(reads_as(&files, &text, &at_head), "{text}");

    // A record turned off that the zone at the head no longer holds loses its line.
    let (text, at_head) = rewrite(&files, HEAD);
    let Some(Rewritten::Kept(text)) = text else {
        panic!("the record turned off is gone at the head: {text:?}");
    };
    assert!(!text.contains(";off"), "{text}");
    assert!(reads_as(&files, &text, &at_head), "{text}");
}

/// A record that the zone at the head holds turned off takes the mark `;off ` in its line, and
/// a record turned on loses it, each with its comment and its lifetime as written. Review found
/// the line written anew and its comment gone.
#[test]
fn a_checkpoint_turns_a_record_off_and_on_in_its_place() {
    let files_text = format!("{FILES};off www 60 IN A 192.0.2.7 ; the old one\n");
    let files = checkpoint_parts(&files_text, &[]);
    let head = "$TTL 300\n\
        @   IN SOA ns.example.test. admin.example.test. ( 3 3600 600 604800 300 )\n\
        @   IN NS  ns.example.test.\n\
        ns  IN A   192.0.2.1\n\
        ;off old IN A 192.0.2.9\n\
        www 60 IN A 192.0.2.7\n";
    let (text, at_head) = rewrite(&files, head);
    let Some(Rewritten::Kept(text)) = text else {
        panic!("the layout is kept: {text:?}");
    };
    assert!(
        text.contains("; the house") && text.contains("; the server"),
        "{text}"
    );
    assert!(
        text.contains("ns  IN A   192.0.2.1 ; the server\n;off old IN A   192.0.2.9\n"),
        "{text}"
    );
    assert!(
        text.ends_with("\nwww 60 IN A 192.0.2.7 ; the old one\n"),
        "{text}"
    );
    assert!(reads_as(&files, &text, &at_head), "{text}");
}

/// A record turned on in another case, with another lifetime, or with a name of its data in
/// another case is the record of its `;off` line by the identity of a record of a set. The
/// change between the files and the head names it, and its transaction turns it on. The record
/// keeps the comment of its `;off` line, and `Document::apply` writes its line anew with it, as
/// the replay keeps the notes of its identity (rule 11), so the checkpoint keeps the layout.
/// Break: carry no notes in `Document::carried`, and the line comes without its comment, so the
/// export comes.
#[test]
fn a_checkpoint_turns_on_a_record_by_its_identity() {
    let files_text = format!(
        "{FILES};off www 60 IN A 192.0.2.7 ; the old one\n;off mx IN MX 10 Mail.example.test.\n"
    );
    let files = checkpoint_parts(&files_text, &[]);
    let head = "$TTL 300\n\
        @   IN SOA ns.example.test. admin.example.test. ( 3 3600 600 604800 300 )\n\
        @   IN NS  ns.example.test.\n\
        ns  IN A   192.0.2.1\n\
        old IN A   192.0.2.9\n\
        WWW 61 IN A 192.0.2.7\n\
        mx IN MX 10 mail.example.test.\n";
    let (text, at_head) = rewrite(&files, head);
    let Some(Rewritten::Kept(text)) = text else {
        panic!("the kept text loses the comment of the record turned on: {text:?}");
    };
    assert_eq!(
        text,
        format!(
            "{}WWW 61 IN A 192.0.2.7 ; the old one\nmx 300 IN MX 10 mail.example.test.\n",
            FILES.replace("( 1 ", "( 3 ")
        )
    );
    assert!(reads_as(&files, &text, &at_head), "{text}");

    let (at_files, _) = document_of(Path::new(""), &checkpoint_id(), &files).unwrap();
    let change = change_between(&at_files, &at_head);
    let transaction = zone::journal::Transaction::change(
        1,
        (Serial::new(1), Serial::new(3)),
        1,
        [0; 16],
        &change,
    )
    .unwrap();
    let turned_on = transaction
        .added
        .iter()
        .filter(|added| added.how == zone::journal::Addition::TurnedOn)
        .count();
    assert_eq!(turned_on, 2, "{transaction:?}");
    assert!(
        transaction
            .removed
            .iter()
            .all(|removed| removed.how != zone::journal::Removal::DeletedWhileOff),
        "{transaction:?}"
    );
}

/// A zone written whole keeps its records turned off, as the `;off` lines of its export.
#[test]
fn a_checkpoint_written_whole_keeps_the_records_turned_off() {
    let records = "$TTL 300\n\
        @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
        @   IN NS  ns.example.test.\n\
        ns  IN A   192.0.2.1\n\
        $INCLUDE hosts.zone\n";
    let files = checkpoint_parts(records, &[("hosts.zone", ";off www IN A 192.0.2.7\n")]);
    let (text, at_head) = rewrite(&files, &format!("{HEAD};off www IN A 192.0.2.7\n"));
    let Some(Rewritten::Whole(text)) = text else {
        panic!("the zone is written whole: {text:?}");
    };
    assert!(text.contains(";off www IN A 192.0.2.7\n"), "{text}");
    assert!(reads_as(&files, &text, &at_head), "{text}");
}

/// A zone that `$INCLUDE` splits is written whole, as its export, which reads as the zone at
/// the head with the included file still beside it.
#[test]
fn a_checkpoint_of_a_zone_with_an_include_writes_the_zone_whole() {
    let records = "$TTL 300\n\
        @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
        @   IN NS  ns.example.test.\n\
        ns  IN A   192.0.2.1\n\
        $INCLUDE hosts.zone\n";
    let files = checkpoint_parts(records, &[("hosts.zone", "old IN A 192.0.2.9\n")]);
    let (text, at_head) = rewrite(&files, HEAD);
    let Some(Rewritten::Whole(text)) = text else {
        panic!("the zone is written whole: {text:?}");
    };
    assert!(!text.contains("$INCLUDE"), "{text}");
    assert!(reads_as(&files, &text, &at_head), "{text}");
}

/// A zone of `example.test` read from `text`, for the tests of the times of a checkpoint.
fn timed(text: &str) -> zone::Zone {
    let files = checkpoint_parts(text, &[]);
    one(Path::new(""), &checkpoint_id(), &files).unwrap()
}

/// Each record of `records`, as `owner type data ttl`.
fn lines_of(records: &[dns_proto::Record<'static>]) -> Vec<String> {
    records
        .iter()
        .map(|record| {
            format!(
                "{} {} {} {}",
                record.name,
                record.record_type(),
                record.rdata,
                record.ttl.seconds()
            )
        })
        .collect()
}

/// Each time of `change`, as `owner type data ttl seconds`.
fn times_of_change(change: &zone::Change) -> Vec<String> {
    change
        .times()
        .iter()
        .map(|(record, time)| {
            format!(
                "{} {} {} {} {}",
                record.name,
                record.record_type(),
                record.rdata,
                record.ttl.seconds(),
                time.get()
            )
        })
        .collect()
}

const TIMED_HEAD: &str = "$TTL 300\n\
    @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
    @   IN NS  ns.example.test.\n\
    ns  IN A   192.0.2.1\n";

/// `change_between` writes the times in the forms of the frames, each case with its lists
/// written out: a time set and one changed on a record that both serve are an add alone with
/// the time of the head; a clear is an add alone with no time; a new lifetime with a time is
/// the removal and the add with the time; a turn on with a time at the head is in `off_removed`
/// and `added` with the time; a record that both hold with one time adds nothing. Break:
/// `times` left empty, or the add alone of a record whose time moved left out.
#[test]
fn the_change_of_a_checkpoint_carries_the_times_of_the_head() {
    let t1 = "2026-10-01T00:00:00Z";
    let t2 = "2026-10-02T00:00:00Z";
    let (one_day, two_days) = (1_790_812_800u64, 1_790_899_200u64);
    let before = timed(&format!(
        "{TIMED_HEAD}set IN A 192.0.2.10\nmoved IN A 192.0.2.11 ;refreshed={t1}\n\
         gone IN A 192.0.2.12 ;refreshed={t1}\nlife 60 IN A 192.0.2.13\n\
         same IN A 192.0.2.15 ;refreshed={t1}\n;off on IN A 192.0.2.14\n"
    ));
    let after = timed(&format!(
        "{TIMED_HEAD}set IN A 192.0.2.10 ;refreshed={t1}\n\
         moved IN A 192.0.2.11 ;refreshed={t2}\ngone IN A 192.0.2.12\n\
         life 90 IN A 192.0.2.13 ;refreshed={t2}\nsame IN A 192.0.2.15 ;refreshed={t1}\n\
         on IN A 192.0.2.14 ;refreshed={t1}\n"
    ));
    let change = change_between(&before, &after);
    assert_eq!(
        lines_of(&change.removed),
        ["life.example.test. A 192.0.2.13 60"]
    );
    let mut added = lines_of(&change.added);
    added.sort();
    assert_eq!(
        added,
        [
            "gone.example.test. A 192.0.2.12 300",
            "life.example.test. A 192.0.2.13 90",
            "moved.example.test. A 192.0.2.11 300",
            "on.example.test. A 192.0.2.14 300",
            "set.example.test. A 192.0.2.10 300",
        ]
    );
    assert_eq!(
        lines_of(&change.off_removed),
        ["on.example.test. A 192.0.2.14 300"]
    );
    assert!(change.off_added.is_empty());
    assert_eq!(
        times_of_change(&change),
        [
            format!("life.example.test. A 192.0.2.13 90 {two_days}"),
            format!("moved.example.test. A 192.0.2.11 300 {two_days}"),
            format!("on.example.test. A 192.0.2.14 300 {one_day}"),
            format!("set.example.test. A 192.0.2.10 300 {one_day}"),
        ]
    );
}

/// A text that keeps a mark whose time the head dropped is no checkpoint of the head, while it
/// holds the same records: so `checkpoint_text` takes the export there, never that text. Break:
/// `same_records` in `checkpoint_reads_as`.
#[test]
fn a_text_with_a_stale_mark_is_no_checkpoint_of_the_head() {
    let stale = format!("{TIMED_HEAD}www IN A 192.0.2.80 ;refreshed=2026-10-01T00:00:00Z\n");
    let files = checkpoint_parts(&stale, &[]);
    let head = timed(&format!("{TIMED_HEAD}www IN A 192.0.2.80\n"));
    assert!(checkpoint_reads_as(Path::new(""), &checkpoint_id(), &files, &stale, &head).is_none());
    assert!(same_records(&timed(&stale), &head));
    let fresh = format!("{TIMED_HEAD}www IN A 192.0.2.80\n");
    assert!(checkpoint_reads_as(Path::new(""), &checkpoint_id(), &files, &fresh, &head).is_some());
}

/// Two zones of the same records with one time apart are not the same state of a checkpoint,
/// and they still hold the same records for the thaw, the rollback and the warning of a serial,
/// which compare records alone. Break: the times compared in `same_records`.
#[test]
fn a_time_apart_is_another_checkpoint_and_the_same_records() {
    let one = timed(&format!(
        "{TIMED_HEAD}www IN A 192.0.2.80 ;refreshed=2026-10-01T00:00:00Z\n"
    ));
    let other = timed(&format!(
        "{TIMED_HEAD}www IN A 192.0.2.80 ;refreshed=2026-10-02T00:00:00Z\n"
    ));
    let none = timed(&format!("{TIMED_HEAD}www IN A 192.0.2.80\n"));
    assert!(same_records(&one, &other) && same_records(&one, &none));
    assert!(!same_checkpoint_state(&one, &other));
    assert!(!same_checkpoint_state(&one, &none));
    assert!(!same_checkpoint_state(&none, &one));
    assert!(same_checkpoint_state(&one, &one));
}

/// A checkpoint of a change of times alone keeps the layout: each line whose time moved takes
/// its mark in place, a cleared one loses it, and every other byte of the file stays, comments
/// and spacing included. Break: rule 5 giving `Canonical` for every edit, which writes the
/// export.
#[test]
fn a_checkpoint_of_times_keeps_every_other_byte() {
    let files_text = String::from(
        "$TTL 300\n; the house\n\
         @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @   IN NS  ns.example.test.\n\
         ns  IN A   192.0.2.1 ; the server\n\
         nas IN A   192.0.2.10 ;refreshed=2026-10-01T00:00:00Z lease\n\
         tv  IN A   192.0.2.11\n\
         pc  IN A   192.0.2.12 ;refreshed=2026-10-01T00:00:00Z\n",
    );
    let head = "$TTL 300\n\
         @   IN SOA ns.example.test. admin.example.test. ( 2 3600 600 604800 300 )\n\
         @   IN NS  ns.example.test.\n\
         ns  IN A   192.0.2.1\n\
         nas IN A   192.0.2.10 ;refreshed=2026-10-05T00:00:00Z\n\
         tv  IN A   192.0.2.11 ;refreshed=2026-10-06T00:00:00Z\n\
         pc  IN A   192.0.2.12\n";
    let files = checkpoint_parts(&files_text, &[]);
    let (text, at_head) = rewrite(&files, head);
    let Some(Rewritten::Kept(text)) = text else {
        panic!("the layout is kept: {text:?}");
    };
    let want = files_text
        .replace("( 1 3600", "( 2 3600")
        .replace(
            "192.0.2.10 ;refreshed=2026-10-01T00:00:00Z lease",
            "192.0.2.10 ;refreshed=2026-10-05T00:00:00Z lease",
        )
        .replace(
            "tv  IN A   192.0.2.11\n",
            "tv  IN A   192.0.2.11 ;refreshed=2026-10-06T00:00:00Z\n",
        )
        .replace(
            "192.0.2.12 ;refreshed=2026-10-01T00:00:00Z\n",
            "192.0.2.12\n",
        );
    assert_eq!(text, want);
    let mut written = files.clone();
    written.records = Some(Cow::Owned(text));
    let read = one(Path::new(""), &checkpoint_id(), &written).unwrap();
    assert!(same_checkpoint_state(&read, &at_head));
}

/// The zone `at` after a frame that moves its serial by one and makes `change`.
fn moved(at: &zone::Zone, mut change: zone::Change) -> zone::Zone {
    let before = at
        .holds()
        .find(|record| record.record_type() == dns_proto::RecordType::SOA)
        .unwrap()
        .clone();
    let mut after = before.clone();
    if let dns_proto::RData::Soa(soa) = &mut after.rdata {
        soa.serial = soa.serial.plus(1);
    }
    let serial = at.soa().serial;
    change.removed.insert(0, before);
    change.added.insert(0, after);
    let frame =
        zone::journal::Transaction::change(1, (serial, serial.plus(1)), 1, [0; 16], &change)
            .unwrap();
    at.replay(&frame).unwrap()
}

/// A change that removes `removed`, adds `added` and adds `off_added` turned off.
fn change(
    removed: Vec<dns_proto::Record<'static>>,
    added: Vec<dns_proto::Record<'static>>,
    off_added: Vec<dns_proto::Record<'static>>,
) -> zone::Change {
    let mut change = zone::Change::default();
    change.removed = removed;
    change.added = added;
    change.off_added = off_added;
    change
}

/// The record of `zone`, served or turned off, at `owner` below `example.test`.
fn named<'z>(zone: &'z zone::Zone, owner: &str) -> &'z dns_proto::Record<'static> {
    let name = dns_proto::Name::from_text(&format!("{owner}.example.test")).unwrap();
    zone.holds()
        .chain(zone.turned_off())
        .find(|record| record.name == name)
        .unwrap()
}

/// The zone that `text` reads as, in place of the `records.zone` of `files`.
fn read_back(files: &Parts<'_>, text: &str) -> zone::Zone {
    let mut written = files.clone();
    written.records = Some(Cow::Owned(text.to_string()));
    one(Path::new(""), &checkpoint_id(), &written).unwrap()
}

/// A note of the journal that clears the expiry time of a record and keeps its comment leaves
/// the same records and the same comments as the files that hold its `;expires=` mark. Those
/// files are no checkpoint of the head: a kept line would keep the mark, and the record would
/// go at a time that was removed. A note that moves the time is no
/// checkpoint of them either. The control: a note of the same notes is. Break: compare no
/// expiry time in `same_checkpoint_state`.
#[test]
fn an_expiry_time_that_the_journal_cleared_is_no_checkpoint_of_the_files() {
    let text = format!("{FILES}www IN A 192.0.2.80 ;expires=2027-01-15T08:00:00Z the web\n");
    let at_files = zone::Zone::read_files(
        checkpoint_id(),
        dns_proto::Name::from_text("example.test").unwrap(),
        &zone::Files::one(&text).with_record_expiry(true),
    )
    .unwrap();
    let www = named(&at_files, "www").clone();
    assert_eq!(
        at_files.expiry_of(&www).map(zone::Expiry::get),
        Some(1_800_000_000)
    );
    let noted = |expiry: Option<u64>| {
        let serial = at_files.soa().serial;
        let frame = zone::journal::Transaction {
            kind: zone::journal::Kind::Change,
            sequence: 1,
            serial_before: serial,
            serial_after: serial,
            time: 1,
            command: [0; 16],
            removed: Vec::new(),
            added: Vec::new(),
            noted: vec![zone::journal::Noted {
                record: www.clone(),
                notes: zone::Notes::new(
                    zone::RecordComment::new("the web"),
                    expiry.and_then(zone::Expiry::new),
                ),
            }],
        };
        at_files.replay(&frame).unwrap()
    };
    let cleared = noted(None);
    assert_eq!(cleared.expiry_of(&www), None);
    assert_eq!(
        cleared.comment_of(&www).map(|c| c.as_str()),
        Some("the web")
    );
    assert!(same_records(&at_files, &cleared));
    assert!(!same_checkpoint_state(&at_files, &cleared));
    assert!(!same_checkpoint_state(&cleared, &at_files));
    assert!(!same_checkpoint_state(
        &at_files,
        &noted(Some(1_900_000_000))
    ));
    assert!(same_checkpoint_state(
        &at_files,
        &noted(Some(1_800_000_000))
    ));
    // The checkpoint reads its text back with the key of the zone, so a head with a
    // moved time takes the kept text, with the new mark in place of the old one. Without the
    // key, a head with an expiry time finds no text that reads as it, and the checkpoint gives
    // none rather than lose the time. The head with the time cleared takes a text either way.
    // Break: read the text back without the key in `read_entry`.
    let keyed = Parts {
        meta: Some(Cow::Borrowed(
            "name = \"example.test\"\nkind = \"primary\"\nrecord_expiry = true\n",
        )),
        ..checkpoint_parts(&text, &[])
    };
    let plain = checkpoint_parts(&text, &[]);
    let checkpoint = |files: &Parts<'_>, at_head: &zone::Zone| {
        checkpoint_text(Path::new(""), &checkpoint_id(), files, at_head, u64::MAX).unwrap()
    };
    let moved = checkpoint(&keyed, &noted(Some(1_900_000_000)));
    let Some((Rewritten::Kept(kept), _)) = moved else {
        panic!("a kept text: {moved:?}");
    };
    assert_eq!(
        kept,
        format!("{FILES}www IN A 192.0.2.80 ;expires=2030-03-17T17:46:40Z the web\n")
    );
    assert_eq!(checkpoint(&plain, &noted(Some(1_900_000_000))), None);
    assert!(checkpoint(&keyed, &cleared).is_some());
    assert!(checkpoint(&plain, &cleared).is_some());
}

/// A record that one frame removes and a later one adds again has lost its comment, as the
/// replay one by one gives it, though the file still holds its old line. The change of the
/// checkpoint clears its notes, so the kept text takes the comment away in place (rule 11). It
/// reads back with no comment on the record, and keeps the comments of the others. The bound
/// that it gives holds the zone that the text reads back as. Break: give the change no notes in
/// `change_between`, and the kept text brings the comment back, so the export comes.
#[test]
fn a_comment_that_the_journal_dropped_does_not_come_back_at_the_checkpoint() {
    let files_text = format!("{FILES}www IN A 192.0.2.80 ; the web\n");
    let files = checkpoint_parts(&files_text, &[]);
    let at_files = one(Path::new(""), &checkpoint_id(), &files).unwrap();
    let www = named(&at_files, "www").clone();
    let gone = moved(&at_files, change(vec![www.clone()], Vec::new(), Vec::new()));
    let at_head = moved(&gone, change(Vec::new(), vec![www.clone()], Vec::new()));
    assert_eq!(at_head.comment_of(&www), None);
    let (text, bound) =
        checkpoint_text(Path::new(""), &checkpoint_id(), &files, &at_head, u64::MAX)
            .unwrap()
            .unwrap();
    let Rewritten::Kept(text) = text else {
        panic!("the comment does not go in place: {text:?}");
    };
    assert_eq!(
        text,
        format!("{}www IN A 192.0.2.80\n", FILES.replace("( 1 ", "( 3 "))
    );
    let read = read_back(&files, &text);
    assert_eq!(read.comment_of(&www), None, "{text}");
    assert_eq!(
        read.comment_of(named(&read, "ns")).map(|c| c.as_str()),
        Some("the server")
    );
    assert!(bound >= read.text_bound() && bound >= at_head.text_bound());
}

/// A file gives a record a comment with a word that starts `;refreshed=`, with no mark, and an
/// update then gives the record a time. The kept text cannot put the mark before that word, so
/// the checkpoint writes the export, with the word as `; refreshed=`. The text reads back as the
/// zone at the head, with the time and the comment on the record, so the checkpoint passes, and
/// it logs one warning that names the record. Breaks: compare each comment as
/// the zone holds it in `same_checkpoint_state`, and no text reads back; log nothing for
/// `Zone::respaced`, and the warning is gone.
#[test]
fn a_checkpoint_of_a_comment_with_the_word_of_a_mark_keeps_the_comment() {
    let files_text = format!("{FILES}www IN A 192.0.2.80 ; see ;refreshed=2020-01-01T00:00:00Z\n");
    let files = checkpoint_parts(&files_text, &[]);
    let at_files = one(Path::new(""), &checkpoint_id(), &files).unwrap();
    let www = named(&at_files, "www").clone();
    let time = zone::Refreshed::new(1_790_812_800).unwrap();
    let timed = change(Vec::new(), vec![www.clone()], Vec::new())
        .with_times(zone::Times::new(vec![(www.clone(), time)]).unwrap())
        .unwrap();
    let at_head = moved(&at_files, timed);
    assert_eq!(at_head.time_of(&www), Some(time));
    let mut result = None;
    let log = logged(|| {
        result = Some(checkpoint_text(
            Path::new(""),
            &checkpoint_id(),
            &files,
            &at_head,
            u64::MAX,
        ));
    });
    let (text, _) = result.unwrap().unwrap().expect("the export reads back");
    let Rewritten::Whole(text) = text else {
        panic!("the kept text takes no mark: {text:?}");
    };
    assert!(
        text.lines().any(|line| line.starts_with("www ")
            && line.ends_with(
                " ;refreshed=2026-10-01T00:00:00Z see ; refreshed=2020-01-01T00:00:00Z"
            )),
        "{text}"
    );
    let read = read_back(&files, &text);
    assert_eq!(read.time_of(&www), Some(time));
    assert_eq!(
        read.comment_of(&www).map(|c| c.as_str()),
        Some("see ; refreshed=2020-01-01T00:00:00Z")
    );
    assert_eq!(
        log.matches("so the checkpoint writes the word as").count(),
        1,
        "{log}"
    );
    assert!(log.contains("www.example.test."), "{log}");
    // The line names the owner and the type, and no data of the record. Break: the
    // whole line of the record logged, as it was.
    assert!(log.contains("rtype"), "{log}");
    assert!(!log.contains("192.0.2.80"), "{log}");
}

/// The same case in a zone with `record_expiry`, with a word that starts `;expires=` alone: the
/// export writes it as `; expires=` after the new `;refreshed=` mark, and the warning names
/// `;expires=` and not `;refreshed=`. The control: without the key the word is no
/// mark, the kept text takes the time in place, and nothing is logged. Break: the warning of
/// before, which named `;refreshed=` alone.
#[test]
fn a_checkpoint_names_the_expires_word_that_it_respaced() {
    let files_text = format!("{FILES}www IN A 192.0.2.80 ; see ;expires=2031-01-01T00:00:00Z\n");
    let time = zone::Refreshed::new(1_790_812_800).unwrap();
    let run = |meta: &'static str| {
        let files = Parts {
            meta: Some(Cow::Borrowed(meta)),
            ..checkpoint_parts(&files_text, &[])
        };
        let at_files = one(Path::new(""), &checkpoint_id(), &files).unwrap();
        let www = named(&at_files, "www").clone();
        let timed = change(Vec::new(), vec![www.clone()], Vec::new())
            .with_times(zone::Times::new(vec![(www.clone(), time)]).unwrap())
            .unwrap();
        let at_head = moved(&at_files, timed);
        let mut result = None;
        let log = logged(|| {
            result = Some(checkpoint_text(
                Path::new(""),
                &checkpoint_id(),
                &files,
                &at_head,
                u64::MAX,
            ));
        });
        let (text, _) = result.unwrap().unwrap().expect("a text that reads back");
        (text, log)
    };
    let (text, log) = run("name = \"example.test\"\nkind = \"primary\"\nrecord_expiry = true\n");
    let Rewritten::Whole(text) = text else {
        panic!("the kept text takes no mark before the word: {text:?}");
    };
    assert!(
        text.lines().any(|line| line.starts_with("www ")
            && line
                .ends_with(" ;refreshed=2026-10-01T00:00:00Z see ; expires=2031-01-01T00:00:00Z")),
        "{text}"
    );
    assert!(
        log.contains("holds a word that starts ;expires=, which would read")
            && log.contains("writes the word as ; expires= and keeps"),
        "{log}"
    );
    assert!(!log.contains(";refreshed="), "{log}");

    let (text, log) = run(CHECKPOINT_META);
    assert_eq!(
        text,
        Rewritten::Kept(format!(
            "{}www IN A 192.0.2.80 ;refreshed=2026-10-01T00:00:00Z see \
             ;expires=2031-01-01T00:00:00Z\n",
            FILES.replace("( 1 ", "( 2 ")
        ))
    );
    assert!(log.is_empty(), "{log}");
}

/// The note of `record` to `comment`, or none for a clear.
fn note(record: &dns_proto::Record<'static>, comment: Option<&str>) -> zone::journal::Noted {
    zone::journal::Noted {
        record: record.clone(),
        notes: zone::Notes::new(comment.and_then(zone::RecordComment::new), None),
    }
}

/// A checkpoint after a frame of notes writes them into the lines of their records, and keeps
/// every other byte: a comment changed, a comment set on an `;off` line, a comment set on a
/// line with none, and a comment cleared. The text reads back as the head. Break: give the
/// change no notes in `change_between`, and the kept text keeps the comments of the files, so
/// the export comes.
#[test]
fn a_checkpoint_writes_the_notes_of_the_head_in_place() {
    let files_text = format!(
        "{FILES};off tv IN A 192.0.2.11\nwww IN A 192.0.2.80\nnas IN A 192.0.2.10   ; lease\n"
    );
    let files = checkpoint_parts(&files_text, &[]);
    let at_files = one(Path::new(""), &checkpoint_id(), &files).unwrap();
    let notes = vec![
        note(named(&at_files, "ns"), Some("the name server")),
        note(named(&at_files, "tv"), Some("off for now")),
        note(named(&at_files, "www"), Some("the web")),
        note(named(&at_files, "nas"), None),
    ];
    let at_head = moved(
        &at_files,
        change(Vec::new(), Vec::new(), Vec::new())
            .with_notes(notes)
            .unwrap(),
    );
    let (text, _) = checkpoint_text(Path::new(""), &checkpoint_id(), &files, &at_head, u64::MAX)
        .unwrap()
        .unwrap();
    let want = "$TTL 300\n; the house\n\
        @   IN SOA ns.example.test. admin.example.test. ( 2 3600 600 604800 300 )\n\
        @   IN NS  ns.example.test.\n\
        ns  IN A   192.0.2.1 ; the name server\n\
        old IN A   192.0.2.9\n\
        ;off tv IN A 192.0.2.11 ; off for now\n\
        www IN A 192.0.2.80 ; the web\n\
        nas IN A 192.0.2.10\n";
    assert_eq!(text, Rewritten::Kept(want.to_string()));
    assert!(same_checkpoint_state(&read_back(&files, want), &at_head));
}

/// A checkpoint whose kept text cannot hold a note falls back to the export, and the export
/// keeps every comment of a record: of the SOA, of a served record, of an `;off` line, and the
/// new comment, which has a word of a mark after the time of its record and goes out as
/// `; refreshed=` with its warning. The text reads back as the head. Break: let
/// `Document::as_written` give the comment as `after_a_mark` writes it, and the kept text holds
/// it with no warning.
#[test]
fn a_checkpoint_that_falls_back_to_the_export_keeps_every_comment() {
    let files_text = format!(
        "{};off old IN A 192.0.2.9 ; the old one\nwww IN A 192.0.2.80 ;refreshed=2026-10-01T00:00:00Z\n",
        FILES
            .replace(
                "( 1 3600 600 604800 300 )",
                "( 1 3600 600 604800 300 ) ; authority"
            )
            .replace("old IN A   192.0.2.9\n", "")
    );
    let files = checkpoint_parts(&files_text, &[]);
    let at_files = one(Path::new(""), &checkpoint_id(), &files).unwrap();
    let www = named(&at_files, "www").clone();
    let at_head = moved(
        &at_files,
        change(Vec::new(), Vec::new(), Vec::new())
            .with_notes(vec![note(&www, Some("see ;refreshed=x"))])
            .unwrap(),
    );
    let mut result = None;
    let log = logged(|| {
        result = Some(checkpoint_text(
            Path::new(""),
            &checkpoint_id(),
            &files,
            &at_head,
            u64::MAX,
        ));
    });
    let (text, _) = result.unwrap().unwrap().expect("the export reads back");
    let Rewritten::Whole(text) = text else {
        panic!("a kept text holds the comment after the mark: {text:?}");
    };
    let read = read_back(&files, &text);
    let comment = |zone: &zone::Zone, owner: &str| {
        zone.comment_of(named(zone, owner))
            .map(|c| c.as_str().to_owned())
    };
    assert_eq!(
        comment(&read, "ns").as_deref(),
        Some("the server"),
        "{text}"
    );
    assert_eq!(
        comment(&read, "old").as_deref(),
        Some("the old one"),
        "{text}"
    );
    assert_eq!(
        comment(&read, "www").as_deref(),
        Some("see ; refreshed=x"),
        "{text}"
    );
    assert_eq!(read.soa_comment().map(|c| c.as_str()), Some("authority"));
    assert!(same_checkpoint_state(&read, &at_head));
    assert_eq!(
        log.matches("so the checkpoint writes the word as").count(),
        1,
        "{log}"
    );
}

/// A record of several lines with its comment after the `)`, turned off. The head keeps the
/// comment of the record turned off, and the kept text writes its `;off` line anew with that
/// comment, carried from the line that went (rule 11). Break: carry no notes in
/// `Document::carried`, and the export comes.
#[test]
fn a_record_of_several_lines_turned_off_keeps_its_comment_at_the_checkpoint() {
    let files_text = format!("{FILES}txt IN TXT ( \"one\"\n\t\"two\" ) ; the set\n");
    let files = checkpoint_parts(&files_text, &[]);
    let at_files = one(Path::new(""), &checkpoint_id(), &files).unwrap();
    let txt = named(&at_files, "txt").clone();
    let at_head = moved(
        &at_files,
        change(vec![txt.clone()], Vec::new(), vec![txt.clone()]),
    );
    assert_eq!(
        at_head.comment_of(&txt).map(|c| c.as_str()),
        Some("the set")
    );
    let (text, _) = checkpoint_text(Path::new(""), &checkpoint_id(), &files, &at_head, u64::MAX)
        .unwrap()
        .unwrap();
    let Rewritten::Kept(text) = text else {
        panic!("the kept text loses the comment of the record turned off: {text:?}");
    };
    assert_eq!(
        text,
        format!(
            "{};off txt 300 IN TXT \"one\" \"two\" ; the set\n",
            FILES.replace("( 1 ", "( 2 ")
        )
    );
    let read = read_back(&files, &text);
    assert_eq!(read.turned_off().len(), 1, "{text}");
    assert_eq!(
        read.comment_of(&txt).map(|c| c.as_str()),
        Some("the set"),
        "{text}"
    );
}
