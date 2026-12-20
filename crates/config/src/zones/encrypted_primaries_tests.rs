//! The encrypted primaries of a secondary: the forms of `primaries`, the refusal of a mix, the keys
//! `primary_pins` and `primary_client_certificate` with their refusals on each kind, the shown
//! entry of a refusal, the channel that the zone of a set carries, the encrypted secondaries of a
//! revision, and whether a revision in force names the client identity. Each refusal stands beside
//! its control.

use std::net::SocketAddr;

use dns_proto::KeyPin;

use super::*;

/// The pin of the octets `fill` 32 times, quoted for a list of TOML.
fn pin(fill: u8) -> String {
    format!("{:?}", KeyPin::new([fill; 32]).to_string())
}

/// A secondary of `primaries`, with the lines `rest` after them.
fn secondary(primaries: &[&str], rest: &str) -> String {
    let quoted: Vec<String> = primaries.iter().map(|entry| format!("{entry:?}")).collect();
    format!(
        "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [{}]\n{rest}",
        quoted.join(", ")
    )
}

fn meta(text: &str) -> Result<ZoneMeta, ConfigError> {
    let raw: raw::Zone = toml::from_str(text).unwrap();
    validate_meta(&raw, Path::new("zones/corp/zone.toml"))
}

/// The channel of the secondary of `text`.
fn channel(text: &str) -> PrimaryChannel {
    match meta(text)
        .unwrap_or_else(|error| panic!("{text}: {error}"))
        .kind
    {
        ZoneKind::Secondary(secondary) => secondary.channel,
        other => panic!("not a secondary: {other:?}"),
    }
}

/// The primaries of the secondary of `text`.
fn primaries(text: &str) -> Vec<SocketAddr> {
    match meta(text).unwrap().kind {
        ZoneKind::Secondary(secondary) => secondary.primaries.unwrap().iter().copied().collect(),
        other => panic!("not a secondary: {other:?}"),
    }
}

/// The setting and the words of the refusal of `text`.
fn refused(text: &str) -> (String, String) {
    let error = meta(text).expect_err(text);
    (error.setting.clone().unwrap_or_default(), error.problem)
}

fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// Each form gives an encrypted channel, and `Primaries` holds the address of each entry, with port
/// 853 where the entry names none, in the order of the file. The notifiers hold the same addresses,
/// so a NOTIFY over UDP from a primary wakes the zone. Breaks: the default port of HTTPS; the
/// notifiers built with no address.
#[test]
fn each_form_reads_with_its_addresses() {
    let text = secondary(
        &[
            "tls://ns1.corp.example (10.0.0.53)",
            "quic://ns2.corp.example (10.0.0.54)",
            "tls://192.0.2.53:8853",
            "quic://[2001:db8::53]",
        ],
        "",
    );
    let expected = [
        at("10.0.0.53:853"),
        at("10.0.0.54:853"),
        at("192.0.2.53:8853"),
        at("[2001:db8::53]:853"),
    ];
    assert_eq!(primaries(&text), expected);
    let PrimaryChannel::Encrypted(encrypted) = channel(&text) else {
        panic!("a plain channel");
    };
    let addresses: Vec<SocketAddr> = encrypted
        .entries()
        .iter()
        .map(|entry| *entry.address())
        .collect();
    assert_eq!(addresses, expected);
    assert!(encrypted.pins().is_empty());
    assert!(!encrypted.shows_client_certificate());
    let ZoneKind::Secondary(read) = meta(&text).unwrap().kind else {
        panic!("a secondary");
    };
    let notifiers = read.notifiers().unwrap();
    assert_eq!(notifiers.primaries(), &expected);
    // The control: plain primaries keep a plain channel.
    assert_eq!(
        channel(&secondary(&["10.0.0.53"], "")),
        PrimaryChannel::Plain
    );
}

/// A list that mixes the two kinds is refused at `primaries`, in either order, with words that
/// name TLS or QUIC. Break: a mix taken.
#[test]
fn a_mix_is_refused() {
    for list in [
        ["10.0.0.53", "tls://ns1.corp.example (10.0.0.54)"],
        ["quic://ns1.corp.example (10.0.0.54)", "10.0.0.53"],
    ] {
        let (setting, words) = refused(&secondary(&list, ""));
        assert_eq!(setting, "primaries");
        assert!(
            words.starts_with(
                "mixes plain and encrypted primaries. A secondary zone takes its copy over TLS or \
                 QUIC from every primary or from none"
            ),
            "{words}"
        );
    }
}

/// Each refusal of an entry names its place and shows the entry by its scheme and host alone.
/// Nine entries and port 53 are refused. A text before `://` that holds a token, and the user and
/// the password of a known scheme, never show. An entry of another scheme gets the schemes of a
/// primary, alone too. Breaks: `redact::shown` in place of the shown entry; port 53 taken; the
/// scheme checked only beside an encrypted entry.
#[test]
fn a_refused_entry_names_its_place_and_shows_no_secret() {
    let (setting, words) = refused(&secondary(
        &[
            "tls://ns1.corp.example (10.0.0.53)",
            "tls://ns2.corp.example:53 (10.0.0.54)",
        ],
        "",
    ));
    assert_eq!(setting, "primaries[1]");
    assert_eq!(
        words,
        "tls://ns2.corp.example:53 names port 53, which carries plain DNS. DNS over TLS takes \
         another port, 853 by default"
    );
    let (setting, words) = refused(&secondary(
        &["tls://user:secret@ns1.corp.example (10.0.0.53):53"],
        "",
    ));
    assert_eq!(setting, "primaries[0]");
    assert!(words.starts_with("tls://ns1.corp.example "), "{words}");
    assert!(!words.contains("secret"), "{words}");
    for token in ["secret123://ns1", "ab+c.d://ns1"] {
        for kind in ["secondary", "stub"] {
            let text = format!(
                "name = \"corp.example\"\nkind = \"{kind}\"\nprimaries = [\"{token}\", \"tls://ns1 (10.0.0.53)\"]\n"
            );
            let (_, words) = refused(&text);
            assert!(words.starts_with("the entry "), "{kind}: {words}");
            assert!(!words.contains(token), "{kind}: {words}");
        }
    }
    // An entry of another scheme gets the schemes of a primary, alone and beside an encrypted
    // entry, with no secret shown.
    for list in [
        &["https://user:secret@doh.corp.example/dns-query"][..],
        &[
            "https://user:secret@doh.corp.example/dns-query",
            "tls://192.0.2.53",
        ][..],
    ] {
        let (setting, words) = refused(&secondary(list, ""));
        assert_eq!(setting, "primaries[0]");
        assert!(
            words.starts_with("https://doh.corp.example has a scheme other than tls and quic"),
            "{words}"
        );
        assert!(!words.contains("secret"), "{words}");
    }
    let nine: Vec<String> = (1..=9)
        .map(|last| format!("tls://192.0.2.{last}"))
        .collect();
    let nine: Vec<&str> = nine.iter().map(String::as_str).collect();
    let (setting, words) = refused(&secondary(&nine, ""));
    assert_eq!(setting, "primaries");
    assert!(words.starts_with("holds 9 addresses"), "{words}");
    let eight = &nine[..8];
    assert_eq!(primaries(&secondary(eight, "")).len(), 8);
}

/// `primary_pins` reads 1 to 8 pins through the reader of a rule, each at its place, and needs
/// encrypted primaries. Breaks: pins taken on plain primaries; any text taken as a pin.
#[test]
fn the_pins_read_and_need_encrypted_primaries() {
    let tls = ["tls://192.0.2.53"];
    for count in [1u8, 8] {
        let list: Vec<String> = (0..count).map(pin).collect();
        let text = secondary(&tls, &format!("primary_pins = [{}]\n", list.join(", ")));
        let PrimaryChannel::Encrypted(encrypted) = channel(&text) else {
            panic!("plain");
        };
        assert_eq!(encrypted.pins().len(), usize::from(count));
    }
    let cases: [(String, &str, &str); 4] = [
        (
            String::from("primary_pins = []\n"),
            "primary_pins",
            "names no pin",
        ),
        (
            format!(
                "primary_pins = [{}]\n",
                (0..9).map(pin).collect::<Vec<_>>().join(", ")
            ),
            "primary_pins",
            "holds 9 pins",
        ),
        (
            format!("primary_pins = [{}, {}, \"nope\"]\n", pin(1), pin(2)),
            "primary_pins[2]",
            "\"nope\" is not a pin",
        ),
        (
            format!("primary_pins = [{}, {}]\n", pin(1), pin(1)),
            "primary_pins[1]",
            "is named twice",
        ),
    ];
    for (lines, place, words) in cases {
        let (setting, said) = refused(&secondary(&tls, &lines));
        assert_eq!(setting, place, "{lines}");
        assert!(said.contains(words), "{lines}: {said}");
    }
    let (setting, words) = refused(&secondary(
        &["10.0.0.53"],
        &format!("primary_pins = [{}]\n", pin(1)),
    ));
    assert_eq!(setting, "primary_pins");
    assert!(
        words.starts_with("needs encrypted primaries, because a pin"),
        "{words}"
    );
}

/// `primary_client_certificate` needs encrypted primaries, `false` included, and a
/// file without the key passes on plain primaries. Breaks: `true` taken on plain primaries; `false`
/// taken on plain primaries.
#[test]
fn the_client_certificate_needs_encrypted_primaries() {
    for value in [true, false] {
        let lines = format!("primary_client_certificate = {value}\n");
        let (setting, words) = refused(&secondary(&["10.0.0.53"], &lines));
        assert_eq!(setting, "primary_client_certificate");
        assert!(
            words.starts_with("needs encrypted primaries, because the client identity"),
            "{words}"
        );
        let PrimaryChannel::Encrypted(encrypted) =
            channel(&secondary(&["tls://192.0.2.53"], &lines))
        else {
            panic!("plain");
        };
        assert_eq!(encrypted.shows_client_certificate(), value);
    }
    assert_eq!(
        channel(&secondary(&["10.0.0.53"], "")),
        PrimaryChannel::Plain
    );
}

/// A member that writes no `primaries` takes the plain primaries of its catalog, so both keys are
/// refused there with words that say so.
#[test]
fn a_member_with_no_list_refuses_both_keys() {
    let member = "name = \"shop.partner.example\"\nkind = \"secondary\"\n\
                  member_of = \"catalog\"\nmember_label = \"xcagvnti\"\n";
    for lines in [
        format!("primary_pins = [{}]\n", pin(1)),
        String::from("primary_client_certificate = false\n"),
    ] {
        let (_, words) = refused(&format!("{member}{lines}"));
        assert!(
            words.contains("a member takes the plain primaries of its catalog in this build"),
            "{words}"
        );
    }
    // A member that writes its own encrypted list keeps it.
    let own =
        format!("{member}primaries = [\"tls://192.0.2.53\"]\nprimary_client_certificate = true\n");
    assert!(matches!(channel(&own), PrimaryChannel::Encrypted(_)));
}

/// Each new key is refused on every other kind, and an encrypted entry on a stub, a local root
/// and a secondary catalog zone, which refuses it before the scheme of another entry. Breaks: the
/// two keys left out of the keys of a secondary; the local root takes them; a secondary catalog
/// zone takes an encrypted entry; the advice of the schemes before the refusal of the catalog.
#[test]
fn every_other_kind_refuses_the_keys() {
    let keys = [
        format!("primary_pins = [{}]\n", pin(1)),
        String::from("primary_client_certificate = true\n"),
    ];
    let heads = [
        (
            "primary",
            "name = \"corp.example\"\n",
            "is a key of a secondary zone, and this zone is \"primary\"",
        ),
        (
            "stub",
            "name = \"corp.example\"\nkind = \"stub\"\n",
            "is a key of a secondary zone, and this zone is \"stub\"",
        ),
        (
            "catalog",
            "name = \"catalog.corp.example\"\nkind = \"catalog\"\n",
            "is a key of a secondary zone, and this zone is \"catalog\"",
        ),
        (
            "local_root",
            "name = \".\"\nkind = \"local_root\"\n",
            "is a key of a secondary zone, and a local root asks its sources over plain DNS",
        ),
        (
            "secondary_catalog",
            "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\nprimaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n",
            "is a key of a secondary zone, and a secondary catalog zone takes its copy over plain DNS",
        ),
    ];
    for (kind, head, words) in heads {
        for lines in &keys {
            let (setting, said) = refused(&format!("{head}{lines}"));
            assert!(setting.starts_with("primary_"), "{kind}: {setting}");
            assert!(said.starts_with(words), "{kind}: {said}");
        }
    }
    let (setting, words) = refused(
        "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"tls://192.0.2.53\"]\nmember_names = [\"partner.example\"]\n",
    );
    assert_eq!(setting, "primaries[0]");
    assert!(
        words.starts_with("tls://192.0.2.53 is encrypted, and a secondary catalog zone"),
        "{words}"
    );
    // An entry of another scheme before it gets no advice to write TLS or QUIC, which a secondary
    // catalog zone refuses too: the refusal of the catalog comes first.
    let (setting, words) = refused(
        "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"https://192.0.2.54/dns\", \"tls://192.0.2.53\"]\n\
         member_names = [\"partner.example\"]\n",
    );
    assert_eq!(setting, "primaries[1]");
    assert!(
        words.starts_with("tls://192.0.2.53 is encrypted, and a secondary catalog zone"),
        "{words}"
    );
    assert!(!words.contains("quic://"), "{words}");
    for head in [
        "name = \"corp.example\"\nkind = \"stub\"\n",
        "name = \".\"\nkind = \"local_root\"\n",
    ] {
        let (setting, words) = refused(&format!("{head}primaries = [\"tls://192.0.2.53\"]\n"));
        assert_eq!(setting, "primaries[0]", "{head}");
        assert!(words.contains("is a URL"), "{head}: {words}");
    }
}

/// The parts of the files `files`, each `(id, text)`.
fn parts(files: &[(&str, String)]) -> Vec<(String, String)> {
    files
        .iter()
        .map(|(id, text)| (format!("{DIR}/{id}/{META}"), text.clone()))
        .collect()
}

fn parts_of(files: &[(String, String)]) -> BTreeMap<ZoneId, Parts<'_>> {
    let mut parts = BTreeMap::new();
    for (path, text) in files {
        collect(Path::new(path), text, &mut parts).expect("a file of a zone");
    }
    parts
}

/// The zone of a set carries the channel of its own file, also a member that writes its own
/// encrypted list. A member that takes the list of its catalog is plain. Break: every zone plain.
#[test]
fn the_zone_of_a_set_carries_its_channel() {
    let catalog = String::from(
        "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n",
    );
    let member = "name = \"shop.partner.example\"\nkind = \"secondary\"\n\
                  member_of = \"catalog\"\nmember_label = \"xcagvnti\"\n";
    let files = parts(&[
        ("catalog", catalog),
        (
            "corp",
            secondary(&["tls://ns1.corp.example (10.0.0.53)"], ""),
        ),
        ("plain", secondary(&["10.0.0.53"], "")),
        (
            "shop",
            format!("{member}primaries = [\"tls://192.0.2.53\"]\n"),
        ),
        (
            "taker",
            member
                .replace("shop", "take")
                .replace("xcagvnti", "ycagvnti"),
        ),
    ]);
    let found = secondaries_in(
        Path::new(""),
        &parts_of(&files),
        &crate::zone_defaults::ZoneDefaults::default(),
    )
    .unwrap();
    let channel_of = |id: &str| {
        found
            .iter()
            .find(|zone| zone.id().as_str() == id)
            .unwrap_or_else(|| panic!("{id}"))
            .channel()
            .clone()
    };
    assert!(matches!(channel_of("corp"), PrimaryChannel::Encrypted(_)));
    assert!(matches!(channel_of("shop"), PrimaryChannel::Encrypted(_)));
    assert_eq!(channel_of("plain"), PrimaryChannel::Plain);
    assert_eq!(channel_of("taker"), PrimaryChannel::Plain);
    // The encrypted secondaries of the same set: the two encrypted ones, and a turned-off one too.
    let mut files = files;
    files.push((
        format!("{DIR}/off/{META}"),
        secondary(
            &["tls://192.0.2.9"],
            "enabled = false\nprimary_client_certificate = true\n",
        )
        .replace("corp.example", "off.example"),
    ));
    let set = encrypted_secondaries_in(Path::new(""), &parts_of(&files)).unwrap();
    let ids: Vec<&str> = set.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(ids, ["corp", "off", "shop"]);
    assert_eq!(
        set.showing_client_certificate().map(ZoneId::as_str),
        Some("off")
    );
    assert_eq!(
        set.unpinned().map(|(id, at)| (id.as_str(), at)),
        Some(("corp", 0))
    );
}

/// A member of a secondary catalog zone that writes its own encrypted primaries keeps its channel
/// and its entries, and takes the key in force of its first profile, as a plain member does: the
/// tries and the compiled zone read the same key. Breaks: the channel of a member read from its
/// catalog; the key of the profile left out for an encrypted member.
#[test]
fn an_encrypted_member_takes_the_key_of_its_profile() {
    let catalog = String::from(
        "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n\
         [[group]]\nname = \"a\"\nprimary_key = \"a.key\"\n",
    );
    let member = String::from(
        "name = \"own.partner.example\"\nkind = \"secondary\"\nmember_of = \"catalog\"\n\
         member_label = \"own\"\nmember_groups = [\"a\"]\nprimaries = [\"tls://192.0.2.53\"]\n",
    );
    let files = parts(&[("catalog", catalog), ("own", member)]);
    let secondaries = secondaries_in(
        Path::new(""),
        &parts_of(&files),
        &crate::zone_defaults::ZoneDefaults::default(),
    )
    .expect("the secondaries");
    let own = secondaries
        .iter()
        .find(|secondary| secondary.id().as_str() == "own")
        .expect("the member");
    let encrypted = own.channel().encrypted().expect("an encrypted member");
    assert_eq!(encrypted.entries().len(), 1);
    let address: SocketAddr = "192.0.2.53:853".parse().unwrap();
    assert_eq!(
        own.primaries().iter().copied().collect::<Vec<_>>(),
        vec![address]
    );
    let key = dns_proto::Name::from_text("a.key").unwrap();
    assert_eq!(
        own.primary_key().map(|key| key.wire().to_vec()),
        Some(key.wire().to_vec())
    );
    let set = assemble(
        Path::new(""),
        parts_of(&files),
        Served::Upstream,
        &Catalogs::default(),
    )
    .expect("a set");
    let compiled = set
        .iter()
        .find(|zone| zone.id().as_str() == "own")
        .and_then(|zone| zone.overrides().notifiers())
        .and_then(zone::Notifiers::key)
        .map(|key| key.wire().to_vec());
    assert_eq!(compiled, Some(key.wire().to_vec()));
}

/// The compiled zone of a secondary with encrypted primaries marks its notifiers, so the query
/// path forwards no update of it over plain DNS: a secondary over TLS by name, and a member that
/// writes its own encrypted primaries. A plain secondary and a member that takes the plain
/// primaries of its catalog carry no mark. Break: the mark left out of the notifiers.
#[test]
fn the_notifiers_of_an_encrypted_secondary_carry_the_mark() {
    let catalog = String::from(
        "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n",
    );
    let member = "name = \"shop.partner.example\"\nkind = \"secondary\"\n\
                  member_of = \"catalog\"\nmember_label = \"xcagvnti\"\n";
    let files = parts(&[
        ("catalog", catalog),
        (
            "corp",
            secondary(&["tls://ns1.corp.example (10.0.0.53)"], ""),
        ),
        (
            "plain",
            secondary(&["10.0.0.53"], "").replace("corp.example", "plain.example"),
        ),
        (
            "shop",
            format!("{member}primaries = [\"tls://192.0.2.53\"]\n"),
        ),
        (
            "taker",
            member
                .replace("shop", "take")
                .replace("xcagvnti", "ycagvnti"),
        ),
    ]);
    let set = assemble(
        Path::new(""),
        parts_of(&files),
        Served::Upstream,
        &Catalogs::default(),
    )
    .expect("a set");
    let marked = |id: &str| {
        set.iter()
            .find(|zone| zone.id().as_str() == id)
            .and_then(|zone| zone.overrides().notifiers())
            .map(zone::Notifiers::encrypted)
    };
    assert_eq!(marked("corp"), Some(true));
    assert_eq!(marked("shop"), Some(true));
    assert_eq!(marked("plain"), Some(false));
    assert_eq!(marked("taker"), Some(false));
}

/// `in_force_shows_client_identity` reads the revision that the pointer names: true where a
/// secondary of it names the key, a turned-off one included, and false without the key, without
/// a pointer, and where only another revision names it. Where the published snapshot is that
/// revision, its encrypted secondaries answer and no file is read: here they say the opposite of
/// the files. Breaks: a flag of the last commit; the files read where the snapshot is in force.
#[test]
fn the_revision_in_force_says_whether_it_shows_the_identity() {
    let dir = tempfile::tempdir().unwrap();
    let generations = crate::Generations::new(dir.path());
    let root = dir.path().join("generations");
    let write = |revision: u64, text: &str| {
        let zone = root.join(revision.to_string()).join(DIR).join("corp");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join(META), text).unwrap();
    };
    let point = |revision: u64| {
        std::fs::write(root.join("current"), format!("{revision}\n")).unwrap();
    };
    let published = |revision: u64, lines: &str| {
        let text = secondary(&["tls://192.0.2.53"], lines);
        let raw: crate::raw::Zone = toml::from_str(&text).unwrap();
        let meta = validate_meta(&raw, Path::new("zone.toml")).unwrap();
        let ZoneKind::Secondary(secondary) = meta.kind else {
            panic!("a secondary");
        };
        let encrypted = secondary.channel.encrypted().unwrap().clone();
        crate::Snapshot::new(
            revision,
            crate::Node::default(),
            crate::Server::default(),
            crate::Blocking::default(),
            crate::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::new(zone::Zones::default()),
        )
        .with_encrypted_secondaries(std::sync::Arc::new(
            [(ZoneId::new("corp").unwrap(), encrypted)]
                .into_iter()
                .collect(),
        ))
    };
    assert!(
        !in_force_shows_client_identity(&generations, None),
        "no pointer"
    );
    let shows = secondary(&["tls://192.0.2.53"], "primary_client_certificate = true\n");
    write(1, &secondary(&["tls://192.0.2.53"], ""));
    write(2, &shows);
    write(3, &format!("{shows}enabled = false\n"));
    point(1);
    assert!(
        !in_force_shows_client_identity(&generations, None),
        "revision 1"
    );
    point(2);
    assert!(
        in_force_shows_client_identity(&generations, None),
        "revision 2"
    );
    point(3);
    assert!(
        in_force_shows_client_identity(&generations, None),
        "revision 3, turned off"
    );
    // The published snapshot of the revision in force answers, against its files, and one of
    // another revision does not.
    assert!(
        in_force_shows_client_identity(&generations, Some(&published(2, ""))),
        "the snapshot of revision 2 at revision 3"
    );
    assert!(
        !in_force_shows_client_identity(&generations, Some(&published(3, ""))),
        "the snapshot of revision 3"
    );
    point(1);
    assert!(
        in_force_shows_client_identity(
            &generations,
            Some(&published(1, "primary_client_certificate = true\n"))
        ),
        "the snapshot of revision 1"
    );
}
