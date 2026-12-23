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
            "is not a pin",
        ),
        (
            format!("primary_pins = [{}, {}]\n", pin(1), pin(1)),
            "primary_pins[1]",
            "names a pin that an earlier entry of this list names too",
        ),
    ];
    for (lines, place, words) in cases {
        let (setting, said) = refused(&secondary(&tls, &lines));
        assert_eq!(setting, place, "{lines}");
        assert!(said.contains(words), "{lines}: {said}");
        assert!(
            !said.contains("nope"),
            "the text of a pin is not repeated: {said}"
        );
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

/// A member takes its pins and its client certificate with its primaries, from one place. So a
/// member whose own file writes no `primaries` refuses both keys, `false` too, at the key. On a
/// plain list of its own both keys are refused with the words of a secondary. The control: the
/// same keys beside an encrypted list of its own are taken by the read of the file. Break: the
/// keys of a member with no list read as pins of the list of its catalog.
#[test]
fn a_member_writes_its_pins_beside_its_own_primaries() {
    let member = "name = \"shop.partner.example\"\nkind = \"secondary\"\n\
                  member_of = \"catalog\"\nmember_label = \"xcagvnti\"\n";
    for (lines, key) in [
        (format!("primary_pins = [{}]\n", pin(1)), "primary_pins"),
        (
            String::from("primary_client_certificate = false\n"),
            "primary_client_certificate",
        ),
    ] {
        let text = format!("{member}{lines}");
        let (setting, words) = refused(&text);
        assert_eq!(setting, key, "{text}");
        assert!(
            words.starts_with(
                "is here without primaries. A member takes its pins with its \
                               primaries, from one place"
            ),
            "{text}: {words}"
        );
        let plain = format!("{member}primaries = [\"192.0.2.53\"]\n{lines}");
        let (setting, words) = refused(&plain);
        assert_eq!(setting, key, "{plain}");
        assert!(
            words.starts_with("needs encrypted primaries"),
            "{plain}: {words}"
        );
        let own = format!("{member}primaries = [\"tls://192.0.2.53\"]\n{lines}");
        assert!(
            matches!(channel(&own), PrimaryChannel::Encrypted(_)),
            "{own}"
        );
    }
}

/// The catalog with `member` as its `[member]` table, at the id `catalog`.
fn catalog_with(member: &str) -> String {
    format!(
        "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n[member]\n{member}"
    )
}

/// A member's own list takes the transport of its catalog. In a catalog that
/// gives its members plain DNS, an own encrypted list is refused at `primaries` of the member, a
/// member that is off too. In a catalog whose `[member]` is TLS, an own plain list is refused there.
/// Each reader of a set refuses alike: the read of the secondaries, the assembly of the set, and the
/// encrypted secondaries. The read of the member's file alone knows no catalog, and takes both.
/// The controls: an own TLS list in a TLS catalog, and an own plain list in a plain one. Breaks: the rule
/// of one transport for a member on one side alone, each side; the rule that skips a member that
/// is off.
#[test]
fn a_member_takes_the_transport_of_its_catalog() {
    let member = "name = \"shop.partner.example\"\nkind = \"secondary\"\n\
                  member_of = \"catalog\"\nmember_label = \"xcagvnti\"\n";
    let tls_member = format!(
        "primaries = [\"tls://192.0.2.60\"]\nprimary_pins = [{}]\n",
        pin(2)
    );
    let cases = [
        (
            catalog_with(""),
            format!("{member}primaries = [\"tls://192.0.2.53\"]\n"),
            "is encrypted, and the secondary catalog zone catalog gives its members plain DNS. A \
             member takes the transport of its catalog. Delete primaries to take those of the \
             catalog, or write plain addresses",
        ),
        (
            catalog_with(""),
            format!("{member}primaries = [\"tls://192.0.2.53\"]\nenabled = false\n"),
            "is encrypted, and the secondary catalog zone catalog gives its members plain DNS",
        ),
        (
            catalog_with(&tls_member),
            format!("{member}primaries = [\"192.0.2.53\"]\n"),
            "is plain, and the secondary catalog zone catalog gives its members TLS or QUIC. A \
             member takes the transport of its catalog. Delete primaries to take those of the \
             catalog, or write tls:// or quic:// entries",
        ),
    ];
    let defaults = crate::zone_defaults::ZoneDefaults::default();
    let place = (
        Path::new(DIR).join("shop").join(META),
        Some(String::from("primaries")),
    );
    let refused_at =
        |error: ConfigError| ((error.file.clone(), error.setting.clone()), error.problem);
    for (catalog, shop, words) in cases {
        let files = parts(&[("catalog", catalog), ("shop", shop.clone())]);
        let read = secondaries_in(Path::new(""), &parts_of(&files), &defaults).unwrap_err();
        let set = assemble(
            Path::new(""),
            parts_of(&files),
            Served::Upstream,
            &Catalogs::default(),
        )
        .unwrap_err();
        let found = encrypted_secondaries_in(Path::new(""), &parts_of(&files)).unwrap_err();
        for error in [read, set, found] {
            let (at, problem) = refused_at(error);
            assert_eq!(at, place, "{shop}");
            assert!(problem.starts_with(words), "{shop}: {problem}");
        }
        meta(&shop).unwrap_or_else(|error| panic!("{shop}: {error}"));
    }
    for (catalog, shop) in [
        (
            catalog_with(&tls_member),
            format!("{member}primaries = [\"tls://192.0.2.53\"]\n"),
        ),
        (
            catalog_with(""),
            format!("{member}primaries = [\"192.0.2.53\"]\n"),
        ),
    ] {
        let files = parts(&[("catalog", catalog), ("shop", shop.clone())]);
        secondaries_in(Path::new(""), &parts_of(&files), &defaults)
            .unwrap_or_else(|error| panic!("{shop}: {error}"));
    }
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

/// The zone of a set carries the channel of its own file. A member that takes the list of its
/// catalog is plain. Break: every zone plain.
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
    assert_eq!(ids, ["corp", "off"]);
    assert_eq!(
        set.showing_client_certificate().map(ZoneId::as_str),
        Some("off")
    );
    assert_eq!(
        set.unpinned()
            .as_ref()
            .map(|(id, setting)| (id.as_str(), setting.as_str())),
        Some(("corp", "primaries[0]"))
    );
}

/// The compiled zone of a secondary with encrypted primaries marks its notifiers, so the query
/// path forwards no update of it over plain DNS: a secondary over TLS by name. A plain secondary
/// and a member that takes the plain primaries of its catalog carry no mark. Break: the mark left
/// out of the notifiers.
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
    assert_eq!(marked("plain"), Some(false));
    assert_eq!(marked("taker"), Some(false));
}

/// A member that takes a TLS list from `[member]` carries the mark of encrypted
/// primaries in its notifiers, so no update of it goes to them over plain DNS. Its rules come from
/// the table too, and they take plain TCP, so the third warning of the channel names the
/// `zone.toml` of the catalog, which holds the rules. A member with rules of its own names its own
/// file. Breaks: the mark from the member's own file; the warning at the member's file.
#[test]
fn a_member_of_a_tls_table_carries_the_mark_and_warns_at_its_catalog() {
    let catalog = catalog_with(&format!(
        "primaries = [\"tls://192.0.2.60\"]\nprimary_pins = [{}]\n\
         [[member.transfer.allow]]\nfrom = [\"10.1.0.0/16\"]\n",
        pin(2)
    ));
    let member = "name = \"shop.partner.example\"\nkind = \"secondary\"\n\
                  member_of = \"catalog\"\nmember_label = \"xcagvnti\"\n";
    let own = format!(
        "{}[[transfer.allow]]\nfrom = [\"10.2.0.0/16\"]\n",
        member
            .replace("shop", "own")
            .replace("xcagvnti", "ycagvnti")
    );
    let files = parts(&[
        ("catalog", catalog),
        ("shop", String::from(member)),
        ("own", own),
    ]);
    let set = assemble(
        Path::new(""),
        parts_of(&files),
        Served::Upstream,
        &Catalogs::default(),
    )
    .expect("a set");
    let marked = set
        .iter()
        .find(|zone| zone.id().as_str() == "shop")
        .and_then(|zone| zone.overrides().notifiers())
        .map(zone::Notifiers::encrypted);
    assert_eq!(marked, Some(true));
    let copies = encrypted_secondaries_in(Path::new(""), &parts_of(&files)).unwrap();
    let warned = crate::transfer::channel_warnings(
        &crate::zone_defaults::ZoneDefaults::default(),
        &crate::node::Node::default(),
        &set,
        &copies,
    );
    let plain_copy: Vec<(String, String)> = warned
        .iter()
        .filter(|(_, warning)| matches!(warning, crate::transfer::ChannelWarning::PlainCopy { .. }))
        .map(|(path, warning)| (path.display().to_string(), warning.to_string()))
        .collect();
    assert_eq!(plain_copy.len(), 2, "{plain_copy:?}");
    assert!(
        plain_copy
            .iter()
            .any(|(path, words)| path == "zones/catalog/zone.toml"
                && words.starts_with("zone shop ")),
        "{plain_copy:?}"
    );
    assert!(
        plain_copy
            .iter()
            .any(|(path, words)| path == "zones/own/zone.toml" && words.starts_with("zone own ")),
        "{plain_copy:?}"
    );
}
