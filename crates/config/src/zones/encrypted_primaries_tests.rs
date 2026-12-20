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

/// A member takes plain primaries alone in this build, so both keys are refused on a member, with
/// words that give no advice to write TLS: a member that writes no `primaries`, which takes those
/// of its catalog, and a member with its own plain list. A secondary that no catalog made keeps
/// the advice. Break: the advice to write tls:// or quic:// entries given to a member.
#[test]
fn a_member_refuses_both_keys_with_no_advice_of_tls() {
    let member = "name = \"shop.partner.example\"\nkind = \"secondary\"\n\
                  member_of = \"catalog\"\nmember_label = \"xcagvnti\"\n";
    let advice = "Write tls:// or quic:// entries";
    for (lines, ending) in [
        (
            format!("primary_pins = [{}]\n", pin(1)),
            "A member takes the plain primaries of its catalog in this build. Delete it",
        ),
        (
            String::from("primary_client_certificate = false\n"),
            "A member takes the plain primaries of its catalog in this build. Delete it",
        ),
        (
            format!(
                "primaries = [\"192.0.2.53\"]\nprimary_pins = [{}]\n",
                pin(1)
            ),
            "A member takes plain primaries in this build, as its catalog does. Delete it",
        ),
        (
            String::from("primaries = [\"192.0.2.53\"]\nprimary_client_certificate = true\n"),
            "A member takes plain primaries in this build, as its catalog does. Delete it",
        ),
    ] {
        let text = format!("{member}{lines}");
        let (_, words) = refused(&text);
        assert!(words.ends_with(ending), "{text}: {words}");
        assert!(!words.contains(advice), "{text}: {words}");
    }
    let (_, words) = refused(&secondary(
        &["192.0.2.53"],
        &format!("primary_pins = [{}]\n", pin(1)),
    ));
    assert!(words.contains(advice), "{words}");
}

/// A member takes the transport of its catalog, and every catalog takes plain DNS in this build.
/// So a member that writes encrypted primaries of its own is refused at its first encrypted entry,
/// before any other check of the list: whatever the form of the entry, with pins and with the
/// client certificate, also where it is off, and also where the entry names port 53 or the list
/// mixes plain and encrypted entries, which a secondary that no catalog made is refused with
/// other words. The read of a set refuses it as the read of its file alone does. The control: a
/// member with its own plain list is taken, and so is an encrypted list on a secondary that no
/// catalog made. Breaks: the refusal dropped, so a new label or a removal and an add by the
/// catalog would make the member again with the plain primaries of the catalog; the refusal after
/// the other checks of the list.
#[test]
fn a_member_refuses_encrypted_primaries_of_its_own() {
    let member = "name = \"shop.partner.example\"\nkind = \"secondary\"\n\
                  member_of = \"catalog\"\nmember_label = \"xcagvnti\"\n";
    let words = |shown: &str| {
        format!(
            "{shown} is encrypted, and a member of a secondary catalog zone takes plain primaries \
             in this build, as its catalog does. Delete primaries to take those of the catalog, \
             or write plain addresses"
        )
    };
    for (lines, place, shown) in [
        ("[\"tls://192.0.2.53\"]\n", 0, "tls://192.0.2.53"),
        (
            "[\"quic://192.0.2.53:8853\"]\n",
            0,
            "quic://192.0.2.53:8853",
        ),
        (
            "[\"tls://ns1.partner.example (192.0.2.53)\"]\n",
            0,
            "tls://ns1.partner.example",
        ),
        ("[\"tls://192.0.2.53:53\"]\n", 0, "tls://192.0.2.53:53"),
        (
            "[\"192.0.2.9\", \"tls://192.0.2.53\"]\n",
            1,
            "tls://192.0.2.53",
        ),
        (
            "[\"tls://192.0.2.53\"]\nprimary_pins = [\"AAAA\"]\n",
            0,
            "tls://192.0.2.53",
        ),
        (
            "[\"tls://192.0.2.53\"]\nprimary_client_certificate = true\n",
            0,
            "tls://192.0.2.53",
        ),
        (
            "[\"tls://192.0.2.53\"]\nenabled = false\n",
            0,
            "tls://192.0.2.53",
        ),
    ] {
        let text = format!("{member}primaries = {lines}");
        assert_eq!(
            refused(&text),
            (format!("primaries[{place}]"), words(shown)),
            "{text}"
        );
    }
    // The same port 53 and the same mix on a secondary that no catalog made get their own words.
    for list in [
        &["tls://192.0.2.53:53"][..],
        &["192.0.2.9", "tls://192.0.2.53"],
    ] {
        let (_, said) = refused(&secondary(list, ""));
        assert!(
            !said.contains("a member of a secondary catalog zone"),
            "{said}"
        );
    }
    let plain = format!("{member}primaries = [\"192.0.2.53\"]\n");
    assert_eq!(channel(&plain), PrimaryChannel::Plain);
    let alone = secondary(&["tls://192.0.2.53"], "");
    assert!(matches!(channel(&alone), PrimaryChannel::Encrypted(_)));
    // The read of a set, as a revision and a start read it, refuses the member at its file too.
    let catalog = String::from(
        "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n",
    );
    let files = parts(&[
        ("catalog", catalog),
        (
            "shop",
            format!("{member}primaries = [\"tls://192.0.2.53\"]\n"),
        ),
    ]);
    let refused_at = |error: ConfigError| (error.file.clone(), error.setting.clone());
    let place = (
        Path::new(DIR).join("shop").join(META),
        Some(String::from("primaries[0]")),
    );
    let defaults = crate::zone_defaults::ZoneDefaults::default();
    let read = secondaries_in(Path::new(""), &parts_of(&files), &defaults).unwrap_err();
    assert_eq!(refused_at(read), place);
    let set = assemble(
        Path::new(""),
        parts_of(&files),
        Served::Upstream,
        &Catalogs::default(),
    )
    .unwrap_err();
    assert_eq!(refused_at(set), place);
    let found = encrypted_secondaries_in(Path::new(""), &parts_of(&files)).unwrap_err();
    assert_eq!(refused_at(found), place);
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

/// A member with its own encrypted list never comes to be, so a catalog that gives it a new label,
/// or removes it and lists it again, never makes it again over plain DNS. Each path of a revision
/// of a server that runs refuses it at the file of the member, and changes nothing:
///
/// - a change of the API that writes it
/// - a hand edit of the config root, through the pass of the watcher, and the read of the root
/// - the start of a generation that an earlier build stored with it, which `snapshot_of` reads
///
/// Once the file is plain again, the pass of a start takes the edit, and the revision runs.
/// Break: the refusal dropped.
#[cfg(unix)]
#[test]
fn each_path_of_a_revision_refuses_a_member_with_its_own_encrypted_list() {
    use super::catalog_member_tests::{NOW, roots_in, started, writing};
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    crate::prepare(&roots).unwrap();
    let (_live, manager) = started(dir.path(), NOW);
    manager.adopt(NOW).unwrap();
    let meta = |id: &str| format!("{DIR}/{id}/{META}");
    let catalog = String::from(
        "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n",
    );
    let member = "name = \"shop.partner.example\"\nkind = \"secondary\"\n\
                  member_of = \"catalog\"\nmember_label = \"xcagvnti\"\n";
    let tls = format!("{member}primaries = [\"tls://192.0.2.53\"]\n");
    let plain = format!("{member}primaries = [\"192.0.2.53\"]\n");
    let at_the_member = |said: String| {
        assert!(said.contains(&meta("shop")), "{said}");
        assert!(said.contains("setting primaries[0]"), "{said}");
        assert!(
            said.contains("a member of a secondary catalog zone"),
            "{said}"
        );
    };
    let current = |manager: &crate::ConfigManager| manager.generations().current().unwrap();
    // A change of the API.
    let before = current(&manager);
    let files = [
        (meta("catalog"), catalog.clone()),
        (meta("shop"), tls.clone()),
    ];
    let error = manager
        .submit(writing("api-tls-member", &files, Vec::new()), NOW + 1)
        .unwrap_err();
    at_the_member(error.to_string());
    assert_eq!(current(&manager), before);
    // A revision with a plain member, whose generation an earlier build stored with the TLS list.
    let files = [(meta("catalog"), catalog), (meta("shop"), plain.clone())];
    let applied = manager
        .submit(writing("api-plain-member", &files, Vec::new()), NOW + 2)
        .unwrap();
    let stored = manager
        .generations()
        .directory(applied.revision)
        .join(meta("shop"));
    let mode = std::fs::metadata(&stored).unwrap().permissions();
    let writable = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    std::fs::set_permissions(&stored, writable).unwrap();
    std::fs::write(&stored, &tls).unwrap();
    at_the_member(
        manager
            .snapshot_of(applied.revision)
            .unwrap_err()
            .to_string(),
    );
    std::fs::write(&stored, &plain).unwrap();
    std::fs::set_permissions(&stored, mode).unwrap();
    assert!(manager.snapshot_of(applied.revision).is_ok());
    // A hand edit of the config root, which the pass of the watcher and of a start reconciles.
    let by_hand = |text: &str| std::fs::write(roots.config.path.join(meta("shop")), text).unwrap();
    by_hand(&tls);
    at_the_member(crate::load(&roots).unwrap_err().to_string());
    let done = crate::watcher::Reconciler::new(std::sync::Arc::clone(&manager))
        .reconcile(NOW + 3)
        .unwrap();
    let [(_, said)] = &done.refused[..] else {
        panic!("one refusal: {:?}", done.refused);
    };
    at_the_member(said.clone());
    assert_eq!(current(&manager), Some(applied.revision));
    // The root fixed by hand: a start takes it in its pass, and the revision runs.
    by_hand(&format!("# plain again\n{plain}"));
    drop(manager);
    let (_live, manager) = started(dir.path(), NOW + 4);
    let done = crate::watcher::Reconciler::new(std::sync::Arc::clone(&manager))
        .reconcile(NOW + 4)
        .unwrap();
    assert!(done.refused.is_empty(), "{:?}", done.refused);
    let running = current(&manager).unwrap();
    assert!(running > applied.revision);
    assert!(manager.snapshot_of(running).is_ok());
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
        set.unpinned().map(|(id, at)| (id.as_str(), at)),
        Some(("corp", 0))
    );
}

/// The compiled zone of a secondary with encrypted primaries marks its notifiers, so the query
/// path forwards no update of it over plain DNS: a secondary over TLS by name. A plain secondary
/// and a member that takes the plain primaries of its catalog carry no mark. A member writes no
/// encrypted primaries of its own in this build. Break: the mark left out of the notifiers.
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
