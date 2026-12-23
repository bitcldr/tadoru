//! The reader of the revision in force that says whether it shows the identity of the client to
//! an encrypted primary.

use std::path::Path;
use tadoru_core::Revision;

use zone::ZoneId;

use super::*;

/// A secondary of `primaries`, with the lines `rest` after them.
fn secondary(primaries: &[&str], rest: &str) -> String {
    let quoted: Vec<String> = primaries.iter().map(|entry| format!("{entry:?}")).collect();
    format!(
        "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [{}]\n{rest}",
        quoted.join(", ")
    )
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
        let raw: settings::raw::Zone = toml::from_str(&text).unwrap();
        let meta = zones::validate_meta(&raw, Path::new("zone.toml")).unwrap();
        let zones::ZoneKind::Secondary(secondary) = meta.kind() else {
            panic!("a secondary");
        };
        let encrypted = secondary.channel().encrypted().unwrap().clone();
        settings::Snapshot::new(
            Revision::new(revision),
            settings::Node::default(),
            settings::Server::default(),
            settings::Blocking::default(),
            settings::clients::Checked::default(),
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

/// At the start, a secondary catalog zone of the revision in force shows the identity with the
/// flag on its own list over TLS, on `[member]`, or on a profile, used by a member or not. The
/// control: a catalog over TLS with no flag. Break: the start reader that reads secondaries alone.
#[test]
fn the_start_reads_the_flags_of_a_catalog() {
    let dir = tempfile::tempdir().unwrap();
    let generations = crate::Generations::new(dir.path());
    let root = dir.path().join("generations");
    let pin = format!("{:?}", dns_proto::KeyPin::new([3; 32]).to_string());
    let head = |own: &str| {
        format!(
            "name = \"catalog.example\"\nkind = \"secondary_catalog\"\nprimaries = [\"{own}\"]\n\
             member_names = [\"partner.example\"]\n"
        )
    };
    let table = format!(
        "primaries = [\"tls://192.0.2.60\"]\nprimary_pins = [{pin}]\n\
         primary_client_certificate = true\n"
    );
    let own = format!(
        "{}primary_client_certificate = true\n",
        head("tls://192.0.2.53")
    );
    let member = format!("{}[member]\n{table}", head("192.0.2.53"));
    let group = format!(
        "{}[member]\nprimaries = [\"tls://192.0.2.61\"]\nprimary_pins = [{pin}]\n\
         [[group]]\nname = \"g\"\n{table}",
        head("192.0.2.53")
    );
    let none = head("tls://192.0.2.53");
    for (revision, text, shows) in [
        (1, own, true),
        (2, member, true),
        (3, group, true),
        (4, none, false),
    ] {
        let zone = root.join(revision.to_string()).join(DIR).join("catalog");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join(META), &text).unwrap();
        std::fs::write(root.join("current"), format!("{revision}\n")).unwrap();
        assert_eq!(
            in_force_shows_client_identity(&generations, None),
            shows,
            "{text}"
        );
    }
}
