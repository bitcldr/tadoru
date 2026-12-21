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
