//! The tests of the encrypted primaries of a member that drive a manager.

use tadoru_core::UnixSeconds;
use tadoru_core::zone_folder::DIR;

use settings::zones::META;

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
    use super::catalog_member::{NOW, roots_in, started, writing};
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    crate::prepare(&roots).unwrap();
    let (_live, manager) = started(dir.path(), NOW);
    manager.adopt(UnixSeconds::new(NOW)).unwrap();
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
        .submit(
            writing("api-tls-member", &files, Vec::new()),
            UnixSeconds::new(NOW + 1),
        )
        .unwrap_err();
    at_the_member(error.to_string());
    assert_eq!(current(&manager), before);
    // A revision with a plain member, whose generation an earlier build stored with the TLS list.
    let files = [(meta("catalog"), catalog), (meta("shop"), plain.clone())];
    let applied = manager
        .submit(
            writing("api-plain-member", &files, Vec::new()),
            UnixSeconds::new(NOW + 2),
        )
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
        .reconcile(UnixSeconds::new(NOW + 3))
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
        .reconcile(UnixSeconds::new(NOW + 4))
        .unwrap();
    assert!(done.refused.is_empty(), "{:?}", done.refused);
    let running = current(&manager).unwrap();
    assert!(running > applied.revision);
    assert!(manager.snapshot_of(running).is_ok());
}
