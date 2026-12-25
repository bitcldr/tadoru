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
/// The refusal is the rule of one transport for a member and its catalog, which reads the set.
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
        assert!(said.contains("setting primaries:"), "{said}");
        assert!(
            said.contains(
                "gives its members plain DNS. A member takes the transport of its catalog"
            ),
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

/// A pin named twice in `[member].primary_pins` is refused at its place, `member.primary_pins[1]`,
/// in words that repeat no part of the pin: in the check of the change, in the refusal of the save
/// of a hand edit, and in the row that the ledger of the revisions keeps of it. The control: the
/// same table with the pin once is taken. Break: the words of a duplicate that name the pin.
#[test]
fn a_pin_named_twice_in_a_table_shows_no_part_of_it() {
    use crate::command::tests::{command, manager};
    use crate::command::{CommandError, Payload};
    let (_dir, manager) = manager();
    let pin = dns_proto::KeyPin::new([5; 32]).to_string();
    let table = |pins: &str| {
        format!(
            "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
             primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n[member]\n\
             primaries = [\"tls://192.0.2.70\"]\nprimary_pins = [{pins}]\n"
        )
    };
    let path = std::path::PathBuf::from(format!("{DIR}/catalog/{META}"));
    let make = Payload::CreateFile {
        path: path.clone(),
        content: table(&format!("{pin:?}")),
    };
    manager
        .submit(command("make", make), UnixSeconds::new(100))
        .expect("the pin once");
    let mut edit = command(
        "twice",
        Payload::ReplaceFile {
            path,
            content: table(&format!("{pin:?}, {pin:?}")),
        },
    );
    edit.origin = tadoru_core::ChangeOrigin::Filesystem;
    edit.authority = tadoru_core::rights::Authority::Server;
    let shows = |words: &str| words.contains(&pin) || words.contains(&pin[..20]);
    let checked = manager.check(&edit, false, UnixSeconds::new(150)).outcome;
    let Err(CommandError::Invalid(error)) = checked else {
        panic!("{checked:?}");
    };
    assert_eq!(error.setting.as_deref(), Some("member.primary_pins[1]"));
    assert!(!shows(&error.to_string()), "{error}");
    let saved = manager.submit(edit, UnixSeconds::new(200));
    let Err(CommandError::Invalid(error)) = saved else {
        panic!("{saved:?}");
    };
    assert_eq!(error.setting.as_deref(), Some("member.primary_pins[1]"));
    assert!(!shows(&error.to_string()), "{error}");
    let rows = manager.audit(UnixSeconds::new(0), 100).unwrap();
    let row = rows
        .iter()
        .find(|row| row.problem.is_some())
        .expect("the refusal is recorded");
    let problem = row.problem.clone().unwrap_or_default();
    assert!(problem.contains("member.primary_pins[1]"), "{problem}");
    assert!(!shows(&problem), "{problem}");
}
