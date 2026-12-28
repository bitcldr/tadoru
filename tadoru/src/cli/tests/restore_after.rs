//! The list of what comes back with an archive, in the preview and at the end of a restore, against what
//! the restore did.

use super::restore_accounts::is_off;
use super::restore_era::archive_with_no_ledger;
use super::restore_keys::Node;
use super::restore_ledger::{rows, stamps};
use super::*;
use crate::accounts::{AccountCommand, with_store};
use crate::cli::archive::backup;
use crate::cli::restore::restore_reporting;

const CONFIGURATION: &str =
    "the configuration comes from the archive, so each setting is the old one";
const LEDGER_COMES: &str =
    "the ledger comes from the archive, so the history of the changes since then is gone";
const LEDGER_STAYS: &str = "the ledger of this node stays, because the archive carries none";
const ACCOUNTS_COME: [&str; 10] = [
    "the accounts come from the archive, and each session ends:",
    "  an account that was turned off since is on again, with its tokens. Turn it off again",
    "  an account that was removed since is back, and one that was made since is gone",
    "  a token that was revoked since works again. Revoke it again",
    "  a password that was changed since is the old one. Change it again",
    "  a second factor that was removed since is back with its old seed, and one that was added since is gone",
    "  a recovery code that was used since works again. Each person with a second factor makes new codes",
    "  a role, a right or a membership that was taken away since is back. Take it away again",
    "  the history of the accounts and of the sessions since then is gone",
    "  `tadoru accounts` changes an account before the server starts",
];
const SEALED: &str =
    "the accounts of this node stay, because no passphrase opened those of the archive";
const SECRETS: &str = "the secrets come from the archive, such as the TSIG keys. A secret that was \
                       replaced since is the old one. Replace it again. The keys of signed zones follow \
                       a rule of their own: a key file that this node has stays";

/// What a restore of `archive` says after the line of the time of the archive, that line with it, up to the
/// end of a preview.
fn list(roots: &Roots, archive: &Path, passphrase: Option<&Path>, yes: bool) -> Vec<String> {
    let mut said = Vec::new();
    restore_reporting(roots, archive, passphrase, yes, "0.1.0", &mut said).unwrap();
    let said = String::from_utf8(said).unwrap();
    let mut lines: Vec<String> = said
        .lines()
        .skip_while(|line| !line.starts_with("the archive was finished at "))
        .map(String::from)
        .collect();
    if !yes {
        let end = lines.pop();
        assert_eq!(
            end.as_deref(),
            Some("nothing was replaced. Run it again with --yes to do it")
        );
    }
    lines
}

fn first_line(archive: &Path) -> String {
    let made = state::backup::stage(archive, "0.1.0", None)
        .unwrap()
        .manifest
        .created;
    let stamp = state::backup::stamp(made);
    format!(
        "the archive was finished at {}-{}-{} {}:{}:{} UTC. What was revoked or changed after that, or \
         while the backup ran, has to be done again for each part that comes from the archive:",
        &stamp[..4],
        &stamp[4..6],
        &stamp[6..8],
        &stamp[9..11],
        &stamp[11..13],
        &stamp[13..]
    )
}

/// Whether bob is off, and whether the rows that came after the backup are still in the ledger.
fn stands(roots: &Roots) -> (bool, bool) {
    let kept = stamps(&roots.state.path, "since");
    let kept = kept.iter().all(Option::is_some);
    (is_off(roots, "bob"), kept)
}

/// A node with bob, a viewer who goes off once `archived` ran, and rows of the ledger after it too.
fn changed_since(archived: impl FnOnce(&Path, &Roots)) -> (tempfile::TempDir, Roots) {
    let (dir, roots) = adopted();
    let add = AccountCommand::Add {
        name: String::from("bob"),
        role: String::from("viewer"),
        password_file: None,
        display: None,
    };
    with_store(add, &roots, 100).unwrap();
    archived(dir.path(), &roots);
    let off = AccountCommand::Disable {
        name: String::from("bob"),
    };
    with_store(off, &roots, 200).unwrap();
    rows(&roots.state.path, "since", None);
    assert_eq!(stands(&roots), (true, true));
    (dir, roots)
}

/// A sealed archive with no passphrase: the accounts stay and the ledger does not, and the list says so in
/// the preview and in the run. With the passphrase the accounts and the secrets come too, and bob is on
/// again as the list says. Break: say the same list for each, or judge the ledger by the passphrase.
#[test]
fn the_list_of_a_sealed_archive_says_what_stayed() {
    let (dir, roots) = changed_since(|dir, roots| {
        let key = roots.state.path.join("secrets/tsig/key");
        std::fs::create_dir_all(key.parent().unwrap()).unwrap();
        std::fs::write(&key, "the key of the archive").unwrap();
        let passphrase = dir.join("passphrase");
        std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
        let archive = dir.join("backup.tar.gz");
        backup(roots, Some(archive), false, Some(&passphrase), "0.1.0").unwrap();
    });
    let archive = dir.path().join("backup.tar.gz");
    let passphrase = dir.path().join("passphrase");
    let first = first_line(&archive);

    let stays = [first.as_str(), CONFIGURATION, LEDGER_COMES, SEALED];
    assert_eq!(list(&roots, &archive, None, false), stays);
    assert_eq!(stands(&roots), (true, true), "a preview changes nothing");
    assert_eq!(list(&roots, &archive, None, true), stays);
    assert_eq!(stands(&roots), (true, false));

    let mut comes = vec![first.as_str(), CONFIGURATION, LEDGER_COMES];
    comes.extend(ACCOUNTS_COME);
    comes.push(SECRETS);
    assert_eq!(list(&roots, &archive, Some(&passphrase), false), comes);
    assert_eq!(list(&roots, &archive, Some(&passphrase), true), comes);
    assert_eq!(stands(&roots), (false, false));
}

/// The key files of signed zones have a rule of their own: the one of the node stays. So an archive with no other
/// secret gets no line of the secrets, and one with a TSIG key too gets it. Break: count each secret that the
/// passphrase opened.
#[test]
fn the_list_does_not_count_the_key_of_a_signed_zone() {
    let (node, _) = Node::signed();
    let last = |archive: &Path, yes| {
        let mut said = list(&node.roots, archive, Some(&node.passphrase), yes);
        said.pop().unwrap()
    };
    let accounts = ACCOUNTS_COME[9];
    let archive = node.archive("zone.tar.gz");
    assert_eq!(last(&archive, false), accounts);
    assert_eq!(last(&archive, true), accounts);

    let key = node.roots.state.path.join("secrets/tsig/key");
    std::fs::create_dir_all(key.parent().unwrap()).unwrap();
    std::fs::write(&key, "the key of the archive").unwrap();
    let archive = node.archive("both.tar.gz");
    assert_eq!(last(&archive, false), SECRETS);
    assert_eq!(last(&archive, true), SECRETS);
}

/// An archive that is not sealed brings its accounts with no passphrase, and no secret. One with no part of
/// the state file leaves the accounts and the ledger. Break: ask for a passphrase before the accounts count,
/// or say of a part that the archive lacks that it came.
#[test]
fn the_list_follows_the_parts_that_the_archive_has() {
    let (dir, roots) = changed_since(|dir, roots| {
        let archive = dir.join("backup.tar.gz");
        backup(roots, Some(archive), false, None, "0.1.0").unwrap();
        archive_with_no_ledger(roots, &dir.join("configuration.tar.gz"));
    });
    let bare = dir.path().join("configuration.tar.gz");
    let none = "the accounts of this node stay, because the archive carries none";
    let first = first_line(&bare);
    let stays = [first.as_str(), CONFIGURATION, LEDGER_STAYS, none];
    assert_eq!(list(&roots, &bare, None, false), stays);
    assert_eq!(list(&roots, &bare, None, true), stays);
    assert_eq!(stands(&roots), (true, true));

    let archive = dir.path().join("backup.tar.gz");
    let first = first_line(&archive);
    let mut comes = vec![first.as_str(), CONFIGURATION, LEDGER_COMES];
    comes.extend(ACCOUNTS_COME);
    assert_eq!(list(&roots, &archive, None, true), comes);
    assert_eq!(stands(&roots), (false, false));
}
