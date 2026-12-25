//! A pass of the watcher while a change of signed zones is not at its end: it judges no file, and a
//! change that opens in the middle of a pass defers the commands after it.

use super::pass::{OLD, root, rows, running_with, write};
use super::*;
use crate::command::{disk, open_change_before, open_change_for_tests};
use crate::watcher::pending;

/// The command of the open change of these tests.
fn open_command() -> CommandId {
    CommandId::new("signs").unwrap()
}

/// While a change of signed zones is open, a pass judges nothing and says why: an edit makes no
/// row, a deleted file stays absent, and nothing on the disk changes. The first pass after its end
/// takes both. Breaks: the gate after the decision of the pass or after the row of an attempt.
#[test]
fn a_pass_judges_no_file_while_a_change_is_open() {
    let (dir, manager) = running_with("", None);
    let reconciler = Reconciler::new(Arc::clone(&manager));
    write(&dir, "clients.toml", b"# first\n");
    reconciler.reconcile(UnixSeconds::new(190)).unwrap();
    write(&dir, "server.toml", b"# saved\n");
    std::fs::remove_file(config(&dir).join("clients.toml")).unwrap();
    let (before, ledger) = (disk(dir.path()), rows(&manager));
    open_change_for_tests(&manager, &open_command(), true);
    for at in [200, 210] {
        let done = reconciler.reconcile(UnixSeconds::new(at)).unwrap();
        assert_eq!(
            done,
            Reconciled {
                unjudged: Some(Unjudged::NotSettled(open_command())),
                ..Reconciled::default()
            }
        );
    }
    assert_eq!(rows(&manager), ledger);
    assert!(disk(dir.path()) == before, "a file changed");

    open_change_for_tests(&manager, &open_command(), false);
    let done = reconciler.reconcile(UnixSeconds::new(220)).unwrap();
    assert_eq!(done.applied.len(), 2, "{done:?}");
    assert_eq!(running_file(&manager, "clients.toml"), None);
    assert_eq!(root(&dir, "clients.toml"), None);
}

/// A change that opens before the second command of a pass, which deletes the source of a list: the
/// later commands are no refusal, so the deleted file stays absent, and no outcome, so the record
/// still owes the list of bytes. The first pass after the end takes each of them. The control: the
/// same save with no open change is applied whole. Breaks: a deferred command counted as refused,
/// and the file comes back; the lists settled after a deferred command.
#[test]
fn a_change_that_opens_in_a_pass_defers_the_rest() {
    const LIST: &str = "blocklists/x.txt";
    let bytes: &[u8] = b"caf\xe9.example\n";
    let source = format!("[[source]]\nid = \"list\"\npath = \"{LIST}\"\n");
    for opens in [false, true] {
        let (dir, manager) = running_with(&source, Some(OLD));
        let reconciler = Reconciler::new(Arc::clone(&manager));
        write(&dir, "clients.toml", b"# first\n");
        reconciler.reconcile(UnixSeconds::new(190)).unwrap();
        let ledger = rows(&manager).len();
        write(&dir, "blocking.toml", b"");
        write(&dir, LIST, bytes);
        std::fs::remove_file(config(&dir).join("clients.toml")).unwrap();
        if opens {
            open_change_before(1, open_command());
        }
        let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
        assert_eq!(done.refused, [], "{done:?}");
        assert_eq!(done.restored, Vec::<PathBuf>::new(), "{done:?}");
        assert_eq!(root(&dir, "clients.toml"), None);
        if !opens {
            assert_eq!(done.applied.len(), 3, "{done:?}");
            continue;
        }
        assert_eq!(done.applied.len(), 1, "{done:?}");
        assert_eq!(rows(&manager).len(), ledger + 1);
        match pending::Record::read(&dir.path().join("state")) {
            pending::Record::Kept(_, owed) => {
                assert!(owed.owes(Path::new(LIST), &digest_of(bytes)), "{owed:?}");
            }
            _ => panic!("the record of the lists went"),
        }
        open_change_for_tests(&manager, &open_command(), false);
        let done = reconciler.reconcile(UnixSeconds::new(210)).unwrap();
        assert_eq!(done.applied.len(), 2, "{done:?}");
        assert_eq!(running_file(&manager, LIST).as_deref(), Some(bytes));
        assert_eq!(running_file(&manager, "clients.toml"), None);
    }
}
