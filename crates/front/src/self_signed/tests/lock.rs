//! The make of `lock` of the store of the self-signed certificate: under a name of its own, of
//! mode 0600 before its link at `lock`, so a umask that takes the bit of reading away from the
//! owner leaves a `lock` that a later open reads. The tests of a umask run their check in a child
//! of this test binary under umask 477, and the child writes a mark, so a child that ran no test
//! fails the parent.

use super::*;

/// The variable that names the mark of a child, and tells it that it is the child.
const MARK: &str = "TADORU_SELF_SIGNED_UMASK_MARK";

/// Run `check` in a child of this test binary under umask 477, where `test` is the full name of
/// the test that calls this. In the child, `check` runs and the mark is written after it.
fn under_umask(test: &str, check: impl FnOnce()) {
    if let Some(mark) = std::env::var_os(MARK) {
        check();
        std::fs::write(mark, "ran\n").unwrap();
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mark = dir.path().join("mark");
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg("umask 477 && exec \"$0\" --exact \"$1\" --test-threads 1 --quiet")
        .arg(std::env::current_exe().unwrap())
        .arg(test)
        .env(MARK, &mark)
        .status()
        .unwrap();
    assert!(status.success(), "the child said {status}");
    assert!(mark.exists(), "the child ran no test");
}

/// A state root with `pki/` and the store at mode 0700, as a server under another umask left
/// them: under umask 477 the store makes no new directory that it cannot read.
fn premade_store() -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let store = store_of(root.path());
    std::fs::create_dir_all(&store).unwrap();
    for directory in [
        root.path().to_path_buf(),
        root.path().join("pki"),
        store.clone(),
    ] {
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    (root, store)
}

/// The names in `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Only `lock.<digits>-<digits>.new` is a lock file before its link. Break: a looser match, such
/// as a name that starts with `lock.` and ends with `.new`, so a start removes a file of the store
/// that no make of the lock gave.
#[test]
fn only_the_name_of_a_new_lock_reads_as_one() {
    for (entry, fresh) in [
        ("lock.12-0.new", true),
        ("lock.1-340.new", true),
        ("lock.new", false),
        ("lock.x.new", false),
        ("lock.bak.new", false),
        ("lock.12.new", false),
        ("lock.-0.new", false),
        ("lock.12-.new", false),
        ("lock.1a-0.new", false),
        ("lock.1-2-3.new", false),
        ("lock.12-0.new.new", false),
        ("lock.12-0", false),
        (".lock.12-0.new", false),
        ("locks.12-0.new", false),
        ("lock", false),
    ] {
        assert_eq!(is_fresh_lock(entry), fresh, "{entry}");
    }
}

/// A start that makes `lock` under umask 477 gives it mode 0600, so a later open for reading, as
/// a backup takes it, and a later start of the store both open it. Breaks: the make with
/// `O_CREAT` alone, or a make under a name of its own with no `fchmod`, which leave it 0200.
#[test]
fn a_made_lock_is_0600_under_any_umask() {
    under_umask(
        "self_signed::tests::lock::a_made_lock_is_0600_under_any_umask",
        || {
            let (root, store) = premade_store();
            let (first, opened) = Store::open(root.path()).unwrap();
            assert!(opened.serving.is_none());
            assert_eq!(names(&store), ["lock"]);
            assert_eq!(mode(&store.join("lock")), 0o600);
            drop(first);
            std::fs::File::open(store.join("lock")).unwrap();
            let (_again, opened) = Store::open(root.path()).unwrap();
            assert!(opened.serving.is_none());
            assert_eq!(names(&store), ["lock"]);
        },
    );
}

/// A process that stops between the make of the lock file and its mode leaves no `lock`: the file
/// stays under its own name, with the mode that the umask left it. The next start makes `lock` of
/// mode 0600 and removes the file of the stop. Breaks: the make with `O_CREAT` alone, which never
/// reaches the mode; the link at `lock` before the mode; and no removal at the start of a lock file
/// that a stopped make left in this store.
#[test]
fn a_stop_between_the_make_and_the_mode_leaves_no_lock() {
    under_umask(
        "self_signed::tests::lock::a_stop_between_the_make_and_the_mode_leaves_no_lock",
        || {
            let (root, store) = premade_store();
            let faults = Faults::default();
            faults.strike(Step::LockMode, Fault::Crash, None);
            match Store::open_with_faults(root.path(), LOCK_BOUND, faults) {
                Err(StoreError::Failed {
                    step: Step::LockMode,
                    ..
                }) => {}
                other => panic!("{:?}", other.map(|(_, opened)| opened.serving)),
            }
            assert!(
                std::fs::symlink_metadata(store.join("lock")).is_err(),
                "no lock before its mode"
            );
            let left = names(&store);
            assert_eq!(left.len(), 1, "{left:?}");
            assert!(is_fresh_lock(&left[0]), "{left:?}");
            assert_eq!(mode(&store.join(&left[0])), 0o200, "the mode of the umask");
            let (_store, opened) = Store::open(root.path()).unwrap();
            assert!(opened.serving.is_none());
            assert_eq!(names(&store), ["lock"]);
            assert_eq!(mode(&store.join("lock")), 0o600);
            std::fs::File::open(store.join("lock")).unwrap();
        },
    );
}

/// A start of either store removes each regular file of a name that a make of the lock gives, and
/// leaves, as entries that it does not make, a directory of such a name and a file of another
/// name, such as `lock.new` or `lock.x.new`. The start of one store leaves the lock files of the
/// other. Breaks: no removal in the self-signed store, a removal that takes a directory or that
/// does not judge the entry a regular file, or a looser match of the name.
#[test]
fn a_start_removes_the_lock_files_that_a_stop_left() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    commit(&store, 1, &key, A);
    drop(store);
    let dir = store_of(root.path());
    for gone in ["lock.12-0.new", "lock.7-3.new"] {
        std::fs::write(dir.join(gone), "").unwrap();
    }
    std::fs::create_dir(dir.join("lock.13-0.new")).unwrap();
    let kept = ["lock.fresh", "lock.new", "lock.x.new"];
    for name in kept {
        std::fs::write(dir.join(name), "").unwrap();
    }
    let other = root.path().join("pki").join("transfer-client");
    std::fs::create_dir(&other).unwrap();
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o700)).unwrap();
    for name in ["lock.14-0.new", "lock.new", "lock.x.new"] {
        std::fs::write(other.join(name), "").unwrap();
    }
    let (_store, opened) = Store::open(root.path()).unwrap();
    assert_eq!(opened.serving.unwrap().serial, serial(A));
    let left: Vec<String> = names(&dir)
        .into_iter()
        .filter(|name| name.starts_with("lock."))
        .collect();
    assert_eq!(
        left,
        ["lock.13-0.new", "lock.fresh", "lock.new", "lock.x.new"]
    );
    let not_ours = "is not a name of the store";
    assert_eq!(
        opened.left,
        [
            (String::from("lock.13-0.new"), not_ours),
            (String::from("lock.fresh"), not_ours),
            (String::from("lock.new"), not_ours),
            (String::from("lock.x.new"), not_ours),
        ]
    );
    assert_eq!(names(&other), ["lock.14-0.new", "lock.new", "lock.x.new"]);
    // The start of the store of the client identity makes its `lock`, removes its own lock file
    // of the stop, and leaves the names that no make gives.
    let (_client, opened) =
        Store::open_kind(Kind::TransferClient, root.path(), LOCK_BOUND).unwrap();
    assert!(opened.serving.is_none());
    assert_eq!(names(&other), ["lock", "lock.new", "lock.x.new"]);
    assert_eq!(
        opened.left,
        [
            (String::from("lock.new"), not_ours),
            (String::from("lock.x.new"), not_ours),
        ]
    );
}
