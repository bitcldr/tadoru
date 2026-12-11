//! A backup that fails at the copy of a database: the archive at its output path stays as it was.

use super::tests::a_server;
use super::*;

/// A backup whose copy of the state file is refused, because another connection holds the file in
/// exclusive locking mode, fails with the path of the file. The archive already at the
/// output path is byte for byte as before, and no half-written archive stands beside it. Once the
/// holder closes, a backup to the same path works. Break: write the archive at its final name
/// before the copies, and the old archive is gone.
#[test]
fn a_backup_that_fails_at_a_copy_keeps_the_old_archive() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let before = std::fs::read(&archive).unwrap();

    let holder =
        rusqlite::Connection::open(what.state_root.join(crate::state_file::STATE_FILE)).unwrap();
    holder
        .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN IMMEDIATE; COMMIT;")
        .unwrap();
    // On a thread, so a copy that never answers fails the test at its limit rather than hangs.
    let (done, written) = std::sync::mpsc::channel();
    let (from, to) = (what.clone(), archive.clone());
    std::thread::spawn(move || {
        let _ = done.send(write(&from, &to).map(|_| ()));
    });
    let refused = written
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the backup answers")
        .unwrap_err()
        .to_string();
    assert!(refused.contains("locked"), "{refused}");
    assert!(refused.contains(crate::state_file::STATE_FILE), "{refused}");
    assert_eq!(std::fs::read(&archive).unwrap(), before, "the old archive");
    let beside: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".partial-"))
        .collect();
    assert!(beside.is_empty(), "{beside:?}");

    drop(holder);
    write(&what, &archive).unwrap();
    stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
}
