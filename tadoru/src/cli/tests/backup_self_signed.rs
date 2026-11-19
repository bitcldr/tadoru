//! `tadoru backup` says in its report why it waits for the store of the certificate that the node
//! makes, and which name of that store in another case it leaves out (task 16a of
//! `11-console-parity/07-web-service.md`, review BL-P-006). No subscriber of the log runs before a
//! start, so the report is the one place an operator reads it.

use std::sync::mpsc;
use std::time::Duration;

use super::*;

/// How long a test waits for another thread at most, so a test that fails cannot hang.
const AT_MOST: Duration = Duration::from_secs(10);

/// A store of the certificate that the node makes, by hand, with its lock, and the file of a
/// passphrase. The answer is the lock and the passphrase file.
fn a_store(dir: &Path, roots: &Roots) -> (PathBuf, PathBuf) {
    let store = roots.state.path.join("pki/self-signed");
    std::fs::create_dir_all(store.join("0a01")).unwrap();
    std::fs::write(store.join("0a01/key.pem"), "key").unwrap();
    std::fs::write(store.join("0a01/chain.pem"), "chain").unwrap();
    std::fs::write(store.join("current"), "0a01\n").unwrap();
    std::fs::write(store.join("lock"), "").unwrap();
    let passphrase = dir.join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
    (store.join("lock"), passphrase)
}

/// What a report sends, chunk by chunk, so a test reads it while the command runs.
struct Told(mpsc::Sender<Vec<u8>>);

impl std::io::Write for Told {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let _ = self.0.send(bytes.to_vec());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// While a change holds the lock of the store, the report says that the backup waits and for
/// which file, before the backup writes anything. The backup ends once the change lets go. Break:
/// no word of the wait in the report.
#[test]
fn a_backup_that_waits_for_a_change_of_the_certificate_says_so() {
    let (dir, roots) = adopted();
    let (lock, passphrase) = a_store(dir.path(), &roots);
    let change = std::fs::File::open(&lock).unwrap();
    rustix::fs::flock(&change, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let archive = dir.path().join("archive.tar.gz");
    let (sent, chunks) = mpsc::channel();
    let (finished, result) = mpsc::channel();
    let backup = {
        let (roots, archive) = (roots.clone(), archive.clone());
        std::thread::spawn(move || {
            let backed = backup_reporting(
                &roots,
                Some(archive),
                false,
                Some(&passphrase),
                "0.1.0",
                &mut Told(sent),
            );
            finished.send(backed).unwrap();
        })
    };
    let line = format!(
        "a change of the certificate that the node makes holds {}. The backup waits for it to \
         finish",
        lock.display()
    );
    let mut said = String::new();
    while !said.contains(&line) {
        let chunk = chunks.recv_timeout(AT_MOST).expect("the report says why");
        said.push_str(&String::from_utf8(chunk).unwrap());
    }
    assert!(!archive.exists(), "the backup waits for the change");
    drop(change);
    result
        .recv_timeout(AT_MOST)
        .expect("the backup ends")
        .unwrap();
    backup.join().unwrap();
    said.extend(
        chunks
            .try_iter()
            .map(|chunk| String::from_utf8(chunk).unwrap()),
    );
    assert!(said.contains("wrote "), "{said}");
    assert_eq!(said.matches(&line).count(), 1, "{said}");
}

/// A directory in `pki/` that spells the store in another case, and is not the store, is left out,
/// and the report says so with its path. Where the volume ignores case it is the store, and no such
/// line comes. Break: no line in the report.
#[test]
fn a_backup_says_which_name_of_the_store_in_another_case_it_leaves_out() {
    let (dir, roots) = adopted();
    let (lock, passphrase) = a_store(dir.path(), &roots);
    let alias = roots.state.path.join("pki/Self-Signed");
    std::fs::create_dir_all(&alias).unwrap();
    std::fs::write(alias.join("x"), "beside").unwrap();
    let same = {
        use std::os::unix::fs::MetadataExt as _;
        let store = lock.parent().unwrap();
        let (a, b) = (
            std::fs::metadata(&alias).unwrap(),
            std::fs::metadata(store).unwrap(),
        );
        (a.dev(), a.ino()) == (b.dev(), b.ino())
    };
    let mut report = Vec::new();
    backup_reporting(
        &roots,
        Some(dir.path().join("archive.tar.gz")),
        false,
        Some(&passphrase),
        "0.1.0",
        &mut report,
    )
    .unwrap();
    let said = String::from_utf8(report).unwrap();
    let line = format!(
        "{} has the name of the store of the certificate that the node makes, pki/self-signed, in \
         another case, and is not that store. The archive does not carry it",
        alias.display()
    );
    assert_eq!(said.contains(&line), !same, "{said}");
}
