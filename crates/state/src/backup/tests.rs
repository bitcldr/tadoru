#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::Vouch;

/// [`put_in_place`] over the state root at `state_root`, pinned now, made where it is not
/// there yet, as the roots of a restore are made before its claim.
pub(super) fn placed(staged: &Staged, state_root: &Path) -> Result<Vec<PathBuf>, StoreError> {
    std::fs::create_dir_all(state_root).unwrap();
    put_in_place(staged, &PinnedRoot::open(state_root)?)
}

/// What a backup beside a running server carries of [`a_server`]: its running revision 1, with
/// the file that its record names.
pub(super) fn the_running_revision() -> Carry {
    Carry::These(vec![Wanted {
        revision: Revision::new(1),
        files: vec![PathBuf::from("server.toml")],
    }])
}

/// A state root with a database, a generation and a secret in it.
///
/// No config root: an archive carries the generation, which is what the server runs,
/// and a restore writes the config root from it.
pub(super) fn a_server() -> (tempfile::TempDir, What) {
    let dir = tempfile::tempdir().unwrap();
    let state_root = dir.path().join("state");
    // A real database, with a row in it, made first as a first start makes it.
    let store = crate::state_file::testing::control(&state_root).unwrap();
    drop(store);
    std::fs::create_dir_all(state_root.join("generations/1")).unwrap();
    std::fs::create_dir_all(state_root.join("secrets/tsig")).unwrap();

    std::fs::write(
        state_root.join("generations/1/server.toml"),
        "max_retries = 4\n",
    )
    .unwrap();
    std::fs::write(state_root.join("generations/current"), "1").unwrap();
    std::fs::write(state_root.join("secrets/tsig/key"), "a signing key").unwrap();

    // The lock of the prune, which the server makes at its start.
    crate::prune_lock::PruneLock::make(&state_root).unwrap();

    let what = What {
        carry: Carry::Everything,
        state_root,
        telemetry: false,
        passphrase: Some(tadoru_core::Secret::new(PASSPHRASE)),
        revision: Revision::new(1),
        version: String::from("0.1.0"),
        witness: false,
    };
    (dir, what)
}

/// [`a_server`] that asks for the query log, with the file of the query log of an older build
/// in its state root, as an upgrade leaves it: plain bytes, since no build opens that file. Each
/// test builds the tree of the log of segments that it needs.
pub(super) fn a_server_with_telemetry() -> (tempfile::TempDir, What) {
    let (dir, mut what) = a_server();
    std::fs::write(
        what.state_root.join(::query_log::FILE),
        b"the query log of an older build",
    )
    .unwrap();
    what.telemetry = true;
    (dir, what)
}

/// [`a_server`] with a database that a restore puts in place, the file and its side files, and its
/// path: `secrets/tsig/keys.sqlite`, sealed in the archive, with one row. The file of the old query
/// log is no longer one: no archive carries it.
pub(super) fn a_server_with_a_database() -> (tempfile::TempDir, What, PathBuf) {
    let (dir, what) = a_server();
    let database = what.state_root.join("secrets/tsig/keys.sqlite");
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute_batch("CREATE TABLE keys (name TEXT); INSERT INTO keys VALUES ('a key');")
        .unwrap();
    drop(connection);
    (dir, what, database)
}

/// Run `plant` with the path of the database of [`a_server_with_a_database`] in the state root
/// `state_root` right before the restore puts that database in place, after the sweep of
/// `secrets/`, so what it plants beside the database meets the put alone. The hook goes with the
/// guard.
pub(super) fn planted_at_the_put(
    state_root: &Path,
    mut plant: impl FnMut(&Path) + 'static,
) -> impl Drop {
    struct Unhooked;
    impl Drop for Unhooked {
        fn drop(&mut self) {
            hooks::WRITING.with(|hook| *hook.borrow_mut() = None);
        }
    }
    let database = state_root.join("secrets/tsig/keys.sqlite");
    hooks::WRITING.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |relative: &Path| {
            if relative == Path::new("secrets/tsig/keys.sqlite") {
                plant(&database);
            }
        }));
    });
    Unhooked
}

/// The rows of the table `keys` of the database at `path`.
pub(super) fn keys_in(path: &Path) -> i64 {
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row("SELECT count(*) FROM keys", [], |row| row.get(0))
        .unwrap()
}

/// A generation on disk that is not what was recorded is left out of the archive.
///
/// The record says what whole means. Pruning deletes a directory file by file, so a
/// reader can find the same subset twice and take it for the whole generation, and an
/// archive carrying that is one a restore refuses. Found by review, twice: the check
/// was missing, and then it compared two reads of the directory instead of the record.
#[test]
fn a_generation_that_is_not_what_was_recorded_is_not_carried() {
    let (dir, what) = a_server();
    let directory = what.state_root.join("generations/1");
    std::fs::write(directory.join("node.toml"), "listen = []\n").unwrap();
    let whole = Wanted {
        revision: Revision::new(1),
        files: vec![PathBuf::from("node.toml"), PathBuf::from("server.toml")],
    };
    let staging = dir.path().join("staging");

    let copied = carry_generation(&whole, &what.state_root, &staging)
        .unwrap()
        .expect("the directory holds what the record names");
    assert_eq!(copied.len(), 2);

    // Pruning, part way through the directory.
    std::fs::remove_file(directory.join("node.toml")).unwrap();
    assert!(
        carry_generation(&whole, &what.state_root, &staging)
            .unwrap()
            .is_none(),
        "a generation missing a recorded file was carried, so the archive would hold \
             half of it and a restore would refuse the archive"
    );

    // A file the record does not name is a difference as well. A restore refuses a
    // generation that grew a file, so carrying one is carrying a refusal.
    std::fs::write(directory.join("node.toml"), "listen = []\n").unwrap();
    std::fs::write(directory.join("later.toml"), "# later\n").unwrap();
    assert!(
        carry_generation(&whole, &what.state_root, &staging)
            .unwrap()
            .is_none()
    );

    std::fs::remove_dir_all(&directory).unwrap();
    assert!(
        carry_generation(&whole, &what.state_root, &staging)
            .unwrap()
            .is_none(),
        "a directory that is gone was carried"
    );
}

/// The archive says which revisions it holds, and the caller reads that rather than
/// the list it asked for.
///
/// A revision can go away between the caller checking it and the copy reaching it,
/// and the count an operator reads has to be about the archive. Found by review.
#[test]
fn a_revision_that_is_gone_is_not_reported_as_carried() {
    let (dir, mut what) = a_server();
    what.carry = Carry::These(vec![
        Wanted {
            revision: Revision::new(1),
            files: vec![PathBuf::from("server.toml")],
        },
        Wanted {
            revision: Revision::new(7),
            files: vec![PathBuf::from("server.toml")],
        },
    ]);
    let archive = dir.path().join("backup.tar.gz");

    let backed = write(&what, &archive).unwrap();

    assert_eq!(
        backed.carried,
        Some(vec![Revision::new(1)]),
        "it reported a revision the archive does not hold"
    );
    assert!(
        backed
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path == Path::new("generations/1/server.toml")),
        "revision 1 is not in the archive"
    );
    assert!(
        !backed
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path.starts_with("generations/7")),
        "it carried a revision that is not on disk"
    );
}

/// A backup and a restore put back what was there.
#[test]
fn a_round_trip_restores_what_was_backed_up() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();

    assert_eq!(backed.manifest.revision, 1);
    assert!(archive.exists());
    // The manifest names the files, with a checksum each.
    let names: Vec<String> = backed
        .manifest
        .entries
        .iter()
        .map(|entry| entry.path.display().to_string())
        .collect();
    assert!(
        names.iter().any(|name| name == "parts/control.sqlite"),
        "{names:?}"
    );
    assert!(
        names.iter().any(|name| name == "generations/current"),
        "{names:?}"
    );
    assert!(
        names.iter().any(|name| name == "generations/1/server.toml"),
        "{names:?}"
    );
    assert!(
        backed
            .manifest
            .entries
            .iter()
            .all(|entry| !entry.blake3.is_empty())
    );
    // The query log is left out unless it is asked for.
    assert!(
        !names.iter().any(|name| name.contains("telemetry")),
        "{names:?}"
    );

    // Now wipe the state root and restore.
    std::fs::remove_dir_all(&what.state_root).unwrap();
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    assert!(staged.sealed.is_empty(), "the secret could not be opened");
    let written = placed(&staged, &what.state_root).unwrap();
    // The parts go into the build of the state file, so the files in place are the rest.
    let files = backed
        .manifest
        .entries
        .iter()
        .filter(|entry| !entry.path.starts_with("parts"))
        .count();
    assert_eq!(written.len(), files);

    assert_eq!(
        std::fs::read_to_string(what.state_root.join("generations/1/server.toml")).unwrap(),
        "max_retries = 4\n"
    );
    assert_eq!(
        std::fs::read_to_string(what.state_root.join("generations/current")).unwrap(),
        "1"
    );
    // The secret is back as itself, not as ciphertext.
    assert_eq!(
        std::fs::read_to_string(what.state_root.join("secrets/tsig/key")).unwrap(),
        "a signing key"
    );
    // And the ledger of the archive opens, which a file copy of a live one does not promise.
    let ledger = staged.ledger().expect("the archive carries the ledger");
    let opened = tempfile::tempdir().unwrap();
    drop(crate::ControlStore::open_copy(&ledger, opened.path()).unwrap());
}

/// The secret in the archive is encrypted, so an archive that travels does not
/// carry keys in the clear.
#[test]
fn the_secret_is_not_in_the_archive_in_the_clear() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();

    // The unpacked file, not the compressed stream: compression alone would hide
    // the plaintext and prove nothing. Found by review.
    let unpacked = tempfile::tempdir().unwrap();
    let file = std::fs::File::open(&archive).unwrap();
    tar::Archive::new(flate2::read::GzDecoder::new(file))
        .unpack(unpacked.path())
        .unwrap();
    let sealed = std::fs::read(unpacked.path().join("state/secrets/tsig/key")).unwrap();
    assert!(
        !String::from_utf8_lossy(&sealed).contains("a signing key"),
        "the key is in the archive in the clear"
    );
}

/// Without the passphrase, the configuration is restored and the secrets are
/// not, and the answer says which.
#[test]
fn without_the_passphrase_the_secrets_are_skipped() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    std::fs::remove_dir_all(&what.state_root).unwrap();

    let staged = stage(&archive, "0.1.0", None).unwrap();
    // The key, and the copy of the accounts, which goes with the passphrase.
    assert_eq!(
        staged.sealed,
        [accounts_entry(), PathBuf::from("secrets/tsig/key")],
        "{:?}",
        staged.sealed
    );
    placed(&staged, &what.state_root).unwrap();

    assert!(what.state_root.join("generations/1/server.toml").exists());
    assert!(
        !what.state_root.join("secrets/tsig/key").exists(),
        "a secret was written back as ciphertext"
    );
}

/// A wrong passphrase is refused, and nothing is put in place.
#[test]
fn a_wrong_passphrase_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();

    let error = stage(
        &archive,
        "0.1.0",
        Some(&tadoru_core::Secret::new("not the passphrase")),
    )
    .expect_err("that passphrase does not open it");
    assert!(error.to_string().contains("passphrase"), "{error}");
}

/// A damaged archive is refused, naming the file, and nothing is activated.
#[test]
fn a_damaged_archive_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();

    // Rewrite the manifest with a checksum that is not the file's.
    let mut manifest = backed.manifest.clone();
    manifest.entries[0].blake3 = String::from("00");
    let broken = dir.path().join("broken.tar.gz");
    rewrite_with(&archive, &broken, &manifest);

    let error = stage(&broken, "0.1.0", what.passphrase.as_ref())
        .expect_err("that archive does not match its manifest");
    let name = manifest.entries[0].path.display().to_string();
    assert!(error.to_string().contains(&name), "{error}");
}

/// An archive unpacks to no more than its manifest says it holds.
///
/// Compressed bytes say nothing about how many come out. Without a bound, an archive of a
/// kilobyte fills the staging directory before one checksum is read. Found by review.
#[test]
fn an_archive_does_not_unpack_past_what_its_manifest_says() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();

    // The same archive, with a manifest that understates every file. The content is the
    // real content, so the bound is what stops the unpacking rather than a checksum.
    let mut manifest = backed.manifest.clone();
    for entry in &mut manifest.entries {
        entry.bytes = 1;
    }
    let small = dir.path().join("understated.tar.gz");
    rewrite_with(&archive, &small, &manifest);

    let error = stage(&small, "0.1.0", what.passphrase.as_ref())
        .expect_err("that archive holds more than it says");
    assert!(error.to_string().contains("unpack"), "{error}");

    // And the honest manifest still stages, so the bound is not one a real backup meets.
    stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
}

/// A backup from a newer server is refused, naming both versions.
#[test]
fn a_newer_archive_is_refused() {
    let (dir, mut what) = a_server();
    what.version = String::from("0.2.0");
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();

    let error = stage(&archive, "0.1.0", what.passphrase.as_ref()).expect_err("that is newer");
    assert!(error.to_string().contains("0.2.0"), "{error}");
    assert!(error.to_string().contains("0.1.0"), "{error}");

    // The same version is fine, and so is an older one.
    what.version = String::from("0.1.0");
    write(&what, &archive).unwrap();
    stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    stage(&archive, "0.2.0", what.passphrase.as_ref()).unwrap();
}

/// A state root with secrets and no passphrase is refused, rather than written
/// into an archive in the clear.
#[test]
fn secrets_without_a_passphrase_are_refused() {
    let (dir, mut what) = a_server();
    what.passphrase = None;
    let archive = dir.path().join("backup.tar.gz");

    let error = write(&what, &archive).expect_err("that would write keys in the clear");
    assert!(error.to_string().contains("passphrase"), "{error}");
}

/// The query log is included when it is asked for: the tree, and never `telemetry.sqlite` of an
/// older build beside it.
#[test]
fn the_query_log_is_included_on_request() {
    let (dir, what) = a_server_with_telemetry();
    super::tree_tests::a_tree(&what.state_root);
    assert!(what.state_root.join(::query_log::FILE).exists());

    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    let paths: Vec<String> = backed
        .manifest
        .entries
        .iter()
        .map(|entry| entry.path.display().to_string())
        .collect();
    assert!(
        paths
            .iter()
            .any(|path| path.starts_with(::query_log::backup::TREE)),
        "the query log was left out when it was asked for: {paths:?}"
    );
    assert!(
        !paths.iter().any(|path| path.starts_with(::query_log::FILE)),
        "{paths:?}"
    );
}

fn in_bytes(bytes: &[u8], marker: &[u8]) -> bool {
    bytes.windows(marker.len()).any(|window| window == marker)
}

/// The passphrase of [`a_server`].
pub(super) const PASSPHRASE: &str = "a long enough passphrase";

/// The MAC entry of `text`, the bytes of `manifest`, signed with [`PASSPHRASE`] as a backup
/// signs it, where the manifest names keys: the crafted archive of a test that knows the
/// passphrase, so each check after the MAC is still reached.
pub(super) fn signed(
    writing: &mut tar::Builder<impl std::io::Write>,
    manifest: &Manifest,
    text: &[u8],
) {
    let Some(encryption) = manifest.encryption.as_ref() else {
        return;
    };
    let Some(keys) = encryption.keys.as_ref() else {
        return;
    };
    let passphrase = tadoru_core::Secret::new(PASSPHRASE);
    let mac = mac::Sealing::of(&passphrase, encryption, keys)
        .unwrap()
        .sign(text)
        .unwrap();
    let mut header = tar::Header::new_gnu();
    header.set_size(mac.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    writing
        .append_data(&mut header, MANIFEST_MAC, mac.as_bytes())
        .unwrap();
}

/// Write an archive again with a manifest of our own, for the damage test.
pub(super) fn rewrite_with(from: &Path, to: &Path, manifest: &Manifest) {
    rewrite(from, to, manifest, &[]);
}

/// The same, with named files inside the archive replaced by other files.
///
/// `swap` is a list of (name inside the archive, name to take the content from),
/// which is how a test moves a ciphertext to another name.
fn rewrite(from: &Path, to: &Path, manifest: &Manifest, swap: &[(PathBuf, PathBuf)]) {
    let staged = tempfile::tempdir().unwrap();
    let file = std::fs::File::open(from).unwrap();
    tar::Archive::new(flate2::read::GzDecoder::new(file))
        .unpack(staged.path())
        .unwrap();

    let out = std::fs::File::create(to).unwrap();
    let mut writing = tar::Builder::new(flate2::write::GzEncoder::new(
        out,
        flate2::Compression::default(),
    ));
    let text = serde_json::to_vec_pretty(manifest).unwrap();
    let mut header = tar::Header::new_gnu();
    header.set_size(text.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    writing
        .append_data(&mut header, MANIFEST, &text[..])
        .unwrap();
    signed(&mut writing, manifest, &text);

    // Whatever the original archive held, under the names it held them under. The
    // manifest is the only thing a crafted archive changes, unless a swap says
    // otherwise.
    let mut held = Vec::new();
    for (relative, full) in walk(staged.path(), staged.path()).unwrap() {
        if relative == Path::new(MANIFEST) || relative == Path::new(MANIFEST_MAC) {
            continue;
        }
        let content = swap
            .iter()
            .find(|(name, _)| *name == relative)
            .map_or_else(|| full.clone(), |(_, from)| staged.path().join(from));
        writing.append_path_with_name(&content, &relative).unwrap();
        held.push(relative);
    }
    // A swap of a name that the archive does not hold adds the file under that name.
    for (name, from) in swap {
        if !held.contains(name) && !name.components().any(|part| part.as_os_str() == ".") {
            writing
                .append_path_with_name(staged.path().join(from), name)
                .unwrap();
        }
    }
    writing
        .into_inner()
        .and_then(flate2::write::GzEncoder::finish)
        .unwrap();
}

/// A manifest path that points outside the roots is refused, and nothing is
/// written. A manifest is a file somebody can write, and this is the only thing
/// between it and the filesystem.
#[test]
fn a_path_that_escapes_the_roots_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();

    for escape in ["../escaped", "/etc/escaped", "a/../../escaped"] {
        let mut manifest = backed.manifest.clone();
        manifest.entries[0].path = PathBuf::from(escape);
        let crafted = dir.path().join("crafted.tar.gz");
        rewrite_with(&archive, &crafted, &manifest);

        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref())
            .expect_err("that path is not inside the roots");
        assert!(
            error.to_string().contains("inside the roots"),
            "{escape}: {error}"
        );
    }
}

/// A manifest naming one path twice is refused, because what it holds then
/// depends on the order it is read in.
#[test]
fn a_path_named_twice_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();

    let mut manifest = backed.manifest.clone();
    let first = manifest.entries[0].clone();
    manifest.entries.push(first);
    let crafted = dir.path().join("crafted.tar.gz");
    rewrite_with(&archive, &crafted, &manifest);

    let error = stage(&crafted, "0.1.0", what.passphrase.as_ref())
        .expect_err("that manifest names a path twice");
    assert!(error.to_string().contains("twice"), "{error}");
}

/// A path that names `.` is refused, so no other spelling of a name passes the reserved names,
/// the check of the duplicates or of the secrets. A secret spelled with a `.` and marked plain
/// would be restored with the mode of a plain file. The control: the same entries with no `.`
/// stage.
#[test]
fn a_path_that_names_a_dot_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    for (spelled, plain, twice) in [
        ("./parts/control.sqlite", "parts/control.sqlite", true),
        ("./secrets/tsig/key", "secrets/tsig/key", false),
        ("./generations/current", "generations/current", true),
        ("secrets/./tsig/key", "secrets/tsig/key", false),
        ("generations//current", "generations/current", true),
        ("generations/current/", "generations/current", true),
    ] {
        let mut manifest = backed.manifest.clone();
        let plain = Path::new(plain);
        let at = manifest
            .entries
            .iter()
            .position(|entry| entry.path == plain)
            .unwrap();
        let mut planted = manifest.entries[at].clone();
        planted.path = PathBuf::from(spelled);
        if spelled.contains("secrets") {
            planted.encrypted = false;
        }
        match twice {
            true => manifest.entries.push(planted),
            false => manifest.entries[at] = planted,
        }
        let crafted = dir.path().join("crafted.tar.gz");
        rewrite_with(&archive, &crafted, &manifest);
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref())
            .expect_err("a path that names a dot");
        assert!(
            error.to_string().contains("names `.`"),
            "{spelled}: {error}"
        );
    }
    stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
}

/// No archive unpacks a file of the serial witness of an older build, which kept it apart, at any
/// of its names or spellings, so a restore never puts such a file in place. The control: the
/// archive as written, with the copy of the part at `parts/serials.sqlite`, stages, and the state
/// file of the node keeps its octets.
#[test]
fn no_archive_unpacks_the_serial_witness_of_the_node() {
    let (dir, mut what) = a_server();
    what.witness = true;
    crate::state_file::testing::witness(&what.state_root).unwrap();
    let witness = what.state_root.join(sqlite_base::part::FILE);
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    let before = std::fs::read(&witness).unwrap();
    let control = ledger_entry();
    let carried = backed
        .manifest
        .entries
        .iter()
        .find(|entry| entry.path == control)
        .unwrap()
        .clone();
    let staged_with = |name: &str| {
        let mut manifest = backed.manifest.clone();
        let mut planted = carried.clone();
        planted.path = PathBuf::from(name);
        manifest.entries.push(planted);
        let crafted = dir.path().join("crafted.tar.gz");
        let added = [(inside(Path::new(name)), inside(&control))];
        rewrite(&archive, &crafted, &manifest, &added);
        stage(&crafted, "0.1.0", what.passphrase.as_ref())
    };
    let own = crate::older_build::SERIALS;
    let names = [
        own.to_owned(),
        format!("./{own}"),
        own.to_uppercase(),
        format!("Serials{}-wal", own.trim_start_matches("serials")),
        format!("{own}-wal/x"),
        format!("{own}.damaged.3/x"),
        format!("{own}-wal"),
        format!("{own}-shm"),
        format!("{own}.new"),
        format!("{own}.aside"),
        format!("{own}.damaged"),
        format!("{own}.damaged.2"),
    ];
    for name in names.iter().map(String::as_str) {
        let error = staged_with(name).expect_err("the witness of the node");
        let said = match name.starts_with("./") {
            true => "names `.`",
            false => "serial witness",
        };
        assert!(error.to_string().contains(said), "{name}: {error}");
    }
    let manifest = stage(&archive, "0.1.0", what.passphrase.as_ref())
        .unwrap()
        .manifest;
    assert!(
        manifest
            .entries
            .iter()
            .any(|entry| entry.path == Path::new("parts/serials.sqlite"))
    );
    assert_eq!(std::fs::read(&witness).unwrap(), before);
}

/// No archive unpacks the file of the zone clock, at any of its names or spellings, so a
/// restore never puts a file in its place. The control: a backup of a node
/// whose state root holds the file carries none of it, and its archive stages, and the file
/// of the node keeps its octets.
#[test]
fn no_archive_unpacks_the_file_of_the_zone_clock() {
    let (dir, what) = a_server();
    let clock = what.state_root.join(ZONE_CLOCK_FILE);
    std::fs::write(&clock, "version = 1\n").unwrap();
    std::fs::write(what.state_root.join("aging.clock.damaged"), "kept\n").unwrap();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    assert!(
        backed
            .manifest
            .entries
            .iter()
            .all(|entry| !entry.path.to_string_lossy().contains("aging")),
        "a backup carries no file of the zone clock"
    );
    stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let control = ledger_entry();
    let carried = backed
        .manifest
        .entries
        .iter()
        .find(|entry| entry.path == control)
        .unwrap()
        .clone();
    let staged_with = |name: &str| {
        let mut manifest = backed.manifest.clone();
        let mut planted = carried.clone();
        planted.path = PathBuf::from(name);
        manifest.entries.push(planted);
        let crafted = dir.path().join("crafted.tar.gz");
        let added = [(inside(Path::new(name)), inside(&control))];
        rewrite(&archive, &crafted, &manifest, &added);
        stage(&crafted, "0.1.0", what.passphrase.as_ref())
    };
    for name in [
        "aging.clock",
        "AGING.CLOCK",
        "Aging.Clock",
        "aging.clock.new",
        "aging.clock.damaged",
        "Aging.Clock.Damaged",
        "aging.clock.damaged/x",
        "aging.clocks",
    ] {
        let error = staged_with(name).expect_err("the file of the zone clock");
        assert!(
            error.to_string().contains("file of the zone clock"),
            "{name}: {error}"
        );
    }
    assert_eq!(std::fs::read(&clock).unwrap(), b"version = 1\n");
}

/// The checks of a path compare one identity, folded to lowercase, since a volume that ignores
/// case takes two spellings as one file: a name that a backup writes at the root in another
/// case is refused, and so are two entries that differ in case alone. The control: the archive
/// as it was written stages, an entry whose name differs in more than case stages, and a path
/// below the root keeps its case.
#[test]
fn a_path_is_checked_by_one_identity_whatever_its_case() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    let entry_of = |name: &str| {
        backed
            .manifest
            .entries
            .iter()
            .find(|entry| entry.path == Path::new(name))
            .unwrap()
            .clone()
    };
    let staged_with = |planted: Entry, swap: (&str, &str)| {
        let mut manifest = backed.manifest.clone();
        manifest.entries.push(planted);
        let crafted = dir.path().join("crafted.tar.gz");
        let added = [(inside(Path::new(swap.0)), inside(Path::new(swap.1)))];
        rewrite(&archive, &crafted, &manifest, &added);
        stage(&crafted, "0.1.0", what.passphrase.as_ref())
    };
    let upper = format!("PARTS/{}", crate::state_file::LEDGER_ENTRY_NAME);
    let lower = ledger_entry().display().to_string();
    for (name, from, said) in [
        (upper.as_str(), lower.as_str(), "in another case"),
        (
            "Generations/1/server.toml",
            "generations/1/server.toml",
            "in another case",
        ),
        ("SECRETS/tsig/key", "secrets/tsig/key", "in another case"),
        (
            "generations/1/SERVER.TOML",
            "generations/1/server.toml",
            "name one file in two cases",
        ),
    ] {
        let mut planted = entry_of(from);
        planted.path = PathBuf::from(name);
        let error = staged_with(planted, (name, from)).expect_err(name);
        assert!(error.to_string().contains(said), "{name}: {error}");
    }
    stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let mut planted = entry_of("generations/1/server.toml");
    planted.path = PathBuf::from("generations/1/Other.toml");
    staged_with(
        planted,
        ("generations/1/Other.toml", "generations/1/server.toml"),
    )
    .unwrap();
}

/// A first part outside ASCII is refused before any other check: a volume that folds Unicode
/// case and normalization takes `ſerials.sqlite` (long s) as the witness and `auth.locK`
/// (Kelvin sign) as the lock of the accounts, which the ASCII fold misses. The live witness and
/// the lock keep their octets and their inodes. The controls: the archive of ASCII names
/// stages, and so does one with `generations/1/notes-é.md`, a file of the configuration root
/// that a generation can hold. Breaks: the ASCII fold alone stages both aliases, and a refusal
/// of every path outside ASCII refuses the second control.
#[test]
fn a_first_part_outside_ascii_is_refused_before_any_other_check() {
    let (dir, what) = a_server();
    crate::state_file::testing::witness(&what.state_root).unwrap();
    let witness = what.state_root.join(sqlite_base::part::FILE);
    let lock = what.state_root.join(crate::prune_lock::FILE);
    let inode =
        |path: &Path| std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(path).unwrap());
    let (octets, witness_inode, lock_inode) = (
        std::fs::read(&witness).unwrap(),
        inode(&witness),
        inode(&lock),
    );
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    let carried = backed
        .manifest
        .entries
        .iter()
        .find(|entry| entry.path == ledger_entry())
        .unwrap()
        .clone();
    for name in [
        "\u{17f}erials.sqlite",
        "auth.loc\u{212a}",
        "prune.loc\u{212a}",
    ] {
        let mut manifest = backed.manifest.clone();
        let mut planted = carried.clone();
        planted.path = PathBuf::from(name);
        manifest.entries.push(planted);
        let crafted = dir.path().join("crafted.tar.gz");
        let added = [(inside(Path::new(name)), inside(&ledger_entry()))];
        rewrite(&archive, &crafted, &manifest, &added);
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err(name);
        assert!(
            error.to_string().contains("outside ASCII"),
            "{name}: {error}"
        );
    }
    assert_eq!(std::fs::read(&witness).unwrap(), octets);
    assert_eq!((inode(&witness), inode(&lock)), (witness_inode, lock_inode));
    stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();

    let note = "generations/1/notes-\u{e9}.md";
    let mut manifest = backed.manifest.clone();
    let mut planted = backed
        .manifest
        .entries
        .iter()
        .find(|entry| entry.path == Path::new("generations/1/server.toml"))
        .unwrap()
        .clone();
    planted.path = PathBuf::from(note);
    manifest.entries.push(planted);
    let crafted = dir.path().join("noted.tar.gz");
    let added = [(
        inside(Path::new(note)),
        inside(Path::new("generations/1/server.toml")),
    )];
    rewrite(&archive, &crafted, &manifest, &added);
    let staged = stage(&crafted, "0.1.0", what.passphrase.as_ref()).unwrap();
    assert!(
        staged
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path == Path::new(note))
    );
}

/// Two secrets with the same file name are two different secrets in the archive.
/// Staging them under their base name made both of them the last one.
#[test]
fn two_secrets_with_one_name_stay_apart() {
    let (dir, what) = a_server();
    std::fs::create_dir_all(what.state_root.join("secrets/tsig/second")).unwrap();
    std::fs::write(
        what.state_root.join("secrets/tsig/second/key"),
        "the second key",
    )
    .unwrap();

    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    std::fs::remove_dir_all(what.state_root.join("secrets")).unwrap();

    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    placed(&staged, &what.state_root).unwrap();

    assert_eq!(
        std::fs::read_to_string(what.state_root.join("secrets/tsig/key")).unwrap(),
        "a signing key"
    );
    assert_eq!(
        std::fs::read_to_string(what.state_root.join("secrets/tsig/second/key")).unwrap(),
        "the second key"
    );
}

/// A ciphertext moved to another name in the archive does not open, because the
/// path is part of what the cipher checks.
#[test]
fn a_secret_moved_to_another_name_does_not_open() {
    let (dir, what) = a_server();
    std::fs::write(what.state_root.join("secrets/tsig/other"), "another key").unwrap();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();

    // Swap what is **at** the two names, and swap the checksums with them, so the
    // archive still passes its own check. What is left is a ciphertext at a name
    // it was not sealed under, which is what the associated data catches.
    let mut manifest = backed.manifest.clone();
    let mut secrets: Vec<usize> = manifest
        .entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.encrypted && entry.path.starts_with("secrets"))
        .map(|(at, _)| at)
        .collect();
    assert_eq!(secrets.len(), 2);
    let (first, second) = (secrets.remove(0), secrets.remove(0));
    let checksum = manifest.entries[first].blake3.clone();
    manifest.entries[first].blake3 = manifest.entries[second].blake3.clone();
    manifest.entries[second].blake3 = checksum;
    // The sizes too, which a restore checks before the checksums.
    let bytes = manifest.entries[first].bytes;
    manifest.entries[first].bytes = manifest.entries[second].bytes;
    manifest.entries[second].bytes = bytes;

    let inside_first = inside(&manifest.entries[first].path);
    let inside_second = inside(&manifest.entries[second].path);
    let crafted = dir.path().join("crafted.tar.gz");
    rewrite(
        &archive,
        &crafted,
        &manifest,
        &[
            (inside_first.clone(), inside_second.clone()),
            (inside_second, inside_first),
        ],
    );

    let error = stage(&crafted, "0.1.0", what.passphrase.as_ref())
        .expect_err("a moved ciphertext does not open");
    assert!(error.to_string().contains("passphrase"), "{error}");
}

/// A restore replaces rather than merges: a file the archive does not carry goes.
#[test]
fn a_restore_removes_what_the_archive_does_not_carry() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();

    // Something the archive knows nothing about, in a directory a restore owns.
    std::fs::write(
        what.state_root.join("generations/1/blocking.toml"),
        "# later\n",
    )
    .unwrap();

    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    // Said before it is done, as well as done.
    assert!(
        would_remove(&staged, &what.state_root)
            .unwrap()
            .iter()
            .any(|path| path.ends_with(Path::new("generations/1/blocking.toml"))),
        "the preview did not say what would go"
    );
    placed(&staged, &what.state_root).unwrap();

    assert!(
        !what.state_root.join("generations/1/blocking.toml").exists(),
        "a restore left a file the archive does not carry"
    );
    assert!(what.state_root.join("generations/1/server.toml").exists());
}

/// A restore removes the directories that the archive does not carry, the deepest first, as
/// it removes their files: the directory of a generation past the archive goes, and the
/// preview names it. A directory on the way to a carried file stays, and so does the
/// generation of the archive. Review found the directory of a later generation left empty,
/// which kept its number from the revision that records the restore.
#[test]
fn a_restore_removes_the_directories_that_the_archive_does_not_carry() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();

    // A later generation, with a zone in it, and an empty one, as an older sweep left it.
    let later = what.state_root.join("generations/2");
    std::fs::create_dir_all(later.join("zones/example-test")).unwrap();
    std::fs::write(later.join("server.toml"), "max_retries = 6\n").unwrap();
    std::fs::write(later.join("zones/example-test/records.zone"), "; later\n").unwrap();
    std::fs::create_dir_all(what.state_root.join("generations/7")).unwrap();
    std::fs::create_dir_all(what.state_root.join("generations/1/zones")).unwrap();

    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let named = would_remove_directories(&staged, &what.state_root).unwrap();
    let generations = what.state_root.join("generations");
    assert_eq!(
        named,
        [
            generations.join("2/zones/example-test"),
            generations.join("1/zones"),
            generations.join("2/zones"),
            generations.join("2"),
            generations.join("7"),
        ],
        "the deepest first"
    );
    placed(&staged, &what.state_root).unwrap();
    for directory in &named {
        assert!(!directory.exists(), "{} stayed", directory.display());
    }
    assert!(generations.join("1/server.toml").exists());
    assert!(generations.join("current").exists());
    assert!(what.state_root.join("secrets/tsig").is_dir());
}

/// An entry that is neither a file nor a directory, in a directory that the archive does not
/// carry, stops the restore before anything is removed: the preflight names it, and every file
/// that the sweep would remove is still there. One in a directory that stays is left alone, as
/// before. Review found the restore stopped after the sweep.
#[cfg(unix)]
#[test]
fn a_link_in_a_directory_that_goes_stops_the_restore_before_any_removal() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep"), "keep").unwrap();
    let old = what.state_root.join("generations/1/zones/old");
    std::fs::create_dir_all(&old).unwrap();
    std::os::unix::fs::symlink(&outside, old.join("linked")).unwrap();
    let extra = what.state_root.join("generations/1/blocking.toml");
    std::fs::write(&extra, "# later\n").unwrap();

    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    assert_eq!(
        sweep_blockers(&staged, &PinnedRoot::open(&what.state_root).unwrap()).unwrap(),
        [old.join("linked")]
    );
    let error = placed(&staged, &what.state_root).expect_err("a link in the way");
    assert!(error.to_string().contains("zones/old/linked"), "{error}");
    assert!(extra.exists(), "a file went before the refusal");
    assert!(outside.join("keep").exists());

    // A link in a directory that stays is left alone, and the restore goes on.
    std::fs::remove_file(old.join("linked")).unwrap();
    std::os::unix::fs::symlink(&outside, what.state_root.join("generations/1/linked")).unwrap();
    assert!(
        sweep_blockers(&staged, &PinnedRoot::open(&what.state_root).unwrap())
            .unwrap()
            .is_empty()
    );
    placed(&staged, &what.state_root).unwrap();
    assert!(!extra.exists() && !old.exists());
    assert!(outside.join("keep").exists());
}

/// The sweep removes relative to the directories it opened: a directory swapped for a link
/// after its own handle is open and listed loses its files from the directory that was opened,
/// and nothing of the link's target goes. Review found the removal by path, which went through
/// such a link, and then a test that swapped before the open.
#[cfg(unix)]
#[test]
fn a_directory_swapped_for_a_link_after_its_listing_is_swept_where_it_was_opened() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let later = what.state_root.join("generations/2");
    std::fs::create_dir_all(&later).unwrap();
    std::fs::write(later.join("server.toml"), "max_retries = 6\n").unwrap();
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("server.toml"), "not the state root's\n").unwrap();
    let aside = dir.path().join("aside");
    let (moved, swapped, target) = (aside.clone(), later.clone(), outside.clone());
    hooks::LISTED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |relative: &Path| {
            if relative == Path::new("generations/2") && swapped.is_dir() {
                std::fs::rename(&swapped, &moved).unwrap();
                std::os::unix::fs::symlink(&target, &swapped).unwrap();
            }
        }));
    });

    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let _ = placed(&staged, &what.state_root);
    hooks::LISTED.with(|hook| *hook.borrow_mut() = None);
    assert!(
        !aside.join("server.toml").exists(),
        "the opened directory kept the file the archive lacks"
    );
    assert!(outside.join("server.toml").exists(), "a file outside went");
}

/// Every file below `directory`, with its bytes, and every directory, with none: what a test
/// compares to say that nothing there changed.
fn tree(directory: &Path) -> std::collections::BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut found = std::collections::BTreeMap::new();
    let mut waiting = vec![directory.to_path_buf()];
    while let Some(next) = waiting.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            let relative = path.strip_prefix(directory).unwrap().to_path_buf();
            if path.symlink_metadata().unwrap().is_dir() {
                found.insert(relative, None);
                waiting.push(path);
            } else {
                found.insert(relative, Some(std::fs::read(&path).unwrap()));
            }
        }
    }
    found
}

/// A state root and a target for a link to take its place: the root holds a file that the
/// archive lacks and a file that the archive holds otherwise, and the target holds files of
/// its own under the same names.
fn a_root_and_a_target() -> (tempfile::TempDir, What, Staged, PathBuf) {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let generation = what.state_root.join("generations/1");
    std::fs::write(generation.join("blocking.toml"), "# later\n").unwrap();
    std::fs::write(generation.join("server.toml"), "max_retries = 9\n").unwrap();
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let target = dir.path().join("target");
    std::fs::create_dir_all(target.join("generations/1")).unwrap();
    std::fs::write(target.join("generations/1/blocking.toml"), "theirs\n").unwrap();
    std::fs::write(target.join("generations/1/server.toml"), "theirs\n").unwrap();
    (dir, what, staged, target)
}

/// A state root swapped for a link after the claim and the mark, before the restore is put in
/// place, changes nothing: neither the root that was opened nor the target of the link. The
/// mark went by the path, so the restore does not sweep a root that the mark may not be in.
#[cfg(unix)]
#[test]
fn a_state_root_swapped_for_a_link_before_the_sweep_changes_nothing() {
    let (dir, what, staged, target) = a_root_and_a_target();
    let pinned = PinnedRoot::open(&what.state_root).unwrap();
    let moved = dir.path().join("moved");
    std::fs::rename(&what.state_root, &moved).unwrap();
    std::os::unix::fs::symlink(&target, &what.state_root).unwrap();
    let (theirs, ours) = (tree(&target), tree(&moved));

    let refused = put_in_place(&staged, &pinned).expect_err("the root moved");
    assert!(
        refused.to_string().contains("no longer the state root"),
        "{refused}"
    );
    assert_eq!(tree(&target), theirs, "the target of the link changed");
    assert_eq!(tree(&moved), ours, "the root that was opened changed");
    assert!(
        PinnedRoot::open(&what.state_root).is_err(),
        "a state root that is a link was opened"
    );
}

/// A state root swapped for a link while the restored files are written takes none of them into
/// the target of the link: each file goes into the root that was opened, through its handle.
/// The restore then stops, because what comes after the files goes by the path.
#[cfg(unix)]
#[test]
fn a_state_root_swapped_for_a_link_during_the_writes_writes_nothing_into_its_target() {
    let (dir, what, staged, target) = a_root_and_a_target();
    let pinned = PinnedRoot::open(&what.state_root).unwrap();
    let moved = dir.path().join("moved");
    let theirs = tree(&target);
    let swap = {
        let (state_root, moved, target) = (what.state_root.clone(), moved.clone(), target.clone());
        move |_: &Path| {
            if !moved.exists() {
                std::fs::rename(&state_root, &moved).unwrap();
                std::os::unix::fs::symlink(&target, &state_root).unwrap();
            }
        }
    };
    hooks::WRITING.with(|hook| *hook.borrow_mut() = Some(Box::new(swap)));
    let refused = put_in_place(&staged, &pinned);
    hooks::WRITING.with(|hook| *hook.borrow_mut() = None);

    let refused = refused.expect_err("the root moved");
    assert!(
        refused.to_string().contains("no longer the state root"),
        "{refused}"
    );
    assert!(moved.exists(), "the root was not swapped");
    assert_eq!(tree(&target), theirs, "the restore wrote into the target");
    assert_eq!(
        std::fs::read_to_string(moved.join("generations/1/server.toml")).unwrap(),
        "max_retries = 4\n",
        "the root that was opened did not get the restored file"
    );
    assert!(moved.join("secrets/tsig/key").exists());
    assert!(
        !moved.join("generations/1/blocking.toml").exists(),
        "the root that was opened was not swept"
    );
}

/// A state root moved away during the writes, with nothing put at its path, is the same refusal
/// as one replaced, and the files are in the directory that was opened.
#[cfg(unix)]
#[test]
fn a_state_root_moved_away_during_the_writes_is_the_same_refusal() {
    let (dir, what, staged, _target) = a_root_and_a_target();
    let pinned = PinnedRoot::open(&what.state_root).unwrap();
    let moved = dir.path().join("moved");
    let away = {
        let (state_root, moved) = (what.state_root.clone(), moved.clone());
        move |_: &Path| {
            if !moved.exists() {
                std::fs::rename(&state_root, &moved).unwrap();
            }
        }
    };
    hooks::WRITING.with(|hook| *hook.borrow_mut() = Some(Box::new(away)));
    let refused = put_in_place(&staged, &pinned);
    hooks::WRITING.with(|hook| *hook.borrow_mut() = None);

    let refused = refused.expect_err("the root moved");
    assert!(
        refused.to_string().contains("no longer the state root"),
        "{refused}"
    );
    assert_eq!(
        std::fs::read_to_string(moved.join("generations/1/server.toml")).unwrap(),
        "max_retries = 4\n"
    );
}

/// A directory on the way to a restored file, swapped for a link while the files are written,
/// stops the restore, and nothing behind the link changes.
#[cfg(unix)]
#[test]
fn a_directory_on_the_way_swapped_for_a_link_stops_the_writes() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, what, staged, _target) = a_root_and_a_target();
    let pinned = PinnedRoot::open(&what.state_root).unwrap();
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("server.toml"), "theirs\n").unwrap();
    let theirs = tree(&outside);
    let mode = std::fs::metadata(&outside).unwrap().permissions().mode();
    let swap = {
        let (generation, aside, outside) = (
            what.state_root.join("generations/1"),
            dir.path().join("aside"),
            outside.clone(),
        );
        move |relative: &Path| {
            if relative.starts_with("generations/1") && !aside.exists() {
                std::fs::rename(&generation, &aside).unwrap();
                std::os::unix::fs::symlink(&outside, &generation).unwrap();
            }
        }
    };
    hooks::WRITING.with(|hook| *hook.borrow_mut() = Some(Box::new(swap)));
    let refused = put_in_place(&staged, &pinned);
    hooks::WRITING.with(|hook| *hook.borrow_mut() = None);

    let refused = refused.expect_err("a link on the way");
    assert!(
        refused
            .to_string()
            .contains("is a link, and a restore does not write through links"),
        "{refused}"
    );
    assert_eq!(tree(&outside), theirs, "the restore wrote behind the link");
    assert_eq!(
        std::fs::metadata(&outside).unwrap().permissions().mode(),
        mode,
        "the restore set the mode of the directory behind the link"
    );
}

/// A link at the name of a restored file, in a directory that stays, stops the restore: the
/// link and what it points at stay as they were.
#[cfg(unix)]
#[test]
fn a_link_at_the_name_of_a_restored_file_stops_the_restore() {
    let (dir, what, staged, _target) = a_root_and_a_target();
    let outside = dir.path().join("outside.toml");
    std::fs::write(&outside, "theirs\n").unwrap();
    let name = what.state_root.join("generations/1/server.toml");
    std::fs::remove_file(&name).unwrap();
    std::os::unix::fs::symlink(&outside, &name).unwrap();

    let refused = placed(&staged, &what.state_root).expect_err("a link at the name");
    assert!(
        refused
            .to_string()
            .contains("is a link, and a restore does not write through links"),
        "{refused}"
    );
    assert!(name.symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "theirs\n");
}

/// A directory on the way that a run before left with a narrow mode, as a stop between its
/// `mkdir` and its mode leaves it, gets the mode of the layout from the next run.
#[cfg(unix)]
#[test]
fn a_directory_left_narrow_by_a_run_before_gets_its_mode() {
    use std::os::unix::fs::PermissionsExt;
    if rustix::process::geteuid().is_root() {
        // Root writes into any directory, and then this case proves nothing.
        return;
    }
    let (_dir, what, staged, _target) = a_root_and_a_target();
    let generation = what.state_root.join("generations/1");
    std::fs::remove_file(generation.join("blocking.toml")).unwrap();
    std::fs::set_permissions(&generation, std::fs::Permissions::from_mode(0o500)).unwrap();

    placed(&staged, &what.state_root).unwrap();
    let mode = std::fs::metadata(&generation).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, RESTORED_DIRECTORY_MODE);
    assert_eq!(
        std::fs::read_to_string(generation.join("server.toml")).unwrap(),
        "max_retries = 4\n"
    );
}

/// The flag of a manifest entry has to agree with the layout: a secret marked as plain, and a
/// plain file marked as sealed, refuse the archive before anything is written. The mode of a
/// restored file follows its path.
#[test]
fn a_manifest_whose_flag_contradicts_the_layout_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    for (name, flag) in [
        ("secrets/tsig/key", false),
        ("generations/1/server.toml", true),
    ] {
        let mut manifest = backed.manifest.clone();
        let entry = manifest
            .entries
            .iter_mut()
            .find(|entry| entry.path == Path::new(name))
            .expect("the entry");
        entry.encrypted = flag;
        let crafted = dir.path().join("crafted.tar.gz");
        rewrite_with(&archive, &crafted, &manifest);
        let refused = stage(&crafted, "0.1.0", what.passphrase.as_ref())
            .expect_err("a flag against the layout");
        assert!(
            refused
                .to_string()
                .contains("by the layout of a state root"),
            "{name}: {refused}"
        );
    }
}

/// Root is refused over a state root of another user, and nobody else is refused here.
#[test]
fn root_is_refused_over_a_state_root_of_another_user() {
    let root = Path::new("/var/lib/tadoru");
    let refused = another_owner(0, 998, root).expect("root over the state root of 998");
    assert!(
        refused.to_string().contains("belongs to user 998")
            && refused.to_string().contains("sudo -u tadoru"),
        "{refused}"
    );
    for (euid, owner) in [(0, 0), (998, 998), (998, 0), (1000, 998)] {
        assert!(another_owner(euid, owner, root).is_none(), "{euid} {owner}");
    }
}

/// Each directory that stays is flushed at each run, so a removal that a run made and did not
/// flush, before a crash, is made durable by the next run, which no longer finds it. Review
/// found the parent of such a removal never flushed.
#[test]
fn a_run_after_a_crash_flushes_the_directory_of_a_removal_it_does_not_find() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    std::fs::write(
        what.state_root.join("generations/1/blocking.toml"),
        "# later\n",
    )
    .unwrap();
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    // A crash right after the first removal, before any flush.
    hooks::FAIL_AFTER.with(|left| *left.borrow_mut() = Some(0));
    hooks::FLUSHED.with(|flushed| flushed.borrow_mut().clear());
    assert!(placed(&staged, &what.state_root).is_err());
    hooks::FAIL_AFTER.with(|left| *left.borrow_mut() = None);
    assert!(!what.state_root.join("generations/1/blocking.toml").exists());
    assert!(
        hooks::FLUSHED.with(|flushed| !flushed.borrow().contains(&PathBuf::from("generations/1"))),
        "the run that crashed flushed nothing"
    );

    placed(&staged, &what.state_root).unwrap();
    let flushed = hooks::FLUSHED.with(|flushed| flushed.borrow().clone());
    for directory in ["generations/1", "generations", ""] {
        assert!(
            flushed.contains(&PathBuf::from(directory)),
            "{directory:?} was not flushed: {flushed:?}"
        );
    }
}

/// A secret directory that the archive carries, and that the passphrase opens, is swept as the
/// generation store is: a directory of it that the archive does not carry goes, and the
/// directory itself stays. Without the passphrase, the secret directory is the machine's, and
/// nothing of it goes.
#[test]
fn a_secret_directory_is_swept_only_where_the_archive_opens_it() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let other = what.state_root.join("secrets/tsig/other");

    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("key"), "another key").unwrap();
    let sealed = stage(&archive, "0.1.0", None).unwrap();
    placed(&sealed, &what.state_root).unwrap();
    assert!(
        other.join("key").exists(),
        "a secret went without the passphrase"
    );

    let opened = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    assert!(
        would_remove_directories(&opened, &what.state_root)
            .unwrap()
            .contains(&other)
    );
    placed(&opened, &what.state_root).unwrap();
    assert!(
        !other.exists(),
        "a secret directory the archive lacks stayed"
    );
    assert!(what.state_root.join("secrets/tsig/key").exists());
}

/// The root's trust anchor file belongs to the machine, so the archive does not carry it and a
/// restore leaves it as it is. A copy from before a revocation trusts the revoked key again.
#[test]
fn the_archive_and_the_restore_leave_the_trust_anchor_file_alone() {
    let (dir, what) = a_server();
    let anchors = what.state_root.join("trust-anchors.toml");
    std::fs::write(&anchors, "# before\n").unwrap();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    assert!(
        backed
            .manifest
            .entries
            .iter()
            .all(|entry| !entry.path.ends_with("trust-anchors.toml")),
        "the archive carries the trust anchor file"
    );

    std::fs::write(&anchors, "# after\n").unwrap();
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    assert!(
        !would_remove(&staged, &what.state_root)
            .unwrap()
            .contains(&anchors),
        "the preview names the trust anchor file"
    );
    placed(&staged, &what.state_root).unwrap();
    assert_eq!(std::fs::read_to_string(&anchors).unwrap(), "# after\n");
}

/// The copies of overwritten edits belong to the machine and stay until the operator deletes
/// them, so the archive does not carry `overwritten/` and a restore neither names, replaces nor
/// sweeps it.
#[test]
fn the_archive_and_the_restore_leave_the_copies_of_overwritten_edits_alone() {
    let (dir, what) = a_server();
    let copies = what.state_root.join("overwritten");
    std::fs::create_dir(&copies).unwrap();
    let copy = copies.join("server.toml");
    std::fs::write(&copy, "# my save\n").unwrap();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    assert!(
        backed
            .manifest
            .entries
            .iter()
            .all(|entry| !entry.path.starts_with("overwritten")),
        "the archive carries a copy"
    );

    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    assert!(
        !would_remove(&staged, &what.state_root)
            .unwrap()
            .contains(&copy),
        "the preview names the copy"
    );
    placed(&staged, &what.state_root).unwrap();
    assert_eq!(std::fs::read_to_string(&copy).unwrap(), "# my save\n");
}

/// An archive that names a copy of an overwritten edit or the record of the projection, in any
/// case, is refused before anything is put in place, so the copy and the record of the node
/// stay as they are. The archive without them still restores, and leaves both too.
#[test]
fn an_archive_that_names_the_copies_or_the_record_of_the_node_is_refused() {
    let (dir, what) = a_server();
    let copy = what.state_root.join("overwritten/server.toml");
    std::fs::create_dir(what.state_root.join("overwritten")).unwrap();
    std::fs::write(&copy, "# my save\n").unwrap();
    let record = what.state_root.join("projected.toml");
    let recorded = "[files]\n\"server.toml\" = \"0000000000000000000000000000000000000000000000000000000000000000\"\n";
    std::fs::write(&record, recorded).unwrap();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    for name in [
        "overwritten/server.toml",
        "Overwritten/server.toml",
        "overwritten",
        "projected.toml",
        "PROJECTED.TOML",
    ] {
        let mut manifest = backed.manifest.clone();
        let mut planted = manifest.entries[0].clone();
        planted.path = PathBuf::from(name);
        manifest.entries.push(planted);
        let crafted = dir.path().join("crafted.tar.gz");
        rewrite_with(&archive, &crafted, &manifest);
        let error =
            stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err("a name of the node");
        assert!(
            error
                .to_string()
                .contains("record of the projection of the node"),
            "{name}: {error}"
        );
    }
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    placed(&staged, &what.state_root).unwrap();
    assert_eq!(std::fs::read_to_string(&copy).unwrap(), "# my save\n");
    assert_eq!(std::fs::read_to_string(&record).unwrap(), recorded);
}

/// An archive that names the record of the lists that a pass of the watcher owes, its new copy
/// or a copy set aside, in any case, is refused, and a backup writes none of them. The control:
/// the archive as written stages. Break: drop the refusal of the name, and a crafted archive
/// stages.
#[test]
fn an_archive_that_names_the_record_of_owed_lists_is_refused() {
    let (dir, what) = a_server();
    std::fs::write(what.state_root.join(PENDING_LISTS), "version = 1\n").unwrap();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    assert!(
        backed
            .manifest
            .entries
            .iter()
            .all(|entry| !entry.path.to_string_lossy().contains("pending-lists"))
    );
    for name in [
        "pending-lists.toml",
        "Pending-Lists.TOML",
        "pending-lists.toml.new",
        "pending-lists.toml.set-aside-20261115T000000Z",
    ] {
        let mut manifest = backed.manifest.clone();
        let mut planted = manifest.entries[0].clone();
        planted.path = PathBuf::from(name);
        manifest.entries.push(planted);
        let crafted = dir.path().join("crafted.tar.gz");
        rewrite_with(&archive, &crafted, &manifest);
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err(name);
        assert!(
            error
                .to_string()
                .contains("lists that a pass of the watcher"),
            "{name}: {error}"
        );
    }
    stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
}

/// The delete of the record of owed lists takes the record and its new copy, a link as the link,
/// and leaves a copy set aside. A second run finds nothing and succeeds, as a run after a crash
/// does. A directory at the name is a blocker, and stops the delete. Breaks: delete the record
/// alone, or refuse a name that is not there.
#[test]
fn the_record_of_owed_lists_goes_with_its_new_copy() {
    let (dir, what) = a_server();
    let root = &what.state_root;
    let record = root.join(PENDING_LISTS);
    let new = root.join(PENDING_LISTS_NEW);
    let aside = root.join(format!("{PENDING_LISTS}.set-aside-20261115T000000Z"));
    let target = dir.path().join("elsewhere");
    std::fs::write(&target, "not the state root's\n").unwrap();
    std::os::unix::fs::symlink(&target, &record).unwrap();
    std::fs::write(&new, "new\n").unwrap();
    std::fs::write(&aside, "kept\n").unwrap();
    let pinned = PinnedRoot::open(root).unwrap();
    assert!(pending_lists_blockers(&pinned).unwrap().is_empty());
    assert_eq!(
        would_remove_pending_lists(root),
        [record.clone(), new.clone()]
    );
    remove_pending_lists(&pinned).unwrap();
    assert!(std::fs::symlink_metadata(&record).is_err());
    assert!(std::fs::symlink_metadata(&new).is_err());
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "not the state root's\n"
    );
    assert_eq!(std::fs::read_to_string(&aside).unwrap(), "kept\n");
    remove_pending_lists(&pinned).unwrap();
    std::fs::create_dir(&record).unwrap();
    assert_eq!(
        pending_lists_blockers(&pinned).unwrap(),
        std::slice::from_ref(&record)
    );
    let error = remove_pending_lists(&pinned).unwrap_err().to_string();
    assert!(
        error.starts_with("deleting the record of owed lists: "),
        "{error}"
    );
}

/// An archive holds the accounts as `parts/auth.sqlite`, beside the ledger and the witness alone
/// under `parts/`: a manifest that names another entry there is refused. The control: the archive
/// as written stages, with the part listed. Break: take every entry under `parts/`.
#[test]
fn an_archive_holds_the_accounts_under_parts_alone() {
    let (dir, what) = a_server();
    drop(crate::state_file::testing::command_store(&what.state_root).unwrap());
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    assert!(
        backed
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path == accounts_entry())
    );
    let words = "is a part of the state file that no backup of this build writes";
    let names = [
        format!("parts/{}", crate::older_build::RECORD_TIMES),
        format!("{}.old", accounts_entry().display()),
        format!("parts/x/{}", crate::state_file::ACCOUNTS_ENTRY_NAME),
    ];
    for name in names.iter().map(String::as_str) {
        let mut manifest = backed.manifest.clone();
        let mut planted = manifest.entries[0].clone();
        planted.path = PathBuf::from(name);
        manifest.entries.push(planted);
        let crafted = dir.path().join("crafted.tar.gz");
        rewrite_with(&archive, &crafted, &manifest);
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err(name);
        assert!(error.to_string().contains(words), "{name}: {error}");
    }
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    assert!(staged.accounts().is_some_and(|path| path.is_file()));
}

/// An archive that names the state file, a side file of it, or a name that a publication, a
/// salvage, a build or a rewrite gives it, in any case, is refused, so a crafted archive cannot put
/// rows of another installation in place of the new state file of a restore. A backup carries none
/// of them, the query log asked for too. The control: the archive as written stages. Breaks: drop
/// the refusal of the name, or list the file among the databases.
#[test]
fn an_archive_does_not_carry_the_state_file() {
    let (dir, mut what) = a_server();
    what.telemetry = true;
    let mut opened = crate::state_file::open_at_start(&what.state_root, &mut |_| {}).unwrap();
    let store = opened.record_times().unwrap().store;
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    drop(store);
    assert!(what.state_root.join("state.sqlite").exists());
    assert!(
        backed
            .manifest
            .entries
            .iter()
            .all(|entry| !entry.path.to_string_lossy().starts_with("state.sqlite")),
        "{:?}",
        backed.manifest.entries
    );
    for name in [
        "state.sqlite",
        "State.SQLITE",
        "state.sqlite-wal",
        "state.sqlite-shm",
        "state.sqlite-journal",
        "state.sqlite.damaged",
        "state.sqlite.new",
        "state.sqlite.restore",
        "state.sqlite.aside",
        "state.sqlite.aside.new",
        "state.sqlite.rewrite",
    ] {
        let mut manifest = backed.manifest.clone();
        let mut planted = manifest.entries[0].clone();
        planted.path = PathBuf::from(name);
        manifest.entries.push(planted);
        let crafted = dir.path().join("crafted.tar.gz");
        rewrite_with(&archive, &crafted, &manifest);
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref())
            .expect_err("a name of the state file");
        assert!(
            error
                .to_string()
                .contains("is a name of the state file of a node, which no archive holds"),
            "{name}: {error}"
        );
    }
    stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
}

/// What a test appends to an archive.
type Extra<'a> = Box<dyn FnOnce(&mut tar::Builder<Vec<u8>>) + 'a>;

/// The archive `from` again at `to`, with each entry that it holds and then what `extra`
/// appends, which its manifest does not list.
pub(super) fn with_unlisted(
    from: &Path,
    to: &Path,
    extra: impl FnOnce(&mut tar::Builder<Vec<u8>>),
) {
    let mut writing = tar::Builder::new(Vec::new());
    let file = std::fs::File::open(from).unwrap();
    let mut reading = tar::Archive::new(flate2::read::GzDecoder::new(file));
    for entry in reading.entries().unwrap() {
        let entry = entry.unwrap();
        let header = entry.header().clone();
        writing.append(&header, entry).unwrap();
    }
    extra(&mut writing);
    let bytes = writing.into_inner().unwrap();
    let mut gzip = flate2::write::GzEncoder::new(
        std::fs::File::create(to).unwrap(),
        flate2::Compression::default(),
    );
    std::io::Write::write_all(&mut gzip, &bytes).unwrap();
    gzip.finish().unwrap();
}

/// [`with_unlisted`] of the file `path` of the state root with `bytes` in it, which the
/// manifest lists too, signed: an entry that a restore takes.
pub(super) fn with_listed(from: &Path, to: &Path, path: &str, bytes: &[u8]) {
    let mut manifest = manifest_of(from).unwrap();
    manifest.entries.push(Entry {
        path: PathBuf::from(path),
        bytes: bytes.len() as u64,
        blake3: blake3::hash(bytes).to_hex().to_string(),
        encrypted: false,
    });
    let listed = to.with_extension("listed");
    rewrite_with(from, &listed, &manifest);
    with_unlisted(&listed, to, |writing| {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o640);
        header.set_cksum();
        writing
            .append_data(&mut header, Path::new("state").join(path), bytes)
            .unwrap();
    });
}

/// An entry under a name of the state file that the manifest does not list is refused too: a
/// regular file in another case, a directory, and a hard link to a listed file. The control: a
/// listed file of that name below `generations/`, as a zone can name one, stages. Break: check the
/// paths of the manifest alone.
#[test]
fn an_unlisted_entry_of_the_state_file_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    let listed = inside(&backed.manifest.entries[0].path);
    let file = |name: &str| {
        let name = name.to_string();
        move |writing: &mut tar::Builder<Vec<u8>>| {
            let mut header = tar::Header::new_gnu();
            header.set_size(4);
            header.set_mode(0o600);
            header.set_cksum();
            writing
                .append_data(&mut header, name, &b"rows"[..])
                .unwrap();
        }
    };
    let directory = |writing: &mut tar::Builder<Vec<u8>>| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o700);
        header.set_cksum();
        writing
            .append_data(&mut header, "state/state.sqlite-wal/", std::io::empty())
            .unwrap();
    };
    let link = |writing: &mut tar::Builder<Vec<u8>>| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_mode(0o600);
        writing
            .append_link(&mut header, "state/state.sqlite", &listed)
            .unwrap();
    };
    let crafted = dir.path().join("crafted.tar.gz");
    let cases: [(&str, Extra<'_>); 3] = [
        ("a file", Box::new(file("state/State.SQLITE"))),
        ("a directory", Box::new(directory)),
        ("a hard link", Box::new(link)),
    ];
    for (case, extra) in cases {
        with_unlisted(&archive, &crafted, extra);
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref())
            .expect_err(case)
            .to_string();
        // A hard link is refused as a link before it is unpacked.
        let words = match case {
            "a hard link" => "state.sqlite is a hard link, which no backup writes",
            _ => "is a name of the state file of a node",
        };
        assert!(error.contains(words), "{case}: {error}");
    }
    with_listed(&archive, &crafted, "generations/1/state.sqlite", b"x");
    stage(&crafted, "0.1.0", what.passphrase.as_ref()).unwrap();
}

/// A directory or a link at a name of the state file is a blocker, read with no link followed: the
/// open of the part that the restore empties refuses both. A regular file and a name that is not
/// there are none. Breaks: take every entry that stands, or let a link pass.
#[test]
fn a_name_of_the_state_file_that_is_no_regular_file_blocks_the_restore() {
    let (dir, what) = a_server();
    let root = &what.state_root;
    let pinned = PinnedRoot::open(root).unwrap();
    assert!(record_times_blockers(&pinned).unwrap().is_empty());
    std::fs::write(root.join("state.sqlite"), "a file\n").unwrap();
    assert!(record_times_blockers(&pinned).unwrap().is_empty());
    let wal = root.join("state.sqlite-wal");
    let shm = root.join("state.sqlite-shm");
    let journal = root.join("state.sqlite-journal");
    std::os::unix::fs::symlink(dir.path(), &wal).unwrap();
    std::fs::create_dir(&shm).unwrap();
    std::fs::create_dir(&journal).unwrap();
    assert_eq!(record_times_blockers(&pinned).unwrap(), [wal, shm, journal]);
}

/// An archive holds the part `auth`, `parts/auth.sqlite`, as the backup's copy of it ended.
/// Sessions pruned before the backup leave nothing in it, not even in the pages that their prune
/// freed, since the copy takes the rows of the part and no page of the file, and sessions pruned
/// after the copy of the databases and before the archive is written are in it. Break: take the
/// copy of the part after the hook that runs after the databases, and the sessions pruned there
/// are not in it.
#[test]
fn an_archive_holds_the_credentials_as_their_copy_ended() {
    let (dir, what) = a_server();
    let store =
        std::sync::Arc::new(crate::state_file::testing::command_store(&what.state_root).unwrap());
    let by = tadoru_core::Acting::cli("test", "test");
    let held = "$argon2id$v=19$m=19456,t=2,p=1$held";
    let bob = store
        .create_account(
            "bob",
            tadoru_core::Role::Operator,
            None,
            Some(held),
            Vouch::Host,
            &by,
            UnixSeconds::new(100),
        )
        .unwrap()
        .unwrap();
    // Five accounts, because one account keeps at most 64 sessions.
    let crowd: Vec<String> = std::iter::once(bob.id.clone())
        .chain((1..5).map(|n| {
            store
                .create_account(
                    &format!("bob-{n}"),
                    tadoru_core::Role::Operator,
                    None,
                    Some(held),
                    Vouch::Host,
                    &by,
                    UnixSeconds::new(100),
                )
                .unwrap()
                .unwrap()
                .id
        }))
        .collect();
    let csrf = |when: &str, n: usize| format!("csrf-{when}-{n:03}-0123456789abcdef0123456789");
    for (when, expires_at) in [("before", 150), ("after", 250)] {
        let count = if when == "before" { 300 } else { 3 };
        for n in 0..count {
            let session = crate::Session {
                id: format!("{when}-{n:03}"),
                verifier: format!("verifier-{when}-{n:03}"),
                account: crowd[n % crowd.len()].clone(),
                csrf: csrf(when, n),
                created_at: UnixSeconds::new(100),
                expires_at: UnixSeconds::new(expires_at),
            };
            assert!(
                store
                    .start_session(
                        &session,
                        &store.account(&session.account).unwrap().unwrap().mark,
                        None
                    )
                    .unwrap()
                    .is_done()
            );
        }
    }
    assert_eq!(store.prune_sessions(UnixSeconds::new(200)).unwrap(), 300);
    let after = std::sync::Arc::clone(&store);
    hooks::AFTER_DATABASES.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            assert_eq!(after.prune_sessions(UnixSeconds::new(300)).unwrap(), 3);
        }));
    });
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let copied = std::fs::read(staged.accounts().expect("the part auth, opened")).unwrap();
    for n in 0..300 {
        assert!(!in_bytes(&copied, csrf("before", n).as_bytes()), "{n}");
    }
    for n in 0..3 {
        assert!(in_bytes(&copied, csrf("after", n).as_bytes()), "{n}");
    }
}

/// A database's write-ahead log goes with the database it belonged to. Left
/// beside a restored file, the next open can replay pages from another database. The log and the
/// shared memory come after the sweep, right before the put of the database, so the put alone
/// meets them. Break: drop the removal of the side files in `put_file`, and both stay.
#[test]
fn a_restored_database_leaves_no_old_write_ahead_log() {
    let (dir, what, database) = a_server_with_a_database();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();

    // What a live database leaves beside itself.
    let side = |suffix: &str| {
        let mut path = database.clone().into_os_string();
        path.push(suffix);
        PathBuf::from(path)
    };
    let planted = std::rc::Rc::new(std::cell::Cell::new(false));
    let seen = std::rc::Rc::clone(&planted);
    let _hooked = planted_at_the_put(&what.state_root, move |database: &Path| {
        for (suffix, bytes) in [("-wal", "old pages"), ("-shm", "old shared")] {
            let mut path = database.to_path_buf().into_os_string();
            path.push(suffix);
            std::fs::write(PathBuf::from(path), bytes).unwrap();
        }
        seen.set(true);
    });

    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    placed(&staged, &what.state_root).unwrap();
    assert!(planted.get(), "the put of the database came");

    assert!(!side("-wal").exists());
    assert!(!side("-shm").exists());
    assert_eq!(keys_in(&database), 1);
}

/// A restored secret is readable by its owner and by nobody else, whatever the
/// archive said.
#[cfg(unix)]
#[test]
fn a_restored_secret_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    std::fs::remove_dir_all(what.state_root.join("secrets")).unwrap();

    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    placed(&staged, &what.state_root).unwrap();

    let mode = std::fs::metadata(what.state_root.join("secrets/tsig/key"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "{mode:o}");
}

/// A prerelease suffix does not decide which release an archive came from.
#[test]
fn a_suffix_is_not_a_version() {
    assert!(newer("0.2.0", "0.1.0"));
    assert!(!newer("0.1.0", "0.2.0"));
    assert!(!newer("0.1.0", "0.1.0"));
    // The same release, whatever it calls itself.
    assert!(!newer("0.2.0-alpha", "0.2.0"));
    assert!(!newer("0.2.0", "0.2.0-beta"));
    assert!(newer("0.3.0-alpha", "0.2.0"));
    // A version this cannot read is not newer, so an odd one does not refuse
    // every archive.
    assert!(!newer("what", "0.1.0"));
}

/// The setup token is not in the archive. It lasts a day and it is spent once, so
/// a restored server writes a fresh one instead.
#[test]
fn the_setup_token_is_not_in_the_archive() {
    let (dir, what) = a_server();
    std::fs::write(what.state_root.join("setup-token"), "abc.def").unwrap();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();

    assert!(
        backed
            .manifest
            .entries
            .iter()
            .all(|entry| entry.path != Path::new("setup-token")),
        "the setup token is in the archive"
    );
}

/// A run may finish the restore of a run that left more files sealed, and never of one that
/// left fewer: a run without the passphrase after a run with it would clear the mark over the
/// files that the first run had not reached. A mark of an older build names no sealed file, so
/// only a run that seals none finishes it.
#[test]
fn a_run_finishes_a_restore_only_where_it_restores_no_less() {
    let (dir, what) = a_server();
    let manifest = write(&what, &dir.path().join("first.tar.gz"))
        .unwrap()
        .manifest;
    let pinned = PinnedRoot::open(&what.state_root).unwrap();
    let auth = accounts_entry();
    let key = PathBuf::from("secrets/zone.key");
    let archive = Path::new("an-archive.tar.gz");

    mark_unfinished(
        &pinned,
        archive,
        &manifest,
        &[],
        crate::control::NodeMark::Known(None),
    )
    .unwrap();
    mark_allows(&pinned, &manifest, &[]).unwrap();
    let refused = mark_allows(&pinned, &manifest, std::slice::from_ref(&auth))
        .expect_err("a run that restores less");
    let text = refused.to_string();
    assert!(text.contains("parts/auth.sqlite (1 in all)"), "{text}");
    assert!(text.contains("passphrase file of the first run"), "{text}");

    mark_unfinished(
        &pinned,
        archive,
        &manifest,
        &[auth.clone(), key.clone()],
        crate::control::NodeMark::Known(None),
    )
    .unwrap();
    mark_allows(&pinned, &manifest, &[auth.clone(), key.clone()]).unwrap();
    mark_allows(&pinned, &manifest, std::slice::from_ref(&key)).unwrap();
    mark_allows(&pinned, &manifest, &[]).unwrap();

    // The mark of a build before the rule: the fingerprint and the text, no sealed line.
    std::fs::write(
        unfinished_path(&what.state_root),
        format!(
            "{}\nA restore of an archive started and did not finish.\n",
            fingerprint(&manifest)
        ),
    )
    .unwrap();
    mark_allows(&pinned, &manifest, &[]).unwrap();
    let refused = mark_allows(&pinned, &manifest, &[auth]).expect_err("sealed after an old mark");
    let text = refused.to_string();
    assert!(
        text.contains("from an older build") && text.contains("passphrase file of the archive"),
        "{text}"
    );
    assert!(!text.contains("of the first run"), "{text}");
}

/// The mark a restore leaves says a restore is under way, clears once, and
/// clears again without complaining. A start reads it to refuse a state root
/// that is part one installation and part another.
#[test]
fn the_mark_a_restore_leaves_says_it_is_unfinished() {
    let (dir, what) = a_server();

    // A manifest to fingerprint the mark with, from a real archive of this root.
    let first = dir.path().join("first.tar.gz");
    let manifest = write(&what, &first).unwrap().manifest;

    let pinned = PinnedRoot::open(&what.state_root).unwrap();
    assert!(!unfinished(&what.state_root));
    mark_unfinished(
        &pinned,
        Path::new("an-archive.tar.gz"),
        &manifest,
        &[],
        crate::control::NodeMark::Known(None),
    )
    .unwrap();
    assert!(unfinished(&what.state_root));

    // The archive that left the mark may clear it. Another one may not, because
    // finishing one restore with a different archive leaves a mixture of both.
    mark_allows(&pinned, &manifest, &[]).unwrap();
    let other = Manifest {
        created: UnixSeconds::new(manifest.created.value() + 1),
        ..manifest.clone()
    };
    let refused = mark_allows(&pinned, &other, &[]).expect_err("another archive");
    assert!(refused.to_string().contains("another archive"), "{refused}");

    // It says what to do, for the person who finds it.
    let text = std::fs::read_to_string(unfinished_path(&what.state_root)).unwrap();
    assert!(text.contains("an-archive.tar.gz"), "{text}");
    assert!(text.contains("again"), "{text}");

    mark_finished(&pinned).unwrap();
    assert!(!unfinished(&what.state_root));
    // Clearing what is already gone is not a failure: the restore calls this
    // after a step that may have run before.
    mark_finished(&pinned).unwrap();

    // And it never travels in an archive, because it describes this machine's
    // half-finished restore and not the installation being carried: a backup refuses while it
    // stands, before its rename, and an archive at the output path keeps its bytes.
    mark_unfinished(
        &pinned,
        Path::new("an-archive.tar.gz"),
        &manifest,
        &[],
        crate::control::NodeMark::Known(None),
    )
    .unwrap();
    let archive = dir.path().join("backup.tar.gz");
    std::fs::write(&archive, b"an archive of before").unwrap();
    let refused = write(&what, &archive).expect_err("a mark stands");
    assert!(refused.to_string().contains("did not finish"), "{refused}");
    assert_eq!(std::fs::read(&archive).unwrap(), b"an archive of before");
}

/// The mark goes through the pinned root: with the state root swapped for a link after the pin,
/// the mark is written, read and cleared in the directory that was opened, and the target of
/// the link, with a mark of its own, stays as it was.
#[cfg(unix)]
#[test]
fn the_mark_goes_where_the_restore_opened() {
    let (dir, what) = a_server();
    let first = dir.path().join("first.tar.gz");
    let manifest = write(&what, &first).unwrap().manifest;
    let pinned = PinnedRoot::open(&what.state_root).unwrap();
    let moved = dir.path().join("moved");
    std::fs::rename(&what.state_root, &moved).unwrap();
    let target = dir.path().join("target");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join(UNFINISHED), "another archive\n").unwrap();
    std::fs::write(target.join("restore-unfinished.partial"), "half\n").unwrap();
    std::os::unix::fs::symlink(&target, &what.state_root).unwrap();
    let theirs = tree(&target);

    mark_unfinished(
        &pinned,
        Path::new("an-archive.tar.gz"),
        &manifest,
        &[],
        crate::control::NodeMark::Known(None),
    )
    .unwrap();
    assert!(unfinished(&moved));
    assert_eq!(tree(&target), theirs, "the mark went into the target");
    mark_allows(&pinned, &manifest, &[]).unwrap();
    mark_finished(&pinned).unwrap();
    assert!(!unfinished(&moved));
    assert_eq!(tree(&target), theirs, "the mark of the target went");
}

/// An archive is about the state root, and a restore writes nothing outside it.
///
/// `bootstrap.toml` is the reason this is worth a test. It says where every root is,
/// no archive carries it, and an earlier version of the sweep deleted it while
/// replacing the config root. Nothing here touches the config root at all now: the
/// caller writes it from the generation this put back. Found by review, twice.
#[test]
fn a_restore_writes_nothing_outside_the_state_root() {
    let (dir, what) = a_server();
    let config_root = dir.path().join("config");
    std::fs::create_dir_all(&config_root).unwrap();
    let bootstrap = config_root.join("bootstrap.toml");
    std::fs::write(&bootstrap, "state_dir = \"/somewhere\"\n").unwrap();
    std::fs::write(config_root.join("server.toml"), "# somebody's own\n").unwrap();

    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let staged = stage(&archive, "0.1.0", None).unwrap();
    for entry in &staged.manifest.entries {
        assert!(
            !entry.path.starts_with(".."),
            "an entry leaves the state root: {:?}",
            entry.path
        );
    }
    placed(&staged, &what.state_root).unwrap();

    assert_eq!(
        std::fs::read_to_string(&bootstrap).unwrap(),
        "state_dir = \"/somewhere\"\n",
        "the restore wrote outside the state root"
    );
    assert_eq!(
        std::fs::read_to_string(config_root.join("server.toml")).unwrap(),
        "# somebody's own\n",
        "the restore wrote outside the state root"
    );
}

/// A link inside a root is skipped rather than followed.
///
/// `is_dir` follows a link, so a symlinked directory was descended into: the backup
/// copied whatever it pointed at, and the restore's removal sweep deleted files
/// outside both roots on the way past. Found by review.
#[cfg(unix)]
#[test]
fn a_link_inside_a_root_is_not_followed() {
    let (dir, what) = a_server();
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let theirs = outside.join("somebody-elses-file");
    std::fs::write(&theirs, "not ours").unwrap();
    std::os::unix::fs::symlink(&outside, what.state_root.join("generations/linked")).unwrap();

    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    assert!(
        backed
            .manifest
            .entries
            .iter()
            .all(|entry| !entry.path.starts_with("linked")),
        "the backup followed a link out of the root"
    );

    let staged = stage(&archive, "0.1.0", None).unwrap();
    placed(&staged, &what.state_root).unwrap();
    assert!(
        theirs.exists(),
        "the restore deleted a file outside the state root"
    );
}

/// A backup refuses a planted link as well, and for the same reason: the walk would
/// copy files from outside the state root into the archive. Found by review.
#[cfg(unix)]
#[test]
fn a_backup_does_not_read_through_a_planted_link() {
    let (dir, what) = a_server();
    let outside = dir.path().join("elsewhere");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("somebody-elses-file"), "not ours").unwrap();
    let generations = what.state_root.join("generations");
    std::fs::remove_dir_all(&generations).unwrap();
    std::os::unix::fs::symlink(&outside, &generations).unwrap();

    let archive = dir.path().join("backup.tar.gz");
    let refused = write(&what, &archive).expect_err("a backup read through a link");
    assert!(refused.to_string().contains("link"), "{refused}");
}

/// The archive is readable by its owner and by nobody else.
///
/// It can hold password verifiers in the clear when no passphrase was given, and
/// the process umask is not a promise about who reads it. Found by review.
#[cfg(unix)]
#[test]
fn the_archive_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();

    let mode = std::fs::metadata(&archive).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, ARCHIVE_MODE, "{mode:o}");
}

/// A restore does not write through a link planted at its destination.
///
/// `create_dir_all` and a plain join follow whatever is on disk, so a link inside
/// a root sent the write outside both roots, and so did a link holding the
/// temporary's name. Both found by review.
#[cfg(unix)]
#[test]
fn a_restore_does_not_write_through_a_planted_link() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();

    // A directory component replaced by a link to somewhere else, with somebody
    // else's file in it. The file is what proves the sweep did not walk through the
    // link: a count of nothing cannot tell "wrote nothing" from "deleted
    // everything", which is what the first version of this test asserted. Found by
    // review.
    let outside = dir.path().join("elsewhere");
    std::fs::create_dir_all(&outside).unwrap();
    let theirs = outside.join("somebody-elses-file");
    std::fs::write(&theirs, "not ours").unwrap();
    let generations = what.state_root.join("generations");
    std::fs::remove_dir_all(&generations).unwrap();
    std::os::unix::fs::symlink(&outside, &generations).unwrap();

    let staged = stage(&archive, "0.1.0", None).unwrap();
    let refused =
        placed(&staged, &what.state_root).expect_err("a restore wrote through a directory link");
    assert!(refused.to_string().contains("link"), "{refused}");
    assert!(
        theirs.exists(),
        "the sweep deleted a file outside the state root"
    );
    assert_eq!(
        std::fs::read_dir(&outside).unwrap().count(),
        1,
        "something was written outside the state root"
    );
    std::fs::remove_file(&generations).unwrap();

    // The temporary's name held by a link to a file outside.
    let target = dir.path().join("target-file");
    std::fs::write(&target, "not ours").unwrap();
    std::fs::create_dir_all(what.state_root.join("generations/1")).unwrap();
    std::os::unix::fs::symlink(
        &target,
        what.state_root.join("generations/1/server.restoring"),
    )
    .unwrap();

    let staged = stage(&archive, "0.1.0", None).unwrap();
    placed(&staged, &what.state_root).unwrap();
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "not ours",
        "the restore wrote through the planted temporary"
    );
}

/// A failed backup leaves the archive it was replacing, because the final name
/// is written by a rename at the end. Found by review: the final name was
/// truncated first, so a failure destroyed the previous archive.
#[test]
fn a_failed_backup_leaves_the_previous_archive() {
    let (dir, mut what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let before = std::fs::read(&archive).unwrap();

    // Secrets with no passphrase is a refusal partway through the write.
    std::fs::create_dir_all(what.state_root.join("secrets")).unwrap();
    std::fs::write(what.state_root.join("secrets/key"), "a key").unwrap();
    what.passphrase = None;
    write(&what, &archive).expect_err("secrets with no passphrase");

    assert_eq!(
        std::fs::read(&archive).unwrap(),
        before,
        "the failed backup destroyed the previous archive"
    );
    assert!(
        !archive.with_extension("partial").exists() || std::fs::read(&archive).unwrap() == before,
        "the archive itself changed"
    );
}

/// Two archives with the same revision and second are still two archives.
///
/// An account change does not move the configuration revision, so the fingerprint
/// hashes the whole manifest rather than the revision and the clock. Found by
/// review.
#[test]
fn two_archives_in_one_second_have_two_fingerprints() {
    let (_dir, what) = a_server();
    let manifest = Manifest {
        version: what.version.clone(),
        revision: Revision::new(3),
        created: UnixSeconds::new(1_000),
        encryption: None,
        entries: vec![],
        telemetry_copied_at: None,
        node: None,
    };
    let other = Manifest {
        entries: vec![Entry {
            path: PathBuf::from(crate::older_build::AUTH),
            bytes: 1,
            blake3: String::from("different"),
            encrypted: false,
        }],
        ..manifest.clone()
    };
    assert_ne!(fingerprint(&manifest), fingerprint(&other));
}

/// With a passphrase, what proves an identity is encrypted in the archive too:
/// that database is a secret of the state root.
#[test]
fn the_credentials_are_encrypted_when_there_is_a_passphrase() {
    let (dir, what) = a_server();
    let store = crate::state_file::testing::command_store(&what.state_root).unwrap();
    store
        .create_account(
            "alice",
            tadoru_core::Role::Admin,
            None,
            Some(crate::auth::tests::verifier()),
            Vouch::Host,
            &tadoru_core::Acting::cli("test", "test"),
            UnixSeconds::new(100),
        )
        .unwrap()
        .unwrap();
    drop(store);

    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    let entry = backed
        .manifest
        .entries
        .iter()
        .find(|entry| entry.path == accounts_entry())
        .expect("the credentials are in the archive");
    assert!(entry.encrypted, "the credentials are in the clear");

    // Not readable in the archive, and readable again after a restore.
    let unpacked = tempfile::tempdir().unwrap();
    let file = std::fs::File::open(&archive).unwrap();
    tar::Archive::new(flate2::read::GzDecoder::new(file))
        .unpack(unpacked.path())
        .unwrap();
    let sealed = std::fs::read(unpacked.path().join(inside(&accounts_entry()))).unwrap();
    assert!(
        !String::from_utf8_lossy(&sealed).contains("a-verifier-nobody-should-read"),
        "the verifier is in the archive in the clear"
    );

    // A node with no state file: the restore makes one with the accounts of the archive.
    for name in ["state.sqlite", "state.sqlite-wal", "state.sqlite-shm"] {
        let _ = std::fs::remove_file(what.state_root.join(name));
    }
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let accounts = staged
        .accounts()
        .expect("the passphrase opened the accounts");
    let restored = crate::state_file::testing::restored_in_place(
        &what.state_root,
        Some(&accounts),
        crate::state_file::RestoreWitness::Kept,
        false,
    );
    assert_eq!(
        restored.unwrap().accounts,
        crate::state_file::AccountsRestored::Made
    );
    let store = crate::AuthStore::open(&what.state_root).unwrap();
    let restored = store.account_named("alice").unwrap().expect("the account");
    assert!(restored.can_log_in());
}

/// Without a passphrase the credentials still travel, because a backup nobody can
/// take is a backup nobody has. The archive then holds verifiers, which are
/// hashes rather than passwords.
#[test]
fn the_credentials_travel_without_a_passphrase() {
    let (dir, mut what) = a_server();
    drop(crate::state_file::testing::command_store(&what.state_root).unwrap());
    std::fs::remove_dir_all(what.state_root.join("secrets")).unwrap();
    what.passphrase = None;

    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    let entry = backed
        .manifest
        .entries
        .iter()
        .find(|entry| entry.path == accounts_entry())
        .expect("the credentials are in the archive");
    assert!(!entry.encrypted);
    assert!(backed.manifest.encryption.is_none());
}

/// A backup holds the lock of the prune while it copies: it waits for a prune that holds the
/// lock, a prune that tries it after the copy of the databases gets nothing, and the lock is
/// free once the backup is done. Review found a test that passed with a hold let go
/// at once.
#[test]
fn a_backup_holds_the_lock_of_the_prune_while_it_copies() {
    let (dir, mut what) = a_server();
    what.carry = the_running_revision();
    let archive = dir.path().join("backup.tar.gz");
    let prune = crate::prune_lock::PruneLock::try_take(&what.state_root)
        .unwrap()
        .expect("free");
    let (sender, receiver) = std::sync::mpsc::channel();
    let backing = {
        let what = what.clone();
        let archive = archive.clone();
        std::thread::spawn(move || {
            let root = what.state_root.clone();
            let (seen, told) = std::sync::mpsc::channel();
            hooks::AFTER_DATABASES.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    let busy = crate::prune_lock::PruneLock::try_take(&root)
                        .unwrap()
                        .is_none();
                    seen.send(busy).unwrap();
                }));
            });
            let backed = write(&what, &archive);
            sender.send(()).unwrap();
            (backed, told.try_recv().ok())
        })
    };
    // A backup of this root takes well under a second, so two seconds of no answer is a
    // backup that waits.
    assert!(
        receiver
            .recv_timeout(std::time::Duration::from_secs(2))
            .is_err(),
        "the backup did not wait for the prune"
    );
    drop(prune);
    receiver
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the backup ran once the prune let the lock go");
    let (backed, busy) = backing.join().unwrap();
    backed.unwrap();
    assert_eq!(
        busy,
        Some(true),
        "the prune took the lock while the backup copied"
    );
    crate::free_lock::await_free(&what.state_root.join(crate::prune_lock::FILE));
    assert!(
        crate::prune_lock::PruneLock::try_take(&what.state_root)
            .unwrap()
            .is_some()
    );
}

/// Beside a running server, a backup refuses where the lock file is missing, because the
/// server made it at its start. With the lock of the state root no prune runs, so a missing
/// file needs no hold.
#[test]
fn a_missing_lock_of_the_prune_is_refused_beside_a_server_alone() {
    let (dir, mut what) = a_server();
    std::fs::remove_file(what.state_root.join(crate::prune_lock::FILE)).unwrap();
    write(&what, &dir.path().join("offline.tar.gz")).unwrap();
    what.carry = Carry::These(Vec::new());
    let refused = write(&what, &dir.path().join("online.tar.gz")).expect_err("missing");
    assert!(refused.to_string().contains("is missing"), "{refused}");
    assert!(!what.state_root.join(crate::prune_lock::FILE).exists());
}

/// No archive is written into the state root, where its rename could take the name of a lock
/// that a process holds, and no archive unpacks a lock of the node, at any spelling of its
/// name. Review found both ways to replace `prune.lock`.
#[test]
fn no_archive_replaces_a_lock_of_the_node() {
    let (dir, what) = a_server();
    let lock = what.state_root.join(crate::prune_lock::FILE);
    let inode =
        |path: &Path| std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(path).unwrap());
    let before = inode(&lock);
    for inside in [
        lock.clone(),
        what.state_root.join("generations/backup.tar.gz"),
    ] {
        let refused = write(&what, &inside).expect_err("inside the state root");
        assert!(
            refused.to_string().contains("in the state root"),
            "{refused}"
        );
    }
    assert_eq!(inode(&lock), before);

    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    for name in [
        "prune.lock",
        "./prune.lock",
        "Prune.Lock",
        "OWNER.SQLITE",
        "auth.lock/x",
        "owner.sqlite",
        "owner.lock",
        "Owner.Lock",
        "auth.lock",
        "./auth.lock",
        "auth.gate",
    ] {
        let mut manifest = backed.manifest.clone();
        let mut planted = manifest.entries[0].clone();
        planted.path = PathBuf::from(name);
        manifest.entries.push(planted);
        let crafted = dir.path().join("crafted.tar.gz");
        rewrite_with(&archive, &crafted, &manifest);
        let error =
            stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err("a lock of the node");
        // A spelling with `.` is refused for its `.`, before the name is read.
        let said = match name.starts_with("./") {
            true => "names `.`",
            false => "lock of the node",
        };
        assert!(error.to_string().contains(said), "{name}: {error}");
    }
}

/// An online backup that a hook pauses, with a read of `state.sqlite` open and the lock of the
/// prune held as every backup holds it, and a server that ended before. A start that replaces
/// nothing passes beside the backup and says no wait. A start that must salvage says that it
/// waits for the backup, and moves no file while the backup holds it: the file keeps its inode,
/// and nothing goes aside. Once the backup ends, the same start salvages. Breaks: take no lock of
/// the prune before the salvage (the file moves under the read of the backup), or take it at every
/// start (the start beside a backup waits).
#[test]
fn a_start_that_replaces_the_state_file_waits_for_a_backup() {
    use std::os::unix::fs::MetadataExt as _;

    let hang = std::time::Duration::from_secs(60);
    let (dir, what) = a_server();
    let root = what.state_root.clone();
    crate::record_times::tests::written(&root);
    let file = root.join(sqlite_base::part::FILE);

    let (paused, is_paused) = std::sync::mpsc::channel();
    let (resume, resumed) = std::sync::mpsc::channel::<()>();
    let archive = dir.path().join("backup.tar.gz");
    let read = file.clone();
    let backup = std::thread::spawn(move || {
        hooks::AFTER_DATABASES.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let reader = rusqlite::Connection::open_with_flags(
                    &read,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                )
                .unwrap();
                reader.execute_batch("BEGIN").unwrap();
                let points: i64 = reader
                    .query_row("SELECT count(*) FROM points", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(points, 2);
                paused.send(()).unwrap();
                resumed.recv_timeout(hang).unwrap();
                reader.execute_batch("COMMIT").unwrap();
            }));
        });
        write(&what, &archive)
    });
    is_paused.recv_timeout(hang).unwrap();

    // A start says that it waits for the accounts too, so each start here finds their locks free
    // of the start before it.
    let accounts_free = || {
        for name in [crate::auth_lock::GATE, crate::auth_lock::FILE] {
            crate::free_lock::await_free(&root.join(name));
        }
    };
    accounts_free();
    let mut waits = Vec::new();
    let mut opened =
        crate::state_file::open_at_start(&root, &mut |waiting| waits.push(waiting)).unwrap();
    assert_eq!(
        waits,
        Vec::new(),
        "a start that replaces nothing waits for no backup"
    );
    drop(opened.record_times().unwrap());

    crate::record_times::tests::unchecked(&root, "UPDATE times SET off = 2");
    let inode = std::fs::metadata(&file).unwrap().ino();
    accounts_free();
    let (waits, waited) = std::sync::mpsc::channel();
    let starting_root = root.clone();
    let starting = std::thread::spawn(move || {
        crate::state_file::open_at_start(&starting_root, &mut |waiting| {
            let _ = waits.send(waiting);
        })
        .map(|mut state| state.record_times().unwrap().found)
    });
    let first = waited.recv_timeout(hang).unwrap();
    assert!(
        matches!(first, crate::state_file::Waiting::Backup { .. }),
        "{first:?}"
    );
    assert_eq!(std::fs::metadata(&file).unwrap().ino(), inode);
    assert!(!root.join("state.sqlite.damaged").exists());
    assert!(!root.join(crate::publish::NEW_FILE).exists());

    resume.send(()).unwrap();
    backup.join().unwrap().unwrap();
    let found = starting.join().unwrap().unwrap();
    assert!(
        matches!(found, crate::TimesFound::Damaged { .. }),
        "{found:?}"
    );
    assert_ne!(std::fs::metadata(&file).unwrap().ino(), inode);
    assert!(root.join("state.sqlite.damaged").exists());
}

/// The password of the PKCS #12 file goes last. Where the archive does not carry it, it stands
/// while the restore writes each other file, and goes at the end with `secrets/node`, which the
/// archive does not carry either, while another file there that the archive does not carry is gone
/// before the first write. Where the archive carries it, it keeps its bytes of here until it is the
/// last file written. Break: sweep and place the password with the rest.
#[test]
fn a_restore_changes_the_password_of_the_pkcs12_file_last() {
    for carried in [false, true] {
        let (dir, what) = a_server();
        let node = what.state_root.join("secrets/node");
        let password = what.state_root.join(changed_last());
        std::fs::create_dir_all(&node).unwrap();
        if carried {
            std::fs::write(&password, "the password of the archive").unwrap();
        }
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        std::fs::write(&password, "the password here").unwrap();
        let extra = node.join("extra");
        std::fs::write(&extra, "a file that the archive does not carry").unwrap();
        let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let record = {
            let (seen, password, extra) =
                (std::rc::Rc::clone(&seen), password.clone(), extra.clone());
            move |relative: &Path| {
                seen.borrow_mut().push((
                    relative.to_path_buf(),
                    std::fs::read_to_string(&password).ok(),
                    extra.exists(),
                ));
            }
        };
        hooks::WRITING.with(|hook| *hook.borrow_mut() = Some(Box::new(record)));
        let pinned = PinnedRoot::open(&what.state_root).unwrap();
        let placed = put_in_place(&staged, &pinned);
        hooks::WRITING.with(|hook| *hook.borrow_mut() = None);
        placed.unwrap();
        let seen = seen.borrow();
        let (last, others) = match carried {
            true => seen
                .split_last()
                .map(|(last, others)| (Some(last), others))
                .unwrap(),
            false => (None, &seen[..]),
        };
        assert!(!others.is_empty(), "{carried}: {seen:?}");
        for (path, held, there) in others {
            assert_ne!(*path, changed_last(), "{carried}: {seen:?}");
            assert_eq!(
                held.as_deref(),
                Some("the password here"),
                "{carried}: {path:?}"
            );
            assert!(!there, "{carried}: {path:?}");
        }
        match last {
            Some((path, ..)) => {
                assert_eq!(*path, changed_last());
                assert_eq!(
                    std::fs::read_to_string(&password).unwrap(),
                    "the password of the archive"
                );
            }
            None => assert!(!node.exists(), "{seen:?}"),
        }
    }
}

/// The form of a temporary name of a restore is reserved, in any case. The check of an archive
/// refuses a path with a part in it, as the temporary name of the password, a directory at it with
/// a file below, the name of the fallback of an older build beside it, the same in upper or mixed
/// case, which a directory that folds case takes for it, and `ſ` for `s` under `generations/`. So no
/// placement clears a carried path. A name with `restoring` that is not its extension passes.
/// Breaks: drop the refusal of the check; compare the extension in lower case alone.
#[test]
fn the_temporary_form_is_reserved_in_an_archive() {
    for refused in [
        "secrets/node/tls_pkcs12_password.restoring",
        "secrets/node/tls_pkcs12_password.restoring/x",
        "secrets/node/tls_pkcs12_password.1.restoring",
        "pki/server.restoring",
        "generations/1/server.restoring",
        "secrets/node/tls_pkcs12_password.RESTORING/x",
        "secrets/node/tls_pkcs12_password.Restoring",
        "generations/1/server.re\u{17f}toring",
    ] {
        let error = check_path(Path::new(refused)).expect_err(refused);
        assert!(
            error.to_string().contains(last::TEMPORARY_REFUSAL),
            "{refused}: {error}"
        );
    }
    for passes in [
        "secrets/node/restoring.txt",
        "generations/1/restoring",
        "generations/1/server.restorings",
        "generations/1/server.restorin",
    ] {
        check_path(Path::new(passes)).unwrap();
    }
}

/// A directory at the path of the password of the PKCS #12 file, empty, where the archive owns
/// `secrets/` and carries no password: the first sweep removes it as any directory that the
/// archive does not carry, so the last step has nothing to remove and each run finishes. Break:
/// keep a directory at the path of the deferred file in the first sweep, and the last step fails.
#[test]
fn a_directory_at_the_path_of_the_password_does_not_stop_the_restore() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let password = what.state_root.join(changed_last());
    std::fs::create_dir_all(&password).unwrap();
    for run in 0..2 {
        let pinned = PinnedRoot::open(&what.state_root).unwrap();
        put_in_place(&staged, &pinned).unwrap_or_else(|error| panic!("run {run}: {error}"));
        assert!(!password.exists(), "run {run}");
    }
}

/// The room check before the mark counts the blocks of a file that the sweep removes as free, but
/// not those of the password of the PKCS #12 file, which goes after every other write. Here a
/// password of 1 MiB that the archive does not carry leaves the room needed as it is, while a
/// file of 1 MiB beside it lowers it by its blocks. Break: count the blocks of the password too.
#[test]
fn the_room_check_does_not_count_the_password_that_goes_last() {
    use crate::backup::staging::hooks::FREE;
    const MIB: usize = 1024 * 1024;
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let node = what.state_root.join("secrets/node");
    std::fs::create_dir_all(&node).unwrap();
    let pinned = PinnedRoot::open(&what.state_root).unwrap();
    let needed = |files: &[&str]| {
        for name in ["tls_pkcs12_password", "extra"] {
            let _ = std::fs::remove_file(node.join(name));
        }
        for name in files {
            std::fs::write(node.join(name), vec![7u8; MIB]).unwrap();
        }
        let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
        FREE.with(|hook| *hook.borrow_mut() = vec![(what.state_root.clone(), 0)]);
        let refused = room_before_mark(&staged, &pinned).unwrap_err().to_string();
        FREE.with(|hook| hook.borrow_mut().clear());
        let words = refused.split("needs ").nth(1).unwrap_or_default();
        words
            .split(' ')
            .next()
            .and_then(|count| count.parse::<u64>().ok())
            .unwrap_or_else(|| panic!("{refused}"))
    };
    let alone = needed(&[]);
    assert_eq!(needed(&["tls_pkcs12_password"]), alone);
    let blocks = {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::write(node.join("extra"), vec![7u8; MIB]).unwrap();
        std::fs::metadata(node.join("extra")).unwrap().blocks() * 512
    };
    assert!(blocks > 0, "the file system of the test");
    assert_eq!(needed(&["extra"]), alone.saturating_sub(blocks));
}

/// A secret whose name has the reserved form, in lower case as `server.restoring`, which can be a
/// bundle that the node uses, or in another case as `other.RESTORING`, makes the backup refuse with
/// words that name it and say what to do. The archive that stood at the path keeps its bytes. A
/// name alone tells no leftover of a cut restore, so nothing is left out by its name. Break: leave
/// out a name in lower case, and the backup replaces the archive with one that lacks the bundle.
#[test]
fn a_backup_refuses_a_secret_of_the_reserved_form() {
    for name in ["server.restoring", "other.RESTORING"] {
        let (dir, what) = a_server();
        let archive = dir.path().join("backup.tar.gz");
        write(&what, &archive).unwrap();
        let before = std::fs::read(&archive).unwrap();
        std::fs::write(what.state_root.join("secrets/tsig").join(name), "a bundle").unwrap();
        let refused = write(&what, &archive).unwrap_err().to_string();
        assert!(
            refused.contains(&format!("secrets/tsig/{name}"))
                && refused.contains(last::RESERVED_IN_A_BACKUP),
            "{name}: {refused}"
        );
        assert_eq!(std::fs::read(&archive).unwrap(), before, "{name}");
    }
}
