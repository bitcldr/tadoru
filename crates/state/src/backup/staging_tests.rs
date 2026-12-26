//! The staging folders of a backup: where each goes, its mode and claim, the look at it, its
//! removal after a failure, the stale ones that a backup removes or keeps, and the room it needs.

use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use super::staging::{self, BACKUP_PREFIX, CLAIM, Folder, Place, hooks};
use super::tests::{a_server, a_server_with_telemetry};
use super::*;

/// What a backup said through its [`Report`], in order.
#[derive(Debug, Default)]
pub(super) struct Heard {
    pub(super) staging: Option<PathBuf>,
    /// The mode of the staging folder and the line of its claim, read when the backup said it.
    pub(super) made: Option<(u32, String, u32)>,
    pub(super) fell_back: Option<String>,
    pub(super) unclaimed: Option<String>,
    pub(super) partial: Option<PathBuf>,
    pub(super) stale: Vec<Stale>,
    pub(super) months: Vec<PathBuf>,
    /// What lets another account at the archive.
    pub(super) exposed: Vec<crate::Exposed>,
}

impl Report for Heard {
    fn months_wait(&mut self, lock: &Path) {
        self.months.push(lock.to_path_buf());
    }
    fn stale(&mut self, stale: &Stale) {
        self.stale.push(stale.clone());
    }
    fn staging(&mut self, folder: &Path, fell_back: Option<&str>, unclaimed: Option<&str>) {
        let mode = std::fs::metadata(folder).unwrap().permissions().mode() & 0o7777;
        let claim = folder.join(CLAIM);
        let line = std::fs::read_to_string(&claim).unwrap();
        let claim_mode = std::fs::metadata(&claim).unwrap().permissions().mode() & 0o7777;
        self.made = Some((mode, line, claim_mode));
        self.staging = Some(folder.to_path_buf());
        self.fell_back = fell_back.map(str::to_owned);
        self.unclaimed = unclaimed.map(str::to_owned);
    }
    fn partial(&mut self, path: &Path) {
        self.partial = Some(path.to_path_buf());
    }
    fn archive_opened(&mut self, _: &Path, how: &crate::Exposed) {
        self.exposed.push(how.clone());
    }
}

/// A folder at `path`, made with the mode `mode` whatever the umask.
pub(super) fn folder(path: &Path, mode: u32) -> PathBuf {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    path.to_path_buf()
}

/// The names in the folder `path`, sorted.
pub(super) fn names(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// A backup stages beside its archive in a folder of mode 0700, whatever the mode that `mkdir` and
/// the umask give, with a claim of mode 0600 that names the folder by its device and inode, and
/// the folder goes at the end.
#[test]
fn a_backup_stages_beside_its_archive_in_a_private_folder_with_its_claim() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    let mut heard = Heard::default();
    write_with(&what, &archive, &mut heard).unwrap();

    let staging = heard.staging.unwrap();
    assert_eq!(
        staging.parent(),
        Some(dir.path().canonicalize().unwrap().as_path())
    );
    assert!(
        staging
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(BACKUP_PREFIX)
    );
    let (mode, line, claim_mode) = heard.made.unwrap();
    assert_eq!(mode, 0o700, "the staging folder is wider than its owner");
    assert_eq!(claim_mode, 0o600);
    let words: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(words.first(), Some(&"tadoru-staging-1"), "{line}");
    assert_eq!(words.len(), 5, "{line}");
    assert!(heard.fell_back.is_none() && heard.unclaimed.is_none());
    assert!(
        !staging.exists(),
        "the staging folder stayed after the backup"
    );
    assert_eq!(names(dir.path()), ["backup.tar.gz", "state"]);
}

/// A folder of the archive that the group can write, with no sticky bit, is no place to stage:
/// another user could swap a folder under the writes by path. The backup stages in `TMPDIR`, says
/// why, and makes its partial archive in the folder of the archive, which it names.
#[test]
fn a_folder_of_the_archive_that_the_group_can_write_stages_in_tmpdir() {
    let (dir, what) = a_server();
    let shared = folder(&dir.path().join("shared"), 0o770);
    let temporary = folder(&dir.path().join("tmp"), 0o700);
    hooks::TEMPORARY.with(|at| *at.borrow_mut() = Some(temporary.clone()));
    let archive = shared.join("backup.tar.gz");
    let mut heard = Heard::default();
    let backed = write_with(&what, &archive, &mut heard).unwrap();

    let staging = heard.staging.unwrap();
    assert_eq!(
        staging.parent(),
        Some(temporary.canonicalize().unwrap().as_path())
    );
    let why = heard.fell_back.unwrap();
    assert!(
        why.contains("shared") && why.contains("group or other can write it"),
        "{why}"
    );
    let partial = heard.partial.unwrap();
    assert_eq!(partial.parent(), Some(shared.as_path()));
    assert!(
        partial
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(staging::ARCHIVE_PREFIX)
    );
    assert_eq!(names(&shared), ["backup.tar.gz"]);
    assert!(names(&temporary).is_empty());
    stage(&backed.archive, "0.1.0", what.passphrase.as_ref()).unwrap();
}

/// A safe folder of the archive whose parent the group can write is no place to stage either:
/// the walk tests each part of the path, and not the last alone.
#[test]
fn a_safe_folder_in_a_parent_that_the_group_can_write_stages_in_tmpdir() {
    let (dir, what) = a_server();
    let parent = folder(&dir.path().join("shared"), 0o770);
    let own = folder(&parent.join("mine"), 0o700);
    let temporary = folder(&dir.path().join("tmp"), 0o700);
    hooks::TEMPORARY.with(|at| *at.borrow_mut() = Some(temporary.clone()));
    let mut heard = Heard::default();
    write_with(&what, &own.join("backup.tar.gz"), &mut heard).unwrap();

    assert_eq!(
        heard.staging.unwrap().parent(),
        Some(temporary.canonicalize().unwrap().as_path()),
        "the backup staged beside an archive whose parent another user can change"
    );
    assert!(heard.fell_back.unwrap().contains("shared"));
    assert_eq!(names(&own), ["backup.tar.gz"]);
}

/// Where `TMPDIR` is not safe either, the backup refuses before any copy, and names the part of
/// each path that failed.
#[test]
fn a_backup_with_no_safe_place_refuses_and_names_both_parts() {
    let (dir, what) = a_server();
    let shared = folder(&dir.path().join("shared"), 0o770);
    let open = folder(&dir.path().join("open"), 0o777);
    let temporary = folder(&open.join("tmp"), 0o700);
    hooks::TEMPORARY.with(|at| *at.borrow_mut() = Some(temporary.clone()));
    let error = write_with(&what, &shared.join("backup.tar.gz"), &mut Heard::default())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("shared") && error.contains("open"),
        "{error}"
    );
    assert!(names(&shared).is_empty() && names(&temporary).is_empty());

    // A folder that another user owns is the same, here by a walk that takes this user for
    // another one.
    hooks::WALKER.with(|me| *me.borrow_mut() = Some(rustix::process::geteuid().as_raw() + 1));
    let own = folder(&dir.path().join("own"), 0o700);
    let safe = folder(&dir.path().join("safe"), 0o700);
    hooks::TEMPORARY.with(|at| *at.borrow_mut() = Some(safe.clone()));
    let error = write_with(&what, &own.join("backup.tar.gz"), &mut Heard::default())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("owns it") && error.contains("TMPDIR"),
        "{error}"
    );
}

/// Give the backups on this thread volumes that ignore owners at `folders` and in them.
fn without_owners(folders: &[&Path]) {
    use crate::access_lists::{Reads, hooks::reads::give};
    let folders: Vec<PathBuf> = folders
        .iter()
        .map(|folder| folder.canonicalize().unwrap())
        .collect();
    give(Some(Reads {
        list: Box::new(|_| Ok(Vec::new())),
        volume: Box::new(move |_, path| {
            let real = path.canonicalize().unwrap();
            Ok(folders.iter().find(|at| real.starts_with(at)).cloned())
        }),
        pause: Box::new(|_| {}),
    }));
}

/// A folder of the archive on a volume that ignores owners is no place to stage: each account could
/// read the clear accounts there. The backup stages in `TMPDIR`, says why, and says that each
/// account can read the archive. Break: no look at the volume of the place.
#[test]
fn a_folder_of_the_archive_on_a_volume_without_owners_stages_in_tmpdir() {
    let (dir, what) = a_server();
    let disk = folder(&dir.path().join("disk"), 0o700);
    let temporary = folder(&dir.path().join("tmp"), 0o700);
    hooks::TEMPORARY.with(|at| *at.borrow_mut() = Some(temporary.clone()));
    without_owners(&[&disk]);
    let mut heard = Heard::default();
    write_with(&what, &disk.join("backup.tar.gz"), &mut heard).unwrap();

    let temporary = temporary.canonicalize().unwrap();
    assert_eq!(heard.staging.unwrap().parent(), Some(temporary.as_path()));
    let why = heard.fell_back.unwrap();
    assert!(why.contains("its volume ignores the owners"), "{why}");
    let volume = crate::Exposed::Volume(disk.canonicalize().unwrap());
    assert_eq!(heard.exposed, [volume]);
    assert_eq!(names(&disk), ["backup.tar.gz"]);

    // A `TMPDIR` on such a volume does not matter where the folder of the archive is safe.
    let own = folder(&dir.path().join("own"), 0o700);
    without_owners(&[&temporary]);
    let mut heard = Heard::default();
    write_with(&what, &own.join("backup.tar.gz"), &mut heard).unwrap();
    let own = own.canonicalize().unwrap();
    assert_eq!(heard.staging.unwrap().parent(), Some(own.as_path()));
    assert_eq!((heard.fell_back, heard.exposed), (None, Vec::new()));
}

/// Where the volume of `TMPDIR` ignores owners too, the backup refuses before it makes a staging
/// folder or a copy, with both ways out. Break: the look at the volume of the first place alone.
#[test]
fn a_backup_with_both_places_on_volumes_without_owners_refuses() {
    let (dir, what) = a_server();
    let disk = folder(&dir.path().join("disk"), 0o700);
    let temporary = folder(&dir.path().join("tmp"), 0o700);
    hooks::TEMPORARY.with(|at| *at.borrow_mut() = Some(temporary.clone()));
    without_owners(&[&disk, &temporary]);
    let mut heard = Heard::default();
    let error = write_with(&what, &disk.join("backup.tar.gz"), &mut heard)
        .unwrap_err()
        .to_string();
    for (folder, volume) in [(&disk, "disk"), (&temporary, "tmp")] {
        let folder = folder.canonicalize().unwrap();
        let way = format!("sudo diskutil enableOwnership {}", folder.display());
        assert!(error.contains(&way), "{volume}: {error}");
    }
    let other = "Write the archive into a folder that only this user and root can change, or give \
                 TMPDIR such a folder";
    assert!(error.contains(other), "{error}");
    assert!(heard.staging.is_none());
    assert!(names(&disk).is_empty() && names(&temporary).is_empty());
}

/// A link on the path of the archive is followed to its target, and the target decides: a safe
/// one stages beside the archive, and one in a folder that the group can write stages in `TMPDIR`.
#[test]
fn a_link_on_the_path_of_the_archive_is_judged_by_its_target() {
    let (dir, what) = a_server();
    let safe = folder(&dir.path().join("safe"), 0o700);
    std::os::unix::fs::symlink(&safe, dir.path().join("to-safe")).unwrap();
    let mut heard = Heard::default();
    write_with(&what, &dir.path().join("to-safe/backup.tar.gz"), &mut heard).unwrap();
    assert_eq!(
        heard.staging.unwrap().parent(),
        Some(safe.canonicalize().unwrap().as_path())
    );

    let shared = folder(&dir.path().join("shared"), 0o770);
    std::os::unix::fs::symlink(&shared, dir.path().join("to-shared")).unwrap();
    let temporary = folder(&dir.path().join("tmp"), 0o700);
    hooks::TEMPORARY.with(|at| *at.borrow_mut() = Some(temporary.clone()));
    let mut heard = Heard::default();
    write_with(
        &what,
        &dir.path().join("to-shared/backup.tar.gz"),
        &mut heard,
    )
    .unwrap();
    assert!(heard.fell_back.unwrap().contains("shared"));
    assert_eq!(names(&shared), ["backup.tar.gz"]);
}

/// A staging folder that another name takes during the backup stops it before the checksums and
/// the tar, and the error names the folder. The files of the swapped folder never reach the
/// archive.
#[test]
fn a_staging_folder_swapped_during_the_backup_stops_it() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    let place = dir.path().canonicalize().unwrap();
    let moved = dir.path().join("moved");
    let moved_to = moved.clone();
    crate::backup::hooks::AFTER_DATABASES.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let staging = std::fs::read_dir(&place)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| {
                    path.file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with(BACKUP_PREFIX)
                })
                .unwrap();
            // A copy of mode 0777 in its place, so each later write by path still lands.
            std::fs::rename(&staging, &moved_to).unwrap();
            let copied = std::process::Command::new("cp")
                .arg("-a")
                .arg(&moved_to)
                .arg(&staging)
                .status()
                .unwrap();
            assert!(copied.success());
            std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o777)).unwrap();
        }))
    });
    let error = write_with(&what, &archive, &mut Heard::default())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("is no longer the staging folder that this run made"),
        "{error}"
    );
    assert!(error.contains(BACKUP_PREFIX), "{error}");
    assert!(!archive.exists());
    assert!(moved.exists());
}

/// The room of the peak, read before any copy: a place with too little free room refuses with the
/// bytes it needs, and nothing is staged.
#[test]
fn a_place_with_too_little_room_refuses_before_any_copy() {
    let (dir, what) = a_server_with_telemetry();
    let place = dir.path().canonicalize().unwrap();
    hooks::FREE.with(|free| free.borrow_mut().push((place.clone(), 1024)));
    let error = write_with(
        &what,
        &dir.path().join("backup.tar.gz"),
        &mut Heard::default(),
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("has 1024 bytes free") && error.contains("needs"),
        "{error}"
    );
    assert_eq!(names(dir.path()), ["state"]);
}

/// The bytes that the refusal of a room check says the run needs.
fn needed(error: &str) -> u64 {
    let (_, after) = error.split_once(" needs ").unwrap();
    after.split_whitespace().next().unwrap().parse().unwrap()
}

/// With a passphrase the sealed copy of the accounts stands beside their clear snapshot during the
/// seal, so the peak counts the state file twice: beside the archive, and in `TMPDIR`, free room
/// just under the peak refuses, and free room at it passes. The clear snapshot is gone after the
/// seal, before the tree and its part are copied.
#[test]
fn the_room_with_a_passphrase_counts_the_sealed_accounts_beside_the_clear_ones() {
    let (dir, what) = a_server();
    let place = dir.path().canonicalize().unwrap();
    let state_file = std::fs::metadata(what.state_root.join(&state_file_names()[0]))
        .unwrap()
        .len();
    let archive = dir.path().join("backup.tar.gz");
    hooks::FREE.with(|free| free.borrow_mut().push((place.clone(), 0)));
    let need = needed(
        &write_with(&what, &archive, &mut Heard::default())
            .unwrap_err()
            .to_string(),
    );
    // The peak twice, once staged and once as the archive, and each holds the state file twice.
    assert!(
        need >= 4 * state_file + staging::SLACK,
        "the room counts the accounts once: {need} for a state file of {state_file} bytes"
    );
    hooks::FREE.with(|free| *free.borrow_mut() = vec![(place.clone(), need - 1)]);
    assert!(write_with(&what, &archive, &mut Heard::default()).is_err());
    hooks::FREE.with(|free| *free.borrow_mut() = vec![(place.clone(), need)]);
    let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let looked = std::rc::Rc::clone(&seen);
    tree::AFTER_TREE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let staging = std::fs::read_dir(&place)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| {
                    path.file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with(BACKUP_PREFIX)
                })
                .unwrap();
            let accounts = accounts_entry();
            looked.borrow_mut().extend([
                staging.join("sealed").join(&accounts).exists(),
                staging.join(&accounts).exists(),
            ]);
        }))
    });
    write_with(&what, &archive, &mut Heard::default()).unwrap();
    assert_eq!(
        *seen.borrow(),
        [true, false],
        "the clear snapshot of the accounts stayed after its seal, or no sealed copy stands"
    );

    // In `TMPDIR` on a file system of its own, the staged copies need the peak there, and the
    // archive its room in the folder of the archive.
    let shared = folder(&dir.path().join("shared"), 0o770);
    let temporary = folder(&dir.path().join("tmp"), 0o700);
    hooks::TEMPORARY.with(|at| *at.borrow_mut() = Some(temporary.clone()));
    hooks::APART.with(|apart| *apart.borrow_mut() = true);
    let real = temporary.canonicalize().unwrap();
    hooks::FREE.with(|free| *free.borrow_mut() = vec![(real.clone(), 0)]);
    let archive = shared.join("backup.tar.gz");
    let need = needed(
        &write_with(&what, &archive, &mut Heard::default())
            .unwrap_err()
            .to_string(),
    );
    assert!(
        need >= 2 * state_file + staging::SLACK,
        "{need} for {state_file}"
    );
    hooks::FREE.with(|free| *free.borrow_mut() = vec![(real.clone(), need - 1)]);
    assert!(write_with(&what, &archive, &mut Heard::default()).is_err());
    hooks::FREE.with(|free| *free.borrow_mut() = vec![(real.clone(), need), (shared.clone(), 0)]);
    let error = write_with(&what, &archive, &mut Heard::default())
        .unwrap_err()
        .to_string();
    assert!(error.contains("the archive of the backup"), "{error}");
    let archived = needed(&error);
    assert!(archived >= 2 * state_file + staging::SLACK, "{archived}");
    hooks::FREE.with(|free| {
        *free.borrow_mut() = vec![(real.clone(), need), (shared.clone(), archived)];
    });
    write_with(&what, &archive, &mut Heard::default()).unwrap();
}

/// Where `TMPDIR` and the folder of the archive are on one file system, the staged copies and the
/// archive stand there together: free room that meets each of their bounds alone, but not their
/// sum, refuses before any copy, and free room at the sum passes.
#[test]
fn tmpdir_on_the_file_system_of_the_archive_needs_the_staging_and_the_archive_together() {
    let (dir, what) = a_server();
    let shared = folder(&dir.path().join("shared"), 0o770);
    let temporary = folder(&dir.path().join("tmp"), 0o700);
    hooks::TEMPORARY.with(|at| *at.borrow_mut() = Some(temporary.clone()));
    let real = temporary.canonicalize().unwrap();
    let archive = shared.join("backup.tar.gz");
    let refusal = |free: Vec<(PathBuf, u64)>| {
        hooks::FREE.with(|at| *at.borrow_mut() = free);
        write_with(&what, &archive, &mut Heard::default())
            .unwrap_err()
            .to_string()
    };
    // Each bound alone, as two file systems take them.
    hooks::APART.with(|apart| *apart.borrow_mut() = true);
    let staged = needed(&refusal(vec![(real.clone(), 0)]));
    let archived = needed(&refusal(vec![(real.clone(), staged), (shared.clone(), 0)]));
    hooks::APART.with(|apart| *apart.borrow_mut() = false);

    let each = staged.max(archived);
    let error = refusal(vec![(real.clone(), each), (shared.clone(), each)]);
    assert!(
        error.contains("its staged copies and its archive"),
        "free room that meets each bound alone passed: {error}"
    );
    let both = needed(&error);
    assert_eq!(both, staged + archived - staging::SLACK, "{error}");
    hooks::FREE.with(|at| *at.borrow_mut() = vec![(real.clone(), both), (shared.clone(), both)]);
    write_with(&what, &archive, &mut Heard::default()).unwrap();
}

/// The room counts each file that the backup stages: the state file, whose size bounds each copy of
/// a part, with its `-wal`, the generations, the secrets and the tree. Beside the archive the place
/// holds the staged copies and the archive, so it needs them twice, and the files here are large
/// enough that a count which drops any of them falls below that. `telemetry.sqlite`, the query log
/// of an older build, is never copied, so the room is the same with it large or gone. Break: count
/// the old file with its `-wal`, and the room grows with it.
#[test]
fn the_room_counts_the_generations_the_secrets_and_the_tree_and_not_the_old_log() {
    let (dir, what) = a_server_with_telemetry();
    let tree = super::tree_tests::a_tree(&what.state_root);
    let mib = 1024 * 1024;
    // Sparse, so the sizes are large and the disk holds little.
    let grow = |path: &Path, bytes: u64| {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)
            .unwrap();
        file.set_len(bytes).unwrap();
    };
    grow(&tree.join("rollups/2026-12.rollup"), 32 * mib);
    grow(&what.state_root.join("generations/1/server.toml"), 16 * mib);
    grow(&what.state_root.join("secrets/tsig/key"), 8 * mib);
    let size = |path: &Path| std::fs::metadata(path).map_or(0, |found| found.len());
    let with_wal = |path: PathBuf| {
        let mut wal = path.clone().into_os_string();
        wal.push("-wal");
        size(&path) + size(Path::new(&wal))
    };
    let state_file = with_wal(what.state_root.join(&state_file_names()[0]));
    let months = ::query_log::backup::tree_bytes(&what.state_root).unwrap();
    assert!(months >= 32 * mib, "the tree counts {months} bytes");
    let files = 16 * mib + 8 * mib + months;

    let place = dir.path().canonicalize().unwrap();
    let need = || {
        hooks::FREE.with(|free| *free.borrow_mut() = vec![(place.clone(), 0)]);
        let error = write_with(
            &what,
            &dir.path().join("backup.tar.gz"),
            &mut Heard::default(),
        )
        .unwrap_err()
        .to_string();
        needed(&error)
    };
    let old = what.state_root.join(::query_log::FILE);
    let old_wal = what.state_root.join(format!("{}-wal", ::query_log::FILE));
    grow(&old, 64 * mib);
    grow(&old_wal, 64 * mib);
    let beside = need();
    let staged = state_file + files;
    assert!(
        beside >= 2 * staged + staging::SLACK,
        "the room drops a file: {beside} for {staged} staged bytes, the tree {months}"
    );
    std::fs::remove_file(&old).unwrap();
    std::fs::remove_file(&old_wal).unwrap();
    assert_eq!(need(), beside, "the old query log takes no room");
}

/// A failure at the publication of the archive removes the partial archive and the staging folder,
/// and leaves the archive that the name held before. The partial archive has mode 0600, inside the
/// staging folder of 0700 beside the archive, and in the folder of the archive where the backup
/// stages in `TMPDIR`, which the report names as it is made.
#[test]
fn a_failed_publication_leaves_the_old_archive_and_nothing_else() {
    for name in ["x.tar.gz", "y.tar"] {
        let (dir, what) = a_server();
        let out = folder(&dir.path().join("out"), 0o700);
        let archive = out.join(name);
        std::fs::write(&archive, b"the archive of before").unwrap();
        let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
        let looked = std::rc::Rc::clone(&seen);
        hooks::PUBLISHING.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |partial: &Path| {
                let mode = |path: &Path| std::fs::metadata(path).unwrap().mode() & 0o7777;
                let parent = partial.parent().unwrap().to_path_buf();
                *looked.borrow_mut() = Some((mode(partial), mode(&parent), parent));
                Err(StoreError::failed(
                    "publishing the archive",
                    &"a test failed it",
                ))
            }))
        });
        let error = write_with(&what, &archive, &mut Heard::default())
            .unwrap_err()
            .to_string();
        assert!(error.contains("a test failed it"), "{error}");
        let (mode, parent_mode, parent) = seen.borrow_mut().take().unwrap();
        assert_eq!((mode, parent_mode), (0o600, 0o700), "{name}");
        assert!(
            parent
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(BACKUP_PREFIX),
            "the partial archive is not in the staging folder: {}",
            parent.display()
        );
        assert_eq!(names(&out), [name]);
        assert_eq!(std::fs::read(&archive).unwrap(), b"the archive of before");
    }

    // In `TMPDIR`, the partial archive stands in the folder of the archive, and a removal of it
    // that fails names it in the error.
    let (dir, what) = a_server();
    let shared = folder(&dir.path().join("shared"), 0o770);
    let temporary = folder(&dir.path().join("tmp"), 0o700);
    hooks::TEMPORARY.with(|at| *at.borrow_mut() = Some(temporary.clone()));
    hooks::PUBLISHING.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|partial: &Path| {
            std::fs::remove_file(partial).unwrap();
            folder(&partial.join("held"), 0o700);
            Err(StoreError::failed(
                "publishing the archive",
                &"a test failed it",
            ))
        }))
    });
    let mut heard = Heard::default();
    let error = write_with(&what, &shared.join("backup.tar.gz"), &mut heard)
        .unwrap_err()
        .to_string();
    let partial = heard.partial.unwrap();
    assert!(
        error.contains("a test failed it")
            && error.contains(&format!("The partial archive {} stays", partial.display())),
        "{error}"
    );
    assert!(names(&temporary).is_empty());
}

/// A removal of the staging folder that fails after a failed backup is in the error, with the
/// cause of the failure and the folder that stays.
#[test]
fn a_failed_removal_of_the_staging_folder_is_in_the_error() {
    let (dir, what) = a_server();
    hooks::PUBLISHING.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|_: &Path| {
            Err(StoreError::failed(
                "publishing the archive",
                &"a test failed it",
            ))
        }))
    });
    hooks::REMOVING.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|_: &Path| {
            Err(StoreError::failed(
                "removing a staging folder",
                &"a test kept it",
            ))
        }))
    });
    let mut heard = Heard::default();
    let error = write_with(&what, &dir.path().join("backup.tar.gz"), &mut heard)
        .unwrap_err()
        .to_string();
    let staging = heard.staging.unwrap();
    assert!(
        error.contains("a test failed it")
            && error.contains("a test kept it")
            && error.contains(&format!("The staging folder {} stays", staging.display())),
        "{error}"
    );
    assert!(staging.exists());
}

/// A staging folder of a backup as a run that stopped left it: mode 0700, and a claim of mode 0600
/// with the line of `host` and `boot`, naming the inode `inode` where it is given, else its own.
fn left(place: &Path, name: &str, host: &str, boot: &str, inode: Option<u64>) -> PathBuf {
    let path = folder(&place.join(name), 0o700);
    let stat = std::fs::metadata(&path).unwrap();
    let claim = path.join(CLAIM);
    std::fs::write(
        &claim,
        format!(
            "tadoru-staging-1 {} {} {host} {boot}\n",
            stat.dev(),
            inode.unwrap_or(stat.ino())
        ),
    )
    .unwrap();
    std::fs::set_permissions(&claim, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(path.join("archive.partial"), b"half an archive").unwrap();
    path
}

/// The test that kept the folder `name`, among `found`.
fn kept<'a>(found: &'a [Stale], name: &str) -> &'a str {
    found
        .iter()
        .find_map(|stale| match stale {
            Stale::Kept(path, why) if path.ends_with(name) => Some(why.as_str()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{name} was not kept: {found:?}"))
}

/// A backup removes a folder of its prefix only where the claim proves it stale: of this user with
/// mode 0700, a claim of this user with mode 0600 and one name, a line that names the folder and
/// this host, and a free lock. Each other folder stays, with the test that kept it.
#[test]
fn a_backup_removes_only_the_staging_folders_that_their_claim_proves_stale() {
    let dir = tempfile::tempdir().unwrap();
    let place_path = dir.path().canonicalize().unwrap();
    let host = staging::host_name();
    let boot = "a-boot";
    let stale_one = left(&place_path, ".tadoru-backup-stale", &host, boot, None);
    let renamed = folder(&place_path.join(".tadoru-backup-renamed"), 0o700);
    std::fs::write(renamed.join("data"), b"the folder of another run").unwrap();
    left(&place_path, ".tadoru-backup-inode", &host, boot, Some(1));
    left(
        &place_path,
        ".tadoru-backup-host",
        "another-host",
        boot,
        None,
    );
    let outside = folder(&place_path.join("outside"), 0o700);
    std::fs::write(outside.join("file"), b"outside").unwrap();
    std::os::unix::fs::symlink(&outside, place_path.join(".tadoru-backup-link")).unwrap();
    // A live backup of another boot of a host of this name, on a shared folder: its lock holds.
    let other_boot = left(
        &place_path,
        ".tadoru-backup-boot",
        &host,
        "another-boot",
        None,
    );
    let held = std::fs::File::open(other_boot.join(CLAIM)).unwrap();
    rustix::fs::flock(&held, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();

    let place = Place::for_backup(&place_path).unwrap();
    let live = Folder::make(&place, BACKUP_PREFIX, true).unwrap();
    let found = staging::stale(&place, BACKUP_PREFIX, true).unwrap();

    assert!(
        found.contains(&Stale::Removed(stale_one.clone())),
        "{found:?}"
    );
    assert!(!stale_one.exists());
    assert!(kept(&found, ".tadoru-backup-renamed").contains("no claim"));
    assert!(renamed.join("data").exists());
    assert!(kept(&found, ".tadoru-backup-inode").contains("another folder"));
    assert!(kept(&found, ".tadoru-backup-host").contains("another-host"));
    assert!(kept(&found, ".tadoru-backup-link").contains("link"));
    assert!(
        outside.join("file").exists(),
        "a link under the prefix was followed"
    );
    assert!(kept(&found, ".tadoru-backup-boot").contains("holds its claim"));
    let live_name = live
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(kept(&found, &live_name).contains("holds its claim"));
    assert!(live.path().exists());
    drop(held);
}

/// A host with no name, or with a name that holds a space, which would split the words of the
/// line, leaves the claim of its staging folder empty, and says why. No later backup can prove
/// such a folder stale, and the manifest names no node either.
#[test]
fn a_host_with_no_name_leaves_its_claim_empty() {
    for host in ["", "a b"] {
        let (dir, what) = a_server_with_telemetry();
        super::tree_tests::a_tree(&what.state_root);
        hooks::HOST.with(|name| *name.borrow_mut() = Some(host.to_owned()));
        let mut heard = Heard::default();
        let backed = write_with(&what, &dir.path().join("backup.tar.gz"), &mut heard).unwrap();
        let (_, line, _) = heard.made.unwrap();
        assert_eq!(line, "", "a claim of the host {host:?} holds a line");
        let why = heard.unclaimed.unwrap();
        assert!(why.contains("no name") && why.contains("by hand"), "{why}");
        assert!(backed.manifest.telemetry_copied_at.is_some());
        assert_eq!(backed.manifest.node, None, "the host {host:?}");

        let place = Place::for_backup(dir.path()).unwrap();
        let first = Folder::make(&place, BACKUP_PREFIX, true).unwrap();
        assert!(first.unclaimed().unwrap().contains("no name"));
        assert_eq!(std::fs::read(first.path().join(CLAIM)).unwrap(), b"");
    }
}

/// On a host with no `/proc`, as on macOS, the claim still names the host, by `uname`, and the
/// boot as unknown. A later backup then removes the staging folder that a backup which stopped
/// left there.
#[test]
fn a_host_with_no_proc_removes_the_staging_folder_of_a_backup_that_stopped() {
    let (dir, what) = a_server();
    let no_proc = folder(&dir.path().join("no-proc"), 0o700);
    hooks::PROC.with(|proc| *proc.borrow_mut() = Some(no_proc));
    // A backup that stops before it removes its staging folder, which keeps its claim.
    hooks::PUBLISHING.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|_: &Path| {
            Err(StoreError::failed(
                "publishing the archive",
                &"a test stopped it",
            ))
        }))
    });
    hooks::REMOVING.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|_: &Path| {
            Err(StoreError::failed(
                "removing a staging folder",
                &"a test kept it",
            ))
        }))
    });
    let archive = dir.path().join("backup.tar.gz");
    let mut heard = Heard::default();
    write_with(&what, &archive, &mut heard).unwrap_err();
    let left = heard.staging.unwrap();
    let (_, line, _) = heard.made.unwrap();
    let words: Vec<&str> = line.split_whitespace().collect();
    let host = rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        words.get(3..),
        Some(&[host.trim(), "unknown"][..]),
        "{line}"
    );
    assert!(heard.unclaimed.is_none());
    assert!(left.join(CLAIM).exists());
    hooks::PUBLISHING.with(|hook| *hook.borrow_mut() = None);
    hooks::REMOVING.with(|hook| *hook.borrow_mut() = None);

    // A claim that is still locked is one of a backup that runs, and its folder stays.
    crate::free_lock::await_free(&left.join(CLAIM));
    let mut heard = Heard::default();
    write_with(&what, &archive, &mut heard).unwrap();
    assert!(
        heard.stale.contains(&Stale::Removed(left.clone())),
        "{:?}",
        heard.stale
    );
    assert!(!left.exists());
}

/// A claim whose lock gives `EBADF`, as on a file system that takes no lock, proves nothing, so
/// the folder stays.
#[test]
fn a_claim_whose_lock_fails_proves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let place_path = dir.path().canonicalize().unwrap();
    let earlier = left(
        &place_path,
        ".tadoru-backup-earlier",
        &staging::host_name(),
        "an-earlier-boot",
        None,
    );
    let place = Place::for_backup(&place_path).unwrap();
    hooks::LOCK_FAILS.with(|fails| *fails.borrow_mut() = Some(rustix::io::Errno::BADF));
    let found = staging::stale(&place, BACKUP_PREFIX, true).unwrap();
    assert!(kept(&found, ".tadoru-backup-earlier").contains("does not lock"));
    assert!(earlier.exists());
}

/// A backup whose lock failed with `ENOLCK` leaves its claim empty, and says so. A second backup,
/// whose lock works, then keeps the folder of the first: an empty claim proves nothing.
#[test]
fn the_folder_of_a_backup_whose_lock_failed_stays_for_the_next_one() {
    let dir = tempfile::tempdir().unwrap();
    let place = Place::for_backup(dir.path()).unwrap();
    hooks::LOCK_FAILS.with(|fails| *fails.borrow_mut() = Some(rustix::io::Errno::NOLCK));
    let first = Folder::make(&place, BACKUP_PREFIX, true).unwrap();
    assert!(first.unclaimed().unwrap().contains("takes no lock"));
    assert_eq!(std::fs::read(first.path().join(CLAIM)).unwrap(), b"");
    hooks::LOCK_FAILS.with(|fails| *fails.borrow_mut() = None);

    let found = staging::stale(&place, BACKUP_PREFIX, true).unwrap();
    let name = first
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(kept(&found, &name).contains("empty"), "{found:?}");
    assert!(first.path().exists());
}

/// A backup says each stale folder that it removed or kept before it makes its own.
#[test]
fn a_backup_says_each_stale_folder_before_it_stages() {
    let (dir, what) = a_server();
    let place = dir.path().canonicalize().unwrap();
    let stale_one = left(
        &place,
        ".tadoru-backup-stale",
        &staging::host_name(),
        "a",
        None,
    );
    folder(&place.join(".tadoru-backup-kept"), 0o700);
    let mut heard = Heard::default();
    write_with(&what, &dir.path().join("backup.tar.gz"), &mut heard).unwrap();
    assert!(
        heard.stale.contains(&Stale::Removed(stale_one)),
        "{:?}",
        heard.stale
    );
    assert!(kept(&heard.stale, ".tadoru-backup-kept").contains("no claim"));
}

/// A link in the path of the archive that names a folder outside the state root at the look by the
/// path, and a folder of the state root when the backup opens it, gets the archive refused. The
/// file in the state root that has the name of the archive, here the lock of the prune, stays the
/// same file. Beside the archive the look is before the staging, and nothing is made in the state
/// root at all.
#[test]
fn an_archive_whose_folder_becomes_the_state_root_is_refused_and_replaces_no_file() {
    for below in ["", "secrets"] {
        for beside in [true, false] {
            let (dir, what) = a_server();
            let inside = what.state_root.join(below);
            let lock = inside.join("prune.lock");
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&lock)
                .unwrap();
            // Where the first folder is open to the group, the backup stages in `TMPDIR` and opens
            // the folder of the archive only for the partial archive.
            let first = folder(&dir.path().join("out"), if beside { 0o700 } else { 0o770 });
            let temporary = folder(&dir.path().join("tmp"), 0o700);
            hooks::TEMPORARY.with(|at| *at.borrow_mut() = Some(temporary.clone()));
            let alias = dir.path().join("alias");
            std::os::unix::fs::symlink(&first, &alias).unwrap();
            let turn = {
                let (alias, inside) = (alias.clone(), inside.clone());
                move || {
                    std::fs::remove_file(&alias).unwrap();
                    std::os::unix::fs::symlink(&inside, &alias).unwrap();
                }
            };
            let mut report = Turns {
                staged: false,
                turn: None,
            };
            match beside {
                true => hooks::PLACING.with(|run| *run.borrow_mut() = Some(Box::new(turn))),
                false => report.turn = Some(Box::new(turn)),
            }
            let node = std::fs::metadata(&lock).unwrap().ino();
            let before = names(&what.state_root);

            let refused = write_with(&what, &alias.join("prune.lock"), &mut report)
                .unwrap_err()
                .to_string();

            assert!(
                refused.contains("prune.lock is in the state root"),
                "{refused}"
            );
            assert_eq!(std::fs::metadata(&lock).unwrap().ino(), node, "{below:?}");
            assert_eq!(names(&what.state_root), before);
            assert_eq!(report.staged, !beside, "{below:?}");
            assert_eq!(names(&temporary), Vec::<String>::new());
        }
    }
}

/// A report that runs `turn` once the staging folder is made.
struct Turns {
    staged: bool,
    turn: Option<Box<dyn FnOnce()>>,
}

impl Report for Turns {
    fn staging(&mut self, _: &Path, _: Option<&str>, _: Option<&str>) {
        self.staged = true;
        if let Some(turn) = self.turn.take() {
            turn();
        }
    }
}

/// What a test does to the folders once the archive is whole, right before the last look.
fn at_the_end(run: impl FnOnce() + 'static) {
    let mut run = Some(run);
    hooks::PUBLISHING.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_: &Path| {
            if let Some(run) = run.take() {
                run();
            }
            Ok(())
        }))
    });
}

/// The folder of the archive `out` of a backup with an archive of before in it, beside which the
/// backup stages, or which is open to the group, so that it stages in `TMPDIR`, the folder `tmp`.
fn an_output(dir: &Path, beside: bool) -> (PathBuf, PathBuf) {
    let out = folder(&dir.join("above/out"), if beside { 0o700 } else { 0o770 });
    std::fs::write(out.join("backup.tar.gz"), b"the archive of before").unwrap();
    let temporary = folder(&dir.join("tmp"), 0o700);
    hooks::TEMPORARY.with(|at| *at.borrow_mut() = Some(temporary.clone()));
    (out, temporary)
}

/// A folder of the archive, or the directory above it, that moves into the state root once the
/// backup staged gets the archive refused, on both routes of the staging. The file that stands
/// there keeps its bytes, and no staging and no partial archive stays. Break: no look right before
/// the rename.
#[test]
fn a_folder_that_moves_into_the_state_root_gets_no_archive() {
    for beside in [true, false] {
        for whole in [true, false] {
            let (dir, what) = a_server();
            let (out, temporary) = an_output(dir.path(), beside);
            let (from, moved) = match whole {
                true => (dir.path().join("above"), "above/out"),
                false => (out.clone(), "above"),
            };
            at_the_end({
                let to = what.state_root.join("above");
                move || std::fs::rename(from, to).unwrap()
            });
            let refused = write_with(&what, &out.join("backup.tar.gz"), &mut Heard::default())
                .unwrap_err()
                .to_string();
            assert!(
                refused.contains("backup.tar.gz is in the state root"),
                "{refused}"
            );
            let moved = what.state_root.join(moved);
            assert_eq!(names(&moved), ["backup.tar.gz"], "{beside} {whole}");
            assert_eq!(
                std::fs::read(moved.join("backup.tar.gz")).unwrap(),
                b"the archive of before"
            );
            assert_eq!(names(&temporary), Vec::<String>::new());
        }
    }
}

/// The folder of `TMPDIR` that the backup stages in is looked at again right before the rename too.
/// Break: look only at the folder of the archive there.
#[test]
fn a_staging_place_that_moves_into_the_state_root_gets_no_archive() {
    let (dir, what) = a_server();
    let (out, temporary) = an_output(dir.path(), false);
    let to = what.state_root.join("tmp");
    at_the_end({
        let to = to.clone();
        move || std::fs::rename(temporary, to).unwrap()
    });
    let refused = write_with(&what, &out.join("backup.tar.gz"), &mut Heard::default())
        .unwrap_err()
        .to_string();
    assert!(refused.contains("TMPDIR, "), "{refused}");
    assert_eq!(names(&out), ["backup.tar.gz"]);
    assert_eq!(names(&to), Vec::<String>::new());
}

/// A folder of `TMPDIR` that is in the state root is refused before anything there is removed or
/// made, a stale staging folder included, and the words name `TMPDIR`. Break: look at the place of
/// the staging only where it is the folder of the archive.
#[test]
fn a_staging_place_in_the_state_root_is_refused_before_the_sweep() {
    for below in ["", "secrets"] {
        let (dir, what) = a_server();
        let (out, _) = an_output(dir.path(), false);
        let inside = what.state_root.join(below);
        std::fs::set_permissions(&inside, std::fs::Permissions::from_mode(0o700)).unwrap();
        // The link hides the place from a look at the path.
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&inside, &alias).unwrap();
        hooks::TEMPORARY.with(|at| *at.borrow_mut() = Some(alias));
        folder(&inside.join(".tadoru-backup-stale"), 0o700);
        let before = names(&inside);

        let mut heard = Heard::default();
        let refused = write_with(&what, &out.join("backup.tar.gz"), &mut heard)
            .unwrap_err()
            .to_string();

        assert!(
            refused.contains("TMPDIR, ") && refused.contains(", is in the state root"),
            "{refused}"
        );
        assert!(heard.staging.is_none() && heard.stale.is_empty());
        assert_eq!(names(&inside), before, "{below:?}");
        assert_eq!(names(&out), ["backup.tar.gz"]);
    }
}

/// Another directory took the path of the state root whose lock the run holds. The backup refuses
/// before it removes a stale staging folder or stages, whichever lock it is and however the lock was
/// taken, and the lock at the output path stays the same file. An output through a bind mount of the
/// locked root gets the same refusal, which looks at no output. No case here has one, since it needs
/// the right to mount. Breaks: no compare of the two directories; a share that does not know its
/// directory.
#[test]
fn a_state_root_that_moved_after_its_lock_refuses_before_the_staging() {
    use crate::prune_lock::PruneLock;
    for kind in ["owner", "share", "share that waited"] {
        let (dir, what) = a_server();
        PruneLock::make(&what.state_root).unwrap();
        let owner = (kind == "owner").then(|| crate::Owner::take(&what.state_root).unwrap());
        let share = match kind {
            "owner" => None,
            "share" => PruneLock::share(&what.state_root).unwrap(),
            _ => PruneLock::share_waiting(&what.state_root, || {}).unwrap(),
        };
        let (held, name) = match (&owner, &share) {
            (Some(owner), _) => (RunHold::Owner(owner), "owner.lock"),
            (None, Some(share)) => (RunHold::Share(share), "prune.lock"),
            (None, None) => unreachable!(),
        };
        let aside = dir.path().join("aside");
        std::fs::rename(&what.state_root, &aside).unwrap();
        folder(&what.state_root, 0o700);
        let lock = aside.join(name);
        let node = std::fs::metadata(&lock).unwrap().ino();
        let out = folder(&dir.path().join("out"), 0o700);
        for place in [&aside, &out] {
            folder(&place.join(".tadoru-backup-stale"), 0o700);
            let before = names(place);
            let mut heard = Heard::default();
            let refused = write_with_held(&what, &place.join(name), &mut heard, held)
                .unwrap_err()
                .to_string();
            assert!(
                refused.contains("is not the directory whose lock this backup holds"),
                "{kind}: {refused}"
            );
            assert!(heard.staging.is_none() && heard.stale.is_empty(), "{kind}");
            assert_eq!(names(place), before, "{kind}");
        }
        assert_eq!(std::fs::metadata(&lock).unwrap().ino(), node);
        assert_eq!(std::fs::read(&lock).unwrap(), b"");
    }
}

/// A folder above the archive that this user cannot pass refuses the archive, since the state root
/// can be above it, and the words name that folder. Here the folder moved into the state root and
/// closed once the backup staged, so nothing but that refusal keeps the file that stands there. A
/// closed folder outside the state root is refused too: the two do not differ from below. As root
/// no folder is closed, so the test proves nothing there and says so. Break: take a folder that
/// does not open for the end of the walk.
#[test]
fn a_folder_above_the_archive_that_does_not_open_gets_no_archive() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root passes every folder");
        return;
    }
    for beside in [true, false] {
        for inside in [true, false] {
            let (dir, what) = a_server();
            let (out, temporary) = an_output(dir.path(), beside);
            let closed = match inside {
                true => what.state_root.join("closed"),
                false => dir.path().join("closed"),
            };
            at_the_end({
                let (from, to) = (dir.path().join("above"), closed.clone());
                move || {
                    std::fs::rename(from, &to).unwrap();
                    std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o000)).unwrap();
                }
            });
            let refused = write_with(&what, &out.join("backup.tar.gz"), &mut Heard::default())
                .unwrap_err()
                .to_string();
            std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
            #[cfg(target_os = "linux")]
            assert!(
                refused.contains(&format!(
                    "{} does not let this user look above it: Permission denied",
                    closed.canonicalize().unwrap().display()
                )),
                "{refused}"
            );
            assert!(refused.contains("is not known, because"), "{refused}");
            assert_eq!(names(&closed.join("out")), ["backup.tar.gz"]);
            assert_eq!(
                std::fs::read(closed.join("out/backup.tar.gz")).unwrap(),
                b"the archive of before"
            );
            assert_eq!(names(&temporary), Vec::<String>::new());
        }
    }
}

/// A folder of the state root that a bind mount shows somewhere else is in the state root: an
/// archive through it is refused, and so is a staging there, and the files of the folder stay the
/// same. A folder of the same state root that is mounted by bind on a folder inside itself is found
/// too, and a bind mount of a folder beside the state root is not. Break: no look at the mount
/// table.
#[cfg(target_os = "linux")]
#[test]
fn a_bind_mount_of_a_folder_of_the_state_root_gets_no_archive() {
    use super::mounts::tests::namespaces::{in_a_namespace, mounted, unmounted};
    in_a_namespace(
        "backup::staging_tests::a_bind_mount_of_a_folder_of_the_state_root_gets_no_archive",
        || {
            // Root of the machine is another user in the namespace, and it owns `/`.
            let owner = std::fs::metadata("/").unwrap().uid();
            hooks::WALKER.with(|me| *me.borrow_mut() = Some(owner));
            for (source, temporary) in [
                ("state/generations", false),
                ("state/generations", true),
                ("beside", false),
                ("beside", true),
            ] {
                let (dir, what) = a_server();
                let (out, _) = an_output(dir.path(), !temporary);
                folder(&dir.path().join("beside"), 0o700);
                let state = what.state_root.file_name().unwrap().to_str().unwrap();
                let source = dir.path().join(source.replace("state", state));
                std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o700)).unwrap();
                let shown = folder(&dir.path().join("shown"), 0o700);
                mounted(&["--bind"], &source, &shown);
                let archive = match temporary {
                    true => {
                        hooks::TEMPORARY.with(|at| *at.borrow_mut() = Some(shown.clone()));
                        out.join("backup.tar.gz")
                    }
                    false => shown.join("backup.tar.gz"),
                };
                std::fs::write(&archive, b"a file of the server").unwrap();
                let before = names(&source);

                let done = write_with(&what, &archive, &mut Heard::default());

                match source.ends_with("beside") {
                    true => drop(done.unwrap()),
                    false => {
                        let refused = done.unwrap_err().to_string();
                        assert!(refused.contains("is in the state root"), "{refused}");
                        assert_eq!(refused.contains("TMPDIR"), temporary, "{refused}");
                        assert_eq!(std::fs::read(&archive).unwrap(), b"a file of the server");
                    }
                }
                assert_eq!(names(&source), before);
                unmounted(&shown);
            }

            let (_dir, what) = a_server();
            let pki = folder(&what.state_root.join("pki"), 0o700);
            let inner = folder(&pki.join("inner"), 0o700);
            mounted(&["--bind"], &pki, &inner);
            let archive = inner.join("backup.tar.gz");
            let opened = std::os::fd::OwnedFd::from(std::fs::File::open(&inner).unwrap());
            let stat = rustix::fs::fstat(&opened).unwrap();
            let state =
                sqlite_base::open::identity_of(&rustix::fs::stat(&what.state_root).unwrap());
            assert_eq!(
                sqlite_base::open::identity_of(&stat),
                sqlite_base::open::identity_of(&rustix::fs::stat(&pki).unwrap())
            );
            assert_eq!(crate::above::first_of(&opened, &[state]).unwrap(), Some(0));
            drop(opened);
            write_with(&what, &archive, &mut Heard::default()).unwrap_err();
            unmounted(&inner);
        },
    );
}

/// The last reads get the manifest of the whole archive, and an error of the last step leaves the
/// archive of before and no staging. Break: the rename before that step.
#[test]
fn an_error_of_the_last_step_leaves_the_archive_of_before() {
    struct Refuses(Option<usize>);
    impl Report for Refuses {
        fn ready(&mut self, manifest: &Manifest) {
            self.0 = Some(manifest.entries.len());
        }
        fn last(&mut self) -> Result<(), StoreError> {
            Err(StoreError::failed("the last look", &"a test failed it"))
        }
    }
    let (dir, what) = a_server();
    let out = folder(&dir.path().join("out"), 0o700);
    let archive = out.join("backup.tar.gz");
    std::fs::write(&archive, b"the archive of before").unwrap();
    let mut report = Refuses(None);
    let refused = write_with(&what, &archive, &mut report).unwrap_err();
    assert!(
        refused.to_string().contains("a test failed it"),
        "{refused}"
    );
    assert!(report.0.is_some_and(|entries| entries > 0));
    assert_eq!(names(&out), ["backup.tar.gz"]);
    assert_eq!(std::fs::read(&archive).unwrap(), b"the archive of before");
}

/// A report whose last reads end with `turn`, which gets the path of the partial archive.
struct Reads<F: FnMut(&Path)> {
    partial: Option<PathBuf>,
    turn: F,
}

impl<F: FnMut(&Path)> Report for Reads<F> {
    fn partial(&mut self, path: &Path) {
        self.partial = Some(path.to_path_buf());
    }
    fn ready(&mut self, _: &Manifest) {
        (self.turn)(self.partial.as_deref().unwrap());
    }
}

/// The looks at the partial archive and at its folder come after the last reads. Another file that
/// takes the name of the partial archive during them is not published, and a folder that moves into
/// the state root gets no archive. Breaks: one of the two looks before the last reads.
#[test]
fn a_change_during_the_last_reads_publishes_nothing() {
    for moves in [true, false] {
        let (dir, what) = a_server();
        let (out, temporary) = an_output(dir.path(), false);
        let to = what.state_root.join("out");
        let mut report = Reads {
            partial: None,
            turn: |partial: &Path| match moves {
                true => std::fs::rename(&out, &to).unwrap(),
                false => {
                    std::fs::remove_file(partial).unwrap();
                    std::fs::write(partial, b"another file").unwrap();
                }
            },
        };
        let refused = write_with(&what, &out.join("backup.tar.gz"), &mut report)
            .unwrap_err()
            .to_string();
        let said = match moves {
            true => "is in the state root",
            false => "is no longer the archive that this backup wrote",
        };
        assert!(refused.contains(said), "{refused}");
        let out = if moves { &to } else { &out };
        assert_eq!(names(out), ["backup.tar.gz"]);
        assert_eq!(
            std::fs::read(out.join("backup.tar.gz")).unwrap(),
            b"the archive of before"
        );
        assert_eq!(names(&temporary), Vec::<String>::new());
    }
}
