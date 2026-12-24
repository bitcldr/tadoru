//! The tests of the archive of a bug report.

use std::io::Read as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

use super::*;

const AT: UnixSeconds = UnixSeconds::new(1_800_000_000);

fn files() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("README.txt", b"read it\n".to_vec()),
        ("a.json", b"{}".to_vec()),
    ]
}

fn write_to(path: &Path, roots: &[&Path]) -> Result<(), DebugArchiveError> {
    write(path, roots, "report-1", &files(), AT)
}

fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// The archive holds each file in its folder, and its headers name no user. The file is a new one
/// that only its owner reads. Breaks: another mode, the uid of this process in a header.
#[test]
fn an_archive_holds_its_files_and_only_its_owner_reads_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("report.tar.gz");
    write_to(&path, &[]).unwrap();
    let held = std::fs::metadata(&path).unwrap();
    assert_eq!(held.permissions().mode() & 0o7777, 0o600);
    assert_eq!(held.uid(), rustix::process::geteuid().as_raw());

    let gzip = flate2::read::GzDecoder::new(std::fs::File::open(&path).unwrap());
    let mut archive = tar::Archive::new(gzip);
    let mut read = Vec::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let header = entry.header().clone();
        assert_eq!(header.mode().unwrap(), 0o600);
        assert_eq!((header.uid().unwrap(), header.gid().unwrap()), (0, 0));
        assert_eq!(header.username().unwrap().unwrap_or(""), "");
        assert_eq!(header.mtime().unwrap(), 1_800_000_000);
        let name = entry.path().unwrap().display().to_string();
        let mut text = String::new();
        entry.read_to_string(&mut text).unwrap();
        read.push((name, text));
    }
    assert_eq!(
        read,
        [
            (
                String::from("report-1/README.txt"),
                String::from("read it\n")
            ),
            (String::from("report-1/a.json"), String::from("{}")),
        ]
    );
}

/// A name that holds a file, a link to one or a link to nothing is refused, and what is there stays
/// as it is. Breaks: no `O_EXCL`, a rename over the name.
#[test]
fn nothing_is_written_over_a_name_that_is_taken() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file.tar.gz");
    std::fs::write(&file, "mine").unwrap();
    let link = dir.path().join("link.tar.gz");
    symlink(&file, &link).unwrap();
    let dangling = dir.path().join("dangling.tar.gz");
    symlink(dir.path().join("absent"), &dangling).unwrap();
    for path in [&file, &link, &dangling] {
        let refused = write_to(path, &[]).unwrap_err();
        assert!(
            matches!(&refused, DebugArchiveError::Exists(at) if at == path),
            "{refused:?}"
        );
    }
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "mine");
    assert_eq!(
        names(dir.path()),
        ["dangling.tar.gz", "file.tar.gz", "link.tar.gz"]
    );
}

/// A write that fails half-way leaves no file, and a file that another program put at the name
/// since stays. Breaks: the part of an archive left, the name removed whatever it holds.
#[test]
fn a_write_that_fails_leaves_no_part() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("report.tar.gz");
    let full = || std::io::Error::from(std::io::ErrorKind::StorageFull);
    let refused = write_with(&path, &[], |file| {
        file.write_all(b"part")?;
        Err(full())
    })
    .unwrap_err();
    assert!(
        matches!(&refused, DebugArchiveError::Failed { doing: "writing", source, .. }
            if source.kind() == std::io::ErrorKind::StorageFull),
        "{refused:?}"
    );
    assert_eq!(names(dir.path()), Vec::<String>::new());

    let refused = write_with(&path, &[], |_| {
        std::fs::remove_file(&path)?;
        std::fs::write(&path, "theirs")?;
        Err(full())
    })
    .unwrap_err();
    assert!(matches!(refused, DebugArchiveError::Failed { .. }));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "theirs");
}

/// An archive goes into no root, at any depth and through a link or `..`, and it goes beside one.
/// Breaks: the root itself alone compared, the paths compared as text.
#[test]
fn an_archive_goes_into_no_root() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    let deep = root.join("generations/1");
    std::fs::create_dir_all(&deep).unwrap();
    let beside = dir.path().join("beside");
    std::fs::create_dir(&beside).unwrap();
    symlink(&deep, beside.join("link")).unwrap();
    let absent = dir.path().join("absent");
    let roots = [absent.as_path(), root.as_path()];
    for folder in [
        root.clone(),
        deep.clone(),
        beside.join("link"),
        beside.join("../state"),
    ] {
        let refused = write_to(&folder.join("report.tar.gz"), &roots).unwrap_err();
        assert!(
            matches!(&refused, DebugArchiveError::InRoot { root: at, .. } if *at == root),
            "{refused:?}"
        );
    }
    assert_eq!(names(&root), ["generations"]);
    assert_eq!(names(&deep), Vec::<String>::new());
    write_to(&beside.join("report.tar.gz"), &roots).unwrap();
    write_to(&dir.path().join("report.tar.gz"), &roots).unwrap();
}

/// The words of each refusal.
#[test]
fn a_refusal_says_what_to_do() {
    let dir = tempfile::tempdir().unwrap();
    let said = |path: &Path| write_to(path, &[dir.path()]).unwrap_err().to_string();
    assert_eq!(said(Path::new("/")), "/ names no file");
    let shown = dir.path().display();
    assert_eq!(
        said(&dir.path().join("x")),
        format!(
            "{shown}/x is in {shown}, a root that the server runs on. Write the archive somewhere \
             else"
        )
    );
    assert_eq!(
        said(&dir.path().join("absent/x")),
        format!("opening the folder {shown}/absent: No such file or directory (os error 2)")
    );
    assert_eq!(
        DebugArchiveError::Exists(PathBuf::from("x")).to_string(),
        "x is there already, and nothing is written over it. Name another file"
    );
}
