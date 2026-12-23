//! The inputs of a restore: what opens as one, the search of the roots for them, and that the search
//! ends before the first write of the setup check.

use std::sync::mpsc;
use std::time::Duration;

use super::*;

/// Two roots with a few directories, and a directory outside both with an archive and a passphrase
/// file. The top of each root has an old time, so a name made or removed there shows.
struct Places {
    _dir: tempfile::TempDir,
    state: PathBuf,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    config: PathBuf,
    outside: PathBuf,
}

/// The time that [`Places::settled`] gives each root.
#[cfg(target_os = "linux")]
const OLD: Duration = Duration::from_secs(1_000_000);

impl Places {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let [state, config, outside] = ["state", "config", "outside"].map(|name| base.join(name));
        for made in [
            state.join("pki/deep"),
            state.join("generations/3"),
            config.join("zones/lab"),
            outside.clone(),
        ] {
            std::fs::create_dir_all(made).unwrap();
        }
        std::fs::write(state.join("state.sqlite"), b"another file").unwrap();
        std::fs::write(outside.join("a.tar.gz"), b"the archive").unwrap();
        std::fs::write(outside.join("passphrase"), b"a passphrase\n").unwrap();
        Self {
            _dir: dir,
            state,
            config,
            outside,
        }
    }

    fn inputs(&self) -> Inputs {
        Inputs::opened(
            &self.outside.join("a.tar.gz"),
            Some(&self.outside.join("passphrase")),
        )
        .unwrap()
    }

    /// Give the top of each root an old time.
    #[cfg(target_os = "linux")]
    fn settled(&self) {
        for root in [&self.state, &self.config] {
            let time = std::time::UNIX_EPOCH + OLD;
            File::open(root).unwrap().set_modified(time).unwrap();
        }
    }

    /// Whether no name was made or removed at the top of either root since [`Self::settled`].
    #[cfg(target_os = "linux")]
    fn unwritten(&self) -> bool {
        [&self.state, &self.config]
            .iter()
            .all(|root| root.metadata().unwrap().modified().unwrap() == std::time::UNIX_EPOCH + OLD)
    }

    /// The search of the state root with `look`.
    fn searched_with(&self, inputs: &Inputs, look: Look<'_>) -> Result<Vec<PathBuf>, StartRefused> {
        let root = File::open(&self.state).unwrap();
        searched(
            (Root::State, std::os::fd::AsFd::as_fd(&root), &self.state),
            inputs,
            look,
        )
    }
}

/// The kind, the root and the place of an input that `result` refuses.
fn found_in(result: Result<Vec<PathBuf>, StartRefused>) -> (InputKind, Root, PathBuf) {
    match result {
        Err(StartRefused::Inside {
            kind, root, found, ..
        }) => (kind, root, found),
        other => panic!("{other:?}"),
    }
}

/// An input that is a file of a root refuses the check, by its own path, through a link that ends in
/// the root and as a hard link there, for each root and each input, and no probe ran: the time of
/// the top of each root stays. The control: inputs outside both roots pass, also where a link in a
/// root names one, and then the probes ran. Breaks: search the state root alone; compare canonical
/// paths; open an input with no link followed; search after the probes; follow a link of a root.
#[cfg(target_os = "linux")]
#[test]
fn an_input_that_is_a_file_of_a_root_refuses_before_a_probe() {
    use crate::backup::supported_setup_at;
    let places = Places::new();
    let (state, config, outside) = (&places.state, &places.config, &places.outside);
    let (archive, passphrase) = (outside.join("a.tar.gz"), outside.join("passphrase"));
    for path in [
        state.join("top.tar.gz"),
        state.join("pki/deep/a.tar.gz"),
        config.join("zones/lab/a.tar.gz"),
        config.join("passphrase"),
    ] {
        std::fs::write(path, b"in a root").unwrap();
    }
    std::fs::hard_link(&archive, state.join("generations/3/linked")).unwrap();
    let linked = outside.join("linked.tar.gz");
    std::fs::copy(&archive, &linked).unwrap();
    std::os::unix::fs::symlink(state.join("pki"), outside.join("link-dir")).unwrap();
    let link = outside.join("link.tar.gz");
    std::os::unix::fs::symlink(state.join("top.tar.gz"), &link).unwrap();
    std::os::unix::fs::symlink(&linked, state.join("pki/to-outside")).unwrap();
    let (archive_kind, secret_kind) = (InputKind::Archive, InputKind::Passphrase);
    for (given, secret, kind, root, found) in [
        (
            state.join("top.tar.gz"),
            &passphrase,
            archive_kind,
            Root::State,
            state.join("top.tar.gz"),
        ),
        (
            state.join("pki/deep/a.tar.gz"),
            &passphrase,
            archive_kind,
            Root::State,
            state.join("pki/deep/a.tar.gz"),
        ),
        (
            config.join("zones/lab/a.tar.gz"),
            &passphrase,
            archive_kind,
            Root::Config,
            config.join("zones/lab/a.tar.gz"),
        ),
        (
            outside.join("link-dir/deep/a.tar.gz"),
            &passphrase,
            archive_kind,
            Root::State,
            state.join("pki/deep/a.tar.gz"),
        ),
        (
            link,
            &passphrase,
            archive_kind,
            Root::State,
            state.join("top.tar.gz"),
        ),
        (
            archive.clone(),
            &passphrase,
            archive_kind,
            Root::State,
            state.join("generations/3/linked"),
        ),
        (
            linked.clone(),
            &config.join("passphrase"),
            secret_kind,
            Root::Config,
            config.join("passphrase"),
        ),
    ] {
        let opened = Inputs::opened(&given, Some(secret));
        assert!(opened.is_ok(), "{given:?}: {opened:?}");
        let inputs = opened.unwrap();
        places.settled();
        let refused = found_in(supported_setup_at(state, config, &inputs));
        assert_eq!(refused, (kind, root, found), "{given:?}");
        assert!(places.unwritten(), "{given:?}: a probe ran");
    }
    let inputs = Inputs::opened(&linked, Some(&passphrase)).unwrap();
    places.settled();
    let passed = supported_setup_at(state, config, &inputs).unwrap();
    assert!(passed.is_empty(), "{passed:?}");
    assert!(!places.unwritten(), "the control ran no probe");
}

/// The words of a refusal name the input as it was given, the file, the root and the way out, with a
/// line break of a path as its escape.
#[test]
fn the_refusal_names_the_input_the_file_and_the_way_out() {
    let inside = StartRefused::Inside {
        kind: InputKind::Passphrase,
        given: PathBuf::from("/x\ny"),
        root: Root::Config,
        found: PathBuf::from("/etc/tadoru/p"),
    };
    assert_eq!(
        inside.to_string(),
        "the passphrase file /x\\ny is the file /etc/tadoru/p of the config root, by its path, by a \
         link or by a hard link. A restore deletes and replaces files there, so it could take that \
         file. Copy it to a directory outside both roots, and run this again with the copy."
    );
}

/// The search goes into a directory on another device, as a nested subvolume is, and finds an input
/// there. Break: pass over a directory whose device is not that of the root.
#[test]
fn a_directory_on_another_device_is_searched() {
    let places = Places::new();
    let there = places.state.join("pki/deep/a.tar.gz");
    std::fs::write(&there, b"an archive").unwrap();
    let inputs = Inputs::opened(&there, None).unwrap();
    let other = |directory: BorrowedFd<'_>, name: &std::ffi::CStr| {
        let mut found = looked_at(directory, name)?;
        if FileType::from_raw_mode(found.st_mode) == FileType::Directory {
            found.st_dev += 1;
        }
        Ok(found)
    };
    let refused = found_in(places.searched_with(&inputs, &other));
    assert_eq!(refused, (InputKind::Archive, Root::State, there));
}

/// An entry that goes between the listing of its directory and the look at it is passed over, and so
/// is the rest of a directory that goes while the search lists it. Any other error of the look
/// refuses with the path. Breaks: refuse for a name that is gone; pass over every error.
#[test]
fn an_entry_that_goes_is_passed_over_and_another_error_refuses() {
    let places = Places::new();
    let going = places.state.join("generations/3");
    std::fs::write(going.join("file"), b"goes").unwrap();
    let inputs = places.inputs();
    let looks = std::cell::Cell::new(0);
    let removing = |directory: BorrowedFd<'_>, name: &std::ffi::CStr| {
        if name.to_bytes() == b"file" {
            looks.set(looks.get() + 1);
            std::fs::remove_dir_all(&going).unwrap();
        }
        looked_at(directory, name)
    };
    let passed = places.searched_with(&inputs, &removing);
    assert!(passed.as_ref().is_ok_and(Vec::is_empty), "{passed:?}");
    assert_eq!(looks.get(), 1, "the entry did not go during the search");

    let failing = |directory: BorrowedFd<'_>, name: &std::ffi::CStr| match name.to_bytes() {
        b"deep" => Err(Errno::IO),
        _ => looked_at(directory, name),
    };
    let failed = places.searched_with(&inputs, &failing);
    assert!(failed.is_err(), "{failed:?}");
    let refused = failed.unwrap_err();
    assert!(
        matches!(&refused, StartRefused::Unread { root: Root::State, path, source }
            if *path == places.state.join("pki/deep")
                && source.raw_os_error() == Some(Errno::IO.raw_os_error())),
        "{refused}"
    );
    let words = refused.to_string();
    assert!(
        words.contains("pki/deep of the state root did not read (")
            && words.ends_with(
                "so the restore cannot tell whether its archive or its passphrase file is there."
            ),
        "{words}"
    );
}

/// The archive moves between two subfolders of a stale staging folder while the search runs, from
/// the one that it lists last to the one that it left, so the search passes. The sweep stops at it,
/// says what it removed, and the archive reads by its name. The same holds where the archive takes
/// the name of a stale staging folder. The control: the sweep of another restore takes both. Breaks:
/// drop the look in a folder; drop the look at the top of the state root.
#[test]
fn the_sweep_stops_at_an_input_that_the_search_missed() {
    use crate::backup::PinnedRoot;
    use crate::backup::staging::{Place, stale_beside};
    let places = Places::new();
    let stale = places.state.join(".restore-stage-1");
    for name in ["one", "two"] {
        std::fs::create_dir_all(stale.join(name)).unwrap();
        std::fs::write(stale.join(name).join("file"), b"stale").unwrap();
    }
    // The search lists the folder in the order that this listing gives.
    let order: Vec<PathBuf> = std::fs::read_dir(&stale)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    let (from, to) = (order[1].join("a.tar.gz"), order[0].join("a.tar.gz"));
    std::fs::rename(places.outside.join("a.tar.gz"), &from).unwrap();
    let inputs = Inputs::opened(&from, None).unwrap();
    let moving = |directory: BorrowedFd<'_>, name: &std::ffi::CStr| {
        if name.to_bytes() == b"a.tar.gz" {
            std::fs::rename(&from, &to).unwrap();
        }
        looked_at(directory, name)
    };
    let passed = places.searched_with(&inputs, &moving);
    assert!(passed.as_ref().is_ok_and(Vec::is_empty), "{passed:?}");
    assert!(to.exists(), "the archive did not move");

    let place = || Place::state_root(&PinnedRoot::open(&places.state).unwrap()).unwrap();
    let swept = stale_beside(&place(), &inputs);
    assert_eq!(
        std::fs::read(&to).ok().as_deref(),
        Some(&b"the archive"[..])
    );
    assert!(swept.is_err(), "{swept:?}");
    let words = swept.unwrap_err().to_string();
    assert!(
        words.contains(&format!(
            "is now the file {} of the state root",
            to.display()
        )),
        "{words}"
    );

    let top = places.state.join(".restore-stage-0");
    std::fs::rename(&to, &top).unwrap();
    let swept = stale_beside(&place(), &inputs);
    assert_eq!(
        std::fs::read(&top).ok().as_deref(),
        Some(&b"the archive"[..])
    );
    let words = swept.unwrap_err().to_string();
    assert!(
        words.contains("removed nothing before it stopped"),
        "{words}"
    );

    let other = Inputs::opened(&places.outside.join("passphrase"), None).unwrap();
    assert_eq!(stale_beside(&place(), &other).unwrap().len(), 2);
    assert!(!top.exists() && !stale.exists());
}

/// The words of a sweep that stops name each folder that went whole, and count what went of a folder
/// that did not. Break: leave the count out.
#[test]
fn a_sweep_that_stops_counts_what_it_removed_of_a_folder() {
    let places = Places::new();
    let inputs = places.inputs();
    let mut spared = Spared::of(&inputs);
    spared.after(Path::new("/s/a"), true).unwrap();
    spared.count_removed();
    spared.count_removed();
    let input = rustix::fs::stat(places.outside.join("a.tar.gz")).unwrap();
    let another = rustix::fs::stat(places.state.join("state.sqlite")).unwrap();
    assert!(!spared.keeps(&another, Path::new("/s/b/y")));
    assert!(spared.keeps(&input, Path::new("/s/b/x")));
    let words = spared.after(Path::new("/s/b"), false).unwrap_err();
    assert!(
        words.contains("staging folders removed /s/a, entries of /s/b (2) before it stopped."),
        "{words}"
    );
}

/// A directory that this user may not open, as the `lost+found` of a volume, is passed over at the
/// top of each root and named in the answer, and the search still finds an input elsewhere. A
/// directory that lists and whose entries do not read refuses. Breaks: refuse for the open; pass
/// over it with no name; end the search there.
#[cfg(target_os = "linux")]
#[test]
fn a_directory_that_does_not_open_is_passed_over_by_name() {
    use std::os::unix::fs::PermissionsExt as _;

    use crate::backup::supported_setup_at;
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root opens every directory");
        return;
    }
    let places = Places::new();
    let mode = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let shut = [&places.state, &places.config].map(|root| root.join("lost+found"));
    for directory in &shut {
        std::fs::create_dir(directory).unwrap();
        mode(directory, 0o000);
    }
    let passed = supported_setup_at(&places.state, &places.config, &places.inputs());
    assert!(passed.is_ok(), "{passed:?}");
    assert_eq!(passed.unwrap(), shut);

    for path in ["generations/3/a.tar.gz", "pki/deep/a.tar.gz"] {
        let there = places.state.join(path);
        std::fs::write(&there, b"an archive").unwrap();
        let inputs = Inputs::opened(&there, None).unwrap();
        let refused = found_in(supported_setup_at(&places.state, &places.config, &inputs));
        assert_eq!(refused, (InputKind::Archive, Root::State, there));
    }

    let listed = places.config.join("zones/lab");
    std::fs::write(listed.join("zone.toml"), b"x").unwrap();
    mode(&listed, 0o400);
    let result = supported_setup_at(&places.state, &places.config, &places.inputs());
    mode(&listed, 0o700);
    for directory in &shut {
        mode(directory, 0o700);
    }
    assert!(result.is_err(), "{result:?}");
    let refused = result.unwrap_err();
    assert!(
        matches!(&refused, StartRefused::Unread { root: Root::Config, path, .. }
            if *path == listed.join("zone.toml")),
        "{refused}"
    );
}

/// The refusal of inputs that must not open.
fn unusable(opened: Result<Inputs, InputUnusable>) -> InputUnusable {
    assert!(opened.is_err(), "it opened: {opened:?}");
    opened.unwrap_err()
}

fn fifo(path: &Path) {
    let made = std::process::Command::new("mkfifo").arg(path).status();
    assert!(made.unwrap().success());
}

/// What `run` gives on a thread of its own, or `None` where it takes more than 10 seconds.
fn in_time<T: Send + 'static>(run: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (done, answer) = mpsc::channel();
    std::thread::spawn(move || done.send(run()));
    answer.recv_timeout(Duration::from_secs(10)).ok()
}

/// What is no input refuses as it opens: a pipe as the archive, at once and with no wait for its
/// writer, a directory and a device as either input, a path that is not there, and an archive whose
/// path holds a line break, before the open. Breaks: open the archive with a wait; take a pipe as
/// the archive; take every kind for the passphrase; drop the check of the path.
#[test]
fn what_is_no_input_refuses_as_it_opens() {
    let places = Places::new();
    let archive = places.outside.join("a.tar.gz");
    let pipe = places.outside.join("pipe");
    fifo(&pipe);
    let refused = in_time(move || unusable(Inputs::opened(&pipe, None)).to_string())
        .expect("the open of the archive waits for a writer of the pipe");
    assert!(refused.starts_with("the archive /"), "{refused}");
    assert!(
        refused.ends_with("/pipe is not a regular file."),
        "{refused}"
    );
    for path in [places.outside.as_path(), Path::new("/dev/null")] {
        let refused = unusable(Inputs::opened(path, None));
        assert!(matches!(refused.why, Unusable::NotAFile), "{refused}");
        let refused = unusable(Inputs::opened(&archive, Some(path)));
        assert_eq!(
            refused.to_string(),
            format!(
                "the passphrase file {} is neither a regular file nor a pipe.",
                path.display()
            )
        );
    }
    let gone = unusable(Inputs::opened(&places.outside.join("gone"), None));
    assert!(
        matches!(&gone.why, Unusable::Unopened(error)
            if error.kind() == std::io::ErrorKind::NotFound),
        "{gone}"
    );
    let broken = places.outside.join("a\nb.tar.gz");
    std::fs::write(&broken, b"an archive").unwrap();
    let refused = unusable(Inputs::opened(&broken, None));
    assert!(
        matches!(refused.why, Unusable::ControlCharacter),
        "{refused}"
    );
    assert!(
        refused.to_string().contains("/a\\nb.tar.gz has a control"),
        "{refused}"
    );
}

/// A pipe gives the passphrase: a named one whose writer comes after the open started, and the path
/// of an open pipe, as `<(command)` and `/dev/stdin` give it. Breaks: take a regular file alone for
/// the passphrase; open the passphrase file with no wait, and the named pipe reads as empty.
#[test]
fn a_pipe_gives_the_passphrase() {
    use std::io::Write as _;
    use std::os::fd::AsRawFd as _;
    let places = Places::new();
    let archive = places.outside.join("a.tar.gz");
    let read = |archive: PathBuf, path: PathBuf| {
        in_time(move || {
            let opened = Inputs::opened(&archive, Some(&path));
            assert!(opened.is_ok(), "{opened:?}");
            let inputs = opened.unwrap();
            inputs.passphrase_text().unwrap().1.unwrap()
        })
        .expect("the read of the pipe does not end")
    };
    let named = places.outside.join("named");
    fifo(&named);
    let writer = {
        let named = named.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            std::fs::write(named, b"through a name\n").unwrap();
        })
    };
    assert_eq!(read(archive.clone(), named), "through a name\n");
    in_time(move || writer.join().unwrap()).expect("the writer of the pipe does not end");

    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(b"through a descriptor\n").unwrap();
    drop(writer);
    let path = PathBuf::from(format!("/dev/fd/{}", reader.as_raw_fd()));
    assert_eq!(read(archive, path), "through a descriptor\n");
}

/// Two reads of one open archive each start at its first byte, also where they take turns, and also
/// where another file took its path since. Break: read with the position of the file.
#[test]
fn each_read_of_the_archive_starts_at_its_first_byte() {
    let places = Places::new();
    let path = places.outside.join("a.tar.gz");
    let archive = Archive::opened(&path).unwrap();
    std::fs::rename(places.outside.join("passphrase"), &path).unwrap();
    let (mut one, mut other) = (archive.read_from_start(), archive.read_from_start());
    let (mut first, mut rest, mut whole) = ([0; 4], String::new(), String::new());
    one.read_exact(&mut first).unwrap();
    other.read_to_string(&mut whole).unwrap();
    one.read_to_string(&mut rest).unwrap();
    assert_eq!((&first, rest.as_str()), (b"the ", "archive"));
    assert_eq!(whole, "the archive");
}

/// The tests of real mounts, as those of the setup check, in a namespace of their own. They skip
/// where this user makes none.
#[cfg(target_os = "linux")]
mod namespaces {
    use super::*;
    use crate::backup::mounts::tests::namespaces::{in_a_namespace, mounted, unmounted};
    use crate::backup::{Unsupported, supported_setup_at};

    /// An archive given through a bind mount of a directory of a root outside both roots is the file
    /// of the root. A bind mount below a root, of a directory on the same device, refuses as a mount
    /// with an archive in it, and no probe ran for either. Breaks: compare paths; drop the check of
    /// the mounts, and the refusal names the archive.
    #[test]
    fn a_bind_mount_hides_no_input() {
        in_a_namespace(
            "backup::inputs::tests::namespaces::a_bind_mount_hides_no_input",
            || {
                let places = Places::new();
                let (state, config) = (&places.state, &places.config);
                let there = state.join("pki/deep/a.tar.gz");
                std::fs::write(&there, b"an archive").unwrap();
                let alias = places.outside.join("alias");
                mounted(&["--bind"], &state.join("pki"), &alias);
                let inputs = Inputs::opened(&alias.join("deep/a.tar.gz"), None).unwrap();
                places.settled();
                let refused = found_in(supported_setup_at(state, config, &inputs));
                assert_eq!(refused, (InputKind::Archive, Root::State, there));
                assert!(places.unwritten(), "a probe ran");
                drop(inputs);
                unmounted(&alias);

                let below = state.join("pki/b");
                mounted(&["--bind"], &places.outside, &below);
                let inputs = Inputs::opened(&below.join("a.tar.gz"), None).unwrap();
                places.settled();
                let refused = supported_setup_at(state, config, &inputs).unwrap_err();
                assert!(
                    matches!(&refused, StartRefused::Setup(Unsupported::MountUnder {
                        root: Root::State, mount_point, .. }) if *mount_point == below),
                    "{refused}"
                );
                assert!(places.unwritten(), "a probe ran");
                drop(inputs);
                unmounted(&below);
            },
        );
    }
}
