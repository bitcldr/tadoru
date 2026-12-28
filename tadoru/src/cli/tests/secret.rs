//! Tests of `tadoru secret` with the server stopped: the lock and its words, the
//! owner rule, the bound state root, and the clear. The write, its reader and the terminal have
//! their own files below.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::*;
// The faults of the files of the secrets are a hook of `front`, in a build with debug assertions
// alone.
#[cfg(debug_assertions)]
use crate::secrets::{INJECTED, When};
use config::{Decided, Source};
use tadoru_core::Secret;

const NAME: NodeSecret = NodeSecret::TlsPkcs12Password;

/// The roots of a test in `dir`, with the runtime root at `dir/run`.
fn roots_in(dir: &Path) -> Roots {
    let decided = |path: PathBuf| Decided {
        path,
        source: Source::Flag,
    };
    std::fs::create_dir_all(dir.join("run")).unwrap();
    Roots {
        config: decided(dir.join("config")),
        state: decided(dir.join("state")),
        runtime: decided(dir.join("run")),
    }
}

/// A state root at `path` in which a start took the lock once.
fn started(path: &Path) {
    std::fs::create_dir_all(path).unwrap();
    drop(crate::cli::tests::owned(path));
}

/// A temporary directory with the roots of a state root that a start took once.
fn stopped() -> (tempfile::TempDir, Roots) {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    started(&roots.state.path);
    (dir, roots)
}

/// The file of the secret under the state root `root`.
fn secret_in(root: &Path) -> PathBuf {
    root.join("secrets/node/tls_pkcs12_password")
}

fn secret_file(roots: &Roots) -> PathBuf {
    secret_in(&roots.state.path)
}

/// The secret written into the state root `root`, as the secret task writes it.
fn put_secret(root: &Path, value: &str) {
    let written = Files::new(root.to_path_buf()).write(NAME, &Secret::new(value));
    assert!(
        matches!(written, Outcome::Committed { synced: Ok(()), .. }),
        "{written:?}"
    );
}

fn refused(said: &Said) -> &str {
    match &said.result {
        Err(stop) => &stop.text,
        Ok(line) => panic!("it went on: {line}"),
    }
}

/// The names in a directory, sorted.
fn names(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// A held lock with nobody on the socket is refused before anything is changed, and the words say
/// what was seen. A server on the socket takes the change instead
/// (`secret_online.rs`). Break: the files changed under a held lock.
#[test]
fn a_held_lock_is_refused_with_what_was_seen() {
    let (_dir, roots) = stopped();
    put_secret(&roots.state.path, "kept");
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    let said = clear(&roots, NAME);
    assert!(
        refused(&said).starts_with("the state root is locked, and no server answers on "),
        "{said:?}"
    );
    assert_eq!(said.result.as_ref().map_err(|stop| stop.code), Err(1));
    assert_eq!(std::fs::read(secret_file(&roots)).unwrap(), b"kept");
}

/// A socket that answers does not stop a command that takes the lock: the lock decides, and the
/// probe only words a refusal. Break: the probe asked before the lock.
#[test]
fn a_socket_that_answers_beside_a_free_lock_does_not_stop_the_command() {
    let (_dir, roots) = stopped();
    put_secret(&roots.state.path, "v");
    let _listener =
        std::os::unix::net::UnixListener::bind(roots.runtime.path.join(crate::socket::SOCKET))
            .unwrap();
    assert!(clear(&roots, NAME).result.is_ok());
    assert!(!secret_file(&roots).exists());
}

/// A probe of the socket that fails says so, and changes nothing. The kernel lets root through a
/// socket of mode 000, so it runs as another user only. Break: a failed probe read as no server.
#[test]
fn a_held_lock_with_a_socket_that_cannot_be_asked_is_refused_with_its_error() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (_dir, roots) = stopped();
    put_secret(&roots.state.path, "kept");
    let _server = crate::cli::tests::held_as_server(&roots.state.path);
    let socket = roots.runtime.path.join(crate::socket::SOCKET);
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o000)).unwrap();
    let said = clear(&roots, NAME);
    let text = refused(&said);
    assert!(
        text.starts_with(
            "the state root is locked, and the socket could not be asked whether a server holds \
             it: "
        ),
        "{text}"
    );
    assert!(
        text.ends_with(
            "Nothing was written. Stop the server, or wait for the command that holds it, then \
             run this again"
        ),
        "{text}"
    );
    assert_eq!(std::fs::read(secret_file(&roots)).unwrap(), b"kept");
}

/// A lock file that is no regular file is its own error, and no word of a running server or of
/// another command. Break: every error of the lock worded as a held one.
#[test]
fn a_damaged_lock_file_is_its_own_error() {
    let (_dir, roots) = stopped();
    put_secret(&roots.state.path, "kept");
    let lock = roots.state.path.join(state::owner::FILE);
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(&lock).unwrap();
    let said = clear(&roots, NAME);
    let text = refused(&said);
    assert!(text.contains("owner.lock: is not a regular file"), "{text}");
    assert!(!text.contains("server is running"), "{text}");
    assert!(!text.contains("another command"), "{text}");
    assert!(secret_file(&roots).exists());
}

/// The owner rule: the user of the command owns the state root, root included. Break: the rule of
/// the restore, which refuses root alone.
#[test]
fn the_user_of_the_command_owns_the_state_root() {
    let path = Path::new("/var/lib/tadoru");
    let command = "tadoru secret set tls_pkcs12_password";
    assert_eq!(refusal_of_owner(0, 0, path, command), None);
    assert_eq!(refusal_of_owner(998, 998, path, command), None);
    assert_eq!(
        refusal_of_owner(0, 998, path, command).as_deref(),
        Some(
            "/var/lib/tadoru belongs to user 998, and a secret that root writes is a file of \
             root, which the server of that user cannot read. Run it as that user, with the \
             server stopped, as in `sudo -u tadoru tadoru secret set tls_pkcs12_password`"
        )
    );
    assert_eq!(
        refusal_of_owner(1000, 998, path, "tadoru secret clear tls_pkcs12_password").as_deref(),
        Some(
            "/var/lib/tadoru belongs to user 998, and the server of that user reads only its own \
             files. Run it as that user, with the server stopped, as in `sudo -u tadoru tadoru \
             secret clear tls_pkcs12_password`"
        )
    );
}

/// As root, a state root of another user is refused before anything changes, and the lock file is
/// left as it was. It runs only as root, because only root makes a directory that another user
/// owns.
#[test]
fn root_over_a_state_root_of_another_user_is_refused() {
    if !rustix::process::geteuid().is_root() {
        return;
    }
    let (_dir, roots) = stopped();
    let lock = roots.state.path.join(state::owner::FILE);
    std::os::unix::fs::chown(&roots.state.path, Some(65534), Some(65534)).unwrap();
    std::os::unix::fs::chown(&lock, Some(65534), Some(65534)).unwrap();
    let said = clear(&roots, NAME);
    assert!(refused(&said).contains("belongs to user 65534"), "{said:?}");
    assert_eq!(names(&roots.state.path), vec![String::from("owner.lock")]);
    assert_eq!(std::fs::metadata(&lock).unwrap().len(), 0);
}

/// No state root, and a state root with no lock file, are refused with the start that makes them,
/// and nothing is made. Break: `Owner::take` in place of `take_existing`, which makes the lock
/// file.
#[test]
fn a_state_root_that_no_start_made_is_refused_and_nothing_is_made() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let said = clear(&roots, NAME);
    assert!(
        refused(&said).starts_with("there is no state root at "),
        "{said:?}"
    );
    assert!(refused(&said).ends_with(
        "A start of the server makes it, also a start that fails, such as one that a password \
         stops. Start it once, then run this again"
    ));
    assert!(!roots.state.path.exists());

    std::fs::create_dir(&roots.state.path).unwrap();
    let said = clear(&roots, NAME);
    assert!(
        refused(&said).contains("holds no owner.lock, so no server started here yet"),
        "{said:?}"
    );
    assert_eq!(names(&roots.state.path), Vec::<String>::new());
}

/// The mark of a restore that did not finish is refused, and so is a mark that cannot be looked at.
/// Break: the look of the mark taken as no where it fails.
#[test]
fn a_restore_that_did_not_finish_is_refused() {
    let (_dir, roots) = stopped();
    put_secret(&roots.state.path, "kept");
    let mark = roots.state.path.join(state::backup::UNFINISHED);
    std::fs::write(&mark, "a mark").unwrap();
    let said = clear(&roots, NAME);
    assert!(
        refused(&said).starts_with("a restore of this state root started and did not finish"),
        "{said:?}"
    );
    assert!(secret_file(&roots).exists());

    // A link to itself: the look gives ELOOP, which is no answer.
    std::fs::remove_file(&mark).unwrap();
    std::os::unix::fs::symlink(state::backup::UNFINISHED, &mark).unwrap();
    let said = clear(&roots, NAME);
    assert!(
        refused(&said).starts_with("a restore of this state root"),
        "{said:?}"
    );
    assert!(secret_file(&roots).exists());

    // The control: with no mark, the same clear goes on.
    std::fs::remove_file(&mark).unwrap();
    assert!(clear(&roots, NAME).result.is_ok());
    assert!(!secret_file(&roots).exists());
}

/// A clear removes the file; a clear of a secret that is not set ends well and changes nothing,
/// and makes no directory. Break: `done: false` worded as cleared.
#[test]
fn a_clear_removes_the_file_and_a_second_changes_nothing() {
    let (_dir, roots) = stopped();
    let not_set = Ok(String::from(
        "tls_pkcs12_password was not set, so nothing changed",
    ));
    assert_eq!(clear(&roots, NAME).result, not_set);
    assert!(!roots.state.path.join("secrets").exists());
    put_secret(&roots.state.path, "v");
    assert_eq!(
        clear(&roots, NAME).result,
        Ok(String::from(
            "tls_pkcs12_password is cleared. The server finds it not set at its next start"
        ))
    );
    assert!(!secret_file(&roots).exists());
    assert_eq!(clear(&roots, NAME).result, not_set);
}

/// The words of a clear whose sync failed, of one whose result is not known, and of one that did
/// not take, each with its code. Break: a clear that did not sync worded as done.
#[cfg(debug_assertions)]
#[test]
fn a_clear_that_is_not_certain_says_so() {
    let faulted = |faults: &'static [(Step, When)]| {
        let (_dir, roots) = stopped();
        put_secret(&roots.state.path, "v");
        FILES_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |files: &Result<Files, Stop>| {
                for (step, when) in faults {
                    files.as_ref().unwrap().faults.fail(*step, *when);
                }
            }));
        });
        clear(&roots, NAME).result
    };
    assert_eq!(
        faulted(&[(Step::SyncNode, When::Before)]),
        Err(Stop::failed(format!(
            "tls_pkcs12_password is cleared, and a crash can still bring it back: secrets/node \
             did not sync (os error {INJECTED}). Run this again"
        )))
    );
    assert_eq!(
        faulted(&[(Step::Remove, When::Before), (Step::Look, When::Before)]),
        Err(Stop::failed(format!(
            "it is not known whether tls_pkcs12_password changed: the file of the secret could \
             not be removed (os error {INJECTED}). Run this again: the same change run again \
             ends in the same state"
        )))
    );
    assert_eq!(
        faulted(&[(Step::Remove, When::Before)]),
        Err(Stop::failed(format!(
            "nothing changed: the file of the secret could not be removed (os error {INJECTED})"
        )))
    );
}

/// What a swap of the state root at a hook leaves: the roots `a` (the one that was checked, moved
/// away) and `b` (put at the path). Each holds a secret of its own.
struct Swapped {
    _dir: tempfile::TempDir,
    roots: Roots,
    a: PathBuf,
    b: PathBuf,
}

/// A state root at the path, and a swap at `at` that moves it to `a` and puts `b` at the path,
/// where `b` holds a lock file when `b_started`.
fn swap_at(at: &'static std::thread::LocalKey<Hook>, b_started: bool) -> Swapped {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    started(&roots.state.path);
    put_secret(&roots.state.path, "in a");
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    std::fs::create_dir(&b).unwrap();
    if b_started {
        started(&b);
    }
    put_secret(&b, "in b");
    let (path, moved, put) = (roots.state.path.clone(), a.clone(), b.clone());
    at.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::rename(&path, &moved).unwrap();
            std::fs::rename(&put, &path).unwrap();
        }));
    });
    Swapped {
        _dir: dir,
        roots,
        a,
        b,
    }
}

/// A state root swapped after the owner check, for one with no lock file and for one with its own:
/// both refused, and neither root changes. Break: the lock taken with `Owner::take` (the first
/// makes a lock file in the new root), or the proof of the lock left out (the second clears the
/// root that was checked while the lock is the other's).
#[test]
fn a_state_root_swapped_after_the_check_changes_neither_root() {
    for b_started in [false, true] {
        let swapped = swap_at(&AFTER_THE_CHECK, b_started);
        let said = clear(&swapped.roots, NAME);
        let text = refused(&said);
        match b_started {
            false => assert!(text.contains("does not exist"), "{text}"),
            true => assert!(
                text.starts_with("the state root moved while this ran"),
                "{text}"
            ),
        }
        let path = &swapped.roots.state.path;
        let b_names = match b_started {
            false => vec![String::from("secrets")],
            true => vec![String::from("owner.lock"), String::from("secrets")],
        };
        assert_eq!(names(path), b_names);
        assert_eq!(std::fs::read(secret_in(path)).unwrap(), b"in b");
        assert_eq!(std::fs::read(secret_in(&swapped.a)).unwrap(), b"in a");
        assert!(!swapped.b.exists());
    }
}

/// A state root swapped after the lock: the files go through the root that was checked and locked,
/// and the new root keeps its secret. A mark of a restore in the new root does not stop the clear
/// of the old one. Break: the files or the mark by the path.
#[test]
fn a_state_root_swapped_after_the_lock_keeps_the_change_in_the_root_that_was_locked() {
    for marked in [false, true] {
        let swapped = swap_at(&AFTER_THE_CLAIM, true);
        if marked {
            std::fs::write(swapped.b.join(state::backup::UNFINISHED), "a mark").unwrap();
        }
        let said = clear(&swapped.roots, NAME);
        assert!(said.result.is_ok(), "{said:?}");
        assert!(!secret_in(&swapped.a).exists());
        assert_eq!(
            std::fs::read(secret_in(&swapped.roots.state.path)).unwrap(),
            b"in b"
        );
    }
}

/// Two started roots `a` and `b`, each with a secret of its own, and the state root a link to `a`.
fn linked_roots() -> (tempfile::TempDir, Roots, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    started(&a);
    started(&b);
    put_secret(&a, "in a");
    put_secret(&b, "in b");
    std::os::unix::fs::symlink(&a, &roots.state.path).unwrap();
    (dir, roots, a, b)
}

/// Point the link of the state root at `to` after the owner check.
fn swap_link_after_the_check(roots: &Roots, to: &Path) {
    let (path, to) = (roots.state.path.clone(), to.to_path_buf());
    AFTER_THE_CHECK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(&to, &path).unwrap();
        }));
    });
}

/// A descriptor of the lock file of the checked root that this process held before the lock, as
/// one inherited on standard input, and a server that holds that root, are no proof: with the link
/// of the state root moved to another root after the check, the lock is taken there, the clear is
/// refused, and neither root changes. The control: with no swap, the held lock of
/// the server refuses it. Break: the proof by any descriptor of the lock file.
#[test]
fn a_descriptor_of_the_lock_file_held_before_is_no_proof() {
    let (_dir, roots, a, b) = linked_roots();
    let _inherited = std::fs::File::open(a.join(state::owner::FILE)).unwrap();
    let _server = crate::cli::tests::held_as_server(&a);
    assert!(
        refused(&clear(&roots, NAME)).starts_with("the state root is locked"),
        "the server holds the root that the link names"
    );
    swap_link_after_the_check(&roots, &b);
    let said = clear(&roots, NAME);
    assert!(
        refused(&said).starts_with("the state root moved while this ran"),
        "{said:?}"
    );
    assert_eq!(std::fs::read(secret_in(&a)).unwrap(), b"in a");
    assert_eq!(std::fs::read(secret_in(&b)).unwrap(), b"in b");
}

/// A state root that root owns is refused to another user before anything is opened in it, by
/// the descriptor that the command opened. It runs as another user only.
#[test]
fn a_state_root_of_root_is_refused_to_another_user() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut roots = roots_in(dir.path());
    roots.state.path = PathBuf::from("/");
    let said = clear(&roots, NAME);
    assert!(
        refused(&said).starts_with("/ belongs to user 0, and the server of that user reads only"),
        "{said:?}"
    );
}

/// A state root at a link is followed once: a link pointed at another root after the lock sends
/// nothing there. Break: the walk of the files by the path.
#[test]
fn a_link_to_the_state_root_is_followed_once() {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_in(dir.path());
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    started(&a);
    started(&b);
    put_secret(&a, "in a");
    put_secret(&b, "in b");
    std::os::unix::fs::symlink(&a, &roots.state.path).unwrap();
    let path = roots.state.path.clone();
    let other = b.clone();
    AFTER_THE_CLAIM.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(&other, &path).unwrap();
        }));
    });
    assert!(clear(&roots, NAME).result.is_ok());
    assert!(!secret_in(&a).exists());
    assert_eq!(std::fs::read(secret_in(&b)).unwrap(), b"in b");

    // The control: the same link with no swap clears through it, in its target.
    assert!(clear(&roots, NAME).result.is_ok());
    assert!(!secret_in(&b).exists());
}

/// A directory at the name of the secret is refused by a clear with its own words, and is left as
/// it was. Break: the words of any other failure.
#[test]
fn a_directory_at_the_name_of_the_secret_is_refused_and_left() {
    let (_dir, roots) = stopped();
    put_secret(&roots.state.path, "v");
    let at = secret_file(&roots);
    std::fs::remove_file(&at).unwrap();
    std::fs::create_dir(&at).unwrap();
    std::fs::write(at.join("kept"), "kept").unwrap();
    assert_eq!(refused(&clear(&roots, NAME)), directory_at_the_name(&roots));
    assert_eq!(names(&at), vec![String::from("kept")]);
}

/// What a write and a clear say of a directory at the name of the secret: the real place, and a
/// place in the state root to move it to.
fn directory_at_the_name(roots: &Roots) -> String {
    let root = roots.state.path.display();
    format!(
        "nothing changed: a directory stands at {root}/secrets/node/tls_pkcs12_password, and this \
         command does not remove a directory. With the server stopped, move it away as this \
         account, as in `mv {root}/secrets/node/tls_pkcs12_password \
         {root}/tls_pkcs12_password.moved`, then run this again"
    )
}

/// With the server stopped, the list reads what a start would find: a line for each kind, with the
/// client secret, and no value. It removes no temporary file of a write that stopped. The claim is
/// held while it reads, so no server starts in between. A restore that did not finish refuses it.
/// Break: open the files as a start does, or drop the claim before the read.
#[test]
fn the_list_of_a_stopped_server_reads_under_the_claim() {
    let (_dir, roots) = stopped();
    let root = roots.state.path.clone();
    let shared = tadoru_core::SharedSecret::OidcClientSecret;
    let files = Files::new(root.clone());
    let value = tadoru_core::Secret::new("MARKER-st0p");
    assert!(matches!(
        files.write(shared, &value),
        Outcome::Committed { .. }
    ));
    let temporary = root.join("secrets/shared/.oidc_client_secret.tmp");
    std::fs::write(&temporary, "MARKER-st0p").unwrap();
    let taken = std::rc::Rc::new(std::cell::Cell::new(false));
    let seen = std::rc::Rc::clone(&taken);
    let path = root.clone();
    FILES_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_| {
            let claim = crate::cli::take_existing(&path);
            seen.set(matches!(claim, Err(state::StoreError::Owned { .. })));
        }));
    });
    let said = list(&roots);
    let text = said.result.unwrap();
    assert!(taken.get(), "the claim was not held at the read");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 10, "{text}");
    assert_eq!(lines[0], "tls_pkcs12_password (node): not set");
    let client = "oidc_client_secret (cluster): set, changed 20";
    assert!(lines[2].starts_with(client), "{text}");
    assert_eq!(lines[9], "setup_token (node): not set");
    assert!(!text.contains("MARKER"), "{text}");
    assert!(temporary.exists(), "the list removed a file");

    std::fs::write(root.join(state::backup::UNFINISHED), "a mark").unwrap();
    let said = list(&roots);
    let start = "a restore of this state root started and did not finish";
    assert!(refused(&said).starts_with(start), "{said:?}");
}

/// A directory at the name of the client secret, and one that a start refuses: the words name
/// `secrets/shared`, and the clear changes nothing. Break: name the directory of the node.
#[test]
fn a_directory_at_the_name_of_the_client_secret_is_named() {
    let (_dir, roots) = stopped();
    let shared = roots.state.path.join("secrets/shared");
    let at = shared.join("oidc_client_secret");
    std::fs::create_dir_all(&at).unwrap();
    for directory in [&shared, &roots.state.path.join("secrets")] {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(directory, mode).unwrap();
    }
    let said = clear(&roots, tadoru_core::SharedSecret::OidcClientSecret);
    let words = format!("a directory stands at {}, and", at.display());
    assert!(refused(&said).contains(&words), "{said:?}");
    assert!(at.exists());
}

/// The names that the command takes are the ones of both sets, and the refusal of another one names
/// them all. Break: take the names of the node alone.
#[test]
fn the_command_takes_the_names_of_both_sets() {
    for secret in ServerSecret::all() {
        assert_eq!(secret_name(secret.name()), Ok(secret));
    }
    for wrong in [
        "",
        "tsig_keys",
        "OIDC_CLIENT_SECRET",
        "../node/tls_pkcs12_password",
    ] {
        let words = secret_name(wrong).unwrap_err();
        let names = "tls_pkcs12_password, outbound_proxy_password, oidc_client_secret";
        assert!(words.ends_with(names), "{words}");
    }
}

/// The write of a value, its reader, and the start that reads it.
#[path = "secret_value.rs"]
mod value;

/// The terminal and its signals.
#[path = "secret_terminal.rs"]
mod terminal;
