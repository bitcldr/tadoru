//! The client secret of the sign-in provider: what a write stores beside the value, and what a start
//! reads back.

use std::sync::Arc;

use tadoru_core::{Secret, SecretBinding, SecretFault, SharedSecret, UnixSeconds};

use super::*;

const CLIENT: SharedSecret = SharedSecret::OidcClientSecret;
const FILE: &str = "secrets/shared/oidc_client_secret";

/// The sign-in settings of an active configuration, and the secret task over its state root.
pub(in crate::secrets) struct Configured {
    pub(in crate::secrets) dir: tempfile::TempDir,
    pub(in crate::secrets) running: Running,
}

pub(in crate::secrets) fn configured(sign_in: &str) -> Configured {
    hooked(sign_in, |_| tests::Hooks::default(), Above::Folder)
}

/// What the folder above the state root is.
#[derive(PartialEq, Eq)]
enum Above {
    Folder,
    /// A link `data` to the folder `first`, which [`moved`] points elsewhere.
    Link,
}

/// [`configured`] of a server that serves the revision, with the hooks that `hooks` makes of its
/// manager, with the folder `above` over the state root. The files take the state root by its path
/// with every link resolved, as the server does.
fn hooked(
    sign_in: &str,
    hooks: impl FnOnce(&Arc<config::ConfigManager>) -> tests::Hooks,
    above: Above,
) -> Configured {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: match above {
            Above::Folder => decided("state"),
            Above::Link => {
                std::fs::create_dir(dir.path().join("first")).unwrap();
                std::os::unix::fs::symlink("first", dir.path().join("data")).unwrap();
                decided("data/state")
            }
        },
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    std::fs::write(roots.config.path.join(settings::sign_in::FILE), sign_in).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let live = Arc::new(settings::Live::starting());
    let manager = config::ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    let manager = Arc::new(manager);
    manager.adopt(UnixSeconds::new(100)).unwrap();
    let hooks = hooks(&manager);
    let files = Files::new(std::fs::canonicalize(&roots.state.path).unwrap());
    let book = open(&files);
    files.faults.clear();
    let (secrets, stopper, health) = spawn_with(
        &tokio::runtime::Handle::current(),
        files.clone(),
        Arc::new(SecretBook::new(book)),
        |inner| {
            inner.config = Some(manager);
            inner.hooks = hooks;
        },
    );
    Configured {
        running: Running {
            secrets,
            stopper,
            health,
            files,
            script: Arc::new(Script::default()),
        },
        dir,
    }
}

impl Configured {
    /// The bytes of the file, and the provider that the book holds beside the value.
    async fn written(&self, value: &str) -> (String, Option<SecretBinding>) {
        let done = self.running.secrets.write(CLIENT, Secret::new(value)).await;
        assert!(matches!(done, Ok(Done::Committed { .. })), "{done:?}");
        let file = std::fs::read_to_string(self.dir.path().join("state").join(FILE)).unwrap();
        let entry = self.running.secrets.book().load().entry(CLIENT).clone();
        assert!(
            matches!(&entry.held, Held::Set { value: held, .. } if held.expose() == value),
            "{entry:?}"
        );
        (file, entry.binding)
    }
}

/// The write stores the issuer and the client id as the active configuration has them, a start
/// reads them back, and a clear takes them away.
/// Break: write the value alone, or leave the provider out of the read of a start.
#[tokio::test]
async fn a_write_sets_the_value_for_the_provider_of_the_active_configuration() {
    let rig = configured(
        "[oidc]\nissuer = \"https://id.example/realms/home/\"\nclient_id = \"tadoru\"\n",
    );
    let provider = SecretBinding::new("https://id.example/realms/home/", "tadoru", "");
    let (file, binding) = rig.written("s3cret").await;
    assert_eq!(file, "s3cret\nhttps://id.example/realms/home/\ntadoru\n");
    assert_eq!(binding, provider);

    let start = open(&rig.running.files);
    assert_eq!(start.entry(CLIENT).binding, provider);
    assert!(
        matches!(&start.entry(CLIENT).held, Held::Set { value, .. } if value.expose() == "s3cret")
    );

    let cleared = rig.running.secrets.clear(CLIENT).await;
    assert!(matches!(cleared, Ok(Done::Committed { .. })), "{cleared:?}");
    assert_eq!(
        rig.running.secrets.book().load().entry(CLIENT).binding,
        None
    );
}

/// A value that is written before the settings name a provider is stored as it is and is set for
/// none, so nothing can send it.
/// Break: bind the value at its first use, or to an empty issuer.
#[tokio::test]
async fn a_write_before_the_provider_is_named_is_set_for_none() {
    for sign_in in [
        "",
        "[oidc]\nissuer = \"https://id.example\"\n",
        "[oidc]\nclient_id = \"t\"\n",
    ] {
        let rig = configured(sign_in);
        let (file, binding) = rig.written("s3cret").await;
        assert_eq!((&*file, binding), ("s3cret", None), "{sign_in:?}");
        assert_eq!(open(&rig.running.files).entry(CLIENT).binding, None);
    }
}

/// A file of neither form is unreadable, and no part of it is a value.
/// Break: take the first line of any file as the value.
#[tokio::test]
async fn a_file_of_another_form_is_unreadable() {
    let rig = configured("");
    let (_, _) = rig.written("s3cret").await;
    let file = rig.dir.path().join("state").join(FILE);
    for text in [
        "s3cret\n",
        "s3cret\nhttps://id.example",
        "s3cret\nhttps://id.example\nt\nu",
    ] {
        std::fs::write(&file, text).unwrap();
        let (held, binding) = rig.running.files.read_client_secret();
        assert!(
            matches!(held, Held::Unreadable(SecretFault::BadCharacter)),
            "{text:?} {held:?}"
        );
        assert_eq!(binding, None);
    }
}

/// The address of the metadata is part of the provider: the metadata name the endpoint that the
/// value goes to. Break: leave the address out of the file.
#[tokio::test]
async fn the_address_of_the_metadata_is_part_of_the_provider() {
    let rig = configured(
        "[oidc]\nissuer = \"https://id.example\"\nclient_id = \"t\"\n\
         metadata_url = \"https://meta.example/x\"\n",
    );
    let (file, _) = rig.written("s3cret").await;
    assert_eq!(
        file,
        "s3cret\nhttps://id.example\nt\nhttps://meta.example/x"
    );
}

/// No change of the configuration goes between the read of the provider and the rename of the
/// file: a change of the provider waits in the line of the applier until the write ends. Break:
/// write the file with no lock.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread")]
async fn no_change_of_the_configuration_goes_between_the_provider_and_the_rename() {
    let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let change = Arc::new(std::sync::Mutex::new(None));
    let (seen, spawned) = (Arc::clone(&ended), Arc::clone(&change));
    let rig = hooked(
        "[oidc]\nissuer = \"https://id.example\"\nclient_id = \"t\"\n",
        move |manager| {
            let manager = Arc::clone(manager);
            tests::Hooks {
                before_rename: Some(Arc::new(move || {
                    let (manager, ended) = (Arc::clone(&manager), Arc::clone(&seen));
                    let other = Arc::clone(&manager);
                    *spawned.lock().unwrap() = Some(std::thread::spawn(move || {
                        config::command::Transactions::of(&other)
                            .settle(None, None, None, |_| {
                                ended.store(true, std::sync::atomic::Ordering::SeqCst);
                            })
                            .unwrap();
                    }));
                    let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
                    while config::writers_waiting_for_tests(&manager) == 0
                        && !seen.load(std::sync::atomic::Ordering::SeqCst)
                    {
                        assert!(std::time::Instant::now() < until, "no change came");
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    assert!(
                        !seen.load(std::sync::atomic::Ordering::SeqCst),
                        "a change took the lock of the applier before the rename"
                    );
                })),
                ..tests::Hooks::default()
            }
        },
        Above::Folder,
    );
    let _ = rig.written("s3cret").await;
    let change = change.lock().unwrap().take().unwrap();
    change.join().unwrap();
    assert!(ended.load(std::sync::atomic::Ordering::SeqCst));
}

/// Point the link above the state root of `rig` at another folder, with an empty state root. Gives
/// the held state root and the one that the path of the configuration names from now on.
fn moved(rig: &Configured) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = rig.dir.path();
    std::fs::create_dir_all(dir.join("other/state")).unwrap();
    std::os::unix::fs::symlink("other", dir.join("next")).unwrap();
    std::fs::rename(dir.join("next"), dir.join("data")).unwrap();
    (dir.join("first/state"), dir.join("data/state"))
}

/// A server over a linked state root, with a provider.
fn linked() -> Configured {
    hooked(
        "[oidc]\nissuer = \"https://id.example\"\nclient_id = \"t\"\n",
        |_| tests::Hooks::default(),
        Above::Link,
    )
}

/// The path of the state root can name another directory later, as after a link above it moved.
/// The write stays with the held root, the secret is set for the provider of the settings that
/// serve, and nothing comes into the other directory.
/// Break: read the pointer or the provider by the path of the configuration.
#[tokio::test]
async fn a_moved_root_path_keeps_the_write_and_its_provider() {
    let rig = linked();
    let (held, other) = moved(&rig);

    let done = rig
        .running
        .secrets
        .write(CLIENT, Secret::new("s3cret"))
        .await;
    assert!(matches!(done, Ok(Done::Committed { .. })), "{done:?}");
    let file = std::fs::read_to_string(held.join(FILE)).unwrap();
    assert_eq!(file, "s3cret\nhttps://id.example\nt\n");
    assert_eq!(
        rig.running.secrets.book().load().entry(CLIENT).binding,
        SecretBinding::new("https://id.example", "t", "")
    );
    assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
}

/// A write that is refused at the pointer: no file in the held root, and nothing in the other one.
async fn refused_at_the_pointer(rig: &Configured, held: &std::path::Path, other: &std::path::Path) {
    let done = rig
        .running
        .secrets
        .write(CLIENT, Secret::new("s3cret"))
        .await;
    assert!(
        matches!(&done, Err(Failure::Unwritten(failed)) if failed.step == Step::Pointer),
        "{done:?}"
    );
    assert!(!held.join(FILE).exists());
    assert_eq!(std::fs::read_dir(other).unwrap().count(), 0);
}

/// With the path moved, the pointer of the held root must still name the revision that serves.
/// Break: take any revision that the pointer of the held root names.
#[tokio::test]
async fn a_moved_root_path_refuses_a_pointer_that_is_not_the_served_revision() {
    let rig = linked();
    let (held, other) = moved(&rig);
    std::fs::write(held.join("generations/current"), "2\n").unwrap();
    refused_at_the_pointer(&rig, &held, &other).await;
}

/// With the path moved, the pointer of the held root must still be synced.
/// Break: read the pointer of the held root with no sync.
#[cfg(debug_assertions)]
#[test]
fn a_moved_root_path_refuses_a_pointer_that_does_not_sync() {
    // One blocking thread, so the fault of the sync is on the thread of the write.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let rig = linked();
        let (held, other) = moved(&rig);
        let fault = tokio::task::spawn_blocking(|| config::fail_pointer_sync_for_tests(true));
        fault.await.unwrap();
        refused_at_the_pointer(&rig, &held, &other).await;
    });
}

/// A server that serves a revision and whose pointer is gone, or names another, cannot say which
/// provider a new value is for. The write is refused, and nothing changes. Break: take a missing
/// pointer for a configuration with no provider.
#[tokio::test]
async fn a_write_with_a_pointer_that_is_not_the_served_revision_is_refused() {
    let rig = configured("[oidc]\nissuer = \"https://id.example\"\nclient_id = \"t\"\n");
    let (before, binding) = rig.written("first").await;
    std::fs::remove_file(rig.dir.path().join("state/generations/current")).unwrap();
    let done = rig
        .running
        .secrets
        .write(CLIENT, Secret::new("second"))
        .await;
    assert!(
        matches!(&done, Err(Failure::Unwritten(failed)) if failed.step == Step::Pointer),
        "{done:?}"
    );
    let file = std::fs::read_to_string(rig.dir.path().join("state").join(FILE)).unwrap();
    assert_eq!(file, before);
    assert_eq!(
        rig.running.secrets.book().load().entry(CLIENT).binding,
        binding
    );
}

/// A `sign-in.toml` of the generation in force that does not read refuses the write, and neither the
/// file nor the book changes: the pointer does not verify. Break: write over such a pointer.
#[tokio::test]
async fn a_damaged_sign_in_file_of_the_active_generation_refuses_the_write() {
    let rig = configured("[oidc]\nissuer = \"https://id.example\"\nclient_id = \"t\"\n");
    let (before, binding) = rig.written("first").await;
    let file = rig
        .dir
        .path()
        .join("state/generations/1")
        .join(settings::sign_in::FILE);
    assert!(file.is_file(), "{file:?}");
    let mut permissions = std::fs::metadata(&file).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o600);
    std::fs::set_permissions(&file, permissions).unwrap();
    std::fs::write(&file, "[oidc\n").unwrap();

    let done = rig
        .running
        .secrets
        .write(CLIENT, Secret::new("second"))
        .await;
    assert!(
        matches!(&done, Err(Failure::Unwritten(failed)) if failed.step == Step::Pointer),
        "{done:?}"
    );
    let file = std::fs::read_to_string(rig.dir.path().join("state").join(FILE)).unwrap();
    assert_eq!(file, before);
    assert_eq!(
        rig.running.secrets.book().load().entry(CLIENT).binding,
        binding
    );
}
