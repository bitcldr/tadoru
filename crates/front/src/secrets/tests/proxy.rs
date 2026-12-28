//! The password of the proxy, `outbound_proxy_password`, through the real reader of the task: the
//! check of the kind before a write, `next_request`, a clear, its own generation, the health, and
//! no value in any answer.
//!
//! Each rig here runs with no script, so `Readers::Proxy` answers, not the hook of a test.

use std::path::Path;

use tadoru_core::{PasswordMisfit, Routes};

use crate::outbound_ways::Ways;

use super::super::*;

const PROXY: NodeSecret = NodeSecret::OutboundProxyPassword;
const PKCS12: NodeSecret = NodeSecret::TlsPkcs12Password;

/// A task over `root` with the handles of the run over `routes`, the routes of the revision in
/// force, and no script: the handles, which the test can give the routes of another revision.
fn proxied_with(root: &Path, routes: &Routes) -> (Secrets, Stopper, Files, Ways) {
    let files = Files::new(root.to_owned());
    let book = open(&files);
    let ways = Ways::new(&book.entry(PROXY).held);
    ways.set_routes(routes);
    let book = Arc::new(SecretBook::new(book));
    files.faults.clear();
    let runtime = tokio::runtime::Handle::current();
    let (secrets, stopper, _health) = spawn(
        &runtime,
        files.clone(),
        book,
        (None, Some(ways.clone())),
        tsig::TsigServed::of(tsig::Held::Unset),
    );
    (secrets, stopper, files, ways)
}

/// [`proxied_with`], with the handles left to the task.
fn proxied(root: &Path, routes: &Routes) -> (Secrets, Stopper, Files) {
    let (secrets, stopper, files, _ways) = proxied_with(root, routes);
    (secrets, stopper, files)
}

/// The routes of a revision in force with a proxy of `kind`, and a user where `user` holds.
fn running(kind: ProxyKind, user: bool) -> Routes {
    crate::outbound_ways::testing::proxy_routes(kind, user)
}

fn generations(secrets: &Secrets) -> (u64, u64) {
    let book = secrets.book().load();
    (book.entry(PKCS12).generation, book.entry(PROXY).generation)
}

fn held(secrets: &Secrets) -> Option<String> {
    match &secrets.book().load().entry(PROXY).held {
        Held::Set { value, .. } => Some(value.expose().to_owned()),
        _ => None,
    }
}

fn on_disk(root: &Path) -> Option<Vec<u8>> {
    std::fs::read(root.join("secrets/node/outbound_proxy_password")).ok()
}

fn committed(reload: Reload) -> Answer {
    Ok(Done::Committed { reload })
}

/// A password that the kind of the running proxy cannot carry is refused before the disk, with a
/// user and without one, and the old value and both generations stay. With no proxy, the store's
/// own rule alone holds, so a tab is written.
/// Break: check the kind only where a user is set, or write the file before the try.
#[tokio::test]
async fn a_password_that_the_kind_cannot_carry_is_refused_before_the_disk() {
    let cases = [
        (
            ProxyKind::Socks5,
            "a".repeat(256),
            PasswordMisfit::Socks5TooLong,
        ),
        (
            ProxyKind::Socks5,
            "é".repeat(128),
            PasswordMisfit::Socks5TooLong,
        ),
        (
            ProxyKind::Http,
            "pass\tword".into(),
            PasswordMisfit::BasicControl,
        ),
        (
            ProxyKind::Http,
            "pass\u{85}word".into(),
            PasswordMisfit::BasicControl,
        ),
    ];
    for (kind, bad, misfit) in cases {
        for user in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (secrets, stopper, files) = proxied(dir.path(), &running(kind, user));
            secrets.write(PROXY, Secret::new("old")).await.unwrap();
            files.faults.clear();
            let refused = secrets.write(PROXY, Secret::new(bad.clone())).await;
            assert_eq!(
                refused,
                Err(Failure::Refused(Refusal::Proxy(misfit))),
                "{kind:?} user {user}"
            );
            assert!(files.faults.seen().is_empty(), "{:?}", files.faults.seen());
            assert_eq!(held(&secrets), Some("old".into()));
            assert_eq!(on_disk(dir.path()), Some(b"old".to_vec()));
            assert_eq!(generations(&secrets), (0, 1));
            stopper.stop().await;
        }
    }

    // The control: no proxy, so no kind, and the store's rule lets a tab and 1024 bytes through.
    let dir = tempfile::tempdir().unwrap();
    let (secrets, stopper, _files) = proxied(dir.path(), &Routes::direct());
    let tab = secrets.write(PROXY, Secret::new("pass\tword")).await;
    assert_eq!(tab, committed(Reload::None));
    let long = secrets.write(PROXY, Secret::new("a".repeat(1024))).await;
    assert_eq!(long, committed(Reload::None));
    assert_eq!(generations(&secrets), (0, 2));
    // The store's rule still holds there, before any kind.
    let empty = secrets.write(PROXY, Secret::new("")).await;
    assert_eq!(empty, Err(Failure::BadValue(BadValue::Empty)));
    stopper.stop().await;
}

/// A write answers `next_request` where a user is set, and `none` where none is. A clear of a set
/// value is never refused, also under SOCKS5 with a user, and a second clear has nothing to clear.
/// HTTP sends the empty password after a clear, which its kind carries.
/// Break: answer `next_request` with no user, or try the empty password of a clear on the kind.
#[tokio::test]
async fn the_reload_is_next_request_where_a_user_reads_the_password() {
    assert_eq!(ProxyKind::Http.carries_password(&Secret::new("")), Ok(()));
    for kind in [ProxyKind::Http, ProxyKind::Socks5] {
        let dir = tempfile::tempdir().unwrap();
        let (secrets, stopper, _files) = proxied(dir.path(), &running(kind, true));
        let written = secrets.write(PROXY, Secret::new("first")).await;
        assert_eq!(written, committed(Reload::NextRequest), "{kind:?}");
        let cleared = secrets.clear(PROXY).await;
        assert_eq!(cleared, committed(Reload::NextRequest), "{kind:?}");
        assert_eq!(held(&secrets), None);
        assert_eq!(on_disk(dir.path()), None);
        let again = secrets.clear(PROXY).await;
        assert_eq!(again, committed(Reload::None), "{kind:?}");
        assert_eq!(generations(&secrets), (0, 2));
        stopper.stop().await;
    }

    for kind in [ProxyKind::Http, ProxyKind::Socks5] {
        let dir = tempfile::tempdir().unwrap();
        let (secrets, stopper, _files) = proxied(dir.path(), &running(kind, false));
        let written = secrets.write(PROXY, Secret::new("first")).await;
        assert_eq!(written, committed(Reload::None), "{kind:?}");
        let cleared = secrets.clear(PROXY).await;
        assert_eq!(cleared, committed(Reload::None), "{kind:?}");
        stopper.stop().await;
    }
}

/// Each committed write and clear moves the generation of its own name alone, in both
/// directions. A write of `tls_pkcs12_password` does not reopen the tunnels of the proxy.
/// Break: keep one generation for the node.
#[tokio::test]
async fn each_name_moves_its_own_generation() {
    let dir = tempfile::tempdir().unwrap();
    let (secrets, stopper, _files) = proxied(dir.path(), &running(ProxyKind::Socks5, true));
    assert_eq!(generations(&secrets), (0, 0));
    secrets.write(PKCS12, Secret::new("pkcs12")).await.unwrap();
    assert_eq!(generations(&secrets), (1, 0));
    secrets.write(PROXY, Secret::new("proxy")).await.unwrap();
    assert_eq!(generations(&secrets), (1, 1));
    secrets.clear(PKCS12).await.unwrap();
    assert_eq!(generations(&secrets), (2, 1));
    secrets.write(PKCS12, Secret::new("pkcs12")).await.unwrap();
    assert_eq!(generations(&secrets), (3, 1));
    secrets.clear(PROXY).await.unwrap();
    assert_eq!(generations(&secrets), (3, 2));
    secrets.write(PROXY, Secret::new("proxy")).await.unwrap();
    assert_eq!(generations(&secrets), (3, 3));
    // A refusal moves nothing.
    let refused = secrets.write(PROXY, Secret::new("a".repeat(300))).await;
    assert!(matches!(refused, Err(Failure::Refused(_))), "{refused:?}");
    assert_eq!(generations(&secrets), (3, 3));
    let book = secrets.book().load();
    assert!(matches!(book.entry(PKCS12).held, Held::Set { .. }));
    stopper.stop().await;
}

/// An unreadable password of the proxy is in the health by its own name, and the password of the
/// PKCS #12 file is not.
/// Break: give each problem the first name of the set.
#[tokio::test]
async fn an_unreadable_password_of_the_proxy_is_in_the_health_by_its_name() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let node = dir.path().join("secrets/node");
    std::fs::create_dir_all(&node).unwrap();
    for directory in [dir.path().join("secrets"), node.clone()] {
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let file = node.join("outbound_proxy_password");
    std::fs::write(&file, b"old").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let files = Files::new(dir.path().to_owned());
    let book = Arc::new(SecretBook::new(open(&files)));
    let (secrets, stopper, health) = spawn(
        &tokio::runtime::Handle::current(),
        files,
        book,
        (None, None),
        tsig::TsigServed::of(tsig::Held::Unset),
    );
    assert_eq!(
        **health.load(),
        vec![SecretProblem {
            name: PROXY.into(),
            fault: SecretFault::WrongMode
        }]
    );
    secrets.write(PROXY, Secret::new("new")).await.unwrap();
    assert!(health.load().is_empty());
    stopper.stop().await;
}

/// A value with a marker, refused by each kind or written, is in no answer and in no `Debug` of
/// the book.
/// Break: put the value in the text of a refusal.
#[tokio::test]
async fn no_answer_of_the_proxy_holds_a_value() {
    const MARKER: &str = "MARKER-7c1a";
    let mut answers = Vec::new();
    for (kind, bad) in [
        (ProxyKind::Socks5, format!("{MARKER}{}", "a".repeat(255))),
        (ProxyKind::Http, format!("{MARKER}\t")),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (secrets, stopper, _files) = proxied(dir.path(), &running(kind, true));
        answers.push(secrets.write(PROXY, Secret::new(bad)).await);
        answers.push(secrets.write(PROXY, Secret::new(MARKER)).await);
        let book = format!("{:?}", secrets.book().load());
        assert!(!book.contains(MARKER), "{book}");
        stopper.stop().await;
    }
    assert!(matches!(answers[0], Err(Failure::Refused(_))));
    assert!(matches!(answers[2], Err(Failure::Refused(_))));
    for answer in &answers {
        let shown = format!("{answer:?}");
        assert!(!shown.contains(MARKER), "{shown}");
        if let Err(Failure::Refused(refusal)) = answer {
            assert!(!refusal.to_string().contains(MARKER));
        }
    }
}

/// The kind that a write is held to is that of the revision in force at the write, which the
/// handles of the run hold, never one fixed at the spawn: 256 bytes are refused under SOCKS5, and
/// pass once a revision moves the proxy to HTTP. A revision with no proxy holds no kind. Break:
/// read the proxy once, at the spawn.
#[tokio::test]
async fn a_write_is_held_to_the_kind_of_the_revision_in_force() {
    let dir = tempfile::tempdir().unwrap();
    let (secrets, stopper, _files, ways) =
        proxied_with(dir.path(), &running(ProxyKind::Socks5, true));
    let long = || Secret::new("a".repeat(256));
    assert_eq!(
        secrets.write(PROXY, long()).await,
        Err(Failure::Refused(Refusal::Proxy(
            PasswordMisfit::Socks5TooLong
        )))
    );
    ways.set_routes(&running(ProxyKind::Http, true));
    assert_eq!(
        secrets.write(PROXY, long()).await,
        committed(Reload::NextRequest)
    );
    ways.set_routes(&running(ProxyKind::Socks5, true));
    ways.set_routes(&Routes::direct());
    assert_eq!(
        secrets.write(PROXY, Secret::new("a".repeat(300))).await,
        committed(Reload::None)
    );
    stopper.stop().await;
}

/// The reload answer reads the revision in force after the commit, apart from the try: a revision
/// that sets a user between the try and the write answers `next_request`, and one that takes the
/// user away answers `none`, while the try kept the kind that it met. Break:
/// answer from the proxy that the try read.
#[tokio::test]
async fn the_reload_answer_reads_the_revision_after_the_try() {
    for (before, after, answer) in [
        (false, true, Reload::NextRequest),
        (true, false, Reload::None),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let files = Files::new(dir.path().to_owned());
        let book = open(&files);
        let ways = Ways::new(&book.entry(PROXY).held);
        ways.set_routes(&running(ProxyKind::Socks5, before));
        let moving = ways.clone();
        let hooks = super::Hooks {
            before_rename: None,
            after_try: Some(Arc::new(move || {
                moving.set_routes(&running(ProxyKind::Socks5, after));
            })),
            after_commit: None,
        };
        files.faults.clear();
        let (secrets, stopper, _health) = spawn_with(
            &tokio::runtime::Handle::current(),
            files,
            Arc::new(SecretBook::new(book)),
            |inner| {
                inner.ways = Some(ways.clone());
                inner.hooks = hooks;
            },
        );
        let written = secrets.write(PROXY, Secret::new("first")).await;
        assert_eq!(written, committed(answer), "a user {before} then {after}");
        stopper.stop().await;
    }
}

/// Each committed change of the password reaches every caller before it answers, with a proxy in
/// force or none: a write gives the handles the password, a clear none, and a file that does not
/// read gives them `unreadable`, never none. The start gives them what the book read. Break: give
/// the handles the password at the spawn alone, or map an unreadable file to no password.
#[tokio::test]
async fn each_change_of_the_password_reaches_every_caller_before_it_answers() {
    use std::os::unix::fs::PermissionsExt as _;
    // Which of the three each handle holds, by its `Debug`, which never prints the password.
    let state = |ways: &Ways| {
        let shown = [
            format!("{:?}", ways.forwarders()),
            format!("{:?}", ways.lists()),
            format!("{:?}", ways.acme()),
            format!("{:?}", ways.updates()),
        ];
        let word = ["none", "set", "unreadable"].into_iter().find(|word| {
            shown.iter().all(|shown| {
                shown.contains(&format!("password: \"{word}\""))
                    || shown.contains(&format!("Password({word})"))
            })
        });
        word.unwrap_or_else(|| panic!("the handles disagree: {shown:?}"))
    };
    let dir = tempfile::tempdir().unwrap();
    let (secrets, stopper, _files, ways) = proxied_with(dir.path(), &Routes::direct());
    assert_eq!(state(&ways), "none");
    secrets.write(PROXY, Secret::new("first")).await.unwrap();
    assert_eq!(state(&ways), "set");
    secrets.clear(PROXY).await.unwrap();
    assert_eq!(state(&ways), "none");
    stopper.stop().await;

    // A start over a file that does not read gives every handle `unreadable`.
    let dir = tempfile::tempdir().unwrap();
    let node = dir.path().join("secrets/node");
    std::fs::create_dir_all(&node).unwrap();
    for directory in [dir.path().join("secrets"), node.clone()] {
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let file = node.join("outbound_proxy_password");
    std::fs::write(&file, b"old").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (secrets, stopper, _files, ways) =
        proxied_with(dir.path(), &running(ProxyKind::Socks5, true));
    assert_eq!(state(&ways), "unreadable");
    secrets.write(PROXY, Secret::new("new")).await.unwrap();
    assert_eq!(state(&ways), "set");
    stopper.stop().await;
}

/// A revision that sets a SOCKS5 proxy with a user between the try of a write, which an HTTP proxy
/// passed, and its commit: the commit of the password warns that it cannot go with the user,
/// with the reason and no byte of the value. Break: warn of a misfit at a commit
/// of a revision alone.
#[test]
fn a_revision_between_the_try_and_the_commit_warns_of_the_misfit() {
    let long = "MARKER-m1sf".to_owned() + &"a".repeat(300);
    // Each step within a bound, and the runtime shut down within one too, also where a step did not
    // answer: a blocking thread that stalls is let go, and the test fails rather than holding the
    // suite. Nothing panics inside the runtime, so its teardown is
    // the bounded one.
    let bound = std::time::Duration::from_secs(10);
    let mut answered = None;
    let logged = crate::outbound_ways::tests::logged(|| {
        let runtime = crate::outbound_ways::tests::inheriting();
        answered = Some(runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let files = Files::new(dir.path().to_owned());
            let book = open(&files);
            let ways = Ways::new(&book.entry(PROXY).held);
            ways.set_routes(&running(ProxyKind::Http, true));
            let moving = ways.clone();
            let hooks = super::Hooks {
                before_rename: None,
                after_try: Some(Arc::new(move || {
                    moving.set_routes(&running(ProxyKind::Socks5, true));
                })),
                after_commit: None,
            };
            files.faults.clear();
            let (secrets, stopper, _health) = spawn_with(
                &tokio::runtime::Handle::current(),
                files,
                Arc::new(SecretBook::new(book)),
                |inner| {
                    inner.ways = Some(ways.clone());
                    inner.hooks = hooks;
                },
            );
            let written =
                tokio::time::timeout(bound, secrets.write(PROXY, Secret::new(long.clone()))).await;
            let stopped = tokio::time::timeout(bound, stopper.stop()).await;
            (written, stopped)
        }));
        runtime.shutdown_timeout(bound);
    });
    let (written, stopped) = answered.expect("the scenario ran");
    assert_eq!(
        written.expect("the write answers within the bound"),
        committed(Reload::NextRequest)
    );
    stopped.expect("the task stops within the bound");
    assert!(logged.contains("a control line"), "{logged}");
    assert!(logged.contains("longer than SOCKS5 carries"), "{logged}");
    assert!(!logged.contains("MARKER-m1sf"), "{logged}");
}
