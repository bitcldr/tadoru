//! The handles of the outbound proxy for the run: what the routes of a commit and a change of the
//! password reach.

use tadoru_core::{ProxyKind, Secret, SecretFault};

use super::testing::proxy_routes;
use super::*;

/// What `run` logs, as text, with a control line first.
pub(crate) fn logged(run: impl FnOnce()) -> String {
    #[derive(Clone, Default)]
    struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    // A second dispatcher first, so a callsite that another test met first is not read as never
    // wanted.
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let writer = kept.clone();
    // Each thread that a runtime of `run` starts takes the same dispatcher, so a line of a blocking
    // thread is kept too, where `run` builds its runtime with [`inheriting`].
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let dispatch = tracing::Dispatch::new(subscriber);
    tracing::dispatcher::with_default(&dispatch, || {
        tracing::warn!("a control line");
        run();
    });
    String::from_utf8_lossy(&kept.0.lock().unwrap()).into_owned()
}

/// The `Debug` of each handle, which says which routes and which of the three states of the
/// password it holds, and never the password.
fn shown(ways: &Ways) -> [String; 4] {
    [
        format!("{:?}", ways.forwarders()),
        format!("{:?}", ways.lists()),
        format!("{:?}", ways.acme()),
        format!("{:?}", ways.updates()),
    ]
}

/// The routes of a commit reach ACME, the update check and the proxy that a change of the password
/// meets, from the next request on, and a later commit replaces them. Break: leave a handle out of
/// `set_routes`, or keep the routes of the start.
#[test]
fn the_routes_of_a_commit_reach_acme_the_update_check_and_the_secret_task() {
    let ways = Ways::new(&Held::Unset);
    assert_eq!(ways.running_proxy(), None);
    let socks = proxy_routes(ProxyKind::Socks5, true);
    ways.set_routes(&socks);
    let proxy = format!("{:?}", socks.proxy().unwrap());
    for handle in [
        format!("{:?}", ways.acme()),
        format!("{:?}", ways.updates()),
    ] {
        assert!(handle.contains(&proxy), "{handle}");
    }
    assert_eq!(
        ways.running_proxy(),
        Some(RunningProxy {
            kind: ProxyKind::Socks5,
            user: true
        })
    );
    // A clone shares the handles, as the renewal task and the secret task hold them.
    let held = ways.clone();
    held.set_routes(&Routes::direct());
    for handle in [
        format!("{:?}", ways.acme()),
        format!("{:?}", ways.updates()),
    ] {
        assert!(!handle.contains(&proxy), "{handle}");
    }
    assert_eq!(ways.running_proxy(), None);
}

/// The sign-in reads the routes and the password of now, also through a handle that was taken before a
/// commit and a change. It asks nothing before the first commit, and its requests are of the kind of
/// the sign-in. Break: give the handle a copy of the start, or routes before the first commit.
#[test]
fn the_way_of_the_sign_in_follows_a_commit_and_a_change_of_the_password() {
    let ways = Ways::new(&Held::Unset);
    let sign_in = ways.sign_in();
    assert!(sign_in.now().is_none());
    ways.set_routes(&Routes::direct());
    let now = sign_in.now().unwrap();
    assert!(now.way().routes.proxy().is_none() && now.way().password.is_none());
    assert_eq!(now.way().kind, RequestKind::SignIn);

    ways.set_routes(&proxy_routes(ProxyKind::Socks5, true));
    ways.set_password(&Held::Unreadable(SecretFault::WrongMode));
    let now = sign_in.now().unwrap();
    assert!(now.way().routes.proxy().is_some());
    assert!(matches!(now.way().password, Some(Credential::Unreadable)));
}

/// A change of the password reaches the four handles at once: a value as set, none as none, and a
/// file that does not read as `unreadable`, never as none, so no request tries an empty password
/// in its place. No `Debug` holds the value. Break: map `Unreadable` to `None`, or leave a handle
/// out of `set_password`.
#[test]
fn a_change_of_the_password_reaches_every_handle() {
    const MARKER: &str = "MARKER-w4y5";
    let ways = Ways::new(&Held::Unreadable(SecretFault::WrongMode));
    let all = |ways: &Ways, word: &str| {
        for handle in shown(ways) {
            assert!(
                handle.contains(&format!("password: \"{word}\""))
                    || handle.contains(&format!("Password({word})")),
                "{word}: {handle}"
            );
        }
    };
    all(&ways, "unreadable");
    ways.set_password(&Held::Set {
        value: Secret::new(MARKER),
        changed_at: None,
    });
    all(&ways, "set");
    for handle in shown(&ways) {
        assert!(!handle.contains(MARKER), "{handle}");
    }
    ways.set_password(&Held::Unset);
    all(&ways, "none");
    ways.set_password(&Held::Unreadable(SecretFault::Unsettled));
    all(&ways, "unreadable");
}

/// Each set of the password moves the stamp of the forwarders, so the next tunnel opens with the
/// password of now and an open one keeps its own. Break: keep one handle of the
/// forwarders per revision.
#[test]
fn a_set_of_the_password_moves_the_stamp_of_the_forwarders() {
    let ways = Ways::new(&Held::Unset);
    let before = format!("{:?}", ways.forwarders());
    ways.set_password(&Held::Unset);
    assert_ne!(format!("{:?}", ways.forwarders()), before);
}

/// A commit whose proxy sends a user warns where the password of now cannot go with it: 300 bytes
/// under SOCKS5, none under SOCKS5, and a file that does not read. It warns of nothing under HTTP
/// with none, which sends the empty password, and nothing with no user. The warning holds no byte
/// of the value. Break: drop the check from `set_routes`, or check the routes of before.
#[test]
fn a_commit_warns_where_the_password_cannot_go_with_the_user() {
    let long = Held::Set {
        value: Secret::new(format!("MARKER-9q2{}", "a".repeat(300))),
        changed_at: None,
    };
    let unreadable = Held::Unreadable(SecretFault::WrongMode);
    for (held, kind, user, warned) in [
        (
            &long,
            ProxyKind::Socks5,
            true,
            Some("longer than SOCKS5 carries"),
        ),
        (
            &Held::Unset,
            ProxyKind::Socks5,
            true,
            Some("no password of the proxy is set"),
        ),
        (&unreadable, ProxyKind::Http, true, Some("does not read")),
        (&Held::Unset, ProxyKind::Http, true, None),
        (&long, ProxyKind::Socks5, false, None),
        (&long, ProxyKind::Http, true, None),
    ] {
        let ways = Ways::new(held);
        let logged = logged(|| ways.set_routes(&proxy_routes(kind, user)));
        assert!(logged.contains("a control line"), "{logged}");
        match warned {
            Some(words) => {
                assert!(logged.contains(words), "{kind:?} {user}: {logged}");
                assert!(logged.contains("outbound_proxy_password"), "{logged}");
            }
            None => assert!(
                !logged.contains("outbound_proxy_password"),
                "{kind:?} {user}: {logged}"
            ),
        }
        assert!(!logged.contains("MARKER-9q2"), "{logged}");
    }
}

/// A runtime of one thread whose threads, the blocking ones too, log to the dispatcher of the
/// caller, for a test inside [`logged`] that runs the secret task.
pub(crate) fn inheriting() -> tokio::runtime::Runtime {
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .on_thread_start(move || std::mem::forget(tracing::dispatcher::set_default(&dispatch)))
        .build()
        .unwrap()
}
