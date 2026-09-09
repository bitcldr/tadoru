//! The management API: HTTP over a Unix domain socket.
//!
//! Every read answers from the published snapshot, which is what the server is
//! running (`07-hot-reload.md`). Every change becomes a command and goes through
//! the one write path (`04-command-write-path.md`). No handler writes a file or a
//! database row, which is what keeps the single-writer rule true rather than
//! aspirational.
//!
//! The default listener is a socket in the runtime directory, not a port. That
//! makes the default reachable by a local administrator and by nothing on the
//! network, which is the right default for an interface that can change what a
//! network resolves.
//!
//! See `docs/03-config-store-and-api/09-http-api.md`.

pub mod problem;
pub mod routes;

use std::sync::Arc;

use axum::Router;
use config::{ConfigManager, Live};

pub use problem::Problem;

/// Everything a handler needs. Cheap to clone: two pointers.
#[derive(Clone)]
pub struct ApiState {
    /// The one writer. Handlers submit commands to it and never write anything
    /// themselves.
    pub config: Arc<ConfigManager>,
    /// What the server is running, which is what a read answers from.
    pub live: Arc<Live>,
    /// The query log's reader, when there is one. `None` means the log is off or
    /// could not be opened, and the endpoints that read it say so rather than
    /// failing as though the server were broken.
    pub queries: Option<Arc<state::TelemetryStore>>,
}

/// The whole API, mounted under `/api/v1`.
pub fn router(state: ApiState) -> Router {
    Router::new()
        .nest("/api/v1", routes::router())
        .with_state(state)
        .layer(tower_http::limit::RequestBodyLimitLayer::new(MAX_BODY))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            REQUEST_TIMEOUT,
        ))
}

/// The largest request body this accepts.
///
/// A config file is kilobytes and a zone is bigger; this is room for a large zone
/// and a refusal past it. Without a limit, a request body is memory a caller
/// chooses the size of.
pub const MAX_BODY: usize = 8 * 1024 * 1024;

/// How long one request may take.
///
/// A configuration change takes milliseconds and waits for one lock. Past this
/// something is wrong, and a caller waiting for ever cannot tell that from slow.
pub const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// How long one change may take before the answer says so.
///
/// Under `REQUEST_TIMEOUT`, so a change that is stuck answers with a problem
/// document that says the outcome is unknown, rather than with the layer's bare
/// 503 that says nothing.
pub const WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// The mode the socket is given.
///
/// The owner and the service group, and nobody else. A management interface that
/// any local user can call is a management interface with no authentication until
/// `10-auth-tokens.md` arrives, and the group is what limits it meanwhile.
pub const SOCKET_MODE: u32 = 0o660;

/// The socket's name inside the runtime directory.
pub const SOCKET: &str = "api.sock";

/// Serve the API on a Unix domain socket until the task is cancelled.
///
/// A socket left by a process that died is taken over. Nothing is listening on
/// it, so it is a name and not a service, and refusing to start until somebody
/// deletes a file by hand helps nobody. The state root's own lock is what stops
/// two servers of one state root, and it is taken before this
/// (`06-config-cli.md`).
///
/// A socket that answers is left alone, and this fails instead.
pub async fn serve(runtime_dir: &std::path::Path, state: ApiState) -> std::io::Result<()> {
    let listener = bind(&runtime_dir.join(SOCKET)).await?;
    tracing::info!(socket = ?listener.local_addr().ok(), "the management API is listening");

    let app = router(state);
    loop {
        let (stream, _) = listener.accept().await?;
        let service = app.clone();
        tokio::spawn(async move {
            let io = hyper_util::rt::TokioIo::new(stream);
            // One connection, one task. `hyper` serves the router directly rather
            // than through a TCP-shaped helper, because this listener has no
            // addresses and no TLS.
            let served = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    io,
                    hyper::service::service_fn(move |request| {
                        let service = service.clone();
                        async move {
                            use tower::ServiceExt as _;
                            service.oneshot(request).await
                        }
                    }),
                )
                .await;
            if let Err(error) = served {
                tracing::debug!(%error, "an API connection ended");
            }
        });
    }
}

/// Take the socket, and take over one that nobody is answering on.
///
/// Nothing here unlinks the name. This binds a private name of its own and
/// **renames** it into place, which is one atomic step: two starters cannot each
/// decide the other's socket is dead and remove it. Review found that shape of
/// race in both of the obvious orders, unlinking a live socket in each.
///
/// A connection that is refused, or a name that is not there, means nobody is
/// serving. Any other failure means this cannot tell, and it refuses rather than
/// taking over: a socket somebody else owns answers `EACCES`, and treating that
/// as proof of death is how a live server loses its name.
///
/// One race is left, and it is left knowingly. Two servers starting at the same
/// instant, with different state roots and one runtime directory, both find the
/// name free and both rename onto it. The second one wins the name and the first
/// keeps a socket nobody can reach, which it says in its log. Closing it needs a
/// lock over the whole probe and rename, which needs file locking this workspace
/// does not depend on. The case it would protect against is a misconfiguration:
/// two servers of one installation are already stopped by the state root's lock,
/// and DNS is unaffected either way.
async fn bind(path: &std::path::Path) -> std::io::Result<tokio::net::UnixListener> {
    match tokio::net::UnixStream::connect(path).await {
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("{} is already being served", path.display()),
            ));
        }
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) => {}
        Err(error) => {
            return Err(std::io::Error::new(
                error.kind(),
                format!(
                    "cannot tell whether {} is being served: {error}",
                    path.display()
                ),
            ));
        }
    }

    // One name per process, so two starters do not fight over the private one
    // either.
    let mine = path.with_extension(format!("{}", std::process::id()));
    let _ = std::fs::remove_file(&mine);
    let listener = tokio::net::UnixListener::bind(&mine)?;

    // The mode goes on before the rename, so the socket is never reachable at its
    // published name with anything wider than this.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) =
            std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(SOCKET_MODE))
        {
            let _ = std::fs::remove_file(&mine);
            return Err(error);
        }
    }

    let ours = inode(&mine);
    if let Err(error) = std::fs::rename(&mine, path) {
        let _ = std::fs::remove_file(&mine);
        return Err(error);
    }

    // Whether the name still points at this socket. It is a check and not a fix:
    // by the time this reads it, another starter can have taken the name, and all
    // this can do is say so instead of leaving a server unreachable in silence.
    if ours.is_some() && inode(path) != ours {
        tracing::error!(
            socket = %path.display(),
            "another process took the API socket while this one was starting, so \
             this server is not reachable on it"
        );
    }
    Ok(listener)
}

/// Which file a name points at, or `None` when that cannot be read.
#[cfg(unix)]
fn inode(path: &std::path::Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;

    std::fs::metadata(path).ok().map(|metadata| metadata.ino())
}

#[cfg(not(unix))]
fn inode(_path: &std::path::Path) -> Option<u64> {
    None
}

/// Refuse a TCP listener while nothing can authenticate a caller.
///
/// The failure mode being avoided is a management API on a network address that
/// somebody meant to put behind a proxy. A refusal at startup that names the
/// setting is better than a warning nobody reads (`09-http-api.md`).
pub fn refuse_tcp_without_authentication(address: std::net::SocketAddr) -> String {
    format!(
        "api_listen is {address}, and nothing can authenticate a caller yet: an \
         address on the network would let anybody who reaches it change what this \
         server resolves. Set api_listen to \"\" in node.toml. `10-auth-tokens.md` \
         is what makes an address possible, and until then the API is on the socket \
         in the runtime directory"
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod testing {
    use super::*;

    /// A server with one adopted generation, and the state the API reads it
    /// through. The directory is returned because dropping it deletes everything.
    pub(crate) fn served() -> (tempfile::TempDir, ApiState, Arc<ConfigManager>) {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| config::Decided {
            path: dir.path().join(name),
            source: config::Source::Flag,
        };
        let roots = config::Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();

        let live = Arc::new(Live::starting());
        let manager = Arc::new(
            ConfigManager::open(&roots)
                .unwrap()
                .with_live(Arc::clone(&live)),
        );
        manager.adopt(100).unwrap();

        let state = ApiState {
            config: Arc::clone(&manager),
            live,
            queries: None,
        };
        (dir, state, manager)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The socket is served, answers, and carries the mode that keeps it to the
    /// owner and the service group.
    #[tokio::test]
    async fn the_socket_is_served_at_0660() {
        let (dir, state, _manager) = testing::served();
        let runtime_dir = dir.path().join("run");
        let path = runtime_dir.join(SOCKET);

        let task = tokio::spawn(async move { serve(&runtime_dir, state).await });
        for _ in 0..200 {
            if path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, SOCKET_MODE, "the socket is readable by other users");
        }

        // It answers, which is what says the router is behind the socket rather
        // than only a file with the right mode on it. The request is written by
        // hand because a client is a dependency this crate does not otherwise
        // need, and `Connection: close` is what ends the read.
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        stream
            .write_all(
                b"GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();

        assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
        assert!(answer.contains(r#""live":true"#), "{answer}");

        task.abort();
    }

    /// A second server on one socket is refused, because the first is answering
    /// on it. This is the check that the stale-socket cleanup cannot defeat.
    #[tokio::test]
    async fn a_socket_that_is_answering_is_not_taken_over() {
        let (dir, state, _manager) = testing::served();
        let runtime_dir = dir.path().join("run");
        let path = runtime_dir.join(SOCKET);

        let first = {
            let runtime_dir = runtime_dir.clone();
            let state = state.clone();
            tokio::spawn(async move { serve(&runtime_dir, state).await })
        };
        for _ in 0..200 {
            if tokio::net::UnixStream::connect(&path).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        let error = serve(&runtime_dir, state)
            .await
            .expect_err("two servers took one socket");
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        first.abort();
    }

    /// A socket left by a process that died is a name, not a service, and the
    /// next start takes it over rather than refusing until somebody deletes it.
    #[tokio::test]
    async fn a_socket_nobody_is_answering_on_is_taken_over() {
        let (dir, state, _manager) = testing::served();
        let runtime_dir = dir.path().join("run");
        let path = runtime_dir.join(SOCKET);
        // A real socket with nobody behind it, which is what a process that died
        // leaves: dropping the listener does not remove the name. A regular file
        // would pass this test without proving anything about a socket.
        drop(tokio::net::UnixListener::bind(&path).unwrap());
        assert!(tokio::net::UnixStream::connect(&path).await.is_err());

        let task = tokio::spawn(async move { serve(&runtime_dir, state).await });
        for _ in 0..200 {
            if tokio::net::UnixStream::connect(&path).await.is_ok() {
                task.abort();
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        task.abort();
        panic!("the stale socket was never taken over");
    }

    /// The refusal names the setting and what to do, because a message that only
    /// says no leaves an operator guessing.
    #[test]
    fn the_tcp_refusal_names_the_setting() {
        let message = refuse_tcp_without_authentication("0.0.0.0:8053".parse().unwrap());
        assert!(message.contains("0.0.0.0:8053"), "{message}");
        assert!(message.contains("10-auth-tokens.md"), "{message}");
    }
}
