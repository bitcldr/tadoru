//! Talking to a running server over its own socket.
//!
//! `tadoru config apply` cannot take the state root's lock while a server holds it, so
//! it asks that server instead. The socket is the only way in: the API is not on a port
//! (ADR-018), and the kernel tells the server which uid connected, which is what proves
//! this command (ADR-025).
//!
//! What lives here is the client and nothing else. Which command uses it, and what it
//! sends, is `cli.rs`. See `docs/03-config-store-and-api/06-config-cli.md`.

use std::path::{Path, PathBuf};

use http_body_util::BodyExt as _;

/// One connection kept for every request of a command, with the uid of its peer: for a command
/// that sends a secret of the node.
pub(crate) mod held;

/// The name the API listens on, inside the runtime directory.
///
/// Public because a refusal names it. `tadoru health` says what it looked for when nothing
/// answers, and a path in that message is what an operator checks first.
pub const SOCKET: &str = "api.sock";

/// How long one request may take.
///
/// Longer than the server's own timeout of a request, 35 seconds, so a server that answers
/// always answers inside it, with the problem document that says what happened. This is for
/// the case the server does not answer at all: a command that waits for ever is worse than one
/// that says it gave up. Found by review, twice: 30 seconds gave up on an import that the
/// server could still land.
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(40);

/// How long the probe of [`Running::on`] waits for its connect.
///
/// A connect to a socket on this machine ends at once, with a listener or without one. A command
/// that waits for ever on a probe never reaches the deadline of its requests, so a probe that does
/// not end in this time is one that cannot tell whether a server answers (review IC-P-003).
const PROBE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// Where a caller's request went and what came back.
#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    /// The entity tag of the read, as the `ETag` header gave it, quotes and all, where it carried
    /// one. It goes back in `If-Match` as it came (ADR-099).
    pub tag: Option<String>,
    /// The seconds that `Retry-After` asked for, where it gave a whole number. A date is not read.
    pub retry_after: Option<u64>,
    pub body: String,
}

impl Answer {
    /// Whether the server did what was asked.
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// A problem document as one sentence, or the whole body when it is not one.
    ///
    /// A person reading a refusal wants the sentence about their request, not the
    /// JSON around it.
    ///
    /// The file, the setting and the line come first when the document carries them,
    /// in the shape the same refusal has with no server running. Before this the
    /// online answer was the `detail` alone, so a refusal about a file said what was
    /// wrong and not which file, and a rollback to a revision whose content is gone
    /// read as `No such file or directory (os error 2)`. Found by review.
    pub fn problem(&self) -> String {
        self.problem_naming(None)
    }

    /// The same sentence, where a document about a file called as `file` is called names `file` in
    /// its place.
    ///
    /// For a dry run of a file that is not in the config root. The server names the file of its
    /// own root, and the setting and the line are of the text that this sent, so a refusal of
    /// `./new/server.toml` that said `/var/lib/tadoru/config/server.toml` sent the reader to the
    /// wrong file. A document about another file, `node.toml` for a check of `server.toml`, keeps
    /// the name that the server gave.
    pub fn problem_about(&self, file: &Path) -> String {
        self.problem_naming(Some(file))
    }

    fn problem_naming(&self, about: Option<&Path>) -> String {
        let Ok(document) = serde_json::from_str::<serde_json::Value>(&self.body) else {
            return self.body.trim().to_string();
        };
        let Some(detail) = document.get("detail").and_then(serde_json::Value::as_str) else {
            return self.body.trim().to_string();
        };

        let mut named = String::new();
        if let Some(file) = document.get("file").and_then(serde_json::Value::as_str) {
            match about {
                Some(ours) if Path::new(file).file_name() == ours.file_name() => {
                    named.push_str(&ours.display().to_string());
                }
                _ => named.push_str(file),
            }
            if let Some(setting) = document.get("setting").and_then(serde_json::Value::as_str) {
                named.push_str(", setting ");
                named.push_str(setting);
            }
            if let Some(line) = document.get("line").and_then(serde_json::Value::as_u64) {
                named.push_str(&format!(", line {line}"));
            }
            named.push_str(": ");
        }
        named.push_str(detail);
        named
    }
}

/// A server that is answering on the socket in this runtime directory.
#[derive(Debug, Clone)]
pub struct Running {
    path: PathBuf,
}

impl Running {
    /// The server on this socket, or `None` when nobody is answering there.
    ///
    /// Only two failures mean nobody: the name is not there, and nothing is listening
    /// on it. Anything else, `EACCES` included, means a server this cannot reach rather
    /// than a server that is not running, and treating that as absence would send the
    /// command to take a lock it must not take. Found by review.
    ///
    /// A connect that does not end within [`PROBE_DEADLINE`] is the same: a server this cannot
    /// judge.
    pub async fn on(runtime_dir: &Path) -> Result<Option<Self>, String> {
        let path = runtime_dir.join(SOCKET);
        Self::on_within(
            &path,
            PROBE_DEADLINE,
            tokio::net::UnixStream::connect(&path),
        )
        .await
    }

    /// [`Running::on`] for the socket at `path`, with `connect` as the connect to it, which has
    /// `deadline` to end. A test gives a connect that never ends (review IC-A-003).
    pub(crate) async fn on_within(
        path: &Path,
        deadline: std::time::Duration,
        connect: impl std::future::Future<Output = std::io::Result<tokio::net::UnixStream>>,
    ) -> Result<Option<Self>, String> {
        let Ok(connected) = tokio::time::timeout(deadline, connect).await else {
            return Err(format!(
                "{}: cannot tell whether a server is answering here: the connect did not end in \
                 {} seconds",
                path.display(),
                deadline.as_secs()
            ));
        };
        let path = path.to_path_buf();
        match connected {
            Ok(_) => Ok(Some(Self { path })),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(format!(
                "{}: cannot tell whether a server is answering here: {error}",
                path.display()
            )),
        }
    }

    /// Read something, with the revision it was read at.
    pub async fn read(&self, route: &str) -> Result<Answer, String> {
        self.send("GET", route, None, None, None, Waited::Read)
            .await
    }

    /// Change something.
    ///
    /// `against` is the entity tag of the read that the change was written against, as the read
    /// gave it, which becomes `If-Match`. Sending none means "whatever is current", which is what
    /// `tadoru config apply` means by design (`06-config-cli.md`).
    ///
    /// No `Idempotency-Key` goes with it, and that is deliberate. A key derived from the
    /// change has no time in it, so a change back to something the file said before
    /// carries the key of that older command and the server answers "already applied"
    /// without applying anything: set A, set B, set A again, and the third one silently
    /// does nothing. Without a key the server derives the identifier from the change and
    /// the revision that is running, which is the same rule and has the time in it. A
    /// bare retry against an unmoved revision is still one command
    /// (`09-http-api.md`). Found by review, after the first version sent a key. A command
    /// that sends its change again in the same run, such as `config rollback`, uses
    /// [`Running::change_keyed`] with a key of that run instead.
    pub async fn change(
        &self,
        method: &str,
        route: &str,
        body: &str,
        against: Option<&str>,
    ) -> Result<Answer, String> {
        let waited = Waited::of(method, route);
        self.send(method, route, Some(body.as_bytes()), against, None, waited)
            .await
    }

    /// Change something under `key`, which goes as `Idempotency-Key`, with `against` as
    /// `If-Match`. For a command that sends one change more than once, with one key, its body and
    /// its `If-Match` each time: the server answers a try after one that landed with what that one
    /// got, so a retry after a lost answer never lands twice. The key is the command's own, made
    /// once for each run, never from the change, for the reason [`Running::change`] gives.
    pub async fn change_keyed(
        &self,
        method: &str,
        route: &str,
        body: &str,
        against: Option<&str>,
        key: &str,
    ) -> Result<Answer, String> {
        let waited = Waited::of(method, route);
        self.send(
            method,
            route,
            Some(body.as_bytes()),
            against,
            Some(key),
            waited,
        )
        .await
    }

    /// [`Running::change_keyed`] with a body of bytes, sent as they are. For the import of a list
    /// file, which the route reads as bytes, so the server reads the bytes that the command read
    /// and nothing converts them on the way.
    ///
    /// An answer that does not come within the deadline is said in plain words, the time alone,
    /// because the caller says what to read and what to run next (review IC-X-002).
    pub async fn change_keyed_bytes(
        &self,
        method: &str,
        route: &str,
        body: &[u8],
        against: Option<&str>,
        key: &str,
    ) -> Result<Answer, String> {
        self.send(method, route, Some(body), against, Some(key), Waited::Plain)
            .await
    }

    /// Ask the dry run on `route` about `body`, the whole text of a file. A check changes
    /// nothing, so no `If-Match` and no `Idempotency-Key` go with it, as with `apply`.
    pub async fn check(&self, route: &str, body: &str) -> Result<Answer, String> {
        self.send(
            "POST",
            route,
            Some(body.as_bytes()),
            None,
            None,
            Waited::Read,
        )
        .await
    }

    async fn send(
        &self,
        method: &str,
        route: &str,
        body: Option<&[u8]>,
        against: Option<&str>,
        key: Option<&str>,
        waited: Waited,
    ) -> Result<Answer, String> {
        match tokio::time::timeout(DEADLINE, self.sending(method, route, body, against, key)).await
        {
            Ok(answer) => answer,
            Err(_) => Err(no_answer(&self.path, waited)),
        }
    }

    async fn sending(
        &self,
        method: &str,
        route: &str,
        body: Option<&[u8]>,
        against: Option<&str>,
        key: Option<&str>,
    ) -> Result<Answer, String> {
        let stream = tokio::net::UnixStream::connect(&self.path)
            .await
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        let io = hyper_util::rt::TokioIo::new(stream);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        // The connection has to be driven while the request is in flight, and it ends
        // when the request does.
        let pump = tokio::spawn(async move {
            let _ = connection.await;
        });

        // The authority is a name nothing resolves. HTTP asks for one, the socket
        // decides where the bytes go, and `localhost` is what the manual shows.
        let mut request = hyper::Request::builder()
            .method(method)
            .uri(format!("http://localhost{route}"))
            .header(hyper::header::HOST, "localhost")
            // Every read here is a read of a file's text. Without this the answer is
            // the settings as JSON, which no caller here can send back to `PUT`, and
            // the unchanged check never matched. Found by running it.
            .header(hyper::header::ACCEPT, "text/plain");
        if body.is_some() {
            request = request.header(hyper::header::CONTENT_TYPE, content_type(route));
        }
        if let Some(against) = against {
            request = request.header(hyper::header::IF_MATCH, against);
        }
        if let Some(key) = key {
            request = request.header("idempotency-key", key);
        }
        let request = request
            .body(http_body_util::Full::new(std::io::Cursor::new(
                body.unwrap_or_default().to_vec(),
            )))
            .map_err(|error| format!("this request cannot be built: {error}"))?;

        let response = sender
            .send_request(request)
            .await
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        let status = response.status().as_u16();
        let tag = response
            .headers()
            .get(hyper::header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let retry_after = response
            .headers()
            .get(hyper::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse().ok());
        let collected = response.into_body().collect().await.map_err(|error| {
            format!(
                "{}: the answer could not be read: {error}",
                self.path.display()
            )
        })?;
        let body = String::from_utf8_lossy(&collected.to_bytes()).into_owned();
        pump.abort();
        Ok(Answer {
            status,
            tag,
            retry_after,
            body,
        })
    }
}

/// What a request that got no answer in [`DEADLINE`] asked for, which decides what its words say
/// next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Waited {
    /// A read, or a dry run, which changes nothing.
    Read,
    /// A change, whose words name the reads that say whether it landed.
    Change,
    /// A change whose caller says what to read and run next: the time alone.
    Plain,
}

impl Waited {
    /// What a request by `method` to `route` asks for. A dry run reads: it records nothing,
    /// whatever became of it.
    fn of(method: &str, route: &str) -> Self {
        match method == "GET" || checks(route) {
            true => Self::Read,
            false => Self::Change,
        }
    }
}

/// The words of a request to the socket at `path` that got no answer in [`DEADLINE`].
///
/// What to say next depends on whether this asked the server to change anything. A read that timed
/// out changed nothing, so telling its caller to go and check what was applied sends them looking
/// for a change nobody made. Review found the one message being given to both, once `tadoru
/// health` started reading through here.
fn no_answer(path: &Path, waited: Waited) -> String {
    let seconds = DEADLINE.as_secs();
    let path = path.display();
    match waited {
        Waited::Read => format!(
            "{path}: no answer in {seconds} seconds. Nothing was changed, because this only read. \
             A server that is busy or stopping answers slowly, and the log says which"
        ),
        Waited::Change => format!(
            "{path}: no answer in {seconds} seconds. The change may or may not have been applied, \
             and a read of what this command changes says which: `tadoru config show` for a \
             setting, `tadoru blocklist status` for a list, `tadoru zone list` for a zone. A cache \
             flush is safe to run again"
        ),
        Waited::Plain => format!("{path}: no answer in {seconds} seconds"),
    }
}

/// What a body of this kind is.
///
/// `PUT` of a configuration file, the import of a zone and the import of a list carry the text of a
/// file, and everything else here carries JSON.
///
/// The dry run of a file takes the text of the file too, as its `PUT` does.
fn content_type(route: &str) -> &'static str {
    let path = route.split('?').next().unwrap_or(route);
    if FILES.contains(&path) || path.ends_with("/import") || checks(path) {
        "text/plain"
    } else {
        "application/json"
    }
}

/// The routes that take the whole text of a configuration file, each with its dry run below it at
/// `/check`.
const FILES: [&str; 4] = ["/api/server", "/api/node", "/api/blocking", "/api/clients"];

/// Whether `route` is the dry run of a file, which reads and changes nothing.
fn checks(route: &str) -> bool {
    let path = route.split('?').next().unwrap_or(route);
    path.strip_suffix("/check")
        .is_some_and(|file| FILES.contains(&file))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A timeout of a read, of a change and of an import each say what they asked for.
    #[test]
    fn the_words_of_no_answer_follow_what_was_asked() {
        let path = Path::new("/run/tadoru/api.sock");
        assert_eq!(Waited::of("GET", "/api/blocking"), Waited::Read);
        assert_eq!(Waited::of("POST", "/api/blocking/check"), Waited::Read);
        assert_eq!(
            Waited::of("POST", "/api/blocking/import?into=block"),
            Waited::Change
        );
        assert!(no_answer(path, Waited::Read).contains("because this only read"));
        assert!(no_answer(path, Waited::Change).contains("`tadoru config show`"));
        // The import says what to read and run next itself, so its words name no other command
        // and claim no read that settles the outcome (review IC-X-002).
        assert_eq!(
            no_answer(path, Waited::Plain),
            "/run/tadoru/api.sock: no answer in 40 seconds"
        );
    }

    /// A probe whose connect never ends is a refusal at its deadline, under a paused clock
    /// (review IC-A-003). Break: drop the timeout of `on_within`, and the probe never ends.
    #[tokio::test(start_paused = true)]
    async fn a_probe_whose_connect_never_ends_refuses_at_its_deadline() {
        let path = Path::new("/run/tadoru/api.sock");
        let refused = Running::on_within(path, PROBE_DEADLINE, std::future::pending())
            .await
            .expect_err("no server this can judge");
        assert_eq!(
            refused,
            "/run/tadoru/api.sock: cannot tell whether a server is answering here: the connect \
             did not end in 5 seconds"
        );
    }

    /// The command waits longer than the server's own timeout of a request, so a server that
    /// answers always answers first, and a change it can still land is never given up on before
    /// its answer. Review found 30 seconds against the server's 35.
    #[test]
    fn the_deadline_is_past_the_timeout_of_the_server() {
        assert!(DEADLINE > api::REQUEST_TIMEOUT, "{DEADLINE:?}");
    }

    /// Nobody there is not an error, and an unreachable socket is.
    #[tokio::test]
    async fn an_empty_runtime_directory_has_no_server() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Running::on(dir.path()).await.unwrap().is_none());
    }

    /// A name that is there with nothing listening is nobody too.
    #[tokio::test]
    async fn a_dead_socket_has_no_server() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(SOCKET), b"not a socket").unwrap();
        // A file that is not a socket refuses the connection with `ENOTSOCK` or
        // `ECONNREFUSED` depending on the platform, and either way this is not a
        // server. The test asserts it does not panic and does not claim a server.
        let found = Running::on(dir.path()).await;
        assert!(found.is_err() || found.unwrap().is_none());
    }

    /// A problem document reads as its sentence, and anything else as itself.
    ///
    /// The sentence names the file, the setting and the line the document carries, in
    /// the shape the same refusal has with no server running. A refusal that says what
    /// is wrong and not where sends a person looking through every file.
    #[test]
    fn a_refusal_reads_as_its_detail() {
        let answer = Answer {
            status: 422,
            tag: None,
            retry_after: None,
            body: r#"{"type":"/problems/invalid-configuration","detail":"500 is outside 1 to 100","file":"/var/lib/tadoru/config/server.toml","setting":"latency_alpha","line":7}"#
                    .to_string(),
        };
        assert_eq!(
            answer.problem(),
            "/var/lib/tadoru/config/server.toml, setting latency_alpha, line 7: \
             500 is outside 1 to 100"
        );
        assert!(!answer.ok());

        // A file and nothing else, which is what a refusal about a missing generation
        // carries.
        let gone = Answer {
            status: 422,
            tag: None,
            retry_after: None,
            body: r#"{"detail":"No such file or directory (os error 2)","file":"/var/lib/tadoru/state/generations/4"}"#.to_string(),
        };
        assert_eq!(
            gone.problem(),
            "/var/lib/tadoru/state/generations/4: No such file or directory (os error 2)"
        );

        // A refusal about no file reads as its sentence alone.
        let plain = Answer {
            status: 409,
            tag: None,
            retry_after: None,
            body: r#"{"detail":"revision 5 is running"}"#.to_string(),
        };
        assert_eq!(plain.problem(), "revision 5 is running");

        let bare = Answer {
            status: 500,
            tag: None,
            retry_after: None,
            body: "something else\n".to_string(),
        };
        assert_eq!(bare.problem(), "something else");
    }

    /// A refusal of a dry run names the file that was sent where the server named its own file
    /// of that name, and keeps the name of another file.
    #[test]
    fn a_refusal_about_the_file_sent_names_that_file() {
        let answer = Answer {
            status: 422,
            tag: None,
            retry_after: None,
            body: r#"{"detail":"900 is outside 0 to 10","file":"/var/lib/tadoru/config/server.toml","setting":"max_retries","line":2}"#
                .to_string(),
        };
        assert_eq!(
            answer.problem_about(Path::new("./new/server.toml")),
            "./new/server.toml, setting max_retries, line 2: 900 is outside 0 to 10"
        );
        assert_eq!(
            answer.problem_about(Path::new("./new/node.toml")),
            "/var/lib/tadoru/config/server.toml, setting max_retries, line 2: \
             900 is outside 0 to 10"
        );
    }

    /// The dry run of a file takes the text of the file, as its `PUT` does, and other changes
    /// take JSON.
    #[test]
    fn a_dry_run_of_a_file_sends_text() {
        assert_eq!(content_type("/api/server/check"), "text/plain");
        assert_eq!(content_type("/api/node/check"), "text/plain");
        assert_eq!(content_type("/api/server"), "text/plain");
        // The two files that a generation can lack, and their dry runs (10.05). The text read as
        // JSON was refused with 400 before.
        for route in [
            "/api/blocking",
            "/api/clients",
            "/api/blocking/check",
            "/api/clients/check",
        ] {
            assert_eq!(content_type(route), "text/plain", "{route}");
        }
        assert!(checks("/api/blocking/check") && checks("/api/clients/check"));
        assert!(!checks("/api/blocking") && !checks("/api/blocking/sources/check"));
        // The routes beside them take JSON.
        assert_eq!(content_type("/api/blocking/state"), "application/json");
        assert_eq!(content_type("/api/blocking/sources"), "application/json");
        assert_eq!(content_type("/api/zones/lab/check"), "application/json");
        assert_eq!(content_type("/api/cache/flush"), "application/json");
    }
}
