//! A server of the built binary: its start, its log, the questions to it and its stop.
//!
//! No wait for the server looks again and again at a socket or a file. The output of the server
//! goes through a pipe to a thread that keeps every line, and a wait ends at the line that it needs.

use std::io::{BufRead as _, BufReader, ErrorKind, PipeReader, PipeWriter, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use dns_proto::{Class, Message, MessageKind, Name, Opcode, Question, RData, Rcode, RecordType};

use crate::common;
use crate::lists::{self, NEW, Node};

/// The most time of one run of a server, from its start. Each wait on that server ends by then.
const WHOLE_TEST: Duration = Duration::from_secs(60);

/// The most time of a start.
const START: Duration = Duration::from_secs(30);

/// The most time of a stop.
const STOP: Duration = Duration::from_secs(15);

/// The most time of one answer.
const ANSWER: Duration = Duration::from_secs(10);

/// The most time that a pass over the blocklist sources holds up another one.
const PASS: Duration = Duration::from_secs(30);

/// The most time that the last lines of a server take to arrive once it ended.
const TAIL: Duration = Duration::from_secs(2);

/// The line of the start that says that the socket of the API takes a connection.
const API: &str = "the management API is listening";

/// The name of the trust store of a server, beside its roots.
const TRUST: &str = "trust.pem";

/// How a wait for a line ended.
#[derive(Debug, PartialEq, Eq)]
enum Waited {
    Seen,
    /// The output ended first: the server is gone.
    Ended,
    Late,
}

/// The lines of an output so far, and whether it ended.
#[derive(Default)]
struct Kept {
    lines: Vec<String>,
    ended: bool,
}

/// The output of a server, both streams, line by line.
#[derive(Default)]
struct Log {
    kept: Mutex<Kept>,
    moved: Condvar,
}

impl Log {
    /// The log that a thread of its own fills from `output` to its end. The thread never waits for
    /// a reader of the log, so a full pipe never holds the server.
    fn of(output: impl std::io::Read + Send + 'static) -> Arc<Self> {
        let log = Arc::new(Self::default());
        let filled = Arc::clone(&log);
        std::thread::spawn(move || {
            let mut output = BufReader::new(output);
            let mut line = Vec::new();
            // By bytes, so a line that is not UTF-8 does not end the reads.
            while output
                .read_until(b'\n', &mut line)
                .is_ok_and(|read| read > 0)
            {
                let text = String::from_utf8_lossy(&line).trim_end().to_owned();
                filled.change(|kept| kept.lines.push(text));
                line.clear();
            }
            filled.change(|kept| kept.ended = true);
        });
        log
    }

    fn change(&self, change: impl FnOnce(&mut Kept)) {
        change(&mut self.kept.lock().unwrap_or_else(PoisonError::into_inner));
        self.moved.notify_all();
    }

    /// Wait until `seen` holds for the lines so far, until the output ends or until `deadline`.
    fn wait(&self, deadline: Instant, seen: impl Fn(&[String]) -> bool) -> Waited {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if seen(&kept.lines) {
                return Waited::Seen;
            }
            if kept.ended {
                return Waited::Ended;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Waited::Late;
            }
            kept = self
                .moved
                .wait_timeout(kept, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn text(&self) -> String {
        let kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        kept.lines.join("\n")
    }
}

/// Whether a line of `lines` says that the server listens on `address` over `transport`.
fn listens(lines: &[String], address: &str, transport: &str) -> bool {
    lines.iter().any(|line| {
        serde_json::from_str::<serde_json::Value>(line).is_ok_and(|line| {
            line["message"] == "listening"
                && line["address"] == address
                && line["transport"] == transport
        })
    })
}

/// How a question goes to the server.
#[derive(Clone, Copy, Debug)]
pub enum Over {
    Udp,
    Tcp,
}

/// A response code, and the data of the records of an answer.
pub type Given = (Rcode, Vec<RData<'static>>);

pub fn given(answer: &Message<'static>) -> Given {
    let data = answer.answers.iter().map(|record| record.rdata.clone());
    (answer.rcode(), data.collect())
}

/// The roots of a server, on a port of their own. They outlive each server that runs on them, so a
/// test can add an account before a start, and can start again on what the last run left.
pub struct Root {
    pub node: Node,
    dir: tempfile::TempDir,
}

/// A server of the built binary on a [`Root`], killed and reaped when it drops. Where the test
/// fails, the drop prints what the server logged.
pub struct Whole<'r> {
    root: &'r Root,
    process: Child,
    log: Arc<Log>,
    /// The end of the time of this run.
    end: Instant,
}

impl Root {
    /// Roots whose `node.toml` holds one plain address and `lines`, with each of `files`
    /// (its name and its text) beside it in the config root.
    pub fn new(lines: &str, files: &[(&str, &str)]) -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        std::fs::create_dir_all(dir.path().join("config")).expect("the config root can be made");
        let node = Node::at(dir.path(), &format!("127.0.0.1:{}", common::port()));
        node.write(
            "node.toml",
            &format!(
                "listen = [\"{}\"]\nmetrics_listen = \"\"\n{lines}",
                node.listen
            ),
        );
        for (name, text) in files {
            node.write(name, text);
        }
        let root = Self { node, dir };
        // An empty trust store, so no test trusts what this machine trusts.
        root.trust("");
        root
    }

    /// Make the authority of the certificate `pem` the one that a server on these roots trusts.
    pub fn trust(&self, pem: &str) {
        std::fs::write(self.dir.path().join(TRUST), pem).expect("the trust store can be written");
    }

    /// A server on these roots. It is back once the plain listeners and the socket of the API are
    /// bound, so the kernel keeps a question that comes before the first read.
    pub fn start(&self) -> Whole<'_> {
        let (output, input) = std::io::pipe().expect("a pipe");
        self.try_start(output, input)
            .unwrap_or_else(|problem| panic!("{problem}"))
    }

    /// [`Root::start`] with a pipe for the output of the server, or why there is no server, with
    /// its log.
    fn try_start(&self, output: PipeReader, input: PipeWriter) -> Result<Whole<'_>, String> {
        let end = Instant::now() + WHOLE_TEST;
        let dir = self.dir.path();
        // The command holds both write ends, and it drops with this statement. So the output ends
        // where the server does, unless another process took a write end.
        let process = Command::new(NEW)
            .arg("--data-dir")
            .arg(dir)
            .arg("--runtime-dir")
            .arg(dir.join("run"))
            .env("TADORU_LOG", "info")
            .env("TADORU_LOG_FORMAT", "json")
            .env("SSL_CERT_FILE", dir.join(TRUST))
            .env_remove("SSL_CERT_DIR")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(input.try_clone().expect("the write end again"))
            .stderr(input)
            .spawn()
            .expect("the server starts");
        let server = Whole {
            root: self,
            process,
            log: Log::of(output),
            end,
        };
        let listen = &self.node.listen;
        let waited = server.log.wait(server.within(START), |lines| {
            listens(lines, listen, "UDP")
                && listens(lines, listen, "TCP")
                && lines.iter().any(|line| line.contains(API))
        });
        match waited {
            Waited::Seen => Ok(server),
            Waited::Ended => Err(server.said("the server ended in its start")),
            Waited::Late => Err(server.said("the server did not listen in time")),
        }
    }
}

impl Whole<'_> {
    /// The moment `limit` from now, or the end of the time of this run where that is sooner.
    fn within(&self, limit: Duration) -> Instant {
        self.end.min(Instant::now() + limit)
    }

    /// `what`, and then what the server logged.
    fn said(&self, what: &str) -> String {
        format!("{what}:\n{}", self.log.text())
    }

    /// The answer to a question with RD set for `name` and `qtype`. It fails the test where no
    /// answer to that question comes in time.
    pub fn ask(&self, over: Over, name: &str, qtype: RecordType) -> Message<'static> {
        self.answer(Ipv4Addr::LOCALHOST, over, name, qtype)
    }

    /// [`Whole::ask`] over UDP from the address `client`, which is how the server tells clients
    /// apart.
    pub fn ask_from(&self, client: Ipv4Addr, name: &str, qtype: RecordType) -> Message<'static> {
        self.answer(client, Over::Udp, name, qtype)
    }

    /// The answer to `client`, whose address only a question over UDP has.
    fn answer(
        &self,
        client: Ipv4Addr,
        over: Over,
        name: &str,
        qtype: RecordType,
    ) -> Message<'static> {
        let question = Question {
            name: Name::from_text(name).expect("a name of the test"),
            qtype,
            qclass: Class::IN,
        };
        let mut query = Message::query(0x5748, Opcode::QUERY, question);
        query.flags = query.flags.with_recursion_desired(true);
        let mut wire = Vec::new();
        query.write(&mut wire).expect("the query writes");
        let deadline = self.within(ANSWER);
        match over {
            Over::Udp => ask_udp(client, &self.root.node.listen, &wire, deadline),
            Over::Tcp => ask_tcp(&self.root.node.listen, &wire, deadline),
        }
        .map_err(|error| error.to_string())
        .and_then(|answer| answer_to(&query, &answer))
        .unwrap_or_else(|problem| panic!("{name} {qtype} over {over:?} to {client}: {problem}"))
    }

    /// Send `body` as JSON to `path` over the socket of the API, and give the JSON of the answer. The
    /// server must answer 200.
    pub fn api(&self, method: &str, path: &str, body: &str) -> serde_json::Value {
        let (status, answer) = self.request(method, path, body);
        assert_eq!(status, 200, "{method} {path} {body}: {answer}");
        lists::json(&answer)
    }

    /// The status and the body of the answer to a request to the API. It needs no log-in, because
    /// the server trusts the user that it runs as on that socket.
    fn request(&self, method: &str, path: &str, body: &str) -> (u16, String) {
        let json = [("Content-Type", "application/json")];
        let socket = self.root.node.socket();
        let (status, _, answer) = lists::request(&socket, method, path, &json, body.as_bytes());
        (status, answer)
    }

    /// Read the blocklist source `id` now, and give its row after that. One pass over the sources
    /// runs at a time, and the server starts one at its start, so this asks again while another
    /// pass runs.
    pub fn refresh(&self, id: &str) -> serde_json::Value {
        let path = format!("/api/blocking/sources/{id}/refresh");
        let deadline = self.within(PASS);
        loop {
            let (status, answer) = self.request("POST", &path, "");
            match status {
                200 => return lists::json(&answer),
                // Another pass runs, or this one takes longer than the request waits.
                202 | 409 if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                _ => panic!("{path}: {status} {answer}"),
            }
        }
    }

    /// Stop the server the way a supervisor does, with SIGTERM. It must end in time and with
    /// success.
    pub fn stop(mut self) {
        rustix::process::kill_process(
            rustix::process::Pid::from_child(&self.process),
            rustix::process::Signal::TERM,
        )
        .expect("SIGTERM goes out");
        // The end of the process counts, not the end of its output: another process can hold a
        // write end of the pipe.
        let status = self
            .ended(self.within(STOP))
            .expect("the server did not stop");
        assert!(status.success(), "the server stopped with {status}");
    }

    /// The status of the process, where it ended by `deadline`.
    fn ended(&mut self, deadline: Instant) -> Option<ExitStatus> {
        loop {
            if let Some(status) = self.process.try_wait().expect("a status") {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Whole<'_> {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        if std::thread::panicking() {
            let _ = self.log.wait(Instant::now() + TAIL, |_| false);
            eprintln!("{}", self.said("the server logged"));
        }
    }
}

/// The answer in `wire`, or why it is none to `query`: it is no response, it is cut short, or it is
/// for another query.
fn answer_to(query: &Message<'_>, wire: &[u8]) -> Result<Message<'static>, String> {
    let answer = Message::parse(wire).map_err(|error| format!("{error:?}"))?;
    let fits = answer.flags.kind() == MessageKind::Response
        && !answer.flags.truncated()
        && answer.id == query.id
        && answer.questions == query.questions;
    match fits {
        true => Ok(answer.into_owned()),
        false => Err(format!("this is no whole answer to it: {answer:?}")),
    }
}

/// The time to `deadline`, which is never zero, because a socket refuses a limit of zero.
fn left(deadline: Instant) -> std::io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    match left.is_zero() {
        true => Err(ErrorKind::TimedOut.into()),
        false => Ok(left),
    }
}

fn ask_udp(
    client: Ipv4Addr,
    listen: &str,
    query: &[u8],
    deadline: Instant,
) -> std::io::Result<Vec<u8>> {
    let socket = UdpSocket::bind((client, 0))?;
    socket.set_read_timeout(Some(left(deadline)?))?;
    // Connected, so a datagram from another address is not read.
    socket.connect(listen)?;
    socket.send(query)?;
    let mut answer = vec![0u8; 65_535];
    let read = socket.recv(&mut answer)?;
    answer.truncate(read);
    Ok(answer)
}

/// Each message has its length before it (RFC 1035 section 4.2.2).
fn ask_tcp(listen: &str, query: &[u8], deadline: Instant) -> std::io::Result<Vec<u8>> {
    let listen: SocketAddr = listen.parse().map_err(std::io::Error::other)?;
    let mut stream = TcpStream::connect_timeout(&listen, left(deadline)?)?;
    stream.set_write_timeout(Some(left(deadline)?))?;
    let length = u16::try_from(query.len()).map_err(std::io::Error::other)?;
    stream.write_all(&[&length.to_be_bytes()[..], query].concat())?;
    let mut length = [0u8; 2];
    fill(&mut stream, &mut length, deadline)?;
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(length))];
    fill(&mut stream, &mut answer, deadline)?;
    Ok(answer)
}

/// Fill `bytes` from `stream` by `deadline`. The limit of a socket is for one read, so each read
/// gets the time that is left.
fn fill(stream: &mut TcpStream, mut bytes: &mut [u8], deadline: Instant) -> std::io::Result<()> {
    while !bytes.is_empty() {
        stream.set_read_timeout(Some(left(deadline)?))?;
        match stream.read(bytes)? {
            0 => return Err(ErrorKind::UnexpectedEof.into()),
            read => bytes = &mut bytes[read..],
        }
    }
    Ok(())
}

/// A server that ends in its start fails the test at its end, not at the limit of a start, and the
/// failure holds what the server said. Break: a wait that does not see the end of the output, whose
/// failure then says that the server did not listen in time.
#[test]
fn a_server_that_ends_in_its_start_is_a_failure_with_its_log() {
    let root = Root::new("no_such_setting = 1\n", &[]);
    let (output, input) = std::io::pipe().expect("a pipe");
    let problem = root
        .try_start(output, input)
        .err()
        .expect("no server runs on a setting that does not exist");
    assert!(
        problem.starts_with("the server ended in its start:\n"),
        "{problem}"
    );
    assert!(problem.contains("no_such_setting"), "{problem}");
}

/// A wait ends at its line, at its deadline or at the end of the output, and says which. A line
/// that is not UTF-8 ends no read. Breaks: a wait that takes its deadline for its line, and a
/// reader that stops at the bad line.
#[test]
fn a_wait_for_a_line_says_how_it_ended() {
    let (output, mut input) = std::io::pipe().expect("a pipe");
    let log = Log::of(output);
    let has =
        |text: &'static str| move |lines: &[String]| lines.iter().any(|line| line.contains(text));
    let far = || Instant::now() + ANSWER;
    input.write_all(b"\xff first\nsecond\n").expect("a write");
    assert_eq!(log.wait(far(), has("second")), Waited::Seen);
    let soon = Instant::now() + Duration::from_millis(50);
    assert_eq!(log.wait(soon, has("third")), Waited::Late);
    drop(input);
    assert_eq!(log.wait(far(), has("third")), Waited::Ended);
    assert_eq!(log.text(), "\u{fffd} first\nsecond");
}

/// The roots outlive a server: the account that was there before the first start, and a change that
/// the first run made, are there in the second run, which answers too. Breaks: a stop that deletes
/// the roots, and a second start on new ones.
#[test]
fn a_second_start_runs_on_what_the_first_one_left() {
    let root = Root::new("", &[]);
    root.node.add_account();
    let first = root.start();
    let change = br#"{"mode": "nodata"}"#;
    let (status, head, body) =
        root.node
            .session()
            .send("PATCH", "/api/blocking", Some("application/json"), change);
    assert_eq!(status, 200, "{head}\n{body}");
    first.stop();

    let second = root.start();
    let (status, _, body) = root.node.session().send("GET", "/api/blocking", None, b"");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(r#""mode":"nodata""#), "{body}");
    // The server answers `localhost` itself.
    let answer = second.ask(Over::Udp, "localhost.", RecordType::A);
    assert_eq!(answer.answers.len(), 1, "{answer:?}");
    second.stop();
}

/// A stop succeeds where another process still holds a write end of the output. Break: a stop that
/// waits for the end of the output.
#[test]
fn a_stop_does_not_wait_for_the_end_of_the_output() {
    let root = Root::new("", &[]);
    let (output, input) = std::io::pipe().expect("a pipe");
    let held = input.try_clone().expect("the write end again");
    let server = root.try_start(output, input).expect("a server");
    server.stop();
    drop(held);
}

/// A query that comes back as it went out is no answer, and neither is an answer that is cut short.
/// Breaks: a check of the ID and the question alone, and no look at the bit TC.
#[test]
fn an_echo_and_a_cut_answer_are_no_answers() {
    let question = Question {
        name: Name::from_text("www.example.com.").expect("a name of the test"),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let query = Message::query(7, Opcode::QUERY, question);
    let mut reply = Message::response_to(&query, 1232);
    let wire = |message: &Message<'_>| {
        let mut wire = Vec::new();
        message.write(&mut wire).expect("the message writes");
        wire
    };
    assert!(answer_to(&query, &wire(&query)).is_err(), "an echo");
    assert!(answer_to(&query, &wire(&reply)).is_ok(), "an answer");
    reply.flags = reply.flags.with_truncated(true);
    assert!(answer_to(&query, &wire(&reply)).is_err(), "cut short");
}

/// A server that sends its answer byte by byte gets no more time than one answer has. Break: a
/// limit for each read, which lets the whole answer arrive after about 4 s.
#[test]
fn a_slow_answer_over_tcp_ends_at_the_limit() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
    let listen = listener.local_addr().expect("its address").to_string();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("a connection");
        let mut answer = vec![0, 40];
        answer.extend([0; 40]);
        for byte in answer {
            if stream.write_all(&[byte]).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    let deadline = Instant::now() + Duration::from_secs(1);
    let answer = ask_tcp(&listen, b"a query", deadline);
    assert!(answer.is_err(), "{answer:?}");
}
