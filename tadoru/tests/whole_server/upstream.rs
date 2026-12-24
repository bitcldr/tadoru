//! A fake upstream resolver on loopback, over UDP, that answers from a table.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use dns_proto::{Class, Message, Name, RData, Rcode, Record, RecordType, Ttl};

use crate::server::{Given, Over, Root};

pub fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name of the test")
}

/// The address `last` of 192.0.2.0/24 at `owner`, for an hour.
pub fn address(owner: &str, last: u8) -> Record<'static> {
    Record::new(
        name(owner),
        Class::IN,
        Ttl::new(3_600).expect("a lifetime"),
        RData::A(Ipv4Addr::new(192, 0, 2, last)),
    )
}

/// What a client is given for a name whose [`address`] is `last`.
pub fn at(last: u8) -> Given {
    (
        Rcode::NOERROR,
        vec![RData::A(Ipv4Addr::new(192, 0, 2, last))],
    )
}

/// A name and a type that the upstream was asked for.
pub type Asked = (Name<'static>, RecordType);

/// The questions that came, in their order: those that the table holds, and the others.
#[derive(Default)]
struct Questions {
    planned: Vec<Asked>,
    unplanned: Vec<Asked>,
}

/// The upstream. Its thread runs until the test process ends. A question that its table does not
/// hold gets REFUSED and fails the test at [`Upstream::check`]: the server asked for something that
/// nobody planned. The drop checks again, and where the test fails already, it prints the question.
pub struct Upstream {
    address: SocketAddr,
    questions: Arc<Mutex<Questions>>,
}

impl Upstream {
    /// An upstream that holds `records`, and answers a question with every record of its name and
    /// type.
    pub fn start(records: Vec<Record<'static>>) -> Self {
        Self::late(Duration::ZERO, records)
    }

    /// [`Upstream::start`], with `delay` before the first reply.
    pub fn late(delay: Duration, records: Vec<Record<'static>>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("a socket of the upstream");
        let address = socket.local_addr().expect("its address");
        let questions: Arc<Mutex<Questions>> = Arc::default();
        let kept = Arc::clone(&questions);
        std::thread::spawn(move || {
            let mut query = vec![0u8; 65_535];
            let mut delay = Some(delay);
            while let Ok((read, from)) = socket.recv_from(&mut query) {
                let Ok(query) = Message::parse(&query[..read]) else {
                    continue;
                };
                if let Some(reply) = answered(&query, &records, &kept) {
                    std::thread::sleep(delay.take().unwrap_or_default());
                    let _ = socket.send_to(&reply, from);
                }
            }
        });
        Self { address, questions }
    }

    /// A `server.toml` that forwards every question here and validates nothing.
    ///
    /// The server waits 8 s for the one reply and never asks again, so a machine that stalls for a
    /// few seconds neither repeats a question nor fails one. The client of the test waits longer.
    pub fn forwarding(&self) -> String {
        format!(
            "forwarders = [\"{}\"]\n\
             dnssec_validation = false\n\
             resolution_deadline_ms = 8000\n\
             forwarder_timeout_ms = 8000\n\
             forwarder_retries = 0\n",
            self.address
        )
    }

    /// The questions that the table holds and that came so far, in their order.
    pub fn asked(&self) -> Vec<Asked> {
        self.questions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .planned
            .clone()
    }

    /// Fail the test where a question came that the table does not hold. A test calls it while its
    /// server is alive, so the failure prints the log of the server too.
    pub fn check(&self) {
        if let Some(problem) = self.unplanned() {
            panic!("{problem}");
        }
    }

    fn unplanned(&self) -> Option<String> {
        let questions = self
            .questions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // The server mixes the case of a name that it sends.
        let names: Vec<String> = questions
            .unplanned
            .iter()
            .map(|(name, qtype)| format!("{} {qtype}", name.to_string().to_ascii_lowercase()))
            .collect();
        (!names.is_empty()).then(|| {
            format!(
                "the table of the upstream does not hold {}",
                names.join(", ")
            )
        })
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        // A second panic ends the process, so a test that fails already gets the text alone.
        if !std::thread::panicking() {
            self.check();
        } else if let Some(problem) = self.unplanned() {
            eprintln!("{problem}");
        }
    }
}

/// The reply to `query` from `records`. Its question is in `questions` before the reply goes out.
fn answered(
    query: &Message<'_>,
    records: &[Record<'static>],
    questions: &Mutex<Questions>,
) -> Option<Vec<u8>> {
    let question = query.questions.first()?;
    let asked = (question.name.clone().into_owned(), question.qtype);
    let mut reply = Message::response_to(query, 1232);
    reply.flags = reply.flags.with_recursion_available(true);
    reply.answers = records
        .iter()
        .filter(|record| record.name == asked.0 && record.record_type() == asked.1)
        .cloned()
        .collect();
    let mut questions = questions.lock().unwrap_or_else(PoisonError::into_inner);
    if reply.answers.is_empty() {
        reply.set_rcode(Rcode::REFUSED);
        questions.unplanned.push(asked);
    } else {
        questions.planned.push(asked);
    }
    drop(questions);
    let mut wire = Vec::new();
    reply.write(&mut wire).ok()?;
    Some(wire)
}

/// A question that nobody planned fails the test at the drop of the upstream. Break: an upstream
/// that refuses such a question and keeps nothing.
#[test]
#[should_panic(expected = "the table of the upstream does not hold")]
fn a_question_that_no_table_holds_fails_the_test() {
    let upstream = Upstream::start(Vec::new());
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client socket");
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .expect("a read timeout");
    // `a.` of type A and class IN, with the ID 7.
    let query = b"\0\x07\x01\0\0\x01\0\0\0\0\0\0\x01a\0\0\x01\0\x01";
    socket
        .send_to(query, upstream.address)
        .expect("the query goes out");
    let mut reply = [0u8; 512];
    let read = socket.recv(&mut reply).expect("a reply");
    assert!(read > 12 && reply[3] & 0x0f == 5, "REFUSED");
}

/// The variable that turns the test below into the test that fails.
const FAILS: &str = "TADORU_TEST_WHOLE_SERVER_FAILS";

/// A test that fails after a question that nobody planned prints the question and the log of the
/// server, whether the wrong answer or [`Upstream::check`] fails it. The failing test is this one,
/// in a process of its own. Breaks: a drop that says nothing in a test that fails already; a test
/// whose server is gone when the upstream fails it.
#[test]
fn a_failed_test_prints_the_unplanned_question_and_the_log() {
    if let Some(by) = std::env::var_os(FAILS) {
        let upstream = Upstream::start(Vec::new());
        let root = Root::new("", &[("server.toml", &upstream.forwarding())]);
        let server = root.start();
        let answer = server.ask(Over::Udp, "lost.example.com.", RecordType::A);
        assert!(by != "answer", "a wrong answer: {answer:?}");
        upstream.check();
        server.stop();
        return;
    }
    for by in ["answer", "check"] {
        let run = std::process::Command::new(std::env::current_exe().expect("this binary"))
            .args([
                "--exact",
                "upstream::a_failed_test_prints_the_unplanned_question_and_the_log",
                "--nocapture",
            ])
            .env(FAILS, by)
            .output()
            .expect("the run of the failing test");
        let said = String::from_utf8_lossy(&run.stderr);
        assert!(!run.status.success(), "{by}: {said}");
        for part in [
            "the table of the upstream does not hold lost.example.com. A",
            "the server logged:",
            "\"message\":\"listening\"",
        ] {
            assert!(said.contains(part), "{by} without {part}: {said}");
        }
    }
}
