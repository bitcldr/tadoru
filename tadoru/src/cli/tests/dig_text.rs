//! Tests of the output of `tadoru dig` (11.03 task 18): the escape of each control character, an
//! Extended DNS Error through the conversion of the route, `--json` as the route writes it, and the
//! exit code of each outcome.

use std::time::Duration;

use api::dns_client::{
    DnsClientAttempt, DnsClientAttemptOutcome, DnsClientOutcome, DnsClientServer,
    DnsClientTransport, Unconverted,
};
use tokio::time::Instant;

use super::*;

/// The text of the Extended DNS Error of [`with_extended_error`]: an escape that would make a
/// terminal red, a line end, DEL, the C1 character CSI, a backslash and a quote.
const SENT: &str = "a\u{1b}[31mb\nc\u{7f}\u{9b}d\\\"e";

/// The same text as the output writes it.
const ESCAPED: &str = r#""a\x1b[31mb\x0ac\x7f\x9bd\\\"e""#;

/// A server of the answer at 192.0.2.53, port 53.
fn server() -> DnsClientServer {
    DnsClientServer {
        address: Some("192.0.2.53".parse().unwrap()),
        port: 53,
        certificate_name: None,
        path: None,
        host_name: None,
        resolved: Vec::new(),
    }
}

/// One attempt over UDP that ended with `outcome` and `problem`.
fn attempt(outcome: DnsClientAttemptOutcome, problem: Option<&str>) -> DnsClientAttempt {
    DnsClientAttempt {
        transport: DnsClientTransport::Udp,
        outcome,
        problem: problem.map(str::to_owned),
        handshake_us: None,
        elapsed_us: 1_234,
        size: None,
        status: None,
        content_type: None,
        dropped_datagrams: Some(0),
        age: None,
    }
}

/// The octets of a reply to `example.com. IN A`, by hand: ID 0x1234, QR, RD and RA, no record,
/// and an OPT record of payload size 1232 with one Extended DNS Error, code 18, whose text is
/// `text`.
fn with_extended_error(text: &str) -> Vec<u8> {
    let mut octets = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 1];
    octets.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    let option_length = u16::try_from(2 + text.len()).unwrap();
    let data_length = 4 + option_length;
    octets.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0]);
    octets.extend_from_slice(&data_length.to_be_bytes());
    octets.extend_from_slice(&[0, 15]);
    octets.extend_from_slice(&option_length.to_be_bytes());
    octets.extend_from_slice(&[0, 18]);
    octets.extend_from_slice(text.as_bytes());
    octets
}

/// The answer of the route to the octets of [`with_extended_error`], converted as the route
/// converts it.
async fn converted() -> DnsClientReply {
    let attempts = vec![attempt(DnsClientAttemptOutcome::Answered, None)];
    Unconverted::answered(server(), attempts, with_extended_error(SENT))
        .convert(Instant::now() + Duration::from_secs(10), ())
        .await
        .unwrap()
}

/// The text of an Extended DNS Error that holds ESC, a line end, DEL, a C1 character, a backslash
/// and a quote prints each of them escaped, in quotes, on the one line of that error. Break: push
/// each character as it is, or leave out C1.
#[tokio::test]
async fn an_extended_error_prints_its_control_characters_escaped() {
    let reply = converted().await;
    let errors = &reply
        .message
        .as_ref()
        .unwrap()
        .edns
        .as_ref()
        .unwrap()
        .extended_errors;
    assert_eq!(errors[0].text, SENT, "the conversion keeps the text whole");
    let printed = text(&reply);
    assert!(
        printed.contains(&format!(";; extended error 18 (Prohibited): {ESCAPED}\n")),
        "{printed}"
    );
    assert!(
        !printed.chars().any(|character| matches!(
            u32::from(character),
            0x00..=0x09 | 0x0b..=0x1f | 0x7f..=0x9f
        )),
        "no control character but the line ends of the output: {printed:?}"
    );
}

/// The whole text of an answer, by hand: the server, the attempt, the outcome, the header, the
/// OPT record and the question. Break: print the flags of the header in another order.
#[tokio::test]
async fn the_text_names_each_part_of_the_answer() {
    let printed = text(&converted().await);
    assert_eq!(
        printed,
        format!(
            ";; server 192.0.2.53 port 53 over udp\n\
             ;; attempt 1 over udp: answered in 1.234 ms\n\
             ;; outcome answered\n\
             ;; id 4660, opcode QUERY, rcode NOERROR, flags qr rd ra\n\
             ;; counts: question 1, answer 0, authority 0, additional 1\n\
             ;; edns version 0, payload size 1232, flags none\n\
             ;; extended error 18 (Prohibited): {ESCAPED}\n\
             \n\
             ;; question\n\
             example.com. IN A\n"
        )
    );
}

/// The problem of an attempt and of the query, which can hold the words of rustls or of a lookup,
/// prints escaped in quotes, and so do a host name and a path. Break: print the problem with
/// `shown` in place of `quoted`.
#[test]
fn a_problem_prints_escaped_in_quotes() {
    let reply = DnsClientReply {
        server: DnsClientServer {
            address: None,
            certificate_name: Some(String::from("dns.example")),
            path: Some(String::from("/dns-query?token=\u{1b}]0;x\u{7}")),
            host_name: Some(String::from("dns.example")),
            ..server()
        },
        outcome: DnsClientOutcome::Tls,
        problem: Some(String::from("lookup said \"no\"\r\n")),
        attempts: vec![attempt(
            DnsClientAttemptOutcome::Tls,
            Some("invalid peer certificate: \u{1b}[2J"),
        )],
        message: None,
    };
    assert_eq!(
        text(&reply),
        ";; server not asked port 53 over udp, certificate dns.example, path \
         \"/dns-query?token=\\x1b]0;x\\x07\"\n\
         ;; host name dns.example, resolved to nothing\n\
         ;; attempt 1 over udp: tls in 1.234 ms: \"invalid peer certificate: \\x1b[2J\"\n\
         ;; outcome tls: \"lookup said \\\"no\\\"\\x0d\\x0a\"\n"
    );
}

/// `--json` prints the value that the route answers for the same reply, and writes no ESC, DEL
/// or C1 character as it is. Break: print the JSON of `serde_json` as it is.
#[tokio::test]
async fn json_prints_what_the_route_answers() {
    let reply = converted().await;
    let printed = json(&reply);
    let read: serde_json::Value = serde_json::from_str(&printed).unwrap();
    assert_eq!(read, serde_json::to_value(&reply).unwrap());
    assert!(
        !printed.chars().any(
            |character| matches!(u32::from(character), 0x00..=0x09 | 0x0b..=0x1f | 0x7f..=0x9f)
        ),
        "{printed:?}"
    );
    assert!(
        printed.contains(r"\u001b[31mb\nc\u007f\u009bd"),
        "{printed}"
    );
}

/// The exit code is 0 for `answered` alone, and 1 for each other outcome. Break: give 0 for
/// `refused`.
#[test]
fn each_outcome_has_its_exit_code() {
    let outcomes = [
        (DnsClientOutcome::Answered, 0),
        (DnsClientOutcome::Timeout, 1),
        (DnsClientOutcome::Unreachable, 1),
        (DnsClientOutcome::Refused, 1),
        (DnsClientOutcome::Tls, 1),
        (DnsClientOutcome::Http, 1),
        (DnsClientOutcome::Malformed, 1),
        (DnsClientOutcome::Local, 1),
        (DnsClientOutcome::Unresolved, 1),
        (DnsClientOutcome::TooLarge, 1),
    ];
    for (outcome, code) in outcomes {
        let reply = DnsClientReply {
            server: server(),
            outcome,
            problem: None,
            attempts: Vec::new(),
            message: None,
        };
        assert_eq!(exit_code(&reply), code, "{outcome:?}");
    }
}

/// Format characters that a hostile server writes into an Extended DNS Error: a turn of direction
/// (U+202E), an isolate (U+2066), a line separator (U+2028), a mark of byte order (U+FEFF), and a
/// tag past U+FFFF (U+E0041).
const HOSTILE: &str = "a\u{202e}b\u{2066}c\u{2028}d\u{feff}e\u{e0041}f";

/// Whether `text` holds a control or a format character other than a line end.
fn holds_raw(text: &str) -> bool {
    text.chars()
        .any(|character| character != '\n' && (is_control(character) || is_format(character)))
}

/// The answer of the route to an Extended DNS Error with `text`, converted as the route converts it.
async fn converted_with(text: &str) -> DnsClientReply {
    let attempts = vec![attempt(DnsClientAttemptOutcome::Answered, None)];
    Unconverted::answered(server(), attempts, with_extended_error(text))
        .convert(Instant::now() + Duration::from_secs(10), ())
        .await
        .unwrap()
}

/// Each format character of a hostile Extended DNS Error, through the conversion of the route and
/// the output of the command, prints as `\u{...}` in the text and as a `\u` escape in the JSON,
/// whose value reads back as the route answers. Neither holds the character itself. Break: leave
/// U+202E out of the table, or escape the text alone.
#[tokio::test]
async fn a_hostile_extended_error_prints_no_format_character() {
    let reply = converted_with(HOSTILE).await;
    let errors = &reply
        .message
        .as_ref()
        .unwrap()
        .edns
        .as_ref()
        .unwrap()
        .extended_errors;
    assert_eq!(
        errors[0].text, HOSTILE,
        "the conversion keeps the text whole"
    );

    let printed = super::super::finished(Ok(reply.clone()), false).stdout;
    assert!(
        printed.contains(r#": "a\u{202e}b\u{2066}c\u{2028}d\u{feff}e\u{e0041}f""#),
        "{printed}"
    );
    assert!(!holds_raw(&printed), "{printed:?}");

    let written = super::super::finished(Ok(reply.clone()), true).stdout;
    assert!(
        written.contains(r"a\u202eb\u2066c\u2028d\ufeffe\udb40\udc41f"),
        "{written}"
    );
    assert!(!holds_raw(&written), "{written:?}");
    let read: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert_eq!(read, serde_json::to_value(&reply).unwrap());
}

/// A format character in a name is escaped too, and so is one in a problem, while a letter of
/// another script stays as it is. Break: test only the control characters in `shown`.
#[test]
fn shown_escapes_format_characters_alone() {
    assert_eq!(shown("x\u{202e}y.é."), "x\\u{202e}y.é.");
    assert_eq!(quoted("\u{200b}ok"), "\"\\u{200b}ok\"");
    assert_eq!(shown("plain"), "plain");
}

/// A reply for the command: `outcome`, with `problem` on the query.
fn reply_of(outcome: DnsClientOutcome, problem: Option<&str>) -> DnsClientReply {
    DnsClientReply {
        server: server(),
        outcome,
        problem: problem.map(str::to_owned),
        attempts: vec![attempt(DnsClientAttemptOutcome::Timeout, Some("no reply"))],
        message: None,
    }
}

/// The same answer is JSON with `--json` and text without it, with nothing on standard error and
/// the code 0. Break: swap the two.
#[tokio::test]
async fn json_and_text_are_chosen_by_the_flag() {
    let reply = converted().await;
    let as_json = super::super::finished(Ok(reply.clone()), true);
    let read: serde_json::Value = serde_json::from_str(&as_json.stdout).unwrap();
    assert_eq!(read, serde_json::to_value(&reply).unwrap());
    assert_eq!((as_json.stderr.as_str(), as_json.code), ("", 0));
    let as_text = super::super::finished(Ok(reply), false);
    assert!(
        as_text.stdout.starts_with(";; server 192.0.2.53"),
        "{}",
        as_text.stdout
    );
    assert!(serde_json::from_str::<serde_json::Value>(&as_text.stdout).is_err());
    assert_eq!((as_text.stderr.as_str(), as_text.code), ("", 0));
}

/// Each way the command ends: an outcome other than `answered` is 1 with its reason on standard
/// error, a refused option and a default server that does not read are 2 with their words on
/// standard error and nothing on standard output, and a failed conversion is 1 (decision 730).
/// Break: the code of a refused run 1, or the words of a default server sent to standard output.
#[test]
fn each_end_of_the_command_has_its_code_and_its_words() {
    use super::super::{Finished, NotAsked, finished};
    let timeout = finished(Ok(reply_of(DnsClientOutcome::Timeout, None)), false);
    assert_eq!(timeout.code, 1);
    assert_eq!(
        timeout.stderr,
        "tadoru dig: the query ended timeout: \"no reply\"\n"
    );
    assert!(timeout.stdout.contains(";; outcome timeout"));
    let unresolved = finished(
        Ok(reply_of(
            DnsClientOutcome::Unresolved,
            Some("no address \u{1b}"),
        )),
        true,
    );
    assert_eq!(unresolved.code, 1);
    assert_eq!(
        unresolved.stderr,
        "tadoru dig: the query ended unresolved: \"no address \\x1b\"\n"
    );
    assert_eq!(
        finished(Ok(reply_of(DnsClientOutcome::TooLarge, None)), false).code,
        1
    );

    let refusal = api::dns_client::QueryRefusal::PayloadSize(9);
    assert_eq!(
        finished(Err(NotAsked::Query(refusal)), false),
        Finished {
            stdout: String::new(),
            stderr: String::from("tadoru dig: --payload-size: 9 is outside 512 to 4096\n"),
            code: 2,
        }
    );
    assert_eq!(
        finished(Err(NotAsked::Server(String::from("SENTINEL-NODE"))), true),
        Finished {
            stdout: String::new(),
            stderr: String::from("tadoru dig: SENTINEL-NODE\n"),
            code: 2,
        }
    );
    let failed = finished(Err(NotAsked::Conversion), false);
    assert_eq!((failed.stdout.as_str(), failed.code), ("", 1));
    assert!(failed.stderr.contains("conversion"));
}
