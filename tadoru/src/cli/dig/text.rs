//! The output of `tadoru dig`: the answer of the route as text, or as JSON with `--json`
//! (`11-console-parity/03-dns-client.md`, "`tadoru dig`", review DC-A-014).
//!
//! The text of a server can hold anything, such as the extra text of an Extended DNS Error or the
//! reason of a failed handshake. A terminal acts on some control characters, and a format character
//! such as U+202E, which turns the direction of the text, makes a line look other than it is. So
//! each control character (C0, DEL and C1) of every text that the output shows is written as `\x`
//! and two hex digits, and each format character (the Unicode categories Cf, Zl and Zp) as `\u{`,
//! its hex digits and `}` (review DG-X-001). A text that the server or the network wrote freely also
//! has its `\` and `"` escaped, inside quotes, so an escape in it cannot pass for one of the output.
//! Names and data are in their escaped presentation form already.

use std::borrow::Cow;
use std::fmt::Write as _;

use api::dns_client::{
    DnsClientAttempt, DnsClientEdns, DnsClientMessage, DnsClientRecord, DnsClientReply,
};
use serde::Serialize;

/// The answer as text: the server, each attempt, the outcome, the header of the message, its OPT
/// record, and each section with a record on a line.
pub(super) fn text(reply: &DnsClientReply) -> String {
    let mut out = String::new();
    server(&mut out, reply);
    for (index, attempt) in reply.attempts.iter().enumerate() {
        self::attempt(&mut out, index + 1, attempt);
    }
    let _ = write!(out, ";; outcome {}", word(&reply.outcome));
    if let Some(problem) = &reply.problem {
        let _ = write!(out, ": {}", quoted(problem));
    }
    out.push('\n');
    if let Some(message) = &reply.message {
        self::message(&mut out, message);
    }
    out
}

/// The answer as the route gives it, in JSON, with DEL, each C1 character and each format
/// character written as `\u` escapes too, which JSON leaves as they are. A character past U+FFFF
/// is written as its two halves of UTF-16, as JSON writes such a character. The value reads back
/// the same. Every character of the JSON outside a string is ASCII, so each one escaped here is in
/// a string.
pub(super) fn json(reply: &DnsClientReply) -> String {
    let written = serde_json::to_string_pretty(reply).unwrap_or_default();
    let mut out = String::with_capacity(written.len() + 1);
    for character in written.chars() {
        match (u32::from(character), is_format(character)) {
            (0x7f..=0x9f, _) | (_, true) => {
                let mut halves = [0; 2];
                for half in character.encode_utf16(&mut halves) {
                    let _ = write!(out, "\\u{half:04x}");
                }
            }
            _ => out.push(character),
        }
    }
    out.push('\n');
    out
}

/// The exit code of an answer: 0 where the outcome is `answered`, whatever the response code, and
/// 1 for every other outcome, `too-large` and `unresolved` included (decision 730).
pub(super) fn exit_code(reply: &DnsClientReply) -> u8 {
    match reply.outcome {
        api::dns_client::DnsClientOutcome::Answered => 0,
        _ => 1,
    }
}

/// Why an answer is a failure, for standard error: its outcome, and the problem of the query, or
/// else of the last attempt, escaped in quotes. `None` where the outcome is `answered`.
pub(super) fn failure(reply: &DnsClientReply) -> Option<String> {
    if reply.outcome == api::dns_client::DnsClientOutcome::Answered {
        return None;
    }
    let problem = reply
        .problem
        .as_ref()
        .or_else(|| reply.attempts.last().and_then(|last| last.problem.as_ref()));
    Some(match problem {
        Some(problem) => format!(
            "the query ended {}: {}",
            word(&reply.outcome),
            quoted(problem)
        ),
        None => format!("the query ended {}", word(&reply.outcome)),
    })
}

/// The lines of the server: its address and port, the transport of the first attempt, the name of
/// the certificate, the path of DoH, and the host name with what its lookup gave.
fn server(out: &mut String, reply: &DnsClientReply) {
    let server = &reply.server;
    out.push_str(";; server ");
    match server.address {
        Some(address) => {
            let _ = write!(out, "{address}");
        }
        None => out.push_str("not asked"),
    }
    let _ = write!(out, " port {}", server.port);
    if let Some(first) = reply.attempts.first() {
        let _ = write!(out, " over {}", word(&first.transport));
    }
    if let Some(name) = &server.certificate_name {
        let _ = write!(out, ", certificate {}", shown(name));
    }
    if let Some(path) = &server.path {
        let _ = write!(out, ", path {}", quoted(path));
    }
    out.push('\n');
    if let Some(host) = &server.host_name {
        let _ = write!(out, ";; host name {}, resolved", shown(host));
        match server.resolved.is_empty() {
            true => out.push_str(" to nothing"),
            false => {
                for address in &server.resolved {
                    let _ = write!(out, " {address}");
                }
            }
        }
        out.push('\n');
    }
}

/// The line of attempt `number`.
fn attempt(out: &mut String, number: usize, attempt: &DnsClientAttempt) {
    let _ = write!(
        out,
        ";; attempt {number} over {}: {} in {}",
        word(&attempt.transport),
        word(&attempt.outcome),
        millis(attempt.elapsed_us)
    );
    if let Some(handshake) = attempt.handshake_us {
        let _ = write!(out, ", handshake {}", millis(handshake));
    }
    if let Some(size) = attempt.size {
        let _ = write!(out, ", {size} octets");
    }
    if let Some(status) = attempt.status {
        let _ = write!(out, ", status {status}");
    }
    if let Some(content_type) = &attempt.content_type {
        let _ = write!(out, ", type {}", quoted(content_type));
    }
    if let Some(dropped) = attempt.dropped_datagrams.filter(|dropped| *dropped > 0) {
        let _ = write!(out, ", {dropped} datagrams dropped");
    }
    if let Some(age) = attempt.age {
        let _ = write!(out, ", age {age}");
    }
    if let Some(problem) = &attempt.problem {
        let _ = write!(out, ": {}", quoted(problem));
    }
    out.push('\n');
}

/// The header, the OPT record and the sections of the message.
fn message(out: &mut String, message: &DnsClientMessage) {
    let flags = message.flags;
    let set: Vec<&str> = [
        (flags.qr, "qr"),
        (flags.aa, "aa"),
        (flags.tc, "tc"),
        (flags.rd, "rd"),
        (flags.ra, "ra"),
        (flags.ad, "ad"),
        (flags.cd, "cd"),
    ]
    .into_iter()
    .filter_map(|(on, name)| on.then_some(name))
    .collect();
    let _ = writeln!(
        out,
        ";; id {}, opcode {}, rcode {}, flags {}",
        message.id,
        shown(&message.opcode),
        shown(&message.rcode),
        match set.is_empty() {
            true => String::from("none"),
            false => set.join(" "),
        }
    );
    let counts = message.counts;
    let _ = writeln!(
        out,
        ";; counts: question {}, answer {}, authority {}, additional {}",
        counts.question, counts.answer, counts.authority, counts.additional
    );
    if let Some(edns) = &message.edns {
        self::edns(out, edns);
    }
    if !message.question.is_empty() {
        out.push_str("\n;; question\n");
        for question in &message.question {
            let _ = writeln!(
                out,
                "{} {} {}",
                shown(&question.name),
                shown(&question.class),
                shown(&question.rtype)
            );
        }
    }
    for (title, records) in [
        ("answer", &message.answer),
        ("authority", &message.authority),
        ("additional", &message.additional),
    ] {
        if records.is_empty() {
            continue;
        }
        let _ = write!(out, "\n;; {title}\n");
        for one in records {
            record(out, one);
        }
    }
}

/// The lines of the OPT record: its version, its payload size, the DO bit, each Extended DNS Error
/// with its text, and each other option.
fn edns(out: &mut String, edns: &DnsClientEdns) {
    let _ = writeln!(
        out,
        ";; edns version {}, payload size {}, flags {}",
        edns.version,
        edns.payload_size,
        match edns.dnssec_ok {
            true => "do",
            false => "none",
        }
    );
    for error in &edns.extended_errors {
        let _ = write!(out, ";; extended error {}", error.code);
        if let Some(name) = &error.name {
            let _ = write!(out, " ({})", shown(name));
        }
        let _ = writeln!(out, ": {}", quoted(&error.text));
    }
    for option in &edns.options {
        let _ = writeln!(out, ";; option {}, {} octets", option.code, option.length);
    }
}

/// One record on a line, with the TTL of the wire after it where its top bit was set.
fn record(out: &mut String, record: &DnsClientRecord) {
    let _ = write!(
        out,
        "{} {} {} {} {}",
        shown(&record.owner),
        record.ttl,
        shown(&record.class),
        shown(&record.rtype),
        shown(&record.data)
    );
    if let Some(wire) = record.wire_ttl {
        let _ = write!(out, " ; the TTL on the wire is {wire}");
    }
    out.push('\n');
}

/// Microseconds as milliseconds, with three decimals.
fn millis(micros: u64) -> String {
    format!("{}.{:03} ms", micros / 1000, micros % 1000)
}

/// The word of a value of the answer, as its JSON writes it.
fn word(value: &impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(word)) => word,
        _ => String::from("?"),
    }
}

/// `text` with each control character written as `\x` and two hex digits, and each format
/// character as `\u{` and its hex digits.
pub(super) fn shown(text: &str) -> Cow<'_, str> {
    if !text
        .chars()
        .any(|character| is_control(character) || is_format(character))
    {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for character in text.chars() {
        push_escaped(&mut out, character);
    }
    Cow::Owned(out)
}

/// `text` in quotes, with each control character, each format character, `\` and `"` escaped, for
/// a text that a server or the network wrote freely.
pub(super) fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => push_escaped(&mut out, other),
        }
    }
    out.push('"');
    out
}

/// Whether `character` is a control character: C0, DEL or C1.
fn is_control(character: char) -> bool {
    matches!(u32::from(character), 0x00..=0x1f | 0x7f..=0x9f)
}

/// Whether `character` is a format character, of the Unicode categories Cf, Zl or Zp (Unicode 16).
/// These change how the text around them looks, such as its direction, or show as nothing.
fn is_format(character: char) -> bool {
    FORMAT
        .iter()
        .any(|range| range.contains(&u32::from(character)))
}

/// The characters of the categories Cf, Zl and Zp of Unicode 16, by their code points.
const FORMAT: [std::ops::RangeInclusive<u32>; 21] = [
    0x00ad..=0x00ad,
    0x0600..=0x0605,
    0x061c..=0x061c,
    0x06dd..=0x06dd,
    0x070f..=0x070f,
    0x0890..=0x0891,
    0x08e2..=0x08e2,
    0x180e..=0x180e,
    0x200b..=0x200f,
    0x2028..=0x202e,
    0x2060..=0x2064,
    0x2066..=0x206f,
    0xfeff..=0xfeff,
    0xfff9..=0xfffb,
    0x110bd..=0x110bd,
    0x110cd..=0x110cd,
    0x13430..=0x1343f,
    0x1bca0..=0x1bca3,
    0x1d173..=0x1d17a,
    0xe0001..=0xe0001,
    0xe0020..=0xe007f,
];

/// `character`, or `\x` and its two hex digits where it is a control character, or `\u{` and
/// its hex digits where it is a format character.
fn push_escaped(out: &mut String, character: char) {
    if is_control(character) {
        let _ = write!(out, "\\x{:02x}", u32::from(character));
    } else if is_format(character) {
        let _ = write!(out, "\\u{{{:x}}}", u32::from(character));
    } else {
        out.push(character);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "../tests/dig_text.rs"]
mod tests;
