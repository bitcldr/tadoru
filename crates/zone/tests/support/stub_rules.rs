//! The rules that every stub read from any text holds, shared by the fuzz targets `zone_read` and
//! `stub_learn` and the replay of the regressions in `tests/regressions.rs`, so all three check the
//! same thing. Each includes this file by its path, and no crate exports it. Each includes
//! `escape_rules.rs` beside it too, as `escape_rules`, whose oracle these rules use.

use std::collections::HashSet;
use std::time::Duration;

use dns_proto::Name;
use zone::{
    LearnedStub, MAX_TEXT_BYTES, Problem, StubServer, StubServers, StubState, StubWarning, Zone,
    ZoneError, ZoneId,
};

/// The lines of the warnings of a backslash at the very end of the file of `stub`, and the file
/// that each names.
fn dangling_of(stub: &StubServers) -> Vec<(String, usize)> {
    stub.warnings()
        .iter()
        .filter_map(|warning| match warning {
            StubWarning::DanglingEscape { file, line, .. } => Some((file.clone(), *line)),
            StubWarning::Unreachable { .. } | StubWarning::EscapedCrlf { .. } => None,
        })
        .collect()
}

/// Whether `stub` warns of a backslash right before a CRLF line end (ADR-174). Its text writes
/// byte 13 as `\013`, so such a stub reads back without that warning.
fn escapes_crlf(stub: &StubServers) -> bool {
    stub.warnings()
        .iter()
        .any(|warning| matches!(warning, StubWarning::EscapedCrlf { .. }))
}

/// The warning of a backslash right before a CRLF line end of `stub`: the file that it names, its
/// first line and its count.
fn crlf_of(stub: &StubServers) -> Vec<(String, usize, usize)> {
    stub.warnings()
        .iter()
        .filter_map(|warning| match warning {
            StubWarning::EscapedCrlf {
                file, line, lines, ..
            } => Some((file.clone(), *line, *lines)),
            _ => None,
        })
        .collect()
}

/// The warning that the oracle of `escape_rules` gives `text`, the file `named`: its first such
/// line and the count of such lines, or none (review REC-004).
fn crlf_oracle(text: &str, named: &str) -> Vec<(String, usize, usize)> {
    let found = crate::escape_rules::escapes_of(text).crlf;
    let first = found.first().map(|&(line, _)| line);
    Vec::from_iter(first.map(|line| (named.to_owned(), line, found.len())))
}

/// `text` with a space before each LF. No line then ends in a backslash right before its line
/// end, a CRLF or an LF, which the check of a new text refuses first: the backslash escapes the
/// space, or the CR that a space now follows. No line, no quote, no comment, no mark `;off `, no
/// parenthesis and no last line moves, so the check of this text is the check of the end of the
/// text alone (ADR-173, ADR-174 point 3).
pub fn blank_before_line_ends(text: &str) -> String {
    text.replace('\n', " \n")
}

/// The refusal of the check of a new text of `text` as `records.zone`: the line and the problem,
/// or `None`. Any refusal that is not of a line is a defect of the check.
fn refused_of(text: &str, named: &str) -> Option<(usize, Problem)> {
    let id = ZoneId::new("stub").expect("an id this check writes");
    match Zone::check_new_text(&id, "records.zone", text) {
        Ok(()) => None,
        Err(ZoneError::Line { line, problem, .. }) => Some((line, problem)),
        Err(other) => {
            panic!("{named}: the check of a new text refused for another reason: {other}")
        }
    }
}

/// The line where the check of a new text refuses `text` as `records.zone` for a backslash at its
/// very end, or `None`: the check of the text with a blank before each line end (ADR-173). Any
/// other refusal is a defect of the check.
fn refused_end(text: &str, named: &str) -> Option<usize> {
    match refused_of(&blank_before_line_ends(text), named)? {
        (line, Problem::DanglingEscape) => Some(line),
        (line, other) => panic!("{named}: a refusal of the end at line {line}: {other}"),
    }
}

/// The line where the check of a new text refuses `text` as `records.zone` for a backslash right
/// before a line end, or `None` (ADR-174). Such a refusal comes before the end of the text. In a
/// stub that reads, it is a backslash before a CRLF line end: the reader refuses one before an LF.
fn refused_crlf(text: &str, named: &str) -> Option<usize> {
    match refused_of(text, named)? {
        (line, Problem::EscapedLineEnd) => Some(line),
        (_, Problem::DanglingEscape) => None,
        (line, other) => panic!("{named}: a refusal of a new text at line {line}: {other}"),
    }
}

/// The two texts that differ by one backslash at the very end of `text`, and the last line: the
/// mended text, whose last bare word ends without it, and the text that ends in it, where it
/// escapes nothing. The reader reads the two alike, the second with a warning at that line
/// (ADR-173). `None` where `text` does not end in a bare word: a blank, a parenthesis, a quote or a
/// line end at the end makes the backslash a word of its own, and a comment or a quoted string that
/// runs to the end makes it no escape at all. A text at the bound of a zone has no room for it.
fn mended_and_ended(text: &str, named: &str) -> Option<(String, String, usize)> {
    let (mended, ended) = match refused_end(text, named) {
        Some(_) => (text.strip_suffix('\\')?.to_owned(), text.to_owned()),
        None => (text.to_owned(), format!("{text}\\")),
    };
    let last = mended.bytes().last()?;
    if matches!(last, b' ' | b'\t' | b'\r' | b'\n' | b'(' | b')' | b'"')
        || mended.len() >= MAX_TEXT_BYTES
        || refused_end(&mended, named).is_some()
    {
        return None;
    }
    let line = refused_end(&ended, named)?;
    Some((mended, ended, line))
}

/// Hold the reader of a `stub.zone` to its rules on any text: a stub or a refusal, never a panic.
/// A stub holds the rules of its servers and timers within their bounds, its text reads back
/// equal, and its state follows its age. A body that ends in a backslash that escapes nothing
/// warns of `stub.zone` at its last line, and its text, which holds no such backslash, reads back
/// with the same servers, timers and primaries and without that warning (ADR-173, review RBSA-001).
/// So does a body with a backslash right before a CRLF line end, whose text writes the CR as `\013`
/// (ADR-174).
pub fn learned_holds(apex: &Name<'_>, text: &str, named: &str) {
    // Where the text without a backslash at its end reads, the text with it reads too, with the
    // same servers, timers and primaries, and the warning of stub.zone at its last line. A reader
    // that refuses such a backslash in a stub that runs fails here (review RBSC-002).
    if text.contains('\n')
        && let Some((mended, ended, line)) = mended_and_ended(text, named)
        && let Ok(read) = LearnedStub::read(apex, &mended)
    {
        let again = LearnedStub::read(apex, &ended).unwrap_or_else(|error| {
            panic!(
                "{named}: a backslash at the end of a learned stub that reads is refused: {error}"
            )
        });
        assert_eq!(
            again.servers().servers(),
            read.servers().servers(),
            "{named}"
        );
        assert_eq!(
            (again.timers(), again.primaries(), again.refreshed()),
            (read.timers(), read.primaries(), read.refreshed()),
            "{named}"
        );
        assert_eq!(
            dangling_of(again.servers()),
            [(String::from("stub.zone"), line)],
            "{named}"
        );
    }
    let Ok(stub) = LearnedStub::read(apex, text) else {
        return;
    };
    // The body with its first line blank, as the reader gives it to the reader of a static stub.
    let body = format!("\n{}", text.split_once('\n').map_or("", |(_, body)| body));
    stub_holds(apex, &body, named);
    let servers = StubServers::read(apex, &body).expect("the body of a learned stub");
    assert_eq!(
        stub.servers().servers(),
        servers.servers(),
        "{named}: the servers of the body"
    );
    let dangling = refused_end(&body, named).map(|line| (String::from("stub.zone"), line));
    assert_eq!(
        dangling_of(stub.servers()),
        Vec::from_iter(dangling.clone()),
        "{named}: the warning of a backslash at the end names stub.zone"
    );
    let crlf = crlf_oracle(&body, "stub.zone");
    assert_eq!(
        crlf_of(stub.servers()),
        crlf,
        "{named}: the warning of a backslash before a CRLF line end names stub.zone"
    );
    let first = crlf.first().map(|(_, line, _)| *line);
    assert_eq!(refused_crlf(&body, named), first, "{named}");
    // The bounds of the design, written here rather than taken from the constants, so a change
    // of a bound fails the check.
    let secs = Duration::from_secs;
    let timers = stub.timers();
    assert!(
        (secs(300)..=secs(86_400)).contains(&timers.refresh()),
        "{named}: {timers:?}"
    );
    assert!(
        (secs(60)..=secs(3_600)).contains(&timers.retry()) && timers.retry() <= timers.refresh(),
        "{named}: {timers:?}"
    );
    assert!(
        (timers.refresh()..=secs(2_419_200)).contains(&timers.expire()),
        "{named}: {timers:?}"
    );
    let again = LearnedStub::read(apex, &stub.to_text()).expect("the text of a learned stub");
    match (dangling, escapes_crlf(stub.servers())) {
        (None, false) => assert_eq!(again, stub, "{named}: the text does not read back"),
        _ => {
            assert_eq!(
                again.servers().servers(),
                stub.servers().servers(),
                "{named}: the servers do not read back"
            );
            assert_eq!(
                (again.timers(), again.primaries(), again.refreshed()),
                (stub.timers(), stub.primaries(), stub.refreshed()),
                "{named}: the timers, the primaries and the time do not read back"
            );
            assert_eq!(
                dangling_of(again.servers()),
                [],
                "{named}: its text ends so"
            );
            assert!(
                !escapes_crlf(again.servers()),
                "{named}: its text holds a backslash before a CRLF line end"
            );
        }
    }
    let refreshed = stub.refreshed();
    let at = |seconds: Duration| refreshed + seconds;
    assert_eq!(stub.state(at(Duration::ZERO)), StubState::Fresh, "{named}");
    if timers.refresh() < timers.expire() {
        assert_eq!(stub.state(at(timers.refresh())), StubState::Due, "{named}");
    }
    assert_eq!(
        stub.state(at(timers.expire())),
        StubState::Expired,
        "{named}"
    );
    if let Some(before) = refreshed.checked_sub(Duration::from_secs(1)) {
        assert_eq!(stub.state(before), StubState::Due, "{named}");
    }
}

/// Whether `name` is `localhost` or under it: its last label is `localhost` in any ASCII case.
/// Written here rather than taken from `zone`, so the checks share no code with what they check.
pub fn under_localhost(name: &Name<'_>) -> bool {
    name.labels()
        .last()
        .is_some_and(|label| label.eq_ignore_ascii_case(b"localhost"))
}

/// Whether the walk can send a query to `address`: not loopback, no address and the rest of
/// 0.0.0.0/8, not link-local, multicast or the IPv4 broadcast address, with an IPv4 address in its
/// IPv6 form read as the IPv4 address. Written here rather than taken from `tadoru_core`, so the
/// checks share no code with what they check.
pub fn sendable(address: std::net::IpAddr) -> bool {
    match address.to_canonical() {
        std::net::IpAddr::V4(four) => {
            let [first, second, ..] = four.octets();
            !(first == 0
                || first == 127
                || (first == 169 && second == 254)
                || (224..=239).contains(&first)
                || four == std::net::Ipv4Addr::BROADCAST)
        }
        std::net::IpAddr::V6(six) => {
            let first = six.segments()[0];
            !(six == std::net::Ipv6Addr::UNSPECIFIED
                || six == std::net::Ipv6Addr::LOCALHOST
                || first & 0xffc0 == 0xfe80
                || first & 0xff00 == 0xff00)
        }
    }
}

/// Hold the static stub reader to its rules on the text of `records.zone`, as `config` reads a
/// static stub: the servers or a refusal, never a panic. `named` says where the text came from.
pub fn stub_holds(apex: &Name<'_>, text: &str, named: &str) {
    // Where the text without a backslash at its end reads, the text with it reads too, with the
    // same servers and the warning at its last line. A reader that refuses such a backslash in a
    // stub that runs fails here (review RBSC-002).
    if let Some((mended, ended, line)) = mended_and_ended(text, named)
        && let Ok(read) = StubServers::read(apex, &mended)
    {
        let again = StubServers::read(apex, &ended).unwrap_or_else(|error| {
            panic!("{named}: a backslash at the end of a stub that reads is refused: {error}")
        });
        assert_eq!(again.servers(), read.servers(), "{named}");
        assert_eq!(
            dangling_of(&again),
            [(String::from("records.zone"), line)],
            "{named}"
        );
    }
    let stub = match StubServers::read(apex, text) {
        Ok(stub) => stub,
        Err(error) => {
            assert!(
                error.line().is_none_or(|line| line > 0),
                "{named}: line 0: {error}"
            );
            assert!(!error.to_string().is_empty() && !error.without_line().is_empty());
            return;
        }
    };
    let servers = stub.servers();
    assert!(
        (1..=8).contains(&servers.len()),
        "{named}: {} servers",
        servers.len()
    );
    let mut names = HashSet::new();
    for server in servers {
        assert!(server.addresses().len() <= 8, "{named}");
        assert!(
            server.addresses().iter().all(|address| sendable(*address)),
            "{named}: an address that the walk never asks: {server:?}"
        );
        // A master file holds no name outside its zone, so an address is of a server inside it.
        assert!(
            server.addresses().is_empty() || server.name().is_subdomain_of(apex),
            "{named}: an address of a server outside the zone: {server:?}"
        );
        assert!(
            !under_localhost(server.name()),
            "{named}: a server under localhost: {server:?}"
        );
        assert!(
            names.insert(server.name().wire().to_ascii_lowercase()),
            "{named}: a server twice: {server:?}"
        );
    }
    let reachable = |server: &&StubServer| {
        !server.addresses().is_empty() || !server.name().is_subdomain_of(apex)
    };
    assert!(
        servers.iter().any(|server| reachable(&server)),
        "{named}: no server to ask"
    );
    let unreachable = stub
        .warnings()
        .iter()
        .filter(|warning| matches!(warning, StubWarning::Unreachable { .. }))
        .count();
    assert_eq!(
        unreachable,
        servers.iter().filter(|server| !reachable(server)).count(),
        "{named}"
    );
    // One warning of a backslash at the very end, at the line where the check of a new text
    // refuses the same text, and none where it does not (ADR-173, review RBSA-001).
    let dangling = refused_end(text, named).map(|line| (String::from("records.zone"), line));
    assert_eq!(dangling_of(&stub), Vec::from_iter(dangling), "{named}");
    // One warning of a backslash right before a CRLF line end, at the first line and with the count
    // of the oracle, and none where it finds none (ADR-174, review REC-004). The check of a new text
    // refuses the same first line.
    let crlf = crlf_oracle(text, "records.zone");
    assert_eq!(crlf_of(&stub), crlf, "{named}");
    let first = crlf.first().map(|(_, line, _)| *line);
    assert_eq!(refused_crlf(text, named), first, "{named}");
}
