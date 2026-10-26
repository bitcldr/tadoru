//! The servers of a static stub zone, read from its `records.zone`
//! (`09-authoritative-zones/07-zone-types.md`, ADR-072).
//!
//! A static stub holds the NS set of its apex and the addresses of its servers, and nothing else.
//! It is no [`crate::Zone`]: it holds no SOA, answers nothing with the AA bit, and is the start of
//! a walk rather than data. Pure: [`StubServers::read`] takes the text and gives the servers, or
//! the reason the text is no static stub. This build reads and checks a stub, and `config` then
//! refuses it, until the route of a stub serves it.

use core::fmt;
use std::collections::HashSet;
use std::net::IpAddr;

use dns_proto::{Name, RData, Record, RecordType};

use crate::document::Held;
use crate::master::{self, Files, Problem};
use crate::{key_of, record_key, under_localhost};

/// How many servers one static stub names, the bound of the `primaries` of a learned stub.
pub const MAX_STUB_SERVERS: usize = 8;

/// How many addresses one server of a static stub has.
pub const MAX_STUB_ADDRESSES: usize = 8;

/// The servers of a stub zone: the NS set of its apex, in the order of the file, each with the
/// addresses that the file gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubServers {
    apex: Name<'static>,
    servers: Vec<StubServer>,
    warnings: Vec<StubWarning>,
}

/// One server of a stub: a name of its NS set, and its addresses. A server outside the zone has
/// none in the file, and the walk finds its addresses on the path of any other name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubServer {
    name: Name<'static>,
    addresses: Vec<IpAddr>,
}

impl StubServer {
    /// The name of the server, as the NS record writes it.
    pub fn name(&self) -> &Name<'static> {
        &self.name
    }

    /// The addresses of the server, in the order of the file. Empty for a server outside the zone.
    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }
}

/// A part of a stub that the walk can never use, which the log names.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StubWarning {
    /// A server inside the zone with no address known to the stub, beside a server that the walk
    /// can reach. A name inside the stub resolves through the stub, so nothing can find its address.
    #[error(
        "the stub {apex} names the server {server}, which is inside the zone, and the stub holds \
         no address for it, so it is never asked"
    )]
    Unreachable {
        apex: Name<'static>,
        server: Name<'static>,
    },
    /// The file of the stub ends in a backslash that escapes nothing, on line `line` (ADR-173):
    /// `records.zone` of a static stub, or `stub.zone` of a stub that learns its servers. The
    /// reader drops it, as every build did, so the stub keeps loading.
    /// [`crate::Zone::check_new_text`] refuses a new text of `records.zone` that ends so, and a
    /// refresh writes `stub.zone` again without it.
    #[error(
        "the stub {apex} ends its {file} on line {line} in a backslash that escapes nothing, so \
         the server drops it. {}",
        fix_of(.file)
    )]
    DanglingEscape {
        apex: Name<'static>,
        file: String,
        line: usize,
    },
    /// The file of the stub has a backslash right before a CRLF line end on `lines` lines, the
    /// first of them `line` (ADR-174): `records.zone` of a static stub, or `stub.zone` of a stub
    /// that learns its servers. The backslash escapes the CR, and the word keeps it, as in every
    /// build, so the stub keeps loading. [`crate::Zone::check_new_text`] refuses a new text of
    /// `records.zone` that keeps it, and a refresh writes `stub.zone` again with `\013` for the CR.
    #[error(
        "the stub {apex} has a backslash right before a CRLF line end on line {line}{} of its \
         {file}, so the server keeps the CR in the word. {}",
        crlf_more(.lines),
        crlf_fix_of(.file)
    )]
    EscapedCrlf {
        apex: Name<'static>,
        file: String,
        line: usize,
        lines: usize,
    },
}

/// The words of a [`StubWarning::EscapedCrlf`] about the lines after its first: ", and on 2 more
/// lines," before the name of the file, and nothing for one line.
fn crlf_more(lines: &usize) -> String {
    match crate::more_lines(lines) {
        more if more.is_empty() => more,
        more => format!("{more},"),
    }
}

/// What a [`StubWarning::EscapedCrlf`] asks of its file, as [`fix_of`] does for a backslash at the
/// end.
fn crlf_fix_of(file: &str) -> &'static str {
    match file {
        Files::START => {
            "Remove the backslash if it was not meant, or write \\013 for a CR. A new text of the \
             file that keeps it is refused"
        }
        _ => "A refresh of the stub writes the file again without it",
    }
}

/// What a [`StubWarning::DanglingEscape`] asks of its file. The `records.zone` of a static stub is
/// the operator's to mend. The `stub.zone` of a stub that learns its servers is the server's, and
/// a refresh writes it again.
fn fix_of(file: &str) -> &'static str {
    match file {
        Files::START => {
            "Remove it if it was not meant, or write \"\" for an empty word or \\\\ for a \
             backslash. A new text of the file that keeps it is refused"
        }
        _ => "A refresh of the stub writes the file again without it",
    }
}

/// Why a text is no static stub.
///
/// A detail enum beside the crate error, [`crate::ZoneError`], as [`crate::ReplayError`] is
/// (`06-rust-style.md`). Each refusal about one record names the line where the record starts. A
/// line that does not read, [`StubError::Line`], names the line where the reader failed instead,
/// which can be inside an entry that parentheses join.
/// [`StubError::NoServers`] and [`StubError::Unreachable`] are about the file as a whole, and
/// name no line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StubError {
    /// A line that does not read, as in any master file.
    Line { line: usize, problem: Problem },
    /// An `$INCLUDE` line. A stub holds its few servers in `records.zone` alone.
    Include { line: usize },
    /// A record whose owner is outside the zone. A master file holds the names of its zone alone.
    Outside { line: usize, name: Name<'static> },
    /// A record turned off, which a stub does not hold.
    Off {
        line: usize,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// An ANAME, which a stub does not hold.
    Aname { line: usize, name: Name<'static> },
    /// A `;refreshed=` mark, at the line of its record where the reader names one. A stub is no
    /// primary, so its records never age (ADR-156).
    Refreshed { line: Option<usize> },
    /// A record that is neither of the NS set of the apex nor an address of one of its servers.
    Other {
        line: usize,
        name: Name<'static>,
        rtype: RecordType,
    },
    /// A server under `localhost`, which is this machine for every program on it.
    LocalServer { line: usize, server: Name<'static> },
    /// An address at a name that no NS record of the apex names.
    AddressOfNoServer {
        line: usize,
        apex: Name<'static>,
        name: Name<'static>,
    },
    /// One record twice, by the identity of a set: the owner in any case, the type, and the
    /// canonical data.
    Duplicate {
        line: usize,
        name: Name<'static>,
        rtype: RecordType,
        data: String,
    },
    /// An NS record past [`MAX_STUB_SERVERS`], at the line of the first one past it.
    TooManyServers { line: usize, apex: Name<'static> },
    /// An address of one server past [`MAX_STUB_ADDRESSES`], at the line of the first one past it.
    TooManyAddresses { line: usize, server: Name<'static> },
    /// An address that the walk never sends a query to: this machine, an unspecified address,
    /// link-local or multicast, by the rule of [`dns_proto::ip_net::sendable`].
    Unsendable {
        line: usize,
        server: Name<'static>,
        address: IpAddr,
    },
    /// No NS record at the apex.
    NoServers { apex: Name<'static> },
    /// Every server inside the zone and none with an address, so the walk can ask nobody.
    Unreachable { apex: Name<'static> },
}

impl StubError {
    /// The line that the refusal is about, where it is about one record or one line.
    pub fn line(&self) -> Option<usize> {
        match self {
            Self::Line { line, .. }
            | Self::Include { line }
            | Self::Outside { line, .. }
            | Self::Off { line, .. }
            | Self::Aname { line, .. }
            | Self::Other { line, .. }
            | Self::LocalServer { line, .. }
            | Self::AddressOfNoServer { line, .. }
            | Self::Duplicate { line, .. }
            | Self::TooManyServers { line, .. }
            | Self::TooManyAddresses { line, .. }
            | Self::Unsendable { line, .. } => Some(*line),
            Self::Refreshed { line } => *line,
            Self::NoServers { .. } | Self::Unreachable { .. } => None,
        }
    }

    /// The refusal without its line, for a caller that names the line apart, as `config` does.
    pub fn without_line(&self) -> String {
        const ALONE: &str = "a stub holds the NS set of its apex and the A and AAAA records of \
                             its servers alone";
        match self {
            Self::Line { problem, .. } => problem.to_string(),
            Self::Include { .. } => String::from(
                "a stub holds its servers in one file, so it reads no $INCLUDE. Write the records \
                 of that file here",
            ),
            Self::Outside { name, .. } => format!(
                "the stub holds a record at {name}, which is outside the zone. A zone file holds \
                 the names of its zone alone"
            ),
            Self::Off { name, rtype, .. } => format!(
                "the stub holds the {rtype} record of {name} turned off, and {ALONE}. Delete the \
                 line"
            ),
            Self::Aname { name, .. } => {
                format!("the stub holds an ANAME record at {name}, and {ALONE}")
            }
            Self::Refreshed { .. } => String::from(
                "the stub holds a ;refreshed= mark, and the records of a stub never age. Delete \
                 the mark",
            ),
            Self::Other { name, rtype, .. } => {
                format!("the stub holds a {rtype} record at {name}, and {ALONE}")
            }
            Self::LocalServer { server, .. } => format!(
                "the stub names the server {server}, which is under localhost and so is this \
                 machine. Name the servers of the zone"
            ),
            Self::AddressOfNoServer { apex, name, .. } => format!(
                "the stub holds an address of {name}, and no NS record of {apex} names it. Name \
                 it in an NS record, or delete the address"
            ),
            Self::Duplicate {
                name, rtype, data, ..
            } => format!("the stub holds the {rtype} record {data} at {name} twice"),
            Self::TooManyServers { apex, .. } => format!(
                "the stub {apex} names more than {MAX_STUB_SERVERS} servers, and a stub names \
                 {MAX_STUB_SERVERS} at most"
            ),
            Self::TooManyAddresses { server, .. } => format!(
                "the stub gives {server} more than {MAX_STUB_ADDRESSES} addresses, and a server \
                 has {MAX_STUB_ADDRESSES} at most"
            ),
            Self::Unsendable {
                server, address, ..
            } => format!(
                "the stub gives {server} the address {address}, and this server sends no query \
                 there: it is this machine, no address, link-local or multicast. Write the address \
                 of the server on its network"
            ),
            Self::NoServers { apex } => format!(
                "the stub holds no NS record at {apex}, and its NS set names the servers it asks"
            ),
            Self::Unreachable { apex } => format!(
                "every server of the stub {apex} is inside the zone, and none has an address known \
                 to the stub. Write an A or AAAA record for one"
            ),
        }
    }
}

impl fmt::Display for StubError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line() {
            Some(line) => write!(out, "line {line}: {}", self.without_line()),
            None => out.write_str(&self.without_line()),
        }
    }
}

impl std::error::Error for StubError {}

/// The refusal of the marks of `marks`, where there is one (ADR-156). A mark gives a record a
/// time, and a stub is no primary. One file holds every record, so the place of a mark among the
/// records is its place among the `entries` that hold one, and its line is theirs. A place that
/// names no entry is refused too, with no line, so no mark ever passes.
fn refreshed(marks: &[(usize, crate::Refreshed)], entries: &[(usize, &Held)]) -> Option<StubError> {
    let &(at, _) = marks.first()?;
    let line = entries
        .iter()
        .filter(|(_, held)| matches!(held, Held::Record(_)))
        .nth(at)
        .map(|(line, _)| *line);
    Some(StubError::Refreshed { line })
}

impl StubServers {
    /// The servers of the stub at `apex`, from the text of its `records.zone`.
    ///
    /// The text reads as any master file: its lines, its directives other than `$INCLUDE`, its
    /// lifetimes and its limits. Every record is inside the zone. The text holds the NS set of the
    /// apex, one record at least and [`MAX_STUB_SERVERS`] at most, and the A and AAAA records of
    /// the servers inside the zone, [`MAX_STUB_ADDRESSES`] at most each. A server outside the zone
    /// has no address here, because a master file holds no name outside its zone, and no server is
    /// under `localhost`. One server at least is one that the walk can reach: inside the zone with
    /// an address, or outside it. Each further server inside the zone with no address is a
    /// [`StubWarning`]. The lifetimes are read and not kept, because a static stub never
    /// refreshes.
    pub fn read(apex: &Name<'_>, text: &str) -> Result<Self, StubError> {
        Self::read_file(apex, text, Files::START)
    }

    /// [`StubServers::read`] of the text of the file `named`, which a warning names: the
    /// `stub.zone` of a stub that learns its servers holds the same lines.
    pub(crate) fn read_file(apex: &Name<'_>, text: &str, named: &str) -> Result<Self, StubError> {
        let apex = apex.clone().into_owned();
        let (file, document) =
            master::read_document(&Files::one(text), &apex).map_err(|in_file| {
                let line = in_file.refused.line;
                match in_file.refused.problem {
                    // One file holds every file that an include can name, so an include of any
                    // name is refused here, as a stub reads no `$INCLUDE`.
                    Problem::IncludeName { .. }
                    | Problem::IncludeMissing { .. }
                    | Problem::IncludeLoop { .. }
                    | Problem::IncludeDepth { .. } => StubError::Include { line },
                    problem => StubError::Line { line, problem },
                }
            })?;
        let entries: Vec<(usize, &Held)> = document.lines().collect();

        if let Some(refused) = refreshed(&file.refreshed, &entries) {
            return Err(refused);
        }

        // Every owner inside the zone first: the reader leaves that rule to the compile of a zone,
        // which a stub never runs. Review found an address outside the zone read.
        if let Some((line, held)) = entries
            .iter()
            .find(|(_, held)| !held.owner().is_subdomain_of(&apex))
        {
            return Err(StubError::Outside {
                line: *line,
                name: held.owner().clone(),
            });
        }

        // The NS set of the apex, and every record that a stub does not hold, in the order of the
        // text.
        let mut seen = HashSet::new();
        let mut servers: Vec<StubServer> = Vec::new();
        let mut addresses: Vec<(usize, &Record<'static>)> = Vec::new();
        for &(line, held) in &entries {
            let record = match held {
                Held::Aname(aname) => {
                    return Err(StubError::Aname {
                        line,
                        name: aname.owner.clone(),
                    });
                }
                Held::Off(record) => {
                    return Err(StubError::Off {
                        line,
                        name: record.name.clone(),
                        rtype: record.record_type(),
                    });
                }
                Held::Record(record) => record,
            };
            if !seen.insert(record_key(record)) {
                return Err(StubError::Duplicate {
                    line,
                    name: record.name.clone(),
                    rtype: record.record_type(),
                    data: record.rdata.to_string(),
                });
            }
            match &record.rdata {
                RData::Ns(server) if record.name == apex => {
                    if under_localhost(server) {
                        return Err(StubError::LocalServer {
                            line,
                            server: server.clone(),
                        });
                    }
                    if servers.len() == MAX_STUB_SERVERS {
                        return Err(StubError::TooManyServers { line, apex });
                    }
                    servers.push(StubServer {
                        name: server.clone(),
                        addresses: Vec::new(),
                    });
                }
                RData::A(_) | RData::Aaaa(_) => addresses.push((line, record)),
                _ => {
                    return Err(StubError::Other {
                        line,
                        name: record.name.clone(),
                        rtype: record.record_type(),
                    });
                }
            }
        }
        if servers.is_empty() {
            return Err(StubError::NoServers { apex });
        }

        // Each address to the servers of its name.
        for (line, record) in addresses {
            let address = match &record.rdata {
                RData::A(address) => IpAddr::V4(*address),
                RData::Aaaa(address) => IpAddr::V6(*address),
                _ => continue,
            };
            // The walk drops such an address, so a stub of such servers alone would ask nobody.
            // The rule is the one of the walk. Review found such a stub read and then never asked.
            if !dns_proto::ip_net::sendable(address) {
                return Err(StubError::Unsendable {
                    line,
                    server: record.name.clone(),
                    address,
                });
            }
            let owner = key_of(&record.name);
            let mut named = servers
                .iter_mut()
                .filter(|server| key_of(&server.name) == owner)
                .peekable();
            if named.peek().is_none() {
                return Err(StubError::AddressOfNoServer {
                    line,
                    apex,
                    name: record.name.clone(),
                });
            }
            for server in named {
                if server.addresses.len() == MAX_STUB_ADDRESSES {
                    return Err(StubError::TooManyAddresses {
                        line,
                        server: server.name.clone(),
                    });
                }
                server.addresses.push(address);
            }
        }

        // A server inside the zone is reached by its address alone: the name resolves through
        // the stub that it serves.
        let unreachable =
            |server: &StubServer| server.addresses.is_empty() && server.name.is_subdomain_of(&apex);
        if servers.iter().all(unreachable) {
            return Err(StubError::Unreachable { apex });
        }
        let crlf = file
            .crlf_escapes
            .iter()
            .map(|escapes| StubWarning::EscapedCrlf {
                apex: apex.clone(),
                file: named.to_owned(),
                line: escapes.line,
                lines: escapes.lines,
            });
        let dangling = file
            .dangling
            .iter()
            .map(|&(_, line)| StubWarning::DanglingEscape {
                apex: apex.clone(),
                file: named.to_owned(),
                line,
            });
        let warnings = servers
            .iter()
            .filter(|server| unreachable(server))
            .map(|server| StubWarning::Unreachable {
                apex: apex.clone(),
                server: server.name.clone(),
            })
            .chain(crlf)
            .chain(dangling)
            .collect();
        Ok(Self {
            apex,
            servers,
            warnings,
        })
    }

    /// The apex of the stub.
    pub fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    /// The servers of the stub, in the order of its NS records.
    pub fn servers(&self) -> &[StubServer] {
        &self.servers
    }

    /// The parts of the stub that the walk can never use.
    pub fn warnings(&self) -> &[StubWarning] {
        &self.warnings
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).expect("a name this test wrote")
    }

    /// The stub `corp.example` of `text` after a `$TTL` line, so the first line of `text` is line 2.
    fn stub(text: &str) -> Result<StubServers, StubError> {
        StubServers::read(&name("corp.example"), &format!("$TTL 300\n{text}\n"))
    }

    fn address(text: &str) -> IpAddr {
        text.parse().expect("an address this test wrote")
    }

    /// The NS set of the apex names the servers in the order of the file, each inside the zone
    /// with its A and AAAA records, and one outside the zone with none. The lifetimes read as in
    /// any master file.
    #[test]
    fn a_static_stub_reads_its_servers_and_their_addresses() {
        let read = stub(
            "@ IN NS dc1\n@ 60 IN NS dc2.corp.example.\n@ IN NS ns.elsewhere.example.\n\
             dc1 IN A 10.0.0.53\ndc1 IN AAAA 2001:db8::53\nDC2 IN A 10.0.0.54\n",
        )
        .expect("a static stub");
        assert_eq!(read.apex(), &name("corp.example"));
        let servers: Vec<(Name<'static>, Vec<IpAddr>)> = read
            .servers()
            .iter()
            .map(|server| (server.name().clone(), server.addresses().to_vec()))
            .collect();
        assert_eq!(
            servers,
            [
                (
                    name("dc1.corp.example"),
                    vec![address("10.0.0.53"), address("2001:db8::53")]
                ),
                (name("dc2.corp.example"), vec![address("10.0.0.54")]),
                (name("ns.elsewhere.example"), vec![]),
            ]
        );
        assert!(read.warnings().is_empty());
    }

    /// One server outside the zone is enough, and each further server inside it with no address
    /// is a warning rather than a refusal.
    #[test]
    fn a_server_inside_the_zone_without_an_address_is_a_warning() {
        let outside = stub("@ IN NS ns.elsewhere.example.").expect("a server outside");
        assert!(outside.servers()[0].addresses().is_empty());
        let read = stub("@ IN NS dc1\n@ IN NS dc2\ndc1 IN A 10.0.0.53").expect("one reachable");
        assert_eq!(
            read.warnings(),
            [StubWarning::Unreachable {
                apex: name("corp.example"),
                server: name("dc2.corp.example"),
            }]
        );
        let refused = stub("@ IN NS dc1\n@ IN NS dc2").expect_err("nobody to ask");
        assert!(
            matches!(refused, StubError::Unreachable { .. }),
            "{refused}"
        );
        assert_eq!(refused.line(), None, "about the file as a whole");
    }

    /// The `records.zone` of a static stub with a backslash right before a CRLF line end reads as
    /// before, with the CR in the name of the server, and a warning that names the line and the
    /// file (ADR-174). The same text with `\013` for the CR gives no warning and the same server.
    #[test]
    fn a_backslash_before_a_crlf_line_end_of_a_static_stub_is_a_warning() {
        let text = "$TTL 300\r\n@ IN NS ns\\\r\nns\\013 IN A 10.0.0.53\r\n";
        let read = StubServers::read(&name("corp.example"), text).expect("it loads");
        assert_eq!(
            read.warnings(),
            [StubWarning::EscapedCrlf {
                apex: name("corp.example"),
                file: String::from("records.zone"),
                line: 2,
                lines: 1,
            }]
        );
        assert_eq!(
            read.warnings()[0].to_string(),
            "the stub corp.example. has a backslash right before a CRLF line end on line 2 of its \
             records.zone, so the server keeps the CR in the word. Remove the backslash if it was \
             not meant, or write \\013 for a CR. A new text of the file that keeps it is refused"
        );
        let mended = StubServers::read(
            &name("corp.example"),
            "$TTL 300\r\n@ IN NS ns\\013\r\nns\\013 IN A 10.0.0.53\r\n",
        )
        .expect("it loads");
        assert!(mended.warnings().is_empty(), "{:?}", mended.warnings());
        assert_eq!(read.servers(), mended.servers());
        assert_eq!(read.servers()[0].addresses(), [address("10.0.0.53")]);
        // Two such lines are one warning, with the first line and the count (review REC-004).
        let two = "$TTL 300\r\n@ IN NS ns\\\r\n@ IN NS ns2\\\r\nns\\013 IN A 10.0.0.53\r\n\
                   ns2\\013 IN A 10.0.0.54\r\n";
        let read = StubServers::read(&name("corp.example"), two).expect("it loads");
        assert_eq!(
            read.warnings(),
            [StubWarning::EscapedCrlf {
                apex: name("corp.example"),
                file: String::from("records.zone"),
                line: 2,
                lines: 2,
            }]
        );
    }

    /// The `records.zone` of a static stub that ends in a backslash that escapes nothing reads as
    /// before, with a warning that names the line (ADR-173). The same text with a line end at the
    /// end gives no warning.
    #[test]
    fn a_backslash_at_the_end_of_a_static_stub_is_a_warning() {
        let text = "$TTL 300\n@ IN NS ns.elsewhere.example.\\";
        let read = StubServers::read(&name("corp.example"), text).expect("it loads");
        assert_eq!(
            read.warnings(),
            [StubWarning::DanglingEscape {
                apex: name("corp.example"),
                file: String::from("records.zone"),
                line: 2,
            }]
        );
        assert_eq!(
            read.warnings()[0].to_string(),
            "the stub corp.example. ends its records.zone on line 2 in a backslash that escapes \
             nothing, so the server drops it. Remove it if it was not meant, or write \"\" for an \
             empty word or \\\\ for a backslash. A new text of the file that keeps it is refused"
        );
        assert_eq!(read.servers()[0].name(), &name("ns.elsewhere.example"));
        let read = stub("@ IN NS ns.elsewhere.example.").expect("it loads");
        assert!(read.warnings().is_empty(), "{:?}", read.warnings());
    }

    /// An address that the walk never asks is refused at its line, by the rule of the walk: this
    /// machine, no address, link-local and multicast, in both families. A private address is a
    /// server on the network of the operator, and reads (ST1-002).
    #[test]
    fn an_address_that_the_walk_never_asks_is_refused() {
        for bad in [
            "127.0.0.1",
            "0.0.0.0",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
        ] {
            let rtype = if bad.contains(':') { "AAAA" } else { "A" };
            let refused = stub(&format!(
                "@ IN NS dc1\ndc1 IN A 10.0.0.53\ndc1 IN {rtype} {bad}"
            ))
            .expect_err(bad);
            assert_eq!(
                refused,
                StubError::Unsendable {
                    line: 4,
                    server: name("dc1.corp.example"),
                    address: address(bad),
                },
                "{bad}"
            );
            assert!(
                refused.to_string().contains("sends no query there"),
                "{refused}"
            );
        }
        for good in ["10.0.0.53", "192.168.1.5", "fd00::53"] {
            let rtype = if good.contains(':') { "AAAA" } else { "A" };
            stub(&format!("@ IN NS dc1\ndc1 IN {rtype} {good}")).expect(good);
        }
    }

    /// Everything but the NS set of the apex and the addresses of its servers is refused, each at
    /// the line where its record starts: a SOA, another type, an NS below the apex, an address that
    /// no NS names, an ANAME, a record turned off, an include, a record twice, a server under
    /// `localhost`, and a line that does not read.
    #[test]
    fn a_static_stub_holds_its_servers_alone() {
        // Lines 2 and 3, so the line after them is line 4.
        let servers = "@ IN NS dc1\ndc1 IN A 10.0.0.53\n";
        let refused = |extra: &str| stub(&format!("{servers}{extra}")).expect_err(extra);
        for (extra, rtype) in [
            ("@ IN SOA dc1 admin 1 3600 600 604800 300", RecordType::SOA),
            ("dc1 IN TXT \"x\"", RecordType::TXT),
            ("sub IN NS dc1", RecordType::NS),
            ("www IN CNAME dc1", RecordType::CNAME),
        ] {
            let error = refused(extra);
            assert!(
                matches!(&error, StubError::Other { line: 4, rtype: found, .. } if *found == rtype),
                "{extra}: {error}"
            );
        }
        let cases = [
            ("dc3 IN A 10.0.0.55", "AddressOfNoServer"),
            ("www IN ANAME lb.example.net.", "Aname"),
            (";off dc1 IN A 10.0.0.99", "Off"),
            ("$INCLUDE more.zone", "Include"),
            ("$INCLUDE records.zone", "Include"),
            ("DC1 60 IN A 10.0.0.53", "Duplicate"),
            ("@ IN NS ns.localhost.", "LocalServer"),
            ("dc1 IN A 300.0.0.1", "Line"),
        ];
        for (extra, variant) in cases {
            let error = refused(extra);
            assert_eq!(error.line(), Some(4), "{extra}: {error}");
            assert!(
                format!("{error:?}").starts_with(variant),
                "{extra}: {error:?}"
            );
            assert!(error.to_string().starts_with("line 4: "), "{error}");
        }
        // A record that starts with `(` on the line before its owner has the line of the `(`. A
        // line that does not read has the line where the reader failed, the line of the owner.
        let error = refused("(\nwww IN TXT x )");
        assert_eq!(error.line(), Some(4), "{error}");
        let error = refused("(\nwww IN A 300.0.0.1 )");
        assert!(matches!(error, StubError::Line { line: 5, .. }), "{error}");
        let refused = stub("").expect_err("no NS set");
        assert!(matches!(refused, StubError::NoServers { .. }), "{refused}");
        assert_eq!(refused.line(), None, "about the file as a whole");
    }

    /// A `;refreshed=` mark on any record of a stub is refused at the line of that record,
    /// because a stub is no primary and its records never age (ADR-156). A comment that is no mark
    /// reads.
    #[test]
    fn a_mark_in_a_stub_is_refused() {
        let mark = ";refreshed=2026-10-21T12:00:00Z";
        for (text, line) in [
            (format!("@ IN NS dc1 {mark}\ndc1 IN A 10.0.0.53"), 2),
            (format!("@ IN NS dc1\ndc1 IN A 10.0.0.53 {mark}"), 3),
            (
                format!("@ IN NS dc1\n  IN NS dc2\ndc1 IN A 10.0.0.53\ndc2 IN A 10.0.0.54 {mark}"),
                5,
            ),
        ] {
            let error = stub(&text).expect_err(&text);
            assert_eq!(error, StubError::Refreshed { line: Some(line) }, "{text}");
            assert_eq!(error.line(), Some(line));
            assert!(error.to_string().contains("never age"), "{error}");
        }
        assert!(stub("@ IN NS dc1\ndc1 IN A 10.0.0.53 ; refreshed=2026").is_ok());
        // A place that names no entry of a record is refused all the same, with no line.
        let time = crate::Refreshed::new(1).unwrap();
        let record = Record::new(
            name("dc1.corp.example"),
            dns_proto::Class::IN,
            dns_proto::Ttl::new(300).unwrap(),
            RData::A(std::net::Ipv4Addr::new(10, 0, 0, 53)),
        );
        let held = Held::Record(record);
        let entries = [(3, &held)];
        assert_eq!(
            refreshed(&[(1, time)], &entries),
            Some(StubError::Refreshed { line: None })
        );
        assert_eq!(
            refreshed(&[(0, time)], &entries),
            Some(StubError::Refreshed { line: Some(3) })
        );
        assert_eq!(refreshed(&[], &entries), None);
        let none = StubError::Refreshed { line: None };
        assert_eq!(none.line(), None);
        assert!(!none.to_string().starts_with("line "), "{none}");
    }

    /// A record outside the zone is refused at its line, through a whole name or through
    /// `$ORIGIN`, whatever it is, and before the rules of a stub. The reader leaves the rule to the
    /// compile of a zone, which a stub never runs. Review found the address read.
    #[test]
    fn a_record_outside_the_zone_is_refused() {
        for text in [
            "@ IN NS ns.elsewhere.example.\nns.elsewhere.example. IN A 192.0.2.1",
            "@ IN NS ns.elsewhere.example.\n$ORIGIN elsewhere.example.\nns IN A 192.0.2.1",
            "@ IN NS ns.elsewhere.example.\nns.localhost. IN A 127.0.0.1",
            "@ IN NS dc1\ndc1 IN A 10.0.0.53\nexample. IN TXT x",
        ] {
            let error = stub(text).expect_err(text);
            assert!(
                matches!(error, StubError::Outside { .. }),
                "{text}: {error}"
            );
            let line = 2 + text.lines().count() - 1;
            assert_eq!(error.line(), Some(line), "{text}: {error}");
            assert!(!error.to_string().contains("NS record"), "{error}");
        }
    }

    /// Every file of a set of lines, against a model of the rules that shares no code with the
    /// reader: the file reads exactly where the model says, and a stub that reads holds the
    /// servers of the model, with a warning for each server that nothing reaches.
    #[test]
    fn each_file_of_a_set_of_lines_reads_as_the_rules_say() {
        let lines = [
            "@ IN NS dc1",
            "@ IN NS dc2",
            "@ IN NS ns.elsewhere.example.",
            "dc1 IN A 10.0.0.1",
            "dc1 IN AAAA 2001:db8::1",
            "dc2 IN A 10.0.0.2",
            "www IN A 10.0.0.9",
            "sub IN NS dc1",
            "DC1 IN A 10.0.0.1",
            "@ IN TXT x",
            "ns.elsewhere.example. IN A 192.0.2.1",
        ];
        for subset in 0u32..1 << lines.len() {
            let has = |at: usize| subset & (1 << at) != 0;
            let text: Vec<&str> = (0..lines.len())
                .filter(|at| has(*at))
                .map(|at| lines[at])
                .collect();
            let read = stub(&text.join("\n"));
            let dc1 = has(3) || has(4) || has(8);
            let reads = !has(6)
                && !has(7)
                && !has(9)
                && !has(10)
                && !(has(3) && has(8))
                && (has(0) || has(1) || has(2))
                && (!dc1 || has(0))
                && (!has(5) || has(1))
                && (has(2) || (has(0) && dc1) || (has(1) && has(5)));
            assert_eq!(read.is_ok(), reads, "{text:?}: {read:?}");
            if has(10) {
                assert!(
                    matches!(read, Err(StubError::Outside { .. })),
                    "the owner outside comes first: {text:?}: {read:?}"
                );
            }
            let Ok(read) = read else { continue };
            let expected: Vec<String> = [
                (0, "dc1.corp.example."),
                (1, "dc2.corp.example."),
                (2, "ns.elsewhere.example."),
            ]
            .into_iter()
            .filter(|(at, _)| has(*at))
            .map(|(_, server)| String::from(server))
            .collect();
            let names: Vec<String> = read
                .servers()
                .iter()
                .map(|server| server.name().to_string())
                .collect();
            assert_eq!(names, expected, "{text:?}");
            let silent = usize::from(has(0) && !dc1) + usize::from(has(1) && !has(5));
            assert_eq!(read.warnings().len(), silent, "{text:?}");
        }
    }

    /// Eight servers of eight distinct addresses each are the limits, and every count holds. A
    /// ninth NS record and a ninth address of one server are each refused at their line.
    #[test]
    fn a_static_stub_names_eight_servers_of_eight_addresses() {
        // Eight, as the design says, written here rather than taken from the constants, so a
        // change of a limit fails this test.
        assert_eq!((MAX_STUB_SERVERS, MAX_STUB_ADDRESSES), (8, 8));
        let mut text = String::new();
        for at in 0..8 {
            text.push_str(&format!("@ IN NS ns{at}\n"));
        }
        for server in 0..8 {
            for at in 0..8 {
                text.push_str(&format!("ns{server} IN A 10.0.{server}.{at}\n"));
            }
        }
        let read = stub(&text).expect("the limits themselves");
        assert_eq!(read.servers().len(), 8);
        for (at, server) in read.servers().iter().enumerate() {
            let expected: Vec<IpAddr> = (0..8)
                .map(|last| address(&format!("10.0.{at}.{last}")))
                .collect();
            assert_eq!(server.addresses(), expected, "{}", server.name());
        }
        assert!(read.warnings().is_empty());

        // The `$TTL` line, 8 NS records and 64 addresses, so the ninth server or address is next.
        let next = 2 + 8 + 64;
        let refused = stub(&format!("{text}@ IN NS one.more.example.")).expect_err("a server");
        assert!(
            matches!(refused, StubError::TooManyServers { .. }),
            "{refused}"
        );
        assert_eq!(refused.line(), Some(next), "{refused}");
        let refused = stub(&format!("{text}ns3 IN AAAA 2001:db8::1")).expect_err("an address");
        assert!(
            matches!(&refused, StubError::TooManyAddresses { server, .. } if *server == name("ns3.corp.example")),
            "{refused}"
        );
        assert_eq!(refused.line(), Some(next), "{refused}");
    }
}
