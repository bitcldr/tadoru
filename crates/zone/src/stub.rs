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

/// The servers of a stub zone: the NS set of its apex, in the order of the file, each with the
/// addresses that the file gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubServers {
    apex: Name<'static>,
    servers: Vec<StubServer>,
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

/// Why a text is no static stub.
///
/// A detail enum beside the crate error, [`crate::ZoneError`], as [`crate::ReplayError`] is
/// (`06-rust-style.md`). Each refusal about one record names the line where the record starts. A
/// line that does not read, [`StubError::Line`], names the line where the reader failed instead,
/// which can be inside an entry that parentheses join.
/// [`StubError::NoServers`] is about the file as a whole, and names no line.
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
    /// No NS record at the apex.
    NoServers { apex: Name<'static> },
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
            | Self::Duplicate { line, .. } => Some(*line),
            Self::NoServers { .. } => None,
        }
    }

    /// The refusal without its line, for a caller that names the line apart, as `config` does.
    pub fn without_line(&self) -> String {
        const ALONE: &str = "a stub holds the NS set of its apex and the A and AAAA records of \
                             its servers alone";
        match self {
            Self::Line { problem, .. } => problem.to_string(),
            Self::Include { .. } => String::from(
                "a stub holds its servers in records.zone alone, so it reads no $INCLUDE. Write \
                 the records of that file here",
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
            Self::NoServers { apex } => format!(
                "the stub holds no NS record at {apex}, and its NS set names the servers it asks"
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

impl StubServers {
    /// The servers of the stub at `apex`, from the text of its `records.zone`.
    ///
    /// The text reads as any master file: its lines, its directives other than `$INCLUDE`, its
    /// lifetimes and its limits. Every record is inside the zone. The text holds the NS set of the
    /// apex, one record at least, and the A and AAAA records of the servers inside the zone. A
    /// server outside the zone has no address here, because a master file holds no name outside
    /// its zone, and no server is under `localhost`. The lifetimes are read and not kept, because
    /// a static stub never refreshes.
    pub fn read(apex: &Name<'_>, text: &str) -> Result<Self, StubError> {
        let apex = apex.clone().into_owned();
        let (_, document) = master::read_document(&Files::one(text), &apex).map_err(|in_file| {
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
                server.addresses.push(address);
            }
        }

        Ok(Self { apex, servers })
    }

    /// The apex of the stub.
    pub fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    /// The servers of the stub, in the order of its NS records.
    pub fn servers(&self) -> &[StubServer] {
        &self.servers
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
}
