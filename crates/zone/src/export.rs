//! A zone written back as a master file (`09-authoritative-zones/04-zone-files.md`).
//!
//! The text is the one BIND and Knot read: `$ORIGIN` the apex, `$TTL` the most common lifetime, the
//! SOA in parentheses with one field to a line, the NS set of the apex, and then every name in the
//! canonical order of RFC 4034 section 6.1 with its records grouped by type. The reader of this
//! crate reads it back into the same zone. ANAME is the exception for other servers: it has no
//! type number, and only this server reads its lines (ADR-068).
//!
//! This writes a whole zone from its records. It keeps no comment and no layout of the file it was
//! read from. A record turned off goes out as its `;off` line (ADR-069), which another server reads
//! as a comment.

use core::fmt;

use dns_proto::{Name, RData, Record, RecordType, Soa, Ttl};

use crate::Zone;

impl Zone {
    /// The zone as master file text, which reads back into the same zone where it fits the bounds
    /// of the reader.
    ///
    /// The text can be larger than the files the zone was read from: the names inside the data are
    /// absolute, the columns are padded, and the generic form writes two digits for each byte. So
    /// the export of a zone near [`crate::MAX_TEXT_BYTES`] can pass that bound, and the import of
    /// one file of it can pass the bound of one file that `config` sets.
    ///
    /// The text holds the ANAME lines of the zone, which another server refuses. A caller that
    /// hands the text on says so, from [`Zone::anames`].
    ///
    /// Each record turned off is an `;off` line after the records of its owner and type, with its
    /// data on that one line. Every line names its owner, so the rule of the reader
    /// that the line after an `;off` line names its owner holds. `$TTL` counts the served records
    /// alone.
    ///
    /// Each owner is written relative to the apex. The names inside the data are absolute, as the
    /// `Display` of `RData` writes them, so every reader reads them the same way. A lifetime is
    /// written only where it differs from `$TTL`. A type outside the text list of the reader is
    /// written in the generic form of RFC 3597 section 5, its bytes in hex: the reader refuses the
    /// text form of such a type, also where `dns-proto` decodes it, as MB or AFSDB.
    pub fn export(&self) -> String {
        Export::of(self).to_string()
    }
}

impl Zone {
    /// `record` as one line of a master file with its owner absolute: the owner, the lifetime,
    /// the class, the type and the data. The data is in the text form where the reader of a zone
    /// file takes it, and in the generic form of RFC 3597 section 5 otherwise, as the export
    /// writes it. So the line reads back into the same record.
    pub fn master_line(record: &Record<'_>) -> String {
        let mut out = format!(
            "{} {} {} {} ",
            record.name,
            record.ttl.seconds(),
            record.class,
            record.record_type()
        );
        // Writing to a `String` does not fail.
        let _ = write_data(&mut out, record);
        out
    }
}

/// One line of the export before it is laid out: an owner and the rest of its record.
struct Line<'z> {
    /// Whether the line is the record of an `;off` line.
    off: bool,
    owner: &'z Name<'static>,
    ttl: Ttl,
    /// The type word: the mnemonic of the type, `TYPE` and its number, or `ANAME`.
    rtype: String,
    data: Data<'z>,
}

/// What a line holds after its type.
enum Data<'z> {
    Record(&'z Record<'static>),
    Aname(&'z Name<'static>),
}

impl Line<'_> {
    /// Where the line sorts among the lines of its owner: the SOA first, then NS, then every other
    /// type by its number, and ANAME last, because it has no number.
    fn rank(&self) -> u32 {
        match &self.data {
            Data::Record(record) => match record.record_type() {
                RecordType::SOA => 0,
                RecordType::NS => 1,
                other => 2 + u32::from(other.value()),
            },
            Data::Aname(_) => u32::MAX,
        }
    }
}

/// The lines of one zone, in the order they are written, and what lays them out.
struct Export<'z> {
    apex: &'z Name<'static>,
    lines: Vec<Line<'z>>,
    /// The lifetime that `$TTL` gives.
    every_ttl: Ttl,
}

impl<'z> Export<'z> {
    fn of(zone: &'z Zone) -> Self {
        let mut lines: Vec<Line<'z>> = zone
            .holds()
            .map(|record| Line {
                off: false,
                owner: &record.name,
                ttl: record.ttl,
                rtype: record.record_type().to_string(),
                data: Data::Record(record),
            })
            .collect();
        for owner in zone.anames.values() {
            lines.extend(owner.targets().iter().map(|target| Line {
                off: false,
                owner: owner.name(),
                ttl: owner.ttl(),
                rtype: String::from("ANAME"),
                data: Data::Aname(target),
            }));
        }
        // `$TTL` before the records turned off join, so turning one off leaves it as it was.
        let every_ttl = most_common(lines.iter().map(|line| line.ttl));
        lines.extend(zone.turned_off().iter().map(|record| Line {
            off: true,
            owner: &record.name,
            ttl: record.ttl,
            rtype: record.record_type().to_string(),
            data: Data::Record(record),
        }));
        // Stable, so the records of one owner and one type keep the order the zone holds them in.
        // The apex sorts first, because every other name of the zone is below it. A record turned
        // off follows the served records of its owner and type.
        lines.sort_by(|left, right| {
            left.owner
                .canonical_cmp(right.owner)
                .then(left.rank().cmp(&right.rank()))
                .then(left.off.cmp(&right.off))
        });
        Self {
            apex: &zone.apex,
            every_ttl,
            lines,
        }
    }
}

/// The lifetime that the most lines carry, and the smaller one of a tie, so one zone always gives
/// one `$TTL`.
fn most_common(ttls: impl Iterator<Item = Ttl>) -> Ttl {
    let mut counts: std::collections::BTreeMap<u32, usize> = std::collections::BTreeMap::new();
    for ttl in ttls {
        *counts.entry(ttl.seconds()).or_default() += 1;
    }
    // `max_by_key` keeps the last of equal counts, so the map is walked from the largest lifetime
    // down and the smallest of a tie wins.
    counts
        .into_iter()
        .rev()
        .max_by_key(|(_, count)| *count)
        .and_then(|(seconds, _)| Ttl::new(seconds))
        .unwrap_or(Ttl::ZERO)
}

/// How wide the owner column is at most. A longer owner pushes its own line out, and the column
/// stays where the short owners need it.
const OWNER_WIDTH: usize = 32;

impl fmt::Display for Export<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(out, "$ORIGIN {}", self.apex)?;
        writeln!(out, "$TTL {}", self.every_ttl.seconds())?;

        let owners = self
            .lines
            .iter()
            .map(|line| {
                let mut owner = String::new();
                relative(&mut owner, line.owner, self.apex).map(|()| owner)
            })
            .collect::<Result<Vec<String>, fmt::Error>>()?;
        let lifetime = |line: &Line<'_>| match line.ttl == self.every_ttl {
            true => String::new(),
            false => line.ttl.seconds().to_string(),
        };
        let owner_width = owners
            .iter()
            .map(String::len)
            .max()
            .unwrap_or(1)
            .min(OWNER_WIDTH);
        let ttl_width = self
            .lines
            .iter()
            .map(|line| lifetime(line).len())
            .max()
            .unwrap_or(0);
        let type_width = self
            .lines
            .iter()
            .map(|line| line.rtype.len())
            .max()
            .unwrap_or(1);

        for (line, owner) in self.lines.iter().zip(&owners) {
            if line.off {
                // The mark, then the record on this one line (ADR-069). The reader reads the rest
                // of the line alone, so the data opens no parentheses here.
                write!(out, ";off {owner} ")?;
                let ttl = lifetime(line);
                if !ttl.is_empty() {
                    write!(out, "{ttl} ")?;
                }
                write!(out, "IN {} ", line.rtype)?;
                if let Data::Record(record) = &line.data {
                    write_data(out, record)?;
                }
                writeln!(out)?;
                continue;
            }
            write!(out, "{owner:<owner_width$} ")?;
            if ttl_width > 0 {
                write!(out, "{:<ttl_width$} ", lifetime(line))?;
            }
            write!(out, "IN {:<type_width$} ", line.rtype)?;
            // Where the data starts, for the numbers of a SOA below it.
            let column = owner_width + 1 + ttl_width + usize::from(ttl_width > 0) + 4 + type_width;
            match &line.data {
                Data::Record(record) => match &record.rdata {
                    RData::Soa(soa) => write_soa(out, soa, column)?,
                    rdata if crate::master::HELD.contains(&record.record_type()) => {
                        writeln!(out, "{rdata}")?;
                    }
                    rdata => {
                        write_generic(out, rdata)?;
                        writeln!(out)?;
                    }
                },
                Data::Aname(target) => writeln!(out, "{target}")?,
            }
        }
        Ok(())
    }
}

/// The SOA after its type: the two names, then each number on a line of its own with its name in
/// a comment, inside parentheses. `indent` is the column the data starts in.
fn write_soa(out: &mut fmt::Formatter<'_>, soa: &Soa<'_>, indent: usize) -> fmt::Result {
    writeln!(out, "{} {} (", soa.mname, soa.rname)?;
    let fields = [
        (soa.serial, "serial"),
        (soa.refresh, "refresh"),
        (soa.retry, "retry"),
        (soa.expire, "expire"),
        (soa.minimum, "minimum"),
    ];
    for (value, name) in fields {
        writeln!(out, "{:indent$}{value:<10} ; {name}", "")?;
    }
    writeln!(out, "{:indent$})", "")
}

/// The data of `record` as the export writes it on one line: the text form of a type in the text
/// list of the reader, and the generic form of every other type. A SOA comes out on one line here.
pub(crate) fn write_data(out: &mut impl fmt::Write, record: &Record<'_>) -> fmt::Result {
    match crate::master::HELD.contains(&record.record_type()) {
        true => write!(out, "{}", record.rdata),
        false => write_generic(out, &record.rdata),
    }
}

/// The generic form of RFC 3597 section 5: `\#`, the length of the data, and its bytes in hex, with
/// every name inside written in full and in the case it has.
fn write_generic(out: &mut impl fmt::Write, rdata: &RData<'_>) -> fmt::Result {
    let mut wire = Vec::new();
    rdata.write(&mut wire);
    write!(out, "\\# {}", wire.len())?;
    if !wire.is_empty() {
        out.write_str(" ")?;
        for byte in &wire {
            write!(out, "{byte:02X}")?;
        }
    }
    Ok(())
}

/// `owner` as the reader reads it against `$ORIGIN` the apex: `@` for the apex, the labels above the
/// apex for a name below it, and the whole name otherwise. Each label is escaped as the `Display`
/// of a name escapes it, so a label that holds a dot, a space or an `@` reads back as itself.
///
/// The labels of the apex in the owner must match the apex byte for byte, case included. A
/// relative owner reads back with the case of `$ORIGIN`, so `www.example.com.` under the apex
/// `Example.COM.` is written whole. Review found the case of such an owner lost.
pub(crate) fn relative(out: &mut String, owner: &Name<'_>, apex: &Name<'_>) -> fmt::Result {
    if owner.eq_exact(apex) {
        out.push('@');
        return Ok(());
    }
    let (mine, theirs) = (owner.label_count(), apex.label_count());
    let below = mine > theirs
        && owner
            .labels()
            .skip(mine - theirs)
            .zip(apex.labels())
            .all(|(label, of_apex)| label == of_apex);
    if !below {
        return fmt::Write::write_fmt(out, format_args!("{owner}"));
    }
    let keep = mine - theirs;
    for (at, label) in owner.labels().take(keep).enumerate() {
        if at > 0 {
            out.push('.');
        }
        Name::fmt_label(out, label)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::ZoneId;

    /// A zone with every type of the text list, a type outside it that `dns-proto` decodes, a type
    /// it does not know, a cut with its DS and glue, a wildcard, a DNAME, ANAME records, labels that
    /// need escapes, a name in mixed case and a lifetime apart from the rest.
    const RICH: &str = r#"$TTL 300
@        IN SOA   ns admin ( 7 3600 600 604800 300 )
@        IN NS    ns
@        IN MX    10 mail
@     60 IN TXT   "v=spf1 -all" "say \"hi\"; \200"
@        IN CAA   0 issue "letsencrypt.org"
@        IN HTTPS 1 . alpn="h3,h2" ipv4hint=192.0.2.1
@        IN ANAME lb.provider.net.
@        IN ANAME lb2.provider.net.
ns       IN A     192.168.1.1
ns       IN AAAA  2001:db8::1
mail     IN A     192.168.1.2
nas      IN A     192.168.1.10
files    IN CNAME nas
_sip._udp IN SRV  0 5 5060 sip
sip      IN A     192.168.1.5
host     IN HINFO "ARM" "Linux"
host     IN RP    admin.home.arpa. info.home.arpa.
host     IN SSHFP 4 2 9D3E11F6A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293AB2E1
_443._tcp IN TLSA 3 1 1 2BB183AF0718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F904A3C
nap      IN NAPTR 100 10 "S" "SIP+D2U" "" _sip._udp.home.arpa.
nets     IN APL   1:192.168.0.0/16 !1:192.168.1.0/24
svc      IN SVCB  1 svc.example.com. alpn=h2 port=8443
ftp      IN URI   10 1 "ftp://ftp1.example.com/public"
dh       IN DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=
10.1     IN PTR   nas
*.iot    IN A     192.168.2.99
old      IN DNAME example.net.
lab      IN NS    ns.lab
lab      IN NS    ns.elsewhere.example.
lab      IN DS    12345 13 2 3E8A8FB6A1E2D9F8C9A0B1C2D3E4F5061728394A5B6C7D8E9F00112233445566
ns.lab   IN A     192.168.5.2
mb       IN MB    \# 3 016100
unknown  IN TYPE65000 \# 3 ABCDEF
a\.b     IN A     192.168.1.30
\@at     IN A     192.168.1.31
sp\032ace IN A    192.168.1.32
MiXeD    IN A     192.168.1.33
"#;

    fn zone(apex: &str, text: &str) -> Zone {
        let apex = Name::from_text(apex).expect("an apex");
        Zone::read(ZoneId::new("home-arpa").unwrap(), apex, text)
            .unwrap_or_else(|error| panic!("{error}\n{text}"))
    }

    /// What a zone holds, as text that keeps the case of every name: each record with its bytes,
    /// and each ANAME set, sorted.
    fn content(zone: &Zone) -> (Vec<String>, Vec<String>) {
        let mut records: Vec<String> = zone
            .holds()
            .map(|record| {
                let mut wire = Vec::new();
                record.rdata.write(&mut wire);
                format!(
                    "{} {} {} {wire:02X?}",
                    record.name,
                    record.ttl.seconds(),
                    record.record_type()
                )
            })
            .collect();
        records.sort();
        let anames = zone
            .anames()
            .iter()
            .map(|owner| {
                let targets: Vec<String> =
                    owner.targets().iter().map(ToString::to_string).collect();
                format!("{} {} {targets:?}", owner.name(), owner.ttl().seconds())
            })
            .collect();
        (records, anames)
    }

    /// The export reads back into the same records, names in their case included, and a second
    /// export of what it read is the same text.
    #[test]
    fn an_export_reads_back_into_the_same_zone() {
        let first = zone("home.arpa", RICH);
        let text = first.export();
        let second = zone("home.arpa", &text);
        assert_eq!(content(&second), content(&first), "{text}");
        assert_eq!(second.export(), text);
        assert_eq!(
            content(&first).0.len(),
            RICH.lines().count() - 3,
            "every record line"
        );
    }

    /// The records of `zone` turned off, as [`content`] writes the served ones, sorted.
    fn turned_off(zone: &Zone) -> Vec<String> {
        let mut records: Vec<String> = zone
            .turned_off()
            .iter()
            .map(|record| {
                let mut wire = Vec::new();
                record.rdata.write(&mut wire);
                format!(
                    "{} {} {} {wire:02X?}",
                    record.name,
                    record.ttl.seconds(),
                    record.record_type()
                )
            })
            .collect();
        records.sort();
        records
    }

    /// Each record turned off goes out as an `;off` line after the served records of its owner
    /// and type, its data on the line, and the export reads back into the same records turned off
    /// (ADR-069). `$TTL` counts the served records alone.
    #[test]
    fn a_record_turned_off_goes_out_as_its_off_line() {
        let off = ";off @ 60 IN NS ns2\n\
                   ;off nas IN TXT \"a ; b\" \"(c)\"\n\
                   ;off nas IN A 192.168.1.11\n\
                   ;off gone 60 IN A 192.168.1.40\n\
                   ;off gone 60 IN AAAA 2001:db8::40\n\
                   ;off gone 60 IN MB \\# 3 016100\n\
                   ;off MiXeD IN TYPE65000 \\# 1 01\n";
        let first = zone("home.arpa", &format!("{RICH}{off}"));
        assert_eq!(first.turned_off().len(), 7);
        let text = first.export();
        let second = zone("home.arpa", &text);
        assert_eq!(content(&second), content(&first), "{text}");
        assert_eq!(turned_off(&second), turned_off(&first), "{text}");
        assert_eq!(second.export(), text);
        let few = zone(
            "home.arpa",
            "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n\
             ;off a 60 IN A 192.0.2.2\n;off b 60 IN A 192.0.2.3\n;off c 60 IN A 192.0.2.4\n\
             ;off d 60 IN A 192.0.2.5\n",
        );
        let few = few.export();
        assert_eq!(few.lines().nth(1), Some("$TTL 300"), "{few}");
        assert!(few.contains(";off a 60 IN A 192.0.2.2\n"), "{few}");

        let lines: Vec<&str> = text.lines().collect();
        let at = |wanted: &str| {
            lines
                .iter()
                .position(|line| line.starts_with(wanted))
                .unwrap_or_else(|| panic!("{wanted}\n{text}"))
        };
        assert!(lines.contains(&";off nas IN A 192.168.1.11"));
        assert!(lines.contains(&";off MiXeD IN TYPE65000 \\# 1 01"));
        let served_ns = lines
            .iter()
            .position(|line| line.starts_with('@') && line.contains(" NS "))
            .unwrap_or_else(|| panic!("the NS set of the apex\n{text}"));
        assert_eq!(
            at(";off @ 60 IN NS"),
            served_ns + 1,
            "after the NS set of the apex"
        );
        assert!(lines.contains(&";off gone 60 IN MB \\# 3 016100"));
        assert_eq!(
            at(";off nas IN A"),
            at("nas ") + 1,
            "after the A record of nas"
        );
        assert!(
            at(";off nas IN TXT") > at(";off nas IN A"),
            "in the order of the types"
        );
    }

    /// `$ORIGIN` and `$TTL` first, then the SOA with one number to a line, then the NS set of the
    /// apex, then every owner in the canonical order. A lifetime stands only where it differs.
    #[test]
    fn an_export_lays_out_the_zone() {
        let text = zone("home.arpa", RICH).export();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "$ORIGIN home.arpa.");
        assert_eq!(lines[1], "$TTL 300");
        let soa: Vec<&str> = lines[2].split_whitespace().collect();
        assert_eq!(
            soa,
            ["@", "IN", "SOA", "ns.home.arpa.", "admin.home.arpa.", "("]
        );
        let numbers: Vec<&str> = lines[3..8]
            .iter()
            .map(|line| line.split_whitespace().next().expect("a number"))
            .collect();
        assert_eq!(numbers, ["7", "3600", "600", "604800", "300"]);
        assert_eq!(lines[8].trim(), ")");
        let ns: Vec<&str> = lines[9].split_whitespace().collect();
        assert_eq!(ns, ["@", "IN", "NS", "ns.home.arpa."]);

        // Each owner in the order of its first line, read back as a name.
        let mut owners: Vec<Name<'static>> = Vec::new();
        for line in &lines[9..] {
            let owner = line.split_whitespace().next().expect("an owner");
            let name = match owner {
                "@" => Name::from_text("home.arpa").unwrap(),
                relative => Name::from_text(&format!("{relative}.home.arpa")).unwrap(),
            };
            if owners.last() != Some(&name) {
                owners.push(name);
            }
        }
        let mut sorted = owners.clone();
        sorted.sort_by(|left, right| left.canonical_cmp(right));
        assert_eq!(owners, sorted);
        assert_eq!(
            owners.len(),
            owners
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
        );

        let stated: Vec<&str> = lines[9..]
            .iter()
            .filter(|line| line.split_whitespace().nth(1) != Some("IN"))
            .copied()
            .collect();
        assert_eq!(stated.len(), 1, "{stated:?}");
        assert!(
            stated[0].contains("TXT") && stated[0].contains(" 60 "),
            "{stated:?}"
        );
    }

    /// A type outside the text list goes out in the generic form, so the reader takes it back, and
    /// an ANAME goes out as the line this server reads.
    #[test]
    fn a_type_outside_the_text_list_goes_out_generic() {
        let text = zone("home.arpa", RICH).export();
        let line = |owner: &str| {
            text.lines()
                .find(|line| line.split_whitespace().next() == Some(owner))
                .unwrap_or_else(|| panic!("no line of {owner} in\n{text}"))
                .split_whitespace()
                .collect::<Vec<&str>>()
        };
        assert_eq!(line("mb"), ["mb", "IN", "MB", "\\#", "3", "016100"]);
        assert_eq!(
            line("unknown"),
            ["unknown", "IN", "TYPE65000", "\\#", "3", "ABCDEF"]
        );
        let anames: Vec<&str> = text.lines().filter(|line| line.contains("ANAME")).collect();
        assert_eq!(anames.len(), 2, "{text}");
    }

    /// An owner whose labels of the apex differ in case from the apex is written whole, so it reads
    /// back in its own case. Relative to `$ORIGIN`, it took the case of the apex.
    #[test]
    fn an_owner_in_another_case_than_the_apex_keeps_it() {
        let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                    example.com. IN TXT \"the apex, in lower case\"\n\
                    www.example.com. IN A 192.0.2.1\nwww.Example.COM. IN AAAA 2001:db8::1\n";
        let first = zone("Example.COM", text);
        let exported = first.export();
        let second = zone("Example.COM", &exported);
        assert_eq!(content(&second), content(&first), "{exported}");
        assert!(exported.contains("\nexample.com. "), "{exported}");
        assert!(exported.contains("\nwww.example.com. "), "{exported}");
        assert!(exported.contains("\nwww "), "{exported}");
    }

    /// Of two lifetimes that as many records carry, `$TTL` takes the smaller.
    #[test]
    fn a_tie_of_lifetimes_gives_the_smaller() {
        let text = zone(
            "home.arpa",
            "@ 300 IN SOA ns admin 1 3600 600 604800 300\n@ 300 IN NS ns\nns 60 IN A 192.0.2.1\n\
             nas 60 IN A 192.0.2.2\n",
        )
        .export();
        assert!(text.contains("\n$TTL 60\n"), "{text}");
    }

    /// Every zone of the fixture that BIND serves in the differential test reads back from its
    /// export.
    #[test]
    fn every_zone_of_the_bind_fixture_reads_back() {
        let zones =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../differential/zones");
        let mut read = 0;
        for entry in std::fs::read_dir(&zones).expect("differential/zones is there") {
            let directory = entry.expect("an entry").path();
            let meta = std::fs::read_to_string(directory.join("zone.toml")).expect("zone.toml");
            let apex = meta
                .lines()
                .find_map(|line| line.strip_prefix("name = \"")?.strip_suffix('"'))
                .expect("a name line");
            let text = std::fs::read_to_string(directory.join("records.zone")).expect("records");
            let first = zone(apex, &text);
            let exported = first.export();
            let second = zone(apex, &exported);
            assert_eq!(content(&second), content(&first), "{exported}");
            assert_eq!(second.export(), exported);
            read += 1;
        }
        assert!(read > 0, "the fixture holds no zone");
    }
}
