//! A zone written back as a master file (`09-authoritative-zones/04-zone-files.md`).
//!
//! The text is the one BIND and Knot read: `$ORIGIN` the apex, `$TTL` the most common lifetime, the
//! SOA in parentheses with one field to a line, the NS set of the apex, and then every name in the
//! canonical order of RFC 4034 section 6.1 with its records grouped by type. The reader of this
//! crate reads it back into the same zone. ANAME is the exception for other servers: it has no
//! type number, and only this server reads its lines (ADR-068).
//!
//! This writes a whole zone from its records. It keeps no layout of the file it was read from, and
//! no comment but the comment of each record (ADR-334 point 1). A record turned off goes out as its
//! `;off` line (ADR-069), which another server reads as a comment. A served record with a time ends
//! its line with its `;refreshed=` mark (ADR-156 point 5), which another server reads as a comment
//! too. A record with an expiry time, served or off, has its `;expires=` mark after that (ADR-334
//! point 1), and the comment of a record follows its marks.

use core::fmt;
use std::borrow::Cow;

use dns_proto::{Name, RData, Record, RecordType, Soa, Ttl};

use crate::{Expiry, Refreshed, Zone};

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
    /// `Display` of `RData` writes them, so every reader reads them the same way. A served record
    /// with a time ends its line with ` ;refreshed=<time>`, its own time by its line
    /// ([`Zone::time_of`]), so the text reads back with every time of the zone. An `;off` line, the
    /// SOA and an ANAME line have no time and no mark.
    ///
    /// A record with an expiry time, served or turned off, ends its line with
    /// ` ;expires=<time>`, after its `;refreshed=` mark where it has one ([`Zone::expiry_of`]).
    /// Only a zone with `record_expiry` reads the mark back (ADR-334 point 2).
    ///
    /// The comment of a record ends the line where the record ends: after its marks, or as
    /// `; <comment>` where the line has no mark, on an `;off` line too, and after the `)` of the
    /// SOA ([`Zone::comment_as_written`]). On a line with a mark, a comment with a word that starts
    /// `;refreshed=` would read as a second mark, so that word goes out as `; refreshed=`, which
    /// reads back as text of the same comment of the record (decision 269). In a zone with
    /// `record_expiry`, so does a word that starts `;expires=`. A zone with no comment exports as
    /// before, octet for octet. A lifetime is
    /// written only where it differs from `$TTL`. A type outside the text list of the reader is
    /// written in the generic form of RFC 3597 section 5, its bytes in hex: the reader refuses the
    /// text form of such a type, also where `dns-proto` decodes it, as MB or AFSDB.
    pub fn export(&self) -> String {
        Export::of(self).to_string()
    }
}

impl Zone {
    /// An upper bound of the octets of [`Zone::export`], which adds up record by record (ADR-094).
    ///
    /// The export itself does not add up: `$TTL` and the widths of its columns follow the whole
    /// zone. This bound takes each line at the widest that the export lays it out: the master line
    /// of the record with its mark where it has a time ([`Zone::record_text_bound`]), the lines of
    /// `$ORIGIN` and `$TTL`, and each ANAME target. So the bound of a zone after a change is the
    /// bound before with the records of the change taken away and added
    /// ([`crate::Change::text_bound_after`]), and no update counts the records of its zone one by
    /// one. A record turned off has no time (ADR-156 point 1), so its line has no mark. The
    /// comment of each record counts its octets and 3 more (ADR-334 point 5).
    pub fn text_bound(&self) -> u64 {
        let served = self
            .holds()
            .map(|record| Self::record_text_bound(record, self.time_of(record)));
        let off = self
            .turned_off()
            .iter()
            .map(|record| Self::record_text_bound(record, None));
        let records = served.chain(off);
        let anames = self.anames.values().flat_map(|owner| {
            let name = text_length(owner.name());
            owner
                .targets()
                .iter()
                .map(move |target| name + text_length(target) + ANAME_SLACK)
        });
        let head = text_length(&self.apex)
            .saturating_add(HEAD_SLACK)
            .saturating_add(self.notes_text_bound());
        records
            .chain(anames)
            .fold(head, |total, line| total.saturating_add(line))
    }

    /// The most octets that `record` takes in [`Zone::export`], served or turned off: its master
    /// line and [`LINE_SLACK`], a SOA with [`SOA_SLACK`] more for the lines of its numbers, and a
    /// record with the time `time` with [`TIME_SLACK`] more for its mark (ADR-156 point 5). The
    /// comment of the record counts apart, in [`Zone::text_bound`] and
    /// [`crate::Change::text_bound_after`] (ADR-334 point 5).
    pub fn record_text_bound(record: &Record<'_>, time: Option<Refreshed>) -> u64 {
        let line = u64::try_from(Self::master_line(record).len()).unwrap_or(u64::MAX);
        let soa = match record.record_type() {
            RecordType::SOA => SOA_SLACK,
            _ => 0,
        };
        let mark = match time {
            Some(_) => TIME_SLACK,
            None => 0,
        };
        line.saturating_add(LINE_SLACK)
            .saturating_add(soa)
            .saturating_add(mark)
    }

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

/// What a line of the export takes at most past the master line of its record. The master line
/// holds the owner whole, one space, the lifetime of one digit or more, the class `IN`, the type
/// and the data, eight octets past the owner and the data at least. The export pads the owner to
/// [`OWNER_WIDTH`] where it is shorter, the lifetime to ten digits, and the type to
/// [`TYPE_WIDTH`], and ends the line: 33, 11, 3, 17 and 1 octets past the owner and the data, 65 in
/// all. An `;off` line pads nothing, and a relative owner is never longer than the whole name.
const LINE_SLACK: u64 = 64;

/// What the numbers of a SOA take past [`LINE_SLACK`]. The export writes the SOA in 559 octets at
/// most past its owner and its two names: the padded columns, the two names and the parenthesis,
/// five lines of an indent of up to 64 columns, ten digits and the comment of the number, and the
/// line of the closing parenthesis. Its master line takes 19 octets past them at least, with the
/// five numbers. So the SOA takes 540 octets at most past its master line.
const SOA_SLACK: u64 = 512;

/// What the mark of a record with a time adds to its line (ADR-156 point 5): a blank, `;`, the
/// word `refreshed=` and a moment of 20 octets, `YYYY-MM-DDTHH:MM:SSZ`, at the end of a line with
/// no comment. After the `;` of an existing comment it is the mark and one blank, 31 octets. Every
/// time of a zone is in the range of a mark, so its year has four digits.
pub(crate) const TIME_SLACK: u64 = 32;

/// The lines of `$ORIGIN` and `$TTL` past the apex: 9 octets, and 6 with ten digits.
const HEAD_SLACK: u64 = 25;

/// An ANAME line past its owner and its target: the padded columns of [`LINE_SLACK`] and the
/// type word `ANAME`, 65 octets at most.
const ANAME_SLACK: u64 = 80;

/// The longest type word: a mnemonic of `dns-proto`, or `TYPE65535`. A test holds every value of a
/// type to it.
const TYPE_WIDTH: usize = 16;

// The sums of the three comments above, so a wider column cannot leave a bound short.
const _: () = {
    let columns = OWNER_WIDTH as u64 + 1 + 11 + 3 + TYPE_WIDTH as u64 + 1 + 1;
    assert!(columns <= LINE_SLACK + 8);
    assert!(columns <= ANAME_SLACK);
    let indent = OWNER_WIDTH as u64 + 1 + 10 + 1 + 4 + TYPE_WIDTH as u64;
    let soa = columns - 1 + 4 + 5 * (indent + 10 + 3 + 7 + 1) + indent + 2;
    assert!(soa <= LINE_SLACK + SOA_SLACK + 19);
};

/// The octets of the text of `name`, as the export writes it whole.
fn text_length(name: &Name<'_>) -> u64 {
    u64::try_from(name.to_string().len()).unwrap_or(u64::MAX)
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
    /// The time of the record of the line, which its mark writes (ADR-156 point 5).
    time: Option<Refreshed>,
    /// The expiry time of the record of the line, which its `;expires=` mark writes (ADR-334).
    expiry: Option<Expiry>,
    /// The comment of the record of the line as it is written, which ends the line (ADR-334
    /// point 1, decision 269).
    comment: Option<Cow<'z, str>>,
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
                time: zone.time_of(record),
                expiry: zone.expiry_of(record),
                comment: zone.comment_as_written(record),
            })
            .collect();
        for owner in zone.anames.values() {
            lines.extend(owner.targets().iter().map(|target| Line {
                off: false,
                owner: owner.name(),
                ttl: owner.ttl(),
                rtype: String::from("ANAME"),
                data: Data::Aname(target),
                time: None,
                expiry: None,
                comment: None,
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
            time: None,
            expiry: zone.expiry_of(record),
            comment: zone.comment_as_written(record),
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
                write_end(out, None, line.expiry, line.comment.as_deref())?;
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
                    RData::Soa(soa) => {
                        write_soa(out, soa, column)?;
                        write_end(out, None, None, line.comment.as_deref())?;
                    }
                    rdata if crate::master::HELD.contains(&record.record_type()) => {
                        write!(out, "{rdata}")?;
                        write_end(out, line.time, line.expiry, line.comment.as_deref())?;
                    }
                    rdata => {
                        write_generic(out, rdata)?;
                        write_end(out, line.time, line.expiry, line.comment.as_deref())?;
                    }
                },
                Data::Aname(target) => writeln!(out, "{target}")?,
            }
        }
        Ok(())
    }
}

/// The end of the line where a record ends: its `;refreshed=` mark where it has a time, after one
/// blank, then its `;expires=` mark where it has an expiry time, after one blank (ADR-334), then
/// its comment, then the line end. The data ends in a word, a quoted string, the hex of
/// the generic form or the `)` of a SOA, so the mark starts a comment of its own (ADR-156 point 5).
/// The comment follows the mark after one blank, or opens a comment of its own as `; <comment>`.
/// After a mark, the comment is the one of [`Zone::comment_as_written`], whose words read as no
/// second mark.
fn write_end(
    out: &mut fmt::Formatter<'_>,
    time: Option<Refreshed>,
    expiry: Option<Expiry>,
    comment: Option<&str>,
) -> fmt::Result {
    if let Some(time) = time {
        write!(
            out,
            " {}{}",
            crate::master::REFRESHED,
            crate::civil::moment_text(time.get())
        )?;
    }
    if let Some(expiry) = expiry {
        write!(
            out,
            " {}{}",
            crate::master::EXPIRES,
            crate::civil::moment_text(expiry.get())
        )?;
    }
    match (time.is_some() || expiry.is_some(), comment) {
        (true, Some(comment)) => write!(out, " {comment}")?,
        (false, Some(comment)) => write!(out, " ; {comment}")?,
        (_, None) => {}
    }
    writeln!(out)
}

/// The SOA after its type: the two names, then each number on a line of its own with its name in
/// a comment, inside parentheses, up to the `)` that ends the SOA, where the caller ends the line.
/// `indent` is the column the data starts in.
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
    write!(out, "{:indent$})", "")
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

    /// The time of each served record, by its key, as the zone holds it.
    fn times(zone: &Zone) -> Vec<(crate::RecordKey, u64)> {
        let mut times: Vec<(crate::RecordKey, u64)> = zone
            .times()
            .into_iter()
            .map(|(record, time)| (crate::record_key(record), time.get()))
            .collect();
        times.sort();
        times
    }

    /// The export writes the time of each record on its own line, so it reads back with the same
    /// time of each record by its key (A2b-3, ADR-156 point 5). The cases: the NS and the A of the
    /// apex with other times, where the export writes NS before A against the order of the types
    /// of `Zone::times`; two A records of one owner that the zone holds out of canonical order,
    /// with other times; timed and static neighbours; a long owner; generic data; a TXT with
    /// blanks; an ANAME and a record turned off beside them, with no mark. Break: the times zipped
    /// in the order of `Zone::times` rather than taken by the line.
    #[test]
    fn an_export_writes_the_time_of_each_record_on_its_line() {
        let long = "l".repeat(63);
        let text = format!(
            "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n\
             @ IN NS ns ;refreshed=2026-10-03T00:00:00Z\n\
             @ IN A 192.0.2.80 ;refreshed=2026-10-01T00:00:00Z\n\
             ns IN A 192.0.2.1\n\
             www IN A 192.0.2.9 ;refreshed=2026-10-05T00:00:00Z\n\
             www IN A 192.0.2.2 ;refreshed=2026-10-04T00:00:00Z\n\
             www IN AAAA 2001:db8::1\n\
             {long} IN A 192.0.2.3 ;refreshed=9999-12-31T23:59:59Z\n\
             gen IN TYPE65000 \\# 2 ABCD ;refreshed=1970-01-01T00:00:01Z\n\
             txt IN TXT \"a b ; c\" \"d\" ;refreshed=2026-10-06T00:00:00Z\n\
             flat IN ANAME www.home.arpa.\n\
             ;off gone IN A 192.0.2.40\n"
        );
        let first = zone("home.arpa", &text);
        assert_eq!(first.times().len(), 7);
        let exported = first.export();
        let second = zone("home.arpa", &exported);
        assert_eq!(times(&second), times(&first), "{exported}");
        assert_eq!(content(&second), content(&first), "{exported}");
        assert_eq!(turned_off(&second), turned_off(&first), "{exported}");
        assert_eq!(second.export(), exported);
        let line = |start: &str| {
            exported
                .lines()
                .find(|line| line.starts_with(start))
                .unwrap_or_else(|| panic!("{start}\n{exported}"))
        };
        assert!(
            line("@ ").contains(" SOA ") && !line("@ ").contains(";refreshed="),
            "{exported}"
        );
        for (start, mark) in [
            ("ns ", None),
            ("flat ", None),
            (";off gone", None),
            ("gen ", Some("1970-01-01T00:00:01Z")),
        ] {
            let found = line(start);
            match mark {
                Some(mark) => assert!(found.ends_with(&format!(" ;refreshed={mark}")), "{found}"),
                None => assert!(!found.contains(";refreshed="), "{found}"),
            }
        }
        // Every line ends with no blank after its mark.
        assert!(
            exported.lines().all(|line| !line.ends_with(' ')),
            "{exported}"
        );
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

    /// The bound of a zone holds its export: the rich zone, a zone at the widest of every column,
    /// and many zones that a seeded generator writes, with long and escaped owners, long lifetimes,
    /// generic data, records turned off, ANAME sets, and marks of times, whose export reads back
    /// with the same times (ADR-094, A2b-3).
    #[test]
    fn the_text_bound_holds_the_export() {
        let holds = |zone: &Zone| {
            let (export, bound) = (zone.export(), zone.text_bound());
            assert!(
                u64::try_from(export.len()).unwrap() <= bound,
                "{} octets over a bound of {bound}:\n{export}",
                export.len()
            );
        };
        holds(&zone("home.arpa", RICH));

        let long = "l".repeat(63);
        let widest = format!(
            "@ 2147483647 IN SOA {long}.{long}.{long}. {long}.{long}.{long}. \
             ( 4294967295 4294967295 4294967295 4294967295 4294967295 )\n\
             @ 2147483647 IN NS ns\n\
             ns 1 IN A 192.0.2.1\n\
             {long}.{long} 2147483647 IN TYPE65534 \\# 0 ;refreshed=9999-12-31T23:59:59Z\n\
             ;off a 7 IN TYPE65000 \\# 1 00\n"
        );
        holds(&zone("home.arpa", &widest));

        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        for _ in 0..300 {
            let mut text = String::from(
                "$TTL 300\n@ IN SOA ns admin ( 1 2 3 4 5 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
            );
            for at in 0..next(40) {
                let label = match next(4) {
                    0 => "x".repeat(usize::try_from(1 + next(58)).unwrap()),
                    1 => String::from("sp\\032a\\.ce"),
                    2 => format!(
                        "h{at}.{}",
                        "y".repeat(usize::try_from(1 + next(40)).unwrap())
                    ),
                    _ => format!("h{at}"),
                };
                let ttl = [0, 1, 300, 86_400, 2_147_483_647][usize::try_from(next(5)).unwrap()];
                let data = match next(6) {
                    0 => format!("A 192.0.2.{}", next(250)),
                    1 => String::from("AAAA 2001:db8::1"),
                    2 => format!(
                        "TXT \"{}\" \"\\200\\\\\"",
                        "t".repeat(usize::try_from(next(255)).unwrap())
                    ),
                    3 => format!("MX {} mail.example.", next(65_535)),
                    4 => format!("TYPE{} \\# 2 ABCD", 65_000 + next(500)),
                    _ => format!("ANAME target{at}.example."),
                };
                let off = match next(5) {
                    0 if !data.starts_with("ANAME") => ";off ",
                    _ => "",
                };
                // A served record that is no ANAME takes a mark two times of three, at the first
                // second, a time of now, or the last second of a mark (A2b-3).
                let times = [1, 1_792_627_200, Refreshed::MAX];
                let mark = match (off, data.starts_with("ANAME"), next(3)) {
                    ("", false, 0 | 1) => format!(
                        " ;refreshed={}",
                        crate::civil::moment_text(times[usize::try_from(next(3)).unwrap()])
                    ),
                    _ => String::new(),
                };
                text.push_str(&format!("{off}{label}-{at} {ttl} IN {data}{mark}\n"));
            }
            let first = zone("home.arpa", &text);
            holds(&first);
            let second = zone("home.arpa", &first.export());
            assert_eq!(times(&second), times(&first), "{text}");
        }
    }

    /// One mark adds exactly what the bound counts for it: a zone exported with and without the
    /// mark of one record differs by [`TIME_SLACK`] octets, on a line with no comment and on the
    /// widest line (review B4N-003). Break: a mark of 33 octets or more.
    #[test]
    fn a_mark_adds_what_the_bound_counts() {
        let long = "l".repeat(63);
        let head =
            "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n";
        for line in [
            String::from("www IN A 192.0.2.80"),
            format!("{long}.{long} 2147483647 IN TYPE65534 \\# 0"),
        ] {
            let plain = zone("home.arpa", &format!("{head}{line}\n")).export();
            let marked = zone(
                "home.arpa",
                &format!("{head}{line} ;refreshed=2026-10-01T00:00:00Z\n"),
            )
            .export();
            assert_eq!(
                u64::try_from(marked.len() - plain.len()).unwrap(),
                TIME_SLACK,
                "{marked}"
            );
        }
    }

    /// Every type word fits the column of the bound, the numbers no mnemonic names included.
    #[test]
    fn every_type_word_fits_its_column() {
        for value in 0..=u16::MAX {
            let word = RecordType::new(value).to_string();
            assert!(word.len() <= TYPE_WIDTH, "{word}");
        }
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
            assert!(u64::try_from(exported.len()).unwrap() <= first.text_bound());
            let second = zone(apex, &exported);
            assert_eq!(content(&second), content(&first), "{exported}");
            assert_eq!(second.export(), exported);
            read += 1;
        }
        assert!(read > 0, "the fixture holds no zone");
    }
}
