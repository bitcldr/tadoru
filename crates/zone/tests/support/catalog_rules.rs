//! The rules of a catalog zone (RFC 9432), as the fuzz target `catalog_read` and the property test
//! of the reader hold them, so both check the same thing. Each includes this file by its path, and
//! no crate exports it. It names `dns-proto` alone, and reads the records one by one from a list,
//! where the reader walks the names of a zone, so it shares no code with the reader.

use std::collections::BTreeMap;

use dns_proto::{Name, RData, Record, RecordType};

/// What a zone gives as a catalog zone, in plain data: the members, or the reason it is broken
/// with the facts of its place. A label is its octets in lower case, and a name is its wire form
/// as the record writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Read(Vec<Member>),
    NoVersion,
    Versions(usize),
    Version,
    Targets {
        label: Vec<u8>,
        count: usize,
    },
    SameZone {
        zone: Vec<u8>,
        first: Vec<u8>,
        second: Vec<u8>,
    },
    Owners {
        label: Vec<u8>,
        count: usize,
    },
    OwnSelf {
        label: Vec<u8>,
    },
}

/// One member, in plain data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub label: Vec<u8>,
    pub zone: Vec<u8>,
    pub coo: Option<Vec<u8>>,
    pub groups: Vec<String>,
}

/// The sets that one label below `zones` holds.
#[derive(Default)]
struct Below<'r> {
    targets: Vec<&'r Record<'static>>,
    owners: Vec<&'r Record<'static>>,
    groups: Vec<&'r Record<'static>>,
}

/// The outcome that `records`, every record of a zone at `apex`, give as a catalog zone.
pub fn expected(apex: &Name<'_>, records: &[&Record<'static>]) -> Outcome {
    let depth = apex.label_count();
    let mut versions = 0usize;
    let mut version_two = false;
    let mut below: BTreeMap<Vec<u8>, Below<'_>> = BTreeMap::new();
    for record in records {
        if !record.name.is_subdomain_of(apex) {
            continue;
        }
        let relative: Vec<Vec<u8>> = record
            .name
            .labels()
            .take(record.name.label_count() - depth)
            .map(<[u8]>::to_ascii_lowercase)
            .collect();
        let words: Vec<&[u8]> = relative.iter().map(Vec::as_slice).collect();
        let rtype = record.record_type();
        match (words.as_slice(), rtype) {
            ([b"version"], RecordType::TXT) => {
                versions += 1;
                version_two =
                    matches!(&record.rdata, RData::Txt(text) if text.as_bytes() == b"\x012");
            }
            ([label, b"zones"], RecordType::PTR) => {
                below
                    .entry(label.to_vec())
                    .or_default()
                    .targets
                    .push(record);
            }
            ([b"coo", label, b"zones"], RecordType::PTR) => {
                below.entry(label.to_vec()).or_default().owners.push(record);
            }
            ([b"group", label, b"zones"], RecordType::TXT) => {
                below.entry(label.to_vec()).or_default().groups.push(record);
            }
            _ => {}
        }
    }
    match versions {
        0 => return Outcome::NoVersion,
        1 if !version_two => return Outcome::Version,
        1 => {}
        more => return Outcome::Versions(more),
    }
    below.retain(|_, node| !node.targets.is_empty());
    if let Some((label, node)) = below.iter().find(|(_, node)| node.targets.len() > 1) {
        return Outcome::Targets {
            label: label.clone(),
            count: node.targets.len(),
        };
    }
    let mut seen: Vec<(Vec<u8>, &Vec<u8>)> = Vec::new();
    for (label, node) in &below {
        let folded = lowered(target(node.targets[0]));
        if let Some((_, first)) = seen.iter().find(|(zone, _)| *zone == folded) {
            return Outcome::SameZone {
                zone: target(node.targets[0]).wire().to_vec(),
                first: (*first).clone(),
                second: label.clone(),
            };
        }
        seen.push((folded, label));
    }
    let mut members = Vec::new();
    for (label, node) in below {
        if node.owners.len() > 1 {
            return Outcome::Owners {
                label,
                count: node.owners.len(),
            };
        }
        let coo = node.owners.first().map(|owner| target(owner));
        if coo.is_some_and(|coo| lowered(coo) == lowered(apex)) {
            return Outcome::OwnSelf { label };
        }
        let mut groups: Vec<&[u8]> = node
            .groups
            .iter()
            .filter_map(|record| match &record.rdata {
                RData::Txt(text) => Some(text.as_bytes()),
                _ => None,
            })
            .collect();
        // The canonical order of TXT data: its octets, the length octet first.
        groups.sort_unstable();
        let groups = groups
            .into_iter()
            .filter_map(|data| {
                let (&length, value) = data.split_first()?;
                let whole = usize::from(length) == value.len() && !value.is_empty();
                let printable = value.iter().all(|byte| (b' '..=b'~').contains(byte));
                (whole && printable).then(|| String::from_utf8(value.to_vec()).ok())?
            })
            .take(8)
            .collect();
        members.push(Member {
            label,
            zone: target(node.targets[0]).wire().to_vec(),
            coo: coo.map(|coo| coo.wire().to_vec()),
            groups,
        });
    }
    Outcome::Read(members)
}

fn target<'r>(record: &'r Record<'static>) -> &'r Name<'static> {
    match &record.rdata {
        RData::Ptr(name) => name,
        other => panic!("a PTR record holds {other:?}"),
    }
}

fn lowered(name: &Name<'_>) -> Vec<u8> {
    name.wire().to_ascii_lowercase()
}
