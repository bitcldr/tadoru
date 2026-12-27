//! Fuzz the update of a zone: a zone file and the records of an update in, a new zone or a refusal
//! out, and never a panic.
//!
//! The records of an update come off the network from any sender that a policy lets in, so the rule
//! of `dns-proto` holds here too: no input takes the server down.
//!
//! The input is the text of `records.zone` up to the first NUL byte, then two bytes, then records.
//! The two bytes are the count of prerequisites and the count of update records. The target writes
//! the header and the zone section itself, for `home.arpa` in class IN, so the fuzzer spends its
//! time on the records rather than on the zone section. The seeds come from
//! `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.
//!
//! What this target holds `Zone::update` to:
//!
//! - It answers. A refusal carries one of the codes of RFC 2136 section 2.2, and never the refusal
//!   of another zone or of the bound, which the input cannot reach. A failed update returns no
//!   zone, which the type of `Zone::update` holds: the zone before is borrowed, and the error
//!   carries no zone.
//! - The change accounts for every record. The records before, less the records the change
//!   removed, plus the records it added, are the records after, each counted by its owner as
//!   written, its type, its data and its lifetime. No record is both removed and added.
//! - The ANAME sets stay, because an update never changes them, and the zone keeps its apex.
//! - The SOA stays at the apex, and the SOA after is the one that a second reading gives, byte for
//!   byte with its lifetime: the last add of a SOA at the apex that lands, or else the SOA before
//!   with its serial moved by the scheme where the update changed the zone, or kept where not.
//! - The zone after holds the rules of a zone: the limit of records, and the checks of the targets.
//! - The export of the zone after reads back into the same records, the same ANAME sets and the
//!   same records turned off, where it fits the text one zone reads.
//! - The same update of the same zone gives the same zone and the same change.
//! - Strict mode (`Zone::update_strict`) gives the same zone and the same change, or the same
//!   refusal. Where it differs, it refuses with `UpdateError::Ignored` an update that the mode of
//!   RFC 2136 applies, or refuses only after the changes. The mode of the RFC never refuses that
//!   way.
//! - An add of a record that the zone holds turned off changes nothing, and the records turned off
//!   stay as they were.
//! - The update explains the change, by a second reading of RFC 2136 that shares no code with
//!   `Zone::update`. Each added record comes from an add, or is a record the zone held. Each set
//!   holds the lifetime of its last add. Each removed record is at an owner and a type that the
//!   update names, and a WKS at the address and protocol of an add. The section is read in order:
//!   a deletion that nothing protects leaves only what a later add names, and an add that no rule
//!   ignores and no later deletion reaches lands. Each condition holds by its own reading of the
//!   zone before. A refusal carries the code of the first check that fails, read in order: the
//!   conditions, the sets they hold, then the first pass of the changes. Without this, a
//!   `Zone::update` that ignored the update passed every other check. Review found it.
//! - The change, written as a transaction of the journal, read back, and replayed onto the zone
//!   before (`Zone::replay`), gives the zone after: each set with the same records, exactly as
//!   written, in the same order. Replayed onto the zone after, it is refused. An empty change gives
//!   the zone before, each set exactly as written and in order.
//! - `Zone::allows` answers as a second reading of the cover rules does, for two policies and over
//!   both transports, whether the update applies or not. [`WHOLE`] covers every name at or below
//!   the apex, and [`HOLED`] leaves names out, splits the types of one name over two rules, takes
//!   UDP in some rules and holds a rule of another sender.
//! - Aging: where the text holds a line `;aging <R|H|U> <hours> <seconds>`, the same update of the
//!   zone with `[update.aging]` goes through `Zone::update_aged` at a running, a held or an
//!   unavailable reading of that time, with a no-refresh interval of those hours. It refuses as
//!   `Zone::update` refuses. Where it applies, it holds the same records and serial, its change is
//!   the change of `Zone::update` then time changes of records served as written before and after,
//!   and its times are exactly those of a model of its own: a kept record keeps its time, a new
//!   record takes the time of a running or a held reading, and a running reading moves every timed
//!   record of a group that an add triggers, where the newest of them is out of the interval. The
//!   group is the A, AAAA, PTR and DHCID records of a name, or a record alone, and a refresh moves
//!   only the records that a rule of the sender covers, by a reading of the policy of the target's
//!   own, under a policy of every type and under [`WHOLE`], which leaves DHCID and PTR out below
//!   the apex, over TCP and over UDP, and for a sender that no rule names: every moved time is held
//!   to it on its own too. Its frame, written and read through the bytes of a journal, replays to
//!   its zone, times included, with its bound, and a refresh alone is a change of times alone. The
//!   records turned off stay.
//! - The policy covers what the update changes. The zone carries [`WHOLE`], and where its sender
//!   is let in, each record that the change removes or adds is one that a rule covers: a type of
//!   [`BELOW`] below the apex, or a type at the apex except the NS set. No record of the update
//!   names the SOA or the NS set at the apex, so the SOA changes by the move of its serial alone.
//! - The NS record of the apex with no expiry time. Where the text holds a line
//!   that starts `;record_expiry`, the zone is read with `record_expiry`, so its `;expires=` marks
//!   are expiry times. The reading of the target ignores the deletion of the last NS of the apex
//!   with no expiry time as `LastApexNsWithoutExpiry`, in the order of the section, and the zone
//!   after an update that applies serves one such NS. The seeds come with and without the line.
//! - A signed zone. The zone with no ANAME, because a zone with one takes no signature, and with a
//!   signed form at the serial of its source. The first refusal comes from the same second reading,
//!   over the records of the signed form, where a deletion of a type of the signer is refused. Past
//!   it, the zone takes the update as the zone with no signed form takes the same changes with no
//!   condition: the same change and the same source, or the same refusal. The serial of an SOA
//!   differs: the signed zone asks for it, and moves its own serial by the scheme.

#![no_main]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};

use dns_proto::{
    Algorithm, Class, Dnskey, DnskeyFlags, Name, Prerequisite, RData, Rcode, Record, RecordType,
    Rrsig, Ttl, Update, UpdateRecord,
};
use libfuzzer_sys::fuzz_target;
use zone::{
    Aging, AgingNow, Change, Files, MAX_RECORDS, MAX_TEXT_BYTES, NamePattern, Refreshed, SerialScheme,
    UpdateError, UpdatePolicy, UpdateRule, UpdateTypes, Zone, ZoneId,
};

/// The apex of the zone, which the zone section of every update names.
const APEX: &str = "home.arpa";

/// The time of every update. The scheme is `Increment`, which reads no clock.
const NOW: SystemTime = SystemTime::UNIX_EPOCH;

/// The sender of every update.
const SENDER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

/// The types that the rule below the apex of [`WHOLE`] covers.
const BELOW: [RecordType; 4] = [
    RecordType::A,
    RecordType::TXT,
    RecordType::CNAME,
    RecordType::MX,
];

/// One rule of a policy as written: `from` (empty for none), whether it names the key [`KEY`],
/// one name or pattern, the types (`None` is every type), and `udp`. The target builds an
/// `UpdatePolicy` from it, and [`expected`] reads it on its own. Its `from` holds [`SENDER`] where
/// it is written as `192.0.2.1`, by the text alone.
struct Written {
    from: &'static str,
    key: bool,
    name: &'static str,
    types: Option<&'static [RecordType]>,
    udp: bool,
}

/// The names below the apex for the types of [`BELOW`], and the apex for every type, over TCP.
const WHOLE: [Written; 2] = [
    Written {
        from: "192.0.2.1",
        key: false,
        name: "*.home.arpa",
        types: Some(&BELOW),
        udp: false,
    },
    Written {
        from: "192.0.2.1",
        key: false,
        name: APEX,
        types: None,
        udp: false,
    },
];

/// Every type at every name of the zone, for the aging branch, where [`WHOLE`] leaves the DHCID
/// and the PTR records out below the apex. The branch runs under both.
const EVERY: [Written; 2] = [
    Written {
        from: "192.0.2.1",
        key: false,
        name: "*.home.arpa",
        types: None,
        udp: false,
    },
    Written {
        from: "192.0.2.1",
        key: false,
        name: APEX,
        types: None,
        udp: false,
    },
];

/// A policy with holes: one branch over UDP, one name whose two types sit in two rules, the apex
/// with its NS set named, and every name for a sender that is not [`SENDER`].
const HOLED: [Written; 5] = [
    Written {
        from: "192.0.2.1",
        key: false,
        name: "*.dhcp.home.arpa",
        types: None,
        udp: true,
    },
    Written {
        from: "192.0.2.1",
        key: false,
        name: "nas.home.arpa",
        types: Some(&[RecordType::A]),
        udp: false,
    },
    Written {
        from: "192.0.2.1",
        key: false,
        name: "nas.home.arpa",
        types: Some(&[RecordType::TXT]),
        udp: false,
    },
    Written {
        from: "192.0.2.1",
        key: false,
        name: APEX,
        types: Some(&[RecordType::MX, RecordType::NS]),
        udp: true,
    },
    Written {
        from: "198.51.100.0/24",
        key: false,
        name: "*.home.arpa",
        types: None,
        udp: true,
    },
];

/// The key that a rule of [`KEYED`] names, and that signs where a sender is signed.
const KEY: &str = "up.home.arpa.";

/// A policy of the key: the apex for every type over UDP, with no `from`, and the A records below
/// the apex from [`SENDER`] over TCP. So the SOA and the NS set at the apex are open to the key
/// alone, and a signed sender meets an AND of `from` and `key`.
const KEYED: [Written; 3] = [
    Written {
        from: "",
        key: true,
        name: APEX,
        types: None,
        udp: true,
    },
    Written {
        from: "192.0.2.1",
        key: true,
        name: "*.home.arpa",
        types: Some(&[RecordType::A]),
        udp: false,
    },
    Written {
        from: "192.0.2.1",
        key: false,
        name: "*.home.arpa",
        types: Some(&[RecordType::TXT]),
        udp: false,
    },
];

/// The sender of the updates, signed by [`KEY`] where `signed` says so, over UDP where `udp` does.
fn sender(signed: bool, udp: bool) -> zone::Sender {
    let sender = zone::Sender::new(SENDER, transport(udp));
    match signed {
        true => sender.with_key(Name::from_text(KEY).expect("a key this target writes")),
        false => sender,
    }
}

/// The `UpdatePolicy` of a written policy.
fn policy(written: &[Written]) -> Option<UpdatePolicy> {
    let rules = written.iter().map(|rule| {
        let from = (!rule.from.is_empty())
            .then(|| dns_proto::IpNet::parse(rule.from).expect("a range this target writes"));
        let keys = rule
            .key
            .then(|| Name::from_text(KEY).expect("a key this target writes"));
        let name = NamePattern::parse(rule.name).expect("a pattern this target writes");
        let types = match rule.types {
            None => UpdateTypes::Every,
            Some(types) => UpdateTypes::Only(types.to_vec()),
        };
        UpdateRule::with_keys(
            from.into_iter().collect(),
            keys.into_iter().collect(),
            vec![name],
            types,
            rule.udp,
        )
    });
    UpdatePolicy::new(rules.collect::<Option<Vec<_>>>()?)
}

/// Whether a written policy lets [`SENDER`] make `update` over UDP where `udp` says so, signed by
/// [`KEY`] where `signed` does, read from the text of the policy and the records of the zone,
/// without `Zone::allows`. Only a rule of the key covers the SOA and the NS set at the apex.
fn expected(
    zone: &Zone,
    update: &Update<'_>,
    apex: &Name<'_>,
    written: &[Written],
    (udp, signed): (bool, bool),
) -> bool {
    let rules: Vec<&Written> = written
        .iter()
        .filter(|rule| {
            (rule.from.is_empty() || rule.from == "192.0.2.1")
                && (!rule.key || signed)
                && (rule.udp || !udp)
        })
        .collect();
    let names = |rule: &Written, name: &Name<'_>| match rule.name.strip_prefix("*.") {
        Some(base) => {
            let base = Name::from_text(base).expect("a name this target writes");
            name != &base && name.is_subdomain_of(&base)
        }
        None => name == &Name::from_text(rule.name).expect("a name this target writes"),
    };
    let types =
        |rule: &Written, rtype: RecordType| rule.types.is_none_or(|list| list.contains(&rtype));
    let apex_only = |name: &Name<'_>, rtype: RecordType| {
        name == apex && [RecordType::SOA, RecordType::NS].contains(&rtype)
    };
    let set = |name: &Name<'_>, rtype: RecordType| {
        rules.iter().any(|rule| {
            (rule.key || !apex_only(name, rtype)) && names(rule, name) && types(rule, rtype)
        })
    };
    let conditions = update.prerequisites().iter().all(|condition| {
        let name = match condition {
            Prerequisite::InUse(name)
            | Prerequisite::NotInUse(name)
            | Prerequisite::Exists { name, .. }
            | Prerequisite::Absent { name, .. } => name,
            Prerequisite::Holds(record) => &record.name,
        };
        rules.iter().any(|rule| names(rule, name))
    });
    let changes = update.updates().iter().all(|change| match change {
        UpdateRecord::Add(record) | UpdateRecord::DeleteRecord(record) => {
            set(&record.name, record.record_type())
        }
        UpdateRecord::DeleteSet { name, rtype } => set(name, *rtype),
        UpdateRecord::DeleteName(name) => {
            let named: Vec<&&Written> = rules.iter().filter(|rule| names(rule, name)).collect();
            !named.is_empty()
                && zone
                    .holds()
                    .filter(|record| record.name == *name && !apex_only(name, record.record_type()))
                    .all(|record| named.iter().any(|rule| types(rule, record.record_type())))
        }
    });
    !rules.is_empty() && conditions && changes
}

/// Each record that an allowed update removes or adds is one that a rule of [`WHOLE`] covers,
/// read without `Zone::allows`. No record of the update names the SOA or the NS set at the apex,
/// so the SOA changes by the move of its serial alone.
fn policy_explained(update: &Update<'_>, apex: &Name<'_>, change: &Change) {
    for change in update.updates() {
        let (name, rtype) = match change {
            UpdateRecord::Add(record) | UpdateRecord::DeleteRecord(record) => {
                (&record.name, record.record_type())
            }
            UpdateRecord::DeleteSet { name, rtype } => (name, *rtype),
            UpdateRecord::DeleteName(_) => continue,
        };
        assert!(
            !(name == apex && (rtype == RecordType::SOA || rtype == RecordType::NS)),
            "an allowed update names {rtype} at the apex"
        );
    }
    for record in change.removed.iter().chain(&change.added) {
        let rtype = record.record_type();
        let covered = if record.name == *apex {
            rtype != RecordType::NS
        } else {
            record.name.is_subdomain_of(apex) && BELOW.contains(&rtype)
        };
        assert!(
            covered,
            "an allowed update changes {record}, which no rule covers"
        );
    }
}

/// One record as the change counts it: the owner as written, the type, the data as written, and
/// the lifetime.
type Identity = (Vec<u8>, u16, Vec<u8>, u32);

fn identity(record: &Record<'_>) -> Identity {
    let mut data = Vec::new();
    record.rdata.write(&mut data);
    (
        record.name.wire().to_vec(),
        record.record_type().value(),
        data,
        record.ttl.seconds(),
    )
}

/// How many times each record is held.
fn counted<'a>(records: impl Iterator<Item = &'a Record<'static>>) -> HashMap<Identity, usize> {
    let mut counts = HashMap::new();
    for record in records {
        *counts.entry(identity(record)).or_default() += 1;
    }
    counts
}

/// What a zone holds, as text that keeps the case of every name: each record with its bytes, and
/// each ANAME set, sorted. The same as `content` of `zone_read`.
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
    // The records turned off are part of what the export must carry back.
    records.extend(zone.turned_off().iter().map(|record| {
        let mut wire = Vec::new();
        record.rdata.write(&mut wire);
        format!(
            "off {} {} {} {wire:02X?}",
            record.name,
            record.ttl.seconds(),
            record.record_type()
        )
    }));
    records.sort();
    let anames = zone
        .anames()
        .iter()
        .map(|owner| {
            let targets: Vec<String> = owner.targets().iter().map(ToString::to_string).collect();
            format!("{} {} {targets:?}", owner.name(), owner.ttl().seconds())
        })
        .collect();
    (records, anames)
}

/// An UPDATE of [`APEX`] in class IN, with these counts and these records after the zone section.
fn message(apex: &Name<'_>, prerequisites: u8, updates: u8, records: &[u8]) -> Vec<u8> {
    let mut out = vec![0x12, 0x34, 0x28, 0x00, 0x00, 0x01, 0x00, prerequisites];
    out.extend_from_slice(&[0x00, updates, 0x00, 0x00]);
    apex.write(&mut out);
    out.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
    out.extend_from_slice(records);
    out
}

/// The key of a name, which compares without case.
fn key(name: &Name<'_>) -> Vec<u8> {
    name.wire().to_ascii_lowercase()
}

/// The data in its canonical form, or as written where it has none.
fn canonical(rdata: &RData<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    if rdata.write_canonical(&mut bytes).is_err() {
        bytes.clear();
        rdata.write(&mut bytes);
    }
    bytes
}

/// The address and protocol of a WKS record, the first five octets of its data, which an add of WKS
/// replaces (RFC 2136 section 3.4.2.2). `None` for any other type.
fn wks_head(record: &Record<'_>) -> Option<Vec<u8>> {
    if record.record_type().value() != 11 {
        return None;
    }
    let mut data = Vec::new();
    record.rdata.write(&mut data);
    data.get(..5).map(<[u8]>::to_vec)
}

/// Whether two records are the same record: the owner without case, the type, and the data.
fn same(left: &Record<'_>, right: &Record<'_>) -> bool {
    key(&left.name) == key(&right.name)
        && left.record_type() == right.record_type()
        && canonical(&left.rdata) == canonical(&right.rdata)
}

/// A record as [`same`] compares it: the owner without case, the type, and the canonical data.
type Identified = (Vec<u8>, RecordType, Vec<u8>);

/// The records that the zone holds turned off, as [`same`] compares them, read once per input so
/// the model costs the records and the update, not their product.
fn off_identities(zone: &Zone) -> HashSet<Identified> {
    zone.turned_off()
        .iter()
        .map(|record| {
            (
                key(&record.name),
                record.record_type(),
                canonical(&record.rdata),
            )
        })
        .collect()
}

/// Whether `change` adds a record that the zone holds turned off, which changes nothing: only
/// turning it on brings it back.
fn turned_off(off: &HashSet<Identified>, change: &UpdateRecord<'_>) -> bool {
    matches!(change, UpdateRecord::Add(record)
        if off.contains(&(key(&record.name), record.record_type(), canonical(&record.rdata))))
}

/// The first change of the update section that strict mode refuses, by a reading of RFC 2136 in
/// order that shares no code with `Zone::update`: the name and the type it names, and the name of
/// the rule (`zone::Ignored`). It reads the sets of the zone by owner without case and by type, each
/// record by its canonical data and its lifetime, and applies each change that it does not refuse.
fn first_ignored(
    zone: &Zone,
    update: &Update<'_>,
) -> Option<(Name<'static>, RecordType, &'static str)> {
    type Set = Vec<(Vec<u8>, u32, Option<Vec<u8>>)>;
    let apex = key(zone.apex());
    let start = zone.soa().serial;
    let mut serial = start;
    let anames: HashSet<Vec<u8>> = zone
        .anames()
        .iter()
        .map(|owner| key(owner.name()))
        .collect();
    let off = off_identities(zone);
    // The canonical data of each NS of the apex with an expiry time, which follows its identity
    // through the update.
    let timed: HashSet<Vec<u8>> = zone
        .holds()
        .filter(|record| {
            key(&record.name) == apex
                && record.record_type() == RecordType::NS
                && zone.expiry_of(record).is_some()
        })
        .map(|record| canonical(&record.rdata))
        .collect();
    // The sets by owner, then by type, so a change reads the sets of its owner alone rather than
    // every set of the zone.
    let mut sets: HashMap<Vec<u8>, HashMap<u16, Set>> = HashMap::new();
    for record in zone.holds() {
        sets.entry(key(&record.name))
            .or_default()
            .entry(record.record_type().value())
            .or_default()
            .push((
                canonical(&record.rdata),
                record.ttl.seconds(),
                wks_head(record),
            ));
    }
    let types_at = |sets: &HashMap<Vec<u8>, HashMap<u16, Set>>, owner: &[u8]| -> Vec<u16> {
        sets.get(owner).map_or_else(Vec::new, |types| {
            types
                .iter()
                .filter(|(_, set)| !set.is_empty())
                .map(|(rtype, _)| *rtype)
                .collect()
        })
    };
    let (soa, ns, cname, dname) = (6, 2, 5, 39);
    for change in update.updates() {
        let refused = |name: &Name<'_>, rtype: RecordType, rule: &'static str| {
            Some((name.clone().into_owned(), rtype, rule))
        };
        match change {
            UpdateRecord::Add(record) => {
                let owner = key(&record.name);
                let rtype = record.record_type();
                if turned_off(&off, change) {
                    return refused(&record.name, rtype, "TurnedOff");
                }
                if rtype.value() == soa {
                    let RData::Soa(new) = &record.rdata else {
                        return refused(&record.name, rtype, "Soa");
                    };
                    if owner != apex || !(ahead(new.serial.value(), serial.value()) && ahead(new.serial.value(), start.value())) {
                        return refused(&record.name, rtype, "Soa");
                    }
                    serial = new.serial;
                    continue;
                }
                let held_types = types_at(&sets, &owner);
                if rtype.value() == cname
                    && (held_types.iter().any(|held| *held != cname) || anames.contains(&owner))
                {
                    return refused(&record.name, rtype, "CnameBesideData");
                }
                if rtype.value() != cname && held_types.contains(&cname) {
                    return refused(&record.name, rtype, "DataAtCname");
                }
                let data = canonical(&record.rdata);
                let ttl = record.ttl.seconds();
                let set = sets
                    .entry(owner)
                    .or_default()
                    .entry(rtype.value())
                    .or_default();
                let held = set.iter().any(|(at, _, _)| *at == data);
                let same_ttl = held && set.iter().all(|(_, at, _)| *at == ttl);
                let mut replaced = false;
                if rtype.value() == cname || rtype.value() == dname {
                    if !held {
                        set.clear();
                    }
                } else if let Some(head) = wks_head(record) {
                    let before = set.len();
                    set.retain(|(at, _, of)| *at == data || of.as_ref() != Some(&head));
                    replaced = set.len() != before;
                }
                for held in set.iter_mut() {
                    held.1 = ttl;
                }
                if !held {
                    set.push((data, ttl, wks_head(record)));
                }
                if same_ttl && !replaced {
                    return refused(&record.name, rtype, "NoEffect");
                }
            }
            UpdateRecord::DeleteName(name) => {
                let owner = key(name);
                if owner == apex {
                    return refused(name, RecordType::ANY, "ApexKept");
                }
                let held = !types_at(&sets, &owner).is_empty();
                sets.remove(&owner);
                if !held {
                    return refused(name, RecordType::ANY, "NoEffect");
                }
            }
            UpdateRecord::DeleteSet { name, rtype } => {
                let owner = key(name);
                if owner == apex && (rtype.value() == soa || rtype.value() == ns) {
                    return refused(name, *rtype, "ApexKept");
                }
                if rtype.value() == soa {
                    return refused(name, *rtype, "NoEffect");
                }
                let held = sets
                    .get_mut(&owner)
                    .and_then(|types| types.remove(&rtype.value()))
                    .is_some_and(|set| !set.is_empty());
                if !held {
                    return refused(name, *rtype, "NoEffect");
                }
            }
            UpdateRecord::DeleteRecord(record) => {
                let owner = key(&record.name);
                let rtype = record.record_type();
                if rtype.value() == soa {
                    let rule = if owner == apex {
                        "ApexKept"
                    } else {
                        "NoEffect"
                    };
                    return refused(&record.name, rtype, rule);
                }
                let data = canonical(&record.rdata);
                let set = sets
                    .entry(owner.clone())
                    .or_default()
                    .entry(rtype.value())
                    .or_default();
                let Some(at) = set.iter().position(|(held, _, _)| *held == data) else {
                    return refused(&record.name, rtype, "NoEffect");
                };
                if rtype.value() == ns && owner == apex && set.len() <= 1 {
                    return refused(&record.name, rtype, "LastApexNs");
                }
                if rtype.value() == ns
                    && owner == apex
                    && !timed.is_empty()
                    && !timed.contains(&data)
                    && set
                        .iter()
                        .all(|(held, _, _)| *held == data || timed.contains(held))
                {
                    return refused(&record.name, rtype, "LastApexNsWithoutExpiry");
                }
                set.remove(at);
            }
        }
    }
    None
}

/// The code that one condition fails with against the zone before, or `None`. A name is in use
/// where it owns a record or an ANAME. The conditions that hold records are read by [`sets_differ`].
fn fails_with(
    zone: &Zone,
    held: &[Record<'static>],
    owners: &HashSet<Vec<u8>>,
    prerequisite: &Prerequisite<'_>,
) -> Option<Rcode> {
    let in_use = |name: &Name<'_>| owners.contains(&key(name)) || zone.aname(name).is_some();
    let exists = |name: &Name<'_>, rtype: RecordType| {
        held.iter()
            .any(|record| key(&record.name) == key(name) && record.record_type() == rtype)
    };
    match prerequisite {
        Prerequisite::InUse(name) => (!in_use(name)).then_some(Rcode::NXDOMAIN),
        Prerequisite::NotInUse(name) => in_use(name).then_some(Rcode::YXDOMAIN),
        Prerequisite::Exists { name, rtype } => (!exists(name, *rtype)).then_some(Rcode::NXRRSET),
        Prerequisite::Absent { name, rtype } => exists(name, *rtype).then_some(Rcode::YXRRSET),
        Prerequisite::Holds(_) => None,
    }
}

/// Whether a set that the conditions hold records of is another set in the zone before, compared
/// by owner, type and the canonical data of each record (RFC 2136 section 3.2.3).
fn sets_differ(held: &[Record<'static>], prerequisites: &[Prerequisite<'_>]) -> bool {
    let mut wanted: HashMap<(Vec<u8>, u16), BTreeSet<Vec<u8>>> = HashMap::new();
    for prerequisite in prerequisites {
        if let Prerequisite::Holds(record) = prerequisite {
            wanted
                .entry((key(&record.name), record.record_type().value()))
                .or_default()
                .insert(canonical(&record.rdata));
        }
    }
    wanted.into_iter().any(|((owner, rtype), want)| {
        let have: BTreeSet<Vec<u8>> = held
            .iter()
            .filter(|record| key(&record.name) == owner && record.record_type().value() == rtype)
            .map(|record| canonical(&record.rdata))
            .collect();
        have != want
    })
}

/// A refusal carries the code of the first check that fails, read in order by [`first_refusal`],
/// and a refusal for a zone rule, `Broken`, comes only where every check passes. A NOTZONE names
/// the name that [`notzone_explained`] holds it to.
fn refusal_explained(zone: &Zone, update: &Update<'_>, error: &UpdateError) {
    let first = first_refusal(zone, update);
    assert_eq!(
        Some(error.rcode()).filter(|_| !matches!(error, UpdateError::Broken(_))),
        first,
        "refused with {error}, and the reading in order gives {first:?}"
    );
    if error.rcode() == Rcode::NOTZONE {
        notzone_explained(zone, update, error);
    }
}

/// The types that a signer makes, which an add refuses. The same list as the reader of a zone.
const SIGNED: [u16; 5] = [46, 47, 48, 50, 51];

/// The code of the first refusal, read in order as RFC 2136 sections 3.2 and 3.4.1 read the
/// sections: each condition, its name outside the zone first, then the sets that the conditions
/// hold, then each change of the first pass. `None` where every check passes, and the zone rules
/// decide. Review found the conditions read as a bag, which took the code of any failing condition
/// rather than the first.
fn first_refusal(zone: &Zone, update: &Update<'_>) -> Option<Rcode> {
    let held: Vec<Record<'static>> = zone.holds().cloned().collect();
    first_refusal_of(zone, &held, false, update)
}

/// [`first_refusal`] where the conditions read `held`. In a `signed` zone, a deletion of a type of the
/// signer is a refusal too.
fn first_refusal_of(
    zone: &Zone,
    held: &[Record<'static>],
    signed: bool,
    update: &Update<'_>,
) -> Option<Rcode> {
    let outside = |name: &Name<'_>| !name.is_subdomain_of(zone.apex());
    let owners: HashSet<Vec<u8>> = held.iter().map(|record| key(&record.name)).collect();
    for prerequisite in update.prerequisites() {
        let named = match prerequisite {
            Prerequisite::InUse(name)
            | Prerequisite::NotInUse(name)
            | Prerequisite::Exists { name, .. }
            | Prerequisite::Absent { name, .. } => name,
            Prerequisite::Holds(record) => &record.name,
        };
        if outside(named) {
            return Some(Rcode::NOTZONE);
        }
        if let Some(code) = fails_with(zone, held, &owners, prerequisite) {
            return Some(code);
        }
    }
    if sets_differ(held, update.prerequisites()) {
        return Some(Rcode::NXRRSET);
    }
    for change in update.updates() {
        let named = match change {
            UpdateRecord::Add(record) | UpdateRecord::DeleteRecord(record) => &record.name,
            UpdateRecord::DeleteName(name) | UpdateRecord::DeleteSet { name, .. } => name,
        };
        if outside(named) {
            return Some(Rcode::NOTZONE);
        }
        let rtype = match change {
            UpdateRecord::Add(record) => Some(record.record_type()),
            UpdateRecord::DeleteRecord(record) if signed => Some(record.record_type()),
            UpdateRecord::DeleteSet { rtype, .. } if signed => Some(*rtype),
            _ => None,
        };
        if rtype.is_some_and(|rtype| SIGNED.contains(&rtype.value())) {
            return Some(Rcode::REFUSED);
        }
    }
    None
}

/// A NOTZONE names a name outside the zone that the update carries. The conditions come in order, so
/// no condition before the first one outside the zone fails. A name outside the zone in the update
/// section comes up only after every condition holds. Review found this branch empty, which passed a
/// `Zone::update` that refused every update as NOTZONE.
fn notzone_explained(zone: &Zone, update: &Update<'_>, error: &UpdateError) {
    let UpdateError::NotZone { name } = error else {
        panic!("NOTZONE from {error}");
    };
    let outside = |name: &Name<'_>| !name.is_subdomain_of(zone.apex());
    assert!(
        outside(name),
        "NOTZONE for {name}, which is inside the zone"
    );
    let held: Vec<Record<'static>> = zone.holds().cloned().collect();
    let owners: HashSet<Vec<u8>> = held.iter().map(|record| key(&record.name)).collect();
    for prerequisite in update.prerequisites() {
        let named = match prerequisite {
            Prerequisite::InUse(name)
            | Prerequisite::NotInUse(name)
            | Prerequisite::Exists { name, .. }
            | Prerequisite::Absent { name, .. } => name,
            Prerequisite::Holds(record) => &record.name,
        };
        if outside(named) {
            assert_eq!(
                named, name,
                "NOTZONE names another name than the first outside"
            );
            return;
        }
        let failed = fails_with(zone, &held, &owners, prerequisite);
        assert!(
            failed.is_none(),
            "NOTZONE, and {prerequisite:?} fails first with {failed:?}"
        );
    }
    assert!(
        !sets_differ(&held, update.prerequisites()),
        "NOTZONE, and a set that the conditions hold is another set"
    );
    let first = update.updates().iter().find_map(|change| {
        let named = match change {
            UpdateRecord::Add(record) | UpdateRecord::DeleteRecord(record) => &record.name,
            UpdateRecord::DeleteName(name) | UpdateRecord::DeleteSet { name, .. } => name,
        };
        outside(named).then_some(named)
    });
    assert_eq!(
        first,
        Some(name),
        "NOTZONE names no first name outside the zone"
    );
}

/// Whether a CNAME can stand at `owner` after the `earlier` changes, read in order, which blocks
/// an add of other data there. `true` where it is held or where the reading cannot tell, such as a
/// CNAME added at an owner whose other data decides whether it lands, so the check of the add is
/// left out rather than wrong. Review found any earlier add of a CNAME taken as a block, even one
/// that a later deletion removed.
fn cname_before(zone: &Zone, owner: &[u8], earlier: &[UpdateRecord<'_>]) -> bool {
    // The canonical data of the CNAME that can stand at the owner. An added CNAME counts whether or
    // not it lands, and a deletion of its data removes it either way. Review found a deletion by
    // record ignored after such an add.
    let mut cname: Option<Vec<u8>> = zone
        .holds()
        .find(|held| key(&held.name) == owner && held.record_type() == RecordType::CNAME)
        .map(|held| canonical(&held.rdata));
    for change in earlier {
        match change {
            UpdateRecord::DeleteName(name) if key(name) == owner => cname = None,
            UpdateRecord::DeleteSet { name, rtype }
                if key(name) == owner && *rtype == RecordType::CNAME =>
            {
                cname = None;
            }
            UpdateRecord::DeleteRecord(record)
                if key(&record.name) == owner && record.record_type() == RecordType::CNAME =>
            {
                if cname.as_ref() == Some(&canonical(&record.rdata)) {
                    cname = None;
                }
            }
            UpdateRecord::Add(record)
                if key(&record.name) == owner && record.record_type() == RecordType::CNAME =>
            {
                cname = Some(canonical(&record.rdata));
            }
            _ => {}
        }
    }
    cname.is_some()
}

/// The update explains the change and the zone after, by the rules of RFC 2136 section 3.4.2, read
/// again here rather than through `Zone::update`.
fn change_explained(
    zone: &Zone,
    update: &Update<'_>,
    apex: &Name<'_>,
    after: &Zone,
    change: &Change,
    off: &HashSet<Identified>,
) {
    // The section without the adds of records turned off, which apply as if they were not there.
    let section: Vec<UpdateRecord<'_>> = update
        .updates()
        .iter()
        .filter(|change| !turned_off(off, change))
        .cloned()
        .collect();
    let adds: Vec<&Record<'_>> = section
        .iter()
        .filter_map(|change| match change {
            UpdateRecord::Add(record) => Some(record),
            _ => None,
        })
        .collect();
    // The SOA at the apex moves by the serial, which the checks of the serial hold.
    let serial = |record: &Record<'_>| {
        record.record_type() == RecordType::SOA && record.name == *zone.apex()
    };
    for added in change.added.iter().filter(|record| !serial(record)) {
        assert!(
            adds.iter().any(|add| same(add, added)) || zone.holds().any(|held| same(held, added)),
            "the change added {added}, which no add holds"
        );
    }
    // An add replaces the record of the same data, the CNAME, the DNAME, the SOA and the WKS of the
    // same address and protocol, and gives its set its lifetime.
    let replaces = |add: &Record<'_>, removed: &Record<'_>| {
        key(&add.name) == key(&removed.name)
            && add.record_type() == removed.record_type()
            && (canonical(&add.rdata) == canonical(&removed.rdata)
                || matches!(
                    add.record_type(),
                    RecordType::CNAME | RecordType::DNAME | RecordType::SOA
                )
                || (wks_head(add).is_some() && wks_head(add) == wks_head(removed))
                || add.ttl != removed.ttl)
    };
    for removed in change.removed.iter().filter(|record| !serial(record)) {
        let named = section.iter().any(|change| match change {
            UpdateRecord::DeleteName(name) => key(name) == key(&removed.name),
            UpdateRecord::DeleteSet { name, rtype } => {
                key(name) == key(&removed.name) && *rtype == removed.record_type()
            }
            UpdateRecord::DeleteRecord(record) => same(record, removed),
            UpdateRecord::Add(add) => replaces(add, removed),
        });
        assert!(
            named,
            "the change removed {removed}, which the update does not name"
        );
    }

    // The section applies in order (RFC 2136 section 3.4.2), so a deletion is undone only by an add
    // after it, and an add only by a deletion after it. Review found the section read as a bag,
    // which held nothing of "delete the set, then add", the update that a DHCP server sends.
    let apex = key(apex);
    let kept = |owner: &[u8], rtype: RecordType| {
        rtype == RecordType::SOA || (owner == apex.as_slice() && rtype == RecordType::NS)
    };
    let changes = section.as_slice();
    for (at, change) in changes.iter().enumerate() {
        let (earlier, later) = (&changes[..at], &changes[at + 1..]);
        let later_adds = || {
            later.iter().filter_map(|change| match change {
                UpdateRecord::Add(record) => Some(record),
                _ => None,
            })
        };
        // The records at `owner` that `held` picks hold only what a later add names, where an add of
        // the owner follows the deletion, and nothing where none does.
        let left_only_by_later_adds =
            |owner: &[u8], held: &dyn Fn(&Record<'_>) -> bool, what: &str| {
                let added_later = later_adds().any(|add| key(&add.name) == owner && held(add));
                for record in after
                    .holds()
                    .filter(|record| key(&record.name) == owner && held(record))
                {
                    assert!(
                        added_later && later_adds().any(|add| same(add, record)),
                        "{what} at {at} left {record}, which no later add names"
                    );
                }
            };
        match change {
            UpdateRecord::DeleteSet { name, rtype } => {
                let owner = key(name);
                if !kept(&owner, *rtype) {
                    let what = format!("the deletion of the {rtype} set at {name}");
                    left_only_by_later_adds(
                        &owner,
                        &|record| record.record_type() == *rtype,
                        &what,
                    );
                }
            }
            UpdateRecord::DeleteName(name) => {
                let owner = key(name);
                let what = format!("the deletion of every set at {name}");
                left_only_by_later_adds(
                    &owner,
                    &|record| !kept(&owner, record.record_type()),
                    &what,
                );
            }
            UpdateRecord::DeleteRecord(record) => {
                let undone = later_adds().any(|add| same(add, record));
                if !kept(&key(&record.name), record.record_type()) && !undone {
                    assert!(
                        !after.holds().any(|held| same(held, record)),
                        "the deletion of {record} at {at} left it"
                    );
                }
            }
            UpdateRecord::Add(record) => {
                let rtype = record.record_type();
                let owner = key(&record.name);
                let undone = later.iter().any(|change| match change {
                    UpdateRecord::DeleteName(name) => key(name) == owner,
                    UpdateRecord::DeleteSet {
                        name,
                        rtype: deleted,
                    } => key(name) == owner && *deleted == rtype,
                    UpdateRecord::DeleteRecord(deleted) => same(deleted, record),
                    // A later WKS of the same address and protocol and other data replaces it.
                    UpdateRecord::Add(add) => {
                        wks_head(record).is_some()
                            && key(&add.name) == owner
                            && wks_head(add) == wks_head(record)
                            && !same(add, record)
                    }
                });
                // A CNAME blocks the add: one the zone holds that no earlier change removed, or one
                // an earlier add put there. A deletion of a CNAME of other data removes nothing.
                let blocked = cname_before(zone, &owner, earlier);
                let ignored = matches!(
                    rtype,
                    RecordType::SOA | RecordType::CNAME | RecordType::DNAME
                ) || undone
                    || blocked
                    || zone.aname(&record.name).is_some();
                if !ignored {
                    assert!(
                        after.holds().any(|held| same(held, record)),
                        "the add of {record} at {at} did not land"
                    );
                }
                // The last add of a set gives every record of the set its lifetime (RFC 2181
                // section 5.2), an add that a later deletion of its record undoes included. Where
                // the set was deleted whole after this add, or a later add of the set follows, this
                // add decides nothing. Review found the lifetimes unread: an update that dropped the
                // new lifetime of a held record passed.
                let decides = !later.iter().any(|change| match change {
                    UpdateRecord::Add(add) => key(&add.name) == owner && add.record_type() == rtype,
                    UpdateRecord::DeleteName(name) => key(name) == owner,
                    UpdateRecord::DeleteSet {
                        name,
                        rtype: deleted,
                    } => key(name) == owner && *deleted == rtype,
                    UpdateRecord::DeleteRecord(_) => false,
                });
                let lands = !matches!(
                    rtype,
                    RecordType::SOA | RecordType::CNAME | RecordType::DNAME
                ) && !blocked
                    && zone.aname(&record.name).is_none();
                if decides && lands {
                    for held in after
                        .holds()
                        .filter(|held| key(&held.name) == owner && held.record_type() == rtype)
                    {
                        assert_eq!(
                            held.ttl, record.ttl,
                            "{held} holds another lifetime than the last add of its set, at {at}"
                        );
                    }
                }
            }
        }
    }
}

/// The change, written as a transaction of the journal, read back from its bytes and replayed onto
/// the zone before, gives the zone after: each set with the same records, exactly as written, in
/// the same order. The same transaction replayed onto the zone after is refused, because the
/// serial moved. An empty change is not journaled, and the zone after it is the zone before, order
/// included.
fn replay_explained(before: &Zone, after: &Zone, change: &Change) {
    use zone::journal::{Added, Addition, Header, JournalId, Kind, Removal, Removed, Transaction};
    if change.is_empty() {
        assert_eq!(
            sets(after),
            sets(before),
            "an empty change gives the zone before, order included"
        );
        return;
    }
    let transaction = Transaction {
        kind: Kind::Change,
        sequence: 1,
        serial_before: before.soa().serial,
        serial_after: after.soa().serial,
        time: 0,
        command: [0; 16],
        removed: change
            .removed
            .iter()
            .map(|record| Removed {
                record: record.clone(),
                how: Removal::Deleted,
            })
            .collect(),
        added: change
            .added
            .iter()
            .map(|record| Added {
                record: record.clone(),
                refreshed: None,
                how: Addition::New,
            })
            .collect(),
        noted: Vec::new(),
    };
    // Through the bytes of a journal, as the start reads it.
    let header = Header {
        zone: before.id().clone(),
        id: JournalId::new([1; 16]),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut bytes = Vec::new();
    header.write(&mut bytes);
    // A change past the size of a frame is the journal's to refuse, and the replay is held on the
    // transaction as built.
    let read = match transaction.write(&mut bytes) {
        Ok(_) => {
            let reading = zone::journal::read(&bytes).expect("a journal this target wrote");
            let [(read, _)] = &reading.transactions[..] else {
                panic!(
                    "one transaction written, and {} read",
                    reading.transactions.len()
                );
            };
            assert_eq!(*read, transaction, "the transaction reads back");
            read.clone()
        }
        Err(_) => transaction,
    };
    let read = &read;
    let replayed = before
        .replay(read)
        .unwrap_or_else(|error| panic!("the change of an update does not replay: {error}"));
    assert_eq!(sets(&replayed), sets(after), "the replay of the change");
    assert_eq!(
        exact(&replayed.negative_soa()),
        exact(&after.negative_soa()),
        "the SOA after the replay"
    );
    assert!(
        matches!(
            after.replay(read),
            Err(zone::ReplayError::SerialBefore { .. })
        ),
        "the change replayed onto the zone after it"
    );
}

/// A record exactly as written: its owner in its case, its class, its type, its lifetime and its
/// data, as bytes. `Record` compares names without case, so it cannot hold a replay to the case.
type Exact = (Vec<u8>, u16, u16, u32, Vec<u8>);

fn exact(record: &Record<'_>) -> Exact {
    let mut data = Vec::new();
    record.rdata.write(&mut data);
    (
        record.name.wire().to_vec(),
        record.class.value(),
        record.record_type().value(),
        record.ttl.seconds(),
        data,
    )
}

/// Each set of a zone in its order, each record exactly as written, by its owner folded to lower
/// case and its type.
fn sets(zone: &Zone) -> std::collections::BTreeMap<(Vec<u8>, u16), Vec<Exact>> {
    let mut sets: std::collections::BTreeMap<_, Vec<_>> = std::collections::BTreeMap::new();
    for record in zone.holds() {
        let owner = record.name.wire().to_ascii_lowercase();
        sets.entry((owner, record.record_type().value()))
            .or_default()
            .push(exact(record));
    }
    sets
}

/// Whether serial `new` comes after `old` by RFC 1982 section 3.2.
fn ahead(new: u32, old: u32) -> bool {
    new != old && new.wrapping_sub(old) < 1 << 31
}

/// The no-refresh interval, the reading of the clock of aging, and the refresh interval of the
/// aging branch, from the first line of the text that starts `;aging `: a kind `R`, `H` or `U`, the
/// hours of the no-refresh interval, and the seconds of the reading.
struct AgingChoice {
    reading: AgingNow,
    no_refresh: u64,
    aging: Aging,
}

fn aging_choice(text: &str) -> Option<AgingChoice> {
    let line = text
        .lines()
        .find_map(|line| line.trim_start().strip_prefix(";aging "))?;
    let mut words = line.split_whitespace();
    let kind = words.next()?;
    let hours: u64 = words.next()?.parse().ok()?;
    let seconds: u64 = words.next()?.parse().ok()?;
    let no_refresh = hours.checked_mul(3_600)?;
    let aging = Aging::new(
        Duration::from_secs(no_refresh),
        Duration::from_secs(7 * 86_400),
    )?;
    let reading = match kind {
        "R" => AgingNow::Running(Refreshed::new(seconds)?),
        "H" => AgingNow::Held(Refreshed::new(seconds)?),
        "U" => AgingNow::Unavailable,
        _ => return None,
    };
    Some(AgingChoice {
        reading,
        no_refresh,
        aging,
    })
}

/// The transport that the model names by a flag, as the zone names it.
fn transport(udp: bool) -> zone::Transport {
    if udp {
        zone::Transport::Udp
    } else {
        zone::Transport::Stream
    }
}

/// The sender of an aged update and its transport, as an address and as the text that a written
/// rule of it holds: the sender of every update over TCP and over UDP, and a sender that no rule
/// names, so the model reads the rules of a sender and of a transport.
struct Sending {
    sender: IpAddr,
    from: &'static str,
    udp: bool,
}

/// Whether the written rules of `sending`, over its transport, cover the set of `name` and `rtype`,
/// read from the text of the policy alone, as [`expected`] reads an add: the rule of a refresh of
/// aging.
fn covers_set(
    written: &[Written],
    sending: &Sending,
    apex: &Name<'_>,
    name: &Name<'_>,
    rtype: RecordType,
) -> bool {
    let apex_only = name == apex && [RecordType::SOA, RecordType::NS].contains(&rtype);
    !apex_only
        && written
            .iter()
            .filter(|rule| !rule.key && rule.from == sending.from && (rule.udp || !sending.udp))
            .any(|rule| {
                let named = match rule.name.strip_prefix("*.") {
                    Some(base) => {
                        let base = Name::from_text(base).expect("a name this target writes");
                        name != &base && name.is_subdomain_of(&base)
                    }
                    None => name == &Name::from_text(rule.name).expect("a name this target writes"),
                };
                named && rule.types.is_none_or(|list| list.contains(&rtype))
            })
}

/// A record by its identity for aging: the owner without case, the type, and the canonical data.
type Keyed = (Vec<u8>, u16, Vec<u8>);

fn keyed(record: &Record<'_>) -> Keyed {
    (
        key(&record.name),
        record.record_type().value(),
        canonical(&record.rdata),
    )
}

/// The group that a record ages with (RFC 4703): the owner for A, AAAA, PTR and DHCID, else the
/// record alone.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum AgingGroup {
    Owner(Vec<u8>),
    Alone(Keyed),
}

fn aging_group(record: &Keyed) -> AgingGroup {
    match record.1 {
        1 | 28 | 12 | 49 => AgingGroup::Owner(record.0.clone()),
        _ => AgingGroup::Alone(record.clone()),
    }
}

/// The times after an update of a zone with aging, by a reading of the rules of aging that shares
/// no code with `Zone::update_aged`. A record that the zone after serves and the zone before served
/// by its identity keeps the time it had. A new record takes the time of a running or a held
/// reading, and none where the reading has no time. The SOA never ages. Where the reading runs,
/// each add of the section, but a SOA and an add of a record held off, whose record the zone after
/// serves, triggers its group. The snapshot of a group is its timed records of the zone before that
/// the zone after still serves. Where it is empty or its newest time plus the no-refresh interval
/// is at or before the reading, each record of the snapshot that a written rule of the sender
/// covers over its transport takes the reading, and no other.
fn expected_times(
    before: &Zone,
    after: &Zone,
    update: &Update<'_>,
    off: &HashSet<Identified>,
    choice: &AgingChoice,
    written: &[Written],
    sending: &Sending,
) -> HashMap<Keyed, u64> {
    let soa = RecordType::SOA.value();
    let before_times: HashMap<Keyed, u64> = before
        .times()
        .into_iter()
        .map(|(record, time)| (keyed(record), time.get()))
        .collect();
    let names: HashMap<Keyed, Name<'static>> = before
        .times()
        .into_iter()
        .map(|(record, _)| (keyed(record), record.name.clone()))
        .collect();
    let served_before: HashSet<Keyed> = before.holds().map(keyed).collect();
    let served_after: HashSet<Keyed> = after.holds().map(keyed).collect();
    let (stamp, running) = match choice.reading {
        AgingNow::Running(time) => (Some(time.get()), true),
        AgingNow::Held(time) => (Some(time.get()), false),
        AgingNow::Unavailable => (None, false),
    };
    let mut times: HashMap<Keyed, u64> = HashMap::new();
    for record in &served_after {
        if served_before.contains(record) {
            if let Some(time) = before_times.get(record) {
                times.insert(record.clone(), *time);
            }
        } else if let Some(time) = stamp
            && record.1 != soa
        {
            times.insert(record.clone(), time);
        }
    }
    if let (true, Some(now)) = (running, stamp) {
        let triggered: BTreeSet<AgingGroup> = update
            .updates()
            .iter()
            .filter(|change| !turned_off(off, change))
            .filter_map(|change| match change {
                UpdateRecord::Add(record) if record.record_type() != RecordType::SOA => {
                    Some(keyed(record))
                }
                _ => None,
            })
            .filter(|record| served_after.contains(record))
            .map(|record| aging_group(&record))
            .collect();
        for group in triggered {
            let snapshot: Vec<(&Keyed, u64)> = before_times
                .iter()
                .filter(|(record, _)| {
                    aging_group(record) == group && served_after.contains(*record)
                })
                .map(|(record, time)| (record, *time))
                .collect();
            let open = match snapshot.iter().map(|(_, time)| *time).max() {
                None => true,
                Some(newest) => newest
                    .checked_add(choice.no_refresh)
                    .is_some_and(|due| now >= due),
            };
            // Each record of the snapshot that a rule of the sender covers, and no other.
            if open {
                for (record, _) in snapshot {
                    let covered = names.get(record).is_some_and(|name| {
                        covers_set(
                            written,
                            sending,
                            before.apex(),
                            name,
                            RecordType::new(record.1),
                        )
                    });
                    if covered {
                        times.insert(record.clone(), now);
                    }
                }
            }
        }
    }
    times
}

/// The aging branch: the same update of the zone with `[update.aging]` through `Zone::update_aged`,
/// at the reading of `choice`. It refuses where `Zone::update` refuses, with the same error. Where
/// it applies, it holds the same records and the same serial, its change removes what the change of
/// `Zone::update` removes and adds what it adds, then time changes of records that the zone serves
/// as written before and after, and its times are those of [`expected_times`]. Its frame replays
/// onto the zone before to its zone after, times included, with the bound of the text that it
/// carries, and a change of times alone keeps the serial.
fn aging_explained(
    zone: &Zone,
    update: &Update<'_>,
    rfc: &Result<zone::Applied, UpdateError>,
    choice: &AgingChoice,
    written: &[Written],
    sending: &Sending,
) {
    let aged_zone = zone
        .clone()
        .with_policy(policy(written).map(|policy| policy.with_aging(Some(choice.aging))));
    let aged = aged_zone.update_aged(
        update,
        SerialScheme::Increment,
        NOW,
        choice.reading,
        &zone::Sender::new(sending.sender, transport(sending.udp)),
    );
    let (applied, aged) = match (rfc, aged) {
        (Err(rfc), Err(aged)) => {
            assert_eq!(&aged, rfc, "the aged update refused another way");
            return;
        }
        (Ok(applied), Ok(aged)) => (applied, aged),
        (rfc, aged) => panic!(
            "the aged update gave {:?} where the update gave {:?}",
            aged.err(),
            rfc.as_ref().err()
        ),
    };
    assert_eq!(
        counted(aged.zone.holds()),
        counted(applied.zone.holds()),
        "the aged update holds other records"
    );
    assert_eq!(
        aged.zone.soa().serial,
        applied.zone.soa().serial,
        "the aged update moved the serial another way"
    );
    let change = &aged.change;
    assert_eq!(
        change.removed, applied.change.removed,
        "the aged update removed other records"
    );
    let (records, retimed) = change
        .added
        .split_at(applied.change.added.len().min(change.added.len()));
    assert_eq!(
        records,
        applied.change.added.as_slice(),
        "the aged update added other records"
    );
    for record in retimed {
        assert!(
            zone.holds().any(|held| identity(held) == identity(record))
                && applied
                    .zone
                    .holds()
                    .any(|held| identity(held) == identity(record)),
            "a time change of {record}, which the zone does not serve as written before and after"
        );
        assert!(
            change
                .times()
                .iter()
                .any(|(timed, _)| identity(timed) == identity(record)),
            "a time change of {record} with no time"
        );
    }
    let off = off_identities(zone);
    let found: HashMap<Keyed, u64> = aged
        .zone
        .times()
        .into_iter()
        .map(|(record, time)| (keyed(record), time.get()))
        .collect();
    let wanted = expected_times(zone, &applied.zone, update, &off, choice, written, sending);
    assert_eq!(found, wanted, "the times after the aged update");
    // The authorization of a refresh, on its own: each record of the zone before whose time moved
    // is one that a rule of the sender covers. Review found a seed that moved a DHCID that the
    // policy does not let the sender change.
    for (record, time) in zone.times() {
        let moved = found
            .get(&keyed(record))
            .is_some_and(|after| *after != time.get());
        assert!(
            !moved
                || covers_set(
                    written,
                    sending,
                    zone.apex(),
                    &record.name,
                    record.record_type()
                ),
            "the aged update moved the time of {record}, which no rule of the sender covers"
        );
    }
    assert_eq!(
        aged.zone.turned_off(),
        zone.turned_off(),
        "the aged update changed the records turned off"
    );
    if !change.is_empty() {
        let transaction = zone::journal::Transaction::change(
            1,
            (zone.soa().serial, aged.zone.soa().serial),
            0,
            [0; 16],
            change,
        )
        .expect("the change of an aged update makes a frame");
        // Through the bytes of a journal, as the start reads it.
        let header = zone::journal::Header {
            zone: zone.id().clone(),
            id: zone::journal::JournalId::new([1; 16]),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let mut bytes = Vec::new();
        header.write(&mut bytes);
        // A change of a zone of this target is bounded, so its frame always writes.
        transaction
            .write(&mut bytes)
            .expect("the frame of an aged update writes");
        let reading = zone::journal::read(&bytes).expect("a journal this target wrote");
        let [(read, _)] = &reading.transactions[..] else {
            panic!(
                "one aged transaction written, and {} read",
                reading.transactions.len()
            );
        };
        assert_eq!(*read, transaction, "the aged transaction reads back");
        let transaction = read.clone();
        let replayed = zone
            .replay(&transaction)
            .expect("the frame of an aged update replays");
        assert_eq!(
            sets(&replayed),
            sets(&aged.zone),
            "the replay of the aged frame holds other records"
        );
        assert_eq!(
            replayed.turned_off(),
            aged.zone.turned_off(),
            "the replay of the aged frame holds other records turned off"
        );
        let times = |zone: &Zone| -> Vec<(Identity, u64)> {
            let mut all: Vec<(Identity, u64)> = zone
                .times()
                .into_iter()
                .map(|(record, time)| (identity(record), time.get()))
                .collect();
            all.sort();
            all
        };
        assert_eq!(
            times(&replayed),
            times(&aged.zone),
            "the replay of the aged times"
        );
        assert_eq!(
            change.text_bound_after(zone, zone.text_bound()),
            Some(aged.zone.text_bound()),
            "the aged change carries another bound of the text"
        );
        if applied.change.is_empty() {
            assert!(
                change.changes_times_alone(zone),
                "a refresh alone that is no change of times alone"
            );
        }
    }
}

/// `zone` with a signed form at the serial of its source, and the records that it holds then, or `None`
/// where it takes none.
fn signed(zone: &Zone) -> Option<(Zone, Vec<Record<'static>>)> {
    let apex = zone.apex().clone();
    let soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)?
        .clone();
    let key = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![1; 64],
    );
    let of = |covered, ttl: Ttl| {
        let labels = u8::try_from(apex.rrsig_label_count()).expect("an apex this target writes");
        let signature = Rrsig::new(
            covered,
            Algorithm::ECDSAP256SHA256,
            labels,
            ttl.seconds(),
            2_000_000_000,
            1_900_000_000,
            1,
            apex.clone(),
            vec![2; 64],
        );
        Record::new(apex.clone(), Class::IN, ttl, RData::Rrsig(signature))
    };
    let mut records = zone::fixtures::signed_chain(zone, 1, 3);
    records.push(of(RecordType::SOA, soa.ttl));
    records.push(of(RecordType::DNSKEY, soa.ttl));
    let key = RData::Dnskey(key);
    records.push(Record::new(apex.clone(), Class::IN, soa.ttl, key));
    let held = zone.holds().chain(&records).cloned().collect();
    Some((zone.clone().with_signed(soa, records).ok()?, held))
}

/// `zone` with no ANAME set and each other record. An export writes each record as one line, or a SOA as
/// one line and its numbers: the owner, a lifetime where it differs, the class and the type. An owner
/// holds no blank, and the word after it is a lifetime or the class.
fn without_anames(zone: &Zone, expiry: bool) -> Option<Zone> {
    let kept = |line: &&str| {
        let mut words = line.split_ascii_whitespace().skip(1).take(3);
        words.find(|word| *word == "IN").is_none() || words.next() != Some("ANAME")
    };
    let export = zone.export();
    let lines: Vec<&str> = export.lines().filter(kept).collect();
    let text = lines.join("\n");
    let files = Files::one(&text).with_record_expiry(expiry);
    let plain = Zone::read_files(zone.id().clone(), zone.apex().clone(), &files).ok()?;
    assert!(plain.anames().is_empty(), "an ANAME stayed in the zone");
    assert_eq!(content(&plain).0, content(zone).0, "another record went");
    Some(plain)
}

/// Hold the update of `zone` with no ANAME and with a signed form to a second reading.
fn signed_alike(zone: &Zone, expiry: bool, update: &Update<'_>) {
    let Some(plain) = without_anames(zone, expiry) else {
        return;
    };
    let Some((signed, held)) = signed(&plain) else {
        return;
    };
    let found = signed.update(update, SerialScheme::Increment, NOW);
    if let Some(first) = first_refusal_of(&plain, &held, true, update) {
        let error = found.expect_err("a signed zone took an update that has to fail");
        assert_eq!(error.rcode(), first, "a signed zone refused with {error}");
        let made = matches!(error, UpdateError::SignedType { .. });
        assert_eq!(made, first == Rcode::REFUSED, "a signed zone refused with {error}");
        return;
    }
    // Every condition holds, so the changes alone decide.
    let Ok(free) = Update::build(update.id(), plain.apex(), update.updates()) else {
        panic!("the changes of an update that reads do not read alone");
    };
    match (found, plain.update(&free, SerialScheme::Increment, NOW)) {
        (Ok(found), Ok(plain)) => {
            let start = signed.soa().serial;
            let next = SerialScheme::Increment.next(start, NOW);
            let moved = if plain.change.is_empty() { start } else { next };
            assert_eq!(found.zone.soa().serial, moved, "the source took another serial");
            let asked = signed.asked_serial(update);
            let served = asked.unwrap_or(moved);
            assert_eq!(plain.zone.soa().serial, served, "another serial was asked for");
            let added = |change: &Change, serial| {
                let mut added = change.added.clone();
                for record in &mut added {
                    if let RData::Soa(soa) = &mut record.rdata {
                        soa.serial = serial;
                    }
                }
                added
            };
            assert_eq!(added(&found.change, served), plain.change.added);
            assert_eq!(found.change.removed, plain.change.removed);
        }
        (found, plain) => assert_eq!(found.err(), plain.err(), "a signed zone refused another way"),
    }
}

fuzz_target!(|data: &[u8]| {
    let split = data
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(data.len());
    let (text, rest) = data.split_at(split);
    let rest = rest.get(1..).unwrap_or_default();
    let [prerequisites, updates, records @ ..] = rest else {
        return;
    };

    let apex = Name::from_text(APEX).expect("an apex this target writes");
    let id = ZoneId::new("fuzzed").expect("an id this target writes");
    // A zone that does not read is the business of `zone_read`.
    let text = String::from_utf8_lossy(text);
    let keyed = text
        .lines()
        .any(|line| line.trim_start().starts_with(";record_expiry"));
    let files = Files::one(&text).with_record_expiry(keyed);
    let Ok(zone) = Zone::read_files(id, apex.clone(), &files) else {
        return;
    };
    let holed = zone.clone().with_policy(policy(&HOLED));
    let keyed_zone = zone.clone().with_policy(policy(&KEYED));
    let zone = zone.with_policy(policy(&WHOLE));
    let bytes = message(&apex, *prerequisites, *updates, records);
    // A message that does not read is the business of `update_parse`.
    let Ok(update) = Update::parse(&bytes) else {
        return;
    };

    for (udp, signed) in [(false, false), (true, false), (false, true), (true, true)] {
        let policies = [
            (&zone, &WHOLE[..]),
            (&holed, &HOLED[..]),
            (&keyed_zone, &KEYED[..]),
        ];
        for (held, written) in policies {
            assert_eq!(
                held.allows(&update, &sender(signed, udp)),
                expected(held, &update, &apex, written, (udp, signed)),
                "the two readings of the policy disagree, over UDP {udp}, signed {signed}"
            );
        }
    }
    let allowed = zone.allows(&update, &sender(false, false));
    // Strict mode against an ordered reading of its own. A refusal before the changes is the same
    // in both modes. Past them, the first change that the reading finds ignored, deleting what
    // the zone keeps, or changing nothing is the refusal of strict mode, by its name, its type and
    // its rule. Where the reading finds none, strict mode gives what the mode of RFC 2136 gives.
    let strict = zone.update_strict(&update, SerialScheme::Increment, NOW);
    let rfc = zone.update(&update, SerialScheme::Increment, NOW);
    signed_alike(&zone, keyed, &update);
    let past_the_changes = matches!(
        &rfc,
        Ok(_) | Err(UpdateError::Broken(_) | UpdateError::Unreplayable { .. })
    );
    if !past_the_changes {
        assert_eq!(
            strict.as_ref().err(),
            rfc.as_ref().err(),
            "strict mode refused another way before the changes"
        );
    } else {
        match (first_ignored(&zone, &update), &strict) {
            (
                Some((name, rtype, rule)),
                Err(UpdateError::Ignored {
                    name: found,
                    rtype: of,
                    rule: why,
                }),
            ) => {
                assert_eq!(found, &name, "strict mode named another change");
                assert_eq!(*of, rtype, "strict mode named another type");
                assert_eq!(format!("{why:?}"), rule, "strict mode named another rule");
            }
            (Some(expected), strict) => {
                panic!("the reading finds {expected:?} ignored, and strict mode gave {strict:?}")
            }
            (None, Ok(strict)) => {
                let Ok(rfc) = &rfc else {
                    panic!("strict mode applied what the mode of RFC 2136 refused: {rfc:?}");
                };
                assert_eq!(strict.change, rfc.change, "strict mode changed another way");
                assert_eq!(strict.zone, rfc.zone, "strict mode gave another zone");
            }
            (None, Err(error)) => {
                assert!(
                    !matches!(
                        error,
                        UpdateError::Ignored { .. } | UpdateError::Unreplayable { .. }
                    ),
                    "strict mode refused what the reading takes: {error:?}"
                );
                assert_eq!(
                    Some(error),
                    rfc.as_ref().err(),
                    "strict mode refused another way"
                );
            }
        }
    }
    // The aging branch, where the text names a reading of the clock of aging.
    if let Some(choice) = aging_choice(&text) {
        let other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let runs = [
            (&EVERY[..], SENDER, "192.0.2.1", false),
            (&WHOLE[..], SENDER, "192.0.2.1", false),
            (&WHOLE[..], SENDER, "192.0.2.1", true),
            (&EVERY[..], other, "203.0.113.9", false),
        ];
        for (written, sender, from, udp) in runs {
            let sending = Sending { sender, from, udp };
            aging_explained(&zone, &update, &rfc, &choice, written, &sending);
        }
    }
    let applied = match rfc {
        Ok(applied) => applied,
        Err(error) => {
            assert!(
                !matches!(
                    error,
                    UpdateError::OtherZone { .. }
                        | UpdateError::BuiltIn { .. }
                        | UpdateError::TooManyRecords { .. }
                        | UpdateError::Ignored { .. }
                ),
                "a refusal the input cannot reach: {error}"
            );
            assert!(
                [
                    Rcode::NOTZONE,
                    Rcode::NXDOMAIN,
                    Rcode::YXDOMAIN,
                    Rcode::NXRRSET,
                    Rcode::YXRRSET,
                    Rcode::REFUSED,
                ]
                .contains(&error.rcode()),
                "{error} answers {}",
                error.rcode()
            );
            assert!(!error.to_string().is_empty());
            refusal_explained(&zone, &update, &error);
            return;
        }
    };
    let after = &applied.zone;
    let change = &applied.change;
    assert!(
        after.holds().any(|record| record.name == apex
            && record.record_type() == RecordType::NS
            && after.expiry_of(record).is_none()),
        "the update left no NS of the apex without an expiry time"
    );
    // Every time of the zone after is the time of a record that it serves.
    assert!(
        after.times_are_held(),
        "a time of a record that the zone lacks"
    );
    assert_eq!(
        first_refusal(&zone, &update),
        None,
        "applied, and the reading in order refuses"
    );
    let off = off_identities(&zone);
    change_explained(&zone, &update, &apex, after, change, &off);
    assert_eq!(
        after.turned_off(),
        zone.turned_off(),
        "an update changed the records turned off"
    );
    if allowed {
        policy_explained(&update, &apex, change);
    }
    replay_explained(&zone, after, change);
    // The bound of the text after is the bound before, carried by the change.
    assert_eq!(
        change.text_bound_after(&zone, zone.text_bound()),
        Some(after.text_bound()),
        "the change carries another bound of the text"
    );

    // The change accounts for every record: before, less what it removed, plus what it added.
    let mut expected = counted(zone.holds());
    for record in &change.removed {
        let held = expected.get_mut(&identity(record));
        let held =
            held.unwrap_or_else(|| panic!("the change removed {record}, which was not held"));
        assert!(
            *held > 0,
            "the change removed {record} more times than it was held"
        );
        *held -= 1;
    }
    for record in &change.added {
        *expected.entry(identity(record)).or_default() += 1;
    }
    expected.retain(|_, count| *count > 0);
    assert_eq!(
        expected,
        counted(after.holds()),
        "the change does not account for the records after"
    );
    let removed = counted(change.removed.iter());
    for record in &change.added {
        assert!(
            !removed.contains_key(&identity(record)),
            "the change removed and added {record}"
        );
    }
    assert_eq!(
        change.is_empty(),
        counted(zone.holds()) == counted(after.holds()),
        "the change is empty where the records are not the same, or the other way round"
    );

    assert_eq!(after.apex(), &apex, "the update moved the apex");
    assert_eq!(
        content(after).1,
        content(&zone).1,
        "the update changed an ANAME set"
    );
    // RFC 2136 sections 3.4.2.2 and 3.6: the SOA after the update, read again. An add of a SOA at
    // the apex replaces it where its serial is ahead of the SOA before it and of the one the update
    // started from, in order, and other SOA adds are ignored. Where none landed and the update
    // changed the zone, the serial alone moves by the scheme. Review found the other fields of the
    // SOA unread, and an ignored add taken for the serial.
    let start = zone.soa().serial;
    let mut soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA && record.name == apex)
        .expect("the SOA of a zone that read")
        .clone();
    for change in update.updates() {
        let UpdateRecord::Add(add) = change else {
            continue;
        };
        if turned_off(&off, change) {
            continue;
        }
        let (RData::Soa(new), RData::Soa(held)) = (&add.rdata, &soa.rdata) else {
            continue;
        };
        if add.name == apex && ahead(new.serial.value(), held.serial.value()) && ahead(new.serial.value(), start.value()) {
            soa = add.clone().into_owned();
        }
    }
    let moved =
        matches!(&soa.rdata, RData::Soa(held) if held.serial == start) && !change.is_empty();
    if moved {
        let others = |records: &[Record<'static>]| {
            records
                .iter()
                .any(|record| record.record_type() != RecordType::SOA)
        };
        assert!(
            others(&change.added) || others(&change.removed),
            "the serial moved, and nothing else changed"
        );
        if let RData::Soa(held) = &mut soa.rdata {
            held.serial = SerialScheme::Increment.next(start, NOW);
        }
    }
    let held = after
        .holds()
        .find(|record| record.record_type() == RecordType::SOA && record.name == apex)
        .expect("the SOA of a zone after an update");
    assert!(
        identity(held) == identity(&soa),
        "the SOA after is {held}, and the reading of the update gives {soa}"
    );
    // Every record that the zone charges toward the limit: its records, each ANAME target, and each
    // record turned off.
    let charged = |zone: &Zone| {
        let targets: usize = zone
            .anames()
            .iter()
            .map(|owner| owner.targets().len())
            .sum();
        zone.records() + targets + zone.turned_off().len()
    };
    assert!(
        charged(after) <= MAX_RECORDS,
        "{} records passed the limit",
        charged(after)
    );
    assert_eq!(
        after.check_targets(),
        Ok(()),
        "the zone after breaks a target"
    );
    let apex_soa = after
        .holds()
        .filter(|record| record.name == apex && record.record_type() == RecordType::SOA)
        .count();
    assert_eq!(apex_soa, 1, "one SOA at the apex");
    assert!(
        after
            .holds()
            .all(|record| record.record_type() != RecordType::SOA || record.name == apex),
        "a SOA away from the apex"
    );

    // The export is the text an operator takes to another server and back.
    let exported = after.export();
    assert!(
        exported.len() as u64 <= after.text_bound(),
        "an export of {} octets over its bound of {}",
        exported.len(),
        after.text_bound()
    );
    if exported.len() <= MAX_TEXT_BYTES {
        let again = Zone::read(
            ZoneId::new("fuzzed").expect("an id this target writes"),
            apex.clone(),
            &exported,
        )
        .unwrap_or_else(|error| panic!("the export does not read back: {error}\n{exported}"));
        assert_eq!(
            content(&again),
            content(after),
            "the export changed the zone:\n{exported}"
        );
    }

    // The update reads no clock and no random state, so it gives the same result again.
    let again = zone
        .update(&update, SerialScheme::Increment, NOW)
        .unwrap_or_else(|error| panic!("the same update failed the second time: {error}"));
    assert!(
        again.zone == applied.zone,
        "the same update gave another zone"
    );
    assert_eq!(
        again.change, applied.change,
        "the same update gave another change"
    );
});
