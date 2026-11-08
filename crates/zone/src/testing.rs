//! Helpers of tests: the strict apply of a difference, which the tests of this crate, of
//! `pipeline` and the fuzz target `zone_differences` share (`docs/12-zone-replication/03-ixfr.md`,
//! "The strict apply of a test"), and the generators that the tests of more than one module of this
//! crate share.
//!
//! Outside this crate it is behind the feature `test-support`, which a crate turns on in its
//! `[dev-dependencies]` alone, in a build with debug assertions, as every test hook of the
//! workspace is (`tadoru/tests/hook_gates.rs`). A fuzz build has them on.

use std::collections::BTreeMap;

use dns_proto::Record;
use dns_proto::transfer::Difference;

use crate::digest::wire_form;
use crate::{RecordKey, Zone, record_key};

#[cfg(test)]
pub(crate) use drawn::*;

/// The hook that lets a test take a zone that breaks the rule of the NS of the apex with no expiry
/// time, as a build before the rule took it (ADR-334 point 5).
pub use crate::notes::without_apex_ns_expiry;

thread_local! {
    /// How many times this thread called [`Zones::differences`](crate::Zones::differences), the
    /// one accessor of a list, so a test holds that a path reads no list at all.
    pub static DIFFERENCES_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The copy of a zone that a secondary holds: each record that a transfer of the zone sends
/// ([`Zone::transferable`]), by its identity, the owner in any case, the type and the canonical
/// data, with its exact form. A set holds each record once by its identity, so the copy does too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secondary {
    records: BTreeMap<RecordKey, Vec<u8>>,
}

impl Secondary {
    /// The copy of `zone` that a whole transfer gives.
    pub fn of(zone: &Zone) -> Self {
        Self {
            records: zone
                .holds()
                .map(|record| (record_key(record), wire_form(record)))
                .collect(),
        }
    }

    /// The exact form of each record of the copy, sorted: [`Zone::transferable`] of the zone that
    /// it copies.
    pub fn forms(&self) -> Vec<Vec<u8>> {
        let mut forms: Vec<Vec<u8>> = self.records.values().cloned().collect();
        forms.sort_unstable();
        forms
    }
}

/// Why [`apply_strict`] refused a difference. `at` is the place of the difference in the list
/// that it applied, and `record` the record, as text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StrictError {
    /// A deletion, the older SOA included, of a record that the copy does not hold in exactly
    /// that form.
    #[error("difference {at} deletes {record}, which the copy does not hold in that form")]
    Missing { at: usize, record: String },
    /// An addition, the newer SOA included, of a record that the copy holds by its identity, in
    /// any form.
    #[error("difference {at} adds {record}, which the copy holds")]
    Present { at: usize, record: String },
    /// A deleted record that the copy still holds after the difference, or an added one that it
    /// held before it, in exactly that form.
    #[error("difference {at} both deletes and keeps {record}")]
    Kept { at: usize, record: String },
}

/// The copy after `differences`, applied in order to `copy` as strictly as a secondary can: a
/// deletion of a record that the copy does not hold in that exact form, and an addition of one
/// that it holds by its identity, are refused. Each difference applies in the order of RFC 1995
/// section 4: the older SOA and the deleted records go, then the newer SOA and the added records
/// come. A record in both lists by its identity, such as a new lifetime, is legal, because it goes
/// before it comes. Then each deleted record must be gone from the copy after, and each added one
/// absent from the copy before, by its exact form.
///
/// A set apply that takes a deletion of a missing record lets a wrong difference pass, so no test
/// of a difference applies one any other way.
pub fn apply_strict<'d>(
    copy: &Secondary,
    differences: impl IntoIterator<Item = &'d Difference>,
) -> Result<Secondary, StrictError> {
    let mut copy = copy.clone();
    for (at, difference) in differences.into_iter().enumerate() {
        let before = copy.clone();
        let text = |record: &Record<'_>| record.to_string();
        let going = std::iter::once(difference.older()).chain(difference.deleted());
        for record in going {
            let key = record_key(record);
            match copy.records.get(&key) {
                Some(form) if *form == wire_form(record) => {
                    copy.records.remove(&key);
                }
                _ => {
                    return Err(StrictError::Missing {
                        at,
                        record: text(record),
                    });
                }
            }
        }
        let coming = std::iter::once(difference.newer()).chain(difference.added());
        for record in coming {
            let key = record_key(record);
            if copy.records.contains_key(&key) {
                return Err(StrictError::Present {
                    at,
                    record: text(record),
                });
            }
            copy.records.insert(key, wire_form(record));
        }
        let held = |copy: &Secondary, record: &Record<'_>| {
            copy.records.get(&record_key(record)) == Some(&wire_form(record))
        };
        let kept = difference
            .deleted()
            .iter()
            .find(|record| held(&copy, record))
            .or_else(|| {
                difference
                    .added()
                    .iter()
                    .find(|record| held(&before, record))
            });
        if let Some(record) = kept {
            return Err(StrictError::Kept {
                at,
                record: text(record),
            });
        }
    }
    Ok(copy)
}

/// The generators that the property tests of this crate share.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod drawn {
    use dns_proto::Name;

    use crate::update::{Identity, identity};
    use crate::{Zone, ZoneId};

    /// A generator of numbers for the property tests of the fold and of a record change, seeded so
    /// that a failure runs again the same.
    pub(crate) struct Draw(pub(crate) u64);

    impl Draw {
        pub(crate) fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 >> 33).unwrap() % bound.max(1)
        }

        /// One line of a zone at home.arpa: a record at one of a few owners, served or turned off.
        pub(crate) fn line(&mut self) -> String {
            let (owner, last) = (self.below(12), self.below(250));
            match self.below(5) {
                0 => format!("h{owner} IN A 192.0.2.{last}"),
                1 => format!("g{owner} 60 IN A 192.0.2.{last}"),
                2 => format!("h{owner} IN TXT \"t{last}\""),
                3 => format!("h{owner} IN AAAA 2001:db8::{last:x}"),
                _ => format!(";off h{owner} IN A 198.51.100.{last}"),
            }
        }
    }

    /// A zone at home.arpa of up to 200 drawn lines past its SOA, its NS and the address of `ns`,
    /// and its text.
    pub(crate) fn drawn_zone(draw: &mut Draw) -> (Zone, String) {
        let mut lines = std::collections::BTreeSet::new();
        for _ in 0..draw.below(201) {
            lines.insert(draw.line());
        }
        let text = lines.into_iter().fold(
            String::from(
                "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
            ),
            |text, line| text + &line + "\n",
        );
        let zone = Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            &text,
        )
        .unwrap();
        (zone, text)
    }

    /// The identity of each record of each set of `zone`, set by set, in the order of the set.
    pub(crate) fn sets_in_order(
        zone: &Zone,
    ) -> std::collections::BTreeMap<(Vec<u8>, u16), Vec<Identity>> {
        let mut sets: std::collections::BTreeMap<(Vec<u8>, u16), Vec<Identity>> =
            Default::default();
        for record in zone.holds() {
            let key = (crate::key_of(&record.name), record.record_type().value());
            sets.entry(key).or_default().push(identity(record));
        }
        sets
    }

    /// A drawn zone with records turned off that a turn on makes aliases of: a CNAME alone at its
    /// name, a CNAME beside an address, and a DNAME. The fold test keeps its own zones, so its seeds
    /// stay as they are (RZ2-001). Its SOA has the serial `serial`, so a test of the serial after a
    /// change reaches serials other than 1 (RZ7-004), and `extra` is put after the drawn lines as it
    /// is, such as an ANAME that a change must keep (RZ7-005).
    pub(crate) fn drawn_zone_with_aliases(draw: &mut Draw, serial: u32, extra: &str) -> Zone {
        let (_, text) = drawn_zone(draw);
        let mut text = text.replacen("admin 1 3600", &format!("admin {serial} 3600"), 1) + extra;
        for owner in 0..draw.below(4) {
            match draw.below(3) {
                0 => text += &format!(";off c{owner} IN CNAME h{}\n", draw.below(12)),
                1 => {
                    text += &format!(";off c{owner} IN CNAME h{}\n", draw.below(12));
                    text += &format!(";off c{owner} IN A 192.0.2.{}\n", draw.below(250));
                }
                _ => text += &format!(";off d{owner} IN DNAME example.net.\n"),
            }
        }
        Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            &text,
        )
        .unwrap()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
