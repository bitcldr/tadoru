//! Helpers of tests: the strict apply of a difference, which the tests of this crate, of `pipeline`
//! and of `config` and the fuzz target `zone_differences` share, and the generators that the tests of more than one
//! module of this crate share.
//!
//! Outside this crate it is behind the feature `test-support`, which a crate turns on in its
//! `[dev-dependencies]` alone, in a build with debug assertions, as every test hook of the
//! workspace is (`tadoru/tests/hook_gates.rs`). A fuzz build has them on.

use dns_proto::Record;
use dns_proto::transfer::Difference;

use crate::copy::CopyApplyError;
use crate::copy::Records;
use crate::digest::wire_form;
use crate::{Zone, record_key};

#[cfg(test)]
pub(crate) use drawn::*;

/// The hook that lets a test take a zone that breaks the rule of the NS of the apex with no expiry
/// time, as a build before the rule took it.
pub use crate::notes::without_apex_ns_expiry;

thread_local! {
    /// How many times this thread called [`Zones::differences`](crate::Zones::differences), the
    /// one accessor of a list, so a test holds that a path reads no list at all.
    pub static DIFFERENCES_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// `zone` with `records` more in the count that a set spends of
/// [`MAX_SET_RECORDS`](crate::MAX_SET_RECORDS). The zone does not hold them: a query, a list and a
/// digest see its own records alone. A change of its records takes them away. For a test that needs a
/// set at its bound, and no record of it.
pub fn with_stated_records(zone: Zone, records: usize) -> Zone {
    zone.state_records(records)
}

/// `zone`, a signed zone, with no index of its chain of denial, as no path makes one: it holds each
/// record of its signed form, and each proof of it fails. For a test of a caller of
/// [`Zone::proof`].
pub fn without_chain(mut zone: Zone) -> Zone {
    zone.signed = zone
        .signed
        .map(|signed| std::sync::Arc::new(signed.without_chain()));
    zone
}

/// The copy of a zone that a secondary holds: each record that a transfer of the zone sends
/// ([`Zone::transferable`]), by its identity, the owner in any case, the type and the canonical
/// data, in its exact form. A set holds each record once by its identity, so the copy does too.
/// Two copies are equal where they hold the same records in the same exact forms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secondary {
    records: Records,
}

impl Secondary {
    /// The copy of `zone` that a whole transfer gives.
    pub fn of(zone: &Zone) -> Self {
        Self {
            records: Records::of(zone),
        }
    }

    /// The exact form of each record of the copy, sorted: [`Zone::transferable`] of the zone that
    /// it copies.
    pub fn forms(&self) -> Vec<Vec<u8>> {
        let mut forms: Vec<Vec<u8>> = self.records.iter().map(wire_form).collect();
        forms.sort_unstable();
        forms
    }
}

/// Why [`apply_strict`] refused a difference. `at` is the place of the difference in the list
/// that it applied, and `record` the record, as text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StrictError {
    /// A fault of the rule of a secondary, [`Copy::apply`](crate::copy::Copy::apply): a first serial
    /// that is not the copy, a gap, a deletion of a record that the copy does not hold, or an
    /// addition of one that it holds, by its identity.
    #[error(transparent)]
    Copy(#[from] CopyApplyError),
    /// A deletion, the older SOA included, of a record that the copy holds by its identity, but in
    /// another exact form: another lifetime, or a name in another case.
    #[error("difference {at} deletes {record}, which the copy holds in another form")]
    Form { at: usize, record: String },
    /// A deleted record that the copy still holds after the difference, or an added one that it
    /// held before it, in exactly that form.
    #[error("difference {at} both deletes and keeps {record}")]
    Kept { at: usize, record: String },
}

/// The copy after `differences`, applied in order to `copy` by the rule of a secondary
/// ([`Copy::apply`](crate::copy::Copy::apply)), and more strictly than a secondary can. Each difference
/// goes through the step of that rule: the first starts at the serial of the copy and each next
/// one where the one before ended, the older SOA and the deleted records go, then the newer SOA
/// and the added records come, each deleted record held and each added one not, by its identity.
/// A record in both lists by its identity, such as a new lifetime, is legal, because it goes
/// before it comes. On top of that rule, each deleted record must be held in its exact form, the
/// lifetime and the case included, each deleted record must be gone from the copy after, and each
/// added one absent from the copy before, by its exact form.
///
/// The apply takes the records alone, and not the rest of `Copy::apply`, which lowers the
/// lifetimes of each set: a difference that changed the lifetime of one record of a set alone
/// would pass there.
///
/// A set apply that takes a deletion of a missing record lets a wrong difference pass, so no test
/// of a difference applies one any other way.
pub fn apply_strict<'d>(
    copy: &Secondary,
    differences: impl IntoIterator<Item = &'d Difference>,
) -> Result<Secondary, StrictError> {
    let mut records = copy.records.clone();
    for (at, difference) in differences.into_iter().enumerate() {
        let before = records.clone();
        let text = |record: &Record<'_>| record.to_string();
        let going = std::iter::once(difference.older()).chain(difference.deleted());
        for record in going {
            let other = before
                .get(&record_key(record))
                .is_some_and(|held| wire_form(held) != wire_form(record));
            if other {
                return Err(StrictError::Form {
                    at,
                    record: text(record),
                });
            }
        }
        records.apply(at, difference)?;
        let held = |records: &Records, record: &Record<'_>| {
            records
                .get(&record_key(record))
                .is_some_and(|held| wire_form(held) == wire_form(record))
        };
        let kept = difference
            .deleted()
            .iter()
            .find(|record| held(&records, record))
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
    Ok(Secondary { records })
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
    /// name, a CNAME beside an address, and a DNAME. The fold test keeps its own zones, so its
    /// seeds stay as they are. Its SOA has the serial `serial`, so a test of the serial after a
    /// change reaches serials other than 1, and `extra` is put after the drawn lines as it is, such
    /// as an ANAME that a change must keep.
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
