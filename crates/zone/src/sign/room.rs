//! Whether a set of zones fits once some of them are signed, worked out before any signature.
//!
//! The check of a set counts the records of a signed form that is there. A generation that makes a
//! new one has to refuse before it signs, so it counts what each form will hold.

use dns_proto::RecordType;

use super::KeyShape;
use crate::signed_file::Denial;
use crate::{Budget, MAX_SET_RECORDS, Origin, Zone, ZoneError, ZoneId, Zones, key_of};

/// The signed form of a zone in a count of the set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedForm {
    /// The one that the zone holds, or none.
    Held,
    /// The one that these keys make of the source, in the place of the one that the zone holds.
    Made(KeyShape, Denial),
}

impl SignedForm {
    /// The records that `zone` spends of the set with this form.
    fn records(self, zone: &Zone) -> usize {
        let added = match self {
            Self::Held => zone.signed_records(),
            Self::Made(keys, denial) => {
                // The size counts the source as well, where a set counts more of it than a zone
                // serves.
                zone.signed_size(&keys, denial)
                    .records
                    .saturating_sub(zone.records())
            }
        };
        zone.own_records().saturating_add(added)
    }
}

impl Zones {
    /// The records of the zones of an operator, each with the form that `form` gives for it, of the
    /// copy of the local root, and of the versions that wait for their row. It signs nothing.
    ///
    /// # Errors
    ///
    /// The refusal of a set past [`MAX_SET_RECORDS`], with the whole count.
    pub fn room_signed(&self, form: impl Fn(&Zone) -> SignedForm) -> Result<usize, ZoneError> {
        let mut budget = Budget::reserved(self.reserve());
        for zone in self.of_operator() {
            budget.records = budget.records.saturating_add(form(zone).records(zone));
        }
        match budget.records > MAX_SET_RECORDS {
            true => Err(budget.past_records()),
            false => Ok(budget.records),
        }
    }

    /// Each zone whose rollover would not fit in the set beside the other zones as they are, with
    /// the records of the whole set at the peak of that rollover. `keys` gives the shape of the
    /// keys of a signed zone now, and `None` for each other zone. A set that is past the limit now
    /// gives each signed zone.
    pub fn rollover_room(
        &self,
        keys: impl Fn(&Zone) -> Option<(KeyShape, Denial)>,
    ) -> Vec<(ZoneId, usize)> {
        self.rollover_peaks(|zone| {
            let (keys, denial) = keys(zone)?;
            Some(SignedForm::Made(keys.in_a_rollover(), denial).records(zone))
        })
    }

    /// Each zone whose rollover would not fit, as [`Self::rollover_room`] says it, from `peak`: the
    /// records that a zone spends of the set at the peak of its rollover, and `None` for a zone that
    /// has none.
    pub fn rollover_peaks(&self, peak: impl Fn(&Zone) -> Option<usize>) -> Vec<(ZoneId, usize)> {
        let now = |zone: &Zone| SignedForm::Held.records(zone);
        let all = self.of_operator().map(now).fold(
            Budget::reserved(self.reserve()).records,
            usize::saturating_add,
        );
        self.of_operator()
            .filter_map(|zone| {
                let peak = peak(zone)?;
                // A rollover makes no zone smaller.
                let records = all.saturating_add(peak.saturating_sub(now(zone)));
                (records > MAX_SET_RECORDS).then(|| (zone.id().clone(), records))
            })
            .collect()
    }

    fn of_operator(&self) -> impl Iterator<Item = &Zone> {
        self.iter().filter(|zone| zone.origin() == Origin::Operator)
    }
}

impl Zone {
    /// The records that the zone spends of the set at the peak of a rollover of the keys that it
    /// serves, with a chain of `denial`. It walks the zone and reads no key file. `None` where the
    /// zone serves no DNSKEY set.
    pub fn peak_in_a_rollover(&self, denial: Denial) -> Option<usize> {
        let at_apex = self.signed()?.owners.get(&key_of(self.apex()))?;
        let keys = (at_apex.iter())
            .filter(|record| record.record_type() == RecordType::DNSKEY)
            .count();
        let shape = KeyShape {
            keys,
            sign_keys: 1,
            sign_rest: 1,
            // The octets of a key change the octets of the zone and no count of records.
            signature: 0,
            public_key: 0,
        };
        let peak = SignedForm::Made(shape.in_a_rollover(), denial).records(self);
        (keys > 0).then_some(peak)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
