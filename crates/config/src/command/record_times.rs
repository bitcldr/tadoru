//! The rows of `record_times.sqlite` that a change of a zone writes at its time (ADR-307,
//! `09-authoritative-zones/07-zone-types.md`, "The time a record last changed"). `zone` says which
//! identities a change sets and deletes; this gives them their time, in the range of `Refreshed`.
//! The command applier writes them (task 3).

use state::record_times::{Timed, TimedRow, TimesWrite};
use zone::RecordTimesChange;

/// The rows that one change writes: those it sets with their time, and those it deletes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TimedRows {
    pub set: Vec<TimedRow>,
    pub deleted: Vec<[u8; 32]>,
}

impl TimedRows {
    /// The rows of `change` at `at`, in seconds since 1970. Where `at` is 0 or past the range of
    /// `Refreshed`, as a clock before 1970 gives, the change writes no time: each identity that it
    /// sets is deleted, so its record shows no time rather than the time before the change.
    pub fn at(change: &RecordTimesChange, at: u64) -> Self {
        let mut rows = Self {
            set: Vec::with_capacity(change.set().len()),
            deleted: change
                .deleted()
                .iter()
                .map(|identity| identity.octets())
                .collect(),
        };
        for set in change.set() {
            match Timed::new(set.ttl.seconds(), set.off, at) {
                Some(timed) => rows.set.push((set.identity.octets(), timed)),
                None => rows.deleted.push(set.identity.octets()),
            }
        }
        rows
    }

    /// The write of these rows, for `RecordTimes::write`.
    pub fn write(&self) -> TimesWrite<'_> {
        TimesWrite::Delta {
            set: &self.set,
            deleted: &self.deleted,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use dns_proto::{Name, Ttl};
    use zone::{RecordIdentity, RecordTimesSet};

    use super::*;

    fn identity(target: &str) -> RecordIdentity {
        RecordIdentity::of_aname(
            &Name::from_text("home.arpa").unwrap(),
            &Name::from_text(target).unwrap(),
        )
    }

    /// One set at a lifetime of 300, turned off, and one deletion.
    fn change() -> RecordTimesChange {
        RecordTimesChange::new(
            vec![RecordTimesSet {
                identity: identity("set.example"),
                ttl: Ttl::new(300).unwrap(),
                off: true,
            }],
            vec![identity("gone.example")],
        )
    }

    /// The first and the last second of the range of `Refreshed` set the row with its lifetime, its
    /// off flag and its time. 0, the second past the range and the largest number give no time:
    /// the row that the change sets is deleted, after the deletions of the change. Breaks: keep the
    /// row out of range with no time; drop the deletions of the change.
    #[test]
    fn a_time_outside_the_range_of_refreshed_gives_no_time() {
        for at in [1, 253_402_300_799] {
            let rows = TimedRows::at(&change(), at);
            assert_eq!(
                rows,
                TimedRows {
                    set: vec![(
                        identity("set.example").octets(),
                        Timed::new(300, true, at).unwrap()
                    )],
                    deleted: vec![identity("gone.example").octets()],
                },
                "{at}"
            );
        }
        for at in [0, 253_402_300_800, u64::MAX] {
            assert_eq!(
                TimedRows::at(&change(), at),
                TimedRows {
                    set: vec![],
                    deleted: vec![
                        identity("gone.example").octets(),
                        identity("set.example").octets()
                    ],
                },
                "{at}"
            );
        }
    }

    /// The write is a delta of these rows.
    #[test]
    fn the_write_is_a_delta_of_the_rows() {
        let rows = TimedRows::at(&change(), 1_000);
        let TimesWrite::Delta { set, deleted } = rows.write() else {
            panic!("not a delta");
        };
        assert_eq!(
            (set, deleted),
            (rows.set.as_slice(), rows.deleted.as_slice())
        );
    }
}
