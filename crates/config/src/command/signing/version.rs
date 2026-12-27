//! One signed version of a zone, made in memory. Nothing here writes a file or a row, and nothing
//! reads the clock: the caller gives the time that the clock of the zones allowed.

use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use dns_proto::Serial;
use signer::{KeyFile, KeyMode, SigningAlgorithm};
use state::{BaseRow, NewRow, SignedServe, WitnessRow};
use zone::sign::{
    self, Draft, DraftError, Judged, Limit, Reuse, SignatureDays, SignatureTimes, SignedSize,
    SigningRules, Work,
};
use zone::signed_file::{self, Change, FailureClass, Header, Policy, SignedFile, VersionId};
use zone::{Compared, ContentDigest, PolicyAlgorithm, SerialScheme, SigningPolicy, Zone};
use zone_store::signed_zones::{Placed, SignedUnread, Which, read};
use zone_store::zone_clock::SigningTime;

use super::admission::Room;
use super::renew::{End, NotRenewed, refused, waits};
use super::run::{NotRun, Outcome, RunFile};
use super::start::names;
use crate::command::witness::{apex_key, witnessed_of};

/// The most records that a new version of one zone serves. A larger one takes more memory and time
/// than a run of a home server has.
const MOST_RECORDS: usize = 650_000;

fn most_records() -> usize {
    hooks::most_records().unwrap_or(MOST_RECORDS)
}

/// The bound of a test, so it needs no large zone.
#[cfg(test)]
pub(super) mod hooks {
    use std::cell::Cell;

    thread_local! {
        static MOST: Cell<Option<usize>> = const { Cell::new(None) };
    }

    pub(super) fn most_records() -> Option<usize> {
        MOST.get()
    }

    /// Have at most `most` records in a signed zone for `f`, on this thread.
    #[cfg(debug_assertions)]
    pub(in crate::command::signing) fn with_most<T>(most: usize, f: impl FnOnce() -> T) -> T {
        MOST.set(Some(most));
        let given = f();
        MOST.set(None);
        given
    }
}

/// The bodies of the hooks in a build that is no test.
#[cfg(not(test))]
mod hooks {
    #[inline(always)]
    pub(super) fn most_records() -> Option<usize> {
        None
    }
}

/// Why there is no version.
#[derive(Debug, thiserror::Error)]
pub enum NotMade {
    /// The keys do not sign with the algorithm that the zone asks for.
    #[error("the key file has another algorithm than the zone asks for")]
    OtherAlgorithm,
    /// The zone asks for two keys and the file has one, or the other way round.
    #[error("the key file has another number of keys than split_keys asks for")]
    OtherMode,
    #[error("the zone asks for signatures of a number of days that no build signs with")]
    Days,
    #[error("the row of the zone in the serial witness is not one that a version can follow")]
    Row,
    /// No serial is left inside the bound of the row.
    #[error("no serial is left for a new version, so the zone needs a reset of its serial")]
    Bound,
    #[error(
        "the signed zone needs {records} records of {octets} octets, more than its file can hold"
    )]
    AboveFile { records: usize, octets: usize },
    /// More records than this build signs in one zone, in a version that is larger than the one
    /// served.
    #[error("the signed zone would serve {records} records, and a signed zone has {most} at most")]
    TooLarge { records: usize, most: usize },
    #[error("the new version does not stay in its time")]
    Times,
    #[error(transparent)]
    Draft(#[from] DraftError),
    #[error(transparent)]
    Encoded(#[from] signed_file::NotWritten),
}

/// What a version is made from. Each part is read under the lock that the caller holds until the
/// version is served, or it is judged again there.
pub(super) struct Sources<'a> {
    /// The zone with the records that the version gets.
    pub(super) zone: &'a Arc<Zone>,
    /// The zone that serves a signed version, which the new one starts from. A renewal has the same
    /// one in both.
    pub(super) served: Option<&'a Arc<Zone>>,
    /// A signed version that nobody served, whose signatures are newer than those of `served`: the
    /// result of a run that no longer fits.
    pub(super) old: Option<&'a Arc<Zone>>,
    /// The row of its apex.
    pub(super) row: Option<&'a WitnessRow>,
    pub(super) keys: &'a KeyFile,
    pub(super) policy: &'a SigningPolicy,
    pub(super) scheme: SerialScheme,
    /// The committed file holds the version that is served. Where it does not, only a new version
    /// gives the zone a file.
    pub(super) is_filed: bool,
    /// The serial that the SOA of a client asks for. The version takes it where it is ahead of the
    /// row and inside the bound, in place of the serial of the source.
    pub(super) asked: Option<Serial>,
}

/// A version that nothing names yet.
pub(super) struct NewVersion {
    pub(super) zone: Arc<Zone>,
    pub(super) id: VersionId,
    /// `None` once the file has a name.
    pub(super) file: Option<RunFile>,
    pub(super) made: signed_file::Made,
    /// The time that its run got.
    pub(super) at: SigningTime,
    pub(super) times: SignatureTimes,
    /// The difference from the zone that is served, where one is.
    pub(super) compared: Option<Compared>,
    /// The zone that it replaces, with its octets, after a large run.
    pub(super) before: Option<(Arc<Zone>, usize)>,
    /// Its share of the memory, until it is served.
    pub(super) room: Option<Room>,
}

/// A version with no octets of a file, so its run holds less memory.
pub(super) struct Unfiled {
    pub(super) zone: Arc<Zone>,
    pub(super) made: signed_file::Made,
    pub(super) times: SignatureTimes,
}

impl Sources<'_> {
    /// Whether the version that is served has the source of [`Self::zone`], so its file does too.
    fn has_source(&self) -> bool {
        self.served.is_some_and(|served| {
            Arc::ptr_eq(served, self.zone) || served.source_digest() == self.zone.source_digest()
        })
    }

    /// Whether a version of `size` can be made, which costs no signature. `served` is how many records
    /// the zone serves now. A zone above [`MOST_RECORDS`] keeps what it has and can shrink.
    ///
    /// # Errors
    ///
    /// [`NotMade::AboveFile`], [`NotMade::TooLarge`], and what [`keys_fit`] gives.
    pub(super) fn takes(
        keys: &KeyFile,
        policy: &SigningPolicy,
        size: &SignedSize,
        served: usize,
    ) -> Result<(), NotMade> {
        keys_fit(keys, policy)?;
        if !SignedFile::fits(size.records, size.octets) {
            return Err(NotMade::AboveFile {
                records: size.records,
                octets: size.octets,
            });
        }
        let most = most_records();
        match size.records > most && size.records > served {
            true => Err(NotMade::TooLarge {
                records: size.records,
                most,
            }),
            false => Ok(()),
        }
    }

    /// The limit that no run of a version of `size` passes.
    pub(super) fn whole<'l>(size: &SignedSize, stop: &'l dyn Fn() -> bool) -> Limit<'l> {
        Limit {
            // A run makes each signature, or it looks at an old one first.
            signatures: size.signatures.saturating_mul(2),
            octets: usize::MAX,
            stop,
        }
    }

    /// Make the version with the work of `limit` at most, and say what it took. `None`: nothing that
    /// is served would change, and the source is the one of the file.
    ///
    /// # Errors
    ///
    /// [`NotMade`]. A run that passes its limit gives [`DraftError::AboveLimit`], and nothing of it
    /// is left.
    pub(super) fn make_within(
        &self,
        change: Change,
        at: &SigningTime,
        limit: &Limit<'_>,
    ) -> Result<(Option<Unfiled>, Work), NotMade> {
        let days = SignatureDays::new(self.policy.signature_days()).ok_or(NotMade::Days)?;
        let row = match self.row {
            Some(row) => Some(witnessed_of(row).ok_or(NotMade::Row)?),
            None => None,
        };
        let rules = SigningRules {
            days,
            denial: self.policy.denial(),
        };
        let keys = self.keys.keys();
        let old = self.old.or(self.served);
        let reuse = old.map_or(Reuse::Nothing, |zone| Reuse::Signed(zone));
        let draft = Draft::of(Arc::clone(self.zone), reuse, rules, keys, at.wall(), limit)?;
        let base = sign::Base {
            served: self.served.cloned(),
            row,
        };
        let changed = match self.is_filed {
            true => match draft.judge(base, keys, limit)? {
                Judged::Same(version) if self.has_source() => return Ok((None, version.work())),
                // The records that are served stay with their serial, and the file gets the new source.
                Judged::Same(version) => return self.unfiled(*version, at, change),
                Judged::Changed(changed) => changed,
            },
            false => draft.changed(base, keys)?,
        };
        let source = self.asked.unwrap_or(self.zone.soa().serial);
        let serial = match &row {
            Some(row) => row
                .signed_as(source, self.scheme, at.wall())
                .ok_or(NotMade::Bound)?,
            None => source,
        };
        self.unfiled(changed.finish(serial, keys, limit)?, at, change)
    }

    /// `version` with what it was made from.
    fn unfiled(
        &self,
        version: sign::Version,
        at: &SigningTime,
        change: Change,
    ) -> Result<(Option<Unfiled>, Work), NotMade> {
        let work = version.work();
        let zone = version.into_zone();
        let times = zone
            .signature_times(at.wall())
            .filter(|times| times.hold_at(at.wall()))
            .ok_or(NotMade::Times)?;
        let made = self.made(change);
        let zone = Arc::new(zone);
        Ok((Some(Unfiled { zone, made, times }), work))
    }

    /// What the header of a version of these parts says of it, by `change`.
    pub(super) fn made(&self, change: Change) -> signed_file::Made {
        signed_file::Made {
            key: *self.keys.identity().octets(),
            policy: made_policy(self.keys, self.policy),
            base: base_of(self.row),
            change,
        }
    }
}

/// The file of a version under a name that a start reads.
#[derive(Debug)]
pub(super) struct NamedFile {
    pub(super) header: Header,
    /// The file as this process holds it, so its later steps read no body. `None` for a small one.
    pub(super) placed: Option<Placed>,
}

impl NewVersion {
    /// The version of a finished run, whose file gets the header `made`.
    ///
    /// # Errors
    ///
    /// The refusal of the run, and a run that found nothing to change.
    pub(super) fn of(
        outcome: Outcome,
        at: SigningTime,
        made: signed_file::Made,
        room: Option<Room>,
    ) -> Result<Box<Self>, End> {
        match outcome {
            Outcome::New(new) => Ok(Box::new(Self {
                zone: new.zone,
                id: new.version,
                file: Some(new.file),
                made,
                at,
                times: new.times,
                compared: new.compared,
                before: new.before,
                room,
            })),
            Outcome::Same => waits("the zone has this version already"),
            Outcome::Failed(why) => refused(match *why {
                NotRun::NotMade { error, .. } => NotRenewed::NotMade(error),
                other => NotRenewed::File(other.to_string()),
            }),
        }
    }

    /// The write that moves `row` to this version, judged while the revision `judged_in` runs.
    pub(super) fn serve(&self, row: Option<&WitnessRow>, judged_in: Option<u64>) -> SignedServe {
        let version = self.id;
        SignedServe {
            apex: apex_key(self.zone.apex()),
            zone_id: String::from(self.zone.id().as_str()),
            base: row.map(|row| BaseRow {
                serial: row.serial,
                digest: row.digest,
                digest_version: row.digest_version,
            }),
            row: NewRow {
                serial: version.serial,
                digest: version.digest.octets(),
                digest_version: ContentDigest::VERSION,
                expire: self.zone.served_soa().expire,
            },
            key: self.made.key,
            judged_in,
        }
    }
}

/// Whether `keys` are what `policy` asks for.
///
/// # Errors
///
/// [`NotMade::OtherAlgorithm`] and [`NotMade::OtherMode`].
pub(super) fn keys_fit(keys: &KeyFile, policy: &SigningPolicy) -> Result<(), NotMade> {
    fits(keys.algorithm(), keys.mode(), policy)
}

/// [`keys_fit`] for keys of `algorithm` in `mode`.
pub(super) fn fits(
    algorithm: SigningAlgorithm,
    mode: KeyMode,
    policy: &SigningPolicy,
) -> Result<(), NotMade> {
    if algorithm != algorithm_of(policy.algorithm()) {
        return Err(NotMade::OtherAlgorithm);
    }
    match (mode == KeyMode::KskZsk) == policy.split_keys() {
        true => Ok(()),
        false => Err(NotMade::OtherMode),
    }
}

/// The settings that a version by `keys` under `policy` names in its file.
fn made_policy(keys: &KeyFile, policy: &SigningPolicy) -> Policy {
    Policy {
        algorithm: keys.algorithm().algorithm(),
        split_keys: keys.mode() == KeyMode::KskZsk,
        denial: policy.denial(),
        signature_days: policy.signature_days(),
    }
}

/// A version that a row names, on its source, and that can serve as it is.
pub(super) struct Reusable {
    pub(super) zone: Arc<Zone>,
    pub(super) header: Header,
    pub(super) times: SignatureTimes,
}

/// The version that `row` names, where one of the two files of the zone holds it, it was
/// made from the records of `source` by `keys` under `policy`, and each signature is in its time at
/// `now`. `None` where the zone needs a new version, which takes a running server.
///
/// # Errors
///
/// A read that failed for a time.
pub(super) fn reusable(
    root: &Path,
    source: &Zone,
    row: Option<&WitnessRow>,
    (keys, policy): (&KeyFile, &SigningPolicy),
    now: SystemTime,
) -> Result<Option<Reusable>, SignedUnread> {
    let known = |error: SignedUnread| match error.class() {
        FailureClass::Temporary => Err(error),
        FailureClass::Damaged | FailureClass::Foreign => Ok(None),
    };
    for which in [Which::Committed, Which::Next] {
        let file = read(root, source.id(), source.apex(), which).or_else(known)?;
        let file = file.filter(|file| {
            let header = file.header();
            names(row, header)
                && header.made().key == *keys.identity().octets()
                && header.made().policy == made_policy(keys, policy)
        });
        let Some(file) = file else { continue };
        let header = file.header().clone();
        let Ok(zone) = file.onto(source.clone()) else {
            continue;
        };
        let times = zone.signature_times(now);
        if let Some(times) = times.filter(|times| times.hold_at(now)) {
            return Ok(Some(Reusable {
                zone: Arc::new(zone),
                header,
                times,
            }));
        }
    }
    Ok(None)
}

fn base_of(row: Option<&WitnessRow>) -> signed_file::Base {
    row.map_or(signed_file::Base::NoRow, |row| signed_file::Base::Row {
        serial: row.serial,
        digest_version: row.digest_version,
        digest: row.digest,
    })
}

pub(super) fn algorithm_of(policy: PolicyAlgorithm) -> SigningAlgorithm {
    match policy {
        PolicyAlgorithm::EcdsaP256Sha256 => SigningAlgorithm::EcdsaP256Sha256,
        PolicyAlgorithm::Ed25519 => SigningAlgorithm::Ed25519,
        PolicyAlgorithm::RsaSha256 => SigningAlgorithm::RsaSha256,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
