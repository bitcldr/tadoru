//! One signed version of a zone, made in memory. Nothing here writes a file or a row, and nothing
//! reads the clock: the caller gives the time that the clock of the zones allowed.

use std::sync::Arc;

use signer::{KeyFile, KeyMode, SigningAlgorithm};
use state::{BaseRow, NewRow, SignedServe, WitnessRow};
use zone::sign::{
    self, Draft, DraftError, Judged, KeyShape, Limit, Reuse, SignatureDays, SignatureTimes,
    SignedSize, SigningRules,
};
use zone::signed_file::{self, Change, Encoded, Policy, SignedFile};
use zone::{ContentDigest, PolicyAlgorithm, SerialScheme, SigningPolicy, Zone};
use zone_store::zone_clock::SigningTime;

use crate::command::witness::{apex_key, witnessed_of};

/// Why there is no version.
#[derive(Debug, thiserror::Error)]
pub enum NotMade {
    /// The keys do not sign with the algorithm that the zone asks for.
    #[error("the key file has another algorithm than the zone asks for")]
    OtherAlgorithm,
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
    /// The row of its apex.
    pub(super) row: Option<&'a WitnessRow>,
    pub(super) keys: &'a KeyFile,
    pub(super) policy: &'a SigningPolicy,
    pub(super) scheme: SerialScheme,
    /// The committed file holds the version that is served. Where it does not, only a new version
    /// gives the zone a file.
    pub(super) is_filed: bool,
}

/// A version that nothing names yet.
pub(super) struct NewVersion {
    pub(super) zone: Arc<Zone>,
    pub(super) encoded: Encoded,
    pub(super) made: signed_file::Made,
    pub(super) times: SignatureTimes,
}

/// What a run gave.
pub(super) enum VersionRun {
    /// Nothing that is served would change, and the source is the one of the file.
    Same,
    New(Box<NewVersion>),
}

impl Sources<'_> {
    /// Whether the version that is served has the source of [`Self::zone`], so its file does too.
    fn has_source(&self) -> bool {
        self.served.is_some_and(|served| {
            Arc::ptr_eq(served, self.zone) || served.source_digest() == self.zone.source_digest()
        })
    }

    /// The size of the version, which costs no signature.
    ///
    /// # Errors
    ///
    /// [`NotMade::AboveFile`] and [`NotMade::OtherAlgorithm`].
    pub(super) fn size(&self) -> Result<SignedSize, NotMade> {
        if self.keys.algorithm() != algorithm_of(self.policy.algorithm()) {
            return Err(NotMade::OtherAlgorithm);
        }
        let shape: KeyShape = self.keys.shape();
        let size = self.zone.signed_size(&shape, self.policy.denial());
        match SignedFile::fits(size.records, size.octets) {
            true => Ok(size),
            false => Err(NotMade::AboveFile {
                records: size.records,
                octets: size.octets,
            }),
        }
    }

    /// Make the version of these parts at `at`, by `change`. A run ends where `stop` says so.
    ///
    /// # Errors
    ///
    /// [`NotMade`]. Nothing is served or written then, and the version of before stays.
    pub(super) fn make(
        &self,
        change: Change,
        at: &SigningTime,
        size: &SignedSize,
        stop: &dyn Fn() -> bool,
    ) -> Result<VersionRun, NotMade> {
        let days = SignatureDays::new(self.policy.signature_days()).ok_or(NotMade::Days)?;
        let row = match self.row {
            Some(row) => Some(witnessed_of(row).ok_or(NotMade::Row)?),
            None => None,
        };
        let limit = Limit {
            // A run makes each signature, or it looks at an old one first.
            signatures: size.signatures.saturating_mul(2),
            octets: usize::MAX,
            stop,
        };
        let rules = SigningRules {
            days,
            denial: self.policy.denial(),
        };
        let keys = self.keys.keys();
        let served = self.served;
        let reuse = served.map_or(Reuse::Nothing, |zone| Reuse::Signed(zone));
        let draft = Draft::of(Arc::clone(self.zone), reuse, rules, keys, at.wall(), &limit)?;
        let base = sign::Base {
            served: served.cloned(),
            row,
        };
        let changed = match self.is_filed {
            true => match draft.judge(base, keys, &limit)? {
                Judged::Same(_) if self.has_source() => return Ok(VersionRun::Same),
                // The records that are served stay with their serial, and the file gets the new source.
                Judged::Same(version) => return self.new_of(version.into_zone(), at, change),
                Judged::Changed(changed) => changed,
            },
            false => draft.changed(base, keys)?,
        };
        let source = self.zone.soa().serial;
        let serial = match &row {
            Some(row) => row
                .signed_as(source, self.scheme, at.wall())
                .ok_or(NotMade::Bound)?,
            None => source,
        };
        let zone = changed.finish(serial, keys, &limit)?.into_zone();
        self.new_of(zone, at, change)
    }

    /// The version `zone`, encoded, with what it was made from.
    fn new_of(&self, zone: Zone, at: &SigningTime, change: Change) -> Result<VersionRun, NotMade> {
        let times = zone
            .signature_times(at.wall())
            .filter(|times| times.hold_at(at.wall()))
            .ok_or(NotMade::Times)?;
        let encoded = Encoded::of(&zone)?;
        let made = signed_file::Made {
            key: *self.keys.identity().octets(),
            policy: Policy {
                algorithm: self.keys.algorithm().algorithm(),
                split_keys: self.keys.mode() == KeyMode::KskZsk,
                denial: self.policy.denial(),
                signature_days: self.policy.signature_days(),
            },
            base: base_of(self.row),
            change,
        };
        Ok(VersionRun::New(Box::new(NewVersion {
            zone: Arc::new(zone),
            encoded,
            made,
            times,
        })))
    }
}

impl NewVersion {
    /// The write that moves `row` to this version, judged while the revision `judged_in` runs.
    pub(super) fn serve(&self, row: Option<&WitnessRow>, judged_in: Option<u64>) -> SignedServe {
        let version = self.encoded.version();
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

fn base_of(row: Option<&WitnessRow>) -> signed_file::Base {
    row.map_or(signed_file::Base::NoRow, |row| signed_file::Base::Row {
        serial: row.serial,
        digest_version: row.digest_version,
        digest: row.digest,
    })
}

fn algorithm_of(policy: PolicyAlgorithm) -> SigningAlgorithm {
    match policy {
        PolicyAlgorithm::EcdsaP256Sha256 => SigningAlgorithm::EcdsaP256Sha256,
        PolicyAlgorithm::Ed25519 => SigningAlgorithm::Ed25519,
        PolicyAlgorithm::RsaSha256 => SigningAlgorithm::RsaSha256,
    }
}
