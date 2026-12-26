//! One check of one record set: its signatures against the keys of its zone, and the bounds on the
//! crypto work that check can spend.
//!
//! No IO, no lock, and no clock: the time comes in as an argument. So every rule is a unit test
//! with hand-written records.

use dns_proto::{Algorithm, CanonicalSet, Dnskey, Name, ProtoError, Rrsig, Ttl};
use tadoru_core::{CryptoLimit, RecordSet};

use metrics::counter;

use crate::keys::{CandidateKeys, EntryKeys, ZoneKeys};
use crate::nsec3::Memo;
use crate::serial_time::{SerialTime, Window};
use crate::telemetry;

mod signers;

pub(crate) use signers::Signers;

/// The bounds on the crypto work of one resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoLimits {
    /// Crypto calls for one set. An algorithm rollover during a key rollover gives four valid
    /// signatures, and eight is twice that.
    pub per_set: u32,
    /// Crypto calls for one resolution: twice the query bound of 64, because one reply can carry two
    /// signed sets.
    pub calls: u32,
    /// Failed crypto calls for one resolution. A failed call is pure waste, and KeyTrap is failures.
    pub failures: u32,
    /// SHA-1 calls of NSEC3 hashing for one resolution. 2400, which is sixteen names hashed at the
    /// 150 iterations that are the most NSEC3 allows.
    pub hashes: u32,
}

impl Default for CryptoLimits {
    fn default() -> Self {
        Self {
            per_set: 8,
            calls: 128,
            failures: 16,
            hashes: 2400,
        }
    }
}

/// What one resolution spent on crypto calls. Shared by every set the resolution validates, the way
/// `Walk` is shared by every nested lookup.
///
/// A call is reserved before it is made, so a bound is never passed by one. Once `calls`,
/// `failures` or `hashes` is reached, the resolution stops its checks, and every later set is spent
/// at no cost. `per_set` ends one set alone.
///
/// It carries the NSEC3 hashes of the resolution too, because those are charged work the resolution
/// shares. A name that two proofs of one resolution hash is charged once.
#[derive(Debug)]
pub struct CryptoBudget {
    limits: CryptoLimits,
    calls: u32,
    failures: u32,
    hashes: u32,
    stopped: Option<CryptoLimit>,
    memo: Memo,
    /// Whether a bound reached goes to `dns_dnssec_crypto_limits_total`.
    counted: bool,
}

impl CryptoBudget {
    pub fn new(limits: CryptoLimits) -> Self {
        Self {
            limits,
            calls: 0,
            failures: 0,
            hashes: 0,
            stopped: None,
            memo: Memo::default(),
            counted: true,
        }
    }

    /// A budget whose bounds reached are not counted, for work that is not a resolution. The
    /// synthesis from the span store has its own bound, and a lookup that reaches it only asks
    /// upstream. Counted, it looks like a hostile zone to whoever reads the metric.
    pub fn uncounted(limits: CryptoLimits) -> Self {
        Self {
            counted: false,
            ..Self::new(limits)
        }
    }

    /// Whether nothing was spent of this budget yet: no call, no failure, no hash, no bound
    /// reached. A chase across routes reads it to tell a share that an earlier half reduced from a
    /// fresh one.
    pub fn is_untouched(&self) -> bool {
        self.calls == 0 && self.failures == 0 && self.hashes == 0 && self.stopped.is_none()
    }

    /// A budget that allows no call, for a resolution that lost its own at the deadline
    /// (`Chase::next_blocking`). Nothing counts it, because no bound was reached, and the
    /// resolution ends on its deadline before it reads the reason.
    pub fn spent() -> Self {
        Self {
            stopped: Some(CryptoLimit::Calls),
            ..Self::default()
        }
    }

    /// Reserve `count` SHA-1 calls for NSEC3 hashing. One hash of a name costs its iterations plus
    /// one. `Err` where the reservation passes `hashes`, and then nothing is charged and the
    /// resolution stops its checks. A hash never charges `calls`.
    pub fn hash(&mut self, count: u32) -> Result<(), CryptoLimit> {
        if let Some(limit) = self.stopped {
            return Err(limit);
        }
        match self.hashes.checked_add(count) {
            Some(total) if total <= self.limits.hashes => {
                self.hashes = total;
                if total == self.limits.hashes {
                    self.latch(CryptoLimit::Hashes);
                }
                Ok(())
            }
            _ => Err(self.latch(CryptoLimit::Hashes)),
        }
    }

    /// The NSEC3 hashes this resolution computed. `nsec3::Chain` reads it before it charges `hash`,
    /// and writes the result it computed.
    pub(crate) fn memo(&mut self) -> &mut Memo {
        &mut self.memo
    }

    /// Stop the resolution's checks at `limit`, where nothing stopped them yet, and count it once.
    /// A first reason is never replaced, so the operator reads the bound that was reached first.
    fn latch(&mut self, limit: CryptoLimit) -> CryptoLimit {
        match self.stopped {
            Some(first) => first,
            None => {
                let limit = self.reached(limit);
                *self.stopped.insert(limit)
            }
        }
    }

    /// Count one bound reached, where this budget is counted.
    fn reached(&self, limit: CryptoLimit) -> CryptoLimit {
        if self.counted {
            counter!(telemetry::DNSSEC_CRYPTO_LIMITS, "limit" => limit.label()).increment(1);
        }
        limit
    }

    /// Reserve one crypto call for a set that has made `made` already.
    fn reserve(&mut self, made: u32) -> Result<(), CryptoLimit> {
        if let Some(limit) = self.stopped {
            return Err(limit);
        }
        if made >= self.limits.per_set {
            return Err(self.reached(CryptoLimit::PerSet));
        }
        // A bound of zero allows no call. The charge alone let one through. Found by review.
        if self.calls >= self.limits.calls {
            return Err(self.latch(CryptoLimit::Calls));
        }
        self.calls += 1;
        // The bound latches the moment it is reached, so a later set that would spend no call is
        // spent too, rather than judged.
        if self.calls >= self.limits.calls {
            self.latch(CryptoLimit::Calls);
        }
        Ok(())
    }

    /// Record that a reserved call failed.
    fn failed(&mut self) {
        self.failures += 1;
        if self.failures >= self.limits.failures {
            self.latch(CryptoLimit::Failures);
        }
    }

    /// The bound that stopped the resolution's checks, if one did.
    pub fn stopped(&self) -> Option<CryptoLimit> {
        self.stopped
    }

    /// The crypto calls made so far.
    pub fn calls(&self) -> u32 {
        self.calls
    }

    /// The crypto calls that failed so far.
    pub fn failures(&self) -> u32 {
        self.failures
    }

    /// The NSEC3 hash calls charged so far.
    pub fn hashes(&self) -> u32 {
        self.hashes
    }

    /// The bounds this budget holds.
    pub fn limits(&self) -> CryptoLimits {
        self.limits
    }
}

impl Default for CryptoBudget {
    fn default() -> Self {
        Self::new(CryptoLimits::default())
    }
}

/// A set whose signature verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The TTL the set and its signatures can be kept for (RFC 4035 section 5.3.3): the smallest of
    /// the set's TTL, which holds the TTL of its signatures, the original TTL, and the seconds from
    /// now to the expiration.
    pub ttl: Ttl,
    /// The expiration of the signature that verified, so a stale answer is never served as secure
    /// past it.
    pub expiration: SerialTime,
    /// Whether a wildcard made this set, which the denial proof proves.
    pub expansion: Expansion,
    pub key_tag: u16,
    pub algorithm: Algorithm,
    /// The original TTL of the signature that verified, zero where its high bit is set. RFC 5011
    /// section 2.3 reads it for the refresh of a trust point.
    pub original_ttl: Ttl,
}

/// Whether the owner of a set is the name that was signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expansion {
    /// The owner name is the name that was signed.
    None,
    /// The set was made from `*.` under this name: the rightmost labels of the owner, as many as the
    /// label count.
    Wildcard { closest_encloser: Name<'static> },
}

/// Why no signature verified a set: the reason of the signature that got furthest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unverified {
    /// No RRSIG covers the type of the set.
    NoSignature,
    /// The shape of the RRSIG or of the set is wrong, or a payload does not have a canonical form.
    Malformed,
    /// No RRSIG names a usable key of this zone.
    NoKey,
    NotYetValid,
    Expired,
    /// A signature reached the crypto call and failed.
    Invalid,
    /// A bound was reached before any signature verified.
    Spent(CryptoLimit),
}

impl Unverified {
    /// How far down the steps a signature got. A later step says more about the set.
    fn reach(self) -> u8 {
        match self {
            Self::NoSignature => 0,
            Self::Malformed => 1,
            Self::NoKey => 2,
            Self::NotYetValid | Self::Expired => 3,
            Self::Invalid => 4,
            Self::Spent(_) => 5,
        }
    }

    /// The reason of the two that got further. Of two at one step, the first stays.
    fn further(self, other: Self) -> Self {
        match other.reach() > self.reach() {
            true => other,
            false => self,
        }
    }
}

impl ZoneKeys {
    /// Whether a signature over `set` by a key of this zone verifies at `now`.
    ///
    /// The signatures are the ones `set` holds, which `RecordSet::with_signatures` held to the owner,
    /// the class and the type of the set. Each goes through five steps, the cheap ones first, and
    /// only the last spends a crypto call. The first signature that verifies ends the check (RFC 6840
    /// section 5.4).
    ///
    /// 1. The type covered is the type of the set. Another type is skipped with no trace.
    /// 2. The signer's name is the owner or above it, and the label count is not greater than the
    ///    owner's, with a leading `*` not counted. Otherwise `Malformed`.
    /// 3. The signer's name is this zone, and a usable key that is not revoked has the tag and the
    ///    algorithm. Otherwise `NoKey`: a signature by a key the zone does not have is passed over
    ///    (RFC 6840 section 5.12).
    /// 4. The inception is at or before `now`, and `now` is at or before the expiration.
    /// 5. The signed data, and one crypto call per key with the tag and the algorithm, until one
    ///    answers true.
    pub fn verify(
        &self,
        set: &RecordSet,
        now: SerialTime,
        budget: &mut CryptoBudget,
    ) -> Result<Verified, Unverified> {
        check(&self.0, set, now, budget, Mode::Any)
    }

    /// The largest original TTL over each signature of `set` that verifies at `now`, with the
    /// steps of [`ZoneKeys::verify`] and one canonical form of the set. A signature that a wildcard
    /// made does not count. `None` where no signature verifies.
    ///
    /// # Errors
    ///
    /// The bound that stopped the checks before each signature was tried, so the largest is not
    /// known.
    pub(crate) fn largest_original_ttl(
        &self,
        set: &RecordSet,
        now: SerialTime,
        budget: &mut CryptoBudget,
    ) -> Result<Option<Ttl>, CryptoLimit> {
        let mut largest = None;
        let all = check_each(&self.0, set, now, budget, Mode::Any, &mut |_, verified| {
            if verified.expansion == Expansion::None {
                largest = largest.max(Some(verified.original_ttl));
            }
            Next::Signature
        });
        match all {
            Checks::Cut(Unverified::Spent(limit)) => Err(limit),
            _ => Ok(largest),
        }
    }
}

impl EntryKeys {
    /// Authenticate the DNSKEY set the candidates came from, with a signature by one of the keys a
    /// DS or an anchor matched (RFC 4035 section 5.3.1, and section 5.2 for the DS link).
    ///
    /// The same five steps as [`ZoneKeys::verify`], with only a matched key counting. The set is the
    /// one the candidates were read from, so a caller cannot check one set and take the keys of
    /// another. On success the whole set becomes `ZoneKeys`, the other keys included, because the key
    /// that signed the set vouches for all of it. A DNSKEY set cannot come from a wildcard, so a
    /// wildcard expansion is `Malformed`.
    pub fn authenticate(
        self,
        now: SerialTime,
        budget: &mut CryptoBudget,
    ) -> Result<(ZoneKeys, Verified), Unverified> {
        let candidates = &self.candidates;
        let verified = check(
            candidates,
            candidates.set(),
            now,
            budget,
            Mode::Among(self.positions()),
        )?;
        if verified.expansion != Expansion::None {
            return Err(Unverified::Malformed);
        }
        Ok((ZoneKeys(self.candidates), verified))
    }
}

impl CandidateKeys {
    /// Whether the DNSKEY set these keys came from revokes `anchor`, an anchor at this zone (RFC 5011
    /// section 2.1).
    ///
    /// `Ok(true)` where the set holds a key with the algorithm and the public key of `anchor` and the
    /// Revoke flag set, and that key's own signature over the set passes. The flag changes the key
    /// tag, so the key is found by its public key, and its signature is checked under the tag it has
    /// now. A revoked key verifies nothing else: this is the one use RFC 5011 has for it.
    ///
    /// `Err` where a bound ended the check first. That is not a "no": signatures planted before the
    /// real one can spend the set's calls, so the caller takes no decision from this refresh.
    pub fn revocation(
        &self,
        anchor: &Dnskey<'_>,
        now: SerialTime,
        budget: &mut CryptoBudget,
    ) -> Result<bool, CryptoLimit> {
        let twins = self.revoked_twins(anchor);
        if twins.is_empty() {
            return Ok(false);
        }
        match check(self, self.set(), now, budget, Mode::Among(&twins)) {
            Ok(_) => Ok(true),
            Err(Unverified::Spent(limit)) => Err(limit),
            Err(_) => Ok(false),
        }
    }
}

/// Which keys of the set a signature can use.
#[derive(Clone, Copy)]
enum Mode<'a> {
    /// Every usable key, for the other sets of a zone.
    Any,
    /// The keys at these positions and no others: the keys a DS or an anchor matched, or the revoked
    /// twins of an anchor. A revoked key counts here, because RFC 5011 checks its own signature.
    Among(&'a [usize]),
}

impl Mode<'_> {
    /// The positions a signature of this tag and algorithm can use. `Any` is a binary search into
    /// the usable keys. `Among` reads its few positions and no others, so many keys that share the
    /// tag cost it nothing.
    fn chosen(self, keys: &CandidateKeys, tag: u16, algorithm: Algorithm) -> Vec<usize> {
        match self {
            Self::Any => keys.usable(tag, algorithm).collect(),
            Self::Among(positions) => positions
                .iter()
                .copied()
                .filter(|at| {
                    let key = keys.key(*at);
                    key.tag == tag && key.algorithm == algorithm && key.public.is_ok()
                })
                .collect(),
        }
    }
}

/// The first signature of `set` that verifies, with the keys `mode` allows.
fn check(
    keys: &CandidateKeys,
    set: &RecordSet,
    now: SerialTime,
    budget: &mut CryptoBudget,
    mode: Mode<'_>,
) -> Result<Verified, Unverified> {
    let mut first = None;
    let checks = check_each(keys, set, now, budget, mode, &mut |_, verified| {
        first = Some(verified);
        Next::Stop
    });
    first.ok_or(match checks {
        Checks::Stopped => Unverified::NoSignature,
        Checks::Ended(why) | Checks::Cut(why) => why,
    })
}

/// What [`check_each`] tries after a signature that verified.
enum Next {
    /// Nothing.
    Stop,
    /// The next signature.
    Signature,
    /// The next key that fits the same signature.
    Key,
}

/// How [`check_each`] came to its end.
enum Checks {
    /// The caller stopped it.
    Stopped,
    /// Each signature was tried. The reason is that of the one that got furthest.
    Ended(Unverified),
    /// It ended before each signature was tried, for this reason.
    Cut(Unverified),
}

/// The five steps, for every signature of `set`, with the keys `mode` allows. Each signature that
/// verifies goes to `found` with the position of its key, and `found` says what is tried next.
fn check_each(
    keys: &CandidateKeys,
    set: &RecordSet,
    now: SerialTime,
    budget: &mut CryptoBudget,
    mode: Mode<'_>,
    found: &mut dyn FnMut(usize, Verified) -> Next,
) -> Checks {
    if let Some(limit) = budget.stopped() {
        return Checks::Cut(Unverified::Spent(limit));
    }
    if set.class() != keys.class() {
        return Checks::Cut(Unverified::NoKey);
    }
    let owner_labels = set.name().rrsig_label_count();
    let mut payloads: Option<CanonicalSet<'_>> = None;
    let mut data = Vec::new();
    let mut made = 0;
    let mut outcome = Unverified::NoSignature;
    for rrsig in set.signatures() {
        if rrsig.type_covered() != set.rtype() {
            continue;
        }
        // The label count is at most the owner's, and at least the signer's: the name that was
        // signed, a wildcard or not, is inside the signer's zone. Without the second test, a zone
        // can sign a wildcard above itself, such as `*.com` from `example.com`.
        let labels = usize::from(rrsig.labels());
        if !set.name().is_subdomain_of(rrsig.signer_name())
            || labels > owner_labels
            || labels < rrsig.signer_name().label_count()
        {
            outcome = outcome.further(Unverified::Malformed);
            continue;
        }
        // The signer first: a signature by another zone costs no search at all.
        if rrsig.signer_name() != keys.zone() {
            outcome = outcome.further(Unverified::NoKey);
            continue;
        }
        let usable = mode.chosen(keys, rrsig.key_tag(), rrsig.algorithm());
        if usable.is_empty() {
            outcome = outcome.further(Unverified::NoKey);
            continue;
        }
        let expiration = SerialTime::new(rrsig.signature_expiration());
        let inception = SerialTime::new(rrsig.signature_inception());
        let left = match now.window(inception, expiration) {
            Window::Open { left } => left,
            Window::NotYet => {
                outcome = outcome.further(Unverified::NotYetValid);
                continue;
            }
            Window::Ended => {
                outcome = outcome.further(Unverified::Expired);
                continue;
            }
        };

        // The canonical payloads wait for the first signature that gets this far, so a set
        // whose signatures all fail the cheap steps costs no canonical form.
        if payloads.is_none() {
            match canonical(set) {
                Ok(built) => payloads = Some(built),
                Err(_) => return Checks::Cut(Unverified::Malformed),
            }
        }
        let Some(built) = &payloads else {
            return Checks::Cut(Unverified::Malformed);
        };
        // The signed data waits for a key whose signature length matches, and for a reserved
        // call. A reply of many signatures of the wrong length then costs no copy of the set per
        // signature. Found by review.
        let mut signed = false;

        for at in usable {
            let Ok(public) = &keys.key(at).public else {
                continue;
            };
            // A signature of the wrong length fails before a reservation, so short signatures
            // cannot spend the set's calls before a good one.
            if public.signature_len() != rrsig.signature().len() {
                outcome = outcome.further(Unverified::Invalid);
                continue;
            }
            if let Err(limit) = budget.reserve(made) {
                return Checks::Cut(Unverified::Spent(limit));
            }
            made += 1;
            if !signed {
                data.clear();
                // The steps above refused each signature that the writer refuses.
                if built.write_signed_data(rrsig, &mut data).is_err() {
                    return Checks::Cut(Unverified::Malformed);
                }
                signed = true;
            }
            let algorithm = rrsig.algorithm().mnemonic().unwrap_or("other");
            if public.verify(&data, rrsig.signature()) {
                counter!(telemetry::DNSSEC_CRYPTO_CALLS, "algorithm" => algorithm, "result" => "valid")
                    .increment(1);
                match found(at, verified(set, rrsig, expiration, left)) {
                    Next::Stop => return Checks::Stopped,
                    Next::Signature => break,
                    Next::Key => continue,
                }
            }
            counter!(telemetry::DNSSEC_CRYPTO_CALLS, "algorithm" => algorithm, "result" => "invalid")
                .increment(1);
            budget.failed();
            outcome = outcome.further(Unverified::Invalid);
        }
    }
    Checks::Ended(outcome)
}

/// The outcome of a signature that verified.
fn verified(set: &RecordSet, rrsig: &Rrsig<'_>, expiration: SerialTime, left: u32) -> Verified {
    // An original TTL with its high bit set is zero (RFC 2181 section 8). The raw value stays in the
    // signed data, where the signer put it.
    let original = Ttl::new(rrsig.original_ttl()).unwrap_or(Ttl::ZERO);
    let seconds = set
        .ttl()
        .seconds()
        .min(original.seconds())
        .min(left)
        .min(Ttl::MAX);
    let expansion = match usize::from(rrsig.labels()) < set.name().rrsig_label_count() {
        true => Expansion::Wildcard {
            closest_encloser: set.name().rightmost(usize::from(rrsig.labels())),
        },
        false => Expansion::None,
    };
    Verified {
        ttl: Ttl::new(seconds).unwrap_or(Ttl::ZERO),
        expiration,
        expansion,
        key_tag: rrsig.key_tag(),
        algorithm: rrsig.algorithm(),
        original_ttl: original,
    }
}

/// The records of `set` in canonical form, for the signatures over it.
fn canonical(set: &RecordSet) -> Result<CanonicalSet<'_>, ProtoError> {
    CanonicalSet::new(set.name(), set.class(), set.rtype(), set.rdata())
}

/// `set` signed by `signer` under `tag`, for the tests of the other files. The signature starts
/// at `inception` and ends at `expiration`, with the label count of the set's owner. Its original
/// TTL is the TTL of the set, as a signer writes it (RFC 4034 section 3.1.4).
#[cfg(any(test, feature = "test-signing"))]
#[allow(clippy::unwrap_used)]
pub(crate) fn signed_for_test(
    set: RecordSet,
    signer: &crate::crypto::testing::Signer,
    tag: u16,
    zone: &Name<'_>,
    window: (u32, u32),
) -> RecordSet {
    let record = signature_for_test(&set, signer, tag, zone, window, set.ttl().seconds());
    set.with_signatures(vec![record]).unwrap()
}

/// One RRSIG record over `set` by `signer` under `tag`, with this original TTL, for a test that
/// gives a set several signatures.
#[cfg(any(test, feature = "test-signing"))]
#[allow(clippy::unwrap_used)]
pub(crate) fn signature_for_test(
    set: &RecordSet,
    signer: &crate::crypto::testing::Signer,
    tag: u16,
    zone: &Name<'_>,
    window: (u32, u32),
    original_ttl: u32,
) -> dns_proto::Record<'static> {
    let labels = u8::try_from(set.name().rrsig_label_count()).unwrap();
    let rrsig = |signature| {
        Rrsig::new(
            set.rtype(),
            Algorithm::ED25519,
            labels,
            original_ttl,
            window.1,
            window.0,
            tag,
            zone.clone().into_owned(),
            signature,
        )
    };
    // The writer refuses a signer that does not hold the owner, and a test signs with one. The root holds
    // every owner, so it writes the records, and the fields of the real signature go in front.
    let by_the_root = rrsig(vec![]).with_signer_name(Name::root());
    let (mut fields, mut root_fields) = (Vec::new(), Vec::new());
    rrsig(vec![]).write_signed_fields(&mut fields);
    by_the_root.write_signed_fields(&mut root_fields);
    let mut data = Vec::new();
    canonical(set)
        .unwrap()
        .write_signed_data(&by_the_root, &mut data)
        .unwrap();
    data.splice(..root_fields.len(), fields);
    dns_proto::Record::new(
        set.name().clone(),
        set.class(),
        set.ttl(),
        dns_proto::RData::Rrsig(rrsig(signer.sign(&data))),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::crypto::testing::Signer;
    use crate::keys::Support;
    use dns_proto::{Class, Dnskey, DnskeyFlags, RData, Record, RecordType, UnknownRdata};

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn ttl(seconds: u32) -> Ttl {
        Ttl::new(seconds).unwrap()
    }

    fn addresses(owner: &str, last: &[u8], seconds: u32) -> RecordSet {
        let records = last
            .iter()
            .map(|last| {
                Record::new(
                    name(owner),
                    Class::IN,
                    ttl(seconds),
                    RData::A([192, 0, 2, *last].into()),
                )
            })
            .collect();
        RecordSet::new(records).unwrap()
    }

    /// A literal `*` owner is not a wildcard expansion: the label count leaves the `*` out.
    #[test]
    fn a_literal_star_owner_is_not_an_expansion() {
        assert_eq!(name("*.example.com").rrsig_label_count(), 2);
        assert_eq!(name("a.example.com").rrsig_label_count(), 3);
    }

    const NOW: u32 = 1_000_000;

    /// A zone with one Ed25519 key, and a signer for it.
    struct Zone {
        signer: Signer,
        keys: ZoneKeys,
        tag: u16,
    }

    fn zone(apex: &str, flags: u16) -> Zone {
        let signer = Signer::new();
        let key = Dnskey::new(
            DnskeyFlags::new(flags),
            3,
            Algorithm::ED25519,
            signer.public_key(),
        );
        let tag = key.key_tag();
        let set = RecordSet::new(vec![Record::new(
            name(apex),
            Class::IN,
            ttl(3600),
            RData::Dnskey(key),
        )])
        .unwrap();
        Zone {
            signer,
            keys: ZoneKeys::from_secure(&set, Support::default()).unwrap(),
            tag,
        }
    }

    struct Sig {
        labels: u8,
        inception: u32,
        expiration: u32,
        signer_name: &'static str,
        tag: Option<u16>,
        broken: bool,
        short: bool,
        original_ttl: u32,
    }

    impl Default for Sig {
        fn default() -> Self {
            Self {
                labels: 3,
                inception: NOW - 100,
                expiration: NOW + 500,
                signer_name: "example.com",
                tag: None,
                broken: false,
                short: false,
                original_ttl: 3600,
            }
        }
    }

    /// `set` with a signature by the zone's key, made as `sig` says.
    fn signed(zone: &Zone, set: &RecordSet, sig: Sig) -> Record<'static> {
        let tag = sig.tag.unwrap_or(zone.tag);
        let rrsig = |signature| {
            Rrsig::new(
                set.rtype(),
                Algorithm::ED25519,
                sig.labels,
                sig.original_ttl,
                sig.expiration,
                sig.inception,
                tag,
                name(sig.signer_name),
                signature,
            )
        };
        let mut data = Vec::new();
        // The writer refuses the signer and the counts that the check refuses, so such a signature is
        // over nothing. The check never reads it.
        let labels = usize::from(sig.labels);
        let signer = name(sig.signer_name);
        let fits = set.name().is_subdomain_of(&signer)
            && (signer.label_count()..=set.name().rrsig_label_count()).contains(&labels);
        if fits {
            canonical(set)
                .unwrap()
                .write_signed_data(&rrsig(vec![]), &mut data)
                .unwrap();
        }
        let mut signature = zone.signer.sign(&data);
        if sig.broken {
            signature[0] ^= 1;
        }
        if sig.short {
            signature.pop();
        }
        Record::new(
            set.name().clone(),
            set.class(),
            set.ttl(),
            RData::Rrsig(rrsig(signature)),
        )
    }

    fn check(zone: &Zone, set: RecordSet, sigs: Vec<Sig>) -> Result<Verified, Unverified> {
        let records = sigs
            .into_iter()
            .map(|sig| signed(zone, &set, sig))
            .collect();
        let set = set.with_signatures(records).unwrap();
        zone.keys
            .verify(&set, SerialTime::new(NOW), &mut CryptoBudget::default())
    }

    #[test]
    fn a_signed_set_verifies_with_the_ttl_rfc_4035_allows() {
        let zone = zone("example.com", 257);
        let verified = check(
            &zone,
            addresses("www.example.com", &[1], 7200),
            vec![Sig::default()],
        )
        .unwrap();
        assert_eq!(
            verified.ttl.seconds(),
            500,
            "the time left, under the TTL and the original TTL"
        );
        assert_eq!(verified.expiration, SerialTime::new(NOW + 500));
        assert_eq!(verified.expansion, Expansion::None);
        assert_eq!(verified.key_tag, zone.tag);

        let short = check(
            &zone,
            addresses("www.example.com", &[1], 60),
            vec![Sig::default()],
        )
        .unwrap();
        assert_eq!(short.ttl.seconds(), 60, "the set's own TTL");
    }

    #[test]
    fn a_wildcard_expansion_is_named() {
        let zone = zone("example.com", 257);
        let set = addresses("a.b.example.com", &[1], 300);
        let verified = check(
            &zone,
            set,
            vec![Sig {
                labels: 2,
                ..Sig::default()
            }],
        )
        .unwrap();
        assert_eq!(
            verified.expansion,
            Expansion::Wildcard {
                closest_encloser: name("example.com")
            }
        );
    }

    /// Each step's reason, alone.
    #[test]
    fn each_step_names_its_reason() {
        let zone = zone("example.com", 257);
        let www = || addresses("www.example.com", &[1], 300);
        let cases: Vec<(Vec<Sig>, Unverified)> = vec![
            (vec![], Unverified::NoSignature),
            (
                vec![Sig {
                    labels: 4,
                    ..Sig::default()
                }],
                Unverified::Malformed,
            ),
            (
                vec![Sig {
                    signer_name: "other.com",
                    ..Sig::default()
                }],
                Unverified::Malformed,
            ),
            (
                vec![Sig {
                    signer_name: "www.example.com",
                    ..Sig::default()
                }],
                Unverified::NoKey,
            ),
            (
                vec![Sig {
                    tag: Some(zone.tag.wrapping_add(1)),
                    ..Sig::default()
                }],
                Unverified::NoKey,
            ),
            (
                vec![Sig {
                    inception: NOW + 1,
                    ..Sig::default()
                }],
                Unverified::NotYetValid,
            ),
            (
                vec![Sig {
                    expiration: NOW - 1,
                    ..Sig::default()
                }],
                Unverified::Expired,
            ),
            (
                vec![Sig {
                    broken: true,
                    ..Sig::default()
                }],
                Unverified::Invalid,
            ),
        ];
        for (sigs, reason) in cases {
            assert_eq!(check(&zone, www(), sigs).unwrap_err(), reason, "{reason:?}");
        }
    }

    /// The reason of the signature that got furthest, whatever the order, and one good signature
    /// among bad ones is enough (RFC 6840 section 5.4).
    #[test]
    fn the_furthest_reason_wins_and_one_good_signature_is_enough() {
        let zone = zone("example.com", 257);
        let www = || addresses("www.example.com", &[1], 300);
        let mixed = vec![
            Sig {
                expiration: NOW - 1,
                ..Sig::default()
            },
            Sig {
                tag: Some(zone.tag.wrapping_add(1)),
                ..Sig::default()
            },
        ];
        assert_eq!(check(&zone, www(), mixed).unwrap_err(), Unverified::Expired);
        let rescued = vec![
            Sig {
                broken: true,
                ..Sig::default()
            },
            Sig {
                expiration: NOW - 1,
                ..Sig::default()
            },
            Sig::default(),
        ];
        assert!(check(&zone, www(), rescued).is_ok());
    }

    /// A revoked key verifies nothing here, although its own signature is good.
    #[test]
    fn a_revoked_key_verifies_nothing() {
        let zone = zone("example.com", 257 | 0x80);
        let www = addresses("www.example.com", &[1], 300);
        assert_eq!(
            check(&zone, www, vec![Sig::default()]).unwrap_err(),
            Unverified::NoKey
        );
    }

    /// Nine bad signatures by one key: eight calls, then the set is spent. The resolution goes on.
    #[test]
    fn a_set_spends_eight_calls_at_most() {
        let zone = zone("example.com", 257);
        let www = addresses("www.example.com", &[1], 300);
        // Ed25519 signs the same bytes the same way, and a set drops a repeated signature, so each
        // one starts at another second.
        let records = (0..9)
            .map(|n| {
                signed(
                    &zone,
                    &www,
                    Sig {
                        broken: true,
                        inception: NOW - 100 - n,
                        ..Sig::default()
                    },
                )
            })
            .collect();
        let set = www.with_signatures(records).unwrap();
        let mut budget = CryptoBudget::default();
        let now = SerialTime::new(NOW);
        assert_eq!(
            zone.keys.verify(&set, now, &mut budget).unwrap_err(),
            Unverified::Spent(CryptoLimit::PerSet)
        );
        assert_eq!(budget.calls, 8);
        assert_eq!(budget.stopped(), None, "per_set ends one set alone");
    }

    /// Once a resolution reaches `calls` or `failures`, every later set is spent at no cost.
    #[test]
    fn a_spent_resolution_checks_nothing_more() {
        let zone = zone("example.com", 257);
        let good = || {
            let www = addresses("www.example.com", &[1], 300);
            let record = signed(&zone, &www, Sig::default());
            www.with_signatures(vec![record]).unwrap()
        };
        let now = SerialTime::new(NOW);
        let mut budget = CryptoBudget::new(CryptoLimits {
            calls: 2,
            ..CryptoLimits::default()
        });
        assert!(zone.keys.verify(&good(), now, &mut budget).is_ok());
        assert!(zone.keys.verify(&good(), now, &mut budget).is_ok());
        assert_eq!(
            zone.keys.verify(&good(), now, &mut budget).unwrap_err(),
            Unverified::Spent(CryptoLimit::Calls)
        );
        assert_eq!(
            zone.keys.verify(&good(), now, &mut budget).unwrap_err(),
            Unverified::Spent(CryptoLimit::Calls)
        );
        assert_eq!(budget.calls, 2);

        // A bound of zero allows no call at all.
        let mut none = CryptoBudget::new(CryptoLimits {
            calls: 0,
            ..CryptoLimits::default()
        });
        assert_eq!(
            zone.keys.verify(&good(), now, &mut none).unwrap_err(),
            Unverified::Spent(CryptoLimit::Calls)
        );
        assert_eq!(none.calls, 0);

        let mut failing = CryptoBudget::new(CryptoLimits {
            failures: 1,
            ..CryptoLimits::default()
        });
        let www = addresses("www.example.com", &[1], 300);
        let bad = signed(
            &zone,
            &www,
            Sig {
                broken: true,
                ..Sig::default()
            },
        );
        let bad = www.with_signatures(vec![bad]).unwrap();
        assert_eq!(
            zone.keys.verify(&bad, now, &mut failing).unwrap_err(),
            Unverified::Invalid
        );
        assert_eq!(
            zone.keys.verify(&good(), now, &mut failing).unwrap_err(),
            Unverified::Spent(CryptoLimit::Failures)
        );
    }

    /// A skipped signature costs no crypto call.
    #[test]
    fn a_skipped_signature_costs_nothing() {
        let zone = zone("example.com", 257);
        let www = addresses("www.example.com", &[1], 300);
        let records = (0..100)
            .map(|n| {
                signed(
                    &zone,
                    &www,
                    Sig {
                        tag: Some(zone.tag.wrapping_add(1 + n)),
                        ..Sig::default()
                    },
                )
            })
            .collect();
        let set = www.with_signatures(records).unwrap();
        let mut budget = CryptoBudget::default();
        assert_eq!(
            zone.keys
                .verify(&set, SerialTime::new(NOW), &mut budget)
                .unwrap_err(),
            Unverified::NoKey
        );
        assert_eq!(budget.calls, 0);
    }

    /// The first bound reached is the one the budget keeps. The last allowed call reaching `calls`
    /// and failing reaches `failures` too, and the stop stays `Calls`.
    #[test]
    fn the_first_bound_reached_stays() {
        let mut budget = CryptoBudget::new(CryptoLimits {
            calls: 1,
            failures: 1,
            ..CryptoLimits::default()
        });
        assert_eq!(budget.reserve(0), Ok(()));
        budget.failed();
        assert_eq!(budget.stopped(), Some(CryptoLimit::Calls));
        assert_eq!(budget.reserve(0), Err(CryptoLimit::Calls));
    }

    /// A hash never charges `calls`, and a hash past the bound charges nothing and stops the checks.
    #[test]
    fn a_hash_charges_only_hashes() {
        let mut budget = CryptoBudget::new(CryptoLimits {
            hashes: 10,
            ..CryptoLimits::default()
        });
        assert_eq!(budget.hash(6), Ok(()));
        assert_eq!(budget.calls, 0);
        assert_eq!(budget.hash(5), Err(CryptoLimit::Hashes));
        assert_eq!(budget.hashes, 6, "nothing is charged past the bound");
        assert_eq!(budget.stopped(), Some(CryptoLimit::Hashes));
        assert_eq!(budget.hash(1), Err(CryptoLimit::Hashes));
    }

    /// A signature of the wrong length spends no call. Nine short ones before a good one still leave
    /// the good one its call, and it verifies.
    #[test]
    fn a_short_signature_spends_nothing() {
        let zone = zone("example.com", 257);
        let www = addresses("www.example.com", &[1], 300);
        let mut records: Vec<Record<'static>> = (0..9)
            .map(|n| {
                signed(
                    &zone,
                    &www,
                    Sig {
                        short: true,
                        inception: NOW - 100 - n,
                        ..Sig::default()
                    },
                )
            })
            .collect();
        records.push(signed(&zone, &www, Sig::default()));
        let set = www.with_signatures(records).unwrap();
        let mut budget = CryptoBudget::default();
        assert!(
            zone.keys
                .verify(&set, SerialTime::new(NOW), &mut budget)
                .is_ok()
        );
        assert_eq!(budget.calls, 1);
    }

    /// A label count above the owner's or below the signer's is refused before the time and before
    /// any crypto call. So it costs nothing, and a good signature behind it still verifies.
    #[test]
    fn a_label_count_out_of_range_spends_nothing() {
        let zone = zone("example.com", 257);
        let www = addresses("www.example.com", &[1], 300);
        let judged = |sigs: Vec<Sig>| {
            let records = sigs.into_iter().map(|sig| signed(&zone, &www, sig));
            let set = www.clone().with_signatures(records.collect()).unwrap();
            let mut budget = CryptoBudget::default();
            let outcome = zone.keys.verify(&set, SerialTime::new(NOW), &mut budget);
            (outcome.map(|verified| verified.expansion), budget.calls)
        };
        for labels in [1, 4] {
            let bad = || Sig {
                labels,
                ..Sig::default()
            };
            let expired = Sig {
                expiration: NOW - 1,
                ..bad()
            };
            assert_eq!(
                judged(vec![bad(), Sig::default()]),
                (Ok(Expansion::None), 1),
                "{labels}"
            );
            assert_eq!(judged(vec![bad()]), (Err(Unverified::Malformed), 0));
            assert_eq!(judged(vec![expired]), (Err(Unverified::Malformed), 0));
        }
    }

    /// The label count is at least the signer's. `example.com` cannot sign a wildcard at `*.com`.
    #[test]
    fn a_wildcard_above_the_signer_is_malformed() {
        let zone = zone("example.com", 257);
        let set = addresses("www.example.com", &[1], 300);
        assert_eq!(
            check(
                &zone,
                set,
                vec![Sig {
                    labels: 1,
                    ..Sig::default()
                }]
            )
            .unwrap_err(),
            Unverified::Malformed
        );
    }

    /// Keys of one class verify no set of another.
    #[test]
    fn a_set_of_another_class_has_no_key() {
        let zone = zone("example.com", 257);
        let chaos = RecordSet::new(vec![Record::new(
            name("www.example.com"),
            Class::CH,
            ttl(300),
            RData::A([192, 0, 2, 1].into()),
        )])
        .unwrap();
        assert_eq!(
            check(&zone, chaos, vec![Sig::default()]).unwrap_err(),
            Unverified::NoKey
        );
    }

    /// An original TTL with its high bit set counts as zero (RFC 2181 section 8), so the set lives no
    /// time. The signature still verifies over the raw value.
    #[test]
    fn an_original_ttl_past_the_bound_is_zero() {
        let zone = zone("example.com", 257);
        let set = addresses("www.example.com", &[1], 300);
        let verified = check(
            &zone,
            set,
            vec![Sig {
                original_ttl: 0x8000_012C,
                ..Sig::default()
            }],
        )
        .unwrap();
        assert_eq!(verified.ttl.seconds(), 0);
    }

    /// A bound reached goes to the counter, except in an uncounted budget. Both stop the same.
    #[test]
    fn an_uncounted_budget_stops_without_a_count() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let limits = CryptoLimits {
            hashes: 10,
            ..CryptoLimits::default()
        };
        metrics::with_local_recorder(&recorder, || {
            let mut quiet = CryptoBudget::uncounted(limits);
            assert_eq!(quiet.hash(11), Err(CryptoLimit::Hashes));
            assert_eq!(quiet.stopped(), Some(CryptoLimit::Hashes));
            assert!(!handle.render().contains(telemetry::DNSSEC_CRYPTO_LIMITS));
            let mut counted = CryptoBudget::new(limits);
            assert_eq!(counted.hash(11), Err(CryptoLimit::Hashes));
            let text = handle.render();
            assert!(
                text.contains(r#"dns_dnssec_crypto_limits_total{limit="hashes"} 1"#),
                "{text}"
            );
        });
    }

    /// The failure that reaches the bound latches it, so a later set that would spend no call is
    /// spent too.
    #[test]
    fn the_bound_latches_when_it_is_reached() {
        let zone = zone("example.com", 257);
        let www = addresses("www.example.com", &[1], 300);
        let bad = signed(
            &zone,
            &www,
            Sig {
                broken: true,
                ..Sig::default()
            },
        );
        let bad = www.clone().with_signatures(vec![bad]).unwrap();
        let unknown = signed(
            &zone,
            &www,
            Sig {
                tag: Some(zone.tag.wrapping_add(1)),
                ..Sig::default()
            },
        );
        let unknown = www.with_signatures(vec![unknown]).unwrap();
        let now = SerialTime::new(NOW);
        let mut budget = CryptoBudget::new(CryptoLimits {
            failures: 1,
            ..CryptoLimits::default()
        });
        assert_eq!(
            zone.keys.verify(&bad, now, &mut budget).unwrap_err(),
            Unverified::Invalid
        );
        assert_eq!(
            zone.keys.verify(&unknown, now, &mut budget).unwrap_err(),
            Unverified::Spent(CryptoLimit::Failures)
        );

        let mut hashing = CryptoBudget::new(CryptoLimits {
            hashes: 4,
            ..CryptoLimits::default()
        });
        assert_eq!(hashing.hash(4), Ok(()));
        assert_eq!(
            hashing.stopped(),
            Some(CryptoLimit::Hashes),
            "the bound reached exactly"
        );
    }

    /// Unusable keys that share the tag and the algorithm of a good one sort after it, so a
    /// signature finds the good key with a search, however many unusable twins it has.
    #[test]
    fn usable_keys_sort_first_within_a_tag() {
        let good = Dnskey::new(DnskeyFlags::new(257), 3, Algorithm::ED25519, vec![7; 32]);
        let tag = good.key_tag();
        let twins: Vec<Dnskey<'static>> = (0u32..)
            .map(|n| {
                let mut key = vec![7; 32];
                key[..4].copy_from_slice(&n.to_be_bytes());
                Dnskey::new(DnskeyFlags::new(257), 2, Algorithm::ED25519, key)
            })
            .filter(|twin| twin.key_tag() == tag)
            .take(3)
            .collect();
        let mut records: Vec<Record<'static>> = twins
            .into_iter()
            .map(|twin| {
                Record::new(
                    name("example.com"),
                    Class::IN,
                    ttl(3600),
                    RData::Dnskey(twin),
                )
            })
            .collect();
        records.push(Record::new(
            name("example.com"),
            Class::IN,
            ttl(3600),
            RData::Dnskey(good),
        ));
        let keys =
            crate::keys::CandidateKeys::new(&RecordSet::new(records).unwrap(), Support::default())
                .unwrap();
        assert_eq!(keys.named(tag, Algorithm::ED25519).len(), 4);
        let usable = keys.usable(tag, Algorithm::ED25519);
        assert_eq!(usable.len(), 1);
        assert!(keys.key(usable.start).usable());
    }

    /// Two AFSDB records whose names differ in case alone are one record in canonical form, so a
    /// signature over one of them verifies the set of both (RFC 4034 section 6.3).
    #[test]
    fn a_record_that_repeats_in_another_case_is_checked_once() {
        let zone = zone("example.com", 257);
        let set = |payloads: &[&'static [u8]]| {
            let records = payloads
                .iter()
                .map(|data| opaque_record(RecordType::new(18), data))
                .collect();
            RecordSet::new(records).unwrap()
        };
        let one = set(&[b"\x00\x01\x02db\x00"]);
        let both = set(&[b"\x00\x01\x02DB\x00", b"\x00\x01\x02db\x00"]);
        assert_eq!(both.rdata().len(), 2, "the set keeps both spellings");
        let both = both
            .with_signatures(vec![signed(&zone, &one, Sig::default())])
            .unwrap();
        let verified = zone
            .keys
            .verify(&both, SerialTime::new(NOW), &mut CryptoBudget::default());
        assert_eq!(verified.unwrap().expansion, Expansion::None);
    }

    /// An A6 record that claims a prefix of 129 bits has no canonical form. The time is checked
    /// first, so the set is `Expired` outside the window and `Malformed` inside it, also where the
    /// length of the signature is wrong.
    #[test]
    fn a_set_with_no_canonical_form_is_judged_after_the_time() {
        let zone = zone("example.com", 257);
        let a6 = RecordType::new(38);
        let judged = |expiration: u32, length: usize| {
            let rrsig = Rrsig::new(
                a6,
                Algorithm::ED25519,
                3,
                3600,
                expiration,
                NOW - 100,
                zone.tag,
                name("example.com"),
                vec![0xEE; length],
            );
            let mut signature = opaque_record(a6, &[129]);
            signature.rdata = RData::Rrsig(rrsig);
            let set = RecordSet::new(vec![opaque_record(a6, &[129])])
                .unwrap()
                .with_signatures(vec![signature])
                .unwrap();
            let mut budget = CryptoBudget::default();
            let reason = zone.keys.verify(&set, SerialTime::new(NOW), &mut budget);
            assert_eq!(budget.calls(), 0);
            reason.unwrap_err()
        };
        assert_eq!(judged(NOW - 1, 64), Unverified::Expired);
        assert_eq!(judged(NOW + 500, 64), Unverified::Malformed);
        assert_eq!(judged(NOW + 500, 3), Unverified::Malformed);
    }

    /// A record of an opaque type at `www.example.com`.
    fn opaque_record(rtype: RecordType, data: &'static [u8]) -> Record<'static> {
        let rdata = RData::Unknown(UnknownRdata::new(rtype, data).unwrap());
        Record::new(name("www.example.com"), Class::IN, ttl(300), rdata)
    }

    /// The P-256 example of RFC 6605 section 6.1, through the whole check at a time inside its
    /// window: 2010-08-20.
    #[test]
    fn the_rfc_6605_example_verifies_end_to_end() {
        let key = Dnskey::new(
            DnskeyFlags::new(257),
            3,
            Algorithm::ECDSAP256SHA256,
            crate::crypto::testing::base64(
                "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==",
            ),
        );
        let keys = RecordSet::new(vec![Record::new(
            name("example.net"),
            Class::IN,
            ttl(3600),
            RData::Dnskey(key),
        )])
        .unwrap();
        let keys = ZoneKeys::from_secure(&keys, Support::default()).unwrap();
        let rrsig = Rrsig::new(
            RecordType::A,
            Algorithm::ECDSAP256SHA256,
            3,
            3600,
            1_284_026_679,
            1_281_607_479,
            55648,
            name("example.net"),
            crate::crypto::testing::base64(
                "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==",
            ),
        );
        let set = addresses("www.example.net", &[1], 3600)
            .with_signatures(vec![Record::new(
                name("www.example.net"),
                Class::IN,
                ttl(3600),
                RData::Rrsig(rrsig),
            )])
            .unwrap();
        let now = SerialTime::new(1_282_262_400);
        assert!(keys.verify(&set, now, &mut CryptoBudget::default()).is_ok());
        let later = SerialTime::new(1_300_000_000);
        assert_eq!(
            keys.verify(&set, later, &mut CryptoBudget::default())
                .unwrap_err(),
            Unverified::Expired
        );
    }
}

#[cfg(test)]
mod rfc_4035;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod key_set_tests {
    use super::*;
    use crate::crypto::testing::Signer;
    use crate::keys::{DsMatch, Support};
    use dns_proto::{Class, DnskeyFlags, RData, Record, RecordType};

    const NOW: u32 = 1_000_000;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn dnskey(flags: u16, key: Vec<u8>) -> Dnskey<'static> {
        Dnskey::new(DnskeyFlags::new(flags), 3, Algorithm::ED25519, key)
    }

    fn set_of(owner: &str, rdata: Vec<RData<'static>>) -> RecordSet {
        let ttl = Ttl::new(3600).unwrap();
        RecordSet::new(
            rdata
                .into_iter()
                .map(|rdata| Record::new(name(owner), Class::IN, ttl, rdata))
                .collect(),
        )
        .unwrap()
    }

    /// `set` signed by `signer` under `tag`, at the label count of its owner.
    fn sign(set: RecordSet, signer: &Signer, tag: u16) -> RecordSet {
        let labels = u8::try_from(set.name().label_count()).unwrap();
        let rrsig = |signature| {
            Rrsig::new(
                set.rtype(),
                Algorithm::ED25519,
                labels,
                3600,
                NOW + 500,
                NOW - 100,
                tag,
                name("example.com"),
                signature,
            )
        };
        let mut data = Vec::new();
        canonical(&set)
            .unwrap()
            .write_signed_data(&rrsig(vec![]), &mut data)
            .unwrap();
        let record = Record::new(
            set.name().clone(),
            Class::IN,
            set.ttl(),
            RData::Rrsig(rrsig(signer.sign(&data))),
        );
        set.with_signatures(vec![record]).unwrap()
    }

    /// A zone with a key signing key and a zone signing key, the DNSKEY set signed by the first.
    struct Zone {
        ksk: Signer,
        zsk: Signer,
        ksk_key: Dnskey<'static>,
        zsk_key: Dnskey<'static>,
    }

    fn zone() -> Zone {
        let (ksk, zsk) = (Signer::new(), Signer::new());
        let ksk_key = dnskey(257, ksk.public_key());
        let zsk_key = dnskey(256, zsk.public_key());
        Zone {
            ksk,
            zsk,
            ksk_key,
            zsk_key,
        }
    }

    impl Zone {
        fn keys(&self, signer: &Signer, tag: u16) -> RecordSet {
            let set = set_of(
                "example.com",
                vec![
                    RData::Dnskey(self.ksk_key.clone()),
                    RData::Dnskey(self.zsk_key.clone()),
                ],
            );
            sign(set, signer, tag)
        }
    }

    /// The DNSKEY set signed by the key an anchor names becomes `ZoneKeys`, and those keys, the zone
    /// signing key included, verify the other sets of the zone.
    #[test]
    fn a_set_signed_by_an_entry_key_is_authenticated() {
        let zone = zone();
        let keys = zone.keys(&zone.ksk, zone.ksk_key.key_tag());
        let candidates = CandidateKeys::new(&keys, Support::default()).unwrap();
        let DsMatch::Matched(entry) = candidates.match_anchor(std::slice::from_ref(&zone.ksk_key))
        else {
            panic!("the anchor names the key signing key");
        };
        let mut budget = CryptoBudget::default();
        let (zone_keys, _) = entry
            .authenticate(SerialTime::new(NOW), &mut budget)
            .unwrap();

        let www = set_of("www.example.com", vec![RData::A([192, 0, 2, 1].into())]);
        let www = sign(www, &zone.zsk, zone.zsk_key.key_tag());
        assert!(
            zone_keys
                .verify(&www, SerialTime::new(NOW), &mut budget)
                .is_ok()
        );
    }

    /// A DNSKEY set signed only by a key the anchor did not name is not authenticated, although the
    /// signature is good.
    #[test]
    fn a_set_signed_by_another_key_is_not() {
        let zone = zone();
        let keys = zone.keys(&zone.zsk, zone.zsk_key.key_tag());
        let candidates = CandidateKeys::new(&keys, Support::default()).unwrap();
        let DsMatch::Matched(entry) = candidates.match_anchor(std::slice::from_ref(&zone.ksk_key))
        else {
            panic!("the anchor names the key signing key");
        };
        let found = entry.authenticate(SerialTime::new(NOW), &mut CryptoBudget::default());
        assert_eq!(found.unwrap_err(), Unverified::NoKey);
    }

    /// The anchor's key, with the Revoke flag set and signing the set itself, revokes the anchor
    /// (RFC 5011 section 2.1). The flag changes the tag, and the signature names the new one.
    #[test]
    fn a_self_signed_revoked_key_revokes_its_anchor() {
        let signer = Signer::new();
        let anchor = dnskey(257, signer.public_key());
        let revoked = dnskey(257 | 0x80, signer.public_key());
        let other = Signer::new();
        let set = set_of(
            "example.com",
            vec![
                RData::Dnskey(revoked.clone()),
                RData::Dnskey(dnskey(257, other.public_key())),
            ],
        );
        let now = SerialTime::new(NOW);

        let by_itself = sign(set.clone(), &signer, revoked.key_tag());
        let candidates = CandidateKeys::new(&by_itself, Support::default()).unwrap();
        assert_eq!(
            candidates.revocation(&anchor, now, &mut CryptoBudget::default()),
            Ok(true)
        );

        let by_another = sign(set, &other, dnskey(257, other.public_key()).key_tag());
        let candidates = CandidateKeys::new(&by_another, Support::default()).unwrap();
        assert_eq!(
            candidates.revocation(&anchor, now, &mut CryptoBudget::default()),
            Ok(false)
        );

        let stranger = dnskey(257, Signer::new().public_key());
        assert_eq!(
            candidates.revocation(&stranger, now, &mut CryptoBudget::default()),
            Ok(false)
        );
    }

    /// Signatures planted before the real revocation spend the set's calls. The answer is then that
    /// the check was spent, not that the anchor stands, so the tracker takes no decision.
    #[test]
    fn a_spent_revocation_is_not_a_no() {
        let signer = Signer::new();
        let anchor = dnskey(257, signer.public_key());
        let revoked = dnskey(257 | 0x80, signer.public_key());
        let set = set_of("example.com", vec![RData::Dnskey(revoked.clone())]);
        let real = sign(set.clone(), &signer, revoked.key_tag());
        let mut signatures: Vec<Record<'static>> = (0u8..8)
            .map(|n| {
                let rrsig = Rrsig::new(
                    RecordType::DNSKEY,
                    Algorithm::ED25519,
                    2,
                    3600,
                    NOW + 500,
                    NOW - 100,
                    revoked.key_tag(),
                    name("example.com"),
                    vec![n; 64],
                );
                Record::new(
                    name("example.com"),
                    Class::IN,
                    Ttl::new(3600).unwrap(),
                    RData::Rrsig(rrsig),
                )
            })
            .collect();
        signatures.extend(real.signatures().iter().map(|rrsig| {
            Record::new(
                name("example.com"),
                Class::IN,
                Ttl::new(3600).unwrap(),
                RData::Rrsig(rrsig.clone()),
            )
        }));
        let planted = set.with_signatures(signatures).unwrap();
        let candidates = CandidateKeys::new(&planted, Support::default()).unwrap();
        let found =
            candidates.revocation(&anchor, SerialTime::new(NOW), &mut CryptoBudget::default());
        assert_eq!(found, Err(CryptoLimit::PerSet));
    }

    /// A key without the Revoke flag revokes nothing, and a revoked key verifies no other set.
    #[test]
    fn an_unrevoked_key_revokes_nothing() {
        let signer = Signer::new();
        let anchor = dnskey(257, signer.public_key());
        let set = sign(
            set_of("example.com", vec![RData::Dnskey(anchor.clone())]),
            &signer,
            anchor.key_tag(),
        );
        let candidates = CandidateKeys::new(&set, Support::default()).unwrap();
        assert_eq!(
            candidates.revocation(&anchor, SerialTime::new(NOW), &mut CryptoBudget::default()),
            Ok(false)
        );
    }

    /// 64 keys that share one tag. The tag is a sum of 16-bit words, so adding `i` to one word of the
    /// key and taking it from the next leaves the tag as it is.
    fn colliding_keys() -> Vec<Dnskey<'static>> {
        (0u16..64)
            .map(|i| {
                let mut key = vec![0x40; 32];
                key[0..2].copy_from_slice(&(0x4040 + i).to_be_bytes());
                key[2..4].copy_from_slice(&(0x4040 - i).to_be_bytes());
                dnskey(257, key)
            })
            .collect()
    }

    /// A set that 64 signatures of one tag cover, none of them good.
    fn trap(tag: u16, seed: u8) -> RecordSet {
        let set = set_of("www.example.com", vec![RData::A([192, 0, 2, seed].into())]);
        let signatures = (0u8..64)
            .map(|n| {
                let rrsig = Rrsig::new(
                    RecordType::A,
                    Algorithm::ED25519,
                    3,
                    3600,
                    NOW + 500,
                    NOW - 100,
                    tag,
                    name("example.com"),
                    vec![n ^ seed; 64],
                );
                Record::new(
                    name("www.example.com"),
                    Class::IN,
                    Ttl::new(3600).unwrap(),
                    RData::Rrsig(rrsig),
                )
            })
            .collect();
        set.with_signatures(signatures).unwrap()
    }

    /// KeyTrap (CVE-2023-50387): 64 keys of one tag and 64 signatures make 4096 pairs. The set ends
    /// `Spent(PerSet)` after 8 calls, and a resolution of eight such sets makes 16 failed calls.
    #[test]
    fn keytrap_costs_sixteen_failed_calls() {
        let keys = colliding_keys();
        let tag = keys[0].key_tag();
        assert!(
            keys.iter().all(|key| key.key_tag() == tag),
            "the keys share one tag"
        );
        let set = set_of("example.com", keys.into_iter().map(RData::Dnskey).collect());
        let zone_keys = ZoneKeys::from_secure(&set, Support::default()).unwrap();
        let now = SerialTime::new(NOW);

        let mut one = CryptoBudget::default();
        assert_eq!(
            zone_keys.verify(&trap(tag, 1), now, &mut one).unwrap_err(),
            Unverified::Spent(CryptoLimit::PerSet)
        );
        assert_eq!((one.calls, one.failures), (8, 8));

        let mut resolution = CryptoBudget::default();
        for seed in 1..=8 {
            let _ = zone_keys.verify(&trap(tag, seed), now, &mut resolution);
        }
        assert_eq!(resolution.failures, 16);
        assert_eq!(resolution.calls, 16);
        assert_eq!(resolution.stopped(), Some(CryptoLimit::Failures));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod seeds {
    use super::*;
    use crate::crypto::testing::Signer;
    use dns_proto::{Class, DnskeyFlags, Message, Opcode, Question, RData, Record, RecordType};

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    /// The signatures over `records` by `signer`, as a record, at the time the seeds name.
    fn signature(records: &[Record<'static>], signer: &Signer, tag: u16) -> Record<'static> {
        let set = RecordSet::new(records.to_vec()).unwrap();
        let labels = u8::try_from(set.name().label_count()).unwrap();
        let rrsig = |signature| {
            Rrsig::new(
                set.rtype(),
                Algorithm::ED25519,
                labels,
                3600,
                2_000_000_000,
                1_000_000_000,
                tag,
                name("example.com"),
                signature,
            )
        };
        let mut data = Vec::new();
        canonical(&set)
            .unwrap()
            .write_signed_data(&rrsig(vec![]), &mut data)
            .unwrap();
        Record::new(
            set.name().clone(),
            Class::IN,
            set.ttl(),
            RData::Rrsig(rrsig(signer.sign(&data))),
        )
    }

    /// Write the seeds of the fuzz target `signature_check`, where somebody asks for them:
    /// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p resolver seeds`. Each is four bytes of time, then a
    /// reply that holds a DNSKEY set and a set to check, with their signatures. Without the variable
    /// this writes nothing.
    #[test]
    fn seeds_for_the_signature_check() {
        if std::env::var("TADORU_WRITE_FUZZ_SEEDS").is_err() {
            return;
        }
        let to =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/signature_check");
        std::fs::create_dir_all(&to).unwrap();
        let ttl = Ttl::new(3600).unwrap();
        let write = |file: &str, answers: Vec<Record<'static>>| {
            let question = Question {
                name: name("example.com"),
                qtype: RecordType::DNSKEY,
                qclass: Class::IN,
            };
            let mut reply = Message::response_to(&Message::query(1, Opcode::QUERY, question), 4096)
                .into_owned();
            reply.answers = answers;
            let mut seed = 1_500_000_000u32.to_be_bytes().to_vec();
            reply.write(&mut seed).unwrap();
            std::fs::write(to.join(file), seed).unwrap();
        };

        let (ksk, zsk) = (Signer::new(), Signer::new());
        let ksk_key = Dnskey::new(
            DnskeyFlags::new(257),
            3,
            Algorithm::ED25519,
            ksk.public_key(),
        );
        let zsk_key = Dnskey::new(
            DnskeyFlags::new(256),
            3,
            Algorithm::ED25519,
            zsk.public_key(),
        );
        let keys = vec![
            Record::new(
                name("example.com"),
                Class::IN,
                ttl,
                RData::Dnskey(ksk_key.clone()),
            ),
            Record::new(
                name("example.com"),
                Class::IN,
                ttl,
                RData::Dnskey(zsk_key.clone()),
            ),
        ];
        let www = vec![Record::new(
            name("www.example.com"),
            Class::IN,
            ttl,
            RData::A([192, 0, 2, 1].into()),
        )];
        let mut signed = keys.clone();
        signed.push(signature(&keys, &ksk, ksk_key.key_tag()));
        signed.extend(www.clone());
        signed.push(signature(&www, &zsk, zsk_key.key_tag()));
        write("signed_zone", signed.clone());

        let mut unsigned = keys.clone();
        unsigned.extend(www.clone());
        write("unsigned_set", unsigned);

        // A key that revokes itself: its own signature over the set, under the tag the Revoke flag
        // gives it. As an anchor it is its own revoked twin.
        let revoker = Signer::new();
        let revoked = Dnskey::new(
            DnskeyFlags::new(257 | 0x80),
            3,
            Algorithm::ED25519,
            revoker.public_key(),
        );
        let with_revoked = vec![
            Record::new(
                name("example.com"),
                Class::IN,
                ttl,
                RData::Dnskey(ksk_key.clone()),
            ),
            Record::new(
                name("example.com"),
                Class::IN,
                ttl,
                RData::Dnskey(revoked.clone()),
            ),
        ];
        let mut revocation = with_revoked.clone();
        revocation.push(signature(&with_revoked, &ksk, ksk_key.key_tag()));
        revocation.push(signature(&with_revoked, &revoker, revoked.key_tag()));
        write("revocation", revocation);

        // KeyTrap: keys of one tag, and signatures of that tag that verify nothing. A real key signs
        // the key set, so the check reaches the trap set.
        let colliding: Vec<Record<'static>> = (0u16..16)
            .map(|i| {
                let mut key = vec![0x40; 32];
                key[0..2].copy_from_slice(&(0x4040 + i).to_be_bytes());
                key[2..4].copy_from_slice(&(0x4040 - i).to_be_bytes());
                let key = Dnskey::new(DnskeyFlags::new(257), 3, Algorithm::ED25519, key);
                Record::new(name("example.com"), Class::IN, ttl, RData::Dnskey(key))
            })
            .collect();
        let RData::Dnskey(first) = &colliding[0].rdata else {
            unreachable!("a key");
        };
        let tag = first.key_tag();
        let mut trap_keys = colliding;
        trap_keys.push(Record::new(
            name("example.com"),
            Class::IN,
            ttl,
            RData::Dnskey(ksk_key.clone()),
        ));
        let mut trap = trap_keys.clone();
        trap.push(signature(&trap_keys, &ksk, ksk_key.key_tag()));
        trap.extend(www.clone());
        trap.extend((0u8..16).map(|n| {
            let rrsig = Rrsig::new(
                RecordType::A,
                Algorithm::ED25519,
                3,
                3600,
                2_000_000_000,
                1_000_000_000,
                tag,
                name("example.com"),
                vec![n; 64],
            );
            Record::new(name("www.example.com"), Class::IN, ttl, RData::Rrsig(rrsig))
        }));
        write("keytrap", trap);
    }
}
