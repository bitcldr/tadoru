//! Which keys signed a set. The other checks end at the first signature that verifies, and a look at
//! a signed zone has to know each of them: a key that has to go is gone only where it signs nothing.

use dns_proto::Dnskey;
use tadoru_core::RecordSet;

use super::{Checks, CryptoBudget, Expansion, Mode, Next, check_each};
use crate::keys::CandidateKeys;
use crate::serial_time::SerialTime;

/// The keys with a signature over one set that verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Signers {
    /// Each key once.
    pub(crate) keys: Vec<Dnskey<'static>>,
    /// Whether each signature was tried with each key that fits it. If not, another key can have
    /// signed too, so the list says nothing about a key that is not in it.
    pub(crate) ended: bool,
}

impl CandidateKeys {
    /// Each of these keys with a signature over `set` that verifies at `now`, with the steps of
    /// [`super::ZoneKeys::verify`]. A signature that a wildcard made does not count.
    ///
    /// Nothing vouches for the candidates, so the result is no step of a chain of trust. The caller
    /// says which of the keys it knows.
    pub(crate) fn signers(
        &self,
        set: &RecordSet,
        now: SerialTime,
        budget: &mut CryptoBudget,
    ) -> Signers {
        let mut found: Vec<usize> = Vec::new();
        let checks = check_each(self, set, now, budget, Mode::Any, &mut |at, verified| {
            if verified.expansion == Expansion::None && !found.contains(&at) {
                found.push(at);
            }
            Next::Key
        });
        let keys: Vec<_> = found.iter().filter_map(|&at| self.record(at)).collect();
        Signers {
            ended: matches!(checks, Checks::Ended(_)) && keys.len() == found.len(),
            keys,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::HashMap;

    use dns_proto::{
        Algorithm, Class, DnskeyFlags, Name, RData, Record, RecordType, Rrsig, Ttl, UnknownRdata,
    };
    use tadoru_core::CryptoLimit;

    use super::super::{CryptoLimits, canonical};
    use super::*;
    use crate::crypto::testing::Signer;
    use crate::keys::Support;

    const NOW: u32 = 1_000_000;
    const APEX: &str = "example.com";

    struct Key {
        signer: Signer,
        dnskey: Dnskey<'static>,
    }

    fn key(flags: u16) -> Key {
        let signer = Signer::new();
        let flags = DnskeyFlags::new(flags);
        let dnskey = Dnskey::new(flags, 3, Algorithm::ED25519, signer.public_key());
        Key { signer, dnskey }
    }

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn set_of(owner: &str, rdata: Vec<RData<'static>>) -> RecordSet {
        let ttl = Ttl::new(3600).unwrap();
        let record = |rdata| Record::new(name(owner), Class::IN, ttl, rdata);
        RecordSet::new(rdata.into_iter().map(record).collect()).unwrap()
    }

    fn address() -> RecordSet {
        set_of(APEX, vec![RData::A([192, 0, 2, 1].into())])
    }

    fn candidates(keys: &[&Key]) -> CandidateKeys {
        let rdata = keys.iter().map(|key| RData::Dnskey(key.dnskey.clone()));
        CandidateKeys::new(&set_of(APEX, rdata.collect()), Support::default()).unwrap()
    }

    /// How one signature is made.
    #[derive(Clone, Copy)]
    struct Made {
        /// The seconds from [`NOW`] to its end.
        ends: i32,
        labels: u8,
        broken: bool,
    }

    const GOOD: Made = Made {
        ends: 500,
        labels: 2,
        broken: false,
    };

    fn signature(set: &RecordSet, key: &Key, made: Made) -> Record<'static> {
        let rrsig = |octets| {
            Rrsig::new(
                set.rtype(),
                Algorithm::ED25519,
                made.labels,
                3600,
                NOW.checked_add_signed(made.ends).unwrap(),
                NOW - 1000,
                key.dnskey.key_tag(),
                name(APEX),
                octets,
            )
        };
        let mut data = Vec::new();
        let canonical = canonical(set).unwrap();
        canonical
            .write_signed_data(&rrsig(vec![]), &mut data)
            .unwrap();
        let mut octets = key.signer.sign(&data);
        if made.broken {
            octets[0] ^= 1;
        }
        let rdata = RData::Rrsig(rrsig(octets));
        Record::new(set.name().clone(), Class::IN, set.ttl(), rdata)
    }

    fn signed(set: RecordSet, by: &[(&Key, Made)]) -> RecordSet {
        let signatures = by.iter().map(|(key, made)| signature(&set, key, *made));
        let signatures = signatures.collect();
        set.with_signatures(signatures).unwrap()
    }

    fn signers_of(candidates: &CandidateKeys, set: &RecordSet) -> Signers {
        candidates.signers(set, SerialTime::new(NOW), &mut CryptoBudget::default())
    }

    fn calls(calls: u32) -> CryptoBudget {
        CryptoBudget::new(CryptoLimits {
            calls,
            ..CryptoLimits::default()
        })
    }

    /// Whether `seen` ended and has these keys, in any order.
    fn has(seen: &Signers, keys: &[&Key]) -> bool {
        seen.ended
            && seen.keys.len() == keys.len()
            && keys.iter().all(|key| seen.keys.contains(&key.dnskey))
    }

    /// Two keys sign, in each order, and both are found.
    /// Break: the scan ends at the first signature that verifies.
    #[test]
    fn each_key_that_signed_is_found() {
        let (old, new, idle) = (key(256), key(256), key(257));
        let candidates = candidates(&[&old, &new, &idle]);
        for by in [[(&old, GOOD), (&new, GOOD)], [(&new, GOOD), (&old, GOOD)]] {
            let seen = signers_of(&candidates, &signed(address(), &by));
            assert!(has(&seen, &[&old, &new]), "{seen:?}");
        }
        let alone = signers_of(&candidates, &signed(address(), &[(&new, GOOD)]));
        assert!(has(&alone, &[&new]), "{alone:?}");
    }

    /// Two signatures by one key give that key once.
    /// Break: each signature adds a key.
    #[test]
    fn a_key_with_two_signatures_is_there_once() {
        let own = key(257);
        let later = Made { ends: 600, ..GOOD };
        let set = signed(address(), &[(&own, GOOD), (&own, later)]);
        assert_eq!(set.signatures().len(), 2);
        let seen = signers_of(&candidates(&[&own]), &set);
        assert!(has(&seen, &[&own]), "{seen:?}");
    }

    /// A signature that is broken, that ended, that a wildcard made, or whose key is not among the
    /// candidates gives no signer, and the scan still ends.
    /// Breaks: a wildcard counts. A signature that does not verify cuts the scan.
    #[test]
    fn a_signature_that_does_not_count_names_nobody() {
        let (own, other) = (key(257), key(257));
        let candidates = candidates(&[&own]);
        let broken = Made {
            broken: true,
            ..GOOD
        };
        let ended = Made { ends: -1, ..GOOD };
        for by in [(&own, broken), (&own, ended), (&other, GOOD)] {
            let seen = signers_of(&candidates, &signed(address(), &[by]));
            assert!(has(&seen, &[]), "{seen:?}");
        }
        let below = set_of("www.example.com", vec![RData::A([192, 0, 2, 1].into())]);
        let expanded = signers_of(&candidates, &signed(below, &[(&own, GOOD)]));
        assert!(has(&expanded, &[]), "{expanded:?}");
        assert!(has(&signers_of(&candidates, &address()), &[]));
    }

    /// A signature with a label count that no signature of the zone has is passed over, and the good one
    /// beside it counts. One such record of a server then holds no wait for ever.
    /// Break: a malformed signature cuts the scan.
    #[test]
    fn a_malformed_signature_beside_a_good_one_ends_the_scan() {
        let own = key(257);
        let set = address();
        let RData::Rrsig(good) = signature(&set, &own, GOOD).rdata else {
            panic!("no signature")
        };
        let malformed = Rrsig::new(
            set.rtype(),
            good.algorithm(),
            1,
            3600,
            good.signature_expiration(),
            good.signature_inception(),
            good.key_tag(),
            name(APEX),
            good.signature().to_vec(),
        );
        let ttl = set.ttl();
        let record = |rrsig| Record::new(name(APEX), Class::IN, ttl, RData::Rrsig(rrsig));
        let both = [malformed, good].map(record).to_vec();
        let set = set.with_signatures(both).unwrap();
        assert_eq!(set.signatures().len(), 2);
        let seen = signers_of(&candidates(&[&own]), &set);
        assert!(has(&seen, &[&own]), "{seen:?}");
    }

    /// Two keys with one tag: a signature by either one names that one, and both keys are tried. With
    /// one call, the scan does not end, and the key that it found stays.
    /// Breaks: only the first key of a tag is tried. The next signature follows a key that verified.
    #[test]
    fn two_keys_with_one_tag_are_told_apart() {
        let mut by_tag: HashMap<u16, Key> = HashMap::new();
        let (one, two) = loop {
            let next = key(256);
            if let Some(one) = by_tag.remove(&next.dnskey.key_tag()) {
                break (one, next);
            }
            by_tag.insert(next.dnskey.key_tag(), next);
        };
        let candidates = candidates(&[&one, &two]);
        let mut found_first = 0;
        for signer in [&one, &two] {
            let mut budget = CryptoBudget::default();
            let set = signed(address(), &[(signer, GOOD)]);
            let seen = candidates.signers(&set, SerialTime::new(NOW), &mut budget);
            assert!(has(&seen, &[signer]), "{seen:?}");
            assert_eq!(budget.calls(), 2);

            let seen = candidates.signers(&set, SerialTime::new(NOW), &mut calls(1));
            assert!(!seen.ended, "{seen:?}");
            found_first += seen.keys.len();
        }
        // One of the two is tried first, so only its own signature is found with one call.
        assert_eq!(found_first, 1);
        let both = signers_of(
            &candidates,
            &signed(address(), &[(&one, GOOD), (&two, GOOD)]),
        );
        assert!(has(&both, &[&one, &two]), "{both:?}");
    }

    /// The calls end after the first of two good signatures: the key that was found stays, and the
    /// scan did not end. With one call for each signature it did, though no call is left.
    /// Breaks: a scan that a bound cut counts as ended. The keys found before it are dropped.
    #[test]
    fn a_scan_that_a_bound_cut_keeps_what_it_found() {
        let old = key(256);
        // Two keys with one tag need a call more.
        let new = loop {
            let new = key(256);
            if new.dnskey.key_tag() != old.dnskey.key_tag() {
                break new;
            }
        };
        let candidates = candidates(&[&old, &new]);
        let set = signed(address(), &[(&old, GOOD), (&new, GOOD)]);
        for (most, found, ended) in [(1, 1, false), (2, 2, true)] {
            let mut budget = calls(most);
            let seen = candidates.signers(&set, SerialTime::new(NOW), &mut budget);
            assert_eq!((seen.keys.len(), seen.ended), (found, ended), "{most}");
            assert_eq!(budget.stopped(), Some(CryptoLimit::Calls));
        }
        let mut spent = CryptoBudget::spent();
        let none = candidates.signers(&set, SerialTime::new(NOW), &mut spent);
        assert_eq!((none.keys.len(), none.ended), (0, false));
    }

    /// A set of another class, and one with no canonical form, were not tried at all.
    /// Break: only a spent budget cuts a scan.
    #[test]
    fn a_set_that_cannot_be_tried_did_not_end() {
        let own = key(257);
        let candidates = candidates(&[&own]);
        let one = |class, rdata: RData<'static>, signature: Rrsig<'static>| {
            let ttl = Ttl::new(3600).unwrap();
            let record = |rdata| Record::new(name(APEX), class, ttl, rdata);
            let set = RecordSet::new(vec![record(rdata)]).unwrap();
            set.with_signatures(vec![record(RData::Rrsig(signature))])
                .unwrap()
        };
        // The signature is never read, because no signed data of the set comes about.
        let over = |rtype| {
            let (tag, ends) = (own.dnskey.key_tag(), NOW + 500);
            let octets = vec![0xEE; 64];
            Rrsig::new(
                rtype,
                Algorithm::ED25519,
                2,
                3600,
                ends,
                NOW - 1000,
                tag,
                name(APEX),
                octets,
            )
        };
        let address = RData::A([192, 0, 2, 1].into());
        // The octet of an A6 record whose prefix is longer than an address.
        let a6 = RecordType::new(38);
        let shapeless = RData::Unknown(UnknownRdata::new(a6, &[129][..]).unwrap());
        for set in [
            one(Class::CH, address, over(RecordType::A)),
            one(Class::IN, shapeless, over(a6)),
        ] {
            let seen = signers_of(&candidates, &set);
            assert_eq!((seen.keys.len(), seen.ended), (0, false), "{set:?}");
        }
    }
}
