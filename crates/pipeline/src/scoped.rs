//! Answers that are true for part of the internet only (RFC 7871 section 7.3).
//!
//! The plain cache is keyed by name and type inside a part of a generation: the shared part, or the
//! part of a stub or a validating forward at its trust epoch. A tailored answer is kept in the same
//! part, and needs a third dimension, the network it answers. Putting that on every entry costs memory and a comparison
//! for a feature that is off by default, so tailored answers live here, beside the plain cache.
//! See `docs/05-recursive-resolver/08-ecs.md`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use dns_proto::{Class, IpNet, Name, RecordType, Ttl};
use tadoru_core::cached::{BelowNames, Flush, TailoredAnswer, TailoredTotals};
use tadoru_core::{Partition, Prefetch, RecordSet, Validation};

#[cfg(test)]
use tadoru_core::Generation;

/// The most networks one name holds. A content network tailors a name to a handful of regions,
/// and a name with a thousand networks is somebody filling the store.
const MOST_NETWORKS: usize = 16;

/// The most entries the store holds.
const MOST_ENTRIES: usize = 4096;

/// The most bytes the store accounts for, which is the plain cache's measure of a record set.
const MOST_BYTES: usize = 4 * 1024 * 1024;

/// What an entry is found by: the plain cache's key, and the family.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    name: Name<'static>,
    qtype: RecordType,
    qclass: Class,
    /// The part of the cache of the route that answered, as the plain cache keys it, so a new
    /// trust epoch of a stub or a forward leaves its tailored answers unread too.
    part: Partition,
    v6: bool,
}

/// Which clients a tailored answer answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match {
    /// Any client inside the stored network, which is the ordinary case.
    Inside,
    /// Only a client whose own option asked with exactly this source length. That is the third
    /// rule of section 7.3.1. A /0 stored from a zero source is one of these, and it is not the /0
    /// of a zero scope, which answers everybody and lives in the plain cache.
    ExactSource(u8),
}

/// One tailored answer.
#[derive(Debug, Clone)]
struct Tailored {
    /// The network this answer is stored under, which the rules of section 7.3.1 decide.
    stored: IpNet,
    matches: Match,
    sets: Vec<RecordSet>,
    /// The DNSSEC state of the answer, which the writer reads for every client that hits it
    /// (`07-dnssec-validation/01-chain-of-trust.md`).
    validation: Validation,
    /// When the answer arrived, which the times to live count down from.
    arrived: Instant,
    /// The shortest time to live among the sets, past which the whole answer is gone.
    expires: Instant,
    /// That shortest time to live, which the prefetch rule reads as the stored one.
    stored_ttl: Ttl,
    /// Whether a prefetch was started for this answer, which allows one per life
    /// (`06-advanced-cache/02-prefetch.md`). A plain `bool`, because the store is behind one mutex.
    claimed: bool,
    bytes: usize,
}

/// What a client is matched by: the address, and the source length of its own option where it
/// sent one this server honoured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asker {
    pub address: IpAddr,
    pub source: Option<u8>,
}

/// A tailored answer found for a client: the records with their remaining times to live, and the
/// length of the network it is stored under, which the answer's SCOPE carries.
#[derive(Debug, Clone)]
pub struct Found {
    pub records: Vec<dns_proto::Record<'static>>,
    pub scope: u8,
    /// The DNSSEC state the answer was stored with (`07-dnssec-validation/01-chain-of-trust.md`).
    pub validation: Validation,
    /// Whether this read claimed the one prefetch of the answer's life, so the caller refreshes the
    /// question (`06-advanced-cache/02-prefetch.md`). Only a read given a rule claims.
    pub claimed: bool,
    /// The proof of each set that a wildcard made, for the authority section of an answer to a
    /// client with DO.
    pub authorities: Vec<dns_proto::Record<'static>>,
}

#[derive(Debug, Default)]
struct Held {
    entries: HashMap<Key, Vec<Tailored>>,
    count: usize,
    bytes: usize,
}

/// The store of tailored answers.
#[derive(Debug, Default)]
pub struct Scoped {
    held: Mutex<Held>,
}

impl Scoped {
    /// Store `sets` as the answer for `name`, `qtype` and `qclass` in `part`, for the clients
    /// `stored` and `matches` describe.
    ///
    /// Only the answer section is tied to a network, so `sets` is the answer section alone. A
    /// denial and the records of the other sections go to the plain cache, which section 7.4 and
    /// the storage rules ask for.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    pub fn insert(
        &self,
        name: &Name<'_>,
        qtype: RecordType,
        qclass: Class,
        part: impl Into<Partition>,
        stored: IpNet,
        matches: Match,
        sets: Vec<RecordSet>,
        validation: Validation,
        now: Instant,
    ) {
        let Some(shortest) = sets.iter().map(|set| set.ttl().seconds()).min() else {
            return;
        };
        let part = part.into();
        // The key holds the name of its route too, the suffix of a forward, so the bound counts
        // it. Review found it left out (FW1-003).
        let bytes = sets.iter().map(RecordSet::heap_size).sum::<usize>()
            + name.wire_len()
            + part.route.top().map_or(0, Name::wire_len);
        if bytes > MOST_BYTES {
            return;
        }
        let key = Key {
            name: name.clone().into_owned(),
            qtype,
            qclass,
            part,
            v6: stored.address().is_ipv6(),
        };
        let mut held = lock(&self.held);
        let entry = Tailored {
            stored,
            matches,
            sets,
            validation,
            arrived: now,
            expires: now + std::time::Duration::from_secs(u64::from(shortest)),
            stored_ttl: Ttl::new(shortest).unwrap_or(Ttl::ZERO),
            claimed: false,
            bytes,
        };
        let networks = held.entries.entry(key.clone()).or_default();
        let replaced = networks
            .iter()
            .position(|held| held.stored == stored && held.matches == matches);
        let (count, freed) = match replaced {
            Some(at) => (0, networks.remove(at).bytes),
            None => (1, 0),
        };
        networks.push(entry);
        // Longest prefix first, so the match of section 7.3.2 is the first one that fits.
        networks.sort_by_key(|held| std::cmp::Reverse(held.stored.prefix()));
        let mut dropped = Vec::new();
        while networks.len() > MOST_NETWORKS {
            // The most specific goes first, because a broader entry answers more clients.
            dropped.push(networks.remove(0));
        }
        held.count = held.count + count - dropped.len();
        held.bytes =
            held.bytes + bytes - freed - dropped.iter().map(|gone| gone.bytes).sum::<usize>();
        while held.count > MOST_ENTRIES || held.bytes > MOST_BYTES {
            if !held.drop_most_specific(now) {
                break;
            }
        }
    }

    /// The tailored answer for `asker`, or `None` where no network holds one for it.
    ///
    /// The longest prefix that holds the client wins. An entry stored for an exact source answers
    /// only a client that asked with that source length. An answer past its time to live is gone.
    ///
    /// Where `prefetch` is given and the answer is due, the read claims the one prefetch of its life,
    /// under the store's lock, and [`Found::claimed`] says so (`06-advanced-cache/02-prefetch.md`).
    #[allow(clippy::too_many_arguments)]
    pub fn get(
        &self,
        name: &Name<'_>,
        qtype: RecordType,
        qclass: Class,
        part: impl Into<Partition>,
        asker: Asker,
        prefetch: Option<Prefetch>,
        now: Instant,
    ) -> Option<Found> {
        let key = Key {
            name: name.clone().into_owned(),
            qtype,
            qclass,
            part: part.into(),
            v6: asker.address.is_ipv6(),
        };
        let mut held = lock(&self.held);
        let networks = held.entries.get_mut(&key)?;
        // A client whose option names a network is inside a stored one only where its whole
        // network is: a claimed /16 is not inside a stored /24, although its first address is.
        // Found by review.
        let found = networks.iter_mut().find(|held| {
            held.expires > now
                && held.stored.contains(asker.address)
                && match held.matches {
                    Match::Inside => asker
                        .source
                        .is_none_or(|source| source >= held.stored.prefix()),
                    Match::ExactSource(source) => asker.source == Some(source),
                }
        })?;
        let claimed = prefetch.is_some_and(|rule| {
            rule.due(
                found.stored_ttl,
                found.expires.saturating_duration_since(now),
            )
        }) && !std::mem::replace(&mut found.claimed, true);
        let (_, records) = found.left(now);
        Some(Found {
            records,
            scope: found.stored.prefix(),
            validation: found.validation,
            claimed,
            authorities: found.proofs(now),
        })
    }

    /// Remove the tailored answers `flush` asks for, in every generation, class and family, and say
    /// how many went (`06-advanced-cache/04-cache-api.md`). A tailored answer is an answer section
    /// alone, so nothing here answers a name from above it.
    pub fn flush(&self, flush: &Flush) -> usize {
        let doomed = |name: &Name<'_>| match flush {
            Flush::All => true,
            Flush::Name(flushed) => name == flushed,
            Flush::Below(flushed) => name.is_subdomain_of(flushed),
        };
        let mut held = lock(&self.held);
        let (mut count, mut bytes) = (0, 0);
        held.entries.retain(|key, networks| {
            let keep = !doomed(&key.name);
            if !keep {
                count += networks.len();
                bytes += networks.iter().map(|gone| gone.bytes).sum::<usize>();
            }
            keep
        });
        held.count -= count;
        held.bytes -= bytes;
        count
    }

    /// The live tailored answers at `name` in `part`, the part of the route of the name, in the
    /// class IN, each with its network, and each name below it that holds one in a part of `shown`
    /// counted into `below` where the caller passes one (`06-advanced-cache/04-cache-api.md`). The
    /// caller leaves the network out where `store_clients` is off. It reads the store and changes
    /// nothing.
    pub fn survey(
        &self,
        name: &Name<'_>,
        part: &Partition,
        shown: &[Partition],
        now: Instant,
        below: Option<&mut BelowNames>,
    ) -> (Vec<TailoredAnswer>, TailoredTotals) {
        let held = lock(&self.held);
        let current = |key: &Key| shown.contains(&key.part) && key.qclass == Class::IN;
        let mut answers = Vec::new();
        for (key, networks) in &held.entries {
            if key.part != *part || key.qclass != Class::IN || key.name != *name {
                continue;
            }
            for tailored in networks.iter().filter(|tailored| tailored.expires > now) {
                let (ttl, records) = tailored.left(now);
                answers.push(TailoredAnswer {
                    rtype: key.qtype,
                    network: Some(tailored.stored),
                    ttl,
                    records,
                });
            }
        }
        answers.sort_by_key(|answer| {
            (
                answer.rtype.value(),
                answer.network.map(|net| net.to_string()),
            )
        });
        if let Some(below) = below {
            let live = held.entries.iter().filter(|(key, networks)| {
                current(key) && networks.iter().any(|tailored| tailored.expires > now)
            });
            for (key, _) in live {
                below.add(name, &key.name);
            }
        }
        let totals = TailoredTotals {
            answers: held.count,
            bytes: held.bytes,
        };
        (answers, totals)
    }

    /// How many tailored answers the store holds.
    pub fn len(&self) -> usize {
        lock(&self.held).count
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Tailored {
    /// The shortest time to live that is left, and the records each with what is left of its own.
    fn left(&self, now: Instant) -> (Ttl, Vec<dns_proto::Record<'static>>) {
        let spent = self.spent(now);
        // Each set with the signatures over it, which the writer takes out for a client with DO
        // clear (`07-dnssec-validation/01-chain-of-trust.md`).
        let records = self
            .sets
            .iter()
            .flat_map(|set| {
                let left = Ttl::new(set.ttl().seconds().saturating_sub(spent)).unwrap_or(Ttl::ZERO);
                let mut records = set.to_records(left);
                records.extend(set.signature_records(left));
                records
            })
            .collect();
        let shortest = self.stored_ttl.seconds().saturating_sub(spent);
        (Ttl::new(shortest).unwrap_or(Ttl::ZERO), records)
    }

    /// The proof of each set that carries one, each record with what is left of the set's time to
    /// live.
    fn proofs(&self, now: Instant) -> Vec<dns_proto::Record<'static>> {
        let spent = self.spent(now);
        self.sets
            .iter()
            .flat_map(|set| {
                let left = Ttl::new(set.ttl().seconds().saturating_sub(spent)).unwrap_or(Ttl::ZERO);
                set.proof_records(left)
            })
            .collect()
    }

    /// The seconds since the answer arrived.
    fn spent(&self, now: Instant) -> u32 {
        u32::try_from(now.saturating_duration_since(self.arrived).as_secs()).unwrap_or(u32::MAX)
    }
}

impl Held {
    /// Drop what expired, and where nothing did, the most specific entry of any name. Answers
    /// whether something went.
    fn drop_most_specific(&mut self, now: Instant) -> bool {
        let mut freed = (0, 0);
        for networks in self.entries.values_mut() {
            networks.retain(|held| {
                let live = held.expires > now;
                if !live {
                    freed.0 += 1;
                    freed.1 += held.bytes;
                }
                live
            });
        }
        self.entries.retain(|_, networks| !networks.is_empty());
        if freed.0 > 0 {
            self.count -= freed.0;
            self.bytes -= freed.1;
            return true;
        }
        let most = self
            .entries
            .iter()
            .filter_map(|(key, networks)| Some((key.clone(), networks.first()?.stored.prefix())))
            .max_by_key(|(_, prefix)| *prefix);
        let Some((key, _)) = most else {
            return false;
        };
        let Some(networks) = self.entries.get_mut(&key) else {
            return false;
        };
        let gone = networks.remove(0);
        if networks.is_empty() {
            self.entries.remove(&key);
        }
        self.count -= 1;
        self.bytes -= gone.bytes;
        true
    }
}

fn lock(held: &Mutex<Held>) -> MutexGuard<'_, Held> {
    match held.lock() {
        Ok(held) => held,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// The network and the match an answer is stored under, from the SOURCE that went out, the SCOPE
/// that came back and the most this server sends for the family (RFC 7871 section 7.3.1).
///
/// Where SCOPE is at most SOURCE, the answer is stored under SCOPE bits and answers every client in
/// that range. Where SOURCE was this server's maximum, it is stored under SOURCE bits and answers
/// that range. Where SOURCE was below the maximum and SCOPE is longer, it is stored under SOURCE
/// bits and answers only a client that asked with exactly that SOURCE. `None` for a SCOPE of zero,
/// which is an answer for everybody and goes in the plain cache.
pub fn stored_under(address: IpAddr, source: u8, scope: u8, most: u8) -> Option<(IpNet, Match)> {
    if scope == 0 {
        return None;
    }
    let (bits, matches) = match (scope <= source, source >= most) {
        (true, _) => (scope, Match::Inside),
        (false, true) => (source, Match::Inside),
        (false, false) => (source, Match::ExactSource(source)),
    };
    let network = dns_proto::ClientSubnet::new(address, bits);
    Some((IpNet::new(network.address(), bits)?, matches))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use dns_proto::{RData, Record};

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn set(address: [u8; 4], ttl: u32) -> RecordSet {
        RecordSet::new(vec![Record::new(
            name("www.example.com"),
            Class::IN,
            Ttl::new(ttl).unwrap(),
            RData::A(address.into()),
        )])
        .unwrap()
    }

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    fn ask(address: &str, source: Option<u8>) -> Asker {
        Asker {
            address: address.parse().unwrap(),
            source,
        }
    }

    fn put(store: &Scoped, stored: &str, matches: Match, address: [u8; 4], now: Instant) {
        store.insert(
            &name("www.example.com"),
            RecordType::A,
            Class::IN,
            Generation::INITIAL,
            net(stored),
            matches,
            vec![set(address, 300)],
            tadoru_core::Validation::Unchecked,
            now,
        );
    }

    fn get(store: &Scoped, asker: Asker, now: Instant) -> Option<Found> {
        store.get(
            &name("www.example.com"),
            RecordType::A,
            Class::IN,
            Generation::INITIAL,
            asker,
            None,
            now,
        )
    }

    /// A due read claims the one prefetch of the answer's life, and only once. A read passed no
    /// rule never claims (`06-advanced-cache/02-prefetch.md`).
    #[test]
    fn a_due_read_claims_once() {
        let store = Scoped::default();
        let now = Instant::now();
        put(&store, "93.184.216.0/24", Match::Inside, [1, 1, 1, 1], now);
        let rule = Prefetch::new(10, Ttl::new(10).unwrap());
        let read = |at, rule| {
            store
                .get(
                    &name("www.example.com"),
                    RecordType::A,
                    Class::IN,
                    Generation::INITIAL,
                    ask("93.184.216.34", None),
                    rule,
                    at,
                )
                .unwrap()
                .claimed
        };
        assert!(!read(now, rule), "not due yet");
        let due = now + std::time::Duration::from_secs(280);
        assert!(!read(due, None), "no rule, no claim");
        assert!(read(due, rule));
        assert!(!read(due, rule), "one claim per life");
    }

    /// A tailored read gives the proof of a wildcard set as authority records, each with what is
    /// left of the set's time to live. The answer records hold no part of it.
    #[test]
    fn a_tailored_read_gives_the_proof_of_its_wildcard() {
        let store = Scoped::default();
        let now = Instant::now();
        let nsec = RecordSet::new(vec![Record::new(
            name("w.example.com"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Nsec(dns_proto::Nsec {
                next_domain_name: name("x.example.com"),
                type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
            }),
        )])
        .unwrap();
        let proof = tadoru_core::Evidence::new(vec![nsec], vec![]).unwrap();
        store.insert(
            &name("www.example.com"),
            RecordType::A,
            Class::IN,
            Generation::INITIAL,
            net("93.184.216.0/24"),
            Match::Inside,
            vec![set([1, 1, 1, 1], 300).with_proof(proof)],
            tadoru_core::Validation::Secure,
            now,
        );
        let later = now + std::time::Duration::from_secs(100);
        let found = get(&store, ask("93.184.216.34", None), later).unwrap();
        assert!(
            found
                .records
                .iter()
                .all(|record| record.record_type() == RecordType::A)
        );
        let kinds: Vec<(RecordType, u32)> = found
            .authorities
            .iter()
            .map(|record| (record.record_type(), record.ttl.seconds()))
            .collect();
        assert_eq!(kinds, [(RecordType::NSEC, 200)]);

        put(&store, "10.0.0.0/8", Match::Inside, [2, 2, 2, 2], now);
        let plain = get(&store, ask("10.1.2.3", None), now).unwrap();
        assert!(plain.authorities.is_empty(), "a set with no proof");
    }

    #[test]
    fn the_longest_prefix_wins() {
        let store = Scoped::default();
        let now = Instant::now();
        put(&store, "93.0.0.0/8", Match::Inside, [1, 1, 1, 1], now);
        put(&store, "93.184.216.0/24", Match::Inside, [2, 2, 2, 2], now);
        let inside = get(&store, ask("93.184.216.34", None), now).unwrap();
        assert_eq!(inside.scope, 24);
        let wider = get(&store, ask("93.1.2.3", None), now).unwrap();
        assert_eq!(wider.scope, 8);
        assert!(get(&store, ask("94.1.2.3", None), now).is_none());
    }

    /// A claimed network wider than a stored one is not inside it. Found by review.
    #[test]
    fn a_wider_claim_is_not_inside_a_narrower_network() {
        let store = Scoped::default();
        let now = Instant::now();
        put(&store, "93.184.0.0/24", Match::Inside, [1, 1, 1, 1], now);
        assert!(get(&store, ask("93.184.0.0", Some(16)), now).is_none());
        assert!(get(&store, ask("93.184.0.0", Some(24)), now).is_some());
        assert!(get(&store, ask("93.184.0.9", None), now).is_some());
    }

    #[test]
    fn an_exact_source_entry_answers_only_that_source() {
        let store = Scoped::default();
        let now = Instant::now();
        put(
            &store,
            "93.184.0.0/16",
            Match::ExactSource(16),
            [1, 1, 1, 1],
            now,
        );
        assert!(get(&store, ask("93.184.216.34", Some(16)), now).is_some());
        assert!(get(&store, ask("93.184.216.34", Some(24)), now).is_none());
        assert!(get(&store, ask("93.184.216.34", None), now).is_none());
    }

    /// A /0 from a zero source answers only a client that asked with SOURCE 0.
    #[test]
    fn a_zero_source_entry_is_not_a_zero_scope() {
        let store = Scoped::default();
        let now = Instant::now();
        put(
            &store,
            "0.0.0.0/0",
            Match::ExactSource(0),
            [1, 1, 1, 1],
            now,
        );
        assert!(get(&store, ask("93.184.216.34", Some(0)), now).is_some());
        assert!(get(&store, ask("93.184.216.34", None), now).is_none());
    }

    #[test]
    fn the_families_are_apart_and_the_generation_moves_the_store() {
        let store = Scoped::default();
        let now = Instant::now();
        put(&store, "0.0.0.0/0", Match::Inside, [1, 1, 1, 1], now);
        assert!(get(&store, ask("2001:db8::1", None), now).is_none());
        let moved = store.get(
            &name("www.example.com"),
            RecordType::A,
            Class::IN,
            Generation::new(9),
            ask("93.184.216.34", None),
            None,
            now,
        );
        assert!(moved.is_none());
    }

    #[test]
    fn a_tailored_answer_expires_and_counts_down() {
        let store = Scoped::default();
        let now = Instant::now();
        put(&store, "93.184.216.0/24", Match::Inside, [1, 1, 1, 1], now);
        let later = now + std::time::Duration::from_secs(100);
        let found = get(&store, ask("93.184.216.34", None), later).unwrap();
        assert_eq!(found.records[0].ttl.seconds(), 200);
        assert!(
            get(
                &store,
                ask("93.184.216.34", None),
                now + std::time::Duration::from_secs(300)
            )
            .is_none()
        );
    }

    /// A name keeps its bound of networks, and the most specific go first.
    #[test]
    fn a_name_keeps_its_bound_of_networks() {
        let store = Scoped::default();
        let now = Instant::now();
        for prefix in 1..=32u8 {
            let network = dns_proto::ClientSubnet::new("93.184.216.34".parse().unwrap(), prefix);
            put(
                &store,
                &format!("{}/{prefix}", network.address()),
                Match::Inside,
                [1, 1, 1, prefix],
                now,
            );
        }
        assert_eq!(store.len(), MOST_NETWORKS);
        let found = get(&store, ask("93.184.216.34", None), now).unwrap();
        assert_eq!(found.scope, 16, "the most specific went first");
    }

    #[test]
    fn the_store_keeps_its_bound_of_entries() {
        let store = Scoped::default();
        let now = Instant::now();
        for index in 0..(MOST_ENTRIES as u32 + 100) {
            store.insert(
                &name(&format!("n{index}.example.com")),
                RecordType::A,
                Class::IN,
                Generation::INITIAL,
                net("93.184.216.0/24"),
                Match::Inside,
                vec![set([1, 1, 1, 1], 300)],
                tadoru_core::Validation::Unchecked,
                now,
            );
        }
        assert!(store.len() <= MOST_ENTRIES);
    }

    /// The three rules of section 7.3.1.
    #[test]
    fn the_storage_rules() {
        let address: IpAddr = "93.184.216.34".parse().unwrap();
        assert_eq!(stored_under(address, 24, 0, 24), None, "SCOPE 0 is plain");
        assert_eq!(
            stored_under(address, 24, 16, 24),
            Some((net("93.184.0.0/16"), Match::Inside))
        );
        assert_eq!(
            stored_under(address, 24, 28, 24),
            Some((net("93.184.216.0/24"), Match::Inside)),
            "SOURCE was the maximum"
        );
        assert_eq!(
            stored_under(address, 16, 24, 24),
            Some((net("93.184.0.0/16"), Match::ExactSource(16))),
            "SOURCE below the maximum and SCOPE longer"
        );
    }

    /// A flush takes the tailored answers of a name, of a tree, or of everything, in every
    /// generation, and the counts follow.
    #[test]
    fn a_flush_takes_what_it_names_and_the_counts_follow() {
        let store = Scoped::default();
        let now = Instant::now();
        put(
            &store,
            "198.51.100.0/24",
            Match::Inside,
            [192, 0, 2, 1],
            now,
        );
        put(&store, "203.0.113.0/24", Match::Inside, [192, 0, 2, 2], now);
        let other = name("a.b.example.com");
        for generation in [Generation::INITIAL, Generation::new(1)] {
            store.insert(
                &other,
                RecordType::A,
                Class::IN,
                generation,
                net("198.51.100.0/24"),
                Match::Inside,
                vec![set([192, 0, 2, 3], 300)],
                tadoru_core::Validation::Unchecked,
                now,
            );
        }
        assert_eq!(store.len(), 4);
        assert_eq!(store.flush(&Flush::Name(name("www.example.com"))), 2);
        assert_eq!(store.len(), 2);
        assert_eq!(store.flush(&Flush::Below(name("b.example.com"))), 2);
        assert!(store.is_empty());
        assert_eq!(lock(&store.held).bytes, 0);
        put(
            &store,
            "198.51.100.0/24",
            Match::Inside,
            [192, 0, 2, 1],
            now,
        );
        assert_eq!(store.flush(&Flush::All), 1);
        assert!(store.is_empty());
    }

    /// A browse shows each live answer at the name with its network and what is left of its time
    /// to live, and counts each name below once, whatever it holds answers for.
    #[test]
    fn a_browse_shows_the_answers_and_counts_each_name_below_once() {
        let store = Scoped::default();
        let now = Instant::now();
        put(
            &store,
            "198.51.100.0/24",
            Match::Inside,
            [192, 0, 2, 1],
            now,
        );
        for (qtype, stored) in [
            (RecordType::A, "198.51.100.0/24"),
            (RecordType::AAAA, "2001:db8::/48"),
        ] {
            store.insert(
                &name("a.www.example.com"),
                qtype,
                Class::IN,
                Generation::INITIAL,
                net(stored),
                Match::Inside,
                vec![set([192, 0, 2, 3], 300)],
                tadoru_core::Validation::Unchecked,
                now,
            );
        }
        let later = now + std::time::Duration::from_secs(100);
        let mut below = BelowNames::new();
        let shared = Partition::from(Generation::INITIAL);
        let (answers, totals) = store.survey(
            &name("www.example.com"),
            &shared,
            std::slice::from_ref(&shared),
            later,
            Some(&mut below),
        );
        let [answer] = answers.as_slice() else {
            panic!("{answers:?}");
        };
        assert_eq!(answer.network, Some(net("198.51.100.0/24")));
        assert_eq!(answer.ttl.seconds(), 200);
        assert_eq!(answer.records[0].ttl.seconds(), 200);
        let a = tadoru_core::cached::Label::new(b"a").unwrap();
        assert_eq!(below.names_under(&a), 1);
        assert_eq!(totals.answers, 3);
        let newer = Partition::from(Generation::new(1));
        let (older, _) = store.survey(
            &name("www.example.com"),
            &newer,
            std::slice::from_ref(&newer),
            later,
            None,
        );
        assert!(older.is_empty(), "another generation is not shown");
    }

    /// A tailored answer is kept in the part of the route that answered: the part of a validating
    /// forward at a trust epoch is read at that epoch alone, and the shared part reads nothing of
    /// it (`09-authoritative-zones/07-zone-types.md`).
    #[test]
    fn a_tailored_answer_is_of_its_part_and_its_epoch() {
        let store = Scoped::default();
        let now = Instant::now();
        let forward = Partition::in_forward(Generation::INITIAL, name("example.com"));
        store.insert(
            &name("www.example.com"),
            RecordType::A,
            Class::IN,
            forward.clone(),
            net("198.51.100.0/24"),
            Match::Inside,
            vec![set([192, 0, 2, 1], 300)],
            Validation::Unchecked,
            now,
        );
        let asker = Asker {
            address: "198.51.100.7".parse().unwrap(),
            source: None,
        };
        let get = |part: Partition| {
            store.get(
                &name("www.example.com"),
                RecordType::A,
                Class::IN,
                part,
                asker,
                None,
                now,
            )
        };
        assert!(get(forward.clone()).is_some());
        assert!(get(forward.clone().at_epoch(1)).is_none(), "the next epoch");
        assert!(
            get(Partition::from(Generation::INITIAL)).is_none(),
            "the shared part"
        );
        let (shown, _) = store.survey(
            &name("www.example.com"),
            &forward.clone().at_epoch(1),
            &[forward.clone().at_epoch(1)],
            now,
            None,
        );
        assert!(shown.is_empty(), "an older epoch is shown");
    }

    /// The bytes of a tailored answer in the part of a forward count the suffix of the forward,
    /// which its key holds, so 4,096 keys of long suffixes stay inside the bound (FW1-003).
    #[test]
    fn the_bound_counts_the_suffix_of_a_forward() {
        let bytes = |part: Partition| {
            let store = Scoped::default();
            store.insert(
                &name("www.example.com"),
                RecordType::A,
                Class::IN,
                part,
                net("198.51.100.0/24"),
                Match::Inside,
                vec![set([192, 0, 2, 1], 300)],
                Validation::Unchecked,
                Instant::now(),
            );
            lock(&store.held).bytes
        };
        let suffix = format!(
            "{}.{}.{}.example",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60)
        );
        let shared = bytes(Partition::from(Generation::INITIAL));
        let forward = bytes(Partition::in_forward(Generation::INITIAL, name(&suffix)));
        // Three labels of 60 octets with their lengths, `example` with its length, and the root.
        assert_eq!(forward - shared, 3 * 61 + 8 + 1);
    }
}
