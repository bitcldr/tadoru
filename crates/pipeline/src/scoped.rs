//! Answers that are true for part of the internet only (RFC 7871 section 7.3).
//!
//! The plain cache is keyed by name and type inside a part of a generation: the shared part, or the
//! part of a stub or a forward at its trust epoch. A tailored answer is kept in the same
//! part, and needs a third dimension, the network it answers. Putting that on every entry costs memory and a comparison
//! for a feature that is off by default, so tailored answers live here, beside the plain cache.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use dns_proto::{Class, IpNet, Name, RecordType, Ttl};
use tadoru_core::cached::{BelowNames, Flush, TailoredAnswer, TailoredTotals};
use tadoru_core::hops::HopProofs;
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
    part: Partition<'static>,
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

/// The DNSSEC state of an answer as it goes into the store: the state of the whole, and the
/// owners of its Secure sets where the whole is not Secure.
#[derive(Debug)]
pub struct States {
    pub validation: Validation,
    pub secure: Vec<Name<'static>>,
}

impl From<Validation> for States {
    fn from(validation: Validation) -> Self {
        Self {
            validation,
            secure: Vec::new(),
        }
    }
}

/// One tailored answer.
#[derive(Debug, Clone)]
struct Tailored {
    /// The network this answer is stored under, which the rules of section 7.3.1 decide.
    stored: IpNet,
    matches: Match,
    sets: Vec<RecordSet>,
    /// The DNSSEC state of the answer, which the writer reads for every client that hits it.
    validation: Validation,
    /// The owners of the sets that are Secure where the answer as a whole is not, so a hit
    /// takes the checked copy of the proof of such an alias, as the direct reply does.
    secure: Vec<Name<'static>>,
    /// When the answer arrived, which the times to live count down from.
    arrived: Instant,
    /// The shortest time to live among the sets, past which the whole answer is gone.
    expires: Instant,
    /// That shortest time to live, which the prefetch rule reads as the stored one.
    stored_ttl: Ttl,
    /// Whether a prefetch was started for this answer, which allows one per life.
    /// A plain `bool`, because the store is behind one mutex.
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
    /// The DNSSEC state the answer was stored with.
    pub validation: Validation,
    /// Whether this read claimed the one prefetch of the answer's life, so the caller refreshes the
    /// question. Only a read given a rule claims.
    pub claimed: bool,
    /// The proof of the set that was asked for, where a wildcard made it, for the authority
    /// section of an answer to a client with DO.
    pub authorities: Vec<dns_proto::Record<'static>>,
    /// The same for each alias in front of it.
    pub hops: Option<Box<HopProofs>>,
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
    /// The count of `held`, which a read takes before the lock, so a query takes no lock while the
    /// store is empty. Only a holder of the lock writes it, after each change of the count, so at
    /// each unlock the two agree.
    ///
    /// Relaxed, because the lock orders each read of the map and this is only a hint. A read sees
    /// an insert where something orders the read after it, such as the handoff of a task or the
    /// flight of a resolution, and where no later change removed the entry. A read that races the
    /// insert can see 0 and miss the entry once, as a read that took the lock just before the
    /// insert did. It then reads the plain cache, or asks upstream.
    count: AtomicUsize,
    /// How many times the store was locked, so a test can see that a query took no lock.
    #[cfg(test)]
    locks: AtomicUsize,
}

impl Scoped {
    /// Store `sets` as the answer for `name`, `qtype` and `qclass` in `part`, for the clients
    /// `stored` and `matches` describe.
    ///
    /// Only the answer section is tied to a network, so `sets` is the answer section alone. A
    /// denial and the records of the other sections go to the plain cache, which section 7.4 and
    /// the storage rules ask for.
    #[allow(clippy::too_many_arguments)]
    pub fn insert<'p>(
        &self,
        name: &Name<'_>,
        qtype: RecordType,
        qclass: Class,
        part: impl Into<Partition<'p>>,
        stored: IpNet,
        matches: Match,
        sets: Vec<RecordSet>,
        states: impl Into<States>,
        now: Instant,
    ) {
        let States { validation, secure } = states.into();
        let Some(shortest) = sets.iter().map(|set| set.ttl().seconds()).min() else {
            return;
        };
        let part = part.into().into_owned();
        // The key holds the name of its route too, the suffix of a forward, so the bound counts it.
        // Review found it left out.
        let bytes = sets.iter().map(RecordSet::heap_size).sum::<usize>()
            + secure.iter().map(Name::wire_len).sum::<usize>()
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
        let mut held = self.lock();
        let entry = Tailored {
            stored,
            matches,
            sets,
            validation,
            secure,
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
        self.publish(&held);
    }

    /// The tailored answer for `asker`, or `None` where no network holds one for it.
    ///
    /// The longest prefix that holds the client wins. An entry stored for an exact source answers
    /// only a client that asked with that source length. An answer past its time to live is gone.
    ///
    /// Where `prefetch` is given and the answer is due, the read claims the one prefetch of its life,
    /// under the store's lock, and [`Found::claimed`] says so.
    #[allow(clippy::too_many_arguments)]
    pub fn get<'p>(
        &self,
        name: &Name<'_>,
        qtype: RecordType,
        qclass: Class,
        part: impl Into<Partition<'p>>,
        asker: Asker,
        prefetch: Option<Prefetch>,
        now: Instant,
    ) -> Option<Found> {
        // Before the key, which costs an owned name, and before the lock.
        if self.is_empty() {
            return None;
        }
        let key = Key {
            name: name.clone().into_owned(),
            qtype,
            qclass,
            part: part.into().into_owned(),
            v6: asker.address.is_ipv6(),
        };
        let mut held = self.lock();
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
        let (authorities, hops) = found.proofs(qtype, now);
        Some(Found {
            records,
            scope: found.stored.prefix(),
            validation: found.validation,
            claimed,
            authorities,
            hops,
        })
    }

    /// Remove the tailored answers `flush` asks for, in every generation, class and family, and say
    /// how many went. A tailored answer is an answer section
    /// alone, so nothing here answers a name from above it.
    pub fn flush(&self, flush: &Flush) -> usize {
        let doomed = |name: &Name<'_>| match flush {
            Flush::All => true,
            Flush::Name(flushed) => name == flushed,
            Flush::Below(flushed) => name.is_subdomain_of(flushed),
        };
        let mut held = self.lock();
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
        self.publish(&held);
        count
    }

    /// The live tailored answers at `name` in `part`, the part of the route of the name, in the
    /// class IN, each with its network, and each name below it that holds one in a part of `shown`
    /// counted into `below` where the caller passes one. The
    /// caller leaves the network out where `store_clients` is off. It reads the store and changes
    /// nothing.
    pub fn survey(
        &self,
        name: &Name<'_>,
        part: &Partition<'_>,
        shown: &[Partition<'_>],
        now: Instant,
        below: Option<&mut BelowNames>,
    ) -> (Vec<TailoredAnswer>, TailoredTotals) {
        let held = self.lock();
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

    /// How many tailored answers the store holds, the expired ones that wait for their removal
    /// included. Read without the lock, so it can be a change behind a writer on another thread.
    pub fn len(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Write the count of `held` beside the lock. Only a holder of the lock calls it, after each
    /// change of the count.
    fn publish(&self, held: &Held) {
        // In a test build, a write of the count with the lock free fails at once, so a test of any
        // change catches it, and not only a race that happens to meet it.
        #[cfg(test)]
        assert!(
            matches!(
                self.held.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ),
            "the count beside the lock is written only while the lock is held"
        );
        self.count.store(held.count, Ordering::Relaxed);
    }

    /// The lock of the store. A panic while a writer held it can leave the counts apart from the
    /// map, and the count beside the lock hides the entries while it reads 0. So the first lock
    /// after such a panic counts again from the map, writes the count beside the lock, and clears
    /// the poison, so the count runs once.
    fn lock(&self) -> MutexGuard<'_, Held> {
        #[cfg(test)]
        self.locks.fetch_add(1, Ordering::Relaxed);
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => {
                let mut held = poisoned.into_inner();
                held.count_again();
                self.publish(&held);
                self.held.clear_poison();
                held
            }
        }
    }

    /// How many times the store was locked.
    #[cfg(test)]
    pub(crate) fn locks(&self) -> usize {
        self.locks.load(Ordering::Relaxed)
    }
}

impl Tailored {
    /// The shortest time to live that is left, and the records each with what is left of its own.
    fn left(&self, now: Instant) -> (Ttl, Vec<dns_proto::Record<'static>>) {
        let spent = self.spent(now);
        // Each set with the signatures over it, which the writer takes out for a client with DO
        // clear.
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
    /// live: that of an alias in front of the records asked for by `qtype` beside its alias, and
    /// each other one for the authority section.
    fn proofs(
        &self,
        qtype: RecordType,
        now: Instant,
    ) -> (Vec<dns_proto::Record<'static>>, Option<Box<HopProofs>>) {
        let spent = self.spent(now);
        let mut authorities = Vec::new();
        let mut links = HopProofs::default();
        for set in &self.sets {
            let left = Ttl::new(set.ttl().seconds().saturating_sub(spent)).unwrap_or(Ttl::ZERO);
            if set.rtype() == RecordType::CNAME && qtype != RecordType::CNAME {
                let secure =
                    self.validation == Validation::Secure || self.secure.contains(set.name());
                links.push_stored(set, left, secure, now);
            } else {
                authorities.extend(set.proof_records(left));
            }
        }
        (authorities, links.boxed())
    }

    /// The seconds since the answer arrived.
    fn spent(&self, now: Instant) -> u32 {
        u32::try_from(now.saturating_duration_since(self.arrived).as_secs()).unwrap_or(u32::MAX)
    }
}

impl Held {
    /// Set the count and the bytes from the entries of the map.
    fn count_again(&mut self) {
        let entries = self.entries.values().flatten();
        self.count = entries.clone().count();
        self.bytes = entries.map(|held| held.bytes).sum();
    }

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
#[allow(clippy::unwrap_used, clippy::expect_used)]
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

    /// The NSEC set at `owner` and its signature with `inception`, as records.
    fn denial(owner: &str, inception: u32) -> [Record<'static>; 2] {
        let nsec = RData::Nsec(dns_proto::Nsec {
            next_domain_name: name("z.example.com"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
        });
        let rrsig = dns_proto::Rrsig::new(
            RecordType::NSEC,
            dns_proto::Algorithm::ED25519,
            3,
            300,
            u32::MAX,
            inception,
            7,
            name("example.com"),
            vec![1; 64],
        );
        [nsec, RData::Rrsig(rrsig)]
            .map(|rdata| Record::new(name(owner), Class::IN, Ttl::new(300).unwrap(), rdata))
    }

    /// The alias of `owner` with `denial` as the proof that a wildcard made it.
    fn alias(owner: &str, denial: &[Record<'static>; 2]) -> RecordSet {
        let [set, signature] = denial.clone();
        let proof = RecordSet::new(vec![set]).unwrap();
        let proof = proof.with_signatures(vec![signature]).unwrap();
        let cname = RData::Cname(name("www.example.com"));
        let ttl = Ttl::new(300).unwrap();
        RecordSet::new(vec![Record::new(name(owner), Class::IN, ttl, cname)])
            .unwrap()
            .with_proof(tadoru_core::Evidence::new(vec![proof], Vec::new()).unwrap())
    }

    /// In an answer that is not Secure as a whole, the proof of a Secure alias is still a checked
    /// one: its signature takes the place of another over the same record.
    #[test]
    fn each_alias_keeps_the_state_of_its_own_proof() {
        let (store, now) = (Scoped::default(), Instant::now());
        let asked = name("x.example.com");
        let (secure, unsigned) = (denial("a.example.com", 1), denial("b.example.com", 1));
        store.insert(
            &asked,
            RecordType::A,
            Class::IN,
            Generation::INITIAL,
            net("192.0.2.0/24"),
            Match::Inside,
            vec![
                alias("x.example.com", &secure),
                alias("y.example.com", &unsigned),
            ],
            States {
                validation: Validation::Insecure(tadoru_core::Unsigned::OptOut),
                secure: vec![name("x.example.com")],
            },
            now,
        );
        let part: Partition<'_> = Generation::INITIAL.into();
        let asker = ask("192.0.2.1", None);
        let found = store.get(&asked, RecordType::A, Class::IN, part, asker, None, now);
        let hops = found.expect("a hit").hops.expect("the proofs");
        let mut held = [denial("a.example.com", 2), denial("b.example.com", 2)].concat();
        let added = hops.additions(&held).expect("one version of each set");
        added.put(&mut held);
        let inception = |owner: &str| {
            held.iter()
                .find_map(|record| match &record.rdata {
                    RData::Rrsig(rrsig) if record.name == name(owner) => {
                        Some(rrsig.signature_inception())
                    }
                    _ => None,
                })
                .expect("a signature")
        };
        assert_eq!(
            (inception("a.example.com"), inception("b.example.com")),
            (1, 2)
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
    /// rule never claims.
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
        assert_eq!(store.lock().bytes, 0);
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
    /// it.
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
    /// which its key holds, so 4,096 keys of long suffixes stay inside the bound.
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
            store.lock().bytes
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

    /// The count beside the lock, the count under it and the entries of the map agree, and the
    /// bytes under the lock are the sum of the entries.
    fn assert_agrees(store: &Scoped, step: &str) {
        let held = store.lock();
        let entries: usize = held.entries.values().map(Vec::len).sum();
        let bytes: usize = held.entries.values().flatten().map(|held| held.bytes).sum();
        let (count, counted) = (held.count, held.bytes);
        drop(held);
        assert_eq!(count, entries, "{step}: the count under the lock");
        assert_eq!(
            store.count.load(Ordering::Relaxed),
            entries,
            "{step}: the count beside the lock"
        );
        assert_eq!(counted, bytes, "{step}: the bytes");
        assert_eq!(store.is_empty(), entries == 0, "{step}: is_empty");
    }

    /// A set of `size` addresses, all different, so the set holds each of them.
    fn wide(size: u32, ttl: u32) -> RecordSet {
        let records = (0..size)
            .map(|index| {
                Record::new(
                    name("www.example.com"),
                    Class::IN,
                    Ttl::new(ttl).unwrap(),
                    RData::A(std::net::Ipv4Addr::from(0x0A00_0000 + index)),
                )
            })
            .collect();
        RecordSet::new(records).unwrap()
    }

    fn insert_at(
        store: &Scoped,
        owner: &str,
        stored: &str,
        matches: Match,
        sets: Vec<RecordSet>,
        now: Instant,
    ) {
        store.insert(
            &name(owner),
            RecordType::A,
            Class::IN,
            Generation::INITIAL,
            net(stored),
            matches,
            sets,
            Validation::Unchecked,
            now,
        );
    }

    /// The count beside the lock follows each change of the store: an insert of no sets and one
    /// over the bound of bytes, which store nothing, the replace of a network, the cap of the
    /// networks of a name, the bound of entries with the removal of the expired ones, the bound of
    /// bytes, each kind of flush, and a long run of steps that a fixed seed picks.
    #[test]
    fn the_count_beside_the_lock_follows_every_change() {
        let store = Scoped::default();
        let now = Instant::now();
        insert_at(
            &store,
            "www.example.com",
            "93.184.216.0/24",
            Match::Inside,
            Vec::new(),
            now,
        );
        assert_agrees(&store, "no sets");
        insert_at(
            &store,
            "www.example.com",
            "93.184.216.0/24",
            Match::Inside,
            vec![wide(200_000, 300)],
            now,
        );
        assert!(
            store.is_empty(),
            "an answer over the bound of bytes is refused"
        );
        assert_agrees(&store, "over the bound of bytes");
        put(&store, "93.184.216.0/24", Match::Inside, [1, 1, 1, 1], now);
        put(&store, "93.184.216.0/24", Match::Inside, [2, 2, 2, 2], now);
        assert_eq!(store.len(), 1, "a replace");
        assert_agrees(&store, "a replace");
        for prefix in 8..=32u8 {
            let network = dns_proto::ClientSubnet::new("93.184.216.34".parse().unwrap(), prefix);
            put(
                &store,
                &format!("{}/{prefix}", network.address()),
                Match::Inside,
                [1, 1, 1, prefix],
                now,
            );
        }
        assert_eq!(
            store.len(),
            MOST_NETWORKS,
            "the cap of the networks of a name"
        );
        assert_agrees(&store, "the cap of the networks of a name");

        // The bound of entries, reached with answers of one second, so the insert past it removes
        // every expired one.
        store.flush(&Flush::All);
        for index in 0..MOST_ENTRIES {
            insert_at(
                &store,
                &format!("n{index}.example.com"),
                "93.184.216.0/24",
                Match::Inside,
                vec![set([1, 1, 1, 1], 1)],
                now,
            );
        }
        assert_eq!(store.len(), MOST_ENTRIES);
        assert_agrees(&store, "at the bound of entries");
        let later = now + std::time::Duration::from_secs(2);
        insert_at(
            &store,
            "past.example.com",
            "93.184.216.0/24",
            Match::Inside,
            vec![set([1, 1, 1, 1], 300)],
            later,
        );
        assert_eq!(store.len(), 1, "the expired entries went");
        assert_agrees(&store, "past the bound of entries");

        // The bound of bytes, which drops the most specific entries.
        for index in 0..120 {
            let stored = format!("10.{index}.0.0/16");
            insert_at(
                &store,
                &format!("w{index}.example.com"),
                &stored,
                Match::Inside,
                vec![wide(1_000, 300)],
                later,
            );
        }
        assert!(store.lock().bytes <= MOST_BYTES);
        assert!(store.len() < 121, "the bound of bytes dropped entries");
        assert_agrees(&store, "past the bound of bytes");
        store.flush(&Flush::Below(name("example.com")));
        assert!(store.is_empty());
        assert_agrees(&store, "a flush below a name");

        // A long run of steps over a few names and networks, picked by a fixed seed.
        let mut seed: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = |bound: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % bound
        };
        let mut at = later;
        for step in 0..3_000 {
            let owner = format!("r{}.example.com", next(6));
            let stored = format!("93.{}.0.0/{}", next(4), 16 + 4 * next(3));
            let matches = match next(3) {
                0 => Match::ExactSource(16),
                _ => Match::Inside,
            };
            match next(20) {
                0 => {
                    store.flush(&Flush::Name(name(&owner)));
                }
                1 => {
                    store.flush(&Flush::All);
                }
                2 => at += std::time::Duration::from_secs(next(4)),
                _ => {
                    let ttl = u32::try_from(1 + next(3)).unwrap();
                    insert_at(
                        &store,
                        &owner,
                        &stored,
                        matches,
                        vec![set([1, 1, 1, 1], ttl)],
                        at,
                    );
                }
            }
            assert_agrees(&store, &format!("step {step}"));
        }
    }

    /// A read of an empty store takes no lock: at the start, and after a flush emptied it.
    #[test]
    fn an_empty_store_is_read_without_its_lock() {
        let store = Scoped::default();
        let now = Instant::now();
        assert!(get(&store, ask("93.184.216.34", None), now).is_none());
        assert_eq!(store.locks(), 0);
        put(&store, "93.184.216.0/24", Match::Inside, [1, 1, 1, 1], now);
        assert!(get(&store, ask("93.184.216.34", None), now).is_some());
        assert_eq!(store.flush(&Flush::All), 1);
        let locked = store.locks();
        assert!(get(&store, ask("93.184.216.34", None), now).is_none());
        assert_eq!(
            store.locks(),
            locked,
            "a read of an empty store took the lock"
        );
    }

    /// An insert, a flush and a read on three threads at once, round after round, leave the count
    /// beside the lock equal to the entries of the map at the end of each round. A count written
    /// after the unlock lets an older flush write 0 over a newer insert, and a round can then end
    /// with an entry that the count hides. This test meets that race only by chance. The check in
    /// `publish` that the lock is held is what catches such a write each time.
    #[test]
    fn the_count_agrees_after_each_round_of_writers_and_a_reader() {
        const ROUNDS: u32 = 3_000;
        let (done, finished) = std::sync::mpsc::channel();
        let rounds = std::thread::spawn(move || {
            let store = std::sync::Arc::new(Scoped::default());
            let edge = std::sync::Arc::new(std::sync::Barrier::new(4));
            let workers: Vec<_> = (0..3u32)
                .map(|worker| {
                    let (store, edge) = (store.clone(), edge.clone());
                    std::thread::spawn(move || {
                        let now = Instant::now();
                        for round in 0..ROUNDS {
                            let owner = name(&format!("t{}.example.com", round % 4));
                            edge.wait();
                            match worker {
                                0 => store.insert(
                                    &owner,
                                    RecordType::A,
                                    Class::IN,
                                    Generation::INITIAL,
                                    net("93.1.0.0/16"),
                                    Match::Inside,
                                    vec![set([1, 1, 1, 1], 300)],
                                    Validation::Unchecked,
                                    now,
                                ),
                                1 if round % 2 == 0 => {
                                    store.flush(&Flush::Name(owner));
                                }
                                1 => {
                                    store.flush(&Flush::All);
                                }
                                _ => {
                                    let _ = store.get(
                                        &owner,
                                        RecordType::A,
                                        Class::IN,
                                        Generation::INITIAL,
                                        ask("93.1.2.3", None),
                                        None,
                                        now,
                                    );
                                }
                            }
                            edge.wait();
                        }
                    })
                })
                .collect();
            for round in 0..ROUNDS {
                edge.wait();
                edge.wait();
                assert_agrees(&store, &format!("round {round}"));
            }
            for worker in workers {
                worker.join().unwrap();
            }
            done.send(()).unwrap();
        });
        // A bound on the wait, so a thread that never reaches the barrier fails the test rather
        // than holds it. A failed check ends the thread of the rounds, and the wait ends at once.
        let ended = finished.recv_timeout(std::time::Duration::from_secs(120));
        if ended.is_err() && rounds.is_finished() {
            rounds.join().unwrap();
        }
        ended.expect("every round ends, each with the counts in agreement");
    }

    /// A reader that a writer hands off to through a channel, after the writer emptied the store
    /// and inserted again, finds the entry each time.
    #[test]
    fn a_read_after_a_handoff_from_the_writer_finds_the_entry() {
        let store = std::sync::Arc::new(Scoped::default());
        let (written, to_read) = std::sync::mpsc::channel::<Instant>();
        let (read, to_write) = std::sync::mpsc::channel::<()>();
        let reading = store.clone();
        let reader = std::thread::spawn(move || {
            for round in 0..500 {
                let now = to_read
                    .recv_timeout(std::time::Duration::from_secs(60))
                    .expect("the writer hands off");
                assert!(
                    get(&reading, ask("93.184.216.34", None), now).is_some(),
                    "round {round}"
                );
                read.send(()).unwrap();
            }
        });
        for _ in 0..500 {
            let now = Instant::now();
            store.flush(&Flush::All);
            put(&store, "93.184.216.0/24", Match::Inside, [1, 1, 1, 1], now);
            written.send(now).unwrap();
            to_write
                .recv_timeout(std::time::Duration::from_secs(60))
                .expect("the reader answers");
        }
        reader.join().unwrap();
    }

    /// The first lock after a panic that held the lock counts again from the map. Until then a
    /// count of 0 beside the lock hides the entry, which is the loss that the count accepts.
    #[test]
    fn a_poisoned_store_counts_again_at_its_next_lock() {
        let store = std::sync::Arc::new(Scoped::default());
        let now = Instant::now();
        put(&store, "93.184.216.0/24", Match::Inside, [1, 1, 1, 1], now);
        let spoiling = store.clone();
        let panicked = std::thread::spawn(move || {
            let mut held = spoiling.held.lock().unwrap();
            held.count = 7;
            held.bytes = 0;
            spoiling.count.store(0, Ordering::Relaxed);
            panic!("a panic that holds the lock of the store");
        })
        .join();
        assert!(panicked.is_err());
        assert!(store.held.is_poisoned());
        assert!(
            get(&store, ask("93.184.216.34", None), now).is_none(),
            "hidden"
        );
        assert_eq!(store.flush(&Flush::Name(name("other.example.com"))), 0);
        assert!(!store.held.is_poisoned());
        assert_agrees(&store, "after the panic");
        assert!(get(&store, ask("93.184.216.34", None), now).is_some());
    }
}
