#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::delegation::{Known, Source};
use dns_proto::{Class, RData, Record, Ttl};
use std::net::Ipv4Addr;
use std::time::Duration;
use tadoru_core::RecordSet;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name this test wrote")
}

/// An NS set for `apex` naming `servers`, from `source`, that dies `life` after `now`.
fn servers(
    apex: &str,
    names: &[&str],
    source: Source,
    now: Instant,
    life: Duration,
) -> Known<RecordSet> {
    let ttl = Ttl::new(300).unwrap();
    let records = names
        .iter()
        .map(|server| Record::new(name(apex), Class::IN, ttl, RData::Ns(name(server))))
        .collect();
    Known::new(RecordSet::new(records).unwrap(), now + life, source)
}

/// `count` addresses for `server`, from `source`, that die `life` after `now`.
fn addresses(
    server: &str,
    count: u8,
    source: Source,
    now: Instant,
    life: Duration,
) -> Known<RecordSet> {
    let ttl = Ttl::new(300).unwrap();
    let records = (0..count)
        .map(|last| {
            let address = RData::A(Ipv4Addr::new(192, 0, 2, last));
            Record::new(name(server), Class::IN, ttl, address)
        })
        .collect();
    Known::new(RecordSet::new(records).unwrap(), now + life, source)
}

const HOUR: Duration = Duration::from_secs(3600);

/// A delegation of `apex` to one server inside it, with its glue, alive for an hour.
fn inside(apex: &str, now: Instant) -> Delegation {
    // The root has no parent to refer to it, so its NS set is the one it gave about itself,
    // which is what priming stores.
    let (server, source) = match apex {
        "." => ("ns1".to_string(), Source::Zone),
        _ => (format!("ns1.{apex}"), Source::Parent),
    };
    Delegation::new(
        name(apex),
        servers(apex, &[&server], source, now, HOUR),
        vec![addresses(&server, 1, Source::Additional, now, HOUR)],
    )
    .expect("one delegation")
}

/// Store a delegation as the zone its rank says sent it: the parent for a referral, and the
/// zone itself otherwise.
fn put(store: &Delegations, delegation: Delegation, now: Instant) -> bool {
    let told_by = match delegation.servers().source() {
        Source::Parent => delegation.apex().parent().map(Name::into_owned),
        _ => Some(delegation.apex().clone()),
    }
    .expect("the root is never a referral");
    store.insert(delegation, &told_by, now)
}

/// What one entry accounts for, less its slot in the tables.
fn cost(delegation: &Delegation) -> usize {
    delegation.heap_size() + delegation.apex().wire_len()
}

fn store() -> Delegations {
    Delegations::with_shards(1, Delegations::DEFAULT_BYTES)
}

fn apex_of(found: Option<Delegation>) -> Option<String> {
    found.map(|delegation| delegation.apex().to_string())
}

// Finding the closest zone.

#[test]
fn the_deepest_known_zone_answers() {
    let now = Instant::now();
    let store = store();
    for apex in [".", "com", "example.com"] {
        assert!(put(&store, inside(apex, now), now), "{apex}");
    }

    let found = store.closest(&name("www.example.com"), RecordType::A, now);

    assert_eq!(apex_of(found).as_deref(), Some("example.com."));
}

#[test]
fn a_name_below_an_unknown_zone_gets_its_closest_ancestor() {
    let now = Instant::now();
    let store = store();
    put(&store, inside(".", now), now);
    put(&store, inside("com", now), now);

    let found = store.closest(&name("www.example.com"), RecordType::A, now);

    assert_eq!(apex_of(found).as_deref(), Some("com."));
}

#[test]
fn an_empty_store_knows_no_zone() {
    let store = store();

    assert_eq!(
        store.closest(&name("example.com"), RecordType::A, Instant::now()),
        None
    );
    assert!(store.is_empty());
}

/// A DS record lives in the parent zone (RFC 4035 section 3.1.4.1), so the question goes to the
/// servers of `com` even where the servers of `example.com` are known.
#[test]
fn a_ds_question_starts_at_the_parent() {
    let now = Instant::now();
    let store = store();
    put(&store, inside("com", now), now);
    put(&store, inside("example.com", now), now);

    let ds = store.closest(&name("example.com"), RecordType::DS, now);
    let a = store.closest(&name("example.com"), RecordType::A, now);

    assert_eq!(apex_of(ds).as_deref(), Some("com."));
    assert_eq!(apex_of(a).as_deref(), Some("example.com."));
}

#[test]
fn a_ds_question_for_the_root_starts_at_the_root() {
    let now = Instant::now();
    let store = store();
    put(&store, inside(".", now), now);

    let found = store.closest(&Name::root(), RecordType::DS, now);

    assert_eq!(apex_of(found).as_deref(), Some("."));
}

// What a usable delegation is.

#[test]
fn a_dead_ns_set_sends_the_walk_to_the_parent() {
    let now = Instant::now();
    let store = store();
    put(&store, inside("com", now), now);
    put(&store, inside("example.com", now), now);

    let found = store.closest(&name("www.example.com"), RecordType::A, now + 2 * HOUR);

    assert_eq!(found, None, "every delegation here died after an hour");

    let mut long = inside("com", now);
    long.absorb(
        Delegation::new(
            name("com"),
            servers("com", &["ns1.com"], Source::Parent, now, 3 * HOUR),
            vec![addresses("ns1.com", 1, Source::Additional, now, 3 * HOUR)],
        )
        .unwrap(),
        now,
    );
    put(&store, long, now);
    let found = store.closest(&name("www.example.com"), RecordType::A, now + 2 * HOUR);
    assert_eq!(apex_of(found).as_deref(), Some("com."));
}

#[test]
fn a_dead_address_set_is_left_out() {
    let now = Instant::now();
    let store = store();
    let delegation = Delegation::new(
        name("example.com"),
        servers(
            "example.com",
            &["ns1.example.com", "ns2.example.com"],
            Source::Parent,
            now,
            3 * HOUR,
        ),
        vec![
            addresses("ns1.example.com", 1, Source::Additional, now, HOUR),
            addresses("ns2.example.com", 1, Source::Additional, now, 3 * HOUR),
        ],
    )
    .unwrap();
    put(&store, delegation, now);

    let found = store
        .closest(&name("example.com"), RecordType::A, now + 2 * HOUR)
        .expect("the second address is alive");

    let left: Vec<String> = found
        .addresses()
        .iter()
        .map(|known| known.value().name().to_string())
        .collect();
    assert_eq!(left, ["ns2.example.com."]);
}

/// A server inside the zone can only get its address from the zone, and reaching the zone
/// needs an address. So a delegation whose every such address died is passed over for the
/// parent, which answers with a fresh referral.
#[test]
fn a_zone_whose_every_address_died_is_passed_over() {
    let now = Instant::now();
    let store = store();
    put(&store, inside("com", now), now);
    let delegation = Delegation::new(
        name("example.com"),
        servers(
            "example.com",
            &["ns1.example.com"],
            Source::Parent,
            now,
            3 * HOUR,
        ),
        vec![addresses(
            "ns1.example.com",
            1,
            Source::Additional,
            now,
            HOUR,
        )],
    )
    .unwrap();
    put(&store, delegation, now);
    let mut com = inside("com", now);
    com.absorb(
        Delegation::new(
            name("com"),
            servers("com", &["ns1.com"], Source::Parent, now, 3 * HOUR),
            vec![addresses("ns1.com", 1, Source::Additional, now, 3 * HOUR)],
        )
        .unwrap(),
        now,
    );
    put(&store, com, now);

    let found = store.closest(&name("www.example.com"), RecordType::A, now + 2 * HOUR);

    assert_eq!(apex_of(found).as_deref(), Some("com."));
}

/// A server named outside the zone is resolved by name, so a delegation naming one is usable
/// with no address at all.
#[test]
fn a_zone_with_a_server_outside_it_is_used_without_an_address() {
    let now = Instant::now();
    let store = store();
    let delegation = Delegation::new(
        name("example.com"),
        servers(
            "example.com",
            &["ns.provider.test"],
            Source::Parent,
            now,
            HOUR,
        ),
        Vec::new(),
    )
    .unwrap();
    put(&store, delegation, now);

    let found = store.closest(&name("www.example.com"), RecordType::A, now);

    assert_eq!(apex_of(found).as_deref(), Some("example.com."));
}

// The ranks.

/// A referral from the parent cannot overwrite the NS set the zone gave about itself, and glue
/// cannot overwrite an address a zone answered with (RFC 2181 section 5.4.1).
#[test]
fn a_lower_rank_never_replaces_a_higher_one() {
    let now = Instant::now();
    let store = store();
    let own = Delegation::new(
        name("example.com"),
        servers("example.com", &["ns1.example.com"], Source::Zone, now, HOUR),
        vec![addresses("ns1.example.com", 1, Source::Answer, now, HOUR)],
    )
    .unwrap();
    put(&store, own, now);
    let referral = Delegation::new(
        name("example.com"),
        servers(
            "example.com",
            &["ns1.example.com", "ns.attacker.test"],
            Source::Parent,
            now,
            HOUR,
        ),
        vec![addresses(
            "ns1.example.com",
            3,
            Source::Additional,
            now,
            HOUR,
        )],
    )
    .unwrap();
    put(&store, referral, now);

    let found = store
        .closest(&name("example.com"), RecordType::A, now)
        .unwrap();

    assert_eq!(found.servers().source(), Source::Zone);
    assert_eq!(found.server_names().count(), 1);
    assert_eq!(found.addresses()[0].source(), Source::Answer);
    assert_eq!(found.addresses()[0].value().count(), 1);
}

/// A set of the same rank is the newer copy of the same thing, and it replaces the old one.
#[test]
fn the_same_rank_replaces_what_is_held() {
    let now = Instant::now();
    let store = store();
    put(&store, inside("example.com", now), now);
    let newer = Delegation::new(
        name("example.com"),
        servers(
            "example.com",
            &["ns2.example.com"],
            Source::Parent,
            now,
            HOUR,
        ),
        vec![addresses(
            "ns2.example.com",
            1,
            Source::Additional,
            now,
            HOUR,
        )],
    )
    .unwrap();
    put(&store, newer, now);

    let found = store
        .closest(&name("example.com"), RecordType::A, now)
        .unwrap();

    let names: Vec<String> = found.server_names().map(ToString::to_string).collect();
    assert_eq!(names, ["ns2.example.com."]);
    assert_eq!(
        found.addresses().len(),
        1,
        "the address of a server the new set no longer names stayed"
    );
}

/// A dead set of a high rank is still dead, so a referral replaces it.
#[test]
fn a_dead_higher_rank_is_replaced() {
    let now = Instant::now();
    let store = store();
    let own = Delegation::new(
        name("example.com"),
        servers("example.com", &["ns1.example.com"], Source::Zone, now, HOUR),
        vec![addresses("ns1.example.com", 1, Source::Answer, now, HOUR)],
    )
    .unwrap();
    put(&store, own, now);
    let later = now + 2 * HOUR;
    put(&store, inside("example.com", later), later);

    let found = store
        .closest(&name("example.com"), RecordType::A, later)
        .unwrap();

    assert_eq!(found.servers().source(), Source::Parent);
}

// The bounds.

/// A referral naming two hundred servers is refused whole rather than cut, because which to
/// keep would be the order the sender chose.
#[test]
fn a_delegation_naming_too_many_servers_is_refused() {
    let now = Instant::now();
    let store = store();
    let many: Vec<String> = (0..200).map(|n| format!("ns{n}.provider.test")).collect();
    let names: Vec<&str> = many.iter().map(String::as_str).collect();
    let delegation = Delegation::new(
        name("example.com"),
        servers("example.com", &names, Source::Parent, now, HOUR),
        Vec::new(),
    )
    .unwrap();

    assert!(!put(&store, delegation, now));
    assert!(store.is_empty());
}

#[test]
fn a_server_carrying_too_many_addresses_is_refused() {
    let now = Instant::now();
    let store = store();
    let delegation = Delegation::new(
        name("example.com"),
        servers(
            "example.com",
            &["ns1.example.com"],
            Source::Parent,
            now,
            HOUR,
        ),
        vec![addresses(
            "ns1.example.com",
            17,
            Source::Additional,
            now,
            HOUR,
        )],
    )
    .unwrap();

    assert!(!put(&store, delegation, now));
}

/// The counts are tested after the merge as well. Two referrals inside them can merge into one
/// past them.
#[test]
fn a_merge_past_the_counts_is_refused() {
    let now = Instant::now();
    let store = store();
    let first = Delegation::new(
        name("example.com"),
        servers("example.com", &["ns1.example.com"], Source::Zone, now, HOUR),
        vec![addresses("ns1.example.com", 10, Source::Answer, now, HOUR)],
    )
    .unwrap();
    assert!(put(&store, first, now));
    // An AAAA set beside the A set, of the same rank as the first delegation's NS set.
    let ttl = Ttl::new(300).unwrap();
    let v6: Vec<Record<'static>> = (0..10u16)
        .map(|last| {
            let address = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last);
            Record::new(
                name("ns1.example.com"),
                Class::IN,
                ttl,
                RData::Aaaa(address),
            )
        })
        .collect();
    let six = Known::new(RecordSet::new(v6).unwrap(), now + HOUR, Source::Additional);
    let second = Delegation::new(
        name("example.com"),
        servers("example.com", &["ns1.example.com"], Source::Zone, now, HOUR),
        vec![six],
    )
    .unwrap();

    assert!(
        !put(&store, second, now),
        "20 addresses for one server were stored"
    );
    let found = store
        .closest(&name("example.com"), RecordType::A, now)
        .unwrap();
    assert_eq!(found.addresses_of(&name("ns1.example.com")), 10);
}

/// The largest delegation the counts allow fits the share of the smallest shard, so the byte
/// bound never refuses a delegation the counts accept.
#[test]
fn the_largest_delegation_fits_the_smallest_shard() {
    let now = Instant::now();
    // Names of 255 octets, the longest the DNS holds, so each server costs the most. They sit
    // inside the apex, because every address in a delegation does.
    let label = "a".repeat(63);
    let long = |n: usize| {
        format!(
            "{n:02}{}.{label}.{label}.{}.test",
            &label[2..],
            &label[..56]
        )
    };
    let names: Vec<String> = (0..Delegations::MAX_SERVERS).map(long).collect();
    assert!(names.iter().all(|server| name(server).wire_len() == 255));
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let ttl = Ttl::new(300).unwrap();
    let mut sets = Vec::new();
    for server in &names {
        let v4 = (0..8u8)
            .map(|last| {
                let address = RData::A(Ipv4Addr::new(192, 0, 2, last));
                Record::new(name(server), Class::IN, ttl, address)
            })
            .collect();
        let v6 = (0..8u16)
            .map(|last| {
                let address = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last);
                Record::new(name(server), Class::IN, ttl, RData::Aaaa(address))
            })
            .collect();
        for set in [v4, v6] {
            sets.push(Known::new(
                RecordSet::new(set).unwrap(),
                now + HOUR,
                Source::Additional,
            ));
        }
    }
    let largest = Delegation::new(
        name("test"),
        servers("test", &refs, Source::Parent, now, HOUR),
        sets,
    )
    .unwrap();

    assert!(within_counts(&largest));
    assert!(
        cost(&largest) <= Delegations::MIN_SHARD_BYTES / LARGEST_SHARE,
        "the largest delegation costs {} bytes",
        cost(&largest)
    );
    let store = Delegations::with_shards(1, 0);
    assert!(put(&store, largest, now), "the smallest shard refused it");
}

/// Evidence too large for its share of a shard is left out, and the delegation is still stored,
/// so the walk keeps its servers and the chase asks for the DS set.
#[test]
fn evidence_too_large_is_left_out_rather_than_the_delegation() {
    let now = Instant::now();
    let store = Delegations::with_shards(1, 0);
    let huge: Vec<RecordSet> = (0u8..10)
        .map(|n| {
            let bitmap = dns_proto::TypeBitmap::from_types(
                &(0..=255u16)
                    .map(|w| RecordType::new(w * 256 + 255))
                    .collect::<Vec<_>>(),
            );
            let nsec3 = dns_proto::Nsec3::new(
                dns_proto::Nsec3Hash::SHA1,
                0,
                0,
                vec![],
                vec![n; 20],
                bitmap,
            )
            .unwrap();
            RecordSet::new(vec![Record::new(
                name(&format!("h{n}.test")),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Nsec3(nsec3),
            )])
            .unwrap()
        })
        .collect();
    let evidence = tadoru_core::Evidence::new(huge, vec![]).unwrap();
    assert!(
        evidence.heap_size() > Delegations::MIN_SHARD_BYTES / LARGEST_SHARE,
        "the test needs evidence past a share"
    );
    let signer = crate::delegation::Signer::Unsigned {
        evidence: Known::new(evidence, now + HOUR, Source::Parent),
    };
    let delegation = inside("example.test", now).with_signer(signer).unwrap();
    assert!(put(&store, delegation, now), "the servers are stored");
    let held = store
        .closest(&name("www.example.test"), RecordType::A, now)
        .unwrap();
    assert_eq!(held.signer(), &crate::delegation::Signer::Unknown);
}

/// A namespace built to fill the store does not take it past its budget.
#[test]
fn the_byte_budget_holds_under_a_flood() {
    let now = Instant::now();
    let store = Delegations::with_shards(2, 0);
    for n in 0..20_000 {
        put(&store, inside(&format!("z{n}.attacker.test"), now), now);
    }

    assert!(store.accounted_bytes() <= 2 * Delegations::MIN_SHARD_BYTES);
    assert!(store.len() > 100, "the store held almost nothing");
    assert!(
        store.len() < 20_000,
        "nothing was evicted, so the test proves nothing"
    );
}

/// A flood of deep zones does not take the top of the tree. Each walk that starts above the
/// flood uses the root and `com`, and a depth-blind recency rule would still hand them to it.
#[test]
fn the_top_of_the_tree_survives_a_flood_of_deep_zones() {
    let now = Instant::now();
    let store = Delegations::with_shards(1, 0);
    put(&store, inside(".", now), now);
    put(&store, inside("com", now), now);
    for n in 0..20_000u64 {
        let at = now + Duration::from_millis(n);
        put(&store, inside(&format!("z{n}.attacker.test"), at), at);
    }

    let found = store.closest(&name("www.example.com"), RecordType::A, now);

    assert_eq!(apex_of(found).as_deref(), Some("com."));
    let root = store.closest(&name("example.org"), RecordType::A, now);
    assert_eq!(apex_of(root).as_deref(), Some("."));
}

/// The map and the sample list stay in step through removals, which is where a list naming
/// entries the map no longer holds would grow.
#[test]
fn the_sample_list_and_the_map_stay_in_step() {
    let now = Instant::now();
    let store = Delegations::with_shards(1, 0);
    for n in 0..5_000 {
        put(&store, inside(&format!("z{n}.attacker.test"), now), now);
    }

    let shard = lock_read(&store.shards[0]);
    assert_eq!(shard.sample.len(), shard.zones.len());
    for (index, key) in shard.sample.iter().enumerate() {
        assert_eq!(shard.zones[key].slot, index, "{key}");
    }
    let total: usize = shard.zones.values().map(|held| held.bytes).sum();
    assert_eq!(total, shard.bytes, "the accounting drifted");
}

/// A referral is the parent speaking, so a server can refer only to a zone below its own. A
/// zone's own NS set comes from that zone. A caller that passes one zone's reply as another's is
/// refused at this boundary as well as in the reader. Found by review.
#[test]
fn a_set_is_refused_from_a_zone_without_the_authority_it_claims() {
    let now = Instant::now();
    let store = store();

    let sideways = inside("example.com", now);
    assert!(
        !store.insert(sideways, &name("bank.test"), now),
        "a referral from a sibling"
    );

    let upward = inside("example.com", now);
    assert!(
        !store.insert(upward, &name("www.example.com"), now),
        "a referral from below the apex"
    );

    let own = Delegation::new(
        name("example.com"),
        servers("example.com", &["ns1.example.com"], Source::Zone, now, HOUR),
        Vec::new(),
    )
    .unwrap();
    assert!(
        !store.insert(own, &name("com"), now),
        "the parent claimed the zone's own rank"
    );

    assert!(store.is_empty());
}

/// Glue is at or below the apex. An address from the additional section for a server outside
/// the zone is another zone's data, whoever passes it in.
#[test]
fn glue_outside_the_apex_is_refused() {
    let now = Instant::now();
    let store = store();
    let delegation = Delegation::new(
        name("example.com"),
        servers(
            "example.com",
            &["ns.provider.test"],
            Source::Parent,
            now,
            HOUR,
        ),
        vec![addresses(
            "ns.provider.test",
            1,
            Source::Additional,
            now,
            HOUR,
        )],
    )
    .unwrap();

    assert!(!put(&store, delegation, now));
}

/// Sibling glue from the parent is kept: `ns.provider.com` is outside `example.com` and inside
/// `com`, which sent the referral.
#[test]
fn sibling_glue_from_the_parent_is_kept() {
    let now = Instant::now();
    let store = store();
    let delegation = Delegation::new(
        name("example.com"),
        servers(
            "example.com",
            &["ns.provider.com"],
            Source::Parent,
            now,
            HOUR,
        ),
        vec![addresses(
            "ns.provider.com",
            1,
            Source::Additional,
            now,
            HOUR,
        )],
    )
    .unwrap();

    assert!(put(&store, delegation, now));
}

/// A flood at depth two ties with `example.com` on depth, so depth alone hands it over. The
/// count of uses keeps it: the walk used it, and each zone of the flood was used by nobody.
/// Found by review.
#[test]
fn a_zone_in_use_survives_a_flood_at_its_own_depth() {
    let now = Instant::now();
    let store = Delegations::with_shards(1, 0);
    put(&store, inside("example.com", now), now);
    for _ in 0..3 {
        store.closest(&name("www.example.com"), RecordType::A, now);
    }
    for n in 0..20_000u64 {
        let at = now + Duration::from_millis(n);
        put(&store, inside(&format!("z{n}.test"), at), at);
    }

    let found = store.closest(&name("www.example.com"), RecordType::A, now);

    assert_eq!(apex_of(found).as_deref(), Some("example.com."));
}

/// Every shard gets at least the smallest share, so a small budget over many shards used to
/// spend a multiple of itself. The shard count now falls to what the budget can give. Found by
/// review.
#[test]
fn a_small_budget_is_not_multiplied_by_the_shard_count() {
    let store = Delegations::with_shards(32, Delegations::DEFAULT_BYTES);
    assert_eq!(store.shards.len(), 16);

    let tiny = Delegations::with_shards(32, 1);
    assert_eq!(tiny.shards.len(), 1);
}

/// An address is at or below the apex, whatever its rank. An answer-ranked address for a server
/// outside the zone is data about another zone's name. Found by review.
#[test]
fn an_address_outside_the_apex_is_refused_whatever_its_rank() {
    let now = Instant::now();
    let store = store();
    let planted = Delegation::new(
        name("example.com"),
        servers(
            "example.com",
            &["ns.provider.test"],
            Source::Zone,
            now,
            HOUR,
        ),
        vec![addresses("ns.provider.test", 1, Source::Answer, now, HOUR)],
    )
    .unwrap();

    assert!(!put(&store, planted, now));
}

/// A zone just stored is the one the walk is about to ask. It has no uses yet, which makes it
/// the first choice of a full shard, so the insert that stores it never evicts it. Found by
/// review.
#[test]
fn a_zone_survives_the_insert_that_stores_it() {
    let now = Instant::now();
    let store = Delegations::with_shards(1, 0);
    for n in 0..5_000 {
        put(&store, inside(&format!("z{n}.test"), now), now);
        // Each zone is used once, the way the walk uses what it learns, so a newcomer with no
        // uses is the least used zone in the shard.
        store.closest(&name(&format!("www.z{n}.test")), RecordType::A, now);
    }

    for n in 0..200 {
        let apex = format!("new{n}.test");
        assert!(put(&store, inside(&apex, now), now), "{apex}");
        let found = store.closest(&name(&apex), RecordType::A, now);
        assert_eq!(apex_of(found), Some(format!("{apex}.")));
    }
}

/// The uses a zone earned belong to the delegation that earned them. A dead delegation replaced
/// by a new one starts again, or a zone refreshed now and then holds a busy zone's place forever.
/// Found by review.
#[test]
fn a_dead_zone_replaced_starts_its_count_again() {
    let now = Instant::now();
    let store = store();
    put(&store, inside("example.com", now), now);
    for _ in 0..10 {
        store.closest(&name("example.com"), RecordType::A, now);
    }
    let uses = |store: &Delegations| {
        lock_read(&store.shards[0]).zones[&name("example.com")]
            .uses
            .load(Ordering::Relaxed)
    };
    assert_eq!(uses(&store), 10);

    let later = now + 2 * HOUR;
    put(&store, inside("example.com", later), later);

    assert_eq!(uses(&store), 0);
}

/// A shard that once held many zones and now holds few is over its budget in empty buckets.
/// Eviction gives them back rather than emptying the shard. Found by review.
#[test]
fn empty_buckets_are_given_back_rather_than_zones() {
    let now = Instant::now();
    let store = Delegations::with_shards(1, 0);
    for n in 0..1_000 {
        put(&store, inside(&format!("z{n}.test"), now), now);
    }
    {
        let mut shard = match store.shards[0].write() {
            Ok(shard) => shard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let keys: Vec<Arc<Name<'static>>> = shard.sample.iter().skip(2).cloned().collect();
        for key in &keys {
            shard.remove(key);
        }
        // A budget the two zones fit and the grown table does not.
        shard.budget = shard.bytes + 64 * size_of::<(Arc<Name<'static>>, Held)>();
    }

    put(&store, inside("fresh.test", now), now);

    assert_eq!(
        store.len(),
        3,
        "eviction emptied the shard to pay for empty buckets"
    );
}

/// A zone's own NS set usually arrives with no glue. The glue the store holds is what makes it
/// usable, so the test runs on the merge and the upgrade is stored. Found by review.
#[test]
fn a_zones_own_set_with_no_glue_upgrades_what_the_store_holds() {
    let now = Instant::now();
    let store = store();
    put(&store, inside("example.com", now), now);
    let own = Delegation::new(
        name("example.com"),
        servers("example.com", &["ns1.example.com"], Source::Zone, now, HOUR),
        Vec::new(),
    )
    .unwrap();

    assert!(put(&store, own, now));

    let held = store
        .closest(&name("www.example.com"), RecordType::A, now)
        .unwrap();
    assert_eq!(held.servers().source(), Source::Zone);
    assert_eq!(held.addresses().len(), 1, "the parent's glue stays");
}

/// A delegation that nobody can use once merged is not stored.
#[test]
fn a_delegation_nobody_can_use_is_not_stored() {
    let now = Instant::now();
    let store = store();
    let dead = Delegation::new(
        name("example.com"),
        servers(
            "example.com",
            &["ns1.example.com"],
            Source::Parent,
            now,
            Duration::ZERO,
        ),
        vec![addresses(
            "ns1.example.com",
            1,
            Source::Additional,
            now,
            Duration::ZERO,
        )],
    )
    .unwrap();

    assert!(!put(&store, dead, now));
    assert!(store.is_empty());
}

/// Each zone counts its own turns, so a hundred choices in one zone leave the explore turns of
/// another where they were. The zones the store does not hold share one
/// counter, so each still gets turns past zero.
#[test]
fn two_zones_do_not_share_their_turns() {
    let store = Delegations::default();
    let now = Instant::now();
    assert!(put(&store, inside("example.com", now), now));
    assert!(put(&store, inside("example.org", now), now));
    for turn in 0..100 {
        assert_eq!(store.turn(&name("example.com")), turn);
    }
    assert_eq!(store.turn(&name("example.org")), 0);
    assert_eq!(store.turn(&name("example.net")), 0);
    assert_eq!(store.turn(&name("example.net")), 1);
    assert_eq!(store.turn(&name("example.edu")), 2);
}

/// A failed zone stays failed until the moment given, and only the zone named.
#[test]
fn a_failed_zone_is_remembered_until_its_time() {
    let now = Instant::now();
    let store = store();
    put(&store, inside("example.com", now), now);
    put(&store, inside("example.net", now), now);

    let asked = inside("example.com", now).servers().value().clone();
    store.fail(&name("example.com"), &asked, now, Duration::from_secs(60));

    assert!(store.failing(&name("example.com"), now));
    assert!(!store.failing(&name("example.com"), now + Duration::from_secs(61)));
    assert!(!store.failing(&name("example.net"), now));
    store.fail(&name("example.org"), &asked, now, Duration::from_secs(60));
    assert!(!store.failing(&name("example.org"), now), "a zone not held");
}

/// Each repeat doubles the mark, up to five minutes, and a useful reply starts again from the
/// least (RFC 9520 section 3.2).
#[test]
fn a_failure_that_repeats_is_remembered_longer() {
    let now = Instant::now();
    let store = store();
    put(&store, inside("example.com", now), now);
    let asked = inside("example.com", now).servers().value().clone();
    let fail = || store.fail(&name("example.com"), &asked, now, Duration::from_secs(60));
    assert_eq!(fail(), Some(Duration::from_secs(60)));
    assert_eq!(fail(), Some(Duration::from_secs(120)));
    assert_eq!(fail(), Some(Duration::from_secs(240)));
    assert_eq!(fail(), Some(Delegations::MOST_FAILURE));
    for _ in 0..40 {
        assert_eq!(fail(), Some(Delegations::MOST_FAILURE));
    }
    store.answered(&name("example.com"));
    assert_eq!(fail(), Some(Duration::from_secs(60)));
    let least = Duration::from_secs(1);
    assert_eq!(
        store.fail(&name("example.org"), &asked, now, least),
        None,
        "a zone not held"
    );
    store.answered(&name("example.com"));
    assert_eq!(
        store.fail(&name("example.com"), &asked, now, HOUR),
        Some(Delegations::MOST_FAILURE),
        "never past five minutes, whatever the caller asks. Found by review."
    );
}

/// Two failures at once each count a repeat, and the shorter one stored last does not
/// shorten the mark. Found by review.
#[test]
fn a_later_failure_never_shortens_the_mark() {
    let now = Instant::now();
    let store = store();
    put(&store, inside("example.com", now), now);
    let asked = inside("example.com", now).servers().value().clone();
    store.fail(&name("example.com"), &asked, now, Duration::from_secs(60));
    store.fail(&name("example.com"), &asked, now, Duration::from_secs(60));
    store.answered(&name("example.com"));
    store.fail(&name("example.com"), &asked, now, Duration::from_secs(60));
    assert!(store.failing(&name("example.com"), now + Duration::from_secs(100)));
}

/// The same servers in another order are the same NS set, so the mark stays. Found by review.
#[test]
fn a_reordered_ns_set_keeps_the_mark() {
    let now = Instant::now();
    let store = store();
    let names = ["ns1.example.com", "ns2.example.com"];
    let both = |order: [&str; 2]| {
        Delegation::new(
            name("example.com"),
            servers("example.com", &order, Source::Parent, now, HOUR),
            vec![
                addresses(order[0], 1, Source::Additional, now, HOUR),
                addresses(order[1], 1, Source::Additional, now, HOUR),
            ],
        )
        .unwrap()
    };
    assert!(put(&store, both(names), now));
    let asked = both(names).servers().value().clone();
    store.fail(&name("example.com"), &asked, now, HOUR);
    assert!(put(&store, both([names[1], names[0]]), now));
    assert!(store.failing(&name("example.com"), now));
    let reversed = both([names[1], names[0]]).servers().value().clone();
    assert!(
        store
            .fail(&name("example.com"), &reversed, now, HOUR)
            .is_some()
    );
}

/// A failed zone whose delegation died is still found for a name inside it, so the walk does
/// not ask its parent (RFC 9520 section 3.3). A sibling and a zone above the closest are not.
#[test]
fn a_failed_zone_is_found_below_the_closest() {
    let now = Instant::now();
    let store = store();
    let short = Duration::from_secs(1);
    let child = Delegation::new(
        name("example.com"),
        servers(
            "example.com",
            &["ns1.example.com"],
            Source::Parent,
            now,
            short,
        ),
        vec![addresses(
            "ns1.example.com",
            1,
            Source::Additional,
            now,
            short,
        )],
    )
    .unwrap();
    assert!(put(&store, child, now));
    assert!(put(&store, inside("com", now), now));
    let asked = store
        .closest(&name("www.example.com"), RecordType::A, now)
        .unwrap()
        .servers()
        .value()
        .clone();
    store.fail(&name("example.com"), &asked, now, Duration::from_secs(60));

    let later = now + Duration::from_secs(2);
    let closest = store
        .closest(&name("www.example.com"), RecordType::A, later)
        .unwrap();
    assert_eq!(closest.apex(), &name("com"), "the child's delegation died");
    assert_eq!(
        store.failing_zone(&name("www.example.com"), &name("com"), later),
        Some(name("example.com"))
    );
    assert_eq!(
        store.failing_zone(&name("www.other.com"), &name("com"), later),
        None
    );
    assert_eq!(
        store.failing_zone(&name("www.example.com"), &name("www.example.com"), later),
        None,
        "a failure above the closest zone is not read"
    );
}

/// The mark belongs to the servers that failed. A walk that asked an older NS set does not
/// mark a newer one, and a new set clears the mark. Found by review.
#[test]
fn a_failure_belongs_to_the_servers_that_failed() {
    let now = Instant::now();
    let store = store();
    put(&store, inside("example.com", now), now);
    let old = inside("example.com", now).servers().value().clone();
    let other = Delegation::new(
        name("example.com"),
        servers(
            "example.com",
            &["ns2.example.com"],
            Source::Parent,
            now,
            HOUR,
        ),
        vec![addresses(
            "ns2.example.com",
            1,
            Source::Additional,
            now,
            HOUR,
        )],
    )
    .unwrap();
    let newer = other.servers().value().clone();

    store.fail(&name("example.com"), &newer, now, HOUR);
    assert!(
        !store.failing(&name("example.com"), now),
        "another set was asked"
    );

    store.fail(&name("example.com"), &old, now, HOUR);
    assert!(store.failing(&name("example.com"), now));
    put(&store, other, now);
    assert!(
        !store.failing(&name("example.com"), now),
        "new servers, no mark"
    );
}

/// A looked-up address is kept for a server the NS set names, where the zone that answered
/// holds that name. The zone the server serves cannot plant one.
#[test]
fn a_looked_up_address_is_kept_only_with_its_proof() {
    let now = Instant::now();
    let store = store();
    let outside = Delegation::new(
        name("example.com"),
        servers(
            "example.com",
            &["ns.provider.net"],
            Source::Parent,
            now,
            HOUR,
        ),
        Vec::new(),
    )
    .unwrap();
    assert!(put(&store, outside, now));
    let found = || addresses("ns.provider.net", 1, Source::Answer, now, HOUR);

    assert!(
        !store.keep_address(&name("example.com"), found(), &name("example.com"), now),
        "the zone the server serves is not the zone that holds its name"
    );
    let glue = addresses("ns.provider.net", 1, Source::Additional, now, HOUR);
    assert!(
        !store.keep_address(&name("example.com"), glue, &name("provider.net"), now),
        "only an answer"
    );
    let unnamed = addresses("ns.other.net", 1, Source::Answer, now, HOUR);
    assert!(
        !store.keep_address(&name("example.com"), unnamed, &name("other.net"), now),
        "a server the NS set does not name"
    );

    assert!(store.keep_address(&name("example.com"), found(), &name("provider.net"), now));
    let held = store
        .closest(&name("www.example.com"), RecordType::A, now)
        .unwrap();
    assert_eq!(held.addresses_of(&name("ns.provider.net")), 1);
}

// Flushing and browsing.

fn spread() -> Delegations {
    Delegations::with_shards(8, Delegations::DEFAULT_BYTES)
}

fn held(store: &Delegations, apex: &str) -> bool {
    store.is_cut(&name(apex))
}

/// A name takes its own cut and the closest cut above it, and the root's cut stays.
#[test]
fn a_flush_takes_the_cut_and_the_closest_cut_above() {
    let now = Instant::now();
    let store = spread();
    for apex in [".", "com", "example.com", "www.example.com", "other.com"] {
        assert!(put(&store, inside(apex, now), now), "{apex}");
    }
    assert_eq!(store.flush(&Flush::Name(name("www.example.com"))), 2);
    assert!(!held(&store, "www.example.com") && !held(&store, "example.com"));
    assert!(held(&store, "com") && held(&store, "other.com") && held(&store, "."));

    // With only the root's cut above, the root's cut stays.
    let store = spread();
    for apex in [".", "example"] {
        assert!(put(&store, inside(apex, now), now), "{apex}");
    }
    assert_eq!(store.flush(&Flush::Name(name("www.example"))), 1);
    assert!(held(&store, "."));
    assert_eq!(store.flush(&Flush::Name(name("www.example"))), 0);
    assert!(held(&store, "."));
}

/// `Below` takes the tree and the closest cut above, and `All` takes the root's cut too.
#[test]
fn below_takes_the_tree_and_all_takes_the_root() {
    let now = Instant::now();
    let store = spread();
    for apex in [
        ".",
        "com",
        "example.com",
        "a.example.com",
        "b.a.example.com",
        "net",
    ] {
        assert!(put(&store, inside(apex, now), now), "{apex}");
    }
    assert_eq!(store.flush(&Flush::Below(name("a.example.com"))), 3);
    assert!(held(&store, "com") && held(&store, "net") && held(&store, "."));
    assert_eq!(store.flush(&Flush::All), 3);
    assert!(store.is_empty());
    assert_eq!(store.accounted_bytes(), spread().accounted_bytes());
    // A flush of the root itself takes the root's cut.
    assert!(put(&store, inside(".", now), now));
    assert_eq!(store.flush(&Flush::Name(Name::root())), 1);
}

/// A browse shows the cut at the name with its servers and their addresses, counts the cuts
/// below it per label, and does not make a zone look used.
#[test]
fn a_browse_shows_the_cut_and_counts_the_cuts_below() {
    let now = Instant::now();
    let store = spread();
    for apex in [
        "com",
        "example.com",
        "a.example.com",
        "b.a.example.com",
        "c.example.com",
    ] {
        assert!(put(&store, inside(apex, now), now), "{apex}");
    }
    let marks = |apex: &str| {
        let apex = name(apex);
        let shard = store.read(&apex);
        let held = shard.zones.get(&apex).expect("a held zone");
        (
            held.used.load(Ordering::Relaxed),
            held.uses.load(Ordering::Relaxed),
        )
    };
    let before = marks("example.com");
    let mut below = BelowNames::new();
    let later = now + Duration::from_secs(100);
    let (cut, totals) = store.survey(&name("example.com"), later, Some(&mut below));
    assert_eq!(
        marks("example.com"),
        before,
        "a browse made the zone look used"
    );
    let cut = cut.expect("the cut at example.com");
    assert_eq!(cut.ttl.seconds(), 3500);
    assert!(!cut.failing);
    assert_eq!(cut.servers.len(), 1);
    assert_eq!(cut.servers[0].name, name("ns1.example.com"));
    assert_eq!(cut.servers[0].addresses, [IpAddr::from([192, 0, 2, 0])]);
    let label = |text: &[u8]| tadoru_core::cached::Label::new(text).unwrap();
    assert_eq!(below.names_under(&label(b"a")), 2);
    assert_eq!(below.names_under(&label(b"c")), 1);
    assert_eq!(totals.cuts, 5);
    let (none, _) = store.survey(&name("www.example.com"), now, None);
    assert!(none.is_none());
}

/// The store merges a referral of the local copy of the root into the cut it holds with the tag of
/// the copy on its DS evidence, keeps the tag where a later merge says nothing of signing, and
/// drops it where newer evidence from a root server replaces it. Break: rebuild the evidence that
/// the merge keeps without its tag.
#[test]
fn the_store_keeps_the_tag_of_the_copy_on_the_evidence_it_keeps() {
    use crate::delegation::Signer;
    use crate::local_root::CopyGeneration;
    let now = Instant::now();
    let store = Delegations::single(Delegations::DEFAULT_BYTES);
    let generation = CopyGeneration::new(2);
    let denial = |at: Instant| Signer::Unsigned {
        evidence: Known::new(tadoru_core::Evidence::default(), at + HOUR, Source::Parent),
    };
    let held = || {
        store
            .closest(&name("www.example"), RecordType::A, now)
            .unwrap()
    };
    assert!(put(&store, inside("example", now), now));
    let of_copy = inside("example", now).with_signer(denial(now)).unwrap();
    assert!(put(&store, of_copy.with_copy(generation), now));
    assert_eq!(held().signer().copy(), Some(generation));
    assert_eq!(held().servers().copy(), Some(generation));

    let later = now + Duration::from_secs(1);
    assert!(put(&store, inside("example", later), now));
    assert_eq!(held().signer().copy(), Some(generation), "Unknown keeps it");
    assert_eq!(held().servers().copy(), None);

    let from_server = inside("example", later).with_signer(denial(later)).unwrap();
    assert!(put(&store, from_server, now));
    assert_eq!(held().signer(), &denial(later));
}

/// A withdraw of the local copy of the root drops the DS evidence that the copy of its generation
/// gave, and gives its bytes back. The servers of the cut stay, and so does the evidence of
/// another copy and of a server. Breaks: keep the evidence of the withdrawn copy. Drop the
/// evidence of another generation. Keep the bytes of the evidence.
#[test]
fn a_withdraw_drops_the_ds_evidence_of_its_copy_and_keeps_the_servers() {
    use crate::delegation::Signer;
    use crate::local_root::CopyGeneration;
    let now = Instant::now();
    let store = Delegations::single(Delegations::DEFAULT_BYTES);
    let (withdrawn, other) = (CopyGeneration::new(3), CopyGeneration::new(4));
    let signed = |apex: &str| {
        let ds = dns_proto::Ds::new(
            1,
            dns_proto::Algorithm::ED25519,
            dns_proto::DigestType::SHA256,
            vec![7; 32],
        );
        let record = Record::new(name(apex), Class::IN, Ttl::new(300).unwrap(), RData::Ds(ds));
        let ds = Known::new(
            RecordSet::new(vec![record]).unwrap(),
            now + HOUR,
            Source::Parent,
        );
        inside(apex, now)
            .with_signer(Signer::Signed { ds })
            .unwrap()
    };
    assert!(put(&store, signed("example").with_copy(withdrawn), now));
    assert!(put(&store, signed("org").with_copy(other), now));
    assert!(put(&store, signed("net"), now));
    let before = store.accounted_bytes();
    assert_eq!(store.forget_copy_evidence(withdrawn), 1);
    let held = |apex: &str| {
        store
            .closest(&name(&format!("www.{apex}")), RecordType::A, now)
            .unwrap()
    };
    assert_eq!(held("example").signer(), &Signer::Unknown);
    assert_eq!(held("example").servers().copy(), Some(withdrawn));
    assert_eq!(held("org").signer().copy(), Some(other));
    assert!(matches!(held("net").signer(), Signer::Signed { .. }));
    assert!(
        store.accounted_bytes() < before,
        "the evidence gave its bytes back"
    );
    assert_eq!(store.forget_copy_evidence(withdrawn), 0);
}
