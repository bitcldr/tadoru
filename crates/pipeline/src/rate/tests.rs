#![allow(clippy::unwrap_used)]

use super::*;

/// The cache generation of a table that no policy regrouped.
const FIRST: Generation = crate::policy::Policy::FIRST_CACHE_GENERATION;

/// The window of before the setting, and the default.
const MINUTE: Duration = Duration::from_secs(60);

/// A budget of `limit` queries and no other limit, over one minute.
fn queries(limit: u32) -> Budget {
    Budget {
        queries: Some(limit),
        udp_queries: Some(limit),
        resolutions: None,
        in_flight: None,
        open: None,
        accepted: None,
        window: Window::ONE_MINUTE,
    }
}

fn limits(queries: u32) -> RateLimits {
    RateLimits::new(queries, Vec::new())
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// Run `hook` at each stage of each call of `table`.
fn set_hook(table: &RateTable, hook: impl Fn(&RateTable, Stage) + Send + Sync + 'static) {
    *lock_held(&table.hook) = Some(Hook(Arc::new(hook)));
}

fn charge_times(table: &RateTable, client: &str, limit: u32, times: u32, now: Instant) -> u32 {
    (0..times)
        .filter(|_| {
            table
                .charge_query(ip(client), Transport::Udp, &limits(limit), now)
                .is_ok()
        })
        .count() as u32
}

#[test]
fn a_key_under_its_limit_is_answered() {
    let table = RateTable::default();
    let now = Instant::now();
    assert_eq!(charge_times(&table, "192.0.2.1", 1000, 999, now), 999);
}

#[test]
fn a_key_over_its_limit_is_refused_and_the_first_refusal_is_marked() {
    let table = RateTable::default();
    let now = Instant::now();
    charge_times(&table, "192.0.2.1", 10, 10, now);
    let over = table
        .charge_query(ip("192.0.2.1"), Transport::Udp, &limits(10), now)
        .unwrap_err();
    assert_eq!(over.scope, Scope::Address);
    assert!(over.first, "the first refusal of the window is logged");
    let again = table
        .charge_query(ip("192.0.2.1"), Transport::Udp, &limits(10), now)
        .unwrap_err();
    assert!(!again.first, "and only the first");
}

/// Two addresses in one `/24` share the prefix limit and keep their own.
#[test]
fn two_addresses_in_one_prefix_share_its_limit() {
    let table = RateTable::default();
    let now = Instant::now();
    let mut answered = 0;
    for last in 1..=20 {
        answered += charge_times(&table, &format!("192.0.2.{last}"), 10, 10, now);
    }
    assert_eq!(answered, 80, "eight times one address, across the prefix");
    let over = table
        .charge_query(ip("192.0.2.30"), Transport::Udp, &limits(10), now)
        .unwrap_err();
    assert_eq!(over.scope, Scope::Prefix);
    assert_eq!(over.key, ip("192.0.2.0"));
}

/// A query the address limit refuses is never charged to the prefix, so one address at ten
/// times its limit leaves its neighbour answered.
#[test]
fn one_address_cannot_spend_its_neighbours_budget() {
    let table = RateTable::default();
    let now = Instant::now();
    charge_times(&table, "192.0.2.1", 10, 100, now);
    assert_eq!(charge_times(&table, "192.0.2.2", 10, 10, now), 10);
}

/// An IPv6 client is counted by its `/128` and by its `/56`, so a client with a whole `/64`
/// cannot multiply itself.
#[test]
fn an_ipv6_client_is_counted_by_its_prefix() {
    let table = RateTable::default();
    let now = Instant::now();
    let mut answered = 0;
    for host in 1..=100 {
        answered += charge_times(&table, &format!("2001:db8:0:1::{host:x}"), 10, 10, now);
    }
    assert_eq!(answered, 80);
    assert_eq!(prefix_of(ip("2001:db8:0:ff::1")), ip("2001:db8::"));
    assert_eq!(prefix_of(ip("2001:db8:0:100::1")), ip("2001:db8:0:100::"));
}

#[test]
fn the_window_resets() {
    let table = RateTable::default();
    let now = Instant::now();
    charge_times(&table, "192.0.2.1", 10, 10, now);
    assert!(
        table
            .charge_query(ip("192.0.2.1"), Transport::Udp, &limits(10), now)
            .is_err()
    );
    assert!(
        table
            .charge_query(ip("192.0.2.1"), Transport::Udp, &limits(10), now + MINUTE)
            .is_ok()
    );
}

/// Two keys that started at different times reset at different times.
#[test]
fn windows_are_not_aligned() {
    let table = RateTable::default();
    let now = Instant::now();
    let later = now + Duration::from_secs(30);
    charge_times(&table, "192.0.2.1", 10, 10, now);
    charge_times(&table, "198.51.100.1", 10, 10, later);
    let reset = now + MINUTE;
    assert!(
        table
            .charge_query(ip("192.0.2.1"), Transport::Udp, &limits(10), reset)
            .is_ok()
    );
    assert!(
        table
            .charge_query(ip("198.51.100.1"), Transport::Udp, &limits(10), reset)
            .is_err()
    );
}

#[test]
fn a_bypassed_client_is_never_counted() {
    let table = RateTable::default();
    let now = Instant::now();
    let exempt = RateLimits::new(10, vec![dns_proto::IpNet::parse("192.0.2.0/24").unwrap()]);
    for _ in 0..100 {
        assert!(
            table
                .charge_query(ip("192.0.2.1"), Transport::Udp, &exempt, now)
                .is_ok()
        );
    }
    assert!(table.is_empty(), "nothing was counted");
}

#[test]
fn a_limit_of_zero_is_off() {
    let table = RateTable::default();
    let now = Instant::now();
    assert_eq!(charge_times(&table, "192.0.2.1", 0, 5000, now), 5000);
    assert!(table.is_empty());
}

/// Three times as many clients as the table holds leave it at its bound. A million clients took
/// thirteen seconds in a debug build for the same assertion.
#[test]
fn many_keys_leave_the_table_at_its_bound() {
    let table = RateTable::default();
    let now = Instant::now();
    for index in 0..200_000u32 {
        let client = IpAddr::V4(Ipv4Addr::from(index.wrapping_mul(2_654_435_761)));
        let _ = table.charge_query(client, Transport::Udp, &limits(1000), now);
    }
    assert!(table.len() <= MOST_KEYS);
}

/// A key over its limit is not evicted while fresh keys fill the table, and a key just under
/// its limit is not either. Least recently used eviction fails both, which is the point.
#[test]
fn a_key_at_its_limit_is_not_evicted() {
    let table = RateTable::default();
    let now = Instant::now();
    charge_times(&table, "203.0.113.1", 10, 10, now);
    charge_times(&table, "203.0.113.2", 10, 9, now);
    for index in 0..300_000u32 {
        let client = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | index));
        let _ = table.charge_query(client, Transport::Udp, &limits(10), now);
    }
    assert!(
        table
            .charge_query(ip("203.0.113.1"), Transport::Udp, &limits(10), now)
            .is_err(),
        "still over"
    );
    assert!(
        table
            .charge_query(ip("203.0.113.2"), Transport::Udp, &limits(10), now)
            .is_ok(),
        "its tenth query"
    );
    assert!(
        table
            .charge_query(ip("203.0.113.2"), Transport::Udp, &limits(10), now)
            .is_err(),
        "still counted"
    );
}

fn resolving(per_minute: u32, in_flight: u16) -> RateLimits {
    RateLimits::new(0, Vec::new()).with_resolutions(per_minute, in_flight)
}

/// A resolution holds its place until its guard drops, and then the next one fits.
#[test]
fn a_resolution_gives_its_place_back_when_it_ends() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let limits = resolving(100, 2);
    let first = table
        .start_resolution(ip("192.0.2.1"), &limits, now)
        .unwrap();
    let _second = table
        .start_resolution(ip("192.0.2.1"), &limits, now)
        .unwrap();
    let over = table
        .start_resolution(ip("192.0.2.1"), &limits, now)
        .unwrap_err();
    assert_eq!(over.limit, Limit::InFlight);
    drop(first);
    assert!(
        table
            .start_resolution(ip("192.0.2.1"), &limits, now)
            .is_ok()
    );
}

/// A prefix that refuses a resolution gives back the place its address took, so a refused
/// query holds nothing.
#[test]
fn a_resolution_the_prefix_refuses_holds_no_place() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let limits = resolving(100, 1);
    // Eight addresses fill the prefix's eight places.
    let held: Vec<Permit> = (1..=8)
        .map(|host| {
            table
                .start_resolution(ip(&format!("192.0.2.{host}")), &limits, now)
                .unwrap()
        })
        .collect();
    let over = table
        .start_resolution(ip("192.0.2.9"), &limits, now)
        .unwrap_err();
    assert_eq!((over.scope, over.limit), (Scope::Prefix, Limit::InFlight));
    drop(held);
    assert!(
        table
            .start_resolution(ip("192.0.2.9"), &limits, now)
            .is_ok(),
        "its own place was given back"
    );
}

/// A refused attempt spends none of the address's window either. With a rate of one, the
/// attempt the prefix refused leaves the address its one resolution. Found by review.
#[test]
fn a_resolution_the_prefix_refuses_spends_no_rate() {
    let table = Arc::new(RateTable::holding(MOST_KEYS, 1));
    let now = Instant::now();
    let limits = resolving(1, 1);
    // Eight addresses fill the prefix's eight places. A new window then clears every rate,
    // and the places stay taken, so only the count running refuses the ninth.
    let held: Vec<Permit> = (1..=8)
        .map(|host| {
            table
                .start_resolution(ip(&format!("192.0.2.{host}")), &limits, now)
                .unwrap()
        })
        .collect();
    let later = now + MINUTE;
    let over = table
        .start_resolution(ip("192.0.2.9"), &limits, later)
        .unwrap_err();
    assert_eq!((over.scope, over.limit), (Scope::Prefix, Limit::InFlight));
    drop(held);
    assert!(
        table
            .start_resolution(ip("192.0.2.9"), &limits, later)
            .is_ok(),
        "the refused attempt left the address its one resolution"
    );
}

/// The count of the window is its own limit beside the count running.
#[test]
fn resolutions_have_a_rate_of_their_own() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let limits = resolving(2, 10);
    for _ in 0..2 {
        drop(
            table
                .start_resolution(ip("192.0.2.1"), &limits, now)
                .unwrap(),
        );
    }
    let over = table
        .start_resolution(ip("192.0.2.1"), &limits, now)
        .unwrap_err();
    assert_eq!(over.limit, Limit::Resolutions);
    assert!(over.first);
    assert!(
        table
            .charge_query(ip("192.0.2.1"), Transport::Udp, &limits, now)
            .is_ok(),
        "queries are counted apart"
    );
}

/// An entry with a resolution running is never evicted, so its guard never gives back a
/// place nobody took.
#[test]
fn an_entry_with_a_resolution_running_is_pinned() {
    let now = Instant::now();
    let budget = Budget {
        queries: None,
        udp_queries: None,
        resolutions: Some(100),
        in_flight: Some(10),
        open: None,
        accepted: None,
        window: Window::ONE_MINUTE,
    };
    let mut spend = RateSpend::fresh(now, 0);
    spend.charge(Cost::Resolution, budget, now).unwrap();
    assert!(
        !spend.evictable(budget, now + MINUTE),
        "running, past its window"
    );
    spend.release(Cost::Resolution);
    assert!(spend.evictable(budget, now + MINUTE));
}

/// The cap is exact, and a finished resolution gives its place back.
#[test]
fn the_cap_is_exact() {
    let capacity = Arc::new(Capacity::default());
    let held: Vec<Running> = (0..3).map(|_| capacity.start(3).unwrap()).collect();
    assert!(capacity.start(3).is_none());
    assert_eq!(capacity.running(), 3);
    drop(held);
    assert_eq!(capacity.running(), 0);
    assert!(capacity.start(3).is_some());
}

fn question(text: &str) -> Question<'static> {
    Question {
        name: Name::from_text(text).unwrap(),
        qtype: RecordType::A,
        qclass: dns_proto::Class::IN,
    }
}

/// A held failure lasts one second, for the prefix that asked and nobody else.
#[test]
fn a_suppression_is_for_one_prefix_and_one_second() {
    let held = Suppressed::default();
    let now = Instant::now();
    let asked = question("slow.example.com");
    held.hold(ip("192.0.2.1"), &asked, FIRST, now);
    assert!(
        held.holds(ip("192.0.2.200"), &asked, FIRST, now),
        "the whole prefix"
    );
    assert!(
        !held.holds(ip("198.51.100.1"), &asked, FIRST, now),
        "another prefix"
    );
    assert!(!held.holds(ip("192.0.2.1"), &question("other.example.com"), FIRST, now));
    let mut other_type = asked.clone();
    other_type.qtype = RecordType::AAAA;
    assert!(!held.holds(ip("192.0.2.1"), &other_type, FIRST, now));
    assert!(!held.holds(ip("192.0.2.1"), &asked, FIRST, now + SUPPRESSION));
}

#[test]
fn the_suppression_table_is_bounded() {
    let held = Suppressed::default();
    let now = Instant::now();
    for index in 0..(MOST_SUPPRESSED as u32 * 3) {
        let client = IpAddr::V4(Ipv4Addr::from(index << 8));
        held.hold(client, &question("slow.example.com"), FIRST, now);
        assert!(held.len() <= MOST_SUPPRESSED);
    }
}

/// A full table drops the least recently met holds, so a hold that queries keep meeting stays
/// for its second. Found by review.
#[test]
fn a_full_suppression_table_keeps_the_hold_in_use() {
    let held = Suppressed::sharded(Grouping::DEFAULT, 1, MOST_SUPPRESSED);
    let now = Instant::now();
    let asked = question("slow.example.com");
    let busy = ip("203.0.113.1");
    held.hold(busy, &asked, FIRST, now);
    for index in 1..MOST_SUPPRESSED as u32 {
        let client = IpAddr::V4(Ipv4Addr::from(index << 8));
        held.hold(client, &asked, FIRST, now);
    }
    let later = now + Duration::from_millis(100);
    assert!(held.holds(busy, &asked, FIRST, later));
    held.hold(ip("198.51.100.1"), &asked, FIRST, later);
    assert!(held.len() <= MOST_SUPPRESSED / 2 + 1, "half went at once");
    assert!(
        held.holds(busy, &asked, FIRST, later),
        "the hold in use stayed"
    );
}

fn connecting(open: u16) -> RateLimits {
    RateLimits::off().with_connections(open)
}

/// A key past its cap of open connections has the next one refused, and a closed connection
/// gives its place back.
#[test]
fn open_connections_have_a_cap() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let limits = connecting(2);
    let first = table
        .open_connection(ip("192.0.2.1"), &limits, now)
        .unwrap();
    let _second = table
        .open_connection(ip("192.0.2.1"), &limits, now)
        .unwrap();
    let over = table
        .open_connection(ip("192.0.2.1"), &limits, now)
        .unwrap_err();
    assert_eq!(over.limit, Limit::Connections);
    drop(first);
    assert!(table.open_connection(ip("192.0.2.1"), &limits, now).is_ok());
}

/// The read of the cap answers what a charge answers, and it counts nothing: a client at its
/// cap reads `false`, a thousand reads spend no budget, and an unknown client gets no entry.
#[test]
fn the_cap_is_read_without_a_charge() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let limits = connecting(2);
    let client = ip("192.0.2.1");

    for _ in 0..1_000 {
        assert!(table.admits_connection(client, &limits, now));
    }
    assert_eq!(table.len(), 0, "a read made an entry");
    // The reads spent neither the open cap nor the accepted count.
    let first = table.open_connection(client, &limits, now).unwrap();
    let _second = table.open_connection(client, &limits, now).unwrap();
    let len = table.len();
    assert!(!table.admits_connection(client, &limits, now));
    assert!(table.open_connection(client, &limits, now).is_err());
    assert_eq!(table.len(), len);
    drop(first);
    assert!(table.admits_connection(client, &limits, now));
    assert!(table.open_connection(client, &limits, now).is_ok());

    // A neighbour in the prefix shares its cap, which is eight times the address cap.
    let neighbours: Vec<_> = (2..=16)
        .filter_map(|last| {
            table
                .open_connection(ip(&format!("192.0.2.{last}")), &limits, now)
                .ok()
        })
        .collect();
    // `_second` is open, and the permit of the last open above dropped at once, so the
    // neighbours fill the other 15 places.
    assert_eq!(neighbours.len(), 15, "the prefix holds 16 open at once");
    assert!(!table.admits_connection(ip("192.0.2.100"), &limits, now));
    assert!(
        table
            .open_connection(ip("192.0.2.100"), &limits, now)
            .is_err()
    );

    // Limits that are off always read `true`.
    assert!(table.admits_connection(client, &RateLimits::off(), now));
}

/// A read after the window ends sees the window a charge would start, so a client whose
/// accepted count ran out is admitted again a minute later.
#[test]
fn the_read_rolls_the_window_as_a_charge_does() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let limits = connecting(2);
    let client = ip("192.0.2.1");
    while table.open_connection(client, &limits, now).is_ok() {}
    assert!(!table.admits_connection(client, &limits, now));
    let later = now + MINUTE;
    assert!(table.admits_connection(client, &limits, later));
    assert!(table.open_connection(client, &limits, later).is_ok());
}

/// Opening and closing in a loop spends the window's count of accepted connections, which is
/// five times the cap on open ones, so churn does not get round the cap.
#[test]
fn churn_spends_the_accepted_count() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let limits = connecting(2);
    let accepted = (0..20)
        .filter(|_| table.open_connection(ip("192.0.2.1"), &limits, now).is_ok())
        .count();
    assert_eq!(accepted, 10);
    assert!(
        table
            .open_connection(ip("192.0.2.1"), &limits, now + MINUTE)
            .is_ok()
    );
}

// The third key of a connection: the IPv6 `/48` around the client.

/// The address of `/56` number `n` of `2001:db8::/48`, each in a prefix of its own of the
/// default grouping, so neither the address nor the prefix refuses the 250th.
fn in_network(n: u32) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, (n as u16) << 8, 0, 0, 0, 1))
}

/// One `/48` holds 250 connections open, and its 251st is refused by the network key, with the
/// first address and the length of the network, while another `/48` and an IPv4 client are
/// still admitted. The read of the cap says the same. Break: a network key with no bound.
#[test]
fn a_network_holds_250_connections_and_refuses_the_251st() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let limits = connecting(20);
    let held: Vec<Permit> = (0..NETWORK_CONNECTIONS)
        .map(|n| table.open_connection(in_network(n), &limits, now).unwrap())
        .collect();
    assert_eq!(table.network_open(in_network(0)), 250);
    assert!(!table.admits_connection(in_network(251), &limits, now));
    let over = table
        .open_connection(in_network(251), &limits, now)
        .unwrap_err();
    assert_eq!(over.limit, Limit::Connections);
    assert_eq!(over.scope, Scope::Network);
    assert_eq!(over.key, ip("2001:db8::"));
    assert_eq!(over.length, 48);
    assert!(over.first, "the first refusal writes the line");
    let again = table
        .open_connection(in_network(252), &limits, now)
        .unwrap_err();
    assert!(!again.first, "one line a window");
    let later = table
        .open_connection(in_network(252), &limits, now + MINUTE)
        .unwrap_err();
    assert!(later.first, "a new window writes a new line");
    // The refusals took no seat, and spent nothing of the address of the refused client.
    assert_eq!(table.network_open(in_network(0)), 250);
    assert_eq!(
        lock(&table.shards[table.shard_of(Key::Address(in_network(251)))])
            .spends
            .get(&Key::Address(in_network(251)))
            .map(|spend| spend.connections),
        None,
        "a refusal by the network charged the address"
    );
    assert!(
        table
            .open_connection(ip("2001:db8:1::1"), &limits, now)
            .is_ok()
    );
    assert!(table.open_connection(ip("192.0.2.1"), &limits, now).is_ok());
    drop(held);
    assert!(table.admits_connection(in_network(251), &limits, now));
    assert!(table.open_connection(in_network(251), &limits, now).is_ok());
}

/// The open count of `key` in `table`, or `None` where it has no entry.
fn open_of(table: &RateTable, key: Key) -> Option<u32> {
    table.lock(key).spends.get(&key).map(|spend| spend.open)
}

/// A permit that drops gives its seat back in each of the three keys: on a close, on a refusal
/// by the address or the prefix after the network seat was taken, and in the unwind of a panic.
/// The network leaves the table with its last connection. Break: a seat that its drop keeps.
#[test]
fn a_dropped_permit_frees_its_seat_in_each_key() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let limits = connecting(1);
    let client = ip("2001:db8:0:100::1");
    let address = Key::Address(client);
    let prefix = Key::Prefix(prefix_within(client, Grouping::DEFAULT));

    let permit = table.open_connection(client, &limits, now).unwrap();
    assert_eq!(
        (
            open_of(&table, address),
            open_of(&table, prefix),
            table.network_open(client)
        ),
        (Some(1), Some(1), 1)
    );
    // The address refuses its second, after the network seat was taken for it.
    let over = table.open_connection(client, &limits, now).unwrap_err();
    assert_eq!(over.scope, Scope::Address);
    assert_eq!(table.network_open(client), 1, "the refusal kept a seat");
    drop(permit);
    assert_eq!(
        (
            open_of(&table, address),
            open_of(&table, prefix),
            table.network_open(client)
        ),
        (Some(0), Some(0), 0)
    );
    assert!(
        lock_held(&table.networks).is_empty(),
        "the network outlived its last connection"
    );

    // A permit that a panic unwinds gives its seats back too.
    let unwound = Arc::clone(&table);
    let panicked = std::thread::spawn(move || {
        let _permit = unwound.open_connection(client, &limits, now).unwrap();
        panic!("the task of the connection panicked");
    })
    .join();
    assert!(panicked.is_err());
    assert_eq!(
        (
            open_of(&table, address),
            open_of(&table, prefix),
            table.network_open(client)
        ),
        (Some(0), Some(0), 0)
    );
}

/// The prefix refuses after the network seat was taken, and the seat comes back. Break: a
/// refusal of the prefix that keeps the seat of the network.
#[test]
fn a_refusal_by_the_prefix_gives_the_network_seat_back() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let limits = connecting(1);
    // Eight addresses of one `/56` fill its prefix, eight times the cap of one address.
    let held: Vec<Permit> = (1..=PREFIX_FACTOR)
        .map(|n| {
            table
                .open_connection(ip(&format!("2001:db8::{n}")), &limits, now)
                .unwrap()
        })
        .collect();
    let over = table
        .open_connection(ip("2001:db8::99"), &limits, now)
        .unwrap_err();
    assert_eq!(over.scope, Scope::Prefix);
    assert_eq!(table.network_open(ip("2001:db8::99")), PREFIX_FACTOR);
    drop(held);
    assert_eq!(table.network_open(ip("2001:db8::99")), 0);
}

/// A regroup leaves the count of each `/48` as it is, so the 251st is still refused after one.
/// Break: a regroup that drops the networks.
#[test]
fn a_regroup_keeps_the_count_of_each_network() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let limits = connecting(20);
    let _held: Vec<Permit> = (0..NETWORK_CONNECTIONS)
        .map(|n| table.open_connection(in_network(n), &limits, now).unwrap())
        .collect();
    assert!(table.regroup(grouped(24, 64), &limits, now).is_some());
    assert_eq!(table.network_open(in_network(0)), 250);
    let over = table
        .open_connection(in_network(251), &limits, now)
        .unwrap_err();
    assert_eq!(over.scope, Scope::Network);
}

/// A peer in the mapped form names an IPv4 address, and has no `/48`: every such peer sits in one
/// `/48` of `::ffff:0:0/96`, so a key for it would hold all of them to 250. A client of
/// `rate_bypass`, and limits that are off, take no seat either. Break: a network read without
/// the canonical form.
#[test]
fn a_mapped_peer_and_an_exempt_client_take_no_network_seat() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    // Every peer in the mapped form shares one prefix of the grouping, so the prefix needs room.
    let limits = connecting(1000);
    let held: Vec<Permit> = (0..300u32)
        .map(|n| {
            let mapped = Ipv4Addr::from(0xc000_0000 | (n << 8) | 1).to_ipv6_mapped();
            table
                .open_connection(IpAddr::V6(mapped), &limits, now)
                .unwrap()
        })
        .collect();
    assert!(lock_held(&table.networks).is_empty());
    drop(held);

    let bypass = RateLimits::new(0, vec![dns_proto::IpNet::parse("2001:db8::/48").unwrap()])
        .with_connections(20);
    let _exempt: Vec<Permit> = (0..300)
        .map(|n| {
            table
                .open_connection(in_network(n % 256), &bypass, now)
                .unwrap()
        })
        .collect();
    let _off: Vec<Permit> = (0..300)
        .map(|n| {
            table
                .open_connection(in_network(n % 256), &RateLimits::off(), now)
                .unwrap()
        })
        .collect();
    assert!(lock_held(&table.networks).is_empty());
}

/// Threads that open and drop connections of one `/48` at once never pass 250 together, and
/// leave no count behind. Breaks: a network key with no bound, and a seat that its drop keeps.
#[test]
fn threads_that_open_at_once_hold_a_network_to_250() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let limits = connecting(20);
    let most = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let threads: Vec<_> = (0..8u32)
        .map(|thread| {
            let table = Arc::clone(&table);
            let most = Arc::clone(&most);
            let limits = limits.clone();
            std::thread::spawn(move || {
                let mut held = Vec::new();
                for round in 0..400u32 {
                    let n = (thread * 32 + round) % 256;
                    if let Ok(permit) = table.open_connection(in_network(n), &limits, now) {
                        held.push(permit);
                    }
                    most.fetch_max(
                        table.network_open(in_network(0)),
                        std::sync::atomic::Ordering::SeqCst,
                    );
                    if round % 3 == 0 && !held.is_empty() {
                        held.swap_remove(0);
                    }
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert!(most.load(std::sync::atomic::Ordering::SeqCst) <= NETWORK_CONNECTIONS);
    assert!(lock_held(&table.networks).is_empty());
}

/// An odd limit rounds half up, so one query of three leaves an entry evictable.
#[test]
fn half_of_an_odd_limit_rounds_up() {
    let now = Instant::now();
    let three = queries(3);
    let mut spend = RateSpend::fresh(now, 0);
    spend.charge(Cost::Query(Bar::Other), three, now).unwrap();
    assert!(spend.evictable(three, now), "one of three is under half");
    spend.charge(Cost::Query(Bar::Other), three, now).unwrap();
    assert!(!spend.evictable(three, now), "two of three is not");
}

/// The shared bucket's window starts at its first query, not when the table was made.
#[test]
fn the_shared_window_starts_at_its_first_use() {
    let made = Instant::now();
    let mut shared = RateSpend::fresh(made, usize::MAX);
    let first = made + Duration::from_secs(59);
    shared
        .charge(Cost::Query(Bar::Other), queries(1), first)
        .unwrap();
    assert!(
        shared
            .charge(
                Cost::Query(Bar::Other),
                queries(1),
                first + Duration::from_secs(2)
            )
            .is_err(),
        "the window runs from the first use"
    );
}

/// A tracked address whose prefix the full table has no room for is held to its own limit
/// alone, and the shared bucket is left to the untracked clients. Found by review.
#[test]
fn a_prefix_with_no_room_does_not_spend_the_shared_bucket() {
    let table = RateTable::holding(10, 1);
    let now = Instant::now();
    // Five addresses of one prefix at their limit, and one pinned address of another prefix
    // with its prefix pinned too: nine keys, all pinned but the first prefix.
    for host in 1..=4 {
        charge_times(&table, &format!("192.0.2.{host}"), 2, 2, now);
    }
    for host in 1..=4 {
        charge_times(&table, &format!("198.51.100.{host}"), 2, 2, now);
    }
    assert_eq!(table.len(), 10);
    // A new prefix, with its address admitted in place of nothing: the table is full, so the
    // address goes to the shared bucket and its prefix is skipped.
    assert_eq!(charge_times(&table, "203.0.113.1", 2, 1, now), 1);
    assert_eq!(
        charge_times(&table, "100.64.0.1", 2, 1, now),
        1,
        "the shared bucket had room for a second client"
    );
}

/// A full table of pinned entries charges a new key to the shared bucket, which has limits of
/// its own rather than none.
#[test]
fn a_full_table_of_pinned_keys_charges_the_shared_bucket() {
    let table = RateTable::holding(10, 1);
    let now = Instant::now();
    // Two prefixes of four addresses each, every address at its limit of two. Each prefix
    // then holds eight, which is half of its sixteen, so all ten keys are pinned.
    for prefix in ["192.0.2", "198.51.100"] {
        for host in 1..=4 {
            charge_times(&table, &format!("{prefix}.{host}"), 2, 2, now);
        }
    }
    assert_eq!(table.len(), 10);
    let answered = charge_times(&table, "203.0.113.9", 2, 10, now)
        + charge_times(&table, "100.64.0.9", 2, 10, now);
    assert_eq!(answered, 2, "one budget of one address, shared");
    assert_eq!(table.len(), 10);
}

fn five() -> Window {
    Window::of_minutes(5)
}

/// The entry of `key`, copied out.
fn entry(table: &RateTable, key: Key) -> RateSpend {
    *table.lock(key).spends.get(&key).unwrap()
}

/// With five minutes, a client at the default sends 5000 queries in its window, all at once,
/// and the next is refused until the five minutes end. Breaks: `Budget::of` that does not
/// multiply, and a roll that reads one minute.
#[test]
fn with_five_minutes_a_client_sends_five_thousand_queries_in_its_window() {
    let table = RateTable::default();
    table.set_window(five());
    let now = Instant::now();
    assert_eq!(charge_times(&table, "192.0.2.1", 1000, 6000, now), 5000);
    let over = table
        .charge_query(ip("192.0.2.1"), Transport::Udp, &limits(1000), now)
        .unwrap_err();
    assert_eq!((over.limit, over.scope), (Limit::Queries, Scope::Address));
    let almost = now + 5 * MINUTE - Duration::from_secs(1);
    assert_eq!(charge_times(&table, "192.0.2.1", 1000, 1, almost), 0);
    assert_eq!(
        charge_times(&table, "192.0.2.1", 1000, 1, now + 5 * MINUTE),
        1
    );
    // The control: one minute holds 1000.
    let one = RateTable::default();
    assert_eq!(charge_times(&one, "192.0.2.1", 1000, 6000, now), 1000);
}

/// Resolutions in flight and connections open are counts of now: a window of five minutes
/// does not multiply their caps, and a change of the window and the roll after it leave them
/// as they are, so each permit gives its place back. Connections accepted in a window do
/// count over it. Breaks: `in_flight` times the minutes, and a roll that clears `open`.
#[test]
fn in_flight_and_open_counts_do_not_change_with_the_window() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let client = ip("192.0.2.1");
    let address = Key::Address(client);
    let resolutions = resolving(100, 2);
    let connections = connecting(2);
    let running: Vec<Permit> = (0..2)
        .map(|_| table.start_resolution(client, &resolutions, now).unwrap())
        .collect();
    let open: Vec<Permit> = (0..2)
        .map(|_| table.open_connection(client, &connections, now).unwrap())
        .collect();
    table.set_window(five());
    let over = table
        .start_resolution(client, &resolutions, now)
        .unwrap_err();
    assert_eq!(
        over.limit,
        Limit::InFlight,
        "two at once, at five minutes too"
    );
    let over = table
        .open_connection(client, &connections, now)
        .unwrap_err();
    assert_eq!(over.limit, Limit::Connections);

    // A shorter window again, and a charge past its end that rolls the entry.
    table.set_window(Window::ONE_MINUTE);
    let later = now + MINUTE;
    assert!(
        table
            .charge_query(client, Transport::Udp, &limits(10), later)
            .is_ok()
    );
    let rolled = entry(&table, address);
    assert_eq!((rolled.queries, rolled.resolutions), (1, 0), "it rolled");
    assert_eq!((rolled.in_flight, rolled.open), (2, 2));
    drop(running);
    drop(open);
    let freed = entry(&table, address);
    assert_eq!((freed.in_flight, freed.open), (0, 0));
    let again: Vec<Permit> = (0..2)
        .map(|_| table.start_resolution(client, &resolutions, later).unwrap())
        .collect();
    assert!(table.start_resolution(client, &resolutions, later).is_err());
    drop(again);

    // Ten accepted a minute, at an open cap of two, so 50 in a window of five minutes.
    let churn = Arc::new(RateTable::default());
    churn.set_window(five());
    let accepted = (0..60)
        .filter(|_| churn.open_connection(client, &connections, now).is_ok())
        .count();
    assert_eq!(accepted, 50);
}

/// A change of the window applies to a window that runs. Longer: the 1000 of a minute stay,
/// and the client gets 4000 more inside the same window. Shorter: the 3000 of five minutes
/// refuse the next query until one minute from the start, and then the window ends. Breaks: a
/// `set_window` that sets nothing, and a length kept per entry from its start.
#[test]
fn a_longer_window_extends_a_running_window_and_a_shorter_one_ends_a_window_that_is_past() {
    let t0 = Instant::now();
    let longer = RateTable::default();
    assert_eq!(charge_times(&longer, "192.0.2.1", 1000, 1001, t0), 1000);
    longer.set_window(five());
    let inside = t0 + 3 * MINUTE;
    assert_eq!(
        charge_times(&longer, "192.0.2.1", 1000, 4001, inside),
        4000,
        "the 1000 of before stay in the window"
    );
    assert_eq!(
        charge_times(&longer, "192.0.2.1", 1000, 1, t0 + 5 * MINUTE),
        1
    );

    let shorter = RateTable::default();
    shorter.set_window(five());
    assert_eq!(charge_times(&shorter, "192.0.2.1", 1000, 3000, t0), 3000);
    shorter.set_window(Window::ONE_MINUTE);
    let early = t0 + Duration::from_secs(30);
    assert_eq!(charge_times(&shorter, "192.0.2.1", 1000, 1, early), 0);
    assert_eq!(
        charge_times(&shorter, "192.0.2.1", 1000, 1001, t0 + MINUTE),
        1000,
        "the window ended, and its 3000 with it"
    );
}

/// The calls after a change from one minute to five read five, so none of them clears the
/// 1000 charges of the window that runs. A call of one minute at 70 seconds cleared them, and
/// gave a new allowance. Break: a roll that reads one minute.
#[test]
fn no_call_after_a_longer_window_clears_the_count_of_the_window() {
    let table = RateTable::default();
    let t0 = Instant::now();
    assert_eq!(charge_times(&table, "192.0.2.1", 1000, 1000, t0), 1000);
    table.set_window(five());
    let later = t0 + Duration::from_secs(70);
    assert_eq!(charge_times(&table, "192.0.2.1", 1000, 5000, later), 4000);
    let kept = entry(&table, Key::Address(ip("192.0.2.1")));
    assert_eq!((kept.queries, kept.since), (5000, t0));
}

static HELD: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Runs between the address and the prefix of a charge, or between the check and the charge
/// of a prefetch: the write side of the window cannot be taken there, so no change of the
/// window comes in the middle of a call.
fn held_across(table: &RateTable, stage: Stage) {
    if !matches!(stage, Stage::Between | Stage::Checked) {
        return;
    }
    assert!(
        matches!(
            table.shape.try_write(),
            Err(std::sync::TryLockError::WouldBlock)
        ),
        "the read of the window was let go in the middle of the call"
    );
    HELD.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// Each public call that charges holds its one read of the window through the whole charge,
/// so no change can come between two reads of it. Break: `start_resolution`
/// that copies the window out of the guard and drops it before `permit`.
#[test]
fn a_call_holds_its_window_to_its_end() {
    let table = Arc::new(RateTable::default());
    set_hook(&table, held_across);
    let now = Instant::now();
    let client = ip("192.0.2.1");
    assert!(
        table
            .charge_query(client, Transport::Udp, &limits(10), now)
            .is_ok()
    );
    let resolution = table
        .start_resolution(client, &resolving(10, 10), now)
        .unwrap();
    let prefetch = table
        .start_prefetch(client, &resolving(10, 10), now)
        .unwrap();
    let connection = table.open_connection(client, &connecting(2), now).unwrap();
    assert_eq!(HELD.load(std::sync::atomic::Ordering::SeqCst), 4);
    drop((resolution, prefetch, connection));
    *lock_held(&table.hook) = None;
    assert!(table.shape.try_write().is_ok(), "no read outlives its call");
}

/// A change of the window touches no entry and takes no lock of a shard: it ends while a shard
/// is held, and the entry keeps its counts, its start and its window. The change runs in a
/// worker with a deadline, and the shard is let go before the join, so a broken change fails
/// the test rather than hangs it. Break: a `set_window` that locks each shard.
#[test]
fn a_change_of_the_window_touches_no_entry() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    assert_eq!(charge_times(&table, "192.0.2.1", 10, 10, now), 10);
    let key = Key::Address(ip("192.0.2.1"));
    let before = entry(&table, key);
    let held = table.lock(key);
    let (done, finished) = std::sync::mpsc::sync_channel(1);
    let worker = {
        let table = Arc::clone(&table);
        std::thread::spawn(move || {
            table.set_window(five());
            let _ = done.send(());
        })
    };
    let waited = finished.recv_timeout(Duration::from_secs(5));
    drop(held);
    // A worker whose end did not come is not joined, so the test fails and does not hang.
    assert!(waited.is_ok(), "the change waited for a shard");
    worker.join().unwrap();
    let after = entry(&table, key);
    assert_eq!(
        (after.queries, after.since, after.period),
        (before.queries, before.since, before.period)
    );
    assert_eq!(table.window(), five());
}

/// Ten entries that a resolution in flight pins, so nothing can be evicted for as long as the
/// permits live: four addresses of each of two prefixes, and the two prefixes.
fn pinned(table: &Arc<RateTable>, limits: &RateLimits, now: Instant) -> Vec<Permit> {
    let held: Vec<Permit> = ["192.0.2", "198.51.100"]
        .iter()
        .flat_map(|prefix| (1..=4).map(move |host| ip(&format!("{prefix}.{host}"))))
        .map(|client| table.start_resolution(client, limits, now).unwrap())
        .collect();
    assert_eq!(table.len(), 10);
    held
}

/// The shared bucket counts over the window, and so does the half check of a prefetch,
/// for a tracked address and for the shared bucket. With five minutes and ten resolutions a
/// minute, half is 25. Breaks: a shared bucket charged over one minute, and a half
/// check of one minute.
#[test]
fn the_shared_bucket_and_the_half_budget_check_of_a_prefetch_read_the_same_window() {
    let t0 = Instant::now();
    let later = t0 + MINUTE;
    let past = t0 + 5 * MINUTE;

    // The queries of untracked clients: two a minute, ten in five minutes, between them.
    let table = Arc::new(RateTable::holding(10, 1));
    table.set_window(five());
    let both = RateLimits::new(2, Vec::new()).with_resolutions(100, 100);
    let _held = pinned(&table, &both, t0);
    let shared = |client: &str, times: u32, now: Instant| {
        (0..times)
            .filter(|_| {
                table
                    .charge_query(ip(client), Transport::Udp, &both, now)
                    .is_ok()
            })
            .count()
    };
    assert_eq!(
        shared("203.0.113.9", 6, t0) + shared("100.64.0.9", 6, t0),
        10
    );
    assert_eq!(
        shared("203.0.113.9", 1, later),
        0,
        "the bucket's window runs on"
    );
    assert_eq!(shared("203.0.113.9", 1, past), 1);
    assert_eq!(table.len(), 10, "every client above went to the bucket");

    // A prefetch from the shared bucket: 24 resolutions leave room for one, 25 do not.
    let table = Arc::new(RateTable::holding(10, 1));
    table.set_window(five());
    let limits = resolving(10, 100);
    let _held = pinned(&table, &limits, t0);
    for _ in 0..24 {
        drop(
            table
                .start_resolution(ip("203.0.113.9"), &limits, t0)
                .unwrap(),
        );
    }
    let prefetch = table.start_prefetch(ip("100.64.0.9"), &limits, t0);
    assert!(prefetch.is_some(), "24 of 50 is under half");
    drop(prefetch);
    assert!(
        table
            .start_prefetch(ip("100.64.0.9"), &limits, t0)
            .is_none()
    );
    assert!(
        table
            .start_prefetch(ip("100.64.0.9"), &limits, later)
            .is_none()
    );
    assert!(
        table
            .start_prefetch(ip("100.64.0.9"), &limits, past)
            .is_some()
    );

    // The same for a tracked address.
    let table = Arc::new(RateTable::default());
    table.set_window(five());
    let client = ip("192.0.2.1");
    for _ in 0..24 {
        drop(table.start_resolution(client, &limits, t0).unwrap());
    }
    drop(table.start_prefetch(client, &limits, t0).unwrap());
    assert!(table.start_prefetch(client, &limits, t0).is_none());
    assert!(table.start_prefetch(client, &limits, later).is_none());
    assert!(table.start_prefetch(client, &limits, past).is_some());
}

/// With 60 minutes, a full table of entries at their limit keeps every one of them for its
/// hour, so a new client goes to the shared bucket. An hour on, one makes room. A change to one
/// minute frees them at once. Break: `evictable` that reads one minute.
#[test]
fn an_entry_at_its_limit_is_pinned_until_its_long_window_ends() {
    let t0 = Instant::now();
    let tracked = |table: &RateTable, client: &str| {
        let key = Key::Address(ip(client));
        table.lock(key).spends.contains_key(&key)
    };
    let full = || {
        let table = RateTable::holding(10, 1);
        table.set_window(Window::of_minutes(60));
        // Each address at its 120 of an hour, and each prefix at half of its 960.
        for prefix in ["192.0.2", "198.51.100"] {
            for host in 1..=4 {
                let client = format!("{prefix}.{host}");
                assert_eq!(charge_times(&table, &client, 2, 121, t0), 120);
            }
        }
        assert_eq!(table.len(), 10);
        table
    };
    let table = full();
    let _ = table.charge_query(
        ip("203.0.113.9"),
        Transport::Udp,
        &limits(2),
        t0 + 59 * MINUTE,
    );
    assert!(
        !tracked(&table, "203.0.113.9"),
        "every entry is pinned for its hour"
    );
    let _ = table.charge_query(
        ip("203.0.113.10"),
        Transport::Udp,
        &limits(2),
        t0 + 60 * MINUTE,
    );
    assert!(
        tracked(&table, "203.0.113.10"),
        "an hour on, an entry made room"
    );

    let table = full();
    table.set_window(Window::ONE_MINUTE);
    let _ = table.charge_query(
        ip("203.0.113.9"),
        Transport::Udp,
        &limits(2),
        t0 + 2 * MINUTE,
    );
    assert!(
        tracked(&table, "203.0.113.9"),
        "past a window of one minute"
    );
}

/// The two halves of a call, by hand: a resolution charged to an address in its window of five
/// minutes, the window cut to one, and another call a minute later that rolls the entry and
/// charges it. The prefix then refuses the first call, and its refund gives back its place in
/// flight and takes nothing from the new window. The control: a refund of a
/// charge of the window that runs takes its count. Break: a refund that ignores the period.
#[test]
fn a_refund_after_a_roll_takes_nothing_from_the_new_window() {
    let table = RateTable::default();
    let t0 = Instant::now();
    let address = Key::Address(ip("192.0.2.1"));
    let limits = resolving(10, 10);
    let (landed, period) = table
        .lock(address)
        .charge(
            address,
            Cost::Resolution,
            Budget::of(&limits, five()),
            Full::Share,
            t0,
        )
        .unwrap();
    table.set_window(Window::ONE_MINUTE);
    let later = t0 + MINUTE;
    let (_, second) = table
        .lock(address)
        .charge(
            address,
            Cost::Resolution,
            Budget::of(&limits, Window::ONE_MINUTE),
            Full::Share,
            later,
        )
        .unwrap();
    assert_ne!(second, period, "the second charge is of a new window");
    table.refund(address, landed, period, Cost::Resolution);
    let kept = entry(&table, address);
    assert_eq!(
        (kept.resolutions, kept.in_flight),
        (1, 1),
        "the second charge stays, and the first one's place came back"
    );
    table.refund(address, landed, second, Cost::Resolution);
    let gone = entry(&table, address);
    assert_eq!((gone.resolutions, gone.in_flight), (0, 0));
}

/// A service puts the window of each revision in force, and a reload of the default puts one
/// minute back. A plain clone shares the table, as it shares the policy. A builder on a clone
/// makes a table of its own, so the window and the counts of the origin stay.
/// Breaks: drop the change of the window in `reload_as`, and keep the shared table in
/// `built_as`.
#[test]
fn a_revision_puts_its_window_in_force_and_a_builder_keeps_its_own() {
    let service = crate::DnsService::new();
    let with = |minutes: u8| crate::Settings {
        rate_window: Window::of_minutes(minutes),
        ..crate::Settings::default()
    };
    service.reload(tadoru_core::Revision::new(1), with(5));
    assert_eq!(service.inner.rates.window(), five());
    let limits = service.settings().rates;
    let now = Instant::now();
    let client = ip("192.0.2.1");
    let answered = (0..5001)
        .filter(|_| {
            service
                .inner
                .rates
                .charge_query(client, Transport::Udp, &limits, now)
                .is_ok()
        })
        .count();
    assert_eq!(answered, 5000);

    let clone = service.clone();
    clone.reload(tadoru_core::Revision::new(2), crate::Settings::default());
    assert_eq!(
        service.inner.rates.window(),
        Window::ONE_MINUTE,
        "one table"
    );
    service.reload(tadoru_core::Revision::new(3), with(5));

    let built = service.clone().built_with(with(3));
    assert_eq!(built.inner.rates.window(), Window::of_minutes(3));
    assert_eq!(
        service.inner.rates.window(),
        five(),
        "the origin keeps its window"
    );
    assert!(
        built
            .inner
            .rates
            .charge_query(client, Transport::Udp, &limits, now)
            .is_ok()
    );
    assert!(
        service
            .inner
            .rates
            .charge_query(client, Transport::Udp, &limits, now)
            .is_err(),
        "and its counts"
    );
}

/// Numbers for the property, from a seed, so a failure names the seed that makes it again.
struct Draws(u64);

impl Draws {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        mix(self.0) % bound.max(1)
    }
}

/// What one key does, written from the events alone: a window starts at the first query it
/// counts, it ends at that start plus the length in force at a query, and a query passes where
/// the window holds fewer than the limit times the minutes in force.
#[derive(Default)]
struct Model {
    start: Option<Instant>,
    count: u32,
}

impl Model {
    fn query(&mut self, now: Instant, minutes: u8, limit: u32) -> bool {
        let ended = self.start.is_some_and(|start| {
            now.saturating_duration_since(start) >= Duration::from_secs(60 * u64::from(minutes))
        });
        if ended || self.start.is_none() {
            self.start = Some(now);
            self.count = 0;
        }
        let passes = self.count < limit * u32::from(minutes);
        if passes {
            self.count += 1;
        }
        passes
    }
}

/// For random limits, windows, changes of the window and queries, each decision of the table is
/// the decision of the model, the table keeps the count of the model, and the count that the
/// table keeps never passes the limit times the longest minutes of the calls since the table
/// last started the window. The times land on both sides
/// of the end of the window under the length before a change and the length after it, for
/// changes both ways. Breaks: `>` for `>=` in `refusing`, a roll of one
/// minute, and a `Budget::of` that does not multiply.
#[test]
fn a_key_never_passes_its_limit_times_its_minutes() {
    let client = ip("192.0.2.1");
    let address = Key::Address(client);
    for seed in 0..300u64 {
        let mut draws = Draws(seed);
        let table = RateTable::default();
        let limit = 1 + draws.below(5) as u32;
        let mut model = Model::default();
        let (mut minutes, mut before) = (1u8, 1u8);
        let mut now = Instant::now();
        let (mut since_seen, mut widest_seen) = (None, 0u8);
        for step in 0..60 {
            match draws.below(10) {
                0 | 1 => {
                    before = minutes;
                    minutes = [1, 2, 3, 5, 60, 1 + draws.below(60) as u8][draws.below(6) as usize];
                    table.set_window(Window::of_minutes(minutes));
                }
                2..=4 => {
                    let length = |minutes: u8| Duration::from_secs(60 * u64::from(minutes));
                    let around = |end: Instant, draws: &mut Draws| match draws.below(3) {
                        0 => end - Duration::from_secs(1),
                        1 => end,
                        _ => end + Duration::from_secs(1),
                    };
                    let next = match (draws.below(3), model.start) {
                        (0, Some(start)) => around(start + length(minutes), &mut draws),
                        (1, Some(start)) => around(start + length(before), &mut draws),
                        _ => now + Duration::from_secs(draws.below(181)),
                    };
                    now = now.max(next);
                }
                _ => {
                    let burst = 1 + draws.below(2 * u64::from(limit) * u64::from(minutes) + 2);
                    for call in 0..burst {
                        let passed = table
                            .charge_query(client, Transport::Udp, &limits(limit), now)
                            .is_ok();
                        let expected = model.query(now, minutes, limit);
                        assert_eq!(passed, expected, "seed {seed}, step {step}, call {call}");
                    }
                    let kept = entry(&table, address);
                    assert_eq!(kept.queries, model.count, "seed {seed}");
                    // The bound, read from the table alone: the longest window of the calls
                    // since the table last started the window of the key.
                    if since_seen != Some(kept.since) {
                        since_seen = Some(kept.since);
                        widest_seen = 0;
                    }
                    widest_seen = widest_seen.max(minutes);
                    assert!(
                        kept.queries <= limit * u32::from(widest_seen),
                        "seed {seed}, step {step}"
                    );
                }
            }
        }
    }
}

/// A reload stores the window and the policy under one write guard. While a call of the table
/// holds its read, the reload puts neither in force, and once the read ends both go in force.
/// The reload runs in a worker with deadlines, and the read is let go before the join, so a
/// broken reload fails the test rather than hangs it. Break: put the policy
/// in force before `set_window_and` in `reload_as`.
#[test]
fn a_reload_puts_its_window_and_its_policy_in_force_under_one_guard() {
    let service = crate::DnsService::new();
    let held = service.inner.rates.read();
    let (done, finished) = std::sync::mpsc::sync_channel(1);
    let worker = {
        let service = service.clone();
        std::thread::spawn(move || {
            service.reload(
                tadoru_core::Revision::new(1),
                crate::Settings {
                    rate_window: five(),
                    ..crate::Settings::default()
                },
            );
            let _ = done.send(());
        })
    };
    let early = finished.recv_timeout(Duration::from_millis(300));
    let revision = service.revision();
    drop(held);
    let ended = early.is_ok() || finished.recv_timeout(Duration::from_secs(5)).is_ok();
    // A worker whose end did not come is not joined, so the test fails and does not hang.
    assert!(ended, "the reload did not end after the call");
    worker.join().unwrap();
    assert!(
        early.is_err(),
        "the reload ended while a call held the window"
    );
    assert_eq!(
        revision, 0,
        "the policy went in force while a call held the window"
    );
    assert_eq!(
        (service.revision(), service.inner.rates.window()),
        (tadoru_core::Revision::new(1), five())
    );
}

// The grouping of the clients.

fn grouped(v4: u8, v6: u8) -> Grouping {
    Grouping::of_lengths(v4, v6)
}

/// The key of the prefix of `client` under `grouping`.
fn prefix_key(client: &str, grouping: Grouping) -> Key {
    Key::Prefix(prefix_within(ip(client), grouping))
}

/// The counts of now of `key`, or `None` where the table holds no entry for it.
fn live(table: &RateTable, key: Key) -> Option<(u32, u32)> {
    table
        .lock(key)
        .spends
        .get(&key)
        .map(|spend| (spend.in_flight, spend.open))
}

/// The counts of the window of `key`: queries, resolutions and connections.
fn spent(table: &RateTable, key: Key) -> (u32, u32, u32) {
    let spend = entry(table, key);
    (spend.queries, spend.resolutions, spend.connections)
}

/// The counts of now of the shared bucket of the shard of `key`.
fn shared_live(table: &RateTable, key: Key) -> (u32, u32) {
    let keys = table.lock(key);
    (keys.shared.in_flight, keys.shared.open)
}

/// Lengths that are not whole octets mask both sides of their edge, in both families, and the
/// length is kept. `prefix_of` keeps its `/24` and `/56`, and `of_lengths` holds each length
/// to its range. The expected prefixes are written by hand. Breaks: a mask of
/// `32 - length` ones from the right; `prefix_of` through a grouping other than the default.
#[test]
fn a_prefix_masks_lengths_that_are_not_whole_octets() {
    let cases: [(&str, (u8, u8), &str, u8); 14] = [
        ("192.0.31.255", (20, 56), "192.0.16.0", 20),
        ("192.0.32.0", (20, 56), "192.0.32.0", 20),
        ("192.0.15.255", (20, 56), "192.0.0.0", 20),
        ("10.127.255.255", (9, 56), "10.0.0.0", 9),
        ("10.128.0.0", (9, 56), "10.128.0.0", 9),
        ("10.200.1.1", (8, 56), "10.0.0.0", 8),
        ("192.0.2.7", (32, 56), "192.0.2.7", 32),
        ("2001:db8:abcf:ffff::1", (24, 44), "2001:db8:abc0::", 44),
        ("2001:db8:abd0::", (24, 44), "2001:db8:abd0::", 44),
        ("2001:db8:7fff:ffff::", (24, 33), "2001:db8::", 33),
        ("2001:db8:8000::", (24, 33), "2001:db8:8000::", 33),
        ("2001:db8:ffff::1", (24, 32), "2001:db8::", 32),
        ("2001:db8::1:7", (24, 128), "2001:db8::1:7", 128),
        ("2001:db8:0:1ff::", (24, 63), "2001:db8:0:1fe::", 63),
    ];
    for (client, (v4, v6), first, length) in cases {
        assert_eq!(
            prefix_within(ip(client), grouped(v4, v6)),
            Prefix {
                first: ip(first),
                length,
            },
            "{client} at {v4}/{v6}"
        );
    }
    assert_eq!(prefix_of(ip("192.0.2.255")), ip("192.0.2.0"));
    assert_eq!(prefix_of(ip("192.0.3.0")), ip("192.0.3.0"));
    assert_eq!(prefix_of(ip("2001:db8:0:ff::1")), ip("2001:db8::"));
    assert_eq!(prefix_of(ip("2001:db8:0:100::")), ip("2001:db8:0:100::"));
    let held = Grouping::of_lengths(7, 31);
    assert_eq!((held.v4(), held.v6()), (8, 32));
    let held = Grouping::of_lengths(33, 129);
    assert_eq!((held.v4(), held.v6()), (32, 128));
}

/// Nine addresses of one `/24` at their limit of 10: the default holds them to 80 between them,
/// and the refusal names the prefix and its length. At `"32/128"` each is counted apart, so all
/// 90 pass. The same for nine addresses of one `/56`. Break: `charge_both` keys the prefix by
/// `prefix_of`.
#[test]
fn with_32_128_two_addresses_of_one_24_are_counted_apart() {
    let now = Instant::now();
    for (hosts, first, length) in [
        (
            (1..=9)
                .map(|host| format!("192.0.2.{host}"))
                .collect::<Vec<_>>(),
            "192.0.2.0",
            24,
        ),
        (
            (1..=9)
                .map(|host| format!("2001:db8:0:1::{host}"))
                .collect(),
            "2001:db8::",
            56,
        ),
    ] {
        let table = RateTable::with_shape(Window::ONE_MINUTE, Grouping::DEFAULT);
        let answered: u32 = hosts[..8]
            .iter()
            .map(|host| charge_times(&table, host, 10, 10, now))
            .sum();
        assert_eq!(answered, 80, "{first}");
        let over = table
            .charge_query(ip(&hosts[8]), Transport::Udp, &limits(10), now)
            .unwrap_err();
        assert_eq!(
            (over.scope, over.key, over.length),
            (Scope::Prefix, ip(first), length)
        );
        let over = table
            .charge_query(ip(&hosts[0]), Transport::Udp, &limits(10), now)
            .unwrap_err();
        let whole = if length == 24 { 32 } else { 128 };
        assert_eq!(
            (over.scope, over.key, over.length),
            (Scope::Address, ip(&hosts[0]), whole)
        );

        let apart = RateTable::with_shape(Window::ONE_MINUTE, grouped(32, 128));
        let answered: u32 = hosts
            .iter()
            .map(|host| charge_times(&apart, host, 10, 10, now))
            .sum();
        assert_eq!(answered, 90, "{first} at 32/128");
    }
}

/// At `"32/128"` a hold is for its address alone, and at the default for its `/24`. A regroup
/// clears the holds, and a costly failure that ends after it holds under the new grouping, as
/// old work does that finishes after a reload. A regroup to the grouping in
/// force keeps them. Break: `hold` keys by `prefix_of`.
#[test]
fn with_32_128_two_addresses_are_suppressed_apart() {
    let now = Instant::now();
    let asked = question("slow.example.com");
    let apart = Suppressed::grouped(grouped(32, 128));
    apart.hold(ip("192.0.2.1"), &asked, FIRST, now);
    assert!(apart.holds(ip("192.0.2.1"), &asked, FIRST, now));
    assert!(
        !apart.holds(ip("192.0.2.2"), &asked, FIRST, now),
        "its neighbour"
    );

    let together = Suppressed::default();
    together.hold(ip("192.0.2.1"), &asked, FIRST, now);
    assert!(
        together.holds(ip("192.0.2.2"), &asked, FIRST, now),
        "the control"
    );
    together.regroup(Grouping::DEFAULT, FIRST);
    assert!(
        together.holds(ip("192.0.2.2"), &asked, FIRST, now),
        "no change"
    );
    together.regroup(grouped(32, 128), FIRST);
    assert!(
        !together.holds(ip("192.0.2.1"), &asked, FIRST, now),
        "cleared"
    );
    together.hold(ip("192.0.2.1"), &asked, FIRST, now);
    assert!(together.holds(ip("192.0.2.1"), &asked, FIRST, now));
    assert!(
        !together.holds(ip("192.0.2.2"), &asked, FIRST, now),
        "a late hold reads the grouping in force"
    );
}

/// `10.0.0.0/8` and `10.0.0.0/24` have one first address and are two keys: the `/24` at its
/// limit leaves the `/8` its whole budget. Break: a `Key::Prefix` of the first address alone.
#[test]
fn ten_slash_eight_and_ten_slash_twenty_four_are_two_keys() {
    let table = RateTable::holding(16, 1);
    let now = Instant::now();
    let narrow = prefix_key("10.0.0.1", grouped(24, 56));
    let wide = prefix_key("10.0.0.1", grouped(8, 56));
    let (Key::Prefix(one), Key::Prefix(two)) = (narrow, wide) else {
        panic!("two prefixes");
    };
    assert_eq!(one.first, two.first);
    let charge = |key: Key| {
        (0..100)
            .filter(|_| {
                table
                    .lock(key)
                    .charge(key, Cost::Query(Bar::Other), queries(10), Full::Skip, now)
                    .is_ok()
            })
            .count()
    };
    assert_eq!(charge(narrow), 80);
    assert_eq!(charge(wide), 80, "a key of its own");
}

/// A table of one shard with room for three: one resolution of 192.0.2.1 holds its address and
/// its `/24`, and one of 198.51.100.1 holds its address alone, its prefix skipped.
fn skipped_prefix(table: &Arc<RateTable>, now: Instant) -> (Permit, Permit) {
    let limits = resolving(100, 100);
    let first = table
        .start_resolution(ip("192.0.2.1"), &limits, now)
        .unwrap();
    let skipped = table
        .start_resolution(ip("198.51.100.1"), &limits, now)
        .unwrap();
    assert_eq!(
        skipped.held.as_ref().map(|held| held.charged),
        Some(Charged {
            address: Landed::Tracked,
            prefix: Landed::Skipped,
        })
    );
    (first, skipped)
}

/// A permit whose prefix was skipped gives nothing to the entry that the prefix gets later in
/// the same epoch, because that entry never held its count. Break: give back to a skipped
/// prefix in the epoch of the charge.
#[test]
fn a_skipped_prefix_gives_nothing_to_a_later_prefix_entry() {
    let table = Arc::new(RateTable::holding(3, 1));
    let now = Instant::now();
    let (first, skipped) = skipped_prefix(&table, now);
    drop(first);
    // The two entries of 192.0.2.1 can go now, so the next resolution of the `/24` of
    // 198.51.100.1 makes its address and its prefix.
    let later = table
        .start_resolution(ip("198.51.100.2"), &resolving(100, 100), now)
        .unwrap();
    let prefix = prefix_key("198.51.100.1", Grouping::DEFAULT);
    assert_eq!(live(&table, prefix), Some((1, 0)));
    drop(skipped);
    assert_eq!(live(&table, prefix), Some((1, 0)), "the later count stays");
    drop(later);
    assert_eq!(live(&table, prefix), Some((0, 0)));
}

/// Across a regroup, the same permit gives back to the new prefix of its address, which the
/// regroup gave its count, though its old prefix was skipped. A permit of the shared bucket
/// gives back to the bucket alone. Breaks: the row of an older epoch reads the landing of the
/// prefix, and a regroup that keeps the epoch.
#[test]
fn a_skipped_prefix_across_a_regroup_gives_back_to_the_new_prefix() {
    let table = Arc::new(RateTable::holding(3, 1));
    let now = Instant::now();
    let limits = resolving(100, 100);
    let (first, skipped) = skipped_prefix(&table, now);
    table.regroup(grouped(16, 56), &limits, now).unwrap();
    let wide = prefix_key("198.51.100.1", grouped(16, 56));
    assert_eq!(live(&table, wide), Some((1, 0)), "from its address");
    assert_eq!(table.len(), 4, "two addresses and two live prefixes");
    drop(skipped);
    assert_eq!(live(&table, wide), Some((0, 0)));
    assert_eq!(live(&table, Key::Address(ip("198.51.100.1"))), Some((0, 0)));
    drop(first);
    assert_eq!(
        live(&table, prefix_key("192.0.2.1", grouped(16, 56))),
        Some((0, 0))
    );

    // The shared bucket: a table of room for two, both live.
    let table = Arc::new(RateTable::holding(2, 1));
    let first = table
        .start_resolution(ip("192.0.2.1"), &limits, now)
        .unwrap();
    let shared = table
        .start_resolution(ip("203.0.113.1"), &limits, now)
        .unwrap();
    let address = Key::Address(ip("203.0.113.1"));
    assert_eq!(shared_live(&table, address), (1, 0));
    table.regroup(grouped(16, 56), &limits, now).unwrap();
    let other = prefix_key("192.0.2.1", grouped(16, 56));
    assert_eq!(live(&table, other), Some((1, 0)));
    drop(shared);
    assert_eq!(shared_live(&table, address), (0, 0));
    assert_eq!(live(&table, other), Some((1, 0)), "no prefix changed");
    assert_eq!(
        live(&table, prefix_key("203.0.113.1", grouped(16, 56))),
        None
    );
    drop(first);
}

/// A regroup to `"32/128"` on a full shard of resolutions running and a connection open keeps
/// every live prefix, past the bound, and each permit gives back to it. Then the shard holds
/// more than its bound, and a new address lands in the shared bucket rather than in a place
/// that an eviction made. Rounds of charges, drops and regroups hold the
/// addresses to the bound, with exact counts of now. Breaks: a bound on the live prefixes of a
/// regroup; an entry made after an eviction that left the shard full.
#[test]
fn a_regroup_on_a_full_table_keeps_every_live_prefix() {
    let table = Arc::new(RateTable::holding(4, 1));
    let now = Instant::now();
    let resolutions = resolving(100, 100);
    let held = vec![
        table
            .start_resolution(ip("192.0.2.1"), &resolutions, now)
            .unwrap(),
        table
            .start_resolution(ip("192.0.2.2"), &resolutions, now)
            .unwrap(),
        table
            .open_connection(ip("198.51.100.1"), &connecting(20), now)
            .unwrap(),
    ];
    assert_eq!(
        table.len(),
        4,
        "three addresses and one prefix, the second skipped"
    );
    let apart = grouped(32, 128);
    let regrouped = table.regroup(apart, &resolutions, now).unwrap();
    assert_eq!((regrouped.kept, regrouped.dropped), (3, 0));
    assert_eq!(table.len(), 6, "past the bound of four");
    for (client, counts) in [
        ("192.0.2.1", (1, 0)),
        ("192.0.2.2", (1, 0)),
        ("198.51.100.1", (0, 1)),
    ] {
        assert_eq!(
            live(&table, prefix_key(client, apart)),
            Some(counts),
            "{client}"
        );
    }
    drop(held);
    for client in ["192.0.2.1", "192.0.2.2", "198.51.100.1"] {
        assert_eq!(
            live(&table, prefix_key(client, apart)),
            Some((0, 0)),
            "{client}"
        );
        assert_eq!(
            live(&table, Key::Address(ip(client))),
            Some((0, 0)),
            "{client}"
        );
    }

    // Six entries, each one evictable now: one eviction leaves five, which is still past four.
    let newcomer = ip("203.0.113.1");
    let shared = table.start_resolution(newcomer, &resolutions, now).unwrap();
    assert_eq!(table.len(), 5, "one entry went, and none came");
    assert_eq!(live(&table, Key::Address(newcomer)), None);
    assert_eq!(shared_live(&table, Key::Address(newcomer)), (1, 0));
    drop(shared);

    let many = resolving(10_000, 1_000);
    let mut draws = Draws(7);
    for round in 0..40u32 {
        let grouping =
            [grouped(32, 128), Grouping::DEFAULT, grouped(16, 48)][draws.below(3) as usize];
        let permits: Vec<Permit> = (0..3)
            .map(|_| {
                let client =
                    IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | (draws.below(1 << 16) as u32)));
                table.start_resolution(client, &many, now).unwrap()
            })
            .collect();
        let _ = table.regroup(grouping, &many, now);
        let addresses = lock(&table.shards[0])
            .spends
            .keys()
            .filter(|key| matches!(key, Key::Address(_)))
            .count();
        assert!(addresses <= 4, "round {round}: {addresses} addresses");
        drop(permits);
        let keys = lock(&table.shards[0]);
        assert!(
            keys.spends.values().all(|spend| !spend.is_live()),
            "round {round}"
        );
        assert_eq!((keys.shared.in_flight, keys.shared.open), (0, 0));
    }
}

/// At a full regroup, the prefixes with counts of their window alone fill the room that is
/// left: first those that eviction cannot take under the new limits, then the latest used.
/// From `"8/56"` to the default, ten entries: five addresses of `10.1.0.0/24` at their limit,
/// whose `/24` then holds 50 of its 80 and is pinned, one address of each of `10.3.0.0/24` and
/// `10.2.0.0/24`, asked in that order, and a resolution of 192.0.2.1. With room for one prefix
/// after the live one, the pinned one stays. With room for two, the latest used stays too.
/// The same with a UDP bar of 10 and a bar of 1000, over UDP: the `/24` at 50 is past half of
/// the 80 of UDP and far under half of the 8000 of the others, so the bar of UDP alone pins it.
/// Breaks: an order by the time of use alone; a sort whose budget leaves
/// out the bar of UDP.
#[test]
fn a_full_regroup_keeps_the_pinned_prefixes_first() {
    let t0 = Instant::now();
    for limits in [
        RateLimits::new(10, Vec::new()),
        RateLimits::new(1000, Vec::new()).with_udp_queries(10),
    ] {
        let limits = limits.with_resolutions(100, 100);
        for (most, kept) in [
            (10, ["10.1.0.1"].as_slice()),
            (11, &["10.1.0.1", "10.2.0.1"]),
        ] {
            let case = format!("{limits:?} with room for {most}");
            let table = Arc::new(RateTable::holding(most, 1));
            // An empty table regroups with nothing to build, which sets its grouping.
            table.regroup(grouped(8, 56), &limits, t0).unwrap();
            let udp = Transport::Udp;
            for host in 1..=5 {
                let client = format!("10.1.0.{host}");
                assert_eq!(
                    ask_over(&table, &client, udp, &limits, 11, t0),
                    10,
                    "{case}"
                );
            }
            ask_over(
                &table,
                "10.3.0.1",
                udp,
                &limits,
                1,
                t0 + Duration::from_secs(1),
            );
            ask_over(
                &table,
                "10.2.0.1",
                udp,
                &limits,
                1,
                t0 + Duration::from_secs(2),
            );
            let running = table
                .start_resolution(ip("192.0.2.1"), &limits, t0 + Duration::from_secs(3))
                .unwrap();
            assert_eq!(table.len(), 10, "{case}");
            let at = t0 + Duration::from_secs(4);
            let regrouped = table.regroup(Grouping::DEFAULT, &limits, at).unwrap();
            assert_eq!(regrouped.kept, 1 + kept.len(), "{case}");
            assert_eq!(regrouped.dropped, 3 - kept.len(), "{case}");
            for client in ["10.1.0.1", "10.2.0.1", "10.3.0.1"] {
                let key = prefix_key(client, Grouping::DEFAULT);
                let held = table.lock(key).spends.contains_key(&key);
                assert_eq!(held, kept.contains(&client), "{client}, {case}");
            }
            assert_eq!(
                spent(&table, prefix_key("10.1.0.1", Grouping::DEFAULT)),
                (50, 0, 0),
                "{case}"
            );
            drop(running);
        }
    }
}

/// One window of one minute: 192.0.2.1 asks 3 queries at three minutes, and 192.0.2.2 asks 2
/// at the start and holds a resolution. At six minutes the window becomes five minutes and
/// the grouping a `/16`. The regroup rolls each address with five minutes: the window of the
/// first runs on, and the second's ended, though its resolution still counts. The new `/16`
/// holds 3 queries, no resolution of its window and the one in flight, from six minutes on.
/// Break: a roll with one minute, or none.
#[test]
fn a_regroup_rolls_with_the_new_window() {
    let table = Arc::new(RateTable::default());
    let t0 = Instant::now();
    let limits = RateLimits::new(10, Vec::new()).with_resolutions(10, 10);
    charge_times(&table, "192.0.2.2", 10, 2, t0);
    let running = table
        .start_resolution(ip("192.0.2.2"), &limits, t0)
        .unwrap();
    charge_times(&table, "192.0.2.1", 10, 3, t0 + 3 * MINUTE);
    table.set_window(five());
    let at = t0 + 6 * MINUTE;
    table.regroup(grouped(16, 56), &limits, at).unwrap();
    let first = Key::Address(ip("192.0.2.1"));
    let second = Key::Address(ip("192.0.2.2"));
    assert_eq!(spent(&table, first), (3, 0, 0));
    assert_eq!(spent(&table, second), (0, 0, 0), "its window ended");
    assert_eq!(
        live(&table, second),
        Some((1, 0)),
        "and its resolution counts"
    );
    let wide = prefix_key("192.0.2.1", grouped(16, 56));
    assert_eq!(spent(&table, wide), (3, 0, 0));
    assert_eq!(live(&table, wide), Some((1, 0)));
    assert_eq!(entry(&table, wide).since, at);
    drop(running);
    assert_eq!(live(&table, wide), Some((0, 0)));
}

/// A worked case: 1000 queries of one address at its limit of 1000, then at 30 seconds a
/// regroup to `"32/128"` and a limit of 10, so 80 for the prefix. At 61 seconds the address
/// rolled, and its own prefix, whose window started at the regroup with the 1000, still
/// refuses. At 91 seconds that window ends too. So `"32/128"` stops the grouping of two
/// addresses, and the counts that a change carries can refuse for one window.
#[test]
fn the_counts_that_a_regroup_carries_refuse_for_one_window() {
    let table = RateTable::default();
    let t0 = Instant::now();
    assert_eq!(charge_times(&table, "192.0.2.1", 1000, 1000, t0), 1000);
    table
        .regroup(grouped(32, 128), &limits(10), t0 + Duration::from_secs(30))
        .unwrap();
    let over = table
        .charge_query(
            ip("192.0.2.1"),
            Transport::Udp,
            &limits(10),
            t0 + Duration::from_secs(61),
        )
        .unwrap_err();
    assert_eq!(
        (over.scope, over.key, over.length),
        (Scope::Prefix, ip("192.0.2.1"), 32)
    );
    assert!(
        table
            .charge_query(
                ip("192.0.2.1"),
                Transport::Udp,
                &limits(10),
                t0 + Duration::from_secs(91)
            )
            .is_ok()
    );
}

/// Three regroups, the last back to the grouping of the charge, and a second permit of the
/// last epoch on the same address. Each count is asserted before the last drop, so a
/// saturating subtraction cannot hide a wrong refund. A drop before a regroup leaves the new
/// prefix with nothing of now. Breaks: an older permit that gives back to the prefix it
/// charged; a regroup that keeps the epoch.
#[test]
fn a_permit_gives_back_across_many_regroups() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let limits = resolving(100, 100);
    let client = ip("192.0.2.1");
    let address = Key::Address(client);
    let old = table.start_resolution(client, &limits, now).unwrap();
    for grouping in [grouped(16, 56), grouped(32, 128), Grouping::DEFAULT] {
        table.regroup(grouping, &limits, now).unwrap();
    }
    assert_eq!(table.grouping(), (Grouping::DEFAULT, 3));
    let new = table.start_resolution(client, &limits, now).unwrap();
    let prefix = prefix_key("192.0.2.1", Grouping::DEFAULT);
    assert_eq!(
        (live(&table, address), live(&table, prefix)),
        (Some((2, 0)), Some((2, 0)))
    );
    drop(old);
    assert_eq!(
        (live(&table, address), live(&table, prefix)),
        (Some((1, 0)), Some((1, 0)))
    );
    drop(new);
    assert_eq!(
        (live(&table, address), live(&table, prefix)),
        (Some((0, 0)), Some((0, 0)))
    );

    // A drop, then a regroup: the new prefix holds the count of the window and nothing of now.
    let gone = table.start_resolution(client, &limits, now).unwrap();
    drop(gone);
    table.regroup(grouped(16, 56), &limits, now).unwrap();
    let wide = prefix_key("192.0.2.1", grouped(16, 56));
    assert_eq!(live(&table, wide), Some((0, 0)));
    assert_eq!(spent(&table, wide), (0, 3, 0));
}

/// How long a test waits for a step that has to come.
const STEP: Duration = Duration::from_secs(5);

/// How long a test waits to see that a step does not come.
const QUIET: Duration = Duration::from_millis(300);

/// A drop paused at `stage`, under its read of the shape, and a regroup in another worker.
/// The regroup cannot end until the drop goes on, and the counts end exact. Every wait has a
/// deadline, the drop is let go before any assert, and a worker is joined only once its end
/// came, so a broken table fails the test and does not hang it.
fn a_regroup_waits_for_a_drop_paused_at(stage: Stage) {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let limits = resolving(100, 100);
    let permit = table
        .start_resolution(ip("192.0.2.1"), &limits, now)
        .unwrap();
    let (paused, at_pause) = std::sync::mpsc::sync_channel(1);
    let (resume, resumed) = std::sync::mpsc::sync_channel::<()>(1);
    let resumed = Mutex::new(resumed);
    set_hook(&table, move |_, at| {
        if at == stage {
            let _ = paused.send(());
            let _ = lock_held(&resumed).recv_timeout(STEP);
        }
    });
    let (dropped, drop_ended) = std::sync::mpsc::sync_channel(1);
    let dropping = std::thread::spawn(move || {
        drop(permit);
        let _ = dropped.send(());
    });
    let reached = at_pause.recv_timeout(STEP);
    // The drop is paused here. Its read of the shape has to be held, whatever the scheduler
    // does with the regroup below, so the write side is refused now. A
    // guard that the probe gets drops at once, at the end of this statement.
    let held = matches!(
        table.shape.try_write(),
        Err(std::sync::TryLockError::WouldBlock)
    );
    let (regrouped, regroup_ended) = std::sync::mpsc::sync_channel(1);
    let regrouping = {
        let table = Arc::clone(&table);
        let limits = limits.clone();
        std::thread::spawn(move || {
            let _ = table.regroup(grouped(16, 56), &limits, now);
            let _ = regrouped.send(());
        })
    };
    let early = regroup_ended.recv_timeout(QUIET);
    let _ = resume.send(());
    let drop_end = drop_ended.recv_timeout(STEP);
    let regroup_end = match early {
        Ok(()) => Ok(()),
        Err(_) => regroup_ended.recv_timeout(STEP),
    };
    *lock_held(&table.hook) = None;
    if drop_end.is_ok() {
        dropping.join().unwrap();
    }
    if regroup_end.is_ok() {
        regrouping.join().unwrap();
    }
    assert!(reached.is_ok(), "the drop did not reach {stage:?}");
    assert!(
        held,
        "the drop paused at {stage:?} held no read of the shape"
    );
    assert!(
        early.is_err(),
        "the regroup ended while a drop was paused at {stage:?}"
    );
    assert!(
        drop_end.is_ok() && regroup_end.is_ok(),
        "a worker did not end"
    );
    assert_eq!(table.grouping().1, 1);
    assert_eq!(live(&table, Key::Address(ip("192.0.2.1"))), Some((0, 0)));
    let wide = prefix_key("192.0.2.1", grouped(16, 56));
    assert_eq!(live(&table, wide), Some((0, 0)));
    assert_eq!(
        live(&table, prefix_key("192.0.2.1", Grouping::DEFAULT)),
        None
    );
}

/// A drop paused after it read the epoch holds off the regroup. Break: a drop that reads the
/// epoch with no read held across its counts, which leaves the new prefix at 1 for ever.
#[test]
fn a_regroup_waits_for_a_drop_after_its_snapshot() {
    a_regroup_waits_for_a_drop_paused_at(Stage::Snapshot);
}

/// A drop paused between its address and its prefix holds off the regroup too. Break: a read
/// let go after the address.
#[test]
fn a_regroup_waits_for_a_drop_between_its_two_keys() {
    a_regroup_waits_for_a_drop_paused_at(Stage::Address);
}

/// The text of a panic that `f` ends with, or `None` where it ends. For the tests of the
/// tripwire, which a debug build alone has.
#[cfg(debug_assertions)]
fn panic_of(f: impl FnOnce()) -> Option<String> {
    let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    ended.err().map(|cause| {
        cause
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| cause.downcast_ref::<&str>().map(ToString::to_string))
            .unwrap_or_default()
    })
}

/// A counted permit dropped inside a call, under its read of the shape, panics in a debug build
/// rather than waits for a writer that waits for it. The mark goes with the read, so a drop
/// after the call gives back as it should. Break: a `ShapeRead` with no mark.
#[cfg(debug_assertions)]
#[test]
fn a_permit_dropped_under_a_read_of_its_table_panics() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let resolutions = resolving(100, 100);
    let inside = Arc::new(Mutex::new(Some(
        table
            .start_resolution(ip("192.0.2.1"), &resolutions, now)
            .unwrap(),
    )));
    let held = Arc::clone(&inside);
    set_hook(&table, move |_, stage| {
        if stage == Stage::Between {
            drop(lock_held(&held).take());
        }
    });
    let panicked = panic_of(|| {
        let _ = table.charge_query(ip("198.51.100.1"), Transport::Udp, &limits(10), now);
    });
    *lock_held(&table.hook) = None;
    assert!(
        panicked.is_some_and(|text| text.contains("dropped while its thread holds")),
        "no panic of the tripwire"
    );
    // A permit of another table dropped under this table's read does not trip it.
    let other = Arc::new(RateTable::default());
    let theirs = other
        .start_resolution(ip("192.0.2.1"), &resolutions, now)
        .unwrap();
    let shape = table.read();
    drop(theirs);
    drop(shape);
    let after = table
        .start_resolution(ip("192.0.2.1"), &resolutions, now)
        .unwrap();
    drop(after);
    assert_eq!(
        live(&table, Key::Address(ip("192.0.2.1"))),
        Some((1, 0)),
        "the permit that panicked"
    );
    assert_eq!(live(&other, Key::Address(ip("192.0.2.1"))), Some((0, 0)));
}

/// A counted permit dropped in the publication of `set_shape_and`, under the write guard,
/// panics in a debug build, and the mark goes on unwind, so the next drop on that thread gives
/// back. Without the mark the drop waits for its own write guard, so the whole case runs in a
/// worker, and the test waits for its answer with a deadline and touches the table only once
/// the answer came. Break: a `set_shape_and` with no mark, which then fails at the deadline.
#[cfg(debug_assertions)]
#[test]
fn a_permit_dropped_in_a_publication_panics() {
    let table = Arc::new(RateTable::default());
    let (answer, answered) = std::sync::mpsc::sync_channel(1);
    let worker = {
        let table = Arc::clone(&table);
        std::thread::spawn(move || {
            let now = Instant::now();
            let limits = resolving(100, 100);
            let inside = table
                .start_resolution(ip("192.0.2.1"), &limits, now)
                .unwrap();
            let suppressed = Suppressed::default();
            let panicked = panic_of(|| {
                table.set_shape_and(
                    Window::ONE_MINUTE,
                    Grouping::DEFAULT,
                    &limits,
                    (&suppressed, FIRST),
                    || {
                        drop(inside);
                    },
                );
            });
            let next = table
                .start_resolution(ip("192.0.2.2"), &limits, now)
                .unwrap();
            drop(next);
            let _ = answer.send(panicked);
        })
    };
    let panicked = answered.recv_timeout(STEP);
    assert!(
        panicked.is_ok(),
        "the publication hung on the drop of a permit"
    );
    worker.join().unwrap();
    assert!(
        panicked
            .unwrap()
            .is_some_and(|text| text.contains("dropped while its thread holds")),
        "no panic of the tripwire"
    );
    assert_eq!(live(&table, Key::Address(ip("192.0.2.2"))), Some((0, 0)));
}

/// The same case with two permits: the first panics, and the unwind drops the second under the
/// same write guard. The second skips its release rather than wait for the lock of its own
/// thread, so the worker ends, the panic of the first is the one that comes back, and the
/// counts of both stay. The case runs in a worker with a deadline. Break: a check that lets a
/// permit take the lock during any unwind, which then fails at the deadline.
#[cfg(debug_assertions)]
#[test]
fn two_permits_dropped_in_a_publication_panic_once_and_end() {
    let table = Arc::new(RateTable::default());
    let (answer, answered) = std::sync::mpsc::sync_channel(1);
    let worker = {
        let table = Arc::clone(&table);
        std::thread::spawn(move || {
            let now = Instant::now();
            let limits = resolving(100, 100);
            let both: Vec<Permit> = ["192.0.2.1", "198.51.100.1"]
                .iter()
                .map(|client| table.start_resolution(ip(client), &limits, now).unwrap())
                .collect();
            let suppressed = Suppressed::default();
            let panicked = panic_of(|| {
                table.set_shape_and(
                    Window::ONE_MINUTE,
                    Grouping::DEFAULT,
                    &limits,
                    (&suppressed, FIRST),
                    || {
                        drop(both);
                    },
                );
            });
            let _ = answer.send(panicked);
        })
    };
    let panicked = answered.recv_timeout(STEP);
    assert!(
        panicked.is_ok(),
        "the unwind hung on the drop of the second permit"
    );
    worker.join().unwrap();
    assert!(
        panicked
            .unwrap()
            .is_some_and(|text| text.contains("dropped while its thread holds")),
        "not the panic of the first permit"
    );
    for client in ["192.0.2.1", "198.51.100.1"] {
        assert_eq!(
            live(&table, Key::Address(ip(client))),
            Some((1, 0)),
            "{client}"
        );
    }
}

/// The warning line of a refusal names its length: 24 for the `/24` of the default, and 32 for
/// an address. The capture keeps a second subscriber registered, so a thread
/// of another test that meets the line first cannot make its interest "never" for this
/// capture. Break: take `length` out of the line in `note_limited`.
#[test]
fn the_line_of_a_refusal_names_its_length() {
    use std::io::Write;
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);
    impl Write for Kept {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            lock_held(&self.0).extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self {
            self.clone()
        }
    }
    static BESIDE: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    BESIDE.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new()));

    let table = RateTable::default();
    let now = Instant::now();
    for host in 1..=8 {
        charge_times(&table, &format!("192.0.2.{host}"), 10, 10, now);
    }
    let prefix = table
        .charge_query(ip("192.0.2.9"), Transport::Udp, &limits(10), now)
        .unwrap_err();
    let address = table
        .charge_query(ip("192.0.2.1"), Transport::Udp, &limits(10), now)
        .unwrap_err();
    assert!(
        prefix.first && address.first,
        "both are the first of their window"
    );
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        crate::note_limited(prefix);
        crate::note_limited(address);
    });
    let logged = String::from_utf8_lossy(&lock_held(&kept.0)).into_owned();
    let lines: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("a client reached a rate limit"))
        .collect();
    assert_eq!(lines.len(), 2, "{logged}");
    assert!(
        lines[0].contains("key=192.0.2.0") && lines[0].contains("length=24"),
        "{}",
        lines[0]
    );
    assert!(
        lines[1].contains("key=192.0.2.1") && lines[1].contains("length=32"),
        "{}",
        lines[1]
    );
}

/// The publication of `set_shape_and` comes last: by then the new prefixes are built, and the
/// suppression reads the new grouping. The checks run inside the publication
/// and come back out, so no assert fails under the write guard. Break: the regroup of the
/// suppression after `publish`.
#[test]
fn the_publication_comes_after_the_regroup_and_the_suppression() {
    let table = Arc::new(RateTable::default());
    let now = Instant::now();
    let limits = resolving(100, 100);
    let permit = table
        .start_resolution(ip("192.0.2.1"), &limits, now)
        .unwrap();
    let suppressed = Suppressed::default();
    let apart = grouped(32, 128);
    let wide = prefix_key("192.0.2.1", apart);
    let (built, grouping) =
        table.set_shape_and(five(), apart, &limits, (&suppressed, FIRST), || {
            (live(&table, wide), suppressed.grouping())
        });
    assert_eq!(built, Some((1, 0)), "the prefixes were built before");
    assert_eq!(grouping, apart, "the suppression was regrouped before");
    assert_eq!(table.grouping(), (apart, 1));
    assert_eq!(table.window(), five());
    // The same shape again: no regroup, and the epoch stays.
    table.set_shape_and(five(), apart, &limits, (&suppressed, FIRST), || ());
    assert_eq!(table.grouping(), (apart, 1));
    drop(permit);
    assert_eq!(live(&table, wide), Some((0, 0)));
}

/// A service regroups at a revision that changes `Settings::rate_prefix`, once, and keeps its epoch at a
/// revision that does not. A builder on a clone gets a table and a suppression of its own, so
/// the grouping of the origin stays. Breaks: no regroup in `set_shape_and`, a regroup at each
/// reload, and a builder that shares the suppression.
#[test]
fn a_revision_puts_its_grouping_in_force_and_a_builder_keeps_its_own() {
    let service = crate::DnsService::new();
    let with = |grouping: Grouping| crate::Settings {
        rate_prefix: grouping,
        ..crate::Settings::default()
    };
    let apart = grouped(32, 128);
    service.reload(tadoru_core::Revision::new(1), with(apart));
    assert_eq!(service.inner.rates.grouping(), (apart, 1));
    assert_eq!(service.inner.suppressed.grouping(), apart);
    service.reload(tadoru_core::Revision::new(2), with(apart));
    assert_eq!(
        service.inner.rates.grouping(),
        (apart, 1),
        "no change, no regroup"
    );

    let other = grouped(16, 48);
    let built = service.clone().built_with(with(other));
    assert_eq!(built.inner.rates.grouping(), (other, 0));
    assert_eq!(built.inner.suppressed.grouping(), other);
    assert_eq!(
        service.inner.rates.grouping(),
        (apart, 1),
        "the origin keeps its table"
    );
    assert_eq!(
        service.inner.suppressed.grouping(),
        apart,
        "and its suppression"
    );
}

/// Each live permit, and where the oracle says its counts of now sit.
struct Live {
    permit: Permit,
    cost: Cost,
    client: IpAddr,
    /// Whether the prefix of the grouping in force holds its count: its prefix landed
    /// `Tracked` at its charge, or a regroup came after its charge. False for an address in
    /// the shared bucket.
    in_prefix: bool,
    /// Whether its address entry holds its count, rather than the shared bucket.
    tracked: bool,
}

/// For random charges of resolutions and connections over a small table, drops, times and
/// regroups, the counts of now of each entry equal an oracle written from the events alone:
/// an address holds its live permits that were tracked, and a prefix those of them whose
/// prefix under the grouping in force holds them. After each regroup, each prefix holds the
/// sum of its addresses. Each IPv6 `/48` holds the live connections inside it. After the last
/// drop, every count of now is 0, and no `/48` is left. Breaks: a drop that gives back to the
/// prefix of its charge, a regroup that keeps the epoch, and a seat that a drop keeps.
#[test]
fn after_a_regroup_each_prefix_holds_the_sum_of_its_addresses() {
    let groupings = [
        Grouping::DEFAULT,
        grouped(16, 48),
        grouped(32, 128),
        grouped(8, 32),
    ];
    let clients = [
        "192.0.2.1",
        "192.0.2.2",
        "192.0.3.1",
        "192.1.0.1",
        "198.51.100.1",
        "2001:db8::1",
        "2001:db8:0:1::1",
        "2001:db8:1::1",
    ];
    let limits = RateLimits::new(0, Vec::new())
        .with_resolutions(1000, 1000)
        .with_connections(200);
    for seed in 0..300u64 {
        let mut draws = Draws(seed);
        let table = Arc::new(RateTable::holding(2 + draws.below(10) as usize, 1));
        let mut grouping = Grouping::DEFAULT;
        let mut now = Instant::now();
        let mut held: Vec<Live> = Vec::new();
        for step in 0..80 {
            match draws.below(10) {
                0 => {
                    grouping = groupings[draws.below(4) as usize];
                    if table.regroup(grouping, &limits, now).is_none() {
                        continue;
                    }
                    for live in &mut held {
                        live.in_prefix = live.tracked;
                    }
                    // The sum of the addresses, read from the table alone.
                    let keys = lock(&table.shards[0]);
                    let mut sums: HashMap<Prefix, (u32, u32)> = HashMap::new();
                    for (key, spend) in &keys.spends {
                        if let Key::Address(address) = key {
                            let sum = sums.entry(prefix_within(*address, grouping)).or_default();
                            *sum = (sum.0 + spend.in_flight, sum.1 + spend.open);
                        }
                    }
                    for (key, spend) in &keys.spends {
                        if let Key::Prefix(prefix) = key {
                            assert_eq!(
                                (spend.in_flight, spend.open),
                                sums.get(prefix).copied().unwrap_or_default(),
                                "seed {seed}, step {step}, {prefix:?}"
                            );
                        }
                    }
                    // And each sum with a count of now has its entry: a live prefix is
                    // never dropped.
                    for (prefix, sum) in &sums {
                        if *sum != (0, 0) {
                            assert!(
                                keys.spends.contains_key(&Key::Prefix(*prefix)),
                                "seed {seed}, step {step}: {prefix:?} holds {sum:?} and no entry"
                            );
                        }
                    }
                }
                1 => now += Duration::from_secs(draws.below(90)),
                2..=4 if !held.is_empty() => {
                    let at = draws.below(held.len() as u64) as usize;
                    drop(held.swap_remove(at).permit);
                }
                _ => {
                    let client = ip(clients[draws.below(clients.len() as u64) as usize]);
                    let cost = [Cost::Resolution, Cost::Connection][draws.below(2) as usize];
                    let charged = match cost {
                        Cost::Connection => table.open_connection(client, &limits, now),
                        _ => table.start_resolution(client, &limits, now),
                    };
                    let permit = charged.unwrap();
                    let landed = permit.held.as_ref().unwrap().charged;
                    held.push(Live {
                        permit,
                        cost,
                        client,
                        in_prefix: landed.prefix == Landed::Tracked,
                        tracked: landed.address == Landed::Tracked,
                    });
                }
            }
            let count = |cost: Cost, of: &dyn Fn(&Live) -> bool| {
                held.iter()
                    .filter(|live| live.cost == cost && of(live))
                    .count() as u32
            };
            let keys = lock(&table.shards[0]);
            for (key, spend) in &keys.spends {
                let of: Box<dyn Fn(&Live) -> bool> = match *key {
                    Key::Address(address) => {
                        Box::new(move |live: &Live| live.tracked && live.client == address)
                    }
                    Key::Prefix(prefix) => Box::new(move |live: &Live| {
                        live.in_prefix && prefix_within(live.client, grouping) == prefix
                    }),
                };
                assert_eq!(
                    (spend.in_flight, spend.open),
                    (count(Cost::Resolution, &*of), count(Cost::Connection, &*of)),
                    "seed {seed}, step {step}, {key:?}"
                );
            }
            // Each live permit has the entries that hold its count, so no count of now sits
            // in a key that is gone.
            for live in &held {
                if live.tracked {
                    assert!(
                        keys.spends.contains_key(&Key::Address(live.client)),
                        "seed {seed}, step {step}: no entry of {}",
                        live.client
                    );
                }
                if live.in_prefix {
                    let prefix = Key::Prefix(prefix_within(live.client, grouping));
                    assert!(
                        keys.spends.contains_key(&prefix),
                        "seed {seed}, step {step}: no entry of {prefix:?}"
                    );
                }
            }
            let shared = |live: &Live| !live.tracked;
            assert_eq!(
                (keys.shared.in_flight, keys.shared.open),
                (
                    count(Cost::Resolution, &shared),
                    count(Cost::Connection, &shared)
                ),
                "seed {seed}, step {step}, the shared bucket"
            );
            drop(keys);
            // The `/48` of each live connection holds its live connections, whatever the
            // grouping and wherever the address landed.
            for live in &held {
                let same = held
                    .iter()
                    .filter(|other| {
                        other.cost == Cost::Connection
                            && network_of(other.client) == network_of(live.client)
                    })
                    .count() as u32;
                let expected = match network_of(live.client) {
                    Some(_) => same,
                    None => 0,
                };
                assert_eq!(
                    table.network_open(live.client),
                    expected,
                    "seed {seed}, step {step}, the /48 of {}",
                    live.client
                );
            }
        }
        drop(held);
        assert!(
            lock_held(&table.networks).is_empty(),
            "seed {seed}: a /48 kept a count after its last drop"
        );
        let keys = lock(&table.shards[0]);
        assert!(
            keys.spends.values().all(|spend| !spend.is_live()),
            "seed {seed}"
        );
        assert_eq!(
            (keys.shared.in_flight, keys.shared.open),
            (0, 0),
            "seed {seed}"
        );
    }
}

// The half check of a prefetch and its charge under the locks of their shards.

/// Whether the shard of each of `keys` is locked now. A probe from the thread that holds a
/// lock is refused as well, so a hook can ask it of its own call.
fn locked(table: &RateTable, keys: &[Key]) -> bool {
    keys.iter().all(|key| {
        matches!(
            table.shards[table.shard_of(*key)].try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        )
    })
}

/// Run `call` in a worker, and answer its result where it ends within [`STEP`], or `None`
/// where it does not (see [`within_for`]).
fn within<T: Send + 'static>(call: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    within_for(STEP, call)
}

/// The bound of the body of a test of prefetches in turn, which waits up to [`STEP`] twice.
const BODY: Duration = Duration::from_secs(15);

/// Run `call` in a worker, and answer its result where it ends within `bound`, or `None` where
/// it does not. A worker is joined only once its end came, so a call that hangs fails the test
/// and does not hang it. A body that holds counted permits runs here whole,
/// with their drops, so the test thread holds no permit whose drop waits for a shard that a
/// stuck worker holds. It answers plain values.
fn within_for<T: Send + 'static>(
    bound: Duration,
    call: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (done, ended) = std::sync::mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        let _ = done.send(call());
    });
    let result = ended.recv_timeout(bound).ok()?;
    worker.join().unwrap();
    Some(result)
}

/// The fields of an entry that a refused prefetch must leave as they are: its five counts, its
/// start, its last use, its warning bits and its window.
type Mark = (u32, u32, u32, u32, u32, Instant, Instant, u8, u32);

/// The [`Mark`] of `spend`.
fn mark(spend: &RateSpend) -> Mark {
    (
        spend.queries,
        spend.resolutions,
        spend.in_flight,
        spend.connections,
        spend.open,
        spend.since,
        spend.used,
        spend.warned,
        spend.period,
    )
}

/// What [`in_turn`] saw: whether the shards of the first prefetch were locked between its
/// check and its charge, and the answers of the two prefetches, `None` where a worker did not
/// end.
struct Turns {
    held: bool,
    first: Option<Option<Permit>>,
    second: Option<Option<Permit>>,
}

/// Whether the locks were held, whether the first ended and passed, and whether the second
/// ended and passed.
type Plain = (bool, Option<bool>, Option<bool>);

/// The first passes and the second is refused, with the locks held between the check and the
/// charge of the first.
const PASSED_ONCE: Plain = (true, Some(true), Some(false));

impl Turns {
    /// What was seen, as plain values. The permits drop here, in the body that holds them.
    fn plain(self) -> Plain {
        (
            self.held,
            self.first.map(|permit| permit.is_some()),
            self.second.map(|permit| permit.is_some()),
        )
    }
}

/// Two prefetches in turn. `first` runs in a worker. Where it passed its half check, a hook
/// at [`Stage::Checked`] reads that the shards of its address and its prefix are locked, and
/// starts `second` in another worker, which has to wait for those locks. So the second reads
/// the charge of the first. The hook cannot read the counts there: its thread holds the locks.
/// Every wait has a deadline, and a worker is joined only once its end came.
fn in_turn(
    table: &Arc<RateTable>,
    first: IpAddr,
    second: IpAddr,
    limits: &RateLimits,
    now: Instant,
) -> Turns {
    let grouping = table.grouping().0;
    let keys = [
        Key::Address(first),
        Key::Prefix(prefix_within(first, grouping)),
    ];
    let held = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (done, ended) = std::sync::mpsc::sync_channel(1);
    let start = Mutex::new(Some((Arc::clone(table), limits.clone(), done)));
    let worker = Arc::new(Mutex::new(None));
    {
        let held = Arc::clone(&held);
        let worker = Arc::clone(&worker);
        set_hook(table, move |table, stage| {
            if stage != Stage::Checked {
                return;
            }
            let Some((table_of_second, limits, done)) = lock_held(&start).take() else {
                return;
            };
            held.store(locked(table, &keys), std::sync::atomic::Ordering::SeqCst);
            *lock_held(&worker) = Some(std::thread::spawn(move || {
                let _ = done.send(table_of_second.start_prefetch(second, &limits, now));
            }));
        });
    }
    let first = {
        let table = Arc::clone(table);
        let limits = limits.clone();
        within(move || table.start_prefetch(first, &limits, now))
    };
    let second = ended.recv_timeout(STEP).ok();
    // The hook holds the table, so it goes, and the cycle with it.
    *lock_held(&table.hook) = None;
    if second.is_some()
        && let Some(worker) = lock_held(&worker).take()
    {
        worker.join().unwrap();
    }
    Turns {
        held: held.load(std::sync::atomic::Ordering::SeqCst),
        first,
        second,
    }
}

/// Two prefetches of one address at 24 of a half of 25, in turn: the first passes and the
/// second is refused, and no warning bit is set, so a real refusal later in the window still
/// writes its line. The body runs in a worker that holds every counted permit, so the test
/// thread holds none. Breaks: the check of each key under its own lock, let
/// go before the charge (the hook reads the shards free); the test and the charge as two lock
/// spans, as before (both pass, 26).
#[test]
fn two_prefetches_of_one_address_at_24_of_a_half_of_25_pass_once() {
    let seen = within_for(BODY, || {
        let table = Arc::new(RateTable::default());
        table.set_window(five());
        let t0 = Instant::now();
        let limits = resolving(10, 100);
        let client = ip("192.0.2.1");
        for _ in 0..24 {
            drop(table.start_resolution(client, &limits, t0).unwrap());
        }
        let turns = in_turn(&table, client, client, &limits, t0).plain();
        let spend = entry(&table, Key::Address(client));
        let after = (spend.resolutions, spend.in_flight, spend.warned);
        for _ in 0..25 {
            drop(table.start_resolution(client, &limits, t0).unwrap());
        }
        let over = table
            .start_resolution(client, &limits, t0)
            .err()
            .map(|over| (over.limit, over.scope, over.first));
        (turns, after, over)
    });
    let Some((turns, after, over)) = seen else {
        panic!("the body did not end");
    };
    assert_eq!(turns, PASSED_ONCE);
    assert_eq!(after, (25, 0, 0));
    assert_eq!(over, Some((Limit::Resolutions, Scope::Address, true)));
}

/// Two prefetches of two new addresses of one prefix at 39 of a half of 40, in turn: the first
/// passes and the second is refused by the prefix, with no entry made for its address.
/// Breaks: as for one address (the prefix ends at 41).
#[test]
fn two_prefetches_of_one_prefix_at_39_of_a_half_of_40_pass_once() {
    let seen = within_for(BODY, || {
        let table = Arc::new(RateTable::default());
        let t0 = Instant::now();
        let limits = resolving(10, 100);
        for (host, times) in [(1, 9), (2, 9), (3, 9), (4, 9), (5, 3)] {
            for _ in 0..times {
                drop(
                    table
                        .start_resolution(ip(&format!("192.0.2.{host}")), &limits, t0)
                        .unwrap(),
                );
            }
        }
        let prefix = prefix_key("192.0.2.1", Grouping::DEFAULT);
        let before = spent(&table, prefix).1;
        let turns = in_turn(&table, ip("192.0.2.6"), ip("192.0.2.7"), &limits, t0).plain();
        let refused = Key::Address(ip("192.0.2.7"));
        let made = table.lock(refused).spends.contains_key(&refused);
        (before, turns, spent(&table, prefix).1, made)
    });
    let Some((before, turns, after, made)) = seen else {
        panic!("the body did not end");
    };
    assert_eq!(before, 39);
    assert_eq!(turns, PASSED_ONCE);
    assert_eq!(after, 40);
    assert!(!made, "the refused address got an entry");
}

/// Two prefetches of two clients that the full table sends to the shared bucket, at 24 of a
/// half of 25, in turn: the first passes and the second is refused, and the table keeps its
/// keys. The pinning permits live in the body worker. Breaks: as for one address.
#[test]
fn two_prefetches_in_the_shared_bucket_at_24_of_a_half_of_25_pass_once() {
    let seen = within_for(BODY, || {
        let table = Arc::new(RateTable::holding(10, 1));
        table.set_window(five());
        let t0 = Instant::now();
        let limits = resolving(10, 100);
        let held = pinned(&table, &limits, t0);
        for _ in 0..24 {
            drop(
                table
                    .start_resolution(ip("203.0.113.9"), &limits, t0)
                    .unwrap(),
            );
        }
        let turns = in_turn(&table, ip("100.64.0.9"), ip("203.0.113.9"), &limits, t0).plain();
        let keys = lock(&table.shards[0]);
        let after = (
            keys.shared.resolutions,
            keys.shared.warned,
            keys.spends.len(),
        );
        drop(keys);
        drop(held);
        (turns, after)
    });
    let Some((turns, after)) = seen else {
        panic!("the body did not end");
    };
    assert_eq!(turns, PASSED_ONCE);
    assert_eq!(after, (25, 0, 10));
}

/// Two prefetches of one address at 4 of a half of 5 in flight, in turn: the first passes and
/// runs, and the second is refused. The running permits live in the body worker. Breaks: as
/// for one address (6 in flight).
#[test]
fn two_prefetches_at_4_of_a_half_of_5_in_flight_pass_once() {
    let seen = within_for(BODY, || {
        let table = Arc::new(RateTable::default());
        let t0 = Instant::now();
        let limits = resolving(100, 10);
        let client = ip("192.0.2.1");
        let running: Vec<Permit> = (0..4)
            .map(|_| table.start_resolution(client, &limits, t0).unwrap())
            .collect();
        let turns = in_turn(&table, client, client, &limits, t0);
        let flying = live(&table, Key::Address(client));
        let turns = turns.plain();
        drop(running);
        (turns, flying)
    });
    let Some((turns, flying)) = seen else {
        panic!("the body did not end");
    };
    assert_eq!(turns, PASSED_ONCE);
    assert_eq!(flying, Some((5, 0)));
}

/// A shard that stays locked after the check of a prefetch fails its test within the bound of
/// the body, though the body holds counted permits, whose drop waits for that shard. A hook at
/// [`Stage::Checked`] keeps the locks of the first prefetch until it is let go, which stands
/// for a worker that never ends. The bound holds whatever the body does after it, because the
/// test thread holds no permit and waits for nothing past the bound.
#[test]
fn a_shard_held_past_its_check_fails_the_test_within_its_bound() {
    let (release, released) = std::sync::mpsc::sync_channel::<()>(1);
    let released = Mutex::new(released);
    // The bound of a body is any time, and a short one shows the same. The wait for the prefetch ends
    // well before it, so the body is in the drop of its permits when the bound comes.
    let (bound, step) = (Duration::from_secs(2), Duration::from_millis(500));
    let start = Instant::now();
    let seen = within_for(bound, move || {
        let table = Arc::new(RateTable::default());
        let t0 = Instant::now();
        let limits = resolving(100, 10);
        let client = ip("192.0.2.1");
        let running: Vec<Permit> = (0..4)
            .map(|_| table.start_resolution(client, &limits, t0).unwrap())
            .collect();
        set_hook(&table, move |_, stage| {
            if stage == Stage::Checked {
                // Held until the test lets it go, and at most for a minute.
                let _ = lock_held(&released).recv_timeout(Duration::from_secs(60));
            }
        });
        let first = {
            let table = Arc::clone(&table);
            let limits = limits.clone();
            within_for(step, move || {
                table.start_prefetch(client, &limits, t0).is_some()
            })
        };
        // The prefetch is stuck under the locks, so this drop waits for its shard.
        drop(running);
        first
    });
    let waited = start.elapsed();
    let _ = release.send(());
    assert!(seen.is_none(), "the body ended with a shard held");
    assert!(
        waited < bound + STEP,
        "the test waited {waited:?}, past its bound of {bound:?}"
    );
}

/// A prefetch never takes for a moment a resolution that a real one needs.
/// The prefix is at its half of 8, and the limit of an address is 2. A new address and an
/// address with an entry and nothing spent each ask a prefetch, which is refused before
/// anything is charged: it never reaches the stage between its check and its charge. The new
/// address gets no entry, and the entry of the other keeps its counts, its start, its last use
/// and its warning bits. Two real resolutions of each then pass. Break: a charge of the address
/// before the check of the prefix, which a refund takes back. The new address then keeps an
/// entry (the assert on `contains_key` fails), and the other gets a new last use (its mark
/// changes).
#[test]
fn a_prefetch_that_its_prefix_refuses_takes_nothing_from_a_real_resolution() {
    let table = Arc::new(RateTable::default());
    let t0 = Instant::now();
    let later = t0 + Duration::from_secs(1);
    let limits = RateLimits::new(100, Vec::new()).with_resolutions(2, 100);
    for host in 1..=4 {
        for _ in 0..2 {
            drop(
                table
                    .start_resolution(ip(&format!("192.0.2.{host}")), &limits, t0)
                    .unwrap(),
            );
        }
    }
    let known = ip("192.0.2.10");
    assert!(
        table
            .charge_query(known, Transport::Udp, &limits, t0)
            .is_ok()
    );
    let kept = mark(&entry(&table, Key::Address(known)));
    let checked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    {
        let checked = Arc::clone(&checked);
        set_hook(&table, move |_, stage| {
            if stage == Stage::Checked {
                checked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
    }
    let client = ip("192.0.2.9");
    assert!(table.start_prefetch(client, &limits, later).is_none());
    assert!(table.start_prefetch(known, &limits, later).is_none());
    *lock_held(&table.hook) = None;
    assert_eq!(checked.load(std::sync::atomic::Ordering::SeqCst), 0);
    let address = Key::Address(client);
    assert!(!table.lock(address).spends.contains_key(&address));
    assert_eq!(mark(&entry(&table, Key::Address(known))), kept);
    for asker in [client, known] {
        let real: Vec<Permit> = (0..2)
            .map(|_| table.start_resolution(asker, &limits, later).unwrap())
            .collect();
        assert_eq!(spent(&table, Key::Address(asker)).1, 2);
        drop(real);
    }
}

/// An address that the full table sends to the shared bucket charges no prefix, so its
/// prefetch reads no prefix. The shard of the address is full of an entry
/// that runs a resolution, the prefix is at 40 of 80 in another shard, and the bucket is at
/// 0. The prefetch is admitted as `Shared` and `Skipped`, and the prefix keeps its count.
/// Break: a check of the prefix wherever the address lands.
#[test]
fn a_prefetch_in_the_shared_bucket_reads_no_prefix() {
    let table = Arc::new(RateTable::holding(2, 2));
    let t0 = Instant::now();
    let limits = resolving(10, 100);
    let prefix = prefix_key("192.0.2.1", Grouping::DEFAULT);
    let shard_of_prefix = table.shard_of(prefix);
    let client = (1..=254)
        .map(|host| ip(&format!("192.0.2.{host}")))
        .find(|client| table.shard_of(Key::Address(*client)) != shard_of_prefix)
        .unwrap();
    let shard = table.shard_of(Key::Address(client));
    let other = (1..=254)
        .map(|host| Key::Address(ip(&format!("198.51.100.{host}"))))
        .find(|key| table.shard_of(*key) == shard)
        .unwrap();
    {
        let mut keys = lock(&table.shards[shard_of_prefix]);
        keys.put(prefix, RateSpend::fresh(t0, 0)).resolutions = 40;
    }
    {
        let mut keys = lock(&table.shards[shard]);
        keys.put(other, RateSpend::fresh(t0, 0)).in_flight = 1;
        assert_eq!(keys.spends.len(), keys.most);
    }
    let permit = table.start_prefetch(client, &limits, t0).unwrap();
    assert_eq!(
        permit.held.as_ref().map(|held| held.charged),
        Some(Charged {
            address: Landed::Shared,
            prefix: Landed::Skipped,
        })
    );
    assert_eq!(lock(&table.shards[shard]).shared.resolutions, 1);
    drop(permit);
    assert_eq!(spent(&table, prefix), (0, 40, 0));
    let keys = lock(&table.shards[shard]);
    assert_eq!((keys.shared.in_flight, keys.spends.len()), (0, 1));
}

/// The fields of the entry of `key`, the draws of its shard and the keys of the table. Each
/// guard goes before the next lock is taken.
fn address_state(table: &RateTable, key: Key) -> (Mark, u64, usize) {
    let fields = mark(&entry(table, key));
    let draws = table.lock(key).draws;
    (fields, draws, table.len())
}

/// A refused prefetch leaves an address entry at its half, and the shared bucket at its half,
/// as they were: every count, the start of the window, the last use, the warning bits, the
/// window, the draws of the shard and its keys. Break: a refusal at the half that sets `used`
/// or a warning bit.
#[test]
fn a_refused_prefetch_charges_nothing() {
    let t0 = Instant::now();
    let later = t0 + MINUTE;
    let limits = resolving(10, 100);

    let table = Arc::new(RateTable::default());
    table.set_window(five());
    let client = ip("192.0.2.1");
    for _ in 0..25 {
        drop(table.start_resolution(client, &limits, t0).unwrap());
    }
    let address = Key::Address(client);
    let before = address_state(&table, address);
    assert!(table.start_prefetch(client, &limits, later).is_none());
    let after = address_state(&table, address);
    assert_eq!(after, before);

    let table = Arc::new(RateTable::holding(10, 1));
    table.set_window(five());
    let _held = pinned(&table, &limits, t0);
    for _ in 0..25 {
        drop(
            table
                .start_resolution(ip("203.0.113.9"), &limits, t0)
                .unwrap(),
        );
    }
    let state = |table: &RateTable| {
        let keys = lock(&table.shards[0]);
        (mark(&keys.shared), keys.draws, keys.spends.len())
    };
    let before = state(&table);
    assert!(
        table
            .start_prefetch(ip("100.64.0.9"), &limits, later)
            .is_none()
    );
    assert_eq!(state(&table), before);
}

/// A shard that a regroup left past its bound, with entries that eviction may take, and its
/// shared bucket at its half: a prefetch of a new address is refused, and evicts nothing and
/// draws nothing, because the one eviction of a charge would leave the shard full and the
/// charge would land in the bucket. Once the window of the bucket ends, the
/// prefetch is admitted, and only then evicts. Break: an eviction before the check.
#[test]
fn a_prefetch_into_an_overfull_shard_evicts_only_once_admitted() {
    let table = Arc::new(RateTable::holding(10, 1));
    table.set_window(five());
    let t0 = Instant::now();
    let past = t0 + 5 * MINUTE;
    let limits = resolving(10, 100);
    let held = pinned(&table, &limits, t0);
    assert!(table.regroup(grouped(32, 128), &limits, t0).is_some());
    assert_eq!(table.len(), 16);
    for _ in 0..25 {
        drop(
            table
                .start_resolution(ip("203.0.113.9"), &limits, t0)
                .unwrap(),
        );
    }
    // Every entry can go now, so a sample finds one wherever it draws.
    drop(held);
    let draws = |table: &RateTable| lock(&table.shards[0]).draws;
    let before = draws(&table);
    assert!(
        table
            .start_prefetch(ip("100.64.0.9"), &limits, t0)
            .is_none()
    );
    assert_eq!((table.len(), draws(&table)), (16, before));
    let permit = table
        .start_prefetch(ip("100.64.0.9"), &limits, past)
        .unwrap();
    assert_eq!(
        permit.held.as_ref().map(|held| held.charged.address),
        Some(Landed::Shared)
    );
    assert_eq!(table.len(), 15, "the admitted charge made its one eviction");
}

/// A limit of 1 has a half of 0, so it admits no prefetch: for an address the table does not
/// hold, for one it holds with nothing spent, and for one in the shared bucket. A limit of 2
/// admits one. Break: a fresh entry that passes the check unread.
#[test]
fn a_limit_of_one_admits_no_prefetch() {
    let t0 = Instant::now();
    let one = resolving(1, 100);
    let client = ip("192.0.2.1");

    let table = Arc::new(RateTable::default());
    assert!(table.start_prefetch(client, &one, t0).is_none());
    assert!(table.is_empty());
    assert!(
        table
            .start_prefetch(client, &resolving(2, 100), t0)
            .is_some()
    );

    let table = Arc::new(RateTable::default());
    let queried = RateLimits::new(100, Vec::new()).with_resolutions(1, 100);
    assert!(
        table
            .charge_query(client, Transport::Udp, &queried, t0)
            .is_ok()
    );
    assert!(table.start_prefetch(client, &queried, t0).is_none());
    assert_eq!(spent(&table, Key::Address(client)), (1, 0, 0));

    let table = Arc::new(RateTable::holding(10, 1));
    let _held = pinned(&table, &one, t0);
    assert!(table.start_prefetch(ip("100.64.0.9"), &one, t0).is_none());
    let keys = lock(&table.shards[0]);
    assert_eq!((keys.shared.resolutions, keys.shared.in_flight), (0, 0));
    drop(keys);

    let table = Arc::new(RateTable::default());
    let flight = resolving(100, 1);
    assert!(table.start_prefetch(client, &flight, t0).is_none());
}

/// A shard at its bound, every entry of which eviction may take, and its shared bucket at its
/// half: a prefetch of a new address takes the room that an eviction makes, and does not
/// read the bucket. Break: a check that reads the bucket wherever the shard is full.
#[test]
fn a_prefetch_takes_the_room_of_an_eviction_past_a_shared_bucket_at_its_half() {
    let table = Arc::new(RateTable::holding(10, 1));
    table.set_window(five());
    let t0 = Instant::now();
    let limits = resolving(10, 100);
    let held = pinned(&table, &limits, t0);
    for _ in 0..25 {
        drop(
            table
                .start_resolution(ip("203.0.113.9"), &limits, t0)
                .unwrap(),
        );
    }
    drop(held);
    let permit = table.start_prefetch(ip("100.64.0.9"), &limits, t0).unwrap();
    assert_eq!(
        permit.held.as_ref().map(|held| held.charged.address),
        Some(Landed::Tracked)
    );
    assert_eq!(spent(&table, Key::Address(ip("100.64.0.9"))).1, 1);
    let keys = lock(&table.shards[0]);
    assert_eq!((keys.shared.resolutions, keys.spends.len()), (25, 10));
}

/// A tracked address whose prefix the full table has no room for: the prefetch skips the
/// prefix, as its charge does, even with the shared bucket at its half. Break: a check of a
/// prefix with no room that reads the shared bucket, as before.
#[test]
fn a_prefetch_skips_a_prefix_with_no_room_past_a_shared_bucket_at_its_half() {
    let table = Arc::new(RateTable::holding(10, 1));
    table.set_window(five());
    let t0 = Instant::now();
    let limits = resolving(10, 100);
    let mut held: Vec<Permit> = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]
        .into_iter()
        .chain(["198.51.100.1", "198.51.100.2", "198.51.100.3"])
        .map(|client| table.start_resolution(ip(client), &limits, t0).unwrap())
        .collect();
    assert_eq!(table.len(), 9);
    let client = ip("203.0.113.5");
    let skipped = table.start_resolution(client, &limits, t0).unwrap();
    assert_eq!(
        skipped.held.as_ref().map(|held| held.charged),
        Some(Charged {
            address: Landed::Tracked,
            prefix: Landed::Skipped,
        })
    );
    held.push(skipped);
    for _ in 0..25 {
        drop(
            table
                .start_resolution(ip("100.64.0.9"), &limits, t0)
                .unwrap(),
        );
    }
    assert_eq!(lock(&table.shards[0]).shared.resolutions, 25);
    let permit = table.start_prefetch(client, &limits, t0).unwrap();
    assert_eq!(
        permit.held.as_ref().map(|held| held.charged),
        Some(Charged {
            address: Landed::Tracked,
            prefix: Landed::Skipped,
        })
    );
    assert_eq!(spent(&table, Key::Address(client)).1, 2);
    assert_eq!(lock(&table.shards[0]).shared.resolutions, 25);
}

/// Twenty workers, two for each of ten addresses of one prefix, start at one gate and send
/// eight prefetches each. With 10 resolutions a minute, each address ends at 5 or less and the
/// prefix at 40, its half, for every order of the workers: the count of the prefix only grows,
/// a refusal by the prefix means it held 40, and ten addresses of 5 would make 50. A
/// supplement to the tests in turn above, which are the breaks: the code of before passes it
/// where the workers do not meet. Every wait has a deadline.
#[test]
fn prefetches_at_once_never_pass_the_half_of_their_keys() {
    let table = Arc::new(RateTable::default());
    let t0 = Instant::now();
    let limits = resolving(10, 100);
    let clients: Vec<IpAddr> = (1..=10)
        .map(|host| ip(&format!("192.0.2.{host}")))
        .collect();
    let (done, ended) = std::sync::mpsc::channel();
    let mut gates = Vec::new();
    let mut workers = Vec::new();
    for (index, client) in clients.iter().chain(clients.iter()).copied().enumerate() {
        let (go, gate) = std::sync::mpsc::sync_channel::<()>(1);
        gates.push(go);
        let (table, limits, done) = (Arc::clone(&table), limits.clone(), done.clone());
        workers.push(Some(std::thread::spawn(move || {
            let started = gate.recv_timeout(STEP).is_ok();
            if started {
                for _ in 0..8 {
                    drop(table.start_prefetch(client, &limits, t0));
                }
            }
            let _ = done.send((index, started));
        })));
    }
    drop(done);
    for go in &gates {
        let _ = go.send(());
    }
    let deadline = Instant::now() + 2 * STEP;
    let mut finished = 0;
    while finished < workers.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok((index, started)) = ended.recv_timeout(left) else {
            break;
        };
        assert!(started, "worker {index} saw no start");
        if let Some(worker) = workers[index].take() {
            worker.join().unwrap();
        }
        finished += 1;
    }
    assert_eq!(finished, workers.len(), "a worker did not end");
    // An address whose prefetches all came after the prefix filled has no entry.
    for client in &clients {
        let address = Key::Address(*client);
        let resolutions = table
            .lock(address)
            .spends
            .get(&address)
            .map_or(0, |spend| spend.resolutions);
        assert!(resolutions <= 5, "{client}: {resolutions}");
    }
    assert_eq!(
        spent(&table, prefix_key("192.0.2.1", Grouping::DEFAULT)).1,
        40
    );
}

// One count with two bars.

/// `other` queries a minute over every transport but plain UDP, and `udp` over plain UDP, on
/// one count, with no other limit.
fn bars(other: u32, udp: u32) -> RateLimits {
    RateLimits::new(other, Vec::new())
        .with_udp_queries(udp)
        .with_resolutions(0, 0)
        .with_connections(0)
}

/// How many of `times` queries of `client` over `transport` the table lets through.
fn ask_over(
    table: &RateTable,
    client: &str,
    transport: Transport,
    limits: &RateLimits,
    times: u32,
    now: Instant,
) -> u32 {
    (0..times)
        .filter(|_| {
            table
                .charge_query(ip(client), transport, limits, now)
                .is_ok()
        })
        .count() as u32
}

/// A UDP bar of 100 and a bar of 1000: the 101st query over UDP is refused by the limit of
/// queries of the address, and a query over TCP passes and spends the same count. Break:
/// `refusing` reads `budget.queries` for both bars.
#[test]
fn a_lower_udp_bar_refuses_udp_and_lets_tcp_pass() {
    let table = RateTable::default();
    let now = Instant::now();
    let limits = bars(1000, 100);
    let client = "192.0.2.1";
    assert_eq!(
        ask_over(&table, client, Transport::Udp, &limits, 100, now),
        100
    );
    let over = table
        .charge_query(ip(client), Transport::Udp, &limits, now)
        .unwrap_err();
    assert_eq!((over.limit, over.scope), (Limit::Queries, Scope::Address));
    assert!(
        table
            .charge_query(ip(client), Transport::Tcp, &limits, now)
            .is_ok()
    );
    assert_eq!(spent(&table, Key::Address(ip(client))).0, 101);
}

/// 900 queries over TCP leave exactly 100 over UDP at a UDP bar of 1000, and TCP still has
/// room under its own bar. Break: count a query over UDP apart from the others.
#[test]
fn tcp_spends_the_count_of_udp() {
    let table = RateTable::default();
    let now = Instant::now();
    let limits = bars(5000, 1000);
    let client = "192.0.2.1";
    assert_eq!(
        ask_over(&table, client, Transport::Tcp, &limits, 900, now),
        900
    );
    assert_eq!(
        ask_over(&table, client, Transport::Udp, &limits, 200, now),
        100
    );
    assert!(
        table
            .charge_query(ip(client), Transport::Tcp, &limits, now)
            .is_ok()
    );
}

/// Each row of the table of zero. Both on: each transport is held to its bar. A UDP bar of 0:
/// no query over UDP is refused, and each is counted against the other bar. A bar of 0 for the
/// others: the same the other way. Both off: nothing is counted. Breaks: return at once where
/// `queries_per_minute` alone is off (row 3 counts nothing); read a bar of 0 as a limit of 0
/// (rows 2 and 3 refuse at once).
#[test]
fn each_row_of_the_table_of_zero() {
    let now = Instant::now();
    let client = "192.0.2.1";
    let (udp, tcp) = (Transport::Udp, Transport::Tcp);

    let table = RateTable::default();
    assert_eq!(ask_over(&table, client, udp, &bars(3, 2), 5, now), 2);
    assert_eq!(ask_over(&table, client, tcp, &bars(3, 2), 5, now), 1);

    let table = RateTable::default();
    assert_eq!(ask_over(&table, client, udp, &bars(3, 0), 5, now), 5);
    assert_eq!(ask_over(&table, client, tcp, &bars(3, 0), 1, now), 0);
    assert_eq!(spent(&table, Key::Address(ip(client))).0, 5);

    let table = RateTable::default();
    assert_eq!(ask_over(&table, client, tcp, &bars(0, 3), 5, now), 5);
    assert_eq!(ask_over(&table, client, udp, &bars(0, 3), 1, now), 0);
    assert_eq!(spent(&table, Key::Address(ip(client))).0, 5);

    let table = RateTable::default();
    for transport in [udp, tcp] {
        assert_eq!(
            ask_over(&table, client, transport, &bars(0, 0), 5000, now),
            5000
        );
    }
    assert!(table.is_empty());
}

/// DoQ and DoH, over HTTP/3 or not, and DoT take the bar of the other transports: at a UDP
/// bar of 1, each passes where a query over UDP is refused. Break: `Bar::of` gives `Quic` the
/// bar of UDP.
#[test]
fn doq_and_the_other_transports_take_the_other_bar() {
    let table = RateTable::default();
    let now = Instant::now();
    let limits = bars(5, 1);
    let client = "192.0.2.1";
    assert_eq!(ask_over(&table, client, Transport::Udp, &limits, 2, now), 1);
    for transport in [
        Transport::Quic,
        Transport::Https,
        Transport::Tls,
        Transport::Tcp,
    ] {
        assert!(
            table
                .charge_query(ip(client), transport, &limits, now)
                .is_ok(),
            "{transport:?}"
        );
    }
    assert_eq!(
        ask_over(&table, client, Transport::Quic, &limits, 1, now),
        0
    );
}

/// An entry is pinned from half of the smallest bar that is on, rounded up, and evictable just
/// below it, for an address and for a prefix at eight times: with an odd UDP bar and a high
/// other bar, with the other bar off, and with the bar of UDP off. Break: take the
/// multiplication by two out of the test of the bar of UDP in `evictable`.
#[test]
fn the_udp_bar_pins_an_entry_from_half_of_it() {
    let now = Instant::now();
    let address = Key::Address(ip("192.0.2.1"));
    let prefix = prefix_key("192.0.2.1", Grouping::DEFAULT);
    // The bars, and per key the count just below half and the count at half.
    for (other, udp, cases) in [
        (Some(1000), Some(9), [(address, 4, 5), (prefix, 35, 36)]),
        (Some(1000), Some(10), [(address, 4, 5), (prefix, 39, 40)]),
        (None, Some(9), [(address, 4, 5), (prefix, 35, 36)]),
        (Some(9), None, [(address, 4, 5), (prefix, 35, 36)]),
    ] {
        let budget = Budget {
            queries: other,
            udp_queries: udp,
            ..queries(1)
        };
        for (key, below, at) in cases {
            let own = budget.scaled(key);
            let counted = |queries| RateSpend {
                queries,
                ..RateSpend::fresh(now, 0)
            };
            assert!(
                counted(below).evictable(own, now),
                "{other:?}/{udp:?} {key:?} at {below}"
            );
            assert!(
                !counted(at).evictable(own, now),
                "{other:?}/{udp:?} {key:?} at {at}"
            );
        }
    }
}

/// The same in a table that a flood of new keys over the transport of the other bar fills: the
/// address at half of an odd UDP bar and the prefix at half of eight times it keep their
/// entries and their counts, and the address and the prefix just below go. Also with the other
/// bar off, and with the bar of UDP off and the flood over UDP. Break: take the multiplication
/// by two out of the test of the bar of UDP in `evictable`.
#[test]
fn a_flood_over_the_other_transport_evicts_no_entry_that_a_bar_pins() {
    let t0 = Instant::now();
    let later = t0 + Duration::from_secs(1);
    for (limits, asked, flood) in [
        (bars(1000, 9), Transport::Udp, Transport::Tcp),
        (bars(0, 9), Transport::Udp, Transport::Tcp),
        (bars(9, 0), Transport::Tcp, Transport::Udp),
    ] {
        let table = RateTable::holding(64, 1);
        assert_eq!(ask_over(&table, "198.51.100.1", asked, &limits, 5, t0), 5);
        assert_eq!(ask_over(&table, "198.51.101.1", asked, &limits, 4, t0), 4);
        for host in 1..=4 {
            let pinned = format!("203.0.113.{host}");
            assert_eq!(ask_over(&table, &pinned, asked, &limits, 9, t0), 9);
            let below = format!("203.0.114.{host}");
            let times = if host == 4 { 8 } else { 9 };
            assert_eq!(ask_over(&table, &below, asked, &limits, times, t0), times);
        }
        for index in 0..3000u32 {
            let client = IpAddr::V4(Ipv4Addr::from(0x0a00_0001 | (index << 8)));
            let _ = table.charge_query(client, flood, &limits, later);
        }
        let case = format!("{limits:?} over {flood:?}");
        let held = |key: Key| table.lock(key).spends.get(&key).map(|spend| spend.queries);
        assert_eq!(held(Key::Address(ip("198.51.100.1"))), Some(5), "{case}");
        assert_eq!(held(Key::Address(ip("198.51.101.1"))), None, "{case}");
        assert_eq!(
            held(prefix_key("203.0.113.1", Grouping::DEFAULT)),
            Some(36),
            "{case}"
        );
        assert_eq!(
            held(prefix_key("203.0.114.1", Grouping::DEFAULT)),
            None,
            "{case}"
        );
    }
}

/// A prefetch reads no bar of queries: a client at its UDP bar of 1, with room for
/// resolutions, is admitted, and its count of queries stays. In a full shard whose entries the
/// bar of UDP alone pins, a prefetch of a new client lands in the shared bucket, and the
/// pinned entries keep their counts. Breaks: a half check of the queries in
/// `RateSpend::under_half` (the first part); `evictable` without the bar of UDP (the second).
#[test]
fn a_prefetch_reads_no_bar_of_queries() {
    let now = Instant::now();
    let limits = bars(1000, 1).with_resolutions(100, 100);
    let client = "192.0.2.1";
    let table = Arc::new(RateTable::default());
    assert_eq!(ask_over(&table, client, Transport::Udp, &limits, 2, now), 1);
    // Room for a resolution, so the prefetch is admitted.
    let permit = table.start_prefetch(ip(client), &limits, now).unwrap();
    assert_eq!(spent(&table, Key::Address(ip(client))), (1, 1, 0));
    drop(permit);

    let table = Arc::new(RateTable::holding(10, 1));
    // Each address at 1 of its UDP bar of 1, and each prefix at 4 of 8: all pinned by the bar
    // of UDP alone, as the other bar is 1000.
    for prefix in ["192.0.2", "198.51.100"] {
        for host in 1..=4 {
            let address = format!("{prefix}.{host}");
            assert_eq!(
                ask_over(&table, &address, Transport::Udp, &limits, 1, now),
                1
            );
        }
    }
    assert_eq!(table.len(), 10);
    // The shared bucket is under half, so the prefetch is admitted there.
    let permit = table
        .start_prefetch(ip("203.0.113.9"), &limits, now)
        .unwrap();
    assert_eq!(
        permit.held.as_ref().map(|held| held.charged),
        Some(Charged {
            address: Landed::Shared,
            prefix: Landed::Skipped,
        })
    );
    assert_eq!(table.len(), 10);
    for prefix in ["192.0.2", "198.51.100"] {
        let first = format!("{prefix}.1");
        assert_eq!(spent(&table, prefix_key(&first, Grouping::DEFAULT)).0, 4);
        for host in 1..=4 {
            let address = Key::Address(ip(&format!("{prefix}.{host}")));
            assert_eq!(spent(&table, address).0, 1);
        }
    }
    drop(permit);
}

/// The shared bucket of a full shard carries both bars of one address on its one count: with a
/// UDP bar of 1 and a bar of 5, a new client over UDP passes once, new clients over TCP pass
/// until the count reaches 5, and then a new client is refused over either transport. The
/// shard is full of entries that the bar of UDP alone pins, and keeps them.
/// Break: the shared bucket held to the other bar for a query over UDP too.
#[test]
fn the_shared_bucket_holds_both_bars_of_one_address() {
    let now = Instant::now();
    let limits = bars(5, 1);
    let table = RateTable::holding(10, 1);
    // Each address at 1 of its UDP bar of 1, and each prefix at 4 of 8: pinned by the bar of
    // UDP alone, as the other bar is 5, and 40 for a prefix.
    for prefix in ["192.0.2", "198.51.100"] {
        for host in 1..=4 {
            let address = format!("{prefix}.{host}");
            assert_eq!(
                ask_over(&table, &address, Transport::Udp, &limits, 1, now),
                1
            );
        }
    }
    assert_eq!(table.len(), 10);
    let shared = |table: &RateTable| lock(&table.shards[0]).shared.queries;
    assert_eq!(
        ask_over(&table, "203.0.113.9", Transport::Udp, &limits, 1, now),
        1
    );
    let over = table
        .charge_query(ip("203.0.113.9"), Transport::Udp, &limits, now)
        .unwrap_err();
    assert_eq!(
        (over.limit, over.scope, over.key),
        (Limit::Queries, Scope::Address, ip("203.0.113.9"))
    );
    assert_eq!(shared(&table), 1);
    assert_eq!(
        ask_over(&table, "100.64.0.9", Transport::Tcp, &limits, 10, now),
        4
    );
    assert_eq!(shared(&table), 5);
    for transport in [Transport::Udp, Transport::Tcp] {
        assert_eq!(
            ask_over(&table, "100.64.0.10", transport, &limits, 1, now),
            0
        );
    }
    assert_eq!(table.len(), 10);
    for prefix in ["192.0.2", "198.51.100"] {
        let first = format!("{prefix}.1");
        assert_eq!(spent(&table, prefix_key(&first, Grouping::DEFAULT)).0, 4);
    }
}

/// With two equal bars, which is the setting absent, a refusal says what it said with one bar:
/// the limit of queries, the scope, the key and its length. The first refusal of a key's window
/// is marked once, whatever transport meets it, and the next window marks its first again. The
/// same for a prefix. Break: a warning bit of its own for the bar of UDP.
#[test]
fn equal_bars_refuse_as_one_bar_did() {
    let table = RateTable::default();
    let now = Instant::now();
    let limits = RateLimits::new(2, Vec::new());
    let client = ip("192.0.2.1");
    let refusal = |transport, at| {
        table
            .charge_query(client, transport, &limits, at)
            .unwrap_err()
    };
    let over = |first| Over {
        limit: Limit::Queries,
        scope: Scope::Address,
        key: client,
        length: 32,
        first,
    };
    assert!(
        table
            .charge_query(client, Transport::Udp, &limits, now)
            .is_ok()
    );
    assert!(
        table
            .charge_query(client, Transport::Tcp, &limits, now)
            .is_ok()
    );
    assert_eq!(refusal(Transport::Udp, now), over(true));
    assert_eq!(refusal(Transport::Tcp, now), over(false));
    assert_eq!(refusal(Transport::Udp, now), over(false));
    let next = now + MINUTE;
    assert_eq!(
        ask_over(&table, "192.0.2.1", Transport::Tcp, &limits, 2, next),
        2
    );
    assert_eq!(refusal(Transport::Tcp, next), over(true));
    assert_eq!(refusal(Transport::Udp, next), over(false));

    // Eight addresses of one /24 spend its 16, and a ninth is refused by the prefix.
    for host in 2..=9 {
        assert_eq!(
            ask_over(
                &table,
                &format!("198.51.100.{host}"),
                Transport::Udp,
                &limits,
                2,
                now
            ),
            2
        );
    }
    let neighbour = ip("198.51.100.10");
    let prefix = |transport, first| {
        let over = table
            .charge_query(neighbour, transport, &limits, now)
            .unwrap_err();
        assert_eq!(
            over,
            Over {
                limit: Limit::Queries,
                scope: Scope::Prefix,
                key: ip("198.51.100.0"),
                length: 24,
                first,
            }
        );
    };
    prefix(Transport::Udp, true);
    prefix(Transport::Tcp, false);
}

/// For random bars, equal or not and either of them 0, and random transports, each decision
/// of the table is that of a model of one count with two bars, and the table keeps the count
/// of the model. Breaks: `>` for `>=` in `refusing`; a count kept per bar.
#[test]
fn one_count_with_two_bars_decides_as_the_model() {
    let client = ip("192.0.2.1");
    let transports = [
        Transport::Udp,
        Transport::Tcp,
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
    ];
    for seed in 0..300u64 {
        let mut draws = Draws(seed);
        let other = draws.below(6) as u32;
        let udp = match draws.below(3) {
            0 => other,
            _ => draws.below(6) as u32,
        };
        let limits = bars(other, udp);
        let table = RateTable::default();
        let now = Instant::now();
        let mut count = 0u32;
        for step in 0..40 {
            let transport = transports[draws.below(5) as usize];
            let bar = match transport {
                Transport::Udp => udp,
                _ => other,
            };
            let counted = other > 0 || udp > 0;
            let passes = !counted || bar == 0 || count < bar;
            if counted && passes {
                count += 1;
            }
            let passed = table.charge_query(client, transport, &limits, now).is_ok();
            assert_eq!(passed, passes, "seed {seed}, step {step}, {transport:?}");
            let kept = table
                .lock(Key::Address(client))
                .spends
                .get(&Key::Address(client))
                .map_or(0, |spend| spend.queries);
            assert_eq!(kept, count, "seed {seed}, step {step}");
        }
    }
}
