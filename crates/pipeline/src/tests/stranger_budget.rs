//! The bar of a stranger, `rate_stranger_answers_per_minute`, and the budget of the server that
//! every stranger shares, `rate_stranger_answers_per_second`, through [`DnsService::handle`].
//!
//! The tests of the budget fix its second: a budget whose seconds count from an hour from now
//! reads every charge of the test as its second zero, so no second ends inside a test, however
//! slow the machine is.

use super::reflection::{STRANGER, any_at_host, ask_from, is_slip, settings_with};
use super::*;
use crate::stranger::{Refusal, ServerBudget};

/// A budget whose one second lasts for the whole test.
fn frozen() -> ServerBudget {
    ServerBudget::since(Instant::now() + Duration::from_secs(3600))
}

/// A service under `rates`, a window of one minute and a budget of the server whose second
/// lasts for the whole test.
fn under(rates: tadoru_core::RateLimits) -> DnsService {
    DnsService::new()
        .built_with(Settings {
            rate_window: rate::Window::ONE_MINUTE,
            ..settings_with(rates)
        })
        .with_stranger_budget(frozen())
}

/// The `n`th stranger: an address of its own in 203.0.113.0/24 and the /24s after it, 200 to a /24,
/// so no prefix meets eight times the bar of an address.
fn stranger(n: u32) -> String {
    std::net::Ipv4Addr::from(0xCB00_7100u32 + (n / 200) * 256 + n % 200).to_string()
}

/// Whether `out` is a full answer of the zone: no TC, and at least one record.
fn is_full(out: &[u8]) -> bool {
    let reply = Message::parse(out).expect("a reply");
    !reply.flags.truncated() && !reply.answers.is_empty()
}

/// At the defaults of a client and of a stranger, one stranger gets 60 answers of a minute in
/// full, and the 61st is the empty answer with TC set, though the bar of a client is 1000. Over TCP
/// it is answered. Break: charge strangers to the bar of a client, as before, and the 61st is full.
#[tokio::test]
async fn the_61st_answer_of_a_minute_to_one_stranger_is_the_slip() {
    let service = under(tadoru_core::RateLimits::default());
    let query = any_at_host();
    for sent in 0..60 {
        let (_, out) = ask_from(&service, &query, STRANGER, Transport::Udp).await;
        assert!(is_full(&out), "answer {sent}");
    }
    let (response, out) = ask_from(&service, &query, STRANGER, Transport::Udp).await;
    assert_eq!(response, Response::Answered);
    assert!(is_slip(&out, &query), "the 61st answer");
    let (_, out) = ask_from(&service, &query, STRANGER, Transport::Tcp).await;
    assert!(is_full(&out), "over TCP");
}

/// 500 strangers get one answer each in one second, in full, and the 501st stranger gets the empty
/// answer with TC set, though it never asked before. The counter moves once with
/// `scope="server"`, and one warning line names the setting and no client. Break: drop the budget
/// of the server, and the 501st is full.
#[test]
fn the_501st_answer_of_a_second_to_501_strangers_is_the_slip() {
    let tally = browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let (kept, guard) = crate::capture::logging(tracing::Level::WARN);
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let service = under(tadoru_core::RateLimits::default());
            let query = any_at_host();
            for n in 0..500 {
                let (_, out) = ask_from(&service, &query, &stranger(n), Transport::Udp).await;
                assert!(is_full(&out), "stranger {n}");
            }
            let (response, out) = ask_from(&service, &query, &stranger(500), Transport::Udp).await;
            assert_eq!(response, Response::Answered);
            assert!(is_slip(&out, &query), "the 501st stranger");
        });
    });
    drop(guard);
    let labels = [("limit", "queries"), ("scope", "server")];
    assert_eq!(tally.labelled(telemetry::RATE_LIMITED, &labels), 1);
    let log = kept.text();
    let line = "the clients outside allow_recursion together reached \
                rate_stranger_answers_per_second";
    assert_eq!(log.matches(line).count(), 1, "{log}");
    assert!(log.contains("scope=\"server\""), "{log}");
    assert!(
        !log.contains("key="),
        "the line of the budget names a client: {log}"
    );
}

/// A client of the recursion list over UDP is never charged to the budget: 600 answers of a zone to
/// the house in one second, under a budget of 500, are all full, and a stranger after them still
/// gets its answer in full. Break: charge the budget for every client over UDP.
#[tokio::test]
async fn a_client_of_the_list_is_not_charged_to_the_budget() {
    let service = under(tadoru_core::RateLimits::default());
    let query = any_at_host();
    for sent in 0..600 {
        let (_, out) = ask_from(&service, &query, "10.0.0.5", Transport::Udp).await;
        assert!(is_full(&out), "answer {sent} to the house");
    }
    let (_, out) = ask_from(&service, &query, STRANGER, Transport::Udp).await;
    assert!(is_full(&out), "the budget is untouched");
}

/// Zero turns each limit off by itself. With the bar at 0, one stranger gets 500 answers of a
/// second in full, and the budget still holds the 501st. With the budget at 0, 600 strangers of one
/// second each get their answer in full, and the bar still holds the 61st of one of them. Break: a
/// zero read as a limit of zero answers, or one zero that turns both off.
#[tokio::test]
async fn zero_turns_each_one_off() {
    let query = any_at_host();
    let no_bar = under(tadoru_core::RateLimits::default().with_strangers(0, 500));
    for sent in 0..500 {
        let (_, out) = ask_from(&no_bar, &query, STRANGER, Transport::Udp).await;
        assert!(is_full(&out), "answer {sent} with the bar off");
    }
    let (_, out) = ask_from(&no_bar, &query, STRANGER, Transport::Udp).await;
    assert!(is_slip(&out, &query), "the budget still holds");

    let no_budget = under(tadoru_core::RateLimits::default().with_strangers(60, 0));
    for n in 0..600 {
        let (_, out) = ask_from(&no_budget, &query, &stranger(n), Transport::Udp).await;
        assert!(is_full(&out), "stranger {n} with the budget off");
    }
    for _ in 1..60 {
        ask_from(&no_budget, &query, &stranger(0), Transport::Udp).await;
    }
    let (_, out) = ask_from(&no_budget, &query, &stranger(0), Transport::Udp).await;
    assert!(is_slip(&out, &query), "the bar still holds");
}

/// A bare REFUSED is not charged to the budget, as it is not charged to the bar: under a budget of
/// one answer, 50 strangers get REFUSED for a name of no zone, and a zone answer after them is
/// still full, and only the next one is the slip. Break: charge the budget before the test of an
/// answer with nothing in it.
#[tokio::test]
async fn a_bare_refusal_is_not_charged() {
    let service = under(tadoru_core::RateLimits::default().with_strangers(60, 1));
    let elsewhere = query_for(&wire_of("elsewhere.example"), RecordType::A);
    for n in 0..50 {
        let (_, out) = ask_from(&service, &elsewhere, &stranger(n), Transport::Udp).await;
        let reply = Message::parse(&out).expect("a reply");
        assert_eq!(reply.rcode(), Rcode::REFUSED, "stranger {n}");
        assert!(!reply.flags.truncated(), "stranger {n}");
    }
    let query = any_at_host();
    let (_, out) = ask_from(&service, &query, &stranger(50), Transport::Udp).await;
    assert!(is_full(&out), "the budget is untouched");
    let (_, out) = ask_from(&service, &query, &stranger(51), Transport::Udp).await;
    assert!(
        is_slip(&out, &query),
        "the one answer of the budget is spent"
    );
}

/// A stranger past its bar spends nothing of the budget: one stranger asks 600 times under a bar of
/// 60 and a budget of 100, so 60 of its answers spend the budget and the rest are slips. 40 other
/// strangers then get their answers in full, and the 41st is the slip. Break: charge the budget
/// before the bar, and the slips of the first stranger spend all of it.
#[tokio::test]
async fn a_stranger_past_its_bar_spends_nothing_of_the_budget() {
    let service = under(tadoru_core::RateLimits::default().with_strangers(60, 100));
    let query = any_at_host();
    for _ in 0..600 {
        ask_from(&service, &query, &stranger(0), Transport::Udp).await;
    }
    for n in 1..=40 {
        let (_, out) = ask_from(&service, &query, &stranger(n), Transport::Udp).await;
        assert!(is_full(&out), "stranger {n}");
    }
    let (_, out) = ask_from(&service, &query, &stranger(41), Transport::Udp).await;
    assert!(is_slip(&out, &query), "the budget is spent");
}

/// A revision keeps the count of the budget, as it keeps the counts of the bar, and a new budget in
/// it applies at once: a budget of 3 spent, then a revision to 3 still refuses, and one to 4 lets
/// one more through. Break: a reload that gives the service a new budget.
#[tokio::test]
async fn a_revision_keeps_the_count_and_takes_the_new_budget() {
    let service = under(tadoru_core::RateLimits::default().with_strangers(60, 3));
    let query = any_at_host();
    for n in 0..3 {
        let (_, out) = ask_from(&service, &query, &stranger(n), Transport::Udp).await;
        assert!(is_full(&out), "stranger {n}");
    }
    let revise = |revision: u64, per_second: u32| {
        let running = service.settings();
        service.reload(
            Revision::new(revision),
            Settings {
                rates: running.rates.clone().with_strangers(60, per_second),
                ..running
            },
        );
    };
    revise(2, 3);
    let (_, out) = ask_from(&service, &query, &stranger(3), Transport::Udp).await;
    assert!(is_slip(&out, &query), "the count survived the reload");
    revise(3, 4);
    let (_, out) = ask_from(&service, &query, &stranger(4), Transport::Udp).await;
    assert!(is_full(&out), "the new budget is in force");
    let (_, out) = ask_from(&service, &query, &stranger(5), Transport::Udp).await;
    assert!(is_slip(&out, &query));
}

/// The charge itself, at a time this test fixes: the bar of a stranger refuses with the key of its
/// address, and the budget with `Refusal::Server`. A client in `rate_bypass` passes both. Break: a
/// bypass read by the table alone, which leaves the budget to charge.
#[test]
fn the_charge_names_what_refused() {
    let bypassed: std::net::IpAddr = "198.51.100.9".parse().expect("an address");
    let range = dns_proto::IpNet::parse("198.51.100.9/32").expect("a range");
    let rates = tadoru_core::RateLimits::new(1000, vec![range]).with_strangers(1, 2);
    let service = under(rates.clone());
    let now = Instant::now();
    let one: std::net::IpAddr = "203.0.113.1".parse().expect("an address");
    let two: std::net::IpAddr = "203.0.114.1".parse().expect("an address");
    let three: std::net::IpAddr = "203.0.115.1".parse().expect("an address");
    assert!(service.charge_stranger(one, &rates, now).is_ok());
    match service.charge_stranger(one, &rates, now) {
        Err(Refusal::Client(over)) => assert_eq!(over.key, one),
        other => panic!("the bar of one address: {other:?}"),
    }
    assert!(service.charge_stranger(two, &rates, now).is_ok());
    assert!(matches!(
        service.charge_stranger(three, &rates, now),
        Err(Refusal::Server { .. })
    ));
    for _ in 0..10 {
        assert!(service.charge_stranger(bypassed, &rates, now).is_ok());
    }
}

/// An answer that passes the bar of its stranger and meets a spent budget stays charged to its
/// address and its prefix. Under a bar of one a minute and a budget of one, the first stranger of
/// a /24 passes, and seven more of the same /24 are refused by the budget. With the budget then
/// off, in the same minute, the second stranger is refused by the bar of its address, and a ninth
/// address of the /24 by the bar of its prefix, which holds eight. Break: refund the bar where the
/// budget refuses.
#[test]
fn a_refusal_of_the_budget_keeps_the_charge_of_the_bar() {
    let budgeted = tadoru_core::RateLimits::default().with_strangers(1, 1);
    let service = under(budgeted.clone());
    let now = Instant::now();
    let host = |last: u8| std::net::IpAddr::from([203, 0, 113, last]);
    assert!(service.charge_stranger(host(1), &budgeted, now).is_ok());
    for last in 2..=8 {
        assert!(
            matches!(
                service.charge_stranger(host(last), &budgeted, now),
                Err(Refusal::Server { .. })
            ),
            "stranger {last}"
        );
    }
    let unbudgeted = tadoru_core::RateLimits::default().with_strangers(1, 0);
    match service.charge_stranger(host(2), &unbudgeted, now) {
        Err(Refusal::Client(over)) => {
            assert_eq!(over.scope, rate::Scope::Address);
            assert_eq!(over.key, host(2));
        }
        other => panic!("the address kept its charge: {other:?}"),
    }
    match service.charge_stranger(host(9), &unbudgeted, now) {
        Err(Refusal::Client(over)) => assert_eq!(over.scope, rate::Scope::Prefix),
        other => panic!("the prefix kept its charges: {other:?}"),
    }
}
