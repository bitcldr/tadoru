//! The lookup of a server that the DNS client names by its host name
//! (`11-console-parity/03-dns-client.md`, "A server named by its host name", task 15).
//!
//! The task asks this server, as the server itself, for AAAA and A at the same time, each within
//! the time of one attempt. It reads the addresses at the end of the chain from the name alone, as
//! the flattening task of an ANAME does, so a record of another owner in the answer is never an
//! address of the target. The rule of the target then runs on every address, IPv6 first, and the
//! first that passes is pinned. Nothing looks the name up again.
//!
//! The cut of a lookup ends the wait of this query, not the resolution under it. A resolution of
//! the server runs in a task of its own, which other questions can wait on too, so it ends by the
//! deadline of the resolver and fills the cache (review CN-P-001).

use std::future::Future;
use std::net::IpAddr;
use std::time::Duration;

use api::dns_client::RefusedAddress;
use dns_proto::{Name, RData, Rcode, RecordType};
use pipeline::Lookup;
use pipeline::flattened::{chain, on_chain};
use tokio::time::Instant;

/// How many addresses the answer and a problem show. The rule reads every address, so this bounds
/// what is shown alone (review CN-P-003).
pub(super) const SHOWN: usize = 32;

/// How long before the deadline of a resolution the route cuts its lookup, so its own cut comes
/// first and a lookup that no upstream answered in time is `timeout`.
const BEFORE_RESOLUTION: Duration = Duration::from_millis(100);

/// The longest a lookup may take where the server gives a lookup of its own `resolving`: that less
/// [`BEFORE_RESOLUTION`], and half of it at least, for a deadline that short.
pub(super) fn cut_before(resolving: Duration) -> Duration {
    resolving
        .saturating_sub(BEFORE_RESOLUTION)
        .max(resolving / 2)
}

/// What the lookup of one type gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum OfType {
    /// NOERROR, with these addresses at the end of the chain, in the order of the answer.
    Addresses(Vec<IpAddr>),
    /// No address: NOERROR with none of the type, or another response code.
    NoAddress(Rcode),
    /// Not asked, because the server had no room for background work.
    Skipped,
    /// The lookup did not end in the time of one attempt.
    Cut,
    /// SERVFAIL, because nothing answered in time: the last attempt timed out, or a deadline of the
    /// resolution, of its question, of the chase of its reply or of the query ran out. A chain
    /// question of the chase that timed out on its own attempt or deadline counts too, where the
    /// chase then ends unresolvable on it (task 15d, review CR-Y-001). The resolution can be an
    /// older one that the lookup joined (task 15c, reviews CN-Y-001, CR-X-001 and CR-A-007).
    TimedOut,
}

impl OfType {
    /// What the type gave, in the words of a problem. Numbers and response codes alone, never a
    /// name.
    fn word(&self, allowance: Duration) -> String {
        match self {
            Self::Addresses(addresses) => format!("{} addresses", addresses.len()),
            Self::NoAddress(Rcode::NOERROR) => "NOERROR with no address".to_owned(),
            Self::NoAddress(rcode) => rcode.to_string(),
            Self::Skipped => {
                "not looked up, because the server had no room for background work".to_owned()
            }
            Self::Cut => format!("did not end in {} ms", allowance.as_millis()),
            Self::TimedOut => "SERVFAIL, because no upstream answered in time".to_owned(),
        }
    }
}

/// What the lookup of AAAA and A gave together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Looked {
    pub(super) six: OfType,
    pub(super) four: OfType,
}

impl Looked {
    /// Every address of the two lookups, in its canonical form, so an IPv4 address mapped into
    /// IPv6 is that IPv4 address, as the rule reads it. The IPv6 addresses come first, then the
    /// IPv4 ones, each in the order of its answer, and none twice.
    pub(super) fn addresses(&self) -> Vec<IpAddr> {
        let given = [&self.six, &self.four]
            .into_iter()
            .filter_map(|of| match of {
                OfType::Addresses(addresses) => Some(addresses.iter()),
                OfType::NoAddress(_) | OfType::Skipped | OfType::Cut | OfType::TimedOut => None,
            })
            .flatten()
            .map(IpAddr::to_canonical);
        let (six, four): (Vec<IpAddr>, Vec<IpAddr>) = given.partition(IpAddr::is_ipv6);
        let mut seen = std::collections::HashSet::new();
        six.into_iter()
            .chain(four)
            .filter(|address| seen.insert(*address))
            .collect()
    }

    /// Whether a query with no address is a `timeout` rather than `unresolved`: either lookup was
    /// cut or ran out of time, and neither answered NXDOMAIN. An NXDOMAIN says that the name holds
    /// no record of any type (RFC 8020), so the cut of the other type does not change the word
    /// (review CN-A-006).
    pub(super) fn timed_out(&self) -> bool {
        let nxdomain = OfType::NoAddress(Rcode::NXDOMAIN);
        let late = |of: &OfType| matches!(of, OfType::Cut | OfType::TimedOut);
        (late(&self.six) || late(&self.four)) && self.six != nxdomain && self.four != nxdomain
    }

    /// The problem of a lookup that gave no address: what each type gave, and where either
    /// answered SERVFAIL, what that can mean.
    pub(super) fn problem(&self, allowance: Duration) -> String {
        let lead = match self.timed_out() {
            true => "the lookup of the host name did not end in time",
            false => "the host name gave no address",
        };
        let mut problem = format!(
            "{lead}: AAAA {}, A {}",
            self.six.word(allowance),
            self.four.word(allowance)
        );
        if [&self.six, &self.four].contains(&&OfType::NoAddress(Rcode::SERVFAIL)) {
            problem.push_str(
                ". A SERVFAIL can mean that no upstream answered in time, or that the rebinding \
                 check of this server took a private address out of an answer from outside. \
                 Write the address in server to ask it with no lookup",
            );
        }
        problem
    }
}

/// Look `name` up for AAAA and A at the same time through `lookup`, each cut at `until`.
pub(super) async fn look_up<L, Fut>(lookup: &L, name: &Name<'static>, until: Instant) -> Looked
where
    L: Fn(Name<'static>, RecordType) -> Fut,
    Fut: Future<Output = Lookup>,
{
    let (six, four) = tokio::join!(
        of_type(lookup, name, RecordType::AAAA, until),
        of_type(lookup, name, RecordType::A, until),
    );
    Looked { six, four }
}

/// One type, cut at `until`. The cut drops the wait alone: a resolution that the lookup started
/// runs on in its own task. The clock is read before the lookup and after its answer is read, as
/// an attempt reads it, so an answer that is ready at `until` or later is no answer: tokio polls
/// the lookup before its timer (review CN-X-002).
async fn of_type<L, Fut>(
    lookup: &L,
    name: &Name<'static>,
    qtype: RecordType,
    until: Instant,
) -> OfType
where
    L: Fn(Name<'static>, RecordType) -> Fut,
    Fut: Future<Output = Lookup>,
{
    if Instant::now() >= until {
        return OfType::Cut;
    }
    let read = match tokio::time::timeout_at(until, lookup(name.clone(), qtype)).await {
        Ok(found) => read(name, qtype, found),
        Err(_) => return OfType::Cut,
    };
    match Instant::now() >= until {
        true => OfType::Cut,
        false => read,
    }
}

/// The addresses of `qtype` that `found` gives for `name`: only on NOERROR, and only the records
/// owned by the end of the chain from `name`. An upstream can carry what nobody asked for.
pub(super) fn read(name: &Name<'static>, qtype: RecordType, found: Lookup) -> OfType {
    let answers = match found {
        Lookup::Skipped => return OfType::Skipped,
        Lookup::Answered {
            timed_out: true, ..
        } => return OfType::TimedOut,
        Lookup::Answered { rcode, .. } if rcode != Rcode::NOERROR => {
            return OfType::NoAddress(rcode);
        }
        Lookup::Answered { answers, .. } => answers,
    };
    let names = chain(name, &answers);
    let end = names.last().unwrap_or(name);
    let addresses: Vec<IpAddr> = answers
        .iter()
        .filter(|record| on_chain(&names, record) && record.name == *end)
        .filter_map(|record| match (qtype, &record.rdata) {
            (RecordType::AAAA, RData::Aaaa(address)) => Some(IpAddr::V6(*address)),
            (RecordType::A, RData::A(address)) => Some(IpAddr::V4(*address)),
            _ => None,
        })
        .collect();
    match addresses.is_empty() {
        true => OfType::NoAddress(Rcode::NOERROR),
        false => OfType::Addresses(addresses),
    }
}

/// At most [`SHOWN`] of `items`, as text joined by commas, with the count of the rest.
pub(super) fn shown<T: std::fmt::Display>(items: &[T]) -> String {
    let mut text = items
        .iter()
        .take(SHOWN)
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    if let Some(more) = items.len().checked_sub(SHOWN).filter(|more| *more > 0) {
        text.push_str(&format!(", and {more} more addresses"));
    }
    text
}

/// The problem of a host name whose every address the rule refused.
pub(super) fn refused_problem(refused: &[RefusedAddress]) -> String {
    format!(
        "the rule of the target refused each address of the host name: {}",
        shown(refused)
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    use dns_proto::{Class, Record, Ttl};

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
        Record {
            name: name(owner),
            class: Class::IN,
            ttl: Ttl::new(60).unwrap(),
            rdata,
        }
    }

    fn answered(answers: Vec<Record<'static>>) -> Lookup {
        Lookup::Answered {
            rcode: Rcode::NOERROR,
            answers,
            authorities: Vec::new(),
            timed_out: false,
        }
    }

    /// The addresses at the end of the chain alone, of the type asked: an alias leads on, a record
    /// of another owner and one of the other type are not read. Break: read every A of the answer.
    #[test]
    fn only_the_end_of_the_chain_gives_addresses() {
        let target = name("dns.example.test");
        let found = answered(vec![
            record("dns.example.test", RData::Cname(name("edge.example.net"))),
            record("edge.example.net", RData::A("192.0.2.1".parse().unwrap())),
            record("other.example.net", RData::A("192.0.2.9".parse().unwrap())),
            record(
                "edge.example.net",
                RData::Aaaa("2001:db8::1".parse().unwrap()),
            ),
        ]);
        assert_eq!(
            read(&target, RecordType::A, found),
            OfType::Addresses(vec!["192.0.2.1".parse().unwrap()])
        );
        let alias_alone = answered(vec![record(
            "dns.example.test",
            RData::Cname(name("edge.example.net")),
        )]);
        assert_eq!(
            read(&target, RecordType::A, alias_alone),
            OfType::NoAddress(Rcode::NOERROR)
        );
        assert_eq!(
            read(&target, RecordType::A, Lookup::Skipped),
            OfType::Skipped
        );
        let failed = Lookup::Answered {
            rcode: Rcode::NXDOMAIN,
            answers: vec![record(
                "dns.example.test",
                RData::A("192.0.2.1".parse().unwrap()),
            )],
            authorities: Vec::new(),
            timed_out: false,
        };
        assert_eq!(
            read(&target, RecordType::A, failed),
            OfType::NoAddress(Rcode::NXDOMAIN),
            "a failure with records in it gives none"
        );
    }

    /// IPv6 first, a mapped address as its IPv4 address and with the IPv4 ones, and none twice.
    /// Break: keep the mapped form, or put the IPv4 addresses first.
    #[test]
    fn the_addresses_are_canonical_and_ipv6_first() {
        let looked = Looked {
            six: OfType::Addresses(vec![
                "::ffff:192.0.2.1".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
            ]),
            four: OfType::Addresses(vec![
                "192.0.2.1".parse().unwrap(),
                "192.0.2.2".parse().unwrap(),
            ]),
        };
        let addresses: Vec<IpAddr> = ["2001:db8::1", "192.0.2.1", "192.0.2.2"]
            .iter()
            .map(|text| text.parse().unwrap())
            .collect();
        assert_eq!(looked.addresses(), addresses);
    }

    /// Each word of a type, and the hint of the rebinding check on a SERVFAIL alone. No problem
    /// holds a name. Break: drop the hint, or name the host.
    #[test]
    fn the_problems_say_what_each_type_gave() {
        let allowance = Duration::from_millis(100);
        let nx = Looked {
            six: OfType::NoAddress(Rcode::NXDOMAIN),
            four: OfType::NoAddress(Rcode::NOERROR),
        };
        assert_eq!(
            nx.problem(allowance),
            "the host name gave no address: AAAA NXDOMAIN, A NOERROR with no address"
        );
        assert!(!nx.timed_out());
        let servfail = Looked {
            six: OfType::NoAddress(Rcode::SERVFAIL),
            four: OfType::Skipped,
        };
        let problem = servfail.problem(allowance);
        assert!(problem.contains("AAAA SERVFAIL"), "{problem}");
        assert!(
            problem.contains("A not looked up, because the server had no room"),
            "{problem}"
        );
        assert!(
            problem.contains("no upstream answered in time"),
            "{problem}"
        );
        assert!(problem.contains("rebinding check"), "{problem}");
        let cut = Looked {
            six: OfType::Cut,
            four: OfType::NoAddress(Rcode::NOERROR),
        };
        assert!(cut.timed_out());
        assert_eq!(
            cut.problem(allowance),
            "the lookup of the host name did not end in time: AAAA did not end in 100 ms, A \
             NOERROR with no address"
        );
        let nx = Looked {
            six: OfType::Cut,
            four: OfType::NoAddress(Rcode::NXDOMAIN),
        };
        assert!(!nx.timed_out(), "an NXDOMAIN comes before the cut");
        assert_eq!(
            nx.problem(allowance),
            "the host name gave no address: AAAA did not end in 100 ms, A NXDOMAIN"
        );
    }

    /// A SERVFAIL that came because nothing answered in time reads as `TimedOut`, and makes the
    /// query a `timeout` with no hint of the rebinding check. An NXDOMAIN of the other type still
    /// wins, and a plain SERVFAIL stays `NoAddress` (task 15c, review CN-Y-001). Break: read a
    /// `timed_out` lookup as its code.
    #[test]
    fn a_lookup_that_ran_out_of_time_is_a_timeout() {
        let target = name("dns.example.test");
        let late = Lookup::Answered {
            rcode: Rcode::SERVFAIL,
            answers: Vec::new(),
            authorities: Vec::new(),
            timed_out: true,
        };
        assert_eq!(read(&target, RecordType::A, late), OfType::TimedOut);
        let failed = Lookup::Answered {
            rcode: Rcode::SERVFAIL,
            answers: Vec::new(),
            authorities: Vec::new(),
            timed_out: false,
        };
        assert_eq!(
            read(&target, RecordType::A, failed),
            OfType::NoAddress(Rcode::SERVFAIL)
        );
        let allowance = Duration::from_millis(3000);
        let both = Looked {
            six: OfType::TimedOut,
            four: OfType::TimedOut,
        };
        assert!(both.timed_out());
        assert_eq!(
            both.problem(allowance),
            "the lookup of the host name did not end in time: AAAA SERVFAIL, because no upstream \
             answered in time, A SERVFAIL, because no upstream answered in time"
        );
        let nx = Looked {
            six: OfType::TimedOut,
            four: OfType::NoAddress(Rcode::NXDOMAIN),
        };
        assert!(
            !nx.timed_out(),
            "an NXDOMAIN wins over a lookup out of time"
        );
    }

    /// An answer that is ready only after `until` is no answer, though tokio polls the lookup
    /// before its timer: the lookup is polled once, the clock passes `until`, the answer comes,
    /// and the next poll gives `Cut` (review CN-X-002). The control: the same answer before
    /// `until` gives its address. A lookup that `until` has passed before it starts is not asked.
    /// Break: drop the reads of the clock around the lookup.
    #[tokio::test(start_paused = true)]
    async fn an_answer_ready_after_its_cut_is_no_answer() {
        let target = name("dns.example.test");
        for late in [true, false] {
            let (send, receive) = tokio::sync::oneshot::channel::<Lookup>();
            let receive = std::sync::Mutex::new(Some(receive));
            let lookup = |_: Name<'static>, _: RecordType| {
                let receive = receive.lock().unwrap().take().unwrap();
                async move { receive.await.unwrap() }
            };
            let until = Instant::now() + Duration::from_millis(100);
            let mut asking = Box::pin(of_type(&lookup, &target, RecordType::A, until));
            assert!(
                tokio::time::timeout(Duration::ZERO, &mut asking)
                    .await
                    .is_err(),
                "the lookup waits"
            );
            if late {
                tokio::time::advance(Duration::from_millis(150)).await;
            }
            let found = answered(vec![record(
                "dns.example.test",
                RData::A("192.0.2.1".parse().unwrap()),
            )]);
            send.send(found).unwrap();
            let got = asking.await;
            match late {
                true => assert_eq!(got, OfType::Cut),
                false => assert_eq!(got, OfType::Addresses(vec!["192.0.2.1".parse().unwrap()])),
            }
        }
        let never = |_: Name<'static>, _: RecordType| -> std::future::Ready<Lookup> {
            panic!("asked after its cut")
        };
        let past = Instant::now();
        assert_eq!(
            of_type(&never, &target, RecordType::A, past).await,
            OfType::Cut
        );
    }

    /// The cut comes 100 ms before a deadline of 200 ms or more, and at half of a shorter one
    /// (review CN-Y-002). Break: drop the floor of half.
    #[test]
    fn the_cut_comes_before_the_deadline_of_the_resolution() {
        let ms = Duration::from_millis;
        assert_eq!(cut_before(ms(3000)), ms(2900));
        assert_eq!(cut_before(ms(201)), ms(101));
        assert_eq!(cut_before(ms(200)), ms(100));
        assert_eq!(cut_before(ms(199)), ms(99) + Duration::from_micros(500));
        assert_eq!(cut_before(ms(100)), ms(50));
        assert_eq!(cut_before(Duration::ZERO), Duration::ZERO);
    }

    /// The bound of what is shown, and the count of the rest. Break: show every item.
    #[test]
    fn at_most_32_are_shown_with_the_count_of_the_rest() {
        let few: Vec<u32> = (0..32).collect();
        assert!(!shown(&few).contains("more"));
        assert_eq!(shown(&few).split(", ").count(), 32);
        let many: Vec<u32> = (0..40).collect();
        let text = shown(&many);
        assert!(text.ends_with(", 31, and 8 more addresses"), "{text}");
    }
}
