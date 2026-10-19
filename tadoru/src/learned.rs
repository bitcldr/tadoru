//! The refresh of the stub zones that learn their servers from primaries
//! (`docs/09-authoritative-zones/07-zone-types.md`).
//!
//! A refresh asks one primary, with recursion clear, the questions that `zone::Learning` gives it
//! in order: the SOA of the apex, the NS set, then the addresses of each server inside the zone.
//! A question that times out is asked again, twice at most. A failure at any step ends the refresh
//! with that primary, and the next one is asked from the start.

use std::net::SocketAddr;
use std::time::SystemTime;

/// The most questions one refresh asks one primary: the SOA, the NS set, and A and AAAA for each of
/// eight servers. One more is a primary that never lets the exchange end.
const MOST_QUESTIONS: usize = 2 + 2 * zone::MAX_STUB_SERVERS;

/// How often one question is asked of one primary where it gets no reply.
const QUESTION_TRIES: usize = 3;

/// What one refresh of the stub at `apex` learned, from the first of `primaries` that answers
/// every question before `until`, or why each one failed.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the refresh task of a later commit calls it")
)]
pub(crate) async fn refresh(
    client: &resolver::UpstreamClient,
    apex: &dns_proto::Name<'_>,
    primaries: &[SocketAddr],
    until: tokio::time::Instant,
) -> Result<zone::LearnedStub, String> {
    let mut failures = Vec::with_capacity(primaries.len());
    for primary in primaries {
        if tokio::time::Instant::now() >= until {
            failures.push(String::from("the refresh ran out of its time"));
            break;
        }
        match ask(client, apex, primaries, *primary, until).await {
            Ok(learned) => return Ok(learned),
            Err(failure) => failures.push(format!("{primary}: {failure}")),
        }
    }
    Err(failures.join("; "))
}

/// The exchange of a refresh with one primary.
async fn ask(
    client: &resolver::UpstreamClient,
    apex: &dns_proto::Name<'_>,
    primaries: &[SocketAddr],
    primary: SocketAddr,
    until: tokio::time::Instant,
) -> Result<zone::LearnedStub, String> {
    let mut learning = zone::Learning::new(apex, primaries);
    for _ in 0..MOST_QUESTIONS {
        let request = resolver::Request::new(learning.question());
        let mut reply = Err(String::from("no question asked"));
        // The client checks the ID, the source and the question of each reply, and asks again over
        // TCP where a datagram came back truncated. A question with no reply is asked again, as a
        // walk asks a server again, because one lost datagram is no reason to give up a primary.
        for _ in 0..QUESTION_TRIES {
            // Each copy waits the timeout of the client, the `upstream_timeout` of the revision,
            // and the refresh as a whole waits no longer than `until`.
            let attempt = until.min(tokio::time::Instant::now() + client.timeout());
            let exchange = client
                .exchange(
                    &request,
                    resolver::UpstreamProtocol::Udp,
                    &resolver::UpstreamAddress::plain(primary),
                    attempt,
                    resolver::Recursion::Clear,
                    resolver::client::OnMismatch::Escalate,
                )
                .await;
            reply = exchange.reply.map_err(|error| error.to_string());
            if reply.is_ok() || tokio::time::Instant::now() >= until {
                break;
            }
        }
        match learning
            .take(&reply?, SystemTime::now())
            .map_err(|error| error.to_string())?
        {
            zone::Learned::Ask(next) => learning = next,
            zone::Learned::Done(learned) => return Ok(learned),
        }
    }
    Err(format!(
        "asked {MOST_QUESTIONS} questions and learned no set of servers"
    ))
}

/// When the next refresh of a stub is due, from what it holds and from the last failure since it
/// last learned anything. A stub with nothing learned is due at once, and after a failure it waits
/// the retry of its timers, or the shortest retry where it holds none. A stub holds its servers
/// until the refresh of its timers ends. A time of refresh later than `now`, after the clock moved
/// back, is due at once, and a failure later than `now` counts as one at `now`.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the refresh task of a later commit calls it")
)]
pub(crate) fn next_refresh(
    held: Option<&zone::LearnedStub>,
    failed_at: Option<SystemTime>,
    now: SystemTime,
) -> SystemTime {
    if let Some(failed_at) = failed_at {
        let retry = held.map_or(zone::MIN_STUB_RETRY, |held| held.timers().retry());
        return failed_at.min(now) + retry;
    }
    match held {
        Some(held) if held.refreshed() <= now => held.refreshed() + held.timers().refresh(),
        Some(_) | None => now,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use super::*;
    use dns_proto::{Class, Message, Name, RData, Rcode, Record, RecordType, Ttl};
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    /// A primary of `corp.example` on loopback that holds `dc1.corp.example` at `address`. It
    /// drops the first `drops` copies of each question, and a silent one answers nothing. It
    /// counts the questions.
    struct Primary {
        socket: SocketAddr,
        asked: Arc<AtomicUsize>,
    }

    async fn primary_with(silent: bool, drops: usize, address: [u8; 4]) -> Primary {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            let mut copies: HashMap<(Name<'static>, RecordType), usize> = HashMap::new();
            while let Ok((len, sender)) = socket.recv_from(&mut buffer).await {
                counted.fetch_add(1, Ordering::SeqCst);
                if silent {
                    continue;
                }
                let query = Message::parse(&buffer[..len]).unwrap();
                let question = query.questions[0].clone().into_owned();
                let copy = copies
                    .entry((question.name.clone(), question.qtype))
                    .or_default();
                *copy += 1;
                if *copy <= drops {
                    continue;
                }
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.flags = reply.flags.with_authoritative(true);
                let ttl = Ttl::new(300).unwrap();
                let record =
                    |data: RData<'static>| Record::new(question.name.clone(), Class::IN, ttl, data);
                match (question.name.to_string().as_str(), question.qtype) {
                    ("corp.example.", RecordType::SOA) => {
                        reply.answers.push(record(RData::Soa(soa())));
                    }
                    ("corp.example.", RecordType::NS) => {
                        reply
                            .answers
                            .push(record(RData::Ns(name("dc1.corp.example"))));
                    }
                    ("dc1.corp.example.", RecordType::A) => {
                        reply.answers.push(record(RData::A(address.into())));
                    }
                    ("dc1.corp.example.", RecordType::AAAA) => {}
                    _ => reply.set_rcode(Rcode::REFUSED),
                }
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, sender).await;
            }
        });
        Primary {
            socket: local,
            asked,
        }
    }

    async fn primary(silent: bool) -> Primary {
        primary_with(silent, 0, [10, 0, 0, 53]).await
    }

    fn soa() -> dns_proto::Soa<'static> {
        dns_proto::Soa {
            mname: name("dc1.corp.example"),
            rname: name("admin.corp.example"),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 300,
        }
    }

    fn client() -> resolver::UpstreamClient {
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(200))
    }

    fn until() -> tokio::time::Instant {
        tokio::time::Instant::now() + Duration::from_secs(10)
    }

    /// What `corp.example` learned at `refreshed` from `primaries`: `dc1` at 10.0.0.54.
    pub(crate) fn learned_at(refreshed: SystemTime, primaries: &[SocketAddr]) -> zone::LearnedStub {
        let servers = zone::StubServers::read(
            &name("corp.example"),
            "$TTL 300\n@ IN NS dc1\ndc1 IN A 10.0.0.54\n",
        )
        .unwrap();
        zone::LearnedStub::new(
            servers,
            refreshed,
            zone::StubTimers::of_soa(&soa()),
            primaries,
        )
    }

    /// A refresh learns the servers, the timers of the SOA of its primary, and its primaries.
    /// Where the first primary is silent, the next one is asked from the start, and the failure of
    /// each names it.
    #[tokio::test]
    async fn a_refresh_asks_the_next_primary_where_one_fails() {
        let silent = primary(true).await;
        let answering = primary(false).await;
        let primaries = [silent.socket, answering.socket];
        let learned = refresh(&client(), &name("corp.example"), &primaries, until())
            .await
            .expect("the second primary answers");
        assert!(silent.asked.load(Ordering::SeqCst) >= 1);
        assert!(learned.from_primaries(&primaries));
        let servers: Vec<_> = learned
            .servers()
            .servers()
            .iter()
            .map(|server| (server.name().clone(), server.addresses().to_vec()))
            .collect();
        assert_eq!(
            servers,
            [(
                name("dc1.corp.example"),
                vec![std::net::IpAddr::from([10, 0, 0, 53])]
            )]
        );
        let failed = refresh(&client(), &name("corp.example"), &[silent.socket], until())
            .await
            .expect_err("nobody answers");
        assert!(failed.contains(&silent.socket.to_string()), "{failed}");
    }

    /// A question that gets no reply is asked again, twice at most, before the primary is given
    /// up: a primary that drops the first two copies of each question still teaches the stub, and
    /// one that drops three does not (LSN1-8).
    #[tokio::test]
    async fn a_question_with_no_reply_is_asked_again() {
        let dropping = primary_with(false, 2, [10, 0, 0, 53]).await;
        let learned = refresh(
            &client(),
            &name("corp.example"),
            &[dropping.socket],
            until(),
        )
        .await
        .expect("the third copy of each question gets its reply");
        assert_eq!(learned.servers().servers().len(), 1);
        let stubborn = primary_with(false, 3, [10, 0, 0, 53]).await;
        refresh(
            &client(),
            &name("corp.example"),
            &[stubborn.socket],
            until(),
        )
        .await
        .expect_err("three copies at most");
    }

    /// The next refresh: at once with nothing learned, at the end of the refresh of the timers
    /// after a refresh, at once where the time of the refresh is past the clock, and the retry
    /// after a failure, the shortest one where nothing was learned. A failure later than the clock
    /// counts as one now, so a clock that moved back does not hold the retry off (LS1-011).
    #[test]
    fn the_next_refresh_follows_the_timers() {
        let noon = SystemTime::UNIX_EPOCH + Duration::from_secs(1_792_152_000);
        let held = learned_at(noon, &["192.0.2.53:53".parse().unwrap()]);
        let hour = Duration::from_secs(3600);
        let retry = Duration::from_secs(600);
        assert_eq!(next_refresh(None, None, noon), noon);
        assert_eq!(next_refresh(Some(&held), None, noon), noon + hour);
        assert_eq!(next_refresh(Some(&held), None, noon - hour), noon - hour);
        let failed = noon + 2 * hour;
        assert_eq!(
            next_refresh(Some(&held), Some(failed), failed),
            failed + retry
        );
        assert_eq!(
            next_refresh(None, Some(failed), failed),
            failed + zone::MIN_STUB_RETRY
        );
        assert_eq!(
            next_refresh(Some(&held), Some(noon + 30 * hour), noon + 2 * hour),
            noon + 2 * hour + retry
        );
    }
}
