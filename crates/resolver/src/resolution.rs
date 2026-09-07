//! Driving one question to an answer, across however many upstreams it takes.
//!
//! [`crate::UpstreamClient`] makes one attempt against one upstream. This is
//! the layer above: it decides how many attempts happen, where each one goes,
//! and when to stop.
//!
//! The stopping rule is a deadline rather than a count, and that is the point
//! of the module. A count and a per-attempt timeout multiply, and nobody
//! multiplies them: three attempts at two seconds is six seconds, which is
//! longer than the pipeline will wait, so the resolver's own limit would never
//! apply. A deadline states the worst case directly.
//!
//! See `docs/02-forwarder-and-cache/01-upstream-client.md`.

use std::time::Duration;

use dns_proto::Message;
use metrics::counter;
use tokio::time::Instant;

use crate::client::UpstreamClient;
use crate::error::UpstreamError;
use crate::request::Request;
use crate::telemetry::UPSTREAM_RETRIES;
use crate::upstream::Upstream;

/// How the retry budget is spent.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    /// The whole resolution, across every attempt.
    ///
    /// The pipeline allows 4 seconds (`DnsService::DEFAULT_DEADLINE`), and the
    /// answer still has to be written, so this finishes inside it.
    pub deadline: Duration,
    /// How many attempts after the first. RFC 9520 section 3.1 wants a bound
    /// per server, because retrying without one is how a resolver attacks its
    /// own upstreams.
    pub max_retries: usize,
    /// The wait before the first retry. Each further one doubles, which
    /// RFC 1123 section 6.1.3.3 asks for.
    pub backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            deadline: Duration::from_secs(3),
            max_retries: 2,
            backoff: Duration::from_millis(100),
        }
    }
}

/// Resolves a question by asking upstreams until one answers.
#[derive(Debug, Clone, Default)]
pub struct Resolution {
    client: UpstreamClient,
    policy: RetryPolicy,
}

impl Resolution {
    pub fn new(client: UpstreamClient, policy: RetryPolicy) -> Self {
        Self { client, policy }
    }

    /// What is left of the deadline, or `None` when it is spent.
    ///
    /// One place, called twice: once before waiting out a backoff and once
    /// before an attempt. A second copy of this arithmetic is how a deadline
    /// quietly stops being enforced.
    fn remaining(&self, started: Instant) -> Option<Duration> {
        let left = self.policy.deadline.checked_sub(started.elapsed())?;
        (!left.is_zero()).then_some(left)
    }

    /// Ask until one upstream answers, the deadline is spent, or the retries
    /// run out.
    ///
    /// `upstreams` is tried in the order given. Phase 02's
    /// `05-latency-based-selection.md` decides that order; here it is whatever
    /// the caller passed.
    ///
    /// The error returned is the **last** one, which is the most recent thing
    /// that went wrong. Every attempt is counted, so the ones that are not
    /// returned are still visible.
    pub async fn resolve(
        &self,
        request: &Request<'_>,
        upstreams: &[Upstream],
    ) -> Result<Message<'static>, UpstreamError> {
        if upstreams.is_empty() {
            return Err(UpstreamError::NoAddresses);
        }

        let started = Instant::now();
        let mut last = None;
        // Doubling carried forward, so no shift can overflow however large the
        // retry count is set.
        let mut backoff = self.policy.backoff;

        for attempt in 0..=self.policy.max_retries {
            if attempt > 0 {
                let Some(left) = self.remaining(started) else {
                    break;
                };
                // Never past what is left. A backoff that outlasts the deadline
                // is a wait with no attempt after it.
                tokio::time::sleep(backoff.min(left)).await;
                backoff = backoff.saturating_mul(2);
            }

            // The attempt gets the smaller of its own timeout and what is left
            // of the whole deadline, so a slow first attempt shortens the
            // second rather than overrunning the budget.
            let Some(left) = self.remaining(started) else {
                break;
            };
            let deadline = Instant::now() + left.min(self.client.timeout());

            // A retry goes somewhere else. Asking the address that just failed
            // to answer usually fails again, and it is the one upstream we have
            // evidence against. The address rotates as well as the upstream:
            // one operator's primary and secondary are separate machines, so
            // retrying an upstream without moving to its other address asks the
            // dead machine again.
            let upstream = &upstreams[attempt % upstreams.len()];
            let rotated = upstream.rotated(attempt / upstreams.len());

            // Counted here rather than before the wait, so a backoff that
            // consumed the budget does not record a retry that never happened.
            if attempt > 0 {
                counter!(UPSTREAM_RETRIES).increment(1);
            }

            // Each attempt draws a new identifier and binds a new socket, so an
            // attacker who guessed one does not get a second chance at it.
            match self.client.resolve_until(request, &rotated, deadline).await {
                Ok(answer) => return Ok(answer),
                // A full socket budget is ours, not the upstream's. Another
                // address cannot relieve it, so retrying would spend the
                // backoff and the deadline to reach the same answer.
                Err(error @ UpstreamError::NoSocketsLeft { .. }) => return Err(error),
                Err(error) => last = Some(error),
            }
        }

        // No attempt ran, so the deadline was already spent when we started.
        // Reporting `NoAddresses` here would name the wrong cause.
        Err(last.unwrap_or(UpstreamError::DeadlineSpent {
            deadline: self.policy.deadline,
        }))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Class, Name, Question, RData, Rcode, Record, RecordType, Ttl};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;

    /// An upstream that answers, or does not, and counts what it was asked.
    struct Counting {
        // The address is read by tests that build a multi-address upstream.
        address: SocketAddr,
        asked: Arc<AtomicUsize>,
    }

    impl Counting {
        /// `answer` decides what to do with each query: `Some` replies with
        /// that address, `None` stays silent.
        async fn bind(answer: Option<[u8; 4]>) -> Self {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = socket.local_addr().unwrap();
            let asked = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&asked);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                loop {
                    let Ok((len, from)) = socket.recv_from(&mut buffer).await else {
                        return;
                    };
                    counter.fetch_add(1, Ordering::Relaxed);
                    let Some(address) = answer else { continue };
                    let query = Message::parse(&buffer[..len]).unwrap();
                    let mut reply = Message::response_to(&query, 1232).into_owned();
                    reply.set_rcode(Rcode::NOERROR);
                    reply.answers.push(Record::new(
                        query.questions[0].name.clone().into_owned(),
                        Class::IN,
                        Ttl::new(300).unwrap(),
                        RData::A(address.into()),
                    ));
                    let mut out = Vec::new();
                    reply.write(&mut out).unwrap();
                    let _ = socket.send_to(&out, from).await;
                }
            });
            Self { address, asked }
        }

        fn upstream(&self) -> Upstream {
            Upstream::udp([self.address])
        }

        fn asked(&self) -> usize {
            self.asked.load(Ordering::Relaxed)
        }
    }

    fn question() -> Question<'static> {
        Question {
            name: Name::parse(b"\x07example\x03com\x00", 0)
                .unwrap()
                .0
                .into_owned(),
            qtype: RecordType::A,
            qclass: Class::IN,
        }
    }

    fn quick() -> Resolution {
        Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(60)),
            RetryPolicy {
                deadline: Duration::from_millis(500),
                max_retries: 2,
                backoff: Duration::from_millis(10),
            },
        )
    }

    #[tokio::test]
    async fn the_first_upstream_answers_and_the_rest_are_untouched() {
        let good = Counting::bind(Some([1, 1, 1, 1])).await;
        let spare = Counting::bind(Some([2, 2, 2, 2])).await;

        let answer = quick()
            .resolve(
                &Request::new(question()),
                &[good.upstream(), spare.upstream()],
            )
            .await
            .expect("the first one answered");

        assert_eq!(answer.answers[0].rdata, RData::A([1, 1, 1, 1].into()));
        assert_eq!(good.asked(), 1);
        assert_eq!(
            spare.asked(),
            0,
            "a working upstream must not be retried past"
        );
    }

    /// The point of the retry: a dead upstream costs one timeout, not the
    /// answer.
    #[tokio::test]
    async fn a_retry_goes_to_a_different_upstream() {
        let dead = Counting::bind(None).await;
        let alive = Counting::bind(Some([2, 2, 2, 2])).await;

        let answer = quick()
            .resolve(
                &Request::new(question()),
                &[dead.upstream(), alive.upstream()],
            )
            .await
            .expect("the second one answered");

        assert_eq!(answer.answers[0].rdata, RData::A([2, 2, 2, 2].into()));
        assert_eq!(dead.asked(), 1, "the dead one is not asked twice in a row");
        assert_eq!(alive.asked(), 1);
    }

    /// Attempts stop when the budget is gone, whatever number they reached.
    /// This is the difference between a deadline and a count: three attempts
    /// at 60 milliseconds would fit, but the deadline here does not allow it.
    #[tokio::test]
    async fn the_deadline_stops_the_attempts() {
        let dead = Counting::bind(None).await;
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(100)),
            RetryPolicy {
                // Room for one attempt and a little of the next.
                deadline: Duration::from_millis(120),
                max_retries: 5,
                backoff: Duration::from_millis(10),
            },
        );

        let started = Instant::now();
        let error = resolution
            .resolve(&Request::new(question()), &[dead.upstream()])
            .await
            .expect_err("nobody answered");

        assert_eq!(error.label(), "timeout", "got {error}");
        assert!(
            started.elapsed() <= Duration::from_millis(200),
            "the deadline was overrun: {:?}",
            started.elapsed()
        );
        assert!(
            dead.asked() < 5,
            "the retry count was spent instead of the deadline: {} attempts",
            dead.asked()
        );
    }

    /// The count bounds it too, when the deadline is generous. RFC 9520
    /// section 3.1 wants a bound per server, because retrying without one is
    /// how a resolver attacks its own upstreams.
    #[tokio::test]
    async fn the_retry_count_bounds_a_generous_deadline() {
        let dead = Counting::bind(None).await;
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(20)),
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 2,
                backoff: Duration::from_millis(1),
            },
        );

        let error = resolution
            .resolve(&Request::new(question()), &[dead.upstream()])
            .await
            .expect_err("nobody answered");

        assert_eq!(error.label(), "timeout");
        assert_eq!(dead.asked(), 3, "one attempt plus two retries");
    }

    /// The deadline covers the whole attempt, fallback included.
    ///
    /// This is the bug Codex found: UDP and TCP each took the attempt timeout,
    /// so a truncated datagram arriving late followed by a stalled stream cost
    /// two timeouts inside a budget that allowed one.
    #[tokio::test]
    async fn a_truncated_reply_then_a_stalled_stream_stays_inside_the_deadline() {
        // One port serving both. UDP answers TC after a delay; TCP accepts and
        // never replies.
        let datagram = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let shared = datagram.local_addr().unwrap();
        let listener = tokio::net::TcpListener::bind(shared).await.unwrap();
        tokio::spawn(async move {
            // Accept and hold, so the stream stalls rather than refusing.
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = datagram.recv_from(&mut buffer).await {
                tokio::time::sleep(Duration::from_millis(150)).await;
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.flags = reply.flags.with_truncated(true);
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = datagram.send_to(&out, from).await;
            }
        });

        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(200)),
            RetryPolicy {
                deadline: Duration::from_millis(250),
                max_retries: 0,
                backoff: Duration::from_millis(1),
            },
        );

        let started = Instant::now();
        let error = resolution
            .resolve(&Request::new(question()), &[Upstream::udp([shared])])
            .await
            .expect_err("the stream never answered");

        assert_eq!(error.label(), "timeout", "got {error}");
        // The truncated reply arrives at 150 milliseconds. One attempt budget
        // is 200, so the stream gets the remaining 50 and the whole thing ends
        // at 200. Giving each transport its own 200 would end at 350 instead,
        // and 280 sits between the two.
        assert!(
            started.elapsed() < Duration::from_millis(280),
            "the attempt took {:?}, which is more than one timeout",
            started.elapsed()
        );
    }

    /// A full socket budget is our limit, not the upstream's. Retrying spends
    /// the backoff and the deadline to arrive at the same refusal.
    #[tokio::test]
    async fn a_full_socket_budget_is_not_retried() {
        let dead = Counting::bind(None).await;
        let client = UpstreamClient::new()
            .with_max_sockets(1)
            .with_timeout(Duration::from_millis(300));

        // Hold the only permit.
        let held = tokio::spawn({
            let client = client.clone();
            let upstream = dead.upstream();
            async move { client.resolve(&Request::new(question()), &upstream).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let resolution = Resolution::new(
            client,
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 2,
                backoff: Duration::from_millis(50),
            },
        );
        let started = Instant::now();
        let error = resolution
            .resolve(&Request::new(question()), &[dead.upstream()])
            .await
            .expect_err("no socket to send it from");

        assert_eq!(error.label(), "no_sockets_left", "got {error}");
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "the refusal waited out a backoff: {:?}",
            started.elapsed()
        );
        let _ = held.await;
    }

    #[tokio::test]
    async fn no_upstreams_is_refused_rather_than_waited_on() {
        let error = quick()
            .resolve(&Request::new(question()), &[])
            .await
            .expect_err("nowhere to send it");
        assert_eq!(error.label(), "no_addresses");
    }

    /// Every attempt uses a new identifier, so an attacker who guessed one
    /// does not get a second chance at the same guess.
    #[tokio::test]
    async fn each_attempt_uses_a_new_identifier() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, _)) = socket.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                recorder.lock().unwrap().push(query.id);
            }
        });

        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(20)),
            RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 2,
                backoff: Duration::from_millis(1),
            },
        );
        let _ = resolution
            .resolve(&Request::new(question()), &[Upstream::udp([address])])
            .await;

        let ids = seen.lock().unwrap().clone();
        assert_eq!(ids.len(), 3, "one attempt plus two retries");
        // Not "all distinct": three draws from sixteen bits collide by chance
        // about once in twenty thousand runs, and a test that fails on correct
        // behaviour is worse than no test. Reuse produces one repeated value,
        // which "all the same" catches and chance does not: three equal draws
        // has a probability of about 2 to the power of -32.
        assert!(
            ids.iter().any(|id| *id != ids[0]),
            "every attempt used the same identifier: {ids:?}"
        );
    }

    /// A backoff that consumed the budget must not record a retry that never
    /// happened, or the metric counts intentions rather than queries.
    #[tokio::test]
    async fn a_backoff_that_spends_the_deadline_starts_no_attempt() {
        let dead = Counting::bind(None).await;
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(30)),
            RetryPolicy {
                deadline: Duration::from_millis(40),
                max_retries: 3,
                // Longer than the deadline, so the first backoff ends it.
                backoff: Duration::from_millis(500),
            },
        );

        let error = resolution
            .resolve(&Request::new(question()), &[dead.upstream()])
            .await
            .expect_err("nobody answered");

        assert_eq!(error.label(), "timeout", "got {error}");
        assert_eq!(
            dead.asked(),
            1,
            "a second attempt ran after the budget was gone"
        );
    }

    /// A deadline already spent is not the same as having nowhere to send the
    /// query, and saying so names the wrong cause.
    #[tokio::test]
    async fn a_spent_deadline_is_not_reported_as_no_addresses() {
        let dead = Counting::bind(None).await;
        let resolution = Resolution::new(
            UpstreamClient::new(),
            RetryPolicy {
                deadline: Duration::ZERO,
                max_retries: 2,
                backoff: Duration::from_millis(1),
            },
        );

        let error = resolution
            .resolve(&Request::new(question()), &[dead.upstream()])
            .await
            .expect_err("no time to ask");

        assert_eq!(error.label(), "deadline_spent", "got {error}");
        assert_eq!(dead.asked(), 0, "an attempt ran with no budget");
    }

    /// One operator's addresses are separate machines. Retrying the upstream
    /// without moving to its other address asks the dead machine again.
    #[tokio::test]
    async fn a_retry_moves_to_the_other_address_of_one_upstream() {
        let dead = Counting::bind(None).await;
        let alive = Counting::bind(Some([3, 3, 3, 3])).await;
        let one_operator = Upstream::udp([dead.address, alive.address]);

        let answer = quick()
            .resolve(&Request::new(question()), &[one_operator])
            .await
            .expect("the secondary answered");

        assert_eq!(answer.answers[0].rdata, RData::A([3, 3, 3, 3].into()));
        assert_eq!(dead.asked(), 1, "the dead primary was asked again");
        assert_eq!(alive.asked(), 1);
    }

    /// A retry count larger than a shift width must not panic. The old backoff
    /// computed `1 << (attempt - 1)`, which overflows at attempt 33.
    #[tokio::test]
    async fn a_large_retry_count_does_not_overflow_the_backoff() {
        let dead = Counting::bind(None).await;
        let resolution = Resolution::new(
            UpstreamClient::new().with_timeout(Duration::from_millis(1)),
            RetryPolicy {
                deadline: Duration::from_millis(200),
                max_retries: 64,
                backoff: Duration::ZERO,
            },
        );

        let error = resolution
            .resolve(&Request::new(question()), &[dead.upstream()])
            .await
            .expect_err("nobody answered");
        assert_eq!(error.label(), "timeout", "got {error}");
    }

    /// A query with no answer anywhere reports the last thing that went wrong,
    /// not a generic failure.
    #[tokio::test]
    async fn the_last_error_is_reported() {
        let unsupported = Upstream {
            protocol: crate::UpstreamProtocol::Tls,
            addresses: vec![crate::UpstreamAddress::plain(
                "1.1.1.1:853".parse().unwrap(),
            )],
        };
        let error = quick()
            .resolve(&Request::new(question()), &[unsupported])
            .await
            .expect_err("phase 08 has not happened");
        assert_eq!(error.label(), "unsupported_protocol");
    }
}
