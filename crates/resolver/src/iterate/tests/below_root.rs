//! The count of the queries that the walk sends below the root: by the purpose of each, and in the
//! queries that each exchange charged. Each test counts in a recorder of its own, the default of
//! its thread, which runs the walk.

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

use super::*;

/// A recorder of the metrics, the default of the thread of the test while it lives.
struct Meters {
    handle: PrometheusHandle,
    _local: metrics::LocalRecorderGuard<'static>,
}

impl Meters {
    fn new() -> Self {
        // The recorder lives to the end of the test run, so the guard can borrow it.
        let recorder: &'static _ = Box::leak(Box::new(PrometheusBuilder::new().build_recorder()));
        Self {
            handle: recorder.handle(),
            _local: metrics::set_default_local_recorder(recorder),
        }
    }

    /// Every series of the queries below the root, as the exporter writes them, in the order of
    /// their text.
    fn every_series(&self) -> Vec<String> {
        self.handle
            .render()
            .lines()
            .filter(|line| line.starts_with("dns_below_root_queries_total{"))
            .map(String::from)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

/// The root refers `example.com` to `ns.other.net`, which has no glue, and `other.net` to its
/// server with glue. The lookup of `ns.other.net` at the server of `other.net` counts `lookup`,
/// and the question at the server of `example.com` counts `answer`, each as many as its server
/// heard. The root, which hears the question and the lookup first, counts nothing. Breaks:
/// every query counted as `answer`. Count the root too.
#[tokio::test]
async fn a_lookup_and_an_answer_count_under_their_purposes() {
    let root = FakeServer::serve(Box::new(|query| {
        Some(match asked(query) {
            (qname, _) if qname.ends_with("other.net") => {
                referral(query, "other.net", &[("ns.other.net", Some(ip(2)))])
            }
            _ => referral(query, "example.com", &[("ns.other.net", None)]),
        })
    }))
    .await;
    let other = FakeServer::serve(Box::new(|query| {
        Some(match asked(query) {
            (qname, RecordType::A) if qname == "ns.other.net" => {
                answer(query, vec![a("ns.other.net", ip(3))])
            }
            _ => reply(query, true),
        })
    }))
    .await;
    let example = example_com().await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(2), &other), (ip(3), &example)],
        Limits::default(),
    );
    let meters = Meters::new();
    let walked = namespace.resolve("www.example.com", RecordType::A).await;
    assert_eq!(walked.unwrap().rcode(), Rcode::NOERROR);
    assert!(root.queries() >= 2, "the question and the lookup");
    assert!(other.queries() >= 1);
    assert_eq!(example.queries(), 1);
    assert_eq!(
        meters.every_series(),
        [
            "dns_below_root_queries_total{purpose=\"answer\"} 1".to_owned(),
            format!(
                "dns_below_root_queries_total{{purpose=\"lookup\"}} {}",
                other.queries()
            ),
        ]
    );
}

/// A server of `example` that truncates the datagram and answers the stream after it gives one exchange of
/// two queries, as the step of the query log counts them, and the count rises by two. Break:
/// count one per exchange.
#[tokio::test]
async fn a_truncated_reply_asked_again_over_tcp_counts_two_queries() {
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(query, "example", &[("ns1.example", Some(ip(2)))]))
    }))
    .await;
    // The first query, the datagram, gets TC. The second, the stream, gets the answer.
    let asked = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&asked);
    let zone = FakeServer::serve(Box::new(move |query| {
        Some(match seen.fetch_add(1, Ordering::SeqCst) {
            0 => {
                let mut truncated = reply(query, true);
                truncated.flags = truncated.flags.with_truncated(true);
                truncated
            }
            _ => answer(query, vec![a("www.example", Ipv4Addr::new(203, 0, 113, 1))]),
        })
    }))
    .await;
    let namespace = Namespace::new(&[(ip(1), &root), (ip(2), &zone)], Limits::default());
    let meters = Meters::new();
    let request = Request::new(Question {
        name: name("www.example"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let mut path = Path::new();
    let walked = namespace
        .iteration
        .resolve_traced(&request, Instant::now() + Duration::from_secs(3), &mut path)
        .await;
    assert_eq!(walked.unwrap().reply.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        2,
        "the datagram and the stream"
    );
    let below: Vec<_> = path
        .steps()
        .iter()
        .filter(|step| step.zone.as_ref().is_some_and(|zone| !zone.is_root()))
        .map(|step| step.queries)
        .collect();
    assert_eq!(below, [2], "one step of two queries");
    assert_eq!(
        meters.every_series(),
        ["dns_below_root_queries_total{purpose=\"answer\"} 2"]
    );
}

/// A chain question that another driver hands to the walk with `resolve_unjudged` counts as
/// `chain`, as the query log shows it, and its steps carry the purpose `chain`. Break: leave the
/// purpose of the walk alone in `resolve_unjudged`.
#[tokio::test]
async fn a_chain_question_of_another_driver_counts_as_chain() {
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(query, "example", &[("ns1.example", Some(ip(2)))]))
    }))
    .await;
    let zone = FakeServer::serve(Box::new(|query| Some(reply(query, true)))).await;
    let namespace = Namespace::new(&[(ip(1), &root), (ip(2), &zone)], Limits::default());
    let meters = Meters::new();
    let request = Request::new(Question {
        name: name("www.example"),
        qtype: RecordType::DNSKEY,
        qclass: Class::IN,
    });
    let mut path = Path::new();
    let _ = namespace
        .iteration
        .resolve_unjudged(
            &request,
            Instant::now() + Duration::from_secs(3),
            &Offer::default(),
            &mut path,
        )
        .await
        .unwrap();
    assert_eq!(zone.queries(), 1);
    assert!(
        path.steps()
            .iter()
            .all(|step| step.purpose == Purpose::Chain),
        "{:?}",
        path.steps()
    );
    assert_eq!(
        meters.every_series(),
        ["dns_below_root_queries_total{purpose=\"chain\"} 1"]
    );
}
