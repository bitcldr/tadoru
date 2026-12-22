use super::*;
use tadoru_core::cached::{Flush, Label, Page};

fn at(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn addresses_at(text: &str) -> RecordSet {
    RecordSet::new(vec![Record::new(
        at(text),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A([192, 0, 2, 1].into()),
    )])
    .unwrap()
}

fn serving(settings: Settings, names: &[&str]) -> DnsService {
    let service = DnsService::new().built_with(settings);
    let now = Instant::now();
    for text in names {
        assert!(service.inner.cache.insert(
            service.cache_generation(),
            addresses_at(text),
            tadoru_core::Kept::UNCHECKED,
            now
        ));
    }
    service
}

pub(super) fn tailor(service: &DnsService, text: &str) {
    service.inner.scoped.insert(
        &at(text),
        RecordType::A,
        Class::IN,
        service.cache_generation(),
        dns_proto::IpNet::parse("198.51.100.0/24").unwrap(),
        scoped::Match::Inside,
        vec![addresses_at(text)],
        tadoru_core::Validation::Unchecked,
        Instant::now(),
    );
}

fn page(limit: usize, after: Option<&[u8]>) -> Page {
    Page::new(limit, after.and_then(Label::new)).unwrap()
}

/// Pages join up: three labels at two a page give two and a `more`, then the third and no
/// `more`.
#[test]
fn pages_join_up() {
    let service = serving(settings(), &["a.example", "b.example", "c.x.example"]);
    let now = Instant::now();
    let first = service.survey(&at("example"), &page(2, None), now);
    let listed: Vec<String> = first
        .below
        .iter()
        .map(|below| below.label.to_string())
        .collect();
    assert_eq!(listed, ["a", "b"]);
    let more = first.more.clone().expect("a next page");
    let second = service.survey(&at("example"), &Page::new(2, Some(more)).unwrap(), now);
    let listed: Vec<String> = second
        .below
        .iter()
        .map(|below| below.label.to_string())
        .collect();
    assert_eq!(listed, ["x"]);
    assert!(second.more.is_none());
    assert!(
        first.delegation.is_none(),
        "the forwarding mode has no walk"
    );
}

/// With `store_names` off a browse names no name the caller did not send, and the exact
/// name still answers, and the totals still count.
#[test]
fn with_names_off_no_name_leaves_that_the_caller_did_not_send() {
    let quiet = Settings {
        privacy: query_log::Privacy {
            store_names: false,
            ..query_log::Privacy::STORE_ALL
        },
        ..settings()
    };
    let service = serving(quiet, &["www.example.com", "mail.example.com"]);
    tailor(&service, "tailored.example.com");
    let now = Instant::now();
    let root = service.survey(&Name::root(), &page(100, None), now);
    assert!(root.names_hidden);
    assert!(root.below.is_empty() && root.more.is_none());
    assert_eq!(root.totals.answers.names, 2);
    // Nothing at the root itself, so the only names a browse of the root could carry are below.
    // The route's own test reads the whole body for them.
    assert!(
        root.entries.is_empty() && root.tailored.is_empty(),
        "{root:?}"
    );
    assert!(
        root.denied_by.is_none() && root.delegation.is_none(),
        "{root:?}"
    );
    assert_eq!(root.totals.tailored.answers, 1);
    let exact = service.survey(&at("www.example.com"), &page(100, None), now);
    assert_eq!(exact.entries.len(), 1);
}

/// With `store_clients` off a tailored answer shows no network, and it is still shown.
#[test]
fn with_clients_off_no_network_is_shown() {
    let quiet = Settings {
        privacy: query_log::Privacy {
            store_clients: false,
            ..query_log::Privacy::STORE_ALL
        },
        ..settings()
    };
    let service = serving(quiet, &[]);
    tailor(&service, "www.example.com");
    let survey = service.survey(&at("www.example.com"), &page(100, None), Instant::now());
    let [answer] = survey.tailored.as_slice() else {
        panic!("{survey:?}");
    };
    assert!(answer.network.is_none());
    let open = serving(settings(), &[]);
    tailor(&open, "www.example.com");
    let survey = open.survey(&at("www.example.com"), &page(100, None), Instant::now());
    assert!(survey.tailored[0].network.is_some());
}

/// A denial above is named where the walk would answer the name from it, and not in the
/// forwarding mode, which reads the name alone.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_denial_above_is_named_where_the_walk_reads_it() {
    let (root, _) = super::recursing::fake_root().await;
    let walking = super::recursing::recursing(root);
    let forwarding = serving(settings(), &[]);
    let now = Instant::now();
    for service in [&walking, &forwarding] {
        let soa = Record::new(
            at("example.test"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Soa(dns_proto::Soa {
                mname: at("ns.example.test"),
                rname: at("admin.example.test"),
                serial: dns_proto::Serial::new(1),
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 300,
            }),
        );
        let denied = NegativeAnswer {
            name: at("example.test"),
            class: Class::IN,
            rtype: None,
            denial: tadoru_core::Denial::new(soa),
            ttl: Ttl::new(300).unwrap(),
        };
        assert!(service.inner.cache.deny(
            service.cache_generation(),
            &denied,
            tadoru_core::Kept::UNCHECKED,
            now
        ));
    }
    let name = at("www.example.test");
    let walked = walking.survey(&name, &page(100, None), now);
    assert_eq!(walked.denied_by, Some(at("example.test")));
    let forwarded = forwarding.survey(&name, &page(100, None), now);
    assert_eq!(forwarded.denied_by, None);
}

/// A resolution in flight when a flush runs answers its client and stores nothing, and the
/// next one stores as usual.
#[tokio::test]
async fn a_resolution_in_flight_stores_nothing_after_a_flush() {
    let (upstream, asked) = slow_upstream(Duration::from_millis(300), [192, 0, 2, 7]).await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![upstream]),
        ..settings()
    });
    let mut wire = Vec::new();
    at("www.example.com").write(&mut wire);
    let query = query_for(&wire, RecordType::A);
    let asking = {
        let (service, query) = (service.clone(), query.clone());
        tokio::spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            out
        })
    };
    while asked.load(Ordering::Relaxed) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    service.flush(&Flush::Name(at("www.example.com")));
    let out = asking.await.unwrap();
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
    assert!(
        service.inner.cache.is_empty(),
        "the answer was stored after the flush"
    );

    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert!(
        !service.inner.cache.is_empty(),
        "a resolution after the flush stores"
    );
    assert_eq!(asked.load(Ordering::Relaxed), 2);
}

/// A counter per labelled name, for the tests that read what a flush counted.
#[derive(Default)]
pub(crate) struct Tally {
    counts: std::sync::Mutex<std::collections::HashMap<String, Arc<std::sync::atomic::AtomicU64>>>,
    /// Each gauge by its name, as the bits of its value.
    gauges: std::sync::Mutex<std::collections::HashMap<String, Arc<std::sync::atomic::AtomicU64>>>,
}

impl Tally {
    /// The value of the gauge `name`, which has no label, or `None` where nothing set it.
    /// For the tests of the IXFR answers, which build with debug assertions alone.
    #[cfg(debug_assertions)]
    pub(crate) fn gauge(&self, name: &str) -> Option<f64> {
        self.gauges
            .lock()
            .unwrap()
            .get(name)
            .map(|bits| f64::from_bits(bits.load(Ordering::Relaxed)))
    }

    /// The sum of every series of `name`, whatever its labels.
    pub(crate) fn total(&self, name: &str) -> u64 {
        let labelled = format!("{name}{{");
        self.counts
            .lock()
            .unwrap()
            .iter()
            .filter(|(key, _)| *key == name || key.starts_with(&labelled))
            .map(|(_, count)| count.load(Ordering::Relaxed))
            .sum()
    }

    /// The series of `name` with every label of `labels`, in the order the code records them.
    pub(crate) fn labelled(&self, name: &str, labels: &[(&str, &str)]) -> u64 {
        let labels: Vec<String> = labels
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        let key = format!("{name}{{{}}}", labels.join(","));
        self.counts
            .lock()
            .unwrap()
            .get(&key)
            .map_or(0, |count| count.load(Ordering::Relaxed))
    }

    pub(crate) fn of(&self, name: &str, label: Option<(&str, &str)>) -> u64 {
        let key = match label {
            Some((key, value)) => format!("{name}{{{key}={value}}}"),
            None => String::from(name),
        };
        self.counts
            .lock()
            .unwrap()
            .get(&key)
            .map_or(0, |count| count.load(Ordering::Relaxed))
    }
}

impl metrics::Recorder for Tally {
    fn describe_counter(
        &self,
        _key: metrics::KeyName,
        _unit: Option<metrics::Unit>,
        _description: metrics::SharedString,
    ) {
    }

    fn describe_gauge(
        &self,
        _key: metrics::KeyName,
        _unit: Option<metrics::Unit>,
        _description: metrics::SharedString,
    ) {
    }

    fn describe_histogram(
        &self,
        _key: metrics::KeyName,
        _unit: Option<metrics::Unit>,
        _description: metrics::SharedString,
    ) {
    }

    fn register_counter(
        &self,
        key: &metrics::Key,
        _metadata: &metrics::Metadata<'_>,
    ) -> metrics::Counter {
        let labels: Vec<String> = key
            .labels()
            .map(|label| format!("{}={}", label.key(), label.value()))
            .collect();
        let name = match labels.is_empty() {
            true => key.name().to_string(),
            false => format!("{}{{{}}}", key.name(), labels.join(",")),
        };
        let mut counts = self.counts.lock().unwrap();
        let count = counts.entry(name).or_default();
        metrics::Counter::from_arc(Arc::clone(count) as Arc<dyn metrics::CounterFn + Send + Sync>)
    }

    fn register_gauge(
        &self,
        key: &metrics::Key,
        _metadata: &metrics::Metadata<'_>,
    ) -> metrics::Gauge {
        let mut gauges = self.gauges.lock().unwrap();
        let gauge = gauges.entry(key.name().to_string()).or_default();
        metrics::Gauge::from_arc(Arc::clone(gauge) as Arc<dyn metrics::GaugeFn + Send + Sync>)
    }

    fn register_histogram(
        &self,
        _key: &metrics::Key,
        _metadata: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// One flush reaches the three stores: an answer, a tailored answer and the root's cut the
/// walk primed. A browse after it shows none of them. The flush counters move, and the
/// eviction counter does not, so it keeps meaning memory pressure.
///
/// A plain test rather than `#[tokio::test]`, because the recorder is installed for this
/// thread and the runtime has to run inside it.
#[cfg(debug_assertions)]
#[test]
fn a_flush_reaches_every_store_and_is_not_an_eviction() {
    let tally = Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let (root, _) = super::recursing::fake_root().await;
            let service = super::recursing::recursing(root);
            let mut wire = Vec::new();
            at("www.example.test").write(&mut wire);
            let reply = answer_as(&service, &query_for(&wire, RecordType::A), "192.0.2.10").await;
            assert_eq!(reply.rcode(), Rcode::NOERROR);
            tailor(&service, "www.example.test");
            let now = Instant::now();
            let before = service.survey(&Name::root(), &page(100, None), now);
            assert!(
                before.delegation.is_some(),
                "the walk primed the root's cut"
            );

            let flushed = service.flush(&Flush::All);
            assert!(flushed.answers >= 1, "{flushed:?}");
            assert_eq!(flushed.tailored, 1);
            assert!(flushed.delegations >= 1, "{flushed:?}");

            let after = service.survey(&Name::root(), &page(100, None), now);
            assert!(after.below.is_empty(), "{after:?}");
            assert!(after.delegation.is_none());
            assert_eq!(after.totals.answers.names, 0);
            assert_eq!(after.totals.tailored.answers, 0);
            assert_eq!(after.totals.delegations.cuts, 0);
        });
    });
    use cache::telemetry as t;
    assert_eq!(tally.of(t::FLUSHES, Some(("reach", t::REACH_ALL))), 1);
    assert_eq!(tally.of(t::FLUSHED, Some(("store", t::STORE_TAILORED))), 1);
    assert!(tally.of(t::FLUSHED, Some(("store", t::STORE_ANSWERS))) >= 1);
    assert!(tally.of(t::FLUSHED, Some(("store", t::STORE_DELEGATIONS))) >= 1);
    assert_eq!(
        tally.of(t::EVICTIONS, None),
        0,
        "a flush is not an eviction"
    );
}

/// The totals of a browse count the span store, and a flush of a name in a zone counts the
/// zone that lost its spans.
#[test]
fn a_browse_and_a_flush_count_the_spans() {
    let tally = Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let (local, _, anchor) = signed_denying().await;
            let service = DnsService::new().built_with(Settings {
                forwarding: Forwarding::to(vec![Upstream::udp([local])]),
                dnssec: Some(validating(anchor)),
                ..settings()
            });
            let nx = query_for(b"\x02nx\x07example\x00", RecordType::A);
            assert_eq!(answer_from(&service, &nx).await.rcode(), Rcode::NXDOMAIN);
            let now = Instant::now();
            let before = service.survey(&Name::root(), &page(100, None), now);
            assert_eq!(before.totals.spans.zones, 1, "{:?}", before.totals);
            assert_eq!(before.totals.spans.older, 0);
            assert!(before.totals.spans.bytes > 0);

            let flushed = service.flush(&Flush::Name(at("www.example")));
            assert_eq!(flushed.spans, 1, "{flushed:?}");
            let after = service.survey(&Name::root(), &page(100, None), now);
            assert_eq!(after.totals.spans.zones, 0);
            assert_eq!(after.totals.spans.bytes, 0);
        });
    });
    use cache::telemetry as t;
    assert_eq!(tally.of(t::FLUSHED, Some(("store", t::STORE_SPANS))), 1);
}
