//! The lines of `/metrics` that a query writes, read from a real Prometheus recorder.
//!
//! An operator reads these lines, and a dashboard is built on them, so the text of each line is an
//! interface: the name, the labels, their order and the value. The expected lines are written by
//! hand. The recorder writes its families and its series in no fixed order, so a page is compared
//! as a sorted set of lines, without the `#` lines, the blank lines and the lines of the duration,
//! whose sum is a time. The count of the duration is asserted on its own.
//!
//! Each test runs on its own thread, in a runtime of one thread, under a recorder local to that
//! thread, so a test beside it counts nothing here.

use super::*;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusRecorder};

/// `host.example.test.`, which the cache of [`cached`] holds.
const HOST: &[u8] = b"\x04host\x07example\x04test\x00";

/// A service whose cache holds `host.example.test. A 192.0.2.1`, with one upstream that is never
/// asked, so the query reads the cache.
fn cached() -> DnsService {
    let service =
        service().with_forwarding(Forwarding::to(vec![Upstream::udp([SocketAddr::from((
            [192, 0, 2, 1],
            53,
        ))])]));
    let record = Record::new(
        Name::from_text("host.example.test.").expect("a name"),
        Class::IN,
        Ttl::new(3_600).expect("a ttl"),
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    );
    let set = RecordSet::new(vec![record]).expect("a set");
    assert!(service.cache().insert(
        service.cache_generation(),
        set,
        tadoru_core::Kept::UNCHECKED,
        Instant::now()
    ));
    service
}

/// A runtime of one thread, so the query runs on the thread whose recorder counts it.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
}

/// Ask `service` once from `client` over `transport`, under the recorder of this thread, and give
/// the response code.
fn ask(
    runtime: &tokio::runtime::Runtime,
    service: &DnsService,
    query: &[u8],
    transport: Transport,
    client: &str,
) -> Rcode {
    let ip: std::net::IpAddr = client.parse().expect("a valid address");
    let ctx = QueryContext {
        client: crate::tests::peer(SocketAddr::new(ip, 53535)),
        ..context(transport)
    };
    let mut out = Vec::new();
    let outcome = runtime.block_on(service.handle(query, ctx, &mut out));
    assert_eq!(outcome, Response::Answered, "it answered nothing");
    Message::parse(&out).expect("an answer").rcode()
}

/// The lines of the page of `recorder`, without the `#` lines, the blank lines and the lines of the
/// duration, sorted.
fn lines(recorder: &PrometheusRecorder) -> Vec<String> {
    let mut lines: Vec<String> = recorder
        .handle()
        .render()
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter(|line| !line.starts_with(telemetry::QUERY_DURATION))
        .map(str::to_owned)
        .collect();
    lines.sort();
    lines
}

/// The line of the count of the duration of `transport`, as the recorder writes a histogram with
/// no buckets: a summary.
fn duration_count(recorder: &PrometheusRecorder, transport: &str) -> Option<String> {
    let start = format!(
        "{}_count{{transport=\"{transport}\"}} ",
        telemetry::QUERY_DURATION
    );
    recorder
        .handle()
        .render()
        .lines()
        .find(|line| line.starts_with(&start))
        .map(str::to_owned)
}

#[test]
fn the_lines_after_a_cache_hit_are_the_lines_an_operator_reads() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let runtime = runtime();
    metrics::with_local_recorder(&recorder, || {
        let service = cached();
        let query = query_for(HOST, RecordType::A);
        assert_eq!(
            ask(&runtime, &service, &query, Transport::Udp, "192.0.2.7"),
            Rcode::NOERROR
        );
    });
    assert_eq!(
        lines(&recorder),
        [
            "dns_cache_hits_total 1",
            "dns_dnssec_validations_total{state=\"unchecked\"} 1",
            "dns_queries_total{transport=\"udp\",opcode=\"QUERY\"} 1",
            "dns_responses_total{transport=\"udp\",rcode=\"NOERROR\"} 1",
        ]
    );
    assert_eq!(
        duration_count(&recorder, "udp").as_deref(),
        Some("dns_query_duration_seconds_count{transport=\"udp\"} 1")
    );
}

#[test]
fn the_lines_after_a_refusal_are_the_lines_an_operator_reads() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let runtime = runtime();
    metrics::with_local_recorder(&recorder, || {
        let service = housebound(Vec::new());
        // Over TCP with an OPT record, so the refusal carries code 18, which it does not over UDP.
        let query = query_with_edns(b"\x07example\x03com\x00", RecordType::A, 1232);
        assert_eq!(
            ask(&runtime, &service, &query, Transport::Tcp, "198.51.100.7"),
            Rcode::REFUSED
        );
    });
    assert_eq!(
        lines(&recorder),
        [
            "dns_extended_errors_total{code=\"18\"} 1",
            "dns_queries_total{transport=\"tcp\",opcode=\"QUERY\"} 1",
            "dns_refused_total{reason=\"recursion\"} 1",
            "dns_responses_total{transport=\"tcp\",rcode=\"REFUSED\"} 1",
        ]
    );
    assert_eq!(
        duration_count(&recorder, "tcp").as_deref(),
        Some("dns_query_duration_seconds_count{transport=\"tcp\"} 1")
    );
}

/// An opcode with no name counts under the label that names its number. The four bits of the field
/// hold sixteen opcodes, so the label has sixteen values at most.
#[test]
fn an_unknown_opcode_counts_under_its_number() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let runtime = runtime();
    metrics::with_local_recorder(&recorder, || {
        let service = cached();
        let mut query = query_for(HOST, RecordType::A);
        // Opcode 3, which no RFC assigns, and RD.
        query[2] = (3 << 3) | 0x01;
        assert_eq!(
            ask(&runtime, &service, &query, Transport::Udp, "192.0.2.7"),
            Rcode::NOTIMP
        );
    });
    assert_eq!(
        lines(&recorder),
        [
            "dns_queries_total{transport=\"udp\",opcode=\"OPCODE3\"} 1",
            "dns_responses_total{transport=\"udp\",rcode=\"NOTIMP\"} 1",
        ]
    );
}

/// The count of the series of queries over UDP that `recorder` holds, where it holds one.
fn udp_queries(recorder: &PrometheusRecorder) -> Option<String> {
    lines(recorder)
        .into_iter()
        .find(|line| line.starts_with("dns_queries_total{transport=\"udp\""))
}

/// One service under two recorders, each alive for the whole test so the two never share an
/// address: each recorder counts the queries asked under it, and only those.
#[test]
fn a_new_recorder_counts_the_queries_asked_under_it() {
    let first = PrometheusBuilder::new().build_recorder();
    let second = PrometheusBuilder::new().build_recorder();
    let runtime = runtime();
    let service = cached();
    let query = query_for(HOST, RecordType::A);
    for recorder in [&first, &second, &first] {
        metrics::with_local_recorder(recorder, || {
            ask(&runtime, &service, &query, Transport::Udp, "192.0.2.7");
        });
    }
    assert_eq!(
        udp_queries(&first).as_deref(),
        Some("dns_queries_total{transport=\"udp\",opcode=\"QUERY\"} 2")
    );
    assert_eq!(
        udp_queries(&second).as_deref(),
        Some("dns_queries_total{transport=\"udp\",opcode=\"QUERY\"} 1")
    );
}

/// The way of the server: queries before any recorder runs, then a recorder. The recorder counts
/// the query asked after it came, so a handle made before it does not hold the count.
#[test]
fn a_recorder_that_comes_after_the_first_queries_counts_the_next() {
    let runtime = runtime();
    let service = cached();
    let query = query_for(HOST, RecordType::A);
    ask(&runtime, &service, &query, Transport::Udp, "192.0.2.7");
    let recorder = PrometheusBuilder::new().build_recorder();
    metrics::with_local_recorder(&recorder, || {
        ask(&runtime, &service, &query, Transport::Udp, "192.0.2.7");
    });
    assert_eq!(
        udp_queries(&recorder).as_deref(),
        Some("dns_queries_total{transport=\"udp\",opcode=\"QUERY\"} 1")
    );
    assert!(
        lines(&recorder).contains(&"dns_cache_hits_total 1".to_owned()),
        "{:?}",
        lines(&recorder)
    );
}

/// A series shows at its first value and not before: the page after a query over UDP holds no
/// line of TCP. The same page after a query over TCP holds one, which is the control.
#[test]
fn a_series_shows_only_after_its_first_value() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let runtime = runtime();
    let service = cached();
    let query = query_for(HOST, RecordType::A);
    let over_tcp = |lines: &[String]| {
        lines
            .iter()
            .filter(|line| line.contains("transport=\"tcp\""))
            .cloned()
            .collect::<Vec<_>>()
    };
    metrics::with_local_recorder(&recorder, || {
        ask(&runtime, &service, &query, Transport::Udp, "192.0.2.7");
    });
    let after_udp = lines(&recorder);
    assert_eq!(over_tcp(&after_udp), Vec::<String>::new());
    assert!(
        !after_udp
            .iter()
            .any(|line| line.contains("rcode=\"SERVFAIL\""))
    );
    assert!(
        !after_udp
            .iter()
            .any(|line| line.contains("opcode=\"UPDATE\""))
    );
    metrics::with_local_recorder(&recorder, || {
        ask(&runtime, &service, &query, Transport::Tcp, "192.0.2.7");
    });
    assert_eq!(
        over_tcp(&lines(&recorder)),
        [
            "dns_queries_total{transport=\"tcp\",opcode=\"QUERY\"} 1",
            "dns_responses_total{transport=\"tcp\",rcode=\"NOERROR\"} 1",
        ]
    );
}
