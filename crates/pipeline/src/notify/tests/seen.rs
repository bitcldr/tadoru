//! What an operator sees of a NOTIFY: its count in `dns_notify_received_total` and in
//! `dns_refused_total`, its row of the query log, and its lines.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

/// A recorder of the counters of one thread, by name and labels, for a test that reads several.
#[derive(Default)]
struct Tally(Mutex<BTreeMap<String, Arc<AtomicU64>>>);

impl Tally {
    /// The count of `name` with exactly the one label `key` of `value`.
    fn of(&self, name: &str, key: &str, value: &str) -> u64 {
        let wanted = format!("{name}{{{key}={value}}}");
        self.0
            .lock()
            .unwrap()
            .get(&wanted)
            .map_or(0, |count| count.load(Ordering::Relaxed))
    }
}

impl metrics::Recorder for Tally {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let labels: Vec<String> = key
            .labels()
            .map(|label| format!("{}={}", label.key(), label.value()))
            .collect();
        let name = format!("{}{{{}}}", key.name(), labels.join(","));
        let count = Arc::clone(self.0.lock().unwrap().entry(name).or_default());
        metrics::Counter::from_arc(count)
    }

    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }

    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// Run `body` on a runtime of this thread, with `tally` recording.
fn counted(tally: &Tally, body: impl std::future::Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    metrics::with_local_recorder(tally, || runtime.block_on(body));
}

/// Each NOTIFY counts once in `dns_notify_received_total`, by its result: the primary `accepted`,
/// a stranger over UDP `refused`, a response `malformed`, a NOTIFY of the primary that the TSIG step refused `refused`,
/// and one with the end of the refresh gone `refused`.
#[test]
fn each_notify_counts_once_in_received_total() {
    let tally = Tally::default();
    counted(&tally, async {
        let (service, wake) = serving(standard());
        assert!(
            answer(&service, &Ask::of("corp.test"), PRIMARY, Transport::Udp)
                .await
                .is_some()
        );
        assert!(
            answer(&service, &Ask::of("corp.test"), STRANGER, Transport::Udp)
                .await
                .is_none()
        );
        let reply = Ask {
            flags: 0xa400,
            ..Ask::of("corp.test")
        };
        assert!(
            answer(&service, &reply, PRIMARY, Transport::Udp)
                .await
                .is_none()
        );
        let signed = Ask {
            tsig: true,
            ..Ask::of("corp.test")
        };
        assert!(
            answer(&service, &signed, PRIMARY, Transport::Udp)
                .await
                .is_none()
        );
        drop(wake);
        assert!(
            answer(&service, &Ask::of("corp.test"), PRIMARY, Transport::Udp)
                .await
                .is_none()
        );
    });
    let received = |result| tally.of(telemetry::NOTIFY_RECEIVED, "result", result);
    assert_eq!(received("accepted"), 1);
    assert_eq!(received("refused"), 3);
    assert_eq!(received("malformed"), 1);
}

/// A NOTIFY that a rule or the transport refuses counts under the reason `notify`, and one over
/// UDP behind a PROXY header under `proxy_datagram`. A refusal for no refresh counts under neither.
#[test]
fn a_refusal_counts_under_the_reason_notify() {
    let tally = Tally::default();
    counted(&tally, async {
        let (service, wake) = balanced();
        let _ = answer(&service, &Ask::of("corp.test"), STRANGER, Transport::Tcp).await;
        let _ = answer(&service, &Ask::of("corp.test"), PRIMARY, Transport::Tls).await;
        let query = Ask::of("corp.test").bytes();
        let _ = sent(&service, &query, relayed(Transport::Udp, Some(PRIMARY))).await;
        drop(wake);
        let _ = answer(&service, &Ask::of("corp.test"), PRIMARY, Transport::Udp).await;
    });
    let refused = |reason| tally.of(telemetry::REFUSED, "reason", reason);
    assert_eq!(refused(telemetry::REFUSED_NOTIFY), 2);
    assert_eq!(refused(telemetry::REFUSED_PROXY_DATAGRAM), 1);
}

/// The row of a NOTIFY: kind `query`, the apex, type SOA, the code, the transport and the AA bit
/// that the answer carried. NOERROR sets it and REFUSED does not. A NOTIFY with no answer writes
/// no row: the stranger over UDP goes first, and the log holds the two answered rows alone.
#[tokio::test]
async fn the_row_of_a_notify_names_the_zone_soa_and_its_code() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = crate::tests::query_log(dir.path());
    let (service, _wake) = serving(standard());
    let service = service.with_query_log(telemetry.log.clone());
    assert!(
        answer(&service, &Ask::of("corp.test"), STRANGER, Transport::Udp)
            .await
            .is_none()
    );
    assert!(
        answer(&service, &Ask::of("corp.test"), PRIMARY, Transport::Udp)
            .await
            .is_some()
    );
    assert!(
        answer(&service, &Ask::of("corp.test"), STRANGER, Transport::Tcp)
            .await
            .is_some()
    );
    let rows = crate::tests::wait_for_rows(&telemetry.store, 2);
    assert_eq!(rows.len(), 2, "{rows:?}");
    let mut rows: Vec<_> = rows.into_iter().map(|row| (row.rcode, row)).collect();
    rows.sort_by_key(|(rcode, _)| *rcode);
    for ((rcode, row), (code, transport, authoritative)) in rows.iter().zip([
        (Rcode::NOERROR, Transport::Udp, true),
        (Rcode::REFUSED, Transport::Tcp, false),
    ]) {
        assert_eq!(*rcode, code.value());
        assert_eq!(row.kind, query_log::Kind::Query);
        assert_eq!(row.name.as_deref(), Some("corp.test."));
        assert_eq!(row.qtype, RecordType::SOA.value());
        assert_eq!(row.transport, Some(transport));
        assert_eq!(row.authoritative, Some(authoritative));
    }
}

/// The lines: a refusal at `debug` with the name, the sender and the reason; the first check of a
/// zone at `info`, `a primary notified a zone`; and the next check of the same zone within the
/// minute at `debug` alone, though a check of another zone still goes out at `info`.
#[test]
fn the_lines_of_a_notify() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (service, wake) = serving(standard());
    {
        let (kept, _guard) = crate::capture::logging(tracing::Level::DEBUG);
        runtime.block_on(async {
            let _ = answer(&service, &Ask::of("corp.test"), STRANGER, Transport::Udp).await;
        });
        let text = kept.text();
        assert!(text.contains("refused a NOTIFY"), "{text}");
        assert!(text.contains("corp.test."), "{text}");
        assert!(text.contains(STRANGER), "{text}");
        assert!(text.contains("no secondary there takes NOTIFY"), "{text}");
    }
    let (kept, _guard) = crate::capture::logging(tracing::Level::INFO);
    runtime.block_on(async {
        assert!(
            answer(&service, &Ask::of("corp.test"), PRIMARY, Transport::Udp)
                .await
                .is_some()
        );
        let _ = wake.take();
        assert!(
            answer(&service, &Ask::of("corp.test"), PRIMARY, Transport::Udp)
                .await
                .is_some()
        );
        assert!(
            answer(&service, &Ask::of("own.test"), PRIMARY, Transport::Udp)
                .await
                .is_some()
        );
    });
    let text = kept.text();
    assert_eq!(
        text.matches("a primary notified a zone").count(),
        2,
        "{text}"
    );
    assert_eq!(text.matches("zone=corp-test").count(), 1, "{text}");
}
