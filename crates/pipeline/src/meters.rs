//! The handles of the counters that every query moves, made once for each recorder.
//!
//! A `counter!` call builds a key, hashes it and looks it up in the registry of the recorder, and
//! a label that is not a fixed string costs a `String` as well. A query moves five or more of
//! them. So the counters of the path of each query are handles, held in a [`Table`] that is made
//! for one recorder, and a count is an atomic add.
//!
//! The recorder can change under a live service. The server runs with no recorder until a revision
//! names `metrics_listen`, which can come after the service is built, and a test sets a recorder
//! of its own thread around a query. So the table is made again whenever the recorder that
//! `metrics` uses on this thread is another one than the recorder of the table.
//!
//! Each handle is made at its first use, never in advance. The exporter writes every counter that
//! is registered, also at 0, and a metric must show only after its first value.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use arc_swap::{ArcSwap, Guard};
use dns_proto::{Opcode, Rcode};
use metrics::{Counter, Histogram, counter, histogram};
use tadoru_core::{Transport, Validation};

use crate::telemetry;

/// The number of transports, one slot each.
const TRANSPORTS: usize = 6;

/// The number of opcodes: the field has four bits, so every opcode has a slot.
const OPCODES: usize = Opcode::MAX as usize + 1;

/// The response codes that have a slot: every code with a name, and the codes up to 23. A code
/// past it comes from an upstream alone, and counts through `counter!` at the cost of a lookup.
const RCODES: usize = 24;

/// The info codes of Extended DNS Errors that have a slot. A code past it counts through
/// `counter!`.
const CODES: usize = 64;

/// The table of the recorder in use, made again when the recorder changes.
///
/// One for a service and every clone of it. A table held in a `static` or a thread-local would
/// serve every service, so two tests in a row on one thread can meet the case below.
///
/// The recorder is known by its address. Two recorders that live at the same time have two
/// addresses, so a new recorder gets a new table. This holds for a recorder that is not
/// zero-sized and that outlives the queries counted under it. The server meets both: its two
/// recorders, the no-op one and the global one, are statics. A test that drops a recorder and makes
/// another at the same address, under one service, keeps the handles of the first, and its counts
/// are lost.
pub(crate) struct Meters {
    held: ArcSwap<Table>,
}

impl Meters {
    /// The table of the recorder that `metrics` uses now on this thread, with no handle made yet.
    pub(crate) fn new() -> Self {
        Self {
            held: ArcSwap::from_pointee(Table::new(recorder_now())),
        }
    }

    /// The table of the recorder that `metrics` uses now on this thread.
    ///
    /// Use it in one statement, or in a block with no `.await`: a query that moves to another
    /// thread then counts into the recorder of that thread, as a `counter!` call does. A load, and
    /// no count on a shared `Arc`, so the queries of many threads do not meet on one atomic.
    pub(crate) fn now(&self) -> Guard<Arc<Table>> {
        let recorder = recorder_now();
        let held = self.held.load();
        if held.recorder == recorder {
            return held;
        }
        // Two threads that find an old table both make one, and the last store wins. Each fills
        // its slots under the recorder of its own thread, which is the recorder of its table, so
        // no count goes astray.
        let fresh = Arc::new(Table::new(recorder));
        self.held.store(Arc::clone(&fresh));
        Guard::from_inner(fresh)
    }
}

impl std::fmt::Debug for Meters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Meters").finish_non_exhaustive()
    }
}

/// The address of the recorder that `metrics` uses now on this thread: the recorder of this
/// thread, the global one, or the no-op one. An address compared, and never read.
fn recorder_now() -> usize {
    metrics::with_recorder(|recorder| std::ptr::from_ref(recorder).cast::<()>().addr())
}

/// The handles of one recorder. Each slot is made at its first use, with the name and the labels,
/// in their order, that the `counter!` call before it wrote, so the line on the page is the same.
///
/// The exporter of the server sets no idle timeout. With one, it drops a series that a handle
/// here still holds.
pub(crate) struct Table {
    /// The address of the recorder these handles count into.
    recorder: usize,
    queries: [[OnceLock<Counter>; OPCODES]; TRANSPORTS],
    responses: [[OnceLock<Counter>; RCODES]; TRANSPORTS],
    durations: [OnceLock<Histogram>; TRANSPORTS],
    malformed: [OnceLock<Counter>; TRANSPORTS],
    extended: [OnceLock<Counter>; CODES],
    /// Unchecked, Secure, Insecure, Bogus and Indeterminate.
    validations: [OnceLock<Counter>; 5],
    hits: OnceLock<Counter>,
}

impl Table {
    fn new(recorder: usize) -> Self {
        Self {
            recorder,
            queries: [const { [const { OnceLock::new() }; OPCODES] }; TRANSPORTS],
            responses: [const { [const { OnceLock::new() }; RCODES] }; TRANSPORTS],
            durations: [const { OnceLock::new() }; TRANSPORTS],
            malformed: [const { OnceLock::new() }; TRANSPORTS],
            extended: [const { OnceLock::new() }; CODES],
            validations: [const { OnceLock::new() }; 5],
            hits: OnceLock::new(),
        }
    }

    /// One query that parsed, in `dns_queries_total`.
    pub(crate) fn count_query(&self, transport: Transport, opcode: Opcode) {
        let slot = &self.queries[slot_of(transport)][usize::from(opcode.value())];
        slot.get_or_init(|| {
            counter!(
                telemetry::QUERIES,
                "transport" => transport.label(),
                "opcode" => opcode.to_string(),
            )
        })
        .increment(1);
    }

    /// One answer written, in `dns_responses_total`.
    pub(crate) fn count_response(&self, transport: Transport, rcode: Rcode) {
        let made = || {
            counter!(
                telemetry::RESPONSES,
                "transport" => transport.label(),
                "rcode" => rcode.to_string(),
            )
        };
        match self.responses[slot_of(transport)].get(usize::from(rcode.value())) {
            Some(slot) => slot.get_or_init(made).increment(1),
            None => made().increment(1),
        }
    }

    /// The time from the arrival of a query to its answer, in `dns_query_duration_seconds`.
    pub(crate) fn record_duration(&self, transport: Transport, waited: Duration) {
        self.durations[slot_of(transport)]
            .get_or_init(|| histogram!(telemetry::QUERY_DURATION, "transport" => transport.label()))
            .record(waited.as_secs_f64());
    }

    /// One message that did not read as a question, in `dns_malformed_total`.
    pub(crate) fn count_malformed(&self, transport: Transport) {
        self.malformed[slot_of(transport)]
            .get_or_init(|| counter!(telemetry::MALFORMED, "transport" => transport.label()))
            .increment(1);
    }

    /// One Extended DNS Error sent, in `dns_extended_errors_total`, by the number of its code.
    pub(crate) fn count_extended(&self, code: u16) {
        let made = || counter!(telemetry::EXTENDED_ERRORS, "code" => code.to_string());
        match self.extended.get(usize::from(code)) {
            Some(slot) => slot.get_or_init(made).increment(1),
            None => made().increment(1),
        }
    }

    /// One answer judged, in `dns_dnssec_validations_total`.
    pub(crate) fn count_validation(&self, state: Validation) {
        let slot = match state {
            Validation::Unchecked => 0,
            Validation::Secure => 1,
            Validation::Insecure(_) => 2,
            Validation::Bogus(_) => 3,
            Validation::Indeterminate(_) => 4,
        };
        self.validations[slot]
            .get_or_init(|| counter!(telemetry::DNSSEC_VALIDATIONS, "state" => state.word()))
            .increment(1);
    }

    /// One lookup that the cache answered, in `dns_cache_hits_total`.
    pub(crate) fn count_hit(&self) {
        self.hits
            .get_or_init(|| counter!(cache::telemetry::HITS))
            .increment(1);
    }
}

/// The slot of a transport in each row of the table.
const fn slot_of(transport: Transport) -> usize {
    match transport {
        Transport::Udp => 0,
        Transport::Tcp => 1,
        Transport::Tls => 2,
        Transport::Https => 3,
        Transport::Quic => 4,
        Transport::Http3 => 5,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use metrics_exporter_prometheus::PrometheusBuilder;

    /// The lines of the page of `recorder` that start with `name{`.
    fn series(
        recorder: &metrics_exporter_prometheus::PrometheusRecorder,
        name: &str,
    ) -> Vec<String> {
        let start = format!("{name}{{");
        recorder
            .handle()
            .render()
            .lines()
            .filter(|line| line.starts_with(&start))
            .map(str::to_owned)
            .collect()
    }

    /// Every opcode counts under a label of its own, and the field of four bits holds sixteen: the
    /// five with a name in the registry of IANA, and `OPCODE` and the number for the rest.
    #[test]
    fn every_opcode_counts_under_one_of_sixteen_labels() {
        let recorder = PrometheusBuilder::new().build_recorder();
        metrics::with_local_recorder(&recorder, || {
            let table = Table::new(recorder_now());
            for value in 0..=Opcode::MAX {
                table.count_query(Transport::Udp, Opcode::new(value).expect("four bits"));
            }
        });
        let mut lines = series(&recorder, telemetry::QUERIES);
        lines.sort();
        let named = [
            (0, "QUERY"),
            (1, "IQUERY"),
            (2, "STATUS"),
            (4, "NOTIFY"),
            (5, "UPDATE"),
        ];
        let mut expected: Vec<String> = (0..16)
            .map(|value| {
                let label = named
                    .iter()
                    .find(|(code, _)| *code == value)
                    .map_or_else(|| format!("OPCODE{value}"), |(_, name)| (*name).to_owned());
                format!("dns_queries_total{{transport=\"udp\",opcode=\"{label}\"}} 1")
            })
            .collect();
        expected.sort();
        assert_eq!(lines, expected);
    }

    /// Every response code counts under its name or `RCODE` and its number, in a slot up to 23 and
    /// through a lookup past it, and every info code under its number.
    #[test]
    fn every_code_counts_under_the_label_it_had_before() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let table = metrics::with_local_recorder(&recorder, || {
            let table = Table::new(recorder_now());
            for value in 0..=Rcode::MAX {
                table.count_response(Transport::Tcp, Rcode::new(value).expect("twelve bits"));
            }
            for code in 0..=u16::MAX {
                table.count_extended(code);
            }
            table
        });
        // Hand-written from RFC 1035, RFC 2136 and RFC 6891.
        let named = [
            (0, "NOERROR"),
            (1, "FORMERR"),
            (2, "SERVFAIL"),
            (3, "NXDOMAIN"),
            (4, "NOTIMP"),
            (5, "REFUSED"),
            (6, "YXDOMAIN"),
            (7, "YXRRSET"),
            (8, "NXRRSET"),
            (9, "NOTAUTH"),
            (10, "NOTZONE"),
            (16, "BADVERS"),
        ];
        let mut lines = series(&recorder, telemetry::RESPONSES);
        lines.sort();
        let mut expected: Vec<String> = (0..4096)
            .map(|value| {
                let label = named
                    .iter()
                    .find(|(code, _)| *code == value)
                    .map_or_else(|| format!("RCODE{value}"), |(_, name)| (*name).to_owned());
                format!("dns_responses_total{{transport=\"tcp\",rcode=\"{label}\"}} 1")
            })
            .collect();
        expected.sort();
        assert_eq!(lines, expected);
        let mut lines = series(&recorder, telemetry::EXTENDED_ERRORS);
        lines.sort();
        let mut expected: Vec<String> = (0..65_536)
            .map(|code| format!("dns_extended_errors_total{{code=\"{code}\"}} 1"))
            .collect();
        expected.sort();
        assert_eq!(lines, expected);
        // The codes in range hold a handle, and the row of another transport holds none.
        let tcp = slot_of(Transport::Tcp);
        assert!(table.responses[tcp].iter().all(|slot| slot.get().is_some()));
        assert!(table.extended.iter().all(|slot| slot.get().is_some()));
        let udp = slot_of(Transport::Udp);
        assert!(table.responses[udp].iter().all(|slot| slot.get().is_none()));
    }

    /// Each state of validation counts under its own word, in a slot of its own.
    #[test]
    fn each_state_of_validation_counts_under_its_word() {
        use tadoru_core::{Fault, Undecided, Unsigned};
        let recorder = PrometheusBuilder::new().build_recorder();
        metrics::with_local_recorder(&recorder, || {
            let table = Table::new(recorder_now());
            for state in [
                Validation::Unchecked,
                Validation::Secure,
                Validation::Insecure(Unsigned::Proved),
                Validation::Bogus(Fault::Signature),
                Validation::Indeterminate(Undecided::Clock),
            ] {
                table.count_validation(state);
            }
        });
        let mut lines = series(&recorder, telemetry::DNSSEC_VALIDATIONS);
        lines.sort();
        assert_eq!(
            lines,
            [
                "dns_dnssec_validations_total{state=\"bogus\"} 1",
                "dns_dnssec_validations_total{state=\"indeterminate\"} 1",
                "dns_dnssec_validations_total{state=\"insecure\"} 1",
                "dns_dnssec_validations_total{state=\"secure\"} 1",
                "dns_dnssec_validations_total{state=\"unchecked\"} 1",
            ]
        );
    }

    /// Each transport has a slot of its own, so two transports never share a series.
    #[test]
    fn each_transport_has_a_slot_of_its_own() {
        let all = [
            Transport::Udp,
            Transport::Tcp,
            Transport::Tls,
            Transport::Https,
            Transport::Quic,
            Transport::Http3,
        ];
        let mut slots: Vec<usize> = all.iter().map(|transport| slot_of(*transport)).collect();
        slots.sort_unstable();
        assert_eq!(slots, [0, 1, 2, 3, 4, 5]);
    }

    /// The table stays while the recorder stays, and a new recorder gets a new table.
    #[test]
    fn a_new_recorder_gets_a_new_table() {
        let first = PrometheusBuilder::new().build_recorder();
        let second = PrometheusBuilder::new().build_recorder();
        let meters = Meters::new();
        let (one, again) = metrics::with_local_recorder(&first, || {
            (Arc::clone(&meters.now()), Arc::clone(&meters.now()))
        });
        assert!(Arc::ptr_eq(&one, &again), "one recorder, one table");
        let other = metrics::with_local_recorder(&second, || Arc::clone(&meters.now()));
        assert!(!Arc::ptr_eq(&one, &other), "a new recorder, a new table");
        let back = metrics::with_local_recorder(&first, || Arc::clone(&meters.now()));
        assert!(
            !Arc::ptr_eq(&other, &back),
            "the first recorder again, a new table"
        );
    }
}
