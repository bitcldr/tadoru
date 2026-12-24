use super::*;

fn ticked(cell: &str) -> Vec<String> {
    cell.split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// Each metric of the manual, with its labels, what the manual says of it, and its kind.
fn documented() -> Vec<(String, Vec<String>, String, String)> {
    let manual =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../manual/server/observability.md");
    let manual = std::fs::read_to_string(manual).unwrap();
    manual
        .lines()
        .filter_map(|line| {
            let cells: Vec<_> = line.split('|').map(str::trim).collect();
            let [_, metric, kind, labels, meaning @ ..] = cells.as_slice() else {
                return None;
            };
            ["counter", "gauge", "histogram", "summary"]
                .contains(kind)
                .then(|| {
                    let kind = (*kind).to_owned();
                    (
                        ticked(metric).concat(),
                        ticked(labels),
                        meaning.join("|"),
                        kind,
                    )
                })
        })
        .collect()
}

/// The rows are the table of the manual, metric by metric and label by label, so a new metric and a
/// new label fail here until somebody makes a decision. Break: a row or a label removed.
#[test]
fn each_metric_and_each_label_has_a_row() {
    let documented = documented();
    for (kind, given) in [("histogram", &HISTOGRAMS[..]), ("summary", &SUMMARIES[..])] {
        let of_kind = documented.iter().filter(|(.., of)| of == kind);
        let mut of_kind: Vec<_> = of_kind.map(|(metric, ..)| metric.as_str()).collect();
        of_kind.sort_unstable();
        assert_eq!(given, of_kind, "{kind}");
    }
    for (metric, _, _, kind) in &documented {
        assert_eq!(metric.ends_with("_total"), kind == "counter", "{metric}");
    }
    let mut documented: Vec<_> = documented
        .into_iter()
        .map(|(metric, labels, ..)| (metric, labels))
        .collect();
    let mut rows: Vec<(String, Vec<String>)> = METRICS
        .iter()
        .map(|(metric, labels)| {
            let labels = labels.iter().map(|(label, _)| (*label).to_owned());
            ((*metric).to_owned(), labels.collect())
        })
        .collect();
    assert!(rows.len() > 150, "{}", rows.len());
    documented.sort();
    rows.sort();
    assert_eq!(rows, documented);
}

/// Each source of a label in the code has the name of a label of some row, and each word that stands
/// beside one there is in the list. The manual is written by hand, so this one reads the code. Breaks:
/// a label removed from every row, a word removed.
#[test]
fn each_label_of_the_code_has_a_row() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut folders = vec![root.join("tadoru/src"), root.join("crates")];
    let mut found = std::collections::BTreeSet::new();
    let mut words = std::collections::BTreeSet::new();
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                if !["tests", "target", "fuzz", "benches"].contains(&&*name) {
                    folders.push(path);
                }
                continue;
            }
            if !name.ends_with(".rs") || name.contains("test") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let text = text.split("#[cfg(test)]\nmod ").next().unwrap();
            for opened in ["counter!(", "gauge!(", "histogram!("] {
                for call in text.split(opened).skip(1) {
                    let call = call.split(");").next().unwrap();
                    let call = call.split(")\n").next().unwrap();
                    let labels = call
                        .split("\" =>")
                        .map(|part| part.rsplit('"').next().unwrap());
                    let count = call.matches("\" =>").count();
                    let given = call.split("=> \"").skip(1);
                    words.extend(given.map(|text| text.split('"').next().unwrap().to_owned()));
                    found.extend(labels.take(count).map(str::to_owned));
                }
            }
        }
    }
    for sentinel in ["zone", "upstream", "source", "group", "address"] {
        assert!(found.contains(sentinel), "{found:?}");
    }
    let known = |label: &String| {
        METRICS
            .iter()
            .any(|(_, labels)| labels.iter().any(|(key, _)| key == label))
    };
    let unknown: Vec<_> = found.iter().filter(|label| !known(label)).collect();
    assert!(unknown.is_empty(), "{unknown:?}");
    assert!(words.contains("clock_behind"), "{words:?}");
    // A test beside the descriptions of the metrics gives this address.
    words.remove("127.0.0.1:53");
    let unknown: Vec<_> = words
        .iter()
        .filter(|word| !WORDS.contains(&word.as_str()))
        .collect();
    assert!(unknown.is_empty(), "{unknown:?}");
}

const TEXT: &str = r#"# HELP dns_queries_total marker
# TYPE dns_queries_total counter
dns_queries_total{transport="udp",opcode="QUERY"} 3
dns_queries_total{transport="udp",marker="marker"} 1

# TYPE dns_query_duration_seconds histogram
dns_query_duration_seconds_bucket{transport="udp",le="0.001"} 1
dns_query_duration_seconds_bucket{transport="udp",le="+Inf"} 2
dns_query_duration_seconds_sum{transport="udp"} 0.0025
dns_query_duration_seconds_count{transport="udp"} 2
# TYPE dns_upstream_duration_seconds summary
dns_upstream_duration_seconds{upstream="192.0.2.7:853",protocol="tls",quantile="0.5"} 0.003
dns_upstream_chosen_total{upstream="dns.marker.test:443",protocol="https"} 1
dns_upstream_rests_total{route="marker.test",upstream="192.0.2.7:853",protocol="tls"} 1
dns_upstream_suspects_total{route="Marker.test.",upstream="dns.marker.test:443",protocol="https"} 1
dns_upstream_suspects_total{route=".",upstream="[2001:db8::7]:853",protocol="tls"} 1
dns_upstream_rests_total{route="ordinary",upstream="192.0.2.7:853",protocol="a marker"} 1
dns_https_responses_total{status="200",version="1.1"} 1
dns_blocked_total{group="marker-kids",source="(entries)"} 1
dns_blocked_total{group="(hidden)",source="marker-list"} 1
dns_blocked_total{group="(marker)",source="mar\"ker\\,} 9"} 1
dns_records_expired_total{zone="marker-lan"} 1
dns_udp_datagrams_received_total{address="192.0.2.9:53@marker0",worker="marker"} 1
# TYPE dns_marker_total counter
dns_marker_total{zone="marker"} 1
dns_cache_entries marker
dns_cache_entries{ 1
dns_cache_entries_count 4242
dns_cache_entries 1e999
dns_tls_certificate_expiry_seconds 1789900123
dns_acme_next_attempt_seconds 1789900123
dns_cache_entries{le="4242"} 1
dns_query_duration_seconds_sum{transport="udp",le="4242"} 1
dns_cache_hits_total 18446744073709551615
dns_cache_misses_total 18446744073709551616
dns_cache_misses_total 00123456789012345678901234567890
dns_cache_misses_total 1.5
dns_query_duration_seconds_count{transport="udp"} 18446744073709551617
dns_cache_entries 00123456789012345678901234567890
dns_https_responses_total{status="123456789",version="1.1"} 1
"#;

/// A number is read and written again, and a count that 64 bits do not hold stays out. Breaks: a label with no row copied, a metric with no row copied,
/// the help copied, the text of a name kept, the digits of a number copied, the exact end of a
/// certificate, `le` or `_count` on a metric that has none.
#[test]
fn the_samples_go_out_by_their_rows() {
    let shown = shared(TEXT, &mut StandIns::default());
    assert_eq!(shown.left_out, 0);
    assert_eq!(
        shown.text,
        r#"# TYPE dns_queries_total counter
dns_queries_total{transport="udp",opcode="QUERY"} 3
dns_queries_total{transport="udp",unlisted="1"} 1
# TYPE dns_query_duration_seconds histogram
dns_query_duration_seconds_bucket{transport="udp",le="0.001"} 1
dns_query_duration_seconds_bucket{transport="udp",le="+Inf"} 2
dns_query_duration_seconds_sum{transport="udp"} 0.0025
dns_query_duration_seconds_count{transport="udp"} 2
# TYPE dns_upstream_duration_seconds summary
dns_upstream_duration_seconds{upstream="public4-1:853",protocol="tls",quantile="0.5"} 0.003
dns_upstream_chosen_total{upstream="host-1:443",protocol="https"} 1
dns_upstream_rests_total{route="zone-1",upstream="public4-1:853",protocol="tls"} 1
dns_upstream_suspects_total{route="zone-1",upstream="host-1:443",protocol="https"} 1
dns_upstream_suspects_total{route=".",upstream="public6-1:853",protocol="tls"} 1
dns_upstream_rests_total{route="ordinary",upstream="public4-1:853",protocol="other"} 1
dns_https_responses_total{status="200",version="1.1"} 1
dns_blocked_total{group="group-1",source="(entries)"} 1
dns_blocked_total{group="(hidden)",source="list-1"} 1
dns_blocked_total{group="group-2",source="list-2"} 1
dns_records_expired_total{zone="zone-2"} 1
dns_udp_datagrams_received_total{address="public4-2:53@device-1",worker="other"} 1
dns_tls_certificate_expiry_seconds 1789862400
dns_acme_next_attempt_seconds 1789862400
dns_cache_entries{unlisted="1"} 1
dns_query_duration_seconds_sum{transport="udp",unlisted="1"} 1
dns_cache_hits_total 18446744073709551615
dns_cache_entries 123456789012345680000000000000
dns_https_responses_total{status="other",version="1.1"} 1
# samples with no row: 9
"#
    );
}

/// The file stays under its bound and ends at a whole line. Break: no bound.
#[test]
fn the_counters_stay_under_their_bound() {
    let line = "dns_cache_entries 7\n";
    let text = line.repeat(BYTES / line.len() + 100);
    let shown = shared(&text, &mut StandIns::default());
    assert!(shown.text.len() <= BYTES && shown.text.len() > BYTES - 128);
    assert!(shown.text.ends_with(line));
    assert_eq!(
        shown.left_out,
        text.lines().count() - shown.text.lines().count()
    );
}

/// The words of the manual, which no label has: settings, metrics, levels and threads.
const NO_WORDS: &[&str] = &[
    "ERROR",
    "accounts-busy",
    "acme_http_listen",
    "allow_recursion",
    "dns_querylog_segments",
    "dns_update_forwards_total",
    "encrypted_allow_recursion",
    "info",
    "log",
    "log-file",
    "log-out",
    "notify_key",
    "query_from",
    "rate_stranger_answers_per_second",
    "require",
    "tcp_idle_timeout_seconds",
    "tcp_read_timeout_seconds",
    "tcp_write_timeout_seconds",
    "udp_receive_buffer_kib",
    "udp_send_buffer_kib",
];

/// The list of the words has the order that its search needs, and it holds each word that the manual
/// gives for a label. A word that nobody added goes out as `other`. Break: a word removed.
#[test]
fn each_word_of_the_manual_is_in_the_list() {
    assert!(WORDS.windows(2).all(|pair| pair[0] < pair[1]));
    let in_form = |text: &str| {
        text.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    };
    let mut told = 0;
    for (metric, labels, meaning, _) in documented() {
        if labels.is_empty() {
            continue;
        }
        for word in ticked(&meaning).iter().filter(|word| in_form(word)) {
            if labels.contains(word) || NO_WORDS.contains(&word.as_str()) {
                continue;
            }
            assert!(WORDS.contains(&word.as_str()), "{metric}: {word}");
            told += 1;
        }
    }
    assert!(told > 150, "{told}");
}

/// A name of the operator in the form of a word is no word, whatever it is made of. Break: each text
/// in the form of a word copied.
#[test]
fn a_name_in_the_form_of_a_word_is_other() {
    for text in [
        "marker",
        "marker-kids",
        "NAS",
        "udp2",
        "UDP",
        "",
        "192.0.2.1",
        "a b",
    ] {
        let shown = label(Shows::Word, text, &mut StandIns::default());
        assert_eq!(shown, "other", "{text}");
    }
    let shown = label(Shows::Word, "udp", &mut StandIns::default());
    assert_eq!(shown, "udp");
}
