//! IXFR over UDP behind the gate `Incremental`:
//! the checks and the codes of TCP, the SOA alone in place of a transfer, and no work that depends
//! on the differences.

use super::*;

/// What `service` answers `message` over UDP from `client`, as the message that it wrote.
async fn over_udp(service: &DnsService, message: &Message<'_>, client: &str) -> Message<'static> {
    let mut out = Vec::new();
    let answered = service
        .handle(&wire(message), context(client, Transport::Udp), &mut out)
        .await;
    assert_eq!(answered, Response::Answered);
    Message::parse(&out)
        .expect("an answer that reads")
        .into_owned()
}

/// The code and the Extended DNS Errors of `message`.
fn codes_of(message: &Message<'_>) -> (Rcode, Vec<(u16, String)>) {
    let codes = message.edns.as_ref().map_or_else(Vec::new, |edns| {
        edns.extended_errors()
            .map(|error| {
                let error = error.expect("a code that reads");
                (error.code().value(), error.text().to_owned())
            })
            .collect()
    });
    (message.rcode(), codes)
}

/// [`ixfr`] with no OPT record.
fn ixfr_bare(serial: u32) -> Message<'static> {
    let mut message = ixfr(serial);
    message.edns = None;
    message
}

/// The serial of the one SOA record of the answer of `message`.
fn the_soa(message: &Message<'_>) -> u32 {
    match message.answers.as_slice() {
        [record] => match &record.rdata {
            RData::Soa(soa) => soa.serial,
            other => panic!("not an SOA: {other:?}"),
        },
        other => panic!("not one record: {other:?}"),
    }
}

/// Over UDP, a client that no rule allows gets REFUSED and no record, with the code 18 of TCP
/// where its query carries an OPT record and with no code where it carries none, and no list is
/// read. The control: the client that the rules allow gets the SOA. Break: a refusal over UDP
/// with no code for every client gives no code with OPT.
#[tokio::test]
async fn over_udp_a_stranger_gets_refused_with_the_codes_of_tcp() {
    let service = gated(&listed(&versions()), crate::Ixfr::Incremental);
    let before = reads();
    let coded = over_udp(&service, &ixfr(2), "198.51.100.7").await;
    assert_eq!(codes_of(&coded), prohibited());
    assert!(coded.answers.is_empty());
    let bare = over_udp(&service, &ixfr_bare(2), "198.51.100.7").await;
    assert_eq!(codes_of(&bare), (Rcode::REFUSED, Vec::new()));
    assert_eq!(reads(), before);
    assert_eq!(the_soa(&over_udp(&service, &ixfr(2), CLIENT).await), 4);
}

/// Over UDP, an allowed client at the serial of the zone and one behind it each get one message
/// with the SOA of the zone alone, NOERROR and AA set. The control: the same query behind over TCP
/// gets the run. Break: differences sent over UDP where they fit give more than one record.
#[tokio::test]
async fn over_udp_an_allowed_client_gets_the_soa_whether_current_or_behind() {
    let versions = versions();
    let service = gated(&listed(&versions), crate::Ixfr::Incremental);
    for serial in [4, 3, 2] {
        let answer = over_udp(&service, &ixfr(serial), CLIENT).await;
        assert_eq!(answer.rcode(), Rcode::NOERROR);
        assert!(answer.flags.authoritative());
        assert_eq!(the_soa(&answer), 4, "{serial}");
    }
    let run = transfer(ask_from(&service, CLIENT, 2).await);
    assert_eq!(applied(&run, 2, &versions[0]), Secondary::of(&versions[2]));
}

/// Under the gate `Whole`, an IXFR over UDP is refused as `02-axfr.md` refuses it, with no code
/// even with an OPT record, and an AXFR over UDP stays refused under either gate. The control: the
/// gate `Incremental` answers the IXFR with the SOA. Break: the path over UDP not behind the gate
/// answers the SOA under `Whole`.
#[tokio::test]
async fn over_udp_the_gate_whole_and_an_axfr_stay_refused() {
    let set = listed(&versions());
    for (ixfr, query) in [
        (crate::Ixfr::Whole, ixfr(2)),
        (crate::Ixfr::Incremental, axfr()),
    ] {
        let service = gated(&set, ixfr);
        let answer = over_udp(&service, &query, CLIENT).await;
        assert_eq!(codes_of(&answer), (Rcode::REFUSED, Vec::new()));
    }
    let open = gated(&set, crate::Ixfr::Incremental);
    assert_eq!(the_soa(&over_udp(&open, &ixfr(2), CLIENT).await), 4);
}

/// The other transports stay as `02-axfr.md` has them under the gate: an IXFR over DNS over TLS,
/// HTTPS and QUIC gets REFUSED with code 18, and so does one through `handle` over plain TCP,
/// because a transfer over TCP goes through the stream entry alone. The control: the same IXFR
/// over UDP gets the SOA. Break: the check of the transport opened for every entry of one message
/// answers them all.
#[tokio::test]
async fn an_ixfr_off_udp_and_plain_tcp_stays_refused() {
    let service = gated(&listed(&versions()), crate::Ixfr::Incremental);
    for transport in [
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
        Transport::Tcp,
    ] {
        let mut out = Vec::new();
        let ctx = context(CLIENT, transport);
        let _ = service.handle(&wire(&ixfr(2)), ctx, &mut out).await;
        let answer = Message::parse(&out).expect("an answer that reads");
        assert_eq!(codes_of(&answer), prohibited(), "{transport:?}");
    }
    for transport in [Transport::Tls, Transport::Https, Transport::Quic] {
        let asked = ask(&service, &ixfr(2), context(CLIENT, transport)).await;
        assert_eq!(coded(&asked), prohibited(), "{transport:?}");
    }
    assert_eq!(the_soa(&over_udp(&service, &ixfr(2), CLIENT).await), 4);
}

/// Seven IXFR over UDP in a minute do not spend the starts of a transfer, 6 a minute by default:
/// an AXFR over TCP of the same address is still admitted. The control: seven IXFR over TCP spend
/// them, and the AXFR then gets SERVFAIL. Break: a start counted over UDP gives SERVFAIL.
#[tokio::test]
async fn over_udp_queries_spend_no_start_of_tcp() {
    let set = listed(&versions());
    for udp in [true, false] {
        let service = gated_under(
            &set,
            crate::Ixfr::Incremental,
            super::super::super::TransferLimits::default(),
        );
        for _ in 0..7 {
            match udp {
                true => drop(over_udp(&service, &ixfr(4), CLIENT).await),
                false => drop(ask_from(&service, CLIENT, 4).await),
            }
        }
        let asked = ask(&service, &axfr(), context(CLIENT, Transport::Tcp)).await;
        match udp {
            true => reads_whole(&transfer(asked)),
            false => assert_eq!(coded(&asked), (Rcode::SERVFAIL, Vec::new())),
        }
    }
}

/// A run of IXFR over UDP from behind does no work that depends on the differences: no call of
/// `Zones::differences`, the one accessor of a list, and each difference of the list keeps its
/// count of holders. The control: one IXFR over TCP, while its transfer runs, moves both. Break: a
/// path over UDP that reads the list, even to drop what it read, moves the count of reads.
#[tokio::test]
async fn over_udp_an_ixfr_does_no_work_that_depends_on_the_differences() {
    let set = listed(&versions());
    let service = gated(&set, crate::Ixfr::Incremental);
    let list = set.differences(served(&set)).expect("a list");
    let holders =
        |list: &zone::Differences| -> Vec<usize> { list.iter().map(Arc::strong_count).collect() };
    let (before, held) = (reads(), holders(list));
    for _ in 0..50 {
        assert_eq!(the_soa(&over_udp(&service, &ixfr(2), CLIENT).await), 4);
    }
    assert_eq!((reads(), holders(list)), (before, held.clone()));
    let run = transfer(ask_from(&service, CLIENT, 2).await);
    assert_eq!(reads(), before + 1);
    assert_eq!(
        holders(list),
        held.iter().map(|count| count + 1).collect::<Vec<_>>()
    );
    drop(run);
}

/// Over UDP, a descendant that refuses the client refuses the IXFR with code 18 and its text, as
/// over TCP. The control: over TCP the same query gets the same code and text. Break: the check of
/// the descendants skipped over UDP gives the SOA.
#[tokio::test]
async fn over_udp_a_descendant_refuses_with_its_text() {
    let below = hosted("lab.example.test.", &["10.1.0.0/24"]);
    let set = listed_beside(Fresh::Start, &versions(), &[below]);
    let service = gated(&set, crate::Ixfr::Incremental);
    let expected = (
        Rcode::REFUSED,
        vec![(18, super::super::super::DESCENDANT.to_owned())],
    );
    assert_eq!(
        codes_of(&over_udp(&service, &ixfr(2), CLIENT).await),
        expected
    );
    assert_eq!(coded(&ask_from(&service, CLIENT, 2).await), expected);
}

/// `example.test.` at `serial` with an SOA whose two names take more than 250 octets each, so the SOA answer
/// passes 512 octets.
fn large_soa(serial: u32) -> zone::Zone {
    // Each name of its own letter, so no name compresses against the other.
    let long = |first: &str, letter: &str| {
        let (label, short) = (letter.repeat(60), letter.repeat(50));
        format!("{first}.{label}.{label}.{label}.{short}.example.test.")
    };
    let text = format!(
        "$TTL 300\n@ IN SOA {} {} ( {serial} 3600 600 604800 300 )\n@ IN NS ns.example.test.\n\
         ns IN A 192.0.2.53\n",
        long("ns", "a"),
        long("admin", "b")
    );
    zone_of("example.test.", &text, None, None)
}

/// An SOA answer over UDP that does not fit the size of the client sets TC and holds no SOA, so
/// the client asks again over TCP: at 512 octets with no OPT record, and at a payload size of 512
/// in the OPT record. Neither writes the line `answered an IXFR with the SOA`, since no SOA went
/// (R-IX15-002 of the review). The control: a payload size of 1232 holds the SOA, and writes the
/// line. Breaks: an answer cut short in place of TC gives a message the client cannot tell apart;
/// the line written at the decision says that the TC answers held the SOA.
#[tokio::test]
async fn over_udp_a_large_soa_sets_tc_where_it_does_not_fit() {
    let set = listed(&[large_soa(4)]);
    let service = gated(&set, crate::Ixfr::Incremental);
    let mut small = ixfr(2);
    small.edns = Some(Edns::new(512));
    let logs = super::answers::logged(async {
        for query in [ixfr_bare(2), small] {
            let answer = over_udp(&service, &query, CLIENT).await;
            assert!(answer.flags.truncated(), "{:?}", answer.edns);
            assert!(answer.answers.is_empty());
            assert_eq!(answer.rcode(), Rcode::NOERROR);
        }
    })
    .await;
    let said = super::answers::lines(&logs, "answered an IXFR with the SOA");
    assert_eq!(said, Vec::<&str>::new(), "{logs}");
    let logs = super::answers::logged(async {
        let fits = over_udp(&service, &ixfr(2), CLIENT).await;
        assert!(!fits.flags.truncated());
        assert_eq!(the_soa(&fits), 4);
    })
    .await;
    assert_eq!(
        super::answers::lines(&logs, "answered an IXFR with the SOA").len(),
        1,
        "{logs}"
    );
}

/// An IXFR over UDP writes its row of the query log as any query does, with qtype 251 and its
/// code, and a refusal its row with its code. The control: the rows of the same queries over TCP
/// have the same codes. Break: an answer over UDP that skips the row leaves one row missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn over_udp_an_ixfr_writes_its_row() {
    let dir = tempfile::tempdir().expect("a directory");
    let telemetry = crate::tests::query_log(dir.path());
    let service =
        gated(&listed(&versions()), crate::Ixfr::Incremental).with_query_log(telemetry.log.clone());
    let _ = over_udp(&service, &ixfr(2), CLIENT).await;
    let _ = over_udp(&service, &ixfr(2), "198.51.100.7").await;
    let rows = crate::tests::wait_for_rows(&telemetry.store, 2);
    let mut codes: Vec<(u16, u16)> = rows.iter().map(|row| (row.qtype, row.rcode)).collect();
    codes.sort_unstable();
    assert_eq!(codes, vec![(251, 0), (251, 5)]);
}

/// Inside the whole-zone time of its apex, an IXFR over UDP from a client at the serial of the
/// zone, ahead of it or behind it gets TC with no record, so it asks again over TCP, where it gets
/// the whole zone (C-001 of the review). No list is read for it. The control: after a start, the
/// same queries get the SOA. Break: the path over UDP that answers the SOA whatever the time
/// tells the client at the serial of the zone that it is current.
#[tokio::test]
async fn over_udp_inside_the_whole_zone_time_every_ixfr_goes_to_tcp() {
    let versions = versions();
    let at = versions[1].soa().serial;
    for (fresh, quarantined) in [(Fresh::WholeZoneTime, true), (Fresh::Start, false)] {
        let service = gated(
            &listed_from(fresh, &versions[1..2]),
            crate::Ixfr::Incremental,
        );
        let before = reads();
        for serial in [at, at + 5, at - 1] {
            let answer = over_udp(&service, &ixfr(serial), CLIENT).await;
            assert_eq!(answer.rcode(), Rcode::NOERROR);
            assert_eq!(answer.flags.truncated(), quarantined, "{serial}");
            match quarantined {
                true => assert!(answer.answers.is_empty(), "{serial}"),
                false => assert_eq!(the_soa(&answer), at, "{serial}"),
            }
        }
        assert_eq!(reads(), before);
    }
}

/// A stranger's IXFR over UDP with an OPT record gets REFUSED with code 18, which is an answer with
/// an Extended DNS Error, so it counts against the stranger's bar: past it the answer is the empty
/// one with TC set and the code REFUSED. The same IXFR with no OPT record gets the bare REFUSED,
/// which never counts. Break: count by the records of the answer alone.
#[tokio::test]
async fn a_stranger_ixfr_with_opt_is_counted() {
    let limited = || {
        let service = gated(&listed(&versions()), crate::Ixfr::Incremental);
        let running = service.settings();
        service.reload(
            2,
            crate::Settings {
                rates: tadoru_core::RateLimits::new(1, Vec::new()),
                rate_window: crate::rate::Window::of_minutes(60),
                ..running
            },
        );
        service
    };
    let service = limited();
    for sent in 0..60 {
        let answer = over_udp(&service, &ixfr(2), "198.51.100.7").await;
        assert_eq!(codes_of(&answer), prohibited(), "query {sent}");
        assert!(!answer.flags.truncated(), "query {sent}");
    }
    let past = over_udp(&service, &ixfr(2), "198.51.100.7").await;
    assert!(past.flags.truncated());
    assert_eq!(codes_of(&past), (Rcode::REFUSED, Vec::new()));
    let bare = limited();
    for sent in 0..120 {
        let answer = over_udp(&bare, &ixfr_bare(2), "198.51.100.7").await;
        assert_eq!(
            codes_of(&answer),
            (Rcode::REFUSED, Vec::new()),
            "query {sent}"
        );
        assert!(!answer.flags.truncated(), "query {sent}");
    }
}
