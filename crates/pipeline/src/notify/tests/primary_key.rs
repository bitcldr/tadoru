//! The TSIG key of the primaries of a secondary zone in the path of a NOTIFY, by the table of a
//! NOTIFY in and the table of each transport. A zone that names a key takes a NOTIFY only where
//! that key signed it, from a sender that its addresses allow. Any other that the TSIG step passed,
//! or that carries no signature, gets no answer over UDP and REFUSED over TCP. A refusal of the
//! TSIG step keeps its own row, which comes first. An encrypted transport gets REFUSED whatever
//! the signature. The
//! denials come first, each beside the request that passes, and each denial leaves no slot and no
//! wake.

use std::sync::Arc;

use arc_swap::ArcSwap;
use dns_proto::tsig::TsigError;
use tadoru_core::tsig::{Replays, TsigAsked};
use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};

use super::*;
use crate::telemetry;
use crate::tests::tsig::{KEY, Tally, counted, key, now, refusal_of};

/// A second key that the set holds, which no zone of these tests names for its primaries.
const ANOTHER: &str = "another.example.test.";

/// A key that a zone names and the set does not hold.
const GONE: &str = "gone.example.test.";

/// Every transport, the four encrypted ones last.
const ALL: [Transport; 6] = [
    Transport::Udp,
    Transport::Tcp,
    Transport::Tls,
    Transport::Https,
    Transport::Quic,
    Transport::Http3,
];

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// The secondary at `apex` with no copy, which takes NOTIFY from [`PRIMARY`], and names `key` for
/// its primaries.
fn keyed(apex: &str, key: Option<&str>) -> Zone {
    let id = ZoneId::new(&apex.to_ascii_lowercase().replace('.', "-")).unwrap();
    let notifiers = notifiers(&[PRIMARY], None).with_key(key.map(name));
    Zone::unloaded(id, name(apex))
        .with_overrides(Overrides::default().with_notifiers(Some(notifiers)))
}

/// The zones of these tests: `example.org` names [`KEY`], `corp.test` names no key, and
/// `lost.test` names [`GONE`].
fn zones() -> Vec<Zone> {
    vec![
        keyed("example.org", Some(KEY)),
        keyed("corp.test", None),
        keyed("lost.test", Some(GONE)),
    ]
}

/// The set of these tests: [`KEY`] and [`ANOTHER`], both of `hmac-sha256`.
fn two() -> TsigKeys {
    let mut keys = TsigKeys::new();
    for held in [KEY, ANOTHER] {
        let Ok(one) = Arc::<TsigKey>::try_unwrap(key(held, TsigAlgorithm::HmacSha256)) else {
            panic!("one owner of a new key");
        };
        keys.add(one).expect("room for a key");
    }
    keys
}

/// A service over `settings` that takes NOTIFY and holds [`two`], and the end of its refresh.
fn service_of(settings: Settings) -> (DnsService, NotifyWake) {
    let (notifies, wake) = Notifies::new();
    let service = DnsService::new()
        .built_with(settings)
        .with_notifies(notifies)
        .with_tsig(
            Arc::new(ArcSwap::from_pointee(two())),
            Arc::new(Replays::new()),
        );
    (service, wake)
}

/// [`service_of`] the settings of [`zones`].
fn service() -> (DnsService, NotifyWake) {
    service_of(settings_of(zones()))
}

/// What `service` gives `query` from `sender` over `transport`.
async fn of(
    service: &DnsService,
    query: &[u8],
    sender: &str,
    transport: Transport,
) -> (Response, Vec<u8>) {
    sent(service, query, ctx(sender, transport)).await
}

/// `ask` signed by the key `held` now, and the check of its answer.
fn signed(ask: &Ask, held: &str) -> (Vec<u8>, TsigAsked) {
    let mut query = ask.bytes();
    let asked = TsigAsked::sign(&mut query, key(held, TsigAlgorithm::HmacSha256), now()).unwrap();
    (query, asked)
}

/// The answer in `out` without its TSIG record, where `asked` checks it, or as it came where the
/// request was unsigned and the answer carries no record.
fn read_back(out: &[u8], asked: Option<&TsigAsked>) -> Message<'static> {
    match asked {
        Some(asked) => {
            let without = asked
                .check_reply(out, now())
                .unwrap_or_else(|fault| panic!("an answer that does not check: {fault:?}"));
            Message::parse(&without).unwrap().into_owned()
        }
        None => {
            assert!(
                dns_proto::tsig::find(out).unwrap().is_none(),
                "an unsigned request gets no TSIG record"
            );
            Message::parse(out).unwrap().into_owned()
        }
    }
}

/// The denial of a NOTIFY whose OPT record is `opt`: no answer over UDP, and on every other
/// transport REFUSED, with code 18 where the request carries an OPT record of version 0 and with no
/// OPT record where it carries none, or BADVERS for another version. Signed where `asked` is.
fn assert_refused(
    transport: Transport,
    response: Response,
    out: &[u8],
    opt: Option<(u8, u8)>,
    asked: Option<&TsigAsked>,
    cell: &str,
) {
    if transport.is_datagram() {
        assert_eq!(response, Response::Drop, "{cell}");
        assert!(out.is_empty(), "{cell}");
        return;
    }
    assert_eq!(response, Response::Answered, "{cell}");
    let answer = read_back(out, asked);
    match opt {
        None => {
            assert_eq!(answer.rcode(), Rcode::REFUSED, "{cell}");
            assert!(answer.edns.is_none(), "{cell}: no OPT record");
        }
        Some((_, 0)) => {
            assert_eq!(answer.rcode(), Rcode::REFUSED, "{cell}");
            assert_eq!(codes(&answer), [18], "{cell}");
        }
        Some(_) => assert_eq!(answer.rcode(), Rcode::BADVERS, "{cell}"),
    }
    assert!(!answer.flags.authoritative(), "{cell}");
}

/// The three forms of the OPT record of the matrix: none, version 0, and version 1.
const OPTS: [Option<(u8, u8)>; 3] = [None, Some((0, 0)), Some((0, 1))];

/// A NOTIFY of `apex` with the OPT record `opt`.
fn ask(apex: &str, opt: Option<(u8, u8)>) -> Ask {
    Ask {
        opt,
        ..Ask::of(apex)
    }
}

/// The denial first: an unsigned NOTIFY from the primary to a zone that names a key gets no answer
/// over UDP and REFUSED on every other transport, with code 18 where it carries an OPT record of
/// version 0, none where it carries no OPT record, and BADVERS for another version. The apex in
/// upper case meets the same zone. Nothing is committed, and the refusal counts. Break: the gate
/// lets an unsigned request through.
#[test]
fn an_unsigned_notify_to_a_zone_with_a_key_is_refused() {
    let tally = Tally::default();
    counted(&tally, async {
        let (service, wake) = service();
        for apex in ["example.org", "EXAMPLE.ORG"] {
            for opt in OPTS {
                for transport in ALL {
                    let query = ask(apex, opt).bytes();
                    let (response, out) = of(&service, &query, PRIMARY, transport).await;
                    let cell = format!("{apex} {opt:?} {transport:?}");
                    assert_refused(transport, response, &out, opt, None, &cell);
                }
            }
        }
        untouched(&wake);
    });
    // Two apexes, three forms and six transports, each a refusal of the NOTIFY path.
    assert_eq!(tally.of(telemetry::NOTIFY_RECEIVED, "result=refused"), 36);
    assert_eq!(tally.of(telemetry::NOTIFY_RECEIVED, "result=accepted"), 0);
}

/// A NOTIFY signed by another key that the set holds passes the TSIG step, and a zone that names
/// [`KEY`] still refuses it: no answer over UDP, and REFUSED over every stream, signed by the key of
/// the request, which checks at the client. Nothing is committed. Break: the gate takes any key
/// that passed.
#[tokio::test]
async fn a_notify_of_another_key_is_refused() {
    let (service, wake) = service();
    for opt in OPTS {
        for transport in ALL {
            let (query, asked) = signed(&ask("example.org", opt), ANOTHER);
            let (response, out) = of(&service, &query, PRIMARY, transport).await;
            let cell = format!("{opt:?} {transport:?}");
            assert_refused(transport, response, &out, opt, Some(&asked), &cell);
        }
    }
    untouched(&wake);
}

/// The denial over UDP of a NOTIFY of another key costs the table of strangers nothing, since it
/// sends nothing. The primary is outside the recursion list. Sixty such denials leave the one
/// answer that the bar allows to the NOTIFY signed by the key of the zone. Break: the denial over
/// UDP charges the table of strangers.
#[tokio::test]
async fn a_denial_over_udp_charges_no_stranger() {
    let mut settings = settings_of(zones());
    settings.rates = tadoru_core::RateLimits::new(1, Vec::new()).with_strangers(1, 0);
    settings.rate_window = crate::rate::Window::of_minutes(60);
    let (service, wake) = service_of(settings);
    for denied in 0..60 {
        let (query, _) = signed(&Ask::of("example.org"), ANOTHER);
        let (response, _) = of(&service, &query, PRIMARY, Transport::Udp).await;
        assert_eq!(response, Response::Drop, "{denied}");
    }
    untouched(&wake);
    let (query, asked) = signed(&Ask::of("example.org"), KEY);
    let (response, out) = of(&service, &query, PRIMARY, Transport::Udp).await;
    assert_eq!(response, Response::Answered, "the bar still holds room");
    assert_eq!(read_back(&out, Some(&asked)).rcode(), Rcode::NOERROR);
    assert_eq!(wake.pending(), 1);
}

/// A zone that names a key that the set does not hold takes no NOTIFY: an unsigned one, and one of
/// a key that the set holds, are refused, and one signed by the missing key gets BADKEY from the
/// TSIG step, unsigned, so no answer over UDP. A missing key never falls back to an unsigned
/// NOTIFY. Break: the gate lets every NOTIFY through where the set does not hold the key.
#[tokio::test]
async fn a_zone_whose_key_the_set_lacks_takes_no_notify() {
    let (service, wake) = service();
    for transport in ALL {
        let query = Ask::of("lost.test").with_opt().bytes();
        let (response, out) = of(&service, &query, PRIMARY, transport).await;
        let cell = format!("unsigned {transport:?}");
        assert_refused(transport, response, &out, Some((0, 0)), None, &cell);
        let (query, asked) = signed(&Ask::of("lost.test").with_opt(), KEY);
        let (response, out) = of(&service, &query, PRIMARY, transport).await;
        let cell = format!("a held key {transport:?}");
        assert_refused(transport, response, &out, Some((0, 0)), Some(&asked), &cell);
        let (query, _) = signed(&Ask::of("lost.test").with_opt(), GONE);
        let (response, out) = of(&service, &query, PRIMARY, transport).await;
        match transport {
            Transport::Udp => assert_eq!(response, Response::Drop),
            Transport::Tcp => assert_eq!(
                refusal_of(&out),
                (Rcode::NOTAUTH, Some(TsigError::BADKEY), false),
                "the missing key over TCP"
            ),
            _ => assert_eq!(
                refusal_of(&out),
                (Rcode::REFUSED, None, false),
                "the missing key over {transport:?}"
            ),
        }
    }
    untouched(&wake);
}

/// A stranger to a zone that names a key gets no answer over UDP and REFUSED over every stream,
/// even where the key of the zone signed its NOTIFY: the key adds to the check of the sender, and
/// never replaces it. The REFUSED is signed, and checks. Nothing is committed. Break: a NOTIFY
/// signed by the key of the zone skips the check of the sender.
#[tokio::test]
async fn a_stranger_with_the_key_of_the_zone_is_refused() {
    let (service, wake) = service();
    for transport in ALL {
        let (query, asked) = signed(&Ask::of("example.org").with_opt(), KEY);
        let (response, out) = of(&service, &query, STRANGER, transport).await;
        let cell = format!("{transport:?}");
        assert_refused(transport, response, &out, Some((0, 0)), Some(&asked), &cell);
    }
    untouched(&wake);
}

/// A NOTIFY to a zone that names a key, which the TSIG step refuses, meets the table of each
/// transport before the key of the zone: an unsigned refusal (FORMERR, BADKEY, BADSIG) gets no
/// answer over UDP and its error over TCP, and a signed refusal (BADTIME, BADTRUNC) its error over
/// both, with a record that carries a MAC. An encrypted transport gets REFUSED with no record.
/// Nothing is committed. Break: the gate runs before the verdict of the step. Break: a signed
/// refusal of a NOTIFY goes out over UDP no more.
#[tokio::test]
async fn each_fault_meets_its_transport_before_the_key() {
    use crate::tests::tsig::Fault;
    let (service, wake) = service();
    for fault in Fault::ALL {
        for transport in ALL {
            let query = fault.of(Ask::of("example.org").with_opt().bytes());
            let (response, out) = of(&service, &query, PRIMARY, transport).await;
            let (code, error, signed) = fault.refusal();
            let cell = format!("{fault:?} {transport:?}");
            match transport {
                Transport::Udp if !signed => assert_eq!(response, Response::Drop, "{cell}"),
                Transport::Udp | Transport::Tcp => {
                    assert_eq!(response, Response::Answered, "{cell}");
                    assert_eq!(refusal_of(&out), (code, error, signed), "{cell}");
                }
                _ => assert_eq!(refusal_of(&out), (Rcode::REFUSED, None, false), "{cell}"),
            }
        }
    }
    untouched(&wake);
}

/// Over TCP, a NOTIFY of EDNS version 1 to a zone that names a key, whose signature fails, gets
/// the TSIG error of the step and not BADVERS, since the step comes first: BADKEY for a key that
/// the set does not hold, BADSIG for a changed MAC, and FORMERR for a record twice. Over UDP it
/// gets no answer. Nothing is committed and nothing wakes. Break: BADVERS before the refusal of
/// the step.
#[tokio::test]
async fn a_bad_signature_of_edns_version_1_gets_its_tsig_error() {
    use crate::tests::tsig::Fault;
    let (service, wake) = service();
    for fault in [Fault::UnknownKey, Fault::BadMac, Fault::Twice] {
        let query = fault.of(ask("example.org", Some((0, 1))).bytes());
        let (response, out) = of(&service, &query, PRIMARY, Transport::Tcp).await;
        assert_eq!(response, Response::Answered, "{fault:?}");
        assert_eq!(refusal_of(&out), fault.refusal(), "{fault:?}");
        let (response, _) = of(&service, &query, PRIMARY, Transport::Udp).await;
        assert_eq!(response, Response::Drop, "{fault:?} over UDP");
    }
    untouched(&wake);
}

/// A NOTIFY with QR set gets no answer on any transport, signed by the key of the zone or not.
/// Break: a response passes both drops of a response, in the TSIG step and in the NOTIFY path.
#[tokio::test]
async fn a_response_gets_nothing_with_a_key() {
    let (service, wake) = service();
    for transport in ALL {
        let response_of = |ask: Ask| Ask {
            flags: ask.flags | 0x8000,
            ..ask
        };
        let (query, _) = signed(&response_of(Ask::of("example.org").with_opt()), KEY);
        let (answered, out) = of(&service, &query, PRIMARY, transport).await;
        assert_eq!(answered, Response::Drop, "signed {transport:?}");
        assert!(out.is_empty());
        let query = response_of(Ask::of("example.org").with_opt()).bytes();
        let (answered, _) = of(&service, &query, PRIMARY, transport).await;
        assert_eq!(answered, Response::Drop, "unsigned {transport:?}");
    }
    untouched(&wake);
}

/// Over DoT, DoH, DoQ and DNS over HTTP/3, a NOTIFY signed by the key of the zone, from its
/// primary, still gets REFUSED with code 18, signed, and commits nothing: no standard sends a
/// NOTIFY there. Break: the check of an encrypted transport lets a signed NOTIFY through.
#[tokio::test]
async fn an_encrypted_notify_of_the_key_is_refused() {
    let (service, wake) = service();
    for transport in &ALL[2..] {
        let (query, asked) = signed(&Ask::of("example.org").with_opt(), KEY);
        let (response, out) = of(&service, &query, PRIMARY, *transport).await;
        let cell = format!("{transport:?}");
        assert_refused(
            *transport,
            response,
            &out,
            Some((0, 0)),
            Some(&asked),
            &cell,
        );
    }
    untouched(&wake);
}

/// The control: a NOTIFY signed by the key of the zone, from its primary, gets NOERROR over UDP and
/// TCP, signed, and commits one slot and one wake, at the apex in either case of its letters.
/// Break: the gate refuses every signed request.
#[tokio::test]
async fn a_notify_signed_by_the_key_of_the_zone_commits() {
    for apex in ["example.org", "EXAMPLE.ORG"] {
        for transport in [Transport::Udp, Transport::Tcp] {
            let (service, wake) = service();
            let (query, asked) = signed(&Ask::of(apex).with_opt(), KEY);
            let (response, out) = of(&service, &query, PRIMARY, transport).await;
            let cell = format!("{apex} {transport:?}");
            assert_eq!(response, Response::Answered, "{cell}");
            let answer = read_back(&out, Some(&asked));
            assert_eq!(answer.rcode(), Rcode::NOERROR, "{cell}");
            assert!(answer.flags.authoritative(), "{cell}");
            assert_eq!(wake.pending(), 1, "{cell}");
            let slots = wake.take();
            assert_eq!(slots.len(), 1, "{cell}");
            assert_eq!(slots[0].zone().as_str(), "example-org", "{cell}");
        }
    }
}

/// A zone that names no key takes an unsigned NOTIFY, unsigned, and one signed by any key that
/// passed, signed, as before. Break: the gate refuses a zone that names no key.
#[tokio::test]
async fn a_zone_with_no_key_takes_each_notify() {
    for transport in [Transport::Udp, Transport::Tcp] {
        let (service, wake) = service();
        let query = Ask::of("corp.test").with_opt().bytes();
        let (response, out) = of(&service, &query, PRIMARY, transport).await;
        assert_eq!(response, Response::Answered, "{transport:?}");
        assert_eq!(read_back(&out, None).rcode(), Rcode::NOERROR);
        for held in [KEY, ANOTHER] {
            let (query, asked) = signed(&Ask::of("corp.test").with_opt(), held);
            let (response, out) = of(&service, &query, PRIMARY, transport).await;
            assert_eq!(response, Response::Answered, "{held} {transport:?}");
            assert_eq!(read_back(&out, Some(&asked)).rcode(), Rcode::NOERROR);
        }
        assert_eq!(wake.pending(), 1);
        assert_eq!(wake.take().len(), 1);
    }
}

/// The key of the revision in force decides. A secondary that holds a copy names [`KEY`] in one
/// revision and [`ANOTHER`] in the next, with the same primary. After the reload, a NOTIFY of the
/// first key is refused and commits nothing, and one of the second commits. Break: the gate keeps
/// the key that it read first.
#[tokio::test]
async fn the_key_of_the_revision_in_force_decides() {
    let copy = |held: &str| {
        let zone = loaded("copy.test", 7, &[PRIMARY]);
        let notifiers = notifiers(&[PRIMARY], None).with_key(Some(name(held)));
        zone.with_overrides(Overrides::default().with_notifiers(Some(notifiers)))
    };
    let (service, wake) = service_of(settings_of(vec![copy(KEY)]));
    let notify = || Ask::of("copy.test").hint(8);
    let (query, asked) = signed(&notify(), KEY);
    let (_, out) = of(&service, &query, PRIMARY, Transport::Tcp).await;
    assert_eq!(read_back(&out, Some(&asked)).rcode(), Rcode::NOERROR);
    assert_eq!(wake.pending(), 1, "the first key wakes the refresh");
    assert_eq!(
        wake.take().len(),
        1,
        "the first key commits in the first revision"
    );
    let mut woken = wake;
    tokio::time::timeout(std::time::Duration::from_secs(5), woken.woken())
        .await
        .expect("the wake that waits")
        .unwrap();
    service.reload(Revision::new(2), settings_of(vec![copy(ANOTHER)]));
    let (query, asked) = signed(&notify(), KEY);
    let (_, out) = of(&service, &query, PRIMARY, Transport::Tcp).await;
    assert_eq!(read_back(&out, Some(&asked)).rcode(), Rcode::REFUSED);
    let (response, _) = of(&service, &signed(&notify(), KEY).0, PRIMARY, Transport::Udp).await;
    assert_eq!(response, Response::Drop);
    untouched(&woken);
    let (query, asked) = signed(&notify(), ANOTHER);
    let (_, out) = of(&service, &query, PRIMARY, Transport::Tcp).await;
    assert_eq!(read_back(&out, Some(&asked)).rcode(), Rcode::NOERROR);
    assert_eq!(woken.pending(), 1);
    let slots = woken.take();
    assert_eq!(slots.len(), 1);
    assert_eq!(slots[0].revision(), Revision::new(2));
}
