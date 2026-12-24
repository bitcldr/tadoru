use super::*;
use resolver::health::Heard;
use tadoru_core::upstream_report::{UpstreamReport, UpstreamState};
use tadoru_core::{Destination, Transport as Protocol, UnixMillis};

const ONE: &str = "192.0.2.1:53";
const TWO: &str = "192.0.2.2:53";
const THREE: &str = "192.0.2.3:53";

fn socket(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn udp(texts: &[&str]) -> Vec<Upstream> {
    texts
        .iter()
        .map(|text| Upstream::udp([socket(text)]))
        .collect()
}

/// The forwarder in force of the route that the metrics name `route`.
fn forwarder(service: &DnsService, route: &str) -> Arc<crate::forward::Forwarder> {
    let policy = service.inner.policy.load();
    let mut routes = policy
        .forwarder
        .iter()
        .chain(policy.by_suffix.iter().map(|(_, forwarder)| forwarder));
    Arc::clone(routes.find(|held| held.health.route() == route).unwrap())
}

/// Count `answers` answers of `took` for the upstream at `at` of `forwarder`.
fn answers(forwarder: &crate::forward::Forwarder, at: usize, answers: usize, took: Duration) {
    let peer = forwarder.upstreams[at].addresses()[0].peer();
    for _ in 0..answers {
        forwarder.health.record(at, 0, peer, "udp", took);
    }
}

fn report(service: &DnsService) -> UpstreamReport {
    service.upstream_report(tokio::time::Instant::now(), std::time::SystemTime::now())
}

/// The route, the address, the protocol and the answers of each row.
fn rows(service: &DnsService) -> Vec<(String, String, &'static str, u64)> {
    let rows = report(service).upstreams.into_iter();
    rows.map(|row| {
        let protocol = row.protocol.label();
        (row.route, row.upstream, protocol, row.counts.answered)
    })
    .collect()
}

fn row(route: &str, upstream: &str, answered: u64) -> (String, String, &'static str, u64) {
    (route.to_string(), upstream.to_string(), "udp", answered)
}

const MS: Duration = Duration::from_millis(15);

/// A service with `list` as the ordinary list, and a forward of each suffix to its address.
fn serving(list: &[&str], forwards: &[(&str, &str)]) -> DnsService {
    forwarding_suffixes(zoned(), forwards_to(forwards), udp(list))
}

fn forwards_to(forwards: &[(&str, &str)]) -> Vec<tadoru_core::Forward> {
    let forwards = forwards.iter();
    forwards
        .map(|(suffix, to)| forward_to(suffix, socket(to)))
        .collect()
}

/// The ordinary list comes first and then each forward, in the order of the settings. One address
/// in two routes gives two rows, and each counts the attempts of its own route. Breaks: put the
/// forwards first; leave the forwards out; read the counts of the first upstream for each row.
#[tokio::test]
async fn each_upstream_of_each_route_has_a_row_in_order() {
    let service = serving(&[TWO, ONE], &[("corp.example", ONE), ("b.example", THREE)]);
    answers(&forwarder(&service, "ordinary"), 0, 1, MS);
    answers(&forwarder(&service, "ordinary"), 1, 2, MS);
    answers(&forwarder(&service, "corp.example."), 0, 3, MS);
    assert_eq!(
        rows(&service),
        [
            row("ordinary", TWO, 1),
            row("ordinary", ONE, 2),
            row("corp.example.", ONE, 3),
            row("b.example.", THREE, 0),
        ]
    );
    assert_eq!(report(&service).window, Duration::from_secs(3600));

    let nothing = report(&super::service());
    assert_eq!((nothing.upstreams, nothing.walk), (Vec::new(), None));
}

/// Each count reaches its own field, and the times are those of the answers alone.
#[tokio::test]
async fn a_row_holds_the_counts_of_the_hour() {
    let service = serving(&[ONE], &[]);
    let held = forwarder(&service, "ordinary");
    answers(&held, 0, 2, MS);
    let peer = Destination::Address(socket(ONE));
    held.health
        .record_unanswered(0, 0, &peer, "udp", Duration::from_secs(2));
    let counts = report(&service).upstreams.remove(0).counts;
    assert_eq!((counts.asked(), counts.answered), (3, 2));
    assert_eq!((counts.failed, counts.dropped), (1, 0));
    assert_eq!(counts.times.total(), 2);
    assert_eq!(counts.times.percentile(95).unwrap().from_us, 13_300);
}

/// Each row has the times of its own upstream: 15 ms for the first and a second for the second.
/// Break: read the counts of the first upstream for each row.
#[tokio::test]
async fn each_row_has_its_own_times() {
    let service = serving(&[ONE, TWO], &[]);
    let held = forwarder(&service, "ordinary");
    answers(&held, 0, 1, MS);
    answers(&held, 1, 1, Duration::from_secs(1));
    let rows = report(&service).upstreams.into_iter();
    let bands: Vec<_> = rows
        .map(|row| row.counts.times.percentile(95).unwrap().from_us)
        .collect();
    assert_eq!(bands, [13_300, 1_000_000]);
}

/// The protocol of a row has the word of the label `protocol` of the metrics, so a row and a series
/// match.
#[test]
fn a_protocol_has_the_word_of_its_metric() {
    for protocol in resolver::UpstreamProtocol::ALL {
        let row = crate::upstream_report::transport(protocol);
        assert_eq!(row.label(), protocol.label());
    }
}

/// Each row has the state of its own upstream: in use, suspect after three silent attempts, and
/// resting after a probe of the server that got no answer. The server still asks it after the
/// others once the time of the rest is over, so it stays resting until a reply. Breaks: read the
/// state of the first upstream for each row; end the state with the time of the rest.
#[tokio::test(start_paused = true)]
async fn a_row_has_the_state_of_its_own_upstream() {
    let service = serving(&[ONE, TWO, THREE], &[]);
    let health = Arc::clone(&forwarder(&service, "ordinary").health);
    let now = tokio::time::Instant::now();
    for (at, text) in [(1, TWO), (2, THREE)] {
        let peer = Destination::Address(socket(text));
        for _ in 0..3 {
            health.heard(at, &peer, "udp", Heard::Silence(None), now);
        }
    }
    let probe = health.claim(2, now, Duration::from_secs(1)).unwrap();
    let peer = Destination::Address(socket(THREE));
    health.heard(2, &peer, "udp", Heard::Silence(Some(probe)), now);

    let states = || {
        let rows = report(&service).upstreams.into_iter();
        rows.map(|row| row.state).collect::<Vec<_>>()
    };
    use UpstreamState::{InUse, Resting, Suspect};
    assert_eq!(states(), [InUse, Suspect, Resting]);
    tokio::time::advance(Duration::from_secs(3600)).await;
    assert_eq!(states(), [InUse, Suspect, Resting]);
    let now = tokio::time::Instant::now();
    health.heard(2, &peer, "udp", Heard::Reply, now);
    assert_eq!(states(), [InUse, Suspect, InUse]);
}

/// `since` is the start of the server until an hour went by, and then 60 to 65 minutes ago, on the
/// wall clock that the caller gives. Breaks: leave out the time that went by; take an hour off
/// whatever the counts hold.
#[tokio::test(start_paused = true)]
async fn since_is_a_time_on_the_wall() {
    let service = serving(&[ONE], &[]);
    let since = |wall: u64| {
        let wall = std::time::UNIX_EPOCH + Duration::from_secs(wall);
        let report = service.upstream_report(tokio::time::Instant::now(), wall);
        report.upstreams[0].counts.since
    };
    let at = |seconds: i64| UnixMillis::new(seconds * 1000);
    assert_eq!(since(1_000_000), at(1_000_000));
    tokio::time::advance(Duration::from_secs(600)).await;
    assert_eq!(since(1_000_600), at(1_000_000));
    // 2 hours and 1 minute: the open slot began a minute ago, and the 12 before it an hour earlier.
    tokio::time::advance(Duration::from_secs(6660)).await;
    assert_eq!(since(1_007_260), at(1_003_600));
    // A clock that says a time before the start of its own count.
    assert_eq!(since(60), at(0));
}

/// A reload that changes the list, or the timeout, keeps the hour of each upstream that stays, with
/// an attempt that was out at the reload, and drops the averages. Breaks: start each hour anew at a
/// change; drop the hour at a new timeout; carry it by the place in the list.
#[tokio::test]
async fn a_reload_keeps_the_hour_of_an_upstream_that_stays() {
    let service = serving(&[ONE, TWO], &[("corp.example", ONE)]);
    let ordinary = forwarder(&service, "ordinary");
    let corp = forwarder(&service, "corp.example.");
    answers(&ordinary, 0, 1, MS);
    answers(&ordinary, 1, 2, MS);
    answers(&corp, 0, 4, MS);

    let mut settings = service.settings();
    settings.forwarding.upstreams = udp(&[THREE, TWO, ONE]);
    settings.forwards = tadoru_core::Forwards::of(vec![
        forward_to("b.example", socket(THREE)),
        tadoru_core::Forward::new(
            Name::from_text("corp.example").unwrap(),
            tadoru_core::Forwarder::Plain(socket(TWO)),
            vec![tadoru_core::Forwarder::Plain(socket(ONE))],
            tadoru_core::Dnssec::default(),
            true,
        ),
    ]);
    service.reload(Revision::new(2), settings);
    // Out at the reload, so they count in the health of the old list.
    answers(&ordinary, 1, 1, MS);
    answers(&corp, 0, 1, MS);
    let kept = [
        row("ordinary", THREE, 0),
        row("ordinary", TWO, 3),
        row("ordinary", ONE, 1),
        row("b.example.", THREE, 0),
        row("corp.example.", TWO, 0),
        row("corp.example.", ONE, 5),
    ];
    assert_eq!(rows(&service), kept);
    assert_eq!(forwarder(&service, "ordinary").health.smoothed(1), None);

    let mut settings = service.settings();
    settings.forwarding.resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_secs(7)),
        resolver::RetryPolicy::default(),
    );
    service.reload(Revision::new(3), settings);
    assert_eq!(rows(&service), kept, "a new timeout");
}

/// An address over another protocol, under another TLS name, or in another route, is another
/// upstream, and so is one that was out of the settings for a time. Breaks: carry the hour by the
/// address alone; carry it across routes.
#[tokio::test]
async fn a_reload_starts_another_upstream_anew() {
    let service = serving(&[ONE, TWO], &[("corp.example", THREE)]);
    answers(&forwarder(&service, "ordinary"), 0, 1, MS);
    answers(&forwarder(&service, "ordinary"), 1, 2, MS);
    answers(&forwarder(&service, "corp.example."), 0, 3, MS);

    let mut settings = service.settings();
    settings.forwarding.upstreams = vec![Upstream::tcp([socket(ONE)])];
    settings.forwarding.upstreams.extend(udp(&[THREE]));
    settings.forwards = forwards(&[("corp.example", TWO), ("b.example", THREE)]);
    service.reload(Revision::new(2), settings);
    let mut tcp = row("ordinary", ONE, 0);
    tcp.2 = Protocol::Tcp.label();
    assert_eq!(
        rows(&service),
        [
            tcp,
            row("ordinary", THREE, 0),
            row("corp.example.", TWO, 0),
            row("b.example.", THREE, 0),
        ]
    );

    let mut settings = service.settings();
    settings.forwarding.upstreams = udp(&[ONE, TWO]);
    service.reload(Revision::new(3), settings);
    assert_eq!(
        rows(&service)[..2],
        [row("ordinary", ONE, 0), row("ordinary", TWO, 0)]
    );

    let named = |name: &'static str| {
        let name = rustls::pki_types::ServerName::try_from(name).unwrap();
        vec![Upstream::tls(name, [socket(ONE)])]
    };
    for (revision, name, answered) in [
        (4, "a.example", 0),
        (5, "a.example", 1),
        (6, "b.example", 0),
    ] {
        let mut settings = service.settings();
        settings.forwarding.upstreams = named(name);
        service.reload(Revision::new(revision), settings);
        assert_eq!(rows(&service)[0].3, answered, "revision {revision}");
        if revision == 4 {
            answers(&forwarder(&service, "ordinary"), 0, 1, MS);
        }
    }
}

/// A server that recurses has no row, and `walk` counts the exchanges of its walk, all servers
/// together. A server that forwards has no `walk`, and so has one whose walk serves stub zones
/// alone. Its network needs debug assertions. Breaks: no `walk` in the report; a `walk` for every walk
/// that a server has.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_walk_from_the_root_counts_beside_the_rows() {
    use super::declared_network::{asking, policy, service};

    let (walking, _zone) = service(24, policy(&[])).await;
    let before = report(&walking);
    assert_eq!(before.upstreams, []);
    assert_eq!(before.walk.map(|walk| walk.asked()), Some(0));
    answer_as(&walking, &asking("www.example.test.", None), "192.168.1.5").await;
    let walk = report(&walking).walk.unwrap();
    // This root answers the shortened question for `test` with the servers of `example.test`, which
    // the walk cannot use, so the walk asks it again with the whole name.
    assert_eq!((walk.answered, walk.failed, walk.dropped), (2, 1, 0));
    assert_eq!(walk.times.total(), 2);

    assert_eq!(report(&serving(&[ONE], &[])).walk, None);
    let stubs = resolver::Iteration::new(
        resolver::UpstreamClient::new(),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    );
    let service = DnsService::new().built_with(Settings {
        walk: Some(WalkBase::Stubs(stubs)),
        ..settings()
    });
    assert_eq!(report(&service).walk, None);
}

fn forwards(entries: &[(&str, &str)]) -> tadoru_core::Forwards {
    tadoru_core::Forwards::of(forwards_to(entries))
}
