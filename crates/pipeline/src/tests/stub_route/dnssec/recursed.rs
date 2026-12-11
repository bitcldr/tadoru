//! The walk from the root under validation, and the names of a `[[forward]]`: a signed public
//! alias into such a name ends the walk, and the validating forward answers the target. The verdicts
//! of both halves join, so a Secure answer of each gives AD.
//!
//! The public tree is one signed root on `public`, authoritative for every name of its table, with
//! the DS sets of `corp.example` and `office.example`. Each of those is a validating forward to a
//! server of its own signed zone. `alias.example.com` is a signed alias of the root into
//! `www.corp.example`, and `a.office.example` a signed alias of `office.example` into
//! `alias.example.com`.

use super::*;

/// The servers of the fixture and the service in the recursive mode over them.
struct Recursed {
    public: Served,
    corp: Served,
    service: DnsService,
}

async fn recursed() -> Recursed {
    let root = Signed::around_now(".");
    let (public, corp, office) = (Served::at(70), Served::at(71), Served::at(72));
    public.put(root.key_set());
    public.put(root.sign(vec![record(".", RData::Ns(name("a.root-servers.net")))]));
    *public.glue.lock().unwrap() = vec![record("a.root-servers.net", RData::A(public.ip()))];
    public.put(root.sign(vec![record(
        "alias.example.com",
        RData::Cname(name("www.corp.example")),
    )]));
    delegated(&root, &public, "corp.example", &[&corp]);
    let office_zone = delegated(&root, &public, "office.example", &[&office]);
    office.put(office_zone.sign(vec![record(
        "a.office.example",
        RData::Cname(name("alias.example.com")),
    )]));
    let root_at = public.serve().await;
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(vec![std::net::IpAddr::V4(public.ip())])
    .with_route(std::net::IpAddr::V4(public.ip()), root_at)
    .with_minimiser(resolver::Minimiser::new(resolver::Mode::Off));
    let mut forwards = Vec::new();
    for (suffix, server) in [("corp.example", &corp), ("office.example", &office)] {
        forwards.push(tadoru_core::Forward::new(
            name(suffix),
            tadoru_core::Forwarder::Plain(server.serve().await),
            Vec::new(),
            tadoru_core::Dnssec::Validate,
            true,
        ));
    }
    let service = DnsService::new().built_with(Settings {
        walk: Some(WalkBase::Root(walk)),
        dnssec: Some(validating(root.anchor())),
        forwards: tadoru_core::Forwards::of(forwards),
        ..settings()
    });
    Recursed {
        public,
        corp,
        service,
    }
}

fn asking(text: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    name(text).write(&mut wire);
    query_with_dnssec_ok(&wire, RecordType::A)
}

/// Whether the ordinary part of the cache holds the alias at `owner`.
fn alias_cached(service: &DnsService, owner: &str) -> bool {
    let key = tadoru_core::CacheKey::new(name(owner), Class::IN, service.cache_generation());
    service
        .inner
        .cache
        .get(&key, RecordType::CNAME, Instant::now())
        .is_some()
}

/// A signed public alias into the name of a validating forward: the walk stops there, the forward
/// answers the target, and the verdict of the walk joins the verdict of the forward. Both are
/// Secure, so the answer has AD. The root hears no name at or below the suffix but the DS question
/// of the forward, which goes to the parent zone. Break: give every handed walk the verdict
/// Unchecked in `verdict_of`, and the answer loses AD.
#[tokio::test]
async fn with_validation_on_the_handed_alias_takes_the_forward_target() {
    let fixture = recursed().await;
    let answer = answer_from(&fixture.service, &asking("alias.example.com")).await;
    assert_eq!(answer.rcode(), Rcode::NOERROR, "{answer:?}");
    assert_eq!(
        data_of(&answer),
        [RData::Cname(name("www.corp.example")), RData::A(GOOD)]
    );
    assert!(answer.flags.authentic_data(), "both halves are Secure");
    assert_eq!(fixture.corp.heard("www.corp.example", RecordType::A), 1);
    assert_eq!(
        fixture.public.heard_under("corp.example"),
        fixture.public.heard("corp.example", RecordType::DS),
        "the DS question alone"
    );
}

/// A validating forward whose alias leads into the public tree starts a chase, whose later half
/// is the walk through `resolve_sharing`. That walk stops at the name of the other forward and
/// marks it, so the chase asks that forward, and nothing of the walk is cached. Break: leave the
/// mark out of the walk in `resolve_sharing`, and the cache keeps the alias of the walk.
#[tokio::test]
async fn a_later_half_marks_its_hand_off() {
    let fixture = recursed().await;
    let answer = answer_from(&fixture.service, &asking("a.office.example")).await;
    assert_eq!(answer.rcode(), Rcode::NOERROR, "{answer:?}");
    assert_eq!(
        data_of(&answer),
        [
            RData::Cname(name("alias.example.com")),
            RData::Cname(name("www.corp.example")),
            RData::A(GOOD),
        ]
    );
    assert!(answer.flags.authentic_data(), "every half is Secure");
    assert_eq!(fixture.public.heard("www.corp.example", RecordType::A), 0);
    assert!(!alias_cached(&fixture.service, "alias.example.com"));
}
