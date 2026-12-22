//! The states in a browse, and the search over every cached name.

use super::*;
use tadoru_core::cached::{Found, HeldCounts, HeldState, Order, Page, Search, SearchText, Trouble};

fn at(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn page() -> Page {
    Page::new(100, None).unwrap()
}

/// Keep `types` at `text` in the part of the cache that a query of the name reads: an address for
/// a type that is said to be live, and a failure for one that failed.
fn keep(service: &DnsService, text: &str, types: &[(RecordType, HeldState)], now: Instant) {
    let policy = service.inner.policy.load();
    let clock = crate::stop::Clock::new();
    for (rtype, state) in types {
        let part = policy.part_of(&at(text), *rtype, &clock);
        put(
            service,
            text,
            part.clone().into_owned(),
            (*rtype, *state),
            now,
        );
    }
}

fn put(
    service: &DnsService,
    text: &str,
    part: tadoru_core::Partition<'static>,
    (rtype, state): (RecordType, HeldState),
    now: Instant,
) {
    let cache = &service.inner.cache;
    let ttl = Ttl::new(300).unwrap();
    match state {
        HeldState::Failed => {
            assert!(cache.fail(part, at(text), Class::IN, rtype, ttl, now));
        }
        HeldState::Live | HeldState::Stale => {
            let rdata = match rtype {
                RecordType::A => RData::A([192, 0, 2, 1].into()),
                RecordType::AAAA => RData::Aaaa("2001:db8::1".parse().unwrap()),
                other => panic!("no record of {other} here"),
            };
            let set = RecordSet::new(vec![Record::new(at(text), Class::IN, ttl, rdata)]).unwrap();
            assert!(cache.insert(part, set, tadoru_core::Kept::UNCHECKED, now));
        }
    }
}

const LIVE: HeldState = HeldState::Live;
const FAILED: HeldState = HeldState::Failed;

/// A service that keeps a value for an hour past its life.
fn keeping_stale(settings: Settings) -> DnsService {
    let service = DnsService::new().built_with(settings);
    let stale = cache::StaleLimits::new(Ttl::new(3_600).unwrap(), Ttl::new(30).unwrap()).unwrap();
    service
        .inner
        .cache
        .reload(TtlLimits::default(), stale, Cache::DEFAULT_BYTES);
    service
}

fn search(text: &str, state: Option<Trouble>) -> Search {
    Search::new(SearchText::new(text).unwrap(), state, 100, None).unwrap()
}

fn texts(found: &Found) -> Vec<String> {
    found
        .names
        .iter()
        .map(|held| held.name.to_string())
        .collect()
}

/// Each label below says what its own name holds, and not what the names under it hold. The totals
/// count the names with a type that failed over the whole cache, whatever name is browsed.
#[test]
fn a_label_says_what_its_own_name_holds() {
    let service = keeping_stale(settings());
    let now = Instant::now();
    keep(
        &service,
        "news.example",
        &[(RecordType::A, LIVE), (RecordType::AAAA, FAILED)],
        now,
    );
    keep(
        &service,
        "www.shop.example",
        &[(RecordType::A, FAILED)],
        now,
    );
    let survey = service.survey(&at("example"), &page(), now);
    let [news, shop] = survey.below.as_slice() else {
        panic!("{:?}", survey.below);
    };
    let states: Vec<_> = news
        .held
        .types
        .iter()
        .map(|held| (held.rtype, held.state))
        .collect();
    assert_eq!(states, [(RecordType::A, LIVE), (RecordType::AAAA, FAILED)]);
    assert!(
        shop.held.is_empty(),
        "nothing is kept at shop.example itself"
    );
    assert_eq!(survey.labels, 2);
    for browsed in [Name::root(), at("example"), at("elsewhere.test")] {
        let survey = service.survey(&browsed, &page(), now);
        let failed = HeldCounts {
            failed: 2,
            stale: 0,
        };
        assert_eq!(survey.totals.states, failed, "browsed {browsed}");
    }
}

/// The order of the most names reaches the browse, and the count of the labels counts those that
/// the page leaves out.
#[test]
fn a_browse_lists_the_labels_with_the_most_names_first() {
    let service = keeping_stale(settings());
    let now = Instant::now();
    for text in ["a.example", "one.b.example", "two.b.example"] {
        keep(&service, text, &[(RecordType::A, LIVE)], now);
    }
    let first = Page::new(1, None).unwrap().ordered(Order::MostNames);
    let survey = service.survey(&at("example"), &first, now);
    let [most] = survey.below.as_slice() else {
        panic!("{:?}", survey.below);
    };
    assert_eq!((most.label.to_string().as_str(), most.names), ("b", 2));
    assert_eq!(survey.labels, 2);
}

/// A search finds its text in every name, keeps to its state, and counts both states of the names
/// that the text finds, whatever state it keeps to.
#[test]
fn a_search_finds_a_text_and_keeps_to_a_state() {
    let service = keeping_stale(settings());
    let start = Instant::now();
    keep(
        &service,
        "old.news.example",
        &[(RecordType::A, LIVE)],
        start,
    );
    let now = start + Duration::from_secs(400);
    keep(&service, "news.example", &[(RecordType::A, FAILED)], now);
    keep(&service, "www.news.example", &[(RecordType::A, LIVE)], now);
    keep(&service, "other.example", &[(RecordType::A, FAILED)], now);

    let all = service.cached_names(&search("NEWS", None), now);
    assert_eq!(
        texts(&all),
        ["news.example.", "old.news.example.", "www.news.example."]
    );
    let both = HeldCounts {
        failed: 1,
        stale: 1,
    };
    assert_eq!((all.total, all.counts), (3, both));
    let failed = service.cached_names(&search("news", Some(Trouble::Failed)), now);
    assert_eq!(texts(&failed), ["news.example."]);
    assert_eq!((failed.total, failed.counts), (1, both));
    let stale = service.cached_names(&search("news", Some(Trouble::Stale)), now);
    assert_eq!(texts(&stale), ["old.news.example."]);
    let none = service.cached_names(&search("nothing", None), now);
    assert_eq!(none, Found::default());
}

/// Pages of a search join up in the canonical order, so each name comes once, and a page that
/// starts after a name that is gone goes on where that name was.
#[test]
fn pages_of_a_search_join_up() {
    let service = keeping_stale(settings());
    let now = Instant::now();
    for text in ["a.example", "b.example", "x.a.example", "c.test"] {
        keep(&service, text, &[(RecordType::A, LIVE)], now);
    }
    let paged = |after: Option<Name<'static>>| {
        let search = Search::new(SearchText::default(), None, 2, after).unwrap();
        service.cached_names(&search, now)
    };
    let first = paged(None);
    assert_eq!(texts(&first), ["a.example.", "x.a.example."]);
    assert_eq!(first.total, 4);
    let second = paged(first.more.clone());
    assert_eq!(texts(&second), ["b.example.", "c.test."]);
    assert!(second.more.is_none());
    let gone = paged(Some(at("aa.example")));
    assert_eq!(texts(&gone), ["b.example.", "c.test."]);
}

/// A name that only the tailored answers hold is found, as a browse counts it, with no type.
#[test]
fn a_search_finds_a_name_of_the_tailored_answers() {
    let service = keeping_stale(settings());
    super::browsing::tailor(&service, "tailored.example");
    let found = service.cached_names(&search("tailored", None), Instant::now());
    assert_eq!(texts(&found), ["tailored.example."]);
    assert!(found.names[0].held.is_empty());
}

/// With `store_names` off a search says nothing, not even a count, because a count says whether a
/// text is in a name. A browse still counts the states of the whole cache.
#[test]
fn with_names_off_a_search_says_nothing() {
    let service = keeping_stale(Settings {
        privacy: query_log::Privacy {
            store_names: false,
            ..query_log::Privacy::STORE_ALL
        },
        ..settings()
    });
    let now = Instant::now();
    keep(&service, "www.example.com", &[(RecordType::A, FAILED)], now);
    let hidden = Found {
        names_hidden: true,
        ..Found::default()
    };
    for (text, state) in [("example", None), ("", Some(Trouble::Failed))] {
        assert_eq!(service.cached_names(&search(text, state), now), hidden);
    }
    let survey = service.survey(&at("com"), &page(), now);
    assert_eq!((survey.below.len(), survey.labels), (0, 0));
    assert_eq!(survey.totals.states.failed, 1);
}

/// A service with a `[[forward]]` for `home.lan` and a stub zone at `corp.example`.
fn routed() -> DnsService {
    let zones = zone::Zones::default();
    let apex = at("corp.example");
    let servers = zone::StubServers::read(
        &apex,
        "corp.example. 300 IN NS dc1.corp.example.\ndc1.corp.example. 300 IN A 192.0.2.5\n",
    )
    .unwrap();
    let id = zone::ZoneId::new("corp").unwrap();
    let source = zone::StubSource::Static(servers);
    let stub = zone::StubZone::new(id, apex, true, source).unwrap();
    let router = std::net::SocketAddr::from(([192, 0, 2, 1], 53));
    keeping_stale(Settings {
        stubs: Arc::new(zone::Stubs::new(vec![stub], &zones).unwrap()),
        forwards: tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
            at("home.lan"),
            tadoru_core::Forwarder::Plain(router),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            false,
        )]),
        ..settings()
    })
}

/// The state of a name is that of the part of the cache its route reads. A failure of the ordinary
/// route at a name of a forward is never read, so it is no state of the name and counts nowhere.
#[test]
fn a_state_comes_from_the_part_that_a_query_reads() {
    let service = routed();
    let now = Instant::now();
    keep(&service, "printer.home.lan", &[(RecordType::A, LIVE)], now);
    let shared: tadoru_core::Partition = service.cache_generation().into();
    put(
        &service,
        "printer.home.lan",
        shared.clone(),
        (RecordType::AAAA, FAILED),
        now,
    );
    put(
        &service,
        "ghost.home.lan",
        shared,
        (RecordType::A, FAILED),
        now,
    );
    let found = service.cached_names(&search("home.lan", None), now);
    assert_eq!(texts(&found), ["printer.home.lan."]);
    let types: Vec<_> = found.names[0]
        .held
        .types
        .iter()
        .map(|held| held.rtype)
        .collect();
    assert_eq!(types, [RecordType::A]);
    assert_eq!(found.counts, HeldCounts::default());
    let survey = service.survey(&at("home.lan"), &page(), now);
    assert_eq!(survey.totals.states, HeldCounts::default());
    // The list of a browse counts each name that a part shown holds, whatever part a query of the
    // name reads, so it lists the ghost with nothing held. The search leaves it out.
    let listed: Vec<_> = survey
        .below
        .iter()
        .map(|below| (below.label.to_string(), below.held.is_empty()))
        .collect();
    assert_eq!(
        listed,
        [("ghost".to_owned(), true), ("printer".to_owned(), false)]
    );
}

/// At the apex of a stub, DS comes from the part of the route above and every other type from the
/// part of the stub, and the list joins them in one name, as the browse of the name does.
#[test]
fn the_types_of_an_apex_of_a_stub_join() {
    let service = routed();
    let now = Instant::now();
    keep(
        &service,
        "corp.example",
        &[(RecordType::A, LIVE), (RecordType::DS, FAILED)],
        now,
    );
    let policy = service.inner.policy.load();
    let clock = crate::stop::Clock::new();
    let own = policy.part_of(&at("corp.example"), RecordType::A, &clock);
    let above = policy.part_of(&at("corp.example"), RecordType::DS, &clock);
    assert_ne!(own, above, "the two types are kept in two parts");
    let found = service.cached_names(&search("corp.example", None), now);
    assert_eq!(texts(&found), ["corp.example."]);
    let listed: Vec<_> = found.names[0]
        .held
        .types
        .iter()
        .map(|held| (held.rtype, held.state))
        .collect();
    assert_eq!(listed, [(RecordType::A, LIVE), (RecordType::DS, FAILED)]);
    let browsed = service.survey(&at("corp.example"), &page(), now);
    let types: Vec<_> = browsed.entries.iter().map(|entry| entry.rtype).collect();
    assert_eq!(types, [RecordType::A, RecordType::DS]);
}

/// How long a browse of the root and a search take over 200,000 names, for the benchmark record: the
/// searches that find every name, one name and no name, and the next page of the broad one. Ignored,
/// because it fills about 200 mebibytes:
/// `cargo test --release -p pipeline --lib -- --ignored --nocapture measure_a_search`.
#[test]
#[ignore]
fn measure_a_search() {
    const NAMES: usize = 200_000;
    let service = keeping_stale(settings());
    let limits = service.inner.cache.stale_limits();
    service
        .inner
        .cache
        .reload(TtlLimits::default(), limits, 512 * 1024 * 1024);
    let now = Instant::now();
    for n in 0..NAMES {
        let text = format!("host-{n}.site-{}.example", n % 5_000);
        // Twice, because the first miss of a name only earns it a place.
        for _ in 0..2 {
            let shared: tadoru_core::Partition = service.cache_generation().into();
            let set = RecordSet::new(vec![Record::new(
                at(&text),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::A([192, 0, 2, 1].into()),
            )])
            .unwrap();
            service
                .inner
                .cache
                .insert(shared, set, tadoru_core::Kept::UNCHECKED, now);
        }
    }
    let timed = |what: &str, work: &dyn Fn() -> usize| {
        let started = Instant::now();
        let count = work();
        println!("MEASURE {what}: {:?} ({count})", started.elapsed());
    };
    timed("browse of the root", &|| {
        service
            .survey(&Name::root(), &page(), now)
            .totals
            .answers
            .names
    });
    let of = |text: &str, after: Option<&str>| {
        let text = SearchText::new(text).unwrap();
        Search::new(text, None, 100, after.map(at)).unwrap()
    };
    for (what, search) in [
        ("search of every name", of("", None)),
        (
            "next page of every name",
            of("", Some("host-9.site-9.example")),
        ),
        ("search of one name", of("host-199999.", None)),
        ("search of no name", of("nothing", None)),
    ] {
        timed(what, &|| service.cached_names(&search, now).total);
    }
}
