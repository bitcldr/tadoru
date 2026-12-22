use super::*;
use tadoru_core::cached::{Held, HeldState, HeldType, Kind};

fn at(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn store(cache: &Cache, text: &str, now: Instant) {
    let set = RecordSet::new(vec![Record::new(
        at(text),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A([192, 0, 2, 1].into()),
    )])
    .unwrap();
    assert!(cache.insert(Generation::INITIAL, set, Kept::UNCHECKED, now));
}

/// What the walk says of each name of the shared part, by its text.
fn walked(cache: &Cache, now: Instant) -> std::collections::BTreeMap<String, Held> {
    let shown = Shown::new(&[Generation::INITIAL.into()]);
    let mut names = std::collections::BTreeMap::new();
    cache.each_held(&shown, now, &mut |name, route, held| {
        assert_eq!(*route, PartRoute::Shared);
        assert!(
            names.insert(name.to_string(), held).is_none(),
            "{name} came twice"
        );
    });
    names
}

/// The types and the states that a browse of the one name shows.
fn browsed(cache: &Cache, text: &str, now: Instant) -> Held {
    let survey = cache.survey(&at(text), Generation::INITIAL, now, None);
    Held {
        types: survey
            .entries
            .iter()
            .map(|entry| HeldType {
                rtype: entry.rtype,
                state: match (&entry.kind, entry.stale) {
                    (Kind::Failed, _) => HeldState::Failed,
                    (_, true) => HeldState::Stale,
                    (_, false) => HeldState::Live,
                },
            })
            .collect(),
        does_not_exist: survey.does_not_exist.map(|denied| match denied.stale {
            true => HeldState::Stale,
            false => HeldState::Live,
        }),
    }
}

fn fail(cache: &Cache, text: &str, rtype: RecordType, ttl: u32, now: Instant) {
    assert!(cache.fail(
        Generation::INITIAL,
        at(text),
        Class::IN,
        rtype,
        Ttl::new(ttl).unwrap(),
        now
    ));
}

/// The walk says of each name what a browse of that name shows, at every moment of its life: live,
/// stale, and past the stale window, where the name is in neither. A failure beside a stale value
/// of its type is not said, because a client gets the stale value.
#[test]
fn the_walk_agrees_with_a_browse_of_each_name() {
    let cache = Cache::with_shards(
        1,
        TtlLimits::default(),
        StaleLimits::new(Ttl::new(3600).unwrap(), Ttl::new(30).unwrap()).unwrap(),
        Cache::DEFAULT_BYTES,
    );
    let start = Instant::now();
    let wire = |text: &str| at(text).wire().to_vec();
    store(&cache, "example.com", start);
    assert!(deny_type(&cache, EXAMPLE, RecordType::MX, 100, start));
    fail(&cache, "example.com", RecordType::AAAA, 60, start);
    store(&cache, "www.example.com", start);
    assert!(deny_name(&cache, &wire("gone.example.com"), 300, start));
    fail(&cache, "broken.example.com", RecordType::A, 60, start);
    let names = [
        "example.com",
        "www.example.com",
        "gone.example.com",
        "broken.example.com",
    ];
    let window = cache.stale_limits().span().as_secs();
    let mut states = std::collections::BTreeSet::new();
    for after in [
        0,
        59,
        61,
        101,
        299,
        301,
        window + 99,
        window + 101,
        window + 301,
    ] {
        let now = start + Duration::from_secs(after);
        if after == 301 {
            // The set of A is past its life here, so this failure stands beside a stale value.
            fail(&cache, "www.example.com", RecordType::A, 60, now);
        }
        let walked = walked(&cache, now);
        for text in names {
            let one = browsed(&cache, text, now);
            let listed = walked.get(&format!("{text}."));
            assert_eq!(listed.is_none(), one.is_empty(), "{text} after {after} s");
            if let Some(listed) = listed {
                assert_eq!(*listed, one, "{text} after {after} s");
            }
            states.extend(one.types.iter().map(|held| format!("{:?}", held.state)));
        }
    }
    assert_eq!(states.len(), 3, "the test reaches every state: {states:?}");
}

/// A name of an older generation is of no part shown, so the walk leaves it out.
#[test]
fn the_walk_leaves_out_another_generation() {
    let cache = cache();
    let now = Instant::now();
    store(&cache, "example.com", now);
    let shown = Shown::new(&[Generation::new(1).into()]);
    cache.each_held(&shown, now, &mut |name, _, _| {
        panic!("{name} is of another generation")
    });
}

/// The walk makes no name look used, so a list does not keep a name in the cache.
#[test]
fn the_walk_touches_nothing() {
    let cache = cache();
    let now = Instant::now();
    store(&cache, "example.com", now);
    let used = || {
        reading(&cache.shards[0])
            .entry(&key(EXAMPLE))
            .map(NameEntry::last_used)
    };
    let before = used();
    assert!(before.is_some());
    walked(&cache, now + Duration::from_secs(100));
    assert_eq!(used(), before);
}
