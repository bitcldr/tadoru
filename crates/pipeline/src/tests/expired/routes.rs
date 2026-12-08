//! The reads of a route past a cut of a copy: the kind of the route, its stub, its part of the
//! cache and the route of its chain of trust, at the clock of each read.

use super::*;
use crate::route::{ChainRoute, RouteKind};

/// The name past the cut of `copy.test`.
const PAST: &str = "www.lab.copy.test.";

/// The three forms of one test of a cut. Fresh has the cell [`LEFT`] seconds ahead. Expired is
/// the same service as fresh, with the cell moved 60 seconds into the past. Published is a service
/// of `with_stopped`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Fresh,
    Published,
    Expired,
}

impl Form {
    const ALL: [Self; 3] = [Self::Fresh, Self::Published, Self::Expired];

    /// Whether the read of this form goes past the cut, as a copy that serves reads.
    fn past(self) -> bool {
        self == Self::Fresh
    }
}

/// A service of [`zones`] with `copy.test` in `form`, and `lab.copy.test` taken by a
/// `[[forward]]`, or by a static stub where `stub` says so. Neither route is asked.
fn routed(form: Form, stub: bool) -> DnsService {
    let how = match form {
        Form::Published => Stop::Published,
        Form::Fresh | Form::Expired => Stop::Expired,
    };
    let (set, cells) = stopped_as(&zones(), &[expired("copy.test")], how);
    let at = match form {
        Form::Fresh => SystemTime::now() + Duration::from_secs(LEFT),
        Form::Published | Form::Expired => SystemTime::now() - Duration::from_secs(60),
    };
    for cell in &cells {
        cell.set(at);
    }
    let set = Arc::new(set);
    let lab = Name::from_text("lab.copy.test.").unwrap();
    let (forwards, stubs) = match stub {
        false => (
            vec![forward_to_router(
                "lab.copy.test",
                "192.0.2.99:53".parse().unwrap(),
            )],
            Vec::new(),
        ),
        true => {
            let servers =
                zone::StubServers::read(&lab, "lab.copy.test. 300 IN NS ns.example.com.\n")
                    .expect("a stub this test wrote");
            let stub = zone::StubZone::new(
                ZoneId::new("lab-copy-test").unwrap(),
                lab,
                true,
                zone::StubSource::Static(servers),
            )
            .expect("a stub zone");
            (Vec::new(), vec![stub])
        }
    };
    let stubs = zone::Stubs::new(stubs, &set).expect("a set of stubs");
    DnsService::new().built_with(Settings {
        zones: set,
        stubs: Arc::new(stubs),
        forwards: tadoru_core::Forwards::of(forwards),
        ..settings()
    })
}

/// Each read of the route of a name past the cut of a copy reads the cell at the
/// clock of the read. Fresh goes past the cut, to the `[[forward]]` or the stub there. Expired
/// answers as the published stop: the zone holds no cut, so the name is the zone's. Each read of
/// a copy marks its clock, and a read of the published stop marks none. Breaks, each planted alone
/// in its read: a `past_a_cut` that reads the published stop alone in `route_kind`, `stub_of`,
/// `part_of` or `chain_route` gives the expired form the route of the fresh one.
#[test]
fn the_route_past_a_cut_of_a_copy_reads_its_cell() {
    let past = Name::from_text(PAST).unwrap();
    for form in Form::ALL {
        // `route_kind`.
        let service = routed(form, false);
        let policy = service.inner.policy.load_full();
        let clock = Clock::new();
        let kind = policy.route_kind(&past, RecordType::A, false, &clock);
        let want = match form.past() {
            true => RouteKind::Forward(Name::from_text("lab.copy.test.").unwrap()),
            false => RouteKind::Zone,
        };
        assert_eq!(kind, want, "route_kind {form:?}");
        assert_eq!(
            clock.touched(),
            form != Form::Published,
            "route_kind {form:?}"
        );

        // `part_of`.
        let shared = tadoru_core::Partition::from(policy.cache_generation);
        let forward = match policy.elsewhere(&past) {
            Route::Forwarded(forwarder) => forwarder.partition(policy.cache_generation),
            route => panic!("the forward of lab.copy.test, not {route:?}"),
        };
        let clock = Clock::new();
        let part = policy.part_of(&past, RecordType::A, &clock);
        let want = match form.past() {
            true => &forward,
            false => &shared,
        };
        assert_eq!(&part, want, "part_of {form:?}");
        assert_ne!(forward, shared, "the forward has a part of its own");
        assert_eq!(clock.touched(), form != Form::Published, "part_of {form:?}");

        // `chain_route` of the DS question of the name.
        let question = Question {
            name: past.clone(),
            qtype: RecordType::DS,
            qclass: Class::IN,
        };
        let clock = Clock::new();
        let route = policy.chain_route(&question, &clock);
        match (form.past(), route) {
            (true, ChainRoute::Ask(forwarder)) => assert_eq!(
                forwarder.suffix,
                Some(Name::from_text("lab.copy.test.").unwrap()),
                "chain_route {form:?}"
            ),
            (false, ChainRoute::Local) => {}
            (_, route) => panic!("chain_route {form:?}: {route:?}"),
        }
        assert_eq!(
            clock.touched(),
            form != Form::Published,
            "chain_route {form:?}"
        );

        // `stub_of`, in the set with a stub at the cut.
        let service = routed(form, true);
        let policy = service.inner.policy.load_full();
        let clock = Clock::new();
        let stub = policy
            .stub_of(&past, RecordType::A, &clock)
            .map(|stub| stub.apex.to_string());
        let want = form.past().then(|| "lab.copy.test.".to_owned());
        assert_eq!(stub, want, "stub_of {form:?}");
        assert_eq!(clock.touched(), form != Form::Published, "stub_of {form:?}");
    }
}

/// The restore of the cache: an entry of a name past the cut of a copy is left out where
/// its place read the cell, fresh or expired, because the deadline moves with no publish. Under
/// the published stop, the entry goes to the shared part, as today. Break: keep each block in
/// `restore_cache` whatever its flight read, and the fresh and expired forms file the entry.
#[tokio::test]
async fn a_restore_leaves_out_a_name_whose_place_read_a_cell() {
    for form in Form::ALL {
        let service = routed(form, true);
        let generation = service.cache_generation();
        let set = RecordSet::new(vec![Record {
            name: Name::from_text(PAST).unwrap(),
            class: Class::IN,
            ttl: Ttl::new(300).unwrap(),
            rdata: RData::A([192, 0, 2, 70].into()),
        }])
        .unwrap();
        service.cache().insert(
            generation,
            set,
            tadoru_core::Kept::UNCHECKED,
            Instant::now(),
        );
        let bytes = service.cache_snapshot().expect("store_names is on");
        // A start of the same server: the same zones and routes, and an empty cache.
        let service = routed(form, true);
        let generation = service.cache_generation();
        let restored = service.restore_cache(bytes, || true).unwrap();
        let skipped = usize::from(form != Form::Published);
        assert_eq!(restored.copy_dropped, skipped, "{form:?}");
        assert_eq!(restored.restored.filed, 1 - skipped, "{form:?}");
        let read = service.cache().get(
            &tadoru_core::CacheKey::new(Name::from_text(PAST).unwrap(), Class::IN, generation),
            RecordType::A,
            Instant::now(),
        );
        assert_eq!(read.is_some(), form == Form::Published, "{form:?}");
    }
}
