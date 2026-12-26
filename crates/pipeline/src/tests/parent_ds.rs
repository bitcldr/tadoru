//! What a real signed parent proves about a child, by each reply that it can give and on each
//! route. The root and `example` are signed, and `c.example` is the child, whose NSEC3 hash is one
//! of RFC 5155 appendix A.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;

use dns_proto::{Algorithm, DigestType, Ds, Nsec, Nsec3, Nsec3Hash, Serial, Soa, Ttl, TypeBitmap};
use resolver::testing::Signed;
use tadoru_core::{Fault, Unsigned, Validation};

use super::*;

/// A DS question of a client at the apex of a signed zone here. Its zones come from `signed_zone`,
/// which needs debug assertions.
#[cfg(debug_assertions)]
mod at_apex;

/// The looks at a parent that the tasks of the signed zones ask for.
#[cfg(debug_assertions)]
mod looks;

type Key = (String, RecordType);
type Asked = Arc<Mutex<Vec<Key>>>;

/// What a server says to one question. A question with no entry gets NODATA with no proof.
#[derive(Clone, Default)]
struct Says {
    rcode: Option<Rcode>,
    answers: Vec<Record<'static>>,
    authorities: Vec<Record<'static>>,
    /// The addresses, which make a reply with no answer a referral with AA clear.
    glue: Vec<Record<'static>>,
    /// How long the server waits before it says so.
    wait: Duration,
}

impl Says {
    fn answer(answers: Vec<Record<'static>>) -> Self {
        Self {
            answers,
            ..Self::default()
        }
    }

    fn denial(authorities: Vec<Record<'static>>) -> Self {
        Self {
            authorities,
            ..Self::default()
        }
    }

    fn with(self, rcode: Rcode) -> Self {
        Self {
            rcode: Some(rcode),
            ..self
        }
    }
}

/// The zones, and what their servers say.
struct World {
    root: Signed,
    example: Signed,
    child: Signed,
    table: HashMap<Key, Says>,
}

const CHILD: &str = "c.example.";

/// The address of each server that a walk reads. A test routes it to loopback.
const SERVER: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 53);

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
    lasting(owner, 300, rdata)
}

fn lasting(owner: &str, ttl: u32, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), Class::IN, Ttl::new(ttl).unwrap(), rdata)
}

fn soa(owner: &str) -> Record<'static> {
    let soa = Soa {
        mname: name("ns.example"),
        rname: name("admin.example"),
        serial: Serial::new(1),
        refresh: 1,
        retry: 1,
        expire: 1,
        minimum: 300,
    };
    record(owner, RData::Soa(soa))
}

fn nsec(owner: &str, next: &str, ttl: u32, types: &[RecordType]) -> Record<'static> {
    let data = Nsec {
        next_domain_name: name(next),
        type_bit_maps: TypeBitmap::from_types(types),
    };
    lasting(owner, ttl, RData::Nsec(data))
}

fn nsec3(flags: u8, iterations: u16, owner: &str, next: &str) -> Record<'static> {
    let next = Nsec3::hash_from_base32hex(next.as_bytes()).unwrap();
    let salt = vec![0xAA, 0xBB, 0xCC, 0xDD];
    let types = TypeBitmap::from_types(&[RecordType::NS, RecordType::SOA]);
    let data = Nsec3::new(Nsec3Hash::SHA1, flags, iterations, salt, next, types).unwrap();
    record(&format!("{owner}.example"), RData::Nsec3(data))
}

/// The records that deny a DS set at the child by an NSEC3 span: the match of `example`, and the
/// span over the hash of the child with `flags`.
fn span(world: &World, flags: u8, iterations: u16) -> Vec<Record<'static>> {
    let sign = |record| world.example.sign(vec![record]);
    let mut out = sign(soa("example"));
    out.extend(sign(nsec3(
        flags,
        iterations,
        "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
        "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
    )));
    out.extend(sign(nsec3(
        flags,
        iterations,
        "35mthgpgcu1qg68fab165klnsnk3dpvl",
        "b4um86eghhds6nea196smvmlo4ors995",
    )));
    out
}

/// A DS record of the child that no server supports, by its algorithm.
fn old_ds() -> Record<'static> {
    let ds = Ds::new(1, Algorithm::new(1), DigestType::SHA256, vec![1; 32]);
    record(CHILD, RData::Ds(ds))
}

const CUT: &[RecordType] = &[RecordType::NS, RecordType::RRSIG, RecordType::NSEC];

impl World {
    /// A root and `example` that are signed, and a DS set of the child that `example` signs.
    fn new() -> Self {
        let [root, example, child] = [".", "example", "c.example"].map(Signed::around_now);
        let mut table = HashMap::new();
        let mut put = |owner: &str, rtype, answers| {
            table.insert((String::from(owner), rtype), Says::answer(answers));
        };
        put(".", RecordType::DNSKEY, root.key_set());
        put(".", RecordType::SOA, root.sign(vec![soa(".")]));
        put("example.", RecordType::DS, root.sign(vec![example.ds()]));
        put("example.", RecordType::DNSKEY, example.key_set());
        put(
            "example.",
            RecordType::SOA,
            example.sign(vec![soa("example")]),
        );
        put(CHILD, RecordType::DS, example.sign(vec![child.ds()]));
        put(CHILD, RecordType::DNSKEY, child.key_set());
        // What a walk from the root reads: the servers of the root, and the cut of `example`.
        let ns = |owner: &str| record(owner, RData::Ns(name("ns.example")));
        let glue = vec![record("ns.example", RData::A(SERVER))];
        let primed = Says {
            answers: root.sign(vec![ns(".")]),
            glue: glue.clone(),
            ..Says::default()
        };
        table.insert((String::from("."), RecordType::NS), primed);
        for rtype in [RecordType::NS, RecordType::A] {
            let cut = Says {
                authorities: vec![ns("example")],
                glue: glue.clone(),
                ..Says::default()
            };
            table.insert((String::from("example."), rtype), cut);
        }
        Self {
            root,
            example,
            child,
            table,
        }
    }

    /// The same, where the DS question of the child gets `says`.
    fn saying(says: impl FnOnce(&Self) -> Says) -> Self {
        let mut world = Self::new();
        let says = says(&world);
        world
            .table
            .insert((String::from(CHILD), RecordType::DS), says);
        world
    }

    /// The same, where the root denies the DS set of `example` for `ttl` seconds.
    fn unsigned_example(mut self, ttl: u32) -> Self {
        let mut denial = self.root.sign(vec![soa(".")]);
        denial.extend(self.root.sign(vec![nsec("example", "f", ttl, CUT)]));
        self.put("example.", RecordType::DS, Says::denial(denial));
        self
    }

    fn put(&mut self, owner: &str, rtype: RecordType, says: Says) {
        self.table.insert((String::from(owner), rtype), says);
    }

    /// A server on loopback that says what the table has, with AA set, and what it was asked.
    async fn serve(&self) -> (SocketAddr, Asked) {
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let local = socket.local_addr().unwrap();
        let asked = Asked::default();
        let (table, log) = (self.table.clone(), Arc::clone(&asked));
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let Ok(query) = Message::parse(&buffer[..len]) else {
                    continue;
                };
                let question = &query.questions[0];
                let key = (question.name.to_string().to_lowercase(), question.qtype);
                let says = table.get(&key).cloned().unwrap_or_default();
                log.lock().unwrap().push(key);
                tokio::time::sleep(says.wait).await;
                let mut reply = Message::response_to(&query, 4096).into_owned();
                reply.flags = reply
                    .flags
                    .with_authoritative(says.glue.is_empty() || !says.answers.is_empty());
                reply.set_rcode(says.rcode.unwrap_or(Rcode::NOERROR));
                (reply.answers, reply.authorities) = (says.answers, says.authorities);
                // A server gives the records of DNSSEC only where the query has DO.
                if !query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok) {
                    let plain = |record: &Record<'_>| record.record_type() != RecordType::RRSIG;
                    reply.answers.retain(plain);
                    reply.authorities.retain(plain);
                }
                reply.additionals.extend(says.glue);
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            }
        });
        (local, asked)
    }

    /// The settings that forward every name to `server` and validate.
    fn settings(&self, server: SocketAddr) -> Settings {
        Settings {
            forwarding: crate::Forwarding::to(vec![resolver::Upstream::udp([server])]),
            dnssec: Some(validating(self.root.anchor())),
            ..settings()
        }
    }

    async fn service(&self) -> (DnsService, Asked) {
        let (server, asked) = self.serve().await;
        (DnsService::new().built_with(self.settings(server)), asked)
    }

    async fn judged(&self) -> Result<ParentDs, ParentUnknown> {
        ask(&self.service().await.0).await
    }
}

async fn ask(service: &DnsService) -> Result<ParentDs, ParentUnknown> {
    ask_within(service, 5_000).await
}

async fn ask_within(service: &DnsService, millis: u64) -> Result<ParentDs, ParentUnknown> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(millis);
    service.parent_ds(&name(CHILD), deadline).await
}

/// The DS set that `world` has for the child.
fn is_the_ds(world: &World, parent: &ParentDs) -> bool {
    let ds = RecordSet::new(vec![world.child.ds()]).unwrap();
    matches!(&parent.answer, ParentAnswer::Ds(set) if set.rdata() == ds.rdata())
}

fn unsigned(parent: Result<ParentDs, ParentUnknown>) -> NoDs {
    match parent.unwrap().answer {
        ParentAnswer::NoDs(why) => why,
        ParentAnswer::Ds(set) => panic!("{set:?}"),
    }
}

/// Each reply that proves something. Breaks: the support check left out, and a DS set of an
/// unsigned zone taken.
#[tokio::test]
async fn a_signed_parent_proves_a_ds_set_or_its_absence() {
    let world = World::new();
    let before = Instant::now();
    let parent = world.judged().await.unwrap();
    assert!(is_the_ds(&world, &parent));
    assert_eq!(parent.zone, name("example"));
    let lasts = parent.until - before;
    assert!((3_590..=3_600).contains(&lasts.as_secs()), "{lasts:?}");

    let denied = |says: fn(&World) -> Says| World::saying(says);
    let cut = |world: &World| {
        let mut denial = world.example.sign(vec![soa("example")]);
        let nsec = nsec(CHILD, "d.example", 300, CUT);
        denial.extend(world.example.sign(vec![nsec]));
        Says::denial(denial)
    };
    let no_name = |world: &World| {
        let mut denial = world.example.sign(vec![soa("example")]);
        let nsec = nsec(
            "example",
            "d.example",
            300,
            &[RecordType::SOA, RecordType::NS],
        );
        denial.extend(world.example.sign(vec![nsec]));
        Says::denial(denial).with(Rcode::NXDOMAIN)
    };
    let opt_out = |world: &World| Says::denial(span(world, 1, 12));
    for world in [denied(cut), denied(no_name), denied(opt_out)] {
        assert_eq!(unsigned(world.judged().await), NoDs::Denied);
    }

    let none = World::saying(|world| Says::answer(world.example.sign(vec![old_ds()])));
    assert_eq!(unsigned(none.judged().await), NoDs::Unsupported);
    let mixed = World::saying(|world| {
        let mut ds = world.child.ds();
        ds.ttl = old_ds().ttl;
        Says::answer(world.example.sign(vec![old_ds(), ds]))
    });
    assert!(matches!(
        mixed.judged().await.unwrap().answer,
        ParentAnswer::Ds(_)
    ));

    let bare = World::new().unsigned_example(300);
    let parent = bare.judged().await;
    assert_eq!(parent.as_ref().unwrap().zone, name("example"));
    assert_eq!(unsigned(parent), NoDs::Unsigned(Unsigned::Proved));
    let mut old = World::new();
    let ds = Record::new(name("example"), Class::IN, old_ds().ttl, old_ds().rdata);
    let ds = old.root.sign(vec![ds]);
    old.put("example.", RecordType::DS, Says::answer(ds));
    assert_eq!(
        unsigned(old.judged().await),
        NoDs::Unsigned(Unsigned::Algorithm)
    );
}

/// A reply, and the reason that it gives, or `None` for any Bogus state.
type Doubt = (&'static str, fn(&World) -> Says, Option<ParentUnknown>);

/// Each reply that proves nothing. Breaks: a failed state read as no DS set, a set that the child
/// signed taken, a set beside NXDOMAIN taken, and too many iterations read as unsigned.
#[tokio::test]
async fn a_doubt_is_never_an_unsigned_child() {
    let bogus = |fault| ParentUnknown::State(Validation::Bogus(fault));
    let rows: Vec<Doubt> = vec![
        (
            "the child signs the set too",
            |world| {
                let ds = world.child.ds();
                let mut both = world.child.sign(vec![ds.clone()]);
                both.extend(world.example.sign(vec![ds]).split_off(1));
                Says::answer(both)
            },
            Some(ParentUnknown::Signer),
        ),
        (
            "the child alone signs the set",
            |world| Says::answer(world.child.sign(vec![world.child.ds()])),
            None,
        ),
        (
            "the child signs the denial",
            |world| {
                let mut denial = world.child.sign(vec![soa(CHILD)]);
                let nsec = nsec(CHILD, "a.c.example", 300, CUT);
                denial.extend(world.child.sign(vec![nsec]));
                Says::denial(denial)
            },
            None,
        ),
        (
            "an alias",
            |world| {
                let alias = record(CHILD, RData::Cname(name("d.example")));
                Says::answer(world.example.sign(vec![alias]))
            },
            Some(ParentUnknown::Shape),
        ),
        (
            "another owner",
            |world| {
                let ds = Record::new(name("d.example"), Class::IN, old_ds().ttl, old_ds().rdata);
                Says::answer(world.example.sign(vec![ds]))
            },
            Some(ParentUnknown::Shape),
        ),
        (
            "no signature, and an algorithm that is not supported",
            |_| Says::answer(vec![old_ds()]),
            Some(bogus(Fault::RrsigsMissing)),
        ),
        (
            "no proof",
            |world| Says::denial(world.example.sign(vec![soa("example")])),
            None,
        ),
        (
            "a span with no opt-out",
            |world| Says::denial(span(world, 0, 12)),
            None,
        ),
        (
            "a denial that says a DS set is there",
            |world| {
                let mut denial = world.example.sign(vec![soa("example")]);
                let types = [RecordType::NS, RecordType::DS];
                let nsec = nsec(CHILD, "d.example", 300, &types);
                denial.extend(world.example.sign(vec![nsec]));
                Says::denial(denial)
            },
            None,
        ),
        (
            "a set under NXDOMAIN",
            |world| Says::answer(world.example.sign(vec![world.child.ds()])).with(Rcode::NXDOMAIN),
            Some(ParentUnknown::Shape),
        ),
        (
            "a set beside a denial",
            |world| Says {
                answers: world.example.sign(vec![world.child.ds()]),
                authorities: world.example.sign(vec![soa("example")]),
                ..Says::default()
            },
            Some(ParentUnknown::Shape),
        ),
        (
            "too many iterations",
            |world| Says::denial(span(world, 1, 151)),
            Some(ParentUnknown::State(Validation::Insecure(
                Unsigned::Iterations,
            ))),
        ),
        (
            "SERVFAIL",
            |_| Says::default().with(Rcode::SERVFAIL),
            Some(ParentUnknown::NoReply),
        ),
        (
            "REFUSED",
            |_| Says::default().with(Rcode::REFUSED),
            Some(ParentUnknown::NoReply),
        ),
    ];
    for (what, says, wanted) in rows {
        let why = World::saying(says).judged().await.expect_err(what);
        if let Some(wanted) = wanted {
            assert_eq!(why, wanted, "{what}");
        } else {
            let failed = matches!(why, ParentUnknown::State(Validation::Bogus(_)));
            assert!(failed, "{what}: {why:?}");
        }
        assert!(!why.to_string().is_empty());
    }
}

/// A parent that says nothing ends at the deadline of the caller, and gives no answer. Break: no
/// reply read as no DS set.
#[tokio::test]
async fn a_silent_parent_is_unknown_at_the_deadline() {
    let silent = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let world = World::new();
    let service = DnsService::new().built_with(world.settings(silent.local_addr().unwrap()));
    let before = Instant::now();
    assert_eq!(
        ask_within(&service, 300).await.unwrap_err(),
        ParentUnknown::Late
    );
    assert!(before.elapsed() < Duration::from_secs(3));
}

/// A negative trust anchor over the parent changes no answer. Break: the validator of the queries,
/// with its list.
#[tokio::test]
async fn a_negative_trust_anchor_plays_no_part() {
    let stripped = World::saying(|_| Says::denial(vec![soa("example")]));
    for (world, proves) in [(World::new(), true), (stripped, false)] {
        let (server, _) = world.serve().await;
        let settings = world.settings(server);
        let entry = tadoru_core::NegativeAnchor::new(
            name("example"),
            std::time::SystemTime::now() + Duration::from_secs(3_600),
            None,
            true,
        );
        let entries = tadoru_core::NegativeAnchors::new(vec![entry]);
        let validator = settings.dnssec.as_ref().unwrap();
        validator.negative.store(Arc::new(entries));
        let parent = ask(&DnsService::new().built_with(settings)).await;
        match (parent, proves) {
            (Ok(parent), true) => assert!(is_the_ds(&world, &parent)),
            (Err(ParentUnknown::State(Validation::Bogus(_))), false) => {}
            (other, _) => panic!("{other:?}"),
        }
    }
}

/// With validation off and with no place for background work, nothing is asked. Break: validation
/// off read as no DS set.
#[tokio::test]
async fn nothing_is_asked_with_no_validation_or_no_place() {
    let world = World::new();
    let (server, asked) = world.serve().await;
    let off = Settings {
        dnssec: None,
        ..world.settings(server)
    };
    let full = Settings {
        max_resolutions: 1,
        ..world.settings(server)
    };
    for (settings, why) in [
        (off, ParentUnknown::ValidationOff),
        (full, ParentUnknown::NoPlace),
    ] {
        let service = DnsService::new().built_with(settings);
        assert_eq!(ask(&service).await.unwrap_err(), why);
    }
    assert!(asked.lock().unwrap().is_empty());
}

/// An unsigned parent whose proof the chain store holds gives the end of that proof, however late
/// the question comes. Break: the deadline of the caller as the end.
#[tokio::test]
async fn an_inherited_answer_ends_with_the_proof_in_the_store() {
    let world = World::new().unsigned_example(60);
    let (service, asked) = world.service().await;
    let before = Instant::now();
    let first = ask(&service).await.unwrap();
    assert!(first.until <= before + Duration::from_secs(61));
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    asked.lock().unwrap().clear();
    let second = ask(&service).await.unwrap();
    assert_eq!(
        second.answer,
        ParentAnswer::NoDs(NoDs::Unsigned(Unsigned::Proved))
    );
    assert_eq!(second.until, first.until);
    let asked = asked.lock().unwrap();
    assert!(!asked.contains(&(String::from("example."), RecordType::DS)));
}

/// The two results that each route gives: the DS set, and a failure that stays unknown.
async fn on_each_route(settings: impl AsyncFn(&World) -> Settings) {
    let world = World::new();
    let parent = ask(&DnsService::new().built_with(settings(&world).await)).await;
    let parent = parent.unwrap();
    assert!(is_the_ds(&world, &parent), "{parent:?}");
    let stripped = World::saying(|_| Says::denial(vec![soa("example")]));
    let parent = ask(&DnsService::new().built_with(settings(&stripped).await)).await;
    let why = parent.unwrap_err();
    assert!(
        matches!(why, ParentUnknown::State(Validation::Bogus(_))),
        "{why:?}"
    );
}

fn forward(suffix: &str, server: SocketAddr, validates: bool) -> tadoru_core::Forwards {
    let dnssec = match validates {
        true => tadoru_core::Dnssec::Validate,
        false => tadoru_core::Dnssec::Insecure { note: None },
    };
    let server = tadoru_core::Forwarder::Plain(server);
    let forward = tadoru_core::Forward::new(name(suffix), server, Vec::new(), dnssec, true);
    tadoru_core::Forwards::of(vec![forward])
}

/// A forward of the parent, one that validates and one that does not, which the ordinary validator
/// judges.
#[tokio::test]
async fn a_forward_of_the_parent_is_judged_here() {
    for validates in [true, false] {
        on_each_route(async |world| {
            let (server, _) = world.serve().await;
            Settings {
                forwards: forward("example", server, validates),
                ..world.settings(server)
            }
        })
        .await;
    }
}

/// The DS question at the suffix of a forward goes to the route above, because the parent holds the
/// data. Break: the route of the name itself.
#[tokio::test]
async fn a_forward_of_the_child_is_not_asked() {
    let world = World::new();
    let (server, _) = world.serve().await;
    let (below, asked) = World::saying(|_| Says::default()).serve().await;
    let settings = Settings {
        forwards: forward(CHILD, below, true),
        ..world.settings(server)
    };
    let parent = ask(&DnsService::new().built_with(settings)).await.unwrap();
    assert!(is_the_ds(&world, &parent));
    assert!(asked.lock().unwrap().is_empty());
}

#[cfg(debug_assertions)]
fn walk(server: SocketAddr) -> resolver::Iteration {
    let client = resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300));
    resolver::Iteration::new(client, Arc::default(), resolver::Limits::default())
        .with_route(SERVER.into(), server)
}

/// The walk from the root.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_walk_from_the_root_is_judged_here() {
    on_each_route(async |world| {
        let (server, _) = world.serve().await;
        let walk = walk(server).with_hints(vec![SERVER.into()]);
        Settings {
            walk: Some(crate::WalkBase::Root(walk)),
            forwarding: crate::Forwarding::to(Vec::new()),
            ..world.settings(server)
        }
    })
    .await;
}

/// The settings of `world` with a stub of `example` from `source`.
#[cfg(debug_assertions)]
fn with_stub(
    world: &World,
    server: SocketAddr,
    source: zone::StubSource,
    validates: bool,
) -> Settings {
    let id = zone::ZoneId::new("example").unwrap();
    let stub = zone::StubZone::new(id, name("example"), true, source).unwrap();
    let stubs = zone::Stubs::new(vec![stub], &zone::Zones::default()).unwrap();
    let dnssec = match validates {
        true => tadoru_core::Dnssec::Validate,
        false => tadoru_core::Dnssec::Insecure { note: None },
    };
    Settings {
        stubs: Arc::new(stubs),
        stub_rules: vec![tadoru_core::StubRule::new(name("example"), dnssec, true)],
        walk: Some(crate::WalkBase::Stubs(walk(server).with_hints(Vec::new()))),
        ..world.settings(server)
    }
}

/// A stub of the parent, one that validates and one that does not. The zone of the second leaves no
/// link in the store of the ordinary route. Break: that store for its chain.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_stub_of_the_parent_is_judged_here() {
    for validates in [true, false] {
        let ordinary = std::cell::RefCell::new(None);
        on_each_route(async |world| {
            let (server, _) = world.serve().await;
            let text = format!("example. 300 IN NS ns.example.\nns.example. 300 IN A {SERVER}\n");
            let servers = zone::StubServers::read(&name("example"), &text).unwrap();
            let settings = with_stub(world, server, zone::StubSource::Static(servers), validates);
            ordinary.replace(settings.dnssec.clone());
            settings
        })
        .await;
        let ordinary = ordinary.take().unwrap();
        let link = ordinary.chain.get(&name("example"), Instant::now());
        assert!(link.is_none());
    }
}

/// A zone at `apex` with `tail` after its SOA and its NS.
fn held_zone(apex: &str, tail: &str) -> zone::Zone {
    let id = zone::ZoneId::new(&apex.replace('.', "-")).unwrap();
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin 7 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.7\n{tail}"
    );
    zone::Zone::read(id, name(apex), &text).unwrap()
}

const CUT_TEXT: &str = "c IN NS ns.c\nns.c IN A 192.0.2.8\n";

fn with_zones(world: &World, server: SocketAddr, zones: Vec<zone::Zone>) -> Settings {
    Settings {
        zones: Arc::new(zone::Zones::new(zones, zone::Served::Upstream).unwrap()),
        ..world.settings(server)
    }
}

/// A zone of this server above the child decides, and no question goes out. Breaks: a zone with no
/// cut exactly at the child read as no DS set, and a copy trusted that no proof covers.
#[tokio::test]
async fn a_parent_on_this_server_decides_by_its_cut() {
    let world = World::new();
    let (server, asked) = world.serve().await;
    let ds = |ds: &Record<'_>| match &ds.rdata {
        RData::Ds(ds) => format!("{CUT_TEXT}c IN DS {ds}\n"),
        other => panic!("{other:?}"),
    };
    let signed = ds(&world.child.ds());
    let copy = |tail: &str| {
        let primaries = vec![SocketAddr::new(SERVER.into(), 53)];
        let from = zone::Overrides::default().with_notifiers(zone::Notifiers::new(primaries, None));
        held_zone("example", tail).with_overrides(from)
    };
    // A copy that serves, whose digest DNSSEC proved or not.
    let proved = |tail: &str, authenticated| {
        let at = std::time::SystemTime::now();
        let from = SocketAddr::new(SERVER.into(), 53);
        let over = zone::copy::StoredOver::Known(zone::copy::CopyOver::Tcp);
        let stamp = zone::copy::CopyStamp::new(from, over, at, at);
        stamp.set_authenticated(authenticated);
        let source = copy(tail);
        let records = source.holds().cloned().collect();
        zone::copy::Copy::whole(source.id().clone(), source.apex().clone(), records)
            .unwrap()
            .with_stamp(&stamp)
            .into_zone()
            .with_overrides(source.overrides().clone())
    };
    let of = async |zones| {
        let service = DnsService::new().built_with(with_zones(&world, server, zones));
        ask(&service).await
    };
    let parent = of(vec![proved(&signed, true)]).await.unwrap();
    assert!(is_the_ds(&world, &parent), "{parent:?}");
    let none = of(vec![proved(CUT_TEXT, true)]).await;
    assert_eq!(unsigned(none), NoDs::HeldCut);
    let parent = of(vec![held_zone("example", &signed)]).await.unwrap();
    assert!(is_the_ds(&world, &parent), "{parent:?}");
    assert_eq!(parent.zone, name("example"));
    let none = of(vec![held_zone("example", CUT_TEXT)]).await;
    assert_eq!(unsigned(none), NoDs::HeldCut);
    let old = of(vec![held_zone("example", &ds(&old_ds()))]).await;
    assert_eq!(unsigned(old), NoDs::Unsupported);
    let rows = [
        (held_zone("example", ""), ParentUnknown::HeldNoCut),
        (
            held_zone("example", &signed).with_stopped("journal".into()),
            ParentUnknown::HeldStopped,
        ),
        (copy(&signed), ParentUnknown::HeldUnproved),
        (copy(CUT_TEXT), ParentUnknown::HeldUnproved),
        (proved(&signed, false), ParentUnknown::HeldUnproved),
        (
            proved(&signed, true).with_stopped("expired".into()),
            ParentUnknown::HeldStopped,
        ),
        (
            copy(CUT_TEXT).with_stopped("expired".into()),
            ParentUnknown::HeldStopped,
        ),
    ];
    for (zone, why) in rows {
        assert_eq!(of(vec![zone]).await.unwrap_err(), why);
    }
    let unloaded = zone::Zone::unloaded(zone::ZoneId::new("example").unwrap(), name("example"));
    assert_eq!(
        of(vec![unloaded]).await.unwrap_err(),
        ParentUnknown::HeldStopped
    );
    assert!(asked.lock().unwrap().is_empty());
}

/// A cut above the child is no cut at the child. Break: the closest cut at or above it.
#[tokio::test]
async fn a_cut_above_the_child_decides_nothing() {
    let world = World::new();
    let (server, _) = world.serve().await;
    let zones = vec![held_zone("example", CUT_TEXT)];
    let service = DnsService::new().built_with(with_zones(&world, server, zones));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let below = service.parent_ds(&name("a.c.example"), deadline).await;
    assert_eq!(below.unwrap_err(), ParentUnknown::HeldNoCut);
}

/// A zone of this build answers for the parent, or for a name on the chain above it, which proves
/// nothing. Break: a local zone on the chain read as no DS set.
#[tokio::test]
async fn a_local_zone_on_the_chain_proves_nothing() {
    let mut world = World::new();
    let (inner, child) = ("1.10.in-addr.arpa.", "2.1.10.in-addr.arpa.");
    world.put(inner, RecordType::SOA, Says::answer(vec![soa(inner)]));
    world.put(child, RecordType::DS, Says::denial(vec![soa(inner)]));
    let (server, asked) = world.serve().await;
    let zones = || Arc::new(zone::Zones::new(Vec::new(), zone::Served::Locally).unwrap());
    let alone = Settings {
        zones: zones(),
        ..world.settings(server)
    };
    let above = Settings {
        zones: zones(),
        forwards: forward(inner, server, true),
        ..world.settings(server)
    };
    let operator = ParentUnknown::State(Validation::Insecure(Unsigned::Operator));
    for (settings, why, asks) in [
        (alone, ParentUnknown::Local, false),
        (above, operator, true),
    ] {
        let service = DnsService::new().built_with(settings);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let parent = service.parent_ds(&name(child), deadline).await;
        assert_eq!(parent.unwrap_err(), why);
        assert_eq!(!asked.lock().unwrap().is_empty(), asks);
    }
}

/// An answer stands while its proof lasts and the same parent gives it. The same settings again
/// change nothing. Another route, a zone above the child that came since, another zone in its place
/// and a proof that ended each end it. Breaks: no look at a held parent, and no look at the end.
#[tokio::test]
async fn an_answer_stands_while_the_same_parent_gives_it() {
    let world = World::new();
    let (server, _) = world.serve().await;
    let (elsewhere, _) = world.serve().await;
    let child = name(CHILD);
    let settings = world.settings(server);
    let service = DnsService::new().built_with(settings.clone());
    let mut parent = ask(&service).await.unwrap();
    assert!(service.parent_stands(&child, &parent));
    service.reload(tadoru_core::Revision::new(2), settings.clone());
    assert!(service.parent_stands(&child, &parent));
    let held = Settings {
        zones: Arc::new(
            zone::Zones::new(vec![held_zone("example", CUT_TEXT)], zone::Served::Upstream).unwrap(),
        ),
        ..settings.clone()
    };
    let moved = Settings {
        forwarding: crate::Forwarding::to(vec![resolver::Upstream::udp([elsewhere])]),
        ..settings.clone()
    };
    for other in [held.clone(), moved] {
        service.reload(tadoru_core::Revision::new(3), other);
        assert!(!service.parent_stands(&child, &parent));
        service.reload(tadoru_core::Revision::new(4), settings.clone());
        assert!(service.parent_stands(&child, &parent));
    }
    parent.until = Instant::now();
    assert!(!service.parent_stands(&child, &parent));

    service.reload(tadoru_core::Revision::new(5), held.clone());
    let parent = ask(&service).await.unwrap();
    service.reload(tadoru_core::Revision::new(6), held.clone());
    assert!(service.parent_stands(&child, &parent));
    let again = Settings {
        zones: Arc::new(
            zone::Zones::new(vec![held_zone("example", CUT_TEXT)], zone::Served::Upstream).unwrap(),
        ),
        ..held
    };
    service.reload(tadoru_core::Revision::new(7), again);
    assert!(!service.parent_stands(&child, &parent));
}

/// A stub that learned its servers gives no evidence after they expire, though the proof lasts
/// longer: a new question gets no reply. Break: a mark of the route that leaves the expire out.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_answer_of_a_learned_stub_ends_with_its_servers() {
    let world = World::new();
    let (server, _) = world.serve().await;
    let text = format!("example. 300 IN NS ns.example.\nns.example. 300 IN A {SERVER}\n");
    let servers = zone::StubServers::read(&name("example"), &text).unwrap();
    let RData::Soa(soa) = soa("example").rdata else {
        panic!("an SOA");
    };
    let timers = zone::StubTimers::of_soa(&soa);
    let left = Duration::from_secs(2);
    let refreshed = std::time::SystemTime::now() - timers.expire() + left;
    let learned = Arc::new(crate::LearnedStubs::default());
    learned.put(
        zone::ZoneId::new("example").unwrap(),
        zone::LearnedStub::new(servers, refreshed, timers, &[server]),
    );
    let source = zone::StubSource::Learned {
        primaries: vec![server],
    };
    let service = DnsService::new()
        .with_learned_stubs(learned)
        .built_with(with_stub(&world, server, source, true));
    let parent = ask(&service).await.unwrap();
    assert!(service.parent_stands(&name(CHILD), &parent));
    tokio::time::sleep(left).await;
    assert!(parent.until > Instant::now());
    assert!(!service.parent_stands(&name(CHILD), &parent));
    assert_eq!(ask(&service).await.unwrap_err(), ParentUnknown::NoReply);
}

/// A change of `dnssec_sha1` ends the answer of a parent, in both directions. A held DS set of
/// algorithm 7 alone then gives another answer. One with a strong algorithm beside it gives the
/// same, but the key that proved the copy can be the one of algorithm 7. The ordinary route is as
/// the second, with its store of links kept. Breaks: the zone alone compared, the zone with its
/// answer alone, and the support compared for a held parent alone.
#[tokio::test]
async fn a_change_of_dnssec_sha1_ends_the_answer_of_a_parent() {
    let world = World::new();
    let (server, _) = world.serve().await;
    let ds = |algorithm| {
        let ds = Ds::new(1, algorithm, DigestType::SHA256, vec![1; 32]);
        format!("c IN DS {ds}\n")
    };
    let old = format!("{CUT_TEXT}{}", ds(Algorithm::new(7)));
    let mixed = format!("{old}{}", ds(Algorithm::ED25519));
    let elsewhere = World::saying(|world| {
        let ds = Ds::new(1, Algorithm::new(7), DigestType::SHA256, vec![1; 32]);
        let set = vec![record(CHILD, RData::Ds(ds)), world.child.ds()];
        Says::answer(world.example.sign(set))
    });
    let asked = elsewhere.settings(elsewhere.serve().await.0);
    let held = |tail: &str| with_zones(&world, server, vec![held_zone("example", tail)]);
    let with = |settings: &Settings, sha1| {
        let validator = settings.dnssec.as_deref().unwrap();
        Settings {
            dnssec: Some(Arc::new(resolver::Validator {
                support: resolver::Support::new(sha1),
                ..validator.clone()
            })),
            ..settings.clone()
        }
    };
    let (insecure, validate) = (resolver::Sha1::Insecure, resolver::Sha1::Validate);
    for (settings, is_mixed) in [(held(&old), false), (held(&mixed), true), (asked, true)] {
        for (before, after) in [(insecure, validate), (validate, insecure)] {
            let service = DnsService::new().built_with(with(&settings, before));
            let parent = ask(&service).await.unwrap();
            assert_eq!(
                matches!(parent.answer, ParentAnswer::Ds(_)),
                is_mixed || before == validate
            );
            service.reload(tadoru_core::Revision::new(2), with(&settings, before));
            assert!(service.parent_stands(&name(CHILD), &parent));
            service.reload(tadoru_core::Revision::new(3), with(&settings, after));
            assert!(!service.parent_stands(&name(CHILD), &parent));
            let same = ask(&service).await.unwrap().answer == parent.answer;
            assert_eq!(same, is_mixed);
        }
    }
}

/// A referral, and a reply with nothing in it, say nothing of a DS set, also under a parent that is
/// proved unsigned. No route takes a referral of an upstream as its reply, but an SOA beside it lets
/// it through. An SOA of another zone, of a name below the child or of another class denies nothing.
/// The control has the SOA of the parent, and denies the set. Breaks: each reply with no answer read
/// as a denial, and each SOA taken.
#[tokio::test]
async fn a_referral_is_no_denial() {
    let cut = record(CHILD, RData::Ns(name("ns.c.example")));
    let referral = Says::denial(vec![cut.clone()]);
    let mut chaos = soa("example");
    chaos.class = Class::CH;
    for (says, why) in [
        (referral, ParentUnknown::NoReply),
        (Says::default(), ParentUnknown::Shape),
        (Says::denial(vec![cut, soa("f")]), ParentUnknown::Shape),
        (Says::denial(vec![soa("a.c.example")]), ParentUnknown::Shape),
        (Says::denial(vec![chaos]), ParentUnknown::Shape),
    ] {
        let world = World::saying(|_| says).unsigned_example(300);
        assert_eq!(world.judged().await.unwrap_err(), why);
    }
    let world = World::saying(|_| Says::denial(vec![soa("example")])).unsigned_example(300);
    assert_eq!(
        unsigned(world.judged().await),
        NoDs::Unsigned(Unsigned::Proved)
    );
}

/// The proof of an unsigned parent ends with its signature, though a reply on the way came late.
/// Break: the life of the signature counted from the late step.
#[tokio::test]
async fn a_late_reply_makes_no_signature_longer() {
    let mut world = World::new();
    let now = || {
        let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        since.unwrap()
    };
    let ends = now().as_secs() + 8;
    let window = |ends: u64| {
        (
            u32::try_from(ends - 3_600).unwrap(),
            u32::try_from(ends).unwrap(),
        )
    };
    let cut = nsec("example", "f", 3_600, CUT);
    let mut denial = world.root.sign(vec![soa(".")]);
    denial.extend(world.root.sign_within(vec![cut], window(ends)));
    world.put("example.", RecordType::DS, Says::denial(denial));
    let keys = Says {
        wait: Duration::from_millis(1_500),
        ..Says::answer(world.root.key_set())
    };
    world.put(".", RecordType::DNSKEY, keys);
    let bare = Says::denial(vec![soa("example")]);
    world.put(CHILD, RecordType::DS, bare);
    let parent = world.judged().await.unwrap();
    // The signature holds through the whole of its last second.
    let left = Duration::from_secs(ends + 1) - now();
    assert!(parent.until <= Instant::now() + left, "{parent:?}");
}

/// A denial that the keys of the child checked is no proof of its parent, and one of the parent is.
/// Break: the zone that decided not compared with the child.
#[test]
fn a_denial_by_the_keys_of_the_child_is_no_proof() {
    let child = name(CHILD);
    let of = |zone: &str| {
        let verdict = resolver::Verdict::of(vec![resolver::Judged {
            owner: child.clone(),
            class: Class::IN,
            rtype: Some(RecordType::DS),
            validation: Validation::Secure,
            ttl: Ttl::new(60),
            negative: None,
            proof: Default::default(),
            spans: None,
            by: Some(Box::new(resolver::DecidedBy::Keys(name(zone)))),
        }]);
        let support = resolver::Support::default();
        let judged = crate::chase::parent::judged(&verdict, None, &child, support, Instant::now());
        judged.map(|(answer, zone, _)| (answer, zone))
    };
    for below in [CHILD, "a.c.example", "d.example"] {
        assert_eq!(of(below).unwrap_err(), ParentUnknown::Signer, "{below}");
    }
    let denied = ParentAnswer::NoDs(NoDs::Denied);
    assert_eq!(of("example").unwrap(), (denied, name("example")));
}
