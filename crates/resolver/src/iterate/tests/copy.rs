//! The walk on a local copy of the root: what reads the copy, what it sends, and when the walk asks
//! the root servers instead.
//!
//! The scratch root has one root server, `a.root-servers.net` at `ip(1)`, which a fake server on
//! loopback serves from the same copy, as a root server of that zone would. Its count of queries
//! is the count of everything the walk sent to a root address, over UDP and TCP.

use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

use super::*;
use crate::chase::testing::Signed;
use crate::delegation::Signer;
use crate::local_root::{CopyExpiry, CopyGeneration, LocalRoot, Origin, RootIndex, Unused};
use dns_proto::{Nsec, TypeBitmap};
use tadoru_core::Validation;

mod meters;

/// A deadline that the copy can move.
#[derive(Default)]
struct Deadline(AtomicBool);

impl CopyExpiry for Deadline {
    fn expired(&self, _: std::time::SystemTime) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// A deadline that passes at its read number `reads`, counted from 0, and stays passed.
struct Reads {
    read: AtomicUsize,
    reads: usize,
}

impl CopyExpiry for Reads {
    fn expired(&self, _: std::time::SystemTime) -> bool {
        self.read.fetch_add(1, Ordering::SeqCst) >= self.reads
    }
}

/// The questions that a fake server heard, in order, as [`asked`] gives them.
type Questions = Arc<Mutex<Vec<(String, RecordType)>>>;

/// A scratch root signed around the clock of this machine, with `com` signed below it.
struct Scratch {
    root_zone: Signed,
    com_zone: Signed,
    /// The fake root server, which answers from the whole copy.
    root: FakeServer,
    /// What the fake root server heard.
    root_heard: Questions,
    /// The server of `com` at `ip(2)`, which holds `www.com`.
    com: FakeServer,
    /// A deadline that the server of `com` passes before it answers `www.com`, where one is set.
    expire_at_www: Arc<Mutex<Option<Arc<Deadline>>>>,
}

fn nsec(owner: &str, next: &str, types: &[RecordType]) -> Record<'static> {
    let nsec = Nsec {
        next_domain_name: name(next),
        type_bit_maps: TypeBitmap::from_types(types),
    };
    Record::new(name(owner), Class::IN, ttl(86_400), RData::Nsec(nsec))
}

/// The records of the scratch root:
///
/// - the apex: SOA, NS for `a.root-servers.net`, DNSKEY and NSEC, each signed
/// - `com`: NS for `ns1.com` at `ip(2)`, the DS set of `com`, and its NSEC, the last two signed,
///   where `signed_nsec` says so for the NSEC
/// - `net`: NS for `a.root-servers.net` and its NSEC, signed, and the address of the root server
fn records_of(root: &Signed, com: &Signed, signed_nsec: bool) -> Vec<Record<'static>> {
    let mut records = Vec::new();
    records.extend(root.sign(vec![soa(".")]));
    records.extend(root.sign(vec![ns(".", "a.root-servers.net")]));
    records.extend(root.key_set());
    let apex = [
        RecordType::NS,
        RecordType::SOA,
        RecordType::RRSIG,
        RecordType::NSEC,
        RecordType::DNSKEY,
    ];
    records.extend(root.sign(vec![nsec(".", "com", &apex)]));
    records.push(ns("com", "ns1.com"));
    records.extend(root.sign(vec![com.ds()]));
    let com_nsec = nsec(
        "com",
        "net",
        &[
            RecordType::NS,
            RecordType::DS,
            RecordType::RRSIG,
            RecordType::NSEC,
        ],
    );
    match signed_nsec {
        true => records.extend(root.sign(vec![com_nsec])),
        false => records.push(com_nsec),
    }
    records.push(a("ns1.com", ip(2)));
    records.push(ns("net", "a.root-servers.net"));
    let net = [RecordType::NS, RecordType::RRSIG, RecordType::NSEC];
    records.extend(root.sign(vec![nsec("net", ".", &net)]));
    records.push(a("a.root-servers.net", ip(1)));
    records
}

/// A fake root server that answers each query as the root zone of `index` does, and notes each
/// question in `heard`.
async fn root_server(index: Arc<RootIndex>, heard: Questions) -> FakeServer {
    FakeServer::serve(Box::new(move |query| {
        heard.lock().unwrap().push(asked(query));
        let mut reply = index.reply(query.questions.first()?);
        reply.id = query.id;
        Some(reply)
    }))
    .await
}

/// The server of `com`: its keys, its SOA and `www.com`, signed, and NXDOMAIN for every other
/// name. It passes the deadline of `expire` before it answers `www.com`, where one is set.
async fn com_server(com: &Signed, expire: Arc<Mutex<Option<Arc<Deadline>>>>) -> FakeServer {
    let keys = com.key_set();
    let soa = com.sign(vec![soa("com")]);
    let www = com.sign(vec![a("www.com", ip(9))]);
    FakeServer::serve(Box::new(move |query| {
        Some(match asked(query) {
            (qname, RecordType::DNSKEY) if qname == "com" => answer(query, keys.clone()),
            (qname, RecordType::SOA) if qname == "com" => answer(query, soa.clone()),
            (qname, RecordType::A) if qname == "www.com" => {
                if let Some(deadline) = expire.lock().unwrap().as_ref() {
                    deadline.0.store(true, Ordering::SeqCst);
                }
                answer(query, www.clone())
            }
            _ => nxdomain(query, "com"),
        })
    }))
    .await
}

impl Scratch {
    async fn new() -> Self {
        let root_zone = Signed::around_now(".");
        let com_zone = Signed::around_now("com");
        let whole = RootIndex::build(&records_of(&root_zone, &com_zone, true)).unwrap();
        let root_heard = Questions::default();
        let root = root_server(Arc::new(whole), Arc::clone(&root_heard)).await;
        let expire_at_www = Arc::default();
        let com = com_server(&com_zone, Arc::clone(&expire_at_www)).await;
        Self {
            root_zone,
            com_zone,
            root,
            root_heard,
            com,
            expire_at_www,
        }
    }

    /// The questions that the root server heard, in order.
    fn root_heard(&self) -> Vec<(String, RecordType)> {
        self.root_heard.lock().unwrap().clone()
    }

    /// The copy of the scratch root, with the NSEC of `com` signed where `signed_nsec` says so.
    fn index(&self, signed_nsec: bool) -> Arc<RootIndex> {
        let records = records_of(&self.root_zone, &self.com_zone, signed_nsec);
        Arc::new(RootIndex::build(&records).unwrap())
    }

    /// A slot with the copy in force, and the deadline that the test moves.
    fn slot(&self, signed_nsec: bool) -> (Arc<LocalRoot>, Arc<Deadline>) {
        let deadline = Arc::new(Deadline::default());
        let slot = self.slot_until(signed_nsec, Arc::clone(&deadline) as Arc<dyn CopyExpiry>);
        (slot, deadline)
    }

    /// A slot with the copy in force until `expiry` passes.
    fn slot_until(&self, signed_nsec: bool, expiry: Arc<dyn CopyExpiry>) -> Arc<LocalRoot> {
        let slot = LocalRoot::new();
        slot.install(
            self.index(signed_nsec),
            expiry,
            CopyGeneration::new(1),
            Origin::Load,
        )
        .unwrap();
        slot
    }

    fn routes(&self) -> [(Ipv4Addr, &FakeServer); 2] {
        [(ip(1), &self.root), (ip(2), &self.com)]
    }

    /// A walk whose store holds the root at `ip(1)`, as priming leaves it, with the copy of `slot`
    /// and `validator`.
    fn primed(&self, slot: &Arc<LocalRoot>, validator: Option<Arc<Validator>>) -> Namespace {
        let mut namespace = Namespace::new(&self.routes(), Limits::default());
        namespace.iteration = with(namespace.iteration, slot, validator);
        namespace
    }

    /// A walk whose store holds nothing, which primes from `ip(1)`.
    fn cold(&self, slot: &Arc<LocalRoot>) -> Namespace {
        let mut namespace = Namespace::cold(&self.routes(), &[ip(1)], Duration::ZERO);
        let validator = validator(self.root_zone.anchor());
        namespace.iteration = with(namespace.iteration, slot, Some(validator));
        namespace
    }
}

fn with(
    iteration: Iteration,
    slot: &Arc<LocalRoot>,
    validator: Option<Arc<Validator>>,
) -> Iteration {
    let iteration = iteration.with_local_root(Arc::clone(slot));
    match validator {
        Some(validator) => iteration.with_validator(validator),
        None => iteration,
    }
}

/// What a walk validates with: `anchors` as the root's trust point and `clock` as the gate.
fn validating(
    anchors: crate::anchors::TrustAnchors,
    clock: tadoru_core::ClockGate,
) -> Arc<Validator> {
    let validator = validator(anchors);
    Arc::new(Validator {
        clock: Arc::new(clock),
        ..Validator::clone(&validator)
    })
}

/// The walk of `qname` and `qtype`, with its verdict.
async fn walk(
    namespace: &Namespace,
    qname: &str,
    qtype: RecordType,
) -> Result<Walked, IterationError> {
    let request = Request::new(Question {
        name: name(qname),
        qtype,
        qclass: Class::IN,
    });
    namespace
        .iteration
        .resolve(&request, Instant::now() + Duration::from_secs(3))
        .await
}

fn validation(walked: &Walked) -> Validation {
    walked.verdict.as_ref().unwrap().validation
}

/// The root delegation that the store holds now, where it holds one.
fn stored_root(namespace: &Namespace) -> Option<Delegation> {
    namespace.iteration.delegations.closest(
        &Name::root(),
        RecordType::NS,
        std::time::Instant::now(),
    )
}

/// A walk with the copy in force sends nothing to a root address: the referral to `com`, the keys
/// of the root and the DS set of `com` all come from the copy, and only the server of `com` is
/// asked. The answer is Secure. Break: ask the root servers in `ask` where the copy is in force.
#[tokio::test]
async fn a_walk_with_the_copy_in_force_sends_nothing_to_a_root_address() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    let walked = walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(
        walked
            .reply
            .answers
            .first()
            .map(|record| record.name.to_string()),
        Some("www.com.".to_owned())
    );
    assert_eq!(validation(&walked), Validation::Secure);
    assert_eq!(scratch.root.queries(), 0);
    assert!(scratch.com.queries() >= 2, "the answer and the keys of com");
}

/// The root of a fresh store comes from the copy: nothing is primed, and the store gains no root,
/// from the walk or from an answer of the copy at the apex, whose NS set a root server would give
/// as its own servers. Breaks: prime where the copy is in force. Store the own servers of a reply
/// of the copy.
#[tokio::test]
async fn the_root_of_a_fresh_store_comes_from_the_copy_and_the_store_gains_no_root() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let namespace = scratch.cold(&slot);
    for (qname, qtype) in [
        ("www.com", RecordType::A),
        (".", RecordType::NS),
        (".", RecordType::SOA),
    ] {
        let walked = walk(&namespace, qname, qtype).await.unwrap();
        assert_eq!(validation(&walked), Validation::Secure, "{qname} {qtype}");
    }
    assert_eq!(scratch.root.queries(), 0);
    assert_eq!(stored_root(&namespace), None);
}

/// With a primed store, the replies of the copy leave the primed root delegation as it was: the
/// copy gives a root with another lifetime, and the store keeps the one that priming wrote.
/// Break: store the own servers of a reply of the copy.
#[tokio::test]
async fn a_reply_of_the_copy_leaves_the_primed_root_as_it_was() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    let before = stored_root(&namespace).unwrap();
    for (qname, qtype) in [
        (".", RecordType::NS),
        (".", RecordType::SOA),
        ("www.com", RecordType::A),
    ] {
        walk(&namespace, qname, qtype).await.unwrap();
    }
    assert_eq!(stored_root(&namespace), Some(before));
    assert_eq!(scratch.root.queries(), 0);
}

/// A request with DO and CD clear for a TLD that does not exist gets NXDOMAIN from the copy, proven
/// Secure, which is what the pipeline gives AD for. The copy always answers with its DNSSEC
/// records, whatever the client asked. Break: read no copy for a request with DO clear.
#[tokio::test]
async fn a_tld_that_does_not_exist_is_a_proven_nxdomain_for_a_plain_request() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    let request = Request::new(Question {
        name: name("no-such-tld"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    assert!(!request.dnssec_ok && !request.checking_disabled);
    let walked = namespace
        .iteration
        .resolve(&request, Instant::now() + Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(walked.reply.rcode(), Rcode::NXDOMAIN);
    assert_eq!(validation(&walked), Validation::Secure);
    assert_eq!(scratch.root.queries(), 0);
}

/// An expiry that passes sends the next walk to the root servers at once, with no install or
/// withdraw between: the walk reads the copy at each use. Break: read the slot once, where the
/// walk starts, for every later use.
#[tokio::test]
async fn an_expiry_that_passes_sends_the_next_walk_to_the_root_servers_at_once() {
    let scratch = Scratch::new().await;
    let (slot, deadline) = scratch.slot(true);
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    walk(&namespace, "first", RecordType::A).await.unwrap();
    assert_eq!(scratch.root.queries(), 0);
    deadline.0.store(true, Ordering::SeqCst);
    let walked = walk(&namespace, "second", RecordType::A).await.unwrap();
    assert_eq!(walked.reply.rcode(), Rcode::NXDOMAIN);
    assert!(scratch.root.queries() > 0);
}

/// The copy is read only where the walk validates with a key and a clock that the gate checked.
/// A walk without a validator, anchors with no key, a deleted trust point, a clock that no time
/// client set inside its grace window, and a clock before the floor of the build each ask the root
/// servers. Beside them, the control reads the copy. Breaks: hold the walk to the anchors and the
/// clock of no validator. Take the clock as checked.
#[tokio::test]
async fn the_copy_needs_a_validator_a_key_and_a_checked_clock() {
    use crate::anchors::TrustAnchors;
    use tadoru_core::ClockGate;
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let anchor = scratch.root_zone.anchor();
    let unconfirmed = || {
        ClockGate::new(
            std::time::UNIX_EPOCH,
            std::time::Instant::now(),
            Duration::from_secs(3_600),
        )
    };
    let wrong = || {
        let gate = ClockGate::new(
            std::time::SystemTime::now() + Duration::from_secs(86_400),
            std::time::Instant::now(),
            Duration::ZERO,
        );
        gate.witness();
        gate
    };
    let cases: [(&str, Option<Arc<Validator>>); 5] = [
        ("no validator", None),
        ("no key", Some(validator(TrustAnchors::keys(Vec::new())))),
        ("deleted", Some(validator(TrustAnchors::deleted()))),
        (
            "unconfirmed",
            Some(validating(anchor.clone(), unconfirmed())),
        ),
        ("implausible", Some(validating(anchor.clone(), wrong()))),
    ];
    for (case, validator) in cases {
        let before = scratch.root.queries();
        let namespace = scratch.primed(&slot, validator);
        // A failure of validation is the case's to give. What counts is who was asked.
        let _ = walk(
            &namespace,
            &format!("{}-tld", case.replace(' ', "-")),
            RecordType::A,
        )
        .await;
        assert!(scratch.root.queries() > before, "{case}");
    }
    let before = scratch.root.queries();
    let namespace = scratch.primed(&slot, Some(validator(anchor)));
    walk(&namespace, "control", RecordType::A).await.unwrap();
    assert_eq!(scratch.root.queries(), before, "the control");
}

/// The other paths that ask the root zone read the copy too: the chain question of the keys of
/// `.`, the DNSKEY question of the tracker, which goes through `resolve_unjudged`, and the probe of
/// a negative trust anchor whose closest zone is the root, which gives the state of the copy in
/// place of each root server. The walk of the tracker gives the tag of the copy with its reply.
/// Breaks: probe the servers of the store where the copy is in force. Give no tag from
/// `resolve_unjudged`.
#[tokio::test]
async fn the_chain_the_tracker_and_the_probe_read_the_copy() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let anchors = validator(scratch.root_zone.anchor());
    let namespace = scratch.primed(&slot, Some(Arc::clone(&anchors)));
    // A walk under `com` asks the keys of the root. The DS set of `com` comes with the referral
    // of the copy, so no chain question asks it here.
    let walked = walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(validation(&walked), Validation::Secure);
    // The tracker: `. DNSKEY` with DO and CD set, judged by nobody.
    let keys = Request {
        dnssec_ok: true,
        checking_disabled: true,
        ..Request::new(Question {
            name: Name::root(),
            qtype: RecordType::DNSKEY,
            qclass: Class::IN,
        })
    };
    let (reply, copy) = namespace
        .iteration
        .resolve_unjudged(
            &keys,
            Instant::now() + Duration::from_secs(3),
            &Offer::default(),
            &mut Path::off(),
        )
        .await
        .unwrap();
    let types: Vec<RecordType> = reply.answers.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::DNSKEY, RecordType::RRSIG]);
    // The chain reply of a chase of the pipeline takes the tag of the copy from here.
    assert_eq!(copy.map(|copy| copy.generation()), Some(GENERATION));
    // The probe: an ordinary walk, then the copy alone.
    let states = namespace
        .iteration
        .probe(
            &name("no-such-tld"),
            Instant::now() + Duration::from_secs(3),
        )
        .await;
    assert_eq!(states, [Some(Validation::Secure), Some(Validation::Secure)]);
    assert_eq!(scratch.root.queries(), 0);
}

/// Each of the three marks of a failed root does not stop a walk that the copy answers: the mark
/// before the root of the walk, the mark of the closest zone after it, and the mark of the zone at
/// the start of `ask`. Beside it, the control without the copy fails on the mark. Breaks: keep
/// each mark of the root where the copy is in force, one at a time.
#[tokio::test]
async fn a_marked_root_does_not_stop_the_copy() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let anchors = validator(scratch.root_zone.anchor());
    let namespace = scratch.primed(&slot, Some(Arc::clone(&anchors)));
    let root = stored_root(&namespace).unwrap();
    let now = std::time::Instant::now();
    let marked = namespace.iteration.delegations.fail(
        &Name::root(),
        root.servers().value(),
        now,
        Duration::from_secs(60),
    );
    assert!(marked.is_some());
    let mut without = Namespace::new(&scratch.routes(), Limits::default());
    without.iteration = without
        .iteration
        .with_store(Arc::clone(&namespace.iteration.delegations))
        .with_validator(anchors);
    let failed = walk(&without, "no-such-tld", RecordType::A).await;
    assert!(
        matches!(&failed, Err(IterationError::Unresolvable { zone }) if zone.is_root()),
        "{failed:?}"
    );
    let walked = walk(&namespace, "no-such-tld", RecordType::A)
        .await
        .unwrap();
    assert_eq!(walked.reply.rcode(), Rcode::NXDOMAIN);
    assert_eq!(validation(&walked), Validation::Secure);
    assert_eq!(scratch.root.queries(), 0);
}

/// A reply of the copy counts as one exchange of the walk, so its bounds hold as without the copy.
/// The answer of `www.com` takes four: the referral and the keys of the root from the copy, and the
/// answer and the keys of `com` from its server. Three is too few. Break: charge nothing for a
/// reply of the copy.
#[tokio::test]
async fn a_reply_of_the_copy_counts_as_one_exchange() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let bounded = |queries: u32| {
        let limits = Limits {
            queries,
            ..Limits::default()
        };
        let mut namespace = Namespace::new(&scratch.routes(), limits);
        namespace.iteration = with(
            namespace.iteration,
            &slot,
            Some(validator(scratch.root_zone.anchor())),
        );
        namespace
    };
    let walked = walk(&bounded(4), "www.com", RecordType::A).await.unwrap();
    assert_eq!(validation(&walked), Validation::Secure);
    let short = walk(&bounded(3), "www.com", RecordType::A).await;
    assert!(matches!(short, Err(IterationError::Spent(_))), "{short:?}");
    assert_eq!(scratch.root.queries(), 0);
}

/// A reply of the copy that says nothing, here the REFUSED that it gives a meta type, sends the
/// same question to the root servers. Break: end the walk on such a reply.
#[tokio::test]
async fn a_useless_reply_of_the_copy_asks_the_root_servers() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    let failed = walk(&namespace, "no-such-tld", RecordType::IXFR).await;
    assert!(
        matches!(&failed, Err(IterationError::Unresolvable { zone }) if zone.is_root()),
        "{failed:?}"
    );
    let heard = scratch.root_heard();
    assert!(
        heard.contains(&("no-such-tld".to_owned(), RecordType::IXFR)),
        "{heard:?}"
    );
}

/// A reply of the copy that lacks records, here an NXDOMAIN whose NSEC is not signed, asks one more
/// server, and that server is a root server, not the copy. `edu` sorts between `com` and `net`, so
/// the NSEC of `com` covers it. The root server holds that NSEC signed, so the answer is Secure.
/// The NSEC is a set of the root that failed from the copy, so the copy is withdrawn, and the keys
/// of the root come from the root server too. Break: let the question asked again read the copy.
#[tokio::test]
async fn a_reply_of_the_copy_that_lacks_records_asks_a_root_server() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(false);
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    let walked = walk(&namespace, "edu", RecordType::A).await.unwrap();
    assert_eq!(walked.reply.rcode(), Rcode::NXDOMAIN);
    assert_eq!(validation(&walked), Validation::Secure);
    let heard = scratch.root_heard();
    let expected = [
        ("edu".to_owned(), RecordType::A),
        (String::new(), RecordType::DNSKEY),
    ];
    assert_eq!(heard, expected);
    assert_eq!(unused(&slot), Some(Unused::Withdrawn));
}

/// A walk holds only the slot it was given. `keeping` carries none from the walk before: an
/// `Iteration` that was given no copy reads none, and one that was given the slot keeps it. A walk
/// bound to a stub holds none, because it never asks the root. Breaks: take the slot of
/// `previous` in `keeping`. Keep the slot in `bound_to`.
#[tokio::test]
async fn a_walk_holds_only_the_slot_it_was_given() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let previous = scratch.primed(&slot, None).iteration;
    let fresh = || Namespace::new(&scratch.routes(), Limits::default()).iteration;
    let kept = fresh().keeping(&previous);
    assert!(kept.local_root.is_none());
    let given = fresh()
        .with_local_root(Arc::clone(&slot))
        .keeping(&previous);
    assert!(
        given
            .local_root
            .as_ref()
            .is_some_and(|held| Arc::ptr_eq(held, &slot))
    );
    let servers = vec![(name("ns1.corp.example"), vec![IpAddr::V4(ip(5))])];
    let start = crate::stub::StubStart::new(name("corp.example"), servers).unwrap();
    let bound = given.bound_to(Arc::new(start), Arc::default(), None);
    assert!(bound.local_root.is_none());
}

/// The chain question for the DS set of a TLD reads the copy: a walk that starts at a stored cut
/// of `com` with no DS evidence asks `com DS` of the root zone, and the copy answers it. Break:
/// ask the root servers in `ask` where the copy is in force.
#[tokio::test]
async fn the_ds_question_of_a_tld_reads_the_copy() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    let later = std::time::Instant::now() + Duration::from_secs(3_600);
    let com = Delegation::new(
        name("com"),
        Known::new(
            RecordSet::new(vec![ns("com", "ns1.com")]).unwrap(),
            later,
            Source::Parent,
        ),
        vec![Known::new(
            RecordSet::new(vec![a("ns1.com", ip(2))]).unwrap(),
            later,
            Source::Additional,
        )],
    )
    .unwrap();
    let store = &namespace.iteration.delegations;
    assert!(store.insert(com, &Name::root(), std::time::Instant::now()));
    let walked = walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(validation(&walked), Validation::Secure);
    assert_eq!(scratch.root.queries(), 0);
    assert!(scratch.com.queries() >= 2, "the answer and the keys of com");
}

/// A copy whose expiry passes inside one walk stops for the rest of that walk: the server of `com`
/// passes it before it answers `www.com`, so the chain question for the keys of `.` that follows
/// goes to the root server. Break: keep the copy that a walk read for the rest of that walk.
#[tokio::test]
async fn an_expiry_inside_a_walk_sends_its_later_questions_to_the_root_servers() {
    let scratch = Scratch::new().await;
    let (slot, deadline) = scratch.slot(true);
    *scratch.expire_at_www.lock().unwrap() = Some(deadline);
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    let walked = walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(validation(&walked), Validation::Secure);
    assert_eq!(scratch.root_heard(), [(String::new(), RecordType::DNSKEY)]);
}

/// A walk that took its root from the copy, and whose copy leaves force before it asks the root,
/// primes as a walk with no copy does: it asks no server from the root delegation of the copy. The
/// copy here passes at its third read, the one in `ask`, after the root of the walk and the mark
/// of its closest zone read it. The fresh store holds no root, so the walk primes from `ip(1)`
/// before it asks `www.com` there. Break: ask the servers of the root delegation of the copy.
#[tokio::test]
async fn a_copy_that_leaves_force_before_the_ask_of_the_root_primes() {
    let scratch = Scratch::new().await;
    let reads = Arc::new(Reads {
        read: AtomicUsize::new(0),
        reads: 2,
    });
    let slot = scratch.slot_until(true, Arc::clone(&reads) as Arc<dyn CopyExpiry>);
    let namespace = scratch.cold(&slot);
    let walked = walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(validation(&walked), Validation::Secure);
    let heard = scratch.root_heard();
    let www = heard
        .iter()
        .position(|asked| *asked == ("www.com".to_owned(), RecordType::A))
        .expect("the root server is asked www.com");
    assert_eq!(
        heard.first(),
        Some(&(String::new(), RecordType::NS)),
        "{heard:?}"
    );
    assert!(www > 0, "{heard:?}");
    assert!(stored_root(&namespace).is_some());
}

/// The probe of a name whose closest zone is a TLD asks the servers of that TLD, and not the copy:
/// the copy stands in for the root servers alone. Break: probe the copy whatever the closest zone.
#[tokio::test]
async fn the_probe_of_a_tld_asks_its_servers() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    let before = scratch.com.queries();
    let states = namespace
        .iteration
        .probe(&name("com"), Instant::now() + Duration::from_secs(3))
        .await;
    assert_eq!(states, [Some(Validation::Secure), Some(Validation::Secure)]);
    assert!(
        scratch.com.queries() >= before + 2,
        "the walk and the probe of com"
    );
    assert_eq!(scratch.root.queries(), 0);
}

/// A question that falls back to the root servers, here after a REFUSED of the copy, does not
/// prime a root whose mark lasts, as a walk with no copy does not. The store held a root that died,
/// and its mark of failure outlives it. Break: prime in `ask` before the mark is read.
#[tokio::test]
async fn a_fall_back_does_not_prime_a_marked_root() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let namespace = scratch.cold(&slot);
    let store = &namespace.iteration.delegations;
    let now = std::time::Instant::now();
    let dies = now + Duration::from_millis(50);
    let servers = RecordSet::new(vec![ns(".", "a.root-servers.net")]).unwrap();
    let root = Delegation::new(
        Name::root(),
        Known::new(servers.clone(), dies, Source::Answer),
        vec![Known::new(
            RecordSet::new(vec![a("a.root-servers.net", ip(1))]).unwrap(),
            dies,
            Source::Additional,
        )],
    )
    .unwrap();
    assert!(store.insert(root, &Name::root(), now));
    let marked = store.fail(&Name::root(), &servers, now, Duration::from_secs(60));
    assert!(marked.is_some());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(stored_root(&namespace), None, "the root died");
    let failed = walk(&namespace, "no-such-tld", RecordType::IXFR).await;
    assert!(
        matches!(&failed, Err(IterationError::Unresolvable { zone }) if zone.is_root()),
        "{failed:?}"
    );
    let heard = scratch.root_heard();
    assert!(
        !heard.contains(&(String::new(), RecordType::NS)),
        "{heard:?}"
    );
}

/// A priming that spends the deadline inside a question asked again ends the walk with the
/// deadline, and does not keep the Bogus reply of the copy before it. The copy gives a denial of
/// `edu` whose NSEC is not signed, the store holds no root, and the one hint never answers.
/// Break: end such a priming as a failure of the network.
#[tokio::test]
async fn a_priming_that_spends_the_deadline_ends_the_question_asked_again() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(false);
    let silent = FakeServer::serve(Box::new(|_| None)).await;
    // A timeout past the deadline, so the deadline ends the priming, not the wait for the hint.
    let client = UpstreamClient::new().with_timeout(Duration::from_secs(10));
    let mut iteration = Iteration::new(client, Arc::new(Delegations::default()), Limits::default())
        .with_hints(vec![IpAddr::V4(ip(7))])
        .with_minimiser(Minimiser::new(Mode::Off));
    iteration.routes = vec![
        (IpAddr::V4(ip(1)), scratch.root.socket),
        (IpAddr::V4(ip(2)), scratch.com.socket),
        (IpAddr::V4(ip(7)), silent.socket),
    ];
    let iteration = with(
        iteration,
        &slot,
        Some(validator(scratch.root_zone.anchor())),
    );
    let request = Request::new(Question {
        name: name("edu"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let failed = iteration
        .resolve(&request, Instant::now() + Duration::from_secs(1))
        .await;
    assert!(
        matches!(failed, Err(IterationError::DeadlineSpent)),
        "{failed:?}"
    );
    assert!(silent.queries() > 0, "the question asked again primed");
    assert_eq!(scratch.root.queries(), 0);
}

/// A priming that spends the bound on refused replies, inside a fall back after a REFUSED of the
/// copy, stays a failure of the priming, as in a walk with no copy, and no failure of the network
/// that the name would be cached with. The one hint gives an empty reply, which priming refuses,
/// and the walk allows one refused reply. Break: end such a priming as the bound of the walk.
#[tokio::test]
async fn a_priming_that_spends_the_refused_bound_stays_a_priming_failure() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let empty = FakeServer::serve(Box::new(|query| Some(reply(query, true)))).await;
    let client = UpstreamClient::new().with_timeout(Duration::from_millis(300));
    let limits = Limits {
        refused: 1,
        ..Limits::default()
    };
    let mut iteration = Iteration::new(client, Arc::new(Delegations::default()), limits)
        .with_hints(vec![IpAddr::V4(ip(8))])
        .with_minimiser(Minimiser::new(Mode::Off));
    iteration.routes = vec![
        (IpAddr::V4(ip(1)), scratch.root.socket),
        (IpAddr::V4(ip(8)), empty.socket),
    ];
    let namespace = Namespace {
        iteration: with(
            iteration,
            &slot,
            Some(validator(scratch.root_zone.anchor())),
        ),
    };
    let failed = walk(&namespace, "no-such-tld", RecordType::IXFR).await;
    let Err(error) = failed else {
        panic!("{failed:?}");
    };
    assert!(
        matches!(
            error,
            IterationError::Priming(PrimingError::Spent(Bound::Refused))
        ),
        "{error:?}"
    );
    assert!(!error.is_network());
    assert!(empty.queries() > 0, "the fall back primed");
}

/// The generation that [`Scratch::slot`] installs.
const GENERATION: CopyGeneration = CopyGeneration::new(1);

/// The cut of `com` that the store holds now.
fn stored_com(namespace: &Namespace) -> Delegation {
    namespace
        .iteration
        .delegations
        .closest(&name("com"), RecordType::NS, std::time::Instant::now())
        .unwrap()
}

/// The tag of the copy on the link of `apex` that the chain store of `validator` holds.
fn link_copy(validator: &Validator, apex: &str) -> Option<CopyGeneration> {
    let link = validator.chain.get(&name(apex), std::time::Instant::now());
    link.expect("a link").copy()
}

/// A walk with the copy in force stores the referral to `com` with the tag of the copy on each of
/// its sets and on its DS evidence. The links of `.`, proved from the keys of the copy, and of
/// `com`, proved from the DS set of that referral, keep the tag, and so does the root delegation of
/// the copy. Beside it, the control walks without the copy and tags nothing. Breaks: leave the
/// referral of the copy untagged, or its root delegation. Store each link with no tag. Drop the tag
/// of the DS evidence of the cut, or of the replies, in the chase.
#[tokio::test]
async fn a_walk_on_the_copy_tags_the_evidence_it_stores_and_the_links_it_proves() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let anchors = validator(scratch.root_zone.anchor());
    let namespace = scratch.primed(&slot, Some(Arc::clone(&anchors)));
    let walked = walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(validation(&walked), Validation::Secure);
    assert_eq!(scratch.root.queries(), 0);
    let com = stored_com(&namespace);
    assert!(matches!(com.signer(), Signer::Signed { .. }));
    assert_eq!(com.signer().copy(), Some(GENERATION));
    assert_eq!(com.servers().copy(), Some(GENERATION));
    assert!(
        com.addresses()
            .iter()
            .all(|set| set.copy() == Some(GENERATION))
    );
    assert_eq!(link_copy(&anchors, "."), Some(GENERATION));
    assert_eq!(link_copy(&anchors, "com"), Some(GENERATION));
    let root = namespace.iteration.copy_root(std::time::Instant::now());
    let root = root.expect("the root delegation of the copy");
    assert_eq!(root.servers().copy(), Some(GENERATION));
    assert!(
        root.addresses()
            .iter()
            .all(|set| set.copy() == Some(GENERATION))
    );

    let control = validator(scratch.root_zone.anchor());
    let mut namespace = Namespace::new(&scratch.routes(), Limits::default());
    namespace.iteration = namespace.iteration.with_validator(Arc::clone(&control));
    let walked = walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(validation(&walked), Validation::Secure);
    assert!(scratch.root.queries() > 0);
    let com = stored_com(&namespace);
    assert!(matches!(com.signer(), Signer::Signed { .. }));
    assert_eq!(com.signer().copy(), None);
    assert_eq!(com.servers().copy(), None);
    assert_eq!(link_copy(&control, "."), None);
    assert_eq!(link_copy(&control, "com"), None);
}

/// A walk that starts at a stored cut of `com` with no DS evidence asks `com DS` of the copy, and
/// the link of `com` keeps the tag of that chain reply. Breaks: record no copy in the walk for an
/// answer of the copy. Drop the tag of the replies in the chase.
#[tokio::test]
async fn a_link_proved_from_a_ds_reply_of_the_copy_keeps_its_tag() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let anchors = validator(scratch.root_zone.anchor());
    let namespace = scratch.primed(&slot, Some(Arc::clone(&anchors)));
    let later = std::time::Instant::now() + Duration::from_secs(3_600);
    let com = Delegation::new(
        name("com"),
        Known::new(
            RecordSet::new(vec![ns("com", "ns1.com")]).unwrap(),
            later,
            Source::Parent,
        ),
        vec![Known::new(
            RecordSet::new(vec![a("ns1.com", ip(2))]).unwrap(),
            later,
            Source::Additional,
        )],
    )
    .unwrap();
    let store = &namespace.iteration.delegations;
    assert!(store.insert(com, &Name::root(), std::time::Instant::now()));
    let walked = walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(validation(&walked), Validation::Secure);
    assert_eq!(scratch.root.queries(), 0);
    assert_eq!(stored_com(&namespace).signer(), &Signer::Unknown);
    assert_eq!(link_copy(&anchors, "com"), Some(GENERATION));
}

/// The chain question of a chain question, as `chain_flight` asks it for a chase.
fn chain_question(qname: &str, qtype: RecordType) -> Question<'static> {
    Question {
        name: name(qname),
        qtype,
        qclass: Class::IN,
    }
}

/// A chain reply that read the copy carries its tag, to the walk that led its flight and to a
/// waiter of it. A chain reply whose answer came from a server carries none, though a referral of
/// the copy led its walk there, and the tag that the walk around it held stays out of it and comes
/// back after it. Once the copy leaves force, the reply of a root server carries none. Breaks:
/// leave the tag out of the chain reply. Record the copy of a referral. Keep the tag of the walk
/// around a chain question. Give it no tag back.
#[tokio::test]
async fn a_chain_reply_that_read_the_copy_carries_its_tag_also_to_a_waiter() {
    let scratch = Scratch::new().await;
    let (slot, deadline) = scratch.slot(true);
    let anchors = validator(scratch.root_zone.anchor());
    let namespace = scratch.primed(&slot, Some(Arc::clone(&anchors)));
    let iteration = &namespace.iteration;
    let until = Instant::now() + Duration::from_secs(3);
    let keys = chain_question(".", RecordType::DNSKEY);
    let mut walk = Walk::new(Limits::default());
    let Flight::Led(leader, reply) = iteration
        .chain_flight(&mut walk, &anchors, &keys, None, until)
        .await
        .unwrap()
    else {
        panic!("the first walk leads the flight");
    };
    assert_eq!(reply.copy(), Some(GENERATION));
    assert!(!reply.message().answers.is_empty());
    // The waiter joins at its first poll, before the leader hands the reply on.
    let mut other = Walk::new(Limits::default());
    let (heard, ()) = tokio::join!(
        iteration.chain_flight(&mut other, &anchors, &keys, None, until),
        async { leader.finish(Some(Arc::clone(&reply))) },
    );
    let Flight::Heard(heard) = heard.unwrap() else {
        panic!("the second walk waits");
    };
    assert!(Arc::ptr_eq(&heard, &reply), "the reply of the leader");
    assert_eq!(heard.copy(), Some(GENERATION));
    assert_eq!(scratch.root.queries(), 0);

    let mut walk = Walk::new(Limits::default());
    walk.note_copy(Some(&crate::local_root::test_copy(CopyGeneration::new(9))));
    let com_keys = chain_question("com", RecordType::DNSKEY);
    let Flight::Led(_, reply) = iteration
        .chain_flight(&mut walk, &anchors, &com_keys, None, until)
        .await
        .unwrap()
    else {
        panic!("the walk leads the flight");
    };
    assert_eq!(reply.copy(), None);
    let held = walk.replace_copy(None).map(|copy| copy.generation());
    assert_eq!(held, Some(CopyGeneration::new(9)));
    assert_eq!(scratch.root.queries(), 0);

    deadline.0.store(true, Ordering::SeqCst);
    let Flight::Led(_, reply) = iteration
        .chain_flight(
            &mut Walk::new(Limits::default()),
            &anchors,
            &keys,
            None,
            until,
        )
        .await
        .unwrap()
    else {
        panic!("the walk leads the flight");
    };
    assert_eq!(reply.copy(), None);
    assert!(scratch.root.queries() > 0);
}

/// A chain question whose answer is the denial of a shortened name, which the copy gave, carries
/// the tag of the copy: the walk records the copy of a denial of the minimiser as it records the
/// copy of an answer. Break: record no copy for the denial of a shortened name.
#[tokio::test]
async fn a_denial_of_a_shortened_name_from_the_copy_tags_the_chain_reply() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let anchors = validator(scratch.root_zone.anchor());
    let mut namespace = scratch.primed(&slot, Some(Arc::clone(&anchors)));
    namespace.iteration = namespace
        .iteration
        .with_minimiser(Minimiser::new(Mode::Strict));
    let question = chain_question("www.no-such-tld", RecordType::DS);
    let until = Instant::now() + Duration::from_secs(3);
    let Flight::Led(_, reply) = namespace
        .iteration
        .chain_flight(
            &mut Walk::new(Limits::default()),
            &anchors,
            &question,
            None,
            until,
        )
        .await
        .unwrap()
    else {
        panic!("the walk leads the flight");
    };
    assert_eq!(reply.message().rcode(), Rcode::NXDOMAIN);
    assert_eq!(reply.copy(), Some(GENERATION));
    assert_eq!(scratch.root.queries(), 0);
}

/// The tag of the copy that `walk` records for the answer of a judged walk of `qname A`.
async fn walk_copy(namespace: &Namespace, qname: &str) -> Option<CopyGeneration> {
    let iteration = &namespace.iteration;
    let request = Request::new(chain_question(qname, RecordType::A));
    let validator = iteration.validator.as_ref().expect("a validator");
    let mut walk = Walk::new(Limits::default());
    let mut judging = Judging::new(validator, &request.question.name, walk.seen());
    let until = Instant::now() + Duration::from_secs(3);
    iteration
        .walk(&mut walk, &request, until, Some(&mut judging))
        .await
        .expect("an answer");
    walk.replace_copy(None).map(|copy| copy.generation())
}

/// A reply of the copy that lacks records, an NXDOMAIN whose NSEC is not signed, is replaced by
/// the reply of a root server, and the tag of the walk is the tag of the reply that holds the
/// records, which is none. So it is for the whole name, and for a shortened one under the
/// minimiser. The denial that failed withdraws the copy in each case. Beside them, a denial that
/// the copy proves keeps its tag. Breaks: keep the tag of the first reply where `ask_again`
/// replaced it, in the walk, and in `shortened`. Mark no chase of a reply of the copy, in the
/// walk, and in `shortened`.
#[tokio::test]
async fn a_reply_asked_again_of_a_root_server_takes_the_place_of_the_tag_of_the_copy() {
    let scratch = Scratch::new().await;
    let anchors = validator(scratch.root_zone.anchor());
    for (mode, denied) in [(Mode::Off, "edu"), (Mode::Strict, "www.edu")] {
        // The denial that fails withdraws the copy, so each walk has a slot of its own.
        let namespace = |slot: &Arc<LocalRoot>| {
            let mut namespace = scratch.primed(slot, Some(Arc::clone(&anchors)));
            namespace.iteration = namespace.iteration.with_minimiser(Minimiser::new(mode));
            namespace
        };
        let before = scratch.root.queries();
        let (slot, _) = scratch.slot(false);
        assert_eq!(walk_copy(&namespace(&slot), denied).await, None, "{denied}");
        assert!(
            scratch.root.queries() > before,
            "{denied}: a root server answered"
        );
        assert_eq!(unused(&slot), Some(Unused::Withdrawn), "{denied}");
        let namespace = namespace(&scratch.slot(false).0);
        let before = scratch.root.queries();
        let proven = walk_copy(&namespace, "no-such-tld").await;
        assert_eq!(proven, Some(GENERATION), "{mode:?}");
        assert_eq!(
            scratch.root.queries(),
            before,
            "{mode:?}: the copy answered"
        );
    }
}

/// A link takes no tag from the link above it. A walk that starts at a stored cut of `com`, whose
/// DS set came from a server with no tag, stores the link of `.` with the tag of the copy, which
/// gave the keys of the root, and the link of `com` with none. Break: give a link the tag of the
/// link above it.
#[tokio::test]
async fn a_link_takes_no_tag_from_the_link_above_it() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let anchors = validator(scratch.root_zone.anchor());
    let namespace = scratch.primed(&slot, Some(Arc::clone(&anchors)));
    let later = std::time::Instant::now() + Duration::from_secs(3_600);
    let ds = crate::chase::sets_of(&scratch.root_zone.sign(vec![scratch.com_zone.ds()])).remove(0);
    let com = Delegation::new(
        name("com"),
        Known::new(
            RecordSet::new(vec![ns("com", "ns1.com")]).unwrap(),
            later,
            Source::Parent,
        ),
        vec![Known::new(
            RecordSet::new(vec![a("ns1.com", ip(2))]).unwrap(),
            later,
            Source::Additional,
        )],
    )
    .unwrap()
    .with_signer(Signer::Signed {
        ds: Known::new(ds, later, Source::Parent),
    })
    .unwrap();
    let store = &namespace.iteration.delegations;
    assert!(store.insert(com, &Name::root(), std::time::Instant::now()));
    let walked = walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(validation(&walked), Validation::Secure);
    assert_eq!(scratch.root.queries(), 0);
    assert_eq!(link_copy(&anchors, "."), Some(GENERATION));
    assert_eq!(link_copy(&anchors, "com"), None);
}

/// The records of the scratch root with the signature over the DS set of `com` broken.
fn with_broken_ds(records: Vec<Record<'static>>) -> Vec<Record<'static>> {
    let broken = broken_over(records.clone(), RecordType::DS);
    let changed = records.iter().zip(&broken).filter(|(was, is)| was != is);
    assert_eq!(changed.count(), 1, "one signature over the DS set of com");
    broken
}

/// Why the walk does not read the copy of `slot` now, as the read of the zone gives it.
fn unused(slot: &LocalRoot) -> Option<Unused> {
    let checked = Wall::Checked(crate::serial_time::SerialTime::from_unix(0));
    let anchors = Scratch::anchors();
    let validating = crate::local_root::Validating {
        anchors: &anchors,
        wall: checked,
    };
    slot.report(std::time::SystemTime::now(), Some(validating))
        .unused
}

impl Scratch {
    /// Anchors that hold a key, for the read of a slot: the read asks only that one is there.
    fn anchors() -> crate::anchors::TrustAnchors {
        Signed::around_now(".").anchor()
    }

    /// A slot with `records` in force as the copy of [`GENERATION`].
    fn slot_of(records: &[Record<'static>]) -> Arc<LocalRoot> {
        let slot = LocalRoot::new();
        let expiry = Arc::new(Deadline::default()) as Arc<dyn CopyExpiry>;
        let index = Arc::new(RootIndex::build(records).unwrap());
        slot.install(index, expiry, GENERATION, Origin::Load)
            .unwrap();
        slot
    }

    /// A slot whose copy breaks the signature over the DS set of `com`. The fake root server
    /// holds the true zone.
    fn broken_slot(&self) -> Arc<LocalRoot> {
        let records = records_of(&self.root_zone, &self.com_zone, true);
        Self::slot_of(&with_broken_ds(records))
    }
}

/// A copy whose signature over the DS set of `com` is broken stands for a copy whose digest
/// matches the broken record: the walk reads no ZONEMD. The walk of `www.com` finds the DS set of
/// the copy Bogus, withdraws the copy, and asks again of the fake root server, which holds the
/// true zone, so the answer is Secure. The read of the zone says why, the log line names the set,
/// and the watch of the slot moves once. Breaks: withdraw nothing. Withdraw and ask nothing again.
/// Move no watch. Write no line.
#[tokio::test]
async fn a_ds_set_that_fails_from_the_copy_withdraws_it_and_the_root_server_answers() {
    let scratch = Scratch::new().await;
    let slot = scratch.broken_slot();
    let mut withdraws = slot.withdraws();
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    let mut walked = None;
    let log = crate::scripted::logged(tracing::Level::WARN, async {
        walked = Some(walk(&namespace, "www.com", RecordType::A).await.unwrap());
    })
    .await;
    let walked = walked.unwrap();
    let line = "a reply of the local root failed validation name=com. type=DS fault=signature \
                serial=1";
    assert_eq!(log.matches(line).count(), 1, "{log}");
    assert_eq!(validation(&walked), Validation::Secure);
    assert_eq!(
        walked.reply.answers.len(),
        2,
        "the address and its signature, once"
    );
    assert!(scratch.root.queries() > 0);
    assert_eq!(unused(&slot), Some(Unused::Withdrawn));
    let report = slot.report(std::time::SystemTime::now(), None);
    let withdrawn = report.withdrawn.expect("the walk withdrew the copy");
    assert_eq!(withdrawn.detail(), "com. DS failed validation: signature");
    assert!(withdraws.has_changed().unwrap());
    assert_eq!(*withdraws.borrow_and_update(), 1);
}

/// After that withdraw, the question asked again starts at the stored cut of `com`, whose servers
/// stayed, and asks the fake root server for the DS set of `com` and the keys of the root, and
/// nothing else. The links of the chain store hold what the root server proved, with no tag. A
/// later walk under `com` is Secure from those links and asks the root server nothing. Breaks:
/// keep the Bogus link of `com` that the copy left, so the walk asks no root server and stays
/// Bogus. Drop the cut of `com` with the evidence of the copy.
#[tokio::test]
async fn the_question_asked_again_starts_at_the_stored_cut_and_asks_the_root_server_for_its_ds() {
    let scratch = Scratch::new().await;
    let slot = scratch.broken_slot();
    let anchors = validator(scratch.root_zone.anchor());
    let namespace = scratch.primed(&slot, Some(Arc::clone(&anchors)));
    let walked = walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(validation(&walked), Validation::Secure);
    let mut heard = scratch.root_heard();
    heard.sort();
    let expected = [
        (String::new(), RecordType::DNSKEY),
        ("com".to_owned(), RecordType::DS),
    ];
    assert_eq!(heard, expected);
    assert_eq!(link_copy(&anchors, "com"), None);
    assert_eq!(link_copy(&anchors, "."), None);
    let link = anchors.chain.get(&name("com"), std::time::Instant::now());
    assert!(matches!(
        link.unwrap().link(),
        crate::chain::Link::Secure { .. }
    ));
    assert_eq!(stored_com(&namespace).servers().copy(), Some(GENERATION));

    let again = walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(validation(&again), Validation::Secure);
    assert_eq!(scratch.root.queries(), 2);
}

/// A client that asks for the keys of the root first gets them from the copy, and the link of `.`
/// that the answer proves keeps the tag of the copy. A copy whose signature over that key set is
/// broken is withdrawn, and the root server answers. Break: read the key set out of the answer
/// with no copy in `Judging::chase_of`.
#[tokio::test]
async fn a_first_question_for_the_keys_of_the_root_keeps_the_tag_of_the_copy() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let anchors = validator(scratch.root_zone.anchor());
    let namespace = scratch.primed(&slot, Some(Arc::clone(&anchors)));
    let walked = walk(&namespace, ".", RecordType::DNSKEY).await.unwrap();
    assert_eq!(validation(&walked), Validation::Secure);
    assert_eq!(scratch.root.queries(), 0);
    assert_eq!(link_copy(&anchors, "."), Some(GENERATION));

    let records = records_of(&scratch.root_zone, &scratch.com_zone, true);
    let slot = Scratch::slot_of(&broken_over(records, RecordType::DNSKEY));
    let anchors = validator(scratch.root_zone.anchor());
    let namespace = scratch.primed(&slot, Some(Arc::clone(&anchors)));
    let walked = walk(&namespace, ".", RecordType::DNSKEY).await.unwrap();
    assert_eq!(validation(&walked), Validation::Secure);
    assert_eq!(scratch.root_heard(), [(String::new(), RecordType::DNSKEY)]);
    assert_eq!(unused(&slot), Some(Unused::Withdrawn));
    // The withdraw flushed the store after this walk began, so its answer leaves no link.
    let root = anchors.chain.get(&Name::root(), std::time::Instant::now());
    assert!(root.is_none());
}

/// The walk holds no reply of the copy. Where the copy leaves force inside a walk, a second ask of
/// the same question goes to the root server, and its reply has no tag. Break: hold the reply of
/// the copy.
#[tokio::test]
async fn a_reply_of_the_copy_is_not_held() {
    let scratch = Scratch::new().await;
    let (slot, deadline) = scratch.slot(true);
    let anchors = validator(scratch.root_zone.anchor());
    let namespace = scratch.primed(&slot, Some(Arc::clone(&anchors)));
    let mut walk = Walk::new(Limits::default());
    let until = Instant::now() + Duration::from_secs(3);
    let ds = chain_question("com", RecordType::DS);
    for (copy, queries) in [(Some(GENERATION), 0), (None, 1)] {
        let reply = namespace
            .iteration
            .chain_reply(&mut walk, &anchors, &ds, None, until)
            .await
            .expect("a reply");
        assert_eq!(reply.copy(), copy);
        assert_eq!(scratch.root.queries(), queries);
        deadline.0.store(true, Ordering::SeqCst);
    }
}

/// The control: the copy of the true zone answers the same walk, Secure, with nothing sent to a
/// root address, and stays in force with no move of its watch. Break: withdraw the copy on a
/// Secure verdict.
#[tokio::test]
async fn the_control_answers_from_the_copy_and_keeps_it() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let withdraws = slot.withdraws();
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    let walked = walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(validation(&walked), Validation::Secure);
    assert_eq!(scratch.root.queries(), 0);
    assert_eq!(unused(&slot), None);
    assert!(!withdraws.has_changed().unwrap());
}

/// A fake server of `com` with `keys` as its key set and `www` as the answer for `www.com`.
async fn com_with(keys: Vec<Record<'static>>, www: Vec<Record<'static>>) -> FakeServer {
    FakeServer::serve(Box::new(move |query| {
        Some(match asked(query) {
            (qname, RecordType::DNSKEY) if qname == "com" => answer(query, keys.clone()),
            (qname, RecordType::A) if qname == "www.com" => answer(query, www.clone()),
            _ => nxdomain(query, "com"),
        })
    }))
    .await
}

/// A Bogus answer of the zone below a TLD, a signature of `com` over `www.com` that fails, keeps
/// the copy, and so does a TLD whose key set does not match the good DS set that the copy gave
/// it. A remote root gives the same DS set, so neither is the fault of the copy. Neither walk is
/// asked again, so the root server hears nothing. Breaks: withdraw on any Bogus verdict while
/// the copy is in force. Take a fault of the keys of `com` for a failure of its DS set.
#[tokio::test]
async fn a_bogus_answer_below_a_tld_or_a_tld_whose_keys_fail_its_ds_set_withdraws_nothing() {
    let scratch = Scratch::new().await;
    let com = &scratch.com_zone;
    let www = || com.sign(vec![a("www.com", ip(9))]);
    let other = Signed::around_now("com");
    let cases = [
        (com.key_set(), broken_over(www(), RecordType::A)),
        (other.key_set(), other.sign(vec![a("www.com", ip(9))])),
    ];
    for (keys, www) in cases {
        let server = com_with(keys, www).await;
        let (slot, _) = scratch.slot(true);
        let withdraws = slot.withdraws();
        let mut namespace = Namespace::new(
            &[(ip(1), &scratch.root), (ip(2), &server)],
            Limits::default(),
        );
        let validator = validator(scratch.root_zone.anchor());
        namespace.iteration = with(namespace.iteration, &slot, Some(validator));
        let walked = walk(&namespace, "www.com", RecordType::A).await.unwrap();
        assert!(matches!(validation(&walked), Validation::Bogus(_)));
        assert_eq!(unused(&slot), None);
        assert!(!withdraws.has_changed().unwrap());
        assert_eq!(scratch.root.queries(), 0);
    }
}

/// A spent crypto budget makes the walk on a broken copy Bogus with the fault of the budget, which
/// is the resolution's and not the copy's, so the copy stays. Break: withdraw on a spent budget.
#[tokio::test]
async fn a_spent_budget_withdraws_nothing() {
    let scratch = Scratch::new().await;
    let slot = scratch.broken_slot();
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    let request = Request::new(chain_question("www.com", RecordType::A));
    let share = crate::chase::Share {
        asked: 0,
        budget: CryptoBudget::spent(),
    };
    let until = Instant::now() + Duration::from_secs(3);
    let (walked, _) = namespace
        .iteration
        .resolve_sharing(&request, until, share, &Offer::default(), &mut Path::off())
        .await;
    let state = validation(&walked.unwrap());
    assert!(
        matches!(state, Validation::Bogus(tadoru_core::Fault::Budget(_))),
        "{state:?}"
    );
    assert_eq!(unused(&slot), None);
    assert_eq!(scratch.root.queries(), 0);
}

/// The rule of the verdict and the compare of the index: a failure of the copy in force withdraws
/// it where the verdict is Bogus with any fault but a spent budget. A verdict of the clock gate,
/// a spent budget and a Secure verdict keep it. A failure read from copy A, after copy B took its
/// place at the same generation, withdraws nothing, and B stays in force. It is the first failure
/// of A, so it drops what A proved, and the question is asked again. A second failure of A drops
/// nothing more. A failure of B withdraws B. Breaks: withdraw on a verdict of the clock gate, or on
/// a spent budget. Withdraw the copy in force whatever index the failure read. Flush nothing for
/// the first failure of a copy that left force. Flush again for a second failure of it. The first
/// failure of A moves the watch of the slot, and the second does not.
#[tokio::test]
async fn only_a_bogus_verdict_of_the_copy_that_the_walk_read_withdraws_it() {
    use crate::iterate::Withdraw;
    use tadoru_core::{CryptoLimit, Fault, Undecided};
    let scratch = Scratch::new().await;
    let anchors = validator(scratch.root_zone.anchor());
    let kept = [
        Validation::Indeterminate(Undecided::Clock),
        Validation::Bogus(Fault::Budget(CryptoLimit::Failures)),
        Validation::Secure,
    ];
    for verdict in kept {
        let (slot, _) = scratch.slot(true);
        let namespace = scratch.primed(&slot, Some(Arc::clone(&anchors)));
        let read = namespace.iteration.copy_in_force().unwrap();
        let done = namespace
            .iteration
            .withdraw_copy(&ds_failure(read), verdict);
        assert_eq!(done, Withdraw::Kept, "{verdict:?}");
        assert_eq!(unused(&slot), None, "{verdict:?}");
    }
    let (slot, _) = scratch.slot(true);
    let namespace = scratch.primed(&slot, Some(Arc::clone(&anchors)));
    walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert!(link_copy(&anchors, "com").is_some());
    let first = namespace.iteration.copy_in_force().unwrap();
    let expiry = Arc::new(Deadline::default()) as Arc<dyn CopyExpiry>;
    let other = scratch.index(true);
    slot.install(Arc::clone(&other), expiry, GENERATION, Origin::Load)
        .unwrap();
    let mut withdraws = slot.withdraws();
    let bogus = Validation::Bogus(Fault::Signature);
    let done = namespace
        .iteration
        .withdraw_copy(&ds_failure(Arc::clone(&first)), bogus);
    assert_eq!(done, Withdraw::Left);
    assert!(
        withdraws.has_changed().unwrap(),
        "the first failure of A moves the watch"
    );
    let _ = withdraws.borrow_and_update();
    assert_eq!(unused(&slot), None, "the copy of the same generation stays");
    let held = namespace.iteration.copy_in_force().unwrap();
    assert!(Arc::ptr_eq(held.index(), &other));
    let link = anchors.chain.get(&name("com"), std::time::Instant::now());
    assert!(link.is_none(), "what the first copy proved is gone");
    walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert!(
        link_copy(&anchors, "com").is_some(),
        "the walk on B proved com again"
    );
    let done = namespace.iteration.withdraw_copy(&ds_failure(first), bogus);
    assert_eq!(done, Withdraw::Late);
    assert!(
        !withdraws.has_changed().unwrap(),
        "a second failure of A moves nothing"
    );
    assert!(
        link_copy(&anchors, "com").is_some(),
        "a second failure of A flushes nothing"
    );
    let done = namespace.iteration.withdraw_copy(&ds_failure(held), bogus);
    assert_eq!(done, Withdraw::Withdrawn);
    assert_eq!(unused(&slot), Some(Unused::Withdrawn));
    assert!(
        anchors
            .chain
            .get(&name("com"), std::time::Instant::now())
            .is_none()
    );
}

/// A failure of the DS set of `com` read from `copy`.
fn ds_failure(copy: Arc<crate::local_root::Installed>) -> crate::chase::CopyFailure {
    crate::chase::CopyFailure {
        owner: name("com"),
        rtype: RecordType::DS,
        fault: tadoru_core::Fault::Signature,
        copy,
    }
}

/// Several chases read the broken copy before its withdraw. The first failure withdraws it and
/// flushes once. The walk then rebuilds healthy links from the root server. The failures of the
/// other chases come late: each asks again, flushes nothing, and the rebuilt links and the epoch
/// of the chain store stay. The chases are their failures, handed to `withdraw_copy` in turn, as
/// each chase hands its own when it ends. Break: flush on a late failure.
#[tokio::test]
async fn late_failures_of_a_withdrawn_copy_flush_nothing() {
    use crate::iterate::Withdraw;
    let scratch = Scratch::new().await;
    let slot = scratch.broken_slot();
    let anchors = validator(scratch.root_zone.anchor());
    let namespace = scratch.primed(&slot, Some(Arc::clone(&anchors)));
    let read = namespace.iteration.copy_in_force().unwrap();
    let failures: Vec<_> = (0..3).map(|_| ds_failure(Arc::clone(&read))).collect();
    let bogus = Validation::Bogus(tadoru_core::Fault::Signature);
    let first = namespace.iteration.withdraw_copy(&failures[0], bogus);
    assert_eq!(first, Withdraw::Withdrawn);
    let walked = walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(validation(&walked), Validation::Secure);
    let epoch = anchors.chain.epoch();
    let rebuilt = |apex: &str| anchors.chain.get(&name(apex), std::time::Instant::now());
    assert!(rebuilt(".").is_some() && rebuilt("com").is_some());
    for failure in &failures[1..] {
        assert_eq!(
            namespace.iteration.withdraw_copy(failure, bogus),
            Withdraw::Late
        );
    }
    assert!(epoch.holds(), "no flush since the links were rebuilt");
    assert!(rebuilt(".").is_some() && rebuilt("com").is_some());
}

/// `records` with the signature over each set of `covered` broken.
fn broken_over(records: Vec<Record<'static>>, covered: RecordType) -> Vec<Record<'static>> {
    records
        .into_iter()
        .map(|record| match &record.rdata {
            RData::Rrsig(rrsig) if rrsig.type_covered() == covered => {
                let mut signature = rrsig.signature().to_vec();
                signature[0] ^= 0xff;
                let rdata = RData::Rrsig(dns_proto::Rrsig::new(
                    rrsig.type_covered(),
                    rrsig.algorithm(),
                    rrsig.labels(),
                    rrsig.original_ttl(),
                    rrsig.signature_expiration(),
                    rrsig.signature_inception(),
                    rrsig.key_tag(),
                    rrsig.signer_name().clone().into_owned(),
                    signature,
                ));
                Record { rdata, ..record }
            }
            _ => record,
        })
        .collect()
}

/// A Bogus link of `.` that a root server left before the copy, with no tag, makes the answers of
/// the copy for `. SOA` and `com DS` Bogus, but their own signatures passed nothing to judge: they
/// took the state of `.`. So the copy stays, and its watch does not move. Break: note a Bogus set
/// of a reply of the copy whatever the state of `.`.
#[tokio::test]
async fn a_bogus_root_from_before_the_copy_withdraws_nothing() {
    use crate::chain::{Above, Grounds, Link};
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let withdraws = slot.withdraws();
    let anchors = validator(scratch.root_zone.anchor());
    let link = Link::Bogus(tadoru_core::Fault::Signature);
    let (lives, now) = (Duration::from_secs(60), std::time::Instant::now());
    let held = anchors
        .chain
        .insert(Name::root(), link, lives, Above::Anchor, Grounds::NONE, now);
    assert!(held);
    let namespace = scratch.primed(&slot, Some(Arc::clone(&anchors)));
    for (qname, qtype) in [(".", RecordType::SOA), ("com", RecordType::DS)] {
        let walked = walk(&namespace, qname, qtype).await.unwrap();
        let state = validation(&walked);
        assert!(matches!(state, Validation::Bogus(_)), "{qname}: {state:?}");
        assert_eq!(unused(&slot), None, "{qname}");
    }
    assert!(!withdraws.has_changed().unwrap());
    assert_eq!(scratch.root.queries(), 0);
}

/// After a walk withdraws the copy, the copy of the book with the same serial and ZONEMD is
/// refused, and a load of the same copy, as a full transfer that an operator asks for, goes in.
/// The scratch root holds no ZONEMD, so the mark of the withdrawn copy is its serial and no
/// ZONEMD. Breaks: let the book put the withdrawn copy back. Refuse the load.
#[tokio::test]
async fn the_book_cannot_put_back_a_copy_that_the_walk_withdrew() {
    use crate::local_root::Stale;
    let scratch = Scratch::new().await;
    let records = with_broken_ds(records_of(&scratch.root_zone, &scratch.com_zone, true));
    let index = Arc::new(RootIndex::build(&records).unwrap());
    let slot = LocalRoot::new();
    let expiry = || Arc::new(Deadline::default()) as Arc<dyn CopyExpiry>;
    slot.install(Arc::clone(&index), expiry(), GENERATION, Origin::Load)
        .unwrap();
    let namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(unused(&slot), Some(Unused::Withdrawn));
    let next = CopyGeneration::new(2);
    let book = slot.install(Arc::clone(&index), expiry(), next, Origin::Book);
    assert!(matches!(book, Err(Stale::Withdrawn { .. })), "{book:?}");
    assert_eq!(unused(&slot), Some(Unused::Withdrawn));
    slot.install(index, expiry(), next, Origin::Load).unwrap();
    assert_eq!(unused(&slot), None);
}

/// The question is asked again only where a Bogus set of the answer is one that a failure of the
/// copy made Bogus. A failure in a step that left nothing in the answer, such as the denial of a
/// shortened name that the walk went past, does not ask it again where another set of the answer
/// is Bogus. Break: ask again on any Bogus set once the copy failed.
#[test]
fn only_a_bogus_set_of_the_answer_from_the_copy_asks_again() {
    use crate::chase::Judged;
    use tadoru_core::Fault;
    let judged = |owner: &str, validation| Judged {
        by: None,
        owner: name(owner),
        class: Class::IN,
        rtype: Some(RecordType::A),
        validation,
        ttl: None,
        negative: None,
        proof: tadoru_core::Evidence::default(),
        spans: None,
    };
    let bogus = Validation::Bogus(Fault::Signature);
    let anchors = Signed::around_now(".").anchor();
    let mut judging = Judging::new(&validator(anchors), &name("www.com"), None);
    judging.copy_failed = vec![judged("passed.com", bogus)];
    judging.sets = vec![judged("www.com", bogus)];
    assert!(!super::withdraw::asks_again(&judging));
    judging.sets.push(judged("passed.com", bogus));
    assert!(super::withdraw::asks_again(&judging));
    judging.sets = vec![judged("passed.com", Validation::Secure)];
    assert!(!super::withdraw::asks_again(&judging));
}

/// Copy B takes the place of the broken copy A before the failure of A is judged. A left a Bogus
/// link of `com`. The failure of A then withdraws nothing, but drops that link, and the question
/// asked again is Secure from B, with nothing sent to a root address. Break: flush nothing for a
/// copy that left force.
#[tokio::test]
async fn a_copy_replaced_before_its_failure_drops_what_it_left() {
    use crate::chain::{Above, Grounds, Link};
    use crate::iterate::Withdraw;
    let scratch = Scratch::new().await;
    let slot = scratch.broken_slot();
    let anchors = validator(scratch.root_zone.anchor());
    let namespace = scratch.primed(&slot, Some(Arc::clone(&anchors)));
    let broken = namespace.iteration.copy_in_force().unwrap();
    let link = Link::Bogus(tadoru_core::Fault::Signature);
    let (lives, now) = (Duration::from_secs(60), std::time::Instant::now());
    let held = anchors
        .chain
        .insert(name("com"), link, lives, Above::Anchor, Grounds::NONE, now);
    assert!(held, "the Bogus link that A left");
    let expiry = Arc::new(Deadline::default()) as Arc<dyn CopyExpiry>;
    let next = CopyGeneration::new(2);
    slot.install(scratch.index(true), expiry, next, Origin::Load)
        .unwrap();
    let bogus = Validation::Bogus(tadoru_core::Fault::Signature);
    let done = namespace
        .iteration
        .withdraw_copy(&ds_failure(broken), bogus);
    assert_eq!(done, Withdraw::Left);
    assert_eq!(unused(&slot), None, "B stays in force");
    let walked = walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(validation(&walked), Validation::Secure);
    assert_eq!(scratch.root.queries(), 0);
}

/// With the copy in force, a walk whose own name is a name of a forward is refused before the copy
/// is read: nothing is spent, and no server is asked. The probe of the suffix of a forward reads
/// the copy neither, and gives one empty state. The copy holds no alias, so the cut inside a reply
/// of the copy is not reachable, and the reader, the check of a chain and the hedge test it.
/// Control: a public name walks on the copy as before. Breaks: drop the check at the entry of
/// `walk` (the copy answers, which spends one). Drop the check at the top of `probe` (the probe of
/// the copy adds its state).
#[tokio::test]
async fn a_name_of_a_forward_does_not_read_the_copy() {
    let scratch = Scratch::new().await;
    let (slot, _) = scratch.slot(true);
    let mut namespace = scratch.primed(&slot, Some(validator(scratch.root_zone.anchor())));
    namespace.iteration = namespace
        .iteration
        .with_forwarded(vec![name("corp.com"), name("net")]);
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut spent = Walk::new(Limits::default());
    let request = Request::new(Question {
        name: name("x.corp.com"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let refused = namespace
        .iteration
        .walk(&mut spent, &request, deadline, None)
        .await;
    assert!(
        matches!(&refused, Err(IterationError::PrivateName { .. })),
        "{:?}",
        refused.as_ref().err()
    );
    assert_eq!(spent.spent().queries, 0, "the copy was not read");
    let states = namespace.iteration.probe(&name("net"), deadline).await;
    assert_eq!(states, vec![None]);
    assert_eq!(scratch.root.queries() + scratch.com.queries(), 0);

    let walked = walk(&namespace, "www.com", RecordType::A).await.unwrap();
    assert_eq!(validation(&walked), Validation::Secure);
    assert_eq!(scratch.root.queries(), 0);
}
