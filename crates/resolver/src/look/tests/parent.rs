use std::sync::Arc;
use std::time::Duration;

use dns_proto::{Dnskey, Ds, Nsec, Nsec3, Nsec3Hash, Ttl, TypeBitmap};
use tadoru_core::{ClockGate, Fault};
use tokio::sync::mpsc;

use super::*;
use crate::chain::{Above, Grounds, Link};
use crate::chase::Validator;
use crate::chase::testing::Signed;

const APEX: &str = "child.parent.test";

/// The signed zones above the apex.
struct Chain {
    root: Signed,
    test: Signed,
    parent: Signed,
}

impl Chain {
    fn new() -> Self {
        Self {
            root: Signed::around_now("."),
            test: Signed::around_now("test"),
            parent: Signed::around_now("parent.test"),
        }
    }

    fn validator(&self) -> Arc<Validator> {
        let clock = ClockGate::new(
            std::time::UNIX_EPOCH,
            std::time::Instant::now(),
            Duration::ZERO,
        );
        clock.witness();
        Arc::new(Validator {
            anchors: Arc::new(crate::anchors::Anchors::new(self.root.anchor())),
            chain: Arc::new(crate::chain::Chain::default()),
            clock: Arc::new(clock),
            grace_names: Vec::new(),
            negative: Arc::default(),
            support: crate::keys::Support::default(),
            failure_ttl: Duration::from_secs(60),
            aggressive: true,
        })
    }

    fn root_server(&self) -> Server {
        let mut records = vec![ns(".", "r.test")];
        records.extend(self.root.key_set());
        records.extend(self.root.sign(vec![self.test.ds()]));
        Server::default()
            .holds(".", records)
            .refers("test", &[("ns.test", &[v4(2)])])
    }

    fn test_server(&self, signed_parent: bool) -> Server {
        let mut records = test_records();
        records.extend(self.test.key_set());
        let mut server = Server::default();
        if signed_parent {
            records.extend(self.test.sign(vec![self.parent.ds()]));
        } else {
            let proof = self.no_ds(&self.test, "parent.test", "z.test");
            server.denials.push(("parent.test", RecordType::DS, proof));
        }
        server.holds("test", records).refers(
            "parent.test",
            &[("ns1.parent.test", &[v4(3)]), ("ns2.parent.test", &[v4(4)])],
        )
    }

    /// The signed SOA of `zone` and the signed NSEC that shows no DS set at `owner`.
    fn no_ds(&self, zone: &Signed, owner: &str, next: &str) -> Vec<Record<'static>> {
        self.denied(zone, owner, next, &[RecordType::NS])
    }

    /// The signed SOA of `zone` and the signed NSEC of `owner`, which holds `types`.
    fn denied(
        &self,
        zone: &Signed,
        owner: &str,
        next: &str,
        types: &[RecordType],
    ) -> Vec<Record<'static>> {
        let apex = zone.apex.to_string();
        let types = [types, &[RecordType::NSEC, RecordType::RRSIG]].concat();
        let nsec = record(
            owner,
            RData::Nsec(Nsec {
                next_domain_name: name(next),
                type_bit_maps: TypeBitmap::from_types(&types),
            }),
        );
        let mut proof = zone.sign(vec![soa(apex.trim_end_matches('.'))]);
        proof.extend(zone.sign(vec![nsec]));
        proof
    }

    async fn namespace(
        &self,
        signed_parent: bool,
        parent: Server,
        validator: Arc<Validator>,
    ) -> Namespace {
        let mut namespace = Namespace::serve(vec![
            (vec![v4(1)], Some(self.root_server())),
            (vec![v4(2)], Some(self.test_server(signed_parent))),
            (vec![v4(3), v4(5), v6(3)], Some(parent.clone())),
            (vec![v4(4)], Some(parent)),
        ])
        .await;
        namespace.walk = namespace.walk.clone().with_validator(validator);
        namespace
    }

    /// The server of the parent, which refers the apex with `proofs`.
    fn parent_server(&self, ds: Vec<Record<'static>>, proofs: Vec<Record<'static>>) -> Server {
        let mut records = parent_records(&["ns1.parent.test", "ns2.parent.test"]);
        records.extend(self.parent.key_set());
        records.extend(ds);
        let mut server = Server::default()
            .holds("parent.test", records)
            .refers(APEX, &[("ns.child.parent.test", &[v4(6)])]);
        server.proofs.push((APEX, proofs));
        server
    }
}

/// The TTL of an address whose DS sets were all judged, with `seconds` as the largest one.
fn signed_for(seconds: u32) -> DsTtl {
    DsTtl {
        largest: Some(Ttl::new(seconds).expect("a TTL")),
        not_known: false,
    }
}

/// More signatures over one set than the count of its TTL takes.
fn too_many_ttls() -> Vec<u32> {
    (0..9).map(|at| 3_600 + at).collect()
}

fn child_ds() -> Record<'static> {
    Signed::around_now(APEX).ds()
}

/// Look up the parent of the apex, and take what each of its addresses says.
async fn replies(
    chain: &Chain,
    signed_parent: bool,
    parent: Server,
) -> (Vec<ParentReply>, ParentServers) {
    let mut namespace = chain
        .namespace(signed_parent, parent, chain.validator())
        .await;
    answers_of(&mut namespace).await
}

async fn answers_of(namespace: &mut Namespace) -> (Vec<ParentReply>, ParentServers) {
    let found = namespace.look(APEX).await.expect("a parent");
    let (sent, mut received) = mpsc::channel(16);
    let budget = LookBudget::new(LOOK_SENDS);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let apex = name(APEX);
    namespace
        .walk
        .parent_answers(&found, &apex, &budget, deadline, sent)
        .await
        .expect("a validator");
    let mut all = Vec::new();
    while let Some(reply) = received.recv().await {
        all.push(reply);
    }
    all.sort_by_key(|reply| reply.address);
    (all, found)
}

fn ds_of(record: &Record<'static>) -> Ds<'static> {
    match &record.rdata {
        RData::Ds(ds) => ds.clone(),
        other => panic!("not a DS: {other:?}"),
    }
}

#[tokio::test]
async fn a_signed_ds_set_is_named_by_each_address() {
    let chain = Chain::new();
    let ds = child_ds();
    let signed = chain.parent.sign(vec![ds.clone()]);
    let parent = chain.parent_server(signed.clone(), signed);
    let (all, found) = replies(&chain, true, parent).await;
    assert_eq!(all.len(), found.addresses().len());
    for reply in &all {
        let names = DsAnswer::Names(vec![ds_of(&ds)]);
        assert_eq!(reply.ds, names, "{reply:?}");
        assert_eq!(reply.referred, Some(names), "{reply:?}");
        assert!(matches!(reply.delegated, Delegated::Referral { .. }));
        assert_eq!(reply.ttl, signed_for(3_600));
    }
}

/// Break: read a proof that the DS set is absent as silence, or the other way round.
#[tokio::test]
async fn a_proof_that_no_ds_set_exists_is_absent() {
    let chain = Chain::new();
    let proof = chain.no_ds(&chain.parent, APEX, "z.parent.test");
    let mut parent = chain.parent_server(Vec::new(), proof.clone());
    parent.denials.push((APEX, RecordType::DS, proof));
    let (all, _) = replies(&chain, true, parent).await;
    for reply in &all {
        assert_eq!(reply.ds, DsAnswer::Absent, "{reply:?}");
        assert_eq!(reply.referred, None);
        assert_eq!(reply.ttl, DsTtl::default());
    }
}

/// Break: take a set that no key of the parent signed.
#[tokio::test]
async fn a_ds_set_that_another_key_signed_is_silent() {
    let chain = Chain::new();
    let other = Signed::around_now("parent.test");
    let signed = other.sign(vec![child_ds()]);
    let parent = chain.parent_server(signed.clone(), signed);
    let (all, _) = replies(&chain, true, parent).await;
    for reply in &all {
        assert_eq!(reply.ds, DsAnswer::Silent, "{reply:?}");
        assert_eq!(reply.referred, Some(DsAnswer::Silent));
        assert_eq!(reply.ttl, DsTtl::default());
    }
}

#[tokio::test]
async fn a_ds_set_with_too_many_records_says_so() {
    let chain = Chain::new();
    let many: Vec<_> = (0..33).map(|_| child_ds()).collect();
    let signed = chain.parent.sign(many);
    let parent = chain.parent_server(signed.clone(), Vec::new());
    let (all, _) = replies(&chain, true, parent).await;
    for reply in &all {
        assert_eq!(reply.ds, DsAnswer::TooMany, "{reply:?}");
    }
}

/// Break: take a plain answer for a proof where the parent is signed, or call a proved unsigned
/// parent silent.
#[tokio::test]
async fn a_parent_proved_unsigned_says_absent_unsigned() {
    let chain = Chain::new();
    let parent = chain.parent_server(Vec::new(), Vec::new());
    let (all, _) = replies(&chain, false, parent).await;
    for reply in &all {
        assert_eq!(reply.ds, DsAnswer::AbsentUnsigned, "{reply:?}");
    }
}

/// Break: read a server that says nothing as a server with no DS set.
#[tokio::test]
async fn a_silent_address_of_the_parent_is_silent() {
    let chain = Chain::new();
    let signed = chain.parent.sign(vec![child_ds()]);
    let parent = chain.parent_server(signed, Vec::new());
    let mut namespace = Namespace::serve(vec![
        (vec![v4(1)], Some(chain.root_server())),
        (vec![v4(2)], Some(chain.test_server(true))),
        (vec![v4(3), v4(5), v6(3)], Some(parent)),
        (vec![v4(4)], None),
    ])
    .await;
    namespace.walk = namespace.walk.clone().with_validator(chain.validator());
    let found = namespace.look(APEX).await.expect("a parent");
    let (sent, mut received) = mpsc::channel(16);
    let apex = name(APEX);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    namespace
        .walk
        .parent_answers(&found, &apex, &LookBudget::new(LOOK_SENDS), deadline, sent)
        .await
        .expect("a validator");
    let mut silent = None;
    while let Some(reply) = received.recv().await {
        if reply.address == v4(4) {
            silent = Some(reply);
        }
    }
    let silent = silent.expect("a reply for each address");
    assert_eq!(silent.ds, DsAnswer::Silent);
    assert_eq!(silent.delegated, Delegated::Unknown);
}

/// Break: take a negative trust anchor of the server into the look.
#[tokio::test]
async fn a_negative_trust_anchor_does_not_apply() {
    let chain = Chain::new();
    let ds = child_ds();
    let signed = chain.parent.sign(vec![ds.clone()]);
    let parent = chain.parent_server(signed, Vec::new());
    let validator = chain.validator();
    let entry = tadoru_core::NegativeAnchor::new(
        name("parent.test"),
        std::time::SystemTime::now() + Duration::from_secs(3_600),
        None,
        true,
    );
    let list = tadoru_core::NegativeAnchors::new(vec![entry]);
    validator.negative.store(Arc::new(list));
    let mut namespace = chain.namespace(true, parent, validator).await;
    let (all, _) = answers_of(&mut namespace).await;
    let names = DsAnswer::Names(vec![ds_of(&ds)]);
    assert!(all.iter().all(|reply| reply.ds == names), "{all:?}");
}

/// Break: take a DS set of an unsigned parent for a proof of anything.
#[tokio::test]
async fn a_ds_set_of_a_parent_proved_unsigned_is_silent() {
    let chain = Chain::new();
    let parent = chain.parent_server(vec![child_ds()], Vec::new());
    let (all, _) = replies(&chain, false, parent).await;
    for reply in &all {
        assert_eq!(reply.ds, DsAnswer::Silent, "{reply:?}");
        assert_eq!(reply.ttl, DsTtl::default());
    }
}

/// Break: read the referral only where the DS question gave no set, or the other way round.
#[tokio::test]
async fn the_ds_set_of_a_referral_is_judged_beside_the_direct_answer() {
    let chain = Chain::new();
    let ds = child_ds();
    let referral = chain.parent.sign(vec![ds.clone()]);
    let mut parent = chain.parent_server(Vec::new(), referral);
    let proof = chain.no_ds(&chain.parent, APEX, "z.parent.test");
    parent.denials.push((APEX, RecordType::DS, proof));
    let (all, _) = replies(&chain, true, parent).await;
    for reply in &all {
        assert_eq!(reply.ds, DsAnswer::Absent, "{reply:?}");
        assert_eq!(reply.referred, Some(DsAnswer::Names(vec![ds_of(&ds)])));
        assert_eq!(reply.ttl, signed_for(3_600));
    }
}

/// A budget that ends before the last address, and one for all.
/// Break: an address that was not asked reads as one that is silent.
#[tokio::test]
async fn a_budget_that_ends_early_leaves_an_address_not_asked() {
    let chain = Chain::new();
    let parent = chain.parent_server(Vec::new(), Vec::new());
    for (sends, is_whole) in [(5, false), (LOOK_SENDS, true)] {
        let namespace = chain
            .namespace(true, parent.clone(), chain.validator())
            .await;
        let found = namespace.look(APEX).await.expect("a parent");
        let (sent, mut received) = mpsc::channel(16);
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let delivery = namespace
            .walk
            .parent_answers(&found, &name(APEX), &LookBudget::new(sends), deadline, sent)
            .await
            .expect("a validator");
        assert_eq!(delivery, Delivery::Whole);
        let mut asked = Vec::new();
        while let Some(reply) = received.recv().await {
            asked.push(reply.all_asked);
        }
        assert_eq!(asked.len(), found.addresses().len());
        assert_eq!(asked.iter().all(|&all| all), is_whole, "{sends}: {asked:?}");
    }
}

/// Break: ask the chain questions, or the addresses, with no send taken.
#[tokio::test]
async fn the_answers_send_no_more_than_the_budget() {
    let chain = Chain::new();
    let signed = chain.parent.sign(vec![child_ds()]);
    let parent = chain.parent_server(signed.clone(), signed);
    for few in [0, 1, 5, 9] {
        let namespace = chain
            .namespace(true, parent.clone(), chain.validator())
            .await;
        let found = namespace.look(APEX).await.expect("a parent");
        let before = namespace.heard.load(Ordering::SeqCst);
        let (sent, mut received) = mpsc::channel(16);
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let budget = LookBudget::new(few);
        namespace
            .walk
            .parent_answers(&found, &name(APEX), &budget, deadline, sent)
            .await
            .expect("a validator");
        let mut silent = 0;
        while let Some(reply) = received.recv().await {
            silent += usize::from(matches!(reply.ds, DsAnswer::Silent | DsAnswer::Unjudged));
        }
        assert!(
            namespace.heard.load(Ordering::SeqCst) - before <= few,
            "{few}"
        );
        assert_eq!(silent, found.addresses().len(), "{few}");
    }
}

/// Break: take a signature of a zone above the parent for one of the parent.
#[tokio::test]
async fn a_ds_set_that_the_zone_above_the_parent_signed_is_silent() {
    let chain = Chain::new();
    let signed = chain.test.sign(vec![child_ds()]);
    let parent = chain.parent_server(signed, Vec::new());
    let (all, _) = replies(&chain, true, parent).await;
    for reply in &all {
        assert_eq!(reply.ds, DsAnswer::Silent, "{reply:?}");
        assert_eq!(reply.ttl, DsTtl::default());
    }
}

/// Break: take an empty answer with no SOA of the parent for a proof.
#[tokio::test]
async fn a_denial_of_an_unsigned_parent_needs_the_soa_of_the_parent() {
    let chain = Chain::new();
    for authority in [Vec::new(), vec![soa("test")]] {
        let mut parent = chain.parent_server(Vec::new(), Vec::new());
        parent.denials.push((APEX, RecordType::DS, authority));
        let (all, _) = replies(&chain, false, parent).await;
        for reply in &all {
            assert_eq!(reply.ds, DsAnswer::Silent, "{reply:?}");
        }
    }
}

/// Break: read a server that holds the apex too as a referral.
#[tokio::test]
async fn a_server_of_the_parent_that_holds_the_apex_serves_it() {
    let chain = Chain::new();
    let mut parent = chain.parent_server(chain.parent.sign(vec![child_ds()]), Vec::new());
    parent.zones.push(APEX);
    parent.records.push(ns(APEX, "ns.child.parent.test"));
    let (all, _) = replies(&chain, true, parent).await;
    for reply in &all {
        assert_eq!(reply.delegated, Delegated::ServesZone, "{reply:?}");
    }
}

/// Each address of `parent` says `expected` to the DS question.
async fn each_says(chain: &Chain, signed_parent: bool, parent: Server, expected: &DsAnswer) {
    let (all, found) = replies(chain, signed_parent, parent).await;
    assert_eq!(all.len(), found.addresses().len());
    for reply in &all {
        assert_eq!(reply.ds, *expected, "{reply:?}");
    }
}

/// `record` in the class CH.
fn of_class_ch(record: &Record<'static>) -> Record<'static> {
    let mut record = record.clone();
    record.class = dns_proto::Class::CH;
    record
}

/// Break: take the records of another class for the DS set of a referral.
#[tokio::test]
async fn a_record_of_another_class_hides_no_ds_set_of_a_referral() {
    let chain = Chain::new();
    let ds = child_ds();
    let signed = chain.parent.sign(vec![ds.clone()]);
    for at in 0..signed.len() {
        let mut referral = signed.clone();
        referral.push(of_class_ch(&signed[at]));
        let mut parent = chain.parent_server(Vec::new(), referral);
        let proof = chain.no_ds(&chain.parent, APEX, "z.parent.test");
        parent.denials.push((APEX, RecordType::DS, proof));
        let (all, _) = replies(&chain, true, parent).await;
        for reply in &all {
            let names = DsAnswer::Names(vec![ds_of(&ds)]);
            assert_eq!(reply.referred, Some(names), "{at}: {reply:?}");
        }
    }
}

/// Break: take a SOA of another class for the SOA of the parent.
#[tokio::test]
async fn a_soa_of_another_class_proves_nothing_for_an_unsigned_parent() {
    let chain = Chain::new();
    let mut parent = chain.parent_server(Vec::new(), Vec::new());
    let other = of_class_ch(&soa("parent.test"));
    parent.denials.push((APEX, RecordType::DS, vec![other]));
    each_says(&chain, false, parent, &DsAnswer::Silent).await;
}

/// Break: take a DS set that a wildcard of the parent made for the DS set of the apex.
#[tokio::test]
async fn a_ds_set_that_a_wildcard_made_is_silent() {
    let chain = Chain::new();
    let mut wild = child_ds();
    wild.name = name("*.parent.test");
    let mut expanded = chain.parent.sign(vec![wild]);
    for record in &mut expanded {
        record.name = name(APEX);
    }
    let mut parent = chain.parent_server(expanded, Vec::new());
    let proof = chain.no_ds(&chain.parent, "a.parent.test", "z.parent.test");
    parent.denials.push((APEX, RecordType::DS, proof));
    each_says(&chain, true, parent, &DsAnswer::Silent).await;
}

/// The hash of `owner` under an empty salt with no iteration, in base32hex.
fn hashed(owner: &str) -> String {
    const DIGITS: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let hash = crate::nsec3::nsec3_hash(&name(owner), &[], 0).expect("a hash");
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0u32);
    for byte in hash {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(DIGITS[((buffer >> bits) & 31) as usize]));
        }
    }
    out
}

/// The hash that follows `hash`, so that the record of `hash` covers no other name.
fn just_after(hash: &str) -> String {
    const DIGITS: &str = "0123456789abcdefghijklmnopqrstuv";
    let (front, last) = hash.split_at(hash.len() - 1);
    let at = DIGITS.find(last).expect("a digit of base32hex");
    let next = DIGITS.get(at + 1..at + 2).expect("not the last digit");
    format!("{front}{next}")
}

fn nsec3(flags: u8, owner: &str, next: &str, types: &[RecordType]) -> Record<'static> {
    let next = Nsec3::hash_from_base32hex(next.as_bytes()).expect("a hash");
    let types = TypeBitmap::from_types(types);
    let data = Nsec3::new(Nsec3Hash::SHA1, flags, 0, Vec::new(), next, types).expect("an NSEC3");
    record(&format!("{owner}.parent.test"), RData::Nsec3(data))
}

/// Break: take an opt-out span of the parent for silence, or take a span with no closest encloser.
#[tokio::test]
async fn an_opt_out_span_of_the_parent_says_absent() {
    let chain = Chain::new();
    let soa = chain.parent.sign(vec![soa("parent.test")]);
    let apex_of_parent = hashed("parent.test");
    let types = [RecordType::NS, RecordType::SOA, RecordType::RRSIG];
    let encloser = chain.parent.sign(vec![nsec3(
        0,
        &apex_of_parent,
        &just_after(&apex_of_parent),
        &types,
    )]);
    let cover = chain.parent.sign(vec![nsec3(
        1,
        "00000000000000000000000000000000",
        "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv",
        &[],
    )]);
    for (proof, expected) in [
        (
            [soa.clone(), encloser, cover.clone()].concat(),
            DsAnswer::Absent,
        ),
        ([soa, cover].concat(), DsAnswer::Silent),
    ] {
        let mut parent = chain.parent_server(Vec::new(), Vec::new());
        parent.denials.push((APEX, RecordType::DS, proof));
        each_says(&chain, true, parent, &expected).await;
    }
}

/// An address denies the cut where it says so and the parent signs that no NS set is there: the name does
/// not exist, it is above another name, or it has other data. A delegation with no DS set, an opt-out span,
/// and a parent with no signature show no such thing.
/// Breaks: each absence of a DS set denies the cut. The answer to the NS question alone does. The proof
/// alone does. The name of an earlier owner with an NS set counts as the cut.
#[tokio::test]
async fn only_a_signed_proof_of_no_ns_set_denies_the_cut() {
    let chain = Chain::new();
    let nsec = |owner: &str, next: &str, types: &[RecordType]| {
        chain.denied(&chain.parent, owner, next, types)
    };
    let (soa_ns, ns_alone) = ([RecordType::SOA, RecordType::NS], [RecordType::NS]);
    let whole = nsec("parent.test", "z.parent.test", &soa_ns);
    // The name before the apex is a delegation of its own. The SOA is in the first proof already.
    let mut after_a_cut = nsec("b.parent.test", "z.parent.test", &ns_alone);
    after_a_cut.extend_from_slice(&nsec("parent.test", "b.parent.test", &soa_ns)[2..]);
    let of_parent = hashed("parent.test");
    let hash = hashed(APEX);
    let encloser = nsec3(0, &of_parent, &just_after(&of_parent), &soa_ns);
    let with = |records: Vec<Record<'static>>| {
        let mut proof = chain.parent.sign(vec![soa("parent.test")]);
        for record in records {
            proof.extend(chain.parent.sign(vec![record]));
        }
        proof
    };
    let of_name = |types: &[RecordType]| with(vec![nsec3(0, &hash, &just_after(&hash), types)]);
    let span = |flags| {
        let (low, high) = ("0".repeat(32), "v".repeat(32));
        with(vec![encloser.clone(), nsec3(flags, &low, &high, &[])])
    };
    let absent = DsAnswer::Absent;
    let (denied, unknown) = (Delegated::Denied, Delegated::Unknown);
    for (case, is_gone, proof, ds, expected) in [
        ("no name", true, whole.clone(), &absent, &denied),
        ("after a cut", true, after_a_cut, &absent, &denied),
        (
            "other data",
            false,
            nsec(APEX, "z.parent.test", &[RecordType::A]),
            &absent,
            &denied,
        ),
        (
            "above a name",
            false,
            nsec("parent.test", "a.child.parent.test", &soa_ns),
            &absent,
            &denied,
        ),
        (
            "a cut with no DS",
            false,
            nsec(APEX, "z.parent.test", &ns_alone),
            &absent,
            &unknown,
        ),
        ("no name, hashed", true, span(0), &absent, &denied),
        (
            "other data, hashed",
            false,
            of_name(&[RecordType::A]),
            &absent,
            &denied,
        ),
        (
            "a cut, hashed",
            false,
            of_name(&ns_alone),
            &absent,
            &unknown,
        ),
        ("an opt-out span", false, span(1), &absent, &unknown),
        (
            "no proof",
            true,
            vec![soa("parent.test")],
            &DsAnswer::Silent,
            &unknown,
        ),
    ] {
        let mut parent = chain.parent_server(Vec::new(), Vec::new());
        // The server knows no delegation of the apex, so it denies the NS set.
        parent.referrals.clear();
        for qtype in [RecordType::DS, RecordType::NS] {
            parent.denials.push((APEX, qtype, proof.clone()));
            if is_gone {
                parent.gone.push((APEX, qtype));
            }
        }
        let (all, found) = replies(&chain, true, parent.clone()).await;
        assert_eq!(all.len(), found.addresses().len(), "{case}");
        for reply in &all {
            assert_eq!((&reply.ds, &reply.delegated), (ds, expected), "{case}");
        }
        parent.failing.push((APEX, RecordType::NS));
        let (all, _) = replies(&chain, true, parent).await;
        for reply in &all {
            assert_eq!((&reply.ds, &reply.delegated), (ds, &unknown), "{case}");
        }
    }

    // With no reply to the NS question, nothing says what the address refers to.
    let mut mute = chain.parent_server(Vec::new(), Vec::new());
    mute.gone.push((APEX, RecordType::DS));
    mute.denials.push((APEX, RecordType::DS, whole.clone()));
    mute.mute.push((APEX, RecordType::NS));
    let (all, _) = replies(&chain, true, mute).await;
    for reply in &all {
        assert_eq!((&reply.ds, &reply.delegated), (&absent, &unknown));
    }

    let mut unsigned = chain.parent_server(Vec::new(), Vec::new());
    unsigned.referrals.clear();
    let (all, _) = replies(&chain, false, unsigned).await;
    for reply in &all {
        let says = (&reply.ds, &reply.delegated);
        assert_eq!(says, (&DsAnswer::AbsentUnsigned, &unknown));
    }

    // One server still sends the referral that the signed records do not have.
    let mut old = chain.parent_server(Vec::new(), Vec::new());
    old.gone.push((APEX, RecordType::DS));
    old.denials.push((APEX, RecordType::DS, whole));
    let (all, _) = replies(&chain, true, old).await;
    let refers = |reply: &ParentReply| matches!(reply.delegated, Delegated::Referral { .. });
    assert!(all.iter().all(refers), "{all:?}");
}

/// Break: take a signature that ended.
#[tokio::test]
async fn a_ds_set_whose_signature_ended_is_silent() {
    let chain = Chain::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970");
    let now = u32::try_from(now.as_secs()).expect("before 2106");
    let signed = chain
        .parent
        .sign_within(vec![child_ds()], (now - 7_200, now - 3_600));
    let parent = chain.parent_server(signed, Vec::new());
    each_says(&chain, true, parent, &DsAnswer::Silent).await;
}

/// Break: take a reply with no AA.
#[tokio::test]
async fn a_ds_reply_with_no_aa_is_not_judged() {
    let chain = Chain::new();
    let signed = chain.parent.sign(vec![child_ds()]);
    let mut parent = chain.parent_server(signed, Vec::new());
    parent.lame.push((APEX, RecordType::DS));
    each_says(&chain, true, parent, &DsAnswer::Unjudged).await;
}

/// Break: take an NXDOMAIN with no proof for a proof, or one with a proof for silence.
#[tokio::test]
async fn an_nxdomain_says_absent_only_with_its_proof() {
    let chain = Chain::new();
    let proof = chain.no_ds(&chain.parent, "parent.test", "z.parent.test");
    let unsigned = vec![soa("parent.test")];
    for (authority, expected) in [(proof, DsAnswer::Absent), (unsigned, DsAnswer::Silent)] {
        let mut parent = chain.parent_server(Vec::new(), Vec::new());
        parent.gone.push((APEX, RecordType::DS));
        parent.denials.push((APEX, RecordType::DS, authority));
        each_says(&chain, true, parent, &expected).await;
    }
}

/// Break: take an answer with a CNAME for a DS answer.
#[tokio::test]
async fn a_cname_in_the_answer_is_not_judged() {
    let chain = Chain::new();
    let alias = record(APEX, RData::Cname(name("other.parent.test")));
    let mut signed = chain.parent.sign(vec![alias]);
    signed.extend(chain.parent.sign(vec![child_ds()]));
    // The server gives the CNAME to the DS question.
    let mut parent = chain.parent_server(signed, Vec::new());
    parent.aliased.push(APEX);
    each_says(&chain, true, parent, &DsAnswer::Unjudged).await;
}

/// Break: take the answer of the child for the answer of the parent.
#[tokio::test]
async fn an_answer_that_the_child_signed_is_silent() {
    let chain = Chain::new();
    let child = Signed::around_now(APEX);
    let proof = chain.no_ds(&child, APEX, "z.child.parent.test");
    let mut parent = chain.parent_server(Vec::new(), Vec::new());
    parent.zones.push(APEX);
    parent.records.extend(child.key_set());
    parent.denials.push((APEX, RecordType::DS, proof));
    each_says(&chain, true, parent, &DsAnswer::Silent).await;
}

/// Break: judge with the chain store of the server.
#[tokio::test]
async fn a_link_that_the_server_holds_takes_no_part() {
    let chain = Chain::new();
    let ds = child_ds();
    let signed = chain.parent.sign(vec![ds.clone()]);
    let parent = chain.parent_server(signed, Vec::new());
    let validator = chain.validator();
    let stored = validator.chain.insert(
        name("parent.test"),
        Link::Bogus(Fault::DnskeyMissing),
        Duration::from_secs(3_600),
        Above::Anchor,
        Grounds::NONE,
        std::time::Instant::now(),
    );
    assert!(stored);
    let mut namespace = chain.namespace(true, parent, validator).await;
    let (all, _) = answers_of(&mut namespace).await;
    let names = DsAnswer::Names(vec![ds_of(&ds)]);
    assert!(all.iter().all(|reply| reply.ds == names), "{all:?}");
}

/// Break: judge under a clock that nobody confirmed.
#[tokio::test]
async fn under_an_unconfirmed_clock_no_answer_is_judged() {
    let chain = Chain::new();
    let signed = chain.parent.sign(vec![child_ds()]);
    let parent = chain.parent_server(signed.clone(), signed);
    let mut validator = Arc::unwrap_or_clone(chain.validator());
    let day = Duration::from_secs(86_400);
    let gate = ClockGate::new(std::time::UNIX_EPOCH, std::time::Instant::now(), day);
    validator.clock = Arc::new(gate);
    let mut namespace = chain.namespace(true, parent, Arc::new(validator)).await;
    let (all, _) = answers_of(&mut namespace).await;
    for reply in &all {
        assert_eq!(reply.ds, DsAnswer::Unjudged, "{reply:?}");
        assert_eq!(reply.referred, Some(DsAnswer::Unjudged));
        assert_eq!(reply.ttl, DsTtl::default());
        assert!(matches!(reply.delegated, Delegated::Referral { .. }));
    }
}

/// The DS set of the apex with one signature for each of these original TTLs.
fn signed_with(chain: &Chain, ds: &Record<'static>, ttls: &[u32]) -> Vec<Record<'static>> {
    let mut records = vec![ds.clone()];
    records.extend(
        ttls.iter()
            .map(|&ttl| chain.parent.signature(vec![ds.clone()], ttl)),
    );
    records
}

/// Signatures over another set than `ds`, so each one fails under the tag of the key of the parent.
fn failing(chain: &Chain, ds: &Record<'static>, count: u32) -> Vec<Record<'static>> {
    let mut wrong = ds.clone();
    wrong.rdata = Signed::around_now("parent.test").ds().rdata;
    (0..count)
        .map(|at| chain.parent.signature(vec![wrong.clone()], 3_600 + at))
        .collect()
}

/// Break: take the TTL of the first signature that verifies, or give no word where a bound ends
/// the count.
#[tokio::test]
async fn the_largest_ttl_is_that_of_each_signature_that_verifies() {
    let chain = Chain::new();
    let ds = child_ds();
    let large = signed_for(7_200);
    let not_known = DsTtl {
        largest: None,
        not_known: true,
    };
    for (ttls, expected) in [
        (vec![3_600, 7_200], large),
        (vec![7_200, 3_600], large),
        (too_many_ttls(), not_known),
    ] {
        let signed = signed_with(&chain, &ds, &ttls);
        let parent = chain.parent_server(signed, Vec::new());
        let (all, _) = replies(&chain, true, parent).await;
        for reply in &all {
            let names = DsAnswer::Names(vec![ds_of(&ds)]);
            assert_eq!(reply.ds, names, "{reply:?}");
            assert_eq!(reply.ttl, expected, "{ttls:?}");
        }
    }
}

/// The direct answer has a TTL of 14 days, and the referral has one that nobody knows. Then the same
/// the other way round.
/// Break: an unknown TTL deletes the known one, or hides behind it.
#[tokio::test]
async fn an_unknown_ttl_stands_beside_a_known_one() {
    let chain = Chain::new();
    let ds = child_ds();
    let days = 14 * 86_400;
    let known = signed_with(&chain, &ds, &[days]);
    let unknown = signed_with(&chain, &ds, &too_many_ttls());
    for (direct, referral) in [(&known, &unknown), (&unknown, &known)] {
        let parent = chain.parent_server(direct.clone(), referral.clone());
        let (all, _) = replies(&chain, true, parent).await;
        for reply in &all {
            let expected = DsTtl {
                not_known: true,
                ..signed_for(days)
            };
            assert_eq!(reply.ttl, expected, "{reply:?}");
        }
    }
}

/// Break: take the TTL of the DNSKEY set from the store, which keeps no set with a TTL of 0.
#[tokio::test]
async fn a_key_set_with_a_ttl_of_0_still_gives_the_ttl_of_the_ds_set() {
    let chain = Chain::new();
    let signed = chain.parent.sign(vec![child_ds()]);
    let mut parent = chain.parent_server(signed, Vec::new());
    for record in &mut parent.records {
        let keys = matches!(&record.rdata, RData::Rrsig(rrsig)
            if rrsig.type_covered() == RecordType::DNSKEY);
        if keys || record.record_type() == RecordType::DNSKEY {
            record.ttl = Ttl::ZERO;
        }
    }
    let (all, _) = replies(&chain, true, parent).await;
    for reply in &all {
        assert!(matches!(reply.ds, DsAnswer::Names(_)), "{reply:?}");
        assert_eq!(reply.ttl, signed_for(3_600));
    }
}

/// Something came for the DS question, and it is no reply to it. It is not known what the parent has.
/// Break: it reads as silence.
#[tokio::test]
async fn a_reply_to_another_question_is_not_judged() {
    let chain = Chain::new();
    let mut parent = chain.parent_server(chain.parent.sign(vec![child_ds()]), Vec::new());
    parent.astray.push((APEX, RecordType::DS));
    let (all, _) = replies(&chain, true, parent).await;
    for reply in &all {
        assert_eq!(reply.ds, DsAnswer::Unjudged, "{reply:?}");
        assert!(reply.all_asked, "{reply:?}");
    }
}

/// A server that fails says nothing of what it has.
/// Break: such a reply reads as silence.
#[tokio::test]
async fn a_failure_code_is_not_judged() {
    let chain = Chain::new();
    let signed = chain.parent.sign(vec![child_ds()]);
    let mut failing = chain.parent_server(signed, Vec::new());
    failing.failing.push((APEX, RecordType::DS));
    each_says(&chain, true, failing, &DsAnswer::Unjudged).await;
}

/// A server that refuses the DS question gives no resolver a DS set.
/// Break: a refusal reads as a reply that was not judged.
#[tokio::test]
async fn a_refusal_of_the_ds_question_is_silent() {
    let chain = Chain::new();
    let signed = chain.parent.sign(vec![child_ds()]);
    let mut parent = chain.parent_server(signed, Vec::new());
    parent.refusing.push((APEX, RecordType::DS));
    each_says(&chain, true, parent, &DsAnswer::Silent).await;
}

/// The check of one set takes eight calls, and here eight signatures fail before the good one.
/// Break: a check that stopped reads as silence.
#[tokio::test]
async fn a_set_that_spends_the_budget_is_not_judged() {
    let chain = Chain::new();
    let ds = child_ds();
    for (count, expected) in [
        (7, DsAnswer::Names(vec![ds_of(&ds)])),
        (8, DsAnswer::Unjudged),
    ] {
        let mut signed = failing(&chain, &ds, count);
        signed.extend(chain.parent.sign(vec![ds.clone()]));
        let parent = chain.parent_server(signed, Vec::new());
        each_says(&chain, true, parent, &expected).await;
    }
}

/// Break: judge a set of any size, or call one that is only past the limit silent.
#[tokio::test]
async fn a_ds_set_far_past_the_limit_is_not_judged() {
    let chain = Chain::new();
    for (count, expected) in [(64, DsAnswer::TooMany), (65, DsAnswer::Unjudged)] {
        let many: Vec<_> = (0..count).map(|_| child_ds()).collect();
        let parent = chain.parent_server(chain.parent.sign(many), Vec::new());
        each_says(&chain, true, parent, &expected).await;
    }
}

/// Break: take the judgment of a parent with more keys than any zone has.
#[tokio::test]
async fn a_parent_with_too_many_keys_is_not_judged() {
    let chain = Chain::new();
    let ds = child_ds();
    for (others, too_many) in [(15, false), (16, true)] {
        let mut keys = vec![record(
            "parent.test",
            RData::Dnskey(chain.parent.dnskey.clone()),
        )];
        keys.extend((0..others).map(|_| {
            let other: Dnskey<'static> = Signed::around_now("parent.test").dnskey;
            record("parent.test", RData::Dnskey(other))
        }));
        let signed = chain.parent.sign(vec![ds.clone()]);
        let mut parent = chain.parent_server(signed, Vec::new());
        parent.records.retain(|record| {
            record.record_type() != RecordType::DNSKEY
                && !matches!(&record.rdata, RData::Rrsig(rrsig)
                    if rrsig.type_covered() == RecordType::DNSKEY)
        });
        parent.records.extend(chain.parent.sign(keys));
        let expected = match too_many {
            true => DsAnswer::Unjudged,
            false => DsAnswer::Names(vec![ds_of(&ds)]),
        };
        each_says(&chain, true, parent, &expected).await;
    }
}

/// Break: hold the DS answer until the NS question is over.
#[tokio::test]
async fn a_silent_ns_question_hides_no_ds_answer() {
    let chain = Chain::new();
    let ds = child_ds();
    let signed = chain.parent.sign(vec![ds.clone()]);
    let mut parent = chain.parent_server(signed, Vec::new());
    parent.mute.push((APEX, RecordType::NS));
    let mut namespace = chain.namespace(true, parent, chain.validator()).await;
    let found = namespace.look(APEX).await.expect("a parent");
    // The NS question ends at the deadline of the look, and no earlier.
    namespace.walk.client = namespace
        .walk
        .client
        .clone()
        .with_timeout(Duration::from_secs(60));
    let (sent, mut received) = mpsc::channel(16);
    let apex = name(APEX);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let delivery = namespace
        .walk
        .parent_answers(&found, &apex, &LookBudget::new(LOOK_SENDS), deadline, sent)
        .await
        .expect("a validator");
    assert_eq!(delivery, Delivery::Whole);
    let mut all = Vec::new();
    while let Some(reply) = received.recv().await {
        all.push(reply);
    }
    assert_eq!(all.len(), found.addresses().len());
    for reply in &all {
        let names = DsAnswer::Names(vec![ds_of(&ds)]);
        assert_eq!(reply.ds, names, "{reply:?}");
        assert_eq!(reply.delegated, Delegated::Unknown);
        assert!(!reply.all_asked, "{reply:?}");
    }
}

/// Break: wait for room in the channel past the deadline.
#[tokio::test]
async fn a_full_channel_ends_the_delivery_at_the_deadline() {
    let chain = Chain::new();
    let signed = chain.parent.sign(vec![child_ds()]);
    let parent = chain.parent_server(signed, Vec::new());
    let namespace = chain.namespace(true, parent, chain.validator()).await;
    let found = namespace.look(APEX).await.expect("a parent");
    let (sent, mut received) = mpsc::channel(1);
    let apex = name(APEX);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let budget = LookBudget::new(LOOK_SENDS);
    let answers = namespace
        .walk
        .parent_answers(&found, &apex, &budget, deadline, sent);
    let delivery = tokio::time::timeout(Duration::from_secs(60), answers)
        .await
        .expect("an end")
        .expect("a validator");
    assert_eq!(delivery, Delivery::Part);
    assert!(received.try_recv().is_ok());
    assert!(received.try_recv().is_err());
}

/// Break: give no reply for an address that was never asked.
#[tokio::test]
async fn an_address_that_nobody_asked_gets_a_silent_reply() {
    let chain = Chain::new();
    let parent = chain.parent_server(Vec::new(), Vec::new());
    let namespace = chain.namespace(true, parent, chain.validator()).await;
    let found = namespace.look(APEX).await.expect("a parent");
    let before = namespace.heard.load(Ordering::SeqCst);
    let (sent, mut received) = mpsc::channel(16);
    let apex = name(APEX);
    let deadline = std::time::Instant::now();
    let budget = LookBudget::new(LOOK_SENDS);
    let delivery = namespace
        .walk
        .parent_answers(&found, &apex, &budget, deadline, sent)
        .await
        .expect("a validator");
    assert_eq!(delivery, Delivery::Whole);
    let mut all = Vec::new();
    while let Some(reply) = received.recv().await {
        all.push(reply);
    }
    assert_eq!(all.len(), found.addresses().len());
    let silent = |reply: &ParentReply| reply.ds == DsAnswer::Silent && !reply.all_asked;
    assert!(all.iter().all(silent), "{all:?}");
    assert_eq!(namespace.heard.load(Ordering::SeqCst), before);
}

/// Break: read an answer as empty after the signatures of another label count were taken from it.
#[tokio::test]
async fn an_answer_with_only_a_wildcard_signature_is_no_absence() {
    let chain = Chain::new();
    let mut wild = child_ds();
    wild.name = name("*.parent.test");
    let mut signature = chain.parent.signature(vec![wild], 3_600);
    signature.name = name(APEX);
    let proof = chain.no_ds(&chain.parent, APEX, "z.parent.test");
    let mut parent = chain.parent_server(vec![signature], Vec::new());
    parent.denials.push((APEX, RecordType::DS, proof));
    each_says(&chain, true, parent, &DsAnswer::Silent).await;
}

/// Break: give the pass over the signatures a budget of its own.
#[tokio::test]
async fn the_ttl_pass_goes_on_with_what_the_chase_left() {
    let chain = Chain::new();
    let ds = child_ds();
    // Seven failures in the chase and seven in the pass stay under the limit of 16. The two of the
    // key set reach it.
    let mut signed = failing(&chain, &ds, 7);
    signed.push(ds.clone());
    signed.push(chain.parent.signature(vec![ds.clone()], 3_600));
    let mut parent = chain.parent_server(signed, Vec::new());
    let key = record("parent.test", RData::Dnskey(chain.parent.dnskey.clone()));
    let mut other_key = key.clone();
    other_key.rdata = RData::Dnskey(Signed::around_now("parent.test").dnskey);
    let at = parent
        .records
        .iter()
        .position(|record| {
            matches!(&record.rdata, RData::Rrsig(rrsig)
                if rrsig.type_covered() == RecordType::DNSKEY)
        })
        .expect("the signature of the key set");
    for count in 0..2 {
        let wrong = chain
            .parent
            .signature(vec![other_key.clone()], 3_600 + count);
        parent.records.insert(at, wrong);
    }
    let (all, _) = replies(&chain, true, parent).await;
    for reply in &all {
        assert_eq!(reply.ds, DsAnswer::Names(vec![ds_of(&ds)]), "{reply:?}");
    }
    // The first address that is judged proves the keys, and the others read them from the store
    // of the look.
    let spent = |reply: &&ParentReply| reply.ttl.not_known;
    assert_eq!(all.iter().filter(spent).count(), 1, "{all:?}");
}

/// An address that said something says so, also where nothing of it counts. One that said nothing, or
/// that serves no zone here, does not.
/// Breaks: only the DS question counts, or only the NS question. REFUSED counts. A reply of no use does
/// not.
#[tokio::test]
async fn an_address_that_said_anything_has_spoken() {
    let chain = Chain::new();
    let bogus = Signed::around_now("parent.test").sign(vec![child_ds()]);
    let ds = (APEX, RecordType::DS);
    let ns = (APEX, RecordType::NS);
    // No referral, so the NS question gets a denial.
    let denies = |set: Vec<Record<'static>>| {
        let mut server = chain.parent_server(set, Vec::new());
        server.referrals.clear();
        server
    };
    type Edit = fn(&mut Server, (&'static str, RecordType), (&'static str, RecordType));
    let rows: [(&str, Vec<Record<'static>>, Edit, bool); 7] = [
        (
            "a denial",
            vec![],
            |server, ds, _| server.mute = vec![ds],
            true,
        ),
        (
            "SERVFAIL",
            vec![],
            |server, ds, ns| (server.mute, server.failing) = (vec![ds], vec![ns]),
            true,
        ),
        (
            "of no use",
            vec![],
            |server, ds, ns| (server.mute, server.astray) = (vec![ds], vec![ns]),
            true,
        ),
        (
            "bogus",
            bogus.clone(),
            |server, _, ns| server.mute = vec![ns],
            true,
        ),
        ("bogus and a denial", bogus, |_, _, _| {}, true),
        (
            "silent",
            vec![],
            |server, ds, ns| server.mute = vec![ds, ns],
            false,
        ),
        (
            "refused",
            vec![],
            |server, ds, ns| server.refusing = vec![ds, ns],
            false,
        ),
    ];
    for (what, set, edit, expected) in rows {
        let mut parent = denies(set);
        edit(&mut parent, ds, ns);
        let (all, _) = replies(&chain, true, parent).await;
        assert!(!all.is_empty());
        for reply in &all {
            assert_eq!(reply.ds, DsAnswer::Silent, "{what}");
            assert_eq!(reply.delegated, Delegated::Unknown, "{what}");
            assert_eq!(reply.has_spoken, expected, "{what}: {reply:?}");
        }
    }
}
