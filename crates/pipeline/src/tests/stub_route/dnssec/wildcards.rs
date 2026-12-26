//! The NSEC3 proof of an alias that a wildcard made, in the answer of a validating stub or
//! forward that goes on past the reply that gave it. Each signature here is a real one, so AD says
//! what the chase checked.

use super::*;

pub(super) const FIRST: [u8; 20] = [0; 20];
pub(super) const LAST: [u8; 20] = [0xff; 20];

pub(super) fn hashed(owner: &str) -> [u8; 20] {
    let sha1 = |octets: &[u8]| {
        let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, octets);
        <[u8; 20]>::try_from(digest.as_ref())
    };
    dns_proto::Nsec3::hash(&name(owner), &[], 0, sha1).expect("a hash")
}

/// The signed NSEC3 record of `zone` for the hashes from `owner` to `next`.
pub(super) fn span(zone: &Signed, owner: [u8; 20], next: [u8; 20]) -> Vec<Record<'static>> {
    span_with(zone, owner, next, 300, RecordType::DNSKEY)
}

/// [`span`], with a TTL of `seconds` and `third` as the type beside NS, SOA and RRSIG.
pub(super) fn span_with(
    zone: &Signed,
    owner: [u8; 20],
    next: [u8; 20],
    seconds: u32,
    third: RecordType,
) -> Vec<Record<'static>> {
    let types = dns_proto::TypeBitmap::from_types(&[
        RecordType::NS,
        RecordType::SOA,
        third,
        RecordType::RRSIG,
    ]);
    let nsec3 = dns_proto::Nsec3::new(
        dns_proto::Nsec3Hash::SHA1,
        0,
        0,
        Vec::new(),
        next.to_vec(),
        types,
    )
    .expect("an NSEC3");
    let at = dns_proto::Nsec3::owner_of(&owner, &zone.apex).expect("a name");
    let ttl = Ttl::new(seconds).expect("a TTL");
    zone.sign(vec![Record::new(at, Class::IN, ttl, RData::Nsec3(nsec3))])
}

/// The owner of the NSEC3 record of `hash` in `corp.test`, as a reply prints it.
pub(super) fn at(hash: [u8; 20]) -> String {
    let owner = dns_proto::Nsec3::owner_of(&hash, &name("corp.test")).expect("a name");
    owner.to_string()
}

/// The authority section of an NXDOMAIN of `zone` for any name under its apex: the SOA, and the
/// two spans that meet at the hash of the apex.
fn no_name(zone: &Signed) -> Vec<Record<'static>> {
    no_name_with(zone, RecordType::DNSKEY)
}

/// [`no_name`], with `third` as a type of each of its spans, so two of them are two versions.
pub(super) fn no_name_with(zone: &Signed, third: RecordType) -> Vec<Record<'static>> {
    let apex = hashed(&zone.apex.to_string());
    let mut denial = zone.sign(vec![soa_at(&zone.apex)]);
    denial.extend(span_with(zone, apex, LAST, 300, third));
    let mut low = FIRST;
    low[19] = 1;
    denial.extend(span_with(zone, low, apex, 300, third));
    denial
}

/// The alias `asked` to `target` that the wildcard `*.w.corp.test` of `zone` made.
fn made(zone: &Signed, asked: &str, target: &str) -> Vec<Record<'static>> {
    made_for(zone, asked, target, 300)
}

/// [`made`], with a TTL of `seconds`.
pub(super) fn made_for(
    zone: &Signed,
    asked: &str,
    target: &str,
    seconds: u32,
) -> Vec<Record<'static>> {
    made_by("*.w.corp.test", zone, asked, target, seconds)
}

/// [`made`], with `wildcard` as the name that made the alias.
fn made_by(
    wildcard: &str,
    zone: &Signed,
    asked: &str,
    target: &str,
    seconds: u32,
) -> Vec<Record<'static>> {
    let ttl = Ttl::new(seconds).expect("a TTL");
    let cname = RData::Cname(name(target));
    let mut records = zone.sign(vec![Record::new(name(wildcard), Class::IN, ttl, cname)]);
    for record in &mut records {
        record.name = name(asked);
    }
    records
}

/// Serve the alias `asked` to `target` with the proof that a wildcard made it.
fn alias_on(server: &Served, zone: &Signed, asked: &str, target: &str) {
    server.put(made(zone, asked, target));
    server.say(
        asked,
        RecordType::CNAME,
        Rcode::NOERROR,
        span(zone, FIRST, LAST),
    );
}

/// A validating server with a stub `corp.test`, which `dc` serves signed.
async fn corp_stub() -> (Signed, Served, DnsService) {
    let root = Signed::around_now(".");
    let (public, dc) = (Served::at(60), Served::at(61));
    let corp = delegated(&root, &public, "corp.test", &[&dc]);
    let stubs: &[(&str, &[&Served])] = &[("corp.test", &[&dc])];
    let settings = signed_settings(&root, &public, stubs, Vec::new(), Arc::default()).await;
    let service = DnsService::new().built_with(settings);
    (corp, dc, service)
}

pub(super) fn sized(qname: &[u8], size: u16) -> Vec<u8> {
    let mut query = query_with_edns(qname, RecordType::A, size);
    let ttl = query.len() - 6;
    query[ttl..ttl + 4].copy_from_slice(&0x0000_8000u32.to_be_bytes());
    query
}

/// The owners of the NSEC3 records of `message`, in order.
pub(super) fn spans_of(message: &Message<'_>) -> Vec<String> {
    message
        .authorities
        .iter()
        .filter(|record| record.record_type() == RecordType::NSEC3)
        .map(|record| record.name.to_string())
        .collect()
}

pub(super) const X_W_CORP: &[u8] = b"\x01x\x01w\x04corp\x04test\x00";

/// Ask `service` for `x.w.corp.test`, expect AD, the proof of the alias and `rcode`, and then the
/// first UDP size that the reply does not fit, which sets TC.
async fn proven_at_every_size(service: &DnsService, rcode: Rcode, proofs: &[String]) {
    let whole = sized(X_W_CORP, 4096);
    let mut length = 0;
    for _ in 0..2 {
        let mut out = Vec::new();
        service
            .handle(&whole, context(Transport::Udp), &mut out)
            .await;
        length = out.len();
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), rcode, "{:?}", message.answers);
        assert!(message.flags.authentic_data(), "{:?}", message.authorities);
        assert_eq!(spans_of(&message), proofs);
    }
    let length = u16::try_from(length).expect("a size");
    assert!(length > 512, "{length}");
    let fits = answer_from(service, &sized(X_W_CORP, length)).await;
    assert!(!fits.flags.truncated(), "{length}");
    assert_eq!(spans_of(&fits), proofs);
    let cut = answer_from(service, &sized(X_W_CORP, length - 1)).await;
    assert!(cut.flags.truncated(), "{length}");
}

/// The walk of a stub goes on at the target of a wildcard alias. The chase judges the alias on the
/// NSEC3 record of the first reply, and that record goes out with AD.
#[tokio::test]
async fn a_validating_stub_keeps_the_proof_of_a_wildcard_alias() {
    let (corp, dc, service) = corp_stub().await;
    alias_on(&dc, &corp, "x.w.corp.test", "gone.corp.test");
    dc.deny(no_name(&corp));
    let apex = hashed("corp.test.");
    let mut low = FIRST;
    low[19] = 1;
    let proofs = [at(apex), at(low), at(FIRST)];
    proven_at_every_size(&service, Rcode::NXDOMAIN, &proofs).await;
}

/// A terminal reply that holds as many denial sets as one reply can give does not push out the
/// proof of an alias of an earlier reply.
#[tokio::test]
async fn a_full_terminal_reply_leaves_the_proof_of_an_earlier_alias() {
    let (corp, dc, service) = corp_stub().await;
    alias_on(&dc, &corp, "x.w.corp.test", "gone.corp.test");
    let mut denial = no_name(&corp);
    for extra in 0..14u8 {
        let (mut owner, mut next) = ([0x10; 20], [0x10; 20]);
        owner[19] = 2 * extra;
        next[19] = 2 * extra + 1;
        denial.extend(span(&corp, owner, next));
    }
    dc.deny(denial);
    // Over TCP, because the reply is larger than any UDP one.
    let mut out = Vec::new();
    service
        .handle(&sized(X_W_CORP, 4096), context(Transport::Tcp), &mut out)
        .await;
    let reply = Message::parse(&out).unwrap();
    assert_eq!(reply.rcode(), Rcode::NXDOMAIN, "{:?}", reply.authorities);
    assert!(reply.flags.authentic_data());
    assert!(
        spans_of(&reply).contains(&at(FIRST)),
        "{:?}",
        spans_of(&reply)
    );
}

/// An alias with a good signature of its own name, and beside it one that reads as a wildcard's,
/// takes no proof. The NSEC3 record that the walk took for it was never checked, so it does not go
/// out under AD.
#[tokio::test]
async fn a_proof_that_the_chase_did_not_choose_does_not_go_out() {
    let (corp, dc, service) = corp_stub().await;
    let ttl = Ttl::new(300).expect("a TTL");
    let cname = RData::Cname(name("gone.corp.test"));
    let mut records = corp.sign(vec![Record::new(
        name("x.w.corp.test"),
        Class::IN,
        ttl,
        cname,
    )]);
    let RData::Rrsig(good) = &records[1].rdata else {
        panic!("a signature");
    };
    let reads_as_wildcard = dns_proto::Rrsig::new(
        RecordType::CNAME,
        good.algorithm(),
        good.labels() - 1,
        good.original_ttl(),
        good.signature_expiration(),
        good.signature_inception(),
        good.key_tag(),
        good.signer_name().clone(),
        vec![1; 64],
    );
    let mut forged = records[1].clone();
    forged.rdata = RData::Rrsig(reads_as_wildcard);
    records.push(forged);
    dc.put(records);
    // Spans that the walk can plan a proof from, with signatures that no key made.
    let mut unchecked = span(&corp, [0x11; 20], LAST);
    unchecked.extend(span(&corp, FIRST, LAST));
    for record in &mut unchecked {
        let RData::Rrsig(made) = &record.rdata else {
            continue;
        };
        record.rdata = RData::Rrsig(dns_proto::Rrsig::new(
            made.type_covered(),
            made.algorithm(),
            made.labels(),
            made.original_ttl(),
            made.signature_expiration(),
            made.signature_inception(),
            made.key_tag(),
            made.signer_name().clone(),
            vec![1; 64],
        ));
    }
    dc.say(
        "x.w.corp.test",
        RecordType::CNAME,
        Rcode::NOERROR,
        unchecked,
    );
    dc.deny(no_name(&corp));
    let reply = answer_from(&service, &sized(X_W_CORP, 4096)).await;
    assert_eq!(reply.rcode(), Rcode::NXDOMAIN, "{:?}", reply.authorities);
    assert!(reply.flags.authentic_data());
    let mut low = FIRST;
    low[19] = 1;
    assert_eq!(spans_of(&reply), [at(hashed("corp.test.")), at(low)]);
}

/// The alias of a validating forward leaves for the ordinary route, which is validated too. The
/// NSEC3 record of the forward goes out with AD.
#[tokio::test]
async fn a_validating_forward_keeps_the_proof_of_a_wildcard_alias() {
    let root = Signed::around_now(".");
    let (public, dc) = (Served::at(60), Served::at(61));
    let corp = delegated(&root, &public, "corp.test", &[&dc]);
    let address = "a-name-with-enough-letters-to-pass-the-smallest-udp-size.";
    public.put(root.sign(vec![record(address, RData::A(GOOD))]));
    alias_on(&dc, &corp, "x.w.corp.test", address);
    let at_dc = dc.serve().await;
    let settings = signed_settings(&root, &public, &[], Vec::new(), Arc::default()).await;
    let forward = tadoru_core::Forward::new(
        name("corp.test"),
        tadoru_core::Forwarder::Plain(at_dc),
        Vec::new(),
        tadoru_core::Dnssec::Validate,
        false,
    );
    let service = DnsService::new().built_with(Settings {
        forwards: tadoru_core::Forwards::of(vec![forward]),
        ..settings
    });
    proven_at_every_size(&service, Rcode::NOERROR, &[at(FIRST)]).await;
}

/// Put a negative trust anchor on `corp.test`.
fn not_validated(service: &DnsService) {
    let anchor = tadoru_core::NegativeAnchor::new(
        name("corp.test"),
        std::time::SystemTime::now() + Duration::from_secs(3_600),
        None,
        true,
    );
    let validator = service.settings().dnssec.expect("the server validates");
    validator
        .negative
        .store(Arc::new(tadoru_core::NegativeAnchors::new(vec![anchor])));
}

/// An alias that validation did not find Secure keeps the proof of its step, with AD clear.
#[tokio::test]
async fn an_alias_that_is_not_secure_keeps_the_proof_of_its_step() {
    let (corp, dc, service) = corp_stub().await;
    alias_on(&dc, &corp, "x.w.corp.test", "gone.corp.test");
    dc.deny(no_name(&corp));
    not_validated(&service);
    let reply = answer_from(&service, &sized(X_W_CORP, 4096)).await;
    assert_eq!(reply.rcode(), Rcode::NXDOMAIN, "{:?}", reply.answers);
    assert!(!reply.flags.authentic_data());
    assert!(
        spans_of(&reply).contains(&at(FIRST)),
        "{:?}",
        spans_of(&reply)
    );
}

/// The proof of an alias lives no longer than the signature that validation checked, though
/// another signature of the same record, which no key made, ends later.
#[tokio::test]
async fn a_proof_lives_as_long_as_its_checked_signature() {
    let (corp, dc, service) = corp_stub().await;
    dc.put(made(&corp, "x.w.corp.test", "gone.corp.test"));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock");
    let now = u32::try_from(now.as_secs()).expect("a time");
    let records: Vec<_> = span(&corp, FIRST, LAST).into_iter().take(1).collect();
    let mut short = corp.sign_within(records, (now - 3_600, now + 100));
    let RData::Rrsig(checked) = &short[1].rdata else {
        panic!("a signature");
    };
    let later = dns_proto::Rrsig::new(
        checked.type_covered(),
        checked.algorithm(),
        checked.labels(),
        checked.original_ttl(),
        now + 86_400,
        checked.signature_inception(),
        checked.key_tag(),
        checked.signer_name().clone(),
        vec![1; 64],
    );
    let mut forged = short[1].clone();
    forged.rdata = RData::Rrsig(later);
    short.insert(1, forged);
    dc.say("x.w.corp.test", RecordType::CNAME, Rcode::NOERROR, short);
    dc.deny(no_name(&corp));
    let reply = answer_from(&service, &sized(X_W_CORP, 4096)).await;
    assert_eq!(reply.rcode(), Rcode::NXDOMAIN, "{:?}", reply.answers);
    assert!(reply.flags.authentic_data());
    let owner = at(FIRST);
    let ttls: Vec<u32> = reply
        .authorities
        .iter()
        .filter(|record| record.name.to_string() == owner)
        .map(|record| record.ttl.seconds())
        .collect();
    assert_eq!(ttls.len(), 3, "{ttls:?}");
    assert!(ttls.iter().all(|ttl| (80..=100).contains(ttl)), "{ttls:?}");
}

/// The NSEC record at `owner` of `zone`, signed, with `next` and `types`.
fn nsec(zone: &Signed, owner: &str, next: &str, types: &[RecordType]) -> Vec<Record<'static>> {
    let rdata = RData::Nsec(dns_proto::Nsec {
        next_domain_name: name(next),
        type_bit_maps: dns_proto::TypeBitmap::from_types(types),
    });
    let ttl = Ttl::new(300).expect("a TTL");
    zone.sign(vec![Record::new(name(owner), Class::IN, ttl, rdata)])
}

/// A zone and the signed zone below it each hold an NSEC record at the name of the cut. Where a
/// chain of a validating stub needs both, the reply ends behind the alias that leads into the
/// lower zone.
#[tokio::test]
async fn a_chain_of_a_validating_stub_ends_where_two_zones_sign_one_name() {
    use RecordType as T;
    let (corp, dc, service) = corp_stub().await;
    let child = delegated(&corp, &dc, "child.corp.test", &[&dc]);
    dc.put(made_by(
        "*.corp.test",
        &corp,
        "d.corp.test",
        "child.corp.test",
        300,
    ));
    let parents = [T::NS, T::DS, T::RRSIG, T::NSEC];
    let proof = nsec(&corp, "child.corp.test", "corp.test", &parents);
    dc.say("d.corp.test", T::CNAME, Rcode::NOERROR, proof.clone());
    // No address at the apex of the child: an empty answer with the proof of the child.
    let asked = (name("child.corp.test"), T::A);
    dc.table.lock().unwrap().insert(asked, Vec::new());
    let mut no_data = child.sign(vec![soa_at(&child.apex)]);
    let childs = [T::NS, T::SOA, T::RRSIG, T::NSEC, T::DNSKEY];
    no_data.extend(nsec(&child, "child.corp.test", "child.corp.test", &childs));
    dc.say("child.corp.test", T::A, Rcode::NOERROR, no_data);
    let query = sized(b"\x01d\x04corp\x04test\x00", 4096);
    let reply = answer_from(&service, &query).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR, "{:?}", reply.authorities);
    let answered: Vec<_> = reply.answers.iter().map(Record::record_type).collect();
    assert_eq!(answered, [T::CNAME, T::RRSIG]);
    assert_eq!(reply.authorities, proof);
    assert!(reply.flags.authentic_data());
}

/// A validating forward `corp.test` whose reply holds the alias of the wildcard, the address of its
/// target and the proof of the alias, where validation chose nothing: a negative trust anchor is on
/// `corp.test`, or its parent proves that it has no DS record. The proof is an NSEC3 record where
/// `hashed_proof` says so, and an NSEC record else. Gives the server of the forward, the service and
/// the owner of the proof.
pub(super) async fn unjudged(anchored: bool, hashed_proof: bool) -> (Served, DnsService, String) {
    use RecordType as T;
    let root = Signed::around_now(".");
    let (public, dc) = (Served::at(60), Served::at(61));
    let corp = if anchored {
        delegated(&root, &public, "corp.test", &[&dc])
    } else {
        let corp = Signed::around_now("corp.test");
        dc.put_zone(&corp);
        let unsigned = nsec(&root, "corp.test", "d.test", &[T::NS, T::RRSIG, T::NSEC]);
        let asked = (name("corp.test"), T::DS);
        public.table.lock().unwrap().insert(asked, Vec::new());
        public.say("corp.test", T::DS, Rcode::NOERROR, unsigned);
        corp
    };
    let proof = match hashed_proof {
        true => span(&corp, FIRST, LAST),
        false => nsec(&corp, "w.corp.test", "z.w.corp.test", &[T::RRSIG, T::NSEC]),
    };
    let owner = proof[0].name.to_string();
    let mut records = made(&corp, "x.w.corp.test", "target.corp.test");
    records.extend(corp.sign(vec![record("target.corp.test", RData::A(GOOD))]));
    let asked = (name("x.w.corp.test"), T::A);
    dc.table.lock().unwrap().insert(asked, records);
    dc.say("x.w.corp.test", T::A, Rcode::NOERROR, proof);
    let at_dc = dc.serve().await;
    let settings = signed_settings(&root, &public, &[], Vec::new(), Arc::default()).await;
    let forward = tadoru_core::Forward::new(
        name("corp.test"),
        tadoru_core::Forwarder::Plain(at_dc),
        Vec::new(),
        tadoru_core::Dnssec::Validate,
        false,
    );
    let service = DnsService::new().built_with(Settings {
        forwards: tadoru_core::Forwards::of(vec![forward]),
        ..settings
    });
    if anchored {
        not_validated(&service);
    }
    (dc, service, owner)
}

/// The reply has the alias, AD clear and the proof of the alias, at `owner`.
pub(super) fn unjudged_proof(reply: &Message<'_>, owner: &str) {
    assert_eq!(reply.rcode(), Rcode::NOERROR, "{:?}", reply.answers);
    assert!(!reply.flags.authentic_data(), "{:?}", reply.answers);
    let owners: Vec<String> = (reply.authorities.iter())
        .filter(|record| matches!(record.record_type(), RecordType::NSEC | RecordType::NSEC3))
        .map(|record| record.name.to_string())
        .collect();
    assert_eq!(owners, [owner], "{:?}", reply.authorities);
}

/// A client with DO gets the proof of a wildcard alias in a reply that validation did not find
/// Secure, so that it can judge the alias itself.
#[tokio::test]
async fn a_direct_reply_that_is_not_secure_keeps_the_proof_of_a_wildcard_alias() {
    for (anchored, hashed_proof) in [(true, true), (true, false), (false, true), (false, false)] {
        let (_dc, service, owner) = unjudged(anchored, hashed_proof).await;
        let reply = answer_from(&service, &sized(X_W_CORP, 4096)).await;
        unjudged_proof(&reply, &owner);
    }
}
