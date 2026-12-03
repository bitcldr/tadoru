//! Which failure of the chase names a set of the local copy of the root that the root signs, as
//! the withdraw of the copy reads it: the DNSKEY set of `.` against the anchors, the DS evidence
//! of a TLD that the root signed, and a set of a reply of the copy. Each with the tag of the copy.

use std::sync::LazyLock;

use super::*;
use crate::chain::ChainReply;
use crate::local_root::test_copy;

/// The copy that the tagged replies of these tests came from.
static COPY: LazyLock<Arc<Installed>> = LazyLock::new(|| test_copy(CopyGeneration::new(5)));

/// The copy of these tests, for a chase or a reply.
fn copy() -> Option<Arc<Installed>> {
    Some(Arc::clone(&COPY))
}

/// `records` with each signature over `covered` broken.
fn broken(records: Vec<Record<'static>>, covered: RecordType) -> Vec<Record<'static>> {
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

impl World {
    /// The verdict on `chase` and the failure of the copy that it names, with the replies to the
    /// chain questions of `tagged` heard as replies of the copy.
    fn copied(
        &self,
        mut chase: Chase,
        tagged: &[(&str, RecordType)],
    ) -> (Validation, Option<CopyFailure>) {
        let lookup = |_: &Name<'_>| &self.chain;
        let trust = self.trust(&lookup, self.wall);
        let now = Instant::now();
        let bound = |asked: &Question<'_>| {
            let reply = self
                .replies
                .get(&(asked.name.clone().into_owned(), asked.qtype))?;
            let of_copy = tagged
                .iter()
                .any(|(owner, rtype)| asked.name == name(owner) && asked.qtype == *rtype);
            let reply = ChainReply::new(reply.clone(), now, None, self.chain.epoch());
            Some(reply.with_copy(copy().filter(|_| of_copy)).bound())
        };
        let Chased::Done(verdict) = self.drive(&mut chase, &trust, now, bound, |_| {}) else {
            panic!("the chase ends with a verdict");
        };
        (verdict.validation, chase.copy_failure().cloned())
    }

    /// [`World::copied`] for `www.example`, which the servers of `example` gave.
    fn www_copied(&self, tagged: &[(&str, RecordType)]) -> (Validation, Option<CopyFailure>) {
        let reply = www(self);
        self.copied(
            Chase::new(&reply, &reply.questions[0], Speaker::Resolver),
            tagged,
        )
    }
}

/// The two chain replies of the root that a copy gives for `www.example`.
const OF_THE_ROOT: [(&str, RecordType); 2] =
    [(".", RecordType::DNSKEY), ("example", RecordType::DS)];

fn failure(owner: &str, rtype: RecordType, fault: Fault) -> Option<CopyFailure> {
    Some(CopyFailure {
        owner: name(owner),
        rtype,
        fault,
        copy: Arc::clone(&COPY),
    })
}

/// The keys of the root that fail against the anchors, and the DS set of a TLD whose signature by
/// the root fails, each name the set of the copy. Each needs the tag of the copy on the reply that
/// failed: the same failure from a server, or a tag on the keys of the root alone where the DS set
/// came from a server, names none. A later chase that meets the Bogus link of the root that the
/// copy left names none either: it decided nothing. Beside them, the control is Secure and names
/// none. Breaks: note the keys of the root without their tag. Note the link of the root. Take the
/// tag of the keys of the root for the DS set of a TLD. Note no failure of DS evidence.
#[test]
fn a_set_that_the_root_signs_names_the_copy_that_gave_it() {
    let world = World::new();
    assert_eq!(world.www_copied(&OF_THE_ROOT), (Validation::Secure, None));

    let other_keys = Signed::new(".").anchor();
    let mut world = World::new();
    world.anchors = other_keys.clone();
    let missing = Validation::Bogus(Fault::DnskeyMissing);
    let expected = failure(".", RecordType::DNSKEY, Fault::DnskeyMissing);
    assert_eq!(world.www_copied(&OF_THE_ROOT), (missing, expected.clone()));
    // A later chase meets the Bogus link of the root that the copy left, with its tag.
    let flush = tadoru_core::cached::Flush::Name(name("example"));
    world.chain.flush(&flush);
    assert!(world.chain.get(&Name::root(), Instant::now()).is_some());
    assert_eq!(world.www_copied(&OF_THE_ROOT), (missing, None));
    let mut world = World::new();
    world.anchors = other_keys;
    assert_eq!(world.www_copied(&[]), (missing, None));

    let mut world = World::new();
    let ds = broken(world.root.sign(vec![world.example.ds()]), RecordType::DS);
    world.answer("example", RecordType::DS, ds);
    let bogus = Validation::Bogus(Fault::Signature);
    let expected = failure("example", RecordType::DS, Fault::Signature);
    assert_eq!(world.www_copied(&OF_THE_ROOT), (bogus, expected));
    // A fresh store, or the chase reads the Bogus link of `example` that the first one left.
    world.chain = Chain::default();
    let keys_alone = [(".", RecordType::DNSKEY)];
    assert_eq!(world.www_copied(&keys_alone), (bogus, None));
}

/// The NSEC that denies a DS set of a TLD names the copy where its signature by the root fails.
/// Break: mark no failure of a denial of DS.
#[test]
fn a_denial_of_ds_that_the_root_signed_names_the_copy() {
    let mut world = World::new();
    let types = [RecordType::NS, RecordType::RRSIG, RecordType::NSEC];
    let denial = broken(
        world.root.sign(vec![nsec("example", "zz", &types)]),
        RecordType::NSEC,
    );
    let reply = message("example", RecordType::DS, Rcode::NOERROR, vec![], denial);
    world.reply("example", RecordType::DS, reply);
    let (state, failed) = world.www_copied(&OF_THE_ROOT);
    assert!(matches!(state, Validation::Bogus(_)), "{state:?}");
    let failed = failed.expect("the denial of the copy failed");
    assert_eq!(
        (failed.owner, failed.rtype),
        (name("example"), RecordType::DS)
    );
}

/// A TLD whose keys do not match a DS set that passed is the TLD's fault, which a remote root
/// gives too, so it names no copy. Nor does a zone below a TLD whose DS set, signed by the TLD,
/// fails. Breaks: mark a fault of the keys of a zone as the root's. Mark the DS evidence of any
/// signer as the root's.
#[test]
fn a_fault_of_a_tld_or_below_it_names_no_copy() {
    let mut world = World::new();
    world.keys(KeyAnswer::Other);
    let missing = Validation::Bogus(Fault::DnskeyMissing);
    let tagged = [
        (".", RecordType::DNSKEY),
        ("example", RecordType::DS),
        ("example", RecordType::DNSKEY),
    ];
    assert_eq!(world.www_copied(&tagged), (missing, None));

    let mut world = World::new();
    let sub = Signed::new("sub.example");
    let ds = broken(world.example.sign(vec![sub.ds()]), RecordType::DS);
    world.answer("sub.example", RecordType::DS, ds);
    world.answer("sub.example", RecordType::DNSKEY, sub.key_set());
    let answers = sub.sign(vec![a("www.sub.example")]);
    let reply = message(
        "www.sub.example",
        RecordType::A,
        Rcode::NOERROR,
        answers,
        vec![],
    );
    let chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
    let tagged = [
        (".", RecordType::DNSKEY),
        ("example", RecordType::DS),
        ("sub.example", RecordType::DS),
    ];
    let (state, failed) = world.copied(chase, &tagged);
    assert_eq!(state, Validation::Bogus(Fault::Signature));
    assert_eq!(failed, None);
}

/// A signature of the root that ended fails under a checked clock and names the copy. Under an
/// unconfirmed clock the same signature is Indeterminate, a verdict of the clock gate, and names
/// none. A spent budget is Bogus and names none either. Breaks: note an Indeterminate state. Note
/// a spent budget.
#[test]
fn the_clock_gate_and_a_spent_budget_name_no_copy() {
    let mut world = World::new();
    let ended = (NOW - 7_200, NOW - 3_600);
    let ds = world.root.sign_within(vec![world.example.ds()], ended);
    world.answer("example", RecordType::DS, ds);
    let expected = failure("example", RecordType::DS, Fault::Expired);
    let expired = Validation::Bogus(Fault::Expired);
    assert_eq!(world.www_copied(&OF_THE_ROOT), (expired, expected));
    world.chain = Chain::default();
    world.wall = Wall::Unconfirmed(SerialTime::from_unix(u64::from(NOW)));
    let clock = Validation::Indeterminate(Undecided::Clock);
    assert_eq!(world.www_copied(&OF_THE_ROOT), (clock, None));

    let world = World::new();
    let reply = www(&world);
    let chase = Chase::new(&reply, &reply.questions[0], Speaker::Resolver);
    let (state, failed) = world.copied(chase.with_budget(CryptoBudget::spent()), &OF_THE_ROOT);
    assert!(
        matches!(state, Validation::Bogus(Fault::Budget(_))),
        "{state:?}"
    );
    assert_eq!(failed, None);
}

/// A set of a reply of the copy that fails names the copy: the DS set of a TLD as an answer, and
/// the denial of a TLD, which names the owner of its first NSEC set, the root or a TLD, and not
/// the name asked. The same replies from a root server name none. Breaks: note no set of a reply
/// of the copy. Name the denied name. Name the root for every denial.
#[test]
fn a_set_of_a_reply_of_the_copy_names_the_copy() {
    let world = World::new();
    let ds = broken(world.root.sign(vec![world.example.ds()]), RecordType::DS);
    let answer = message("example", RecordType::DS, Rcode::NOERROR, ds, vec![]);
    let types = [RecordType::NS, RecordType::SOA, RecordType::NSEC];
    let authorities = vec![soa("."), nsec(".", "example", &types)];
    let denial = message("aaa", RecordType::A, Rcode::NXDOMAIN, vec![], authorities);
    let types = [RecordType::NS, RecordType::DS, RecordType::NSEC];
    let authorities = vec![soa("."), nsec("example", "zz", &types)];
    let after = message("fff", RecordType::A, Rcode::NXDOMAIN, vec![], authorities);
    let cases = [
        (answer, failure("example", RecordType::DS, Fault::Signature)),
        (denial, failure(".", RecordType::NSEC, Fault::NsecMissing)),
        (
            after,
            failure("example", RecordType::NSEC, Fault::NsecMissing),
        ),
    ];
    for (reply, expected) in cases {
        let asked = &reply.questions[0];
        let chase = || Chase::new(&reply, asked, Speaker::Zone(Name::root()));
        let (state, failed) = world.copied(chase().with_copy(copy()), &[]);
        assert!(matches!(state, Validation::Bogus(_)), "{state:?}");
        assert_eq!(failed, expected, "{asked:?}");
        assert_eq!(world.copied(chase(), &[]).1, None, "{asked:?}");
    }
}

/// A set of a reply of the copy that takes a Bogus state of `.`, which a root server gave before
/// the copy, did not fail its own check, so it names no copy: the SOA of the root and the DS set
/// of a TLD, each signed well, under an untagged Bogus link of `.`. Break: note a Bogus set of a
/// reply of the copy whatever the state of `.`.
#[test]
fn a_set_that_takes_the_bogus_state_of_the_root_names_no_copy() {
    let world = World::new();
    let link = Link::Bogus(Fault::Signature);
    let lives = Duration::from_secs(60);
    let now = Instant::now();
    let held = world
        .chain
        .insert(Name::root(), link, lives, Above::Anchor, Grounds::NONE, now);
    assert!(held);
    let soa = message(
        ".",
        RecordType::SOA,
        Rcode::NOERROR,
        world.root.sign(vec![soa(".")]),
        vec![],
    );
    let ds = world.root.sign(vec![world.example.ds()]);
    let ds = message("example", RecordType::DS, Rcode::NOERROR, ds, vec![]);
    for reply in [soa, ds] {
        let asked = &reply.questions[0];
        let chase = Chase::new(&reply, asked, Speaker::Zone(Name::root())).with_copy(copy());
        let (state, failed) = world.copied(chase, &[]);
        assert_eq!(state, Validation::Bogus(Fault::Signature), "{asked:?}");
        assert_eq!(failed, None, "{asked:?}");
    }
}
