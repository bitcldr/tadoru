//! How long the longest run of the signer takes: the step of a rollover that signs each set of a zone
//! at the most records again. A look at the outside servers comes before that step, so its age has to
//! last for the run.
//!
//! ```bash
//! cargo test --release -p signer --test longest_run -- --ignored --nocapture
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use dns_proto::{Name, Serial};
use ring::rand::SystemRandom;
use ring::signature;
use signer::RolloverState::{Active, Incoming, Outgoing};
use signer::{KeyRole, RolloverState, SigningAlgorithm, StoredKey};
use support::{rsa_key, stored};
use zone::sign::{Base, Draft, Judged, Limit, Reuse, SignatureDays, SigningRules, Version, Work};
use zone::signed_file::Denial;
use zone::{ContentDigest, RowState, Witnessed, Zone, ZoneId};

const FREE: Limit<'static> = Limit {
    signatures: usize::MAX,
    octets: usize::MAX,
    stop: &|| false,
};

/// `names` hosts with an empty name above each one. NSEC3 gives each of the two names a record, so
/// no zone of as many records has more signatures.
fn source(names: usize) -> Arc<Zone> {
    let mut text = String::from("$TTL 300\n@ IN SOA ns admin 5 3600 600 604800 300\n@ IN NS ns\n");
    text.push_str("ns IN A 192.0.2.1\n");
    for at in 0..names {
        text.push_str(&format!("a.h{at} IN A 192.0.2.7\n"));
    }
    let id = ZoneId::new("example-test").unwrap();
    Arc::new(Zone::read(id, Name::from_text("example.test").unwrap(), &text).unwrap())
}

fn version(source: &Arc<Zone>, served: Option<&Arc<Zone>>, keys: &[StoredKey]) -> (Version, Work) {
    let rules = SigningRules {
        days: SignatureDays::new(14).unwrap(),
        denial: Denial::Nsec3,
    };
    let reuse = served.map_or(Reuse::Nothing, |served| Reuse::Signed(served));
    let base = served.map_or_else(Base::default, |served| {
        let serial = served.served_soa().serial;
        let digest = Some(served.digest());
        let version = ContentDigest::VERSION;
        Base {
            served: Some(Arc::clone(served)),
            row: Witnessed::new(serial, serial, digest, version, RowState::Served).ok(),
        }
    });
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let draft = Draft::of(Arc::clone(source), reuse, rules, keys, now, &FREE).unwrap();
    let Judged::Changed(changed) = draft.judge(base, keys, &FREE).unwrap() else {
        panic!("the version is the same");
    };
    let serial = Serial::new(if served.is_some() { 7 } else { 6 });
    let version = changed.finish(serial, keys, &FREE).unwrap();
    let work = version.work();
    (version, work)
}

/// The key signing key, the old zone signing key and the new one, as the PKCS #8 text of each.
fn measure(name: &str, algorithm: SigningAlgorithm, keys: [&[u8]; 3], names: usize) {
    let in_states = |old: RolloverState, new: RolloverState| {
        let of = |role, state, file| stored(algorithm, role, state, file);
        [
            of(KeyRole::Ksk, Active, keys[0]),
            of(KeyRole::Zsk, old, keys[1]),
            of(KeyRole::Zsk, new, keys[2]),
        ]
    };
    let source = source(names);
    let (first, _) = version(&source, None, &in_states(Active, Incoming));
    let served = Arc::new(first.into_zone());
    let began = Instant::now();
    let (step, work) = version(&source, Some(&served), &in_states(Outgoing, Active));
    let took = began.elapsed();
    let count = u32::try_from(work.signatures).unwrap();
    println!(
        "MEASURE {name}: {took:?} for {} signatures and {} records served, {:?} each",
        work.signatures,
        step.zone().served_count(),
        took / count,
    );
}

fn new_p256() -> Vec<u8> {
    let algorithm = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let file = signature::EcdsaKeyPair::generate_pkcs8(algorithm, &SystemRandom::new());
    file.unwrap().as_ref().to_vec()
}

#[test]
#[ignore = "a measure of minutes, run by hand in a release build"]
fn measure_the_longest_step_of_a_rollover() {
    let most = zone::MAX_RECORDS - 3;
    let made = [(); 3].map(|()| new_p256());
    let p256 = SigningAlgorithm::EcdsaP256Sha256;
    measure("P-256", p256, [&made[0], &made[1], &made[2]], most);
    let rsa = |name| rsa_key(name).pkcs8;
    let (short, short_too) = (rsa("rsa-2048"), rsa("rsa-2048-e33"));
    let (middle, long) = (rsa("rsa-3072"), rsa("rsa-4096"));
    let algorithm = SigningAlgorithm::RsaSha256;
    // The time goes with the signatures, so a part of the zone says the time of the whole for the
    // long keys.
    measure(
        "RSA 4096, a tenth",
        algorithm,
        [&short, &middle, &long],
        most / 10,
    );
    measure("RSA 2048", algorithm, [&middle, &short, &short_too], most);
}
