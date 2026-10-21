//! Fuzz the snapshot decoder: any bytes in, a snapshot or a refusal, and never a panic.
//!
//! A snapshot is a file on disk holding the answer cache, read at a start. What is read is bytes
//! with counts in them, and a decoder that believes a count allocates whatever the count says. So
//! this target feeds it anything.
//!
//! What it holds the decoder to:
//!
//! - It answers. Every input is a snapshot or a refusal that says why.
//! - A snapshot it accepted encodes back to the same bytes. So the two halves agree, a file this
//!   build wrote is one it reads, and no block holds what its own encoding would not write.
//! - No block it accepted breaks a rule of the cache's entry for a name: one value per type, a
//!   denial of the name alone, a positive alias alone, and every record about the block's name.
//!   The format has no kind for a failure, so none reaches the cache's list of failures.
//! - A snapshot it accepted restores into a small cache without a panic, and nothing the restore
//!   files reads back as a failure.
//!
//! Half the inputs are sealed with a correct checksum before they are decoded. Without that, almost
//! nothing gets past the first check. Sealing is what a file this server wrote with a bug in it
//! looks like, which is the case the structure checks exist for.
//!
//! `docs/06-advanced-cache/03-persistent-cache.md` has the format.

#![no_main]

use tadoru_core::{CacheKey, Generation, Partition, Value};
use cache::snapshot::{self, Held};
use cache::{Cache, StaleLimits, TtlLimits};
use dns_proto::{RecordType, Ttl};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The first byte says whether to seal the rest, so both a random file and a file that matches
    // its own checksum are exercised.
    let (choice, rest) = data.split_first().unwrap_or((&0, &[]));
    let mut bytes = rest.to_vec();
    if choice & 1 == 1 {
        let checksum = blake3::hash(&bytes);
        bytes.extend_from_slice(checksum.as_bytes());
    }

    let Ok(read) = snapshot::decode(&bytes) else {
        return;
    };
    for block in &read.blocks {
        let mut types: Vec<u16> = Vec::new();
        for saved in &block.values {
            let (rtype, alone) = match &saved.held {
                Held::Records(set) => {
                    assert_eq!(set.name(), &block.name, "a set about another name");
                    (set.rtype().value(), set.rtype() == RecordType::CNAME)
                }
                Held::NoRecords { rtype, .. } => (rtype.value(), false),
                Held::NoName { .. } => (0, true),
            };
            assert!(!types.contains(&rtype), "two values of one type");
            types.push(rtype);
            assert!(
                !alone || block.values.len() == 1,
                "a value that stands alone did not"
            );
        }
    }
    // A restore under the widest window files what the clock allows, and nothing it files is a
    // failure, because the format has no kind for one.
    let window = StaleLimits::new(Ttl::new(604_800).unwrap(), Ttl::new(30).unwrap()).unwrap();
    let cache = Cache::new(TtlLimits::default(), window, 1 << 20);
    // The part of each forward that the file names, as a server where each one validates.
    let mut forwards: Vec<Partition> = Vec::new();
    for suffix in read.blocks.iter().filter_map(|block| block.forward.clone()) {
        let part = Partition::in_forward(Generation::INITIAL, suffix);
        if !forwards.contains(&part) {
            forwards.push(part);
        }
    }
    if cache.restore(read.clone(), Generation::INITIAL, &forwards, || true).is_ok() {
        for block in &read.blocks {
            let part = match &block.forward {
                Some(suffix) => Partition::in_forward(Generation::INITIAL, suffix.clone()),
                None => Partition::from(Generation::INITIAL),
            };
            let key = CacheKey::within(block.name.clone(), block.class, &part);
            for rtype in [
                RecordType::A,
                RecordType::AAAA,
                RecordType::CNAME,
                RecordType::MX,
            ] {
                // The wall clock a signature is judged against, which no entry of this format
                // carries a signature for (`07-dnssec-validation/01-chain-of-trust.md`).
                let wall = 1_790_000_000;
                if let Some(hit) = cache.get_or_stale(&key, rtype, std::time::Instant::now(), wall)
                {
                    assert!(
                        !matches!(hit.value, Value::Failed),
                        "a restore filed a failure"
                    );
                }
            }
        }
    }

    let again = snapshot::encode(&read);
    assert_eq!(
        again, bytes,
        "a file that decoded does not encode back to itself"
    );
    let twice = snapshot::decode(&again).expect("what this build wrote reads again");
    assert_eq!(twice, read, "the second read differs from the first");
});
