//! Fuzz the artifact decoder: any bytes in, an answer or a refusal, and never a panic.
//!
//! An artifact is a file on disk holding a compiled set. It is read at every start, and what is
//! read is bytes with lengths and offsets in them. A length is a number, and a decoder that
//! believes one allocates whatever the number says. So this target feeds it anything.
//!
//! What it holds the decoder to:
//!
//! - It answers. Every input is either an artifact or a refusal that says why.
//! - A set it accepted is one the matcher can search. Every entry reads back, every entry is a
//!   run of labels, and the entries are in the order a binary search needs. The matcher reads
//!   these bytes as labels, so a set that loaded and is not one of those is the bug this target
//!   is looking for.
//! - A set it accepted answers `holds` for every name in it. A set that loaded and cannot find
//!   its own names is a source that blocks nothing.
//! - Encoding what was decoded gives the same bytes back. So the two halves agree, and a file
//!   this build wrote is one it reads.
//!
//! Half the inputs are sealed with a correct checksum before they are decoded. Without that,
//! almost nothing gets past the first check and the fuzzer never reaches a length field. Sealing
//! is what a file this server wrote with a bug in it looks like, which is the case the structure
//! checks exist for.
//!
//! `docs/04-blocking-and-first-deploy/02-atomic-list-compilation.md` has the format.

#![no_main]

use blocklist::artifact::{self, Artifact};
use blocklist::{Exceptions, Key, Name, labels};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The first byte says whether to seal the rest, so both a random file and a file that
    // matches its own checksum are exercised.
    let (choice, rest) = data.split_first().unwrap_or((&0, &[]));
    let mut bytes = rest.to_vec();
    if choice & 1 == 1 {
        let checksum = blake3::hash(&bytes);
        bytes.extend_from_slice(checksum.as_bytes());
    }

    let Ok(read) = artifact::decode(&bytes) else {
        return;
    };
    check(&read);

    // What was decoded encodes to the same bytes. The scope is not in the file, so it is given
    // here and taken off again.
    let again = artifact::encode(&read.clone().compiled(Exceptions::Source), &read.record);
    assert_eq!(
        again, bytes,
        "a file that decoded does not encode back to itself"
    );
    let twice = artifact::decode(&again).expect("what this build wrote reads again");
    assert_eq!(twice, read, "the second read differs from the first");
});

/// What has to hold of a set that loaded.
fn check(read: &Artifact) {
    let sets = [
        read.rules.blocks_exact(),
        read.rules.blocks_subtree(),
        read.rules.allows_exact(),
        read.rules.allows_subtree(),
    ];
    for set in sets {
        let mut before: Option<Vec<u8>> = None;
        for at in 0..set.len() {
            let entry = set.get(at).expect("a set answers for every index below its length");
            assert!(!entry.is_empty(), "an entry of no bytes loaded");

            // A run of length-prefixed labels that ends where the entry does, which is what the
            // matcher reads these bytes as.
            let found: Vec<&[u8]> = labels(entry).collect();
            assert!(!found.is_empty(), "an entry holds no labels");
            let width: usize = found.iter().map(|label| 1 + label.len()).sum();
            assert_eq!(width, entry.len(), "an entry's labels do not fill it");
            for label in &found {
                assert!(!label.is_empty(), "an entry holds an empty label");
                assert!(label.len() <= Name::MAX_LABEL, "an entry holds a long label");
            }

            // In the order a binary search needs.
            if let Some(before) = &before {
                assert!(
                    entry > before.as_slice(),
                    "a set loaded with its entries out of order"
                );
            }
            before = Some(entry.to_vec());

            // And the set finds what it holds, which is the whole point of loading one.
            assert!(set.holds(entry), "a set does not hold its own entry");
            assert_eq!(set.find(entry), Some(at), "a set finds its entry elsewhere");
        }
    }

    // A key built from a name in the set finds it, so the bytes on disk are the bytes a request
    // searches for.
    if let Some(entry) = read.rules.blocks_subtree().get(0) {
        let text = blocklist::text_of(entry);
        if let Ok(name) = Name::new(text.as_bytes()) {
            let key = Key::from(&name);
            assert_eq!(
                key.encoded(),
                name.encoded(),
                "a name out of a loaded set keys differently from the way it is stored"
            );
        }
    }
}
