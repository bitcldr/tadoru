//! Fuzz the reader of the head of an archive: any bytes in, as the decompressed `tar` stream, and a
//! head or a refusal out, never a panic.
//!
//! The head is the manifest and the MAC after it, which a restore reads before it checks the MAC,
//! so an attacker writes every byte of it (ADR-380). What this holds the reader to:
//!
//! - It reads at most `HEAD_LIMIT` bytes of the stream, whatever its headers say, so a payload
//!   before the manifest or a long PAX header cannot fill memory.
//! - A head that it took has a MAC exactly where its manifest names keys.
//! - Settings that the check takes are within the cost that this build writes, with one lane, so a
//!   crafted archive cannot make a restore run a dearer Argon2id.
//!
//! `docs/03-config-store-and-api/14-backup-restore.md`, "Encryption", has the format.

#![no_main]

use std::io::Read;

use libfuzzer_sys::fuzz_target;
use state::backup::{HEAD_LIMIT, Head, MOST_MEMORY_KIB, MOST_PASSES};

struct Counted<'a> {
    bytes: &'a [u8],
    read: u64,
}

impl Read for Counted<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.bytes.read(buffer)?;
        self.read += read as u64;
        Ok(read)
    }
}

fuzz_target!(|data: &[u8]| {
    let mut counted = Counted {
        bytes: data,
        read: 0,
    };
    let head = Head::read(&mut counted);
    assert!(counted.read <= HEAD_LIMIT, "read {} bytes", counted.read);
    let Ok(head) = head else {
        return;
    };
    let keys = head
        .manifest
        .encryption
        .as_ref()
        .and_then(|encryption| encryption.keys.as_ref());
    assert_eq!(keys.is_some(), head.mac.is_some());
    if let Some(keys) = keys
        && keys.check().is_ok()
    {
        assert!(keys.memory_kib <= MOST_MEMORY_KIB);
        assert!((1..=MOST_PASSES).contains(&keys.passes));
        assert_eq!(keys.lanes, 1);
    }
});
