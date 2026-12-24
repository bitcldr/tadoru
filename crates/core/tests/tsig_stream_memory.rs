//! The memory of the check of a stream: 99 messages of 65,535 octets in a row with no TSIG record
//! pass under a bound of the peak of live bytes, and the 100th fails.
//!
//! The check keeps no message and makes no copy of one. It feeds each message with no record into
//! one HMAC, and gives it back borrowed. The walk of the records of a message builds one name at a
//! time at a compression pointer, at most 255 octets, and drops it before the next owner. So the
//! peak of the live bytes of the 99 calls stays under 1 KiB above the state that was there before
//! them, where a copy of each message would hold some 6 MB.
//!
//! The heap profiler of `dhat`, in its testing mode, replaces the global allocator of this test
//! binary, so the binary holds this one test. It counts the blocks made after it starts, and it
//! ignores a free of an older block, so its peak is the peak above the state of the setup. The
//! setup makes the stream, its first message, and one buffer at its full capacity before the
//! profiler starts. Each message is written into that buffer, so the test holds no 6 MB either.
//!
//! To read the peak, run `cargo test -p tadoru-core --test tsig_stream_memory -- --nocapture`.

// A test panics where a program would answer.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::borrow::Cow;
use std::sync::Arc;

use dns_proto::Name;
use dns_proto::tsig::{self, Tsig};
use hmac::{Hmac, Mac as _};
use sha2::Sha256;
use tadoru_core::Transport;
use tadoru_core::tsig::{
    Judged, Replays, ReplyFault, TsigAlgorithm, TsigAsked, TsigKey, TsigKeys, judge,
};

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

const NOW: u64 = 1_700_000_000;
const SECRET: &[u8] = b"the secret of the memory test 32";
const ID: u16 = 0x5151;
const MAX: usize = 65_535;

/// The most live bytes above the setup that the 99 calls may reach.
const PEAK: usize = 1_024;

/// The header and the question `example.com. AXFR IN`, with `answers` records to come.
fn head(wire: &mut Vec<u8>, answers: u16) {
    wire.extend_from_slice(&ID.to_be_bytes());
    wire.extend_from_slice(&[0x84, 0, 0, 1]);
    wire.extend_from_slice(&answers.to_be_bytes());
    wire.extend_from_slice(&[0, 0, 0, 0]);
    wire.extend_from_slice(b"\x07example\x03com\x00\x00\xFC\x00\x01");
}

/// A message of exactly 65,535 octets with no TSIG record, written into `wire`, which has the
/// room. The first record has the owner `www.example.com.` in full. Each later one has a label
/// and a pointer to that owner, or a pointer to the question, so the walk builds a name for each.
/// The last record is a TXT record whose data fills the message to the octet.
fn unsigned(wire: &mut Vec<u8>, seed: u8) {
    // Each record but the first and the last: an owner, the type, class, TTL and RDLENGTH, and
    // the data, 20 octets.
    const RECORD: usize = 20;
    const QUESTION: usize = 12 + 17;
    const FIRST: usize = 17 + 10 + 4;
    const FILL: usize = 2 + 10;
    wire.clear();
    let count = (MAX - QUESTION - FIRST - FILL) / RECORD;
    head(wire, u16::try_from(count + 2).unwrap());
    wire.extend_from_slice(
        b"\x03www\x07example\x03com\x00\x00\x01\x00\x01\x00\x00\x0E\x10\x00\x04",
    );
    wire.extend_from_slice(&[192, 0, 2, seed]);
    for index in 0..count {
        let octet = u8::try_from(index % 200).unwrap();
        if index % 2 == 0 {
            // A label, then a pointer to `www.example.com.` at 29, and an address.
            wire.extend_from_slice(&[3, b'a' + octet % 26, b'b', b'c', 0xC0, 29]);
            wire.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0x0E, 0x10, 0, 4]);
            wire.extend_from_slice(&[198, 51, octet, seed]);
        } else {
            // A pointer to the question, and a TXT record of 8 octets.
            wire.extend_from_slice(&[0xC0, 0x0C]);
            wire.extend_from_slice(&[0, 16, 0, 1, 0, 0, 0x0E, 0x10, 0, 8]);
            wire.extend_from_slice(&[7, b'p', b'a', b'd', b'd', b'i', b'n', octet]);
        }
    }
    let rest = MAX - wire.len() - FILL;
    wire.extend_from_slice(&[0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0x0E, 0x10]);
    wire.extend_from_slice(&u16::try_from(rest).unwrap().to_be_bytes());
    let len = wire.len();
    wire.resize(len + rest, seed);
}

/// A short message with no record of TSIG, and with records.
fn short(id: u16) -> Vec<u8> {
    let mut wire = Vec::new();
    head(&mut wire, 1);
    wire[0..2].copy_from_slice(&id.to_be_bytes());
    wire.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0x0E, 0x10, 0, 4, 192, 0, 2, 7]);
    wire
}

#[test]
fn ninety_nine_long_unsigned_messages_hold_no_copy_and_the_hundredth_fails() {
    let key = Arc::new(
        TsigKey::new(
            &Name::from_text("key.test.").unwrap(),
            TsigAlgorithm::HmacSha256,
            SECRET,
        )
        .unwrap(),
    );
    let mut request = short(ID);
    request[2] = 0;
    request[6..8].copy_from_slice(&[0, 0]);
    request.truncate(12 + 17);
    let asked = TsigAsked::sign(&mut request, Arc::clone(&key), NOW).unwrap();
    let mut keys = TsigKeys::new();
    keys.add(TsigKey::new(key.name(), key.algorithm(), SECRET).unwrap())
        .unwrap();
    let Judged::Signed(signed) = judge(&request, &keys, &Replays::new(), Transport::Tcp, NOW)
    else {
        panic!("the request that TsigAsked signed");
    };
    let mut signer = signed.stream();
    let mut first = short(ID);
    signer.sign(&mut first, NOW).unwrap();
    let mut stream = asked.stream();
    drop(stream.next(&first, NOW).unwrap());

    let prior = tsig::find(&first).unwrap().unwrap().record().mac().to_vec();
    let mut hmac = <Hmac<Sha256>>::new_from_slice(SECRET).unwrap();
    tsig::prior_mac_input(&prior, |octets| hmac.update(octets)).unwrap();
    let mut wire = Vec::with_capacity(MAX);
    unsigned(&mut wire, 0);
    assert_eq!(wire.len(), MAX);
    assert_eq!(wire.capacity(), MAX);
    assert!(tsig::find(&wire).unwrap().is_none());

    let profiler = dhat::Profiler::builder().testing().build();
    for seed in 0..99 {
        unsigned(&mut wire, seed);
        hmac.update(&wire);
        let back = stream.next(&wire, NOW).unwrap();
        assert!(matches!(back, Cow::Borrowed(octets) if octets == wire.as_slice()));
    }
    let stats = dhat::HeapStats::get();
    drop(profiler);
    println!(
        "the 99 calls: {} blocks, {} bytes made, a peak of {} live bytes",
        stats.total_blocks, stats.total_bytes, stats.max_bytes
    );
    assert!(
        stats.total_blocks > 0,
        "the walk builds names, which the count must see"
    );
    assert!(
        stats.max_bytes < PEAK,
        "a peak of {} live bytes above the setup",
        stats.max_bytes
    );

    let last = short(ID);
    let record = Tsig::new(
        key.name().borrowed(),
        Name::from_text("hmac-sha256.").unwrap(),
        NOW,
        300,
        ID,
    )
    .unwrap();
    tsig::later_input(&last, &record, |octets| hmac.update(octets)).unwrap();
    let mac = hmac.finalize().into_bytes();
    let mut signed_last = last.clone();
    tsig::append(&mut signed_last, &record.with_mac(&mac[..])).unwrap();
    assert_eq!(stream.next(&signed_last, NOW), Ok(Cow::Owned(last)));
    assert_eq!(stream.finish(), Ok(()));

    let mut stream = asked.stream();
    stream.next(&first, NOW).unwrap();
    for count in 1..=100 {
        let result = stream.next(&wire, NOW);
        if count < 100 {
            assert!(result.is_ok(), "{count}");
        } else {
            assert_eq!(result, Err(ReplyFault::Unsigned));
        }
    }
}
