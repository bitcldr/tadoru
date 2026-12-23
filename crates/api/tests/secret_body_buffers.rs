//! The buffers of the read of the body of `PUT /api/node/secrets/{name}`: the value is decoded
//! once, into one buffer that is wiped at its drop, and that buffer moves into the secret. No
//! second buffer holds the text: not a scratch buffer of `serde_json`, which keeps the decoded
//! bytes of an escape and frees them unwiped, and not a copy of the text into a new string.
//!
//! The heap profiler of `dhat`, in its testing mode, replaces the global allocator of this test
//! binary, so the binary holds this one test. It counts the blocks that the read makes: the buffer
//! of the name of the member and the buffer of the value, and no other.
//!
//! The profiler counts the blocks of each thread, and the main thread of the test harness makes a
//! few of its own just after it starts the test. Such a block can only add to a count, and the main
//! thread then waits. So the test reads the body `READS` times, each under a profiler of its own,
//! and holds the read with the fewest blocks to the exact numbers. A block that the read itself
//! makes is in every count, the lowest too.

// A test panics where a program would answer.
#![allow(clippy::unwrap_used)]

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// How many times the test reads the body: far more than the blocks that the harness makes.
const READS: usize = 100;

fn wiped_at_drop<T: zeroize::ZeroizeOnDrop>() {}

/// A value with escapes, a surrogate pair among them, is read with two blocks made: the name
/// buffer of 16 bytes and the value buffer of 1,025 bytes, which is the one that the secret holds.
/// Break: read the value with `serde_json`, or copy it into a new secret, either of which makes a
/// third block, or a smaller live buffer.
#[test]
fn the_read_makes_the_buffer_of_the_name_and_the_buffer_of_the_secret_alone() {
    wiped_at_drop::<tadoru_core::Secret>();
    wiped_at_drop::<zeroize::Zeroizing<Vec<u8>>>();
    let body = br#"{"value": "pa\"ss\u00e9\ud83d\ude00 word!"}"#;

    let stats = (0..READS)
        .map(|_| {
            let profiler = dhat::Profiler::builder().testing().build();
            let value = api::node_secrets::body::read(body).unwrap();
            let stats = dhat::HeapStats::get();
            drop(profiler);
            assert_eq!(value.expose(), "pa\"ss\u{e9}\u{1f600} word!");
            stats
        })
        .min_by_key(|stats| stats.total_blocks)
        .unwrap();

    // The value is alive: one block of 1,025 bytes is all that the read keeps, so a copy into a
    // string of the exact size of the text, which frees the buffer, is seen here.
    assert_eq!(stats.curr_blocks, 1, "{stats:?}");
    assert_eq!(stats.curr_bytes, 1025, "{stats:?}");
    assert_eq!(stats.total_blocks, 2, "{stats:?}");
    assert_eq!(stats.total_bytes, 16 + 1025, "{stats:?}");
}
