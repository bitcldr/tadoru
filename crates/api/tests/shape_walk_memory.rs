//! The memory of the walk of the shape of a settings body: a body whose member holds a key of
//! 1 MiB and 120 levels of tables under it, with a wrong shape of `transfer` at the end, is
//! refused by `settings_payload` under a bound of the peak of live bytes that is a small multiple
//! of the charge of the request.
//!
//! The charge of a request is the bytes of its body: the guard of the body takes them from its
//! budget before the handler runs. The walk borrows the value that the read of the body made, and
//! holds one place of a bounded size, so the peak is the read of the body and little more. A walk
//! that copied the value, or the place of each level with the long key in it, held some 120 MiB
//! for a body of 1 MiB.
//!
//! The heap profiler of `dhat`, in its testing mode, replaces the global allocator of this test
//! binary, so the binary holds this one test. It counts the blocks made after it starts, so its
//! peak is the peak above the setup, which makes the body and the headers first.
//!
//! To read the peak, run `cargo test -p api --test shape_walk_memory -- --nocapture`.

// A test panics where a program would answer.
#![allow(clippy::expect_used, clippy::unwrap_used)]

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// The length of the long key of the body.
const KEY: usize = 1 << 20;

/// How many levels of tables the body holds under the long key.
const DEPTH: usize = 120;

/// The most live bytes above the setup that the refusal may reach, as a multiple of the charge
/// of the request, the length of its body.
const PEAK_PER_CHARGED_BYTE: usize = 2;

#[test]
fn a_deep_body_with_a_long_key_stays_inside_its_charge() {
    let mut body = format!(r#"{{"zones": {{"{}": "#, "k".repeat(KEY));
    for _ in 0..DEPTH {
        body.push_str(r#"{"a": "#);
    }
    body.push_str(r#"{"transfer": 5}"#);
    for _ in 0..DEPTH {
        body.push('}');
    }
    body.push_str("}}");
    let charge = body.len();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );

    let profiler = dhat::Profiler::builder().testing().build();
    let refused = api::routes::settings_payload(&headers, "server.toml", &body).unwrap_err();
    let stats = dhat::HeapStats::get();
    drop(profiler);
    println!(
        "the refusal of a body of {charge} bytes: {} blocks, {} bytes made, a peak of {} live \
         bytes",
        stats.total_blocks, stats.total_bytes, stats.max_bytes
    );
    assert_eq!(refused.status, 422, "{refused:?}");
    assert_eq!(refused.setting.as_deref(), Some("zones"), "{refused:?}");
    assert!(
        stats.max_bytes <= PEAK_PER_CHARGED_BYTE * charge,
        "a peak of {} live bytes for a charge of {charge} bytes",
        stats.max_bytes
    );
}
