//! Fuzz the length prefix and the pipelining of a plain TCP connection, through the reader of the
//! connection over an in-memory stream, with no socket.
//!
//! The first octet picks how the rest is written to the connection: all at once, or in pieces of
//! 1, 2 or 7 octets. The rest is the stream the peer sends, then its end. What this target holds
//! the connection to:
//!
//! - It never panics or hangs, and what it writes is a run of whole frames, each a response.
//! - It answers only a frame that the peer sent whole, and no frame twice, so a prefix or a body
//!   that the stream ends inside gets no answer, and no message is read across two frames.
//! - Where the stream ends between two frames, the way the octets arrive changes nothing, and
//!   each message gets the answer that it gets alone on a connection of its own.
//!
//! The checks are in `crates/server/src/tcp_fuzzing.rs`, so `cargo test` runs the seeds through
//! them.

#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use pipeline::{DnsService, Settings};
use tokio::runtime::Runtime;

/// One runtime for the whole run. Building one per input would measure tokio rather than the
/// connection.
fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a current-thread runtime")
    })
}

/// A service over one zone, `example.test`, with no rate limit and no forwarder, so the same
/// message gets the same answer on any connection.
fn service() -> &'static DnsService {
    static SERVICE: OnceLock<DnsService> = OnceLock::new();
    SERVICE.get_or_init(|| {
        let everyone = ["0.0.0.0/0", "::/0"]
            .iter()
            .filter_map(|net| dns_proto::IpNet::parse(net))
            .collect::<Vec<_>>();
        let zone = zone::Zone::read(
            zone::ZoneId::new("example-test").expect("an id"),
            dns_proto::Name::from_text("example.test.").expect("an apex"),
            "$TTL 300\n\
             @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
             @  IN NS  ns.example.test.\n\
             @  IN A   127.0.0.1\n\
             ns IN A   127.0.0.1\n",
        )
        .expect("a zone")
        .with_overrides(zone::Overrides::new(None, None, Some(everyone.clone())));
        let zones = zone::Zones::new(vec![zone], zone::Served::Upstream).expect("one zone");
        let service = DnsService::new().with_zones(Arc::new(zones));
        let running = service.settings();
        service.reload(
            tadoru_core::Revision::new(1),
            Settings {
                zone_query_from: everyone,
                rates: tadoru_core::RateLimits::off(),
                ..running
            },
        );
        service
    })
}

fuzz_target!(|data: &[u8]| {
    if let Err(failure) = runtime().block_on(server::frames_for_fuzzing(service(), data)) {
        panic!("{failure}");
    }
});
