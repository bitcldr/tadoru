//! What the transport tests answer with.
//!
//! A transport test needs one name that answers without a socket to anywhere else. This server
//! holds no name until a zone gives it one, so the zone is here rather than in the pipeline
//! (`04-blocking-and-first-deploy/10-local-zone-lite.md`). The tests ask for `example.test`,
//! which is reserved for exactly this by RFC 6761.

#![allow(clippy::expect_used)]

use std::sync::Arc;

/// The one zone the transport tests ask for, compiled the way a generation compiles it.
pub(crate) fn zones() -> Arc<zone::Zones> {
    let read = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id this fixture wrote"),
        dns_proto::Name::from_text("example.test.").expect("an apex this fixture wrote"),
        "$TTL 300\n\
         @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.example.test.\n\
         @  IN A   127.0.0.1\n\
         ns IN A   127.0.0.1\n",
    )
    .expect("a zone this fixture wrote");
    // Upstream, so the set holds the one zone and the built-in served ones stay out of a
    // transport test. A transport test is about the socket rather than about which names exist.
    Arc::new(zone::Zones::new(vec![read], zone::Served::Upstream).expect("one zone is one name"))
}
