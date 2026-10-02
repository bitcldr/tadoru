//! Fuzz the cache lifetime of a DNS over HTTPS answer.
//!
//! `freshness` walks the octets of a message without parsing it, so it is a second reader of the
//! same format, and two readers can disagree. What this target holds it to:
//!
//! - It answers for any input, and never panics.
//! - Where `Message::parse` reads the input, the lifetime is the one the parsed records give: the
//!   smallest answer TTL, or for an empty answer section the first SOA of the authority section at
//!   the smaller of its TTL and its MINIMUM, or zero. The oracle is written here from the records,
//!   rather than taken from the walk, so a walk that skips a record wrong cannot agree with itself.

#![no_main]

use dns_proto::{Message, RData, Ttl, freshness};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let walked = freshness(data);
    assert!(walked.seconds() <= Ttl::MAX, "a lifetime past 31 bits");

    let Ok(message) = Message::parse(data) else {
        return;
    };
    let expected = match message.answers.iter().map(|record| record.ttl).min() {
        Some(smallest) => smallest,
        None => message
            .authorities
            .iter()
            .find_map(|record| match &record.rdata {
                // The MINIMUM field under the rule of RFC 2181 section 8, as a TTL is.
                RData::Soa(soa) => Some(record.ttl.min(Ttl::new(soa.minimum).unwrap_or(Ttl::ZERO))),
                _ => None,
            })
            .unwrap_or(Ttl::ZERO),
    };
    assert_eq!(walked, expected, "the walk and the parsed records disagree");
});
