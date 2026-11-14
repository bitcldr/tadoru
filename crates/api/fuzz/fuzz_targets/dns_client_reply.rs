//! Fuzz the conversion of a reply of the DNS client: `api::dns_client::convert` on any octets, as
//! the octets of a reply, within 1 MiB of text and within the bound of text that the first two
//! octets give. It never panics, and each result holds the oracle of
//! `tests/support/dns_client_reply.rs`, which reads the octets again with `dns-proto` and `zone`.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/dns_client_reply.rs"]
mod dns_client_reply;

fuzz_target!(|data: &[u8]| {
    if let Err(error) = dns_client_reply::check(data) {
        panic!("{error}");
    }
});
