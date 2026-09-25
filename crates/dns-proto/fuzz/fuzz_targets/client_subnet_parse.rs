//! Fuzz the EDNS Client Subnet option (RFC 7871 section 6).
//!
//! The option arrives from anybody who sends a query, so its reader is network input. A value that
//! reads must write back to exactly the bytes it came from, because the reader refuses every form
//! the writer would change: a bit past the source length, and too few or too many octets.

#![no_main]

use dns_proto::ClientSubnet;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(subnet) = ClientSubnet::parse(data) else {
        return;
    };
    assert_eq!(subnet.to_value(), data, "an option that reads writes back unchanged");
    let again = ClientSubnet::parse(&subnet.to_value()).expect("an option we wrote must read");
    assert_eq!(again, subnet);
});
