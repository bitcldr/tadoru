//! Fuzz the data of an SVCB or HTTPS record (RFC 9460 section 2.2).
//!
//! The reader takes the RDATA of a record that arrived from an upstream. Data that reads must write
//! back to exactly the bytes it came from, because the reader refuses every form the writer would
//! change: keys out of order or twice, a compressed target, and a typed value of the wrong format.
//! The constructor takes the parameters that the reader gave and builds the same value.

#![no_main]

use dns_proto::ServiceBinding;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(binding) = ServiceBinding::parse(data) else {
        return;
    };
    let mut written = Vec::new();
    binding.write(&mut written);
    assert_eq!(written, data, "data that reads writes back unchanged");
    let built = ServiceBinding::new(
        binding.priority(),
        binding.target().clone(),
        binding.params().to_vec(),
    )
    .expect("the parameters of data that reads must build");
    assert_eq!(built, binding);
});
