//! The replay of the regressions of the fuzz target `proxy_reply`, with a named test per fixture
//! stating what it must do. The first files were written by hand, from the rules of the reader.

// Tests panic on purpose: a fixture that will not load, or an assertion that does not hold, is a
// failure and not something to recover from.
#![allow(clippy::expect_used)]

use outbound::Problem;
use outbound::socks::{LONGEST, Method, Read, Reply, ReplyCode, read};

#[path = "../../src/socks/properties.rs"]
pub mod properties;

/// A fixture of `proxy_reply`, as the fuzz target reads it: the first byte chooses the reply.
pub fn fixture(name: &str) -> (Reply, Vec<u8>) {
    let bytes = super::inputs("proxy_reply")
        .into_iter()
        .find(|(found, _)| found == name)
        .map(|(_, bytes)| bytes)
        .unwrap_or_else(|| panic!("no fixture named {name}"));
    let reply = properties::reply_of(bytes[0]);
    (reply, bytes[1..].to_vec())
}

/// A refusal is made by the bytes up to it: the prefix that holds them gives it alone, the prefix
/// one byte shorter still waits, and the fixture holds bytes after the refusing byte.
fn refused(name: &str, problem: Problem, bytes_needed: usize) {
    let (reply, input) = fixture(name);
    assert!(
        bytes_needed < input.len(),
        "{name} has no byte after the refusal"
    );
    assert!(
        matches!(
            read(&input[..bytes_needed - 1], reply),
            Ok(Read::Incomplete { .. })
        ),
        "{name}"
    );
    assert_eq!(read(&input, reply), Err(problem.clone()), "{name}");
    assert_eq!(read(&input[..bytes_needed], reply), Err(problem), "{name}");
}

/// A reply code that is not 0 refuses after 2 bytes, before the rest of the head is there.
#[test]
fn a_reply_code_refuses_after_two_bytes() {
    refused(
        "connect-code-5-after-two-bytes",
        Problem::Refused(ReplyCode::CONNECTION_REFUSED),
        2,
    );
}

/// A version that is not 5 is refused at the first byte of the reply of the method.
#[test]
fn a_method_reply_of_version_4_is_refused() {
    refused(
        "method-version-4",
        Problem::Version {
            expected: 5,
            found: 4,
        },
        1,
    );
}

/// A reserved byte that is not 0 is refused at once.
#[test]
fn a_reserved_byte_of_1_is_refused() {
    refused("connect-reserved-1", Problem::Reserved { found: 1 }, 3);
}

/// A domain of length 0 is refused at its length byte, before any name byte.
#[test]
fn a_domain_of_length_0_is_refused() {
    refused("connect-domain-of-0", Problem::EmptyDomain, 5);
}

/// An address type that is not 1, 3 or 4 is refused at its byte.
#[test]
fn an_address_type_of_2_is_refused() {
    refused(
        "connect-address-type-2",
        Problem::AddressType { found: 2 },
        4,
    );
}

/// The reader takes the length of the reply and leaves the tunnel bytes after it, for an
/// IPv6 address and for the longest domain.
#[test]
fn the_tunnel_bytes_after_a_reply_are_left() {
    let (reply, input) = fixture("connect-ipv6-with-tunnel-bytes");
    assert_eq!(read(&input, reply), Ok(Read::Complete { length: 22 }));
    let (reply, input) = fixture("connect-domain-of-255-with-tunnel-bytes");
    assert_eq!(read(&input, reply), Ok(Read::Complete { length: 262 }));
}

/// A method that the client did not offer is refused, and so is X'FF'.
#[test]
fn a_method_that_was_not_offered_is_refused() {
    refused(
        "method-none-offered-userpass-chosen",
        Problem::MethodNotOffered { method: 2 },
        2,
    );
    refused(
        "method-no-acceptable",
        Problem::NoAcceptableMethod {
            offered: Method::UsernamePassword,
        },
        2,
    );
}

/// A login with a status that is not 0 is refused, and a login with the version of the reply
/// of the method is refused at its first byte.
#[test]
fn a_login_is_refused_by_its_status_or_its_version() {
    refused("login-refused", Problem::LoginRefused { status: 1 }, 2);
    refused(
        "login-wrong-version",
        Problem::Version {
            expected: 1,
            found: 5,
        },
        1,
    );
}

/// Every file, as the fuzz target holds it: the oracle of the reader.
#[test]
fn every_regression_holds_the_properties_of_the_reader() {
    for (name, bytes) in super::inputs("proxy_reply") {
        if let Err(broken) = properties::holds(&bytes) {
            panic!("{name}: {broken}");
        }
    }
}

/// The seeds hold the properties too, so a seed that the format outgrew is found here.
#[test]
fn every_seed_holds_the_properties_of_the_reader() {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join("seeds")
        .join("proxy_reply");
    let mut count = 0;
    for entry in std::fs::read_dir(&dir).expect("seeds dir") {
        let path = entry.expect("entry").path();
        let bytes = std::fs::read(&path).expect("seed");
        if let Err(broken) = properties::holds(&bytes) {
            panic!("{}: {broken}", path.display());
        }
        count += 1;
    }
    assert!(count > 0, "no seeds in {}", dir.display());
}
