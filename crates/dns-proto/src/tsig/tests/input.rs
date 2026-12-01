//! The input of a MAC against octets written by hand from RFC 8945 section 4.3: a request, an
//! answer, a later message of a stream, a forwarded request with another ID, and a BADTIME answer
//! with its Other Data. Each expected input is a literal, part by part, and none is computed.

use super::{TSIG, TSIG_POINTER, found, message, record};
use crate::tsig::{
    TsigError, answer_input, append, find, later_input, prior_mac_input, request_input, without,
};

/// Every octet that the functions feed, in order.
fn collect(run: impl FnOnce(&mut dyn FnMut(&[u8]))) -> Vec<u8> {
    let mut input = Vec::new();
    run(&mut |octets: &[u8]| input.extend_from_slice(octets));
    input
}

/// The input of the MAC of the signed query of the tests: the query with ARCOUNT 0 and the ID
/// `0x1234`, then the TSIG variables of `TSIG`.
const REQUEST_INPUT: &[u8] = b"\
    \x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\
    \x07example\x03com\x00\x00\x01\x00\x01\
    \x03key\x07example\x03com\x00\
    \x00\xFF\
    \x00\x00\x00\x00\
    \x0Bhmac-sha256\x00\
    \x00\x00\x65\x53\xF1\x00\
    \x01\x2C\
    \x00\x00\
    \x00\x00";

/// The input of the MAC of a request that `wire` holds.
fn request_of(wire: &[u8]) -> Vec<u8> {
    let found = found(wire);
    let before = without(&found);
    collect(|feed| request_input(&before, found.record(), feed).unwrap())
}

#[test]
fn the_input_of_a_request_is_the_message_and_the_variables() {
    assert_eq!(request_of(&message(&[], &[], &[TSIG])), REQUEST_INPUT);
}

#[test]
fn a_key_name_and_an_algorithm_in_mixed_case_go_in_lower_case() {
    let mixed = b"\x03KeY\x07ExAmPlE\x03CoM\x00\
        \x00\xFA\x00\xFF\x00\x00\x00\x00\x00\x21\
        \x0BHMAC-ShA256\x00\
        \x00\x00\x65\x53\xF1\x00\x01\x2C\x00\x04\xDE\xAD\xBE\xEF\x12\x34\x00\x00\x00\x00";
    let wire = message(&[], &[], &[mixed]);
    let found = found(&wire);
    assert_eq!(
        found.record().name().wire(),
        b"\x03KeY\x07ExAmPlE\x03CoM\x00"
    );
    assert_eq!(request_of(&wire), REQUEST_INPUT);
}

#[test]
fn a_key_name_as_a_pointer_goes_in_in_full() {
    assert_eq!(
        request_of(&message(&[], &[], &[TSIG_POINTER])),
        REQUEST_INPUT
    );
}

#[test]
fn a_forwarded_request_goes_in_with_its_original_id() {
    let mut wire = message(&[], &[], &[TSIG]);
    wire[..2].copy_from_slice(b"\xBE\xEF");
    assert_eq!(request_of(&wire), REQUEST_INPUT);
    // The control: an Original ID of `0xBEEF` puts `0xBEEF` in the input.
    let mut own = TSIG.to_vec();
    own[54..56].copy_from_slice(b"\xBE\xEF");
    let wire = message(&[], &[], &[&own]);
    assert_eq!(&request_of(&wire)[..2], b"\xBE\xEF");
    assert_eq!(request_of(&wire)[2..], REQUEST_INPUT[2..]);
}

#[test]
fn the_signer_and_the_receiver_feed_the_same_octets() {
    let before = message(&[], &[], &[]);
    let signed = collect(|feed| request_input(&before, &record(), feed).unwrap());
    let mut wire = before.clone();
    append(&mut wire, &record()).unwrap();
    assert_eq!(signed, REQUEST_INPUT);
    assert_eq!(request_of(&wire), REQUEST_INPUT);
}

/// An answer to the query: QR, RD and RA, one A record, and a TSIG record of Time Signed
/// `0x6553F101` with the MAC `01 02 03 04`.
const ANSWER: &[u8] = b"\
    \x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x01\
    \x07example\x03com\x00\x00\x01\x00\x01\
    \xC0\x0C\x00\x01\x00\x01\x00\x00\x0E\x10\x00\x04\xC0\x00\x02\x01\
    \x03key\xC0\x0C\x00\xFA\x00\xFF\x00\x00\x00\x00\x00\x21\
    \x0Bhmac-sha256\x00\
    \x00\x00\x65\x53\xF1\x01\x01\x2C\x00\x04\x01\x02\x03\x04\x12\x34\x00\x00\x00\x00";

#[test]
fn the_input_of_an_answer_starts_with_the_request_mac() {
    let found = found(ANSWER);
    let before = without(&found);
    let input =
        collect(|feed| answer_input(b"\xDE\xAD\xBE\xEF", &before, found.record(), feed).unwrap());
    let expected: &[u8] = b"\
        \x00\x04\xDE\xAD\xBE\xEF\
        \x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\
        \x07example\x03com\x00\x00\x01\x00\x01\
        \xC0\x0C\x00\x01\x00\x01\x00\x00\x0E\x10\x00\x04\xC0\x00\x02\x01\
        \x03key\x07example\x03com\x00\
        \x00\xFF\
        \x00\x00\x00\x00\
        \x0Bhmac-sha256\x00\
        \x00\x00\x65\x53\xF1\x01\
        \x01\x2C\
        \x00\x00\
        \x00\x00";
    assert_eq!(input, expected);
}

#[test]
fn a_truncated_request_mac_goes_in_as_it_came() {
    let found = found(ANSWER);
    let before = without(&found);
    let input = collect(|feed| answer_input(b"\xDE\xAD", &before, found.record(), feed).unwrap());
    assert_eq!(&input[..4], b"\x00\x02\xDE\xAD");
    assert_eq!(
        &input[4..16],
        b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
    );
}

#[test]
fn the_input_of_a_badtime_answer_holds_its_error_and_other_data() {
    // NOTAUTH, the question alone, and a TSIG record with the time of the request, BADTIME, and the
    // time of the server, 1,700,000,256, as Other Data.
    let wire: &[u8] = b"\
        \x12\x34\x80\x09\x00\x01\x00\x00\x00\x00\x00\x01\
        \x07example\x03com\x00\x00\x01\x00\x01\
        \x03key\xC0\x0C\x00\xFA\x00\xFF\x00\x00\x00\x00\x00\x27\
        \x0Bhmac-sha256\x00\
        \x00\x00\x65\x53\xF1\x00\x01\x2C\x00\x04\x0A\x0B\x0C\x0D\x12\x34\x00\x12\x00\x06\
        \x00\x00\x65\x53\xF2\x00";
    let found = found(wire);
    assert_eq!(found.record().error(), TsigError::BADTIME);
    let before = without(&found);
    let input =
        collect(|feed| answer_input(b"\xDE\xAD\xBE\xEF", &before, found.record(), feed).unwrap());
    let expected: &[u8] = b"\
        \x00\x04\xDE\xAD\xBE\xEF\
        \x12\x34\x80\x09\x00\x01\x00\x00\x00\x00\x00\x00\
        \x07example\x03com\x00\x00\x01\x00\x01\
        \x03key\x07example\x03com\x00\
        \x00\xFF\
        \x00\x00\x00\x00\
        \x0Bhmac-sha256\x00\
        \x00\x00\x65\x53\xF1\x00\
        \x01\x2C\
        \x00\x12\
        \x00\x06\
        \x00\x00\x65\x53\xF2\x00";
    assert_eq!(input, expected);
}

#[test]
fn the_input_of_a_later_message_is_the_prior_mac_the_messages_and_the_timers() {
    // A message of a transfer with no TSIG record, then one with a record of Time Signed
    // `0x6553F102`. Neither has a question.
    let unsigned: &[u8] = b"\
        \x12\x34\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00\
        \x03www\x07example\x03com\x00\x00\x01\x00\x01\x00\x00\x0E\x10\x00\x04\xC0\x00\x02\x02";
    let signed: &[u8] = b"\
        \x12\x34\x84\x00\x00\x00\x00\x01\x00\x00\x00\x01\
        \x04mail\x07example\x03com\x00\x00\x01\x00\x01\x00\x00\x0E\x10\x00\x04\xC0\x00\x02\x03\
        \x03key\x07example\x03com\x00\x00\xFA\x00\xFF\x00\x00\x00\x00\x00\x21\
        \x0Bhmac-sha256\x00\
        \x00\x00\x65\x53\xF1\x02\x01\x2C\x00\x04\x05\x06\x07\x08\x12\x34\x00\x00\x00\x00";
    assert_eq!(find(unsigned), Ok(None));
    let found = found(signed);
    let before = without(&found);
    let input = collect(|feed| {
        prior_mac_input(b"\x01\x02\x03\x04", &mut *feed).unwrap();
        feed(unsigned);
        later_input(&before, found.record(), feed).unwrap();
    });
    let expected: &[u8] = b"\
        \x00\x04\x01\x02\x03\x04\
        \x12\x34\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00\
        \x03www\x07example\x03com\x00\x00\x01\x00\x01\x00\x00\x0E\x10\x00\x04\xC0\x00\x02\x02\
        \x12\x34\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00\
        \x04mail\x07example\x03com\x00\x00\x01\x00\x01\x00\x00\x0E\x10\x00\x04\xC0\x00\x02\x03\
        \x00\x00\x65\x53\xF1\x02\
        \x01\x2C";
    assert_eq!(input, expected);
}

#[test]
fn a_later_message_with_no_unsigned_message_before_it() {
    let found = found(ANSWER);
    let before = without(&found);
    let input = collect(|feed| {
        prior_mac_input(b"\xAA\xBB", &mut *feed).unwrap();
        later_input(&before, found.record(), feed).unwrap();
    });
    let expected: &[u8] = b"\
        \x00\x02\xAA\xBB\
        \x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\
        \x07example\x03com\x00\x00\x01\x00\x01\
        \xC0\x0C\x00\x01\x00\x01\x00\x00\x0E\x10\x00\x04\xC0\x00\x02\x01\
        \x00\x00\x65\x53\xF1\x01\
        \x01\x2C";
    assert_eq!(input, expected);
}

#[test]
fn time_signed_goes_in_as_six_octets_in_network_order() {
    // Time Signed `0x0102_0304_0506`, so each of its six octets differs from the others.
    let wire = message(
        &[],
        &[],
        &[b"\x03key\xC0\x0C\x00\xFA\x00\xFF\x00\x00\x00\x00\x00\x21\
            \x0Bhmac-sha256\x00\
            \x01\x02\x03\x04\x05\x06\x01\x2C\x00\x04\xDE\xAD\xBE\xEF\x12\x34\x00\x00\x00\x00"],
    );
    let found = found(&wire);
    assert_eq!(found.record().time_signed(), 0x0102_0304_0506);
    let expected: &[u8] = b"\
        \x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\
        \x07example\x03com\x00\x00\x01\x00\x01\
        \x03key\x07example\x03com\x00\
        \x00\xFF\
        \x00\x00\x00\x00\
        \x0Bhmac-sha256\x00\
        \x01\x02\x03\x04\x05\x06\
        \x01\x2C\
        \x00\x00\
        \x00\x00";
    assert_eq!(request_of(&wire), expected);
    let before = without(&found);
    let later = collect(|feed| later_input(&before, found.record(), feed).unwrap());
    assert_eq!(&later[before.len()..], b"\x01\x02\x03\x04\x05\x06\x01\x2C");
}

#[test]
fn a_refusal_feeds_nothing() {
    let tsig = record();
    let short = &message(&[], &[], &[])[..11];
    assert!(collect(|feed| assert!(request_input(short, &tsig, feed).is_err())).is_empty());
    assert!(collect(|feed| assert!(later_input(short, &tsig, feed).is_err())).is_empty());
    let whole = message(&[], &[], &[]);
    let long_mac = vec![0; 65_536];
    assert!(
        collect(|feed| assert!(answer_input(&long_mac, &whole, &tsig, feed).is_err())).is_empty()
    );
    assert!(collect(|feed| assert!(answer_input(b"\x01", short, &tsig, feed).is_err())).is_empty());
    assert!(collect(|feed| assert!(prior_mac_input(&long_mac, feed).is_err())).is_empty());
    let long_other = tsig.with_other_data(vec![0; 65_536]);
    assert!(collect(|feed| assert!(request_input(&whole, &long_other, feed).is_err())).is_empty());
    // The control: the shortest message, a header alone, goes in.
    let header = &whole[..12];
    assert_eq!(
        collect(|feed| later_input(header, &record(), feed).unwrap()),
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x65\x53\xF1\x00\x01\x2C"
    );
}
