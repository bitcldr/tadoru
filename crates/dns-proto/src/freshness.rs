//! How long an answer stays fresh in an HTTP cache, read from its octets.
//!
//! DNS over HTTPS gives each answer an explicit lifetime (RFC 8484 section 5.1), and the lifetime
//! must not pass what the records allow. That is a fact about a DNS message rather than about
//! HTTP, so it lives here. See "The cache lifetime" in `docs/08-encrypted-transports/02-doh.md`.

use crate::header::Header;
use crate::name::label_kind;
use crate::{RecordType, Ttl};

/// TYPE, CLASS, TTL and RDLENGTH, between a record's owner name and its data.
const FIXED: usize = 10;

/// QTYPE and QCLASS, after a question's name.
const QUESTION_FIXED: usize = 4;

/// The shortest SOA data: two root names and the five 32-bit fields.
const SOA_SHORTEST: usize = 2 + 20;

/// The lifetime an HTTP cache can keep `message`.
///
/// It is the smallest TTL of the answer section. With an empty answer section, it is the smaller of
/// the TTL and the MINIMUM field of the first SOA record in the authority section (RFC 2308 section
/// 5). With neither, it is zero, which covers a SERVFAIL, a REFUSED and a denial with no SOA.
///
/// This is not a validator. It reads the parts that the lifetime needs and judges nothing else: the
/// sections after the one that answers, a compression pointer, and the two names inside the SOA
/// data. So a malformed message that `Message::parse` refuses can still get a lifetime here. The
/// octets come from this server's own writer, which writes a whole message. What this promises for
/// any input is a lifetime of at most 31 bits and no panic. Where a part it needs does not read, the
/// lifetime is zero, the answer that caches nothing. For a message that `Message::parse` reads,
/// the lifetime is the one its records give, and the `freshness` fuzz target holds that.
///
/// The walk reads each owner name only far enough to step past it, so it follows no compression
/// pointer and allocates nothing. The SOA MINIMUM is the last field of the SOA data, so the two
/// names before it are not read either.
#[must_use]
pub fn freshness(message: &[u8]) -> Ttl {
    read(message).unwrap_or(Ttl::ZERO)
}

/// [`freshness`], with `None` for a message it cannot read.
fn read(message: &[u8]) -> Option<Ttl> {
    let header = Header::parse(message).ok()?;
    let mut pos = Header::LEN;
    for _ in 0..header.qdcount() {
        pos = past_name(message, pos)?.checked_add(QUESTION_FIXED)?;
    }
    if pos > message.len() {
        return None;
    }

    if header.ancount() > 0 {
        let mut smallest: Option<Ttl> = None;
        for _ in 0..header.ancount() {
            let (fixed, next) = record(message, pos)?;
            let ttl = ttl_of(fixed);
            smallest = Some(smallest.map_or(ttl, |held| held.min(ttl)));
            pos = next;
        }
        return smallest;
    }

    for _ in 0..header.nscount() {
        let (fixed, next) = record(message, pos)?;
        if record_type_of(fixed) == RecordType::SOA {
            let data = message.get(next.checked_sub(rdlength_of(fixed))?..next)?;
            if data.len() < SOA_SHORTEST {
                return None;
            }
            let minimum = data.get(data.len() - 4..)?;
            let minimum = Ttl::from_wire(u32::from_be_bytes(minimum.try_into().ok()?));
            return Some(ttl_of(fixed).min(minimum));
        }
        pos = next;
    }
    Some(Ttl::ZERO)
}

/// The fixed fields of the record at `start`, and the offset past its data.
fn record(message: &[u8], start: usize) -> Option<(&[u8; FIXED], usize)> {
    let at = past_name(message, start)?;
    let fixed: &[u8; FIXED] = message.get(at..at.checked_add(FIXED)?)?.try_into().ok()?;
    let end = at.checked_add(FIXED)?.checked_add(rdlength_of(fixed))?;
    if end > message.len() {
        return None;
    }
    Some((fixed, end))
}

fn record_type_of(fixed: &[u8; FIXED]) -> RecordType {
    RecordType::new(u16::from_be_bytes([fixed[0], fixed[1]]))
}

/// The TTL, under the rule of RFC 2181 section 8 that [`Ttl`] holds.
fn ttl_of(fixed: &[u8; FIXED]) -> Ttl {
    Ttl::from_wire(u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]))
}

fn rdlength_of(fixed: &[u8; FIXED]) -> usize {
    usize::from(u16::from_be_bytes([fixed[8], fixed[9]]))
}

/// The offset past the name that starts at `start`, in the stream rather than where a pointer
/// leads. A name ends at its zero octet, or at the two octets of its first pointer.
///
/// The labels before any pointer are bounded by the 255 octets of RFC 1035 section 3.1, so a run of
/// labels with no end stops rather than walking the whole message. What a pointer leads to is not
/// read, so a name that grows past 255 octets through one is not refused here.
fn past_name(message: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    loop {
        let byte = *message.get(pos)?;
        match byte & label_kind::MASK {
            label_kind::PLAIN if byte == 0 => return pos.checked_add(1),
            label_kind::PLAIN => {
                pos = pos.checked_add(1 + usize::from(byte))?;
                if pos - start > 255 {
                    return None;
                }
            }
            label_kind::POINTER => {
                message.get(pos.checked_add(1)?)?;
                return pos.checked_add(2);
            }
            _ => return None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{Class, Message, Name, Opcode, Question, RData, Rcode, Record, Soa};
    use std::net::Ipv4Addr;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn ttl(seconds: u32) -> Ttl {
        Ttl::new(seconds).unwrap()
    }

    /// A response to `www.example.com A`, with the records given, as this server writes it.
    fn response(answers: Vec<Record<'static>>, authorities: Vec<Record<'static>>) -> Vec<u8> {
        let query = Message::query(
            0x4242,
            Opcode::QUERY,
            Question {
                name: name("www.example.com"),
                qtype: RecordType::A,
                qclass: Class::IN,
            },
        );
        let mut answer = Message::response_to(&query, 1232);
        answer.answers = answers;
        answer.authorities = authorities;
        let mut out = Vec::new();
        answer.write(&mut out).unwrap();
        out
    }

    fn a(owner: &str, seconds: u32) -> Record<'static> {
        Record::new(
            name(owner),
            Class::IN,
            ttl(seconds),
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        )
    }

    fn soa(seconds: u32, minimum: u32) -> Record<'static> {
        Record::new(
            name("example.com"),
            Class::IN,
            ttl(seconds),
            RData::Soa(Soa {
                mname: name("ns.example.com"),
                rname: name("hostmaster.example.com"),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 604_800,
                minimum,
            }),
        )
    }

    /// The smallest TTL of the answer section, whichever record holds it.
    #[test]
    fn an_answer_lasts_as_long_as_its_shortest_record() {
        let message = response(
            vec![
                a("www.example.com", 300),
                a("www.example.com", 60),
                a("www.example.com", 3600),
            ],
            Vec::new(),
        );
        assert_eq!(freshness(&message), ttl(60));
    }

    /// An answer section wins over the authority section, so an SOA there changes nothing.
    #[test]
    fn an_soa_beside_an_answer_is_not_read() {
        let message = response(vec![a("www.example.com", 300)], vec![soa(10, 5)]);
        assert_eq!(freshness(&message), ttl(300));
    }

    /// A denial lasts the smaller of the SOA's own TTL and its MINIMUM, from either side.
    #[test]
    fn a_denial_lasts_the_smaller_of_the_soa_ttl_and_its_minimum() {
        assert_eq!(
            freshness(&response(Vec::new(), vec![soa(3600, 300)])),
            ttl(300)
        );
        assert_eq!(
            freshness(&response(Vec::new(), vec![soa(120, 300)])),
            ttl(120)
        );
    }

    /// The first SOA of the authority section answers, behind records of other types.
    #[test]
    fn the_first_soa_of_the_authority_section_answers() {
        let ns = Record::new(
            name("example.com"),
            Class::IN,
            ttl(9),
            RData::Ns(name("ns.example.com")),
        );
        let message = response(Vec::new(), vec![ns, soa(600, 400), soa(1, 1)]);
        assert_eq!(freshness(&message), ttl(400));
    }

    /// No answer and no SOA is zero, as a SERVFAIL is.
    #[test]
    fn neither_an_answer_nor_an_soa_is_zero() {
        let query = Message::query(
            7,
            Opcode::QUERY,
            Question {
                name: name("example.com"),
                qtype: RecordType::A,
                qclass: Class::IN,
            },
        );
        let mut failed = Message::response_to(&query, 1232);
        failed.set_rcode(Rcode::SERVFAIL);
        let mut out = Vec::new();
        failed.write(&mut out).unwrap();
        assert_eq!(freshness(&out), Ttl::ZERO);
    }

    /// A TTL with the top bit set reads as zero, the rule of RFC 2181 section 8.
    #[test]
    fn a_ttl_with_the_top_bit_set_is_zero() {
        let mut message = response(vec![a("www.example.com", 300)], Vec::new());
        // The TTL of the one answer: after the header, the question and the answer's owner, which
        // the writer compresses to a two-octet pointer, and its type and class.
        let question_end = Header::LEN + name("www.example.com").wire_len() + QUESTION_FIXED;
        let ttl_at = question_end + 2 + 4;
        message[ttl_at] |= 0x80;
        assert_eq!(freshness(&message), Ttl::ZERO);
    }

    /// A message that ends inside a record caches nothing, rather than reading past its end.
    #[test]
    fn a_short_message_is_zero() {
        let message = response(vec![a("www.example.com", 300)], Vec::new());
        for cut in 0..message.len() {
            assert_eq!(freshness(&message[..cut]), Ttl::ZERO, "cut at {cut}");
        }
        assert_eq!(freshness(&[]), Ttl::ZERO);
    }

    /// An SOA whose data is too short to hold its five fields is not read as one.
    #[test]
    fn an_soa_too_short_for_its_fields_is_zero() {
        let mut message = response(Vec::new(), Vec::new());
        // One authority record: the root name, type SOA, class IN, TTL 300, and four octets of data.
        message[9] = 1;
        message.extend_from_slice(&[0, 0, 6, 0, 1, 0, 0, 1, 44, 0, 4, 1, 2, 3, 4]);
        assert_eq!(freshness(&message), Ttl::ZERO);
    }
}
