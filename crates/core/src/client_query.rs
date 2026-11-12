//! The question of a query of the DNS client, and the bounds of the numbers that it carries.
//!
//! In `core` beside [`crate::ClientTarget`], because the route of `api` and `tadoru dig` check one
//! set of rules: `api` refuses a field with a `422`, and `tadoru dig` builds the query of `resolver`
//! from the same types (`11-console-parity/03-dns-client.md`, "The request", ADR-338).

use std::time::Duration;

use dns_proto::{Class, Name, RecordType};

/// The types that the DNS client never asks. A zone transfer is several messages, and the others are
/// not a question. ANY is a question.
const NOT_ASKED: [RecordType; 7] = [
    RecordType::AXFR,
    RecordType::IXFR,
    RecordType::OPT,
    RecordType::TKEY,
    RecordType::TSIG,
    RecordType::MAILA,
    RecordType::MAILB,
];

/// The question of one query of the DNS client: a name, a type and a class.
///
/// The fields are private and [`ClientQuestion::new`] is the one way to make one, so a value never
/// holds a type of [`QuestionRefusal::Type`] or a class other than IN and CH. The name keeps the case
/// that the caller wrote, and [`Name`] holds it to 255 octets in its wire form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientQuestion {
    name: Name<'static>,
    qtype: RecordType,
    qclass: Class,
}

impl ClientQuestion {
    /// The question of `name`, `qtype` and `qclass`, or the rule that refuses it.
    pub fn new(
        name: Name<'static>,
        qtype: RecordType,
        qclass: Class,
    ) -> Result<Self, QuestionRefusal> {
        if NOT_ASKED.contains(&qtype) {
            return Err(QuestionRefusal::Type(qtype));
        }
        if qclass != Class::IN && qclass != Class::CH {
            return Err(QuestionRefusal::Class(qclass));
        }
        Ok(Self {
            name,
            qtype,
            qclass,
        })
    }

    /// The name, in the case that the caller wrote.
    #[must_use]
    pub fn name(&self) -> &Name<'static> {
        &self.name
    }

    /// The type asked.
    #[must_use]
    pub fn qtype(&self) -> RecordType {
        self.qtype
    }

    /// The class asked: IN, or CH for the questions of a server about itself.
    #[must_use]
    pub fn qclass(&self) -> Class {
        self.qclass
    }
}

/// Why a question is not one that the DNS client asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QuestionRefusal {
    /// AXFR, IXFR, OPT, TKEY, TSIG, MAILA or MAILB.
    #[error(
        "the DNS client does not ask for {0}: a zone transfer is several messages, and OPT, TKEY, TSIG, MAILA and MAILB are not a question"
    )]
    Type(RecordType),
    /// A class other than IN and CH.
    #[error("the DNS client asks in class IN or CH, not {0}")]
    Class(Class),
}

/// The payload size of the OPT record of a query of the DNS client, 512 to 4096 octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadSize(u16);

impl PayloadSize {
    /// The smallest size, the size of a message with no OPT record (RFC 6891 section 6.2.5).
    pub const MIN: u16 = 512;
    /// The largest size. A UDP reply is read into 4097 octets, so a reply past it is seen.
    pub const MAX: u16 = 4096;
    /// The size where the request names none.
    pub const DEFAULT: Self = Self(1232);

    /// The size `value`, or `None` outside 512 to 4096.
    #[must_use]
    pub const fn new(value: u16) -> Option<Self> {
        match value {
            Self::MIN..=Self::MAX => Some(Self(value)),
            _ => None,
        }
    }

    /// The size in octets.
    #[must_use]
    pub const fn value(self) -> u16 {
        self.0
    }
}

/// The time of one attempt of the DNS client, 100 ms to 5 s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptTime(Duration);

impl AttemptTime {
    /// The shortest time of an attempt.
    pub const MIN: Duration = Duration::from_millis(100);
    /// The longest time of an attempt.
    pub const MAX: Duration = Duration::from_secs(5);
    /// The time where the request names none.
    pub const DEFAULT: Self = Self(Duration::from_millis(3000));

    /// The time `value`, or `None` outside 100 ms to 5 s.
    #[must_use]
    pub fn new(value: Duration) -> Option<Self> {
        (Self::MIN..=Self::MAX)
            .contains(&value)
            .then_some(Self(value))
    }

    /// The time.
    #[must_use]
    pub const fn value(self) -> Duration {
        self.0
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn name() -> Name<'static> {
        Name::from_text("www.Example.com").unwrap()
    }

    /// The seven types that are no question are refused, and ANY, A and type 0 are asked.
    #[test]
    fn each_type_that_is_no_question_is_refused() {
        for value in [252, 251, 41, 249, 250, 254, 253] {
            let qtype = RecordType::new(value);
            assert_eq!(
                ClientQuestion::new(name(), qtype, Class::IN),
                Err(QuestionRefusal::Type(qtype)),
                "{value}"
            );
        }
        for value in [255, 1, 0, 65535] {
            let question = ClientQuestion::new(name(), RecordType::new(value), Class::IN).unwrap();
            assert_eq!(question.qtype().value(), value);
        }
    }

    /// IN and CH are asked, and every other class is refused.
    #[test]
    fn a_class_other_than_in_and_ch_is_refused() {
        for value in [1, 3] {
            let question = ClientQuestion::new(name(), RecordType::A, Class::new(value)).unwrap();
            assert_eq!(question.qclass(), Class::new(value));
        }
        for value in [0, 2, 4, 254, 255] {
            assert_eq!(
                ClientQuestion::new(name(), RecordType::A, Class::new(value)),
                Err(QuestionRefusal::Class(Class::new(value))),
                "{value}"
            );
        }
    }

    /// The question keeps the case of the name as the caller wrote it.
    #[test]
    fn the_question_keeps_the_case_of_its_name() {
        let question = ClientQuestion::new(name(), RecordType::A, Class::IN).unwrap();
        assert_eq!(question.name().wire(), b"\x03www\x07Example\x03com\x00");
    }

    /// 512 and 4096 are the ends of the payload size, and the next number past each is refused.
    #[test]
    fn the_payload_size_holds_its_bounds() {
        for (value, taken) in [
            (0, false),
            (511, false),
            (512, true),
            (4096, true),
            (4097, false),
        ] {
            assert_eq!(
                PayloadSize::new(value).map(PayloadSize::value),
                taken.then_some(value)
            );
        }
    }

    /// 100 ms and 5 s are the ends of the time of an attempt, and a millisecond past each is refused.
    #[test]
    fn the_attempt_time_holds_its_bounds() {
        for (millis, taken) in [
            (0, false),
            (99, false),
            (100, true),
            (5000, true),
            (5001, false),
        ] {
            let time = Duration::from_millis(millis);
            assert_eq!(
                AttemptTime::new(time).map(AttemptTime::value),
                taken.then_some(time)
            );
        }
    }
}
