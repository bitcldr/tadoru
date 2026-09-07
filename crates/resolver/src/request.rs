//! What we ask an upstream for.
//!
//! A question alone is not enough. Two bits from the client's query change what
//! an upstream returns, so they travel with the question rather than being
//! reconstructed later:
//!
//! - **DO** (DNSSEC OK) decides whether the answer carries signature records.
//! - **CD** (checking disabled) tells the upstream to skip validation, which can
//!   turn a SERVFAIL into data.
//!
//! `docs/02-forwarder-and-cache/01-upstream-client.md` has the whole flag table.
//! `04-request-coalescing.md` uses the same three fields for its equality rule,
//! which is why they sit together in one type.

use dns_proto::{Edns, Message, Opcode, Question};

/// One question, with the flags that change its answer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Request<'a> {
    pub question: Question<'a>,
    /// The client asked for DNSSEC records (RFC 3225).
    pub dnssec_ok: bool,
    /// The client asked the upstream not to validate (RFC 4035 section 3.2.2).
    pub checking_disabled: bool,
}

impl<'a> Request<'a> {
    /// A plain question, with neither DNSSEC bit set.
    pub const fn new(question: Question<'a>) -> Self {
        Self {
            question,
            dnssec_ok: false,
            checking_disabled: false,
        }
    }

    /// What the client asked us, read from its query.
    ///
    /// The client's EDNS payload size is deliberately not carried over. What we
    /// can receive from an upstream has nothing to do with what the client can
    /// receive from us, and the writer from phase 01 re-fits the answer to the
    /// client's budget afterwards.
    ///
    /// Only the first question is read, and nothing else about the message is
    /// checked. The caller owes those checks: `pipeline::DnsService` answers a
    /// message with more than one question, an opcode it does not serve, or an
    /// EDNS version above zero before it gets here. Checking again would put
    /// the rule in two places, and the second copy is the one that goes stale.
    pub fn from_query(query: &Message<'a>) -> Option<Self> {
        let question = query.questions.first()?.clone();
        Some(Self {
            question,
            dnssec_ok: query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok),
            checking_disabled: query.flags.checking_disabled(),
        })
    }

    pub fn into_owned(self) -> Request<'static> {
        Request {
            question: self.question.into_owned(),
            dnssec_ok: self.dnssec_ok,
            checking_disabled: self.checking_disabled,
        }
    }

    /// Build the query to send upstream.
    ///
    /// `payload_size` is **ours**, not the client's, and `with_edns` is false
    /// on the retry against an upstream that did not understand EDNS.
    pub fn to_query(&self, id: u16, payload_size: u16, with_edns: bool) -> Message<'a> {
        let mut query = Message::query(id, Opcode::QUERY, self.question.clone());

        // RD is always set: we are asking somebody else to do the work, which
        // is what recursion desired means. RA has no meaning in a query. AD is
        // left clear because we do not act on it: in a query it asks the
        // upstream to report authenticated status (RFC 6840 section 5.7), and
        // there is nothing here to read the answer yet. Phase 07 sets it.
        query.flags = query
            .flags
            .with_recursion_desired(true)
            .with_checking_disabled(self.checking_disabled);

        if with_edns {
            let mut edns = Edns::new(payload_size);
            edns.dnssec_ok = self.dnssec_ok;
            query.edns = Some(edns);
        }
        query
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Class, Name, RecordType};

    fn question() -> Question<'static> {
        Question {
            name: Name::parse(b"\x07example\x03com\x00", 0)
                .unwrap()
                .0
                .into_owned(),
            qtype: RecordType::A,
            qclass: Class::IN,
        }
    }

    /// We are asking somebody else to do the work, so RD is always set,
    /// whatever the client sent.
    #[test]
    fn an_upstream_query_always_asks_for_recursion() {
        let query = Request::new(question()).to_query(1, 1232, true);
        assert!(query.flags.recursion_desired());
    }

    /// AD claims this server validated the answer. It has not, and phase 07 is
    /// where that changes.
    #[test]
    fn an_upstream_query_never_claims_authenticated_data() {
        let request = Request {
            question: question(),
            dnssec_ok: true,
            checking_disabled: true,
        };
        let query = request.to_query(1, 1232, true);
        assert!(!query.flags.authentic_data());
        assert!(!query.flags.recursion_available(), "RA is not ours to send");
    }

    /// DO and CD come from the client, because both change the answer.
    #[test]
    fn the_two_dnssec_bits_follow_the_client() {
        for (dnssec_ok, checking_disabled) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let request = Request {
                question: question(),
                dnssec_ok,
                checking_disabled,
            };
            let query = request.to_query(1, 1232, true);
            assert_eq!(query.flags.checking_disabled(), checking_disabled);
            assert_eq!(
                query.edns.as_ref().map(|edns| edns.dnssec_ok),
                Some(dnssec_ok)
            );
        }
    }

    /// Our payload size, not the client's. What we can receive has nothing to
    /// do with what the client can receive.
    #[test]
    fn the_advertised_payload_size_is_ours() {
        let mut client_query = Message::query(1, Opcode::QUERY, question());
        let mut small = Edns::new(512);
        small.dnssec_ok = true;
        client_query.edns = Some(small);

        let request = Request::from_query(&client_query).expect("it has a question");
        assert!(request.dnssec_ok, "the DO bit is carried over");

        let upstream_query = request.to_query(1, 4096, true);
        assert_eq!(
            upstream_query.edns.as_ref().map(|edns| edns.payload_size),
            Some(4096),
            "the client's 512 must not become ours"
        );
    }

    /// The retry against an upstream that answered FORMERR carries no OPT
    /// record at all.
    #[test]
    fn a_query_without_edns_carries_no_opt_record() {
        let query = Request::new(question()).to_query(1, 1232, false);
        assert!(query.edns.is_none());
        assert!(query.flags.recursion_desired(), "RD still applies");
    }

    #[test]
    fn a_client_query_with_no_question_is_not_a_request() {
        let mut empty = Message::query(1, Opcode::QUERY, question());
        empty.questions.clear();
        assert!(Request::from_query(&empty).is_none());
    }
}
