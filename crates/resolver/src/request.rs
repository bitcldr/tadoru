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
//! `04-request-coalescing.md` uses the same fields for its equality rule, with the client subnet
//! and `store_names` beside them, which is why they sit together in one type.

use dns_proto::{ClientSubnet, Edns, Message, Opcode, Question};

/// Whether the server being asked is expected to do the work.
///
/// A forwarder asks a resolver to resolve, so RD travels with the query. A walk asks a name server
/// what it holds, and RD has no meaning in that question. Some authoritative servers refuse a query
/// that carries it (`05-recursive-resolver/01-iterative-resolution.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Recursion {
    /// RD set. The server is a resolver, and it is being asked to resolve.
    Desired,
    /// RD clear. The server is a name server, and it is being asked what it holds.
    Clear,
}

/// What a query carries apart from the question.
///
/// Three values that belong to this server rather than to the client, so they arrive together
/// instead of as three arguments. The client's own two flags are on [`Request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sending {
    /// The size of the answer this server can receive, which is not the client's size.
    pub payload_size: u16,
    /// Whether an OPT record travels. False on the retry against a server that refused the first.
    pub edns: bool,
    /// Whether this server validates. DO and CD then go out whatever the request says: a
    /// validating resolver asks for the signatures and does its own checking (RFC 4035 section
    /// 3.2.1, RFC 6840 section 5.9).
    pub dnssec: bool,
    pub recursion: Recursion,
}

/// One question, with the flags that change its answer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Request<'a> {
    pub question: Question<'a>,
    /// The client asked for DNSSEC records (RFC 3225).
    pub dnssec_ok: bool,
    /// The client asked the upstream not to validate (RFC 4035 section 3.2.2).
    pub checking_disabled: bool,
    /// The part of the client's address this query tells the server that answers, or `None`
    /// where it tells nothing (RFC 7871). Part of the coalescing key, so two clients in two
    /// networks do not share one outgoing query. Where no option is sent, which is the default,
    /// the key is what it was (`05-recursive-resolver/08-ecs.md`).
    pub client_subnet: Option<ClientSubnet>,
    /// Whether the log may name the question. The pipeline sets it from `store_names` of the policy
    /// that took the query, and a line about this request names the question only where it is true
    /// (`03-config-store-and-api/12-privacy-levels.md`). It is part of the coalescing key, so a
    /// query with names off never joins a flight whose log names the question.
    pub store_names: bool,
}

impl<'a> Request<'a> {
    /// A plain question, with neither DNSSEC bit set. It keeps the name out of the log, so a caller
    /// that wants the name logged sets `store_names` itself.
    pub const fn new(question: Question<'a>) -> Self {
        Self {
            question,
            dnssec_ok: false,
            checking_disabled: false,
            client_subnet: None,
            store_names: false,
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
    pub fn from_query(query: &Message<'a>, store_names: bool) -> Option<Self> {
        let question = query.questions.first()?.clone();
        Some(Self {
            question,
            dnssec_ok: query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok),
            checking_disabled: query.flags.checking_disabled(),
            client_subnet: None,
            store_names,
        })
    }

    pub fn into_owned(self) -> Request<'static> {
        Request {
            question: self.question.into_owned(),
            dnssec_ok: self.dnssec_ok,
            checking_disabled: self.checking_disabled,
            client_subnet: self.client_subnet,
            store_names: self.store_names,
        }
    }

    /// Build the query to send out.
    ///
    /// `sending` carries what is this server's rather than the client's: the payload size we can
    /// receive, whether an OPT record travels, and whether the server is asked to recurse.
    pub fn to_query(&self, id: u16, sending: Sending) -> Message<'a> {
        let mut query = Message::query(id, Opcode::QUERY, self.question.clone());

        // RD says the server is being asked to do the work, which a forwarder means and a walk does
        // not. RA has no meaning in a query. AD stays clear. In a query it asks the upstream to
        // report authenticated status (RFC 6840 section 5.7), and this server reads no AD from a
        // reply (RFC 4035 section 4.6), so asking for one gains nothing. A validating server sets
        // CD, so the upstream returns data that fails its own checks, and this server decides.
        query.flags = query
            .flags
            .with_recursion_desired(sending.recursion == Recursion::Desired)
            .with_checking_disabled(self.checking_disabled || sending.dnssec);

        if sending.edns {
            let mut edns = Edns::new(sending.payload_size);
            edns.dnssec_ok = self.dnssec_ok || sending.dnssec;
            query.edns = Some(match &self.client_subnet {
                Some(subnet) => edns.with_client_subnet(Some(subnet)),
                None => edns,
            });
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

    fn asking() -> Sending {
        Sending {
            payload_size: 1232,
            edns: true,
            dnssec: false,
            recursion: Recursion::Desired,
        }
    }

    /// A forwarded query asks somebody else to do the work, whatever the client sent.
    #[test]
    fn a_forwarded_query_asks_for_recursion() {
        let query = Request::new(question()).to_query(1, asking());
        assert!(query.flags.recursion_desired());
    }

    /// A query to a name server does not, because that server answers out of its own zone. Some
    /// refuse a query that asks them to recurse.
    #[test]
    fn a_query_to_a_name_server_does_not_ask_for_recursion() {
        let sending = Sending {
            recursion: Recursion::Clear,
            ..asking()
        };
        let query = Request::new(question()).to_query(1, sending);
        assert!(!query.flags.recursion_desired());
    }

    /// AD stays clear on every query, validating or not: this server reads no AD from a reply.
    #[test]
    fn an_upstream_query_never_claims_authenticated_data() {
        let request = Request {
            question: question(),
            dnssec_ok: true,
            checking_disabled: true,
            client_subnet: None,
            store_names: false,
        };
        let query = request.to_query(1, asking());
        assert!(!query.flags.authentic_data());
        assert!(!query.flags.recursion_available(), "RA is not ours to send");
        let validating = Sending {
            dnssec: true,
            ..asking()
        };
        assert!(!request.to_query(1, validating).flags.authentic_data());
    }

    /// A validating server sets DO and CD on every query, whatever the client's bits say.
    #[test]
    fn a_validating_server_sets_do_and_cd() {
        let validating = Sending {
            dnssec: true,
            ..asking()
        };
        let query = Request::new(question()).to_query(1, validating);
        assert!(query.flags.checking_disabled());
        assert_eq!(query.edns.as_ref().map(|edns| edns.dnssec_ok), Some(true));
    }

    /// DO and CD come from the client where this server does not validate, because both change
    /// the answer.
    #[test]
    fn the_two_dnssec_bits_follow_the_client() {
        for (dnssec_ok, checking_disabled) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let request = Request {
                question: question(),
                dnssec_ok,
                checking_disabled,
                client_subnet: None,
                store_names: false,
            };
            let query = request.to_query(1, asking());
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

        let request = Request::from_query(&client_query, true).expect("it has a question");
        assert!(request.dnssec_ok, "the DO bit is carried over");

        let upstream_query = request.to_query(
            1,
            Sending {
                payload_size: 4096,
                ..asking()
            },
        );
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
        let query = Request::new(question()).to_query(
            1,
            Sending {
                edns: false,
                ..asking()
            },
        );
        assert!(query.edns.is_none());
        assert!(query.flags.recursion_desired(), "RD still applies");
    }

    #[test]
    fn a_client_query_with_no_question_is_not_a_request() {
        let mut empty = Message::query(1, Opcode::QUERY, question());
        empty.questions.clear();
        assert!(Request::from_query(&empty, true).is_none());
    }
}
