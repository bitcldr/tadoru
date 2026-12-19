//! Metric names for the upstream client.
//!
//! Same two rules as `pipeline::telemetry`, and for the same reasons: a name reads
//! `dns_<subsystem>_<name>_<unit>`, a counter ends in `_total`, and the `dns_` prefix names the
//! domain rather than this program.
//!
//! The names live here rather than at each call site so a typo cannot quietly
//! create a second metric that looks like the first.

/// Questions asked of an upstream, one per attempt. Labelled by protocol.
///
/// One attempt can put five queries on the wire: a stream after a truncated reply, a retry with no
/// OPT record for a server that refused the first, and the steps of the case sequence. Those are
/// the same question, so they count once here, and the ratio below stays a ratio of questions.
/// `Exchange::queries` is the count of what went out, and `Exchange::used` is what the allowance of
/// each address reads. Review asked which of
/// the two this was.
pub const UPSTREAM_QUERIES: &str = "dns_upstream_queries_total";

/// TLS handshakes with an encrypted upstream that finished. Labelled by protocol, and by
/// `resumed`, which says whether the handshake resumed an earlier session.
pub const UPSTREAM_HANDSHAKES: &str = "dns_upstream_handshakes_total";

/// Connections to encrypted upstreams that are open now. A gauge, labelled by protocol.
pub const UPSTREAM_CONNECTIONS_OPEN: &str = "dns_upstream_connections_open";

/// Answers accepted from an upstream. Labelled by protocol.
pub const UPSTREAM_ANSWERS: &str = "dns_upstream_answers_total";

/// Attempts of the DNS client of the API, one for each exchange, the retry over TCP after TC
/// included. Labelled `transport` (`udp`, `tcp`, `tls`,
/// `https` or `quic`) and `outcome`, the word of `dns_client::AttemptOutcome::label`. A target that
/// the rule refuses before any attempt counts nothing. The task of the binary writes it.
pub const DNS_CLIENT_ATTEMPTS: &str = "dns_client_attempts_total";

/// Attempts that failed. Labelled by protocol and by the reason.
pub const UPSTREAM_FAILURES: &str = "dns_upstream_failures_total";

/// Replies discarded because they did not match the query we sent.
///
/// This is the one that shows a spoofing attempt. A reply that fails the
/// RFC 5452 section 9.1 checks is not a failed attempt, so it is counted here
/// rather than in [`UPSTREAM_FAILURES`].
pub const UPSTREAM_MISMATCHES: &str = "dns_upstream_mismatched_replies_total";

/// Answers that arrived truncated over UDP and were asked for again over TCP.
///
/// The upstream client defers connection reuse on the assumption that this is the uncommon path.
/// This counter is what tests that assumption.
pub const TCP_FALLBACKS: &str = "dns_upstream_tcp_fallbacks_total";

/// Queries asked again without an OPT record, because the upstream answered
/// FORMERR or NOTIMP. Labelled by protocol.
///
/// A number that stays at zero says every configured upstream understands
/// EDNS, which is what a modern deployment looks like.
pub const EDNS_FALLBACKS: &str = "dns_upstream_edns_fallbacks_total";

/// Servers marked as refusing the OPT record, by `protocol`: a refusal with no OPT record, then an
/// answer to the same question without one. The server is then asked without the record over that
/// transport for five minutes.
pub const EDNS_MARKS: &str = "dns_upstream_edns_marks_total";

/// Starts of the fallback to a smaller size: a datagram with an OPT record that offered more than
/// 1232 bytes got no reply, so each later datagram of its client question offers at most 1232 (RFC
/// 6891 section 6.2.5). Once per [`crate::Offer`], which is once per question, a probe of an
/// upstream at rest included, and once per single exchange, such as the DNS-01 probe, whose offer
/// is its own. It counts a question that fails after it, and one that sends nothing more, so it is
/// no count of answers saved.
pub const PAYLOAD_FALLBACKS: &str = "dns_upstream_payload_fallbacks_total";

/// Servers marked as losing a large datagram: a datagram with an OPT record that offered more than
/// 1232 bytes waited its whole timeout with no reply, so the server is offered 1232 at most for a
/// minute ([`crate::PayloadMarks`]). Once per new mark, a mark after the end of the last one or
/// after an eviction included, whatever the question. It proves no loss of fragments, and no
/// answer saved.
pub const PAYLOAD_MARKS: &str = "dns_upstream_payload_marks_total";

/// Replies whose response code says the upstream failed rather than answered,
/// so the resolver asked the next one. Labelled by that code.
///
/// This one separates a broken upstream from a broken name. SERVFAIL against
/// one resolver and NOERROR against the next is a resolver problem, and the
/// number here is what shows it.
pub const UPSTREAM_REJECTIONS: &str = "dns_upstream_rejections_total";

/// Retries after a first attempt failed. Not labelled: the reason for the
/// retry is already on [`UPSTREAM_FAILURES`], and this counts how often the
/// deadline had room for another try.
pub const UPSTREAM_RETRIES: &str = "dns_upstream_retries_total";

/// Queries the bound on one server address withheld, labelled by the `step` of the exchange
/// that would have sent them (`crate::allowance::BoundStep`). RFC 9520 section 3.1 allows three
/// queries of one question to one address over one transport, so a climbing count names the
/// fallback that pays for a server that truncates, refuses EDNS or rewrites the case. The bound of a
/// whole resolution, the 64 queries of a walk or the eight of the chase of root priming, is not an
/// address bound, and a query it withholds is not counted here.
pub const ADDRESS_BOUND: &str = "dns_address_bound_total";

/// Queries that joined a question already in flight, instead of sending one of
/// their own.
pub const COALESCED: &str = "dns_coalesced_queries_total";

/// Times a client read the shared answer of a question in flight, the client that started it
/// included. Counted where the client reads it, so a client that joined after the send counts as
/// well. A lookup of the server itself, a prefetch, and a client that found the answer in the cache
/// do not count.
///
/// The ratio of this to [`UPSTREAM_QUERIES`] is what shows coalescing working:
/// one upstream query answering many clients.
pub const COALESCED_SENT: &str = "dns_coalesced_answers_total";

/// Shared answers that a client waited for and no client read, counted when the last holder of the
/// question lets go. The cache was still written, so the query paid for itself, but a climbing
/// number means resolution is slower than the clients' patience.
pub const ABANDONED: &str = "dns_coalesced_abandoned_total";

/// Questions refused because too many distinct ones are already in flight.
pub const INFLIGHT_REFUSED: &str = "dns_inflight_refused_total";

/// Distinct questions in flight right now.
pub const INFLIGHT: &str = "dns_inflight_questions";

/// How long an upstream took to answer, in seconds. Labelled by the configured
/// address and by protocol.
///
/// Labelled per address after all, which reverses what this comment said while the upstream client
/// was the only writer. The worry was a time series per resolver in the world; the label here is a
/// **configured** address, so the number of series is the size of the upstream list and an operator
/// chose every one of them. Per-upstream latency cannot be measured without the label.
pub const UPSTREAM_DURATION: &str = "dns_upstream_duration_seconds";

/// Queries sent to each configured upstream, labelled by its address.
///
/// The other half of the picture: the histogram says how fast an upstream is,
/// and this says how much of the traffic it is getting. A slow upstream whose
/// share does not fall is a selection that is not working.
pub const UPSTREAM_CHOSEN: &str = "dns_upstream_chosen_total";

/// Upstreams of a forwarding route put to rest, or kept at rest by a probe that heard nothing,
/// labelled by the route (`ordinary` or the suffix of a `[[forward]]`), the configured address and
/// the protocol. One that keeps counting is an upstream that is down.
pub const UPSTREAM_RESTS: &str = "dns_upstream_rests_total";

/// Upstreams of a forwarding route that answered nothing three times in a row, labelled as
/// [`UPSTREAM_RESTS`]. A suspect upstream is asked a question of the server's own, `. NS`, and
/// only the silence of that probe rests it, so a client's questions alone never do.
pub const UPSTREAM_SUSPECTS: &str = "dns_upstream_suspects_total";

/// Replies whose question came back in another case than the one sent
/// (draft-vixie-dnsext-dns0x20). An attack, or a server or middlebox that rewrites the case, and
/// the warning line beside each names the server.
pub const CASE_MISMATCHES: &str = "dns_case_mismatches_total";

/// Queries sent again in the caller's case after a server was shown to rewrite it.
pub const UNRANDOMISED_RETRIES: &str = "dns_unrandomised_retries_total";

/// Replies from a name server that answered for a zone as though it did not hold it, which RFC
/// 4697 section 2.2 calls lame. The info line beside the first one per server and zone names both.
pub const LAME_ANSWERS: &str = "dns_lame_answers_total";

/// Authoritative replies whose alias chain cannot be walked, by `fault`: `ambiguous` for two links at
/// one name, and `crowded` for a name that is an alias and owns other data. The walk asks the next
/// server of the zone.
pub const UNWALKABLE_ANSWERS: &str = "dns_unwalkable_answers_total";

/// Times every server of a zone was lame, so the walk asked them anyway (RFC 4697 section
/// 2.2.1). A zone in that state is one its owner has to fix.
pub const ALL_LAME: &str = "dns_all_lame_total";

/// Name server addresses put to rest after three silent exchanges in a row, for a minute each
/// (RFC 4697 sections 2.4.1 and 2.5.1). One that keeps coming back is a server that is down.
pub const THROTTLED: &str = "dns_throttled_addresses_total";

/// Queries the walk sent to a second name server because the first took three times its own
/// average to reply.
pub const HEDGED: &str = "dns_hedged_queries_total";

/// Queries that the walk sent for a zone below the root, labelled by `purpose`: `answer` for the
/// question of the walk, `lookup` for the address of a name server, and `chain` for a question of
/// the chain of trust. Counted as the query log counts the queries of a step:
/// those that the exchange charged, so a truncated datagram and the stream after it count two, and
/// a try that failed before it left counts with its exchange. An exchange that sent nothing and
/// heard nothing is no step, and counts nothing. It counts when the step is recorded, at the end
/// of its exchange. It reads the zone of the exchange, not the address of the server, so a query
/// for the root zone, a reply of the local copy of the root and a question to a forwarder count
/// nothing here, and a query for a zone below the root counts at any address.
pub const BELOW_ROOT_QUERIES: &str = "dns_below_root_queries_total";

/// Queries the walk sent with an EDNS Client Subnet option (RFC 7871).
pub const ECS_SENT: &str = "dns_ecs_sent_total";

/// Replies whose EDNS Client Subnet option did not echo the FAMILY, SOURCE and ADDRESS that went
/// out, dropped whole (RFC 7871 section 11.2).
pub const ECS_MISMATCHES: &str = "dns_ecs_mismatches_total";

/// Name server addresses marked as not supporting the option, for a day.
pub const ECS_UNSUPPORTED: &str = "dns_ecs_unsupported_total";

/// Queries the walk sent with a shortened name (RFC 9156). Each is a server that was told less
/// of the name than the client asked about.
pub const MINIMISED: &str = "dns_minimised_queries_total";

/// Times a shortened name failed and the whole name went to the zone once, in the `relaxed` mode.
/// A zone that needs this is one that answers a name in the middle of a chain wrongly, and the
/// debug line beside each names the zone.
pub const MINIMISATION_FALLBACKS: &str = "dns_minimisation_fallbacks_total";

/// Primings of the root: one per priming, however many hints it asked (RFC 9609).
///
/// A cold start sends one, and a hundred clients behind it still send one, because the priming is
/// single-flight. A number that climbs says the store keeps losing the root.
pub const PRIMINGS: &str = "dns_priming_attempts_total";

/// Primings that asked every hint and got no response the rules take. The log line beside each
/// names the addresses tried.
pub const PRIMING_FAILURES: &str = "dns_priming_failures_total";

/// Calls to the crypto library for a DNSSEC signature. Labelled by `algorithm`, the mnemonic of
/// the IANA registry, and by `result`, `valid` or `invalid`. A signature skipped before the call is
/// not counted, so this is the crypto work itself.
pub const DNSSEC_CRYPTO_CALLS: &str = "dns_dnssec_crypto_calls_total";

/// Bounds on the crypto work reached, one per set or resolution that reached one. Labelled by
/// `limit`: `per_set`, `calls`, `failures` or `hashes`. A rising count is either a hostile
/// zone or a limit set too low.
pub const DNSSEC_CRYPTO_LIMITS: &str = "dns_dnssec_crypto_limits_total";

/// Denial proofs that a Secure zone owes, one per denial judged, whether a reply or a cut gave it.
/// Labelled by `record`: `nsec` or `nsec3`, the signed records of the zone, or `none` where the zone
/// signed neither. And by `outcome`: `proven`, `opt_out`, `unverified` where a signature failed, or
/// the reason the records prove nothing.
pub const DNSSEC_PROOFS: &str = "dns_dnssec_proofs_total";

/// SHA-1 calls spent on NSEC3 hashes: the iterations and one more, per name hashed. A hash that
/// the same budget already computed costs nothing and counts nothing. A lookup of the spans
/// counts too, though [`DNSSEC_CRYPTO_LIMITS`] leaves its bounds out. A rise with no rise in
/// queries is a zone asking for work.
pub const DNSSEC_NSEC3_CALLS: &str = "dns_dnssec_nsec3_calls_total";

/// The octets of the messages of each transfer into a secondary zone, without the length of two
/// octets before each. A message of a stream that the reader refused counts too, because it came
/// in.
pub const SECONDARY_TRANSFER_OCTETS: &str = "dns_secondary_transfer_octets_total";

/// Replies that the walk took from the local copy of the root (RFC 8806) in place of a root
/// server: one for each question of the root zone that the copy answered, the probe of a negative
/// trust anchor at the root included.
pub const LOCAL_ROOT_ANSWERS: &str = "dns_local_root_answers_total";

/// Questions of the root zone that went to the root servers while the walk holds the local root,
/// labelled by `reason`: why the copy was not in force (`unloaded`, `expired`, `withdrawn`,
/// `no-anchor` or `clock`), or `useless`, a reply of the copy that says nothing. A zone that is
/// off or idle counts nothing, and neither does a question asked again past the copy.
pub const LOCAL_ROOT_FALLBACKS: &str = "dns_local_root_fallbacks_total";

/// Copies of the root that the walk withdrew, because a set that the root signs failed from it.
pub const LOCAL_ROOT_WITHDRAWALS: &str = "dns_local_root_withdrawals_total";

/// 1 where the walk reads the local copy of the root, else 0. A gauge, which the refresh task sets
/// at each change that it sees.
pub const LOCAL_ROOT_IN_USE: &str = "dns_local_root_in_use";

/// The serial of the copy of the root in force, 0 where none is. A gauge, which shows that the copy
/// moves (RFC 8806 section 3).
pub const LOCAL_ROOT_SERIAL: &str = "dns_local_root_serial";

/// Replies to a request that this server signed with a TSIG key, each one whose record it checked,
/// by `outcome`: `valid` where the check passed, `unsigned` for a reply with no record, `badtime`
/// for a Time Signed outside its Fudge, `error` for a TSIG error that the peer sent, and `badsig`
/// for any other fault (RFC 8945 section 5.4). The requests are a NOTIFY, the SOA check of a
/// secondary and a transfer in. A reply to a NOTIFY or to a check that is not one to the request,
/// by its ID, its question or its form, is not checked and not counted, and nor is a reply cut
/// inside a record. A message of a transfer with another ID counts as `badsig`. A connection
/// of a transfer counts once at most: the fault of a message, or the verdict on the whole stream
/// where the answer was whole or the reader refused a message. A stream cut short, a connection
/// with no whole message and one past the bound of the octets count nothing.
pub const TSIG_REPLIES: &str = "dns_tsig_replies_total";

/// One count of [`TSIG_REPLIES`] for a reply whose TSIG record a check read: `None` where it
/// passed.
pub(crate) fn count_tsig_reply(fault: Option<&tadoru_core::tsig::ReplyFault>) {
    metrics::counter!(TSIG_REPLIES, "outcome" => tsig_reply_word(fault)).increment(1);
}

/// The `outcome` of [`TSIG_REPLIES`] for a reply whose check gave `fault`, or passed.
pub(crate) fn tsig_reply_word(fault: Option<&tadoru_core::tsig::ReplyFault>) -> &'static str {
    use tadoru_core::tsig::ReplyFault;
    match fault {
        None => "valid",
        Some(ReplyFault::Unsigned | ReplyFault::After) => "unsigned",
        Some(ReplyFault::Time { .. }) => "badtime",
        Some(ReplyFault::Refused { .. }) => "error",
        Some(
            ReplyFault::Malformed(_)
            | ReplyFault::Key
            | ReplyFault::OriginalId { .. }
            | ReplyFault::HeaderId { .. }
            | ReplyFault::OtherData { .. }
            | ReplyFault::Size { .. }
            | ReplyFault::Mac,
        ) => "badsig",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const COUNTERS: &[&str] = &[
        UPSTREAM_QUERIES,
        UPSTREAM_ANSWERS,
        UPSTREAM_FAILURES,
        UPSTREAM_MISMATCHES,
        TCP_FALLBACKS,
        UPSTREAM_RETRIES,
        EDNS_FALLBACKS,
        PAYLOAD_FALLBACKS,
        PAYLOAD_MARKS,
        UPSTREAM_REJECTIONS,
        ADDRESS_BOUND,
        COALESCED,
        COALESCED_SENT,
        ABANDONED,
        INFLIGHT_REFUSED,
        UPSTREAM_CHOSEN,
        DNSSEC_CRYPTO_CALLS,
        DNSSEC_CRYPTO_LIMITS,
        DNSSEC_PROOFS,
        DNSSEC_NSEC3_CALLS,
        SECONDARY_TRANSFER_OCTETS,
        LOCAL_ROOT_ANSWERS,
        LOCAL_ROOT_FALLBACKS,
        LOCAL_ROOT_WITHDRAWALS,
        BELOW_ROOT_QUERIES,
        TSIG_REPLIES,
    ];
    const ALL: &[&str] = &[
        UPSTREAM_QUERIES,
        UPSTREAM_ANSWERS,
        UPSTREAM_FAILURES,
        UPSTREAM_MISMATCHES,
        TCP_FALLBACKS,
        UPSTREAM_RETRIES,
        EDNS_FALLBACKS,
        PAYLOAD_FALLBACKS,
        PAYLOAD_MARKS,
        UPSTREAM_REJECTIONS,
        ADDRESS_BOUND,
        COALESCED,
        COALESCED_SENT,
        ABANDONED,
        INFLIGHT_REFUSED,
        INFLIGHT,
        UPSTREAM_CHOSEN,
        UPSTREAM_DURATION,
        DNSSEC_CRYPTO_CALLS,
        DNSSEC_CRYPTO_LIMITS,
        DNSSEC_PROOFS,
        DNSSEC_NSEC3_CALLS,
        SECONDARY_TRANSFER_OCTETS,
        LOCAL_ROOT_ANSWERS,
        LOCAL_ROOT_FALLBACKS,
        LOCAL_ROOT_WITHDRAWALS,
        LOCAL_ROOT_IN_USE,
        LOCAL_ROOT_SERIAL,
        BELOW_ROOT_QUERIES,
        TSIG_REPLIES,
    ];

    #[test]
    fn every_name_follows_the_convention() {
        for name in ALL {
            assert!(name.starts_with("dns_"), "{name} lacks the prefix");
            assert!(
                // A digit is legal, because `nsec3` is the name of a record type.
                name.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{name} is not lowercase with underscores"
            );
        }
        for name in COUNTERS {
            assert!(name.ends_with("_total"), "{name} is a counter");
        }
        // A histogram carries its unit instead of `_total`, and a gauge is a
        // number that goes up and down so it carries neither.
        assert!(UPSTREAM_DURATION.ends_with("_seconds"));
        assert!(!INFLIGHT.ends_with("_total"));
        assert!(!LOCAL_ROOT_IN_USE.ends_with("_total"));
        assert!(!LOCAL_ROOT_SERIAL.ends_with("_total"));
    }

    /// Two metrics sharing a name silently add their values together, and the
    /// graph is then wrong rather than missing.
    #[test]
    fn no_two_metrics_share_a_name() {
        let mut seen = ALL.to_vec();
        seen.sort_unstable();
        let before = seen.len();
        seen.dedup();
        assert_eq!(seen.len(), before, "two metrics share a name");
    }

    /// These names go into dashboards and alerts, so they are asserted against
    /// literals rather than against each other.
    #[test]
    fn the_names_are_what_a_dashboard_expects() {
        assert_eq!(UPSTREAM_QUERIES, "dns_upstream_queries_total");
        assert_eq!(UPSTREAM_ANSWERS, "dns_upstream_answers_total");
        assert_eq!(UPSTREAM_FAILURES, "dns_upstream_failures_total");
        assert_eq!(UPSTREAM_MISMATCHES, "dns_upstream_mismatched_replies_total");
        assert_eq!(TCP_FALLBACKS, "dns_upstream_tcp_fallbacks_total");
        assert_eq!(UPSTREAM_RETRIES, "dns_upstream_retries_total");
        assert_eq!(EDNS_FALLBACKS, "dns_upstream_edns_fallbacks_total");
        assert_eq!(PAYLOAD_FALLBACKS, "dns_upstream_payload_fallbacks_total");
        assert_eq!(PAYLOAD_MARKS, "dns_upstream_payload_marks_total");
        assert_eq!(UPSTREAM_REJECTIONS, "dns_upstream_rejections_total");
        assert_eq!(ADDRESS_BOUND, "dns_address_bound_total");
        assert_eq!(COALESCED, "dns_coalesced_queries_total");
        assert_eq!(COALESCED_SENT, "dns_coalesced_answers_total");
        assert_eq!(ABANDONED, "dns_coalesced_abandoned_total");
        assert_eq!(INFLIGHT_REFUSED, "dns_inflight_refused_total");
        assert_eq!(INFLIGHT, "dns_inflight_questions");
        assert_eq!(UPSTREAM_CHOSEN, "dns_upstream_chosen_total");
        assert_eq!(UPSTREAM_DURATION, "dns_upstream_duration_seconds");
        assert_eq!(PRIMINGS, "dns_priming_attempts_total");
        assert_eq!(MINIMISED, "dns_minimised_queries_total");
        assert_eq!(CASE_MISMATCHES, "dns_case_mismatches_total");
        assert_eq!(UNRANDOMISED_RETRIES, "dns_unrandomised_retries_total");
        assert_eq!(LAME_ANSWERS, "dns_lame_answers_total");
        assert_eq!(UNWALKABLE_ANSWERS, "dns_unwalkable_answers_total");
        assert_eq!(ALL_LAME, "dns_all_lame_total");
        assert_eq!(THROTTLED, "dns_throttled_addresses_total");
        assert_eq!(HEDGED, "dns_hedged_queries_total");
        assert_eq!(ECS_SENT, "dns_ecs_sent_total");
        assert_eq!(ECS_MISMATCHES, "dns_ecs_mismatches_total");
        assert_eq!(ECS_UNSUPPORTED, "dns_ecs_unsupported_total");
        assert_eq!(MINIMISATION_FALLBACKS, "dns_minimisation_fallbacks_total");
        assert_eq!(PRIMING_FAILURES, "dns_priming_failures_total");
        assert_eq!(DNSSEC_CRYPTO_CALLS, "dns_dnssec_crypto_calls_total");
        assert_eq!(DNSSEC_CRYPTO_LIMITS, "dns_dnssec_crypto_limits_total");
        assert_eq!(DNSSEC_PROOFS, "dns_dnssec_proofs_total");
        assert_eq!(DNSSEC_NSEC3_CALLS, "dns_dnssec_nsec3_calls_total");
        assert_eq!(LOCAL_ROOT_ANSWERS, "dns_local_root_answers_total");
        assert_eq!(LOCAL_ROOT_FALLBACKS, "dns_local_root_fallbacks_total");
        assert_eq!(LOCAL_ROOT_WITHDRAWALS, "dns_local_root_withdrawals_total");
        assert_eq!(LOCAL_ROOT_IN_USE, "dns_local_root_in_use");
        assert_eq!(LOCAL_ROOT_SERIAL, "dns_local_root_serial");
        assert_eq!(BELOW_ROOT_QUERIES, "dns_below_root_queries_total");
        assert_eq!(TSIG_REPLIES, "dns_tsig_replies_total");
    }

    /// The DNSSEC counters share one prefix, so a dashboard selects them together.
    #[test]
    fn the_dnssec_counters_share_a_prefix() {
        for name in [
            DNSSEC_CRYPTO_CALLS,
            DNSSEC_CRYPTO_LIMITS,
            DNSSEC_PROOFS,
            DNSSEC_NSEC3_CALLS,
        ] {
            assert!(name.starts_with("dns_dnssec_"), "{name}");
        }
    }
}
