//! Metric names and the rules that keep them consistent.
//!
//! The names live here rather than at each call site, so a typo cannot create a
//! second metric that looks like the first. `server` reads them from this module
//! for the same reason.
//!
//! Two rules:
//!
//! - A name reads `dns_<subsystem>_<name>_<unit>`, and a counter ends in
//!   `_total`. The prefix names the domain, not this program, the same way
//!   `http_requests_total` does. Prometheus reads many exporters into one
//!   namespace, so a bare `queries_total` merges with whatever else counts
//!   queries, and the graph is then wrong rather than missing.
//! - The system log is for people. Query detail belongs in a metric, or in the query log. A log
//!   line per query is a denial of service this server performs on itself.

/// Queries that parsed. Labelled by transport and opcode.
pub const QUERIES: &str = "dns_queries_total";

/// Answers written. Labelled by transport and response code.
pub const RESPONSES: &str = "dns_responses_total";

/// How long a query took, from the transport handing it over to the answer being
/// serialized. Labelled by transport.
pub const QUERY_DURATION: &str = "dns_query_duration_seconds";

/// Dynamic updates, one that did not read included, labelled by `result`: `applied`, `unchanged`,
/// `refused`, `failed`, or `forwarded` for an update that a secondary sent on to a primary.
///
/// The label says what the server did with the update, and the query log says what the client
/// was told. An update that the applier applies after the deadline of its query counts `applied`
/// beside a row of SERVFAIL. An update whose query went while it waited counts too, as the
/// applier answered it, or `failed`. An update that the rate limit stops counts in
/// `dns_rate_limited_total` alone, because the limit answers before anything reads the message.
pub const UPDATES: &str = "dns_updates_total";

/// The forwards of signed updates by a secondary, each once, by `outcome`: `answered` where a
/// primary gave the answer, `unknown` where the update may have reached a primary and no answer
/// came, `unsent` where nothing went out, `full` past the cap of the forwards in flight,
/// `duplicate` for a resend of a client whose update is in flight, which gets no answer, and
/// `looped` for another copy of an update in flight.
pub const UPDATE_FORWARDS: &str = "dns_update_forwards_total";

/// Packets we cannot read, which get no answer, and updates that do not read, which get the
/// header alone. Labelled by transport.
pub const MALFORMED: &str = "dns_malformed_packets_total";

/// Answers that did not fit the budget and carry the TC bit.
pub const TRUNCATED: &str = "dns_truncated_responses_total";

/// Answers that went out with a padding option, labelled by transport. Only DoT, DoH and DoQ pad,
/// and only an answer to a query with an OPT record. The gap to the encrypted rows of
/// [`RESPONSES`] is mostly the answers to queries without one. The messages of a zone transfer
/// count nothing here, padded or not. The SOA alone of a current IXFR is an answer, and counts.
pub const PADDED: &str = "dns_padded_responses_total";

/// Questions we could not forward, labelled by the reason. The upstream side
/// counts its own attempts; this counts the ones that reached the client as a
/// failure. The reason is `rejected` when every upstream answered SERVFAIL or
/// REFUSED, and the error's own label when nobody answered at all.
pub const FORWARD_FAILURES: &str = "dns_forward_failures_total";

/// Forwarded questions that raced two upstreams, two of whose exchanges went out at once, by how
/// the race ended: `first` where the first usable reply to arrive passed the checks, `later` where it
/// failed them and a later one passed, and `none` where none passed. A failure code or a timeout is
/// no usable reply, so it never makes `first` or `later`.
pub const FORWARD_RACES: &str = "dns_forward_races_total";

/// Questions the recursive mode could not walk to an answer, labelled by the reason: `unresolvable`
/// and `alias_loop` are the network's, and the rest are this server's own, such as `queries` for a
/// spent budget or `priming` for a root it could not reach.
pub const RECURSION_FAILURES: &str = "dns_recursion_failures_total";

/// Queries this server refused to serve, labelled by the reason.
///
/// `recursion` is a
/// client outside `allow_recursion`, `rebinding` is an answer from outside that points at a
/// private address, and `zone` is a client outside `query_from` of a zone. `transfer` is a zone
/// transfer refused, and `proxy_datagram` an update or a NOTIFY that came over UDP behind a PROXY
/// header. `notify` is a NOTIFY refused.
/// The first makes a scan visible: a resolver on a public address gets found,
/// and without this an operator reads a busy server and cannot tell whose queries those are.
/// The response counter beside it says the response code without saying why, and a refusal that
/// is a protocol rule is a different event from a refusal that is somebody probing.
///
/// The name says REFUSED and the second reason answers SERVFAIL, because a dropped answer is a
/// failure to resolve rather than a rule about who asked. One counter for both anyway: an
/// operator reading it wants the queries this server would not serve, and splitting them by
/// response code puts one question in two places.
pub const REFUSED: &str = "dns_refused_total";

/// The reason label of [`REFUSED`] for a client outside the recursion access list.
pub const REFUSED_RECURSION: &str = "recursion";

/// The reason label of [`REFUSED`] for a client outside `query_from` of the zone that holds the
/// name, or of a zone that an alias led into.
pub const REFUSED_ZONE: &str = "zone";

/// The reason label of [`REFUSED`] for a REFUSED or NOTAUTH answer to a zone transfer.
pub const REFUSED_TRANSFER: &str = "transfer";

/// Answers of a signed zone to a query with DO that went out as SERVFAIL, because the zone could not
/// prove them, by `reason`: `no-signature` for a set with no signature, `not-signed` for a zone with
/// no chain of denial, `gap` for a chain with no record for the answer, `outside` for a name that is
/// not in the zone, `hash-met` for a name that has the NSEC3 hash of a name of the zone, and `other`.
/// Each one is a fault of the signed form, so it stays at zero.
pub const ZONE_PROOF_FAILED: &str = "dns_zone_proof_failed_total";

/// Zone transfers, by `transport` (`tcp`, `tls` or `quic`), by `kind` (`axfr` or `ixfr`) and by
/// `outcome`: `sent` whole, `cut` before their last message, `busy` past a limit, or `failed` at a
/// stopped zone.
pub const TRANSFERS: &str = "dns_transfers_total";

/// Zone transfers that stream now. A gauge.
pub const TRANSFERS_IN_FLIGHT: &str = "dns_transfers_in_flight";

/// The octets of every message of every zone transfer.
pub const TRANSFER_BYTES: &str = "dns_transfer_bytes_total";

/// IXFR answers, by `transport` (`tcp`, `udp`, `tls` or `quic`), `kind` (`ixfr-incremental`,
/// `ixfr-whole`, `ixfr-current` or `ixfr-over-tcp`) and `reason` (why the whole zone goes, or
/// `none`): the form that the decision chose, once admitted. It does not prove that a stream ended.
pub const IXFR_ANSWERS: &str = "dns_ixfr_answers_total";

/// The differences that the lists of the zones in force hold. A gauge.
pub const ZONE_DIFFERENCES: &str = "dns_zone_differences";

/// The memory of those lists, by `heap_size`, against the budget of 64 MiB. A gauge.
pub const ZONE_DIFFERENCES_BYTES: &str = "dns_zone_differences_bytes";

/// NOTIFY rounds that ended, by `outcome`: `answered`, `notimp`, `refused`, `unanswered`,
/// `unreachable`, `failed`, `dropped` past the REFRESH of the zone, or `cancelled` where the zone
/// or the target left. The binary records it, in its task of
/// NOTIFY.
pub const NOTIFY_ROUNDS: &str = "dns_notify_rounds_total";

/// Each NOTIFY datagram that went out, the retransmissions included.
pub const NOTIFY_MESSAGES: &str = "dns_notify_messages_total";

/// The NOTIFY rounds that wait or run now. A gauge, which reads 0 once the task ends.
pub const NOTIFY_WAITING: &str = "dns_notify_waiting";

/// The tries of the refresh task of the secondary zones that ended, by `outcome`: `loaded`,
/// `current` or `failed`. A try that panicked counts `failed`, and a try that the stop of the task
/// cancels counts nothing. The binary records it, in the refresh task of the secondary zones.
pub const SECONDARY_TRIES: &str = "dns_secondary_tries_total";

/// The transfers into a secondary zone, by `kind` (`ixfr` or `axfr`), `transport` (`tcp`, `tls` or
/// `quic`) and `outcome`: `ok`, `refused` where the primary answered with an error code,
/// `timeout`, `stream` for a fault of the stream or of the connection with the primary, `tls`
/// where a link over TLS or QUIC failed for a reason that starts with `tls-`, `build` where the copy did not build or its
/// ZONEMD refused it, `witness` where the serial witness refused it, and `local` for a fault of
/// this server. An IXFR that asks for AXFR after it is a transfer of its own.
pub const SECONDARY_TRANSFERS: &str = "dns_secondary_transfers_total";

/// The secondary zones of the revision in force, by `state`: `unloaded`, `fresh`, `due`,
/// `retrying`, `expired`, `pending` where the refresh task does not follow the zone yet, and `off`
/// where its `zone.toml` turns it off. A gauge, which reads 0 once the task ends.
pub const SECONDARY_ZONES: &str = "dns_secondary_zones";

/// The plans of the secondary catalog zones that ended in an outcome, by `outcome`: `applied`,
/// `unchanged`, `held`, `paced`, `failed`, or `unknown` where the submit does not say whether its
/// revision runs. A plan that waits counts again at each round that plans it. The binary records
/// it, in the sync of the refresh task.
pub const CATALOG_SYNCS: &str = "dns_catalog_syncs_total";

/// The member zones of every secondary catalog zone of the revision that the refresh task
/// follows, on or off. A gauge, which reads 0 once the task ends.
pub const CATALOG_MEMBERS: &str = "dns_catalog_members";

/// The members that the last plan of each secondary catalog zone refused, summed by `reason`, the
/// word of the reason of the plan. A gauge, which reads 0 once the task ends.
pub const CATALOG_REFUSED: &str = "dns_catalog_refused";

/// The secondary catalog zones that the refresh task follows, by `state`: the state of the report
/// of the last plan, or `pending` before the first. A gauge, which reads 0 once the task ends.
pub const CATALOG_ZONES: &str = "dns_catalog_zones";

/// The reason label of [`REFUSED`] for an answer that leads a client into this network.
///
/// Two shapes of the same protection, under one label. An answer that points at a private address,
/// and an answer whose alias leads at a name this server answers privately itself. One setting turns
/// both off and one list excuses a name from both, so one counter is what an operator reads.
pub const REFUSED_REBINDING: &str = "rebinding";

/// The reason label of [`REFUSED`] for an update that came over UDP behind a PROXY header. Anybody
/// who forges the address of the load balancer can choose the client that such a header names, so
/// the update is refused whatever the header says.
pub const REFUSED_PROXY_DATAGRAM: &str = "proxy_datagram";

/// The reason label of [`REFUSED`] for a NOTIFY refused: over an encrypted transport, or from a
/// sender that is no primary of a secondary zone at the name and is outside its `notify_from`.
pub const REFUSED_NOTIFY: &str = "notify";

/// NOTIFY requests that this server got, by `result`: `accepted` where the slot of the zone took
/// one, `refused` where a rule or the transport refused it or nothing could take it, and
/// `malformed` where it does not read or is outside the profile of RFC 1996. An answer goes out
/// or not as the transport says, and each NOTIFY counts once.
pub const NOTIFY_RECEIVED: &str = "dns_notify_received_total";

/// Requests with a TSIG record, each once, by `outcome`: `valid` where every check passed, the
/// word of the check that refused it (`malformed`, `badkey`, `badsig`, `badtime`, `badtrunc`), the
/// word of the replay book (`replayed`, `book_full`), `dropped` for a refusal over UDP that came
/// out longer than its request, or `forwarded` for an update of a key that this server does not
/// hold, which a secondary sent on to a primary.
pub const TSIG_REQUESTS: &str = "dns_tsig_requests_total";

/// The TSIG keys that the key set holds, set at each publish of the set.
pub const TSIG_KEYS: &str = "dns_tsig_keys";

/// Queries a rate limit refused, by `limit` and by `scope`, which is `address`, `prefix` or
/// `network`, the IPv6 `/48` of the open connections, or `server` for the budget of every client
/// outside the recursion list over UDP together. Over UDP such a query gets no answer, or the
/// empty answer with TC set, so this counter is the only place an operator sees it.
pub const RATE_LIMITED: &str = "dns_rate_limited_total";

/// Resolutions running right now, across every client.
pub const RESOLUTIONS_IN_FLIGHT: &str = "dns_resolutions_in_flight";

/// Queries answered SERVFAIL because the server ran as many resolutions as its cap allows.
pub const CAPACITY_REFUSED: &str = "dns_capacity_refused_total";

/// Queries that carried a readable EDNS Client Subnet option (RFC 7871).
pub const ECS_RECEIVED: &str = "dns_ecs_received_total";

/// EDNS Client Subnet options read and not used, because the sender is not trusted or the inbound
/// direction is off. The answer to each says it covers every client.
pub const ECS_IGNORED: &str = "dns_ecs_ignored_total";

/// TCP connections open right now, by `transport`: `tcp`, or `tls` for DNS over TLS.
pub const TCP_CONNECTIONS: &str = "dns_tcp_connections_open";

/// DNS over TLS handshakes that did not finish, by `reason`: `timeout`, `protocol`, `eof`, or
/// `no_certificate` while ACME has not finished its first order.
pub const TLS_HANDSHAKE_FAILURES: &str = "dns_tls_handshake_failures_total";

/// TLS sessions of DoT and DoH that the store pushed out before their 12 hours ended, by
/// `transport`, `tls` or `https`, and by `reason`: `capacity_new` where a full store dropped a new
/// session, `capacity_resumed` where it dropped a resumed one, `address` where an address that
/// held its limit dropped a new one, `address_resumed` where it held resumed ones alone and
/// dropped one of them, and `prefix` and `prefix_resumed` the same for a prefix. It
/// counts these evictions alone. A session that it counts may be one its client had already left,
/// so it costs a full handshake only where the client comes back. A restart and a new certificate
/// drop every session and count nothing.
pub const TLS_SESSIONS_EVICTED: &str = "dns_tls_sessions_evicted_total";

/// Responses of the DNS over HTTPS listeners, by HTTP `status` and by `version`: `1.1`, `2` or `3`.
/// A run of 403 or 400 is most often a client or a proxy set up wrong, and 408 a client too slow to
/// send its body.
pub const HTTPS_RESPONSES: &str = "dns_https_responses_total";

/// QUIC connections served right now, by `protocol`: `doq` or `h3`. A connection counts from its
/// admission, after the handshake and the client's permit, to its end. One that the client cap
/// refuses after its handshake closes at once and never counts.
pub const QUIC_CONNECTIONS: &str = "dns_quic_connections_open";

/// QUIC connection attempts refused, by `reason`: `budget` where the DoQ and DoH3 listeners hold
/// their 1000 connections together, closed ones that quinn has not dropped yet included, `client`
/// where the client is at its connection cap, and `untracked` for every new attempt once the
/// listeners cannot see when quinn drops a connection.
pub const QUIC_REFUSED: &str = "dns_quic_connections_refused_total";

/// QUIC connection attempts answered with a Retry, which makes the client prove its address. A
/// Retry is not a refusal: the client comes back with the proof, and the checks that follow serve
/// it or refuse it.
pub const QUIC_RETRIES: &str = "dns_quic_retries_total";

/// QUIC handshakes that did not finish, by `reason`: `timeout` for one past its 10 seconds, and
/// `protocol` for one that failed.
pub const QUIC_HANDSHAKE_FAILURES: &str = "dns_quic_handshake_failures_total";

/// Broken rules of RFC 9250 on DNS over QUIC, by `reason`. `message_id` is a query whose ID is not
/// 0, and `length` a stream whose octets differ from its length field. Both close the connection.
/// `fin` is a stream with no end after its query, and it resets that stream alone. A run of them
/// is a client that does not follow the RFC.
pub const QUIC_PROTOCOL_ERRORS: &str = "dns_quic_protocol_errors_total";

/// The Unix time at which the leaf certificate of DNS over TLS expires.
pub const TLS_CERTIFICATE_EXPIRY: &str = "dns_tls_certificate_expiry_seconds";

/// ACME orders that ended, by `result`: `issued`, `failed`, and `rate_limited` for one that the
/// authority refused with a rate limit.
pub const ACME_ORDERS: &str = "dns_acme_orders_total";

/// The Unix time of the next planned ACME order or renewal information request.
pub const ACME_NEXT_ATTEMPT: &str = "dns_acme_next_attempt_seconds";

/// TCP connections refused because the server is at its limit.
pub const TCP_REFUSED: &str = "dns_tcp_connections_refused_total";

/// PROXY protocol headers read, by `version`: `1` or `2`, and `local` for a header that named no
/// client.
pub const PROXY_HEADERS: &str = "dns_proxy_headers_total";

/// PROXY protocol headers refused, by `reason`: `missing` for a listed source that sent something
/// else, `malformed`, `unsupported`, `too_long`, `timeout`, and `untrusted` for a header from a
/// source outside `proxy_protocol_from`.
pub const PROXY_HEADER_FAILURES: &str = "dns_proxy_header_failures_total";

/// Peers dropped because the address a socket reported is in the IPv4-mapped form, by `transport`.
/// Every IPv6 listener is IPv6 only, so no real client arrives in that form, and each one is a
/// forged source: a datagram, a TCP connection, or a QUIC connection or path.
pub const FORGED_PEERS: &str = "dns_forged_peers_total";

/// Reads and accepts that failed, by `transport`.
///
/// A listener goes on after one of these, so nothing else says they happened. A
/// run of them is a machine out of descriptors or out of buffers, and that is a
/// server about to answer nothing.
pub const LISTENER_ERRORS: &str = "dns_listener_errors_total";

/// Connections that a timeout ended, by `transport` (`tcp` or `tls`) and by `kind`.
///
/// `idle` is a connection that sent no query for the idle timeout, one that sent none at all
/// included. `read` is a message whose body did not arrive within the read timeout. `write` is a
/// peer that stopped reading, so an answer could not leave within the write timeout. A peer that
/// closes its side is no timeout and counts nowhere. A connection counts one timeout at most, the
/// first to fire. The handshake timeout of DNS over TLS counts
/// in [`TLS_HANDSHAKE_FAILURES`], and the timeout of a PROXY header in [`PROXY_HEADER_FAILURES`].
pub const TCP_TIMEOUTS: &str = "dns_tcp_timeouts_total";

/// Datagrams that a UDP worker read from its socket, by `address` of the listener and by `worker`,
/// its number from 0 among the workers of that address. It counts each datagram once, before
/// anything is checked, so the drops are a share of it.
pub const UDP_DATAGRAMS: &str = "dns_udp_datagrams_received_total";

/// Datagrams that a UDP worker read and then dropped, by `address`, `worker` and `reason`:
/// `oversized` for a datagram past the size limit, `proxy_header` for one whose PROXY header the
/// worker refused or whose client address no rule can name, and `silent` for one that the
/// pipeline answered with silence, such as a packet that does not read or a client over its rate
/// limit, and `forged` for one whose source is in the IPv4-mapped form ([`FORGED_PEERS`]). A datagram that the kernel dropped before the worker read it is in [`UDP_KERNEL_DROPS`].
pub const UDP_DROPPED: &str = "dns_udp_datagrams_dropped_total";

/// Datagrams that the kernel dropped for a socket of a UDP worker before the worker saw them, by
/// `address` and `worker`. Nearly always the receive queue was full, and the kernel counts a
/// datagram with a bad checksum or one that a socket filter refused too. It is the drop counter of
/// the socket in `/proc/net/udp`, read every ten seconds, so it trails the kernel by up to ten
/// seconds. Only Linux reports it. On another system, and for a socket with no row, the series
/// does not exist.
pub const UDP_KERNEL_DROPS: &str = "dns_udp_kernel_drops_total";

/// The configuration generation the server is answering under.
///
/// A gauge rather than a counter: it is a number to read, not one to add up. It is how an operator
/// sees that an edit took effect without a restart.
pub const RUNNING_REVISION: &str = "dns_config_running_revision";

/// Log lines that a sink of the log lost, standard output or the ring of recent lines, labelled by
/// `reason`: `stdout_full`, `queue_full`, `too_large`, `write_failed`, `writer_gone` or
/// `ring_busy`. The binary sets it every ten seconds from the counts of the
/// queues of its log.
pub const LOG_DROPPED: &str = "dns_log_dropped_total";

/// 1 while the switch in memory is off, 0 while it is on, so a dashboard shows a disable that
/// outlives the operator who typed it.
pub const BLOCKING_DISABLED: &str = "dns_blocking_disabled";

/// 1 while the setting `enabled` of `blocking.toml` is false, 0 while it is true. Blocking is in
/// force where this and [`BLOCKING_DISABLED`] both read 0.
pub const BLOCKING_SETTING_DISABLED: &str = "dns_blocking_setting_disabled";

/// Answers judged by the chain of trust, one per answer, labelled by `state`: `secure`,
/// `insecure`, `bogus`, `indeterminate` or `unchecked`.
pub const DNSSEC_VALIDATIONS: &str = "dns_dnssec_validations_total";

/// Answers that failed validation, labelled by `fault`, with the word of each `Fault` variant. A
/// rising count on one fault is a zone whose signing broke in one way.
pub const DNSSEC_BOGUS: &str = "dns_dnssec_bogus_total";

/// Extended DNS Errors sent, one per code the writer kept, labelled by `code`, the number of the
/// code. The server sends a fixed set of codes,
/// so the label set is bounded. A rising count on code 6 or 9 is a validation problem.
pub const EXTENDED_ERRORS: &str = "dns_extended_errors_total";

/// Chain questions sent, labelled by `type` (`ds`, `dnskey` or `soa`) and by `route` (`ordinary` or
/// `forward`). It says what the chain of trust costs in queries.
pub const DNSSEC_CHAIN_QUESTIONS: &str = "dns_dnssec_chain_questions_total";

/// Answers a grace name got without validation, because the clock gate does not trust the clock.
pub const CLOCK_GRACED: &str = "dns_dnssec_clock_graced_total";

/// SERVFAILs the clock caused. Under `unconfirmed` and `wrong` these are the names outside the grace
/// names, whose state the gate did not decide. Under `assumed` these are the answers whose
/// signatures failed on their times.
pub const CLOCK_REFUSED: &str = "dns_dnssec_clock_refused_total";

/// The verdict of the clock gate, labelled by `state`: 1 on the current verdict and 0 on the other
/// three. The binary sets it once a second, beside the task that watches for the time client.
pub const CLOCK_STATE: &str = "dns_clock_state";

/// The negative trust anchors that act now, which is the length of the list the NTA task publishes.
/// An entry acts before its `until`, while no probe lifted it, and on a clock the gate trusts. The
/// binary samples the list every ten seconds.
pub const NTA_ACTIVE: &str = "dns_nta_active";

/// Probes of a negative trust anchor, labelled by `outcome`: `fixed`, `broken`, `failed` or
/// `skipped`, the word of each `Probed` variant. A `fixed` probe lifts its entry, unless a revision
/// ends the round first.
pub const NTA_PROBES: &str = "dns_nta_probes_total";

/// Answers that carry code 33, one per answer, whether or not the code reaches the client. An
/// answer to a query with no OPT record counts too. [`EXTENDED_ERRORS`] counts each code 33 that
/// went out, and one answer can carry two. A client with CD set counts too, although it gets the
/// data with no entry as well. A cached answer counts where an entry covers a name of its chain.
pub const NTA_ANSWERS: &str = "dns_nta_answers_total";

/// Answers at `_dns.resolver.arpa` that the pipeline built with the encrypted endpoints of this
/// node, labelled by `transport`. An answer of the built-in zone, which names none, is not counted.
/// The count is taken before the writer fits the answer to the size the client allows, so an
/// answer cut to TC over UDP counts too.
pub const DESIGNATION_ANSWERS: &str = "dns_designation_answers_total";

/// Refreshes of the root's key set by the anchor task, labelled by `outcome`: `validated`,
/// `unvalidated`, `failed`, `budget` or `skipped`.
/// `failed` is a refresh that got no set back, and `skipped` is one the resolver was too busy to
/// send, so the total is not a count of queries. A panic in the tracker counts nothing. A panic
/// in the anchors change comes after the count, so its retry counts a second time.
pub const TRUST_ANCHOR_REFRESHES: &str = "dns_trust_anchor_refreshes_total";

/// The root keys the tracker holds, labelled by `state`: `pending`, `valid`, `missing`, `revoked`
/// or `removed`, the words of the state file. The binary samples the published report every ten
/// seconds.
pub const TRUST_ANCHOR_KEYS: &str = "dns_trust_anchor_keys";

/// Lookups of the flattening task, one per lookup of an ANAME owner, labelled by `result`: `ok` for
/// a lookup that read a set, `failed` for one where a target failed or the lookup panicked, and
/// `skipped` for one that stopped because one of its questions found no place for background work
/// or a full table of questions in flight.
pub const ANAME_REFRESHES: &str = "dns_aname_refreshes_total";

/// The ANAME owners by the state of their set, labelled by `state`: `fresh`, `stale` and `missing`.
/// A set that answers nothing, past its stale limit, counts as missing. The binary samples the sets
/// every ten seconds.
pub const ANAME_SETS: &str = "dns_aname_sets";

/// The transactions of the journal of each zone past its base, labelled by `zone`, the id of the
/// zone: what the next start replays, and what the limits of a checkpoint count. The binary samples
/// it every ten seconds. A zone that the
/// running revision no longer holds reads 0 until the process ends, because the exporter removes no
/// series by name.
pub const JOURNAL_TRANSACTIONS: &str = "dns_journal_transactions";

/// Rows that the prunes of the record changes deleted, labelled by `kind`: `window` for the rows
/// of `record_changes` past their window of 24 hours, and `audit` for the commands of the audit
/// past their age or their bound. Counted from each batch after its commit
/// alone.
pub const RECORD_CHANGES_PRUNED: &str = "dns_record_changes_pruned_total";

/// Batches of the prunes of the record changes that failed, labelled by `kind`, `window` or
/// `audit`. A batch of the audit whose bases of the journals did not read counts here too.
pub const RECORD_CHANGES_PRUNE_FAILURES: &str = "dns_record_changes_prune_failures_total";

/// Commands that the prune of the ledger deleted: finished dynamic updates, ACME records and sweeps
/// of aging that made no revision, 7 days and 1 hour or more after a batch stamped them. Counted
/// from each batch after its commit alone.
pub const LEDGER_ROWS_PRUNED: &str = "dns_ledger_rows_pruned_total";

/// Finished commands of the ledger that a batch stamped with its frame time, the start of their 7
/// days and 1 hour. Counted after the commit alone.
pub const LEDGER_ROWS_STAMPED: &str = "dns_ledger_rows_stamped_total";

/// Stamps of an earlier process past the frame time of this one, which a batch brought down to it.
/// Counted after the commit alone.
pub const LEDGER_ROWS_CAPPED: &str = "dns_ledger_rows_capped_total";

/// Batches of the prune of the ledger that failed before they committed, so they changed nothing.
pub const LEDGER_PRUNE_FAILURES: &str = "dns_ledger_prune_failures_total";

/// 1 while the start hold of the prune of the ledger is in force, the first 7 days and 1 hour of a
/// process, in which it deletes no row, and 0 after it. Set by each batch that
/// commits; a failed batch leaves it as it was.
pub const LEDGER_PRUNE_START_HOLD: &str = "dns_ledger_prune_start_hold";

/// Bucket edges for [`QUERY_DURATION`], in seconds.
///
/// The default buckets of most exporters start at a few milliseconds, which is
/// built for web requests. A cached DNS answer takes tens of microseconds, so
/// those defaults put almost every answer in one bucket and measure nothing.
///
/// These run from 50 microseconds to 5 seconds. The low end shows a cache hit,
/// the middle shows a recursive lookup, and the top end shows a query about to
/// hit the deadline.
pub const DURATION_BUCKETS: &[f64] = &[
    0.000_05, 0.000_1, 0.000_25, 0.000_5, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5,
    1.0, 2.5, 5.0,
];

#[cfg(test)]
mod tests {
    use super::*;

    /// Every metric this server exports, so the rules below cover all of them.
    const ALL: &[&str] = &[
        QUERIES,
        RESPONSES,
        QUERY_DURATION,
        UPDATES,
        UPDATE_FORWARDS,
        MALFORMED,
        TRUNCATED,
        PADDED,
        TSIG_REQUESTS,
        TSIG_KEYS,
        TCP_CONNECTIONS,
        TCP_REFUSED,
        PROXY_HEADERS,
        PROXY_HEADER_FAILURES,
        FORGED_PEERS,
        TLS_HANDSHAKE_FAILURES,
        TLS_SESSIONS_EVICTED,
        TLS_CERTIFICATE_EXPIRY,
        ACME_ORDERS,
        ACME_NEXT_ATTEMPT,
        HTTPS_RESPONSES,
        QUIC_CONNECTIONS,
        QUIC_REFUSED,
        QUIC_RETRIES,
        QUIC_HANDSHAKE_FAILURES,
        QUIC_PROTOCOL_ERRORS,
        LISTENER_ERRORS,
        TCP_TIMEOUTS,
        UDP_DATAGRAMS,
        UDP_DROPPED,
        UDP_KERNEL_DROPS,
        REFUSED,
        TRANSFERS,
        TRANSFERS_IN_FLIGHT,
        TRANSFER_BYTES,
        IXFR_ANSWERS,
        ZONE_DIFFERENCES,
        ZONE_DIFFERENCES_BYTES,
        NOTIFY_ROUNDS,
        NOTIFY_MESSAGES,
        NOTIFY_WAITING,
        SECONDARY_TRIES,
        SECONDARY_TRANSFERS,
        SECONDARY_ZONES,
        FORWARD_FAILURES,
        FORWARD_RACES,
        RUNNING_REVISION,
        LOG_DROPPED,
        BLOCKING_DISABLED,
        BLOCKING_SETTING_DISABLED,
        DNSSEC_VALIDATIONS,
        DNSSEC_BOGUS,
        DNSSEC_CHAIN_QUESTIONS,
        CLOCK_GRACED,
        CLOCK_REFUSED,
        CLOCK_STATE,
        EXTENDED_ERRORS,
        NTA_ACTIVE,
        NTA_PROBES,
        NTA_ANSWERS,
        DESIGNATION_ANSWERS,
        TRUST_ANCHOR_REFRESHES,
        TRUST_ANCHOR_KEYS,
        ANAME_REFRESHES,
        ANAME_SETS,
        JOURNAL_TRANSACTIONS,
        RECORD_CHANGES_PRUNED,
        RECORD_CHANGES_PRUNE_FAILURES,
        LEDGER_ROWS_PRUNED,
        LEDGER_ROWS_STAMPED,
        LEDGER_ROWS_CAPPED,
        LEDGER_PRUNE_FAILURES,
        LEDGER_PRUNE_START_HOLD,
    ];

    /// Counters, named apart from the rest because only they end in `_total`.
    const COUNTERS: &[&str] = &[
        QUERIES,
        RESPONSES,
        UPDATES,
        UPDATE_FORWARDS,
        MALFORMED,
        TRUNCATED,
        PADDED,
        TSIG_REQUESTS,
        TCP_REFUSED,
        PROXY_HEADERS,
        PROXY_HEADER_FAILURES,
        FORGED_PEERS,
        TLS_HANDSHAKE_FAILURES,
        TLS_SESSIONS_EVICTED,
        HTTPS_RESPONSES,
        QUIC_REFUSED,
        QUIC_RETRIES,
        QUIC_HANDSHAKE_FAILURES,
        QUIC_PROTOCOL_ERRORS,
        LISTENER_ERRORS,
        TCP_TIMEOUTS,
        UDP_DATAGRAMS,
        UDP_DROPPED,
        UDP_KERNEL_DROPS,
        REFUSED,
        TRANSFERS,
        TRANSFER_BYTES,
        IXFR_ANSWERS,
        NOTIFY_ROUNDS,
        NOTIFY_MESSAGES,
        SECONDARY_TRIES,
        SECONDARY_TRANSFERS,
        FORWARD_FAILURES,
        FORWARD_RACES,
        LOG_DROPPED,
        DNSSEC_VALIDATIONS,
        DNSSEC_BOGUS,
        DNSSEC_CHAIN_QUESTIONS,
        CLOCK_GRACED,
        CLOCK_REFUSED,
        EXTENDED_ERRORS,
        NTA_PROBES,
        NTA_ANSWERS,
        DESIGNATION_ANSWERS,
        TRUST_ANCHOR_REFRESHES,
        ANAME_REFRESHES,
        RECORD_CHANGES_PRUNED,
        RECORD_CHANGES_PRUNE_FAILURES,
        LEDGER_ROWS_PRUNED,
        LEDGER_ROWS_STAMPED,
        LEDGER_ROWS_CAPPED,
        LEDGER_PRUNE_FAILURES,
    ];

    /// A dashboard breaks when a metric is renamed, so the names follow one rule
    /// and a test holds them to it.
    #[test]
    fn every_name_follows_the_convention() {
        for name in ALL {
            assert!(name.starts_with("dns_"), "{name} lacks the prefix");
            assert!(
                name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{name} is not lowercase with underscores"
            );
        }

        for name in COUNTERS {
            assert!(name.ends_with("_total"), "{name} is a counter");
        }

        // A gauge holds a number that goes up and down, and `_total` claims a
        // number that only rises.
        assert!(!TCP_CONNECTIONS.ends_with("_total"));
        assert!(!CLOCK_STATE.ends_with("_total"));
        assert!(!NTA_ACTIVE.ends_with("_total"));
        assert!(!TRUST_ANCHOR_KEYS.ends_with("_total"));
        assert!(!TLS_CERTIFICATE_EXPIRY.ends_with("_total"));
        assert!(!ACME_NEXT_ATTEMPT.ends_with("_total"));
        assert!(!ANAME_SETS.ends_with("_total"));
        assert!(!JOURNAL_TRANSACTIONS.ends_with("_total"));
        assert!(!LEDGER_PRUNE_START_HOLD.ends_with("_total"));
        assert!(!TRANSFERS_IN_FLIGHT.ends_with("_total"));
        assert!(!NOTIFY_WAITING.ends_with("_total"));
        assert!(!SECONDARY_ZONES.ends_with("_total"));
        assert!(!TSIG_KEYS.ends_with("_total"));
        // A histogram carries its unit instead.
        assert!(QUERY_DURATION.ends_with("_seconds"));
    }

    #[test]
    fn no_two_metrics_share_a_name() {
        let mut sorted = ALL.to_vec();
        sorted.sort_unstable();
        let count = sorted.len();
        sorted.dedup();
        assert_eq!(sorted.len(), count, "two metrics share one name");
    }

    /// A histogram needs its edges in order, and these must cover the range a DNS
    /// answer actually takes: tens of microseconds for a cached answer, seconds
    /// for one about to hit the deadline.
    #[test]
    fn the_buckets_rise_and_cover_the_useful_range() {
        assert!(
            DURATION_BUCKETS.windows(2).all(|pair| pair[0] < pair[1]),
            "bucket edges must rise"
        );

        let first = DURATION_BUCKETS[0];
        let last = DURATION_BUCKETS[DURATION_BUCKETS.len() - 1];
        assert!(
            first <= 0.000_05,
            "a cached answer must not fall in the first bucket alone"
        );
        assert!(last >= 5.0, "the top must reach the query deadline");
    }
}
