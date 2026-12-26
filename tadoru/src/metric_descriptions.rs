//! Descriptions for the metrics that the process exports.
//!
//! The binary owns exporter metadata. Registering it adds no metric sample.

use std::sync::{Arc, Mutex, OnceLock, PoisonError, mpsc};

use api::telemetry as api;
use blocklist::telemetry as blocklist;
use cache::telemetry as cache;
use config::telemetry as config;
use pipeline::telemetry as pipeline;
use query_log::telemetry as querylog;
use resolver::telemetry as resolver;
use server::telemetry as server;
use settings::telemetry as settings;
use state::auth::names as auth;
use state::witness::names as witness;

use metrics_exporter_prometheus::{
    BuildError, ExporterFuture, Matcher, PrometheusBuilder, PrometheusHandle, PrometheusRecorder,
};

/// The endpoint of `/metrics` of this process, which one run installs once at most.
pub(crate) struct Endpoint {
    pub(crate) address: std::net::SocketAddr,
    handle: PrometheusHandle,
    worker: Mutex<Option<Worker>>,
}

/// The place of the endpoint, which the commits fill and the readers share. The server holds this
/// value beside its runtime, and its drop stops the endpoint, however many readers still hold the
/// place.
#[derive(Default)]
pub(crate) struct Stopping(Arc<OnceLock<Endpoint>>);

impl Stopping {
    pub(crate) fn place(&self) -> Arc<OnceLock<Endpoint>> {
        Arc::clone(&self.0)
    }
}

impl Drop for Stopping {
    fn drop(&mut self) {
        if let Some(endpoint) = self.0.get() {
            let mut worker = endpoint
                .worker
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            drop(worker.take());
        }
    }
}

/// The thread that serves `/metrics`. A drop stops it, and waits for its end for a moment, so its port
/// is free again.
struct Worker {
    /// Dropped to stop the thread.
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    /// Closed at the end of the thread.
    ended: mpsc::Receiver<()>,
}

/// How long a stop waits for the thread, which a scrape can hold.
const WAIT: std::time::Duration = std::time::Duration::from_secs(2);

impl Drop for Worker {
    fn drop(&mut self) {
        drop(self.stop.take());
        let _ = self.ended.recv_timeout(WAIT);
    }
}

impl Endpoint {
    /// Serve `/metrics` at `address` in the text format of Prometheus, and record every metric of the
    /// process from now on.
    pub(crate) fn install(
        address: std::net::SocketAddr,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let (recorder, worker) = serve(address)?;
        let handle = recorder.handle();
        // Where the process has a recorder already, the drop of `worker` frees the port.
        metrics::set_global_recorder(recorder)?;
        register();
        Ok(Self {
            address,
            handle,
            worker: Mutex::new(Some(worker)),
        })
    }

    /// The text that `/metrics` serves now.
    pub(crate) fn text(&self) -> String {
        self.handle.render()
    }
}

/// Serve `/metrics` at `address` from a thread and a runtime of its own, and give the recorder that
/// it shows, and the thread.
///
/// The build starts the upkeep task of the recorder before it binds the address. Where the bind
/// fails, the runtime ends with that task, so the tries of each later revision leave nothing behind.
/// And a scrape does no work on the runtime that answers DNS.
fn serve(
    address: std::net::SocketAddr,
) -> Result<(PrometheusRecorder, Worker), Box<dyn std::error::Error + Send + Sync>> {
    let (told, built) = mpsc::sync_channel(1);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (end, ended) = mpsc::channel::<()>();
    std::thread::Builder::new()
        .name(String::from("metrics"))
        .spawn(move || {
            // Dropped last, once the runtime and its socket are gone.
            let _end = end;
            let (runtime, recorder, exporter) = match build(address) {
                Ok(built) => built,
                Err(error) => {
                    let _ = told.send(Err(error));
                    return;
                }
            };
            let _ = told.send(Ok(recorder));
            let ended = runtime.block_on(async {
                tokio::select! {
                    ended = exporter => ended,
                    _ = stopped => Ok(()),
                }
            });
            if let Err(error) = ended {
                let (address, error) = (address.to_string(), format!("{error:?}"));
                tracing::error!(address, error, "the endpoint of /metrics stopped");
            }
        })?;
    let recorder = built.recv()??;
    let stop = Some(stop);
    Ok((recorder, Worker { stop, ended }))
}

/// The runtime of the endpoint at `address`, its recorder, and the task that answers there. A
/// failure drops the runtime and each task on it.
fn build(
    address: std::net::SocketAddr,
) -> Result<
    (tokio::runtime::Runtime, PrometheusRecorder, ExporterFuture),
    Box<dyn std::error::Error + Send + Sync>,
> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let entered = runtime.enter();
    let (recorder, exporter) =
        with_buckets(PrometheusBuilder::new().with_http_listener(address))?.build()?;
    drop(entered);
    Ok((runtime, recorder, exporter))
}

/// `builder` with the bucket edges of each histogram. An exporter's defaults start at a few
/// milliseconds, which puts every cached answer in one bucket and shows nothing. A histogram with
/// no edges of its own is shown as a summary.
pub(crate) fn with_buckets(builder: PrometheusBuilder) -> Result<PrometheusBuilder, BuildError> {
    builder
        .set_buckets_for_metric(
            Matcher::Full(pipeline::QUERY_DURATION.to_owned()),
            pipeline::DURATION_BUCKETS,
        )?
        .set_buckets_for_metric(
            Matcher::Full(witness::WITNESS_SYNC.to_owned()),
            witness::WITNESS_SYNC_BUCKETS,
        )?
        .set_buckets_for_metric(
            Matcher::Full(settings::ZONEMD_SECONDS.to_owned()),
            settings::ZONEMD_SECONDS_BUCKETS,
        )?
        .set_buckets_for_metric(
            Matcher::Full(querylog::SYNC_SECONDS.to_owned()),
            querylog::SYNC_SECONDS_BUCKETS,
        )
}

macro_rules! descriptions {
    ($describe:ident, $($name:path => $help:literal),+ $(,)?) => {
        $(metrics::$describe!($name, $help);)+
    };
}

pub(crate) fn register() {
    descriptions!(describe_counter,
        pipeline::QUERIES => "Parsed DNS queries, by transport and opcode.",
        pipeline::RESPONSES => "DNS answers written, by transport and response code.",
        pipeline::MALFORMED => "Unreadable DNS packets, by transport. Unreadable updates receive a header-only answer. Other unreadable packets receive no answer.",
        pipeline::TRUNCATED => "DNS answers that exceed the UDP size limit and carry the TC bit.",
        pipeline::REFUSED => "DNS queries that the server refuses to serve, by reason.",
        pipeline::ZONE_PROOF_FAILED => "Answers of a signed zone that went out as SERVFAIL because the zone could not prove them, by reason.",
        pipeline::TRANSFERS => "Zone transfers, by transport, kind and outcome.",
        pipeline::TRANSFER_BYTES => "Bytes queued in messages of zone transfers.",
        pipeline::IXFR_ANSWERS => "IXFR answers, by transport, by the form that the server chose, and by why the whole zone goes. A count does not prove that the transfer ended.",
        config::DIFFERENCES_EMPTIED => "Times that the changes kept for IXFR of a zone started again with none, by reason.",
        pipeline::NOTIFY_ROUNDS => "Completed rounds that notify a secondary, by outcome.",
        pipeline::NOTIFY_MESSAGES => "NOTIFY datagrams sent, including retransmissions.",
        pipeline::NOTIFY_RECEIVED => "NOTIFY requests that this server got for a secondary zone, by result.",
        pipeline::TSIG_REQUESTS => "Requests with a TSIG record, by outcome: valid, the check or the replay book that refused it, dropped, or forwarded.",
        pipeline::SECONDARY_TRIES => "Tries of the refresh task of the secondary zones that ended, by outcome: loaded, current, or failed.",
        pipeline::SECONDARY_TRANSFERS => "Transfers into a secondary zone, by kind (ixfr or axfr), transport (tcp, tls or quic) and outcome: ok, refused, timeout, stream, tls, build, witness, or local.",
        pipeline::CATALOG_SYNCS => "Plans of the secondary catalog zones that ended in an outcome, by outcome: applied, unchanged, held, paced, failed, or unknown. A plan that waits counts again at each round.",
        resolver::SECONDARY_TRANSFER_OCTETS => "Octets of the messages of the transfers into secondary zones, including the messages of refused streams.",
        pipeline::LOG_DROPPED => "Log lines that a sink of the log lost, standard output or the ring of recent lines, by reason.",
        pipeline::RATE_LIMITED => "Queries that a rate limit refuses, by limit and scope.",
        pipeline::CAPACITY_REFUSED => "Queries answered SERVFAIL because the server reached its resolution limit.",
        pipeline::FORWARD_FAILURES => "Client questions that the forwarders fail to answer, by reason.",
        pipeline::FORWARD_RACES => "Forwarded questions that asked two upstreams at once, by how the race ended.",
        pipeline::RECURSION_FAILURES => "Client questions that recursive resolution fails to answer, by reason.",
        pipeline::EXTENDED_ERRORS => "Extended DNS Errors sent, by numeric code.",
        pipeline::ECS_RECEIVED => "Queries that carry a readable EDNS Client Subnet option.",
        pipeline::ECS_IGNORED => "EDNS Client Subnet options that the server reads but does not use.",
        pipeline::DESIGNATION_ANSWERS => "Answers at _dns.resolver.arpa that name this server's encrypted endpoints, by transport.",
        pipeline::LISTENER_ERRORS => "Listener reads and accepts that fail, by transport.",
        pipeline::UDP_DATAGRAMS => "Datagrams that a UDP worker reads from its socket, by listener address and worker.",
        pipeline::UDP_DROPPED => "Datagrams that a UDP worker reads and drops, by listener address, worker, and reason.",
        pipeline::UDP_KERNEL_DROPS => "Datagrams that the Linux kernel drops before a UDP worker reads them, by listener address and worker.",
        pipeline::TCP_REFUSED => "TCP connections refused because the server reached its connection limit.",
        pipeline::TCP_TIMEOUTS => "Connections that a timeout ends, by transport and timeout kind.",
        pipeline::TLS_HANDSHAKE_FAILURES => "DNS over TLS handshakes that fail, by reason.",
        pipeline::TLS_SESSIONS_EVICTED => "Stored TLS sessions evicted before expiry, by transport and reason. Restarts and certificate changes do not count.",
        pipeline::HTTPS_RESPONSES => "Responses from DNS over HTTPS listeners, by HTTP status and version.",
        pipeline::QUIC_REFUSED => "QUIC connection attempts refused, by reason: budget, client, or untracked.",
        pipeline::QUIC_RETRIES => "QUIC connection attempts answered with Retry to prove the client's address.",
        server::QUIC_TICKET_KEY_FAILURES => "Failures to create ticket keys shared by DNS over QUIC and DNS over HTTP/3.",
        pipeline::QUIC_HANDSHAKE_FAILURES => "QUIC handshakes that fail, by reason.",
        pipeline::QUIC_PROTOCOL_ERRORS => "DNS over QUIC protocol violations, by reason. A violation closes its connection or resets its stream.",
        pipeline::PADDED => "Encrypted DNS answers sent with padding, by transport.",
        pipeline::PROXY_HEADERS => "PROXY protocol headers read, by version: 1, 2, or local.",
        pipeline::PROXY_HEADER_FAILURES => "PROXY protocol headers refused, by reason.",
        pipeline::FORGED_PEERS => "Peers dropped because their source uses the IPv4-mapped IPv6 form, by transport.",
        resolver::UPSTREAM_QUERIES => "Questions asked of an upstream, one per attempt, by protocol. Fallback exchanges within one attempt do not count separately.",
        resolver::UPSTREAM_ANSWERS => "Answers accepted from an upstream, by protocol.",
        resolver::DNS_CLIENT_ATTEMPTS => "Attempts of the DNS client of the API, one per exchange, by transport and outcome. A target refused before any attempt does not count.",
        resolver::UPSTREAM_FAILURES => "Upstream attempts that fail, by protocol and reason.",
        resolver::UPSTREAM_REJECTIONS => "Replies that report an upstream failure and cause another upstream to be asked, by response code.",
        resolver::UPSTREAM_RETRIES => "Retries after the first upstream attempt fails.",
        resolver::UPSTREAM_MISMATCHES => "Upstream replies discarded because they do not match the sent query.",
        resolver::TCP_FALLBACKS => "Answers truncated over UDP that the resolver asks for again over TCP.",
        resolver::EDNS_FALLBACKS => "Questions asked again without EDNS after an upstream refuses it, by protocol.",
        resolver::EDNS_MARKS => "Servers marked as refusing EDNS after they answer without it, by protocol.",
        resolver::PAYLOAD_FALLBACKS => "Starts of the fallback to 1232 bytes after a UDP query that offered more got no reply, once per question.",
        resolver::PAYLOAD_MARKS => "Servers remembered for one minute as losing UDP answers of more than 1232 bytes, once per new memory.",
        resolver::UPSTREAM_CHOSEN => "Questions sent to each configured upstream, by upstream address and protocol.",
        resolver::UPSTREAM_RESTS => "Upstream rests started or extended after a silent probe, by route, upstream address, and protocol.",
        resolver::UPSTREAM_SUSPECTS => "Upstreams that answer nothing three times in a row, by route, upstream address, and protocol.",
        resolver::UPSTREAM_HANDSHAKES => "Completed TLS handshakes with encrypted upstreams, by protocol and whether the session resumed.",
        resolver::ADDRESS_BOUND => "Queries withheld by the per-address limit for one question over one transport, by exchange step.",
        resolver::COALESCED => "Queries that join the same question already in flight.",
        resolver::COALESCED_SENT => "Shared answers read by clients, including the client that started the question. Internal lookups, prefetches, and cache hits do not count.",
        resolver::ABANDONED => "Shared answers that no waiting client reads before all clients give up.",
        resolver::INFLIGHT_REFUSED => "Questions refused because the table of questions in flight is full.",
        resolver::PRIMINGS => "Attempts to refresh the root server list, one per round rather than per query.",
        resolver::PRIMING_FAILURES => "Root refresh rounds in which no hint returns an acceptable answer.",
        resolver::MINIMISED => "Queries sent with a shortened name.",
        resolver::MINIMISATION_FALLBACKS => "Failed shortened queries retried once with the full name in relaxed mode.",
        resolver::HEDGED => "Queries also sent to a second name server because the first server is slow.",
        resolver::BELOW_ROOT_QUERIES => "Queries that the walk sent for a zone below the root, as the query log counts them, by purpose: answer, lookup, or chain.",
        resolver::LAME_ANSWERS => "Replies from a name server that does not hold the zone it was asked about.",
        resolver::UNWALKABLE_ANSWERS => "Authoritative replies whose alias chain cannot be followed, by fault.",
        resolver::ALL_LAME => "Times every server of a zone reports that it does not hold that zone.",
        resolver::THROTTLED => "Name server addresses put to rest after three silent exchanges in a row.",
        resolver::CASE_MISMATCHES => "Replies whose question uses a different letter case from the sent question.",
        resolver::UNRANDOMISED_RETRIES => "Queries retried in the caller's letter case after a server changes it.",
        resolver::ECS_SENT => "Queries sent with an EDNS Client Subnet option.",
        resolver::ECS_MISMATCHES => "Replies dropped because their EDNS Client Subnet option does not match the sent option.",
        resolver::ECS_UNSUPPORTED => "Name server addresses marked as not supporting EDNS Client Subnet for a day.",
        cache::HITS => "Lookups answered from the cache.",
        cache::MISSES => "Lookups that find no usable cached entry, including expired entries.",
        cache::NEGATIVE_HITS => "Lookups answered by a negative cache entry, by kind: nxdomain, nodata, or failed. These also count as cache hits.",
        cache::FAILURES => "Resolution failures written to the cache.",
        cache::EVICTIONS => "Cached names dropped to stay within the memory limit.",
        cache::REFUSED => "Answers served but not stored in the cache, by reason.",
        cache::STALE_SERVED => "Answers served past their lifetime, by reason. These do not count as cache hits.",
        cache::REFRESHES => "Cache entry refreshes, by trigger and outcome. Ordinary cache misses do not count.",
        cache::PREFETCH_SKIPPED => "Prefetches that do not start, by trigger and reason.",
        cache::PREFETCH_LATE => "Cache misses that an eligible prefetch can prevent, counted while prefetch is on.",
        cache::SYNTHESIZED => "Answers made from cached proofs of denial, by kind: nxdomain, nodata, or wildcard. These do not count as cache hits.",
        cache::FLUSHES => "Cache flushes, by reach: name, below, or all.",
        cache::FLUSHED => "Items removed by cache flushes, by store.",
        cache::SNAPSHOT_WRITES => "Cache snapshot writes, by outcome: written or failed.",
        cache::SNAPSHOT_REFUSED => "Cache snapshots refused at load, by reason.",
        cache::RESTORED => "Results of restoring entries from a cache snapshot, by result.",
        blocklist::BLOCKED => "Answers blocked, by client group and rule source. The group is hidden while store_clients is off.",
        blocklist::PASSES => "Passes over a blocklist source, by source and outcome.",
        pipeline::DNSSEC_VALIDATIONS => "Answers judged by DNSSEC validation, by state.",
        pipeline::DNSSEC_BOGUS => "Answers that fail DNSSEC validation, by fault.",
        pipeline::DNSSEC_CHAIN_QUESTIONS => "Questions sent to build the DNSSEC chain of trust, by record type and route.",
        resolver::DNSSEC_PROOFS => "Denial proofs judged for signed zones, by record type and outcome.",
        resolver::DNSSEC_CRYPTO_CALLS => "Calls to verify DNSSEC signatures, by algorithm and result. Signatures skipped before verification do not count.",
        resolver::DNSSEC_CRYPTO_LIMITS => "DNSSEC work limits reached, by limit.",
        resolver::DNSSEC_NSEC3_CALLS => "SHA-1 calls used for NSEC3 proofs, including each iteration. Hashes reused within the same budget do not count again.",
        pipeline::CLOCK_GRACED => "Answers to grace names sent without validation because the clock is not trusted.",
        pipeline::CLOCK_REFUSED => "SERVFAIL answers caused by the clock gate.",
        pipeline::NTA_PROBES => "Probes of negative trust anchors, by outcome.",
        pipeline::NTA_ANSWERS => "Answers covered by a negative trust anchor, including answers whose error code does not reach the client.",
        pipeline::TRUST_ANCHOR_REFRESHES => "Root trust key refreshes, by outcome. These count refresh rounds rather than queries.",
        pipeline::UPDATES => "Dynamic updates handled, by result: applied, unchanged, refused, failed, or forwarded to a primary. Rate-limited updates do not count.",
        pipeline::UPDATE_FORWARDS => "Signed updates that a secondary forwarded or tried to, by outcome: answered, unknown, unsent, full, duplicate, or looped.",
        pipeline::ANAME_REFRESHES => "Lookups that refresh an ANAME owner's addresses, by result.",
        pipeline::RECORD_CHANGES_PRUNED => "Rows deleted by committed record-change or audit prune batches, by kind: window or audit.",
        pipeline::RECORD_CHANGES_PRUNE_FAILURES => "Record-change prune batches that fail, by kind: window or audit.",
        pipeline::LEDGER_ROWS_PRUNED => "Finished commands deleted by a committed ledger prune batch.",
        pipeline::LEDGER_ROWS_STAMPED => "Finished ledger commands stamped by a committed batch to start their retention window.",
        pipeline::LEDGER_ROWS_CAPPED => "Earlier-process ledger timestamps brought back to the current process's frame time by a committed batch.",
        pipeline::LEDGER_PRUNE_FAILURES => "Ledger prune batches that fail before they commit.",
        pipeline::ACME_ORDERS => "Completed ACME certificate orders, by result: issued, failed, or rate_limited.",
        querylog::ROWS => "Rows written to the query log. The store of segments counts the rows of a frame once a sync covers it.",
        querylog::DROPPED => "Query log rows lost before queuing or during writing, by reason: queue_full, write_failed, log_off, or store_full.",
        querylog::DAMAGED_FRAMES => "Frames of the query log that an index names and that do not read: each once in a run, and again at each sighting once the run keeps 16,384 pieces of evidence.",
        querylog::FRAMES => "Frames that the writer of the query log appended to its segments and a sync covered, by kind: head, rows, counts, gap, run, or hourly_lists. The head of a new segment counts at the next sync of the writer, so a scrape can show the new segment before its head counts. The frames that a start writes, and the gaps that the writer writes after a panic, are not counted.",
        config::SERIAL_MOVES => "Moves of a zone serial past the last serial that its apex served, by reason: behind, same-serial-other-records, undefined, or digest-version.",
        witness::WITNESS_FAILURES => "Writes of the serial witness that fail, including refused writes and writes that fail after their commit.",
        api::TLS_HANDSHAKE_FAILURES => "Management TLS handshakes that fail, by door (api or console) and reason.",
        api::ATTEMPTS_REFUSED => "HTTP 429 responses after failed authentication attempts, by door (api or console) and class: login or credential.",
        api::ACCOUNTS_GUESSED => "Times the failed logins at one account, over every address, reached the threshold in a sliding hour. Each crossing counts once, so this is not a number of accounts.",
        api::BODIES_WAITING => "HTTP 503 busy responses because request bodies in flight fill their budget, by door: api or console.",
        api::AUTH_READS_LATE => "HTTP 503 accounts-busy responses because a read of the accounts outlasted the budget of its request, by stage: place, thread, or read.",
        api::FORGED_PEERS => "Management connections dropped for an IPv4-mapped IPv6 peer address, by door: api or console.",
        api::QUIC_RETRIES => "QUIC attempts on the UDP doors of the console that got a Retry first, at the handshake threshold or the cap of a client.",
        api::QUIC_REFUSED => "QUIC attempts and requests that the UDP doors of the console refused, by reason: budget, client, requests, or untracked.",
        config::SIGNING_RENEWALS => "Tries to renew the signatures of a zone, by result: new, same, clock, no-key, key-unreadable, key-changed, no-room, disk, not-settled, busy, file-lost, or other.",
        config::RECORDS_EXPIRED => "Records that expiry sweeps removed, by zone identifier, since the process started.",
        settings::ZONEMD_VERIFICATIONS => "ZONEMD verifications of a copy of a secondary zone, by outcome: verified, absent, unsupported, or refused.",
        settings::ZONEMD_REFUSALS => "Copies of a secondary zone that their ZONEMD verification refused, by reason.",
        resolver::LOCAL_ROOT_ANSWERS => "Replies that the walk took from the local copy of the root in place of a root server.",
        resolver::LOCAL_ROOT_FALLBACKS => "Questions of the root zone that went to the root servers while the local root is on and not idle, by reason: unloaded, expired, withdrawn, no-anchor, clock, or useless.",
        resolver::LOCAL_ROOT_WITHDRAWALS => "Copies of the root that the walk withdrew, because a set that the root signs failed from the copy.",
        resolver::TSIG_REPLIES => "Replies to a request that the server signed with a TSIG key, by outcome: valid, unsigned, badsig, badtime, or error from the peer.",
    );
    descriptions!(describe_gauge,
        server::UDP_SOCKET_BUFFER => "The receive or send buffer of the UDP sockets of a DNS listener in bytes, as the kernel gave it, by address and direction.",
        pipeline::TRANSFERS_IN_FLIGHT => "Zone transfers that stream now.",
        pipeline::ZONE_DIFFERENCES => "Changes of the zones that the server keeps in memory to answer IXFR.",
        pipeline::ZONE_DIFFERENCES_BYTES => "Memory of the changes kept to answer IXFR, in bytes, under a limit of 64 MiB.",
        pipeline::NOTIFY_WAITING => "Rounds that notify a secondary and wait or run now.",
        pipeline::TSIG_KEYS => "TSIG keys that the key set of the server holds.",
        pipeline::SECONDARY_ZONES => "Secondary zones of the revision in force, by state: unloaded, fresh, due, retrying, expired, pending, or off.",
        pipeline::CATALOG_MEMBERS => "Member zones of every secondary catalog zone of the revision that the refresh task follows.",
        pipeline::CATALOG_REFUSED => "Members that the last plan of each secondary catalog zone refused, summed by reason.",
        pipeline::CATALOG_ZONES => "Secondary catalog zones that the refresh task follows, by the state of their last plan, or pending before the first.",
        pipeline::RESOLUTIONS_IN_FLIGHT => "Resolutions that run now across all clients.",
        pipeline::TCP_CONNECTIONS => "TCP connections open now, by transport: tcp or tls.",
        server::TLS_SESSIONS_STORED => "TLS sessions held by the serving certificate's store at its last change, by transport and part: new or resumed.",
        pipeline::TLS_CERTIFICATE_EXPIRY => "Expiry of the DNS over TLS leaf certificate, as Unix time in seconds.",
        pipeline::QUIC_CONNECTIONS => "Admitted QUIC connections served now, by protocol: doq or h3.",
        server::QUIC_CONNECTIONS_HELD => "QUIC connections of DoQ and DoH3 that hold a place of their budget of 1000: open, in their handshake, closed and not yet dropped by quinn, or held by a task of the server.",
        resolver::UPSTREAM_CONNECTIONS_OPEN => "Connections to encrypted upstreams open now, by protocol.",
        resolver::INFLIGHT => "Distinct questions in flight now.",
        resolver::LOCAL_ROOT_IN_USE => "1 while the walk reads the local copy of the root, and 0 otherwise.",
        resolver::LOCAL_ROOT_SERIAL => "Serial of the copy of the root in force, and 0 where no copy is in force.",
        crate::process_memory::RESIDENT_BYTES => "Resident memory of the process, in bytes, on Linux. It includes what the allocator keeps after a free, which no accounted size shows.",
        cache::ENTRIES => "Names held in the cache now.",
        cache::BYTES => "Bytes accounted for by cache entries and shard tables, excluding allocator overhead.",
        cache::SPAN_BYTES => "Bytes accounted for by cached proofs of denial, excluding allocator overhead and dns_cache_accounted_bytes.",
        cache::SNAPSHOT_BYTES => "Size of the last written cache snapshot, in bytes.",
        cache::SNAPSHOT_LAST_WRITE => "Last successful cache snapshot write, as Unix time in seconds.",
        blocklist::RULES => "Rules of its action in the compiled set that each source serves now, by source and action. The other action reads 0.",
        blocklist::BYTES => "Bytes held by each source's compiled set, by source.",
        blocklist::CHECK_AGE => "Time since the last successful source check, in seconds, by source. This is not the age of the source content.",
        pipeline::BLOCKING_DISABLED => "Blocking switch in memory: 1 while the switch is off, and 0 while it is on.",
        pipeline::BLOCKING_SETTING_DISABLED => "Blocking setting enabled of blocking.toml: 1 while it is false, and 0 while it is true.",
        pipeline::CLOCK_STATE => "Clock verdict, by state: 1 for the current verdict and 0 for the others.",
        pipeline::NTA_ACTIVE => "Negative trust anchors active now.",
        pipeline::TRUST_ANCHOR_KEYS => "Root trust keys held by the tracker, by state.",
        pipeline::ANAME_SETS => "ANAME owners, by address-set state: fresh, stale, or missing.",
        pipeline::JOURNAL_TRANSACTIONS => "Journal transactions beyond each zone's base, by zone identifier. A removed zone remains at zero until the process ends.",
        pipeline::LEDGER_PRUNE_START_HOLD => "Ledger prune start hold at the last batch: 1 during the hold, and 0 after it. Failed batches also update this value.",
        pipeline::ACME_NEXT_ATTEMPT => "Next planned ACME order or renewal information request, as Unix time in seconds.",
        querylog::BYTES => "Disk space used by the query log, in bytes. The store of segments gives the charge of its files under log/, set-aside/ included, and of the files that a prune deleted while a read holds them.",
        querylog::SEGMENTS => "Segment files of the query log that its account counts.",
        auth::LOG_CUT_PENDING => "1 while the write-ahead log of the state file holds frames that the last cut of the server could not take, and 0 after a cut.",
        pipeline::RUNNING_REVISION => "Revision of the configuration that the server serves now.",
        zone_store::telemetry::ZONE_CLOCK_HELD => "1 while the zone clock is held, and 0 otherwise. No record expires while it holds.",
        config::EXPIRY_BLOCKED => "1 for the reason that holds a record of a zone past its expiry time, by zone identifier and reason, and 0 for a reason that held it before.",
        config::WITNESS_STOPS => "Zones that the serial witness stops now, by reason: witness-bound, witness-fenced, witness-history-lost, freeze-uncertain, or witness.",
        config::SIGNING_ZONES => "Zones with a signing policy, by state: fresh, failing, ended, future, or unserved. Not valid while dns_zone_signing_task_running is 0.",
        config::SIGNING_FIRST_END => "When the first signature of the zones that this server signs ends, as Unix time in seconds. No value before the first signed version, and 0 where none is left.",
        config::SIGNING_TASK_RUNNING => "1 while the task that renews the signatures of the zones runs, and 0 after its end.",
        witness::WITNESS_ROWS => "Rows of the serial witness, including rows past the bound, at its last read or write.",
        api::CONNECTIONS_OPEN => "Management connections open now, including handshakes, by door: api or console.",
        api::QUIC_HANDSHAKES => "QUIC handshakes in progress on the UDP doors of the console.",
        api::QUIC_HELD => "QUIC connections that hold a place of the 256 of the UDP doors of the console: open, in their handshake, or closed and not yet dropped.",
    );
    descriptions!(describe_histogram,
        pipeline::QUERY_DURATION => "Time from a DNS query arriving to its answer being written, in seconds, by transport.",
        resolver::UPSTREAM_DURATION => "Time an upstream takes to answer, in seconds, by upstream address and protocol. The quantile label identifies each summary quantile.",
        witness::WITNESS_SYNC => "Time of each write of the serial witness that reaches its commit, including its sync, in seconds.",
        settings::ZONEMD_SECONDS => "Time of each ZONEMD verification that hashed a copy of a zone, in seconds.",
        querylog::SYNC_SECONDS => "Time of each sync of the frames that the writer of the query log appended to its open segment, its repair included, in seconds. The sync of a new head and the syncs of a seal are not timed.",
    );
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use metrics::{counter, gauge, histogram, with_local_recorder};
    use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};

    use super::{Endpoint, register, serve, with_buckets};

    /// What `take` gives once it takes the port that a socket had, or its last error after 10 s. A
    /// socket of another test can hold the port for a moment: its local port is any free one, and a
    /// child process holds a copy of each socket of this process until it starts its program.
    fn once_free<T, E>(mut take: impl FnMut() -> Result<T, E>) -> Result<T, E> {
        let limit = std::time::Duration::from_secs(10);
        let start = std::time::Instant::now();
        loop {
            match take() {
                Err(_) if start.elapsed() < limit => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                last => return last,
            }
        }
    }

    /// Tries at a port that another program holds fail and leave no task on the runtime of the caller,
    /// and a try at the port once it is free serves the metrics. Break: the build on the runtime of
    /// the caller. Break: a stop that keeps the socket.
    #[tokio::test]
    async fn a_failed_bind_of_the_metrics_leaves_nothing_behind() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let tasks = || {
            let runtime = tokio::runtime::Handle::current();
            runtime.metrics().num_alive_tasks()
        };
        let holder = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = holder.local_addr().unwrap();
        let before = tasks();
        for _ in 0..3 {
            assert!(serve(address).is_err(), "the port is held");
        }
        assert_eq!(tasks(), before, "a failed try left a task");
        drop(holder);
        let (recorder, worker) = once_free(|| serve(address)).unwrap();
        assert_eq!(tasks(), before, "the endpoint runs on its own runtime");
        with_local_recorder(&recorder, || gauge!("dns_cache_entries").set(7.0));
        let scrape = async {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let request = b"GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n";
            stream.write_all(request).await.unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).await.unwrap();
            answer
        };
        let limit = std::time::Duration::from_secs(30);
        let answer = tokio::time::timeout(limit, scrape).await;
        let answer = answer.expect("the endpoint answers");
        assert!(answer.contains("dns_cache_entries 7\n"), "{answer}");
        drop(worker);
        once_free(|| std::net::TcpListener::bind(address)).expect("the stop frees the port");
    }

    /// Where the process has a recorder already, the endpoint is not installed and its port is free
    /// again. A child process runs it, because a recorder of a process stays. Break: a thread that
    /// goes on after the failure.
    #[test]
    fn a_refused_recorder_frees_the_port() {
        let name = "metric_descriptions::tests::a_child_with_a_recorder_installs_no_endpoint";
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--ignored", "--test-threads=1"])
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        let passed = output.status.success() && said.contains("1 passed");
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(passed, "{said}{errors}");
    }

    #[test]
    #[ignore = "a child process of a_refused_recorder_frees_the_port"]
    fn a_child_with_a_recorder_installs_no_endpoint() {
        metrics::set_global_recorder(PrometheusBuilder::new().build_recorder()).unwrap();
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = free.local_addr().unwrap();
        drop(free);
        assert!(Endpoint::install(address).is_err());
        once_free(|| std::net::TcpListener::bind(address)).expect("the port is free");
    }

    #[test]
    fn exported_metrics_carry_descriptions_without_changing_their_values() {
        let recorder = PrometheusBuilder::new()
            .set_buckets_for_metric(
                Matcher::Full("dns_query_duration_seconds".to_owned()),
                &[0.001, 0.1],
            )
            .unwrap()
            .build_recorder();
        let handle = recorder.handle();
        with_local_recorder(&recorder, || {
            counter!("dns_queries_total", "transport" => "udp", "opcode" => "QUERY").increment(3);
            register();
            gauge!("dns_cache_entries").set(7.0);
            histogram!("dns_query_duration_seconds", "transport" => "udp").record(0.002);
            histogram!("dns_upstream_duration_seconds", "upstream" => "127.0.0.1:53", "protocol" => "udp")
                .record(0.003);
        });
        let text = handle.render();
        for name in [
            "dns_queries_total",
            "dns_cache_entries",
            "dns_query_duration_seconds",
            "dns_upstream_duration_seconds",
        ] {
            assert!(text.contains(&format!("# HELP {name} ")), "{text}");
        }
        assert!(
            text.contains(
                "# HELP dns_queries_total Parsed DNS queries, by transport and opcode.\n"
            )
        );
        assert!(text.contains("# TYPE dns_queries_total counter\n"));
        assert!(text.contains("# TYPE dns_cache_entries gauge\n"));
        assert!(text.contains("# TYPE dns_query_duration_seconds histogram\n"));
        assert!(text.contains("# TYPE dns_upstream_duration_seconds summary\n"));
        assert!(text.contains("dns_queries_total{transport=\"udp\",opcode=\"QUERY\"} 3\n"));
        assert!(text.contains("dns_cache_entries 7\n"));
        assert!(text.contains("dns_query_duration_seconds_count{transport=\"udp\"} 1\n"));
        assert!(text.contains(
            "dns_upstream_duration_seconds_count{upstream=\"127.0.0.1:53\",protocol=\"udp\"} 1\n"
        ));
    }

    /// The exporter of the binary shows the histograms of the queries, of the witness, of ZONEMD
    /// and of the syncs of the query log with their bucket edges, and the time of the upstreams,
    /// which has none, as a summary. Break: drop the edges of the witness, of ZONEMD or of the
    /// syncs, and its time comes as a summary.
    #[test]
    fn the_histograms_carry_their_buckets() {
        let recorder = with_buckets(PrometheusBuilder::new())
            .unwrap()
            .build_recorder();
        let handle = recorder.handle();
        with_local_recorder(&recorder, || {
            histogram!("dns_zone_witness_sync_seconds").record(0.002);
            histogram!("dns_zonemd_verification_seconds").record(0.2);
            histogram!("dns_querylog_sync_seconds").record(0.004);
            histogram!("dns_query_duration_seconds", "transport" => "udp").record(0.002);
            histogram!("dns_upstream_duration_seconds").record(0.002);
        });
        let text = handle.render();
        assert!(
            text.contains("# TYPE dns_zone_witness_sync_seconds histogram\n"),
            "{text}"
        );
        assert!(
            text.contains("dns_zone_witness_sync_seconds_bucket{le=\"0.0025\"} 1\n"),
            "{text}"
        );
        assert!(
            text.contains("dns_zone_witness_sync_seconds_bucket{le=\"0.001\"} 0\n"),
            "{text}"
        );
        assert!(
            text.contains("dns_zonemd_verification_seconds_bucket{le=\"0.25\"} 1\n"),
            "{text}"
        );
        assert!(
            text.contains("dns_zonemd_verification_seconds_bucket{le=\"0.1\"} 0\n"),
            "{text}"
        );
        assert!(
            text.contains("dns_querylog_sync_seconds_bucket{le=\"0.005\"} 1\n"),
            "{text}"
        );
        assert!(
            text.contains("dns_querylog_sync_seconds_bucket{le=\"0.001\"} 0\n"),
            "{text}"
        );
        assert!(
            text.contains("# TYPE dns_query_duration_seconds histogram\n"),
            "{text}"
        );
        assert!(
            text.contains("# TYPE dns_upstream_duration_seconds summary\n"),
            "{text}"
        );
    }

    #[test]
    fn descriptions_do_not_create_unused_metric_series() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        with_local_recorder(&recorder, register);
        assert!(handle.render().is_empty());
    }

    #[test]
    fn every_declared_metric_exports_a_description() {
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates");
        let mut names = BTreeSet::new();
        // The telemetry module of each crate, and the stores of the accounts and of the serial
        // witness, whose names live beside them.
        let files = std::fs::read_dir(&crates)
            .unwrap()
            .map(|entry| entry.unwrap().path().join("src/telemetry.rs"))
            .chain([
                crates.join("state/src/auth.rs"),
                crates.join("state/src/witness.rs"),
            ]);
        for path in files {
            let Ok(source) = std::fs::read_to_string(path) else {
                continue;
            };
            for line in source.lines() {
                let Some(rest) = line.trim().strip_prefix("pub const ") else {
                    continue;
                };
                let Some((_, value)) = rest.split_once(": &str = \"") else {
                    continue;
                };
                if let Some(name) = value.strip_suffix("\";")
                    && name.starts_with("dns_")
                {
                    names.insert(name.to_owned());
                }
            }
        }
        // Hand-written sentinels, one per file that the scan reads beyond the telemetry modules,
        // so a scan that misses a file fails rather than checks less.
        for sentinel in [
            "dns_queries_total",
            "dns_querylog_rows_total",
            "dns_auth_log_cut_pending",
            "dns_zone_witness_failures_total",
            "dns_zone_witness_sync_seconds",
            "dns_zone_witness_rows",
        ] {
            assert!(names.contains(sentinel), "the scan found no {sentinel}");
        }
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        with_local_recorder(&recorder, || {
            register();
            for name in &names {
                if name.ends_with("_total") {
                    counter!(name.clone()).increment(1);
                } else if matches!(
                    name.as_str(),
                    "dns_query_duration_seconds"
                        | "dns_upstream_duration_seconds"
                        | "dns_zone_witness_sync_seconds"
                        | "dns_querylog_sync_seconds"
                ) {
                    histogram!(name.clone()).record(0.001);
                } else {
                    gauge!(name.clone()).set(1.0);
                }
            }
        });
        let text = handle.render();
        let described: BTreeSet<_> = text
            .lines()
            .filter_map(|line| line.strip_prefix("# HELP "))
            .map(|line| {
                let (name, help) = line.split_once(' ').unwrap();
                assert!(!help.trim().is_empty(), "{line}");
                name.to_owned()
            })
            .collect();
        assert_eq!(described, names, "{text}");
    }
}
