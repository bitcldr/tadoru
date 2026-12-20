//! The TSIG step of every request (RFC 8945 section 5.2), its refusals, and the signature of the
//! answer to a request that passed (section 5.3).
//!
//! Every request meets one step after the rate limit and before the route of a NOTIFY, the branch
//! of an update and the parse, so no path of a request can skip it. The step reads the header,
//! walks the records, and checks a TSIG record where the request carries one
//! ([`tadoru_core::tsig::judge`]). Its verdict:
//!
//! - QR set: no answer on any transport, and one count of a malformed packet.
//! - No record: the request goes on as it came.
//! - A record that passed every check: the request goes on without it, and the context carries
//!   the signer of its answer.
//! - A record that failed a check: the refusal is the whole answer, and nothing else runs. A
//!   NOTIFY is the one exception: its path decides by its own rules of each transport, with the
//!   refusal in hand.
//!
//! The rules of a refusal, over UDP and in this order: an unsigned refusal (BADKEY, BADSIG) that
//! came out longer than its request is dropped, since its key name can grow from a pointer of two
//! octets. A refusal to a client outside the recursion list meets the table of strangers, and past
//! its bar it is dropped. A signed refusal goes only to a request that passed the MAC check. Over a
//! stream, every refusal goes out. A refusal is never padded: its OPT record holds no option.
//!
//! Every answer to a request that passed is signed at one place, the exit of the entry point,
//! whatever path wrote it: a zone, the cache, the resolver, a refusal of a rule, the slip of a
//! stranger, an update and a NOTIFY. Each writer keeps the room of the record in its budget
//! ([`QueryContext::room`]), so the record always fits. A transfer of a signed request leaves the
//! same exit with a [`Seal`], which the writer of its connection calls on each message in the
//! order of its writes (RFC 8945 section 5.3.1).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use dns_proto::{Header, Message, Name, Opcode, ProtoError, RecordType};
use metrics::{counter, gauge};
use tadoru_core::TsigKeys;
use tadoru_core::tsig::{Judged, Replays, Signed, StreamSigner, TsigRefusal, judge};

use crate::policy::Policy;
use crate::{DnsService, QueryContext, Response, Streamed, notify, stranger, telemetry, update};

/// The target of the log lines of the step.
const TARGET: &str = "pipeline";

/// How long the warn line of the refusals of one key waits after the line before it.
const LINE_EVERY: Duration = Duration::from_secs(60);

/// What the TSIG step reads: the key set that the secret task publishes, and the replay book. A
/// service with none of its own holds an empty set and an empty book, so every signed request
/// meets BADKEY. Shared by every clone, as the stores of the service are.
#[derive(Clone, Default)]
pub(crate) struct TsigState {
    keys: Arc<ArcSwap<TsigKeys>>,
    replays: Arc<Replays>,
    pub(crate) lines: Arc<RefusalLines>,
}

impl std::fmt::Debug for TsigState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TsigState")
            .field("keys", &self.keys.load().len())
            .field("replays", &self.replays.len())
            .finish_non_exhaustive()
    }
}

/// What the step found, for the rest of the request.
pub(crate) enum Verdict {
    /// No TSIG record: the request goes on as it came.
    Unsigned,
    /// Every check passed. The request goes on as [`Signed::request`], and the context carries the
    /// same signer. `keys` is the key set that the step read, which the forward of an update reads
    /// too, so a set published after the step does not reach a request in flight.
    Signed {
        signed: Arc<Signed>,
        keys: Arc<TsigKeys>,
        /// What the gates of a forward made of a held update: a forward, with its place in the
        /// book of admissions until the path of an update admits it or lets it go, or no forward.
        /// Boxed, so the future of the query stays small.
        decided: Option<Box<update::forward::Decided>>,
    },
    /// A NOTIFY that a check refused, for the rules of the NOTIFY path. Boxed, so a request that
    /// carries none keeps the future of the query small.
    Refused(Box<TsigRefusal>),
    /// An update signed by a key that this server does not hold, for the path of an update, which
    /// forwards it or answers `refusal`, the BADKEY of today.
    Foreign(Box<Foreign>),
}

/// An update of a key that the set does not hold: the name that it claims, the BADKEY that answers
/// it where it does not forward, and the key set that the step read.
pub(crate) struct Foreign {
    pub(crate) claimed: Name<'static>,
    pub(crate) refusal: TsigRefusal,
    pub(crate) keys: Arc<TsigKeys>,
}

impl Verdict {
    /// The octets that the rest of the request reads: the request without its record where it
    /// was signed, and as it came otherwise.
    pub(crate) fn request<'q>(&'q self, query: &'q [u8]) -> &'q [u8] {
        match self {
            Self::Signed { signed, .. } => signed.request(),
            Self::Unsigned | Self::Refused(_) | Self::Foreign(_) => query,
        }
    }
}

impl DnsService {
    /// Check the TSIG records of the requests against `keys`, and keep the MACs of signed
    /// transfers and updates in `replays`. The binary hands the set and the book that the secret
    /// task publishes, so a change of a key reaches the next request.
    #[must_use]
    pub fn with_tsig(mut self, keys: Arc<ArcSwap<TsigKeys>>, replays: Arc<Replays>) -> Self {
        let state = &mut Arc::make_mut(&mut self.inner).tsig;
        state.keys = keys;
        state.replays = replays;
        self
    }

    /// The TSIG step of `query`, which came over the transport of `ctx` and passed the rate limit.
    ///
    /// `Ok` goes on with its verdict. `Err` is the whole answer: a drop of a response, or a
    /// refusal, written into `out`.
    pub(crate) fn tsig_step(
        &self,
        query: &[u8],
        ctx: &mut QueryContext,
        policy: &Policy,
        recursion: bool,
        out: &mut Vec<u8>,
    ) -> Result<Verdict, Response> {
        let state = &self.inner.tsig;
        let keys = state.keys.load_full();
        // The check of a signed update and its place in the book of admissions of the forwards
        // are one step under the lock of that book. So a replay that the book of replays refuses
        // meets the request that passed from the moment the book of replays took it: a resend
        // of its client gets no answer, and a copy from another client a signed SERVFAIL. Only
        // the check of a replay reads that book. The gates of a held update run before the lock,
        // and the counts come after it.
        let forwards = &self.inner.forwards;
        let entry = update::is_update(query)
            .then(|| forwards.entry_of_signed(query, ctx))
            .flatten();
        let gate = entry.as_ref().and_then(|entry| {
            update::forward::gate_of_held(forwards, query, &keys, (ctx, policy), entry.clone())
        });
        #[cfg(test)]
        forwards
            .holds
            .hold(update::forward::hooks::Point::BeforeJudge, query);
        let mut step = entry.as_ref().map(|_| forwards.step());
        let judged = judge(query, &keys, &state.replays, ctx.transport(), unix_now());
        #[cfg(test)]
        forwards
            .holds
            .hold(update::forward::hooks::Point::InStep, query);
        // In the same step: the place of an update that passed and can forward, or what a replay
        // meets. An update that cannot forward takes no place, so a replay of it gets the BADTIME
        // of the book of replays.
        let (decided, met) = match (&judged, step.as_mut(), entry.as_ref()) {
            (Judged::Signed(_), Some(step), _) => (
                gate.map(|gate| Box::new(update::forward::Decided::new(step, gate))),
                None,
            ),
            (Judged::Refused(refusal), Some(step), Some(entry)) if refusal.word() == REPLAYED => {
                (None, Some(step.replay_met(entry)))
            }
            _ => (None, None),
        };
        drop(step);
        let refusal = match judged {
            Judged::Unsigned => return Ok(Verdict::Unsigned),
            Judged::Response => {
                // A response is never answered, whatever its record holds: an answer to one starts
                // a loop between two servers. A NOTIFY keeps its count of the NOTIFY path.
                self.inner.meters.now().count_malformed(ctx.transport());
                if self.inner.notifies.is_some() && opcode_of(query) == Some(Opcode::NOTIFY) {
                    notify::received(notify::RESULT_MALFORMED);
                }
                return Err(Response::Drop);
            }
            Judged::Signed(signed) => {
                count(VALID);
                let signed = Arc::new(signed);
                ctx.set_signed(Arc::clone(&signed));
                return Ok(Verdict::Signed {
                    signed,
                    keys,
                    decided,
                });
            }
            // A copy of a held update meets the replay book, which refuses it with a signed
            // BADTIME. A resend of a client whose first copy is still in its admission or on its
            // way to a primary gets no answer at all, since the first can still apply. A copy from
            // another client of an update in flight gets a signed SERVFAIL, as a copy at the
            // admission does.
            Judged::Refused(refusal) if refusal.word() == REPLAYED => {
                match met.map(update::book::counted) {
                    Some(update::book::Met::Resend) => {
                        count(REPLAYED);
                        return Err(Response::Drop);
                    }
                    Some(update::book::Met::Copy) => refusal.looped(),
                    Some(update::book::Met::Nothing) | None => refusal,
                }
            }
            Judged::Refused(refusal) => refusal,
            // The path of an update forwards it, or answers this BADKEY.
            Judged::Foreign(foreign) if update::is_update(query) => {
                return Ok(Verdict::Foreign(Box::new(Foreign {
                    claimed: foreign.name().clone(),
                    refusal: foreign.into_refusal(),
                    keys,
                })));
            }
            Judged::Foreign(foreign) => foreign.into_refusal(),
        };
        state.lines.note(&refusal, &keys, ctx);
        if self.inner.notifies.is_some() && opcode_of(query) == Some(Opcode::NOTIFY) {
            count(refusal.word());
            return Ok(Verdict::Refused(Box::new(refusal)));
        }
        Err(self.tsig_refused(query, &refusal, ctx, policy, recursion, out))
    }

    /// Write `refusal`, the answer to `query`, by the rules of its transport, with its row and its
    /// counts. Also the path of a NOTIFY whose rules let a refusal out.
    pub(crate) fn tsig_refused(
        &self,
        query: &[u8],
        refusal: &TsigRefusal,
        ctx: &QueryContext,
        policy: &Policy,
        recursion: bool,
        out: &mut Vec<u8>,
    ) -> Response {
        out.clear();
        let notify = opcode_of(query) == Some(Opcode::NOTIFY);
        let counted = |word| {
            if !notify {
                count(word);
            }
        };
        if refusal.write(ctx.max_udp_payload(), out).is_err() {
            // A signed refusal whose record does not fit, which no request of 65,535 octets meets.
            out.clear();
            counted(refusal.word());
            return Response::Drop;
        }
        let datagram = ctx.transport().is_datagram();
        if datagram && !refusal.is_signed() && out.len() > query.len() {
            out.clear();
            counted(DROPPED);
            return Response::Drop;
        }
        counted(refusal.word());
        if datagram && !recursion {
            let charged =
                self.charge_stranger(ctx.client_ip(), &policy.settings.rates, Instant::now());
            if let Err(over) = charged {
                stranger::note_dropped(&over);
                out.clear();
                return Response::Drop;
            }
        }
        if let Some(log) = &self.inner.queries {
            log.record(refusal_row(log, query, out, ctx, policy));
        }
        let meters = self.inner.meters.now();
        meters.count_response(ctx.transport(), refusal.rcode());
        meters.record_duration(ctx.transport(), ctx.received_at().elapsed());
        Response::Answered
    }
}

impl DnsService {
    /// Set the gauge of the keys that the set holds, which the secret task sets at each publish of
    /// the set. The binary calls it once the recorder of the metrics runs, since the start reads
    /// the key file before the recorder exists.
    pub fn note_tsig_keys(&self) {
        let held = self.inner.tsig.keys.load().len();
        gauge!(telemetry::TSIG_KEYS).set(f64::from(u32::try_from(held).unwrap_or(u32::MAX)));
    }
}

/// The one exit of a request that passed the TSIG step: the TSIG record of the answer in `out`,
/// signed now, where `response` sends one. A request with no signer, and a response that sends
/// nothing, go as they are. A record that does not fit, which the room of every budget rules out,
/// drops the answer: an answer to a signed request never goes unsigned.
pub(crate) fn sealed(signed: Option<&Signed>, response: Response, out: &mut Vec<u8>) -> Response {
    let Some(signed) = signed else {
        return response;
    };
    match response {
        Response::Answered | Response::AnsweredThenClose => match signed.sign(out, unix_now()) {
            Ok(()) => response,
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "could not sign an answer");
                out.clear();
                Response::Drop
            }
        },
        Response::Drop | Response::Close => response,
    }
}

/// [`sealed`] for the stream entry. A transfer of a signed request leaves with the seal of its
/// stream, so every message of it is signed, and none of an unsigned one.
pub(crate) fn sealed_stream(
    signed: Option<&Signed>,
    streamed: Streamed,
    out: &mut Vec<u8>,
) -> Streamed {
    match (streamed, signed) {
        (Streamed::Once(response), _) => Streamed::Once(sealed(signed, response, out)),
        (Streamed::Transfer(transfer), Some(signed)) => {
            Streamed::Transfer(transfer.with_seal(Seal::new(signed.stream())))
        }
        (Streamed::Transfer(transfer), None) => Streamed::Transfer(transfer),
    }
}

/// The signer of the messages of one signed zone transfer. Each item of the transfer carries a
/// clone to the writer of its connection, which signs each message right before it writes it and
/// after it skips the items of a transfer that ended early. So the chain of MACs is the messages
/// as the client gets them, and a message that waits in the queue is signed at the time that it
/// goes. Its print holds the key name and the length of the prior MAC, never a MAC.
///
/// The lock never waits: the one writer of a connection signs, between two awaits.
#[derive(Clone, Debug)]
pub struct Seal(Arc<Mutex<StreamSigner>>);

impl Seal {
    fn new(signer: StreamSigner) -> Self {
        Self(Arc::new(Mutex::new(signer)))
    }

    /// Append the TSIG record of the next message of the stream to `message`, signed now by the
    /// wall clock that the TSIG step reads. The first message is signed over the request MAC, and
    /// each later one over the MAC of the one before. Refused, with `message` and the chain as
    /// they were, where the record does not fit, which the room of each message rules out.
    pub fn sign(&self, message: &mut Vec<u8>) -> Result<(), ProtoError> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sign(message, unix_now())
    }

    /// The octets that each message of the transfer keeps for its TSIG record.
    pub(crate) fn trailer_len(&self) -> usize {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .trailer_len()
    }
}

/// The row of a refusal in `out`, the answer to `query`: the question that the refusal copied,
/// with its type, or none. An update and a NOTIFY name the SOA of their zone, as their other rows
/// do. The row has no N, as the rows of an update and of a NOTIFY have none.
fn refusal_row(
    log: &query_log::QueryLog,
    query: &[u8],
    out: &[u8],
    ctx: &QueryContext,
    policy: &Policy,
) -> query_log::QueryRow {
    let opcode = opcode_of(query);
    let kind = match opcode {
        Some(Opcode::UPDATE) => query_log::Kind::Update,
        _ => query_log::Kind::Query,
    };
    let written = Message::parse(out).ok();
    let question = written
        .as_ref()
        .and_then(|message| message.questions.first());
    let qtype = match opcode {
        Some(Opcode::UPDATE | Opcode::NOTIFY) => question.map(|_| RecordType::SOA),
        _ => question.map(|question| question.qtype),
    };
    let name = question.map(|question| question.name.borrowed());
    update::written_row(log, name, (kind, qtype), false, out, ctx, &policy.settings)
}

/// The opcode of `query`, where its header reads.
fn opcode_of(query: &[u8]) -> Option<Opcode> {
    Header::parse(query)
        .ok()
        .map(|header| header.flags.opcode())
}

/// The seconds since 1970 of the wall clock, which TSIG reads whatever the clock gate says: it has
/// no other clock, and a BADTIME shows the time of this server to the peer. A test or the fuzz
/// target can hold it at one second for its thread, with `FixedNow`.
pub(crate) fn unix_now() -> u64 {
    #[cfg(any(test, fuzzing))]
    if let Some(fixed) = FIXED_NOW.with(std::cell::Cell::get) {
        return fixed;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[cfg(any(test, fuzzing))]
thread_local! {
    /// The second that [`unix_now`] gives on this thread while a [`FixedNow`] lives.
    static FIXED_NOW: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Holds [`unix_now`] at one second on this thread until it drops, so a check that judges a request
/// and the service that answers it read the same time. The runtime of the fuzz target and of a
/// test is of the current thread, so every step of a request reads it.
#[cfg(any(test, fuzzing))]
pub(crate) struct FixedNow(());

#[cfg(any(test, fuzzing))]
impl FixedNow {
    /// Hold the clock of this thread at `seconds`.
    pub(crate) fn at(seconds: u64) -> Self {
        FIXED_NOW.with(|fixed| fixed.set(Some(seconds)));
        Self(())
    }
}

#[cfg(any(test, fuzzing))]
impl Drop for FixedNow {
    fn drop(&mut self) {
        FIXED_NOW.with(|fixed| fixed.set(None));
    }
}

/// The outcome of a request that passed every check.
const VALID: &str = "valid";

/// The word of a refusal of the replay book.
const REPLAYED: &str = "replayed";

/// The outcome of a foreign update that went to a primary.
pub(crate) const FORWARDED: &str = "forwarded";

/// The outcome of a key that the set does not hold.
pub(crate) const BADKEY: &str = "badkey";

/// The outcome of a refusal over UDP that came out longer than its request.
const DROPPED: &str = "dropped";

/// One count of a request with a TSIG record.
pub(crate) fn count(outcome: &'static str) {
    counter!(telemetry::TSIG_REQUESTS, "outcome" => outcome).increment(1);
}

/// The warn lines of the refusals of the keys that the set holds: at most one a minute for each
/// key, with the count of its refusals since its last line. A stranger can send one refusal for
/// each packet with a name that it makes up, so a name that the set does not hold logs at debug,
/// and the counter carries the volume.
#[derive(Default)]
pub(crate) struct RefusalLines {
    /// The last line of each key, by its wire name in lower case. At most one entry for each key
    /// of the set.
    held: Mutex<HashMap<Box<[u8]>, Minute>>,
}

/// The last warn line of one key, and the refusals of the key since then, which the next line
/// counts with its own.
struct Minute {
    since: Instant,
    count: u64,
}

impl RefusalLines {
    /// The line of `refusal`, for a request of `ctx`.
    pub(crate) fn note(&self, refusal: &TsigRefusal, keys: &TsigKeys, ctx: &QueryContext) {
        let client = ctx.client_ip();
        let error = refusal.word();
        let Some(key) = refusal.key().filter(|key| keys.get(key).is_some()) else {
            tracing::debug!(
                target: TARGET,
                key = refusal.key().map(ToString::to_string),
                %client,
                error,
                "refused a signed request"
            );
            return;
        };
        let mut folded = Box::<[u8]>::from(key.wire());
        folded.make_ascii_lowercase();
        let now = Instant::now();
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if !held.contains_key(&folded) && held.len() >= TsigKeys::MAX {
            held.retain(|name, _| {
                dns_proto::Name::parse(name, 0).is_ok_and(|(name, _)| keys.get(&name).is_some())
            });
        }
        let count = match held.get_mut(&folded) {
            Some(minute) => {
                minute.count += 1;
                if now.duration_since(minute.since) < LINE_EVERY {
                    return;
                }
                let count = minute.count;
                minute.since = now;
                minute.count = 0;
                count
            }
            None => {
                held.insert(
                    folded,
                    Minute {
                        since: now,
                        count: 0,
                    },
                );
                1
            }
        };
        tracing::warn!(
            target: TARGET,
            key = %key,
            %client,
            error,
            count,
            "refused a signed request"
        );
    }
}
