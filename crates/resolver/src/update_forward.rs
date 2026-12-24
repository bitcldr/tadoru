//! The forward of a signed update by a secondary to its primaries (RFC 2136 section 6, RFC 8945
//! section 5.5).
//!
//! An update of a key that this server holds goes signed by the key of the primaries, and the reply
//! must check against that request. An update of a key that this server does not hold goes as it
//! came, with a new ID, and the reply goes back to its client, which checks it. The resolver knows
//! no zone and no rule: the pipeline decides who forwards, and gives the primaries.
//!
//! The rules of the exchange:
//!
//! - One deadline bounds the whole forward, and the pipeline holds a permit of the socket budget for
//!   it ([`UpstreamClient::reserve_socket`]).
//! - The primaries go in their order. The next primary is tried only where no UPDATE data can have
//!   reached the one before: no source of the family, a failed bind, a failed connect of the UDP
//!   socket, a first send that fails, and a TCP connect that is refused or that times out. A TCP
//!   handshake carries no UPDATE data. In every other case the wait on that primary goes on to the
//!   deadline, since an update is not safe to apply twice.
//! - Over UDP, the same octets with the same ID go again after each wait of the client. A datagram
//!   with the ID of the exchange belongs to it, and once one came, no more goes out.
//! - A reply reads whole, with no name that reads its header, and its sections are none or the echo
//!   of the update. Its TSIG record must be the one that the signer of the request sends.
//! - [`Delivery`] turns to "maybe sent" before the first send or write that can yield, so a caller
//!   whose future drops knows whether the update may have reached a primary. A first datagram that
//!   did not go turns it back.
//! - The clock and the listeners of this server are read before each poll of a send and of each
//!   write of the socket, so no octet goes after the deadline or to this server itself. The
//!   listeners are also read before each primary.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;

use dns_proto::tsig::{self, TsigError};
use dns_proto::{Class, Header, Name, Opcode, Rcode, RecordType, Update, UpdateReply, header_free};
use tadoru_core::tsig::TsigAsked;
use tadoru_core::{TsigAlgorithm, TsigKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::budget::Permit;
use crate::client::{UpstreamClient, bind_exact, transaction_id, unix_now};
use crate::connect_exact::connect_exact;
use crate::error::UpstreamError;
use crate::telemetry;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The fewest octets of a signed MAC for any algorithm: the floor of RFC 8945 section 5.2.2.1.
pub const MAC_FLOOR: usize = 10;

/// How many errors one socket reads and waits on. One more stops the reads, so an error that comes
/// again at each read cannot spin the wait, and the wait goes on to the deadline.
const MOST_ERRORS: usize = 8;

/// The largest datagram. A read that fills the buffer was cut by it.
const DATAGRAM: usize = 65_536;

/// The way of the forward: UDP where the client used UDP, and TCP otherwise (RFC 2136 section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardWay {
    Udp,
    Tcp,
}

/// The update to forward, by the case of RFC 8945 section 5.5.
#[derive(Clone)]
pub enum ForwardRequest {
    /// An update signed by a key that this server holds, whose record passed every check:
    /// `update` is the update without that record. It goes signed by `key`, the key of the
    /// primaries.
    Held { update: Vec<u8>, key: Arc<TsigKey> },
    /// An update signed by `claimed`, a key that this server does not hold: `update` is the update
    /// as it came, its TSIG record included. It goes as it came, with a new ID.
    Foreign {
        update: Vec<u8>,
        claimed: Name<'static>,
    },
}

impl std::fmt::Debug for ForwardRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Held { update, key } => formatter
                .debug_struct("Held")
                .field("len", &update.len())
                .field("key", key.name())
                .finish(),
            Self::Foreign { update, claimed } => formatter
                .debug_struct("Foreign")
                .field("len", &update.len())
                .field("claimed", claimed)
                .finish(),
        }
    }
}

/// Whether the update of a forward may have reached a primary: false until the first send or the
/// first write that can yield, and true from then on. The caller makes it and reads it where its
/// future drops.
#[derive(Debug, Default)]
pub struct Delivery(AtomicBool);

impl Delivery {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a send or a write of the update began.
    pub fn maybe_sent(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    fn mark(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Back to "not sent", where the first send is proven not to have gone.
    fn clear(&self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// One place of the socket budget, held for the whole of one forward. It opens no socket.
#[derive(Debug)]
pub struct SocketReservation {
    _permit: Permit,
}

/// The answer of a primary to a forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Forwarded {
    /// The reply to an update of a held key, whose TSIG record checked against the request: its
    /// full code, and whether it sets TC.
    Held {
        primary: SocketAddr,
        rcode: Rcode,
        truncated: bool,
    },
    /// The reply to a foreign update as it came, with the ID of the exchange.
    Foreign { primary: SocketAddr, reply: Vec<u8> },
}

/// Why a forward gave no answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ForwardFailed {
    /// No UPDATE data left this machine for any primary.
    #[error("the update went to no primary: {0}")]
    Unsent(&'static str),
    /// The update may have reached `primary`, and no answer came by the deadline.
    #[error("the update may have reached {primary}, and no answer came: {reason}")]
    Unknown {
        primary: SocketAddr,
        reason: &'static str,
    },
}

/// Whether a MAC of `len` octets under the algorithm `algorithm` is a signed MAC that a server may
/// take: at least [`MAC_FLOOR`] octets, and for one of the nine algorithms of this build, at least
/// its shortest MAC and at most its output.
pub fn signed_mac_fits(algorithm: &Name<'_>, len: usize) -> bool {
    len >= MAC_FLOOR
        && TsigAlgorithm::ALL
            .iter()
            .find(|known| known.matches(algorithm))
            .is_none_or(|known| len >= known.shortest_mac_len() && len <= known.output_len())
}

/// The request as it goes out, and what the check of its reply needs.
struct Prepared {
    wire: Vec<u8>,
    id: u16,
    /// The copy of the wire with no header that a name can read, and the real header.
    free: Vec<u8>,
    header: Header,
    signer: Signer,
}

/// Who must sign the reply.
enum Signer {
    /// The key of the primaries, which signed the request.
    Held(TsigAsked),
    /// The key of the client, as the TSIG record of the request names it.
    Foreign {
        name: Name<'static>,
        algorithm: Name<'static>,
        original_id: u16,
    },
}

/// Whether an address is a listener of this server for a way out, read anew at each call.
pub type Listening<'a> = dyn Fn(SocketAddr, ForwardWay) -> bool + Sync + 'a;

/// Whether the revision in force still forwards updates of the zone to its primaries over plain
/// DNS, read anew before each primary and before each poll of each send and each write. It fails
/// once the zone takes its copy over TLS or QUIC alone.
pub type Plain<'a> = dyn Fn() -> bool + Sync + 'a;

/// Why no more of a forward went out after its channel turned encrypted.
const WITHDRAWN: &str =
    "the revision in force no longer forwards updates of the zone over plain DNS";

/// Where and how one forward goes.
pub(crate) struct Leg<'a> {
    pub(crate) primaries: &'a [SocketAddr],
    pub(crate) way: ForwardWay,
    pub(crate) until: Instant,
    pub(crate) delivery: &'a Delivery,
    pub(crate) local: &'a Listening<'a>,
    /// The gate of the channel of the zone ([`Plain`]).
    pub(crate) plain: &'a Plain<'a>,
}

/// What one primary came to.
enum Try {
    /// No UPDATE data can have reached it, for this reason.
    NotReached(&'static str),
    /// It may have got the update, and this is the end of the forward.
    Done(Result<Forwarded, ForwardFailed>),
}

impl UpstreamClient {
    /// One place of the socket budget for a forward, or `NoSocketsLeft`.
    pub fn reserve_socket(&self) -> Result<SocketReservation, UpstreamError> {
        self.budget()
            .acquire()
            .map(|permit| SocketReservation { _permit: permit })
    }

    /// Forward `request` to `primaries` over `way`, under `reservation`, by the rules of the
    /// module, and wait for its answer until `until`.
    ///
    /// `local` says whether an address is a listener of this server for the way out. It runs
    /// before each primary, right before its first send or write, and before each resend over UDP,
    /// and a primary for which it holds gets nothing. `plain` runs at the same places, and once it
    /// fails no primary gets anything more of the update. `delivery` turns to "maybe sent" before the first send or write.
    #[allow(clippy::too_many_arguments)]
    pub async fn forward_update(
        &self,
        reservation: SocketReservation,
        primaries: &[SocketAddr],
        request: ForwardRequest,
        way: ForwardWay,
        until: Instant,
        delivery: &Delivery,
        (local, plain): (&Listening<'_>, &Plain<'_>),
    ) -> Result<Forwarded, ForwardFailed> {
        let leg = Leg {
            primaries,
            way,
            until,
            delivery,
            local,
            plain,
        };
        self.forward_update_at(reservation, request, &leg, unix_now)
            .await
    }

    /// [`Self::forward_update`], where `clock` is the wall clock of TSIG in seconds since 1970.
    pub(crate) async fn forward_update_at(
        &self,
        reservation: SocketReservation,
        request: ForwardRequest,
        leg: &Leg<'_>,
        clock: fn() -> u64,
    ) -> Result<Forwarded, ForwardFailed> {
        let Leg {
            primaries,
            way,
            until,
            local,
            plain,
            ..
        } = *leg;
        let _reservation = reservation;
        let prepared = prepare(request, forward_id(), clock)?;
        let mut last = "no primary";
        for &primary in primaries {
            if Instant::now() >= until {
                last = "no time left";
                break;
            }
            if !plain() {
                last = WITHDRAWN;
                break;
            }
            if local(primary, way) {
                last = "the primary is a listener of this server";
                continue;
            }
            let tried = match way {
                ForwardWay::Udp => self.try_datagram(primary, &prepared, leg, clock).await,
                ForwardWay::Tcp => self.try_stream(primary, &prepared, leg, clock).await,
            };
            match tried {
                Try::NotReached(reason) => last = reason,
                Try::Done(done) => return done,
            }
        }
        Err(ForwardFailed::Unsent(last))
    }

    /// The forward to one primary over UDP.
    async fn try_datagram(
        &self,
        primary: SocketAddr,
        prepared: &Prepared,
        leg: &Leg<'_>,
        clock: fn() -> u64,
    ) -> Try {
        let (until, delivery, local, plain) = (leg.until, leg.delivery, leg.local, leg.plain);
        let Ok(socket) = bind_exact(primary, self.local()).await else {
            return Try::NotReached("no socket of the source rule");
        };
        if socket.connect(primary).await.is_err() {
            return Try::NotReached("the socket did not connect");
        }
        #[cfg(test)]
        tests::after_connect().await;
        // The bind and the connect take time. The send reads the clock and the listeners before
        // each of its polls, so it never goes on after the deadline or to this server itself.
        let listening = || local(primary, ForwardWay::Udp);
        delivery.mark();
        let send = async {
            #[cfg(test)]
            tests::io_ready(until).await;
            #[cfg(test)]
            if tests::send_fails() {
                return Err(std::io::Error::other("a send that a test fails"));
            }
            socket.send(&prepared.wire).await
        };
        // A datagram that did not go has no part at the primary, so the delivery goes back.
        let stopped = match guarded(until, (&listening, plain), send).await {
            Guarded::Done(Ok(_)) => None,
            Guarded::Done(Err(_)) => Some("the first send failed"),
            Guarded::Late => Some("no time left"),
            Guarded::Local => Some("the primary is a listener of this server"),
            Guarded::Withdrawn => {
                // The end of the forward: no later primary gets it, also where a later reload
                // makes the zone plain again.
                delivery.clear();
                return Try::Done(Err(ForwardFailed::Unsent(WITHDRAWN)));
            }
        };
        if let Some(reason) = stopped {
            delivery.clear();
            return Try::NotReached(reason);
        }
        let wait = self.timeout();
        let resend = tokio::time::sleep(wait);
        tokio::pin!(resend);
        let deadline = tokio::time::sleep_until(until);
        tokio::pin!(deadline);
        let mut buffer = vec![0u8; DATAGRAM];
        let (mut resent, mut resending, mut errors) = (false, true, 0usize);
        let mut reason = "no reply";
        loop {
            // In this order: where the deadline and the timer of a resend are both ready, the
            // deadline wins, and no resend goes after it.
            tokio::select! {
                biased;
                () = &mut deadline => return Try::Done(Err(ForwardFailed::Unknown { primary, reason })),
                () = &mut resend, if resending => {
                    // Past the deadline, or to a primary that turned into a listener, no resend
                    // goes, and the arm stops. An error of a send changes nothing: the first went,
                    // and may have arrived.
                    match guarded(until, (&listening, plain), socket.send(&prepared.wire)).await {
                        Guarded::Late | Guarded::Local | Guarded::Withdrawn => {
                            resending = false;
                            continue;
                        }
                        Guarded::Done(_) => {}
                    }
                    resent = true;
                    resend.as_mut().reset(Instant::now() + wait);
                }
                read = socket.recv(&mut buffer), if errors <= MOST_ERRORS => {
                    let Ok(len) = read else {
                        errors += 1;
                        continue;
                    };
                    let Some(bytes) = buffer.get(..len) else { continue };
                    if !ours(bytes, prepared.id) {
                        continue;
                    }
                    resending = false;
                    reason = "no reply that checked";
                    if len == DATAGRAM {
                        continue;
                    }
                    if let Some(forwarded) = judged(primary, bytes, prepared, resent, clock) {
                        return Try::Done(Ok(forwarded));
                    }
                }
            }
        }
    }

    /// The forward to one primary over TCP: one frame out, and frames in until a reply that checks,
    /// a close or the deadline.
    async fn try_stream(
        &self,
        primary: SocketAddr,
        prepared: &Prepared,
        leg: &Leg<'_>,
        clock: fn() -> u64,
    ) -> Try {
        let (until, delivery, local, plain) = (leg.until, leg.delivery, leg.local, leg.plain);
        let connect_until = until.min(Instant::now() + self.timeout());
        let Ok(mut stream) = connect_exact(primary, self.local(), connect_until).await else {
            return Try::NotReached("the connection did not open");
        };
        #[cfg(test)]
        tests::after_connect().await;
        let Ok(length) = u16::try_from(prepared.wire.len()) else {
            return Try::NotReached("the update does not fit a frame");
        };
        let mut framed = Vec::with_capacity(prepared.wire.len() + 2);
        framed.extend_from_slice(&length.to_be_bytes());
        framed.extend_from_slice(&prepared.wire);
        let listening = || local(primary, ForwardWay::Tcp);
        delivery.mark();
        #[cfg(test)]
        tests::before_write().await;
        let unknown = |reason| Try::Done(Err(ForwardFailed::Unknown { primary, reason }));
        // One write of the socket at a time, each under the guard, so no part of the frame goes
        // after the deadline or to this server itself. Where the guard stops the first write, no
        // octet went, and the delivery goes back.
        let mut written = 0;
        while let Some(rest) = framed.get(written..).filter(|rest| !rest.is_empty()) {
            let write = async {
                #[cfg(test)]
                tests::io_ready(until).await;
                #[cfg(test)]
                let rest = tests::short_write(rest, written, until).await;
                stream.write(rest).await
            };
            match guarded(until, (&listening, plain), write).await {
                Guarded::Done(Ok(0)) => return unknown("the connection closed"),
                Guarded::Done(Ok(went)) => written += went,
                Guarded::Done(Err(_)) => return unknown("the write failed"),
                Guarded::Late if written == 0 => {
                    delivery.clear();
                    return Try::NotReached("no time left");
                }
                Guarded::Local if written == 0 => {
                    delivery.clear();
                    return Try::NotReached("the primary is a listener of this server");
                }
                // The end of the forward: no later primary gets it, also where a later reload makes
                // the zone plain again.
                Guarded::Withdrawn if written == 0 => {
                    delivery.clear();
                    return Try::Done(Err(ForwardFailed::Unsent(WITHDRAWN)));
                }
                Guarded::Late => return unknown("the write did not end"),
                Guarded::Withdrawn => return unknown(WITHDRAWN),
                Guarded::Local => {
                    return unknown("the primary turned into a listener of this server");
                }
            }
        }
        loop {
            let frame = match tokio::time::timeout_at(until, next_frame(&mut stream)).await {
                Ok(Ok(frame)) => frame,
                Ok(Err(_)) => return unknown("the connection closed"),
                Err(_) => return unknown("no reply that checked"),
            };
            if !ours(&frame, prepared.id) {
                continue;
            }
            if let Some(forwarded) = judged(primary, &frame, prepared, false, clock) {
                return Try::Done(Ok(forwarded));
            }
        }
    }
}

/// What a guarded send or write came to.
enum Guarded<T> {
    /// It ended, with this output.
    Done(T),
    /// The deadline passed before it ended.
    Late,
    /// The primary turned into a listener of this server before it ended.
    Local,
    /// The channel of the zone turned encrypted before it ended ([`Plain`]).
    Withdrawn,
}

/// `future` under three checks before each of its polls: the clock against `until`, `local`,
/// whether the primary is a listener of this server now, and `plain`, the gate of the channel of
/// the zone. So a send or a write that waits for its socket never goes on after the deadline, to a
/// listener that a reload published meanwhile, or over plain DNS once the zone turned encrypted.
///
/// A residual window of at most one send or write is accepted: the checks and the poll are not one
/// step. Where the deadline passes during the read of the listeners, or a reload publishes the
/// primary as a listener between that read and the poll, the poll can still send that one datagram
/// or make that one write. The next poll of the same exchange checks again, so no second send,
/// resend or write follows.
async fn guarded<F: Future>(
    until: Instant,
    (local, plain): (&(dyn Fn() -> bool + Sync), &Plain<'_>),
    future: F,
) -> Guarded<F::Output> {
    let mut future = std::pin::pin!(future);
    let mut deadline = std::pin::pin!(tokio::time::sleep_until(until));
    std::future::poll_fn(move |cx| {
        if Instant::now() >= until {
            return Poll::Ready(Guarded::Late);
        }
        if local() {
            return Poll::Ready(Guarded::Local);
        }
        if !plain() {
            return Poll::Ready(Guarded::Withdrawn);
        }
        if let Poll::Ready(out) = future.as_mut().poll(cx) {
            return Poll::Ready(Guarded::Done(out));
        }
        deadline.as_mut().poll(cx).map(|()| Guarded::Late)
    })
    .await
}

/// The ID of a forward: random, or the next that a test set.
fn forward_id() -> u16 {
    #[cfg(test)]
    if let Some(id) = tests::next_id() {
        return id;
    }
    transaction_id()
}

/// The request with the ID `id`, signed where it is held, and checked on its final wire: the update
/// reads whole with no name that reads its header, and its TSIG record is the record of its signer.
fn prepare(
    request: ForwardRequest,
    id: u16,
    clock: fn() -> u64,
) -> Result<Prepared, ForwardFailed> {
    let refused = |_| ForwardFailed::Unsent("the update does not read on its way out");
    let (wire, signer) = match request {
        ForwardRequest::Held { update, key } => {
            let mut view = update;
            with_id(&mut view, id).ok_or(ForwardFailed::Unsent("the update has no header"))?;
            let mut wire = view.clone();
            let asked = TsigAsked::sign(&mut wire, Arc::clone(&key), clock())
                .map_err(|_| ForwardFailed::Unsent("the update could not be signed"))?;
            let found = tsig::find(&wire).map_err(|_| ForwardFailed::Unsent("no record"))?;
            let stripped = found.as_ref().map(tsig::without);
            if stripped.as_deref() != Some(view.as_slice()) {
                return Err(ForwardFailed::Unsent("the signed update is not the update"));
            }
            let owner = found.map(|found| found.record().name().clone().into_owned());
            if owner.as_ref() != Some(key.name()) {
                return Err(ForwardFailed::Unsent("the signed update names another key"));
            }
            (wire, Signer::Held(asked))
        }
        ForwardRequest::Foreign { update, claimed } => {
            let mut wire = update;
            with_id(&mut wire, id).ok_or(ForwardFailed::Unsent("the update has no header"))?;
            let header = Header::parse(&wire).map_err(refused)?;
            let free = header_free(&wire);
            let found = tsig::find_counted(&free, &header)
                .map_err(|_| ForwardFailed::Unsent("the update does not read on its way out"))?
                .ok_or(ForwardFailed::Unsent("the update carries no TSIG record"))?;
            let record = found.record();
            if record.name() != &claimed {
                return Err(ForwardFailed::Unsent("the update names another key"));
            }
            let signer = Signer::Foreign {
                name: record.name().clone().into_owned(),
                algorithm: record.algorithm().clone().into_owned(),
                original_id: record.original_id(),
            };
            (wire, signer)
        }
    };
    let header = Header::parse(&wire).map_err(refused)?;
    let free = header_free(&wire);
    Update::parse_counted(&free, &header).map_err(refused)?;
    UpdateReply::parse_counted(&free, &header).map_err(refused)?;
    let found = tsig::find_counted(&free, &header)
        .map_err(|_| ForwardFailed::Unsent("the update does not read on its way out"))?;
    let original = found.map(|found| found.record().original_id());
    if let Signer::Held(_) = &signer
        && original != Some(id)
    {
        return Err(ForwardFailed::Unsent(
            "the signed update carries another Original ID",
        ));
    }
    Ok(Prepared {
        wire,
        id,
        free,
        header,
        signer,
    })
}

/// `message` with `id` in its first two octets, or `None` for a message shorter than a header.
fn with_id(message: &mut [u8], id: u16) -> Option<()> {
    if message.len() < Header::LEN {
        return None;
    }
    let target = message.get_mut(..2)?;
    target.copy_from_slice(&id.to_be_bytes());
    Some(())
}

/// Whether `bytes` belongs to the exchange of `id`: a response of opcode 5 with that ID.
fn ours(bytes: &[u8], id: u16) -> bool {
    Header::parse(bytes).is_ok_and(|header| {
        header.is_response() && header.flags.opcode() == Opcode::UPDATE && header.id == id
    })
}

/// The answer that `bytes` from `primary` gives, or `None` where it is not the answer and the wait
/// goes on. `resent` says whether the update went out more than once.
fn judged(
    primary: SocketAddr,
    bytes: &[u8],
    prepared: &Prepared,
    resent: bool,
    clock: fn() -> u64,
) -> Option<Forwarded> {
    if !ours(bytes, prepared.id) {
        return None;
    }
    let header = Header::parse(bytes).ok()?;
    let free = header_free(bytes);
    let reply = UpdateReply::parse_counted(&free, &header).ok()?;
    let request = UpdateReply::parse_counted(&prepared.free, &prepared.header).ok()?;
    let zone_matches = match (reply.zone(), request.zone()) {
        (None, _) => true,
        (Some(zone), Some(ours)) => {
            zone.qtype == RecordType::SOA && zone.qclass == Class::IN && zone.name == ours.name
        }
        (Some(_), None) => false,
    };
    if !zone_matches || !reply.echoes(&request) {
        return None;
    }
    match &prepared.signer {
        Signer::Held(asked) => match asked.check_reply(bytes, clock()) {
            Ok(_) => {
                telemetry::count_tsig_reply(None);
                Some(Forwarded::Held {
                    primary,
                    rcode: reply.rcode(),
                    truncated: header.flags.truncated(),
                })
            }
            Err(fault) => {
                telemetry::count_tsig_reply(Some(&fault));
                None
            }
        },
        Signer::Foreign {
            name,
            algorithm,
            original_id,
        } => {
            let found = tsig::find_counted(&free, &header).ok()??;
            let record = found.record();
            // The Original ID of the request, or the ID of the forward: BIND 9 signs a reply with
            // the ID of the header that it got as its Original ID. The client checks the rest.
            let signer = record.name() == name
                && record.algorithm() == algorithm
                && (record.original_id() == *original_id || record.original_id() == prepared.id);
            let signed = signed_mac_fits(algorithm, record.mac().len());
            let notauth = reply.rcode() == Rcode::NOTAUTH;
            let none = record.other_data().is_empty();
            let form = match record.error() {
                TsigError::NOERROR => signed && none,
                TsigError::BADKEY | TsigError::BADSIG => notauth && record.mac().is_empty() && none,
                TsigError::BADTIME => notauth && signed && record.other_data().len() == 6,
                TsigError::BADTRUNC => notauth && signed && none,
                _ => false,
            };
            // After a resend, a BADTIME can be the verdict of the replay book of the primary on the
            // resend, while the first copy applied.
            let replayed = resent && record.error() == TsigError::BADTIME;
            (signer && form && !replayed).then(|| Forwarded::Foreign {
                primary,
                reply: bytes.to_vec(),
            })
        }
    }
}

/// The next message of `stream`, after its length of two octets.
async fn next_frame(stream: &mut tokio::net::TcpStream) -> std::io::Result<Vec<u8>> {
    let mut prefix = [0u8; 2];
    stream.read_exact(&mut prefix).await?;
    let mut message = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut message).await?;
    Ok(message)
}
