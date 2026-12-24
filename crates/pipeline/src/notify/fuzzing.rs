//! The NOTIFY mode of the fuzz target `pipeline`: every input whose query has a header that reads
//! with opcode 4. The target runs this mode before its other modes, so a NOTIFY meets these rules
//! whatever its transport. The checks live here, so `cargo test` runs the seeds through them as
//! the target does.
//!
//! An input is three control bytes, then the query, as the target reads every input. The first
//! byte picks the transport and a quotient through `fuzz_control`. The quotient modulo 3 picks the
//! sender: the primary `192.0.2.53`, a host inside the `notify_from` of `[zones]`, or a stranger.
//! Divided by 3, an odd quotient sends a query over UDP or TCP from a load balancer with a PROXY
//! header that names the sender. Divided by 6, a quotient of 3 modulo 4 builds the service with no
//! slots of NOTIFY, which answers as it did before them. The service holds four secondaries:
//! `corp.test` with no copy, `copy.test` with a copy at serial 7, `\000.`, whose name a pointer
//! into the header writes, and `key.test`, which names the TSIG key of its primaries. The service
//! with slots holds that key, [`KEY`]. The two other bytes are the size limit of the server over
//! UDP.
//!
//! The rules:
//!
//! - A dropped query leaves nothing to send. A service with no slots keeps the rules of every
//!   answer (`answer_for_fuzzing`).
//! - A response, and a request outside the profile of RFC 1996, get no answer on any transport,
//!   and no wake. The profile comes before the rule of a stranger over a stream.
//! - A datagram behind a PROXY header gets no answer and no wake.
//! - An answer reads, carries QR and opcode 4, and echoes the ID. Over UDP it is no longer than
//!   the query, and than the query and the record of a signature where the request passed the
//!   TSIG step. NOERROR carries AA and the one question of the request.
//! - Every answer meets the rules of its TSIG record, on any transport and to any sender. The
//!   answer to a request that passed checks with [`KEY`] as its client checks it, whoever sent it.
//!   An answer with the code of a signed refusal names the key and its error. One with the code of
//!   an unsigned refusal carries the record of the request with its error and an empty MAC. No
//!   other answer carries a record.
//! - DNS over TLS, HTTPS and QUIC always answer REFUSED or BADVERS, and wake nothing.
//! - A stranger gets no answer over UDP, and REFUSED, FORMERR or BADVERS over TCP. It wakes
//!   nothing and leaves no slot.
//! - A NOTIFY of the primary or of a host inside `notify_from` commits where its body reads, and
//!   its name is the apex of a secondary, in any case of its letters, and the TSIG step passes it:
//!   with no record, or signed by a key of the set, for a zone that names no key, and signed by
//!   the key that the zone names alone otherwise. A TSIG record that the step refuses, such as one
//!   in the answer section, stops the request before its body counts. The oracle judges each query
//!   with the key of the service at [`NOW`], the second at which the mode holds the clock of the
//!   service, so the two read one time and a signature at the edge of its window has one verdict.
//!   One that commits wakes once, and gets NOERROR or BADVERS, or over UDP no answer: a datagram
//!   can commit and find no room for its answer. One that does not commit wakes nothing, leaves no
//!   slot and gets no NOERROR.
//! - BADVERS answers a request whose OPT record names a version of EDNS other than 0, and only
//!   such a request, on any transport and to any sender. The one exception: a NOTIFY whose TSIG
//!   record the TSIG step refuses, which a sender that the zone allows sends over TCP, must get
//!   that refusal, because the step comes first. An unsigned refusal never goes out over UDP. A
//!   signed one, BADTIME or BADTRUNC, needs a MAC that checks, which only a seed can carry.
//! - A slot is of a zone of the fixture, holds the check, and names the primary as its sender
//!   where the primary sent the NOTIFY and nobody else. A commit whose hint the zone does not hold
//!   leaves a slot, and one with the serial that the zone holds leaves none.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

use arc_swap::ArcSwap;
use dns_proto::notify::{NotifyError, Received};
#[cfg(any(fuzzing, debug_assertions))]
use dns_proto::tsig::TsigError;
use dns_proto::{Header, Message, MessageKind, Name, Opcode, Rcode};
#[cfg(any(fuzzing, debug_assertions))]
use tadoru_core::tsig::TsigAsked;
use tadoru_core::tsig::{Judged, Replays, TsigRefusal};
use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};

use super::{Notifies, NotifyWake, outside_profile};
use crate::{DnsService, QueryContext, Relays, Response, Settings, Streamed, Transport};

const PRIMARY: [u8; 4] = [192, 0, 2, 53];
const INSIDE: [u8; 4] = [198, 51, 100, 9];
const STRANGER: [u8; 4] = [203, 0, 113, 7];
const BALANCER: [u8; 4] = [192, 0, 2, 200];

/// The TSIG key that the service holds, and that `key.test` names for its primaries.
pub(crate) const KEY: &str = "key.fuzz.test.";

/// The second since 1970 at which the mode holds the clock of the TSIG step, and at which the oracle
/// judges each query. A seed signed at it passes the check of the time, whenever the target runs.
pub(crate) const NOW: u64 = 1_800_000_000;

/// The secret of [`KEY`], 32 octets.
const SECRET: &[u8] = b"the secret of the fuzz key, 32 o";

/// [`KEY`], of `hmac-sha256`.
pub(crate) fn key() -> Option<TsigKey> {
    TsigKey::new(&Name::from_text(KEY)?, TsigAlgorithm::HmacSha256, SECRET).ok()
}

/// The set of the service: [`KEY`].
pub(crate) fn keys() -> TsigKeys {
    let mut keys = TsigKeys::new();
    if let Some(key) = key() {
        let _ = keys.add(key);
    }
    keys
}

/// `service` with [`KEY`] in its set and a book of its own, as the modes of a query and of a
/// transfer hold it. The caller holds the clock at [`NOW`] with `FixedNow`.
pub(crate) fn keyed(service: DnsService) -> DnsService {
    service.with_tsig(
        Arc::new(ArcSwap::from_pointee(keys())),
        Arc::new(Replays::new()),
    )
}

/// The three secondaries of the module documentation, built once.
fn zones() -> Arc<zone::Zones> {
    static ZONES: OnceLock<Arc<zone::Zones>> = OnceLock::new();
    ZONES
        .get_or_init(|| {
            let keyed = |key: Option<Name<'static>>| {
                zone::Notifiers::new(vec![SocketAddr::from((PRIMARY, 53))], None).map(|notifiers| {
                    zone::Overrides::default().with_notifiers(Some(notifiers.with_key(key)))
                })
            };
            let notifiers = || keyed(None);
            let unloaded = |id: &str, apex: &str| {
                let zone =
                    zone::Zone::unloaded(zone::ZoneId::new(id).ok()?, Name::from_text(apex)?);
                Some(zone.with_overrides(notifiers()?))
            };
            let signing = (|| {
                let zone = zone::Zone::unloaded(
                    zone::ZoneId::new("key-test").ok()?,
                    Name::from_text("key.test")?,
                );
                Some(zone.with_overrides(keyed(Some(Name::from_text(KEY)?))?))
            })();
            let copy = (|| {
                let text = "$TTL 300\n@ IN SOA ns admin 7 3600 600 604800 300\n@ IN NS ns\n\
                            ns IN A 192.0.2.1\n";
                let id = zone::ZoneId::new("copy-test").ok()?;
                let zone = zone::Zone::read(id, Name::from_text("copy.test")?, text).ok()?;
                Some(zone.with_overrides(notifiers()?))
            })();
            let zones = [
                unloaded("corp-test", "corp.test"),
                unloaded("odd", "\\000."),
                copy,
                signing,
            ];
            let zones = zones.into_iter().flatten().collect();
            Arc::new(zone::Zones::new(zones, zone::Served::Upstream).unwrap_or_default())
        })
        .clone()
}

/// Who sends the NOTIFY of an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Who {
    Primary,
    Inside,
    Stranger,
}

impl Who {
    fn address(self) -> IpAddr {
        IpAddr::from(match self {
            Self::Primary => PRIMARY,
            Self::Inside => INSIDE,
            Self::Stranger => STRANGER,
        })
    }
}

/// What the control bytes of an input pick.
#[derive(Debug, Clone, Copy)]
struct Picked {
    transport: Transport,
    who: Who,
    relayed: bool,
    bare: bool,
    server_limit: u16,
}

/// The control of an input of this mode, with its query, or `None` for an input of another mode.
fn notify_input(data: &[u8]) -> Option<(Picked, &[u8])> {
    let [control, high, low, query @ ..] = data else {
        return None;
    };
    let header = Header::parse(query).ok()?;
    if header.flags.opcode() != Opcode::NOTIFY {
        return None;
    }
    let (transport, quotient) = crate::transfer::fuzz_control(*control);
    let who = match quotient % 3 {
        0 => Who::Primary,
        1 => Who::Inside,
        _ => Who::Stranger,
    };
    let picked = Picked {
        transport,
        who,
        relayed: (quotient / 3) % 2 == 1 && matches!(transport, Transport::Udp | Transport::Tcp),
        bare: (quotient / 6) % 4 == 3,
        server_limit: u16::from_be_bytes([*high, *low]),
    };
    Some((picked, query))
}

/// The checks of the module documentation, for the target: `None` where the input is not of the
/// NOTIFY mode, and the rule that failed otherwise.
pub async fn notify_for_fuzzing(data: &[u8]) -> Option<Result<(), String>> {
    let (picked, query) = notify_input(data)?;
    Some(match ran(picked, query).await? {
        Ok((response, out, wake, _service)) => checked(picked, query, response, &out, &wake),
        Err(failed) => Err(failed),
    })
}

/// What the service of the mode does with `query`, sent as `picked` says: its response, the octets
/// that it wrote, the end of its wake, and the service, which holds the other end of the wake.
/// `None` where the context does not build.
async fn ran(picked: Picked, query: &[u8]) -> Option<Result<Ran, String>> {
    let _now = crate::tsig::FixedNow::at(NOW);
    let settings = Settings {
        zones: zones(),
        zone_notify_from: dns_proto::IpNet::parse("198.51.100.0/24")
            .into_iter()
            .collect(),
        proxy_protocol_from: dns_proto::IpNet::parse("192.0.2.200").into_iter().collect(),
        rates: tadoru_core::RateLimits::off(),
        ..Settings::default()
    };
    let (notifies, wake) = Notifies::new();
    let service = DnsService::new().built_with(settings);
    let service = match picked.bare {
        true => service,
        false => service.with_notifies(notifies).with_tsig(
            Arc::new(ArcSwap::from_pointee(keys())),
            Arc::new(Replays::new()),
        ),
    };
    let peer = match picked.relayed {
        true => SocketAddr::from((BALANCER, 40000)),
        false => SocketAddr::new(picked.who.address(), 40000),
    };
    let mut ctx = QueryContext::new(
        crate::PeerAddress::new(peer)?,
        SocketAddr::from(([192, 0, 2, 10], 53)),
        picked.transport,
        picked.server_limit,
        Relays::PLAIN,
    );
    if picked.relayed {
        let header = Relays::Ip {
            proxy_header: true,
            http: None,
        };
        ctx = ctx
            .with_relays(header)
            .with_client_address(picked.who.address())?;
    }
    let mut out = Vec::new();
    let response = match picked.transport.is_datagram() {
        true => service.handle(query, ctx, &mut out).await,
        false => match service.handle_stream(query, ctx, &mut out).await {
            Streamed::Once(response) => response,
            Streamed::Transfer(_) => return Some(Err(String::from("a NOTIFY began a transfer"))),
        },
    };
    Some(Ok((response, out, wake, service)))
}

/// What [`ran`] gives.
type Ran = (Response, Vec<u8>, NotifyWake, DnsService);

/// The rules of the module documentation for one input.
fn checked(
    picked: Picked,
    query: &[u8],
    response: Response,
    out: &[u8],
    wake: &NotifyWake,
) -> Result<(), String> {
    let transport = picked.transport;
    if response == Response::Drop && !out.is_empty() {
        return Err(String::from("a dropped NOTIFY left bytes to send"));
    }
    if picked.bare {
        return match response {
            Response::Drop => Ok(()),
            _ => crate::transfer::fuzzing::answer_for_fuzzing(
                query,
                out,
                transport,
                picked.server_limit,
            ),
        };
    }
    let answered = match response {
        Response::Answered => true,
        Response::Drop => false,
        other => return Err(format!("a NOTIFY ended as {other:?}")),
    };
    let read = Received::read(query);
    let outside = outside_profile(query)
        || matches!(read, Err(NotifyError::NotARequest | NotifyError::Profile));
    let pending = wake.pending();
    let slots = wake.take();
    if outside {
        return match (answered, pending, slots.is_empty()) {
            (false, 0, true) => Ok(()),
            _ => Err(String::from(
                "a NOTIFY outside the profile was answered or woke",
            )),
        };
    }
    if picked.relayed && transport.is_datagram() {
        return match answered || pending != 0 || !slots.is_empty() {
            true => Err(String::from(
                "a datagram behind a PROXY header was answered or woke",
            )),
            false => Ok(()),
        };
    }
    let verdict = Verdict::of(query, transport);
    let refusal = verdict.refusal.as_ref();
    // The octets that a signature adds to an answer over UDP, beyond the length of the request.
    let room = match (&verdict.signer, refusal) {
        (Some((_, room)), _) => *room,
        (None, Some(refusal)) if refusal.is_signed() => usize::MAX,
        _ => 0,
    };
    let answer = match answered {
        true => Some(answer_of(query, out, transport, room)?),
        false => None,
    };
    let rcode = answer.as_ref().map(Message::rcode);
    // BADVERS answers a request whose OPT record names a version of EDNS other than 0, and only
    // such a request.
    let versioned = read
        .as_ref()
        .ok()
        .and_then(Received::edns)
        .is_some_and(|edns| edns.version != 0);
    if rcode == Some(Rcode::BADVERS) && !versioned {
        return Err(String::from(
            "BADVERS to a request of EDNS version 0 or none",
        ));
    }
    // The code of the refusal of the TSIG step, which comes before BADVERS.
    let refused = refusal.filter(|refused| rcode == Some(refused.rcode()));
    if refused.is_some_and(|refused| !refused.is_signed()) && transport.is_datagram() {
        return Err(String::from("an unsigned refusal of a NOTIFY over UDP"));
    }
    // A NOTIFY whose body reads, from the primary or a host inside `notify_from`, at the apex of a
    // secondary, over plain TCP, gets the refusal of the step where the step refuses it.
    let allowed =
        picked.who != Who::Stranger && read.as_ref().is_ok_and(|read| secondary_at(read.apex()));
    if let Some(refusal) = refusal
        && allowed
        && !transport.is_datagram()
        && !transport.is_encrypted()
        && rcode != Some(refusal.rcode())
    {
        return Err(format!(
            "an allowed NOTIFY that the TSIG step refuses got {rcode:?} in place of {:?}",
            refusal.rcode()
        ));
    }
    if answered && versioned && rcode != Some(Rcode::BADVERS) && refused.is_none() {
        return Err(format!(
            "{rcode:?} to a request of an EDNS version other than 0"
        ));
    }
    // Every answer meets the rules of its TSIG record, whatever its code, before the rules of an
    // encrypted transport and of a stranger end the checks.
    if let Some(rcode) = rcode {
        signature_rules(query, out, rcode, &verdict)?;
    }
    if transport.is_encrypted() {
        if !matches!(rcode, Some(Rcode::REFUSED | Rcode::BADVERS))
            || pending != 0
            || !slots.is_empty()
        {
            return Err(format!(
                "an encrypted NOTIFY got {rcode:?}, {pending} wakes and {} slots",
                slots.len()
            ));
        }
        return Ok(());
    }
    if picked.who == Who::Stranger {
        let allowed = match transport.is_datagram() {
            true => rcode.is_none(),
            false => matches!(
                rcode,
                Some(Rcode::REFUSED | Rcode::FORMERR | Rcode::BADVERS)
            ),
        };
        if !allowed || pending != 0 || !slots.is_empty() {
            return Err(format!("a stranger got {rcode:?} and {pending} wakes"));
        }
        return Ok(());
    }
    // A NOTIFY of the primary or of a host inside `notify_from` commits where its body reads, its
    // name is the apex of a secondary of the fixture, and the TSIG step passes it with the key
    // that the zone names, or with no key or any key where the zone names none. The step comes
    // first, so a request that it refuses under the key of the service, such as one with a TSIG
    // record in its answer section, never reaches the body.
    let stepped = verdict.refusal.is_none();
    let commits = stepped
        && read.as_ref().is_ok_and(|read| {
            secondary_at(read.apex())
                && match (&verdict.signer, named_key(read.apex())) {
                    (None, None) => verdict.unsigned,
                    (Some((signer, _)), named) => named.is_none_or(|named| named == *signer),
                    (None, Some(_)) => false,
                }
        });
    if commits && pending != 1 {
        return Err(format!("a NOTIFY that commits got {rcode:?} and no wake"));
    }
    // Only a datagram can commit and find no room for its answer.
    let unanswered = rcode.is_none() && transport.is_datagram();
    if commits && !(unanswered || matches!(rcode, Some(Rcode::NOERROR | Rcode::BADVERS))) {
        return Err(format!("a NOTIFY that commits got {rcode:?}"));
    }
    if !commits && (pending != 0 || !slots.is_empty() || rcode == Some(Rcode::NOERROR)) {
        return Err(format!(
            "a NOTIFY that commits nothing got {rcode:?} and {pending} wakes"
        ));
    }
    slot_rules(picked, read.ok().as_ref(), commits, &slots)
}

/// Whether `apex` is the apex of a secondary of the fixture, in any case of its letters.
fn secondary_at(apex: &Name<'_>) -> bool {
    zones()
        .at_apex(apex)
        .is_some_and(|zone| zone.enabled() && zone.overrides().notifiers().is_some())
}

/// What the TSIG step of the service gives a query, as the oracle reads it.
pub(crate) struct Verdict {
    /// The request carries no TSIG record.
    pub(crate) unsigned: bool,
    /// The key that signed a request that passed, and the octets of the record of its answer.
    pub(crate) signer: Option<(Name<'static>, usize)>,
    /// The refusal of a request that failed a check.
    pub(crate) refusal: Option<TsigRefusal>,
}

impl Verdict {
    /// The verdict of `query` over `transport` with the key of the service, at [`NOW`], the second
    /// at which the step of the service reads its clock.
    pub(crate) fn of(query: &[u8], transport: Transport) -> Self {
        let judged = tadoru_core::tsig::judge(query, &keys(), &Replays::new(), transport, NOW);
        let mut verdict = Self {
            unsigned: false,
            signer: None,
            refusal: None,
        };
        match judged {
            Judged::Unsigned => verdict.unsigned = true,
            Judged::Response => {}
            Judged::Signed(signed) => {
                verdict.signer = Some((signed.key().name().clone(), signed.trailer_len()));
            }
            Judged::Refused(refusal) => verdict.refusal = Some(refusal),
            Judged::Foreign(foreign) => verdict.refusal = Some(foreign.into_refusal()),
        }
        verdict
    }
}

/// The rules of the TSIG record of `out`, the answer with `rcode` to `query`, by the verdict of
/// the step:
///
/// - The answer to a request that passed checks with the key of the request at [`NOW`], as its
///   client checks it. This holds for every sender: a stranger with the key gets a signed answer.
///   So does a signed refusal with the Error NOERROR, the SERVFAIL of a full book of replays, which
///   the NOTIFY mode cannot reach: no NOTIFY enters the book.
/// - An answer with the code of a signed refusal, BADTIME or BADTRUNC, names the key, the Original
///   ID and the error of the refusal, with a MAC that checks over the request MAC. A BADTIME
///   carries the time of the service, [`NOW`], in 6 octets of Other Data. A client stops at the
///   error before the MAC, so this check is [`TsigAsked::check_refusal`], not the check of a client.
/// - An answer with the code of an unsigned refusal, BADKEY or BADSIG, carries the record of the
///   request as it came, with the error of the refusal, no MAC and no Other Data.
/// - No other answer carries a record.
///
/// The MAC covers the Original ID and not the header ID, and the header ID of a request can differ
/// from its Original ID. So the checks read a copy of the answer with the Original ID in its
/// header.
// The rules read the fixture of the client of `tadoru-core`, which a release build lacks.
#[cfg(any(fuzzing, debug_assertions))]
pub(crate) fn signature_rules(
    query: &[u8],
    out: &[u8],
    rcode: Rcode,
    verdict: &Verdict,
) -> Result<(), String> {
    let found = dns_proto::tsig::find(out)
        .map_err(|fault| format!("the TSIG record of an answer does not read: {fault}"))?;
    let request = dns_proto::tsig::find(query).ok().flatten();
    let refusal = verdict
        .refusal
        .as_ref()
        .filter(|refusal| refusal.rcode() == rcode);
    let sealed = refusal.filter(|refusal| refusal.is_signed());
    if verdict.signer.is_some()
        || sealed.is_some_and(|refusal| refusal.error() == Some(TsigError::NOERROR))
    {
        let (asked, copy) = asked_of(query, request.as_ref(), out)?;
        return match asked.check_reply(&copy, NOW) {
            Ok(_) => Ok(()),
            Err(fault) => Err(format!("a signed answer does not check: {fault}")),
        };
    }
    if let Some(refusal) = sealed {
        let (asked, copy) = asked_of(query, request.as_ref(), out)?;
        let error = asked.check_refusal(&copy).map_err(|fault| {
            format!(
                "the signed refusal {:?} does not check: {fault}",
                refusal.error()
            )
        })?;
        if Some(error) != refusal.error() {
            return Err(format!(
                "the signed refusal {:?} came as {error:?}",
                refusal.error()
            ));
        }
        let other = found
            .as_ref()
            .map(|found| found.record().other_data().to_vec());
        let time = NOW.to_be_bytes()[2..].to_vec();
        return match (error, other) {
            (TsigError::BADTIME, Some(other)) if other != time => Err(format!(
                "a BADTIME carries the time {other:?} in place of {time:?}"
            )),
            _ => Ok(()),
        };
    }
    if let Some(error) = refusal.and_then(TsigRefusal::error) {
        let (Some(request), Some(found)) = (&request, &found) else {
            return Err(format!(
                "the unsigned refusal {error:?} came with no record"
            ));
        };
        let (asked, answer) = (request.record(), found.record());
        let wanted = asked
            .clone()
            .with_error(error)
            .with_mac(Vec::new())
            .with_other_data(Vec::new());
        let same = *answer == wanted
            && answer.name().wire() == asked.name().wire()
            && answer.algorithm().wire() == asked.algorithm().wire();
        return match same {
            true => Ok(()),
            false => Err(format!(
                "the unsigned refusal {error:?} came with the record {answer:?}"
            )),
        };
    }
    match found {
        None => Ok(()),
        Some(found) => Err(format!(
            "an answer of {rcode:?} that no signature covers carries {:?}",
            found.record()
        )),
    }
}

/// A release build has no fixture of the client of `tadoru-core`, so its tests check no record.
#[cfg(not(any(fuzzing, debug_assertions)))]
pub(crate) fn signature_rules(_: &[u8], _: &[u8], _: Rcode, _: &Verdict) -> Result<(), String> {
    Ok(())
}

/// The check of the client that signed `query` with [`KEY`], and a copy of `out` whose header ID
/// is the Original ID of `request`.
#[cfg(any(fuzzing, debug_assertions))]
pub(crate) fn asked_of(
    query: &[u8],
    request: Option<&dns_proto::tsig::Found<'_>>,
    out: &[u8],
) -> Result<(TsigAsked, Vec<u8>), String> {
    let request = request.ok_or_else(|| String::from("a signed request with no record"))?;
    let key = key().ok_or_else(|| String::from("the key of the mode does not build"))?;
    let asked = tadoru_core::tsig::testing::asked_for_tests(query, Arc::new(key))
        .ok_or_else(|| String::from("a signed request whose record does not read"))?;
    let mut copy = out.to_vec();
    if let Some(id) = copy.get_mut(..2) {
        id.copy_from_slice(&request.record().original_id().to_be_bytes());
    }
    Ok((asked, copy))
}

/// The key that the secondary of the fixture at `apex` names for its primaries.
fn named_key(apex: &Name<'_>) -> Option<Name<'static>> {
    zones()
        .at_apex(apex)
        .and_then(|zone| zone.overrides().notifiers()?.key().cloned())
}

/// The answer in `out` to `query`, held to the rules of every answer to a NOTIFY. Over UDP it is no
/// longer than `query` and `room`, the octets that a signature adds.
fn answer_of(
    query: &[u8],
    out: &[u8],
    transport: Transport,
    room: usize,
) -> Result<Message<'static>, String> {
    let answer = Message::parse(out)
        .map_err(|error| format!("an answer that does not read: {error}"))?
        .into_owned();
    let header = Header::parse(query).map_err(|error| error.to_string())?;
    if answer.flags.kind() != MessageKind::Response || answer.flags.opcode() != Opcode::NOTIFY {
        return Err(String::from("an answer without QR or opcode 4"));
    }
    if answer.id != header.id {
        return Err(String::from("an answer with another ID"));
    }
    if transport.is_datagram() && out.len() > query.len().saturating_add(room) {
        return Err(format!("{} octets over UDP to {}", out.len(), query.len()));
    }
    if answer.rcode() == Rcode::NOERROR {
        let read = Received::read(query).map_err(|error| error.to_string())?;
        let asked = match answer.questions.as_slice() {
            [question] => question.name.eq_exact(read.apex()),
            _ => false,
        };
        if !answer.flags.authoritative() || !asked || !answer.answers.is_empty() {
            return Err(String::from(
                "NOERROR without AA or the question of the request",
            ));
        }
    }
    Ok(answer)
}

/// The rules of a slot, for a NOTIFY of the primary or of a host inside `notify_from` that
/// `commits` or not.
fn slot_rules(
    picked: Picked,
    read: Option<&Received>,
    commits: bool,
    slots: &[super::Notified],
) -> Result<(), String> {
    if slots.len() > 1 {
        return Err(format!("one NOTIFY left {} slots", slots.len()));
    }
    let sender = (picked.who == Who::Primary).then(|| SocketAddr::from((PRIMARY, 53)));
    if let Some(slot) = slots.first() {
        let known = ["corp-test", "copy-test", "odd", "key-test"].contains(&slot.zone().as_str());
        if !known || !slot.check() || slot.sender() != sender {
            return Err(format!("a slot of the wrong shape: {slot:?}"));
        }
    }
    // The serial that the zone at the name holds, found as the service finds it, so the case of
    // the letters of the name does not count.
    let needs = read.is_some_and(|read| {
        let held = zones()
            .at_apex(read.apex())
            .and_then(|zone| zone.held_soa().map(|soa| soa.serial));
        read.serial().is_none() || read.serial() != held
    });
    if commits && needs && slots.is_empty() {
        return Err(String::from(
            "a NOTIFY that commits and needs a check left no slot",
        ));
    }
    if !needs && !slots.is_empty() {
        return Err(String::from("a NOTIFY with the held serial left a slot"));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A NOTIFY of `apex` with these flags, an optional hint, an optional OPT record of the upper
    /// bits of a code and a version, and a TSIG record where `signed`.
    fn notify(
        flags: u16,
        apex: &str,
        hint: Option<u32>,
        opt: Option<(u8, u8)>,
        signed: bool,
    ) -> Vec<u8> {
        crate::notify::tests::Ask {
            flags,
            serial: hint,
            opt,
            tsig: signed,
            ..crate::notify::tests::Ask::of(apex)
        }
        .bytes()
    }

    /// `query` with a TSIG record of a key that the service does not hold, with MAC Size 0, which
    /// the TSIG step refuses with BADKEY.
    fn of_a_stranger_key(mut query: Vec<u8>) -> Vec<u8> {
        let record = dns_proto::tsig::Tsig::new(
            Name::from_text("key.").unwrap(),
            Name::from_text("hmac-sha256.").unwrap(),
            1,
            300,
            0xbeef,
        )
        .unwrap();
        dns_proto::tsig::append(&mut query, &record).unwrap();
        query
    }

    /// `query` behind the control byte `control` and the limit 1232.
    fn input(control: u8, query: &[u8]) -> Vec<u8> {
        let mut data = vec![control, 0x04, 0xd0];
        data.extend_from_slice(query);
        data
    }

    /// The seeds of the mode, each a name this test names: `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p
    /// pipeline seeds` writes them to `fuzz/seeds/pipeline/`, and each passes the checks here. The
    /// control bytes: 0 is UDP from the primary, 1 TCP from the primary, 2 TLS, 5 UDP from a host
    /// inside `notify_from`, 10 UDP from a stranger, 11 TCP from a stranger, 15 UDP from the load
    /// balancer for the primary, and 90 UDP to the service with no slots.
    fn seeds() -> Vec<(&'static str, Vec<u8>)> {
        let ok = || notify(0x2400, "corp.test", Some(5), None, false);
        let pointer = [
            0xbe, 0xef, 0x24, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 5, 0, 6, 0, 1,
        ];
        vec![
            ("notify-primary-udp", input(0, &ok())),
            ("notify-primary-tcp", input(1, &ok())),
            ("notify-primary-tls", input(2, &ok())),
            ("notify-inside-udp", input(5, &ok())),
            ("notify-stranger-udp", input(10, &ok())),
            ("notify-stranger-tcp", input(11, &ok())),
            ("notify-relayed-udp", input(15, &ok())),
            ("notify-bare-udp", input(90, &ok())),
            (
                "notify-response",
                input(1, &notify(0xa400, "corp.test", None, None, false)),
            ),
            (
                "notify-rd",
                input(11, &notify(0x2500, "corp.test", None, None, false)),
            ),
            (
                "notify-extended-code",
                input(1, &notify(0x2400, "corp.test", None, Some((1, 0)), false)),
            ),
            (
                "notify-edns-version",
                input(0, &notify(0x2400, "corp.test", None, Some((0, 1)), false)),
            ),
            (
                "notify-signed",
                input(1, &notify(0x2400, "corp.test", None, None, true)),
            ),
            (
                "notify-held-hint",
                input(0, &notify(0x2400, "copy.test", Some(7), None, false)),
            ),
            (
                "notify-held-hint-case",
                input(0, &notify(0x2400, "COPY.TEST", Some(7), None, false)),
            ),
            ("notify-commit-no-answer", input(0, &pointer)),
            (
                "notify-badkey-versioned-udp",
                input(
                    0,
                    &of_a_stranger_key(notify(0x2400, "corp.test", None, Some((0, 1)), false)),
                ),
            ),
            (
                "notify-badkey-versioned-tcp",
                input(
                    1,
                    &of_a_stranger_key(notify(0x2400, "corp.test", None, Some((0, 1)), false)),
                ),
            ),
            (
                "notify-key-unsigned-udp",
                input(0, &notify(0x2400, "key.test", None, Some((0, 0)), false)),
            ),
            (
                "notify-key-unsigned-tcp",
                input(1, &notify(0x2400, "KEY.TEST", None, Some((0, 0)), false)),
            ),
            ("notify-key-stale-udp", input(0, &signed_at(1))),
            ("notify-key-stale-tcp", input(1, &signed_at(1))),
            ("notify-key-signed-udp", input(0, &signed_at(NOW))),
            ("notify-key-signed-tcp", input(1, &signed_at(NOW))),
            ("notify-key-edge-tcp", input(1, &signed_at(NOW - 300))),
            ("notify-key-past-edge-tcp", input(1, &signed_at(NOW - 301))),
            (
                "notify-key-signed-other-id-tcp",
                input(1, &with_id(signed_at(NOW), 0x5a5a)),
            ),
            ("notify-key-signed-stranger-tcp", input(11, &signed_at(NOW))),
            (
                "notify-key-past-edge-other-id-tcp",
                input(1, &with_id(signed_at(NOW - 301), 0x5a5a)),
            ),
            ("notify-key-signed-tls", input(2, &signed_at(NOW))),
        ]
    }

    /// `query` with the header ID `id`, which its signature does not cover: the MAC takes the
    /// Original ID of the record in its place.
    fn with_id(mut query: Vec<u8>, id: u16) -> Vec<u8> {
        query[..2].copy_from_slice(&id.to_be_bytes());
        query
    }

    /// A NOTIFY of `key.test` with no hint, signed by [`KEY`] at `at`, the seconds since 1970.
    fn signed_at(at: u64) -> Vec<u8> {
        let mut query = notify(0x2400, "key.test", None, None, false);
        let key = Arc::new(key().unwrap());
        tadoru_core::tsig::TsigAsked::sign(&mut query, key, at).unwrap();
        query
    }

    /// The seed of `name`, as the mode reads it.
    fn seed(name: &str) -> Vec<u8> {
        seeds()
            .into_iter()
            .find(|(seed, _)| *seed == name)
            .map(|(_, data)| data)
            .unwrap()
    }

    /// What the service answers to the seed `name`: the query, its answer, its code and the
    /// verdict of the step on it.
    #[cfg(debug_assertions)]
    async fn answered(name: &str) -> (Vec<u8>, Vec<u8>, Rcode, Verdict) {
        let data = seed(name);
        let (picked, query) = notify_input(&data).unwrap();
        let (response, out, _wake, _service) = ran(picked, query).await.unwrap().unwrap();
        assert_eq!(response, Response::Answered, "{name}");
        let rcode = Message::parse(&out).unwrap().rcode();
        let verdict = Verdict::of(query, picked.transport);
        (query.to_vec(), out, rcode, verdict)
    }

    /// The TSIG record of `out`, which must carry one.
    #[cfg(debug_assertions)]
    fn record_of(out: &[u8]) -> dns_proto::tsig::Tsig<'static> {
        dns_proto::tsig::find(out)
            .unwrap()
            .unwrap()
            .record()
            .clone()
            .into_owned()
    }

    /// The signed answers of the seeds meet the rules of their record: a NOERROR of the primary, a
    /// REFUSED of a stranger over TCP and an answer to a header ID other than the Original ID each
    /// check with the key, and a BADTIME names the key and its error, the other ID included.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_signed_answer_checks_with_the_key_of_the_request() {
        for (name, code, error) in [
            ("notify-key-signed-udp", Rcode::NOERROR, TsigError::NOERROR),
            ("notify-key-signed-tcp", Rcode::NOERROR, TsigError::NOERROR),
            (
                "notify-key-signed-other-id-tcp",
                Rcode::NOERROR,
                TsigError::NOERROR,
            ),
            (
                "notify-key-signed-stranger-tcp",
                Rcode::REFUSED,
                TsigError::NOERROR,
            ),
            (
                "notify-key-past-edge-tcp",
                Rcode::NOTAUTH,
                TsigError::BADTIME,
            ),
            (
                "notify-key-past-edge-other-id-tcp",
                Rcode::NOTAUTH,
                TsigError::BADTIME,
            ),
        ] {
            let (query, out, rcode, verdict) = answered(name).await;
            assert_eq!(rcode, code, "{name}");
            assert_eq!(record_of(&out).error(), error, "{name}");
            assert_eq!(
                signature_rules(&query, &out, rcode, &verdict),
                Ok(()),
                "{name}"
            );
        }
    }

    /// `out` with one octet of the MAC of its TSIG record changed. The record ends with the MAC,
    /// the Original ID, the Error and an Other Len of 0.
    #[cfg(debug_assertions)]
    fn with_a_changed_mac(mut out: Vec<u8>) -> Vec<u8> {
        assert!(record_of(&out).other_data().is_empty());
        let at = out.len() - 7;
        out[at] ^= 0x01;
        out
    }

    /// The checks refuse a NOERROR whose MAC does not check, and name the fault.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_changed_octet_of_the_mac_fails_the_checks() {
        let data = seed("notify-key-signed-tcp");
        let (picked, query) = notify_input(&data).unwrap();
        let (response, out, wake, _service) = ran(picked, query).await.unwrap().unwrap();
        let failed = checked(picked, query, response, &with_a_changed_mac(out), &wake);
        assert!(
            failed
                .as_ref()
                .is_err_and(|failure| failure.contains("does not check")),
            "{failed:?}"
        );
    }

    /// The checks refuse a signed REFUSED of a stranger over TCP whose MAC does not check, so the
    /// rules of the record reach an answer that is no NOERROR, before the rules of a stranger.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_changed_mac_on_a_signed_refused_fails_the_checks() {
        let data = seed("notify-key-signed-stranger-tcp");
        let (picked, query) = notify_input(&data).unwrap();
        let (response, out, wake, _service) = ran(picked, query).await.unwrap().unwrap();
        let failed = checked(picked, query, response, &with_a_changed_mac(out), &wake);
        assert!(
            failed
                .as_ref()
                .is_err_and(|failure| failure.contains("does not check")),
            "{failed:?}"
        );
    }

    /// The checks refuse a TSIG record on an answer to a request that carries none.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_record_on_an_answer_to_an_unsigned_request_fails_the_checks() {
        let (query, unsigned, rcode, verdict) = answered("notify-key-unsigned-tcp").await;
        assert_eq!(signature_rules(&query, &unsigned, rcode, &verdict), Ok(()));
        let (_, signed, _, _) = answered("notify-key-signed-tcp").await;
        let failed = signature_rules(&query, &signed, rcode, &verdict);
        assert!(
            failed
                .as_ref()
                .is_err_and(|failure| failure.contains("no signature covers")),
            "{failed:?}"
        );
    }

    /// The signed REFUSED of a NOTIFY over DNS over TLS whose MAC does not check fails the checks,
    /// so the rules of the record run before the rule of an encrypted transport ends them.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_changed_mac_over_tls_fails_the_checks() {
        let data = seed("notify-key-signed-tls");
        let (picked, query) = notify_input(&data).unwrap();
        let (response, out, wake, _service) = ran(picked, query).await.unwrap().unwrap();
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::REFUSED);
        let failed = checked(picked, query, response, &with_a_changed_mac(out), &wake);
        assert!(
            failed
                .as_ref()
                .is_err_and(|failure| failure.contains("does not check")),
            "{failed:?}"
        );
    }

    /// `out` with its TSIG record replaced by `record`.
    #[cfg(debug_assertions)]
    fn with_record(out: &[u8], record: &dns_proto::tsig::Tsig<'_>) -> Vec<u8> {
        let found = dns_proto::tsig::find(out).unwrap().unwrap();
        let mut changed = dns_proto::tsig::without(&found);
        dns_proto::tsig::append(&mut changed, record).unwrap();
        changed
    }

    /// The signed BADTIME of a request past the edge of its window fails the checks where its MAC
    /// is empty, where its error reads BADTRUNC, and where its Other Data holds another time. Each
    /// of the three would pass the check of a client, which stops at the error.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_signed_refusal_whose_record_changed_fails_the_checks() {
        let (query, out, rcode, verdict) = answered("notify-key-past-edge-tcp").await;
        assert_eq!(signature_rules(&query, &out, rcode, &verdict), Ok(()));
        let record = record_of(&out);
        for (what, changed) in [
            ("an empty MAC", record.clone().with_mac(Vec::new())),
            ("BADTRUNC", record.clone().with_error(TsigError::BADTRUNC)),
            (
                "another time",
                record.clone().with_other_data(vec![0, 0, 0, 0, 0, 1]),
            ),
        ] {
            let failed = signature_rules(&query, &with_record(&out, &changed), rcode, &verdict);
            assert!(failed.is_err(), "{what} passed");
        }
    }

    /// The BADKEY of a key that the service does not hold carries the record of the request with
    /// its error and an empty MAC. The same answer fails the checks with BADSIG in its record, with
    /// a MAC of one octet, with another key name, with Other Data, or with another Time Signed.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn an_unsigned_refusal_carries_the_record_of_its_request() {
        let (query, out, rcode, verdict) = answered("notify-badkey-versioned-tcp").await;
        assert_eq!(rcode, Rcode::NOTAUTH);
        assert_eq!(signature_rules(&query, &out, rcode, &verdict), Ok(()));
        let found = dns_proto::tsig::find(&out).unwrap().unwrap();
        let asked = found.record();
        let other = |name: &str| {
            dns_proto::tsig::Tsig::new(
                Name::from_text(name).unwrap(),
                asked.algorithm().clone().into_owned(),
                asked.time_signed(),
                asked.fudge(),
                asked.original_id(),
            )
            .unwrap()
            .with_error(TsigError::BADKEY)
        };
        for record in [
            found.record().clone().with_error(TsigError::BADSIG),
            found.record().clone().with_mac(vec![1]),
            other("another.key."),
            found
                .record()
                .clone()
                .into_owned()
                .with_other_data(vec![0; 6]),
            dns_proto::tsig::Tsig::new(
                asked.name().clone().into_owned(),
                asked.algorithm().clone().into_owned(),
                asked.time_signed() + 1,
                asked.fudge(),
                asked.original_id(),
            )
            .unwrap()
            .with_error(TsigError::BADKEY),
        ] {
            let mut changed = dns_proto::tsig::without(&found);
            dns_proto::tsig::append(&mut changed, &record).unwrap();
            let failed = signature_rules(&query, &changed, rcode, &verdict);
            assert!(
                failed
                    .as_ref()
                    .is_err_and(|failure| failure.contains("came with the record")),
                "{failed:?}"
            );
        }
    }

    /// The signed seeds of `key.test`, from the primary: the one of [`NOW`] over UDP and TCP, and
    /// the one at the edge of the window, 300 seconds before it, reach the commit, and the checks
    /// pass. The one a second past the edge gets BADTIME, signed, and commits nothing, and the
    /// checks pass too. The service and the oracle read the one second [`NOW`], so no read of the
    /// clock between them can move a verdict. Break: the oracle reads the wall clock again.
    #[tokio::test]
    async fn the_signed_seeds_meet_the_window_at_its_edge() {
        for (name, commits) in [
            ("notify-key-signed-udp", true),
            ("notify-key-signed-tcp", true),
            ("notify-key-edge-tcp", true),
            ("notify-key-past-edge-tcp", false),
        ] {
            let data = seed(name);
            let (picked, query) = notify_input(&data).unwrap();
            let (response, out, wake, _service) = ran(picked, query).await.unwrap().unwrap();
            assert_eq!(response, Response::Answered, "{name}");
            assert_eq!(wake.pending(), usize::from(commits), "{name}");
            if !commits {
                let refused = crate::tests::tsig::refusal_of(&out);
                let badtime = Some(dns_proto::tsig::TsigError::BADTIME);
                assert_eq!(refused, (Rcode::NOTAUTH, badtime, true), "{name}");
            }
            assert_eq!(
                checked(picked, query, response, &out, &wake),
                Ok(()),
                "{name}"
            );
        }
    }

    /// The checks refuse a commit of an unsigned NOTIFY of `key.test`: a service whose zone names
    /// no key commits it, and the checks fail on it. The control: the service of the mode refuses
    /// it, and passes. Break: the oracle takes an unsigned NOTIFY for every zone.
    #[tokio::test]
    async fn the_checks_refuse_an_unsigned_commit_for_a_zone_with_a_key() {
        let data = input(1, &notify(0x2400, "key.test", None, None, false));
        let (picked, query) = notify_input(&data).unwrap();
        assert_eq!(notify_for_fuzzing(&data).await, Some(Ok(())));
        let open =
            zone::Zone::unloaded(
                zone::ZoneId::new("key-test").unwrap(),
                Name::from_text("key.test").unwrap(),
            )
            .with_overrides(zone::Overrides::default().with_notifiers(
                zone::Notifiers::new(vec![SocketAddr::from((PRIMARY, 53))], None),
            ));
        let (notifies, wake) = Notifies::new();
        let service = DnsService::new()
            .built_with(Settings {
                zones: Arc::new(zone::Zones::new(vec![open], zone::Served::Upstream).unwrap()),
                rates: tadoru_core::RateLimits::off(),
                ..Settings::default()
            })
            .with_notifies(notifies);
        let ctx = QueryContext::new(
            crate::PeerAddress::new(SocketAddr::from((PRIMARY, 40000))).unwrap(),
            SocketAddr::from(([192, 0, 2, 10], 53)),
            Transport::Tcp,
            1232,
            Relays::PLAIN,
        );
        let mut out = Vec::new();
        let Streamed::Once(response) = service.handle_stream(query, ctx, &mut out).await else {
            panic!("a NOTIFY is no transfer");
        };
        assert_eq!(wake.pending(), 1, "the open zone commits");
        assert!(checked(picked, query, response, &out, &wake).is_err());
    }

    /// The oracle requires the refusal of the TSIG step for a NOTIFY of the primary over TCP: the
    /// answer of the service passes, and the same answer with REFUSED in place of NOTAUTH fails.
    /// Break: the oracle only allows the refusal before BADVERS, and requires nothing.
    #[tokio::test]
    async fn the_oracle_requires_the_refusal_of_an_allowed_notify() {
        let data = input(
            1,
            &of_a_stranger_key(notify(0x2400, "corp.test", None, None, false)),
        );
        assert_eq!(notify_for_fuzzing(&data).await, Some(Ok(())));
        let (picked, query) = notify_input(&data).expect("of the mode");
        let (_, wake) = Notifies::new();
        let mut refused = query.to_vec();
        refused[2] |= 0x80;
        refused[3] = (refused[3] & 0xf0) | 5;
        let failed = checked(picked, query, Response::Answered, &refused, &wake);
        assert!(
            failed.is_err_and(|failure| failure.contains("in place of")),
            "REFUSED passed in place of the refusal of the step"
        );
    }

    #[tokio::test]
    async fn notify_seeds_keep_the_rules() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/pipeline");
        for (name, data) in seeds() {
            assert!(notify_input(&data).is_some(), "{name} is of the mode");
            let checked = notify_for_fuzzing(&data).await.expect("of the mode");
            assert_eq!(checked, Ok(()), "{name}");
            let path = dir.join(name);
            if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
                std::fs::write(&path, &data).expect("a seed");
            }
            let held = std::fs::read(&path).unwrap_or_default();
            assert_eq!(
                held, data,
                "{name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p pipeline seeds"
            );
        }
    }

    /// The checks refuse a BADVERS to a NOTIFY that commits where no wake and no slot came with it:
    /// the answer of the service with its wake passes, and the same answer with a wake that saw
    /// nothing fails.
    #[tokio::test]
    async fn badvers_with_no_wake_and_no_slot_fails_the_checks() {
        let data = input(0, &notify(0x2400, "corp.test", None, Some((0, 1)), false));
        let (picked, query) = notify_input(&data).unwrap();
        let (notifies, wake) = Notifies::new();
        let service = DnsService::new()
            .built_with(Settings {
                zones: zones(),
                rates: tadoru_core::RateLimits::off(),
                ..Settings::default()
            })
            .with_notifies(notifies);
        let ctx = QueryContext::new(
            crate::PeerAddress::new(SocketAddr::from((PRIMARY, 40000))).unwrap(),
            SocketAddr::from(([192, 0, 2, 10], 53)),
            Transport::Udp,
            1232,
            Relays::PLAIN,
        );
        let mut out = Vec::new();
        let response = service.handle(query, ctx, &mut out).await;
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::BADVERS);
        let (_ends, saw_nothing) = Notifies::new();
        let refused = checked(picked, query, response, &out, &saw_nothing);
        assert_eq!(
            refused,
            Err(format!(
                "a NOTIFY that commits got {:?} and no wake",
                Some(Rcode::BADVERS)
            ))
        );
        assert_eq!(checked(picked, query, response, &out, &wake), Ok(()));
    }

    /// The checks refuse a slot that an encrypted NOTIFY left with no wake: here a slot of a commit
    /// over TCP whose wake was seen, read back as if a NOTIFY over DoT had left it beside its
    /// REFUSED. The control: the same answer with no slot passes. Break: the encrypted branch reads
    /// no slot.
    #[tokio::test]
    async fn the_checks_refuse_a_slot_of_an_encrypted_notify() {
        let (_, query, out, mut wake, _service) = committed_over_tcp(Some((0, 0))).await;
        assert_eq!(wake.pending(), 1, "the commit wakes the refresh");
        tokio::time::timeout(std::time::Duration::from_secs(5), wake.woken())
            .await
            .expect("the wake that waits")
            .unwrap();
        assert_eq!(wake.pending(), 0);
        let mut refused = Message::parse(&out).unwrap().into_owned();
        refused.set_rcode(Rcode::REFUSED);
        refused.flags = refused.flags.with_authoritative(false);
        let mut answer = Vec::new();
        refused.write(&mut answer).unwrap();
        let data = input(2, &query);
        let (picked, query) = notify_input(&data).unwrap();
        assert_eq!(picked.transport, Transport::Tls);
        let failed = checked(picked, query, Response::Answered, &answer, &wake);
        assert!(
            failed.as_ref().is_err_and(|why| why.contains("1 slots")),
            "{failed:?}"
        );
        let (_, empty) = Notifies::new();
        assert_eq!(
            checked(picked, query, Response::Answered, &answer, &empty),
            Ok(())
        );
    }

    /// A NOTIFY of `corp.test` from the primary over TCP, with an OPT record of `opt`, as the
    /// service answers it: what the input picks, the request, the answer and the wake, and the
    /// service, which holds the other end of the wake.
    async fn committed_over_tcp(
        opt: Option<(u8, u8)>,
    ) -> (Picked, Vec<u8>, Vec<u8>, NotifyWake, DnsService) {
        let data = input(1, &notify(0x2400, "corp.test", None, opt, false));
        let (picked, query) = notify_input(&data).unwrap();
        let (notifies, wake) = Notifies::new();
        let service = DnsService::new()
            .built_with(Settings {
                zones: zones(),
                rates: tadoru_core::RateLimits::off(),
                ..Settings::default()
            })
            .with_notifies(notifies);
        let ctx = QueryContext::new(
            crate::PeerAddress::new(SocketAddr::from((PRIMARY, 40000))).unwrap(),
            SocketAddr::from(([192, 0, 2, 10], 53)),
            Transport::Tcp,
            1232,
            Relays::PLAIN,
        );
        let mut out = Vec::new();
        let Streamed::Once(response) = service.handle_stream(query, ctx, &mut out).await else {
            panic!("a NOTIFY is no transfer");
        };
        assert_eq!(response, Response::Answered);
        (picked, query.to_vec(), out, wake, service)
    }

    /// A NOTIFY that commits over TCP always gets an answer: the checks refuse no answer there.
    /// The control: the answer that the service wrote passes.
    #[tokio::test]
    async fn a_commit_over_tcp_with_no_answer_fails_the_checks() {
        let (picked, query, _, wake, _service) = committed_over_tcp(None).await;
        let refused = checked(picked, &query, Response::Drop, &[], &wake);
        assert_eq!(
            refused,
            Err(format!("a NOTIFY that commits got {:?}", None::<Rcode>))
        );
        let (picked, query, out, wake, _service) = committed_over_tcp(None).await;
        assert_eq!(
            checked(picked, &query, Response::Answered, &out, &wake),
            Ok(())
        );
    }

    /// BADVERS to a NOTIFY of EDNS version 0 fails the checks, though it committed. The control:
    /// the NOERROR that the service wrote passes.
    #[tokio::test]
    async fn badvers_to_version_0_fails_the_checks() {
        let (picked, query, out, wake, _service) = committed_over_tcp(Some((0, 0))).await;
        let mut badvers = Message::parse(&out).unwrap().into_owned();
        assert_eq!(badvers.rcode(), Rcode::NOERROR);
        badvers.set_rcode(Rcode::BADVERS);
        let mut wrong = Vec::new();
        badvers.write(&mut wrong).unwrap();
        let refused = checked(picked, &query, Response::Answered, &wrong, &wake);
        assert_eq!(
            refused,
            Err(String::from(
                "BADVERS to a request of EDNS version 0 or none"
            ))
        );
        let (picked, query, out, wake, _service) = committed_over_tcp(Some((0, 0))).await;
        assert_eq!(
            checked(picked, &query, Response::Answered, &out, &wake),
            Ok(())
        );
    }

    /// An answer other than BADVERS to a NOTIFY of EDNS version 1 fails the checks: here the
    /// BADVERS of the service, rewritten to NOERROR with AA. The control: the BADVERS itself
    /// passes.
    #[tokio::test]
    async fn noerror_to_version_1_fails_the_checks() {
        let (picked, query, out, wake, _service) = committed_over_tcp(Some((0, 1))).await;
        let mut noerror = Message::parse(&out).unwrap().into_owned();
        assert_eq!(noerror.rcode(), Rcode::BADVERS);
        noerror.set_rcode(Rcode::NOERROR);
        noerror.flags = noerror.flags.with_authoritative(true);
        let mut wrong = Vec::new();
        noerror.write(&mut wrong).unwrap();
        let refused = checked(picked, &query, Response::Answered, &wrong, &wake);
        assert_eq!(
            refused,
            Err(format!(
                "{:?} to a request of an EDNS version other than 0",
                Some(Rcode::NOERROR)
            ))
        );
        let (picked, query, out, wake, _service) = committed_over_tcp(Some((0, 1))).await;
        assert_eq!(
            checked(picked, &query, Response::Answered, &out, &wake),
            Ok(())
        );
    }

    /// A NOTIFY over UDP of `copy.test`, from a sender that the zone allows, with a TSIG record in
    /// its answer section, commits nothing. The fuzz smoke saved it. The TSIG step refuses the
    /// record in that section, and over UDP the unsigned refusal goes out as nothing, so the
    /// request wakes nothing and the checks pass. Break: the oracle counts a commit of a request
    /// that the step refuses.
    #[tokio::test]
    async fn a_notify_with_a_tsig_record_in_its_answers_commits_nothing() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fuzz/regressions/pipeline/notify-tsig-in-answers");
        let data = std::fs::read(&path).unwrap();
        let (picked, query) = notify_input(&data).unwrap();
        assert_ne!(picked.who, Who::Stranger);
        assert!(
            crate::transfer::fuzzing::step_refusal(query, Transport::Udp).is_some(),
            "the TSIG step refuses the record in the answer section"
        );
        assert_eq!(notify_for_fuzzing(&data).await, Some(Ok(())));
    }

    /// The pointer seed commits and gets no answer over UDP, the case of a commit with no answer.
    #[tokio::test]
    async fn the_pointer_seed_commits_with_no_answer() {
        let (_, data) = seeds()
            .into_iter()
            .find(|(name, _)| *name == "notify-commit-no-answer")
            .unwrap();
        let (picked, query) = notify_input(&data).unwrap();
        assert_eq!(picked.who, Who::Primary);
        let (notifies, wake) = Notifies::new();
        let service = DnsService::new()
            .built_with(Settings {
                zones: zones(),
                rates: tadoru_core::RateLimits::off(),
                ..Settings::default()
            })
            .with_notifies(notifies);
        let ctx = QueryContext::new(
            crate::PeerAddress::new(SocketAddr::from((PRIMARY, 40000))).unwrap(),
            SocketAddr::from(([192, 0, 2, 10], 53)),
            Transport::Udp,
            1232,
            Relays::PLAIN,
        );
        let mut out = Vec::new();
        assert_eq!(service.handle(query, ctx, &mut out).await, Response::Drop);
        assert_eq!(wake.pending(), 1);
        assert_eq!(wake.take().len(), 1);
    }
}
