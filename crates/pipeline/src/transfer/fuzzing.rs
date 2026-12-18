//! The stream mode of the fuzz target `pipeline`: a query goes
//! through `DnsService::handle_stream`, the entry of a stream transport, and the answer is checked
//! here, so `cargo test` runs the seeds through the same checks as the target.
//!
//! An input is three control bytes, then the query, as the target reads every input. The first
//! byte picks the transport by [`super::fuzz_control`]: modulo 5 below 250, and DoH on HTTP/3 from 250,
//! which this mode leaves to the mode of `handle`. An input of the stream mode is a query that is not an update,
//! over TCP or TLS, whose first byte divided by 5 is odd. Divided by 10, an odd byte sends the
//! query from a stranger, 198.51.100.7, and an even one from 192.168.0.1, which the transfer rule
//! of `home.arpa` names. Divided by 20, an odd byte opens the gate `Settings::ixfr` to
//! `Incremental` over the zones of [`ixfr`], whose lists hold differences, and takes UDP too,
//! through `DnsService::handle`. That half builds with
//! debug assertions alone, as the strict apply of `zone::testing` does, and every fuzz build has
//! them. The checks with the gate shut:
//!
//! - A query whose TSIG record the TSIG step refuses gets the refusal of the step
//!   ([`refusal_for_fuzzing`]), whatever the rest of it says, the parse and the shape of a transfer
//!   included. The service holds no key, so a refusal is FORMERR with no record or BADKEY with an
//!   unsigned record. It copies the first question where its name is in full after the header,
//!   and else carries none. It is never padded, and over UDP it is no longer than its query.
//! - A query that does not read gets no answer. Every answer keeps the rules of
//!   [`answer_for_fuzzing`], which the mode of `handle` checks too: the query was no response, and
//!   the answer reads, carries the QR bit, copies the ID and the question, fits the budget of a
//!   datagram, and is padded as its transport asks.
//! - A stranger never gets a transfer. A transfer query from a stranger, of the shape that the
//!   pipeline decides as a transfer, gets REFUSED, FORMERR or BADVERS, with every section of
//!   records empty. Its answer equals the answer to the same query for a name outside every zone,
//!   [`OUTSIDE`]: the same header bits, the same code, and the same EDNS record, its options and
//!   the text of each Extended DNS Error included, padding aside. So it learns nothing of the
//!   zone.
//! - A transfer comes only over TCP, for the apex in any case, of type AXFR or IXFR, to the named
//!   client. Its messages read back through `Reader`, in the mode of the question, to the records
//!   of `Zone::transfer_order`, in order, and the stream gives nothing after the message that ends
//!   it. An IXFR gets one only from a serial behind the zone, or 2^31 away.
//! - An IXFR at the serial of the zone, or ahead of it, gets one message, which reads as current,
//!   with the SOA of the zone. An AXFR never gets a single NOERROR message.
//! - The fixture holds three secondaries beside `home.arpa`, each open to a transfer from the named
//!   client: `copy.test`, the copy of a secondary whose deadline is a day ahead, `corp.test`, which
//!   holds no copy, and `gone.test`, whose copy expired. A transfer comes only of `home.arpa` or
//!   of `copy.test`, and reads back to the records of that zone. Its first message carries EDNS
//!   EXPIRE where the query asked for it with no data, and only there: the EXPIRE field of the SOA
//!   of `home.arpa`, and at most a day for the copy. Every message carries an OPT record where the
//!   query had one, and none where it did not: version 0, the payload size of the server, the DO
//!   bit of the query, EXPIRE in the first alone, and no other option but padding. `wide.test`
//!   spreads a transfer over several messages. A
//!   transfer query for a name at or below `corp.test` or `gone.test` gets no transfer, no
//!   NOERROR and no AA. One over TCP from the named client at the apex of either, past the checks
//!   of its shape, gets SERVFAIL.
//!
//! With the gate open, the rules of every answer and of a stranger hold as above, and [`ixfr`]
//! holds the answer that each query of the named client must get.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use dns_proto::Serial;
use dns_proto::transfer::{Limits, Mode, Reader, Step, Transferred};
use dns_proto::{
    Class, Header, MAX_MESSAGE_LEN, Message, MessageKind, Name, Opcode, PADDING, Padding, RData,
    Rcode, RecordType,
};

use super::{HTTP3_FROM, fuzz_control};
use crate::{DnsService, Ended, QueryContext, Relays, Response, Stop, Streamed, Transport};
use tadoru_core::TsigKeys;
use tadoru_core::tsig::{Judged, Replays, TsigRefusal};

/// The client that the transfer rule of `home.arpa` names.
const NAMED: [u8; 4] = [192, 168, 0, 1];

/// A client that no rule names.
const STRANGER: [u8; 4] = [198, 51, 100, 7];

/// A name that no zone of the fixture holds, and no zone that this build serves itself: the name of
/// the refusal that a stranger's answer must equal.
const OUTSIDE: &str = "outside.zone-fuzz.net";

/// What the stream entry did with an input, for the seeds to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// No answer.
    Silent,
    /// One message, with this code.
    Once(Rcode),
    /// A transfer, read back whole.
    Transfer,
    /// A transfer of differences, read back and applied strictly. Only the half of [`ixfr`] gives
    /// it, which a build without debug assertions leaves out.
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    Incremental,
}

#[cfg(debug_assertions)]
mod ixfr;

/// The zones that give a transfer to [`NAMED`]: `home.arpa`, a primary, and `copy.test`, the copy
/// of a secondary.
const SERVING: [&str; 3] = ["home.arpa", "copy.test", WIDE];

/// A zone open to [`NAMED`] whose transfer takes more than one message: [`WIDE_HOSTS`] hosts, each
/// with a text of 100 octets.
const WIDE: &str = "wide.test";

/// The hosts of [`WIDE`], which pass the aim of one message twice, under the limit of records of
/// the reader of the checks.
const WIDE_HOSTS: usize = 300;

/// The secondaries that answer no name: `corp.test` holds no copy, and the copy of `gone.test`
/// expired.
const STOPPED: [&str; 2] = ["corp.test", "gone.test"];

/// The EXPIRE field of the SOA of `home.arpa`, which the first message of its transfer gives.
const HOME_EXPIRE: u32 = 604_800;

/// The longest EDNS EXPIRE of a transfer of `copy.test`: its deadline is a day ahead when the
/// fixture is built.
const DAY: u32 = 86_400;

/// The transfer rule of every zone of the fixture: [`NAMED`] alone.
fn named_alone() -> Option<zone::TransferRules> {
    zone::TransferRule::new(vec![
        dns_proto::IpNet::parse("192.168.0.1")
            .unwrap_or_else(|| unreachable!("a range this module writes")),
    ])
    .and_then(|rule| zone::TransferRules::new(vec![rule]))
}

/// The id and the apex of the zone at `apex`.
fn named_zone(apex: &str) -> Option<(zone::ZoneId, Name<'static>)> {
    let id = zone::ZoneId::new(&apex.replace('.', "-")).ok()?;
    Some((id, Name::from_text(apex)?))
}

/// The values of a secondary of `192.0.2.53` that [`NAMED`] alone may ask and transfer.
fn of_a_secondary() -> zone::Overrides {
    let named = dns_proto::IpNet::parse("192.168.0.1")
        .unwrap_or_else(|| unreachable!("a range this module writes"));
    let primaries = vec![SocketAddr::from(([192, 0, 2, 53], 53))];
    zone::Overrides::new(None, None, Some(vec![named]))
        .with_transfer(named_alone())
        .with_notifiers(zone::Notifiers::new(primaries, None))
}

/// The secondary at `apex` as `config` puts it in a set: the copy of a transfer of a small zone,
/// with the values of [`of_a_secondary`], and answering by a deadline a day ahead. The EXPIRE field
/// of its SOA is two weeks, which no answer of the copy gives.
fn copy_of(apex: &str) -> Option<zone::Zone> {
    let text = format!(
        "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( 7 3600 600 1209600 300 )\n\
         @ IN NS ns.{apex}.\nns IN A 192.0.2.7\nwww IN A 192.0.2.80\n"
    );
    let (id, name) = named_zone(apex)?;
    let sent = zone::Zone::read(id.clone(), name.clone(), &text).ok()?;
    let mut records: Vec<_> = sent.transfer_order().cloned().collect();
    // The closing SOA is the opening one again.
    records.pop();
    let served = zone::Zone::unloaded(id.clone(), name.clone()).with_overrides(of_a_secondary());
    let deadline = zone::copy::CopyDeadline::new(
        std::time::SystemTime::now() + std::time::Duration::from_secs(DAY.into()),
    );
    let copy = zone::copy::Copy::whole(id, name, records).ok()?;
    Some(
        copy.with_values_of(&served)
            .with_deadline(&deadline)
            .into_zone(),
    )
}

/// `home.arpa`, open to a transfer from [`NAMED`], and the three secondaries of the module
/// documentation, open to it too. Built once, because a zone per input would measure the reader of
/// a zone.
fn zones() -> Arc<zone::Zones> {
    static ZONES: OnceLock<Arc<zone::Zones>> = OnceLock::new();
    ZONES
        .get_or_init(|| {
            let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                        ns IN A 192.168.0.53\nnas IN A 192.168.0.10\n";
            let home = named_zone("home.arpa")
                .and_then(|(id, apex)| zone::Zone::read(id, apex, text).ok())
                .map(|read| {
                    read.with_overrides(
                        zone::Overrides::new(None, None, None).with_transfer(named_alone()),
                    )
                });
            let corp = named_zone("corp.test")
                .map(|(id, apex)| zone::Zone::unloaded(id, apex).with_overrides(of_a_secondary()));
            let mut wide_text = String::from(
                "$TTL 300\n@ IN SOA ns admin 1 3600 600 86400 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
            );
            for host in 0..WIDE_HOSTS {
                wide_text.push_str(&format!("h{host} IN TXT \"{}\"\n", "x".repeat(100)));
            }
            let wide = named_zone(WIDE)
                .and_then(|(id, apex)| zone::Zone::read(id, apex, &wide_text).ok())
                .map(|read| {
                    read.with_overrides(
                        zone::Overrides::new(None, None, None).with_transfer(named_alone()),
                    )
                });
            let held: Option<Vec<_>> =
                [home, copy_of("copy.test"), corp, copy_of("gone.test"), wide]
                    .into_iter()
                    .collect();
            let gone = named_zone("gone.test").map(|(id, _)| (id, Arc::from("expired")));
            Arc::new(
                held.and_then(|held| zone::Zones::new(held, zone::Served::Upstream).ok())
                    .zip(gone)
                    .map(|(set, gone)| set.with_stopped(&[gone]))
                    .unwrap_or_default(),
            )
        })
        .clone()
}

/// The zone of [`SERVING`] at `name`, with its apex.
fn serving<'z>(zones: &'z zone::Zones, name: &Name<'_>) -> Option<(&'z zone::Zone, Name<'static>)> {
    let apex = SERVING
        .into_iter()
        .filter_map(Name::from_text)
        .find(|apex| apex == name)?;
    Some((zones.at_apex(&apex)?.as_ref(), apex))
}

/// Whether `name` is at or below a zone of [`STOPPED`].
fn under_a_stopped(name: &Name<'_>) -> bool {
    STOPPED
        .into_iter()
        .filter_map(Name::from_text)
        .any(|apex| name.is_subdomain_of(&apex))
}

/// Whether `name` is the apex of a zone of [`STOPPED`].
fn at_a_stopped_apex(name: &Name<'_>) -> bool {
    STOPPED
        .into_iter()
        .filter_map(Name::from_text)
        .any(|apex| &apex == name)
}

/// Whether a transfer query of `qtype` gets past the checks of its shape and its OPT record, which
/// come before the zone: no record in the answer section and no additional record but OPT, an
/// authority section that is empty for AXFR and holds one SOA of the apex in class IN for IXFR,
/// and an OPT record of version 0 with no option of the client subnet.
fn well_shaped(request: &Message<'_>, qtype: RecordType) -> bool {
    let authorities = match (qtype, request.authorities.as_slice()) {
        (RecordType::IXFR, [record]) => {
            matches!(record.rdata, RData::Soa(_))
                && record.class == Class::IN
                && record.name == request.questions[0].name
        }
        (RecordType::IXFR, _) => false,
        _ => request.authorities.is_empty(),
    };
    authorities
        && request.answers.is_empty()
        && request.additionals.is_empty()
        && request.edns.as_ref().is_none_or(|edns| {
            edns.version == 0 && edns.options().all(|(code, _)| code != CLIENT_SUBNET)
        })
}

/// The code of the option of the client subnet (RFC 7871).
const CLIENT_SUBNET: u16 = 8;

/// The rules of the OPT record over each message of a transfer to `request`, the first included:
/// one where the request carried one and none where it did not, with version 0, the payload size
/// `payload` of the server where it is known, the DO bit of the request, EXPIRE in the first
/// message alone, and no other option but padding.
pub(super) fn opt_of_each_message(
    request: &Message<'_>,
    payload: Option<u16>,
    messages: &[Result<Vec<u8>, Stop>],
) -> Result<(), String> {
    for (place, message) in messages.iter().enumerate() {
        let Ok(message) = message else {
            continue;
        };
        let read = Message::parse(message)
            .map_err(|error| format!("a message of a transfer does not read: {error}"))?;
        let held = match (&request.edns, &read.edns) {
            (None, None) => true,
            (Some(asked), Some(edns)) => {
                edns.version == 0
                    && payload.is_none_or(|payload| edns.payload_size == payload)
                    && edns.dnssec_ok == asked.dnssec_ok
                    && edns.options().all(|(code, _)| {
                        code == PADDING || (place == 0 && code == dns_proto::EXPIRE)
                    })
            }
            _ => false,
        };
        if !held {
            return Err(format!(
                "message {place} of a transfer carries the OPT record {:?} to a request with {:?}",
                read.edns, request.edns
            ));
        }
    }
    Ok(())
}

/// The rules of EDNS EXPIRE over the first message of a transfer of the zone at `apex`, to
/// `request`.
fn expire_of_stream(
    request: &Message<'_>,
    apex: &Name<'_>,
    messages: &[Result<Vec<u8>, Stop>],
) -> Result<(), String> {
    let asked = crate::expire::asked(request);
    for message in messages.iter().take(1) {
        let Ok(message) = message else {
            continue;
        };
        let read = Message::parse(message)
            .map_err(|error| format!("a message of a transfer does not read: {error}"))?;
        let expire = read.edns.as_ref().and_then(dns_proto::Edns::expire);
        let home = Name::from_text("home.arpa").ok_or("the apex")?;
        let held = match (asked, expire) {
            (false, None) => true,
            (true, Some(dns_proto::Expire::Seconds(seconds))) if apex == &home => {
                seconds == HOME_EXPIRE
            }
            (true, Some(dns_proto::Expire::Seconds(seconds))) => seconds <= DAY,
            _ => false,
        };
        if !held {
            return Err(format!(
                "the first message of a transfer of {apex} carries EDNS EXPIRE {expire:?} to a \
                 query that asked {asked}"
            ));
        }
    }
    Ok(())
}

/// One input of the stream mode, as its control bytes read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Input<'a> {
    transport: Transport,
    /// From [`NAMED`], or from [`STRANGER`].
    named: bool,
    /// The gate `Settings::ixfr` is `Incremental`, over the zones of [`ixfr`].
    open: bool,
    /// With the gate open, the budget of a transfer is tight: the first byte divided by 40 is odd.
    /// Only the half of [`ixfr`] reads it, which a build without debug assertions leaves out.
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    tight: bool,
    server_limit: u16,
    query: &'a [u8],
}

/// The input of the stream mode in `data`, or `None` where it belongs to another mode of the
/// target. UDP is of this mode with the gate open alone.
fn stream_input(data: &[u8]) -> Option<Input<'_>> {
    let (&control, rest) = data.split_first()?;
    if control >= HTTP3_FROM {
        return None;
    }
    let server_limit = u16::from_be_bytes([*rest.first()?, *rest.get(1)?]);
    let query = rest.get(2..)?;
    let open = (control / 20) % 2 == 1;
    let transport = match control % 5 {
        0 if open => Transport::Udp,
        1 => Transport::Tcp,
        2 => Transport::Tls,
        _ => return None,
    };
    let update = Header::parse(query)
        .is_ok_and(|header| !header.is_response() && header.flags.opcode() == Opcode::UPDATE);
    if update || (control / 5) % 2 == 0 {
        return None;
    }
    Some(Input {
        transport,
        named: (control / 10) % 2 == 0,
        open,
        tight: open && (control / 40) % 2 == 1,
        server_limit,
        query,
    })
}

/// The checks of the module documentation, for the target: `None` where the input is not of the
/// stream mode, and the rule that failed otherwise.
pub async fn stream_for_fuzzing(data: &[u8]) -> Option<Result<(), String>> {
    Some(checked(data).await?.map(|_| ()))
}

/// The context of a query from `sender` over `transport`.
fn context(sender: [u8; 4], transport: Transport, server_limit: u16) -> Option<QueryContext> {
    let client = crate::PeerAddress::new(SocketAddr::from((sender, 53535)))?;
    let arrived_on = SocketAddr::from(([192, 0, 2, 53], 53));
    Some(QueryContext::new(
        client,
        arrived_on,
        transport,
        server_limit,
        Relays::PLAIN,
    ))
}

/// What `service` does with `query`: through `handle_stream` over a stream, and through `handle`,
/// the entry of a datagram, over UDP.
async fn entered(
    service: &DnsService,
    query: &[u8],
    context: QueryContext,
    out: &mut Vec<u8>,
) -> Streamed {
    match context.transport() {
        Transport::Udp => Streamed::Once(service.handle(query, context, out).await),
        _ => service.handle_stream(query, context, out).await,
    }
}

/// The checks of the module documentation, and what the stream entry did.
pub(crate) async fn checked(data: &[u8]) -> Option<Result<Outcome, String>> {
    let input = stream_input(data)?;
    if input.open {
        #[cfg(debug_assertions)]
        return Some(ixfr::checked(&input).await);
        #[cfg(not(debug_assertions))]
        return None;
    }
    let Input {
        transport,
        named,
        server_limit,
        query,
        ..
    } = input;
    let fixture = zones();
    // No ceiling of the policy, so the limit of the input alone decides, as before
    // `edns_answer_payload`.
    let service = DnsService::new()
        .with_zones(Arc::clone(&fixture))
        .with_answer_payload(u16::MAX)
        .open_to_every_address();
    let sender = if named { NAMED } else { STRANGER };
    let mut out = Vec::new();
    let streamed = entered(
        &service,
        query,
        context(sender, transport, server_limit)?,
        &mut out,
    )
    .await;
    let outside = match named {
        true => None,
        false => {
            let fresh = DnsService::new()
                .with_zones(zones())
                .with_answer_payload(u16::MAX)
                .open_to_every_address();
            outside_answer(&fresh, query, transport, server_limit).await
        }
    };
    let asked = Asked {
        transport,
        named,
        server_limit,
        query,
        outside: outside.as_deref(),
    };
    Some(check(&fixture, &asked, streamed, &out))
}

/// One input of the stream mode, read.
struct Asked<'a> {
    transport: Transport,
    named: bool,
    server_limit: u16,
    query: &'a [u8],
    /// What a stranger gets for the same query at [`OUTSIDE`], where the query asks a transfer.
    outside: Option<&'a [u8]>,
}

/// What a stranger gets from `service` over `transport` for `query` asked at [`OUTSIDE`] in place
/// of its name, where `query` reads and asks a transfer. The SOA of an IXFR that stands at the name
/// of the question moves with it, so the shape of the query stays the same.
async fn outside_answer(
    service: &DnsService,
    query: &[u8],
    transport: Transport,
    server_limit: u16,
) -> Option<Vec<u8>> {
    let mut request = Message::parse(query).ok()?;
    transfer_asked(&request)?;
    let outside = Name::from_text(OUTSIDE)?;
    let asked = std::mem::replace(&mut request.questions[0].name, outside.clone());
    for record in &mut request.authorities {
        if record.name == asked {
            record.name = outside.clone();
        }
    }
    let mut renamed = Vec::new();
    request.write(&mut renamed).ok()?;
    let context = context(STRANGER, transport, server_limit)?;
    let mut out = Vec::new();
    match entered(service, &renamed, context, &mut out).await {
        Streamed::Once(Response::Answered | Response::AnsweredThenClose) => Some(out),
        _ => None,
    }
}

/// The parts of an answer that must not depend on the zone: the header bits, the code, and the EDNS
/// record with its options in their order, padding aside, because its length follows the length of
/// the name.
#[derive(Debug, PartialEq, Eq)]
struct PublicParts {
    flags: dns_proto::Flags,
    rcode: Rcode,
    edns: Option<PublicEdns>,
}

/// The EDNS record of [`PublicParts`].
#[derive(Debug, PartialEq, Eq)]
struct PublicEdns {
    payload_size: u16,
    version: u8,
    dnssec_ok: bool,
    /// Each option but padding, by its code and its octets, in its order.
    options: Vec<(u16, Vec<u8>)>,
}

/// The [`PublicParts`] of `answer`.
fn public_parts(answer: &Message<'_>) -> PublicParts {
    let edns = answer.edns.as_ref().map(|edns| PublicEdns {
        payload_size: edns.payload_size,
        version: edns.version,
        dnssec_ok: edns.dnssec_ok,
        options: edns
            .options()
            .filter(|(code, _)| *code != PADDING)
            .map(|(code, value)| (code, value.to_vec()))
            .collect(),
    });
    PublicParts {
        flags: answer.flags,
        rcode: answer.rcode(),
        edns,
    }
}

/// The rules that every answer to a query keeps, in both modes of the target: the query was no
/// response, and the answer reads, carries the QR bit, copies the ID and the question, fits the
/// budget of a datagram, and is padded as its transport asks. A query that the TSIG step refuses
/// keeps the rules of its refusal instead.
pub fn answer_for_fuzzing(
    query: &[u8],
    out: &[u8],
    transport: Transport,
    server_limit: u16,
) -> Result<(), String> {
    if let Some(refused) = refusal_for_fuzzing(query, out, transport) {
        return refused.map(drop);
    }
    answer_checked(query, out, transport, server_limit).map(|_| ())
}

/// The refusal that the TSIG step of a service with no key gives `query` over `transport`, where
/// it refuses it.
pub(crate) fn step_refusal(query: &[u8], transport: Transport) -> Option<TsigRefusal> {
    let (keys, book) = (TsigKeys::new(), Replays::new());
    match tadoru_core::tsig::judge(query, &keys, &book, transport, 0) {
        Judged::Refused(refusal) => Some(refusal),
        Judged::Foreign(foreign) => Some(foreign.into_refusal()),
        Judged::Unsigned | Judged::Response | Judged::Signed(_) => None,
    }
}

/// The rules of the answer `out` to a query that the TSIG step refuses, with its code, or `None`
/// where the step does not refuse `query`. The answer reads, carries QR, the ID and the opcode of
/// the query, and the code of the refusal. FORMERR has no TSIG record, and BADKEY an unsigned one.
/// It copies the first question where its name is in full right after the header, and carries
/// none otherwise. It carries no option, so no padding, and over UDP it is no longer than its
/// query.
pub fn refusal_for_fuzzing(
    query: &[u8],
    out: &[u8],
    transport: Transport,
) -> Option<Result<Rcode, String>> {
    let refusal = step_refusal(query, transport)?;
    Some(refusal_checked(query, out, transport, &refusal))
}

/// [`refusal_for_fuzzing`] of `refusal`.
fn refusal_checked(
    query: &[u8],
    out: &[u8],
    transport: Transport,
    refusal: &TsigRefusal,
) -> Result<Rcode, String> {
    let answer = Message::parse(out)
        .map_err(|error| format!("a refusal of the TSIG step does not read: {error}"))?;
    let asked = dns_proto::Header::parse(query).map_err(|error| error.to_string())?;
    if answer.flags.kind() != MessageKind::Response
        || answer.id != asked.id
        || answer.flags.opcode() != asked.flags.opcode()
    {
        return Err("a refusal of the TSIG step without QR, the ID or the opcode".to_owned());
    }
    if answer.rcode() != refusal.rcode() {
        return Err(format!(
            "{:?} in place of the refusal {:?}",
            answer.rcode(),
            refusal.rcode()
        ));
    }
    let record = dns_proto::tsig::find(out).map_err(|fault| format!("{fault:?}"))?;
    match (refusal.error(), record) {
        (None, None) => {}
        (Some(error), Some(found))
            if found.record().error() == error && found.record().mac().is_empty() => {}
        (error, found) => {
            return Err(format!(
                "a refusal of {error:?} with the record {:?}",
                found.map(|found| found.record().error())
            ));
        }
    }
    let copied = asked.qdcount() > 0
        && Name::parse(query, dns_proto::Header::LEN)
            .is_ok_and(|(name, end)| end - dns_proto::Header::LEN == name.wire_len());
    let questions = match copied {
        true => Message::parse(query)
            .ok()
            .map(|request| request.questions.into_iter().take(1).collect::<Vec<_>>()),
        false => Some(Vec::new()),
    };
    if let Some(questions) = questions
        && answer.questions != questions
    {
        return Err("a refusal of the TSIG step with another question".to_owned());
    }
    if copied != (answer.questions.len() == 1) {
        return Err("a refusal of the TSIG step that copies the question wrongly".to_owned());
    }
    if answer
        .edns
        .as_ref()
        .is_some_and(|edns| edns.options().next().is_some())
    {
        return Err("a refusal of the TSIG step with an option".to_owned());
    }
    if transport.is_datagram() && out.len() > query.len() {
        return Err(format!(
            "a refusal of {} octets over UDP to a query of {}",
            out.len(),
            query.len()
        ));
    }
    Ok(answer.rcode())
}

/// [`answer_for_fuzzing`], with the query and the answer read.
fn answer_checked<'q, 'o>(
    query: &'q [u8],
    out: &'o [u8],
    transport: Transport,
    server_limit: u16,
) -> Result<(Message<'q>, Message<'o>), String> {
    let answer = Message::parse(out)
        .map_err(|error| format!("an answer we wrote does not read: {error}"))?;
    let request = Message::parse(query)
        .map_err(|error| format!("a query we answered did not read: {error}"))?;
    if request.flags.kind() != MessageKind::Query {
        return Err("answering a response starts a loop between two servers".to_owned());
    }
    if answer.flags.kind() != MessageKind::Response {
        return Err("an answer must carry the QR bit".to_owned());
    }
    if answer.id != request.id {
        return Err("the client matches answers on the id".to_owned());
    }
    if answer.questions != request.questions {
        return Err("the client matches answers on the question".to_owned());
    }
    if transport.is_datagram() {
        let budget = usize::from(request.effective_payload_size(server_limit));
        if out.len() > budget {
            return Err(format!(
                "wrote {} bytes into a budget of {budget}",
                out.len()
            ));
        }
    }
    padding_for_fuzzing(&answer, &request, transport, out.len())?;
    Ok((request, answer))
}

/// The padding rules: only an answer over DoT, DoH or DoQ to a query with an OPT record carries
/// padding, as one option, last, and to a block of 468 or the ceiling. Where it carries none, it
/// had no room for the option, or it took an exit of the padded writer.
pub fn padding_for_fuzzing(
    answer: &Message<'_>,
    request: &Message<'_>,
    transport: Transport,
    len: usize,
) -> Result<(), String> {
    let options: Vec<u16> = answer
        .edns
        .iter()
        .flat_map(|edns| edns.options())
        .map(|(code, _)| code)
        .collect();
    let paddings: Vec<usize> = options
        .iter()
        .enumerate()
        .filter(|(_, code)| **code == PADDING)
        .map(|(index, _)| index)
        .collect();
    if paddings.len() > 1 {
        return Err("two padding options".to_owned());
    }
    if paddings
        .first()
        .is_some_and(|&index| index + 1 != options.len())
    {
        return Err("the padding option is not last".to_owned());
    }
    let padded = !paddings.is_empty();
    let ceiling = match (transport, &request.edns) {
        (Transport::Udp | Transport::Tcp, _) | (_, None) => {
            if padded {
                return Err(format!(
                    "padding over {transport:?} or without an OPT record"
                ));
            }
            return Ok(());
        }
        (Transport::Tls, Some(edns)) => usize::from(edns.effective_payload_size(u16::MAX)),
        (Transport::Https | Transport::Quic | Transport::Http3, Some(_)) => MAX_MESSAGE_LEN,
    };
    let block = usize::from(Padding::RESPONSE_BLOCK);
    if padded {
        if len > ceiling {
            return Err(format!("padded to {len} past a ceiling of {ceiling}"));
        }
        if !len.is_multiple_of(block) && len != ceiling {
            return Err(format!(
                "padded to {len}, neither a block nor the ceiling of {ceiling}"
            ));
        }
    } else {
        // No room for the option, or an exit of step 5, which needs a padded length past offset
        // 16383.
        let target = (len + 4).div_ceil(block).saturating_mul(block).min(ceiling);
        if len + 4 <= ceiling && target <= 16383 {
            return Err(format!(
                "an answer of {len} over {transport:?} went out unpadded under a ceiling of \
                 {ceiling}"
            ));
        }
    }
    Ok(())
}

/// The type of a query of the shape that the pipeline decides as a transfer, read apart from its
/// code: a query, not a response, of opcode QUERY, with one question of class IN and type AXFR or
/// IXFR.
fn transfer_asked(request: &Message<'_>) -> Option<RecordType> {
    match request.questions.as_slice() {
        [question]
            if request.flags.kind() == MessageKind::Query
                && request.flags.opcode() == Opcode::QUERY
                && question.qclass == Class::IN
                && matches!(question.qtype, RecordType::AXFR | RecordType::IXFR) =>
        {
            Some(question.qtype)
        }
        _ => None,
    }
}

/// Read the messages of one transfer through `reader` to the end of the answer, and give the zone
/// it holds. A stop, an error of the reader, a stream that ends early, and a message after the one
/// that ends the answer each fail.
fn read_stream(
    mut reader: Reader,
    mut messages: impl Iterator<Item = Result<Vec<u8>, Stop>>,
) -> Result<Transferred, String> {
    loop {
        let Some(message) = messages.next() else {
            return Err(format!("the stream ended early: {:?}", reader.finish()));
        };
        let message = message.map_err(|stop| format!("the stream stopped: {stop:?}"))?;
        match reader
            .read(&message)
            .map_err(|error| format!("the reader: {error:?}"))?
        {
            Step::More(next) => reader = next,
            Step::Done(whole) => {
                if messages.next().is_some() {
                    return Err("a message after the end of the transfer".to_owned());
                }
                return Ok(whole);
            }
        }
    }
}

/// The serial in the authority section of an IXFR query: its one SOA record.
fn serial_of(request: &Message<'_>) -> Option<u32> {
    match request.authorities.as_slice() {
        [record] => match &record.rdata {
            RData::Soa(soa) => Some(soa.serial.value()),
            _ => None,
        },
        _ => None,
    }
}

/// A stranger's answer to a transfer query: REFUSED, FORMERR or BADVERS, every section of records
/// empty, and the [`PublicParts`] of `outside`, the answer to the same query outside every zone.
fn stranger_learns_nothing(answer: &Message<'_>, outside: Option<&[u8]>) -> Result<(), String> {
    let rcode = answer.rcode();
    let empty =
        answer.answers.is_empty() && answer.authorities.is_empty() && answer.additionals.is_empty();
    if !matches!(rcode, Rcode::REFUSED | Rcode::FORMERR | Rcode::BADVERS) || !empty {
        return Err(format!(
            "a stranger got {rcode:?} to a transfer, empty sections {empty}"
        ));
    }
    let outside = outside.ok_or("no answer to the same query outside every zone")?;
    let outside = Message::parse(outside)
        .map_err(|error| format!("the answer outside every zone: {error}"))?;
    if public_parts(answer) != public_parts(&outside) {
        return Err(format!(
            "a stranger's answer differs from the one outside every zone: {:?} and {:?}",
            public_parts(answer),
            public_parts(&outside)
        ));
    }
    Ok(())
}

/// The rules of the module documentation over one answer.
fn check(
    zones: &zone::Zones,
    asked: &Asked<'_>,
    streamed: Streamed,
    out: &[u8],
) -> Result<Outcome, String> {
    let Asked {
        transport,
        named,
        server_limit,
        query,
        outside,
    } = *asked;
    match streamed {
        Streamed::Transfer(transfer) => {
            let request = Message::parse(query)
                .map_err(|error| format!("a transfer of no query: {error}"))?;
            if !named {
                return Err("a transfer to a client that no rule allows".to_owned());
            }
            if transport != Transport::Tcp {
                return Err(format!("a transfer over {transport:?}"));
            }
            let qtype = transfer_asked(&request).ok_or("a transfer of a query that asks none")?;
            let (zone, apex) = serving(zones, &request.questions[0].name)
                .ok_or("a transfer of a name that is not the apex of a zone that gives one")?;
            let order: Vec<_> = zone.transfer_order().cloned().collect();
            let serial = zone.soa().serial;
            let mode = match qtype {
                RecordType::AXFR => Mode::Axfr,
                _ => {
                    let client = serial_of(&request).ok_or("an IXFR with no SOA")?;
                    let client = Serial::new(client);
                    if client == serial || client.is_ahead_of(serial) {
                        return Err("the whole zone to an IXFR that is current".to_owned());
                    }
                    Mode::Ixfr {
                        serial: client,
                        datagram: false,
                    }
                }
            };
            let limits = Limits {
                records: 1_000,
                messages: 100,
                octets: 1 << 22,
            };
            let reader = Reader::new(request.id, apex.clone(), mode, limits);
            let messages: Vec<_> = transfer.messages().collect();
            transfer.end(Ended::Sent);
            opt_of_each_message(&request, Some(server_limit), &messages)?;
            expire_of_stream(&request, &apex, &messages)?;
            let read = read_stream(reader, messages.into_iter());
            let Transferred::Whole { soa, records } = read? else {
                return Err("the stream is not a whole zone".to_owned());
            };
            let read: Vec<_> = std::iter::once(soa).chain(records).collect();
            if order.split_last().map(|(_, middle)| middle) != Some(read.as_slice()) {
                return Err("the records of the stream are not those of the zone".to_owned());
            }
            Ok(Outcome::Transfer)
        }
        Streamed::Once(Response::Drop) => {
            if !out.is_empty() {
                return Err("a dropped query left bytes to send".to_owned());
            }
            // Over a stream every refusal of the TSIG step goes out.
            if step_refusal(query, transport).is_some() {
                return Err(
                    "a request that the TSIG step refuses got no answer over a stream".to_owned(),
                );
            }
            Ok(Outcome::Silent)
        }
        Streamed::Once(Response::Close) => Err("a close with no gate".to_owned()),
        Streamed::Once(Response::Answered | Response::AnsweredThenClose) => {
            if let Some(refused) = refusal_for_fuzzing(query, out, transport) {
                return refused.map(Outcome::Once);
            }
            let (request, answer) = answer_checked(query, out, transport, server_limit)?;
            let rcode = answer.rcode();
            let Some(qtype) = transfer_asked(&request) else {
                return Ok(Outcome::Once(rcode));
            };
            if !named {
                stranger_learns_nothing(&answer, outside)?;
                return Ok(Outcome::Once(rcode));
            }
            let name = &request.questions[0].name;
            if under_a_stopped(name) && (rcode == Rcode::NOERROR || answer.flags.authoritative()) {
                return Err(format!(
                    "a transfer query of {name}, which answers no name, got {rcode:?} with AA {}",
                    answer.flags.authoritative()
                ));
            }
            if at_a_stopped_apex(name)
                && transport == Transport::Tcp
                && well_shaped(&request, qtype)
                && rcode != Rcode::SERVFAIL
            {
                return Err(format!(
                    "a transfer query of the apex {name}, which answers no name, got {rcode:?}"
                ));
            }
            if rcode == Rcode::NOERROR {
                if qtype == RecordType::AXFR {
                    return Err("an AXFR answered with one message".to_owned());
                }
                let (zone, apex) = serving(zones, name)
                    .ok_or("NOERROR to a transfer of no zone that gives one")?;
                opt_of_each_message(&request, Some(server_limit), &[Ok(out.to_vec())])?;
                expire_of_stream(&request, &apex, &[Ok(out.to_vec())])?;
                let order: Vec<_> = zone.transfer_order().cloned().collect();
                let client = serial_of(&request).ok_or("NOERROR to an IXFR with no SOA")?;
                let mode = Mode::Ixfr {
                    serial: Serial::new(client),
                    datagram: false,
                };
                let limits = Limits {
                    records: 10,
                    messages: 1,
                    octets: 1 << 16,
                };
                let reader = Reader::new(request.id, apex.clone(), mode, limits);
                match reader.read(out) {
                    Ok(Step::Done(Transferred::Current { soa })) if order.first() == Some(&soa) => {
                    }
                    other => {
                        return Err(format!("one message to an IXFR is not current: {other:?}"));
                    }
                }
            }
            Ok(Outcome::Once(rcode))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::Path;

    use dns_proto::{Class, Edns, Question, Record, Soa, Ttl};

    use super::*;

    /// A query of `qtype` for `name`, with an OPT record, and an SOA at `serial` in its authority
    /// section where one is given.
    pub(super) fn query(name: &str, qtype: RecordType, serial: Option<u32>) -> Message<'static> {
        let question = Question {
            name: Name::from_text(name).unwrap(),
            qtype,
            qclass: Class::IN,
        };
        let mut message = Message::query(0x6a01, Opcode::QUERY, question);
        message.edns = Some(Edns::new(1232));
        if let Some(serial) = serial {
            message.authorities.push(Record::new(
                Name::from_text(name).unwrap(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Soa(Soa {
                    mname: Name::from_text("ns.home.arpa").unwrap(),
                    rname: Name::from_text("admin.home.arpa").unwrap(),
                    serial: Serial::new(serial),
                    refresh: 3600,
                    retry: 600,
                    expire: 604_800,
                    minimum: 300,
                }),
            ));
        }
        message
    }

    /// `message`, whose OPT record asks for EDNS EXPIRE with no data.
    fn asking_expire(mut message: Message<'static>) -> Message<'static> {
        message.edns = message
            .edns
            .map(|edns| edns.with_expire(Some(dns_proto::Expire::Asked)));
        message
    }

    /// An input of the target: the control byte, the payload size, and the query.
    pub(super) fn input(control: u8, message: &Message<'_>) -> Vec<u8> {
        let mut bytes = vec![control, 0x04, 0xd0];
        message.write(&mut bytes).unwrap();
        bytes
    }

    /// [`input`] of `message` with a TSIG record of a key that the service does not hold, with MAC
    /// Size 0, which the TSIG step refuses with BADKEY.
    fn of_a_stranger_key(control: u8, message: &Message<'_>) -> Vec<u8> {
        let mut query = Vec::new();
        message.write(&mut query).unwrap();
        badkey(control, query)
    }

    /// `query` with that record, behind the control byte `control` and the payload size.
    pub(super) fn badkey(control: u8, mut query: Vec<u8>) -> Vec<u8> {
        let record = dns_proto::tsig::Tsig::new(
            Name::from_text("key.").unwrap(),
            Name::from_text("hmac-sha256.").unwrap(),
            1,
            300,
            0x6a01,
        )
        .unwrap();
        dns_proto::tsig::append(&mut query, &record).unwrap();
        let mut bytes = vec![control, 0x04, 0xd0];
        bytes.extend_from_slice(&query);
        bytes
    }

    /// The control byte of TCP from the named client, of TCP from a stranger, and of TLS from the
    /// named client, in the stream mode.
    const TCP: u8 = 6;
    const TCP_STRANGER: u8 = 16;
    const TLS: u8 = 7;

    /// The seeds of the stream mode, each with what the stream entry must do with it, by hand.
    fn seeds() -> Vec<(String, Vec<u8>, Outcome)> {
        let seeds = shut()
            .into_iter()
            .map(|(label, bytes, outcome)| (label.to_owned(), bytes, outcome));
        #[cfg(debug_assertions)]
        let seeds = seeds.chain(super::ixfr::tests::seeds());
        seeds.collect()
    }

    /// The seeds of the gate shut.
    fn shut() -> Vec<(&'static str, Vec<u8>, Outcome)> {
        let with_answer = {
            let mut message = query("home.arpa", RecordType::AXFR, None);
            message
                .answers
                .push(query("home.arpa", RecordType::A, Some(1)).authorities[0].clone());
            message
        };
        let wide_with_do = {
            let mut message = asking_expire(query(WIDE, RecordType::AXFR, None));
            message.edns = message.edns.map(|mut edns| {
                edns.dnssec_ok = true;
                edns
            });
            message
        };
        let wide_without_edns = {
            let mut message = query(WIDE, RecordType::AXFR, None);
            message.edns = None;
            message
        };
        vec![
            (
                "stream-axfr",
                input(TCP, &query("home.arpa", RecordType::AXFR, None)),
                Outcome::Transfer,
            ),
            (
                "stream-axfr-wide",
                input(TCP, &wide_with_do),
                Outcome::Transfer,
            ),
            (
                "stream-axfr-wide-no-edns",
                input(TCP, &wide_without_edns),
                Outcome::Transfer,
            ),
            (
                "stream-axfr-stranger",
                input(TCP_STRANGER, &query("home.arpa", RecordType::AXFR, None)),
                Outcome::Once(Rcode::REFUSED),
            ),
            (
                "stream-axfr-case",
                input(TCP, &query("HOME.Arpa", RecordType::AXFR, None)),
                Outcome::Transfer,
            ),
            (
                "stream-ixfr-current",
                input(TCP, &query("home.arpa", RecordType::IXFR, Some(1))),
                Outcome::Once(Rcode::NOERROR),
            ),
            (
                "stream-ixfr-behind",
                input(TCP, &query("home.arpa", RecordType::IXFR, Some(0))),
                Outcome::Transfer,
            ),
            (
                "stream-ixfr-half-space",
                input(
                    TCP,
                    &query("home.arpa", RecordType::IXFR, Some(1 + (1 << 31))),
                ),
                Outcome::Transfer,
            ),
            (
                "stream-axfr-below",
                input(TCP, &query("nas.home.arpa", RecordType::AXFR, None)),
                Outcome::Once(Rcode::NOTAUTH),
            ),
            (
                "stream-axfr-below-stranger",
                input(
                    TCP_STRANGER,
                    &query("nas.home.arpa", RecordType::AXFR, None),
                ),
                Outcome::Once(Rcode::REFUSED),
            ),
            (
                "stream-axfr-with-answer",
                input(TCP, &with_answer),
                Outcome::Once(Rcode::FORMERR),
            ),
            (
                "stream-axfr-tls",
                input(TLS, &query("home.arpa", RecordType::AXFR, None)),
                Outcome::Once(Rcode::REFUSED),
            ),
            (
                "stream-a",
                input(TCP, &query("nas.home.arpa", RecordType::A, None)),
                Outcome::Once(Rcode::NOERROR),
            ),
            (
                "stream-axfr-expire",
                input(
                    TCP,
                    &asking_expire(query("home.arpa", RecordType::AXFR, None)),
                ),
                Outcome::Transfer,
            ),
            (
                "stream-axfr-copy",
                input(TCP, &query("copy.test", RecordType::AXFR, None)),
                Outcome::Transfer,
            ),
            (
                "stream-axfr-copy-expire",
                input(
                    TCP,
                    &asking_expire(query("copy.test", RecordType::AXFR, None)),
                ),
                Outcome::Transfer,
            ),
            (
                "stream-ixfr-copy-behind",
                input(
                    TCP,
                    &asking_expire(query("copy.test", RecordType::IXFR, Some(6))),
                ),
                Outcome::Transfer,
            ),
            (
                "stream-ixfr-copy-current",
                input(TCP, &query("copy.test", RecordType::IXFR, Some(7))),
                Outcome::Once(Rcode::NOERROR),
            ),
            (
                "stream-ixfr-copy-current-expire",
                input(
                    TCP,
                    &asking_expire(query("copy.test", RecordType::IXFR, Some(7))),
                ),
                Outcome::Once(Rcode::NOERROR),
            ),
            (
                "stream-axfr-copy-stranger",
                input(TCP_STRANGER, &query("copy.test", RecordType::AXFR, None)),
                Outcome::Once(Rcode::REFUSED),
            ),
            (
                "stream-axfr-corp",
                input(TCP, &query("corp.test", RecordType::AXFR, None)),
                Outcome::Once(Rcode::SERVFAIL),
            ),
            (
                "stream-axfr-gone",
                input(
                    TCP,
                    &asking_expire(query("gone.test", RecordType::AXFR, None)),
                ),
                Outcome::Once(Rcode::SERVFAIL),
            ),
            (
                "stream-ixfr-gone",
                input(TCP, &query("gone.test", RecordType::IXFR, Some(1))),
                Outcome::Once(Rcode::SERVFAIL),
            ),
            (
                "stream-axfr-below-corp",
                input(TCP, &query("www.corp.test", RecordType::AXFR, None)),
                Outcome::Once(Rcode::NOTAUTH),
            ),
            (
                "stream-axfr-gone-stranger",
                input(TCP_STRANGER, &query("gone.test", RecordType::AXFR, None)),
                Outcome::Once(Rcode::REFUSED),
            ),
            (
                "stream-axfr-badkey",
                of_a_stranger_key(TCP, &query("home.arpa", RecordType::AXFR, None)),
                Outcome::Once(Rcode::NOTAUTH),
            ),
            (
                "stream-axfr-badkey-stranger",
                of_a_stranger_key(TCP_STRANGER, &query("home.arpa", RecordType::AXFR, None)),
                Outcome::Once(Rcode::NOTAUTH),
            ),
            (
                "stream-a-badkey-tls",
                of_a_stranger_key(TLS, &query("nas.home.arpa", RecordType::A, None)),
                Outcome::Once(Rcode::NOTAUTH),
            ),
            (
                "stream-pointer-badkey",
                // The first name points at the low octet of QDCOUNT in the header, so the
                // refusal copies no question.
                badkey(
                    TCP,
                    vec![
                        0x6a, 0x01, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 5, 0, 1, 0, 1,
                    ],
                ),
                Outcome::Once(Rcode::NOTAUTH),
            ),
        ]
    }

    /// The seeds of the stream mode, with the gate shut and open:
    /// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p pipeline seeds` writes them, and each passes the
    /// checks with the outcome it was written for. So each seed reaches its branch, and a check
    /// that a seed reaches fails here, not first in CI.
    #[tokio::test]
    async fn seeds_of_the_stream_mode_hold() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/pipeline");
        let write = std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some();
        for (label, bytes, wanted) in seeds() {
            assert_eq!(checked(&bytes).await, Some(Ok(wanted)), "{label}");
            assert_eq!(stream_for_fuzzing(&bytes).await, Some(Ok(())), "{label}");
            let path = dir.join(&label);
            if write {
                std::fs::write(&path, &bytes).unwrap();
            }
            assert!(
                std::fs::read(&path).unwrap_or_default() == bytes,
                "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p pipeline seeds"
            );
        }
    }

    /// The oracle requires the refusal of the TSIG step over a stream: a query of A with a TSIG
    /// record of a key that the service does not hold, over TCP, may not be dropped, and its
    /// refusal passes. Break: the oracle takes a drop of such a query as silence.
    #[tokio::test]
    async fn the_oracle_requires_the_refusal_over_a_stream() {
        let data = badkey(TCP, wire(&query("nas.home.arpa", RecordType::A, None)));
        let query = &data[3..];
        let asked = Asked {
            transport: Transport::Tcp,
            named: true,
            server_limit: 1232,
            query,
            outside: None,
        };
        let dropped = check(&zones(), &asked, Streamed::Once(Response::Drop), &[]);
        assert!(
            dropped.is_err_and(|failure| failure.contains("no answer over a stream")),
            "a drop over a stream passed"
        );
        assert_eq!(
            checked(&data).await,
            Some(Ok(Outcome::Once(Rcode::NOTAUTH)))
        );
    }

    /// The bytes of `message`.
    fn wire(message: &Message<'_>) -> Vec<u8> {
        let mut bytes = Vec::new();
        message.write(&mut bytes).unwrap();
        bytes
    }

    /// What the stream entry answers `query` over `transport`, from the named client or a
    /// stranger, as one message.
    async fn answer_of(query: &[u8], transport: Transport, named: bool) -> Vec<u8> {
        let sender = if named { NAMED } else { STRANGER };
        let context = QueryContext::new(
            crate::PeerAddress::new(SocketAddr::from((sender, 53535))).unwrap(),
            SocketAddr::from(([192, 0, 2, 53], 53)),
            transport,
            1232,
            Relays::PLAIN,
        );
        let mut out = Vec::new();
        let service = DnsService::new()
            .with_zones(zones())
            .open_to_every_address();
        match service.handle_stream(query, context, &mut out).await {
            Streamed::Once(Response::Answered) => out,
            other => panic!("not one answer: {other:?}"),
        }
    }

    /// The rules of every answer hold in the stream mode too. The answers of the A query over TCP
    /// and over TLS pass, each under its own transport. The padded one fails as an answer over TCP,
    /// the unpadded one fails as an answer over TLS, and either fails as the answer to the same
    /// query with QR set.
    #[tokio::test]
    async fn every_answer_keeps_the_rules_of_both_modes() {
        let query = wire(&query("nas.home.arpa", RecordType::A, None));
        let tcp = answer_of(&query, Transport::Tcp, true).await;
        let tls = answer_of(&query, Transport::Tls, true).await;
        assert_eq!(
            answer_for_fuzzing(&query, &tcp, Transport::Tcp, 1232),
            Ok(())
        );
        assert_eq!(
            answer_for_fuzzing(&query, &tls, Transport::Tls, 1232),
            Ok(())
        );
        assert_eq!(
            answer_for_fuzzing(&query, &tls, Transport::Tcp, 1232),
            Err("padding over Tcp or without an OPT record".to_owned())
        );
        assert!(
            answer_for_fuzzing(&query, &tcp, Transport::Tls, 1232)
                .is_err_and(|failure| failure.contains("went out unpadded")),
            "an unpadded answer over TLS"
        );
        let mut response = query.clone();
        response[2] |= 0x80;
        assert_eq!(
            answer_for_fuzzing(&response, &tcp, Transport::Tcp, 1232),
            Err("answering a response starts a loop between two servers".to_owned())
        );
    }

    /// A dropped query leaves nothing to send, and its control, with the bytes of an answer left
    /// behind, fails.
    #[test]
    fn a_dropped_query_leaves_nothing_to_send() {
        let query = wire(&query("home.arpa", RecordType::AXFR, None));
        let asked = Asked {
            transport: Transport::Tcp,
            named: true,
            server_limit: 1232,
            query: &query,
            outside: None,
        };
        let dropped = || Streamed::Once(Response::Drop);
        assert_eq!(check(&zones(), &asked, dropped(), &[]), Ok(Outcome::Silent));
        assert_eq!(
            check(&zones(), &asked, dropped(), &query),
            Err("a dropped query left bytes to send".to_owned())
        );
    }

    /// With the gate shut, the SOA alone that answers an IXFR at the serial of `home.arpa` over TCP
    /// carries the OPT record of a transfer: the payload size of the server. The real reply passes,
    /// and the same reply with another payload size fails. Break: the check of that reply with no
    /// payload size, which takes any.
    #[tokio::test]
    async fn the_soa_alone_over_tcp_carries_the_payload_size_of_the_server() {
        let query = wire(&query("home.arpa", RecordType::IXFR, Some(1)));
        let asked = Asked {
            transport: Transport::Tcp,
            named: true,
            server_limit: 1232,
            query: &query,
            outside: None,
        };
        let answered = || Streamed::Once(Response::Answered);
        let reply = answer_of(&query, Transport::Tcp, true).await;
        assert_eq!(
            check(&zones(), &asked, answered(), &reply),
            Ok(Outcome::Once(Rcode::NOERROR))
        );
        let mut sized = Message::parse(&reply).unwrap().into_owned();
        sized.edns = sized.edns.map(|mut edns| {
            edns.payload_size = 4096;
            edns
        });
        let sized = wire(&sized);
        assert!(
            check(&zones(), &asked, answered(), &sized)
                .is_err_and(|error| error.contains("OPT record")),
            "another payload size passed"
        );
    }

    /// A stranger gets a refusal with every section empty, equal to the one outside every zone, and
    /// nothing else. The control is the refusal that the pipeline writes. The same refusal with the
    /// SOA of the zone in its authority section fails, and so does each other code, an Extended DNS
    /// Error whose text names the zone, and the AA bit.
    #[tokio::test]
    async fn a_stranger_learns_nothing_of_the_zone() {
        let query = wire(&query("nas.home.arpa", RecordType::AXFR, None));
        let service = DnsService::new()
            .with_zones(zones())
            .open_to_every_address();
        let outside = outside_answer(&service, &query, Transport::Tcp, 1232)
            .await
            .unwrap();
        let asked = Asked {
            transport: Transport::Tcp,
            named: false,
            server_limit: 1232,
            query: &query,
            outside: Some(&outside),
        };
        let refused = answer_of(&query, Transport::Tcp, false).await;
        let answered = || Streamed::Once(Response::Answered);
        assert_eq!(
            check(&zones(), &asked, answered(), &refused),
            Ok(Outcome::Once(Rcode::REFUSED))
        );
        let apex = Name::from_text("home.arpa").unwrap();
        let soa = zones()
            .at_apex(&apex)
            .unwrap()
            .transfer_order()
            .next()
            .cloned()
            .unwrap();
        let mut leaked = Message::parse(&refused).unwrap();
        leaked.authorities.push(soa);
        let leaked = wire(&leaked);
        assert!(
            check(&zones(), &asked, answered(), &leaked).is_err(),
            "an authority SOA"
        );
        for code in [0u8, 2, 3, 9] {
            let mut other = refused.clone();
            other[3] = (other[3] & 0xf0) | code;
            assert!(
                check(&zones(), &asked, answered(), &other).is_err(),
                "the code {code}"
            );
        }
        let mut named = Message::parse(&refused).unwrap();
        named.edns = named.edns.map(|edns| {
            edns.with_extended_errors(&[dns_proto::ExtendedError::new(
                dns_proto::InfoCode::PROHIBITED,
            )
            .with_text("zone exists")])
        });
        let named = wire(&named);
        assert!(
            check(&zones(), &asked, answered(), &named)
                .is_err_and(|failure| failure.contains("differs from the one outside")),
            "an Extended DNS Error whose text names the zone"
        );
        let mut authoritative = refused.clone();
        authoritative[2] |= 0x04;
        assert!(
            check(&zones(), &asked, answered(), &authoritative)
                .is_err_and(|failure| failure.contains("differs from the one outside")),
            "the AA bit"
        );
    }

    /// The stream gives nothing after the message that ends the transfer. The control is the stream
    /// that the pipeline gives, which reads whole. The same stream with its last message sent again
    /// fails.
    #[tokio::test]
    async fn nothing_follows_the_end_of_a_transfer() {
        let query = wire(&query("home.arpa", RecordType::AXFR, None));
        let context = QueryContext::new(
            crate::PeerAddress::new(SocketAddr::from((NAMED, 53535))).unwrap(),
            SocketAddr::from(([192, 0, 2, 53], 53)),
            Transport::Tcp,
            1232,
            Relays::PLAIN,
        );
        let mut out = Vec::new();
        let service = DnsService::new()
            .with_zones(zones())
            .open_to_every_address();
        let Streamed::Transfer(transfer) = service.handle_stream(&query, context, &mut out).await
        else {
            panic!("no transfer");
        };
        let messages: Vec<_> = transfer.messages().collect();
        transfer.end(Ended::Sent);
        let reader = || {
            let limits = Limits {
                records: 100,
                messages: 10,
                octets: 1 << 20,
            };
            Reader::new(
                0x6a01,
                Name::from_text("home.arpa").unwrap(),
                Mode::Axfr,
                limits,
            )
        };
        assert!(matches!(
            read_stream(reader(), messages.clone().into_iter()),
            Ok(Transferred::Whole { .. })
        ));
        let mut longer = messages;
        longer.push(longer.last().cloned().unwrap());
        assert_eq!(
            read_stream(reader(), longer.into_iter()).err(),
            Some("a message after the end of the transfer".to_owned())
        );
    }

    /// Every seed and every regression of the target that is of the stream mode passes it, so a
    /// regression of a transfer runs under `cargo test` as the target runs it.
    /// `tests/regressions.rs` replays the regressions through `handle` alone.
    #[tokio::test]
    async fn every_input_of_the_stream_mode_passes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz");
        let mut streamed = 0;
        for dir in ["seeds", "regressions"] {
            for entry in std::fs::read_dir(root.join(dir).join("pipeline")).unwrap() {
                let path = entry.unwrap().path();
                let bytes = std::fs::read(&path).unwrap();
                if let Some(result) = checked(&bytes).await {
                    assert!(result.is_ok(), "{}: {result:?}", path.display());
                    streamed += 1;
                }
            }
        }
        assert!(streamed >= 11, "only {streamed} inputs of the stream mode");
    }

    /// A transfer of `wide.test` takes several messages, so the seeds of it reach the OPT record of
    /// a later message. Break: the OPT record of a later message left out, which the seeds of
    /// `wide.test` then fail.
    #[tokio::test]
    async fn a_transfer_of_the_wide_zone_takes_several_messages() {
        let zones = zones();
        let (zone, apex) = serving(&zones, &Name::from_text(WIDE).unwrap()).unwrap();
        let question = Question {
            name: apex,
            qtype: RecordType::AXFR,
            qclass: Class::IN,
        };
        let messages = dns_proto::transfer::Pack::new(
            1,
            question,
            false,
            Some(&Edns::new(1232)),
            1232,
            0,
            zone.transfer_order(),
        )
        .count();
        assert!(messages >= 3, "{messages}");
        for label in ["stream-axfr-wide", "stream-axfr-wide-no-edns"] {
            let (_, bytes, _) = seeds().into_iter().find(|(l, ..)| l == label).unwrap();
            assert_eq!(
                checked(&bytes).await,
                Some(Ok(Outcome::Transfer)),
                "{label}"
            );
        }
    }

    /// The inputs of the other modes are not of this one: an update, a datagram transport with the
    /// gate shut, DoH and DoQ, and a control byte whose quotient by 5 is even, which keeps the entry
    /// of `handle`. UDP with the gate open, 25, is of this mode.
    #[test]
    fn the_other_modes_keep_their_inputs() {
        let axfr = query("home.arpa", RecordType::AXFR, None);
        for control in [0, 1, 2, 3, 4, 5, 8, 9, 11, 28] {
            assert_eq!(stream_input(&input(control, &axfr)), None, "{control}");
        }
        let mut update = Message::query(1, Opcode::UPDATE, axfr.questions[0].clone());
        update.questions[0].qtype = RecordType::SOA;
        assert_eq!(stream_input(&input(TCP, &update)), None, "an update");
        assert!(stream_input(&input(TCP, &axfr)).is_some(), "the control");
        assert!(stream_input(&input(25, &axfr)).is_some_and(|input| input.open));
        for control in 250..=u8::MAX {
            assert_eq!(stream_input(&input(control, &axfr)), None, "{control}");
        }
    }

    /// Every byte below 250 picks the transport and the quotient that the saved inputs were written
    /// with, and every byte from 250 is DoH on HTTP/3 with the quotient from 0, so the seeds of
    /// `h3-update-*` reach the named sender, the stranger and the frozen zone. No saved input starts
    /// with a byte from 250. Break: `byte % 6`, or HTTP/3 from 200.
    #[test]
    fn the_control_byte_keeps_the_meaning_of_saved_inputs() {
        let old = [
            Transport::Udp,
            Transport::Tcp,
            Transport::Tls,
            Transport::Https,
            Transport::Quic,
        ];
        for control in 0..250u8 {
            assert_eq!(
                fuzz_control(control),
                (old[usize::from(control % 5)], control / 5),
                "{control}"
            );
        }
        for (control, quotient) in (250..=u8::MAX).zip(0..) {
            assert_eq!(fuzz_control(control), (Transport::Http3, quotient));
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz");
        for dir in ["seeds", "regressions"] {
            for entry in std::fs::read_dir(root.join(dir).join("pipeline")).unwrap() {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                let first = std::fs::read(&path).unwrap()[0];
                assert_eq!(
                    first >= HTTP3_FROM,
                    name.starts_with("h3-"),
                    "{name} starts with {first}"
                );
            }
        }
    }
}
