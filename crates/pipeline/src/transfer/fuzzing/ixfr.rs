//! The stream mode of the fuzz target `pipeline` with the gate `Settings::ixfr` open. The zones
//! hold lists of differences that `Zones::with_published` built, so a query reaches every path of
//! an incremental answer: the differences over TCP, the SOA over UDP, the whole-zone time, the
//! descendants and the retained budget.
//!
//! The zones, each open to a transfer from 192.168.0.1:
//!
//! - `home.arpa`, which served at the serials of [`SERIALS`], across the wrap of 2^32 and past 0,
//!   which it never served. Its list holds a difference from each serial but the last.
//! - `wait.arpa`, inside its whole-zone time: its list started empty for it.
//! - `fenced.arpa`, with a list, below which `inner.fenced.arpa` answers 203.0.113.9 alone.
//! - `locked.arpa`, whose one rule asks for TLS or QUIC: the named client gets REFUSED with the
//!   text of such a zone over TCP and over UDP, whose channel is plain.
//!
//! An input whose first byte divided by 40 is odd runs under a tight budget: one transfer of
//! `home.arpa` holds its version, and the room left fits the run from the newest start alone.
//!
//! [`expect`] says what each transfer query of the named client must get, from the fixture and not
//! from the lists, and [`judge`] holds the answer to it. A transfer reads back through `Reader`,
//! and a run of differences applies strictly (`zone::testing::apply_strict`) to the version at the
//! serial of the client, to the zone that serves. One message with the SOA, or with TC and no
//! record, reads through `Reader` too. A transfer query that reads is never dropped. A transfer
//! query that it does not answer, for its shape, a name below an apex or a name outside every
//! zone, gets FORMERR, BADVERS, NOTAUTH or REFUSED with no record. A query over UDP reads no list.
//! A stranger's answer keeps the rules of the parent module.

use std::cell::Cell;
use std::sync::{Arc, OnceLock};

use dns_proto::Serial;
use dns_proto::transfer::{Limits, Mode, Reader, Step, TransferError, Transferred};
use dns_proto::{Edns, Message, Name, RData, Rcode, Record, RecordType};
use zone::testing::{DIFFERENCES_READ, Secondary, apply_strict};
use zone::{Fresh, Publish, Published};

use super::{
    Input, NAMED, Outcome, STRANGER, answer_checked, context, entered, outside_answer, read_stream,
    refusal_for_fuzzing, stranger_learns_nothing, transfer_asked,
};
use crate::transfer::{
    DESCENDANT, ENCRYPTED_ONLY, TransferKind, TransferLimits, WholeReason, run_footprint,
};
use crate::{DnsService, Ended, Ixfr, Response, Settings, Streamed, Transfer, Transport};

/// The address of the transfer that holds the version of `home.arpa` under the tight budget.
const HOLDER: [u8; 4] = [203, 0, 113, 9];

/// The serials at which `home.arpa` served, oldest first. The last one serves.
const SERIALS: [u32; 4] = [u32::MAX - 1, u32::MAX, 1, 2];

/// The zones of the fixture.
const HOME: &str = "home.arpa";
const WAIT: &str = "wait.arpa";
const FENCED: &str = "fenced.arpa";
const INNER: &str = "inner.fenced.arpa";
const LOCKED: &str = "locked.arpa";

struct Fixture {
    zones: Arc<zone::Zones>,
    /// Each version of `home.arpa` at the serials of [`SERIALS`].
    versions: Vec<zone::Zone>,
    /// The budget of the tight input: the version of `home.arpa` and the run from its newest start.
    budget: usize,
    /// What that budget leaves for another version once `home.arpa` is held.
    room: usize,
}

/// `apex` at `serial`, after the first `step` of the edits: `h03` moved, then `h07` moved, `h05`
/// given a new lifetime and `new` added, then `h11` deleted and `lab` delegated with its glue.
fn version(
    apex: &str,
    serial: u32,
    step: usize,
    query_from: Option<Vec<dns_proto::IpNet>>,
) -> Result<zone::Zone, String> {
    let mut text = format!(
        "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\n\
         ns IN A 192.168.1.53\n"
    );
    for host in 0..24u8 {
        let last = match (host, step) {
            (3, 1..) => 203,
            (7, 2..) => 207,
            (11, 3..) => continue,
            _ => 100 + host,
        };
        let ttl = if host == 5 && step >= 2 { "600 " } else { "" };
        text.push_str(&format!("h{host:02} {ttl}IN A 192.168.1.{last}\n"));
    }
    if step >= 2 {
        text.push_str("new IN A 192.168.1.250\n");
    }
    if step >= 3 {
        text.push_str("lab IN NS ns.lab\nns.lab IN A 192.168.1.54\n");
    }
    let nets = [NAMED, HOLDER].map(|address| dns_proto::IpNet::new(address.into(), 32));
    let rules = zone::TransferRule::new(nets.into_iter().flatten().collect())
        .and_then(|rule| zone::TransferRules::new(vec![rule]));
    let id = zone::ZoneId::new(&apex.replace('.', "-")).map_err(|error| format!("{error:?}"))?;
    let name = Name::from_text(apex).ok_or("an apex")?;
    let read = zone::Zone::read(id, name, &text).map_err(|error| format!("{apex}: {error:?}"))?;
    Ok(read.with_overrides(zone::Overrides::new(None, None, query_from).with_transfer(rules)))
}

/// The fixture, built once.
fn fixture() -> Result<&'static Fixture, String> {
    static FIXTURE: OnceLock<Result<Fixture, String>> = OnceLock::new();
    FIXTURE.get_or_init(build).as_ref().map_err(Clone::clone)
}

fn build() -> Result<Fixture, String> {
    let failed = |error: &dyn std::fmt::Debug| format!("the fixture: {error:?}");
    let versions = SERIALS
        .iter()
        .enumerate()
        .map(|(step, &serial)| version(HOME, serial, step, None))
        .collect::<Result<Vec<_>, _>>()?;
    let fenced = [version(FENCED, 7, 0, None)?, version(FENCED, 8, 1, None)?];
    let wait = version(WAIT, 5, 0, None)?;
    let holder = dns_proto::IpNet::new(HOLDER.into(), 32).ok_or("a network")?;
    let inner = version(INNER, 1, 0, Some(vec![holder]))?;
    let named = dns_proto::IpNet::new(NAMED.into(), 32).ok_or("a network")?;
    let locked = zone::TransferRule::new(vec![named])
        .map(|rule| rule.with_encrypted(true))
        .and_then(|rule| zone::TransferRules::new(vec![rule]));
    let locked = version(LOCKED, 1, 0, None)?
        .with_overrides(zone::Overrides::new(None, None, None).with_transfer(locked));
    let start = [
        (versions[0].id().clone(), Fresh::Start),
        (wait.id().clone(), Fresh::WholeZoneTime),
        (fenced[0].id().clone(), Fresh::Start),
    ];
    let first = vec![versions[0].clone(), wait, fenced[0].clone(), inner, locked];
    let none = zone::Zones::new(Vec::new(), zone::Served::Upstream).map_err(|e| failed(&e))?;
    let published: Vec<_> = start
        .iter()
        .map(|(id, fresh)| Published {
            id,
            how: Publish::Fresh(*fresh),
        })
        .collect();
    let mut set = zone::Zones::new(first, zone::Served::Upstream)
        .map_err(|e| failed(&e))?
        .with_published(&none, &published)
        .map_err(|e| failed(&e))?
        .zones;
    for next in versions[1..].iter().chain(&fenced[1..]) {
        let how = Publish::Generation;
        let after = set.with_zone(next.clone()).map_err(|e| failed(&e))?;
        let published = [Published { id: next.id(), how }];
        set = after
            .with_published(&set, &published)
            .map_err(|e| failed(&e))?
            .zones;
    }
    let live = set
        .at_apex(&Name::from_text(HOME).ok_or("an apex")?)
        .ok_or("no home.arpa")?;
    let list = set.differences(live).ok_or("no list")?;
    if list.len() != SERIALS.len() - 1 {
        return Err(format!("the list of home.arpa holds {}", list.len()));
    }
    let newest = list
        .since(Serial::new(SERIALS[SERIALS.len() - 2]))
        .ok_or("no newest")?;
    let room = run_footprint(list.soa(), newest);
    Ok(Fixture {
        budget: live.footprint() + room,
        room,
        zones: Arc::new(set),
        versions,
    })
}

/// A service over the zones of the fixture with the gate open, under the tight budget where
/// `tight` says so.
fn service(fixture: &Fixture, tight: bool) -> DnsService {
    let mut service = DnsService::new();
    if tight {
        service = service.with_transfer_limits(TransferLimits {
            budget: fixture.budget,
            ..TransferLimits::default()
        });
    }
    let service = service
        .with_zones(Arc::clone(&fixture.zones))
        .open_to_every_address();
    // No ceiling of the policy, so the limit of the input alone decides the size of an answer.
    let settings = Settings {
        ixfr: Ixfr::Incremental,
        edns_answer_payload: u16::MAX,
        ..service.settings()
    };
    service.built_with(settings)
}

/// A transfer of `home.arpa` from [`HOLDER`], which holds its version while it lives.
async fn hold(service: &DnsService) -> Result<Transfer, String> {
    let question = dns_proto::Question {
        name: Name::from_text(HOME).ok_or("an apex")?,
        qtype: RecordType::AXFR,
        qclass: dns_proto::Class::IN,
    };
    let mut query = Vec::new();
    Message::query(0x0b01, dns_proto::Opcode::QUERY, question)
        .write(&mut query)
        .map_err(|error| format!("{error:?}"))?;
    let context = context(HOLDER, Transport::Tcp, 1232).ok_or("a context")?;
    match service
        .handle_stream(&query, context, &mut Vec::new())
        .await
    {
        Streamed::Transfer(transfer) => Ok(transfer),
        other => Err(format!("the holder got no transfer: {other:?}")),
    }
}

/// The checks of the module documentation over one input with the gate open.
pub(super) async fn checked(input: &Input<'_>) -> Result<Outcome, String> {
    let fixture = fixture()?;
    let gated = service(fixture, input.tight);
    let holder = match input.tight {
        true => Some(hold(&gated).await?),
        false => None,
    };
    let sender = if input.named { NAMED } else { STRANGER };
    let context = context(sender, input.transport, input.server_limit).ok_or("a context")?;
    let mut out = Vec::new();
    let before = DIFFERENCES_READ.with(Cell::get);
    let streamed = entered(&gated, input.query, context, &mut out).await;
    let lists = DIFFERENCES_READ.with(Cell::get).wrapping_sub(before);
    let outside = match input.named {
        true => None,
        false => {
            let (fresh, limit) = (service(fixture, false), input.server_limit);
            outside_answer(&fresh, input.query, (input.transport, None), limit).await
        }
    };
    let judged = judge(fixture, input, outside.as_deref(), lists, streamed, &out);
    if let Some(holder) = holder {
        holder.end(Ended::Sent);
    }
    judged
}

/// What a query of the named client must get.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// One message, NOERROR, with the SOA record of the zone alone.
    Soa,
    /// NOERROR, AA and TC set, and no record.
    OverTcp,
    /// The whole zone, of this kind, for this reason.
    Whole(TransferKind, Option<WholeReason>),
    /// The differences from the version of `home.arpa` at this place of [`SERIALS`].
    Incremental(usize),
    /// SERVFAIL at a limit.
    Busy,
    /// REFUSED with no record. Where `coded` and the query holds an OPT record, with Extended DNS
    /// Error 18 and this text.
    Refused {
        coded: bool,
        text: Option<&'static str>,
    },
}

/// The serial of the client of a query of `qtype` that passes the checks of its shape, 0 for an
/// AXFR, or `None` where one of them answers it: an OPT record of a later version or
/// with a bad client subnet, a record in the answer or additional section, and an authority section
/// that is not the one SOA of class IN at the name of the question for an IXFR, or not empty for
/// an AXFR.
fn shaped(request: &Message<'_>, qtype: RecordType) -> Option<Serial> {
    let edns = request.edns.as_ref().is_none_or(|edns| {
        edns.version.cmp(&Edns::SUPPORTED_VERSION).is_le()
            && edns
                .client_subnet()
                .is_none_or(|subnet| subnet.is_ok_and(|subnet| subnet.scope() == 0))
    });
    if !edns || !request.answers.is_empty() || !request.additionals.is_empty() {
        return None;
    }
    match (qtype, request.authorities.as_slice()) {
        (RecordType::AXFR, []) => Some(Serial::new(0)),
        (RecordType::IXFR, [record])
            if record.class == dns_proto::Class::IN && record.name == request.questions[0].name =>
        {
            match &record.rdata {
                RData::Soa(soa) => Some(soa.serial),
                _ => None,
            }
        }
        _ => None,
    }
}

/// What the named client must get for `request` over the transport of `input`, from the fixture
/// alone, or `None` where a check before the zone answers or no zone is at the name. The rows of
/// the decision in the pipeline and IXFR over UDP.
fn expect(fixture: &Fixture, input: &Input<'_>, request: &Message<'_>) -> Option<Expect> {
    let qtype = transfer_asked(request)?;
    let client = shaped(request, qtype)?;
    let ixfr = qtype == RecordType::IXFR;
    match input.transport {
        Transport::Tcp => {}
        Transport::Udp if ixfr => {}
        transport => {
            let coded = !transport.is_datagram();
            return Some(Expect::Refused { coded, text: None });
        }
    }
    let zone = fixture.zones.at_apex(&request.questions[0].name)?;
    let id = zone.id().to_string();
    let home = id == "home-arpa";
    let kind = match ixfr {
        true => TransferKind::IxfrWhole,
        false => TransferKind::Axfr,
    };
    let whole = |reason| match !input.tight || home || zone.footprint() <= fixture.room {
        true => Expect::Whole(kind, reason),
        false => Expect::Busy,
    };
    let serial = zone.soa().serial;
    let starts = &fixture.versions[..fixture.versions.len() - 1];
    Some(match id.as_str() {
        "inner-fenced-arpa" => Expect::Refused {
            coded: true,
            text: None,
        },
        "fenced-arpa" => Expect::Refused {
            coded: true,
            text: Some(DESCENDANT),
        },
        "locked-arpa" => Expect::Refused {
            coded: true,
            text: Some(ENCRYPTED_ONLY),
        },
        "wait-arpa" if input.transport == Transport::Udp => Expect::OverTcp,
        _ if input.transport == Transport::Udp => Expect::Soa,
        "wait-arpa" => whole(ixfr.then_some(WholeReason::WholeZoneTime)),
        _ if !ixfr => whole(None),
        _ if client == serial || client.is_ahead_of(serial) => Expect::Soa,
        _ if !serial.is_ahead_of(client) => whole(Some(WholeReason::Undefined)),
        _ => match starts.iter().position(|zone| zone.soa().serial == client) {
            Some(at) if input.tight && at + 1 != starts.len() => whole(Some(WholeReason::Budget)),
            Some(at) => Expect::Incremental(at),
            None => whole(Some(WholeReason::NotHeld)),
        },
    })
}

/// The rules of the module documentation over one answer to `input`. `lists` is the count of
/// reads of a list while the pipeline decided it.
fn judge(
    fixture: &Fixture,
    input: &Input<'_>,
    outside: Option<&[u8]>,
    lists: usize,
    streamed: Streamed,
    out: &[u8],
) -> Result<Outcome, String> {
    if input.transport == Transport::Udp && lists != 0 {
        return Err("a query over UDP read a list of differences".to_owned());
    }
    match streamed {
        // A transfer query of the named client that reads is answered, whatever its shape: a drop
        // is for a query that does not read.
        Streamed::Once(Response::Drop) => {
            // Over a stream every refusal of the TSIG step goes out.
            if !input.transport.is_datagram()
                && super::step_refusal(input.query, input.transport).is_some()
            {
                return Err(
                    "a request that the TSIG step refuses got no answer over a stream".to_owned(),
                );
            }
            // Over UDP an unsigned refusal of the step that comes out longer than its query is
            // dropped, whatever the query asks.
            if input.transport.is_datagram()
                && out.is_empty()
                && super::step_refusal(input.query, input.transport).is_some_and(|refusal| {
                    let mut written = Vec::new();
                    !refusal.is_signed()
                        && refusal.write(input.server_limit, &mut written).is_ok()
                        && written.len() > input.query.len()
                })
            {
                return Ok(Outcome::Silent);
            }
            let read = Message::parse(input.query)
                .ok()
                .filter(|request| input.named && transfer_asked(request).is_some());
            match (out.is_empty(), read) {
                (true, None) => Ok(Outcome::Silent),
                (true, Some(_)) => Err("a transfer query that reads was dropped".to_owned()),
                (false, _) => Err("a dropped query left bytes to send".to_owned()),
            }
        }
        Streamed::Once(Response::Close) => Err("a close with no gate".to_owned()),
        Streamed::Transfer(transfer) => {
            let request = Message::parse(input.query)
                .map_err(|error| format!("a transfer of no query: {error}"))?;
            let expect = input
                .named
                .then(|| expect(fixture, input, &request))
                .flatten()
                .ok_or("a transfer where the fixture expects none")?;
            let zone = fixture
                .zones
                .at_apex(&request.questions[0].name)
                .ok_or("a transfer of no zone")?;
            let (how, read) = read_back(transfer, &request, zone.apex(), input.server_limit);
            judge_transfer(fixture, expect, how, read?, zone)
        }
        Streamed::Once(Response::Answered | Response::AnsweredThenClose) => {
            if let Some(refused) = refusal_for_fuzzing(input.query, out, input.transport) {
                return refused.map(Outcome::Once);
            }
            let (request, answer) =
                answer_checked(input.query, out, input.transport, input.server_limit)?;
            if transfer_asked(&request).is_none() {
                return Ok(Outcome::Once(answer.rcode()));
            }
            if !input.named {
                stranger_learns_nothing(&answer, outside)?;
                return Ok(Outcome::Once(answer.rcode()));
            }
            let soa = fixture
                .zones
                .at_apex(&request.questions[0].name)
                .and_then(|zone| zone.transfer_order().next());
            match expect(fixture, input, &request) {
                Some(expect) => judge_once(
                    expect,
                    &request,
                    out,
                    soa,
                    (input.transport, input.server_limit),
                ),
                None => judge_unexpected(&answer),
            }
        }
    }
}

/// The kind and the reason of `transfer`, the answer to `request` for the zone at `apex`, and its
/// messages read back through `Reader` in the mode of the question, each with the OPT record of
/// the payload size `payload`. It ends the transfer.
fn read_back(
    transfer: Transfer,
    request: &Message<'_>,
    apex: &Name<'static>,
    payload: u16,
) -> (
    (TransferKind, Option<WholeReason>),
    Result<Transferred, String>,
) {
    let mode = match transfer_asked(request) {
        Some(RecordType::IXFR) => Mode::Ixfr {
            serial: shaped(request, RecordType::IXFR).unwrap_or(Serial::new(0)),
            datagram: false,
        },
        _ => Mode::Axfr,
    };
    let limits = Limits {
        records: 1_000,
        messages: 100,
        octets: 1 << 22,
    };
    let messages: Vec<_> = transfer.messages().collect();
    let read = super::opt_of_each_message(request, Some(payload), &messages).and_then(|()| {
        read_stream(
            Reader::new(request.id, apex.clone(), mode, limits),
            messages.into_iter(),
        )
    });
    let how = (transfer.kind(), transfer.reason());
    transfer.end(Ended::Sent);
    (how, read)
}

/// A transfer of the kind and the reason `how`, read back as `read`, against `expect`: a run of
/// differences applies strictly to the version at the serial of the client and gives `zone`, and
/// a whole zone holds the records of `zone`.
fn judge_transfer(
    fixture: &Fixture,
    expect: Expect,
    how: (TransferKind, Option<WholeReason>),
    read: Transferred,
    zone: &zone::Zone,
) -> Result<Outcome, String> {
    match (expect, read) {
        (Expect::Incremental(at), Transferred::Incremental { differences, .. })
            if how == (TransferKind::IxfrIncremental, None) =>
        {
            let from = Secondary::of(&fixture.versions[at]);
            let after = apply_strict(&from, differences.iter())
                .map_err(|error| format!("a run that does not apply strictly: {error}"))?;
            match after == Secondary::of(zone) {
                true => Ok(Outcome::Incremental),
                false => Err("a run that does not end at the zone".to_owned()),
            }
        }
        (Expect::Whole(kind, reason), Transferred::Whole { soa, records })
            if how == (kind, reason) =>
        {
            let order: Vec<_> = zone.transfer_order().cloned().collect();
            let read: Vec<_> = std::iter::once(soa).chain(records).collect();
            match order.split_last().map(|(_, middle)| middle) == Some(read.as_slice()) {
                true => Ok(Outcome::Transfer),
                false => Err("the records of the stream are not those of the zone".to_owned()),
            }
        }
        (expect, read) => {
            let form = match read {
                Transferred::Whole { .. } => "whole",
                Transferred::Incremental { .. } => "incremental",
                Transferred::Current { .. } | Transferred::OverTcp { .. } => "one SOA",
            };
            Err(format!(
                "a transfer {how:?}, read {form}, where the fixture expects {expect:?}"
            ))
        }
    }
}

/// The answer to a transfer query of the named client for which [`expect`] gives nothing: one that
/// a check of its shape answers, a name below an apex, or a name outside every zone. It gets
/// FORMERR, BADVERS, NOTAUTH or REFUSED, with no record.
fn judge_unexpected(answer: &Message<'_>) -> Result<Outcome, String> {
    let rcode = answer.rcode();
    let records = answer.answers.len() + answer.authorities.len() + answer.additionals.len();
    let codes = [
        Rcode::FORMERR,
        Rcode::BADVERS,
        Rcode::NOTAUTH,
        Rcode::REFUSED,
    ];
    match codes.contains(&rcode) && records == 0 {
        true => Ok(Outcome::Once(rcode)),
        false => Err(format!(
            "{rcode:?} with {records} records to a transfer query that the fixture does not answer"
        )),
    }
}

/// The message `wire` against `expect`, as the answer to `request` over the transport of `on`,
/// with the payload size of the server beside it. `soa` is the
/// SOA record of the zone at the name. The SOA alone reads through `Reader` as current or as an
/// answer that asks again over TCP, and TC with no record reads as truncated.
fn judge_once(
    expect: Expect,
    request: &Message<'_>,
    wire: &[u8],
    soa: Option<&Record<'static>>,
    on: (Transport, u16),
) -> Result<Outcome, String> {
    let (transport, server_limit) = on;
    let answer =
        Message::parse(wire).map_err(|error| format!("an answer that does not read: {error}"))?;
    // The SOA alone over TCP is the one message of a transfer: its OPT record follows the request
    // and the payload size of the server, as every message of a stream does.
    if expect == Expect::Soa && transport == Transport::Tcp {
        super::opt_of_each_message(request, Some(server_limit), &[Ok(wire.to_vec())])?;
    }
    let opt = request.edns.is_some();
    let read = soa
        .zip(shaped(request, RecordType::IXFR))
        .map(|(soa, serial)| {
            let mode = Mode::Ixfr {
                serial,
                datagram: transport == Transport::Udp,
            };
            let limits = Limits {
                records: 10,
                messages: 1,
                octets: 1 << 16,
            };
            let read = Reader::new(request.id, soa.name.clone(), mode, limits).read(wire);
            (soa, read)
        });
    let rcode = answer.rcode();
    let flags = answer.flags;
    let records = answer.answers.len() + answer.authorities.len() + answer.additionals.len();
    let codes: Vec<(u16, String)> = answer
        .edns
        .iter()
        .flat_map(|edns| edns.extended_errors())
        .map(|error| error.map_or((0, String::new()), |e| (e.code().value(), e.text().into())))
        .collect();
    let fine = match expect {
        Expect::Soa => {
            rcode == Rcode::NOERROR
                && !flags.truncated()
                && records == 1
                && soa.is_some_and(|soa| answer.answers.as_slice() == std::slice::from_ref(soa))
                && matches!(read, Some((soa, Ok(Step::Done(
                    Transferred::Current { soa: got } | Transferred::OverTcp { soa: got },
                )))) if got == *soa)
        }
        Expect::OverTcp => {
            rcode == Rcode::NOERROR
                && flags.truncated()
                && flags.authoritative()
                && records == 0
                && matches!(read, Some((_, Err(TransferError::Truncated))))
        }
        Expect::Busy => rcode == Rcode::SERVFAIL && records == 0,
        Expect::Refused { coded, text } => {
            let want: Vec<(u16, String)> = (coded && opt)
                .then(|| (18, text.unwrap_or_default().to_owned()))
                .into_iter()
                .collect();
            rcode == Rcode::REFUSED && records == 0 && codes == want
        }
        Expect::Whole(..) | Expect::Incremental(_) => false,
    };
    match fine {
        true => Ok(Outcome::Once(rcode)),
        false => Err(format!(
            "{rcode:?} with {records} records, TC {}, codes {codes:?}, where the fixture expects \
             {expect:?}",
            flags.truncated()
        )),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(super) mod tests {
    use super::super::tests::{input, query};
    use super::*;

    /// The control bytes of the gate open: TCP, TCP from a stranger, TLS, UDP, UDP from a
    /// stranger, and TCP under the tight budget.
    const TCP: u8 = 26;
    const TCP_STRANGER: u8 = 36;
    const TLS: u8 = 27;
    const UDP: u8 = 25;
    const UDP_STRANGER: u8 = 35;
    const TIGHT: u8 = 66;

    /// An IXFR of `name` from `serial`, over the transport of `control`.
    fn ixfr(control: u8, name: &str, serial: u32) -> Vec<u8> {
        input(control, &query(name, RecordType::IXFR, Some(serial)))
    }

    /// The seeds of the gate open, each with what the entry must do with it, by hand: an IXFR from
    /// each serial of the list, and each row of the decision over TCP and over UDP. The seeds test
    /// of the parent module writes and holds them.
    pub(in crate::transfer::fuzzing) fn seeds() -> Vec<(String, Vec<u8>, Outcome)> {
        let [s0, s1, s2, z] = SERIALS;
        let (whole, run) = (Outcome::Transfer, Outcome::Incremental);
        let [noerror, refused] = [Rcode::NOERROR, Rcode::REFUSED].map(Outcome::Once);
        // The label, the control byte, the name, the serial of an IXFR or `None` for an AXFR, and
        // the outcome.
        let rows = [
            ("tcp-from-0", TCP, HOME, Some(s0), run),
            ("tcp-from-1", TCP, HOME, Some(s1), run),
            ("tcp-from-2", TCP, HOME, Some(s2), run),
            ("tcp-current", TCP, HOME, Some(z), noerror),
            ("tcp-ahead", TCP, HOME, Some(z + 1), noerror),
            ("tcp-never-served", TCP, HOME, Some(0), whole),
            ("tcp-older", TCP, HOME, Some(s0 - 1), whole),
            ("tcp-half-space", TCP, HOME, Some(z ^ (1 << 31)), whole),
            ("tcp-axfr", TCP, HOME, None, whole),
            ("tcp-whole-zone-time", TCP, WAIT, Some(5), whole),
            ("tcp-descendant", TCP, FENCED, Some(7), refused),
            ("tcp-inner", TCP, INNER, None, refused),
            ("tcp-locked", TCP, LOCKED, Some(0), refused),
            ("tcp-stranger", TCP_STRANGER, HOME, Some(s0), refused),
            ("tls", TLS, HOME, Some(s0), refused),
            ("tight-newest", TIGHT, HOME, Some(s2), run),
            ("tight-oldest", TIGHT, HOME, Some(s0), whole),
            (
                "tight-other",
                TIGHT,
                WAIT,
                None,
                Outcome::Once(Rcode::SERVFAIL),
            ),
            ("udp-behind", UDP, HOME, Some(s1), noerror),
            ("udp-current", UDP, HOME, Some(z), noerror),
            ("udp-whole-zone-time", UDP, WAIT, Some(5), noerror),
            ("udp-descendant", UDP, FENCED, Some(7), refused),
            ("udp-locked", UDP, LOCKED, Some(0), refused),
            ("udp-axfr", UDP, HOME, None, refused),
            ("udp-stranger", UDP_STRANGER, HOME, Some(s0), refused),
        ];
        let mut seeds: Vec<_> = rows
            .into_iter()
            .map(|(label, control, name, serial, outcome)| {
                let qtype = serial.map_or(RecordType::AXFR, |_| RecordType::IXFR);
                let bytes = input(control, &query(name, qtype, serial));
                (format!("stream-ixfr-{label}"), bytes, outcome)
            })
            .collect();
        let a = query("h01.home.arpa", RecordType::A, None);
        seeds.push(("stream-ixfr-udp-a".to_owned(), input(UDP, &a), noerror));
        seeds
    }

    /// What the pipeline does with `bytes`, an input of the gate open, and the input.
    async fn run(bytes: &[u8]) -> (Input<'_>, Streamed, Vec<u8>) {
        let input = super::super::stream_input(bytes).unwrap();
        let service = service(fixture().unwrap(), false);
        let sender = if input.named { NAMED } else { STRANGER };
        let context = context(sender, input.transport, 1232).unwrap();
        let mut out = Vec::new();
        let streamed = entered(&service, input.query, context, &mut out).await;
        (input, streamed, out)
    }

    /// The transfer of `bytes`, read back.
    async fn read(bytes: &[u8]) -> ((TransferKind, Option<WholeReason>), Transferred) {
        let (input, streamed, _) = run(bytes).await;
        let Streamed::Transfer(transfer) = streamed else {
            panic!("no transfer");
        };
        let request = Message::parse(input.query).unwrap();
        let apex = Name::from_text(HOME).unwrap();
        let (how, read) = read_back(transfer, &request, &apex, 1232);
        (how, read.unwrap())
    }

    /// Each check of [`judge`], [`judge_transfer`] and [`judge_once`] fails on a break, beside its
    /// control, the answer that the pipeline gives.
    #[tokio::test]
    async fn each_check_has_a_break() {
        let fixture = fixture().unwrap();
        let home = fixture
            .zones
            .at_apex(&Name::from_text(HOME).unwrap())
            .unwrap();
        let fails = |result: Result<Outcome, String>, text: &str| {
            assert!(
                result.as_ref().is_err_and(|e| e.contains(text)),
                "{text}: {result:?}"
            );
        };
        // A query over UDP that reads a list.
        let udp = ixfr(UDP, HOME, SERIALS[0]);
        let (input, streamed, out) = run(&udp).await;
        let control = judge(fixture, &input, None, 0, streamed, &out);
        assert_eq!(control, Ok(Outcome::Once(Rcode::NOERROR)));
        let (input, streamed, out) = run(&udp).await;
        fails(
            judge(fixture, &input, None, 1, streamed, &out),
            "read a list",
        );
        // A transfer to a stranger.
        let from = ixfr(TCP, HOME, SERIALS[0]);
        let (named, streamed, out) = run(&from).await;
        let stranger = Input {
            named: false,
            ..named
        };
        fails(
            judge(fixture, &stranger, None, 0, streamed, &out),
            "expects none",
        );
        // A run that starts at another serial, and one that stops short of the zone.
        let (how, run_0) = read(&from).await;
        let at_0 = Expect::Incremental(0);
        assert_eq!(
            judge_transfer(fixture, at_0, how, run_0.clone(), home),
            Ok(Outcome::Incremental)
        );
        let (_, run_1) = read(&ixfr(TCP, HOME, SERIALS[1])).await;
        fails(
            judge_transfer(fixture, at_0, how, run_1, home),
            "apply strictly",
        );
        let Transferred::Incremental {
            soa,
            mut differences,
        } = run_0.clone()
        else {
            panic!("not incremental");
        };
        differences.pop();
        let short = Transferred::Incremental { soa, differences };
        fails(
            judge_transfer(fixture, at_0, how, short, home),
            "end at the zone",
        );
        // The whole zone where a run is due, a reason that is not the one due, and a record lost.
        let (whole, records) = read(&ixfr(TCP, HOME, 0)).await;
        fails(
            judge_transfer(fixture, at_0, whole, records.clone(), home),
            "expects",
        );
        let budget = Expect::Whole(TransferKind::IxfrWhole, Some(WholeReason::Budget));
        let not_held = Expect::Whole(TransferKind::IxfrWhole, Some(WholeReason::NotHeld));
        fails(
            judge_transfer(fixture, budget, whole, records.clone(), home),
            "expects",
        );
        let control = judge_transfer(fixture, not_held, whole, records.clone(), home);
        assert_eq!(control, Ok(Outcome::Transfer));
        let Transferred::Whole { soa, mut records } = records else {
            panic!("not whole");
        };
        records.pop();
        let lost = Transferred::Whole { soa, records };
        fails(
            judge_transfer(fixture, not_held, whole, lost, home),
            "not those",
        );
        // One message: the SOA and one more record, TC clear where it must be set, SERVFAIL where
        // a transfer is due, and the text of another refusal. Each reads back through `Reader`.
        let soa = home.transfer_order().next();
        let udp = Transport::Udp;
        let current_query = ixfr(UDP, HOME, SERIALS[3]);
        let asked = Message::parse(&current_query[3..]).unwrap();
        let (_, _, current) = run(&current_query).await;
        let noerror = Ok(Outcome::Once(Rcode::NOERROR));
        assert_eq!(
            judge_once(Expect::Soa, &asked, &current, soa, (udp, 1232)),
            noerror
        );
        let mut answer = Message::parse(&current).unwrap();
        answer
            .answers
            .push(home.transfer_order().nth(1).cloned().unwrap());
        let longer = wire(&answer);
        fails(
            judge_once(Expect::Soa, &asked, &longer, soa, (udp, 1232)),
            "expects Soa",
        );
        let mut other = Message::parse(&current).unwrap();
        other.id ^= 1;
        let other = wire(&other);
        fails(
            judge_once(Expect::Soa, &asked, &other, soa, (udp, 1232)),
            "expects Soa",
        );
        // Over TCP the SOA alone is the one message of a transfer: its OPT record carries the
        // payload size of the server, and a reply with another size or with no OPT record fails.
        // Breaks: the check of the OPT record left out over TCP; the size of the server not read.
        let tcp_query = ixfr(TCP, HOME, SERIALS[3]);
        let asked_tcp = Message::parse(&tcp_query[3..]).unwrap();
        let (_, _, tcp_current) = run(&tcp_query).await;
        let tcp = (Transport::Tcp, 1232);
        assert_eq!(
            judge_once(Expect::Soa, &asked_tcp, &tcp_current, soa, tcp),
            noerror
        );
        let mut sized = Message::parse(&tcp_current).unwrap();
        sized.edns = sized.edns.map(|mut edns| {
            edns.payload_size = 4096;
            edns
        });
        fails(
            judge_once(Expect::Soa, &asked_tcp, &wire(&sized), soa, tcp),
            "OPT record",
        );
        let mut bare = Message::parse(&tcp_current).unwrap();
        bare.edns = None;
        fails(
            judge_once(Expect::Soa, &asked_tcp, &wire(&bare), soa, tcp),
            "OPT record",
        );
        let wait = fixture
            .zones
            .at_apex(&Name::from_text(WAIT).unwrap())
            .unwrap();
        let wait_soa = wait.transfer_order().next();
        let waiting_query = ixfr(UDP, WAIT, 5);
        let asked = Message::parse(&waiting_query[3..]).unwrap();
        let (_, _, waiting) = run(&waiting_query).await;
        let over = judge_once(Expect::OverTcp, &asked, &waiting, wait_soa, (udp, 1232));
        assert_eq!(over, noerror);
        let mut answer = Message::parse(&waiting).unwrap();
        answer.flags = answer.flags.with_truncated(false);
        let cleared = wire(&answer);
        fails(
            judge_once(Expect::OverTcp, &asked, &cleared, wait_soa, (udp, 1232)),
            "OverTcp",
        );
        // An answer with another ID keeps every flag and record, and the reader alone refuses it.
        let mut other = Message::parse(&waiting).unwrap();
        other.id ^= 1;
        let other = wire(&other);
        fails(
            judge_once(Expect::OverTcp, &asked, &other, wait_soa, (udp, 1232)),
            "OverTcp",
        );
        answer.set_rcode(Rcode::SERVFAIL);
        let failed = wire(&answer);
        let busy = Ok(Outcome::Once(Rcode::SERVFAIL));
        assert_eq!(
            judge_once(Expect::Busy, &asked, &failed, None, (udp, 1232)),
            busy
        );
        fails(
            judge_once(not_held, &asked, &failed, None, (udp, 1232)),
            "expects Whole",
        );
        let fenced_query = ixfr(TCP, FENCED, 7);
        let asked = Message::parse(&fenced_query[3..]).unwrap();
        let (_, _, fenced) = run(&fenced_query).await;
        let descendant = Expect::Refused {
            coded: true,
            text: Some(DESCENDANT),
        };
        let tcp = Transport::Tcp;
        let refused = Ok(Outcome::Once(Rcode::REFUSED));
        assert_eq!(
            judge_once(descendant, &asked, &fenced, None, (tcp, 1232)),
            refused
        );
        let plain = Expect::Refused {
            coded: true,
            text: None,
        };
        fails(
            judge_once(plain, &asked, &fenced, None, (tcp, 1232)),
            "expects Refused",
        );
    }

    /// The bytes of `message`.
    fn wire(message: &Message<'_>) -> Vec<u8> {
        let mut bytes = Vec::new();
        message.write(&mut bytes).unwrap();
        bytes
    }

    /// A transfer query that the fixture does not answer gets a refusal or a code of its shape with
    /// no record, and a transfer query that reads is never dropped. The controls are the answers
    /// that the pipeline gives, and a drop of a query that does not read. The breaks: the SOA of
    /// the zone sent to an IXFR with no SOA in its authority section, and a drop of a transfer
    /// query that reads, of a shape that the fixture answers and of one that it does not.
    #[tokio::test]
    async fn a_query_that_the_fixture_does_not_answer_gets_a_refusal() {
        let fixture = fixture().unwrap();
        let unshaped = input(UDP, &query(HOME, RecordType::IXFR, None));
        let (input_of, streamed, out) = run(&unshaped).await;
        let formerr = judge(fixture, &input_of, None, 0, streamed, &out);
        assert_eq!(formerr, Ok(Outcome::Once(Rcode::FORMERR)));
        let (_, _, current) = run(&ixfr(UDP, HOME, SERIALS[3])).await;
        let answered = Streamed::Once(Response::Answered);
        fails_with(
            judge(fixture, &input_of, None, 0, answered, &current),
            "does not answer",
        );
        let below = input(TCP, &query("h01.home.arpa", RecordType::AXFR, None));
        let (input_of, streamed, out) = run(&below).await;
        let notauth = judge(fixture, &input_of, None, 0, streamed, &out);
        assert_eq!(notauth, Ok(Outcome::Once(Rcode::NOTAUTH)));
        let due = ixfr(UDP, HOME, SERIALS[0]);
        let (input_of, _, _) = run(&due).await;
        let dropped = Streamed::Once(Response::Drop);
        fails_with(judge(fixture, &input_of, None, 0, dropped, &[]), "dropped");
        let input_of = super::super::stream_input(&unshaped).unwrap();
        let dropped = Streamed::Once(Response::Drop);
        fails_with(judge(fixture, &input_of, None, 0, dropped, &[]), "dropped");
        let garbage = [UDP, 0x04, 0xd0, 0x01];
        let input_of = super::super::stream_input(&garbage).unwrap();
        let silent = judge(
            fixture,
            &input_of,
            None,
            0,
            Streamed::Once(Response::Drop),
            &[],
        );
        assert_eq!(silent, Ok(Outcome::Silent));
    }

    /// Over UDP, an AXFR whose TSIG record names a key that the service does not hold, with MAC
    /// Size 0 and a key name that points into the header, draws a BADKEY one octet longer than the
    /// query, which the pipeline drops, and the oracle takes the drop. Over TCP the same query gets
    /// its refusal. Break: the oracle takes the drop of a transfer query that reads as a fault,
    /// whatever its refusal.
    #[tokio::test]
    async fn a_refusal_longer_than_its_query_over_udp_may_be_dropped() {
        let fixture = fixture().unwrap();
        let pointed = |control: u8| {
            let mut data = input(control, &query(HOME, RecordType::AXFR, None));
            let mut rdata = b"\x0bhmac-sha256\x00".to_vec();
            rdata.extend_from_slice(&[0, 0, 0, 0, 0, 1, 1, 44, 0, 0, 0x6a, 0x01, 0, 0, 0, 0]);
            data.extend_from_slice(&[0xc0, 5, 0, 250, 0, 255, 0, 0, 0, 0, 0]);
            data.push(u8::try_from(rdata.len()).unwrap());
            data.extend_from_slice(&rdata);
            data[14] += 1;
            data
        };
        let udp = pointed(UDP);
        let (input_of, streamed, out) = run(&udp).await;
        assert!(matches!(streamed, Streamed::Once(Response::Drop)));
        assert_eq!(
            judge(fixture, &input_of, None, 0, streamed, &out),
            Ok(Outcome::Silent)
        );
        let tcp = pointed(TCP);
        let (input_of, streamed, out) = run(&tcp).await;
        assert_eq!(
            judge(fixture, &input_of, None, 0, streamed, &out),
            Ok(Outcome::Once(Rcode::NOTAUTH))
        );
    }

    fn fails_with(result: Result<Outcome, String>, text: &str) {
        assert!(
            result.as_ref().is_err_and(|e| e.contains(text)),
            "{text}: {result:?}"
        );
    }
}
