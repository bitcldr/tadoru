//! The case of the outbound name, chosen at random (draft-vixie-dnsext-dns0x20).
//!
//! Every server treats `WwW.eXamPLe.CoM` and `www.example.com` as one name, and every widely used
//! one copies the question back bit for bit. So the case of each letter carries one bit that an
//! off-path attacker has to guess, at no cost in queries or bytes. The draft expired in 2008 and
//! was never adopted. The widely used resolvers do this anyway, and so does this one.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use dns_proto::{
    Header, MailName, Message, MessageKind, Name, Opcode, ProtoError, Question, RData, Record,
};
use rand::Rng;
use tadoru_core::Destination;

/// The same name with the case of every letter chosen at random.
///
/// One bit per letter, in the 0x20 position, for the bytes `A` to `Z` and `a` to `z`. Anything
/// else is copied. It walks the labels rather than the bytes, so a length octet is never read as
/// a letter.
pub(crate) fn randomise_case(name: &Name<'_>, rng: &mut impl Rng) -> Name<'static> {
    let mut wire = Vec::with_capacity(name.wire_len());
    for label in name.labels() {
        // A label is at most 63 bytes, which the name held when it was built.
        wire.push(u8::try_from(label.len()).unwrap_or(u8::MAX));
        for &byte in label {
            let flipped = match byte.is_ascii_alphabetic() && rng.random::<bool>() {
                true => byte ^ 0x20,
                false => byte,
            };
            wire.push(flipped);
        }
    }
    wire.push(0);
    // The labels are the input's, of the same lengths, so the result is a name of the same length.
    match Name::parse(&wire, 0) {
        Ok((randomised, _)) => randomised.into_owned(),
        Err(_) => name.clone().into_owned(),
    }
}

/// What one datagram or one stream reply turned out to be.
#[derive(Debug)]
pub(crate) enum Read {
    /// A reply to our query, every attribute agreeing, the case included, with the name that went
    /// out put back in the case the caller asked in.
    Reply(Message<'static>),
    /// Every attribute of RFC 5452 section 9.1 agrees and the case does not. Either an attacker
    /// who guessed the rest, or a server that rewrites the case.
    CaseMismatch,
    /// Not a reply to our query. A datagram keeps the wait going.
    NotOurs,
    /// A reply to our query that does not parse.
    Unparsable(ProtoError),
}

/// Whether `bytes` is the reply to the query `id` for `asked`, whose name went out as `outbound`,
/// by its header and its question alone, the case aside. It writes nothing, so a caller can check
/// the octets as they came, such as a TSIG record, before [`read_reply`] puts the case back.
pub(crate) fn matches(bytes: &[u8], id: u16, asked: &Question<'_>, outbound: &Name<'_>) -> bool {
    matched(bytes, id, asked, outbound).is_some()
}

/// The question of the reply to the query `id` and the octets of its name as written, where the
/// header and the question match the query: the ID, a response to a standard query with one
/// question, the type, the class, and the name in any case and in full.
fn matched(
    bytes: &[u8],
    id: u16,
    asked: &Question<'_>,
    outbound: &Name<'_>,
) -> Option<(Question<'static>, usize)> {
    let header = Header::parse(bytes).ok()?;
    if header.id != id
        || header.flags.kind() != MessageKind::Response
        || header.flags.opcode() != Opcode::QUERY
        || header.qdcount() != 1
    {
        return None;
    }
    let (question, end) = Question::parse(bytes, Header::LEN).ok()?;
    // The type and the class take four bytes after the name, so the rest is the name as written.
    let span = end.saturating_sub(Header::LEN + 4);
    if question.qtype != asked.qtype
        || question.qclass != asked.qclass
        || question.name != *outbound
        || span != outbound.wire_len()
    {
        return None;
    }
    Some((question.into_owned(), span))
}

/// Read a reply in the order the draft asks for: the header and the question alone, then the
/// tests, then the question's name put back in the caller's case, and only then the whole message.
///
/// `asked` is the question as the caller wrote it, and `outbound` is its name as it went out,
/// randomised or not. The name goes back into the buffer before the rest is parsed, because a
/// record's owner is usually a pointer into the question, and a pointer reads the bytes it points
/// at. A name a server wrote out in full carries our randomised case in bytes of its own, so a
/// pass after the parse puts every suffix equal to the name back as well, in owners and in the
/// names inside record data.
///
/// A reply whose question name is compressed is not ours. No real server writes one, and the
/// overwrite has to cover the whole name. `randomised` says whether the case was chosen for this
/// query. Where it was not, a server that rewrote the case has told us nothing.
pub(crate) fn read_reply(
    bytes: &mut [u8],
    id: u16,
    asked: &Question<'_>,
    outbound: &Name<'_>,
    randomised: bool,
) -> Read {
    let Some((question, span)) = matched(bytes, id, asked, outbound) else {
        return Read::NotOurs;
    };
    // Held until the whole message parses. A datagram that matches every attribute and does not
    // parse is not a reply at all, and it must not end the wait. Found by review.
    let mismatched = randomised && !question.name.eq_exact(outbound);
    // One copy of the same length, because case is all that differs.
    let original = asked.name.wire();
    if let Some(target) = bytes.get_mut(Header::LEN..Header::LEN + span) {
        target.copy_from_slice(original);
    }
    match Message::parse(bytes) {
        Ok(_) if mismatched => Read::CaseMismatch,
        Ok(reply) => {
            let mut reply = reply.into_owned();
            restore(&mut reply, &asked.name);
            Read::Reply(reply)
        }
        Err(source) => Read::Unparsable(source),
    }
}

/// Put every name at or below `asked` back in its case, in every record of the reply.
fn restore(reply: &mut Message<'static>, asked: &Name<'_>) {
    for record in reply
        .answers
        .iter_mut()
        .chain(reply.authorities.iter_mut())
        .chain(reply.additionals.iter_mut())
    {
        restore_record(record, asked);
    }
}

fn restore_record(record: &mut Record<'static>, asked: &Name<'_>) {
    record.name = in_case(&record.name, asked);
    match &mut record.rdata {
        RData::Ns(name) | RData::Cname(name) | RData::Ptr(name) | RData::Dname(name) => {
            *name = in_case(name, asked)
        }
        RData::Rp(rp) => {
            rp.mailbox = in_case(&rp.mailbox, asked);
            rp.text = in_case(&rp.text, asked);
        }
        RData::Naptr(naptr) => {
            let restored = in_case(naptr.replacement(), asked);
            *naptr = naptr.clone().with_replacement(restored);
        }
        RData::Mx { exchange, .. } => *exchange = in_case(exchange, asked),
        RData::Srv { target, .. } => *target = in_case(target, asked),
        RData::Soa(soa) => {
            soa.mname = in_case(&soa.mname, asked);
            soa.rname = in_case(&soa.rname, asked);
        }
        RData::Minfo { rmailbx, emailbx } => {
            *rmailbx = in_case(rmailbx, asked);
            *emailbx = in_case(emailbx, asked);
        }
        RData::MailName(mail) => {
            if let Some(restored) = MailName::new(mail.record_type(), in_case(mail.name(), asked)) {
                *mail = restored;
            }
        }
        // A server that compresses the Signer's Name points it at the question, which carries the
        // random case. Found by review.
        RData::Rrsig(signature) => {
            let restored = in_case(signature.signer_name(), asked);
            *signature = signature.clone().with_signer_name(restored);
        }
        // No name, or a name whose case a signature covers. The next name of NSEC keeps its case
        // in the canonical form (RFC 6840 section 5.1), so the case it came with is the case its
        // signature holds. The names above are folded in the canonical form, so their case is
        // free. Named one by one rather than by a wildcard, so a variant added to `RData` fails to
        // compile here until it says which kind it is. Review found RP and DNAME missing.
        RData::A(_)
        | RData::Aaaa(_)
        | RData::Txt(_)
        | RData::Dnskey(_)
        | RData::Ds(_)
        | RData::Nsec(_)
        | RData::Nsec3(_)
        | RData::Nsec3Param(_)
        | RData::Dhcid(_)
        | RData::Hinfo(_)
        | RData::Apl(_)
        | RData::Caa(_)
        | RData::Tlsa(_)
        | RData::Sshfp(_)
        | RData::Svcb(_)
        | RData::Https(_)
        | RData::Uri(_)
        | RData::Zonemd(_)
        | RData::Unknown(_) => {}
    }
}

/// `name` with the labels it shares with the end of `asked` written in `asked`'s case.
///
/// The longest shared suffix at label boundaries, rather than `asked` whole. An SOA owned by
/// `ExAmPlE.com` in a reply to `www.ExAmPlE.com` shares two labels with the question and none of
/// it is at or below it, and its case came from our query all the same. Found by review.
fn in_case(name: &Name<'_>, asked: &Name<'_>) -> Name<'static> {
    let mine: Vec<&[u8]> = name.labels().collect();
    let theirs: Vec<&[u8]> = asked.labels().collect();
    let shared = mine
        .iter()
        .rev()
        .zip(theirs.iter().rev())
        .take_while(|(a, b)| a.eq_ignore_ascii_case(b))
        .count();
    if shared == 0 {
        return name.clone().into_owned();
    }
    let mut wire = Vec::with_capacity(name.wire_len());
    let kept = mine.len() - shared;
    for label in mine[..kept].iter().chain(&theirs[theirs.len() - shared..]) {
        wire.push(u8::try_from(label.len()).unwrap_or(u8::MAX));
        wire.extend_from_slice(label);
    }
    wire.push(0);
    match Name::parse(&wire, 0) {
        Ok((restored, _)) => restored.into_owned(),
        Err(_) => name.clone().into_owned(),
    }
}

/// How long a mark lasts, and the window three strikes have to fall in.
const MARK_LIFE: Duration = Duration::from_secs(3600);

/// How many strikes over UDP mark a server that also refuses TCP.
const STRIKES: u8 = 3;

/// How many addresses the table remembers. A mark is rare, and a table that grew with every
/// address a walk ever asked would be memory an attacker's namespace chooses the size of.
const MOST_ADDRESSES: usize = 4096;

/// The servers known not to copy the case of the question.
///
/// A mismatch over TCP marks a server at once, because an off-path attacker cannot inject into
/// a connection this server opened, so it proves the server rewrote the case. A mismatch over UDP
/// proves nothing alone. It earns a strike only where the server then failed the TCP check by not
/// answering over TCP at all, and three strikes inside an hour mark it, which covers a server that
/// refuses TCP. A mismatch over UDP followed by a clean reply over TCP was somebody else's
/// datagram, and it earns nothing. Review found the first version striking on any mismatch over
/// UDP, which let three forged datagrams in an hour turn the randomisation off. A marked server is asked in the case the caller wrote
/// for an hour. So one injected datagram moves nothing, and an attacker cannot force the fallback.
///
/// It is a table of its own rather than part of the walk's `ServerHealth`. The client reads it,
/// and in both modes, while the walk alone keeps `ServerHealth`. So the server builds one table
/// once, hands it to the forwarding client and to the walk's, and keeps it across a reload.
#[derive(Debug, Default)]
pub struct CaseMarks {
    held: Mutex<HashMap<Destination, Mark>>,
}

#[derive(Debug, Clone, Copy)]
struct Mark {
    /// When the first strike of the current window arrived.
    window: Instant,
    strikes: u8,
    marked_until: Option<Instant>,
}

impl CaseMarks {
    /// Whether the case is randomised for a query to `address` now.
    pub(crate) fn randomises(&self, address: &Destination, now: Instant) -> bool {
        let held = self.lock();
        !held
            .get(address)
            .and_then(|mark| mark.marked_until)
            .is_some_and(|until| until > now)
    }

    /// A mismatch over UDP: one strike, and the third inside an hour marks the server.
    pub(crate) fn strike(&self, address: &Destination, now: Instant) {
        let mut held = self.lock();
        let mark = self.entry(&mut held, address, now);
        if now.saturating_duration_since(mark.window) >= MARK_LIFE {
            mark.window = now;
            mark.strikes = 0;
        }
        mark.strikes = mark.strikes.saturating_add(1);
        if mark.strikes >= STRIKES {
            mark.marked_until = Some(now + MARK_LIFE);
        }
    }

    /// A mismatch over TCP, which is proof: the server is marked at once.
    pub(crate) fn mark(&self, address: &Destination, now: Instant) {
        let mut held = self.lock();
        self.entry(&mut held, address, now).marked_until = Some(now + MARK_LIFE);
    }

    fn entry<'m>(
        &self,
        held: &'m mut HashMap<Destination, Mark>,
        address: &Destination,
        now: Instant,
    ) -> &'m mut Mark {
        if held.len() >= MOST_ADDRESSES && !held.contains_key(address) {
            // What died goes first, and where nothing did, one entry goes to make room. A table
            // full of live marks is an attack on this table, and forgetting one mark costs one
            // query an hour against a server that does not copy the case.
            held.retain(|_, mark| {
                mark.marked_until.is_some_and(|until| until > now)
                    || now.saturating_duration_since(mark.window) < MARK_LIFE
            });
            if held.len() >= MOST_ADDRESSES
                && let Some(any) = held.keys().next().cloned()
            {
                held.remove(&any);
            }
        }
        held.entry(address.clone()).or_insert(Mark {
            window: now,
            strikes: 0,
            marked_until: None,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Destination, Mark>> {
        match self.held.lock() {
            Ok(held) => held,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    /// The result is the same name under the DNS comparison, over a hundred runs.
    #[test]
    fn the_name_is_the_same_name() {
        let mut rng = rand::rng();
        let original = name("www.example.com");
        for _ in 0..100 {
            assert_eq!(randomise_case(&original, &mut rng), original);
        }
    }

    /// A label of digits has nothing to flip, and the labels after it do.
    #[test]
    fn a_label_of_digits_comes_back_unchanged() {
        let mut rng = rand::rng();
        let original = name("192.in-addr.arpa");
        for _ in 0..100 {
            let randomised = randomise_case(&original, &mut rng);
            assert_eq!(randomised.labels().next(), Some(&b"192"[..]));
        }
    }

    /// The same labels of the same lengths, so no length octet was treated as a letter.
    #[test]
    fn the_label_structure_survives() {
        let mut rng = rand::rng();
        // 65 and 97 are the letters `A` and `a`, so labels of those lengths are the trap.
        let original = name(&format!("{}.{}.example", "x".repeat(63), "y".repeat(33)));
        let randomised = randomise_case(&original, &mut rng);
        let lengths = |name: &Name<'_>| name.labels().map(<[u8]>::len).collect::<Vec<_>>();
        assert_eq!(lengths(&randomised), lengths(&original));
        assert_eq!(randomised.wire_len(), original.wire_len());
    }

    /// A hundred runs over one name give more than one result. One run can come back identical
    /// by chance, which is why the count is a hundred.
    #[test]
    fn the_case_is_not_one_value() {
        let mut rng = rand::rng();
        let original = name("www.example.com");
        let first = randomise_case(&original, &mut rng);
        let varied = (0..100).any(|_| !randomise_case(&original, &mut rng).eq_exact(&first));
        assert!(varied);
    }

    use crate::upstream::named;
    use dns_proto::{Class, Opcode as Op, RecordType, Ttl};
    use std::net::{Ipv4Addr, SocketAddr};

    fn question(text: &str) -> Question<'static> {
        Question {
            name: name(text),
            qtype: RecordType::A,
            qclass: Class::IN,
        }
    }

    /// The bytes of a reply to `outbound`, with one A record at that name. The writer compresses
    /// the owner into a pointer at the question.
    fn reply_bytes(outbound: &Name<'_>) -> Vec<u8> {
        let query = Message::query(
            7,
            Op::QUERY,
            Question {
                name: outbound.clone().into_owned(),
                qtype: RecordType::A,
                qclass: Class::IN,
            },
        );
        let mut reply = Message::response_to(&query, 1232).into_owned();
        reply.edns = None;
        reply.answers.push(Record::new(
            outbound.clone().into_owned(),
            Class::IN,
            Ttl::new(60).unwrap(),
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        ));
        let mut wire = Vec::new();
        reply.write(&mut wire).unwrap();
        wire
    }

    /// The owner a pointer builds comes back in the caller's case, because the question's name was
    /// put back before the parse.
    #[test]
    fn an_owner_built_from_a_pointer_comes_back_in_the_callers_case() {
        let asked = question("www.example.com");
        let outbound = name("wWw.ExAmple.cOM");
        let mut bytes = reply_bytes(&outbound);

        let Read::Reply(reply) = read_reply(&mut bytes, 7, &asked, &outbound, true) else {
            panic!("a reply to our query");
        };
        assert!(reply.answers[0].name.eq_exact(&asked.name));
        assert!(reply.questions[0].name.eq_exact(&asked.name));
    }

    /// A server that lower-cases the question is not believed.
    #[test]
    fn a_question_in_another_case_is_a_mismatch() {
        let asked = question("www.example.com");
        let outbound = name("wWw.ExAmple.cOM");
        let mut bytes = reply_bytes(&name("www.example.com"));

        assert!(matches!(
            read_reply(&mut bytes, 7, &asked, &outbound, true),
            Read::CaseMismatch
        ));
        let mut again = reply_bytes(&name("www.example.com"));
        assert!(
            matches!(
                read_reply(&mut again, 7, &asked, &outbound, false),
                Read::Reply(_)
            ),
            "with the case left alone, a rewritten case says nothing"
        );
    }

    /// Another identifier, another type or another name is somebody else's reply.
    #[test]
    fn a_reply_to_another_query_is_not_ours() {
        let asked = question("www.example.com");
        let outbound = name("wWw.ExAmple.cOM");
        let mut bytes = reply_bytes(&outbound);
        assert!(matches!(
            read_reply(&mut bytes, 8, &asked, &outbound, true),
            Read::NotOurs
        ));
        let mut other = reply_bytes(&name("www.example.net"));
        assert!(matches!(
            read_reply(&mut other, 7, &asked, &outbound, true),
            Read::NotOurs
        ));
    }

    /// A name written out in full with our randomised case in it is put back by the pass after the
    /// parse, in an owner and in a CNAME target.
    #[test]
    fn a_name_written_in_full_is_put_back_as_well() {
        let asked = question("www.example.com");
        let outbound = name("wWw.ExAmple.cOM");
        let mut bytes = reply_bytes(&outbound);
        let Read::Reply(mut reply) = read_reply(&mut bytes, 7, &asked, &outbound, true) else {
            panic!("a reply to our query");
        };
        // The writer compresses, so build the written-out case by hand and run the pass on it.
        reply.answers[0].name = name("MAIL.wWw.ExAmple.cOM");
        reply.answers.push(Record::new(
            name("x.example.com"),
            Class::IN,
            Ttl::new(60).unwrap(),
            RData::Cname(name("cdn.wWw.ExAmple.cOM")),
        ));
        restore(&mut reply, &asked.name);
        assert!(
            reply.answers[0]
                .name
                .eq_exact(&name("MAIL.www.example.com"))
        );
        assert!(
            matches!(&reply.answers[1].rdata, RData::Cname(target) if target.eq_exact(&name("cdn.www.example.com")))
        );
    }

    /// The Signer's Name of an RRSIG is put back too, because a server that compresses it points it
    /// at the question, which carries the random case.
    #[test]
    fn a_signers_name_is_put_back() {
        let asked = question("www.example.com");
        let outbound = name("wWw.ExAmple.cOM");
        let mut bytes = reply_bytes(&outbound);
        let Read::Reply(mut reply) = read_reply(&mut bytes, 7, &asked, &outbound, true) else {
            panic!("a reply to our query");
        };
        let signature = dns_proto::Rrsig::new(
            RecordType::A,
            dns_proto::Algorithm::ECDSAP256SHA256,
            3,
            60,
            9,
            1,
            7,
            name("wWw.ExAmple.cOM"),
            vec![0xAA; 64],
        );
        reply.answers.push(Record::new(
            name("wWw.ExAmple.cOM"),
            Class::IN,
            Ttl::new(60).unwrap(),
            RData::Rrsig(signature),
        ));
        restore(&mut reply, &asked.name);
        let Some(RData::Rrsig(restored)) = reply.answers.last().map(|record| &record.rdata) else {
            panic!("{reply:?}");
        };
        assert!(restored.signer_name().eq_exact(&name("www.example.com")));
    }

    /// The names of RP and the target of DNAME are put back too. Their canonical form folds them,
    /// so their case is free, and a server that compresses one points it at the question. Review
    /// found both missing.
    #[test]
    fn rp_and_dname_names_are_put_back() {
        let asked = question("www.example.com");
        let outbound = name("wWw.ExAmple.cOM");
        let mut bytes = reply_bytes(&outbound);
        let Read::Reply(mut reply) = read_reply(&mut bytes, 7, &asked, &outbound, true) else {
            panic!("a reply to our query");
        };
        for rdata in [
            RData::Rp(dns_proto::Rp {
                mailbox: name("admin.wWw.ExAmple.cOM"),
                text: name("info.wWw.ExAmple.cOM"),
            }),
            RData::Dname(name("target.wWw.ExAmple.cOM")),
        ] {
            reply.answers.push(Record::new(
                name("wWw.ExAmple.cOM"),
                Class::IN,
                Ttl::new(60).unwrap(),
                rdata,
            ));
        }
        restore(&mut reply, &asked.name);
        let rdata: Vec<&RData<'_>> = reply
            .answers
            .iter()
            .rev()
            .take(2)
            .map(|r| &r.rdata)
            .collect();
        assert!(
            matches!(rdata[1], RData::Rp(rp) if rp.mailbox.eq_exact(&name("admin.www.example.com"))
                && rp.text.eq_exact(&name("info.www.example.com"))),
            "{:?}",
            rdata[1]
        );
        assert!(
            matches!(rdata[0], RData::Dname(target) if target.eq_exact(&name("target.www.example.com"))),
            "{:?}",
            rdata[0]
        );
    }

    /// A reply whose question name is compressed is not ours, so the overwrite never runs on a span
    /// that is not the whole name.
    #[test]
    fn a_compressed_question_name_is_not_ours() {
        let asked = question("www.example.com");
        let outbound = asked.name.clone();
        let mut bytes = reply_bytes(&outbound);
        // Replace the question's name with a pointer to itself, which parses as a loop, or to the
        // owner that follows. Either way the span is two bytes rather than the whole name.
        let mut forged = bytes[..Header::LEN].to_vec();
        forged.extend_from_slice(&[0xC0, 0x0C]);
        forged.extend_from_slice(&bytes[Header::LEN + outbound.wire_len()..]);
        bytes = forged;
        assert!(matches!(
            read_reply(&mut bytes, 7, &asked, &outbound, true),
            Read::NotOurs
        ));
    }

    fn address(last: u8) -> Destination {
        Destination::Address(SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), 53)))
    }

    /// One mismatch over UDP marks nothing. Three inside an hour do, and the mark lasts an hour.
    #[test]
    fn three_strikes_inside_an_hour_mark_a_server() {
        let marks = CaseMarks::default();
        let now = Instant::now();
        marks.strike(&address(1), now);
        assert!(
            marks.randomises(&address(1), now),
            "one strike marks nothing"
        );
        marks.strike(&address(1), now + Duration::from_secs(60));
        marks.strike(&address(1), now + Duration::from_secs(120));
        assert!(!marks.randomises(&address(1), now + Duration::from_secs(121)));
        assert!(
            marks.randomises(&address(1), now + Duration::from_secs(3721)),
            "it expires"
        );
    }

    /// Strikes further apart than an hour start the window again.
    #[test]
    fn strikes_an_hour_apart_do_not_add_up() {
        let marks = CaseMarks::default();
        let now = Instant::now();
        for hour in 0..3 {
            marks.strike(&address(1), now + Duration::from_secs(3601 * hour));
        }
        assert!(marks.randomises(&address(1), now + Duration::from_secs(7203)));
    }

    /// A mismatch over TCP is proof, and it marks the server at once.
    #[test]
    fn a_mismatch_over_tcp_marks_at_once() {
        let marks = CaseMarks::default();
        let now = Instant::now();
        marks.mark(&address(2), now);
        assert!(!marks.randomises(&address(2), now));
        assert!(
            marks.randomises(&address(3), now),
            "another server is not marked"
        );
    }

    /// A name that shares only some labels with the question gets those labels back in the
    /// caller's case, which covers an SOA owned by a parent of the name. Found by review.
    #[test]
    fn a_shared_suffix_comes_back_in_the_callers_case() {
        let asked = name("www.example.com");
        assert!(in_case(&name("ExAmPlE.cOm"), &asked).eq_exact(&name("example.com")));
        assert!(in_case(&name("mail.ExAmPlE.cOm"), &asked).eq_exact(&name("mail.example.com")));
        assert!(in_case(&name("Other.NET"), &asked).eq_exact(&name("Other.NET")));
    }

    /// A reply that matches every attribute but does not parse is not a mismatch, so it does not
    /// end the wait. Found by review.
    #[test]
    fn a_mismatch_that_does_not_parse_is_not_a_mismatch() {
        let asked = question("www.example.com");
        let outbound = name("wWw.ExAmple.cOM");
        let mut bytes = reply_bytes(&name("www.example.com"));
        bytes.truncate(bytes.len() - 3);
        assert!(matches!(
            read_reply(&mut bytes, 7, &asked, &outbound, true),
            Read::Unparsable(_)
        ));
    }

    /// Two names at one port, and one name at two ports, are three peers: a mark of one and the
    /// strikes of another move only their own. Breaks: key by the host alone, and `a.invalid:443`
    /// reads the mark; key by the port alone, and `b.invalid:853` does.
    #[test]
    fn each_named_peer_has_marks_of_its_own() {
        let marks = CaseMarks::default();
        let now = Instant::now();
        let (a, b, a_other) = (
            named("a.invalid", 853),
            named("b.invalid", 853),
            named("a.invalid", 443),
        );
        marks.mark(&a, now);
        assert!(!marks.randomises(&a, now));
        assert!(marks.randomises(&b, now), "another name");
        assert!(marks.randomises(&a_other, now), "another port");
        for second in 0..3 {
            marks.strike(&a_other, now + Duration::from_secs(second));
        }
        assert!(!marks.randomises(&a_other, now + Duration::from_secs(3)));
        assert!(
            marks.randomises(&b, now + Duration::from_secs(3)),
            "three strikes of another"
        );
        assert!(marks.randomises(&address(1), now), "an address");
    }
}
