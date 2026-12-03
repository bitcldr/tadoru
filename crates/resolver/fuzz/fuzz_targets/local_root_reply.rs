//! Fuzz the replies of a local copy of the root: `RootIndex::reply` over a copy and questions
//! that nobody here controls.
//!
//! The input is one DNS message. Its records, in the three sections, are the copy, and its
//! questions are asked of it. Most inputs are not a root, and `RootIndex::build` refuses them,
//! which must not panic either. For a copy that builds, each question of the message is asked,
//! and so is each of the first 64 owners of the copy, with a few types each. The apex and each
//! cut, the owners one label below it, are asked for a child `x` and for their wildcard child as
//! well. So the work of a run grows with the copy, and not with its cube. Each reply holds that:
//!
//! - It does not panic, and the wire writer takes it, or refuses it as past 65,535 octets, the
//!   message or the data of one record. A reply in memory has no bound of size, and the copy can
//!   hold names that the input compresses and the writer writes in full, such as those of RP, SRV,
//!   NAPTR and the signer of RRSIG records.
//! - It echoes the question as it was given, case included, with QR set, RD clear and ID 0.
//! - A REFUSED holds no record, and a reply of any other code holds records of the copy alone: a
//!   reply copies records and never makes one. Only the lifetimes can differ.
//! - The reader of the walk reads it without a panic.

#![no_main]

use std::collections::BTreeSet;
use std::time::Instant;

use dns_proto::{
    Class, Message, MessageKind, Name, ProtoError, Question, Rcode, Record, RecordType,
};
use libfuzzer_sys::fuzz_target;
use resolver::{Asked, Query, RootIndex, Step};

/// The types asked at each owner of a copy, beside the questions of the message.
const TYPES: [RecordType; 9] = [
    RecordType::A,
    RecordType::NS,
    RecordType::SOA,
    RecordType::DS,
    RecordType::NSEC,
    RecordType::RRSIG,
    RecordType::DNSKEY,
    RecordType::ANY,
    RecordType::AXFR,
];

/// The most owners of a copy that one run asks for.
const MOST_OWNERS: usize = 64;

/// What a reply keeps of a record of the copy: its owner in lowercase, its class, its type and
/// its data in canonical form. The lifetime is left out.
type Key = (Vec<u8>, u16, u16, Vec<u8>);

fn key(record: &Record<'_>) -> Key {
    let owner = record.name.wire().to_ascii_lowercase();
    let mut data = Vec::new();
    if record.rdata.write_canonical(&mut data).is_err() {
        data.clear();
        record.rdata.write(&mut data);
    }
    (
        owner,
        record.class.value(),
        record.record_type().value(),
        data,
    )
}

/// The name `x` below `owner`, where it fits in 255 octets.
fn child(owner: &Name<'_>) -> Option<Name<'static>> {
    let wire = [b"\x01x".as_slice(), owner.wire()].concat();
    Name::parse(&wire, 0)
        .ok()
        .map(|(name, _)| name.into_owned())
}

fuzz_target!(|data: &[u8]| {
    let Ok(message) = Message::parse(data) else {
        return;
    };
    let records: Vec<Record<'static>> = message
        .answers
        .iter()
        .chain(&message.authorities)
        .chain(&message.additionals)
        .map(|record| record.clone().into_owned())
        .collect();
    let Ok(index) = RootIndex::build(&records) else {
        return;
    };
    let copy: BTreeSet<Key> = records.iter().map(key).collect();

    let mut questions: Vec<Question<'static>> = message
        .questions
        .iter()
        .map(|question| question.clone().into_owned())
        .collect();
    let mut owners: Vec<Name<'static>> = Vec::new();
    for record in &records {
        if owners.len() == MOST_OWNERS {
            break;
        }
        if !owners.contains(&record.name) {
            owners.push(record.name.clone());
        }
    }
    for owner in owners {
        let mut names = vec![owner.clone()];
        if owner.label_count() <= 1 {
            names.extend(child(&owner));
            names.extend(owner.wildcard_child());
        }
        for name in names {
            questions.extend(TYPES.iter().map(|&qtype| Question {
                name: name.clone(),
                qtype,
                qclass: Class::IN,
            }));
        }
    }

    let root = Name::root();
    for question in &questions {
        let reply = index.reply(question);
        let mut wire = Vec::new();
        match reply.write(&mut wire) {
            // A name written in full can take the message, or the data of one record such as an
            // RRSIG whose signer the input compressed, past 65,535 octets.
            Ok(()) | Err(ProtoError::MessageTooLong { .. } | ProtoError::RdataTooLong { .. }) => {}
            Err(error) => panic!("the writer refuses the reply to {question:?}: {error:?}"),
        }
        assert_eq!(reply.id, 0);
        assert_eq!(reply.flags.kind(), MessageKind::Response);
        assert!(!reply.flags.recursion_desired());
        match reply.questions.as_slice() {
            [echoed] => {
                assert!(echoed.name.eq_exact(&question.name));
                assert_eq!(
                    (echoed.qtype, echoed.qclass),
                    (question.qtype, question.qclass)
                );
            }
            other => panic!("the reply echoes {other:?} for {question:?}"),
        }
        let mut sent = reply
            .answers
            .iter()
            .chain(&reply.authorities)
            .chain(&reply.additionals);
        match reply.rcode() == Rcode::REFUSED {
            true => assert!(sent.next().is_none(), "a refusal holds no record"),
            false => {
                for record in sent {
                    assert!(
                        copy.contains(&key(record)),
                        "{record:?} is not a record of the copy"
                    );
                }
            }
        }
        let _ = Step::read(
            &reply,
            Asked {
                name: &question.name,
                qtype: question.qtype,
                zone: &root,
                query: Query::Whole,
            },
            Instant::now(),
        );
    }
});
