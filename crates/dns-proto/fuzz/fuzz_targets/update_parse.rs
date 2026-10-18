//! Fuzz the reader of an UPDATE message (RFC 2136 section 2).
//!
//! An update comes from any sender that reaches the port, so the reader takes any bytes and gives an
//! update or a refusal, and never a panic. What this target holds the reader to:
//!
//! - The zone section of an update that reads asks for SOA, with a class other than ANY and NONE.
//! - A condition that holds a record, and an add, carry the class of the zone. A condition and a
//!   deletion of one record carry a lifetime of zero, and that deletion has the class NONE.
//! - Where `Message::parse` reads the same bytes as well, the two agree: each condition and each
//!   change names the owner and the type of the record at its place, a record that both read is
//!   the same record, and the additional section and EDNS are the same.
//! - An update of class IN with no condition, built again by `Update::build` from its changes,
//!   reads back with the same id, the same zone and the same changes in the same order.
//!
//! `docs/09-authoritative-zones/05-dynamic-updates.md` has the rules.

#![no_main]

use dns_proto::{Class, Message, Prerequisite, Record, RecordType, Ttl, Update, UpdateRecord};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(update) = Update::parse(data) else {
        return;
    };
    assert_eq!(update.zone().qtype, RecordType::SOA);
    let class = update.zone().qclass;
    assert!(
        class != Class::ANY && class != Class::NONE,
        "a zone class names a zone"
    );

    for prerequisite in update.prerequisites() {
        if let Prerequisite::Holds(record) = prerequisite {
            assert_eq!(
                record.class, class,
                "a condition with data has the class of the zone"
            );
            assert_eq!(record.ttl, Ttl::ZERO, "a condition has no lifetime");
        }
    }
    if class == Class::IN && update.prerequisites().is_empty() {
        let built = Update::build(update.id(), &update.zone().name, update.updates())
            .expect("an update that reads builds again");
        assert_eq!(built.id(), update.id());
        assert!(built.zone().name.eq_exact(&update.zone().name));
        assert_eq!(built.updates(), update.updates());
    }
    for change in update.updates() {
        match change {
            UpdateRecord::Add(record) => {
                assert_eq!(record.class, class, "an add has the class of the zone");
            }
            UpdateRecord::DeleteRecord(record) => {
                assert_eq!(
                    record.class,
                    Class::NONE,
                    "a deletion of one record has class NONE"
                );
                assert_eq!(record.ttl, Ttl::ZERO, "a deletion has no lifetime");
            }
            UpdateRecord::DeleteName(_) | UpdateRecord::DeleteSet { .. } => {}
        }
    }

    // A message that the general reader takes as well, with data in every record it read, says the
    // same things about each place.
    let Ok(message) = Message::parse(data) else {
        return;
    };
    assert_eq!(message.id, update.id());
    assert_eq!(message.questions, [update.zone().clone()]);
    assert_eq!(message.answers.len(), update.prerequisites().len());
    for (record, prerequisite) in message.answers.iter().zip(update.prerequisites()) {
        let (name, rtype, held) = match prerequisite {
            Prerequisite::InUse(name) | Prerequisite::NotInUse(name) => {
                (name, RecordType::ANY, None)
            }
            Prerequisite::Exists { name, rtype } | Prerequisite::Absent { name, rtype } => {
                (name, *rtype, None)
            }
            Prerequisite::Holds(held) => (&held.name, held.record_type(), Some(held)),
        };
        same_place(record, name, rtype, held);
    }
    assert_eq!(message.authorities.len(), update.updates().len());
    for (record, change) in message.authorities.iter().zip(update.updates()) {
        let (name, rtype, held) = match change {
            UpdateRecord::DeleteName(name) => (name, RecordType::ANY, None),
            UpdateRecord::DeleteSet { name, rtype } => (name, *rtype, None),
            UpdateRecord::Add(held) | UpdateRecord::DeleteRecord(held) => {
                (&held.name, held.record_type(), Some(held))
            }
        };
        same_place(record, name, rtype, held);
    }
    assert_eq!(message.additionals, update.additionals());
    assert_eq!(message.edns.as_ref(), update.edns());
});

/// The record that `Message::parse` read at a place, against what the update read there: the same
/// owner and type, and the same record where the update holds one.
fn same_place(
    record: &Record<'_>,
    name: &dns_proto::Name<'_>,
    rtype: RecordType,
    held: Option<&Record<'_>>,
) {
    assert!(record.name.eq_exact(name), "{} against {name}", record.name);
    assert_eq!(record.record_type(), rtype);
    if let Some(held) = held {
        assert_eq!(record, held);
    }
}
