//! Fuzz the reader of the walk: a reply from a server nobody here controls.
//!
//! `Step::read` is the one place every reply of the recursive walk passes, and it decides where
//! the walk goes next. So besides never panicking, it holds the bailiwick rules on its output:
//!
//! - A referral goes strictly below the zone asked, and the name is inside it. Every address it
//!   carries is owned by a server its NS set names, at or below its apex, in class IN.
//! - An answer, a denial, an alias and an overflow carry records of class IN only, owned by names
//!   inside the zone asked. A server speaks for its own zone and for nothing else.
//! - The count of aliases followed stays inside the walk's own bound.
//!
//! The first byte chooses what went out, and the rest is the reply. Bit 0 is the kind of query.
//! Bit 1 chooses the question: clear takes the reply's own question, so the reader's rules are
//! reached rather than stopped at the question check, and set asks a fixed one, so a reply to
//! another question, or to none, is read as well. The other bits say how many labels above the
//! name the zone asked sits, wrapped to the name's own labels.

#![no_main]

use std::time::Instant;

use dns_proto::{Class, Message, Name, RecordType};
use libfuzzer_sys::fuzz_target;
use resolver::{Asked, Intermediate, Query, Step};

/// The walk's bound on aliases. A DNAME that overflows counts as one, inside the same bound.
const MOST_FOLLOWED: usize = 12;

fuzz_target!(|data: &[u8]| {
    let Some((&control, bytes)) = data.split_first() else {
        return;
    };
    let Ok(reply) = Message::parse(bytes) else {
        return;
    };
    let fixed = Name::from_text("www.example.com").expect("a name this target wrote");
    let (name, qtype) = match (control & 2, reply.questions.first()) {
        (0, Some(question)) => (question.name.clone(), question.qtype),
        (0, None) => return,
        _ => (fixed, RecordType::A),
    };
    let query = match control & 1 {
        0 => Query::Whole,
        _ => Query::Shortened,
    };
    let up = usize::from(control >> 2) % (name.label_count() + 1);
    let mut zone: Name<'_> = name.clone();
    for _ in 0..up {
        match zone.parent() {
            Some(parent) => zone = parent.into_owned(),
            None => break,
        }
    }
    let asked = Asked {
        name: &name,
        qtype,
        zone: &zone,
        query,
    };

    let reading = Step::read(&reply, asked, Instant::now());

    assert!(reading.followed <= MOST_FOLLOWED, "{}", reading.followed);
    let inside = |records: &[dns_proto::Record<'_>]| {
        for record in records {
            assert_eq!(record.class, Class::IN, "{record:?}");
            assert!(record.name.is_subdomain_of(&zone), "{record:?} outside {zone}");
        }
    };
    match &reading.step {
        Step::Referred(delegation) => {
            let apex = delegation.apex();
            assert!(*apex != zone && apex.is_subdomain_of(&zone), "{apex} from {zone}");
            assert!(name.is_subdomain_of(apex), "{name} under {apex}");
            assert_eq!(delegation.servers().value().class(), Class::IN);
            for known in delegation.addresses() {
                let set = known.value();
                assert_eq!(set.class(), Class::IN);
                assert!(set.name().is_subdomain_of(apex), "{} outside {apex}", set.name());
                assert!(
                    delegation.server_names().any(|server| server == set.name()),
                    "{} is not a server",
                    set.name()
                );
            }
        }
        Step::Answered { records } | Step::TooLong { records } => inside(records),
        Step::Restart { records, .. } => inside(records),
        Step::Denied { records, denial } => {
            inside(records);
            assert!(denial.name.is_subdomain_of(&zone), "{} outside {zone}", denial.name);
            if let Some(soa) = &denial.soa {
                assert!(soa.name().is_subdomain_of(&zone), "{} outside {zone}", soa.name());
                assert!(denial.name.is_subdomain_of(soa.name()));
            }
        }
        // Only a shortened query stops shortening, and what it says is about the zone asked.
        Step::StopShortening(said) => {
            assert_eq!(query, Query::Shortened);
            assert_eq!(reading.followed, 0);
            match said {
                Intermediate::Records(records) => inside(records),
                Intermediate::NoData(denial) => {
                    assert!(denial.name.is_subdomain_of(&zone), "{} outside {zone}", denial.name);
                }
            }
        }
        Step::Useless(_) => {}
    }
});
