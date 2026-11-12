//! Fuzz the line of a record for a zone: any octets in, one record of a reply read from them, and
//! `zone::record_line` of it, which never panics (`11-console-parity/03-dns-client.md`, review
//! RL-P-004).
//!
//! The first octet is where the record starts in the rest, which is the message. So the owner and
//! the names in the data can point back into the message, as in a reply. What this target holds
//! `zone::record_line` to:
//!
//! - A line is `Zone::master_line` of the record, and `zone::read_line` reads it back into the same
//!   owner, in its case, the same lifetime, the same type, and the same octets of the data with
//!   every name in full. Octets, because a name compares without case.
//! - A record of a class other than IN is `class`, and a record of class IN of a type that
//!   `zone::addable` refuses has the reason of `addable`.
//! - `data` comes only where the generic line of the record, which this target writes itself, does
//!   not read back either, where the owner reads back as itself, and where the same data at
//!   `x.example.` with a lifetime of 300 gives `data` too. So `data` is never a writer that fails a
//!   record that a zone can hold, nor a fault of the owner or the lifetime.
//!
//! The seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.

#![no_main]

use dns_proto::{Class, Name, RData, Record, Ttl};
use libfuzzer_sys::fuzz_target;
use zone::{Line, NotAddable, Zone, addable, read_line, read_owner, record_line};

/// The octets of data with every name in full and in its case.
fn wire(rdata: &RData<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    rdata.write(&mut out);
    out
}

/// Whether `line` reads back as `record`: the owner in its case, the lifetime, the type and the
/// octets of the data.
fn reads_as(line: &str, record: &Record<'_>) -> bool {
    match read_line(line) {
        Ok(Line::Record {
            owner,
            lifetime,
            rdata,
        }) => {
            owner.eq_exact(&record.name)
                && lifetime == Some(record.ttl)
                && rdata.record_type() == record.record_type()
                && wire(&rdata) == wire(&record.rdata)
        }
        _ => false,
    }
}

/// The generic line of `record`, written here rather than by the code under test.
fn generic_line(record: &Record<'_>) -> String {
    let data = wire(&record.rdata);
    let mut line = format!(
        "{} {} IN {} \\# {}",
        record.name,
        record.ttl.seconds(),
        record.record_type(),
        data.len()
    );
    if !data.is_empty() {
        line.push(' ');
        for byte in &data {
            line.push_str(&format!("{byte:02X}"));
        }
    }
    line
}

fuzz_target!(|bytes: &[u8]| {
    let Some((start, message)) = bytes.split_first() else {
        return;
    };
    let Ok((record, _)) = Record::parse(message, usize::from(*start)) else {
        return;
    };
    let given = record_line(&record);
    if record.class != Class::IN {
        assert_eq!(given, Err(NotAddable::Class));
        return;
    }
    if let Err(reason) = addable(record.record_type()) {
        assert_eq!(given, Err(reason));
        return;
    }
    match given {
        Ok(line) => {
            assert_eq!(line, Zone::master_line(&record));
            assert!(reads_as(&line, &record), "{line} does not read back");
        }
        Err(NotAddable::Data) => {
            let generic = generic_line(&record);
            assert!(
                !reads_as(&generic, &record),
                "{generic} reads back, and the record gave data"
            );
            // The data is the reason, not the owner or the lifetime: the owner reads back as
            // itself, and the same data at a plain owner gives data too (review RL-A-001).
            let owner = read_owner(&record.name.to_string());
            assert!(
                owner.is_ok_and(|owner| owner.eq_exact(&record.name)),
                "the owner {} does not read back",
                record.name
            );
            let plain = Record::new(
                Name::from_text("x.example.").expect("a name"),
                Class::IN,
                Ttl::new(300).expect("a lifetime"),
                record.rdata.clone(),
            );
            assert_eq!(record_line(&plain), Err(NotAddable::Data));
        }
        Err(other) => panic!("a record that addable takes gave {other}"),
    }
});
