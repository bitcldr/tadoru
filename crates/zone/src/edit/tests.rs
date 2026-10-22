use super::*;

use dns_proto::Record;

use crate::{Zone, ZoneId};

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// The one record of `line`, an absolute line, read in a zone at example.com.
fn record(line: &str) -> Record<'static> {
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.53\n{line}\n"
    );
    let zone = Zone::read(
        ZoneId::new("example-com").unwrap(),
        name("example.com"),
        &text,
    )
    .unwrap();
    let ns = name("ns.example.com");
    let mut records: Vec<Record<'static>> = zone
        .holds()
        .filter(|record| {
            !matches!(record.record_type(), RecordType::SOA | RecordType::NS) && record.name != ns
        })
        .cloned()
        .collect();
    assert_eq!(records.len(), 1, "{line}");
    records.remove(0)
}

fn item(line: &str) -> Item {
    let record = record(line);
    Item::new(record.name, record.rdata)
}

fn sent(line: &str) -> Sent<Item> {
    Sent {
        item: item(line),
        text: line.to_string(),
    }
}

/// An add of `line`, with the lifetime it states where `stated` says so.
fn add(line: &str, stated: Option<u32>) -> Sent<Add> {
    Sent {
        item: Add {
            item: item(line),
            lifetime: stated.map(|ttl| Ttl::new(ttl).unwrap()),
        },
        text: line.to_string(),
    }
}

fn set_ttl(owner: &str, rtype: RecordType, ttl: u32) -> SetTtl {
    SetTtl {
        owner: name(owner),
        rtype,
        ttl: Ttl::new(ttl).unwrap(),
    }
}

fn line(list: EditList, index: usize) -> EditLine {
    EditLine::new(list, index)
}

fn sent_item(item: Item, text: &str) -> Sent<Item> {
    Sent {
        item,
        text: text.to_string(),
    }
}

#[test]
fn a_request_with_no_line_or_too_many_is_refused() {
    assert_eq!(Edit::new(Lists::default()), Err(RequestError::Empty));
    let removes = |count: usize| Lists {
        remove: (0..count)
            .map(|at| {
                sent_item(
                    Item::new(
                        name(&format!("h{at}.example.com")),
                        RData::A([192, 0, 2, 1].into()),
                    ),
                    "h",
                )
            })
            .collect(),
        ..Lists::default()
    };
    assert_eq!(
        Edit::new(removes(1_001)),
        Err(RequestError::TooManyLines {
            lines: 1_001,
            limit: 1_000
        })
    );
    assert_eq!(Edit::new(removes(1_000)).unwrap().len(), 1_000);
}

#[test]
fn the_octets_of_each_line_are_those_of_decision_4() {
    let lists = Lists {
        add: vec![
            add("WWW.Example.COM. IN A 192.0.2.1", Some(300)),
            add("txt.example.com. IN TXT \"AbC\"", None),
        ],
        remove: vec![sent("example.com. IN MX 10 MAIL.example.com.")],
        set_ttl: vec![set_ttl("www.example.com", RecordType::AAAA, 600)],
        ..Lists::default()
    };
    let edit = Edit::new(lists).unwrap();
    let www = b"\x03www\x07example\x03com\x00";
    let apex = b"\x07example\x03com\x00";
    let mut a = www.to_vec();
    a.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0x01, 0x2c, 0, 4, 192, 0, 2, 1]);
    let mut txt = b"\x03txt\x07example\x03com\x00".to_vec();
    txt.extend_from_slice(&[
        0, 16, 0, 1, 0xff, 0xff, 0xff, 0xff, 0, 4, 3, b'A', b'b', b'C',
    ]);
    assert_eq!(edit.octets(EditList::Add), [a, txt]);
    let mut mx = apex.to_vec();
    mx.extend_from_slice(&[0, 15, 0, 1, 0xff, 0xff, 0xff, 0xff, 0, 20, 0, 10]);
    mx.extend_from_slice(b"\x04mail\x07example\x03com\x00");
    assert_eq!(edit.octets(EditList::Remove), [mx]);
    let mut item = www.to_vec();
    item.extend_from_slice(&[28, 0, 0x58, 0x02, 0, 0]);
    assert_eq!(edit.octets(EditList::SetTtl), [item]);
    assert!(edit.octets(EditList::TurnOn).is_empty());
}

#[test]
fn the_text_of_a_line_is_as_sent_and_a_set_ttl_item_is_rendered() {
    let lists = Lists {
        add: vec![add("www.example.com. 300 IN A 192.0.2.1", Some(300))],
        set_ttl: vec![set_ttl("Www.example.com", RecordType::AAAA, 600)],
        ..Lists::default()
    };
    let edit = Edit::new(lists).unwrap();
    assert_eq!(
        edit.text(line(EditList::Add, 0)).as_deref(),
        Some("www.example.com. 300 IN A 192.0.2.1")
    );
    assert_eq!(
        edit.text(line(EditList::SetTtl, 0)).as_deref(),
        Some("Www.example.com. AAAA 600")
    );
    assert_eq!(edit.text(line(EditList::Remove, 0)), None);
    let each: Vec<EditLine> = edit.each().collect();
    assert_eq!(each, [line(EditList::Add, 0), line(EditList::SetTtl, 0)]);
}
