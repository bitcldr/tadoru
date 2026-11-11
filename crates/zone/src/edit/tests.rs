use super::*;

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

/// A WKS record of 192.0.2.1 at `owner`, for `protocol`, with `bitmap`.
fn wks(owner: &str, protocol: u8, bitmap: u8) -> Item {
    let data = [192, 0, 2, 1, protocol, bitmap];
    let rdata = UnknownRdata::new(RecordType::new(11), &data)
        .unwrap()
        .into_owned();
    Item::new(name(owner), RData::Unknown(rdata))
}

/// The SOA record of example.com, as an item.
fn soa_item() -> Item {
    let text =
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.53\n";
    let zone = Zone::read(
        ZoneId::new("example-com").unwrap(),
        name("example.com"),
        text,
    )
    .unwrap();
    let soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .unwrap();
    Item::new(soa.name.clone(), soa.rdata.clone())
}

fn sent_item(item: Item, text: &str) -> Sent<Item> {
    Sent {
        item,
        text: text.to_string(),
    }
}

use dns_proto::UnknownRdata;

const WWW_A: &str = "www.example.com. IN A 192.0.2.1";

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
fn a_soa_is_refused_in_every_list() {
    let soa_sent = || sent_item(soa_item(), "soa");
    let lists = [
        Lists {
            add: vec![Sent {
                item: Add {
                    item: soa_item(),
                    lifetime: None,
                },
                text: "soa".into(),
            }],
            ..Lists::default()
        },
        Lists {
            remove: vec![soa_sent()],
            ..Lists::default()
        },
        Lists {
            turn_off: vec![soa_sent()],
            ..Lists::default()
        },
        Lists {
            turn_on: vec![soa_sent()],
            ..Lists::default()
        },
        Lists {
            set_ttl: vec![set_ttl("example.com", RecordType::SOA, 60)],
            ..Lists::default()
        },
    ];
    for (at, lists) in lists.into_iter().enumerate() {
        assert_eq!(
            Edit::new(lists),
            Err(RequestError::Soa {
                line: line(EditList::ALL[at], 0)
            })
        );
    }
    // The control: an address in each list.
    let fine = Lists {
        add: vec![add(WWW_A, None)],
        remove: vec![sent("a.example.com. IN A 192.0.2.2")],
        turn_off: vec![sent("b.example.com. IN A 192.0.2.3")],
        turn_on: vec![sent("c.example.com. IN A 192.0.2.4")],
        set_ttl: vec![set_ttl("d.example.com", RecordType::A, 60)],
        replace: vec![Replace {
            owner: name("e.example.com"),
            rtype: RecordType::A,
        }],
        notes: vec![Note {
            item: item("f.example.com. IN A 192.0.2.6"),
            comment: NoteField::Set(String::from("a note")),
            expires_at: NoteField::Keep,
        }],
    };
    assert_eq!(Edit::new(fine).unwrap().len(), 7);
}

#[test]
fn a_type_of_a_signer_or_of_no_zone_is_refused() {
    let key = dns_proto::Dnskey::from_text("257 3 15 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .unwrap();
    let lists = Lists {
        remove: vec![sent_item(
            Item::new(name("example.com"), RData::Dnskey(key)),
            "key",
        )],
        ..Lists::default()
    };
    assert_eq!(
        Edit::new(lists),
        Err(RequestError::SignerType {
            line: line(EditList::Remove, 0)
        })
    );
    for rtype in [RecordType::RRSIG, RecordType::NSEC] {
        let lists = Lists {
            set_ttl: vec![set_ttl("example.com", rtype, 60)],
            ..Lists::default()
        };
        assert_eq!(
            Edit::new(lists),
            Err(RequestError::SignerType {
                line: line(EditList::SetTtl, 0)
            }),
            "{rtype}"
        );
    }
    for rtype in [RecordType::OPT, RecordType::ANY] {
        let lists = Lists {
            set_ttl: vec![set_ttl("example.com", rtype, 60)],
            ..Lists::default()
        };
        assert_eq!(
            Edit::new(lists),
            Err(RequestError::NotZoneData {
                line: line(EditList::SetTtl, 0)
            }),
            "{rtype}"
        );
    }
}

#[test]
fn a_record_with_no_wire_form_or_a_nul_is_refused() {
    let opaque = |length: usize| {
        let data = vec![7u8; length];
        let rdata = UnknownRdata::new(RecordType::new(65_280), &data)
            .unwrap()
            .into_owned();
        Item::new(name("big.example.com"), RData::Unknown(rdata))
    };
    let lists = |length: usize| Lists {
        remove: vec![sent_item(opaque(length), "big")],
        ..Lists::default()
    };
    assert_eq!(
        Edit::new(lists(70_000)),
        Err(RequestError::NoWire {
            line: line(EditList::Remove, 0)
        })
    );
    // The owner big.example.com in 17 octets, type, class, lifetime and RDLENGTH in 10.
    assert_eq!(
        Edit::new(lists(65_535)).unwrap().octets(EditList::Remove)[0].len(),
        27 + 65_535
    );
    let mut nul = sent(WWW_A);
    nul.text.push('\0');
    let lists = Lists {
        turn_on: vec![sent("a.example.com. IN A 192.0.2.2"), nul],
        ..Lists::default()
    };
    assert_eq!(
        Edit::new(lists),
        Err(RequestError::Nul {
            line: line(EditList::TurnOn, 1)
        })
    );
}

#[test]
fn one_record_or_one_set_named_twice_is_refused() {
    // Across lists, the later list names it.
    let lists = Lists {
        add: vec![add(WWW_A, None)],
        remove: vec![sent(WWW_A)],
        ..Lists::default()
    };
    assert_eq!(
        Edit::new(lists),
        Err(RequestError::NamedTwice {
            line: line(EditList::Remove, 0)
        })
    );
    // The owner in another case, and a name in the data in another case, are one record.
    let lists = Lists {
        remove: vec![sent(WWW_A), sent("WWW.example.com. IN A 192.0.2.1")],
        ..Lists::default()
    };
    assert_eq!(
        Edit::new(lists),
        Err(RequestError::NamedTwice {
            line: line(EditList::Remove, 1)
        })
    );
    let lists = Lists {
        turn_off: vec![
            sent("example.com. IN MX 10 MAIL.example.com."),
            sent("example.com. IN MX 10 mail.example.com."),
        ],
        ..Lists::default()
    };
    assert_eq!(
        Edit::new(lists),
        Err(RequestError::NamedTwice {
            line: line(EditList::TurnOff, 1)
        })
    );
    let lists = Lists {
        set_ttl: vec![
            set_ttl("www.example.com", RecordType::A, 60),
            set_ttl("WWW.example.com", RecordType::A, 60),
        ],
        ..Lists::default()
    };
    assert_eq!(
        Edit::new(lists),
        Err(RequestError::NamedTwice {
            line: line(EditList::SetTtl, 1)
        })
    );
    // The control: two records of one set, and two sets of one name.
    let lists = Lists {
        remove: vec![sent(WWW_A), sent("www.example.com. IN A 192.0.2.9")],
        set_ttl: vec![
            set_ttl("www.example.com", RecordType::A, 60),
            set_ttl("www.example.com", RecordType::AAAA, 60),
        ],
        ..Lists::default()
    };
    assert_eq!(Edit::new(lists).unwrap().len(), 4);
}

#[test]
fn two_lifetimes_stated_for_one_set_are_refused() {
    let one = "www.example.com. IN A 192.0.2.1";
    let two = "www.example.com. IN A 192.0.2.2";
    let lists = Lists {
        add: vec![add(two, Some(600)), add(one, Some(300))],
        ..Lists::default()
    };
    // The octets of the lifetime order the two adds: 300 first, so the add at 600 answers.
    assert_eq!(
        Edit::new(lists),
        Err(RequestError::TwoLifetimes {
            line: line(EditList::Add, 0)
        })
    );
    let lists = Lists {
        add: vec![add(one, Some(300))],
        set_ttl: vec![set_ttl("www.example.com", RecordType::A, 600)],
        ..Lists::default()
    };
    assert_eq!(
        Edit::new(lists),
        Err(RequestError::TwoLifetimes {
            line: line(EditList::SetTtl, 0)
        })
    );
    // The controls: a lifetime that agrees, and an add that states none.
    let agrees = Lists {
        add: vec![add(one, Some(300)), add(two, None)],
        set_ttl: vec![set_ttl("www.example.com", RecordType::A, 300)],
        ..Lists::default()
    };
    assert_eq!(Edit::new(agrees).unwrap().len(), 3);
    let none = Lists {
        add: vec![add(one, None)],
        set_ttl: vec![set_ttl("www.example.com", RecordType::A, 600)],
        ..Lists::default()
    };
    assert_eq!(Edit::new(none).unwrap().len(), 2);
}

#[test]
fn two_adds_or_turns_on_that_replace_each_other_are_refused() {
    let cname = |target: &str| format!("alias.example.com. IN CNAME {target}.example.com.");
    let dname = |target: &str| format!("map.example.com. IN DNAME {target}.example.net.");
    let refused = |lists: Lists, at: EditLine| {
        assert_eq!(
            Edit::new(lists),
            Err(RequestError::ReplacesItself { line: at })
        );
    };
    // Two adds, an add and a turn on, and two turns on (ADR-158).
    refused(
        Lists {
            add: vec![add(&cname("a"), None), add(&cname("b"), None)],
            ..Lists::default()
        },
        line(EditList::Add, 1),
    );
    refused(
        Lists {
            add: vec![add(&cname("a"), None)],
            turn_on: vec![sent(&cname("b"))],
            ..Lists::default()
        },
        line(EditList::TurnOn, 0),
    );
    refused(
        Lists {
            turn_on: vec![sent(&dname("a")), sent(&dname("b"))],
            ..Lists::default()
        },
        line(EditList::TurnOn, 1),
    );
    refused(
        Lists {
            add: vec![add(&dname("a"), None)],
            turn_on: vec![sent(&dname("b"))],
            ..Lists::default()
        },
        line(EditList::TurnOn, 0),
    );
    refused(
        Lists {
            turn_on: vec![
                sent_item(wks("svc.example.com", 6, 0x40), "w"),
                sent_item(wks("svc.example.com", 6, 0x80), "w"),
            ],
            ..Lists::default()
        },
        line(EditList::TurnOn, 1),
    );
    refused(
        Lists {
            add: vec![Sent {
                item: Add {
                    item: wks("svc.example.com", 6, 0x40),
                    lifetime: None,
                },
                text: "w".into(),
            }],
            turn_on: vec![sent_item(wks("svc.example.com", 6, 0x80), "w")],
            ..Lists::default()
        },
        line(EditList::TurnOn, 0),
    );
    // The cases that ADR-095 and ADR-158 add up to: two turns on of CNAME, two adds of DNAME, and
    // two adds of WKS.
    refused(
        Lists {
            turn_on: vec![sent(&cname("a")), sent(&cname("b"))],
            ..Lists::default()
        },
        line(EditList::TurnOn, 1),
    );
    refused(
        Lists {
            add: vec![add(&dname("a"), None), add(&dname("b"), None)],
            ..Lists::default()
        },
        line(EditList::Add, 1),
    );
    let wks_add = |bitmap: u8| Sent {
        item: Add {
            item: wks("svc.example.com", 6, bitmap),
            lifetime: None,
        },
        text: "w".into(),
    };
    refused(
        Lists {
            add: vec![wks_add(0x40), wks_add(0x80)],
            ..Lists::default()
        },
        line(EditList::Add, 1),
    );
    // The controls: WKS of another protocol, CNAMEs at two names, and a removal beside an add.
    let fine = Lists {
        add: vec![
            add(&cname("a"), None),
            add("other.example.com. IN CNAME b.example.com.", None),
        ],
        remove: vec![sent(&cname("b"))],
        turn_on: vec![
            sent_item(wks("svc.example.com", 6, 0x40), "w"),
            sent_item(wks("svc.example.com", 17, 0x40), "w"),
        ],
        ..Lists::default()
    };
    assert_eq!(Edit::new(fine).unwrap().len(), 5);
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

#[test]
fn two_orders_of_one_request_name_the_same_line() {
    // Two pairs: a and A, b and B. In rank order the pair of a comes first, whatever the order
    // sent.
    let lines = [
        "a.example.com. IN A 192.0.2.1",
        "b.example.com. IN A 192.0.2.2",
        "A.example.com. IN A 192.0.2.1",
        "B.example.com. IN A 192.0.2.2",
    ];
    let named = |order: &[usize]| {
        let lists = Lists {
            remove: order.iter().map(|at| sent(lines[*at])).collect(),
            ..Lists::default()
        };
        let Err(RequestError::NamedTwice { line }) = Edit::new(lists.clone()) else {
            panic!("named twice");
        };
        lists.remove[line.index()].item.key()
    };
    let one = named(&[0, 1, 2, 3]);
    assert_eq!(named(&[3, 2, 1, 0]), one);
    assert_eq!(named(&[1, 3, 0, 2]), one);
}

/// Of two lines with equal octets, the later one sent is named, in each order (RZ1-003).
#[test]
fn of_two_lines_with_equal_octets_the_later_one_sent_is_named() {
    let lower = "www.example.com. IN A 192.0.2.1";
    let upper = "WWW.example.com. IN A 192.0.2.1";
    for (first, second) in [(lower, upper), (upper, lower)] {
        let lists = Lists {
            remove: vec![sent(first), sent(second)],
            ..Lists::default()
        };
        let edit_lists = lists.clone();
        let Err(RequestError::NamedTwice { line }) = Edit::new(lists) else {
            panic!("named twice");
        };
        assert_eq!(edit_lists.remove[line.index()].text, second);
    }
}

#[test]
/// The rules of one line run in their order, and of two lines that break one rule, the line of the
/// lower rank answers: here the line of the earlier list.
fn the_rules_of_one_line_run_in_their_order() {
    let two_lists = Lists {
        set_ttl: vec![set_ttl("example.com", RecordType::SOA, 60)],
        turn_off: vec![sent_item(soa_item(), "soa")],
        ..Lists::default()
    };
    assert_eq!(
        Edit::new(two_lists),
        Err(RequestError::Soa {
            line: line(EditList::TurnOff, 0)
        })
    );
    // Of two lines of one list, the lower octets answer, though they were sent second.
    let sent_late = Lists {
        set_ttl: vec![
            set_ttl("z.example.com", RecordType::SOA, 60),
            set_ttl("a.example.com", RecordType::SOA, 60),
        ],
        ..Lists::default()
    };
    assert_eq!(
        Edit::new(sent_late),
        Err(RequestError::Soa {
            line: line(EditList::SetTtl, 1)
        })
    );
    // A type of no zone runs before a SOA, and a SOA before a type of a signer.
    let three = Lists {
        set_ttl: vec![
            set_ttl("a.example.com", RecordType::RRSIG, 60),
            set_ttl("example.com", RecordType::SOA, 60),
            set_ttl("b.example.com", RecordType::OPT, 60),
        ],
        ..Lists::default()
    };
    assert_eq!(
        Edit::new(three),
        Err(RequestError::NotZoneData {
            line: line(EditList::SetTtl, 2)
        })
    );
    let two = Lists {
        set_ttl: vec![
            set_ttl("a.example.com", RecordType::RRSIG, 60),
            set_ttl("example.com", RecordType::SOA, 60),
        ],
        ..Lists::default()
    };
    assert_eq!(
        Edit::new(two),
        Err(RequestError::Soa {
            line: line(EditList::SetTtl, 1)
        })
    );
}

fn replace(owner: &str, rtype: RecordType) -> Replace {
    Replace {
        owner: name(owner),
        rtype,
    }
}

/// A replace item is its owner in lowercase wire form, then its type as a `u16` little-endian, and
/// its text is `<owner> <TYPE>` as sent (ADR-334 point 8). Break: write the type big-endian.
#[test]
fn a_replace_item_has_the_octets_of_v4_and_its_text() {
    let lists = Lists {
        replace: vec![replace("WWW.Example.COM", RecordType::AAAA)],
        ..Lists::default()
    };
    let edit = Edit::new(lists).unwrap();
    let mut octets = b"\x03www\x07example\x03com\x00".to_vec();
    octets.extend_from_slice(&[28, 0]);
    assert_eq!(edit.octets(EditList::Replace), [octets]);
    assert_eq!(
        edit.text(line(EditList::Replace, 0)).as_deref(),
        Some("WWW.Example.COM. AAAA")
    );
    assert_eq!(
        edit.each().collect::<Vec<_>>(),
        [line(EditList::Replace, 0)]
    );
}

/// The request alone refuses a replace of a SOA, of a type that a signer makes and of a type that
/// no zone holds, and one set named twice in `replace`, whatever the case of its owner. A replace
/// and a `set_ttl` item of one set stand together. Break: share one set of names across `set_ttl`
/// and `replace`.
#[test]
fn the_request_alone_refuses_a_replace_as_any_line() {
    let alone = |rtype| {
        Edit::new(Lists {
            replace: vec![replace("example.com", rtype)],
            ..Lists::default()
        })
    };
    let first = line(EditList::Replace, 0);
    assert_eq!(
        alone(RecordType::SOA),
        Err(RequestError::Soa { line: first })
    );
    assert_eq!(
        alone(RecordType::RRSIG),
        Err(RequestError::SignerType { line: first })
    );
    assert_eq!(
        alone(RecordType::OPT),
        Err(RequestError::NotZoneData { line: first })
    );
    let twice = Lists {
        replace: vec![
            replace("www.example.com", RecordType::A),
            replace("WWW.example.com", RecordType::A),
        ],
        ..Lists::default()
    };
    assert_eq!(
        Edit::new(twice),
        Err(RequestError::NamedTwice {
            line: line(EditList::Replace, 1)
        })
    );
    let both = Lists {
        set_ttl: vec![set_ttl("www.example.com", RecordType::A, 60)],
        replace: vec![
            replace("www.example.com", RecordType::A),
            replace("www.example.com", RecordType::AAAA),
        ],
        ..Lists::default()
    };
    assert_eq!(Edit::new(both).map(|edit| edit.len()), Ok(3));
    // The items of `replace` count toward the 1,000 of a request.
    let many = Lists {
        add: (0..1000)
            .map(|at| add(&format!("h{at}.example.com. IN A 192.0.2.1"), None))
            .collect(),
        replace: vec![replace("www.example.com", RecordType::A)],
        ..Lists::default()
    };
    assert_eq!(
        Edit::new(many),
        Err(RequestError::TooManyLines {
            lines: 1001,
            limit: MAX_UPDATE_RECORDS
        })
    );
}

fn note(line: &str, comment: NoteField<String>, expires_at: NoteField<u64>) -> Note {
    Note {
        item: item(line),
        comment,
        expires_at,
    }
}

fn comment(text: &str) -> NoteField<String> {
    NoteField::Set(String::from(text))
}

fn notes(notes: Vec<Note>) -> Lists {
    Lists {
        notes,
        ..Lists::default()
    }
}

/// A note is its record as a removal writes it, then the octet of its comment and `field` of the
/// comment where it sets one, then the octet of its time and the time as a `u64` little-endian
/// where it sets one. Its text quotes no comment (ADR-334 point 8, Q4). Break: write the length of
/// the comment as a `u32`.
#[test]
fn a_note_has_the_octets_of_v4_and_its_text() {
    let lists = notes(vec![
        note(
            "WWW.example.com. IN A 192.0.2.1",
            comment("hi"),
            NoteField::Set(258),
        ),
        note(
            "a.example.com. IN A 192.0.2.2",
            NoteField::Clear,
            NoteField::Keep,
        ),
    ]);
    let edit = Edit::new(lists).unwrap();
    let mut set = b"\x03www\x07example\x03com\x00".to_vec();
    set.extend_from_slice(&[0, 1, 0, 1, 0xff, 0xff, 0xff, 0xff, 0, 4, 192, 0, 2, 1]);
    set.extend_from_slice(&[2, 2, 0, 0, 0, 0, 0, 0, 0, b'h', b'i']);
    set.extend_from_slice(&[2, 2, 1, 0, 0, 0, 0, 0, 0]);
    let mut cleared = b"\x01a\x07example\x03com\x00".to_vec();
    cleared.extend_from_slice(&[0, 1, 0, 1, 0xff, 0xff, 0xff, 0xff, 0, 4, 192, 0, 2, 2]);
    cleared.extend_from_slice(&[1, 0]);
    assert_eq!(edit.octets(EditList::Notes), [set, cleared]);
    assert_eq!(
        edit.text(line(EditList::Notes, 0)).as_deref(),
        Some("WWW.example.com. IN A 192.0.2.1 comment=set expires_at=258")
    );
    assert_eq!(
        edit.text(line(EditList::Notes, 1)).as_deref(),
        Some("a.example.com. IN A 192.0.2.2 comment=clear expires_at=keep")
    );
    let txt = item(r#"t.example.com. IN TXT "a\000b""#);
    assert!(matches!(txt.rdata(), RData::Txt(_)));
    let edit = Edit::new(notes(vec![Note {
        item: txt,
        comment: NoteField::Keep,
        expires_at: NoteField::Clear,
    }]))
    .unwrap();
    let text = edit.text(line(EditList::Notes, 0)).unwrap();
    assert!(!text.contains('\0'), "{text}");
    assert!(text.ends_with(" comment=keep expires_at=clear"), "{text}");
}

/// Each form of a comment that a note sets and that the API refuses, with the controls that pass:
/// 1,024 octets, and 1,024 octets in characters of two octets. Break: count characters, not
/// octets.
#[test]
fn a_comment_of_another_form_is_comment_form() {
    let refused = |text: &str| {
        Edit::new(notes(vec![note(
            "www.example.com. IN A 192.0.2.1",
            comment(text),
            NoteField::Keep,
        )]))
    };
    let first = line(EditList::Notes, 0);
    let long = "x".repeat(1_025);
    // 513 characters of two octets: 1,026 octets.
    let wide = "é".repeat(513);
    for text in [
        "",
        long.as_str(),
        wide.as_str(),
        "a\tb",
        "a\u{7f}b",
        "a\u{85}b",
        " lead",
        "trail ",
        ";refreshed=2026-01-01T00:00:00Z",
        "see ;expires=2026-01-01T00:00:00Z",
    ] {
        assert_eq!(
            refused(text),
            Err(RequestError::CommentForm { line: first }),
            "{text:?}"
        );
    }
    for text in [
        "x".repeat(1_024),
        "é".repeat(512),
        String::from("a ; b"),
        String::from("refreshed= is a word"),
    ] {
        assert!(refused(&text).is_ok(), "{text:?}");
    }
}

/// The request alone refuses a time that no mark holds, 0 or past 9999-12-31T23:59:59Z, a note of
/// a SOA and of a type that a signer makes, and one identity in two notes. A note and an add of one
/// record stand together. Break: share one set of identities across the notes and the record
/// lines.
#[test]
fn the_request_alone_refuses_a_note_as_any_line() {
    let first = line(EditList::Notes, 0);
    for seconds in [0, crate::Expiry::MAX + 1] {
        assert_eq!(
            Edit::new(notes(vec![note(
                "www.example.com. IN A 192.0.2.1",
                NoteField::Keep,
                NoteField::Set(seconds)
            )])),
            Err(RequestError::ExpiryTime { line: first }),
            "{seconds}"
        );
    }
    assert!(
        Edit::new(notes(vec![note(
            "www.example.com. IN A 192.0.2.1",
            NoteField::Keep,
            NoteField::Set(crate::Expiry::MAX)
        )]))
        .is_ok()
    );
    let soa = Edit::new(notes(vec![Note {
        item: soa_item(),
        comment: comment("x"),
        expires_at: NoteField::Keep,
    }]));
    assert_eq!(soa, Err(RequestError::Soa { line: first }));
    let key = dns_proto::Dnskey::from_text("257 3 15 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .unwrap();
    let signed = Edit::new(notes(vec![Note {
        item: Item::new(name("example.com"), RData::Dnskey(key)),
        comment: comment("x"),
        expires_at: NoteField::Keep,
    }]));
    assert_eq!(signed, Err(RequestError::SignerType { line: first }));
    let twice = notes(vec![
        note(
            "www.example.com. IN A 192.0.2.1",
            comment("a"),
            NoteField::Keep,
        ),
        note(
            "WWW.example.com. IN A 192.0.2.1",
            comment("a"),
            NoteField::Keep,
        ),
    ]);
    assert_eq!(
        Edit::new(twice),
        Err(RequestError::NamedTwice {
            line: line(EditList::Notes, 1)
        })
    );
    let beside = Lists {
        add: vec![add("www.example.com. IN A 192.0.2.1", None)],
        ..notes(vec![note(
            "www.example.com. IN A 192.0.2.1",
            comment("a"),
            NoteField::Keep,
        )])
    };
    assert_eq!(Edit::new(beside).map(|edit| edit.len()), Ok(2));
}
