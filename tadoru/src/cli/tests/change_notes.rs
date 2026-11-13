//! Tests of the options of `tadoru zone change` that replace a set and set the notes of a record
//! (11.01 task 26a, ADR-334 point 8): the items that they make, the refusals before any request,
//! the forms of an expiry time, and the words of the answer.

use crate::cli::zone_change as change;

fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(|word| (*word).to_owned()).collect()
}

fn id() -> zone::ZoneId {
    zone::ZoneId::new("lab").unwrap()
}

fn answer(status: u16, body: &str) -> crate::socket::Answer {
    crate::socket::Answer {
        status,
        tag: None,
        retry_after: None,
        body: body.to_owned(),
    }
}

/// 2099-01-01T00:00:00Z in seconds since 1970.
const NEW_YEAR_2099: u64 = 4_070_908_800;

/// `--replace` makes an item of an owner and a type. The four note options of one record make
/// one note, whatever their order, and each field that no option names is left out. `--expires`
/// takes RFC 3339 in UTC and sends seconds.
#[test]
fn the_new_options_make_their_items() {
    let edits = change::Edits::from_options(change::Options {
        add: words(&["www.lab.test. A 192.0.2.9"]),
        replace: words(&["www.lab.test.", "A", "mail.lab.test.", "MX"]),
        comment: words(&["a.lab.test. A 192.0.2.1", "the first"]),
        expires: words(&[
            "b.lab.test. A 192.0.2.2",
            "2099-01-01T00:00:00Z",
            "a.lab.test. A 192.0.2.1",
            "86400",
        ]),
        no_comment: words(&["b.lab.test. A 192.0.2.2"]),
        no_expires: words(&["c.lab.test. A 192.0.2.3"]),
        ..change::Options::default()
    })
    .unwrap();
    let body: serde_json::Value = serde_json::from_str(&edits.body()).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "add": ["www.lab.test. A 192.0.2.9"],
            "replace": [
                {"owner": "www.lab.test.", "type": "A"},
                {"owner": "mail.lab.test.", "type": "MX"}
            ],
            "notes": [
                {"record": "a.lab.test. A 192.0.2.1", "comment": "the first", "expires_at": 86400},
                {"record": "b.lab.test. A 192.0.2.2", "comment": null,
                 "expires_at": NEW_YEAR_2099},
                {"record": "c.lab.test. A 192.0.2.3", "expires_at": null}
            ]
        })
    );
    let alone = change::Edits::from_options(change::Options {
        no_comment: words(&["a.lab.test. A 192.0.2.1"]),
        ..change::Options::default()
    })
    .unwrap();
    assert_eq!(
        alone.body(),
        r#"{"notes":[{"comment":null,"record":"a.lab.test. A 192.0.2.1"}]}"#
    );
    let set = change::Edits::from_options(change::Options {
        replace: words(&["www.lab.test.", "AAAA"]),
        ..change::Options::default()
    })
    .unwrap();
    assert_eq!(
        set.body(),
        r#"{"replace":[{"owner":"www.lab.test.","type":"AAAA"}]}"#
    );
}

/// Two options that say what one field of one record becomes are refused before any request,
/// and the words name both. A comment and an expiry time of one record are no conflict.
#[test]
fn two_words_for_one_field_of_one_record_are_refused() {
    let record = "a.lab.test. A 192.0.2.1";
    let refused = |options: change::Options| change::Edits::from_options(options).unwrap_err();
    assert_eq!(
        refused(change::Options {
            comment: words(&[record, "x"]),
            no_comment: words(&[record]),
            ..change::Options::default()
        }),
        "--comment and --no-comment both say what the comment of a.lab.test. A 192.0.2.1 \
         becomes. Give one"
    );
    assert_eq!(
        refused(change::Options {
            comment: words(&[record, "x", record, "y"]),
            ..change::Options::default()
        }),
        "--comment and --comment both say what the comment of a.lab.test. A 192.0.2.1 \
         becomes. Give one"
    );
    assert_eq!(
        refused(change::Options {
            expires: words(&[record, "60"]),
            no_expires: words(&[record]),
            ..change::Options::default()
        }),
        "--expires and --no-expires both say what the expiry time of a.lab.test. A 192.0.2.1 \
         becomes. Give one"
    );
    assert!(
        refused(change::Options {
            no_expires: words(&[record, record]),
            ..change::Options::default()
        })
        .starts_with("--no-expires and --no-expires both say")
    );
    // Two spellings of one record are two notes here. The route judges them.
    assert!(
        change::Edits::from_options(change::Options {
            comment: words(&[record, "x"]),
            no_comment: words(&["a.lab.test. 300 IN A 192.0.2.1"]),
            ..change::Options::default()
        })
        .is_ok()
    );
    let none = change::Edits::from_options(change::Options::default()).unwrap_err();
    for option in [
        "--replace",
        "--comment",
        "--no-comment",
        "--expires",
        "--no-expires",
    ] {
        assert!(none.contains(option), "{option}: {none}");
    }
}

/// An expiry time is whole seconds, or RFC 3339 in UTC with whole seconds. Any other form, a day
/// or an hour that is not there, and a time before 1970 do not read.
#[test]
fn an_expiry_time_reads_in_two_forms() {
    for (text, seconds) in [
        ("0", 0),
        ("4070908800", NEW_YEAR_2099),
        ("1970-01-01T00:00:00Z", 0),
        ("2099-01-01T00:00:00Z", NEW_YEAR_2099),
        ("2000-02-29T23:59:59Z", 951_868_799),
        ("18446744073709551615", u64::MAX),
    ] {
        assert_eq!(change::expiry_time(text), Some(seconds), "{text}");
    }
    for bad in [
        "",
        "-1",
        "1e9",
        "18446744073709551616",
        "2099-01-01",
        "2099-01-01 00:00:00Z",
        "2099-01-01T00:00:00",
        "2099-01-01T00:00:00+00:00",
        "2099-01-01T00:00:00.5Z",
        "2099-01-01t00:00:00z",
        "2099-02-30T00:00:00Z",
        "2001-02-29T00:00:00Z",
        "2099-13-01T00:00:00Z",
        "2099-01-01T24:00:00Z",
        "2099-01-01T00:60:00Z",
        "2099-01-01T00:00:60Z",
        "1969-12-31T23:59:59Z",
        "+099-01-01T00:00:00Z",
        "2099-+1-01T00:00:00Z",
    ] {
        assert_eq!(change::expiry_time(bad), None, "{bad}");
    }
    let said = change::Edits::from_options(change::Options {
        expires: words(&["a.lab.test. A 192.0.2.1", "tomorrow"]),
        ..change::Options::default()
    })
    .unwrap_err();
    assert_eq!(
        said,
        "--expires a.lab.test. A 192.0.2.1 tomorrow: the time is seconds since 1970, or a time \
         in UTC such as 2099-01-01T00:00:00Z"
    );
}

/// The answer has an outcome for each replace item and each note, and the report names the ones
/// in effect already. An answer with too few outcomes for them is no success.
#[test]
fn the_outcomes_of_replace_and_notes_are_read() {
    let edits = change::Edits::from_options(change::Options {
        replace: words(&["www.lab.test.", "A"]),
        comment: words(&[
            "a.lab.test. A 192.0.2.1",
            "x",
            "b.lab.test. A 192.0.2.2",
            "y",
        ]),
        ..change::Options::default()
    })
    .unwrap();
    let body = |replace: &str, notes: &str| {
        format!(
            r#"{{"result":"applied","serial":9,"outcomes":{{"add":[],"remove":[],"set_ttl":[],
            "turn_off":[],"turn_on":[],"replace":{replace},"notes":{notes}}}}}"#
        )
    };
    let said = change::changed(
        &answer(200, &body(r#"["in_effect"]"#, r#"["applied","in_effect"]"#)),
        &edits,
        &id(),
    )
    .unwrap();
    assert_eq!(
        said,
        [
            "zone lab: 1 line acted, 2 in effect already. The serial is 9",
            "in effect already: --replace www.lab.test. A",
            "in effect already: the note of b.lab.test. A 192.0.2.2",
        ]
    );
    for bad in [
        body(r#"["in_effect"]"#, r#"["applied"]"#),
        body("[]", r#"["applied","applied"]"#),
        // A server that leaves out the lists of a request that holds them.
        String::from(
            r#"{"result":"applied","serial":9,"outcomes":{"add":[],"remove":[],"set_ttl":[],
            "turn_off":[],"turn_on":[]}}"#,
        ),
    ] {
        let error = change::changed(&answer(200, &bad), &edits, &id()).unwrap_err();
        assert!(
            error.contains("cannot say whether the change landed"),
            "{error}"
        );
    }
}

/// A refusal at a replace item names `--replace` and its line, with the excerpt of the server. A
/// refusal at a note names its record, from the excerpt with or without the fields that the server
/// writes after it, and no number, because up to four options make one note.
#[test]
fn a_refusal_at_a_new_item_names_its_place() {
    let said = |extra: serde_json::Value| {
        let mut body = serde_json::json!({
            "type": "/problems/invalid-request", "detail": "the words",
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        change::change_refused(&answer(400, &body.to_string()), &id(), false)
    };
    assert!(
        said(serde_json::json!({"list": "replace", "index": 1, "excerpt": "b.lab.test. FOO"}))
            .contains("It is line 2 of --replace: b.lab.test. FOO"),
    );
    for excerpt in [
        "a.lab.test. A 192.0.2.1",
        "a.lab.test. A 192.0.2.1 comment=set expires_at=keep",
        "a.lab.test. A 192.0.2.1 comment=clear expires_at=4070908800",
    ] {
        let words = said(serde_json::json!({"list": "notes", "index": 1, "excerpt": excerpt}));
        assert!(
            words.contains("It is the note of a.lab.test. A 192.0.2.1. Nothing")
                || words.ends_with("It is the note of a.lab.test. A 192.0.2.1"),
            "{words}"
        );
        assert!(!words.contains("note 2"), "{words}");
    }
    // A text record whose data looks like the fields keeps all of its text where they do not read.
    let odd = "t.lab.test. TXT \"x comment=y\"";
    assert!(
        said(serde_json::json!({"list": "notes", "index": 0, "excerpt": odd}))
            .contains(&format!("It is the note of {odd}"))
    );
    assert!(
        said(serde_json::json!({"list": "notes", "index": 0})).contains("It is a note"),
        "a note with no excerpt"
    );
}

/// The notes come in the order of the option that first names each record: every `--comment`,
/// then `--no-comment`, `--expires` and `--no-expires`, whatever the order of the command line.
#[test]
fn the_notes_come_in_the_order_of_their_first_option() {
    let edits = change::Edits::from_options(change::Options {
        no_expires: words(&["x.lab.test. A 192.0.2.1"]),
        expires: words(&["y.lab.test. A 192.0.2.2", "60"]),
        no_comment: words(&["z.lab.test. A 192.0.2.3", "x.lab.test. A 192.0.2.1"]),
        comment: words(&["w.lab.test. A 192.0.2.4", "the w"]),
        ..change::Options::default()
    })
    .unwrap();
    let body: serde_json::Value = serde_json::from_str(&edits.body()).unwrap();
    let records: Vec<&str> = body["notes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|note| note["record"].as_str().unwrap())
        .collect();
    assert_eq!(
        records,
        [
            "w.lab.test. A 192.0.2.4",
            "z.lab.test. A 192.0.2.3",
            "x.lab.test. A 192.0.2.1",
            "y.lab.test. A 192.0.2.2",
        ]
    );
}
