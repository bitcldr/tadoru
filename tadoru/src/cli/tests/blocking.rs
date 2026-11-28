//! Tests of `tadoru blocking`: the durations and the answers about the switch.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

/// A disable duration is a number and one letter, and a number too large is refused rather
/// than wrapped.
///
/// The overflow is the case review found. `5124095576030432h` panicked in a debug build, and
/// in a release build it wrapped to 3584 seconds, which the server accepted as a disable of
/// under an hour.
#[test]
fn a_duration_is_read_or_refused() {
    assert_eq!(super::parse_duration("600s"), Ok(600));
    assert_eq!(super::parse_duration("10m"), Ok(600));
    assert_eq!(super::parse_duration("2h"), Ok(7200));
    assert_eq!(
        super::parse_duration("0s"),
        Ok(0),
        "the server holds the bound"
    );

    for text in ["10", "10x", "m", "-1m", "1.5h", ""] {
        let refused = super::parse_duration(text).expect_err(text);
        assert!(refused.contains("is not a duration"), "{text}: {refused}");
    }

    let refused = super::parse_duration("5124095576030432h").expect_err("an overflow");
    assert!(refused.contains("24 hours"), "{refused}");
    let refused = super::parse_duration("18446744073709551615m").expect_err("an overflow");
    assert!(refused.contains("24 hours"), "{refused}");
}

/// The switch's state is printed for a word this build knows, and refused for one it does not.
///
/// The refusal is the case review found. A version of this read anything but `off` as `on`,
/// so a newer server answering a third word made the command print "blocking is on" while
/// blocking was off.
#[test]
fn an_answer_about_the_switch_is_read_or_refused() {
    super::say_switch(r#"{"state": "on"}"#, super::Changed::Nothing).expect("on");
    super::say_switch(r#"{"state": "off"}"#, super::Changed::Nothing).expect("off until an enable");
    super::say_switch(
        r#"{"state": "off", "remaining_seconds": 600}"#,
        super::Changed::Nothing,
    )
    .expect("a timed one");

    let refused = super::say_switch(r#"{"state": "paused"}"#, super::Changed::Nothing)
        .expect_err("a third word");
    assert!(refused.contains("paused"), "{refused}");
    let refused = super::say_switch("{}", super::Changed::Nothing).expect_err("no state at all");
    assert!(refused.contains("nothing"), "{refused}");
    let refused = super::say_switch("{", super::Changed::Nothing).expect_err("not JSON");
    assert!(refused.contains("not the switch"), "{refused}");
}

/// `tadoru blocking` prints three lines: the switch, the setting and blocking in force. Where
/// blocking is not in force, the third line names what keeps it off, so an enable while the
/// setting is false says that the setting keeps blocking off. An answer of an older server
/// says that it reports the switch alone. An answer with a part that this build does not know
/// keeps the lines before that part, and the refusal names the value.
///
/// Breaks it: print the switch alone, read `in_force` as `on` for a word this build does not
/// know, name the switch where the setting keeps blocking off, drop the lines before a
/// refusal, or leave the value out of the refusal.
#[test]
fn the_answer_of_the_switch_names_the_switch_the_setting_and_both() {
    let said = |body: &str| {
        let said = super::switch_said(body);
        assert_eq!(said.refused, None, "{body}");
        said.lines
    };
    assert_eq!(
        said(r#"{"state": "on", "enabled": true, "in_force": "on"}"#),
        "the switch is on\n\
         the setting enabled of blocking.toml is true\n\
         blocking is on\n"
    );
    assert_eq!(
        said(r#"{"state": "off", "remaining_seconds": 600, "enabled": true, "in_force": "off"}"#),
        "the switch is off, for 10.0 minutes more\n\
         the setting enabled of blocking.toml is true\n\
         blocking is off, because the switch is off\n"
    );
    // What an enable prints while the setting is false.
    assert_eq!(
        said(r#"{"state": "on", "enabled": false, "in_force": "off"}"#),
        "the switch is on\n\
         the setting enabled of blocking.toml is false, which turns blocking off\n\
         blocking is off, because the setting enabled of blocking.toml is false\n"
    );
    assert_eq!(
        said(r#"{"state": "off", "enabled": false, "in_force": "off"}"#),
        "the switch is off, until an enable\n\
         the setting enabled of blocking.toml is false, which turns blocking off\n\
         blocking is off, because the switch is off and the setting enabled of blocking.toml \
         is false\n"
    );
    assert_eq!(
        said(r#"{"state": "off"}"#),
        "the switch is off, until an enable\n\
         the server runs an older build, which reports the switch and not the setting \
         enabled of blocking.toml\n"
    );

    // An unknown word of `in_force`: the switch and the setting first, then the refusal.
    let paused = super::switch_said(r#"{"state":"off","enabled":true,"in_force":"paused"}"#);
    assert_eq!(
        paused.lines,
        "the switch is off, until an enable\n\
         the setting enabled of blocking.toml is true\n"
    );
    assert_eq!(
        paused.refused.as_deref(),
        Some("the server says blocking in force is paused, which this build does not understand")
    );
    // A value of `enabled` that is not a bool: the switch, then the refusal with the value.
    let yes = super::switch_said(r#"{"state": "on", "enabled": "yes", "in_force": "on"}"#);
    assert_eq!(yes.lines, "the switch is on\n");
    let refused = yes.refused.expect("a refusal");
    assert!(refused.contains("yes"), "{refused}");
    // A value that is not a string is named as the server wrote it.
    let one = super::switch_said(r#"{"state": "on", "enabled": 1, "in_force": "on"}"#);
    let refused = one.refused.expect("a refusal");
    assert!(refused.contains("enabled is 1,"), "{refused}");
    for body in [
        r#"{"state": "on", "enabled": true}"#,
        r#"{"state": "on", "in_force": "on"}"#,
    ] {
        let refused = super::switch_said(body).refused.expect(body);
        assert!(refused.contains("does not understand"), "{body}: {refused}");
    }
}

/// After a `PUT`, a refusal of the answer says that the server took the change of the switch,
/// so an operator does not send it again. A refusal after a read says nothing of a change.
///
/// Breaks it: refuse the answer of a `PUT` as the answer of a read.
#[test]
fn a_refusal_after_a_change_says_that_the_server_took_it() {
    let body = r#"{"state":"off","enabled":true,"in_force":"paused"}"#;
    let changed = super::say_switch(body, super::Changed::Switch).expect_err("a refusal");
    assert!(
        changed.starts_with("the server took the change of the switch, but its answer"),
        "{changed}"
    );
    assert!(changed.contains("paused"), "{changed}");
    let read = super::say_switch(body, super::Changed::Nothing).expect_err("a refusal");
    assert!(!read.contains("took the change"), "{read}");
    assert!(read.contains("paused"), "{read}");
}

/// Seconds become words at the unit that keeps the number readable.
#[test]
fn a_duration_is_printed_at_a_readable_unit() {
    assert_eq!(super::duration_as_words(59), "59 seconds");
    assert_eq!(super::duration_as_words(60), "1.0 minutes");
    assert_eq!(super::duration_as_words(3599), "60.0 minutes");
    assert_eq!(super::duration_as_words(3600), "1.0 hours");
    assert_eq!(super::duration_as_words(86400), "24.0 hours");
}
