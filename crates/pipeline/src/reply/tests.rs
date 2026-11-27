//! The tests of the private items of `reply`.

use super::*;

/// The codes go out in the fixed order, each once. A code 33 is the same one only where
/// its text is the same, because each names one negative trust anchor.
#[test]
fn the_codes_go_out_in_one_order_each_once() {
    let code = |value| ExtendedError::new(InfoCode::new(value));
    let anchor = |suffix: &'static str| {
        ExtendedError::new(InfoCode::NEGATIVE_TRUST_ANCHOR).with_text(suffix)
    };
    let mut extended = vec![
        code(15),
        code(3).with_text("first"),
        anchor("b.example."),
        code(6),
        anchor("a.example."),
        anchor("b.example."),
        code(3).with_text("second"),
        code(15),
    ];
    in_wire_order(&mut extended);
    let written: Vec<(u16, &str)> = extended
        .iter()
        .map(|error| (error.code().value(), error.text()))
        .collect();
    assert_eq!(
        written,
        [
            (6, ""),
            (3, "first"),
            (33, "b.example."),
            (33, "a.example."),
            (15, ""),
        ]
    );
}
