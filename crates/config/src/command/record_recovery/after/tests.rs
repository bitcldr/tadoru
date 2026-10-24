use super::super::fixture::{ZONE, at, command};

/// A torn row at sequence 3 of journal 1 settles only where the replay cut a short frame of its
/// zone, in its journal, right after the transaction before its place: not in another zone, not
/// in another journal, and not after another transaction (R8BA-005).
#[test]
fn a_torn_row_settles_only_after_the_cut_of_its_frame() {
    let zone = zone::ZoneId::new(ZONE).unwrap();
    let other = zone::ZoneId::new("other-test").unwrap();
    let row = super::Recovering::new(
        state::RecordKey::new([1; 16]),
        command(),
        zone.clone(),
        (1, at(1, 3)),
        super::Waits::Torn,
    );
    for (case, torn, cut) in [
        ("its frame", vec![(zone.clone(), [1; 16], 2)], true),
        ("another zone", vec![(other, [1; 16], 2)], false),
        ("another journal", vec![(zone.clone(), [2; 16], 2)], false),
        (
            "after another transaction",
            vec![(zone.clone(), [1; 16], 1)],
            false,
        ),
        ("no cut", Vec::new(), false),
    ] {
        assert_eq!(super::cut_its_frame(&row, &torn), cut, "{case}");
    }
}
