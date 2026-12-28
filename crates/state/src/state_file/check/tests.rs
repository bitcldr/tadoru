//! The tables of a part that the check keeps for the process.

use super::*;

fn step(version: u32, statements: &'static str) -> Migration {
    Migration {
        version,
        statements,
    }
}

/// Two lists of steps with the same part and the same versions keep their own tables, in either
/// order, and so does each version of one list.
/// Break: the key leaves the steps out.
#[test]
fn each_list_of_steps_has_its_own_tables() {
    let one = [
        step(1, "CREATE TABLE points (a INTEGER)"),
        step(2, "CREATE TABLE times (a INTEGER)"),
    ];
    let other = [
        step(1, "CREATE TABLE times (b INTEGER)"),
        step(2, "CREATE TABLE of_no_part (b INTEGER)"),
    ];
    let at = |steps: &[Migration], version| tables_at(Part::RecordTimes, steps, version).unwrap();
    for _ in 0..2 {
        assert_eq!(*at(&one, 2), ["points", "times"]);
        assert_eq!(*at(&other, 2), ["times"]);
        assert_eq!(*at(&one, 1), ["points"]);
        assert_eq!(*at(&other, 1), ["times"]);
        assert!(at(&one, 0).is_empty());
    }
}

/// The second question for the same steps makes no reference, and a version past the last step is
/// the same question.
/// Break: nothing is kept.
#[test]
fn the_tables_are_made_once() {
    let steps = [step(1, "CREATE TABLE points (made_once INTEGER)")];
    let before = hooks::makes();
    for version in [1, 1, 9] {
        let tables = tables_at(Part::RecordTimes, &steps, version).unwrap();
        assert_eq!(*tables, ["points"]);
        assert_eq!(hooks::makes(), before + 1, "{version}");
    }
}

/// A make that fails is asked again and fails again, and the same step in another list still
/// gives its tables.
/// Break: a failed make is kept as no table.
#[test]
fn a_failed_make_is_not_kept() {
    let good = "CREATE TABLE points (not_kept INTEGER)";
    let steps = [step(1, good), step(2, "CREATE TABLE times (")];
    let before = hooks::makes();
    for tries in 1..=2 {
        assert!(tables_at(Part::RecordTimes, &steps, 2).is_err());
        assert_eq!(hooks::makes(), before + tries);
    }
    assert_eq!(
        *tables_at(Part::RecordTimes, &steps, 1).unwrap(),
        ["points"]
    );
}
