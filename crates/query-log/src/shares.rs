//! Tests that start on each crash image of one record, in shares: each share is a test of its own,
//! so the harness runs them side by side.
//!
//! The first share that runs makes the record, and the others take the same one. So the shares of a
//! record hold each of its images once, in a record that depends on the turns of the threads too.

#![allow(clippy::unwrap_used)]

/// The images of `all` that the share `name` of the shares `names` takes: each n-th one from its own
/// place, so the shares take each image once between them. Fails where none is left for the share.
#[track_caller]
pub(crate) fn share_of<'a, T>(all: &'a [T], name: &str, names: &[&str]) -> Vec<&'a T> {
    let place = names.iter().position(|one| *one == name).unwrap();
    let share: Vec<&T> = all.iter().skip(place).step_by(names.len()).collect();
    assert!(!share.is_empty(), "{name}: {} images in all", all.len());
    share
}

/// A module `$name` with a test for each `$share`. The tests make `$record` once with `$make`, and each
/// one calls `$check` with the record and each image of its share of the field `images`.
macro_rules! shares {
    (
        $(#[$note:meta])*
        $name:ident: $record:ty = $make:expr, $check:path;
        $($share:ident)+
    ) => {
        $(#[$note])*
        mod $name {
            #[allow(unused_imports)]
            use super::*;

            static RECORD: std::sync::OnceLock<$record> = std::sync::OnceLock::new();
            const SHARES: &[&str] = &[$(stringify!($share)),+];

            $(
                #[test]
                fn $share() {
                    let record = RECORD.get_or_init(|| $make);
                    for image in crate::shares::share_of(&record.images, stringify!($share), SHARES) {
                        $check(record, image);
                    }
                }
            )+
        }
    };
}
pub(crate) use shares;

/// Break: a share starts at the place of another one, or skips by one less.
#[test]
fn the_shares_take_each_image_once() {
    let names = ["a", "b", "c"];
    for count in 3..12 {
        let all: Vec<usize> = (0..count).collect();
        let mut taken: Vec<usize> = names
            .iter()
            .flat_map(|name| share_of(&all, name, &names))
            .copied()
            .collect();
        taken.sort_unstable();
        assert_eq!(taken, all);
    }
}

#[test]
#[should_panic(expected = "c: 2 images in all")]
fn a_share_with_no_image_fails() {
    share_of(&[1, 2], "c", &["a", "b", "c"]);
}
