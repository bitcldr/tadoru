#![allow(clippy::unwrap_used)]

use super::*;
use crate::cached::{BelowNames, Label, Order, Page};

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn held(types: &[(RecordType, HeldState)]) -> Held {
    Held {
        types: types
            .iter()
            .map(|(rtype, state)| HeldType {
                rtype: *rtype,
                state: *state,
            })
            .collect(),
        does_not_exist: None,
    }
}

/// A name with one live type and one failed type is a failed name, and not a stale one. The state
/// of a type never hides the state of another.
#[test]
fn a_name_has_each_state_that_one_of_its_types_has() {
    let mixed = held(&[
        (RecordType::A, HeldState::Live),
        (RecordType::AAAA, HeldState::Failed),
    ]);
    assert!(mixed.has(HeldState::Failed) && mixed.has(HeldState::Live));
    assert!(!mixed.has(HeldState::Stale));
}

/// A stale denial of the whole name makes the name stale, though it holds no type.
#[test]
fn a_stale_denial_of_the_name_is_stale() {
    let denied = Held {
        types: Vec::new(),
        does_not_exist: Some(HeldState::Stale),
    };
    assert!(denied.has(HeldState::Stale));
    assert!(!denied.has(HeldState::Failed));
}

/// A name with a failed type and a stale type counts once in each count.
#[test]
fn a_name_counts_once_in_each_state() {
    let mut counts = HeldCounts::default();
    counts.add(&held(&[
        (RecordType::A, HeldState::Failed),
        (RecordType::AAAA, HeldState::Failed),
        (RecordType::MX, HeldState::Stale),
    ]));
    counts.add(&held(&[(RecordType::A, HeldState::Live)]));
    assert_eq!(
        counts,
        HeldCounts {
            failed: 1,
            stale: 1
        }
    );
}

/// The text is found anywhere in the name, in any case, and a trailing dot holds it to the end.
#[test]
fn a_text_is_found_anywhere_in_a_name() {
    let mut buffer = String::new();
    let mut finds = |text: &str, at: &str| {
        SearchText::new(text)
            .unwrap()
            .matches(&name(at), &mut buffer)
    };
    assert!(finds("news", "www.cedar-news.com"));
    assert!(finds("NEWS", "www.cedar-news.com"));
    assert!(finds("news", "www.Cedar-NEWS.com"));
    assert!(finds("news.com.", "www.cedar-news.com"));
    assert!(!finds("news.", "www.cedar-newspaper.com"));
    assert!(!finds("cedar-news.", "example.com"));
    assert!(finds("", "example.com"));
    assert!(finds(r"\032", r"two\032words.example"));
}

/// A text that no name can hold is refused: a character that is not printable ASCII, a space, and
/// a text past the longest one.
#[test]
fn a_text_that_no_name_holds_is_refused() {
    for text in ["b\u{fc}cher", "two words", "tab\t", "\u{7f}"] {
        assert!(SearchText::new(text).is_none(), "{text:?}");
    }
    assert!(SearchText::new(&"a".repeat(SearchText::LONGEST)).is_some());
    assert!(SearchText::new(&"a".repeat(SearchText::LONGEST + 1)).is_none());
}

/// A page of a search holds 1 to 1000 names, as a page of labels does.
#[test]
fn a_page_of_a_search_has_the_bounds_of_a_page_of_labels() {
    let search = |limit| Search::new(SearchText::default(), None, limit, None);
    assert!(search(0).is_none() && search(Page::MOST + 1).is_none());
    assert!(search(1).is_some() && search(Page::MOST).is_some());
}

/// The labels with the most names come first, and labels with as many names stay in the order of
/// their text. The page has no `more`, because this order has no next page.
#[test]
fn the_labels_with_the_most_names_come_first() {
    let mut below = BelowNames::new();
    for text in ["a.example", "x.b.example", "y.b.example", "c.example"] {
        below.add(&name("example"), &name(text));
    }
    let most = |limit| Page::new(limit, None).unwrap().ordered(Order::MostNames);
    let (listed, more) = below.page(&most(2));
    let labels: Vec<String> = listed.iter().map(|below| below.label.to_string()).collect();
    assert_eq!(labels, ["b", "a"]);
    assert!(more.is_none());
    assert_eq!(below.labels(), 3);
    let (all, _) = below.page(&most(Page::MOST));
    let labels: Vec<String> = all.iter().map(|below| below.label.to_string()).collect();
    assert_eq!(labels, ["b", "a", "c"]);
}

/// Every counted name comes back once, whatever its label.
#[test]
fn the_counted_names_come_back() {
    let mut below = BelowNames::new();
    for text in ["a.example", "A.example", "x.b.example"] {
        below.add(&Name::root(), &name(text));
    }
    let mut names: Vec<String> = below.names().map(ToString::to_string).collect();
    names.sort();
    assert_eq!(names, ["a.example.", "x.b.example."]);
    assert_eq!(below.names_under(&Label::new(b"example").unwrap()), 2);
}
