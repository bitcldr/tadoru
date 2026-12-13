//! The JSON that the query log writes for a page, held to the answer of `GET /api/queries` for
//! the same page: the names, the order of the fields, the words and the fields left out.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::queries::queries_of;

/// J-1: over 300 seeded pages of every shape, the bytes that the query log writes for a page
/// equal those of the answer of the route. Breaks: J1a, the writer leaves `client_group` out.
/// J1b, it writes `path` as its text. J1c, it writes the words of a time sort in a `before`
/// newest first.
#[test]
fn the_json_of_a_page_is_the_answer_of_the_route() {
    for seed in 0..300 {
        let (page, order) = query_log::seeded_page(seed, 40, 300);
        let written = query_log::page_json(page.clone(), order);
        let answered = serde_json::to_vec(&queries_of(page, order)).unwrap();
        assert!(
            written == answered,
            "seed {seed}:\n{}\n{}",
            String::from_utf8_lossy(&written),
            String::from_utf8_lossy(&answered)
        );
    }
}
