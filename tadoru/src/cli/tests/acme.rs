//! Tests of `tadoru acme`.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::rotate_account_key;
use crate::cli::tests::adopted;
use crate::cli::*;

/// A rotation of the ACME account key is refused while something holds the state root, and
/// the message says to stop the server. With the root free, a configuration that names no
/// ACME entries is refused before any request.
#[test]
fn a_key_rotation_needs_the_root_and_an_acme_source() {
    let (_dir, roots) = adopted();
    let held = Owner::take(&roots.state.path).unwrap();
    let problem = rotate_account_key(&roots).expect_err("it is held");
    assert!(problem.contains("Stop the server"), "{problem}");
    drop(held);

    let problem = rotate_account_key(&roots).expect_err("no ACME entries");
    assert!(problem.contains("names no acme_names"), "{problem}");
}
