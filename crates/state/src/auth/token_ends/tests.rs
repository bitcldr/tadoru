//! Which tokens count as ending soon.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use tadoru_core::{Acting, Role, UnixSeconds};

use crate::auth::{Change, Token, TokenKind};

fn at(seconds: i64) -> UnixSeconds {
    UnixSeconds::new(seconds)
}

/// A token counts while it works and its end is within the span, both ends of it as `usable_at` reads an end.
/// Break: count a token with no end, one that ran out, or one of an account that is off.
#[test]
fn only_a_working_token_with_an_end_in_the_span_counts() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::command_store(dir.path()).unwrap();
    let by = Acting::server();
    let account = |name| {
        store
            .create_account(
                name,
                Role::Viewer,
                None,
                Some("a-verifier"),
                crate::Vouch::Host,
                &by,
                at(100),
            )
            .unwrap()
            .unwrap()
    };
    let (on, off) = (account("on"), account("off"));
    let token = |id: &str, account: &str, end: Option<i64>| {
        let token = Token {
            id: id.to_string(),
            verifier: String::from("the-hash-of-the-secret"),
            kind: TokenKind::Api,
            label: None,
            account: Some(account.to_string()),
            created_at: at(100),
            expires_at: end.map(at),
            spent_at: None,
        };
        store.put_token(&token, &by, at(100)).unwrap();
    };
    token("no-end", &on.id, None);
    token("ran-out", &on.id, Some(1_000));
    token("soon", &on.id, Some(1_001));
    token("at-the-end", &on.id, Some(2_000));
    token("later", &on.id, Some(2_001));
    token("of-an-account-off", &off.id, Some(1_500));
    let turned = Change {
        disabled: Some(true),
        ..Change::default()
    };
    let changed = store
        .change_account(&off.id, &turned, crate::Vouch::Host, &by, at(200))
        .unwrap();
    assert!(
        matches!(changed, crate::Changed::Applied { .. }),
        "{changed:?}"
    );

    assert_eq!(store.tokens_ending(at(1_000), at(2_000)).unwrap(), 2);
    assert_eq!(store.tokens_ending(at(3_000), at(4_000)).unwrap(), 0);
}
