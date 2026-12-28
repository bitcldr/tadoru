//! Who takes a link to a login provider away, and what goes with it.

use tadoru_core::Role;

use super::*;
use crate::auth::hooks::{put_outside_identity, put_sign_in_state};
use crate::auth::in_use::tests::proved_by;
use crate::auth::outside::live::tests::{AWAY, HOME, Home, MARK, NOW, by};
use crate::auth::session_acts::SessionAction;
use crate::auth::{Account, ProvedBy, Session, Token, TokenKind};

/// `account` with the session `session`, as [`Home::session`] makes it.
fn asker(account: &Account, session: &str) -> Asker {
    let row = Session {
        id: session.to_owned(),
        verifier: format!("v-{session}"),
        account: account.id.clone(),
        csrf: format!("c-{session}"),
        created_at: NOW,
        expires_at: NOW,
    };
    Asker {
        account: account.id.clone(),
        proved: ProvedBy::session(&row),
    }
}

fn remove(home: &Home, asker: &Asker, account: &Account, link: &str) -> LinkRemoved {
    home.store
        .remove_outside_link(asker, &account.id, link, &by(), &|| NOW)
        .unwrap()
}

fn token(home: &Home, id: &str, account: &Account) {
    let token = Token {
        id: id.to_owned(),
        verifier: format!("v-{id}"),
        kind: TokenKind::Api,
        label: None,
        account: Some(account.id.clone()),
        created_at: NOW,
        expires_at: None,
        spent_at: None,
    };
    home.store.put_token(&token, &by(), NOW).unwrap();
}

/// Every row that a removal can touch, so a test sees that a refusal touched none.
fn all(home: &Home) -> Vec<String> {
    let connection = home.store.locked();
    let mut found = Vec::new();
    for query in [
        "SELECT 'link ' || id FROM outside_identities",
        "SELECT 'held ' || identity || map_line FROM outside_members",
        "SELECT 'session ' || id FROM sessions",
        "SELECT 'token ' || id FROM tokens",
        "SELECT 'mark ' || hex(mark) FROM accounts",
        "SELECT 'row ' || action FROM account_changes",
        "SELECT 'act ' || action FROM session_acts",
    ] {
        let mut statement = connection.prepare(query).unwrap();
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap();
        found.extend(rows.map(Result::unwrap));
    }
    found.sort();
    found
}

fn no_password(home: &Home) {
    home.sql("UPDATE accounts SET verifier = NULL WHERE name = 'ada'");
}

/// Ada with a second link, to another provider, with a group and a session of it.
fn two_links() -> Home {
    let home = Home::new();
    put_outside_identity(&home.store, "other", &home.ada.id, AWAY, Some(NOW)).unwrap();
    let crew = home.group("crew", Role::Limited);
    home.gives("other", &crew);
    home.session("r-1", &home.root, None);
    home.session("a-1", &home.ada, None);
    home.session("a-link", &home.ada, Some((MARK, "link")));
    home.session("a-other", &home.ada, Some((MARK, "other")));
    token(&home, "t-1", &home.ada);
    home
}

/// One of two links goes. Its groups and its sessions go with it. Those of the other link, a session of the password
/// and the tokens stay. The account has a new mark, so a proof on its way fails, and the history names the issuer.
/// Breaks: end each session of the account, end the tokens, keep the mark, or keep the memberships.
#[test]
fn one_of_two_links_goes_with_what_came_through_it() {
    for with_password in [true, false] {
        let home = two_links();
        home.session("a-old", &home.ada, Some(([9; 16], "link")));
        if !with_password {
            no_password(&home);
        }
        let proof = proved_by("a-1", &home.ada);
        let before = home.store.account(&home.ada.id).unwrap().unwrap().mark;
        let root = asker(&home.root, "r-1");
        assert_eq!(
            remove(&home, &root, &home.ada, "link"),
            LinkRemoved::Removed {
                sessions: 1,
                tokens: 0
            }
        );
        let left = all(&home);
        for there in [
            "link other",
            "session a-1",
            "session a-other",
            "session r-1",
            "token t-1",
        ] {
            assert!(left.contains(&there.to_owned()), "{there}: {left:?}");
        }
        for gone in ["link link", "session a-link", "session a-old"] {
            assert!(!left.contains(&gone.to_owned()), "{gone}: {left:?}");
        }
        let held = left.iter().filter(|row| row.starts_with("held "));
        assert_eq!(held.count(), 1, "{left:?}");
        assert!(
            home.groups(NOW).is_empty(),
            "the other provider is not the one of now"
        );
        let after = home.store.account(&home.ada.id).unwrap().unwrap().mark;
        assert!(before != after);
        let spent = home
            .store
            .write(|transaction| proof.spend(transaction, NOW), |_| false);
        assert!(!spent.unwrap().is_done(), "the proof stood on the old mark");

        let row = home.store.account_changes(1).unwrap().remove(0);
        assert_eq!(row.action, Some(AccountAction::LinkRemove));
        assert_eq!(
            (row.name.as_str(), row.detail.as_deref()),
            ("ada", Some(HOME))
        );
        let acts = home.store.session_acts(100).unwrap();
        let ended: Vec<_> = acts
            .iter()
            .filter(|act| act.action == SessionAction::End.label())
            .map(|act| act.detail.as_deref())
            .collect();
        assert_eq!(ended, [Some("a-link")], "a-old did not count any more");
        assert_eq!(
            remove(&home, &root, &home.ada, "link"),
            LinkRemoved::NotThere
        );
    }
}

/// The last link of an account with no password ends its tokens, each with a row. With a password they stay. Breaks:
/// leave the tokens, or end them for each account.
#[test]
fn the_last_link_ends_the_tokens_of_an_account_with_no_password() {
    for with_password in [true, false] {
        let home = Home::new();
        home.session("r-1", &home.root, None);
        token(&home, "t-1", &home.ada);
        token(&home, "t-2", &home.ada);
        token(&home, "r-t", &home.root);
        if !with_password {
            no_password(&home);
        }
        let ended = if with_password { 0 } else { 2 };
        assert_eq!(
            remove(&home, &asker(&home.root, "r-1"), &home.ada, "link"),
            LinkRemoved::Removed {
                sessions: 0,
                tokens: ended
            }
        );
        assert_eq!(home.store.tokens().unwrap().len(), 3 - ended);
        assert!(home.store.token("r-t").unwrap().is_some());
        let rows = home.store.account_changes(100).unwrap();
        let rows = rows
            .iter()
            .filter(|row| row.action == Some(AccountAction::RevokeToken));
        assert_eq!(rows.count(), ended);
    }
}

/// A person takes an own link away while a way in stays: a password, or a link to the provider of now. Otherwise the
/// removal is refused and nothing changes. An administrator can take the last link of somebody else. Breaks: no look
/// at the ways, a link to a provider of before counts as a way in, or the rule holds for each account.
#[test]
fn the_last_way_in_of_the_own_account_stays() {
    let ada = |home: &Home| asker(&home.ada, "a-1");
    let gone = |home: &Home, link: &str| {
        let before = all(home);
        let removed = remove(home, &ada(home), &home.ada, link);
        match removed {
            LinkRemoved::Removed { .. } => true,
            LinkRemoved::LastWayIn => {
                assert_eq!(all(home), before);
                false
            }
            other => panic!("{other:?}"),
        }
    };
    assert!(gone(&two_links(), "link"), "the password stays");

    let home = two_links();
    no_password(&home);
    assert!(
        !gone(&home, "link"),
        "the other link is of a provider of before"
    );
    assert!(gone(&home, "other"), "the link of now stays");
    assert!(!gone(&home, "link"), "the last one");
    let removed = remove(&home, &asker(&home.root, "r-1"), &home.ada, "link");
    assert!(
        matches!(removed, LinkRemoved::Removed { tokens: 1, .. }),
        "{removed:?}"
    );

    let home = two_links();
    no_password(&home);
    put_sign_in_state(&home.store, None, Some(MARK), 30).unwrap();
    assert!(!gone(&home, "other"), "the provider is off");
}

/// A person who is no administrator takes no link of somebody else away, and an administrator whose credential ended
/// takes none. A link of another account is not there. Nothing changes in each case. Breaks: no look at the asker, the
/// answer of the store before the look at the asker, or a link found by its id alone.
#[test]
fn only_the_person_and_an_administrator_take_a_link_away() {
    let home = two_links();
    put_outside_identity(&home.store, "root-link", &home.root.id, HOME, Some(NOW)).unwrap();
    let before = all(&home);
    let (ada, root) = (asker(&home.ada, "a-1"), asker(&home.root, "r-1"));
    let ended = asker(&home.root, "gone");
    let mut nobody = home.root.clone();
    nobody.id = "nobody".to_owned();
    for (who, account, link, wanted) in [
        (&ada, &home.root, "root-link", LinkRemoved::NotTheirs),
        (&ada, &home.root, "none", LinkRemoved::NotTheirs),
        (&ada, &nobody, "none", LinkRemoved::NotTheirs),
        (&ada, &home.ada, "root-link", LinkRemoved::NotThere),
        (&root, &home.ada, "root-link", LinkRemoved::NotThere),
        (&root, &nobody, "link", LinkRemoved::NotThere),
        (&ended, &home.ada, "link", LinkRemoved::Unproved),
    ] {
        assert_eq!(remove(&home, who, account, link), wanted, "{who:?} {link}");
    }
    let late = || UnixSeconds::new(NOW.value() + 200 * 86_400);
    let removed = home
        .store
        .remove_outside_link(&root, &home.ada.id, "link", &by(), &late);
    assert_eq!(removed.unwrap(), LinkRemoved::Unproved);
    assert_eq!(all(&home), before);
}
