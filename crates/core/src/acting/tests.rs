use super::*;

const CLIENT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7));

/// Each word reads back as its way, and no two ways share one. Break: give two ways one word.
#[test]
fn each_way_has_a_word_of_its_own() {
    for way in WayIn::ALL {
        assert_eq!(WayIn::from_label(way.label()), Some(way));
    }
}

/// A word of another build is no way. Break: take an unknown word for the server.
#[test]
fn an_unknown_word_is_no_way() {
    for word in ["", "Session", "session ", "oidc"] {
        assert_eq!(WayIn::from_label(word), None, "{word:?}");
    }
}

/// An account keeps its credential and its client. Break: drop one of the two.
#[test]
fn an_account_has_a_credential_and_a_client() {
    let session = Acting::session("a-1", "alice", "s-1", Some(CLIENT));
    assert_eq!((session.id(), session.name()), ("a-1", "alice"));
    assert_eq!(session.how(), WayIn::Session);
    assert_eq!(session.credential(), Some("s-1"));
    assert_eq!(session.client(), Some(CLIENT));

    let token = Acting::token("a-1", "alice", "t-1", None);
    assert_eq!(token.how(), WayIn::Token);
    assert_eq!(token.credential(), Some("t-1"));
    assert_eq!(token.client(), None);
}

/// The kernel, the command line and the server have neither. Break: give one of them an address.
#[test]
fn nobody_else_has_a_credential_or_a_client() {
    for (acting, id, how) in [
        (Acting::socket("uid:998"), "uid:998", WayIn::Socket),
        (Acting::cli("cli", "cli"), "cli", WayIn::Cli),
        (Acting::server(), "server", WayIn::Server),
    ] {
        assert_eq!((acting.id(), acting.name()), (id, id));
        assert_eq!(acting.how(), how);
        assert_eq!(acting.credential(), None);
        assert_eq!(acting.client(), None);
    }
}

/// The setup token goes by its word and keeps its identifier. Break: record it as an account.
#[test]
fn the_setup_token_has_a_word_and_a_credential() {
    let setup = Acting::setup("s-1", Some(CLIENT));
    assert_eq!((setup.id(), setup.name()), ("setup", "setup"));
    assert_eq!(setup.how(), WayIn::Token);
    assert_eq!(setup.credential(), Some("s-1"));
    assert_eq!(setup.client(), Some(CLIENT));
}
