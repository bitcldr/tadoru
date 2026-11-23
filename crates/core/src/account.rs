//! What an account is, and what a name may be.
//!
//! Here rather than in `config` or in `state`, because an account is one object
//! across both: `state` owns it and `api` reads it, and neither may depend on the
//! other's crate to say what a role is.
//!
//! An account is the whole of it: the identity, the role, and what proves the
//! identity. The parts have one lifecycle, so they live in one place. Splitting
//! them across a configuration file and a database made a rename disconnect a
//! credential, a delete depend on a later pass, and a restore able to move
//! authority between installations.

/// What somebody is allowed to do.
///
/// Three, and deliberately no more. A finer scheme is easy to add and hard to remove, and nothing
/// has needed a fourth: the query log and the statistics are the two that might, and `Viewer`
/// covers both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// Anything, including changing who exists.
    Admin,
    /// Changes the configuration, and not the accounts.
    Operator,
    /// Reads, including the query log. Changes nothing.
    Viewer,
}

impl Role {
    /// Every role, for a message that has to list them.
    pub const ALL: &'static [Self] = &[Self::Admin, Self::Operator, Self::Viewer];

    /// How a request and the store spell it.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Operator => "operator",
            Self::Viewer => "viewer",
        }
    }

    /// The label with its article, for a sentence such as "ada is an operator".
    pub const fn with_article(self) -> &'static str {
        match self {
            Self::Admin => "an admin",
            Self::Operator => "an operator",
            Self::Viewer => "a viewer",
        }
    }

    /// The role a label names, or `None` for one this build does not know.
    ///
    /// A label that is not one of these is refused rather than treated as the
    /// least privileged. A row written by a newer build could name a role with
    /// powers this build cannot enforce, and guessing at it either locks somebody
    /// out or lets them in.
    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|role| role.label() == label)
    }

    /// Every label, for a message that has to list them.
    pub fn labels() -> String {
        Self::ALL
            .iter()
            .map(|role| role.label())
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Whether this role may change the configuration.
    pub const fn may_write(self) -> bool {
        matches!(self, Self::Admin | Self::Operator)
    }

    /// Whether this role may change who exists.
    pub const fn may_manage_accounts(self) -> bool {
        matches!(self, Self::Admin)
    }
}

/// The longest a name may be.
///
/// It goes into an audit row, a log line and a session cookie, and a name that
/// makes those hard to read is a name nobody needs.
pub const NAME_LIMIT: usize = 64;

/// The longest a display name may be.
pub const DISPLAY_LIMIT: usize = 128;

/// Why a name is not one this server will carry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    #[error("a name cannot be empty")]
    Empty,
    #[error("{name:?} is longer than {NAME_LIMIT} characters")]
    TooLong { name: String },
    #[error(
        "{name:?} has {wrong:?} in it. A name is lower case letters, digits, and \
         - _ . so that one person cannot become two accounts"
    )]
    NotAllowed { name: String, wrong: char },
}

/// Whether a name is one this server will carry.
///
/// Lower case letters, digits, and the three separators. Not because the store
/// cannot hold more, but because a name is compared, logged and put in a cookie:
/// two names differing only in case, or a name with a space in it, are how one
/// person becomes two accounts.
pub fn check_name(name: &str) -> Result<(), NameError> {
    if name.is_empty() {
        return Err(NameError::Empty);
    }
    if name.len() > NAME_LIMIT {
        return Err(NameError::TooLong {
            name: name.to_string(),
        });
    }
    if let Some(wrong) = name
        .chars()
        .find(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.')))
    {
        return Err(NameError::NotAllowed {
            name: name.to_string(),
            wrong,
        });
    }
    Ok(())
}

/// Why a display name is not one this server will carry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DisplayError {
    #[error("a display name is longer than {DISPLAY_LIMIT} characters")]
    TooLong,
    #[error("a display name cannot hold a control character")]
    Control,
}

/// Whether a display name is one this server will carry.
///
/// A length, and no control characters. It is shown to a person and written to a
/// log, and a newline in it is a log line somebody else wrote.
pub fn check_display(display: &str) -> Result<(), DisplayError> {
    if display.chars().count() > DISPLAY_LIMIT {
        return Err(DisplayError::TooLong);
    }
    if display.chars().any(char::is_control) {
        return Err(DisplayError::Control);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A label round-trips, and one this build does not know is refused rather
    /// than treated as the least privileged.
    #[test]
    fn a_role_round_trips_through_its_label() {
        for role in Role::ALL {
            assert_eq!(Role::from_label(role.label()), Some(*role));
        }
        assert_eq!(Role::from_label("root"), None);
        assert_eq!(Role::from_label("Admin"), None);
    }

    /// Each role reads with the article that its first sound takes, so a refusal says "is an
    /// operator" and not "is a operator". Break: give every role "a".
    #[test]
    fn each_role_takes_its_article() {
        for role in Role::ALL {
            let article = if role.label().starts_with(['a', 'e', 'i', 'o', 'u']) {
                "an"
            } else {
                "a"
            };
            assert_eq!(role.with_article(), format!("{article} {}", role.label()));
        }
    }

    /// What each role may do, in one place, so a change to the table is a change
    /// to this test.
    #[test]
    fn the_roles_do_what_they_say() {
        assert!(Role::Admin.may_write() && Role::Admin.may_manage_accounts());
        assert!(Role::Operator.may_write() && !Role::Operator.may_manage_accounts());
        assert!(!Role::Viewer.may_write() && !Role::Viewer.may_manage_accounts());
    }

    /// A name is lower case letters, digits and three separators, so that one
    /// person cannot become two accounts.
    #[test]
    fn a_name_cannot_become_two_accounts() {
        for name in ["alice", "alice.smith", "a_b-c", "n7"] {
            check_name(name).expect(name);
        }
        for name in ["", "Alice", "alice smith", "alice\n", "ålice", "a/b"] {
            check_name(name).expect_err(name);
        }
        check_name(&"a".repeat(NAME_LIMIT)).expect("at the limit");
        check_name(&"a".repeat(NAME_LIMIT + 1)).expect_err("past the limit");
    }

    /// A display name is shown and logged, so it carries no control character.
    #[test]
    fn a_display_name_cannot_write_a_log_line() {
        check_display("Alice Smith").expect("an ordinary one");
        check_display("").expect("nothing is not a problem");
        check_display("Alice\nroot logged in").expect_err("a newline");
        check_display(&"x".repeat(DISPLAY_LIMIT + 1)).expect_err("too long");
    }
}
