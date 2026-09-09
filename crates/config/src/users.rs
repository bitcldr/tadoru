//! `users.toml`: who can use the management interface, and what they can do.
//!
//! Identities only. Nothing in this file proves an identity: password verifiers
//! and token hashes live in `auth.sqlite`, which is node-local and mode 0600
//! (ADR-012). That split is what lets this be an ordinary configuration file,
//! replicated and in the generation history like every other one.
//!
//! See `docs/03-config-store-and-api/10-auth-tokens.md`.

use std::collections::BTreeMap;
use std::path::Path;

use crate::error::ConfigError;
use crate::raw;

/// The file name inside the config root.
pub const FILE: &str = "users.toml";

/// What somebody is allowed to do.
///
/// Three, and deliberately no more. A finer scheme is easy to add and hard to
/// remove, and nothing in the plan has needed a fourth: the query log and the
/// statistics are the two that might, and `Viewer` covers both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// Anything, including changing who exists.
    Admin,
    /// Changes the configuration, and not the users.
    Operator,
    /// Reads, including the query log. Changes nothing.
    Viewer,
}

impl Role {
    /// Every role, for a message that has to list them.
    pub const ALL: &'static [Self] = &[Self::Admin, Self::Operator, Self::Viewer];

    /// How the file spells it.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Operator => "operator",
            Self::Viewer => "viewer",
        }
    }

    /// The role a label names, or `None` for one this build does not know.
    ///
    /// A label that is not one of these is refused rather than treated as the
    /// least privileged. A file written by a newer build could name a role with
    /// powers this build cannot enforce, and guessing at it either locks somebody
    /// out or lets them in.
    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|role| role.label() == label)
    }

    /// Whether this role may change the configuration.
    pub const fn may_write(self) -> bool {
        matches!(self, Self::Admin | Self::Operator)
    }

    /// Whether this role may change who exists.
    pub const fn may_manage_users(self) -> bool {
        matches!(self, Self::Admin)
    }
}

/// One identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    role: Role,
    display: Option<String>,
}

impl User {
    pub fn role(&self) -> Role {
        self.role
    }

    /// The name to show a person, or `None` to show the identity's own name.
    pub fn display(&self) -> Option<&str> {
        self.display.as_deref()
    }
}

/// Everybody who can use the management interface.
///
/// A map keyed by name, because TOML refuses a duplicate key and that makes two
/// users with one name impossible to write rather than something to check for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Users {
    users: BTreeMap<String, User>,
    /// Whether this came from a file that exists.
    ///
    /// The difference matters to what follows a change. A file naming nobody is an
    /// operator removing everybody, and the credentials of those names go with
    /// them. A file that is **not there** is the state a first boot is in, and it
    /// must not take a credential with it: a `users.toml` that went missing would
    /// otherwise destroy every password on the machine. Found by review.
    declared: bool,
}

impl Users {
    /// Nobody, from a file set that has no `users.toml` in it.
    ///
    /// A decision rather than a starting point: a generation without the file is
    /// somebody's deletion, and what follows a change treats it as one. The default
    /// value is the other case, which is the snapshot before anything is published.
    /// Found by review.
    pub fn declared_empty() -> Self {
        Self {
            users: BTreeMap::new(),
            declared: true,
        }
    }

    /// Read the file, or take nobody when it is not there.
    ///
    /// A missing file is not an error here. A first boot writes it, and a server
    /// whose copy is gone has nobody rather than nothing to run: the setup token
    /// is what creates the first administrator, and it is written exactly when
    /// there is no administrator (ADR-008).
    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(source) => return Err(ConfigError::unreadable(path, &source)),
        };
        let raw: raw::Users = toml::from_str(&text)
            .map_err(|source| ConfigError::unparsable(path, &source, &text))?;
        Self::validate(raw, path)
    }

    /// Whether this server will carry a name, before anything is written with it.
    ///
    /// The same rule the file applies, called by the API so that a name it will
    /// not carry is refused before it spends a setup token
    /// (`10-auth-tokens.md`).
    pub fn check_name(name: &str) -> Result<(), ConfigError> {
        check_name(Path::new(FILE), name)
    }

    /// What this file says about one name.
    pub fn get(&self, name: &str) -> Option<&User> {
        self.users.get(name)
    }

    /// Every name, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.users.keys().map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.users.len()
    }

    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }

    /// Whether this came from a file that exists.
    ///
    /// `false` for the empty set a missing file gives, which is a first boot rather
    /// than a decision to remove everybody.
    pub fn declared(&self) -> bool {
        self.declared
    }

    /// Whether anybody at all can change who exists.
    ///
    /// A first boot has nobody. That is what the setup token is for (ADR-008), and
    /// this is the question that decides whether one is written.
    pub fn has_administrator(&self) -> bool {
        self.users.values().any(|user| user.role.may_manage_users())
    }

    /// Read the file into what the server uses.
    pub fn validate(raw: raw::Users, file: &Path) -> Result<Self, ConfigError> {
        let mut users = BTreeMap::new();
        for (name, entry) in raw.user.unwrap_or_default() {
            check_name(file, &name)?;

            // No default role. Defaulting to `admin` hands out powers nobody
            // wrote down, and defaulting to `viewer` silently gives somebody less
            // than whoever wrote the file meant. Both are worse than saying so.
            let Some(label) = entry.role.as_deref() else {
                return Err(ConfigError::invalid(
                    file,
                    &format!("user.{name}.role"),
                    format!("is missing, and it has to be one of {}", roles()),
                ));
            };
            let Some(role) = Role::from_label(label) else {
                return Err(ConfigError::invalid(
                    file,
                    &format!("user.{name}.role"),
                    format!("{label:?} is not a role. It has to be one of {}", roles()),
                ));
            };

            if let Some(display) = entry.display.as_deref()
                && display.len() > DISPLAY_LIMIT
            {
                return Err(ConfigError::invalid(
                    file,
                    &format!("user.{name}.display"),
                    format!("is longer than {DISPLAY_LIMIT} characters"),
                ));
            }

            users.insert(
                name,
                User {
                    role,
                    display: entry.display,
                },
            );
        }

        // A file that names somebody names an administrator. Without one, nothing
        // can add a user, change a role, or make a token for anybody: the API's
        // strongest role is gone and only a hand edit brings it back. Found by
        // review, which pointed out that demoting the last administrator was one
        // ordinary request away.
        if !users.is_empty() && !users.values().any(|user| user.role.may_manage_users()) {
            return Err(ConfigError::invalid(
                file,
                "user",
                format!(
                    "names {} and no {}. A file that names somebody has to name \
                     somebody who can change who exists",
                    users.len(),
                    Role::Admin.label()
                ),
            ));
        }

        Ok(Self {
            users,
            declared: true,
        })
    }
}

/// The roles, for a message that has to list them.
fn roles() -> String {
    Role::ALL
        .iter()
        .map(|role| role.label())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The longest a name may be.
///
/// It goes into an audit row, a log line and a session cookie, and a name that
/// makes those hard to read is a name nobody needs.
const NAME_LIMIT: usize = 64;

/// The longest a display name may be.
const DISPLAY_LIMIT: usize = 128;

/// Whether a name is one this server will carry.
///
/// Lower case letters, digits, and the three separators. Not because the store
/// cannot hold more, but because a name is compared, logged and put in a cookie:
/// two names differing only in case, or a name with a space in it, are how one
/// person becomes two accounts.
fn check_name(file: &Path, name: &str) -> Result<(), ConfigError> {
    let setting = format!("user.{name}");
    if name.is_empty() {
        return Err(ConfigError::invalid(file, "user", "has an empty name"));
    }
    if name.len() > NAME_LIMIT {
        return Err(ConfigError::invalid(
            file,
            &setting,
            format!("is longer than {NAME_LIMIT} characters"),
        ));
    }
    if let Some(wrong) = name
        .chars()
        .find(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.')))
    {
        return Err(ConfigError::invalid(
            file,
            &setting,
            format!(
                "has {wrong:?} in it. A name is lower case letters, digits, and \
                 - _ . so that one person cannot become two accounts"
            ),
        ));
    }
    Ok(())
}

impl From<&Users> for raw::Users {
    /// Back to the shape of the file, for reading over the API.
    fn from(users: &Users) -> Self {
        if users.is_empty() {
            // Not an empty table. A first boot's file names nobody, and the test
            // in `defaults.rs` compares this with that file.
            return Self { user: None };
        }
        Self {
            user: Some(
                users
                    .users
                    .iter()
                    .map(|(name, user)| {
                        (
                            name.clone(),
                            raw::User {
                                role: Some(user.role.label().to_string()),
                                display: user.display.clone(),
                            },
                        )
                    })
                    .collect(),
            ),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Users, ConfigError> {
        let raw: raw::Users = toml::from_str(text).expect("valid TOML");
        Users::validate(raw, Path::new(FILE))
    }

    /// An empty file is a valid file with nobody in it, which is what a first boot
    /// has.
    #[test]
    fn nobody_is_a_valid_file() {
        let users = parse("").unwrap();

        assert!(users.is_empty());
        assert!(!users.has_administrator());
    }

    /// A name, a role, and a display name that is optional.
    #[test]
    fn a_user_is_a_name_and_a_role() {
        let users = parse(
            "[user.alice]\nrole = \"admin\"\ndisplay = \"Alice\"\n\
             [user.bot]\nrole = \"operator\"\n",
        )
        .unwrap();

        assert_eq!(users.len(), 2);
        assert_eq!(users.get("alice").unwrap().role(), Role::Admin);
        assert_eq!(users.get("alice").unwrap().display(), Some("Alice"));
        assert_eq!(users.get("bot").unwrap().role(), Role::Operator);
        assert_eq!(users.get("bot").unwrap().display(), None);
        assert!(users.has_administrator());
        assert_eq!(users.names().collect::<Vec<_>>(), vec!["alice", "bot"]);
    }

    /// Only an administrator can change who exists, which is the question the
    /// setup token flow asks.
    #[test]
    fn only_an_administrator_counts_as_one() {
        let file = parse("[user.a]\nrole = \"admin\"\n[user.b]\nrole = \"operator\"\n").unwrap();
        assert!(file.has_administrator());
        assert_eq!(file.get("b").unwrap().role(), Role::Operator);

        assert!(Role::Admin.may_write() && Role::Admin.may_manage_users());
        assert!(Role::Operator.may_write() && !Role::Operator.may_manage_users());
        assert!(!Role::Viewer.may_write() && !Role::Viewer.may_manage_users());
    }

    /// A file that names somebody names an administrator. Without one, nothing can
    /// add a user or change a role, and only a hand edit brings that back.
    #[test]
    fn a_file_with_nobody_who_can_administer_is_refused() {
        for text in [
            "[user.a]\nrole = \"operator\"\n",
            "[user.a]\nrole = \"viewer\"\n",
            "[user.a]\nrole = \"viewer\"\n[user.b]\nrole = \"operator\"\n",
        ] {
            let error = parse(text).expect_err("no administrator");
            assert_eq!(error.setting.as_deref(), Some("user"));
            assert!(
                error.problem.contains("who can change who exists"),
                "{error}"
            );
        }

        // Nobody at all is a different thing: that is a first boot, before the
        // setup token has been redeemed.
        assert!(parse("").unwrap().is_empty());
    }

    /// A file that is not there gives nobody, and says that it was not there. What
    /// follows a change uses that to tell a first boot from somebody removing
    /// everybody.
    #[test]
    fn a_missing_file_is_not_a_file_naming_nobody() {
        let dir = tempfile::tempdir().unwrap();
        let missing = Users::read(&dir.path().join(FILE)).unwrap();
        assert!(missing.is_empty());
        assert!(!missing.declared(), "a missing file looked like a decision");

        std::fs::write(dir.path().join(FILE), "# nobody yet\n").unwrap();
        let empty = Users::read(&dir.path().join(FILE)).unwrap();
        assert!(empty.is_empty());
        assert!(empty.declared(), "a file naming nobody is a decision");
    }

    /// A missing role is refused, and so is one this build does not know. Both
    /// name the setting, because a file with a typo in it has to say where.
    #[test]
    fn a_role_this_build_does_not_know_is_refused() {
        let error = parse("[user.alice]\ndisplay = \"Alice\"\n").expect_err("no role");
        assert_eq!(error.setting.as_deref(), Some("user.alice.role"));
        assert!(error.problem.contains("admin, operator, viewer"), "{error}");

        let error = parse("[user.alice]\nrole = \"superuser\"\n").expect_err("no such role");
        assert_eq!(error.setting.as_deref(), Some("user.alice.role"));
        assert!(error.problem.contains("superuser"), "{error}");
    }

    /// A name this server will not carry is refused, with the reason.
    #[test]
    fn a_name_that_would_confuse_two_people_is_refused() {
        for name in ["Alice", "al ice", "al:ice", "alice@example.com"] {
            let text = format!("[user.\"{name}\"]\nrole = \"admin\"\n");
            let error = parse(&text).expect_err("that name is refused");
            assert!(error.problem.contains("lower case"), "{name}: {error}");
        }

        let long = "a".repeat(NAME_LIMIT + 1);
        let error = parse(&format!("[user.{long}]\nrole = \"admin\"\n")).expect_err("too long");
        assert!(error.problem.contains("longer than"), "{error}");
    }

    /// The file reads back into the shape it was written in, which is what the API
    /// answers with.
    #[test]
    fn it_reads_back_into_the_shape_of_the_file() {
        let text = "[user.alice]\nrole = \"admin\"\ndisplay = \"Alice\"\n";
        let users = parse(text).unwrap();
        let back = raw::Users::from(&users);

        let written = toml::to_string(&back).unwrap();
        let again = Users::validate(toml::from_str(&written).unwrap(), Path::new(FILE)).unwrap();
        assert_eq!(again, users);
    }
}
