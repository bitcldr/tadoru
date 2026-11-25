//! The password that a reader of this crate takes, borrowed from the secret that holds it.

/// A password, borrowed from the secret that holds it, such as the text that
/// `tadoru_core::Secret::expose` gives. The text stays with its owner, which wipes it: this type
/// copies nothing, has no `Display` and no `Clone`, and its `Debug` writes a fixed text, so a log
/// line or a panic message that shows it shows no password.
pub struct Password<'a>(&'a str);

impl<'a> Password<'a> {
    /// The password that `text` holds.
    #[must_use]
    pub fn new(text: &'a str) -> Self {
        Self(text)
    }

    /// The text of the password, for the readers of this crate alone.
    pub(crate) fn text(&self) -> &'a str {
        self.0
    }
}

impl std::fmt::Debug for Password<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Password(redacted)")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The `Debug` of a password, alone or inside another value, writes a fixed text and nothing of
    /// the password. Break: `#[derive(Debug)]` on the type.
    #[test]
    fn the_debug_of_a_password_shows_no_password() {
        let password = Password::new("hunter2-correct-horse");
        let alone = format!("{password:?}");
        let inside = format!("{:?}", Some(&password));
        let pretty = format!("{password:#?}");
        for shown in [&alone, &inside, &pretty] {
            assert!(!shown.contains("hunter2"), "{shown}");
            assert!(!shown.contains("horse"), "{shown}");
        }
        assert_eq!(alone, "Password(redacted)");
        assert_eq!(password.text(), "hunter2-correct-horse");
    }
}
