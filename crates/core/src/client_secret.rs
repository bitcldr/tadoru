//! The file of the secret of this server as a client of the sign-in provider: the value, and the
//! provider that it was set for.
//!
//! The server sends the value to that provider alone. A value with no provider is stored and is sent
//! nowhere. The file of such a value holds the value alone, as the file of each other secret does.
//! The file of a bound value has three lines: the value, the issuer and the client id. Neither of
//! the three can hold a line break, so the two forms cannot be taken for each other.

use zeroize::Zeroizing;

use crate::login_provider::{CLIENT_ID_MAX, HttpsUrl, is_client_id};
use crate::node_secret::NodeSecret;
use crate::secret::Secret;

/// The most bytes of the file of the client secret.
pub const CLIENT_SECRET_FILE_MAX: usize =
    NodeSecret::LARGEST + 1 + HttpsUrl::TEXT_MAX + 1 + CLIENT_ID_MAX;

/// The provider that a client secret was set for: the issuer and the client id of the settings at
/// the time of the write, as they were written there. Neither is a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretBinding {
    issuer: String,
    client_id: String,
}

impl SecretBinding {
    /// The binding to `issuer` and `client_id`, or `None` where one of the two is not set or cannot
    /// be that of a provider.
    pub fn new(issuer: &str, client_id: &str) -> Option<Self> {
        let issuer_fits = !issuer.is_empty()
            && issuer.len() <= HttpsUrl::TEXT_MAX
            && issuer.bytes().all(|byte| byte.is_ascii_graphic());
        (issuer_fits && is_client_id(client_id)).then(|| Self {
            issuer: issuer.to_owned(),
            client_id: client_id.to_owned(),
        })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Whether the value may go to the provider of `issuer` and `client_id`: both are byte for byte
    /// those that it was set for.
    pub fn fits(&self, issuer: &str, client_id: &str) -> bool {
        self.issuer == issuer && self.client_id == client_id
    }
}

/// The bytes of the file of `value`, bound to `binding`. One buffer of its final length, which is
/// wiped at its drop.
pub fn client_secret_file(value: &Secret, binding: Option<&SecretBinding>) -> Zeroizing<Vec<u8>> {
    let provider = binding.map_or(0, |binding| {
        binding.issuer.len() + binding.client_id.len() + 2
    });
    let mut bytes = Zeroizing::new(Vec::with_capacity(value.len() + provider));
    bytes.extend_from_slice(value.expose().as_bytes());
    if let Some(binding) = binding {
        for line in [&binding.issuer, &binding.client_id] {
            bytes.push(b'\n');
            bytes.extend_from_slice(line.as_bytes());
        }
    }
    bytes
}

/// The bytes of the value in the file `bytes`, and the provider that it was set for. `None` where
/// the file has neither form. The value is not checked here.
pub fn split_client_secret_file(bytes: &[u8]) -> Option<(&[u8], Option<SecretBinding>)> {
    let mut lines = bytes.split(|byte| *byte == b'\n');
    let value = lines.next()?;
    let Some(issuer) = lines.next() else {
        return Some((value, None));
    };
    let (client_id, more) = (lines.next()?, lines.next());
    if more.is_some() {
        return None;
    }
    let text = |line| std::str::from_utf8(line).ok();
    let binding = SecretBinding::new(text(issuer)?, text(client_id)?)?;
    Some((value, Some(binding)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn bound() -> SecretBinding {
        SecretBinding::new("https://id.example", "tadoru").unwrap()
    }

    /// The two forms of the file, written here by hand, and each back again.
    /// Break: write the client id before the issuer.
    #[test]
    fn a_file_holds_the_value_and_the_provider_that_it_was_set_for() {
        let value = Secret::new("s3cret value");
        let alone = client_secret_file(&value, None);
        assert_eq!(alone.as_slice(), b"s3cret value");
        assert_eq!(
            split_client_secret_file(&alone),
            Some((&b"s3cret value"[..], None))
        );
        let with = client_secret_file(&value, Some(&bound()));
        assert_eq!(with.as_slice(), b"s3cret value\nhttps://id.example\ntadoru");
        assert_eq!(
            split_client_secret_file(&with),
            Some((&b"s3cret value"[..], Some(bound())))
        );
    }

    /// A file of any other count of lines, or with a line that no provider has, is neither form.
    /// Break: take the first line as the value whatever follows it.
    #[test]
    fn a_file_of_another_form_is_refused() {
        for bytes in [
            &b"v\n"[..],
            b"v\nhttps://id.example",
            b"v\nhttps://id.example\n",
            b"v\n\ntadoru",
            b"v\nhttps://id.example\ntadoru\n",
            b"v\nhttps://id.example\ntadoru\nmore",
            b"v\nhttps://id example\ntadoru",
            b"v\nhttps://id.example\n\xff",
            b"v\r\nhttps://id.example\r\ntadoru",
        ] {
            assert_eq!(split_client_secret_file(bytes), None, "{bytes:?}");
        }
    }

    /// The largest file fits the bound, and each part is compared byte for byte.
    /// Break: compare the issuer with no end slash, or in another case.
    #[test]
    fn the_provider_is_compared_byte_for_byte() {
        let issuer = format!("https://{}", "a".repeat(HttpsUrl::TEXT_MAX - 8));
        let client_id = "c".repeat(CLIENT_ID_MAX);
        let largest = SecretBinding::new(&issuer, &client_id).unwrap();
        let value = Secret::new("v".repeat(NodeSecret::LARGEST));
        let file = client_secret_file(&value, Some(&largest));
        assert_eq!(file.len(), CLIENT_SECRET_FILE_MAX);

        assert!(bound().fits("https://id.example", "tadoru"));
        for (issuer, client_id) in [
            ("https://id.example/", "tadoru"),
            ("https://ID.example", "tadoru"),
            ("https://id.example", "Tadoru"),
            ("https://id.example", "tadoru "),
            ("", "tadoru"),
        ] {
            assert!(!bound().fits(issuer, client_id), "{issuer:?} {client_id:?}");
        }
        assert_eq!(SecretBinding::new("", "tadoru"), None);
        assert_eq!(SecretBinding::new("https://id.example", ""), None);
    }
}
