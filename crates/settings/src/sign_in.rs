//! `sign-in.toml`: how people sign in, beside the accounts of this server.
//!
//! An admin who confirmed it a short time ago alone changes the file, because it says who comes in.
//! No refusal here repeats a text of the file: somebody can paste a secret into any of its keys.

use std::fmt;
use std::path::{Component, Path};
use std::sync::Arc;

use tadoru_core::login_provider::{
    CLIENT_ID_MAX, ClientAuth, HttpsUrl, Issuer, OPENID, SCOPE_MAX, SCOPES_MAX, UrlProblem,
    are_scopes, is_client_id,
};

use crate::error::ConfigError;
use crate::raw;
use crate::rules::{Limit, Rule, between};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod hooks;

/// The name of this file inside the config root.
pub const FILE: &str = "sign-in.toml";
/// The table of the settings of the provider.
pub(crate) const TABLE: &str = "oidc";

/// The days that `outside_login_days` allows.
pub const OUTSIDE_LOGIN_DAYS: (u32, u32) = (1, 365);
/// The most characters of the name of the provider.
pub const PROVIDER_NAME_MAX: usize = 64;
/// The bytes of the name of the claim with the groups.
pub const GROUPS_CLAIM: (usize, usize) = (1, 256);

/// The scopes that the standard has, and those that providers add for groups. The history of a change
/// and a bug report show these alone.
pub const KNOWN_SCOPES: &[&str] = &[
    "openid",
    "profile",
    "email",
    "address",
    "phone",
    "offline_access",
    "groups",
];

const CLIENT_AUTH: &[&str] = &["basic", "post"];
const SIGN_UP: &[&str] = &["mapped", "off", "all"];

/// The rule of each key at the top of the file.
pub const RULES: &[Rule] = &[Rule::of(
    "outside_login_days",
    &[between(OUTSIDE_LOGIN_DAYS)],
)];

/// The rule of each key of `[oidc]`, by its dotted name.
pub const OIDC_RULES: &[Rule] = &[
    Rule::of("oidc.enabled", &[]),
    Rule::of(
        "oidc.name",
        &[Limit::Length {
            least: 0,
            most: PROVIDER_NAME_MAX,
        }],
    ),
    Rule::of("oidc.issuer", &[Limit::Bytes(HttpsUrl::TEXT_MAX)]),
    Rule::of("oidc.metadata_url", &[Limit::Bytes(HttpsUrl::TEXT_MAX)]),
    Rule::of("oidc.client_id", &[Limit::Bytes(CLIENT_ID_MAX)]),
    Rule::of("oidc.client_auth", &[Limit::Choices(CLIENT_AUTH)]),
    Rule::of(
        "oidc.scopes",
        &[Limit::LeastItems(1), Limit::MostItems(SCOPES_MAX)],
    ),
    Rule::of(
        "oidc.groups_claim",
        &[
            Limit::Length {
                least: GROUPS_CLAIM.0,
                most: GROUPS_CLAIM.1,
            },
            Limit::Bytes(GROUPS_CLAIM.1),
        ],
    ),
    Rule::of("oidc.sign_up", &[Limit::Choices(SIGN_UP)]),
];

/// `sign-in.toml`, checked. Its `Debug` shows no value.
#[derive(Clone, PartialEq, Eq)]
pub struct SignIn {
    outside_login_days: u32,
    second_factor: SecondFactor,
    oidc: Oidc,
}

/// `[oidc]`, checked: the one provider of OpenID Connect. Its `Debug` shows no value.
#[derive(Clone, PartialEq, Eq)]
pub struct Oidc {
    enabled: bool,
    name: String,
    issuer: Option<Issuer>,
    metadata_url: Option<HttpsUrl>,
    client_id: String,
    client_auth: ClientAuth,
    scopes: Vec<String>,
    groups_claim: String,
    sign_up: SignUp,
}

/// Whom this server asks for a second factor after the password. It never asks an API token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondFactor {
    /// Nobody: each person decides.
    Off,
    /// Each account that has the role `admin`, of its own or from a group.
    Admins,
    /// Each account.
    All,
}

/// Who gets an account at the first login at the provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignUp {
    /// A person in a group that a group of this server is mapped to.
    Mapped,
    /// Nobody: an admin links each account.
    Off,
    /// Each person that the provider lets in.
    All,
}

impl Default for SignIn {
    fn default() -> Self {
        Self {
            outside_login_days: 30,
            second_factor: SecondFactor::Off,
            oidc: Oidc {
                enabled: false,
                name: String::new(),
                issuer: None,
                metadata_url: None,
                client_id: String::new(),
                client_auth: ClientAuth::Basic,
                scopes: vec![OPENID.to_owned(), "profile".to_owned()],
                groups_claim: "groups".to_owned(),
                sign_up: SignUp::Mapped,
            },
        }
    }
}

impl fmt::Debug for SignIn {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("SignIn").finish_non_exhaustive()
    }
}

impl fmt::Debug for Oidc {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Oidc").finish_non_exhaustive()
    }
}

/// The file of one revision: what it says, and which bytes said it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignInFile {
    settings: Arc<SignIn>,
    digest: Option<[u8; 32]>,
    other_spelling: bool,
}

impl SignInFile {
    /// Read and check the file with `text`. `path` is what a refusal names.
    pub fn from_text(text: &str, path: &Path) -> Result<Self, ConfigError> {
        Ok(Self {
            settings: Arc::new(from_text(text, path)?),
            digest: Some(crate::file_set::digest_of(text.as_bytes())),
            other_spelling: false,
        })
    }

    /// The same, of a revision that holds a file under another spelling of the name or in a directory of
    /// that name, where `there` says so.
    #[must_use]
    pub fn beside_another_spelling(self, there: bool) -> Self {
        Self {
            other_spelling: there,
            ..self
        }
    }

    /// Whether the revision holds a file under another spelling of the name or in a directory of that name.
    pub fn has_other_spelling(&self) -> bool {
        self.other_spelling
    }

    /// What the file says, or the defaults where the revision holds none.
    pub fn settings(&self) -> &SignIn {
        &self.settings
    }

    /// The digest of the bytes, or `None` where the revision holds no such file.
    pub fn digest(&self) -> Option<&[u8; 32]> {
        self.digest.as_ref()
    }
}

/// Whether `path`, from the config root, is the name of this file, in any spelling that a volume can
/// take for it, or lies in a directory of that name.
///
/// A volume that folds case reads `Sign-In.toml` and `\u{17f}ign-in.toml`, with a long s, as this file.
pub fn is_its_name(path: &Path) -> bool {
    let first = path
        .components()
        .find(|part| !matches!(part, Component::CurDir));
    let Some(Component::Normal(name)) = first else {
        return false;
    };
    // The upper case of the long s is an S, and that of the dotless i an I.
    name.to_str().is_some_and(|name| {
        name.chars()
            .flat_map(char::to_uppercase)
            .eq(FILE.chars().flat_map(char::to_uppercase))
    })
}

/// The setting of this file that `setting` names, in its own spelling, or `None`.
pub(crate) fn known_setting(setting: &str) -> Option<&'static str> {
    let keys = toml_edit::Key::parse(setting).ok()?;
    let named = |known: &&str| keys.iter().map(toml_edit::Key::get).eq(known.split('.'));
    RULES
        .iter()
        .chain(OIDC_RULES)
        .map(|rule| rule.setting)
        .chain([TABLE])
        .find(named)
}

/// The one setting that `setting` names, in its own spelling, or `None` for another text and for the table
/// `oidc`, which holds more than one.
pub fn one_setting(setting: &str) -> Option<&'static str> {
    known_setting(setting).filter(|known| *known != TABLE)
}

/// `setting` as a summary of a change shows it: a setting of this file by its name, and another text by no
/// part of it.
pub fn shown_setting(setting: &str) -> &'static str {
    known_setting(setting).unwrap_or("a setting that is not known")
}

/// Read, parse and check the file at `path`. A file that is not there is every default.
pub fn read(path: &Path) -> Result<SignInFile, ConfigError> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SignInFile::default());
        }
        _ => {}
    }
    let bytes = crate::read::read_regular(path, crate::MAX_FILE_BYTES)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        ConfigError::invalid(
            path,
            "content",
            "is not text, so it cannot be a configuration file",
        )
    })?;
    SignInFile::from_text(text, path)
}

/// Read and check the text of the file. `path` is what a refusal names.
pub fn from_text(text: &str, path: &Path) -> Result<SignIn, ConfigError> {
    let raw: raw::SignIn = toml::from_str(text).map_err(|error| {
        let refused = ConfigError::unparsable(path, &error, text);
        ConfigError {
            problem: without_key(&refused.problem),
            ..refused
        }
    })?;
    SignIn::validate(raw, path)
}

/// `problem` of a file that does not read, with an unknown key named by its line alone. Somebody can paste
/// a secret where a key belongs, and a refusal goes to a log and to the history.
fn without_key(problem: &str) -> String {
    let Some(rest) = problem.strip_prefix("unknown field `") else {
        return problem.to_owned();
    };
    // The names after the last such words are of the program.
    match rest.rsplit_once("`, expected ") {
        Some((_, known)) => format!("unknown setting, expected {known}"),
        None => "unknown setting".to_owned(),
    }
}

impl SignIn {
    /// Check what the file says. A value is held to its rule also while the provider is off, so
    /// turning it on refuses nothing but a value that is not there.
    pub fn validate(raw: raw::SignIn, file: &Path) -> Result<Self, ConfigError> {
        let defaults = Self::default();
        let outside_login_days = match raw.outside_login_days {
            None => defaults.outside_login_days,
            Some(days) if (OUTSIDE_LOGIN_DAYS.0..=OUTSIDE_LOGIN_DAYS.1).contains(&days) => days,
            Some(_) => {
                return Err(ConfigError::invalid(
                    file,
                    "outside_login_days",
                    format!(
                        "is outside {} to {} days",
                        OUTSIDE_LOGIN_DAYS.0, OUTSIDE_LOGIN_DAYS.1
                    ),
                ));
            }
        };
        let oidc = match raw.oidc {
            None => defaults.oidc,
            Some(raw) => Oidc::validate(raw, file, defaults.oidc)?,
        };
        Ok(Self {
            outside_login_days,
            // The file has no key for it yet.
            second_factor: SecondFactor::Off,
            oidc,
        })
    }

    /// The days after which an account from outside of this server has to sign in there again.
    pub fn outside_login_days(&self) -> u32 {
        self.outside_login_days
    }

    /// Whom this server asks for a second factor.
    pub fn second_factor(&self) -> SecondFactor {
        self.second_factor
    }

    /// The provider of OpenID Connect.
    pub fn oidc(&self) -> &Oidc {
        &self.oidc
    }
}

impl Oidc {
    fn validate(raw: raw::Oidc, file: &Path, defaults: Self) -> Result<Self, ConfigError> {
        let refuse =
            |key: &str, why: String| ConfigError::invalid(file, &format!("oidc.{key}"), why);
        let name = raw.name.unwrap_or_default();
        if name.chars().count() > PROVIDER_NAME_MAX
            || name.chars().any(char::is_control)
            || name.trim() != name
        {
            return Err(refuse(
                "name",
                format!(
                    "is not a name of a provider. Write at most {PROVIDER_NAME_MAX} characters, with \
                     no control character and no space at an end, such as \"Company login\""
                ),
            ));
        }
        let address = |key: &str, problem: UrlProblem| {
            refuse(
                key,
                format!("is not an address that this server takes: {problem}"),
            )
        };
        let issuer = set(raw.issuer)
            .map(|text| Issuer::parse(&text))
            .transpose()
            .map_err(|problem| address("issuer", problem))?;
        let metadata_url = set(raw.metadata_url)
            .map(|text| HttpsUrl::parse(&text))
            .transpose()
            .map_err(|problem| address("metadata_url", problem))?;
        let client_id = raw.client_id.unwrap_or_default();
        if !client_id.is_empty() && !is_client_id(&client_id) {
            return Err(refuse(
                "client_id",
                format!(
                    "is not the id of a client. Write at most {CLIENT_ID_MAX} characters of printable \
                     ASCII"
                ),
            ));
        }
        let client_auth = match raw.client_auth.as_deref() {
            None => defaults.client_auth,
            Some("basic") => ClientAuth::Basic,
            Some("post") => ClientAuth::Post,
            Some(_) => return Err(refuse("client_auth", one_of(CLIENT_AUTH))),
        };
        let scopes = raw.scopes.unwrap_or(defaults.scopes);
        if !are_scopes(&scopes) {
            return Err(refuse(
                "scopes",
                format!(
                    "is not a list of scopes. Write 1 to {SCOPES_MAX} scopes with \"{OPENID}\" among \
                     them, each of 1 to {SCOPE_MAX} characters of ASCII with no space, no \\\" and no \
                     \\\\"
                ),
            ));
        }
        if let Some(at) = (1..scopes.len()).find(|at| scopes[..*at].contains(&scopes[*at])) {
            return Err(refuse(
                &format!("scopes[{at}]"),
                "is there twice. Write each scope once".to_owned(),
            ));
        }
        let groups_claim = raw.groups_claim.unwrap_or(defaults.groups_claim);
        if !(GROUPS_CLAIM.0..=GROUPS_CLAIM.1).contains(&groups_claim.len())
            || groups_claim.chars().any(char::is_control)
        {
            return Err(refuse(
                "groups_claim",
                format!(
                    "is not the name of a claim. Write {} to {} bytes with no control character",
                    GROUPS_CLAIM.0, GROUPS_CLAIM.1
                ),
            ));
        }
        let sign_up = match raw.sign_up.as_deref() {
            None => defaults.sign_up,
            Some("mapped") => SignUp::Mapped,
            Some("off") => SignUp::Off,
            Some("all") => SignUp::All,
            Some(_) => return Err(refuse("sign_up", one_of(SIGN_UP))),
        };
        let enabled = raw.enabled.unwrap_or(defaults.enabled);
        if enabled {
            for (key, there) in [
                ("name", !name.is_empty()),
                ("issuer", issuer.is_some()),
                ("client_id", !client_id.is_empty()),
            ] {
                if !there {
                    return Err(refuse(
                        key,
                        "is empty, and enabled = true needs it".to_owned(),
                    ));
                }
            }
        }
        Ok(Self {
            enabled,
            name,
            issuer,
            metadata_url,
            client_id,
            client_auth,
            scopes,
            groups_claim,
            sign_up,
        })
    }

    /// Whether people can sign in at the provider. The name, the issuer and the id of the client are
    /// there then.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// The name of the provider on the login page, or an empty text.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The issuer, where the file names one.
    pub fn issuer(&self) -> Option<&Issuer> {
        self.issuer.as_ref()
    }

    /// Where the metadata are, where the file names a place of its own for them.
    pub fn metadata_url(&self) -> Option<&HttpsUrl> {
        self.metadata_url.as_ref()
    }

    /// The id of this server at the provider, or an empty text.
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// How this server proves itself at the provider.
    pub fn client_auth(&self) -> ClientAuth {
        self.client_auth
    }

    /// What a login asks for.
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    /// The claim that holds the groups of a person.
    pub fn groups_claim(&self) -> &str {
        &self.groups_claim
    }

    /// Who gets an account at the first login.
    pub fn sign_up(&self) -> SignUp {
        self.sign_up
    }
}

/// The text of a key that means something, where an empty one is the same as none.
fn set(text: Option<String>) -> Option<String> {
    text.filter(|text| !text.is_empty())
}

fn one_of(words: &[&str]) -> String {
    let words: Vec<String> = words.iter().map(|word| format!("\"{word}\"")).collect();
    format!("is not one of {}", words.join(", "))
}

impl From<&SignIn> for raw::SignIn {
    fn from(sign_in: &SignIn) -> Self {
        let oidc = &sign_in.oidc;
        let text = |text: Option<&str>| Some(text.unwrap_or_default().to_owned());
        Self {
            outside_login_days: Some(sign_in.outside_login_days),
            oidc: Some(raw::Oidc {
                enabled: Some(oidc.enabled),
                name: Some(oidc.name.clone()),
                issuer: text(oidc.issuer.as_ref().map(Issuer::as_str)),
                metadata_url: text(oidc.metadata_url.as_ref().map(HttpsUrl::as_str)),
                client_id: Some(oidc.client_id.clone()),
                client_auth: Some(
                    match oidc.client_auth {
                        ClientAuth::Basic => "basic",
                        ClientAuth::Post => "post",
                    }
                    .to_owned(),
                ),
                scopes: Some(oidc.scopes.clone()),
                groups_claim: Some(oidc.groups_claim.clone()),
                sign_up: Some(
                    match oidc.sign_up {
                        SignUp::Mapped => "mapped",
                        SignUp::Off => "off",
                        SignUp::All => "all",
                    }
                    .to_owned(),
                ),
            }),
        }
    }
}
