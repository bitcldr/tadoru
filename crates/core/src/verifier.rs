//! What proves a secret, without keeping the secret.
//!
//! Two algorithms on purpose, and the difference is the entropy of what they
//! protect. A password is short and guessable, so it is hashed with argon2id,
//! which is slow by design. A token is 32 random bytes, so guessing it is not a
//! threat and a slow hash would only make every API request cost 100 milliseconds.
//! It is hashed with SHA-256 and compared in constant time.
//!
//! Nothing here reads or writes a file. `state` keeps the strings this produces,
//! and this decides what they are.

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{Error as HashError, PasswordHasher as _, PasswordVerifier as _};
use argon2::{Algorithm, Argon2, Params, Version};
use subtle::ConstantTimeEq as _;

use crate::secret::Secret;

/// Why a password could not be hashed or a stored verifier could not be read.
#[derive(Debug, thiserror::Error)]
pub enum VerifierError {
    #[error("the password could not be hashed: {0}")]
    Hashing(String),
    /// A stored verifier this build cannot read. A password is not wrong because
    /// of it, so it must not be reported as though it were.
    #[error("the stored verifier is not one this build understands: {0}")]
    Unreadable(String),
}

/// How hard the password hash is to compute.
///
/// The OWASP numbers that `argon2` ships as its own default: 19 MiB of memory, two passes, one
/// lane. That is about 100 milliseconds on the hardware this server runs on, which is the target of
/// the auth tokens.
///
/// The parameters are written **into** the hash, in the PHC string format. So
/// raising them later applies to new passwords and every old one keeps working,
/// with no migration and no forced reset.
///
/// [`verifier_is_weaker`] compares with these same settings, so a change here changes both.
fn argon2() -> Argon2<'static> {
    Argon2::new(ALGORITHM, VERSION, Params::DEFAULT)
}

/// The algorithm of a new hash.
const ALGORITHM: Algorithm = Algorithm::Argon2id;

/// The version of the algorithm of a new hash.
const VERSION: Version = Version::V0x13;

/// A password, as the string that is stored for it.
///
/// The result is a PHC string: the algorithm, its parameters, the salt and the
/// hash, in one line. The salt is new every time, so two people with one password
/// have two verifiers.
pub fn hash_password(password: &Secret) -> Result<String, VerifierError> {
    // The salt comes from the operating system through `password_hash`, which is
    // the one place it can be got right: a salt this code chose would be one more
    // generator to keep honest.
    argon2()
        .hash_password(password.expose().as_bytes())
        .map(|hash: PasswordHash| hash.to_string())
        .map_err(|error| VerifierError::Hashing(error.to_string()))
}

/// Whether this password is the one that verifier was made from.
///
/// The comparison is inside `argon2`, which does it in constant time. A verifier
/// this build cannot parse is an error rather than `false`: the password may well
/// be right, and reporting "wrong password" for a broken row sends somebody
/// looking in the wrong place.
pub fn verify_password(password: &Secret, verifier: &str) -> Result<bool, VerifierError> {
    let parsed = PasswordHash::new(verifier)
        .map_err(|error| VerifierError::Unreadable(error.to_string()))?;
    match argon2().verify_password(password.expose().as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(HashError::PasswordInvalid) => Ok(false),
        Err(error) => Err(VerifierError::Unreadable(error.to_string())),
    }
}

/// Whether a stored verifier is one a password can be checked against.
///
/// The shape only, with no password to check: it parses the stored string and says
/// whether `verify_password` could use it. What needs this is the question "can anybody
/// who can administer log in", which decides whether a setup token is written and whether
/// the last administrator can step down. A
/// row holding a verifier nobody can present answers "yes" to that question by existing,
/// and the answer is wrong: nobody can log in with it. Found by review.
pub fn verifier_is_usable(verifier: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(verifier) else {
        return false;
    };
    // And the algorithm is one this build can check a password against. The syntax
    // alone said yes to a verifier some other program wrote, such as `$scrypt$...`,
    // which parses here and then fails every login. That is the lockout this
    // function exists to prevent, arriving through the function itself. Found by
    // review.
    // And it holds all that a check reads: a salt and a digest, which one that was cut off parses without,
    // and a version and costs that this build knows.
    parsed.salt.is_some()
        && parsed.hash.is_some()
        && argon2::Algorithm::try_from(parsed.algorithm.as_str()).is_ok()
        && parsed
            .version
            .is_none_or(|version| argon2::Version::try_from(version).is_ok())
        && argon2::Params::try_from(&parsed).is_ok()
}

/// Whether a stored verifier is weaker than one that this build makes, so that a good login replaces it.
///
/// The first of these that differs decides: the algorithm, where every other one is weaker than argon2id,
/// the version, the work, which is the memory times the passes, and then the memory. The number of
/// lanes does not count, because lanes split the work and do not add to it. So of two settings at most
/// one is weaker, and two builds never replace the verifiers of each other in turn.
///
/// A verifier that this build cannot check a password against is not weaker: nobody can prove the password
/// that it was made from.
pub fn verifier_is_weaker(verifier: &str) -> bool {
    is_weaker_than(verifier, argon2().params())
}

/// [`verifier_is_weaker`] against the costs `today`.
fn is_weaker_than(verifier: &str, today: &Params) -> bool {
    if !verifier_is_usable(verifier) {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(verifier) else {
        return false;
    };
    let (Ok(algorithm), Ok(costs)) = (
        Algorithm::try_from(parsed.algorithm.as_str()),
        Params::try_from(&parsed),
    ) else {
        return false;
    };
    // A text with no version is read as the newest one, as the check of a password reads it.
    let is_older = |version| version < u32::from(VERSION);
    if algorithm != ALGORITHM || parsed.version.is_some_and(is_older) {
        return true;
    }
    let strength = |costs: &Params| {
        let memory = u64::from(costs.m_cost());
        (memory * u64::from(costs.t_cost()), memory)
    };
    strength(&costs) < strength(today)
}

/// A token, as the string that is stored for it.
///
/// SHA-256 in hexadecimal. No salt, and that is not an oversight: a salt defends
/// a low-entropy secret against a precomputed table, and there is no table of 32
/// random bytes. A salt here would only stop this from being a lookup.
pub fn hash_token(secret: &Secret) -> String {
    use sha2::Digest as _;

    let digest: [u8; 32] = sha2::Sha256::digest(secret.expose().as_bytes()).into();
    digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
}

/// Whether this token is the one that hash was made from.
///
/// Constant time over the two hashes. A timing difference on this comparison is a
/// way to learn a token one byte at a time, because a caller controls what is
/// presented and can measure the answer.
pub fn token_matches(presented: &Secret, stored: &str) -> bool {
    let computed = hash_token(presented);
    computed.len() == stored.len() && computed.as_bytes().ct_eq(stored.as_bytes()).into()
}

/// A token as it is presented: which row, and what proves it.
///
/// `<id>.<secret>`. The identifier is what finds the row, and without it every
/// token in the table would have to be hashed against every request. It is not a
/// secret and it is what the audit log records.
#[derive(Debug, Clone)]
pub struct Presented {
    pub id: String,
    pub secret: Secret,
}

impl Presented {
    /// How many bytes of randomness the identifier carries.
    const ID_BYTES: usize = 6;

    /// The longest identifier this reads.
    ///
    /// An identifier this server issued is `ID_BYTES` in hexadecimal, so twelve
    /// characters. The bound is generous rather than exact, because a longer one is
    /// still not a token this server knows and the shape may grow.
    ///
    /// It is here because the identifier reaches a map of failed attempts before
    /// anything has authenticated the caller. That map is bounded by how many
    /// entries it holds and not by how long each key is, so an identifier of any
    /// length is memory somebody else chooses the size of. Found by review.
    pub const ID_LONGEST: usize = 64;

    /// The two halves of a presented token, or `None` when it is not one.
    ///
    /// Split at the **first** dot, so a secret containing one is still read whole.
    pub fn parse(presented: &str) -> Option<Self> {
        let (id, secret) = presented.split_once('.')?;
        if id.is_empty() || secret.is_empty() || id.len() > Self::ID_LONGEST {
            return None;
        }
        Some(Self {
            id: id.to_string(),
            secret: Secret::new(secret),
        })
    }

    /// A new token: an identifier, a secret, and the text to hand over once.
    pub fn generate() -> (Self, Secret) {
        let id = Secret::generate(Self::ID_BYTES);
        let secret = Secret::generate(32);
        let whole = Secret::new(format!("{}.{}", id.expose(), secret.expose()));
        (
            Self {
                id: id.expose().to_string(),
                secret,
            },
            whole,
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A password verifies against its own hash and not against another one, and
    /// the same password twice gives two different verifiers.
    #[test]
    fn a_password_verifies_against_its_own_hash() {
        let password = Secret::new("a long enough passphrase");
        let verifier = hash_password(&password).unwrap();

        assert!(verify_password(&password, &verifier).unwrap());
        assert!(!verify_password(&Secret::new("something else"), &verifier).unwrap());

        let again = hash_password(&password).unwrap();
        assert_ne!(verifier, again, "the salt is not new every time");
        assert!(verify_password(&password, &again).unwrap());
    }

    /// The hash carries its own parameters, which is what lets them be raised
    /// later without invalidating every password.
    #[test]
    fn the_verifier_carries_its_parameters() {
        let verifier = hash_password(&Secret::new("passphrase")).unwrap();

        assert!(verifier.starts_with("$argon2id$"), "{verifier}");
        assert!(verifier.contains("$m=19456,t=2,p=1$"), "{verifier}");
        // And the password itself is nowhere in it.
        assert!(!verifier.contains("passphrase"));
    }

    /// Usable means a password can really be checked against it, not that it looks
    /// like a hash. A verifier some other program wrote parses as PHC and then fails
    /// every login, which is the lockout this question exists to prevent. Found by
    /// review.
    #[test]
    fn only_a_verifier_this_build_can_check_is_usable() {
        assert!(verifier_is_usable(
            &hash_password(&Secret::new("a long enough passphrase")).unwrap()
        ));
        assert!(!verifier_is_usable("not a PHC string"));
        assert!(!verifier_is_usable(""));
        let whole = hash_password(&Secret::new("a long enough passphrase")).unwrap();
        let (cut, _digest) = whole.rsplit_once('$').unwrap();
        assert!(PasswordHash::new(cut).is_ok(), "it parses with no digest");
        assert!(!verifier_is_usable(cut));
        // Each of these parses, and a check of a password says that it cannot read it.
        for (from, to) in [("v=19", "v=20"), ("m=19456", "m=1"), ("p=1$", "p=0$")] {
            let other = whole.replace(from, to);
            assert_ne!(other, whole);
            assert!(PasswordHash::new(&other).is_ok(), "{other}");
            verify_password(&Secret::new("a long enough passphrase"), &other).unwrap_err();
            assert!(!verifier_is_usable(&other), "{other}");
        }

        // Well formed, and for an algorithm this build has no code for.
        let elsewhere = "$scrypt$ln=16,r=8,p=1$aM15713r3Xsvxbi31lqr1Q$nFNh2CVHVjNldFVKDHDlm4CmdRSCdEBsjjJxD+iCs5E";
        assert!(
            PasswordHash::new(elsewhere).is_ok(),
            "the case is a verifier that parses"
        );
        assert!(!verifier_is_usable(elsewhere));
    }

    /// Only weaker settings are weaker, and each mixed pair has one answer. What no password can be checked
    /// against never is.
    /// Breaks: each of the four steps is left out. More lanes count as weaker. A verifier that is not
    /// usable counts.
    #[test]
    fn a_weaker_verifier_is_told_from_the_others() {
        let today = hash_password(&Secret::new("a long enough passphrase")).unwrap();
        let with = |from: &str, to: &str| {
            let other = today.replace(from, to);
            assert_ne!(other, today, "{from}");
            other
        };
        let costs = "m=19456,t=2,p=1$";
        let stronger = with(costs, "m=65536,t=3,p=1$");
        let cut = with(costs, "m=9728,t=2,p=1$");
        let cut = cut.rsplit_once('$').unwrap().0.to_owned();
        for (verifier, expected) in [
            (today.clone(), false),
            (stronger.clone(), false),
            (with(costs, "m=9728,t=2,p=1$"), true),
            (with(costs, "m=19456,t=1,p=1$"), true),
            (with(costs, "m=19456,t=3,p=1$"), false),
            (with(costs, "m=65536,t=2,p=1$"), false),
            // More of one and less of the other: the work decides.
            (with(costs, "m=47104,t=1,p=1$"), false),
            (with(costs, "m=12288,t=3,p=1$"), true),
            // The same work: the memory decides.
            (with(costs, "m=9728,t=4,p=1$"), true),
            (with(costs, "m=38912,t=1,p=1$"), false),
            (with("p=1$", "p=4$"), false),
            (with(costs, "m=9728,t=2,p=4$"), true),
            (with("argon2id", "argon2i"), true),
            (with("argon2id", "argon2d"), true),
            (stronger.replace("argon2id", "argon2i"), true),
            (with("v=19", "v=16"), true),
            (stronger.replace("v=19", "v=16"), true),
            (with("$v=19", ""), false),
            // None of these can be checked.
            (String::new(), false),
            (String::from("not a PHC string"), false),
            (with("v=19", "v=20"), false),
            (with(costs, "m=1,t=1,p=1$"), false),
            (with("argon2id", "scrypt"), false),
            (cut, false),
        ] {
            assert_eq!(verifier_is_weaker(&verifier), expected, "{verifier}");
        }
    }

    /// Of two settings, at most one is weaker than the other, so two builds never take turns.
    /// Break: any weaker value decides.
    #[test]
    fn two_settings_are_never_weaker_than_each_other() {
        let today = hash_password(&Secret::new("a long enough passphrase")).unwrap();
        let all: Vec<Params> = [8_192, 9_728, 19_456, 38_912, 47_104]
            .into_iter()
            .flat_map(|memory| {
                [1, 2, 4].map(|passes| Params::new(memory, passes, 1, None).unwrap())
            })
            .collect();
        let text = |costs: &Params| {
            let costs = format!("m={},t={},p=1$", costs.m_cost(), costs.t_cost());
            today.replace("m=19456,t=2,p=1$", &costs)
        };
        for one in &all {
            for other in &all {
                let first = is_weaker_than(&text(one), other);
                let second = is_weaker_than(&text(other), one);
                let is_same = (one.m_cost(), one.t_cost()) == (other.m_cost(), other.t_cost());
                assert_eq!(first ^ second, !is_same, "{one:?} {other:?}");
                assert!(!(first && second), "{one:?} {other:?}");
            }
        }
    }

    /// A verifier this build cannot read is an error and not a wrong password.
    #[test]
    fn a_damaged_verifier_is_not_a_wrong_password() {
        let error = verify_password(&Secret::new("passphrase"), "not a PHC string")
            .expect_err("that cannot be read");
        assert!(matches!(error, VerifierError::Unreadable(_)), "{error}");
    }

    /// A token matches its own hash and nothing else, and the hash is not the
    /// token.
    #[test]
    fn a_token_matches_its_own_hash() {
        let (presented, whole) = Presented::generate();
        let stored = hash_token(&presented.secret);

        assert!(token_matches(&presented.secret, &stored));
        assert!(!token_matches(&Secret::generate(32), &stored));
        assert!(!stored.contains(presented.secret.expose()));
        assert!(whole.expose().starts_with(&format!("{}.", presented.id)));
    }

    /// A presented token is read back into the halves it was made of, and
    /// something that is not one is refused rather than guessed at.
    #[test]
    fn a_presented_token_is_two_halves() {
        let (made, whole) = Presented::generate();
        let read = Presented::parse(whole.expose()).expect("that is a token");

        assert_eq!(read.id, made.id);
        assert_eq!(read.secret, made.secret);

        for text in ["", ".", "no-dot", "a.", ".b"] {
            assert!(
                Presented::parse(text).is_none(),
                "{text:?} was read as a token"
            );
        }
    }

    /// An identifier longer than one this server issues is refused before it
    /// becomes a key in anything. The identifier reaches the map of failed attempts
    /// before the caller is known, so its length is the caller's choice of how much
    /// memory to spend. The secret's length is not bounded here, because it is
    /// hashed and dropped rather than kept.
    #[test]
    fn an_identifier_longer_than_one_we_issue_is_refused() {
        let long = "a".repeat(Presented::ID_LONGEST + 1);
        assert!(
            Presented::parse(&format!("{long}.secret")).is_none(),
            "an identifier of {} characters was read as a token",
            long.len()
        );

        // And the bound is not so tight that a token this server made fails it.
        let (made, whole) = Presented::generate();
        assert!(made.id.len() <= Presented::ID_LONGEST);
        assert!(Presented::parse(whole.expose()).is_some());

        let edge = "b".repeat(Presented::ID_LONGEST);
        assert!(Presented::parse(&format!("{edge}.secret")).is_some());
    }
}
