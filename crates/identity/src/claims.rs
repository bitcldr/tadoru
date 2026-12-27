//! The claims of a token whose signature holds, against what the caller asked the provider for.

use std::fmt;

use tadoru_core::login_provider::Issuer;
use tadoru_core::{Clock, UnixSeconds};

use crate::json::{Json, Members};
use crate::token::{TokenProblem, Verified};

/// The room for two clocks that differ, in seconds.
const CLOCK_ROOM: i128 = 60;

/// How old a token can be, in seconds, before the room for the clocks.
const AGE_MAX: i128 = 600;

/// The largest time that is read. Each whole number up to it has an `f64` of its own.
const TIME_MAX: i128 = 1 << 53;

/// The most octets of a `sub` (OpenID Connect Core section 2).
const SUBJECT_MAX: usize = 255;

/// The most groups of a person that are read.
const GROUPS_MAX: usize = 1000;

/// The most octets of the name of a group, and of a name of a person.
const NAME_MAX: usize = 1024;

/// A claim that a check can refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    Iss,
    Sub,
    Aud,
    Azp,
    Nonce,
    Exp,
    Nbf,
    Iat,
    AuthTime,
}

impl Claim {
    /// The name of the claim in the token.
    pub fn name(self) -> &'static str {
        match self {
            Self::Iss => "iss",
            Self::Sub => "sub",
            Self::Aud => "aud",
            Self::Azp => "azp",
            Self::Nonce => "nonce",
            Self::Exp => "exp",
            Self::Nbf => "nbf",
            Self::Iat => "iat",
            Self::AuthTime => "auth_time",
        }
    }
}

/// What the token has to fit. Each field is needed, so no check is left out by accident.
#[derive(Clone, Copy)]
pub struct Expected<'a> {
    pub issuer: &'a Issuer,
    /// This client, as the provider knows it.
    pub client_id: &'a str,
    /// The value that the request of this login sent. An empty one fits no token.
    pub nonce: &'a str,
    /// The claim with the groups of the person. A dot in it is a character as each other.
    pub groups_claim: &'a str,
    pub now: UnixSeconds,
    /// How far `now` is trusted. No token is judged with a clock that is wrong for certain.
    pub clock: Clock,
}

/// What the token of a confirmation has to fit.
///
/// `nonce` and `started_at` belong to one flow. The server stores them together when the flow begins,
/// and the caller takes that record out of the store once, so that a second answer finds none. A
/// value that came back through the browser is not one: the person at the browser can write any.
///
/// It is a type of its own with no `Clone`, and [`check_confirmation`](crate::check_confirmation)
/// consumes it. So the [`Expected`] of a login cannot stand in for it.
pub struct ExpectedConfirmation<'a> {
    pub issuer: &'a Issuer,
    /// This client, as the provider knows it.
    pub client_id: &'a str,
    /// The value that the request of this confirmation sent. An empty one fits no token.
    pub nonce: &'a str,
    /// When the server began the confirmation.
    pub started_at: UnixSeconds,
    /// The claim with the groups of the person, as in [`Expected`].
    pub groups_claim: &'a str,
    pub now: UnixSeconds,
    /// How far `now` is trusted, as in [`Expected`].
    pub clock: Clock,
}

impl<'a> ExpectedConfirmation<'a> {
    /// What a login has to fit too.
    pub(crate) fn of_each_token(&self) -> Expected<'a> {
        Expected {
            issuer: self.issuer,
            client_id: self.client_id,
            nonce: self.nonce,
            groups_claim: self.groups_claim,
            now: self.now,
            clock: self.clock,
        }
    }
}

/// The groups that the token gives a person.
#[derive(Clone, PartialEq, Eq)]
pub enum PersonGroups {
    /// The token has no such claim, so the provider can still give it elsewhere.
    NotSent,
    /// The claim is there, and is no list of strings and no string. It gives no group.
    Unreadable,
    Sent {
        names: Vec<String>,
        /// Some names of the claim are not in `names`: those past 1,000, and those that are empty or
        /// have more than 1,024 octets.
        cut: bool,
    },
}

/// Who logged in, as the provider says. Its `Debug` shows none of it.
///
/// The issuer and the subject together say who it is: two providers can give one subject to two
/// people.
#[derive(Clone, PartialEq, Eq)]
pub struct Person {
    issuer: Issuer,
    subject: String,
    preferred_username: Option<String>,
    name: Option<String>,
    groups: PersonGroups,
}

impl Person {
    /// Add what the ID token does not say. What it says stays, because its signature holds, and the
    /// caller compared the subject.
    pub(crate) fn fill(&mut self, claims: &Members, groups_claim: &str) {
        if self.groups == PersonGroups::NotSent {
            self.groups = PersonGroups::read(claims.get(groups_claim));
        }
        for (own, name) in [
            (&mut self.preferred_username, "preferred_username"),
            (&mut self.name, "name"),
        ] {
            if own.is_none() {
                *own = shown(claims, name);
            }
        }
    }

    /// The issuer that the token names, and whose key signed it.
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }

    /// The unchanging id of the person at this issuer. It has 1 to 255 ASCII characters (OpenID
    /// Connect Core section 2), and none of them is a control character.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The name that the person has at the provider, which can go to another person later. `None`
    /// also where it is no text of 1 to 1,024 octets.
    pub fn preferred_username(&self) -> Option<&str> {
        self.preferred_username.as_deref()
    }

    /// The name to show, under the same rule.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn groups(&self) -> &PersonGroups {
        &self.groups
    }

    fn read(claims: &Members, expected: &Expected<'_>) -> Result<Self, TokenProblem> {
        let subject = text(claims, Claim::Sub)?;
        let kept = |octet: u8| octet.is_ascii() && !octet.is_ascii_control();
        if !(1..=SUBJECT_MAX).contains(&subject.len()) || !subject.bytes().all(kept) {
            return Err(TokenProblem::WrongForm(Claim::Sub));
        }
        Ok(Self {
            issuer: expected.issuer.clone(),
            subject: subject.to_owned(),
            preferred_username: shown(claims, "preferred_username"),
            name: shown(claims, "name"),
            groups: PersonGroups::read(claims.get(expected.groups_claim)),
        })
    }
}

/// A name of a person, where the claim is a text that is kept.
fn shown(claims: &Members, name: &str) -> Option<String> {
    let text = claims.get(name)?.text()?;
    fits(text).then(|| text.to_owned())
}

/// Whether a name of a person or a group has a length that is kept.
fn fits(name: &str) -> bool {
    (1..=NAME_MAX).contains(&name.len())
}

impl PersonGroups {
    fn read(claim: Option<&Json>) -> Self {
        let Some(claim) = claim else {
            return Self::NotSent;
        };
        let sent = match claim {
            Json::Text(one) => Some(vec![one.as_str()]),
            other => other.texts(),
        };
        let Some(sent) = sent else {
            return Self::Unreadable;
        };
        let names: Vec<String> = sent
            .iter()
            .take(GROUPS_MAX)
            .filter(|name| fits(name))
            .map(|name| (*name).to_owned())
            .collect();
        let cut = names.len() != sent.len();
        Self::Sent { names, cut }
    }
}

/// The person of a login. It is no [`Confirmation`], and nothing makes one of it.
#[derive(Clone, PartialEq, Eq)]
pub struct IdToken(Person);

impl IdToken {
    pub(crate) fn person_mut(&mut self) -> &mut Person {
        &mut self.0
    }

    pub fn person(&self) -> &Person {
        &self.0
    }

    pub(crate) fn read(verified: &Verified, expected: &Expected<'_>) -> Result<Self, TokenProblem> {
        Person::read(&checked(verified, expected)?, expected).map(Self)
    }
}

/// The person of a flow that asked for a fresh login, who logged in at the provider since it began.
#[derive(Clone, PartialEq, Eq)]
pub struct Confirmation(Person);

impl Confirmation {
    pub(crate) fn person_mut(&mut self) -> &mut Person {
        &mut self.0
    }

    pub fn person(&self) -> &Person {
        &self.0
    }

    pub(crate) fn read(
        verified: &Verified,
        expected: &ExpectedConfirmation<'_>,
    ) -> Result<Self, TokenProblem> {
        let of_each_token = expected.of_each_token();
        let claims = checked(verified, &of_each_token)?;
        let login =
            time(&claims, Claim::AuthTime)?.ok_or(TokenProblem::Missing(Claim::AuthTime))?;
        if login.floor < i128::from(expected.started_at.value()) - CLOCK_ROOM {
            return Err(TokenProblem::LoginTooOld);
        }
        if login.ceil > i128::from(expected.now.value()) + CLOCK_ROOM {
            return Err(TokenProblem::LoginAhead);
        }
        Person::read(&claims, &of_each_token).map(Self)
    }
}

/// The claims, once each check that every token has to pass holds.
fn checked(verified: &Verified, expected: &Expected<'_>) -> Result<Members, TokenProblem> {
    let Json::Object(claims) = Json::read(verified.payload()).map_err(TokenProblem::Payload)?
    else {
        return Err(TokenProblem::PayloadForm);
    };
    if text(&claims, Claim::Iss)? != expected.issuer.as_str() {
        return Err(TokenProblem::Issuer);
    }
    check_audience(&claims, expected.client_id)?;
    let nonce = text(&claims, Claim::Nonce)?;
    if nonce.is_empty() || nonce != expected.nonce {
        return Err(TokenProblem::Nonce);
    }
    check_times(&claims, expected)?;
    Ok(claims)
}

/// The token is for this client and for no other one.
fn check_audience(claims: &Members, client_id: &str) -> Result<(), TokenProblem> {
    let audience = claims
        .get(Claim::Aud.name())
        .ok_or(TokenProblem::Missing(Claim::Aud))?;
    let audience = match audience {
        Json::Text(one) => vec![one.as_str()],
        other => other.texts().ok_or(TokenProblem::WrongForm(Claim::Aud))?,
    };
    if audience.is_empty() || audience.iter().any(|entry| *entry != client_id) {
        return Err(TokenProblem::Audience);
    }
    match claims.get(Claim::Azp.name()) {
        None => Ok(()),
        Some(Json::Text(party)) if party == client_id => Ok(()),
        Some(Json::Text(_)) => Err(TokenProblem::AuthorizedParty),
        Some(_) => Err(TokenProblem::WrongForm(Claim::Azp)),
    }
}

/// A part of a second counts against the token, and each limit has the room for the clocks. The
/// numbers have 128 bits, so no time of either side passes the end of its type.
fn check_times(claims: &Members, expected: &Expected<'_>) -> Result<(), TokenProblem> {
    if expected.clock == Clock::Wrong {
        return Err(TokenProblem::ClockWrong);
    }
    let now = i128::from(expected.now.value());
    let needed = |claim| time(claims, claim)?.ok_or(TokenProblem::Missing(claim));
    if now >= needed(Claim::Exp)?.floor + CLOCK_ROOM {
        return Err(TokenProblem::Expired);
    }
    if time(claims, Claim::Nbf)?.is_some_and(|from| now < from.ceil - CLOCK_ROOM) {
        return Err(TokenProblem::NotYetValid);
    }
    let issued = needed(Claim::Iat)?;
    if issued.ceil > now + CLOCK_ROOM {
        return Err(TokenProblem::IssuedAhead);
    }
    if issued.floor < now - AGE_MAX - CLOCK_ROOM {
        return Err(TokenProblem::TooOld);
    }
    Ok(())
}

fn text(claims: &Members, claim: Claim) -> Result<&str, TokenProblem> {
    claims
        .get(claim.name())
        .ok_or(TokenProblem::Missing(claim))?
        .text()
        .ok_or(TokenProblem::WrongForm(claim))
}

/// The whole seconds on both sides of a time. A time with no part of a second has one of them twice.
///
/// The least time of a rule is compared with `floor` and the most with `ceil`, so a part of a second
/// widens no limit.
#[derive(Clone, Copy)]
struct Seconds {
    floor: i128,
    ceil: i128,
}

/// A time, where the claim is there: a number from 0 to 2^53. RFC 7519 section 2 lets it have a
/// fraction. An `f64` can lose a fraction of far less than a second, which the room for the clocks
/// covers.
fn time(claims: &Members, claim: Claim) -> Result<Option<Seconds>, TokenProblem> {
    let Some(value) = claims.get(claim.name()) else {
        return Ok(None);
    };
    let seconds = match value {
        Json::Integer(whole) => Seconds {
            floor: *whole,
            ceil: *whole,
        },
        Json::Real(seconds) => Seconds {
            floor: seconds.floor() as i128,
            ceil: seconds.ceil() as i128,
        },
        _ => return Err(TokenProblem::WrongForm(claim)),
    };
    match seconds.floor >= 0 && seconds.ceil <= TIME_MAX {
        true => Ok(Some(seconds)),
        false => Err(TokenProblem::WrongForm(claim)),
    }
}

/// How many names there are, and no name.
impl fmt::Debug for PersonGroups {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSent => formatter.write_str("NotSent"),
            Self::Unreadable => formatter.write_str("Unreadable"),
            Self::Sent { names, cut } => formatter
                .debug_struct("Sent")
                .field("names", &names.len())
                .field("cut", cut)
                .finish(),
        }
    }
}

impl fmt::Debug for Person {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Person")
            .field("groups", &self.groups)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for IdToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("IdToken").field(&self.0).finish()
    }
}

impl fmt::Debug for Confirmation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Confirmation")
            .field(&self.0)
            .finish()
    }
}
