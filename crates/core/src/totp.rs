//! The second factor of a login: the code of six digits that an app shows (TOTP, RFC 6238), and the
//! recovery code that opens an account whose phone is lost.
//!
//! The code is an HOTP (RFC 4226) over the number of 30-second steps since 1970, with HMAC-SHA-1 and
//! six digits. Many apps ignore any other choice, so there is none here. SHA-1 is weak against
//! collisions, and an HMAC does not depend on them.
//!
//! Nothing here reads a clock, a store or a source of random octets. The caller passes the time and
//! the seed. A code is good once (RFC 6238 section 5.2), so the caller also keeps the newest step
//! that it accepted for each second factor, and refuses a code of that step or an older one. The
//! store compares that step and moves it on in one atomic write, for the factor that the code was
//! checked with. With a read and a later write, two logins at once both pass with one code.

use hmac::Hmac;
use hmac::digest::{FixedOutput as _, Key, KeyInit as _, Update as _};
use sha1::Sha1;
use subtle::{Choice, ConditionallySelectable as _, ConstantTimeEq as _};
use zeroize::{Zeroize as _, Zeroizing};

use crate::secret::{REDACTED, Secret};
use crate::wall_time::UnixSeconds;

/// The seconds of a step, the default of RFC 6238 section 5.2.
const STEP_SECONDS: u64 = 30;

/// One more than the largest code of six digits.
const CODES: u32 = 1_000_000;

/// The characters of a code of the app.
const TOTP_LEN: usize = 6;

/// The characters of a recovery code with no `-`.
const RECOVERY_LEN: usize = 16;

/// What stands before the name of the account, between that and the seed, and after the seed in a link for an app.
const LINK: [&str; 3] = ["otpauth://totp/Tadoru:", "?secret=", "&issuer=Tadoru"];

/// A number of whole 30-second steps since 1970, the counter that a code is made from.
///
/// It is no secret. Steps compare by time, so a store can keep the newest one that it accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TotpStep(u64);

impl TotpStep {
    /// The step with this number, such as one that a store kept.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The step that `now` is in, or `None` for a time before 1970, which has none.
    pub fn at(now: UnixSeconds) -> Option<Self> {
        let seconds = u64::try_from(now.value()).ok()?;
        Some(Self(seconds / STEP_SECONDS))
    }

    /// The number of the step, for a store.
    pub const fn value(self) -> u64 {
        self.0
    }

    /// The steps whose code is good at `now`, from the oldest to the newest: the one before, the one
    /// of now and the one after. A time before 1970 allows none.
    ///
    /// The one before covers the network and a slow hand. The one after covers a phone whose clock
    /// runs ahead. In step 0 there is no step before, and step 0 stands there twice.
    pub fn allowed_at(now: UnixSeconds) -> Option<[Self; 3]> {
        let Self(step) = Self::at(now)?;
        Some([step.saturating_sub(1), step, step.saturating_add(1)].map(Self))
    }
}

/// The seed that the app and the server share.
///
/// It has 160 bits, as RFC 4226 section 4 recommends, so a shorter one cannot be made. It prints as
/// `<redacted>`, and its drop wipes it.
#[derive(Clone)]
pub struct TotpSeed(Zeroizing<[u8; TotpSeed::LEN]>);

impl TotpSeed {
    /// The octets of a seed.
    pub const LEN: usize = 20;

    /// The seed of these octets. They must be random. A copy of the array that the caller keeps is
    /// the caller's to wipe.
    pub fn new(octets: [u8; Self::LEN]) -> Self {
        Self(Zeroizing::new(octets))
    }

    /// The octets, for the seal that a store keeps them under.
    pub fn expose(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// The seed as an app reads it: base32 in upper case, 32 characters.
    pub fn base32(&self) -> Secret {
        base32(&self.0[..])
    }

    /// The link that an app reads this seed from, in a QR code: `otpauth://totp/Tadoru:<account>` with the seed and
    /// the issuer. `account` is the name of the account.
    ///
    /// Every octet of the name that has a meaning in a link is escaped. An archive of an older build can have a name
    /// that this build does not take for a new account.
    pub fn link(&self, account: &str) -> Secret {
        const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
        let seed = self.base32();
        // Three characters for each octet of the name is the most, so the text never moves while it grows.
        let most = LINK.iter().map(|part| part.len()).sum::<usize>()
            + account.len() * 3
            + seed.expose().len();
        let mut link = Zeroizing::new(String::with_capacity(most));
        link.push_str(LINK[0]);
        for octet in account.bytes() {
            if octet.is_ascii_alphanumeric() || b"-_.~".contains(&octet) {
                link.push(char::from(octet));
            } else {
                link.push('%');
                link.push(char::from(DIGITS[usize::from(octet >> 4)]));
                link.push(char::from(DIGITS[usize::from(octet & 0x0f)]));
            }
        }
        link.push_str(LINK[1]);
        link.push_str(seed.expose());
        link.push_str(LINK[2]);
        Secret::new(std::mem::take(&mut *link))
    }

    /// The code of this seed at `step` (RFC 4226 section 5.3).
    ///
    /// The key block and the hash are wiped. `hmac` has no wiping drop, so a keyed state can stay in a dead frame
    /// of the stack.
    pub fn code_at(&self, step: TotpStep) -> TotpCode {
        // HMAC fills a key shorter than its block with zeros (RFC 2104 section 2).
        let mut block = Key::<Hmac<Sha1>>::default();
        for (place, octet) in block.iter_mut().zip(self.0.iter()) {
            *place = *octet;
        }
        let mut hmac = <Hmac<Sha1>>::new(&block);
        block.as_mut_slice().zeroize();
        hmac.update(&step.0.to_be_bytes());
        let mut hash = Zeroizing::new([0u8; 20]);
        hmac.finalize_into((&mut *hash).into());
        // The last four bits of the hash say where the four octets of the code start.
        let offset = usize::from(hash[19] & 0x0f);
        let number = hash[offset..offset + 4]
            .iter()
            .fold(0, |number, octet| number << 8 | u32::from(*octet));
        TotpCode(Zeroizing::new((number & 0x7fff_ffff) % CODES))
    }

    /// The step that `code` belongs to, of the three that `now` allows, or `None` where it is the
    /// code of none of them. A time before 1970 allows none.
    ///
    /// Two of the three can have the same code. The answer is then the newest of them: with an older
    /// one, the same code would be good a second time for the newer step.
    ///
    /// All three codes are computed, and the comparison does not stop at the step that matches. A
    /// match does not say that the code is unused: the store refuses a step that is not newer than
    /// the last one of this factor, in the same atomic write that moves the last one on.
    ///
    /// Two steps can have the same digits, next to each other or with one step between them. Where
    /// the newer one is not allowed yet at the first use, those digits can pass once in each step.
    pub fn step_of(&self, code: &TotpCode, now: UnixSeconds) -> Option<TotpStep> {
        let mut matched = Choice::from(0);
        let mut newest = 0;
        for step in TotpStep::allowed_at(now)? {
            let same = self.code_at(step).0.ct_eq(&*code.0);
            newest.conditional_assign(&step.0, same);
            matched |= same;
        }
        bool::from(matched).then_some(TotpStep(newest))
    }
}

impl std::fmt::Debug for TotpSeed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(REDACTED)
    }
}

/// A code of six digits.
///
/// It prints as `<redacted>`, and has no `PartialEq`, so that no caller compares two codes with a
/// `==` that stops early. [`TotpSeed::step_of`] is the comparison.
#[derive(Clone)]
pub struct TotpCode(Zeroizing<u32>);

impl TotpCode {
    /// The six digits, with the zeros in front.
    pub fn text(&self) -> Secret {
        Secret::new(format!("{:06}", *self.0))
    }
}

impl std::fmt::Debug for TotpCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(REDACTED)
    }
}

/// A recovery code: 80 random bits, which a person writes down as 16 characters of base32.
///
/// It prints as `<redacted>`, and its drop wipes it.
#[derive(Clone)]
pub struct RecoveryCode(Zeroizing<[u8; RecoveryCode::LEN]>);

impl RecoveryCode {
    /// The octets of a code.
    pub const LEN: usize = 10;

    /// The code of these octets. They must be random. A copy of the array that the caller keeps is
    /// the caller's to wipe.
    pub fn new(octets: [u8; Self::LEN]) -> Self {
        Self(Zeroizing::new(octets))
    }

    /// The one spelling that the server writes and hashes: lower case, in groups of four.
    ///
    /// ```
    /// use tadoru_core::totp::LoginCode;
    /// let Some(LoginCode::Recovery(code)) = LoginCode::parse("K7QD 2M7X AAAA BBBB") else {
    ///     panic!("a recovery code");
    /// };
    /// assert_eq!(code.text().expose(), "k7qd-2m7x-aaaa-bbbb");
    /// ```
    pub fn text(&self) -> Secret {
        let letters = base32(&self.0[..]);
        let mut text = Zeroizing::new(String::with_capacity(RECOVERY_LEN + 3));
        for (at, letter) in letters.expose().chars().enumerate() {
            if at > 0 && at % 4 == 0 {
                text.push('-');
            }
            text.push(letter.to_ascii_lowercase());
        }
        Secret::new(std::mem::take(&mut *text))
    }
}

impl std::fmt::Debug for RecoveryCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(REDACTED)
    }
}

/// What a person typed in the field of the code.
#[derive(Debug, Clone)]
pub enum LoginCode {
    /// The six digits that the app shows.
    Totp(TotpCode),
    Recovery(RecoveryCode),
}

impl LoginCode {
    /// The longest text that this reads, in octets. The caller is not known yet, and no way to
    /// write a code needs more.
    pub const TEXT_MAX: usize = 64;

    /// The code in `text`, or `None` where it holds none.
    ///
    /// Spaces and `-` count for nothing wherever they stand, because an app shows `123 456` and a
    /// recovery code has groups. What is left is six ASCII digits, or 16 characters of the base32
    /// alphabet in any case. A `0`, `1`, `8` or `9` in a recovery code is refused, because base32
    /// has none of them.
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() > Self::TEXT_MAX {
            return None;
        }
        let mut typed = Zeroizing::new([0u8; RECOVERY_LEN]);
        let mut len = 0;
        for octet in text.bytes() {
            if octet == b'-' || octet.is_ascii_whitespace() {
                continue;
            }
            *typed.get_mut(len)? = octet;
            len += 1;
        }
        match len {
            TOTP_LEN => typed[..TOTP_LEN]
                .iter()
                .try_fold(0, |number, octet| {
                    let digit = char::from(*octet).to_digit(10)?;
                    Some(number * 10 + digit)
                })
                .map(|number| Self::Totp(TotpCode(Zeroizing::new(number)))),
            RECOVERY_LEN => {
                let mut octets = Zeroizing::new([0u8; RecoveryCode::LEN]);
                // Eight characters hold the bits of five octets, so none are left over.
                for (group, five) in typed
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .zip(octets.as_chunks_mut::<5>().0)
                {
                    let mut bits = Zeroizing::new(0u64);
                    for octet in group {
                        *bits = *bits << 5 | five_bits(*octet)?;
                    }
                    let whole = Zeroizing::new(bits.to_be_bytes());
                    five.copy_from_slice(&whole[3..]);
                }
                Some(Self::Recovery(RecoveryCode(octets)))
            }
            _ => None,
        }
    }
}

/// `octets` in base32 (RFC 4648 section 6), in upper case and with no padding.
fn base32(octets: &[u8]) -> Secret {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut text = Zeroizing::new(String::with_capacity((octets.len() * 8).div_ceil(5)));
    for group in octets.chunks(5) {
        let mut whole = Zeroizing::new([0u8; 8]);
        whole[3..3 + group.len()].copy_from_slice(group);
        let bits = Zeroizing::new(u64::from_be_bytes(*whole));
        for at in 0..(group.len() * 8).div_ceil(5) {
            let five = (*bits >> (35 - 5 * at)) & 0x1f;
            text.push(char::from(ALPHABET[five as usize]));
        }
    }
    Secret::new(std::mem::take(&mut *text))
}

/// The five bits of a character of base32, in either case, or `None` for another octet.
fn five_bits(octet: u8) -> Option<u64> {
    match octet.to_ascii_uppercase() {
        letter @ b'A'..=b'Z' => Some(u64::from(letter - b'A')),
        digit @ b'2'..=b'7' => Some(u64::from(digit - b'2') + 26),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
