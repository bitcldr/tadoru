//! `[signing]` of the `zone.toml` of a primary: how this server signs the zone. Its refusals on
//! every other kind, its values with their defaults, and the refusal of `enabled = true`, because
//! signing is not open in this build.
//!
//! `[signing]` with `enabled = false`, or with no `enabled`, is checked and signs nothing.

use std::path::Path;

use zone::signed_file::Denial;
use zone::{PolicyAlgorithm, SigningPolicy};

use super::KIND;
use crate::error::ConfigError;
use crate::raw;

/// The table, and the start of the name of each of its keys.
pub(crate) const TABLE: &str = "signing";

/// How many days a signature holds, at least and at most.
const SIGNATURE_DAYS: (u16, u16) = (14, 90);

/// How many days the key that signs the zone stays, where the zone has two keys and names no number.
const ZSK_DAYS: u16 = 90;

/// How many days that key stays, at least and at most. 0 is for a key that stays for good.
const ZSK_DAYS_RANGE: (u16, u16) = (30, 366);

/// The refusal of `[signing]` on a zone of the kind `word`, which this build never signs.
pub(super) fn refuse_off_primary(
    raw: &raw::Zone,
    meta: &Path,
    word: &str,
) -> Result<(), ConfigError> {
    if raw.signing.is_none() || word == KIND {
        return Ok(());
    }
    Err(ConfigError::invalid(
        meta,
        TABLE,
        format!("is a table of a primary zone, and this zone is {word:?}. Delete it"),
    ))
}

/// What a `zone.toml` says of the signing of its zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    pub apex: dns_proto::Name<'static>,
    /// `None` for a zone that is not signed.
    pub policy: Option<SigningPolicy>,
    /// Whether the zone is turned on.
    pub enabled: bool,
    pub kind: SigningKind,
}

/// What the kind of a zone says of its signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningKind {
    /// A primary, the one kind that this server signs.
    Primary,
    /// A secondary or a catalog zone, which serves records and is never signed here.
    NeverSigned,
    /// A stub zone or a local root, which is no zone with records to a client.
    NoRecords,
}

impl SigningKind {
    fn of(kind: &super::ZoneKind) -> Self {
        use super::ZoneKind;
        match kind {
            ZoneKind::Primary => Self::Primary,
            ZoneKind::Secondary(_) | ZoneKind::Catalog | ZoneKind::SecondaryCatalog(_) => {
                Self::NeverSigned
            }
            ZoneKind::Stub(_) | ZoneKind::LocalRoot(_) => Self::NoRecords,
        }
    }
}

/// What the `zone.toml` with the text `text` at `meta` says of signing.
///
/// # Errors
///
/// A text that does not read, or a value that [`super::validate_meta`] refuses.
pub fn signing_in(text: &str, meta: &Path) -> Result<Declared, ConfigError> {
    let raw: raw::Zone =
        toml::from_str(text).map_err(|error| ConfigError::unparsable(meta, &error, text))?;
    let checked = super::validate_meta(&raw, meta)?;
    let policy = policy_of(raw.signing.as_ref(), meta)?;
    Ok(Declared {
        apex: checked.apex().clone(),
        policy,
        enabled: checked.enabled(),
        kind: SigningKind::of(checked.kind()),
    })
}

/// The algorithm, the denial and the other values that the `zone.toml` with the text `text` at `meta`
/// would sign its zone with, with each default filled in, also where `enabled` is `false` or no
/// `[signing]` is there.
///
/// # Errors
///
/// As [`signing_in`].
pub fn signing_values_in(text: &str, meta: &Path) -> Result<SigningPolicy, ConfigError> {
    let raw: raw::Zone =
        toml::from_str(text).map_err(|error| ConfigError::unparsable(meta, &error, text))?;
    super::validate_meta(&raw, meta)?;
    values_of(&raw.signing.unwrap_or_default(), meta)
}

/// How many days the key that signs the zone stays by the `zone.toml` with the text `text` at `meta`,
/// 0 for good. `None` for a zone that is not signed and for one with one key.
///
/// The days are no part of the [`SigningPolicy`], because no signature depends on them. So a change of
/// them makes no signed version.
///
/// # Errors
///
/// As [`signing_in`].
pub fn zsk_days_in(text: &str, meta: &Path) -> Result<Option<u16>, ConfigError> {
    let raw: raw::Zone =
        toml::from_str(text).map_err(|error| ConfigError::unparsable(meta, &error, text))?;
    super::validate_meta(&raw, meta)?;
    let days = zsk_days_of(raw.signing.as_ref(), meta)?;
    Ok(policy_of(raw.signing.as_ref(), meta)?.and(days))
}

/// The apex of the `zone.toml` with the text `text` at `meta`, where its `[signing]` asks for a
/// signed zone, or `None`. It reads what the file declares, also in a build that refuses to sign, so
/// it is evidence of a zone that another build signed. No other value of the table is checked.
///
/// # Errors
///
/// A text that does not read, or a zone with no legal name.
pub fn declared_signed(
    text: &str,
    meta: &Path,
) -> Result<Option<dns_proto::Name<'static>>, ConfigError> {
    let mut raw: raw::Zone =
        toml::from_str(text).map_err(|error| ConfigError::unparsable(meta, &error, text))?;
    let table = raw.signing.take();
    if table.and_then(|table| table.enabled) != Some(true) {
        return Ok(None);
    }
    Ok(Some(super::validate_meta(&raw, meta)?.apex().clone()))
}

/// Whether this build takes `enabled = true`. Where it does not, no `zone.toml` that it reads gives a
/// policy.
pub fn signing_is_open() -> bool {
    hooks::open()
}

/// The policy that `[signing]` asks for, with each default filled in, or `None` for a zone that is
/// not signed. Each value is checked, also where `enabled` is `false`.
pub(super) fn policy_of(
    raw: Option<&raw::ZoneSigning>,
    meta: &Path,
) -> Result<Option<SigningPolicy>, ConfigError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let values = values_of(raw, meta)?;
    if raw.enabled != Some(true) {
        return Ok(None);
    }
    if !hooks::open() {
        return Err(ConfigError::invalid(
            meta,
            "signing.enabled",
            "is true, and signing a zone is not open in this build. Set it to false",
        ));
    }
    Ok(Some(values))
}

/// The policy that a signed zone would have by `raw`, with each default filled in, whatever
/// `enabled` says. Each value is checked.
fn values_of(raw: &raw::ZoneSigning, meta: &Path) -> Result<SigningPolicy, ConfigError> {
    let algorithm = match raw.algorithm.as_deref() {
        None | Some("ecdsap256sha256") => PolicyAlgorithm::EcdsaP256Sha256,
        Some("ed25519") => PolicyAlgorithm::Ed25519,
        Some("rsasha256") => PolicyAlgorithm::RsaSha256,
        Some(other) => {
            return Err(ConfigError::invalid(
                meta,
                "signing.algorithm",
                format!(
                    "{other:?} is no algorithm that this server signs with. Use \
                     \"ecdsap256sha256\", \"ed25519\" or \"rsasha256\""
                ),
            ));
        }
    };
    let denial = match raw.denial.as_deref() {
        None | Some("nsec") => Denial::Nsec,
        Some("nsec3") => Denial::Nsec3,
        Some(other) => {
            return Err(ConfigError::invalid(
                meta,
                "signing.denial",
                format!("{other:?} is not \"nsec\" or \"nsec3\""),
            ));
        }
    };
    let signature_days = crate::check::in_range(
        meta,
        "signing.signature_days",
        raw.signature_days.unwrap_or(SigningPolicy::SIGNATURE_DAYS),
        SIGNATURE_DAYS,
        " days",
    )?;
    let split_keys = raw.split_keys == Some(true);
    if split_keys && !hooks::open() {
        return Err(ConfigError::invalid(
            meta,
            "signing.split_keys",
            "is true, and this build signs a zone with one key alone. Delete it",
        ));
    }
    zsk_days_of(Some(raw), meta)?;
    Ok(SigningPolicy::new(
        algorithm,
        denial,
        signature_days,
        split_keys,
    ))
}

/// How many days the key that signs the zone stays, with the default filled in, or `None` for a zone
/// with one key, which refuses the setting.
fn zsk_days_of(raw: Option<&raw::ZoneSigning>, meta: &Path) -> Result<Option<u16>, ConfigError> {
    const SETTING: &str = "signing.zsk_days";
    let Some(raw) = raw else {
        return Ok(None);
    };
    match (raw.split_keys == Some(true), raw.zsk_days) {
        (false, None) => Ok(None),
        (false, Some(_)) => Err(ConfigError::invalid(
            meta,
            SETTING,
            "is a setting of a zone with two keys, and this zone has one. Delete it",
        )),
        (true, None) => Ok(Some(ZSK_DAYS)),
        (true, Some(0)) => Ok(Some(0)),
        (true, Some(days)) if days < ZSK_DAYS_RANGE.0 || days > ZSK_DAYS_RANGE.1 => {
            let (low, high) = ZSK_DAYS_RANGE;
            Err(ConfigError::invalid(
                meta,
                SETTING,
                format!(
                    "{days} days is outside {low} to {high} days, and 0 is for a key that stays"
                ),
            ))
        }
        (true, Some(days)) => Ok(Some(days)),
    }
}

// The switch that opens signing for a test. Only a test build with debug assertions holds it, so
// the release binary has no way past the refusal. A build that has both modules, or none, does not
// compile, so neither gate can go alone.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub(crate) mod hooks;

/// A build without the switch: signing is never open.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    #[inline(always)]
    pub(super) fn open() -> bool {
        false
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
