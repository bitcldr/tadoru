//! What a restore says of the second factors before it replaces anything: the key that goes, and each account whose
//! factor no code of an app will satisfy. The lines go to the report of the command alone, never to a log.

use front::secrets::seal_key::{SealFault, at_a_restore};
use state::SealKey;
use tadoru_core::SecretFault;

/// Why the seeds of some accounts do not open once the restore is done.
enum Key {
    Reads(SealKey),
    None,
    /// The file is there and gives no key. The words say why, with no octet of it.
    Unread(String),
    /// The file of this node does not read now, for its mode or the one of a directory. The restore can give a
    /// directory its mode, so nothing here says what the next start reads.
    NotNow(SealFault),
}

impl Key {
    /// The key of this node, by the rules of a start.
    fn here(pinned: &state::backup::PinnedRoot) -> Self {
        let root = match pinned.descriptor().try_clone_to_owned() {
            Ok(root) => root,
            Err(error) => return Self::Unread(error.to_string()),
        };
        match at_a_restore(root) {
            Ok(Some(key)) => Self::Reads(key),
            Ok(None) => Self::None,
            Err(
                fault @ SealFault::File(
                    SecretFault::WrongMode
                    | SecretFault::DirectoryWrongMode
                    | SecretFault::Unread
                    | SecretFault::DirectoryUnread,
                ),
            ) => Self::NotNow(fault),
            Err(fault) => Self::Unread(fault.to_string()),
        }
    }

    /// The key in the staged file `file`.
    fn staged(file: &std::path::Path) -> Self {
        match std::fs::read(file).map(zeroize::Zeroizing::new) {
            Ok(octets) => match SealKey::of_octets(&octets) {
                Some(key) => Self::Reads(key),
                None if octets.len() == SealKey::LEN => Self::Unread(SealFault::Zero.to_string()),
                None => Self::Unread(SealFault::WrongLength.to_string()),
            },
            Err(error) => Self::Unread(error.to_string()),
        }
    }

    fn key(&self) -> Option<&SealKey> {
        match self {
            Self::Reads(key) => Some(key),
            Self::None | Self::Unread(_) | Self::NotNow(_) => None,
        }
    }
}

/// The lines of the second factors for the restore of `staged`, whose new state file is `built`. The preview and the
/// run ask it at the same point, after the build and before the mark, with nothing replaced.
pub(super) fn seed_lines(
    staged: &state::backup::Staged,
    pinned: &state::backup::PinnedRoot,
    built: &state::state_file::Built,
) -> Vec<String> {
    let mut lines = Vec::new();
    if staged.leaves_the_seal_key() {
        lines.push(String::from(
            "the key of the second factors in the archive stays there, because the accounts of this node stay. The \
             key of this node stays too",
        ));
    }
    let here = Key::here(pinned);
    let then = match staged.seal_key() {
        None => here,
        Some(file) => {
            let then = Key::staged(&file);
            let same = match (here.key(), then.key()) {
                (Some(here), Some(then)) => here.is(then),
                _ => matches!(here, Key::None),
            };
            if !same {
                lines.push(format!(
                    "the archive replaces the key of the second factors here, {}, and no copy of it stays. The state \
                     file that goes aside keeps its second factors, and no key opens them then. To keep the key, make \
                     a backup with a passphrase before the restore",
                    pinned.path().join(state::backup::SEAL_KEY_FILE).display()
                ));
            }
            then
        }
    };
    let on = built.factors_on();
    let why = match &then {
        Key::Reads(_) => String::from(
            "after this restore, the key of the second factors is not the one that sealed those of these accounts",
        ),
        Key::None => String::from("after this restore, this node has no key of the second factors"),
        Key::Unread(why) => {
            format!("after this restore, the key of the second factors does not read: {why}")
        }
        Key::NotNow(_) if on == 0 => return lines,
        Key::NotNow(why) => {
            lines.push(format!(
                "accounts with a second factor after this restore: {on}. The key of the second factors here cannot be \
                 read now: {why}. The next start tells whether their apps work. A start reads the key only with mode \
                 0600, in directories of mode 0700"
            ));
            return lines;
        }
    };
    let shut = built.factors_that_do_not_open(then.key());
    if on > 0 {
        lines.push(format!(
            "accounts with a second factor after this restore: {on}. Those whose app still works: {}",
            on - shut.len()
        ));
    }
    if shut.is_empty() {
        return lines;
    }
    lines.push(format!(
        "{why}. So no code of an app logs these accounts in. Each needs a recovery code, or `tadoru accounts totp-off \
         NAME` on this host:"
    ));
    // The name comes from an archive, and a terminal shows it.
    lines.extend(shut.iter().map(|name| format!("  {}", name.escape_debug())));
    lines
}
