//! What the name of a file of the config root says about it: which side of the cluster it is on, whether
//! it can be absent, and whether it is text.

use std::path::Path;

use settings::error::ConfigError;

use crate::generation::{FileSet, Scope};

/// Which side of the cluster boundary a file is on.
///
/// By name, because the boundary is a file rather than a per-setting flag: a setting is replicated
/// because of which file it is in, which is a question anybody can answer by looking.
pub(super) fn scope_of(relative: &Path) -> Scope {
    match relative.to_str() {
        Some("node.toml" | "bootstrap.toml") => Scope::Local,
        _ => Scope::Shared,
    }
}

/// Whether a file that the set does not hold reads as the empty file for a [`super::Payload::Set`] and a
/// [`super::Payload::ReplaceFile`], and is already at every default for a [`super::Payload::Unset`]:
/// `blocking.toml`, `clients.toml` and `sign-in.toml`, whose absence means every default.
/// Every other path that the set does not hold is refused, so
/// a zone file still needs [`super::Payload::CreateFile`] and a mistake in a path is still refused.
///
/// The exact spelling, and not `Path` equality, which compares components: `blocking.toml/` equals
/// `blocking.toml` there, and the set would then hold the file under the spelling it was sent with.
/// `node.toml` and `server.toml` are not here, because `validate` refuses a set without them.
pub(super) fn reads_empty_when_absent(relative: &Path) -> bool {
    matches!(
        relative.to_str(),
        Some(settings::blocking::FILE | settings::clients::FILE | settings::sign_in::FILE)
    )
}

/// Whether this server reads the file at `path`, inside the config root, as text: a settings file
/// of the config root, a file of a zone, or a path that the zones directory does not permit. Such a
/// file takes no bytes that need not be text, whether a source names it or not.
pub(crate) fn read_as_text(path: &Path) -> bool {
    settings::ConfigFile::ALL
        .iter()
        .any(|file| Path::new(file.name()) == path)
        || matches!(
            settings::zones::placement_of(path),
            Ok(settings::zones::Placement::Part(..)) | Err(_)
        )
}

/// Refuse a set that holds `sign-in.toml` beside another spelling of its name or a directory of that name.
/// A volume that folds case takes the two for one file, so nobody could tell which of them says how people
/// sign in.
pub(super) fn check_sign_in_alone(root: &Path, files: &FileSet) -> Result<(), ConfigError> {
    let own = Path::new(settings::sign_in::FILE);
    if !files.contains_key(own) {
        return Ok(());
    }
    let beside = files
        .keys()
        .find(|path| path.as_path() != own && settings::sign_in::is_its_name(path));
    match beside {
        None => Ok(()),
        Some(beside) => Err(ConfigError::invalid(
            &root.join(beside),
            "payload",
            format!(
                "has the name of {} in another spelling, or lies in a directory of that name, and one \
                 volume can take the two for one file. Delete one of them first",
                settings::sign_in::FILE
            ),
        )),
    }
}
