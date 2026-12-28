//! `tadoru tsig list`, `add` and `remove`: the TSIG keys of the server, in
//! `secrets/tsig/keys.toml` of the state root.
//!
//! The lock of the state root and its owner choose the path, as for `tadoru secret`, by the same
//! code: the user that owns the state root takes its lock and, with the server stopped, reads and
//! writes the key file itself through the descriptor of the root that was judged and locked. Held,
//! or run as another user such as root, the command asks the server of the state root on the
//! socket, and a process on the socket that is not that server gets nothing.
//!
//! With the server stopped the file is written in the order of a write of the secret task: the
//! whole file as a temporary file of mode 0600, synced, renamed over the name, then the syncs of
//! the directories.
//!
//! A secret leaves the command in one place alone: the `key` clause of a secret that was made, on
//! standard output. It is built in one buffer that is wiped at its drop and written straight to the
//! descriptor, past the buffer of `std::io::Stdout`, which nothing wipes. No other text holds a
//! byte of a secret: a result is a step and a code of the system, a word of a closed set, or fixed
//! words. The command writes no log line.

use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::Path;

use clap::Subcommand;
use config::Roots;
use dns_proto::Name;
use front::secrets::tsig::{FileKey, Held, KeyFile, MadeSecret, NotMade};
use rustix::io::Errno;
use tadoru_core::{TsigAlgorithm, TsigFileFault, TsigKey, TsigNotAdded};
use zeroize::Zeroizing;

use super::secret::{Bound, Stop, Taken, Unread};
use crate::secrets::{Cause, Failed, Files, Outcome, Step};
use input::{Form, GivenSecret, Source, read_secret};

/// The reader of a secret file.
pub(super) mod input;
/// A reader of JSON that copies nothing, for the answers of the server.
mod json;
/// The commands against a running server, over the socket.
mod online;
/// The reader of an answer of the server.
mod reply;
pub(super) use online::percent_encoded;

/// What `tadoru tsig` can do.
#[derive(Debug, Clone, Subcommand)]
pub enum TsigCommand {
    /// List the TSIG keys, with no secret: the name, the algorithm, the length of the secret,
    /// whether the server made it, and when the key was added.
    List,
    /// Add a TSIG key. With no secret file, a secret is made and printed once, as a `key` clause
    /// that BIND reads, on standard output alone.
    Add {
        /// The name of the key, a domain name of at most 128 octets. Kept in lower case.
        #[arg(value_parser = key_name)]
        name: KeyName,
        /// The algorithm: hmac-sha1, hmac-sha1-96, hmac-sha224, hmac-sha256, hmac-sha256-128,
        /// hmac-sha384, hmac-sha384-192, hmac-sha512 or hmac-sha512-256. No secret is made for
        /// hmac-sha1 or hmac-sha1-96.
        #[arg(long, value_parser = algorithm, default_value = "hmac-sha256")]
        algorithm: TsigAlgorithm,
        /// Read the secret as base64, with its padding, from this file, or from standard input
        /// for `-`.
        #[arg(long, value_name = "PATH", conflicts_with = "secret_text_file")]
        secret_file: Option<std::path::PathBuf>,
        /// Read the secret as text, whose octets are its UTF-8, from this file, or from standard
        /// input for `-`.
        #[arg(long, value_name = "PATH")]
        secret_text_file: Option<std::path::PathBuf>,
    },
    /// Remove a TSIG key, by its name in any case.
    Remove {
        /// The name of the key.
        #[arg(value_parser = key_name)]
        name: KeyName,
    },
}

/// The name of a key, by the rules of a key: a domain name, not the root, of at most
/// [`TsigKey::NAME_MAX`] octets in wire format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyName(Name<'static>);

impl KeyName {
    /// The name in lower case, in presentation form with its escapes and without its last dot, as
    /// the routes write it.
    fn presented(&self) -> String {
        presented(&self.0)
    }
}

/// `name` in lower case, in presentation form without its last dot. The escapes of the form are
/// digits and punctuation, so folding its letters folds the name.
fn presented(name: &Name<'_>) -> String {
    let mut text = name.to_string().to_ascii_lowercase();
    if text.len() > 1 {
        text.pop();
    }
    text
}

fn key_name(text: &str) -> Result<KeyName, String> {
    let name = Name::from_text(text)
        .ok_or("the name is not a domain name. Write it as labels joined by dots")?;
    if name.is_root() {
        return Err(String::from("a key name cannot be the root"));
    }
    if name.wire_len() > TsigKey::NAME_MAX {
        return Err(format!(
            "a key name takes at most {} octets in wire format, and this one has {}",
            TsigKey::NAME_MAX,
            name.wire_len()
        ));
    }
    Ok(KeyName(name))
}

fn algorithm(text: &str) -> Result<TsigAlgorithm, String> {
    TsigAlgorithm::from_name(text).ok_or_else(|| {
        let names: Vec<&str> = TsigAlgorithm::ALL
            .iter()
            .map(|known| known.name())
            .collect();
        format!(
            "this build carries no such algorithm. It carries: {}",
            names.join(", ")
        )
    })
}

/// What a command said on standard output, where it said more than the clause it wrote itself, or
/// its refusal, with the code that the process exits with.
pub(crate) type Told = Result<Option<String>, Stop>;

/// Run a `tadoru tsig` command.
pub fn tsig(command: TsigCommand, roots: &Roots) -> std::process::ExitCode {
    let told = match command {
        TsigCommand::List => list(roots),
        TsigCommand::Add {
            name,
            algorithm,
            secret_file,
            secret_text_file,
        } => {
            let source = match (secret_file, secret_text_file) {
                (Some(path), _) => Some(Source {
                    path,
                    form: Form::Base64,
                }),
                (None, Some(path)) => Some(Source {
                    path,
                    form: Form::Text,
                }),
                (None, None) => None,
            };
            add(
                roots,
                &name,
                algorithm,
                source.as_ref(),
                std::io::stdin().as_fd(),
                std::io::stdout().as_fd(),
            )
        }
        TsigCommand::Remove { name } => remove(roots, &name),
    };
    match told {
        Ok(Some(line)) => {
            println!("{line}");
            std::process::ExitCode::SUCCESS
        }
        Ok(None) => std::process::ExitCode::SUCCESS,
        Err(stop) => {
            eprintln!("tadoru tsig: {}", stop.text);
            std::process::ExitCode::from(stop.code)
        }
    }
}

/// The key file of the state root that `bound` holds.
fn files_of(bound: &Bound) -> Result<Files, Stop> {
    let files = bound.files();
    #[cfg(test)]
    super::secret::FILES_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook(&files);
        }
    });
    files
}

/// List the keys: one line for each, with each setting of the active configuration that names
/// it, or `no TSIG key`. A configuration that does not read lists the keys after the words of the
/// fault, and ends with 1.
pub(crate) fn list(roots: &Roots) -> Told {
    let bound = match Bound::open(roots, "tadoru tsig list")? {
        Taken::Stopped(bound) => bound,
        Taken::Running(online) => return online::list(online),
    };
    let held = files_of(&bound)?.tsig().read();
    let uses = uses_of(&bound, roots);
    drop(bound);
    let file = match held {
        Held::Unset => KeyFile::new(),
        Held::Set(file) => file,
        Held::Unreadable(fault) => {
            return Err(Stop::failed(format!(
                "{}. Each change of the keys refuses until the file reads again",
                unreadable(fault)
            )));
        }
    };
    match uses {
        Ok(_) if file.is_empty() => Ok(Some(String::from("no TSIG key"))),
        Ok(uses) => Ok(Some(
            file.iter()
                .map(|key| line(key, &uses))
                .collect::<Vec<_>>()
                .join("\n"),
        )),
        // A configuration that does not read is a fault whatever the key file holds, also where it
        // holds no key: the next start meets it too.
        Err(why) if file.is_empty() => Err(Stop::failed(format!(
            "the settings that name the keys are not known: {why}. The key file holds no key"
        ))),
        Err(why) => {
            let none = config::tsig_uses::KeyUses::default();
            let lines: Vec<String> = file.iter().map(|key| line(key, &none)).collect();
            Err(Stop::failed(format!(
                "the settings that name the keys are not known: {why}. The keys, with no \
                 setting:\n{}",
                lines.join("\n")
            )))
        }
    }
}

/// The settings of the active configuration of the root that `bound` holds that name each key,
/// or the words of why they do not read. No active configuration names no key.
fn uses_of(bound: &Bound, roots: &Roots) -> Result<config::tsig_uses::KeyUses, String> {
    let active = bound.active_reader(roots).map_err(|unread| match unread {
        Unread::Held(stop) => stop.text,
        Unread::Read(problem) => format!("the active configuration does not read: {problem}"),
    })?;
    let Some((manager, revision)) = &active.active else {
        return Ok(config::tsig_uses::KeyUses::default());
    };
    let uses = config::tsig_uses::KeyUses::of_generation(manager, *revision).map_err(|error| {
        format!(
            "the active configuration does not read: {}",
            active.shown(&error.to_string())
        )
    })?;
    active.proven(roots).map_err(|stop| stop.text)?;
    Ok(uses)
}

/// The line of one key of the list, with each setting of `uses` that names it.
fn line(key: &FileKey, uses: &config::tsig_uses::KeyUses) -> String {
    let mut line = listed(
        &presented(key.name()),
        key.algorithm(),
        key.secret_octets(),
        key.made(),
        key.created_at(),
    );
    for used in uses.of_key(key.name()) {
        let zone = used.zone.as_ref().map(zone::ZoneId::as_str);
        line.push_str(&format!(", used by {}", placed(zone, &used.setting)));
    }
    line
}

/// Where a setting that names a key is: in the `zone.toml` of `zone`, or in `server.toml`.
pub(crate) fn placed(zone: Option<&str>, setting: &str) -> String {
    match zone {
        Some(zone) => format!("zone {zone} at {setting}"),
        None => format!("server.toml at {setting}"),
    }
}

/// The line of one key: its name, its algorithm, the length of its secret, whether the server
/// made it, and when it was added.
pub(crate) fn listed(
    name: &str,
    algorithm: TsigAlgorithm,
    octets: usize,
    made: bool,
    created_at: u64,
) -> String {
    let made = match made {
        true => "made by the server",
        false => "given",
    };
    format!(
        "{name}: {}, {octets} octets, {made}, added {}",
        algorithm.name(),
        super::blocklist_status::when(i64::try_from(created_at).unwrap_or(i64::MAX))
    )
}

/// The words of a key file that does not read: its word, and its sentence.
fn unreadable(fault: TsigFileFault) -> String {
    format!("the key file does not read ({}): {fault}", fault.word())
}

/// The refusal of a key of `algorithm` with no secret: no secret is made for it.
fn made_for_old(algorithm: TsigAlgorithm) -> Stop {
    Stop::failed(format!(
        "nothing changed: no secret is made for {}, which takes the secret of the old peer. Give \
         it with --secret-file or --secret-text-file",
        algorithm.name()
    ))
}

/// Add the key `name` of `algorithm`, with the secret of `source`, or a secret that is made where
/// it is `None`. `input` is standard input, for `-`, and `out` is where the clause of a made secret
/// goes.
pub(crate) fn add(
    roots: &Roots,
    name: &KeyName,
    algorithm: TsigAlgorithm,
    source: Option<&Source>,
    input: BorrowedFd<'_>,
    out: BorrowedFd<'_>,
) -> Told {
    if source.is_none()
        && matches!(
            algorithm,
            TsigAlgorithm::HmacSha1 | TsigAlgorithm::HmacSha1Trunc96
        )
    {
        return Err(made_for_old(algorithm));
    }
    // Read before the root is opened: a bad file stops the command with no lock taken, and no lock
    // is held while a pipe is read.
    let given = source
        .map(|source| read_secret(source, input))
        .transpose()?;
    let shown = name.presented();
    let bound = match Bound::open(roots, &format!("tadoru tsig add {shown}"))? {
        Taken::Stopped(bound) => bound,
        Taken::Running(online) => {
            return online::add(
                online,
                name,
                algorithm,
                given.as_ref().map(GivenSecret::expose),
                out,
            );
        }
    };
    let file = files_of(&bound)?.tsig();
    let mut keys = base(file.read())?;
    let (key, made) = match &given {
        Some(octets) => (
            FileKey::new(&name.0, algorithm, octets.expose(), now(), false)
                .map_err(|problem| Stop::failed(format!("nothing changed: {problem}")))?,
            None,
        ),
        None => {
            let (key, made) =
                FileKey::make(&name.0, algorithm, now()).map_err(|refused| match refused {
                    NotMade::Old(algorithm) => made_for_old(algorithm),
                    NotMade::Key(problem) => Stop::failed(format!("nothing changed: {problem}")),
                })?;
            (key, Some(made))
        }
    };
    drop(given);
    let octets = key.secret_octets();
    keys.add(key).map_err(|refused| match refused {
        TsigNotAdded::Duplicate => Stop::failed(format!(
            "nothing changed: a key of the name {shown} is in place, in some case. Remove it \
             first to replace it"
        )),
        TsigNotAdded::TooMany => Stop::failed(format!(
            "nothing changed: the key file holds {} keys, the most it takes. Remove one first",
            tadoru_core::TsigKeys::MAX
        )),
    })?;
    let outcome = file.write(&keys);
    drop(keys);
    drop(bound);
    match outcome {
        Outcome::Committed { synced, .. } => {
            let line = match &made {
                // The only copy of the secret: it goes out even where the sync failed.
                Some(made) => match write_clause(out, &shown, algorithm, made) {
                    Ok(()) => None,
                    Err(error) => {
                        return Err(Stop::failed(format!(
                            "the key {shown} is added, and its secret did not reach standard \
                             output: {error}. Remove the key and make it again"
                        )));
                    }
                },
                None => Some(added(&shown, algorithm, octets)),
            };
            match synced {
                Ok(()) => Ok(line),
                Err(failed) => Err(Stop::failed(format!(
                    "the key {shown} is in place, and a crash can still lose it: {failed}. After \
                     a crash, `tadoru tsig list` shows whether it is there. Where it is gone, add \
                     it again"
                ))),
            }
        }
        Outcome::Uncommitted(failed) => Err(Stop::failed(unchanged(&roots.state.path, failed))),
        Outcome::Unknown(failed) => Err(Stop::failed(not_known_added(
            &shown,
            made.is_some(),
            &failed.to_string(),
        ))),
    }
}

/// The words of an add whose result is not known, with why. A secret that was made for it is lost.
fn not_known_added(shown: &str, made: bool, why: &str) -> String {
    let again = match made {
        true => {
            "The secret that was made is lost: where the list shows the key, remove it and make it \
             again"
        }
        false => "Where it is not there, run this again",
    };
    format!(
        "it is not known whether the key {shown} was added: {why}. `tadoru tsig list` shows \
         whether it is there. {again}"
    )
}

/// The line of a key that was added with a secret that was given.
pub(crate) fn added(shown: &str, algorithm: TsigAlgorithm, octets: usize) -> String {
    format!(
        "the key {shown} is added: {}, {octets} octets",
        algorithm.name()
    )
}

/// Remove the key `name`, in any case.
pub(crate) fn remove(roots: &Roots, name: &KeyName) -> Told {
    let shown = name.presented();
    let bound = match Bound::open(roots, &format!("tadoru tsig remove {shown}"))? {
        Taken::Stopped(bound) => bound,
        Taken::Running(online) => return online::remove(online, name),
    };
    let file = files_of(&bound)?.tsig();
    let mut keys = base(file.read())?;
    // The uses before the key, as the route reads them: a name that a rule names is in use, held
    // or not. The lock of the root is held, so no revision lands between this read and the write.
    // A configuration that does not read refuses the remove: a key in use is never removed unseen.
    let uses = uses_of(&bound, roots).map_err(|why| {
        Stop::failed(format!(
            "nothing changed: whether a setting names the key {shown} is not known: {why}"
        ))
    })?;
    let named = uses.of_key(&name.0);
    if !named.is_empty() {
        let places: Vec<String> = named
            .iter()
            .map(|used| placed(used.zone.as_ref().map(zone::ZoneId::as_str), &used.setting))
            .collect();
        return Err(Stop::failed(format!(
            "nothing changed: the active configuration names the key {shown}, at {}. Take the key \
             out of each setting first",
            places.join(", ")
        )));
    }
    if keys.remove(&name.0).is_none() {
        return Err(Stop::failed(format!(
            "nothing changed: no key has the name {shown}, in any case. `tadoru tsig list` names \
             each key"
        )));
    }
    let outcome = file.write(&keys);
    drop(keys);
    drop(bound);
    match outcome {
        Outcome::Committed { synced: Ok(()), .. } => {
            Ok(Some(format!("the key {shown} is removed")))
        }
        Outcome::Committed {
            synced: Err(failed),
            ..
        } => Err(Stop::failed(format!(
            "the key {shown} is removed, and a crash can still bring it back: {failed}. Run this \
             again"
        ))),
        Outcome::Uncommitted(failed) => Err(Stop::failed(unchanged(&roots.state.path, failed))),
        Outcome::Unknown(failed) => Err(Stop::failed(format!(
            "it is not known whether the key {shown} was removed: {failed}. Run this again: the \
             same change run again ends in the same state"
        ))),
    }
}

/// The keys that a change starts from. A file that does not read is refused: a write would
/// replace keys that this command cannot see.
fn base(held: Held) -> Result<KeyFile, Stop> {
    match held {
        Held::Unset => Ok(KeyFile::new()),
        Held::Set(file) => Ok(file),
        Held::Unreadable(fault) => Err(Stop::failed(format!(
            "nothing changed: {}. A change would replace keys that this command cannot see. Fix \
             the file, then run this again",
            unreadable(fault)
        ))),
    }
}

/// The words of a change that did not take, under the state root `state_root`.
fn unchanged(state_root: &Path, failed: Failed) -> String {
    match failed {
        Failed {
            step: Step::Rename,
            cause: Cause::System(Some(code)),
        } if code == Errno::ISDIR.raw_os_error() => {
            let at = state_root.join("secrets/tsig/keys.toml");
            let away = state_root.join("keys.toml.moved");
            format!(
                "nothing changed: a directory stands at {}, and this command does not remove a \
                 directory. With the server stopped, move it away as this account, as in `mv {} \
                 {}`, then run this again",
                at.display(),
                at.display(),
                away.display()
            )
        }
        Failed {
            cause: Cause::Judged(_),
            ..
        } => format!(
            "nothing changed: {failed}. Nothing here changes the owner or the mode of a directory \
             of the secrets: fix it as the troubleshooting page says for a secret of the node \
             that is unreadable, then run this again"
        ),
        Failed { .. } => format!("nothing changed: {failed}"),
    }
}

/// The time of now, in seconds since the Unix epoch.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The `key` clause of a secret that was made, which BIND and many servers read:
///
/// ```text
/// key "xfr.example.com" {
///     algorithm hmac-sha256;
///     secret "<base64>";
/// };
/// ```
///
/// Built in one buffer of its exact length, wiped at its drop.
pub(crate) fn clause(shown: &str, algorithm: TsigAlgorithm, secret: &str) -> Zeroizing<Vec<u8>> {
    let parts: [&[u8]; 7] = [
        b"key \"",
        shown.as_bytes(),
        b"\" {\n    algorithm ",
        algorithm.name().as_bytes(),
        b";\n    secret \"",
        secret.as_bytes(),
        b"\";\n};\n",
    ];
    let mut text = Zeroizing::new(Vec::with_capacity(
        parts.iter().map(|part| part.len()).sum(),
    ));
    for part in parts {
        text.extend_from_slice(part);
    }
    text
}

/// Write the clause of `made` to `out`, straight to the descriptor.
fn write_clause(
    out: BorrowedFd<'_>,
    shown: &str,
    algorithm: TsigAlgorithm,
    made: &MadeSecret,
) -> std::io::Result<()> {
    write_all(out, &clause(shown, algorithm, made.expose()))
}

/// Write all of `bytes` to `out`, with no buffer between.
pub(crate) fn write_all(out: BorrowedFd<'_>, mut bytes: &[u8]) -> std::io::Result<()> {
    while !bytes.is_empty() {
        match rustix::io::write(out, bytes) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(written) => bytes = &bytes[written..],
            Err(Errno::INTR) => {}
            Err(errno) => return Err(errno.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "tests/tsig.rs"]
mod tests;
