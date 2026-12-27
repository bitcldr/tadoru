//! `tadoru zone signing import` and `tadoru zone signing on --new-key`: a key file with the server
//! stopped, under the lock of the state root.
//!
//! A private key comes from a file or from standard input, straight from the descriptor into the one
//! wiped buffer of [`Import`]. It is read after each look that needs no key, so a server that runs and a
//! restore that did not finish leave the input as it is. No text here has an octet of it.

use std::io::Write;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::Path;
use std::sync::Arc;

use config::{CommandError, KeyImport, KeyOutcome, SignChoice, SignOn, SignOnError};
use front::secrets::DnssecFiles;
use rustix::fs::{FileType, Mode, OFlags};
use serde_json::Value;
use signer::{Import, ImportError, SigningAlgorithm};
use state::Owner;
use tadoru_core::rights::Authority;
use zone::signed_file::Denial;
use zone::{PolicyAlgorithm, ZoneId};

use super::zone_signing::{lines, shown_of};
use super::{acting, command_id_of, restore_finished, whoami, zone_id};
use crate::cli::tsig::input::no_terminal;
use crate::cli::{Roots, claim, open};

/// What an import says where another process holds the state root.
const IMPORT_WAY_OUT: &str = "Stop the process that holds it, which is usually the server. Run this \
                              again, and start the server afterwards. Nothing was read from the key";

/// The same for `on`, which has no way over the socket yet.
const ON_WAY_OUT: &str = "In this version the command works with the server stopped alone, and only for \
                          a held name, with --new-key. Stop the process that holds the state root, \
                          which is usually the server, and run this again";

/// What a build says that signs no zone.
const CLOSED: &str = "this version cannot sign zones yet, so it takes no key and makes none. Nothing was \
                      read and nothing changed";

/// The algorithm of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum KeyAlgorithm {
    /// ECDSA P-256 with SHA-256, the default.
    Ecdsap256sha256,
    /// Ed25519.
    Ed25519,
    /// RSA with SHA-256. This server makes no such key, so import one.
    Rsasha256,
}

impl KeyAlgorithm {
    const fn of_key(self) -> SigningAlgorithm {
        match self {
            Self::Ecdsap256sha256 => SigningAlgorithm::EcdsaP256Sha256,
            Self::Ed25519 => SigningAlgorithm::Ed25519,
            Self::Rsasha256 => SigningAlgorithm::RsaSha256,
        }
    }

    const fn of_policy(self) -> PolicyAlgorithm {
        match self {
            Self::Ecdsap256sha256 => PolicyAlgorithm::EcdsaP256Sha256,
            Self::Ed25519 => PolicyAlgorithm::Ed25519,
            Self::Rsasha256 => PolicyAlgorithm::RsaSha256,
        }
    }
}

/// How the zone proves that a name is not there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum DenialKind {
    /// NSEC records, the default.
    Nsec,
    /// NSEC3 records.
    Nsec3,
}

/// The settings that `on` asks for. The table `[signing]` of a held zone must have them already.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::Args)]
pub struct Settings {
    /// The algorithm of the key.
    #[arg(long, value_enum)]
    algorithm: Option<KeyAlgorithm>,
    /// How the zone proves that a name is not there.
    #[arg(long, value_enum)]
    denial: Option<DenialKind>,
    /// How many days a signature lasts, from 14 to 90.
    #[arg(long, value_name = "DAYS", value_parser = clap::value_parser!(u16).range(14..=90))]
    signature_days: Option<u16>,
    /// Make a new key also where a key file is in its place, and keep that file under another name.
    #[arg(long)]
    new_key: bool,
}

/// A state root whose lock this process holds, for a change of a key file.
struct Stopped<'a> {
    roots: &'a Roots,
    id: ZoneId,
    owner: Arc<Owner>,
    manager: config::ConfigManager,
}

impl<'a> Stopped<'a> {
    /// The looks that come before a key: the build, the lock and the mark of a restore.
    fn open(roots: &'a Roots, zone: &str, way_out: &str) -> Result<Self, String> {
        let id = zone_id(zone)?;
        open_here(settings::zones::signing_is_open())?;
        let owner = Arc::new(claim(roots, way_out)?);
        restore_finished(roots)?;
        let keys = DnssecFiles::opener(Arc::clone(&owner));
        Ok(Self {
            roots,
            id,
            manager: config::with_key_files(open(roots)?, keys),
            owner,
        })
    }

    fn by() -> config::By {
        let origin = config::ChangeOrigin::Api { user: whoami() };
        // Who can take this lock can read and write each key file.
        (origin, Authority::Socket, acting())
    }

    fn command(&self, verb: &str) -> Result<config::CommandId, String> {
        command_id_of(verb, &self.id, state::backup::now().value())
    }

    /// The text of the change `done`, with the signing of the zone as `show` prints it.
    fn says(self, done: (KeyOutcome, Option<String>)) -> Result<String, String> {
        let first = outcome(&self.id, done)?;
        // The read opens the state root again.
        drop(self.manager);
        let shown = shown_of(self.roots, &self.id, &self.owner);
        Ok(
            match shown.ok().and_then(|now| Some((next(&now)?, lines(&now)?))) {
                Some((next, lines)) => format!("{first}\n{}\n{next}", lines.join("\n")),
                None => format!(
                    "{first}\nThe signing of the zone did not read. Run `tadoru zone signing show {}`",
                    self.id
                ),
            },
        )
    }
}

fn open_here(is_open: bool) -> Result<(), String> {
    match is_open {
        true => Ok(()),
        false => Err(String::from(CLOSED)),
    }
}

/// Give the zone the key of `file`, or of `input` for `-`. A line for the person that is no result goes to
/// `notes`.
pub(super) fn import(
    roots: &Roots,
    zone: &str,
    file: &Path,
    algorithm: Option<KeyAlgorithm>,
    input: BorrowedFd<'_>,
    notes: &mut dyn Write,
) -> Result<String, String> {
    let stopped = Stopped::open(roots, zone, IMPORT_WAY_OUT)?;
    let key = read_key(file, input, notes)?;
    let import = KeyImport {
        zone: stopped.id.clone(),
        key,
        algorithm: algorithm.map(KeyAlgorithm::of_key),
        may_replace: true,
    };
    let command = stopped.command("signing-import")?;
    let done = stopped
        .manager
        .stopped()
        .import_key(&command, &Stopped::by(), import)
        .map_err(|why| refusal(&stopped.id, why))?;
    stopped.says((done.key, done.problem))
}

/// Make a new key for a held zone. Each other way to turn signing on makes signatures, so it needs a
/// server.
pub(super) fn on(roots: &Roots, zone: &str, asks: Settings) -> Result<String, String> {
    let stopped = Stopped::open(roots, zone, ON_WAY_OUT)?;
    let on = SignOn {
        zone: stopped.id.clone(),
        algorithm: choice(asks.algorithm.map(KeyAlgorithm::of_policy)),
        denial: choice(asks.denial.map(|denial| match denial {
            DenialKind::Nsec => Denial::Nsec,
            DenialKind::Nsec3 => Denial::Nsec3,
        })),
        signature_days: choice(asks.signature_days),
        new_key: asks.new_key,
        may_replace: true,
    };
    let command = stopped.command("signing-on")?;
    let done = stopped
        .manager
        .stopped()
        .turn_on(&command, &Stopped::by(), &on, state::backup::now())
        .map_err(|why| refusal(&stopped.id, why))?;
    stopped.says((done.key, done.problem))
}

fn choice<T>(asked: Option<T>) -> SignChoice<T> {
    asked.map_or(SignChoice::Keep, SignChoice::Is)
}

/// The words of a change that was not made, or that did not come to its end.
fn refusal(id: &ZoneId, why: SignOnError) -> String {
    match why {
        SignOnError::NotOpen => String::from(CLOSED),
        // Only the change of this command gets here open. Each earlier one is refused by its own words.
        SignOnError::Command(CommandError::NotSettled { .. }) => format!(
            "it is not known if the key of the zone {id} came into its place. Start the server, which \
             ends the change, then run `tadoru zone signing show {id}`"
        ),
        why => format!("nothing changed: {why}"),
    }
}

/// The line on the key, or why it is not in its place.
fn outcome(id: &ZoneId, (key, problem): (KeyOutcome, Option<String>)) -> Result<String, String> {
    let why = problem.as_deref().unwrap_or("the ledger has no reason");
    match key {
        KeyOutcome::Made { tag, retired, .. } => {
            let mut said = format!("zone {id}: the key {tag} is in its place");
            if let Some(retired) = retired {
                said.push_str(&format!(
                    "\nThe key file of before is now secrets/dnssec/{id}/{retired} in the state \
                     directory. The parent zone can name its key, so keep it. Nothing deletes it, and no \
                     backup has it"
                ));
            }
            if let Some(problem) = problem {
                said.push_str(&format!("\nNot all of the change came: {problem}"));
            }
            said.push_str("\nFrom now on a backup needs a passphrase, because it takes the key");
            Ok(said)
        }
        KeyOutcome::InPlaceBefore => Ok(format!(
            "zone {id}: this key is in its place already, so nothing changed"
        )),
        KeyOutcome::NotInPlace => Err(format!("the key did not come into its place: {why}")),
        KeyOutcome::NotKnown => Err(format!(
            "it is not known if the key came into its place: {why}. Run `tadoru zone signing show {id}`"
        )),
    }
}

/// What the person does next, by the signing that `now` shows.
fn next(now: &Value) -> Option<String> {
    let apex = now.get("name")?.as_str()?;
    Some(match now.get("state")?.as_str()? {
        "held" => format!(
            "The name is still held. Start the server, then compare the DS record with the ones of the \
             parent zone. After that run `tadoru zone signing override {apex} --serve`"
        ),
        _ => String::from(
            "The key signs nothing until the signing of the zone is on. Start the server",
        ),
    })
}

/// Where the key is read from, in words.
fn source(file: &Path) -> String {
    match is_input(file) {
        true => String::from("standard input"),
        false => format!("the key file {}", file.display()),
    }
}

fn is_input(file: &Path) -> bool {
    file == Path::new("-")
}

/// The key of `file`, or of `input` for `-`.
fn read_key(file: &Path, input: BorrowedFd<'_>, notes: &mut dyn Write) -> Result<Import, String> {
    let source = source(file);
    let failed = |what: &str, errno: rustix::io::Errno| {
        let error = std::io::Error::from(errno);
        format!("nothing changed: {source} could not be {what}: {error}")
    };
    // A descriptor of its own, because the standard input of the library has a buffer that nobody wipes.
    let descriptor = match is_input(file) {
        true => rustix::io::fcntl_dupfd_cloexec(input, 0).map_err(|errno| failed("read", errno))?,
        false => {
            let flags = OFlags::RDONLY | OFlags::NOCTTY | OFlags::CLOEXEC;
            rustix::fs::open(file, flags, Mode::empty()).map_err(|errno| failed("opened", errno))?
        }
    };
    no_terminal(
        descriptor.as_fd(),
        &source,
        "tadoru zone signing import ZONE --key-file - < key.pem",
    )?;
    let stat = rustix::fs::fstat(&descriptor).map_err(|errno| failed("read", errno))?;
    if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile && stat.st_mode & 0o077 != 0 {
        let _ = writeln!(
            notes,
            "note: other users of this host can have access to {source}. Delete that copy after the import"
        );
    }
    Import::read_from(&mut std::fs::File::from(descriptor))
        .map_err(|why| format!("nothing changed: {source} gives no key: {}", unread(&why)))
}

/// Why an input gives no key, with what makes it one.
fn unread(why: &ImportError) -> String {
    let way = match why {
        ImportError::Unread(_) => "Make sure that this user can read it, then run this again",
        ImportError::TooLarge | ImportError::MoreThanOne => {
            "Give a file with the private key alone"
        }
        ImportError::NotAKey => {
            "Give the private key as `openssl genpkey` writes it. A key file of BIND has another form, \
             and this server does not read it"
        }
        ImportError::Encrypted => {
            "Take the encryption off: openssl pkcs8 -in old.pem -out key.pem. Delete key.pem after the \
             import"
        }
        ImportError::OtherForm => {
            "Where it is an EC PRIVATE KEY or an RSA PRIVATE KEY, change its form: openssl pkcs8 -topk8 \
             -nocrypt -in old.pem -out key.pem. Delete key.pem after the import"
        }
        ImportError::Key(_) => "If it is a key of another algorithm, name it with --algorithm",
    };
    format!("{why}. {way}")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "tests/zone_key.rs"]
mod tests;
