//! `tadoru zone signing import`, `on` and `off`. With the server stopped, the first two change a key
//! file under the lock of the state root. While it runs, each asks it over the socket ([`online`]).
//!
//! A private key comes from a file or from standard input, straight from the descriptor into one wiped
//! buffer. It is read after each look that needs no key, so a refusal of such a look leaves the input as
//! it is. No text here has an octet of it.

use std::io::{Read as _, Write};
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::Path;
use std::sync::Arc;

use config::{CommandError, KeyImport, KeyOutcome, SignChoice, SignOn, SignOnError};
use front::secrets::DnssecFiles;
use rustix::fs::{FileType, Mode, OFlags};
use serde_json::Value;
use signer::{Import, ImportError, SigningAlgorithm};
use state::{EndsMark, Owner};
use tadoru_core::rights::Authority;
use zeroize::Zeroizing;
use zone::signed_file::Denial;
use zone::{PolicyAlgorithm, ZoneId};

use super::zone_signing::{WAY_OUT, lines, shown_of};
use super::{acting, command_id_of, restore_finished, whoami, zone_id};
use crate::cli::secret::{euid, refusal_of_root, server_of_root};
use crate::cli::tsig::input::no_terminal;
use crate::cli::zone_change::Waits;
use crate::cli::{Roots, answering, claim, open};

mod online;
pub(super) use online::settled;

/// What an import says where another process holds the state root and no server answers.
const IMPORT_WAY_OUT: &str = "Wait until the other command ends or the server answers, then run this \
                              again. Nothing was read from the key";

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

/// The settings that `on` asks for. One that is not given stays as `zone.toml` has it. The table `[signing]`
/// of a held zone must have them already.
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
    /// Say that the DS record of each earlier key of the name is gone from the parent zone and from each
    /// cache. MARK is in the refusal that lists the earlier ends of the signing, and it is for these ends
    /// alone. Look at the parent zone and wait first, as that refusal says.
    #[arg(long, value_name = "MARK", value_parser = mark)]
    old_ds_is_gone: Option<EndsMark>,
}

fn mark(text: &str) -> Result<EndsMark, String> {
    EndsMark::from_text(text).ok_or_else(|| {
        String::from(
            "a mark has 32 hex digits in lower case. Copy it from the refusal of this command",
        )
    })
}

#[cfg(all(test, debug_assertions))]
impl Settings {
    /// Whether `--new-key` is the one setting that is asked.
    pub fn is_new_key_alone(self) -> bool {
        self == Self {
            algorithm: None,
            denial: None,
            signature_days: None,
            new_key: true,
            old_ds_is_gone: None,
        }
    }
}

/// A state root whose lock this process holds, for a change of a key file.
struct Stopped<'a> {
    roots: &'a Roots,
    id: ZoneId,
    owner: Arc<Owner>,
    manager: config::ConfigManager,
}

impl<'a> Stopped<'a> {
    /// The looks that come before a key: the build, the owner of the state root, the lock and the mark of a
    /// restore. `command` is the command, for the example of a refusal.
    fn open(
        roots: &'a Roots,
        zone: &str,
        (command, way_out): (&str, &str),
    ) -> Result<Self, String> {
        let id = zone_id(zone)?;
        is_open()?;
        // Another user would make the directories of the secrets its own, and the server opens none of them.
        refusal_of_root(&roots.state.path, command)?;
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
        let is_whole = done.1.is_none();
        let first = outcome(&self.id, done)?;
        // The read opens the state root again.
        drop(self.manager);
        let shown = shown_of(self.roots, &self.id, &self.owner);
        let said = match shown.ok().and_then(|now| Some((next(&now)?, lines(&now)?))) {
            Some((next, lines)) => format!("{first}\n{}\n{next}", lines.join("\n")),
            None => format!(
                "{first}\nThe signing of the zone did not read. Run `tadoru zone signing show {}`",
                self.id
            ),
        };
        ended(&self.id, said, is_whole)
    }
}

/// The end of a change whose key is in its place. Where not all of it came, that is a failure, so a script
/// stops there.
pub(super) fn ended(id: &ZoneId, said: String, is_whole: bool) -> Result<String, String> {
    match is_whole {
        true => Ok(said),
        false => Err(format!(
            "{said}\nThis is no success, because not all of the change came. Run `tadoru zone signing show \
             {id}`, which says what stands now"
        )),
    }
}

/// Whether this build can sign, for a caller that has not looked at any file yet.
pub(super) fn is_open() -> Result<(), String> {
    open_here(settings::zones::signing_is_open())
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
    let id = zone_id(zone)?;
    is_open()?;
    if answering(roots)?.is_some() {
        return online::import(
            &mut || server_of_root(roots).map_err(|stop| stop.text),
            &id,
            algorithm,
            || octets(file, input, notes),
            Waits::RUN,
            &mut |note| eprintln!("tadoru zone signing import: {note}"),
        );
    }
    let stopped = Stopped::open(
        roots,
        zone,
        (
            "tadoru zone signing import ZONE --key-file key.pem",
            IMPORT_WAY_OUT,
        ),
    )?;
    let key = read_key(file, input, notes)?;
    let import = KeyImport {
        zone: stopped.id.clone(),
        key,
        algorithm: algorithm.map(KeyAlgorithm::of_key),
        may_replace: true,
        first_write: None,
    };
    let command = stopped.command("signing-import")?;
    let done = stopped
        .manager
        .stopped()
        .import_key(&command, &Stopped::by(), import)
        .map_err(|why| refusal(&stopped.id, why))?;
    stopped.says((done.key, done.problem))
}

/// Turn the signing of the zone on, over the socket of the server that runs. With the server stopped this
/// makes a new key for a held zone alone, because each other way makes signatures.
pub(super) fn on(roots: &Roots, zone: &str, asks: Settings) -> Result<String, String> {
    let id = zone_id(zone)?;
    is_open()?;
    if let Some(server) = answering(roots)? {
        return online::on(&server, &id, asks, Waits::RUN, &mut |note| {
            eprintln!("tadoru zone signing on: {note}");
        });
    }
    let stopped = Stopped::open(
        roots,
        zone,
        ("tadoru zone signing on ZONE --new-key", WAY_OUT),
    )?;
    let on = SignOn {
        old_ds_is_gone: asks.old_ds_is_gone,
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

/// Turn the signing of the zone off, over the socket of the server that runs. It has no way with the server
/// stopped: the end of a signing rests on what the running server saw of the parent zone.
pub(super) fn off(roots: &Roots, zone: &str) -> Result<String, String> {
    let id = zone_id(zone)?;
    let Some(server) = answering(roots)? else {
        return Err(String::from(
            "no server answers, and only the running server can end a signing, because it has what it saw of \
             the parent zone. Nothing changed. Start the server, and run this again",
        ));
    };
    online::off(&server, &id)
}

fn choice<T>(asked: Option<T>) -> SignChoice<T> {
    asked.map_or(SignChoice::Keep, SignChoice::Is)
}

/// The words of a change that was not made, or that did not come to its end.
fn refusal(id: &ZoneId, why: SignOnError) -> String {
    let not_known = || {
        format!(
            "it is not known if the key of the zone {id} came into its place. Start the server, which \
             ends the change, then run `tadoru zone signing show {id}`"
        )
    };
    match why {
        SignOnError::NotOpen => String::from(CLOSED),
        // Only the change of this command gets here open. Each earlier one is refused by its own words.
        SignOnError::Command(CommandError::NotSettled { .. }) => not_known(),
        // The read of the answer can fail after the key came, and nothing here says when it was.
        SignOnError::Command(why @ CommandError::Storage(_)) => {
            // A start ends the change only where the store reads, so this promises no end.
            format!(
                "it is not known if the key of the zone {id} came into its place, because the store \
                 of the state does not read: {why}. Repair that first. Once the store reads again, \
                 start the server, then run `tadoru zone signing show {id}`"
            )
        }
        // The key of such a change can stay in its place.
        SignOnError::Command(CommandError::AlreadyFailed { problem, .. }) => format!(
            "the change failed: {problem}. Run `tadoru zone signing show {id}`, which says which key is \
             in its place"
        ),
        SignOnError::NeedsServer => format!(
            "nothing changed: the name of the zone {id} is not held, so turning its signing on makes \
             signatures, and only the running server makes these. Start the server, and run this again"
        ),
        // It says itself that nothing is known.
        why @ SignOnError::NotKnown(_) => why.to_string(),
        why => format!("nothing changed: {why}"),
    }
}

/// The line on the key, or why it is not in its place.
fn outcome(id: &ZoneId, (key, problem): (KeyOutcome, Option<String>)) -> Result<String, String> {
    let why = problem.as_deref().unwrap_or("the ledger has no reason");
    match key {
        KeyOutcome::Made { tag, retired, .. } => {
            let mut said = in_place(id, tag.into(), retired.as_deref());
            if let Some(problem) = problem {
                said.push_str(&format!("\nNot all of the change came: {problem}"));
            }
            Ok(said)
        }
        KeyOutcome::InPlaceBefore => Ok(match problem {
            None => format!("zone {id}: this key is in its place already, so nothing changed"),
            Some(problem) => format!(
                "zone {id}: the key that was in its place stays\nNot all of the change came: {problem}"
            ),
        }),
        KeyOutcome::NotInPlace => Err(format!("the key did not come into its place: {why}")),
        KeyOutcome::NotKnown => Err(format!(
            "it is not known if the key came into its place: {why}. Run `tadoru zone signing show {id}`"
        )),
    }
}

/// The lines on a new key that is in its place, and on the key file of before.
fn in_place(id: &ZoneId, tag: u64, retired: Option<&str>) -> String {
    let mut said = format!("zone {id}: the key {tag} is in its place");
    if let Some(retired) = retired {
        said.push_str(&format!(
            "\nThe key file of before is now secrets/dnssec/{id}/{retired} in the state directory. The \
             parent zone can name its key, so keep it. Nothing deletes it, and no backup has it"
        ));
    }
    said.push_str("\nFrom now on a backup needs a passphrase, because it takes the key");
    said
}

/// What the person does next, by the signing that `now` shows.
fn next(now: &Value) -> Option<String> {
    let apex = now.get("name")?.as_str()?;
    Some(match now.get("state")?.as_str()? {
        "held" => held_steps(apex, false),
        "key_ready" | "not_signed" => String::from(
            "The key signs nothing until the signing of the zone is on. Start the server",
        ),
        // The key can be the one that signs the zone.
        _ => String::from("Start the server"),
    })
}

/// What a held name needs until it is served again. `runs` says that the server runs already.
fn held_steps(apex: &str, runs: bool) -> String {
    let start = match runs {
        true => "Then run",
        false => "Then start the server, and run",
    };
    format!(
        "The name is still held. Compare the DS record with the ones of the parent zone. If the parent has \
         a DS record of another key, delete that record there first. From the moment when each server of \
         the parent zone no longer has it, wait 7 days, or the TTL of that record and 3 days where that is \
         longer. Use the largest TTL that the old record had, because a resolver can still have it from \
         before a lower one. If a server of the parent shows the old record again, begin the wait again. Do \
         this also where the parent shows no DS record now and an old one went less than that \
         time ago. A resolver that cannot reach the servers can serve an old answer for up to three days \
         past its TTL. Where the parent had the DS record of this key alone for all of that time, no wait \
         is needed. {start} `tadoru zone signing override {apex} --serve`. Add the DS record of a new key \
         7 days after each server of the zone serves the new signed version, and not before"
    )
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
    Import::read_from(&mut opened(file, input, notes)?).map_err(|why| no_key(file, &why))
}

/// The octets of `file`, or of `input` for `-`, for the server, which reads the key in them.
fn octets(
    file: &Path,
    input: BorrowedFd<'_>,
    notes: &mut dyn Write,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut from = opened(file, input, notes)?;
    // One octet past the limit shows a longer input, and the buffer never grows.
    let mut octets = Zeroizing::new(vec![0; Import::MAX_OCTETS + 1]);
    let mut filled = 0;
    while filled < octets.len() {
        match from.read(&mut octets[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(no_key(file, &ImportError::Unread(error.kind()))),
        }
    }
    if filled > Import::MAX_OCTETS {
        return Err(no_key(file, &ImportError::TooLarge));
    }
    octets.truncate(filled);
    Ok(octets)
}

fn no_key(file: &Path, why: &ImportError) -> String {
    let source = source(file);
    format!("nothing changed: {source} gives no key: {}", unread(why))
}

/// `file`, or `input` for `-`, as a file to read from, after each look that needs no octet of it.
fn opened(
    file: &Path,
    input: BorrowedFd<'_>,
    notes: &mut dyn Write,
) -> Result<std::fs::File, String> {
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
    let is_of_others = stat.st_mode & 0o077 != 0 || stat.st_uid != euid();
    if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile && is_of_others {
        let _ = writeln!(
            notes,
            "note: other users of this host can have access to {source}. Delete that copy after the import"
        );
    }
    Ok(std::fs::File::from(descriptor))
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
