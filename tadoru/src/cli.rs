//! The command line of `tadoru`: a module for each command, and what the commands share: the ask
//! of a running server over its socket, the state root of a command with the server stopped, and
//! the lines that a command prints.

use std::io::Read;
use std::path::{Path, PathBuf};
use tadoru_core::Revision;

use clap::Subcommand;
use config::{ConfigManager, Owner, Payload, Roots};
use dns_proto::Serial;
use settings::list_import::{self, Pattern};

use crate::socket::{Answer, Running};

use blocklist_command::MAX_IMPORT_BYTES;

pub use acme_command::{AcmeCommand, acme};
pub use archive::{ArchiveCommand, archive};
pub use audit::{AuditArgs, audit};
pub use blocking::{BlockingCommand, blocking};
pub use blocklist_command::{BlocklistCommand, blocklist};
pub use cache_command::{CacheCommand, cache};
pub use config_command::{ConfigCommand, run};
pub use debug_bundle::debug_bundle;
pub use dig::{DigArgs, dig};
pub use health::health;
pub use regex_test::{regex_pattern, regex_running};
pub use rewrite::{RewriteStore, rewrite, selection_refusal};
pub use secret::{SecretCommand, secret};
pub use transfer::{TransferCommand, transfer};
pub use tsig::{TsigCommand, tsig};
pub use zone_command::{ZoneCommand, zone};

#[path = "cli/acme.rs"]
mod acme_command;
mod archive;
mod audit;
mod blocking;
#[path = "cli/blocklist.rs"]
mod blocklist_command;
mod blocklist_import;
mod blocklist_status;
#[path = "cli/cache.rs"]
mod cache_command;
#[path = "cli/config.rs"]
mod config_command;
mod config_validate;
mod debug_bundle;
mod dig;
mod health;
mod regex_test;
mod restore;
mod restore_claim;
mod restore_keys;
mod restore_lines;
mod restore_pkcs12;
mod restore_query_log;
mod restore_seeds;
mod restore_takeover;
mod restore_usable;
mod restore_watch;
mod restore_witness;
mod restore_zones;
mod rewrite;
mod secret;
mod transfer;
mod tsig;
mod watched;
mod witness;
mod zone_change;
// Named apart from the crate `zone`, which the files of `cli` reach as `zone::`.
#[path = "cli/zone.rs"]
mod zone_command;
mod zone_merge;

/// `zone journal settle-freeze` of zone `zone` with its two flags: the statement, made and printed,
/// or the message of the command. The flags come first, so neither and both refuse before
/// anything is read.
fn journal_settle_freeze(
    zone: &str,
    not_frozen: bool,
    frozen_at: Option<u32>,
    roots: impl FnOnce() -> Result<Roots, String>,
) -> Result<(), String> {
    let stated = config::stated_from_flags(not_frozen, frozen_at.map(Serial::new))
        .map_err(|refused| refused.to_string())?;
    let said = roots().and_then(|roots| witness::settle_freeze(&roots, zone, stated))?;
    print_lines(&said);
    Ok(())
}

/// Print each of `lines`.
fn print_lines(lines: &[String]) {
    for line in lines {
        println!("{line}");
    }
}

/// The state root of a command with the server stopped, held by a descriptor of its own: the
/// directory that the path names when the command starts, opened once, and named from then on
/// through the descriptor, so the configuration files, the password and the stores of files of
/// the command are those of one installation, whatever the path names later.
///
/// SQLite resolves the name through the descriptor to a path before it opens a database, the lock
/// of the claim and the ledger of the manager among them, so those two opens go by a path after
/// all. [`Held::verify`] checks, after them, that the path still names the directory of the
/// descriptor, and refuses before any request where it does not. The opens can already have written
/// to the databases of the root that the path named, and a path that is swapped away and back
/// between the open and the check is not caught.
struct Held {
    root: std::os::fd::OwnedFd,
    /// `roots`, with the state root named through the descriptor.
    roots: Roots,
    /// The state root as the command was given it, which its words name.
    given: std::path::PathBuf,
}

impl Held {
    fn open(roots: &Roots) -> Result<Self, String> {
        use std::os::fd::AsRawFd as _;
        // The roots are judged and made by their paths, as every command makes them, before the
        // one open of the state root that the command keeps. The lock of an older build is looked
        // for first, so its refusal makes and narrows no root. The claim looks again. A state root
        // that no start made refuses before any root is made, so the command makes no file there.
        state::owner::refuse_older(&roots.state.path).map_err(|error| error.to_string())?;
        crate::accounts::made_by_a_start(roots)?;
        config::make_roots(roots).map_err(|error| error.to_string())?;
        let root = rustix::fs::open(
            &roots.state.path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|errno| {
            format!(
                "{}: {}",
                roots.state.path.display(),
                std::io::Error::from(errno)
            )
        })?;
        // In a test build the root is moved to a number of 7 or more, whatever other threads hold.
        // A test sandbox refuses a file made under `/proc/self/fd/5` and `/proc/self/fd/6`
        // with "Permission denied", and which number a root gets depends on what the tests beside
        // it hold, so a test that asserts that a pass stored its list failed now and then. A server
        // does not run there, so the build of the server does not do this.
        #[cfg(test)]
        let root = rustix::io::fcntl_dupfd_cloexec(&root, 7).map_err(|errno| {
            format!(
                "{}: {}",
                roots.state.path.display(),
                std::io::Error::from(errno)
            )
        })?;
        let mut held = roots.clone();
        held.state.path = std::path::PathBuf::from(format!("/proc/self/fd/{}", root.as_raw_fd()));
        Ok(Self {
            root,
            roots: held,
            given: roots.state.path.clone(),
        })
    }

    /// Refuse where the path that the command was given no longer names the directory of the
    /// descriptor, after the opens of the databases that SQLite makes by a resolved path.
    fn verify(&self) -> Result<(), String> {
        let held = rustix::fs::fstat(&self.root)
            .map_err(|errno| format!("the state root: {}", std::io::Error::from(errno)))?;
        let named = rustix::fs::stat(&self.given).ok();
        match named {
            Some(named) if (named.st_dev, named.st_ino) == (held.st_dev, held.st_ino) => Ok(()),
            _ => Err(format!(
                "the state root moved while this ran: {} no longer names the directory that was \
                 opened, so its databases may be those of another installation. Nothing was sent",
                self.given.display()
            )),
        }
    }

    /// The files of the secrets of the held root, through a descriptor of their own.
    fn files(&self) -> Result<crate::secrets::Files, String> {
        rustix::io::fcntl_dupfd_cloexec(&self.root, 0)
            .map(crate::secrets::Files::at)
            .map_err(|errno| {
                format!(
                    "the state root could not be held: {}",
                    std::io::Error::from(errno)
                )
            })
    }

    /// `result`, with each path through the descriptor named by the path that the command was
    /// given.
    fn shown<T>(&self, result: Result<T, String>) -> Result<T, String> {
        let through = self.roots.state.path.display().to_string();
        result.map_err(|problem| problem.replace(&through, &self.given.display().to_string()))
    }
}

#[cfg(test)]
thread_local! {
    /// What a test runs after a stopped command read the routes of its proxy, and before it reads
    /// the password.
    pub(crate) static AFTER_THE_ROUTES: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// What a test runs after a stopped command opened its databases, and before it checks that
    /// the path of the state root still names the held directory.
    pub(crate) static AFTER_THE_OPENS: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn after_the_opens() {
    if let Some(hook) = AFTER_THE_OPENS.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
}

#[cfg(test)]
fn after_the_routes() {
    if let Some(hook) = AFTER_THE_ROUTES.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
}

/// The password of the outbound proxy in `secrets/node/` of the state root, as a request through
/// the proxy takes it: none where none is set, and unreadable where the file does not read, so no
/// request tries an empty password in its place. A command with the server stopped reads it under
/// the claim of the state root.
fn stored_proxy_password(held: &Held) -> Result<Option<outbound::Credential>, String> {
    let files = held.files()?;
    Ok(crate::outbound_ways::credential(
        &files.read(tadoru_core::NodeSecret::OutboundProxyPassword),
    ))
}

/// The `node.toml` of the running configuration: the active generation's, or the file in the
/// config root where no generation exists yet.
///
/// The config root only where no revision runs. Every revision holds a `node.toml`, so a running
/// one without it is damaged, and the checkout is not what runs. Review found the checkout read
/// in its place.
fn running_node(manager: &ConfigManager, roots: &Roots) -> Result<settings::Node, String> {
    let running = running_bytes(manager, settings::node::FILE)?;
    let current = manager
        .generations()
        .current()
        .map_err(|error| error.to_string())?;
    node_of(
        running,
        current.map(Revision::value),
        &roots.config.path.join(settings::node::FILE),
    )
}

/// The node settings from what the running revision holds for `node.toml`, or from `file` in
/// the config root where no revision runs. Apart from [`running_node`] so that a test can hand
/// it a running revision without the file, which no store this server writes can hold.
fn node_of(
    running: Option<Vec<u8>>,
    current: Option<u64>,
    file: &Path,
) -> Result<settings::Node, String> {
    match (running, current) {
        (Some(bytes), _) => {
            let text = String::from_utf8(bytes)
                .map_err(|_| String::from("the configuration that is running is not text"))?;
            let raw: settings::raw::Node =
                toml::from_str(&text).map_err(|error| format!("{}: {error}", file.display()))?;
            settings::Node::validate(raw, file).map_err(|error| error.to_string())
        }
        (None, Some(revision)) => Err(format!(
            "revision {revision} holds no {}, which every configuration holds. Roll back to a \
             revision that verifies, or restore from a backup",
            settings::node::FILE
        )),
        (None, None) => settings::Node::read(file).map_err(|error| error.to_string()),
    }
}

/// Say what happened, without a broken pipe deciding the outcome.
///
/// `println!` panics where standard output is gone, and this runs after the revision landed.
/// A revision that took must not be reported as a failure because nobody was listening.
/// Found by review.
fn say(what: std::fmt::Arguments) {
    use std::io::Write as _;

    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{what}");
}

/// Read at most `MAX_IMPORT_BYTES`, and refuse anything longer.
fn bounded(from: &mut impl Read, what: &str) -> Result<Vec<u8>, String> {
    bounded_to(from, what, MAX_IMPORT_BYTES)
}

/// The same, to `limit` bytes, the bound of the file the import becomes.
fn bounded_to(from: &mut impl Read, what: &str, limit: u64) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    from.take(limit.saturating_add(1))
        .read_to_end(&mut body)
        .map_err(|error| format!("{what}: {error}"))?;
    if body.len() as u64 > limit {
        return Err(format!(
            "{what} is more than {limit} bytes, which is what one file of its kind holds. Nothing \
             was imported"
        ));
    }
    Ok(body)
}

/// `was` or `were`, so a count of one reads as a sentence.
fn was_word(count: usize) -> &'static str {
    match count {
        1 => "was",
        _ => "were",
    }
}

/// The server on this runtime directory, when one is answering.
fn answering(roots: &Roots) -> Result<Option<Running>, String> {
    // One thread and one connection. A command line has no runtime of its own, and
    // building one for a single request is cheaper than making every caller async.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("this needs a runtime to reach the socket: {error}"))?;
    runtime.block_on(Running::on(&roots.runtime.path))
}

/// Run one request against a server, on a runtime of its own.
fn asking<T>(work: impl std::future::Future<Output = Result<T, String>>) -> Result<T, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("this needs a runtime to reach the socket: {error}"))?;
    runtime.block_on(work)
}

/// The revision that the entity tag `tag` of a read names, without its quotes: the digits before
/// the dot of `"<revision>.<record>"`, or the whole tag where an older server gave the revision
/// alone. The tag goes back to the server as it came, and only this reads into it.
fn revision_of_tag(tag: &str) -> Option<u64> {
    let tag = tag.trim_matches('"');
    tag.split_once('.')
        .map_or(tag, |(revision, _)| revision)
        .parse()
        .ok()
}

/// The revision in an `Applied` answer.
fn revision_of(body: &str) -> Option<u64> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()?
        .get("revision")?
        .as_u64()
}

/// What a subcommand ended as.
enum Outcome {
    Done,
    /// Failed, with a sentence for standard error.
    Failed(String),
    /// Failed, and the message is already where the caller wanted it.
    FailedQuietly,
}

impl Outcome {
    /// The problem, for a test that wants to read it.
    #[cfg(test)]
    fn problem(self) -> Option<String> {
        match self {
            Self::Done => None,
            Self::Failed(problem) => Some(problem),
            Self::FailedQuietly => Some(String::new()),
        }
    }
}

impl<E: std::fmt::Display> From<Result<(), E>> for Outcome {
    fn from(result: Result<(), E>) -> Self {
        match result {
            Ok(()) => Self::Done,
            Err(problem) => Self::Failed(problem.to_string()),
        }
    }
}

/// What the running generation holds for this file, if it holds it at all.
///
/// Bytes rather than text. Two files that differ only outside UTF-8 read back as
/// the same lossy string, and comparing those said "unchanged" about a change.
/// Found by review.
///
/// The one file, held to the manifest recorded for the revision (`file_of`), rather than
/// the whole generation. Review found the whole of it read for one file, and a damaged
/// file taken as what runs.
fn running_bytes(manager: &ConfigManager, name: &str) -> Result<Option<Vec<u8>>, String> {
    let Some(revision) = manager
        .generations()
        .current()
        .map_err(|error| error.to_string())?
    else {
        return Ok(None);
    };
    manager
        .file_of(revision, Path::new(name))
        .map_err(|error| error.to_string())
}

/// A key for one run of a command: `prefix`, then 16 random bytes as hex digits. It names no
/// change, and no message carries it.
fn random_key(prefix: &str) -> Result<String, String> {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| String::from("this system gave no random bytes for the key of this run"))?;
    Ok(format!(
        "{prefix}-{}",
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ))
}

/// The type of the problem document that `answer` carries, such as `/problems/zone-exists`.
fn problem_type(answer: &Answer) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(&answer.body)
        .ok()?
        .get("type")?
        .as_str()
        .map(str::to_owned)
}

/// Who is making the change, for the audit log.
///
/// The shell's idea of the user. An audit row saying `unknown` is more honest than one saying
/// `root` because that is who the process runs as.
fn whoami() -> String {
    std::env::var("SUDO_USER")
        .or_else(|_| std::env::var("USER"))
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

/// Who makes the change, for the audit: the real uid of the process as the kernel gives it, and the
/// name of [`whoami`] for a person who reads it, because the environment of the shell can set that.
fn acting() -> config::Acting {
    config::Acting::cli(witness::actor(), whoami())
}

fn unix_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Claim the state root, or say that the server has it.
///
/// `way_out` is the caller's own sentence about what to do instead, because the
/// answer differs per command. A configuration change has a path through the
/// running server and a restore has none, so one sentence for both told
/// somebody to use an API route that does not exist. Found by reading what the
/// command prints beside what `docs/server/cli.md` promises.
///
/// The lock file is opened with no create: only the start of the server and a restore make it
/// ([`claim_or_make`]), so a state root that no server took is refused, and gets no file.
///
/// Before the lock, the lock of an older build, then the state file: a state root that no start
/// made refuses here, so the command reads no standard input and opens no store.
///
/// A test build tries again for a moment while another process holds the lock, because a child
/// that another test forks holds a copy of every lock of the process until it runs its program.
pub(crate) fn claim(roots: &Roots, way_out: &str) -> Result<Owner, String> {
    state::owner::refuse_older(&roots.state.path).map_err(|error| error.to_string())?;
    crate::accounts::made_by_a_start(roots)?;
    worded(take_existing(&roots.state.path), way_out)
}

/// [`Owner::take_existing`], which every command line that takes the lock of the state root
/// itself uses, so a test build tries again for a moment in one place: a child that another test
/// forks holds a copy of every lock of the process until it runs its program.
fn take_existing(state_root: &Path) -> Result<Owner, state::StoreError> {
    #[cfg(test)]
    let taken = state::owner::testing::take_existing(state_root);
    #[cfg(not(test))]
    let taken = Owner::take_existing(state_root);
    taken
}

/// [`claim`], making the lock file where it is missing: for a restore, which can run on a state
/// root that no server took.
///
/// A test build tries again as [`claim`] says.
fn claim_or_make(roots: &Roots, way_out: &str) -> Result<Owner, String> {
    #[cfg(test)]
    let taken = state::owner::testing::take(&roots.state.path);
    #[cfg(not(test))]
    let taken = Owner::take(&roots.state.path);
    worded(taken, way_out)
}

/// The words of a take of the state root that failed.
fn worded(taken: Result<Owner, state::StoreError>, way_out: &str) -> Result<Owner, String> {
    taken.map_err(|error| match error {
        // Somebody holds it, so the advice is about them.
        state::StoreError::Owned { .. } => {
            format!("{error}\nthis needs the state root to itself. {way_out}")
        }
        // A permission error or a damaged file is not a running server, and telling an
        // operator to stop one sends them looking for a process that is not there. Found by
        // review.
        other => other.to_string(),
    })
}

/// What a `config` command says when it holds neither the socket nor the lock.
const CONFIG_WAY_OUT: &str = "Use the management API while the server runs, or stop the \
                              server first";

/// What a restore says. There is no route for it, so the only way in is a stopped server.
///
/// It names the holder as usually the server rather than always. Another command
/// line under the lock, such as an offline `config apply`, holds it the same way.
/// Found by review.
const RESTORE_WAY_OUT: &str = "Stop the process that holds it, which is usually the \
                               server. Run this again, and start the server afterwards";

/// The files that the running revision records under a name that the walk of the config root
/// skips, which a build before the write path refused such a name could write. Read before
/// anything is adopted, because an adoption reads by the walk and so leaves the file out.
fn skipped_names(manager: &ConfigManager) -> Option<config::SkippedFiles> {
    manager.skipped_in_current().unwrap_or_else(|error| {
        tracing::warn!(
            error = %error.logged(),
            "could not read the record of the running revision"
        );
        None
    })
}

/// One line for each path of `found`, in the words `say` gives it, each logged as a warning once
/// and returned for a caller that prints them.
fn said_of_skipped(
    found: Option<&config::SkippedFiles>,
    say: impl Fn(u64, &Path) -> String,
) -> Vec<String> {
    let Some(found) = found else {
        return Vec::new();
    };
    found
        .paths
        .iter()
        .map(|path| {
            let line = say(found.revision.value(), path);
            tracing::warn!(revision = found.revision.value(), path = %path.display(), "{line}");
            line
        })
        .collect()
}

/// What a start says of each such file, before it adopts or reconciles: it serves the revision, and
/// a copy of the file may remain in the config root, where nothing deletes it.
pub(crate) fn skipped_names_at_start(manager: &ConfigManager) -> Vec<String> {
    said_of_skipped(skipped_names(manager).as_ref(), |revision, path| {
        format!(
            "revision {revision} records {}, a name that the walk of the config root skips: the \
             next change leaves it out of the configuration, a rollback to revision {revision} \
             is refused, and a copy of it may remain in the config root, outside every revision",
            path.display()
        )
    })
}

/// What a restore says of each such file of the revision it restored, `found` as it read them
/// before its adoption, once the adoption made `recorded` the running revision: the revision that
/// runs leaves the file out, and a file at that path in the config root is left as it is.
fn skipped_names_at_restore(found: Option<&config::SkippedFiles>, recorded: u64) -> Vec<String> {
    said_of_skipped(found, |revision, path| {
        let path = path.display();
        let after = if recorded == revision {
            format!("the restore keeps revision {revision}, whose files leave it out")
        } else {
            format!("the restore records revision {recorded} without it")
        };
        format!(
            "revision {revision} records {path}, a name that the walk of the config root skips: \
             {after}, and a file at that path in the config root is left as it is"
        )
    })
}

/// A manager for a stopped server, with the refusals that belong to this node installed.
///
/// The preflight here runs `crate::node_refusals` and binds nothing. This command line has no
/// listeners, and the server it stands in for is stopped, so there is nothing to bind. What it must
/// still refuse is a revision this node cannot start on: a `console_listen` address in a build without
/// the console, or a `[[forward]]` pointing at one of this machine's own listeners.
///
/// Only an activation reads it. A command that reads the configuration never reaches the preflight,
/// so `config show` and `backup` are unaffected. Review found `config apply` activating a revision
/// the next start then refused, and reporting success.
///
/// The clock gate here has no grace window, because this process did not see the machine start. So
/// a new or changed negative trust anchor is refused only while the clock reads earlier than the
/// build.
///
/// A state root that no start made refuses first, with no directory and no file made: only a start
/// and a restore make the state file, and a command here that made the roots and a ledger would
/// hide a lost state file from the next start.
fn open(roots: &Roots) -> Result<ConfigManager, String> {
    crate::accounts::made_by_a_start(roots)?;
    config::make_roots(roots).map_err(|error| error.to_string())?;
    open_made(roots)
}

/// [`open`] over roots that are made already, such as those of [`Held`], whose state root is
/// named through a descriptor, which the judge of a new root reads as a link.
fn open_made(roots: &Roots) -> Result<ConfigManager, String> {
    Ok(ConfigManager::open(roots)
        .map_err(|error| error.to_string())?
        .with_preflight(Box::new(StoppedChecks {
            root: roots.config.path.clone(),
            trust: crate::trust_store::TrustStore::load(),
        }))
        .with_clock(crate::clock::gate(std::time::Duration::ZERO)))
}

/// The preflight of a revision that the command line makes current with the server stopped: the
/// refusals of this node and of the trust store. It binds nothing, because no server runs.
struct StoppedChecks {
    /// The config root, which the rules across the files name.
    root: PathBuf,
    /// The trust store of the machine, for the refusal of an encrypted forwarder with no root.
    trust: crate::trust_store::TrustStore,
}

impl config::command::Preflight for StoppedChecks {
    fn preflight(&self, snapshot: &settings::Snapshot) -> Result<(), config::MachineRefusal> {
        crate::node_refusals(
            &self.root,
            &snapshot.server,
            &snapshot.node,
            settings::cross_file::Dns01Zones::of(snapshot),
        )
        .map_err(config::MachineRefusal::Node)?;
        self.trust
            .refusal(&snapshot.server, &snapshot.encrypted_secondaries)
            .map_err(config::MachineRefusal::TrustStore)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
