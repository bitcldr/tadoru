//! Tadoru: a DNS server.
//!
//! This binary stays thin. It reads the bootstrap configuration, wires the crates together, and
//! runs.

mod accounts;
use tadoru_core::UnixSeconds;
use tasks::{aname, anchors, audit_clean, auth_log};
mod cache_routes;
mod challenges;
mod cli;
mod client_identity;
mod clock;
#[cfg(test)]
mod commit;
mod designation;
use front::dns01_wait;
mod dns_client_route;
mod exposure;
#[cfg(test)]
#[path = "../tests/common/free_locks.rs"]
mod free_locks;
use tasks::expiry_sweep;
use tasks::resign;
mod host_name;
use front::listeners;
use tasks::learned;
mod local_root;
mod logging;
mod metric_descriptions;
mod process_memory;
use front::outbound_ways;
use front::release_check;
use front::renewal;
use tasks::negative;
use tasks::notify;
use tasks::record_prune;
mod search_route;
mod secondary_refresh;
mod secret_tasks;
mod test_holds;
use front::secrets;
use tasks::snapshots;
use test_holds::{held_for_tests, held_for_tests_async, marked_for_tests, walk_held_for_tests};
mod socket;
mod state_open;
mod telemetry_place;
mod tlsa;
#[cfg(test)]
mod transfer_rules;
mod trust_store;
use tasks::updates;
use tasks::zone_clock;
mod upstream_routes;
mod walk_base;
mod zone_handles;
mod zone_reach;

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

use std::sync::Arc;

use blocklist::telemetry as blocklist_telemetry;
use cache::telemetry as cache_telemetry;
use cache::{Ttl, TtlLimits};
use clap::Parser;
use config::{Bootstrap, RootArgs, Roots};
use metrics::gauge;
use pipeline::{DnsService, Forwarding, telemetry};
use query_log::Retention;
use resolver::{Resolution, RetryPolicy, Upstream, UpstreamClient};
use tasks::{ended, unix_time};

use host_name::read_host_name;
// The tests that call it need debug assertions, for the routes of a walk.
#[cfg(all(test, debug_assertions))]
use walk_base::walk_of;
use walk_base::{
    Walking, build_walk_base, clients, hints_of, needs_new_store, outbound_client, randomising,
};
use zone_handles::{ZoneHandles, aname_handles, refresh_handles, zone_handles};

/// The cap of a UDP answer that each listener passes, the largest datagram that a socket of this
/// server reads. Each query lowers it to `edns_answer_payload` of the revision that answers it.
const MAX_UDP_PAYLOAD: u16 = server::udp::MAX_DATAGRAM;

/// What the whole query gets on top of the resolution it is waiting for.
///
/// The pipeline abandons a query at its own deadline, and the resolution has to
/// finish inside that or the answer arrives after the client was told SERVFAIL.
/// A fixed allowance rather than a setting: an operator tuning how long a
/// resolution may take is not also tuning how long encoding an answer may take,
/// and the second is not a number anybody has an opinion about.
///
/// Found by review. The deadline used to be a constant four seconds while
/// `resolution_deadline_ms` allowed ten, so a configured six seconds produced a
/// server that gave up at four and cached the answer nobody received.
const ANSWER_ALLOWANCE: Duration = Duration::from_millis(500);

/// How long a stop waits for the tasks to finish what they hold.
///
/// A query in flight has a deadline of its own, and this is longer than that. Past
/// it the tasks are abandoned, because a stop that never finishes is worse than one
/// that loses the last answer.
const STOPPING: Duration = Duration::from_secs(5);

/// Stop the endpoint of the metrics, and the runtime: its tasks, and its blocking threads for
/// `STOPPING` at most. A read of the accounts that a held store keeps on its blocking thread does not
/// hold the stop past that. Dropping the runtime instead waits for every blocking thread, for ever.
fn stop_runtime(runtime: tokio::runtime::Runtime, metrics: metric_descriptions::Stopping) {
    drop(metrics);
    runtime.shutdown_timeout(STOPPING);
}

/// How long a stop waits for a writer of the configuration before it says so: the checkpoint
/// that runs, the pass of the watcher, and the change that holds the lock of the applier. It
/// waits on after that, because a writer cut off half way is what the stop exists to avoid.
const WRITERS_STOPPING: Duration = Duration::from_secs(30);

/// Whether a wait of the stop ended before its warning.
#[derive(Debug, PartialEq, Eq)]
enum Waited {
    Promptly,
    Long,
}

/// Wait for `waiting`, and say `said` once where it takes longer than `warn_after`. It waits on
/// after that, with no bound: the writer it waits for is one that must finish.
async fn wait_for<T>(
    waiting: impl std::future::Future<Output = T>,
    said: &str,
    warn_after: Duration,
) -> (T, Waited) {
    let mut waiting = std::pin::pin!(waiting);
    match tokio::time::timeout(warn_after, waiting.as_mut()).await {
        Ok(value) => (value, Waited::Promptly),
        Err(_) => {
            tracing::warn!("{said}");
            (waiting.await, Waited::Long)
        }
    }
}

/// The commit of this build, which `build.rs` checked, where `TADORU_COMMIT` named one.
pub(crate) const BUILD: Option<&str> = match env!("TADORU_BUILD").as_bytes() {
    [] => None,
    _ => Some(env!("TADORU_BUILD")),
};

/// The version that this build names: the version of `Cargo.toml`, such as `0.1.0-alpha.1`. A
/// release tag is `v` and this version.
pub(crate) const RELEASE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// What `--version` prints after the name: the version, and the build after it where it is known.
static VERSION: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| version_line(RELEASE_VERSION, BUILD));

/// What `GET /api/info` describes: this build, the start of this run, the host name of the
/// machine, read here once, and the slot of the update check of this run, where it has one.
fn process(
    started: api::info::Started,
    update: Option<Arc<api::info::UpdateSlot>>,
) -> api::info::Process {
    api::info::Process {
        version: RELEASE_VERSION,
        build: BUILD,
        started,
        host_name: read_host_name(std::path::Path::new(HOST_NAME_FILE)),
        update,
    }
}

/// The update check of this run: the feed `feed`, on the way of `updates` of `ways`, which each
/// commit gives the routes of its revision and the secret task each password, and the version that
/// this build names. The start passes the feed of the project, and only a test
/// another one.
fn release_check(
    runtime: tokio::runtime::Handle,
    feed: release_check::Feed,
    ways: &outbound_ways::Ways,
) -> release_check::ReleaseCheck {
    release_check::ReleaseCheck::new(runtime, feed, ways.updates().clone(), RELEASE_VERSION)
}

/// Where Linux gives the host name. A plain read needs no new dependency, where the `uname` of
/// `rustix` needs a feature that this build does not use.
const HOST_NAME_FILE: &str = "/proc/sys/kernel/hostname";

fn version_line(version: &str, build: Option<&str>) -> String {
    match build {
        Some(build) => format!("{version} ({build})"),
        None => version.to_string(),
    }
}

/// Tadoru: a DNS server.
#[derive(Debug, Parser)]
#[command(version = VERSION.as_str(), about)]
struct Args {
    /// What to do. Without one, this runs the server.
    #[command(subcommand)]
    command: Option<Command>,

    /// Set both storage roots underneath one directory. This is what the
    /// container image uses: one volume, two subdirectories.
    ///
    /// Global, so it reads the same before or after a subcommand. Somebody
    /// typing `tadoru config show --data-dir /data` means the same thing as
    /// somebody typing it the other way round.
    #[arg(long, value_name = "DIR", global = true)]
    data_dir: Option<PathBuf>,

    /// The config root, holding text you edit.
    #[arg(long, value_name = "DIR", global = true)]
    config_dir: Option<PathBuf>,

    /// The state root, holding what the server manages.
    #[arg(long, value_name = "DIR", global = true)]
    state_dir: Option<PathBuf>,

    /// Where the Unix sockets and the PID file go.
    #[arg(long, value_name = "DIR", global = true)]
    runtime_dir: Option<PathBuf>,
}

/// What this program does when it is asked for something other than serving.
#[derive(Debug, Clone, clap::Subcommand)]
enum Command {
    /// Read and change the configuration from a shell.
    Config {
        #[command(subcommand)]
        what: cli::ConfigCommand,
    },
    /// Read and change who has an account, from a shell.
    ///
    /// An account is not configuration, so these are their own commands
    /// rather than settings in a file. All of them work while the server runs, because
    /// the database orders the writers rather than a lock on the state root.
    /// They refuse while a restore runs, which can replace the accounts, and after a restore that
    /// stopped half-way, until the same archive runs again.
    Accounts {
        #[command(subcommand)]
        what: accounts::AccountCommand,
    },
    /// Read a list in, write one out, and say what the published lists are doing.
    ///
    /// Your own entries and pattern rules in `blocking.toml`, as a plain file of names or a
    /// blocker regex list. The names inside a published source belong to that source, so
    /// neither `import` nor `export` touches one.
    Blocklist {
        #[command(subcommand)]
        what: cli::BlocklistCommand,
    },
    /// Turn the switch of blocking off for a while, or on again, on a server that is running.
    ///
    /// Runtime state rather than configuration: it lives in memory, and a restart brings the
    /// switch back on whatever this asked for. Each command prints the switch, the setting
    /// `enabled` of `blocking.toml`, and whether blocking is in force. There is no offline form of these commands,
    /// because there is no file behind the switch to change with the server stopped.
    Blocking {
        #[command(subcommand)]
        what: cli::BlockingCommand,
    },
    /// Show what the cache holds at a name, or flush it, on a server that is running.
    ///
    /// The cache is in the memory of a running server, so both need one. The one exception is
    /// `flush --all` with the server stopped, which deletes the snapshot on disk, so the next
    /// start begins with an empty cache.
    Cache {
        #[command(subcommand)]
        what: cli::CacheCommand,
    },
    /// Work with the account at the ACME authority that orders the certificate.
    ///
    /// The server orders and renews the certificate itself. These commands are for what an
    /// operator does by hand, and they need the server stopped.
    Acme {
        #[command(subcommand)]
        what: cli::AcmeCommand,
    },
    /// Write, clear or list the secrets of this node, such as the password of a PKCS #12 file.
    ///
    /// While the server runs, they ask it over the socket, as root or as the user of the server.
    /// With the server stopped, `set` and `clear` write the file under the state root themselves,
    /// as the account that owns the state root.
    Secret {
        #[command(subcommand)]
        what: cli::SecretCommand,
    },
    /// Add, remove or list the TSIG keys, which sign zone transfers, updates and NOTIFY.
    ///
    /// While the server runs, they ask it over the socket, as root or as the user of the server.
    /// With the server stopped, they read and write the key file under the state root themselves,
    /// as the account that owns the state root. No secret goes on the command line: `add` reads
    /// it from a file, or makes one and prints it once.
    Tsig {
        #[command(subcommand)]
        what: cli::TsigCommand,
    },
    /// The client identity of zone transfers: the key and certificate that this node shows to a
    /// primary that asks for mutual TLS.
    ///
    /// While the server runs, it asks the server over the socket, as root or as the user of the
    /// server. With the server stopped, it reads the files and writes nothing, as the account that
    /// owns the state root.
    Transfer {
        #[command(subcommand)]
        what: cli::TransferCommand,
    },
    /// Say what a pattern matches, before you write it or after it is running.
    ///
    /// With a pattern first, it tests that pattern against the names after it, and the
    /// configuration is not read at all. With `--running`, every word is a name and the
    /// answer comes from the pattern rules of the running revision, group by group.
    ///
    /// Read-only either way. It writes nothing, it takes no lock, and it is not a change.
    RegexTest {
        /// A pattern and then the names, or only the names with `--running`.
        #[arg(value_name = "WORD", required = true)]
        words: Vec<String>,
        /// Ask the pattern rules of the running revision instead of a pattern you typed.
        #[arg(long)]
        running: bool,
        /// The query type to ask as. A rule that names types applies to those and no other.
        #[arg(long = "type", value_name = "TYPE", default_value = "A")]
        qtype: String,
        /// Test the pattern the way an inverted rule reads it, which is every name it misses.
        #[arg(long, conflicts_with = "running")]
        invert: bool,
    },
    /// Write a record that a tool computes, take a zone out of the configuration or put one in, or
    /// make the journal of a zone again or cut it.
    ///
    /// `zone tlsa` reads no root and needs no server. `zone export` reads the running
    /// configuration. `zone import`, `zone journal remake` and `zone journal cut` need the server stopped.
    Zone {
        #[command(subcommand)]
        what: cli::ZoneCommand,
    },
    /// Ask one DNS server one question, from this process, as any DNS tool on the machine does.
    ///
    /// It asks what the DNS client of the API asks, over UDP, TCP, DoT, DoH or DoQ, and needs no
    /// running server. Without a server, it asks the first address of `listen` in `node.toml` that
    /// names no device. A host name goes through the resolver of this machine, and each
    /// certificate is checked. The exit code is 0 where the outcome is `answered`, whatever the response code, 1 for every other
    /// outcome, and 2 where the command refused to run, such as for a refused option.
    Dig(cli::DigArgs),
    /// Write one archive holding what a rebuilt server needs.
    Backup {
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
        #[arg(long)]
        include_telemetry: bool,
        #[arg(long, value_name = "PATH")]
        passphrase_file: Option<PathBuf>,
    },
    /// Say whether the server on this runtime directory is serving, for a supervisor to read.
    ///
    /// It reads the health endpoint over the management socket and needs no credential,
    /// because that endpoint needs none. The exit code is the interface: zero where the
    /// server answers and is serving a revision, and non-zero where it does not answer or
    /// is serving nothing.
    ///
    /// A change that was refused in the past does not make it fail, and neither does a
    /// blocklist that is serving no rules. Both are things to read rather than reasons to
    /// restart a server that is answering.
    Health {
        /// Print what the endpoint said, for a script to read.
        #[arg(long)]
        json: bool,
    },
    /// Write a small archive for a report of a bug, with stand-ins for your names and addresses.
    ///
    /// It works with the server running or stopped, sends nothing, and holds no secret, unless
    /// `--include-log-text` adds a line that names one. Read it before you share it.
    DebugBundle {
        /// The new file. Without it, `tadoru-debug-<time>.tar.gz` in the current directory.
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
        /// Add the text of the newest warnings and errors of the log. It has no stand-ins, so it can
        /// name accounts, clients, zones and paths.
        #[arg(long)]
        include_log_text: bool,
    },
    /// Put an archive back, replacing what is there.
    Restore {
        archive: PathBuf,
        #[arg(long, value_name = "PATH")]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        yes: bool,
        /// With a passphrase, restore an archive that carries no MAC, such as one that an older
        /// version wrote. Use it only for an archive whose origin you know. A MAC that the archive
        /// carries is checked all the same.
        #[arg(long)]
        without_mac: bool,
        /// Leave out each older revision of the archive whose names clash in case, so the restore
        /// takes the rest. A rollback to such a revision is refused after the restore.
        #[arg(long)]
        leave_out_clashing_revisions: bool,
        /// Replace the password of the PKCS #12 file here, `tls_pkcs12_password`, where the restore
        /// finds that it may be the only password that opens the file that the next start reads.
        /// Save a copy of the password and of the file first.
        #[arg(long)]
        replace_pkcs12_password: bool,
        /// Go on where the password of the PKCS #12 file that the restore leaves is proven not to
        /// open the file that the next start reads. The node then needs that password set, with
        /// `tadoru secret set tls_pkcs12_password`, before it starts: the start stops until then.
        #[arg(long)]
        restore_needs_pkcs12_password: bool,
        /// Replace the restore of another archive that started here and cannot finish, with this
        /// archive. It refuses where no such restore stands, and where the restore here is of this
        /// archive. Run it first without --yes, to see what it does.
        #[arg(long)]
        replace_unfinished: bool,
    },
    /// Rewrite the state file whole, with the server stopped, so the old copies of deleted and
    /// cleared values that the file still holds go. Every row stays.
    Rewrite {
        /// Rewrite this store alone. It repeats. Without it, the state file.
        #[arg(long, value_name = "STORE")]
        only: Vec<cli::RewriteStore>,
    },
}

impl Args {
    fn roots(&self) -> RootArgs {
        RootArgs {
            data_dir: self.data_dir.clone(),
            config_dir: self.config_dir.clone(),
            state_dir: self.state_dir.clone(),
            runtime_dir: self.runtime_dir.clone(),
        }
    }
}

/// Take the state root for a start, where no restore left it half-way.
///
/// A restore that started and did not finish leaves a mixture: configuration from the archive
/// beside credentials from the installation that was here, or the other way round. That mixture
/// starts and looks like a working server, which is worse than not starting. Running the same
/// archive again finishes the job. Found by review.
///
/// One process owns the state root. Two would each allocate revisions and stage generations
/// without seeing the other, and the command line finds out this way whether it can apply a change
/// directly. Held until the process ends, by the operating system rather than
/// by anything this code remembers to do.
///
/// The mark is read before the claim, for a clear refusal, and again after it. A restore can claim
/// the state root between the first read and the claim, replace files and stop, and then the claim
/// succeeds over the mixture. Under the claim no restore runs, so the second read holds until this
/// process ends (the plan pass found it).
fn owned_and_whole(roots: &config::Roots) -> Result<config::Owner, String> {
    let half_way = || {
        format!(
            "a restore of this state root started and did not finish, so what is here is part \
             one installation and part another. Run the same archive again to finish it, or, where \
             it cannot finish, replace it with another archive: tadoru restore <archive> \
             --replace-unfinished, first without --yes. The mark is {}",
            state::backup::unfinished_path(&roots.state.path).display()
        )
    };
    if state::backup::unfinished(&roots.state.path) {
        return Err(half_way());
    }
    #[cfg(test)]
    BEFORE_THE_CLAIM.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook();
        }
    });
    let owner = config::Owner::take(&roots.state.path).map_err(|error| error.to_string())?;
    #[cfg(test)]
    UNDER_THE_CLAIM.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook();
        }
    });
    if state::backup::unfinished(&roots.state.path) {
        return Err(half_way());
    }
    Ok(owner)
}

#[cfg(test)]
thread_local! {
    /// What a test runs in a start between the first read of the mark of a restore and the claim.
    static BEFORE_THE_CLAIM: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
    /// What a test runs in a start between its claim and the second read of the mark.
    static UNDER_THE_CLAIM: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// A line at debug of target `tadoru::start` that names a step of the start, so a test reads their
/// order from the log: the recovery done, the pass over the config root done, the revision
/// published, the moves of the serial witness run, the prunes of the start run, the updates
/// answered, the timer of the checkpoints started.
pub(crate) fn start_step(step: &'static str) {
    tracing::debug!(target: "tadoru::start", step, "the start reached a step");
}

/// Print what went wrong the way a person reads it, and stop.
///
/// Returning the error from `main` would print its `Debug`, and a configuration
/// error's `Display` is the sentence that names the file, the setting and the
/// problem. That sentence is the whole reason the type carries those fields.
fn main() -> std::process::ExitCode {
    let args = Args::parse();

    // A subcommand does its own logging, to standard error and in plain words.
    // The server's structured log would put a timestamp and a level in front of
    // every line somebody typed a command to read.
    if let Some(Command::Config { what }) = args.command.clone() {
        // `validate` reads one file, so it runs before `bootstrap.toml` is read. A
        // damaged bootstrap file used to stop it, which is the opposite of what a
        // command for checking files is for. Found by review.
        //
        // The flags still decide the roots, because `validate server.toml` means the
        // config file of that name and `--data-dir` is what says where that is.
        if let cli::ConfigCommand::Validate { .. } = what {
            return cli::run(what, &Roots::resolve(&args.roots(), &Bootstrap::default()));
        }

        let bootstrap = match Bootstrap::read(&Roots::bootstrap_path(&args.roots())) {
            Ok(bootstrap) => bootstrap,
            Err(error) => {
                eprintln!("tadoru config: {error}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let roots = Roots::resolve(&args.roots(), &bootstrap);
        return cli::run(what, &roots);
    }

    // The accounts, which are a store operation rather than a configuration change.
    if let Some(Command::Accounts { what }) = args.command.clone() {
        let bootstrap = match Bootstrap::read(&Roots::bootstrap_path(&args.roots())) {
            Ok(bootstrap) => bootstrap,
            Err(error) => {
                eprintln!("tadoru accounts: {error}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let roots = Roots::resolve(&args.roots(), &bootstrap);
        return accounts::run(what, &roots, unix_time());
    }

    // The manual blocklist entries, in and out as a file of names. It is a configuration
    // change like any other, so it goes through the write path.
    if let Some(Command::Blocklist { what }) = args.command.clone() {
        let bootstrap = match Bootstrap::read(&Roots::bootstrap_path(&args.roots())) {
            Ok(bootstrap) => bootstrap,
            Err(error) => {
                eprintln!("tadoru blocklist: {error}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let roots = Roots::resolve(&args.roots(), &bootstrap);
        return cli::blocklist(what, &roots);
    }

    // The disable switch, which is runtime state a running server holds and nothing else
    // does, so there is no offline path to fall back to.
    if let Some(Command::Blocking { what }) = args.command.clone() {
        let bootstrap = match Bootstrap::read(&Roots::bootstrap_path(&args.roots())) {
            Ok(bootstrap) => bootstrap,
            Err(error) => {
                eprintln!("tadoru blocking: {error}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let roots = Roots::resolve(&args.roots(), &bootstrap);
        return cli::blocking(what, &roots);
    }

    // The cache, which a running server holds in memory. `flush --all` with none running deletes
    // the snapshot on disk under the state root's lock.
    if let Some(Command::Cache { what }) = args.command.clone() {
        let bootstrap = match Bootstrap::read(&Roots::bootstrap_path(&args.roots())) {
            Ok(bootstrap) => bootstrap,
            Err(error) => {
                eprintln!("tadoru cache: {error}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let roots = Roots::resolve(&args.roots(), &bootstrap);
        return cli::cache(what, &roots);
    }

    // The ACME account, which the renewal task of a running server writes, so the command takes
    // the state root's lock.
    if let Some(Command::Acme { what }) = args.command.clone() {
        let bootstrap = match Bootstrap::read(&Roots::bootstrap_path(&args.roots())) {
            Ok(bootstrap) => bootstrap,
            Err(error) => {
                eprintln!("tadoru acme: {error}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let roots = Roots::resolve(&args.roots(), &bootstrap);
        return cli::acme(what, &roots);
    }

    // A secret of the node: over the socket while the server runs, and written under the state
    // root's lock with it stopped.
    if let Some(Command::Secret { what }) = args.command.clone() {
        let bootstrap = match Bootstrap::read(&Roots::bootstrap_path(&args.roots())) {
            Ok(bootstrap) => bootstrap,
            Err(error) => {
                eprintln!("tadoru secret: {error}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let roots = Roots::resolve(&args.roots(), &bootstrap);
        return cli::secret(what, &roots);
    }

    // A TSIG key: over the socket while the server runs, and the key file under the state root's
    // lock with it stopped.
    if let Some(Command::Tsig { what }) = args.command.clone() {
        let bootstrap = match Bootstrap::read(&Roots::bootstrap_path(&args.roots())) {
            Ok(bootstrap) => bootstrap,
            Err(error) => {
                eprintln!("tadoru tsig: {error}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let roots = Roots::resolve(&args.roots(), &bootstrap);
        return cli::tsig(what, &roots);
    }

    // The client identity of transfers: over the socket while the server runs, and read from the
    // files under the state root's lock with it stopped.
    if let Some(Command::Transfer { what }) = args.command.clone() {
        let bootstrap = match Bootstrap::read(&Roots::bootstrap_path(&args.roots())) {
            Ok(bootstrap) => bootstrap,
            Err(error) => {
                eprintln!("tadoru transfer: {error}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let roots = Roots::resolve(&args.roots(), &bootstrap);
        return cli::transfer(what, &roots);
    }

    // A record that a tool computes from a file, which reads no root, and the export and the import
    // of a zone, which read `bootstrap.toml` for the roots. Only those two read it, so a damaged
    // file does not stop `zone tlsa`.
    if let Some(Command::Zone { what }) = args.command.clone() {
        return cli::zone(what, || {
            Bootstrap::read(&Roots::bootstrap_path(&args.roots()))
                .map(|bootstrap| Roots::resolve(&args.roots(), &bootstrap))
                .map_err(|error| error.to_string())
        });
    }

    // What a pattern matches. The first form reads no root at all, and the second reads
    // the active generation the way `config show` does, so neither takes the lock.
    if let Some(Command::RegexTest {
        words,
        running,
        qtype,
        invert,
    }) = args.command.clone()
    {
        // The first form reads no file, so it does not read `bootstrap.toml` either. A
        // damaged bootstrap file stopping a question about a pattern is the mistake
        // `config validate` already made once.
        if !running {
            return cli::regex_pattern(&words, &qtype, invert);
        }
        let bootstrap = match Bootstrap::read(&Roots::bootstrap_path(&args.roots())) {
            Ok(bootstrap) => bootstrap,
            Err(error) => {
                eprintln!("tadoru regex-test: {error}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let roots = Roots::resolve(&args.roots(), &bootstrap);
        return cli::regex_running(&roots, &words, &qtype);
    }

    // The health check, which reads the socket and nothing else. Before the archive commands
    // and before the start, because it opens no store: a supervisor runs it while the server
    // holds the lock.
    if let Some(Command::Health { json }) = args.command.clone() {
        // A damaged `bootstrap.toml` does not stop the check. A supervisor runs this
        // against a server that is already answering, so refusing here turns an edit to
        // that file into a restart of a working server, and the restart reads the same
        // file. A typo became an outage. `config validate` made this mistake once, and
        // review found it here.
        //
        // The file still decides the runtime root where it can be read, because that is
        // where the socket is. Where it cannot, the flags and the compiled-in defaults
        // are what is left, and the check reports what it finds there.
        let read = Bootstrap::read(&Roots::bootstrap_path(&args.roots()));
        let damaged = read.as_ref().err().map(ToString::to_string);
        let roots = Roots::resolve(&args.roots(), &read.unwrap_or_default());
        if let Some(error) = damaged {
            // The socket is named, because that file is what moves the runtime root. On a
            // machine running two servers, where one of them is configured by this file
            // alone, the socket below belongs to the other one. Review found that, and
            // naming the path is what tells the two answers apart.
            eprintln!("tadoru health: {error}");
            eprintln!(
                "tadoru health: asking a socket under {} instead, which is where the flags \
                 and the compiled-in defaults put it",
                roots.runtime.path.display()
            );
        }
        return cli::health(&roots, json);
    }

    // A report of a bug. It reads `bootstrap.toml` itself, because a damaged one can be the bug.
    if let Some(Command::DebugBundle {
        output,
        include_log_text,
    }) = args.command.clone()
    {
        return cli::debug_bundle(output, include_log_text, &args.roots());
    }

    // One question to one DNS server, from this process. It reads no `bootstrap.toml`, which never
    // moves the config root, so the flags and the built-in default name the `node.toml` of a query
    // with no server.
    if let Some(Command::Dig(dig)) = args.command.clone() {
        return cli::dig(dig, &args.roots());
    }

    // The rewrite of the state stores, with the server stopped.
    if let Some(Command::Rewrite { only }) = args.command.clone() {
        // A store that the command refuses, before the bootstrap file, which it does not need.
        if let Some(refused) = cli::selection_refusal(&only) {
            eprintln!("tadoru rewrite: {refused}");
            return std::process::ExitCode::FAILURE;
        }
        let bootstrap = match Bootstrap::read(&Roots::bootstrap_path(&args.roots())) {
            Ok(bootstrap) => bootstrap,
            Err(error) => {
                eprintln!("tadoru rewrite: {error}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let roots = Roots::resolve(&args.roots(), &bootstrap);
        return cli::rewrite(&roots, &only);
    }

    // A backup or a restore, which are the other two things this binary does
    // besides serving and reading the configuration.
    if let Some(command) = args.command.clone()
        && let Some(what) = archive_command(command)
    {
        let bootstrap = match Bootstrap::read(&Roots::bootstrap_path(&args.roots())) {
            Ok(bootstrap) => bootstrap,
            Err(error) => {
                eprintln!("tadoru: {error}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let roots = Roots::resolve(&args.roots(), &bootstrap);
        return cli::archive(what, &roots);
    }

    // A panic message and the last line of a start that fails go to standard error through a
    // thread of their own, and wait for it 1 second at most, so a reader of standard error that
    // stops reading holds neither a thread that panics nor the exit. A writer that cannot
    // start ends the start with status 1 and says nothing, because the one way left to say it
    // can wait for good.
    let Ok(errors) = logging::Errors::start() else {
        return std::process::ExitCode::FAILURE;
    };
    std::panic::set_hook(Box::new(errors.hook()));

    // Before the first log line, so the uptime of `GET /api/info` counts the whole start.
    let started = api::info::Started::now();
    match start(&args, started) {
        // A second signal ended the stop, and the stop ended before the exit of that signal did,
        // so the status is the one of a forced stop.
        Ok(()) if Stops::forced() => std::process::ExitCode::FAILURE,
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            // After the drain of the log, which `start` gave on its way out.
            let _ = errors.print(format_args!("tadoru: {error}\n"));
            std::process::ExitCode::FAILURE
        }
    }
}

/// The backup and restore commands, as the archive module takes them.
fn archive_command(command: Command) -> Option<cli::ArchiveCommand> {
    match command {
        Command::Config { .. }
        | Command::Accounts { .. }
        | Command::Blocklist { .. }
        | Command::Blocking { .. }
        | Command::Cache { .. }
        | Command::Acme { .. }
        | Command::Secret { .. }
        | Command::Tsig { .. }
        | Command::Transfer { .. }
        | Command::RegexTest { .. }
        | Command::Zone { .. }
        | Command::Health { .. }
        | Command::DebugBundle { .. }
        | Command::Dig(_)
        | Command::Rewrite { .. } => None,
        Command::Backup {
            output,
            include_telemetry,
            passphrase_file,
        } => Some(cli::ArchiveCommand::Backup {
            output,
            include_telemetry,
            passphrase_file,
        }),
        Command::Restore {
            archive,
            passphrase_file,
            yes,
            without_mac,
            leave_out_clashing_revisions,
            replace_pkcs12_password,
            restore_needs_pkcs12_password,
            replace_unfinished,
        } => Some(cli::ArchiveCommand::Restore {
            archive,
            passphrase_file,
            yes,
            without_mac,
            leave_out_clashing_revisions,
            replace_pkcs12_password,
            restore_needs_pkcs12_password,
            replace_unfinished,
        }),
    }
}

fn start(args: &Args, started: api::info::Started) -> Result<(), Box<dyn std::error::Error>> {
    let roots = storage_roots(args)?;
    let logged = open_log(&roots)?;
    // Declared first, so it drops last: each way out of the start gives the queue 2 seconds.
    let _drained = logged.pipe.drain_at_drop(logging::DRAIN);
    logged.warnings.say();
    // A panic of the start for the tests of standard error, after a line that the drain of the
    // unwind has to write (`tests/log_stuck.rs`).
    #[cfg(debug_assertions)]
    if std::env::var_os("TADORU_TEST_PANIC_IN_START").is_some() {
        tracing::warn!("a test asked the start to panic");
        panic!("a test asked the start to panic");
    }

    tracing::info!(
        config = %roots.config,
        state = %roots.state,
        runtime = %roots.runtime,
        "storage roots"
    );

    // The signals that mean "stop", from the moment that the log can say what they do. They are
    // heard on a thread of their own, so a signal from here waits for the step of the start that
    // runs, and the start looks for it after each step that can take long and stops there, through
    // the stop of [`stopped_early`]. The steps that write finish: the recovery, the adoption, the
    // pass over the config root, the replay of the journals, the moves of the serial witness and
    // the prune each commit on their own, and one cut in the middle is what the recovery of the
    // next start has to settle. The load of the blocklists writes nothing, so a signal cuts it. A
    // second signal ends the process at once. The look for the last time is in `run`, before
    // anything serves.
    let mut stops = Stops::listen(logged.pipe.clone());

    // Held to the end of this function, whatever else holds it.
    let owner = Arc::new(claim_state(&roots)?);
    let mut state_opened = state_open::opened(&roots)?;
    // Whether the step of the start made the part of the query log again from a loss: the log
    // says so in the row of its store.
    let query_log_remade = state_opened.query_log_found().remade();
    let mut opened = open_node(&roots, state_opened.auth()?)?;
    let mut path = build_query_path(&opened.secrets.tsig);
    let reloading = build_reload(&roots, &opened, &path, &logged.pipe, logged.log);
    // In `opened`, before its runtime, so the gate closes and drains before the runtime goes on
    // every path, a start that fails or unwinds after its first revision included, also inside
    // `serve_and_stop`, which takes `opened`.
    opened.identity_writes = Some(reloading.reload.client_identity.closing());
    let manager = open_manager(&roots, &owner, state_opened.control()?, &path, &reloading)?;
    if let Some(signal) = stops.pending() {
        return stopped_early(&signal, &stops, &reloading.reload, opened, path.telemetry);
    }
    state_open::open_serial_witness(&manager, &mut state_opened)?;
    if let Some(signal) = stops.pending() {
        return stopped_early(&signal, &stops, &reloading.reload, opened, path.telemetry);
    }
    recover_last_run(&manager, &roots)?;
    if let Some(signal) = stops.pending() {
        return stopped_early(&signal, &stops, &reloading.reload, opened, path.telemetry);
    }
    // A password staged with a change of the PKCS #12 file that the last run left, settled with
    // the facts of the verified pointer before anything else reads it.
    let settled = secrets::settle_at_start(
        &opened.secrets.files,
        &opened.secrets.book,
        &reloading.listeners,
        &manager,
        || stops.pending(),
    );
    if let Err(signal) = settled {
        return stopped_early(&signal, &stops, &reloading.reload, opened, path.telemetry);
    }
    held_for_tests("TADORU_TEST_HOLD_BEFORE_ADOPT");
    adopt_files(&manager)?;
    if let Some(signal) = stops.pending() {
        return stopped_early(&signal, &stops, &reloading.reload, opened, path.telemetry);
    }

    let manager = Arc::new(manager);
    reconcile_files(&manager);
    if let Some(signal) = stops.pending() {
        return stopped_early(&signal, &stops, &reloading.reload, opened, path.telemetry);
    }

    let held = read_running(
        &manager,
        &roots,
        &reloading,
        &mut path.telemetry,
        query_log_remade,
    )?;
    let loaded = load_blocklists(&opened.runtime, &mut stops, &manager, &held, &path.compiled);
    let loaded = match loaded {
        Ok(loaded) => loaded,
        Err(signal) => {
            return stopped_early(&signal, &stops, &reloading.reload, opened, path.telemetry);
        }
    };
    held_for_tests("TADORU_TEST_HOLD_EARLY");
    replay_and_serve(&manager, held, &reloading)?;
    held_for_tests("TADORU_TEST_HOLD_AFTER_SERVE");
    if failed_for_tests("TADORU_TEST_FAIL_AFTER_SERVE") {
        held_for_tests("TADORU_TEST_HOLD_BEFORE_FAIL");
        return Err("the start failed after its first revision, as a test asked".into());
    }
    if let Some(signal) = stops.pending() {
        return stopped_early(&signal, &stops, &reloading.reload, opened, path.telemetry);
    }
    settle_zones(&manager, state_opened.record_times());
    if let Some(signal) = stops.pending() {
        return stopped_early(&signal, &stops, &reloading.reload, opened, path.telemetry);
    }
    // One batch of each prune of the record changes, after the recovery settled the rows that the
    // last run left and the replay published the revision whose journals the audit pins, and before
    // the updates and the timer of the checkpoints start below.
    let prune_warnings = record_prune::at_start(&manager);
    start_step("pruned");
    if let Some(signal) = stops.pending() {
        return stopped_early(&signal, &stops, &reloading.reload, opened, path.telemetry);
    }
    let stub_refresh = watch_learned(&opened.runtime, &path, &reloading);

    if reloading.listeners.serving() == 0 {
        return Err("no listener was started".into());
    }

    serve_and_stop(
        started,
        opened,
        path,
        reloading,
        manager,
        loaded,
        prune_warnings,
        stub_refresh,
        &roots,
        &logged.pipe,
        &mut stops,
    )
}

/// Where everything lives, from the flags and `bootstrap.toml`.
fn storage_roots(args: &Args) -> Result<Roots, Box<dyn std::error::Error>> {
    // Where everything lives, before anything writes anything. `bootstrap.toml`
    // is looked for with the flags and the platform default, and nothing in it
    // can move the directory it is looked for in.
    let root_args = args.roots();
    let bootstrap = Bootstrap::read(&Roots::bootstrap_path(&root_args))?;
    let roots = Roots::resolve(&root_args, &bootstrap);
    Ok(roots)
}

/// The log, in the form that `node.toml` asks for, and the warnings that the start says once the
/// drain of its queue is set.
fn open_log(roots: &Roots) -> Result<Logged, Box<dyn std::error::Error>> {
    // The log comes up next, in the form that `node.toml` asks for, so the first line is already
    // in it. Reading the file writes nothing, and nothing above logs.
    let (level, level_warning) =
        logging::env_filter(std::env::var(logging::LEVEL_ENV).ok().as_deref());
    let (format, format_warning) =
        logging::env_format(std::env::var(logging::FORMAT_ENV).ok().as_deref());
    // An operator who set the old name learns why it does nothing.
    let old_name =
        std::env::var_os(logging::LEVEL_ENV).is_none() && std::env::var_os("RUST_LOG").is_some();
    let warned = level_warning.is_some() || format_warning.is_some() || old_name;
    // Each line goes through a bounded queue to standard output, so a reader that stops reading
    // holds no thread of the server. A queue that cannot start fails the start here,
    // before anything binds or writes.
    let pipe = logging::Pipe::start()
        .map_err(|error| format!("the log cannot start its writer: {error}"))?;
    let (subscriber, log) = logging::build_from(
        level,
        format,
        logging::at_least_warn_if(
            warned,
            logging::on_disk(&roots.config.path, &roots.state.path),
        ),
        pipe.clone(),
    );
    // `try_init` and not `set_global_default`: it also installs the bridge for the `log` crate,
    // whose records rustls, notify and mio write.
    tracing_subscriber::util::SubscriberInitExt::try_init(subscriber)?;
    Ok(Logged {
        log,
        pipe,
        warnings: LogWarnings {
            level: level_warning,
            format: format_warning,
            old_name,
        },
    })
}

/// What [`open_log`] made.
///
/// The fields are in the reverse order of their making, for the drop order: a struct drops its
/// fields in the order of their declaration, and the start dropped these values, as its locals,
/// in the reverse order of their making.
/// The drop of `pipe` acts: it holds the sender of the queue of the log.
struct Logged {
    /// The log, which each commit gives the level and the format of `node.toml`.
    log: logging::Log,
    /// The bounded queue of the lines to standard output.
    pipe: logging::Pipe,
    /// The warnings about the variables of the log.
    warnings: LogWarnings,
}

/// The warnings about the variables of the log, said once the log can write them.
struct LogWarnings {
    /// The warning about the variable of the level, where its value did not read.
    level: Option<String>,
    /// The warning about the variable of the format, where its value did not read.
    format: Option<String>,
    /// Whether `RUST_LOG` is set where the variable of this server is not.
    old_name: bool,
}

impl LogWarnings {
    /// Say each warning, in the order of the variables.
    fn say(self) {
        for warning in [self.level, self.format].into_iter().flatten() {
            tracing::warn!("{warning}");
        }
        if self.old_name {
            tracing::warn!(
                "RUST_LOG is set, and this server reads {} instead, so RUST_LOG changes nothing",
                logging::LEVEL_ENV
            );
        }
    }
}

/// The directories, the owner lock and what a rewrite that stopped left, before any store opens.
fn claim_state(roots: &Roots) -> Result<config::Owner, Box<dyn std::error::Error>> {
    // The lock of an older build first, so its refusal makes no root, then the directories, which
    // everything needs. The default files come after the generation store opens, so a config file
    // deleted while the server was stopped reaches the reconcile as a deletion, not written back.
    state::owner::refuse_older(&roots.state.path)?;
    config::make_roots(roots)?;

    let owner = owned_and_whole(roots)?;
    state::backup::restore_staging_swept(&roots.state.path);
    // A copy that a rewrite left when it stopped, before any store opens: a copy of the state file
    // holds verifiers, and no store reads it. A failure is said and the start goes on. A
    // publication that a rewrite left unresolved stops the start before any store opens, so no
    // server writes a store whose other version waits aside. A copy that does not delete is said,
    // and the start goes on.
    let mut unresolved = Vec::new();
    match state::rewrite::sweep_all(&roots.state.path) {
        Ok(swept) => {
            for swept in swept {
                match &swept {
                    state::rewrite::Swept::Deleted(name) => tracing::warn!(
                        file = %name,
                        "deleted a copy that a rewrite left when it stopped"
                    ),
                    state::rewrite::Swept::PutBack(name) => tracing::warn!(
                        file = %name,
                        "put back a store that a rewrite held aside when it stopped, and deleted \
                         its copy"
                    ),
                    state::rewrite::Swept::Failed(name, problem) => tracing::warn!(
                        file = %name,
                        %problem,
                        "could not delete a copy that a rewrite left"
                    ),
                    state::rewrite::Swept::Kept(_) | state::rewrite::Swept::Unresolved(..) => {
                        unresolved.push(swept.to_string());
                    }
                }
            }
        }
        // A sweep that did not run, such as one whose lock of the accounts does not open, may leave
        // a publication unresolved, so it stops the start too. The harmless failures of a sweep
        // that ran are `Failed` above.
        Err(error) => unresolved.push(format!("the sweep did not run: {error}")),
    }
    if !unresolved.is_empty() {
        return Err(format!(
            "a rewrite that stopped left a store unresolved, so the server opens no store: {}. \
             Look at the files that it names, keep the one with the rows that you need under the \
             name of the store, delete the other, and start the server again",
            unresolved.join("; ")
        )
        .into());
    }
    // The lock of the prune of a journal, made by the server alone, as its own user, so a backup
    // and a restore find it with its mode whatever their umask.
    state::prune_lock::PruneLock::make(&roots.state.path)?;
    Ok(owner)
}

/// The secrets of the node, the store of the accounts and the runtime, under the owner lock.
fn open_node(roots: &Roots, auth: state::AuthStore) -> Result<Opened, Box<dyn std::error::Error>> {
    // The secrets of the node, read under the owner lock and before the first revision applies,
    // with each temporary file of a stopped write removed. An
    // unreadable secret is a warning and an entry of the health, never a stop. The listeners and
    // the secret task share the one book: a PKCS #12 file reads its password from it, and the
    // first revision reads what this start read.
    let secret_files = secrets::Files::new(roots.state.path.clone());
    let secret_book = Arc::new(secrets::SecretBook::new(secrets::open(&secret_files)));
    // The handles of the outbound proxy for the run, with the password that this start read, before
    // the first revision applies. Each commit writes the routes of its revision into them, and the
    // secret task each change of the password.
    let proxy_ways = outbound_ways::Ways::new(
        &secret_book
            .load()
            .entry(tadoru_core::NodeSecret::OutboundProxyPassword)
            .held,
    );
    // The keys of TSIG, read before the query path is built and the first revision applies, so
    // the first request meets them. A key file that does not read is a warning and the word of the
    // health, never a stop: the server then holds no key.
    let tsig = secrets::tsig::TsigServed::open(&secret_files);

    // What proves a caller, opened from the open of the state file. Held here because two things
    // need it: the API, and the setup token this start may have to write.
    let auth = Arc::new(auth);

    // The runtime first, because the listeners start their tasks on it and the
    // configuration write path can bring a listener up from its own thread.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    // The cut of the write-ahead log of the state file at the start, and its retry every minute.
    runtime.spawn(auth_log::watch(Arc::downgrade(&auth), auth_log::EVERY));
    Ok(Opened {
        identity_writes: None,
        metrics: metric_descriptions::Stopping::default(),
        runtime,
        auth,
        secrets: secret_tasks::SecretParts {
            tsig,
            proxy_ways,
            book: secret_book,
            files: secret_files,
        },
    })
}

/// What [`open_node`] opened under the owner lock: the secrets of the node, the store of the
/// accounts, and the runtime that every task of the run runs on.
///
/// The fields are in the reverse order of their making, for the drop order: a struct drops its
/// fields in the order of their declaration, and the start dropped these values, as its locals,
/// in the reverse order of their making.
/// The drops of `runtime` and `auth` act: the runtime stops, and the store closes.
struct Opened {
    /// The guard of the writes of the client identity of transfers, set once the reload holds the
    /// identity. Declared before the runtime, so it drops first: its drop closes the gate of the
    /// writes and waits for each one, which the runtime runs.
    identity_writes: Option<client_identity::Closing>,
    /// The endpoint of the metrics, which stops before the runtime.
    metrics: metric_descriptions::Stopping,
    /// The runtime of the run.
    runtime: tokio::runtime::Runtime,
    /// The store of the accounts.
    auth: Arc<state::AuthStore>,
    /// The secrets that this start read, which the secret task takes.
    secrets: secret_tasks::SecretParts,
}

/// What the query path answers with, before any configuration is read, with the keys of TSIG.
fn build_query_path(tsig: &secrets::tsig::TsigServed) -> QueryPath {
    // The query log. Its writer thread waits for its place, which the running revision gives below,
    // settles it, opens the database and runs its migrations, so neither a mount nor a long upgrade
    // holds DNS. Until the open ends, rows wait in its queue and the routes of the log answer 503
    // `query-log-starting`. A place or a database that will not do leaves the server answering and
    // the log off, which is the rule: losing the log is not worth losing DNS.
    let telemetry = query_log::LogStore::start_unplaced();
    let queries = Some(telemetry.store.clone());

    // What the query path answers with, before any configuration is read. The
    // first commit below reloads both with what the running generation says, and
    // nothing serves until then.
    let cache = Arc::new(cache::Cache::new(
        TtlLimits::default(),
        cache::StaleLimits::OFF,
        cache::Cache::DEFAULT_BYTES,
    ));
    // The compiled blocklists, written by the refresh task and read by every query. Empty
    // until a source is fetched, and a server with no source reads it and blocks nothing.
    let compiled = Arc::new(arc_swap::ArcSwap::from_pointee(blocklist::Sources::empty()));
    // Whether blocking is on, read by every query and written by `/api/blocking/state`. On by
    // default, and a restart always starts here.
    let switch = Arc::new(arc_swap::ArcSwap::from_pointee(tadoru_core::Switch::On));
    // The channel of RFC 2136 updates, whose other end the binary answers.
    let (update_channel, update_requests) = tokio::sync::mpsc::unbounded_channel();
    // The servers that the stub zones that learn them learned, which the refresh task writes.
    let learned_stubs = Arc::new(pipeline::LearnedStubs::default());
    // The slots of NOTIFY that the pipeline fills, and their wake, for the refresh of secondaries.
    let (notifies, notify_wake) = pipeline::Notifies::new();
    let service = DnsService::new()
        .with_cache(Arc::clone(&cache))
        .with_sources(Arc::clone(&compiled))
        .with_switch(Arc::clone(&switch))
        .with_updates(update_channel)
        .with_learned_stubs(Arc::clone(&learned_stubs))
        .with_notifies(notifies)
        .with_tsig(tsig.keys(), tsig.replays())
        .with_query_log(telemetry.log.clone());
    QueryPath {
        service,
        notify_wake,
        learned_stubs,
        update_requests,
        switch,
        compiled,
        cache,
        queries,
        telemetry,
    }
}

/// What [`build_query_path`] made: the service of the queries and what it shares with the API.
///
/// The fields are in the reverse order of their making, for the drop order: a struct drops its
/// fields in the order of their declaration, and the start dropped these values, as its locals,
/// in the reverse order of their making.
/// The drops of `service`, `update_requests` and `telemetry` act: they close channels, and the
/// query log stops its writer.
struct QueryPath {
    /// The service that answers each query.
    service: DnsService,
    /// The wake of the slots of NOTIFY that the service fills, for the refresh of secondaries.
    notify_wake: pipeline::NotifyWake,
    /// The servers that the stub zones that learn them learned.
    learned_stubs: Arc<pipeline::LearnedStubs>,
    /// The end of the channel of RFC 2136 updates that the binary answers.
    update_requests: tokio::sync::mpsc::UnboundedReceiver<pipeline::UpdateRequest>,
    /// Whether blocking is on.
    switch: Arc<arc_swap::ArcSwap<tadoru_core::Switch>>,
    /// The compiled blocklists.
    compiled: Arc<arc_swap::ArcSwap<blocklist::Sources>>,
    /// The cache of the answers.
    cache: Arc<cache::Cache>,
    /// The store of the query log.
    queries: Option<query_log::LogStore>,
    /// The query log and its writer.
    telemetry: query_log::Running,
}

/// The running configuration, the clock gate, the trust tasks that wake to the first revision, the
/// listeners and the reload that each commit runs.
fn build_reload(
    roots: &Roots,
    opened: &Opened,
    path: &QueryPath,
    pipe: &logging::Pipe,
    log: logging::Log,
) -> Reloading {
    // Where the running configuration is published, what binds a listener before a generation
    // becomes current, and what starts serving it afterwards. All three are installed before the
    // manager applies anything, as the first command of this start goes through them like the rest.
    // The warnings of each revision read the TSIG keys that the secret task serves.
    let live = Arc::new(settings::Live::starting());
    live.serve_tsig_keys(opened.secrets.tsig.keys());
    // The clock gate, built before the first generation is applied, because the first answer is
    // validated against it. The window starts at the longest a revision may ask for, and the first
    // revision shortens it to its own value: `shorten` only moves the deadline earlier, so a
    // shorter start would put a longer window out of reach.
    // It is measured from the start of the
    // process either way.
    let clock = clock::gate(settings::Node::LONGEST_GRACE);
    // What the probe of each reload found about the signatures of each forwarding route. The commit
    // path writes it and the health endpoint reads it.
    let signatures: Arc<tadoru_core::Signatures> = Arc::default();
    // The active negative trust anchors. The NTA task is the one writer, and every validator reads
    // it.
    let negative: Arc<arc_swap::ArcSwap<tadoru_core::NegativeAnchors>> = Arc::default();
    // The RFC 5011 state of the root, from `trust-anchors.toml` merged with the keys of this build.
    // The owner lock is held, so this process is the file's one writer. The floored clock is the
    // one the built-in keys are judged by.
    let floored_now = clock::floored(std::time::SystemTime::now());
    let root_keys = anchors::open(&roots.state.path, floored_now);
    // What every validator reads. The anchor task is the one writer.
    let trust_anchors = Arc::new(resolver::Anchors::new(root_keys.tracker.anchors()));
    // What the anchor task last knew, for the health report. The task is the one writer.
    let anchor_report = Arc::new(arc_swap::ArcSwap::from_pointee(anchors::first_report(
        &root_keys,
    )));
    // Where each ANAME owner stands, which the flattening task writes and `GET /api/zones/{id}`
    // reads.
    let (aname_report, aname_read) = aname_handles();
    // The entries a probe lifted. The NTA task is the one writer, and the health report reads it.
    let lifted: Arc<arc_swap::ArcSwap<HashSet<tadoru_core::NegativeAnchor>>> = Arc::default();
    {
        // The witness, watched from here rather than after the listeners, so the first answer of a
        // machine whose time client is quick reads `Synchronized` rather than `Unconfirmed`.
        let _runtime = opened.runtime.enter();
        clock::watch(Arc::clone(&clock), Arc::clone(&live));
        // Before the first revision, so the task wakes to it.
        negative::watch(
            path.service.clone(),
            Arc::clone(&negative),
            Arc::clone(&lifted),
            Arc::clone(&live),
            Arc::clone(&clock),
        );
        anchors::watch(
            &roots.state.path,
            root_keys,
            Arc::clone(&anchor_report),
            Arc::clone(&trust_anchors),
            path.service.clone(),
            Arc::clone(&live),
            Arc::clone(&clock),
        );
        aname::watch(
            path.service.clone(),
            Arc::clone(&live),
            Arc::clone(&aname_report),
        );
    }
    let (listeners, stopping) = listeners::Listeners::new(
        MAX_UDP_PAYLOAD,
        opened.runtime.handle().clone(),
        roots.runtime.path.clone(),
        Arc::clone(&opened.secrets.book),
    );
    listeners.serve_self_signed(&roots.state.path, Arc::clone(&clock));
    // Before any listener serves, so no forward of an update goes to this server itself.
    path.service.know_listeners(listeners.own_listeners());
    let trust = trust_store::TrustStore::load();
    // One line for each file of the store that was refused or did not read, with or without a
    // root left. The read bounds their count and adds one line for the rest.
    for error in trust.errors() {
        tracing::warn!(reason = %error, "a part of the trust store of this machine is not used");
    }
    // Once for the process. Its first need opens the store, so the start waits for no store that
    // a backup holds. The clients of TLS and QUIC of the secondary zones check a primary by the
    // roots of the machine, read once here, and show the key of this identity.
    let client_identity = client_identity::ClientIdentity::open(
        &roots.state.path,
        &clock,
        opened.runtime.handle().clone(),
        resolver::xot::XotClients::new(Arc::new(trust.roots())),
    )
    .with_live(Arc::clone(&live));
    // The connections of the encrypted forwarders, for the whole run, so a revision that keeps an
    // entry keeps its connection. Their idle sweep is a task, so the runtime must be entered.
    let encrypted = {
        let _runtime = opened.runtime.enter();
        trust.clients().map(resolver::Encrypted::new)
    };
    // Off until the first commit applies `update_check`, and on the roots that ACME trusts.
    let updates = release_check(
        opened.runtime.handle().clone(),
        release_check::Feed::github(trust.roots()),
        &opened.secrets.proxy_ways,
    );
    let reload = Arc::new(Reload {
        learned: learned::Start::new(roots.state.path.clone(), Arc::clone(&path.learned_stubs)),
        trust,
        listeners: Arc::clone(&listeners),
        config_root: roots.config.path.clone(),
        service: path.service.clone(),
        cache: Arc::clone(&path.cache),
        queries: path.queries.clone(),
        walking: std::sync::Mutex::new(Walking {
            clock: Some(Arc::clone(&clock)),
            negative,
            anchors: trust_anchors,
            encrypted,
            proxy_password: opened.secrets.proxy_ways.forwarders().clone(),
            ..Walking::default()
        }),
        metrics: opened.metrics.place(),
        clock: Arc::clone(&clock),
        signatures: Arc::clone(&signatures),
        runtime: opened.runtime.handle().clone(),
        renewal: renewal::Renewal::new(&roots.state.path, RELEASE_VERSION),
        file: logging::FileSwitch::new(pipe.clone(), roots.state.path.clone()).in_zone(log.zone()),
        log,
        serving: nothing_served(&clock),
        telemetry: std::sync::OnceLock::new(),
        auth: Some(Arc::clone(&opened.auth)),
        ways: opened.secrets.proxy_ways.clone(),
        release_check: Some(updates),
        client_identity,
    });
    Reloading {
        reload,
        stopping,
        listeners,
        lifted,
        aname_read,
        _aname_report: aname_report,
        anchor_report,
        signatures,
        clock,
        live,
    }
}

/// What [`build_reload`] made: the running configuration, the clock gate, the reports of the trust
/// tasks, the listeners, and the reload that each commit runs.
///
/// The fields are in the reverse order of their making, for the drop order: a struct drops its
/// fields in the order of their declaration, and the start dropped these values, as its locals,
/// in the reverse order of their making.
/// The drops of `reload`, `stopping`, `listeners` and `live` act: they close the sockets and the
/// channels of the run.
struct Reloading {
    /// What each commit of a revision runs.
    reload: Arc<Reload>,
    /// Why a listener stopped, which `run` reads.
    stopping: tokio::sync::mpsc::UnboundedReceiver<String>,
    /// The listeners of the run.
    listeners: Arc<listeners::Listeners>,
    /// The entries of the negative trust anchors that a probe lifted.
    lifted: Arc<arc_swap::ArcSwap<HashSet<tadoru_core::NegativeAnchor>>>,
    /// Where each ANAME owner stands, as the API reads it.
    aname_read: api::Published<tadoru_core::AnameReport>,
    /// Held only so that it drops in the order of today.
    _aname_report: Arc<arc_swap::ArcSwap<tadoru_core::AnameReport>>,
    /// What the anchor task last knew.
    anchor_report: Arc<arc_swap::ArcSwap<tadoru_core::AnchorReport>>,
    /// Which routes answer without the DNSSEC signatures.
    signatures: Arc<tadoru_core::Signatures>,
    /// How far the wall clock is trusted.
    clock: Arc<tadoru_core::ClockGate>,
    /// Where the running configuration is published.
    live: Arc<settings::Live>,
}

/// The config manager, with the hooks of the server, before the serial witness and the recovery.
fn open_manager(
    roots: &Roots,
    owner: &Arc<config::Owner>,
    control: state::ControlStore,
    path: &QueryPath,
    reloading: &Reloading,
) -> Result<config::ConfigManager, Box<dyn std::error::Error>> {
    // Finish what the last run left half done, before anything else writes. A command left staged
    // is activated, which is safe to repeat. A change of records whose transaction is in a journal
    // is finished, one whose journals or marks could not all be read waits, and any other command
    // left recorded and never staged is written off.
    //
    // It runs before anything else touches the state root, so the pointer is settled before
    // anything reads it. `control` is the ledger that the step of the state file opened.
    let manager = with_hooks(config::open_started(roots, control)?, &reloading.reload)
        .with_live(Arc::clone(&reloading.live))
        .with_commit(Box::new(Served(Arc::clone(&reloading.reload))))
        // The zones that an update publishes, which reach the query path without a commit of a
        // generation.
        .with_zones_commit(Box::new(ZonesServed {
            reload: Arc::clone(&reloading.reload),
            live: Arc::clone(&reloading.live),
        }))
        // The queue of updates that the query path let in, which a freeze waits for, at most until
        // the latest deadline of an update in it.
        .with_updates_waiting(Box::new(updates::waiting_on(
            path.service.update_queue().unwrap_or_default(),
            ANSWER_ALLOWANCE,
        )))
        .with_clock(Arc::clone(&reloading.clock))
        // The differences of each zone, which the IXFR answers of the gate read.
        .with_difference_lists(lists_of(IXFR));
    // The key files of the signed zones, in the state root that this process holds.
    let keys = secrets::DnssecFiles::opener(Arc::clone(owner));
    Ok(config::with_key_files(manager, keys))
}

/// The defaults of a first boot, and the recovery of the commands that the last run left.
fn recover_last_run(
    manager: &config::ConfigManager,
    roots: &Roots,
) -> Result<(), Box<dyn std::error::Error>> {
    // Only when there is no configuration yet. Afterwards the generation is
    // what the configuration is, and a missing file is somebody's deletion.
    if manager.generations().current()?.is_none() {
        // No pointer, where the store holds an entry named like a revision or cannot be
        // listed, is damage or not known to be a first boot. Treating it as one writes
        // the defaults and adopts them as a new revision, which leaves
        // the history that is still there with nothing pointing into it. The pointer is
        // the one authoritative marker, so losing it is a restore or a
        // deliberate fresh start and not something to guess past. Found by review.
        // A first start that stopped between the stage of its first revision and the flip left
        // a directory and no pointer. The recovery below settles it, so it is no lost pointer.
        if manager.first_start_unfinished()? {
            tracing::warn!(
                "the last start stopped before its first revision ran, so the recovery settles it"
            );
        } else {
            refuse_a_lost_pointer(manager.generations(), &roots.state.path)?;
        }
        let prepared = config::write_missing_defaults(roots)?;
        if prepared.was_first_boot() {
            tracing::info!(
                files = prepared.written.len(),
                path = %roots.config.path.display(),
                "first boot: wrote the default configuration"
            );
        }
    }
    let recovered = manager.recover(UnixSeconds::new(unix_time()))?;
    // The recovery settled what the last run left, so the batch of the prune of the ledger below
    // stamps a command that it finished. The line of the step names what the recovery gave, so it
    // cannot move above the recovery.
    tracing::debug!(
        target: "tadoru::start",
        step = "recovered",
        finished = recovered.finished.len(),
        "the start reached a step"
    );
    if !recovered.is_empty() {
        tracing::warn!(
            finished = recovered.finished.len(),
            discarded = recovered.discarded.len(),
            unfinishable = recovered.unfinishable.len(),
            superseded = recovered.superseded.len(),
            journaled = recovered.journaled.len(),
            waiting = recovered.waiting.len(),
            owed_records = recovered.owed_records.len(),
            repaired = recovered.repaired.len(),
            settled = recovered.settled.len(),
            stopped = recovered.stopped.len(),
            every_zone_stopped = recovered.stopped_every.is_some(),
            "recovered commands the last run did not finish"
        );
    }
    // Before the adoption and the pass over the files, because each of them can publish a set.
    manager
        .zones()
        .signing()
        .hold_at_start(UnixSeconds::new(unix_time()))?;
    tracing::debug!(target: "tadoru::start", step = "held", "the start reached a step");
    Ok(())
}

/// The configuration files as the first generation, where there is none yet.
fn adopt_files(manager: &config::ConfigManager) -> Result<(), Box<dyn std::error::Error>> {
    // A file that the running revision records under a name that the walk skips, which an older
    // build could write: said once, before the adoption and the pass below read by the walk and
    // leave it out.
    cli::skipped_names_at_start(manager);

    // The configuration files as they stand become the first generation, if
    // there is not one already. Everything after this compares against a
    // generation, and on a first boot there is none to compare against.
    // A refusal is judged again at the next start, so the message says so: the cause can be the
    // build or the machine rather than the files.
    if let Some(revision) = manager
        .adopt(UnixSeconds::new(unix_time()))
        .map_err(|error| refuse_adoption(&error))?
    {
        tracing::info!(
            revision = revision.value(),
            "adopted the configuration files as revision {revision}"
        );
    }
    Ok(())
}

/// One pass over the config root, so an edit made while the server was stopped is a revision.
fn reconcile_files(manager: &Arc<config::ConfigManager>) {
    // One pass over the config root before anything reads it, so an edit made
    // while the server was stopped is already a revision by the time the
    // configuration is loaded. Loading first meant a config file deleted while
    // stopped stopped the server before the reconcile could record the
    // deletion. Found by review.
    let reconciler = config::watcher::Reconciler::new(Arc::clone(manager));
    // An edit that a refusal left is judged again here, once for each start, because the refusal
    // can have come from the machine, the build or a stop of the last run.
    match reconciler.reconcile_at_start(UnixSeconds::new(unix_time())) {
        // The pass judged nothing, so an edit made while the server was stopped
        // is not a revision, and what `load` reads below is whatever the config
        // root holds. The server still starts: refusing to answer over this
        // turns a recoverable problem into an outage, and the message says what
        // an operator has to put right.
        Ok(done) => match done.unjudged {
            // Nothing went wrong with a file, and nobody has to act on one.
            Some(why @ config::watcher::Unjudged::NotSettled(_)) => tracing::info!(
                %why,
                "the configuration files were not judged at startup, and a later pass takes each \
                 edit made while this server was stopped"
            ),
            Some(why) => tracing::error!(
                %why,
                "the configuration files were not judged at startup, so no \
                 edit made while this server was stopped became a revision"
            ),
            None => {}
        },
        Err(error) => {
            // The summary, which quotes no value of a file.
            tracing::error!(
                error = %error.logged(),
                "could not read the configuration files at startup"
            );
        }
    }
    start_step("reconciled");
}

/// The revision that runs, read from its generation, and the place of the query log that it asks
/// for.
fn read_running(
    manager: &config::ConfigManager,
    roots: &Roots,
    reloading: &Reloading,
    telemetry: &mut query_log::Running,
    remade: bool,
) -> Result<settings::Unserved, Box<dyn std::error::Error>> {
    // No fallback to the defaults here, and that is the point. Once a
    // generation is running, a file that is missing is somebody's deletion:
    // either the pass above judged it, or the pass above failed and nothing has
    // judged it yet. Writing a default in the second case undoes a deletion
    // nobody looked at, and the next pass then imports that default as an edit.
    // The defaults are written on a first boot and nowhere else.
    // Found by review.

    // What the server runs, read from the **generation** rather than from the
    // config root. The generation is the truth and the config root is a copy of
    // it, so a half-finished projection or an edit the
    // pass above could not judge changes what an operator reads and not what
    // the server answers with.
    //
    // A command applied above committed and published its own snapshot. Where
    // nothing changed, nothing is published yet: the generation that is already
    // current is bound, served and published below, by the same three steps a
    // command goes through, inside the replay of the journals, which also
    // publishes again where it changed a zone.
    // Checked against the record, not only pointed at. A generation that does not
    // match what was recorded for it stops the start, and the error says so: serving an
    // older one instead left the pointer naming one revision while the server ran
    // another.
    let Some(revision) = manager.verified_current()? else {
        return Err(
            "this state root has adopted no configuration, so there is nothing to \
             serve. Restore from a backup, or move the state root aside to start fresh"
                .into(),
        );
    };
    // The blocklists this server already has, before anything is bound. A listener that starts
    // first answers the first queries of every restart with no blocklists at all, which is a
    // window of a house being unprotected after every upgrade. This is not a fetch: it reads what
    // is in the state root, and the refresh task fetches afterwards.
    // Found by review. The
    // rules of the records of the zones run in `replay_and_publish` below, so a start that they
    // refuse reads the blocklists first. That load writes nothing to the disk.
    let held = manager.snapshot_of(revision)?;
    // The place of the query log, from the revision that runs, which the writer settles on its own
    // thread. An adoption or a reconcile above can have applied a revision already, with its
    // listeners bound and answering, so a query can come first: its row waits in the queue. This
    // comes before the load of the blocklists and the replay and the publish of the running
    // revision below.
    let asked = telemetry_place::asked(roots, &held.node, &held.server);
    reloading.reload.serve_telemetry(
        telemetry_place::served(&asked),
        telemetry_place::retention_served(&asked),
    );
    telemetry_place::place(
        &mut telemetry.placer,
        asked,
        privacy_of(&held.server),
        remade,
        roots,
    );
    Ok(held)
}

/// The blocklists that this server already has, before anything is bound. A signal cuts the load,
/// and comes back as the error.
fn load_blocklists(
    runtime: &tokio::runtime::Runtime,
    stops: &mut Stops,
    manager: &Arc<config::ConfigManager>,
    held: &settings::Unserved,
    compiled: &Arc<arc_swap::ArcSwap<blocklist::Sources>>,
) -> Result<blocklist_sources::ArrivedAt, String> {
    // And when the body behind each of them arrived, which a report needs and the record of the
    // last pass cannot say after a restart.
    // A signal cuts it, since it writes nothing.
    runtime.block_on(async {
        tokio::select! {
            biased;
            signal = stops.asked() => Err(signal),
            loaded = async {
                held_for_tests_async("TADORU_TEST_HOLD_IN_LOAD").await;
                let revision = held.revision;
                blocklist_sources::load(manager, revision, &held.blocking, compiled).await
            } => Ok(loaded),
        }
    })
}

/// The journal of each zone replayed onto the zone of the generation, and the running revision
/// bound, committed and published.
fn replay_and_serve(
    manager: &config::ConfigManager,
    held: settings::Unserved,
    reloading: &Reloading,
) -> Result<(), Box<dyn std::error::Error>> {
    // The journal of each zone, replayed onto the zone of the generation, and the result published:
    // an update is answered once its transaction is in the journal, so a zone served without it
    // loses that update at every restart. A zone
    // whose files are known to be behind its journal is stopped and answers SERVFAIL, and a zone
    // that nothing places against its journal serves its files and takes no update. The replay logs
    // why. The publish runs where the revision is not live yet, or where a zone was replayed or
    // stopped. The reconcile above can have published the revision already, as every generation
    // does: each journal that it places replayed, and each zone known to be behind its journal
    // stopped. This publishes what the start decided, with its writes: a
    // torn append cut, a header cut short moved aside. The heads of the replayed zones are set
    // after it.
    let replayed = manager.zones().replay_and_publish(held, |snapshot| {
        // The snapshot read above rather than a second read of the same revision. Validating a
        // revision compiles every group's pattern rules, so a second read paid for that twice at
        // every start. Found by review.
        reloading.reload.bind_for(&snapshot).map_err(|problem| {
            format!("the configuration that is running cannot be served: {problem}")
        })?;
        // The same order as the write path: bind, commit, publish. A published
        // revision is one the query path is already running, and a start that
        // published first said otherwise for as long as the commit took. Found by
        // review.
        //
        // The commit and the publish are one critical section, so a writer of
        // something keyed to a revision cannot read the revision before this one
        // while queries are already answered under this one. Found by review.
        reloading
            .live
            .publish_after(snapshot, |snapshot| reloading.reload.commit(snapshot));
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    for (zone, transactions) in &replayed.replayed {
        tracing::info!(%zone, transactions, "replayed the journal of the zone");
    }
    Ok(())
}

/// The change times of the records, and the moves of the serial witness, right after the publish.
fn settle_zones(manager: &config::ConfigManager, times: state_open::Times) {
    start_step("published");
    // The times of records from the open of the state file: each point is judged against the zones
    // that the replay published, after the adoption and the reconcile, before any writer of a zone.
    manager.zones().start_record_times(times);
    // The moves of the serial witness, right after the publish, each under its own hold of the lock
    // of the applier: a zone whose serial must move past the serial that it served waits for it
    // stopped, and serves once its move lands. The adoption of the edits that wait came first, so a
    // hand edit moves in its own text and gets no journal frame. Each move logs its own line.
    // Nothing waits where the start holds no serial witness.
    let moved = manager
        .witness()
        .run_serial_moves(UnixSeconds::new(unix_time()));
    if !moved.is_empty() {
        let served = moved
            .iter()
            .filter(|(_, outcome)| {
                matches!(
                    outcome,
                    config::MoveOutcome::Moved { .. } | config::MoveOutcome::Lifted
                )
            })
            .count();
        tracing::info!(
            zones = moved.len(),
            served,
            "ran the moves of the serial witness of the start"
        );
    }
    start_step("moved");
}

/// The refresh of the stub zones that learn their servers, once the start published its revision.
/// Each commit of the start loaded what the stubs kept in `stub.zone`, so a restart does not wait
/// for a primary, and the task follows from the last of them. It gets the client of the walk, with
/// the case marks and the sockets of the run. Gives the API's ends of its asks and its report.
fn watch_learned(
    runtime: &tokio::runtime::Runtime,
    path: &QueryPath,
    reloading: &Reloading,
) -> api::StubRefresh {
    let (marks, sockets) = {
        let walking = reloading
            .reload
            .walking
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (Arc::clone(&walking.case_marks), walking.sockets.clone())
    };
    let _runtime = runtime.enter();
    let (stub_refresh, asks) = refresh_handles();
    learned::watch(
        path.service.clone(),
        &reloading.live,
        &reloading.reload.learned,
        asks,
        move |snapshot: &settings::Snapshot| {
            outbound_client(&snapshot.server, &snapshot.node, &sockets, &marks)
        },
    );
    stub_refresh
}

/// The rest of the start once nothing can return early, `run`, and the stop.
///
/// It takes by value what the start made, in the order of their making. A function drops its
/// parameters after its own values, in the reverse order of the list, so they drop as the locals
/// of the start did.
#[allow(clippy::too_many_arguments)] // One per value of the start; by value in the order of making.
fn serve_and_stop(
    started: api::info::Started,
    opened: Opened,
    path: QueryPath,
    reloading: Reloading,
    manager: Arc<config::ConfigManager>,
    loaded: blocklist_sources::ArrivedAt,
    prune_warnings: record_prune::Warnings,
    stub_refresh: api::StubRefresh,
    roots: &Roots,
    pipe: &logging::Pipe,
    stops: &mut Stops,
) -> Result<(), Box<dyn std::error::Error>> {
    let snapshots = spawn_watches(&opened, &path, &reloading, &manager, roots, pipe);

    // From here on an edit to a config file becomes a command, so the promise
    // that these are text files you edit is one the server keeps while it runs
    // rather than only when it starts.
    let watcher = config::watcher::Watcher::start(Arc::clone(&manager), || {
        tadoru_core::UnixSeconds::new(unix_time())
    });
    // An unwind of the start here, in a debug build alone, for the test of the drain of the writes
    // of the client identity on that path.
    if failed_for_tests("TADORU_TEST_UNWIND_IN_SERVE") {
        held_for_tests("TADORU_TEST_HOLD_BEFORE_FAIL");
        std::panic::panic_any("the start unwound in its serve, as a test asked");
    }

    // The snapshots and the watcher run from here, so a failure from here on goes to the stop below
    // rather than returning past it.

    // The socket of the API, bound here and served by `run`, so that a socket that another server
    // holds fails the start before the task of NOTIFY sends anything. A token or a socket that
    // fails goes to the stop below, as a stop of a running server does.
    let going_on = ready_api(roots, &opened.auth, pipe, &opened.runtime);
    // What starts once `run` has looked for a stop for the last time, just before the doors and
    // the socket of the API serve. A start that fails, or that a signal stops, starts none of it.
    let (stop_checkpoints, checkpoints_stop) = tokio::sync::watch::channel(false);
    let mut notifying = None;
    let mut checkpoints = None;
    // The client of NOTIFY is the one of the walk, with the source addresses of `node.toml` and the
    // sockets of the run. The lock of the walk can wait for a reconcile of the watcher, so it is
    // taken here, before the last look for a stop, and `begin` waits on nothing.
    let notify_client = notify_client_of(&reloading.reload);
    // The refresh of secondaries, from the same lock. A clone of the API's end stays to the stop.
    let (copies, refresh) = secondary_refresh::Refresh::of(&reloading.reload, path.notify_wake);
    let mut refreshing = None;
    // Out of `path` first, so the closure below holds it apart from `path` and drops it after
    // `notify_client`, in the order of its first mention.
    let update_requests = path.update_requests;
    let begin = || {
        // The task of NOTIFY, after the last step of the start that can fail, so a start that
        // fails sends no datagram. The
        // witness moved its serials and the prune ran, so its first read names the serials that
        // the start serves, and plain TCP already streams the transfer that a NOTIFY leads to.
        // Every publish after this call wakes it, the updates below included.
        notifying = Some(notify::task::start(
            path.service.clone(),
            &reloading.live,
            notify_client,
        ));
        // The refresh task of the secondary zones, beside the task of NOTIFY.
        refreshing = Some(refresh.start(&reloading.live, &manager, roots.state.path.clone()));
        // The command applier's end of the channel of updates. After `replay_and_publish` above,
        // so no update applies before the zones it reads hold their journals. Updates that
        // arrived since the listeners started wait in the channel with their deadlines, and one
        // whose deadline passed is dropped unanswered. A start that does not go on answers none:
        // the stop drops what waits.
        start_step("updates");
        opened
            .runtime
            .spawn(updates::answer(Arc::clone(&manager), update_requests));
        // The timer of the checkpoints beside it. It gives way while the queue of the query path
        // holds an update, and it stops before the runtime does.
        start_step("timer");
        checkpoints = Some(opened.runtime.spawn(updates::checkpoints(
            Arc::clone(&manager),
            path.service.update_queue().unwrap_or_default(),
            checkpoints_stop,
            prune_warnings,
        )));
        opened
            .runtime
            .spawn(audit_clean::task(&manager, &opened.auth));
    };

    let routes = spawn_routes(&opened.runtime, &path.service, &snapshots, &reloading);
    let secret_tasks =
        secret_tasks::spawn_secrets(&opened.runtime, opened.secrets, &reloading, &manager);

    let outcome = match going_on {
        Err(error) => Err(error),
        Ok(api_socket) => opened.runtime.block_on(run(
            Parts {
                live: &reloading.live,
                manager: &manager,
                auth: &opened.auth,
                queries: path.queries.clone(),
                compiled: &path.compiled,
                switch: &path.switch,
                loaded,
                cache: routes.cache_control,
                upstreams: routes.upstreams_control,
                search: routes.search_control,
                dns_client: routes.dns_client_control,
                signatures: &reloading.signatures,
                clock: &reloading.clock,
                lifted: &reloading.lifted,
                anchors: &reloading.anchor_report,
                certificates: reloading.listeners.certificate_report(),
                discovery: reloading.listeners.discovery_report(),
                secrets: secret_tasks.secret_health,
                node_secrets: secret_tasks.secret_control,
                transfer_identity: api::transfer_identity::IdentityControl::new(
                    reloading.reload.client_identity.door(),
                ),
                tsig_control: secret_tasks.tsig_control,
                listeners: &reloading.listeners,
                zones: zone_handles(&path.service, reloading.aname_read, stub_refresh, &copies),
                started,
                update_check: reloading.reload.release_check.as_ref(),
                serving: Arc::clone(&reloading.reload.serving),
                logs: pipe.logs(),
                metrics: Arc::clone(&reloading.reload.metrics),
                updates: path.service.update_queue().unwrap_or_default(),
                lists_password: reloading.reload.ways.lists().clone(),
            },
            api_socket,
            stops,
            reloading.stopping,
            begin,
        )),
    };
    // A signal from here on ends the stop where it stands, so a stop that waits on a writer with no
    // bound can still be ended without SIGKILL.
    stops.begin_stop();
    stop_serving(
        &reloading.reload,
        &reloading.listeners,
        notifying,
        refreshing,
        &opened.runtime,
    );
    drop(copies);

    // The order here is what makes a stop clean, and it is the reverse of the order
    // things were started in.
    stop_snapshots_and_secrets(
        snapshots,
        &opened.runtime,
        secret_tasks.secret_routes,
        secret_tasks.secret_task,
    );
    // The runtime before the writer of the query log, because it owns the tasks that are still
    // writing: a query being answered puts a row on the query log's queue, and the writer's drain
    // cannot be the last word while a producer is still running. Then the writer, which flushes
    // what it holds. Found by review, which pointed out that the writer was stopped while the
    // listeners were still answering.
    //
    stop_writers(
        &opened.runtime,
        &stop_checkpoints,
        checkpoints,
        watcher,
        &manager,
    );
    stop_runtime(opened.runtime, opened.metrics);
    // Nothing writes the configuration now: the applier is closed, after the timer, the watcher
    // and the writer that held it. So the revision in force is the last one. A revision that
    // turned the snapshot off after its task ended still deletes the file.
    snapshots::settle(&reloading.live, &roots.state.path);
    // No walk fails a copy now. A failure whose file the loop did not delete deletes it here.
    routes.withdraws.settle(&roots.state.path);
    // A query log that still opens gets 5 seconds. Past them, the stop leaves its thread to the
    // exit of the process, and the step of the upgrade that runs then does not commit.
    drop(path.telemetry);
    outcome
}

/// The tasks beside the queries once the start published its revision: the reports, the watches
/// of the listeners, the ACME task and the cache snapshot, whose handle this gives.
fn spawn_watches(
    opened: &Opened,
    path: &QueryPath,
    reloading: &Reloading,
    manager: &Arc<config::ConfigManager>,
    roots: &Roots,
    pipe: &logging::Pipe,
) -> snapshots::Snapshots {
    // A metrics endpoint that was asked for and could not be served is reported and
    // does not stop the start.
    //
    // It used to stop it, on the reasoning that an operator who asked for something
    // this cannot give should hear about it. Review pointed out what that costs: the
    // endpoint is installed after the generation is current, so a change that could
    // not install it leaves a **running** server whose next restart refuses to come
    // up. A server that will not answer DNS because a reporting port is taken is the
    // wrong trade, and the log line is the way to hear about it.
    let snapshot = reloading.live.snapshot();
    if snapshot.node.metrics_listen().is_some() && !reloading.reload.serving_metrics() {
        tracing::error!(
            metrics = ?snapshot.node.metrics_listen(),
            "the metrics endpoint could not be served, and this server is answering \
             DNS without it"
        );
    }

    // On its own clock, because reading the size costs a read lock on every
    // shard and the query path must not pay for reporting.
    report_cache_size(opened.runtime.handle(), Arc::clone(&path.cache));
    process_memory::report(opened.runtime.handle());
    report_log_loss(opened.runtime.handle(), pipe.clone());
    report_journals(opened.runtime.handle(), Arc::clone(manager));

    // certbot renews the certificate without telling anybody, so a watch reads the metadata of the
    // files every 30 seconds, and their content where it moved and every hour.
    listeners::watch_certificates(
        opened.runtime.handle(),
        Arc::clone(&reloading.listeners),
        Arc::clone(&reloading.live),
    );
    listeners::watch_self_signed(
        opened.runtime.handle(),
        Arc::clone(&reloading.listeners),
        Arc::clone(&reloading.live),
    );

    // A socket keeps the index of the device of its bind, so a device made again under its name
    // leaves the listener on the old one. The watch reads each socket every 10 seconds, and warns.
    listeners::watch_devices(opened.runtime.handle(), Arc::clone(&reloading.listeners));

    // The ACME task, after the first commit, which served what `pki/acme/` holds. It orders while
    // the source is ACME and no certificate serves, and renews before the end of the one that does.
    // The probes of the wait of dns-01 count against the sockets of the run, and share the case
    // marks, as every other client does.
    let shared = {
        let walking = reloading
            .reload
            .walking
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        dns01_wait::Shared {
            marks: Arc::clone(&walking.case_marks),
            sockets: walking.sockets.clone(),
        }
    };
    reloading.reload.renewal.spawn(
        opened.runtime.handle(),
        &reloading.listeners,
        (manager, &path.service, shared),
        Arc::clone(&reloading.live),
        Arc::clone(&reloading.clock),
        (
            reloading.reload.trust.roots(),
            reloading.reload.ways.acme().clone(),
        ),
    );

    // The cache snapshot, loaded after the first commit and beside live queries, and written on its
    // own clock. A load that held the listeners back
    // would put the size of the file on the time to the first answer.
    snapshots::Snapshots::start(
        opened.runtime.handle(),
        path.service.clone(),
        Arc::clone(&path.cache),
        Arc::clone(&reloading.live),
        Arc::clone(&reloading.clock),
        &roots.state.path,
    )
}

/// The setup token, where nobody can log in yet, and the socket of the API, bound here and served
/// by `run`. A failure is the value, which goes to the stop.
fn ready_api(
    roots: &Roots,
    auth: &Arc<state::AuthStore>,
    pipe: &logging::Pipe,
    runtime: &tokio::runtime::Runtime,
) -> Result<api::Listening, Box<dyn std::error::Error>> {
    // The one-time token that creates the first administrator, when there is
    // nobody who can log in. Written to a file at mode 0600 and printed
    // only when this is a terminal: a secret on standard output lives in
    // `journalctl` and in `docker logs` for as long as those are kept. A token that cannot be
    // written fails the start through the stop below.
    let now = tadoru_core::UnixSeconds::new(unix_time());
    let set_up: Result<(), Box<dyn std::error::Error>> =
        match api::setup::ensure(&roots.state.path, auth, now) {
            Err(error) => Err(error.into()),
            Ok(api::setup::Setup::Written(token)) => {
                let file = api::setup::path(&roots.state.path);
                tracing::warn!(
                    path = %file.display(),
                    "nobody can log in yet, so a one-time setup token was written. It \
                     lasts a day and it creates the first administrator"
                );
                if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
                    printed_token(pipe, &token, &file);
                }
                Ok(())
            }
            // Kept, and printed all the same. The first commit of a first boot writes the
            // token as part of the rule that credentials follow identities, so by the
            // time this runs the token already exists and this call keeps it. Printing
            // only on `Written` meant a first boot from a terminal never showed the
            // token it had just made. Found by review.
            Ok(api::setup::Setup::Kept) => {
                let file = api::setup::path(&roots.state.path);
                tracing::warn!(
                    path = %file.display(),
                    "nobody can log in yet, so the one-time setup token in the state root \
                     is what creates the first administrator"
                );
                if std::io::IsTerminal::is_terminal(&std::io::stdout())
                    && let Some(token) = api::setup::read(&file)
                {
                    printed_token(pipe, &token, &file);
                }
                Ok(())
            }
            Ok(api::setup::Setup::NotNeeded) => Ok(()),
        };
    set_up.and_then(|()| {
        let api_socket = runtime
            .block_on(api::listening_on(&roots.runtime.path))
            .map_err(|error| format!("the management API failed: {error}"))?;
        held_for_tests("TADORU_TEST_HOLD_AFTER_BIND");
        Ok(api_socket)
    })
}

/// The client of NOTIFY: the one of the walk, with the source addresses of `node.toml` and the
/// sockets of the run.
fn notify_client_of(
    reload: &Arc<Reload>,
) -> impl Fn(&settings::Snapshot) -> UpstreamClient + Send + 'static {
    walk_held_for_tests(reload);
    marked_for_tests("TADORU_TEST_MARK_WALK");
    let walking = reload
        .walking
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    clients(walking.sockets.clone(), Arc::clone(&walking.case_marks))
}

/// The routes that the query path answers: the cache, the figures of the upstreams, the blocking
/// search and the DNS client.
fn spawn_routes(
    runtime: &tokio::runtime::Runtime,
    service: &DnsService,
    snapshots: &snapshots::Snapshots,
    reloading: &Reloading,
) -> Routes {
    // The two cache routes, answered on the query path. The flush has the snapshot task delete the
    // file, so it goes through that task's handle.
    let (cache_control, cache_asks) = api::cache::CacheControl::channel();
    runtime.spawn(cache_routes::answer(
        service.clone(),
        snapshots.deleter(),
        cache_asks,
    ));
    let (upstreams_control, upstreams_asks) = api::upstreams::UpstreamsControl::channel();
    runtime.spawn(upstream_routes::answer(service.clone(), upstreams_asks));
    // Each failure of a copy of the local root that the slot counts flushes the cache and tries to
    // delete the file the same way.
    let withdraws = local_root::watch_withdraws(runtime.handle(), &reloading.reload, snapshots);
    // The blocking search, answered by the functions of the query path.
    let (search_control, search_asks) = api::search::SearchControl::channel();
    runtime.spawn(search_route::answer(service.clone(), search_asks));
    // The DNS client, whose task asks a server with the socket budget of the run and the TLS
    // clients of the forwarders, after the rule of the target.
    let (dns_client_control, dns_client_asks) = api::dns_client::DnsClientControl::channel();
    {
        let sockets = reloading
            .reload
            .walking
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sockets
            .clone();
        let transports = resolver::dns_client::Transports::new(sockets);
        let transports = match reloading.reload.trust.clients() {
            Some(clients) => transports.with_tls(clients),
            None => transports,
        };
        let asking = dns_client_route::Asking {
            live: Arc::clone(&reloading.live),
            listeners: reloading.listeners.dns_listeners(),
            transports,
        };
        runtime.spawn(dns_client_route::answer(
            asking,
            service.clone(),
            dns_client_asks,
        ));
    }
    Routes {
        dns_client_control,
        search_control,
        withdraws,
        upstreams_control,
        cache_control,
    }
}

/// What [`spawn_routes`] made: the ends of the routes that `run` gives the API.
///
/// The fields are in the reverse order of their making, for the drop order: a struct drops its
/// fields in the order of their declaration, and the start dropped these values, as its locals,
/// in the reverse order of their making.
/// The drop of each field acts: it closes the channel to its task.
struct Routes {
    /// The end of the route of the DNS client.
    dns_client_control: api::dns_client::DnsClientControl,
    /// The end of the route of the blocking search.
    search_control: api::search::SearchControl,
    /// The failures of a copy of the local root that the slot counts, and the last one whose file
    /// the loop deleted.
    withdraws: local_root::Withdraws,
    /// The end of the route of the upstreams.
    upstreams_control: api::upstreams::UpstreamsControl,
    /// The end of the two cache routes.
    cache_control: api::cache::CacheControl,
}

/// The stop of what serves: the update check, NOTIFY, secondary refresh, and the console doors.
fn stop_serving(
    reload: &Reload,
    listeners: &listeners::Listeners,
    notifying: Option<notify::task::Notifier>,
    refreshing: Option<tasks::secondary::Watching>,
    runtime: &tokio::runtime::Runtime,
) {
    // The update check for good, as the stop of `run` closed it already where `run` chose its stop:
    // a run that ended before that, and the commit of a writer that the stop waits for below,
    // start no check. An early stop needs no such step, because it stops the
    // runtime at once, and with it the task of the check.
    reload.close_release_check();
    held_for_tests("TADORU_TEST_HOLD_IN_STOP");
    // NOTIFY first, and joined: a change that commits during the stop would else send a NOTIFY
    // while the listeners go, and the transfer that it asks for would fail. The stop cuts each
    // round in flight and waits for its socket to close, and the next start notifies again.
    if let Some(notifying) = notifying {
        runtime.block_on(notifying.stop());
    }
    // No NOTIFY goes out from here on, for any serial: this, and not the signal, is where NOTIFY
    // stops. An update can commit between the signal and here, and its round can send.
    held_for_tests("TADORU_TEST_HOLD_AFTER_NOTIFY");
    // The refresh of the secondary zones, before the applier closes.
    secondary_refresh::stop(refreshing, runtime);
    held_for_tests("TADORU_TEST_HOLD_AFTER_REFRESH");
    // The writes of the client identity of transfers, before the runtime and the owner lock: the
    // door and the settle job start none from here on, and the stop waits for each that runs.
    reload.client_identity.stop_writes(runtime);
    // The state of the API holds the applier, and the listener set that keeps it for the doors is
    // a hook of the applier. Forgetting it breaks that loop, so the applier and its database close
    // when the stop drops them. Found by the test of `zone export` after a stop.
    listeners.forget_doors();
    // The UDP doors of the console close with `H3_NO_ERROR`, and the close gets a moment to reach
    // their clients, which would else wait for their idle timeout.
    runtime.block_on(listeners.close_doors(listeners::CLOSE_FLUSH));
}

/// The stop of the cache snapshot, then of the task of the routes of the secrets and of the secret
/// task.
fn stop_snapshots_and_secrets(
    snapshots: snapshots::Snapshots,
    runtime: &tokio::runtime::Runtime,
    secret_routes: secret_tasks::RouteTasks,
    secret_task: secrets::Stopper,
) {
    // The cache snapshot before all of it, while the listeners still answer, with its own deadline.
    // A write that misses it keeps the previous file.
    snapshots.stop(runtime);
    // The secret task before the runtime and the owner lock: it refuses what waits, and the file
    // work of the change in progress ends, so none outlives the lock.
    // The task of its routes first: it answers what waits and joins each change that it took, so
    // each change is logged with its actor before the runtime goes.
    runtime.block_on(wait_for(
        async {
            secret_routes.stop().await;
            secret_task.stop().await;
        },
        "the stop waits for a change of a secret of the node to finish",
        WRITERS_STOPPING,
    ));
}

/// End every writer of the configuration, before the runtime, and in this order.
///
/// The timer of the checkpoints first, where the start began it: it looks at the stop before it
/// starts a checkpoint, so at most one runs, and the stop waits for it. Then the watcher, which
/// finishes the pass it runs and starts no other. Then the applier is closed
/// (`ConfigManager::close`): the close waits for the writer that holds its lock, an API change or
/// an update, and every writer after it refuses and writes nothing. All of it comes before the
/// runtime stops, because the API writes run on its blocking pool, and the hooks of a writer can
/// use the runtime. Each wait is said once after `WRITERS_STOPPING`, and waits on. Review found
/// writers that `shutdown_timeout` left running.
fn stop_writers<T>(
    runtime: &tokio::runtime::Runtime,
    stop_checkpoints: &tokio::sync::watch::Sender<bool>,
    checkpoints: Option<tokio::task::JoinHandle<T>>,
    watcher: config::watcher::Watcher,
    manager: &Arc<config::ConfigManager>,
) {
    let _ = stop_checkpoints.send(true);
    manager.zones().signing().stop_runs();
    if let Some(checkpoints) = checkpoints {
        let _ = runtime.block_on(wait_for(
            checkpoints,
            "the stop waits for a checkpoint to finish",
            WRITERS_STOPPING,
        ));
    }
    // In the runtime, which `spawn_blocking` needs, so the future is made inside the block.
    let (watched, _) = runtime.block_on(async {
        wait_for(
            tokio::task::spawn_blocking(move || drop(watcher)),
            "the stop waits for the watcher to finish a pass",
            WRITERS_STOPPING,
        )
        .await
    });
    if let Err(error) = watched {
        did_not_stop(Writer::Watcher, &error);
    }
    let closing = Arc::clone(manager);
    let (closed, _) = runtime.block_on(async {
        wait_for(
            tokio::task::spawn_blocking(move || closing.close()),
            "the stop waits for a change of the configuration to finish",
            WRITERS_STOPPING,
        )
        .await
    });
    if let Err(error) = closed {
        did_not_stop(Writer::Applier, &error);
    }
}

/// A writer of the configuration that the stop waits for.
#[derive(Clone, Copy, Debug)]
enum Writer {
    /// The watcher of the config root.
    Watcher,
    /// The applier of the config manager.
    Applier,
}

/// Log a writer whose task did not end with its result, by the id of the task and how it ended,
/// never by the message of a panic, which the panic hook writes to standard error.
fn did_not_stop(writer: Writer, error: &tokio::task::JoinError) {
    let error = crate::ended(error);
    match writer {
        Writer::Watcher => tracing::error!(%error, "the watcher did not stop cleanly"),
        Writer::Applier => tracing::error!(%error, "the applier did not close cleanly"),
    }
}

/// Publish how much the cache holds, every ten seconds.
///
/// A gauge is a number sampled rather than counted, and reading it costs a read
/// lock on every shard. Doing that on the query path would put the cost of
/// reporting on the thing being reported, so a task does it on its own clock.
/// Ten seconds is shorter than any dashboard's refresh and long enough that the
/// cost does not matter.
fn report_cache_size(runtime: &tokio::runtime::Handle, cache: std::sync::Arc<cache::Cache>) {
    runtime.spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            every.tick().await;
            #[allow(clippy::cast_precision_loss)]
            {
                gauge!(cache_telemetry::ENTRIES).set(cache.len() as f64);
                gauge!(cache_telemetry::BYTES).set(cache.accounted_bytes() as f64);
                gauge!(cache_telemetry::SPAN_BYTES).set(cache.span_bytes() as f64);
            }
        }
    });
}

/// Publish the lines that the log lost, every ten seconds, as `dns_log_dropped_total`
/// ([`logging::Pipe::publish`]). The task never logs, so it counts while standard output is
/// blocked.
fn report_log_loss(runtime: &tokio::runtime::Handle, pipe: logging::Pipe) {
    runtime.spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            every.tick().await;
            pipe.publish();
        }
    });
}

/// Print the setup token `token` of the file `file` for a person at the terminal, through the
/// queue of the log and outside the log itself. A paused terminal then holds the thread
/// of the log alone, and the token never enters a line of the log.
fn printed_token(pipe: &logging::Pipe, token: &tadoru_core::Secret, file: &std::path::Path) {
    pipe.print(&format!(
        "setup token: {}\nIt works once, it lasts a day, and it is also in {}.\n",
        token.expose(),
        file.display()
    ));
}

/// Publish whether blocking is off, every ten seconds.
///
/// Sampled on a clock rather than written where the switch changes, for the same reason the
/// blocklist ages are: the value changes while nothing happens. A timed disable ends when its
/// deadline passes, and no request has to arrive for that. Writing the gauge on the query path
/// left a disable on a quiet server reading 0, which is the case the gauge exists for. Found by
/// review.
///
/// This reads the switch and does not write it. Normalizing an expired `OffUntil` back to `On`
/// stays with the request that notices, so the log line that says blocking is back keeps one
/// writer.
fn report_switch(switch: Arc<arc_swap::ArcSwap<tadoru_core::Switch>>) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            every.tick().await;
            sample_switch(&switch);
        }
    });
}

/// One sample of `dns_blocking_disabled`: 1 while the switch is off, whatever the setting says.
fn sample_switch(switch: &arc_swap::ArcSwap<tadoru_core::Switch>) {
    let off = switch.load().is_off(std::time::Instant::now());
    gauge!(telemetry::BLOCKING_DISABLED).set(f64::from(u8::from(off)));
}

/// Log what a revision does with the setting `enabled` of `blocking.toml`, from the setting that
/// ran before it, or `None` at a start.
///
/// A start with the setting false warns, and so does each revision that turns it off, because a
/// server that comes up with blocking off is a server that nobody notices.
/// A revision that turns it on again says so.
/// A revision that keeps it says nothing, so a change of another file adds no line.
fn warn_setting(before: Option<bool>, enabled: bool, revision: u64) {
    match (before, enabled) {
        (None, false) => tracing::warn!(
            revision,
            "blocking is off for every client, because the setting enabled = false of \
             blocking.toml says so, and tadoru blocking enable does not turn it on"
        ),
        (Some(true), false) => tracing::warn!(
            revision,
            "this revision turns blocking off for every client: the setting enabled of \
             blocking.toml is false, and tadoru blocking enable does not turn it on"
        ),
        (Some(false), true) => tracing::info!(
            revision,
            "this revision turns the setting enabled of blocking.toml on again, so blocking is in \
             force where the switch is on"
        ),
        (None | Some(true), true) | (Some(false), false) => {}
    }
}

/// Publish whether the setting `enabled` of `blocking.toml` turns blocking off, as
/// `dns_blocking_setting_disabled`.
///
/// Written at each revision rather than sampled on a clock, unlike the gauge of the switch: the
/// setting changes only with a revision, and the commit of every revision calls this, the first
/// one at a start included.
fn report_setting(blocking: &settings::blocking::Blocking) {
    gauge!(telemetry::BLOCKING_SETTING_DISABLED).set(f64::from(u8::from(!blocking.enabled())));
}

/// Publish the transactions of the journal of each zone past its base, every ten seconds, as
/// `dns_journal_transactions`.
///
/// The count comes from `config::ZonesHandle::journal_transactions` on a blocking thread, because it can
/// read a journal and the ledger. It reads a journal only where the file or the running revision
/// moved since its last read, so an idle server reads none.
fn report_journals(runtime: &tokio::runtime::Handle, manager: Arc<config::ConfigManager>) {
    runtime.spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_secs(10));
        // A sample that takes longer than the interval, such as after a revision over many large
        // journals, is followed by one sample, and not by a burst of the ticks that it missed.
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut shown = std::collections::BTreeSet::new();
        loop {
            every.tick().await;
            let reading = Arc::clone(&manager);
            let Ok(counts) =
                tokio::task::spawn_blocking(move || reading.zones().journal_transactions()).await
            else {
                continue;
            };
            publish_journal_counts(&counts, &mut shown);
        }
    });
}

/// Set `dns_journal_transactions` for each zone of `counts` with a count, and to 0 once for each
/// zone of `shown` that the live snapshot no longer holds, which `counts` then lacks. A zone whose
/// count is unknown this time keeps its last value, or has no series yet. A zone that a revision
/// deletes reads 0 until the process ends: the exporter drops a series only on an idle timeout of a
/// whole kind of metric, which would also drop the gauges that are set only when they change (see
/// [`report_blocklists`]). Review found an unknown count shown as 0.
fn publish_journal_counts(
    counts: &std::collections::BTreeMap<zone::ZoneId, config::JournalCount>,
    shown: &mut std::collections::BTreeSet<String>,
) {
    let held: std::collections::BTreeSet<String> = counts
        .keys()
        .map(|zone| String::from(zone.as_str()))
        .collect();
    for (zone, count) in counts {
        if let config::JournalCount::Count(count) = count {
            #[allow(clippy::cast_precision_loss)]
            gauge!(telemetry::JOURNAL_TRANSACTIONS, "zone" => String::from(zone.as_str()))
                .set(*count as f64);
            shown.insert(String::from(zone.as_str()));
        }
    }
    let gone: Vec<String> = shown.difference(&held).cloned().collect();
    for zone in gone {
        gauge!(telemetry::JOURNAL_TRANSACTIONS, "zone" => zone.clone()).set(0.0);
        shown.remove(&zone);
    }
}

/// Publish what each blocklist source holds, every ten seconds.
///
/// The three gauges of `blocklist::telemetry`. Sampled on a clock rather than set where a pass ends,
/// because the age of the content changes while nothing happens: a source nobody could reach for a
/// week is the case the age gauge exists for, and a value written once at the last pass would sit
/// there saying nothing.
///
/// Ten seconds, the same as the cache's own gauges. Reading them is two pointer loads and a walk of
/// at most 64 sources.
///
/// A source an operator removes stops being measured here, and the last value it published stays at
/// the endpoint until this process ends. The exporter drops a series only on an idle timeout, and
/// that timeout is by metric kind rather than by name: turning it on would also drop the gauge for
/// the running revision, which is written when a revision lands, and the one for open TCP
/// connections, which is written when a connection opens. So the health line is what says which
/// sources exist, and the manual says so. Raised by review, and this is the answer.
fn report_blocklists(
    live: Arc<settings::Live>,
    held: Arc<arc_swap::ArcSwap<blocklist::Sources>>,
    records: Arc<arc_swap::ArcSwap<blocklist::record::Records>>,
) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            every.tick().await;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| {
                    i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
                });
            // The sets the running revision asks for, by the key that carries the compile
            // settings. The map can hold a set compiled under settings a revision moved away from
            // until the sweep that narrows it, and publishing that one would report a number no
            // query can reach. Two sets for one id would also write the gauge twice in one tick,
            // and whichever went last would win. Found by review.
            let snapshot = live.snapshot();
            sample_sets(snapshot.blocking.sources(), &held.load());
            drop(snapshot);
            // How long since a pass over each source worked. A source that has never worked has no
            // age rather than an age of zero: zero reads as "checked just now", which is the
            // opposite of what is true. So nothing is published for it, and a source with no series
            // is a source that has never worked.
            for (id, attempt) in records.load().iter() {
                if let Some(age) = attempt.stale_for(now) {
                    #[allow(clippy::cast_precision_loss)]
                    gauge!(blocklist_telemetry::CHECK_AGE, "source" => String::from(id.as_str()))
                        .set(age as f64);
                }
            }
        }
    });
}

/// Write the rules and the bytes of the set that each source of the running revision serves.
///
/// The rules are those of the action of the source, under the label `action`: the block rules of a
/// block source, and the allow rules of an allow source. The series of the other action gets 0 at
/// each sample, from the action that the configuration names, whether or not a set is held under
/// the key of the source. The exporter never drops a series, so a source whose action changed would
/// otherwise keep the count of its old action beside the new one until its first pass.
/// The series of its own action, and the bytes,
/// are written only where its set is held, so a source whose set is not held under its key now
/// keeps its last count there. So does a source that the revision removed, until the process ends.
fn sample_sets(sources: &[settings::blocking::Source], sets: &blocklist::Sources) {
    for source in sources {
        let key = blocklist::SourceKey::new(source.id().clone(), source.inputs());
        let held = sets.get(&key);
        let name = String::from(source.id().as_str());
        for action in [blocklist::Action::Block, blocklist::Action::Allow] {
            let rules = match (action == source.action(), held) {
                (false, _) => 0,
                (true, Some(compiled)) => compiled.rules.rules_of(action),
                (true, None) => continue,
            };
            #[allow(clippy::cast_precision_loss)]
            gauge!(blocklist_telemetry::RULES, "source" => name.clone(), "action" => action.word())
                .set(rules as f64);
        }
        if let Some(compiled) = held {
            #[allow(clippy::cast_precision_loss)]
            gauge!(blocklist_telemetry::BYTES, "source" => name).set(compiled.rules.bytes() as f64);
        }
    }
}

/// Turn the forwarder list and its policy into what the pipeline takes.
///
/// The wait and the retries are those of a forwarder, `forwarder_timeout_ms` and
/// `forwarder_retries`, which fall back to `upstream_timeout_ms` and `max_retries` where the file
/// names none. The pipeline gives this `Resolution` to the ordinary list and to each `[[forward]]`,
/// and `forwarder_concurrency` to both alike. The walk keeps `upstream_timeout_ms`, through
/// [`outbound_client`].
fn build_forwarding(
    settings: &settings::Server,
    node: &settings::Node,
    walking: &Walking,
) -> Forwarding {
    // One upstream per address rather than one holding them all. Plain entries are separate
    // operators as far as this server knows. The addresses of one encrypted entry are separate
    // machines, so the latency choice works on each, and a fast secondary wins the first attempt.
    // Each entry takes the route of its
    // whole entry, by the routes of the revision, and a tunnel through the proxy reads the password
    // of the run at its open.
    let routes = node.routes().clone();
    let upstreams: Vec<Upstream> = settings
        .forwarders()
        .iter()
        .flat_map(|entry| Upstream::routed(entry, &routes))
        .collect();

    let policy = RetryPolicy {
        deadline: settings.resolution_deadline(),
        max_retries: settings.forwarder_retries(),
        ..RetryPolicy::default()
    };
    // The case of each query's name and the source ports it may use are both RFC 5452's
    // protection against a forged answer, and a forwarder copies the question back like any server.
    // The size that each query offers in its OPT record, `edns_upstream_payload`, as the walk
    // offers it.
    let client = randomising(
        UpstreamClient::new()
            .with_timeout(settings.forwarder_timeout())
            .with_payload_size(settings.edns_upstream_payload())
            .with_excluded_ports(node.exclude_ports())
            .with_sources(node.outbound_addresses())
            .with_budget(walking.sockets.clone())
            .with_password(walking.proxy_password.clone()),
        settings,
        &walking.case_marks,
    );
    // The connections of the run. `Reload::commit` puts the outbound rules of the revision on
    // them, where the revision goes live.
    let client = match &walking.encrypted {
        Some(encrypted) => client.with_encrypted(encrypted.clone()),
        None => client,
    };

    Forwarding {
        upstreams,
        routes,
        resolution: Resolution::new(client, policy),
        latency_alpha: settings.latency_alpha(),
        // Two at once for a question that a client waits for, where the file asks for it. The
        // pipeline keeps background work at one.
        concurrency: match settings.forwarder_concurrency() {
            settings::server::Concurrency::One => pipeline::Concurrency::One,
            settings::server::Concurrency::Two => pipeline::Concurrency::Two,
        },
    }
}

/// What each group blocks, from the two files of one generation.
///
/// The keys are built here because this is the one place that reads both files:
/// `clients.toml` names source ids, and `blocking.toml` defines each source with the
/// settings that fingerprint its key.
/// `sources = "all"` becomes every
/// source of this revision, which is a resolved list rather than a promise: a source added
/// tomorrow is another revision, and another call to this.
///
/// A group naming a source `blocking.toml` does not define is a refused revision, so the
/// missing case here cannot reach a running server.
fn build_groups(snapshot: &settings::Snapshot) -> pipeline::Groups {
    let (blocking, clients) = (&snapshot.blocking, &snapshot.clients);
    let keys: Vec<(&blocklist::SourceId, blocklist::SourceKey)> = blocking
        .sources()
        .iter()
        .map(|source| {
            (
                source.id(),
                blocklist::SourceKey::new(source.id().clone(), source.inputs()),
            )
        })
        .collect();

    let built = |group: &settings::clients::GroupConfig| pipeline::Group {
        name: group.name.clone(),
        sources: match &group.sources {
            settings::clients::Selection::AllEnabled => {
                keys.iter().map(|(_, key)| key.clone()).collect()
            }
            settings::clients::Selection::Only(named) => named
                .iter()
                .filter_map(|id| {
                    keys.iter()
                        .find(|(held, _)| *held == id)
                        .map(|(_, key)| key.clone())
                })
                .collect(),
        },
        blocking: group.blocking,
        entries: std::sync::Arc::clone(&group.entries),
        // The sets this revision compiled for this group, found by the group's name rather than by
        // its position. `settings::patterns::of`
        // owns what an absent name means, and says so in the log.
        patterns: settings::patterns::of(&snapshot.patterns, &group.name, snapshot.revision),
        // The group's own answer where it wrote one, and the `blocking.toml` answer where it
        // did not. `config` checks one file at a time, so this is the first reader that can
        // resolve it.
        blocked: group.blocked.unwrap_or_else(|| blocking.blocked()),
        // And the same for whether the names inside an answer are tested, which a group can turn
        // off without giving up its lists.
        cname_blocking: group
            .cname_blocking
            .unwrap_or_else(|| blocking.cname_blocking()),
        // The two built-in answers resolve the same way. A group writes its own only to keep
        // Firefox or Private Relay working for the machines in it.
        canary: group.canary.unwrap_or_else(|| blocking.canary()),
        private_relay_blocked: group
            .private_relay_blocked
            .unwrap_or_else(|| blocking.private_relay_blocked()),
    };

    let mut groups = clients.groups().iter().map(built);
    // The default group is the first one, in every revision. A `Checked` with no group at all
    // is not one this build can make, and taking the default from `Groups` rather than
    // inventing one keeps that true if it ever becomes possible.
    let default = groups.next().unwrap_or_default();
    pipeline::Groups::new(default, groups.collect())
}

/// How this server answers an IXFR. Every server of this build is one node, so it sends the
/// differences that it published. A cluster keeps `Whole` and keeps no list of differences, because
/// a cluster does not carry the apex, the serial and the digest of each change, nor the whole-zone
/// time with the witness.
const IXFR: pipeline::Ixfr = pipeline::Ixfr::Incremental;

/// The lists of differences that the gate `ixfr` reads: kept where it answers with them, so a
/// server that sends whole zones pays for none. One constant feeds both, so they never disagree.
const fn lists_of(ixfr: pipeline::Ixfr) -> config::DifferenceLists {
    match ixfr {
        pipeline::Ixfr::Incremental => config::DifferenceLists::Kept,
        pipeline::Ixfr::Whole => config::DifferenceLists::Off,
    }
}

/// What the pipeline runs, from what a generation says.
///
/// The whole snapshot rather than a field per file. Everything here comes from one revision, and
/// a caller that handed over the blocking of one revision and the patterns of another would build
/// a group whose rules were never checked together.
fn build_settings(snapshot: &settings::Snapshot, walking: &Walking) -> pipeline::Settings {
    let (settings, blocking, clients) = (&snapshot.server, &snapshot.blocking, &snapshot.clients);
    // From `node.toml` rather than from the shared file, because it is about the networks this
    // machine is plugged into. A cluster does not share it.
    let recursion = snapshot.node.recursion().clone();
    // What answers are validated with, where the switch is on. One clock gate and one trust point
    // for the life of the process, and a chain store per generation of the cache.
    let dnssec = walking
        .clock
        .as_ref()
        .filter(|_| settings.dnssec_validation())
        .map(|clock| {
            Arc::new(resolver::Validator {
                anchors: Arc::clone(&walking.anchors),
                chain: Arc::clone(&walking.chain),
                clock: Arc::clone(clock),
                grace_names: snapshot.node.clock_grace_names().to_vec(),
                negative: Arc::clone(&walking.negative),
                support: anchors::support(settings),
                failure_ttl: Duration::from_secs(u64::from(settings.failure_ttl())),
                aggressive: settings.aggressive_nsec(),
            })
        });
    pipeline::Settings {
        dnssec,
        // Every entry of the file, for the snapshot load. The validator reads the active entries,
        // which the NTA task publishes.
        negative_anchors: settings.negative_anchors().clone(),
        // Serve-stale. The window and the stale answer time
        // to live go to the cache instead, in `cache_policy`, because the sweep reads them there.
        stale_wait: settings.stale_max_wait(),
        stale_reset_ttl: Ttl::new(settings.stale_reset_ttl())
            .unwrap_or(pipeline::DnsService::DEFAULT_STALE_RESET_TTL),
        prefetch: settings.prefetch(),
        // What this revision blocks. The operator's own entries travel here compiled, and the
        // sources are named with the fingerprint of the settings they were named under, so a
        // request never reads a set built for settings nobody is running.
        blocking: pipeline::Blocking {
            // The setting `enabled` of `blocking.toml`, which the query path reads with the switch.
            enabled: blocking.enabled(),
            // `blocking.toml` bounds `answer_ttl_seconds` to a day, which is inside what `Ttl::new`
            // accepts, so the default is never used.
            ttl: Ttl::new(blocking.answer_ttl()).unwrap_or(pipeline::BLOCKED_TTL),
            report: blocking.block_report(),
            bypass: blocking.bypass().to_vec(),
            entries: std::sync::Arc::new(blocking.entries().clone()),
        },
        recursion,
        // The list of the encrypted transports, from `node.toml` for the same reason.
        encrypted_recursion: snapshot.node.encrypted_recursion().clone(),
        // Whether a listener reads that list, which an ANAME behind a forward checks.
        encrypted_listener: snapshot.node.encrypted_listener(),
        recursion_private_on_global: snapshot.node.recursion_private_on_global(),
        // From `server.toml`, unlike the list above it, because it is about answers rather than
        // about the networks this machine is plugged into. A cluster shares it.
        rebinding: settings.rebinding().clone(),
        // Who gets answers from a zone, from `[zones]` of `server.toml` for the same reason.
        zone_query_from: settings.zone_defaults().query_from().to_vec(),
        zone_notify_from: settings.zone_defaults().notify_from().to_vec(),
        // Who can transfer a zone whose `zone.toml` names no rules of its own, from
        // `[[zones.transfer.allow]]` of `server.toml`.
        // No rule by default, so no client can, loopback included. The listener of plain TCP
        // streams a transfer that these rules or those of the zone allow.
        zone_transfer: settings.zone_defaults().transfer().clone(),
        // The differences that this node published, for a server of one node.
        ixfr: IXFR,
        // The built-in zones alone, for a client outside that list: no zone of an operator
        // shadows them here. A set of no zone of an operator is never refused.
        built_in_zones: std::sync::Arc::new(
            zone::Zones::new(Vec::new(), settings.local_zones()).unwrap_or_default(),
        ),
        // What each group blocks, with the source ids it named turned into keys.
        groups: std::sync::Arc::new(build_groups(snapshot)),
        // Who each query is, from `clients.toml` as this generation checked it. Copied into
        // an `Arc` here, once per revision, the same way the operator's own blocking entries
        // are above. A query then reads the table and copies nothing.
        //
        // The table alone. The group each client is in travels inside it, and what a group
        // blocks stays in the snapshot until the code that acts on a group reads it.
        clients: std::sync::Arc::new(clients.clients().clone()),
        // Applied where the row is made, so what is not written cannot leak.
        privacy: privacy_of(settings),
        sample: query_log::OneIn::of(settings.keep_one_row_in()),
        // The names this server answers for itself, compiled where the revision was checked. The
        // snapshot's own pointer, cloned rather than the zones behind it, so building settings for
        // a revision copies no zone. The revision built the table once, where it was checked.
        zones: std::sync::Arc::clone(&snapshot.zones),
        // The stub zones of the revision and the rules of their routes, checked where the revision
        // was, against its zones and its forwards. The pointer is cloned, not the stubs behind it.
        stubs: std::sync::Arc::clone(&snapshot.stubs),
        stub_rules: snapshot.stub_rules.clone(),
        // Derived, not configured. The resolution is the long part and this is
        // the whole query, so the second must outlast the first.
        deadline: settings.resolution_deadline() + ANSWER_ALLOWANCE,
        failure_ttl: Ttl::new(settings.failure_ttl()).unwrap_or(Ttl::ZERO),
        forwarding: build_forwarding(settings, &snapshot.node, walking),
        walk: Some(build_walk_base(snapshot, walking)),
        root_hints: hints_of(settings),
        // The suffixes that go somewhere of the operator's choosing, checked where the revision
        // was. The pipeline builds one
        // client per entry, so the timeout and the retry policy of the list above apply to each.
        forwards: settings.forwards().clone(),
        // The limits from `server.toml` and the clients exempt from them from `node.toml`.
        rates: tadoru_core::RateLimits::new(
            settings.rate_queries_per_minute(),
            snapshot.node.rate_bypass().to_vec(),
        )
        .with_resolutions(
            settings.rate_resolutions_per_minute(),
            settings.rate_resolutions_in_flight(),
        )
        .with_connections(settings.rate_connections())
        .with_udp_queries(settings.rate_udp_queries_per_minute())
        .with_strangers(
            settings.rate_stranger_answers_per_minute(),
            settings.rate_stranger_answers_per_second(),
        ),
        // The window those limits count over, which `config` held to 1 to 60 minutes.
        rate_window: pipeline::rate::Window::of_minutes(settings.rate_window_minutes()),
        // The grouping of those clients, whose lengths `config` held to 8 to 32 and 32 to 128.
        rate_prefix: pipeline::rate::Grouping::of_lengths(
            settings.rate_prefix().v4(),
            settings.rate_prefix().v6(),
        ),
        // The largest answer over UDP, and the size that each answer offers, which `handle` takes
        // under the cap of the listener.
        edns_answer_payload: settings.edns_answer_payload(),
        // Both directions of the client subnet option: the bits sent and whether a trusted
        // sender's option is honoured from `server.toml`, and who is trusted from `node.toml`.
        // The declared network from `server.toml` too.
        max_resolutions: usize::try_from(settings.max_concurrent_resolutions()).unwrap_or(256),
        subnets: tadoru_core::SubnetPolicy::new(
            settings.ecs_send(),
            settings.ecs_accept(),
            snapshot.node.ecs_trust().to_vec(),
        )
        .with_network(settings.ecs_network()),
        // The load balancers that must send a PROXY protocol header, from `node.toml`, because
        // they are neighbours of this machine.
        proxy_protocol_from: snapshot.node.proxy_protocol_from().to_vec(),
        // The proxies whose HTTP header names the client, and the header. The listeners read them
        // to decide, and `handle` checks each decision against the policy that admits the query.
        http_trust: snapshot.node.http_trust().clone(),
        http_client_header: Box::from(snapshot.node.http_client_header()),
        // The encrypted endpoints this node names at `_dns.resolver.arpa`, from its listeners.
        designation: designation::of(snapshot),
        // The reload adds the flag of the listener set, which this function cannot reach.
        certificate_serves: None,
    }
}

/// How long the query log keeps a row and its hourly counts, and how much room it takes, from what
/// a generation says.
fn retention(settings: &settings::Server) -> Retention {
    const DAY: u64 = 24 * 60 * 60;
    Retention {
        max_age: Duration::from_secs(u64::from(settings.retention_days()) * DAY),
        max_bytes: u64::from(settings.retention_mib()) * 1024 * 1024,
        stats_max_age: Duration::from_secs(u64::from(settings.stats_retention_days()) * DAY),
    }
}

/// What a row of the query log may hold, from the two privacy settings of a generation.
fn privacy_of(settings: &settings::Server) -> query_log::Privacy {
    query_log::Privacy {
        store_names: settings.store_names(),
        store_clients: settings.store_clients(),
    }
}

/// The choice of the update check that `node` asks for: `None` while `update_check` is off, so an
/// off check has no choice, and else whether pre-releases count.
fn update_choice(node: &settings::Node) -> Option<tadoru_core::Prereleases> {
    node.update_check()
        .then(|| match node.update_prereleases() {
            true => tadoru_core::Prereleases::Count,
            false => tadoru_core::Prereleases::Skip,
        })
}

/// The TTL bounds and the size a generation asks the cache for.
fn cache_policy(settings: &settings::Server) -> (TtlLimits, cache::StaleLimits, usize) {
    // `config` holds the stale answer time to live to at least one second, so `new` refuses
    // nothing it reads. Off is the answer to a pair it would refuse, rather than a panic.
    let stale = cache::StaleLimits::new(
        Ttl::new(settings.stale_ttl()).unwrap_or(Ttl::ZERO),
        Ttl::new(settings.stale_answer_ttl()).unwrap_or(Ttl::ZERO),
    )
    .unwrap_or(cache::StaleLimits::OFF);
    (
        TtlLimits {
            minimum: Ttl::new(settings.minimum_ttl()).unwrap_or(Ttl::ZERO),
            maximum: Ttl::new(settings.maximum_ttl()).unwrap_or(Ttl::ZERO),
            // The cache reads it under the lock of each shard, and `Cache::reload` at the commit of
            // a revision drops each bare denial when it lowers the limit.
            denial_without_soa: Ttl::new(settings.denial_without_soa_ttl()).unwrap_or(Ttl::ZERO),
        },
        stale,
        settings.cache_bytes(),
    )
}

/// Everything one generation changes about a running server.
///
/// The write path calls [`Reload::bind_for`] before it publishes and
/// [`Reload::commit`] after, both with its lock held. So
/// the two never interleave with another command, and what is bound is what is
/// served a moment later.
/// The refusals that belong to this node rather than to a generation.
///
/// Each reads a node-local setting. A build without the feature `console` refuses an address of
/// `console_listen`, because it holds no console file. A
/// build with it serves the console there. An address of `api_listen` passes, and so does one of
/// `console_listen` in a build with the feature, because its door carries TLS, and validation
/// already asks it for a certificate source.
/// And a `[[forward]]` whose destination is one of this
/// machine's own listeners is refused, because a query for that suffix would come back here and
/// wait for itself.
///
/// Neither can refuse a generation. `server.toml` is shared and every node runs the same copy, while
/// `listen` and `api_listen` are node-local. So the next node's
/// answer to both questions is a different answer, and this runs in the preflight instead: after the
/// generation is validated, before it becomes current here.
///
/// The pair of `node.toml` and the zones for `acme_challenge = "dns-01"` is checked here too, on the
/// zones of the snapshot, for the same reason.
///
/// A free function rather than a method, so a test can call it with checked values instead of a
/// whole snapshot and a bound listener. `cli` calls it as well: the command line activates a
/// revision while the server is stopped, and a revision this node cannot start on must not become
/// current by that route either. Review found that hole.
pub(crate) fn node_refusals(
    config_root: &std::path::Path,
    server: &settings::Server,
    node: &settings::Node,
    zones: settings::cross_file::Dns01Zones<'_>,
) -> Result<(), String> {
    #[cfg(not(feature = "console"))]
    if let Some(address) = node.console_listen().first() {
        return Err(api::refuse_console_not_served(*address));
    }
    // Each name of dns-01 must have a place for its record that the authority can read, so an
    // order never spends a limit of the authority on a record that cannot stand.
    settings::cross_file::acme_dns01_with(config_root, server, node, zones)
        .map_err(|refused| refused.to_string())?;
    not_held(node.outbound_addresses())?;
    settings::cross_file::no_forward_points_here(config_root, server, node)
        .map_err(|refused| refused.to_string())
}

/// Refuse a source address this machine does not hold.
///
/// A trial bind on a port the system picks, which is the question every query would ask. A reader
/// that took such an address would fail every query from it, and the outage would start at a
/// server somebody runs rather than at a file somebody edits.
fn not_held(addresses: &[std::net::IpAddr]) -> Result<(), String> {
    for address in addresses {
        if let Err(error) = std::net::UdpSocket::bind((*address, 0)) {
            return Err(format!(
                "node.toml: outbound_addresses names {address}, and this machine cannot send \
                 from it: {error}. Name an address of this machine, or remove the entry"
            ));
        }
    }
    Ok(())
}

/// What a process serves before its first commit: no recorder, no address, and the window that
/// the gate starts with.
fn nothing_served(clock: &tadoru_core::ClockGate) -> Arc<arc_swap::ArcSwap<tadoru_core::Serving>> {
    Arc::new(arc_swap::ArcSwap::from_pointee(tadoru_core::Serving {
        metrics: None,
        udp_workers: std::collections::BTreeMap::new(),
        devices: std::collections::BTreeMap::new(),
        clock_grace: clock.window(),
        telemetry: None,
        retention: None,
    }))
}

/// The warning for `setting` of `node`, which waits for a restart against `serving`. One line for
/// each of the changes that wait.
fn warn_restart(setting: &str, node: &settings::Node, serving: &tadoru_core::Serving) {
    let workers = node.udp_workers().count();
    if let Some(list) = tadoru_core::ListenList::ALL
        .into_iter()
        .find(|list| list.setting() == setting)
    {
        // Each address of the list that is served with another device, and the device it keeps.
        let kept: Vec<String> = node
            .listen_list(list)
            .iter()
            .filter_map(|entry| {
                let served = serving.devices.get(&(list, entry.address()))?;
                (served.as_ref() != entry.device()).then(|| match served {
                    Some(device) => format!("{} keeps {device}", entry.address()),
                    None => format!("{} keeps no device", entry.address()),
                })
            })
            .collect();
        tracing::warn!(
            setting, kept = %kept.join(", "),
            "an address that is served keeps the device of its bind, and a new device for it needs a restart"
        );
        return;
    }
    match (setting, node.metrics_listen(), serving.metrics) {
        ("metrics_listen", Some(address), Some(installed)) => tracing::warn!(
            setting, %address, %installed,
            "the metrics endpoint moved, and moving it needs a restart"
        ),
        ("metrics_listen", None, Some(installed)) => tracing::warn!(
            setting, %installed,
            "the metrics endpoint was turned off, and turning it off needs a restart"
        ),
        ("udp_workers", ..) => {
            // Each address of the revision that is served with another count, and its count.
            let kept: Vec<String> = node
                .listen()
                .iter()
                .map(tadoru_core::ListenEntry::address)
                .filter_map(|address| {
                    let served = serving.udp_workers.get(&address)?;
                    (*served != workers).then(|| format!("{address} keeps {served}"))
                })
                .collect();
            tracing::warn!(
                setting, workers, kept = %kept.join(", "),
                "an address that is served keeps its UDP workers, and a new count for it needs a restart"
            );
        }
        ("clock_grace_minutes", ..) => tracing::warn!(
            setting, asked = ?node.clock_grace(), window = ?serving.clock_grace,
            "the grace window of the clock only shortens, and a longer one needs a restart"
        ),
        ("telemetry_storage" | "telemetry_memory_mib", ..) => tracing::warn!(
            setting,
            asked = %node.telemetry_storage().word(),
            mib = node.telemetry_memory_mib().mib(),
            "the query log keeps the place and the room of its start, and a new one needs a restart"
        ),
        _ => tracing::warn!(setting, "this change needs a restart"),
    }
}

/// The warning for `setting` of the retention of `server`, which waits for a restart against the
/// retention `running` that the query log started with.
fn warn_retention(setting: &str, server: &settings::Server, running: tadoru_core::RetentionServed) {
    let asked = server.retention_served();
    let (asked, kept) = match setting {
        "retention_days" => (asked.days, running.days),
        "retention_mib" => (asked.mib, running.mib),
        _ => (asked.stats_days, running.stats_days),
    };
    tracing::warn!(
        setting,
        asked,
        kept,
        "the query log keeps the retention of its start, and a new one needs a restart"
    );
}

struct Reload {
    /// What the stub zones that learn their servers kept in `stub.zone`, which each commit of the
    /// start loads before the pipeline reloads.
    learned: learned::Start,
    /// The trust store of this machine, read once at start, for the encrypted forwarders.
    trust: trust_store::TrustStore,
    listeners: Arc<listeners::Listeners>,
    /// The config root, for a refusal that names the file the mistake is in.
    config_root: std::path::PathBuf,
    service: DnsService,
    cache: Arc<cache::Cache>,
    /// The query log, for the retention a generation asks for.
    queries: Option<query_log::LogStore>,
    /// What the recursive mode learned about zone cuts, and the walk that used it, kept across
    /// reloads.
    ///
    /// The store is replaced where a generation asks for another budget or other hints. The
    /// store sizes its shards once, so a new budget is a new store. Other hints are another root,
    /// and what the store learned under the old one is about another namespace. Review found the
    /// first version keeping the old root for the six days it lives. The walk learns the top of
    /// the tree again in a few queries.
    walking: std::sync::Mutex<Walking>,
    /// How far the wall clock is trusted, which one gate answers for the life of the process. Each
    /// revision shortens its window.
    clock: Arc<tadoru_core::ClockGate>,
    /// Which routes answer without the DNSSEC signatures, which the probe of each reload writes and
    /// the health endpoint reads.
    signatures: Arc<tadoru_core::Signatures>,
    /// Where the probe of the routes runs.
    ///
    /// A commit can run on the thread that applied the first generation, which is outside the
    /// runtime, so the handle travels with the reload rather than coming from the current task.
    runtime: tokio::runtime::Handle,
    /// Where `/metrics` was installed, if it was.
    ///
    /// The exporter installs a process-wide recorder that can be installed once,
    /// so this is the one setting a change cannot move. A second address is
    /// refused with a line saying a restart is needed, rather than silently
    /// ignored.
    metrics: Arc<std::sync::OnceLock<metric_descriptions::Endpoint>>,
    /// The ACME renewal task, which each commit wakes.
    renewal: renewal::Renewal,
    /// The log, which each commit gives the level and the format of `node.toml`.
    log: logging::Log,
    /// The log file, which each commit turns on or off with the settings of `node.toml`.
    file: logging::FileSwitch,
    /// What the process serves that only a restart moves, which each commit writes and the API
    /// reads for `waits_for_restart`.
    serving: Arc<arc_swap::ArcSwap<tadoru_core::Serving>>,
    /// The place of the query log that the start asked for, and the retention that the log
    /// started with, set once after the reconcile of the start. Each commit serves them as they
    /// are, so a revision that changes the place or the retention waits for a restart.
    telemetry: std::sync::OnceLock<(tadoru_core::TelemetryServed, tadoru_core::RetentionServed)>,
    /// The store of the accounts, whose gauge of the cut of its log is set again once the recorder
    /// of metrics is installed. `None` in the tests that build no store.
    auth: Option<Arc<state::AuthStore>>,
    /// The handles of the outbound proxy of the run, which each commit gives the routes of its
    /// revision.
    ways: outbound_ways::Ways,
    /// The update check, which each commit turns on or off by `update_check`, and the stop closes.
    /// `None` in the tests that build no check.
    release_check: Option<release_check::ReleaseCheck>,
    /// The client identity of zone transfers, the one handle of the process, which the bind half
    /// of a revision that names `primary_client_certificate` makes.
    client_identity: client_identity::ClientIdentity,
}

/// What the check half of the preflight built, for the bind half of the same snapshot.
struct Checked {
    /// The certificate of the TLS listeners, built once.
    certificate: listeners::Built,
}

#[cfg(test)]
thread_local! {
    /// How many times this thread ran [`Reload::check_for`], for the tests that count it.
    static CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// `manager` with the two hooks of `reload`: the preflight of a save, a recovery and a checkpoint,
/// and the check of a dry run, which binds nothing.
fn with_hooks(manager: config::ConfigManager, reload: &Arc<Reload>) -> config::ConfigManager {
    manager
        .with_preflight(Box::new(Served(Arc::clone(reload))))
        .with_check(Box::new(Served(Arc::clone(reload))))
}

/// What the config manager calls of the server for a generation: its preflight, its check and its
/// commit.
struct Served(Arc<Reload>);

impl config::command::Preflight for Served {
    fn preflight(&self, snapshot: &settings::Snapshot) -> Result<(), config::MachineRefusal> {
        self.0.bind_for(snapshot)
    }

    /// The save and the recovery of a command name it, so a password staged with that command
    /// opens the PKCS #12 file of its revision.
    fn preflight_for(
        &self,
        snapshot: &settings::Snapshot,
        command: &tadoru_core::CommandId,
    ) -> Result<(), config::MachineRefusal> {
        let checked = self.0.check_for_command(snapshot, Some(command))?;
        self.0.bind_checked(snapshot, checked)
    }
}

impl config::command::Check for Served {
    fn check(&self, snapshot: &settings::Snapshot) -> Result<(), config::MachineRefusal> {
        self.0.check_for(snapshot).map(drop)
    }
}

impl config::command::Committed for Served {
    fn commit(&self, snapshot: &settings::Snapshot) {
        self.0.commit(snapshot);
    }
}

/// What the config manager calls of the server to serve the zones of an update.
struct ZonesServed {
    reload: Arc<Reload>,
    live: Arc<settings::Live>,
}

impl settings::live::ZonesCommitted for ZonesServed {
    fn commit_zones(&self, zones: &Arc<zone::Zones>) {
        self.reload.commit_zones(&self.live, zones);
    }
}

impl Reload {
    /// The update check by the choice of a revision, where this run has one.
    fn apply_release_check(&self, check: Option<tadoru_core::Prereleases>) {
        if let Some(release_check) = &self.release_check {
            release_check.apply(check);
        }
    }

    /// Close the update check for the stop, so a revision that commits during the stop starts no
    /// check.
    fn close_release_check(&self) {
        if let Some(release_check) = &self.release_check {
            release_check.close();
        }
    }

    /// Bind what this generation needs, and refuse it when that fails: the check half, then the
    /// bind half, once each.
    fn bind_for(&self, snapshot: &settings::Snapshot) -> Result<(), config::MachineRefusal> {
        let checked = self.check_for(snapshot)?;
        self.bind_checked(snapshot, checked)
    }

    /// Every refusal of this generation that binds nothing, and the certificate it serves.
    ///
    /// It holds no port: the trial bind of `outbound_addresses` and the probe of each device close
    /// their sockets at once. It leaves what an earlier preflight bound as it is, so a dry run
    /// moves nothing.
    fn check_for(&self, snapshot: &settings::Snapshot) -> Result<Checked, config::MachineRefusal> {
        self.check_for_command(snapshot, None)
    }

    /// [`Reload::check_for`] in the save or the recovery of `command`.
    fn check_for_command(
        &self,
        snapshot: &settings::Snapshot,
        command: Option<&tadoru_core::CommandId>,
    ) -> Result<Checked, config::MachineRefusal> {
        #[cfg(test)]
        CHECKS.with(|checks| checks.set(checks.get() + 1));
        // Before the sockets, because this one is refused rather than bound.
        // Refusing here rather than at startup alone is deliberate: an operator
        // who sets it gets the message when they apply the change, instead of
        // months later when a restart will not come back up.
        node_refusals(
            &self.config_root,
            &snapshot.server,
            &snapshot.node,
            settings::cross_file::Dns01Zones::of(snapshot),
        )
        .map_err(config::MachineRefusal::Node)?;
        self.trust
            .refusal(&snapshot.server, &snapshot.encrypted_secondaries)
            .map_err(config::MachineRefusal::TrustStore)?;
        // Beside the bind rather than in `node_refusals`, because the owner rule asks which account
        // runs the server. The command line runs as whoever typed it, and it binds nothing either.
        // The files are judged whenever they are named, so a bad file is a refused revision rather
        // than a failed handshake.
        let certificate = self
            .listeners
            .certificate_for_command(snapshot, command)
            .map_err(config::MachineRefusal::Certificate)?;
        // Each device that the binds of now do not hold, on port 0 and closed at once, so a dry
        // run probes it too.
        self.listeners
            .probe_devices(&snapshot.node)
            .map_err(config::MachineRefusal::Device)?;
        Ok(Checked { certificate })
    }

    /// Bind the listeners of this generation with what [`Reload::check_for`] built for it. It
    /// refuses only a bind.
    fn bind_checked(
        &self,
        snapshot: &settings::Snapshot,
        checked: Checked,
    ) -> Result<(), config::MachineRefusal> {
        self.listeners
            .bind_checked(snapshot, checked.certificate)
            .map_err(config::MachineRefusal::Bind)?;
        // After every bind worked, so a refused bind makes no identity. A refusal gives back the
        // sockets that this preflight bound.
        self.client_identity
            .prepare(snapshot, || self.listeners.forget_prepared())
    }

    /// The settings for `snapshot`, with the recursive mode's store kept where its budget and its
    /// hints are the same, and the walk remembered for the next generation.
    fn settings_for(&self, snapshot: &settings::Snapshot) -> pipeline::Settings {
        // The grace window of this revision. It only moves earlier, so a verdict never goes back
        // from `Assumed` to `Unconfirmed`.
        self.clock.shorten(snapshot.node.clock_grace());
        let mut walking = match self.walking.lock() {
            Ok(walking) => walking,
            Err(poisoned) => poisoned.into_inner(),
        };
        let server = &snapshot.server;
        let hints = hints_of(server);
        let recurses = *server.resolving() == settings::Resolving::Recurse;
        if needs_new_store(&walking, server.delegation_bytes(), &hints, recurses) {
            walking.delegations = Arc::new(resolver::Delegations::new(server.delegation_bytes()));
            walking.hints = hints;
        }
        let settings = self.with_certificate(build_settings(snapshot, &walking));
        // A link is an answer, so it lives as long as the answers of its generation. A reload that
        // moves the cache generation gets a new store, and one that does not keeps the links it
        // proved. Asked with the settings built, and
        // the store it names is replaced before they are put in force.
        if self.service.moves_cache_generation(&settings) {
            walking.chain = Arc::new(resolver::Chain::default());
            let settings = self.with_certificate(build_settings(snapshot, &walking));
            walking.previous = settings.walk.clone();
            return settings;
        }
        walking.previous = settings.walk.clone();
        settings
    }

    /// The same settings, with the flag of the listener set that says a certificate serves, which
    /// the designation reads between revisions.
    fn with_certificate(&self, settings: pipeline::Settings) -> pipeline::Settings {
        pipeline::Settings {
            certificate_serves: Some(self.listeners.certificate_serves()),
            ..settings
        }
    }

    /// Keep the place of the query log that the start asked for, and the retention that the log
    /// starts with, once, and serve them from now on.
    fn serve_telemetry(
        &self,
        asked: tadoru_core::TelemetryServed,
        retention: tadoru_core::RetentionServed,
    ) {
        let _ = self.telemetry.set((asked, retention));
        self.keep_telemetry();
    }

    /// Put the place that the start asked for, and its retention, into what is served, where a
    /// commit stored a value built before the start asked. Nothing else ever changes them.
    fn keep_telemetry(&self) {
        let Some((asked, retention)) = self.telemetry.get().copied() else {
            return;
        };
        self.serving.rcu(|serving| tadoru_core::Serving {
            telemetry: Some(asked),
            retention: Some(retention),
            ..(**serving).clone()
        });
    }

    /// Whether `/metrics` is being served, for the start to check.
    fn serving_metrics(&self) -> bool {
        self.metrics.get().is_some()
    }

    /// Put in force the zones that an update published, and keep every other part of the revision.
    /// The query path takes the zones and the
    /// designation through [`DnsService::reload_zones`], which keeps the forwarders, the questions
    /// in flight and the flattened sets. The discovery part of the health report follows too. Both
    /// read the address of `tls_server_name` from a zone, so an update of that name moves them.
    ///
    /// The zones hook of the manager runs this inside `Live::publish_zones`, under `Live::hold()`
    /// and the lock of the applier, so no `commit` of a generation runs between the load and the
    /// store of `reload_zones`. `publish_discovery` takes the certificate lock of the listener set
    /// last. So the order is the lock of the applier, then `Live::hold()`, then the certificate
    /// lock, as in `Reload::commit`. It fails at nothing: a panic here would leave the zone of the
    /// update unsettled.
    fn commit_zones(&self, live: &settings::Live, zones: &Arc<zone::Zones>) {
        let running = live.load();
        let (designation, report) = designation::built_of(&running.node, zones);
        self.service.reload_zones(Arc::clone(zones), designation);
        self.listeners.publish_discovery(report);
    }

    /// Make this generation the one being served.
    ///
    /// Nothing here fails. The sockets are bound, the settings are checked, and
    /// what is left is a pointer write, an eviction pass, and handing sockets to
    /// tasks.
    fn commit(&self, snapshot: &settings::Snapshot) {
        let settings = &snapshot.server;

        // The log first, so that what the rest of this function logs follows the new revision.
        self.log.apply(&snapshot.node);
        self.file.apply(&snapshot.node);

        // The routes of the outbound proxy, for ACME, the update check and the try of the next
        // change of its password. Before the publish of the revision, which wakes the task of ACME,
        // so no request of the revision goes on the routes of the one before. The forwarders take
        // theirs with the settings of the pipeline below.
        //
        // The update check around them: a revision that turns it off stops it before the routes
        // change, so a page of the check never starts on the routes of a revision that has it off,
        // and a revision that turns it on starts it after, on its own routes.
        let check = update_choice(&snapshot.node);
        if check.is_none() {
            self.apply_release_check(None);
        }
        #[cfg(test)]
        tests::update_check::around_routes(self, false);
        self.ways.set_routes(snapshot.node.routes());
        #[cfg(test)]
        tests::update_check::around_routes(self, true);
        if check.is_some() {
            self.apply_release_check(check);
        }

        // The log's privacy first, before anything else reads the new generation. A query that
        // started under the old policy carries what that policy allowed, and it can finish at any
        // moment during this function. The writer is the last thing before the disk, so tightening
        // it first is what stops that query's name reaching a row. The other order left a window
        // that wrote a name after `store_names` went false. Found by review.
        if let Some(queries) = &self.queries {
            queries.set_privacy(privacy_of(settings));
        }

        // The outbound rules of the encrypted forwarders before the pipeline, the direction of the
        // log above: no query of the new revision opens a connection under the old rules. A query
        // of the old revision that connects in this moment takes the new rules, which are the ones
        // in force from here on. Rules a connection already open breaks are the drain's.
        let encrypted = match self.walking.lock() {
            Ok(walking) => walking.encrypted.clone(),
            Err(poisoned) => poisoned.into_inner().encrypted.clone(),
        };
        if let Some(encrypted) = encrypted {
            encrypted.set_rules(
                snapshot.node.exclude_ports(),
                snapshot.node.outbound_addresses(),
            );
        }

        // The pipeline before the cache. A query that starts now uses the new upstreams, and the
        // bounds that apply to what it stores are the new ones as well. The other order leaves a
        // moment where a query fetched under the old upstreams is stored under the new bounds.
        // The servers that the stubs of the revision kept, while the start loads them, so the
        // pipeline routes each stub from them.
        self.learned.commit(&snapshot.stubs);
        // The setting `enabled` that ran before this revision, and none for the first commit of a
        // start, whose service runs revision 0.
        let enabled_before =
            (self.service.revision() != 0).then(|| self.service.settings().blocking.enabled);
        let reach_before = (self.service.revision() != 0)
            .then(|| zone_reach::took_default(&self.service.settings()));
        let revision = snapshot.revision;
        self.service.reload(revision, self.settings_for(snapshot));
        warn_setting(
            enabled_before,
            snapshot.blocking.enabled(),
            snapshot.revision.value(),
        );
        let reach = settings::zone_reach::taking_default(&snapshot.server, &snapshot.zones);
        zone_reach::note(
            reach_before,
            reach,
            &snapshot.node,
            snapshot.revision.value(),
        );
        exposure::note(&snapshot.node, snapshot.revision.value());
        let (limits, stale, bytes) = cache_policy(settings);
        self.cache.reload(limits, stale, bytes);

        // The settings before the listeners, which also decides which way a reload can leak. A
        // revision that narrows `allow_recursion` takes effect before any new socket serves, so no
        // listener ever answers a client the new list drops. The other order is worse: a socket
        // bound by this revision would serve the old, wider list for a moment. A revision that
        // widens the list and drops a listener in one step leaves that listener serving the wider
        // list until the abort below, which is the operator asking for both. Review raised it, and
        // this is the order that protects the direction worth protecting.
        self.listeners.commit(snapshot, &self.service);
        // What the health report says about discovery, for the revision this commit serves. The
        // listener set adds what the certificate that serves gives it.
        self.listeners
            .publish_discovery(designation::built(snapshot).1);
        // After the listeners, so the slots of an ACME source exist to serve the stored
        // certificate in, and the task wakes to the new revision.
        self.renewal.after_commit(&self.listeners, &snapshot.node);

        // Installed before the gauge below is set, or the first value of it goes
        // to a recorder that is not there yet and the metric appears only after
        // the next change. Found by review.
        //
        // Installed once, and the exporter is why: it installs a process-wide
        // recorder that takes one address for the life of the process. So a
        // generation that moves the endpoint, or turns it off, is applied in
        // every other way and says what is left to do, in the warning below.
        if let (Some(address), None) = (snapshot.node.metrics_listen(), self.metrics.get()) {
            match metric_descriptions::Endpoint::install(address) {
                Err(error) => tracing::error!(%address, %error, "could not serve /metrics"),
                Ok(endpoint) => {
                    let _ = self.metrics.set(endpoint);
                    // The stores of sessions served before the recorder ran, so they show again.
                    self.listeners.publish_sessions();
                    // The buffers of the UDP sockets that the start bound, which it set before the
                    // recorder ran, so the gauge shows them.
                    self.listeners.publish_buffers();
                    // And the gauge of the TSIG keys, which the start read before the recorder ran.
                    self.service.note_tsig_keys();
                    // And the gauges of the lists of differences of the zones in force.
                    self.service.note_differences();
                    // And the state of the cut of the log of the accounts, which the start set
                    // before the recorder ran.
                    if let Some(auth) = &self.auth {
                        auth.publish_log_cut();
                    }
                }
            }
        }

        // What runs now, from the recorder, the binds and the gate rather than from the revision,
        // and each setting of the revision that it does not follow.
        let serving = tadoru_core::Serving {
            metrics: self.metrics.get().map(|endpoint| endpoint.address),
            udp_workers: self.listeners.udp_workers(),
            devices: self.listeners.devices(),
            clock_grace: self.clock.window(),
            telemetry: self.telemetry.get().map(|(asked, _)| *asked),
            retention: self.telemetry.get().map(|(_, retention)| *retention),
        };
        for setting in snapshot.node.waits_for_restart(&serving) {
            warn_restart(setting, &snapshot.node, &serving);
        }
        if let Some(running) = serving.retention {
            for setting in snapshot.server.waits_for_restart(&serving) {
                warn_retention(setting, &snapshot.server, running);
            }
        }
        self.serving.store(Arc::new(serving));
        // A start that asked for its place while this commit built its value.
        self.keep_telemetry();

        // Nothing about the accounts here. A configuration change cannot touch one, so the setup
        // token is settled at a start and after an account change, and not on a path that has
        // nothing to do with either. Found by review.

        // The probe of each route, after the pipeline took this generation's upstreams. It asks the
        // network, so it runs in a task of its own: this function holds the write lock, and a slow
        // upstream must not hold it.
        {
            let service = self.service.clone();
            let found = Arc::clone(&self.signatures);
            self.runtime
                .spawn(async move { service.probe_signatures(&found).await });
        }

        gauge!(telemetry::RUNNING_REVISION).set(revision_as_f64(snapshot.revision.value()));
        report_setting(&snapshot.blocking);
        // Whether a zone of this revision needs the client identity of transfers, from this
        // snapshot and not from the one in force, which `Live` swaps after this commit. Where one
        // does, the settle job opens the store and shows the key beside the revision. It waits for
        // nothing and does no I/O here.
        self.client_identity.published(snapshot);

        tracing::info!(
            revision = snapshot.revision.value(),
            listening = self.listeners.serving(),
            upstreams = settings.forwarders().len(),
            cache_bytes = bytes,
            "the running configuration took effect"
        );
    }
}

/// Serve until a listener stops.
///
/// Reloading is not here: it happens inside the write path, under its lock, so
/// that a change is one ordered step rather than a task waking up later.
/// What is left for this to do is report the failure that
/// ends the process.
/// The shared parts of one running server.
///
/// One value rather than six parameters. They are all the shared state a server serves with,
/// and a function taking them one by one grows a parameter every time the server gains a part.
struct Parts<'a> {
    live: &'a Arc<settings::Live>,
    manager: &'a Arc<config::ConfigManager>,
    auth: &'a Arc<state::AuthStore>,
    queries: Option<query_log::LogStore>,
    /// The compiled blocklists, which the refresh task writes and the query path reads.
    compiled: &'a Arc<arc_swap::ArcSwap<blocklist::Sources>>,
    /// Whether blocking is on, which the query path reads and `/api/blocking/state` writes.
    switch: &'a Arc<arc_swap::ArcSwap<tadoru_core::Switch>>,
    /// When the body behind each set that loaded from disk arrived.
    ///
    /// From the artifacts themselves rather than from the record of the last pass, which after a
    /// restart can be about a body that never reached the disk.
    loaded: blocklist_sources::ArrivedAt,
    /// The API's end of the channel the cache routes travel over.
    cache: api::cache::CacheControl,
    /// The API's end of the channel the reads of the upstreams travel over.
    upstreams: api::upstreams::UpstreamsControl,
    /// The API's end of the channel the blocking search travels over.
    search: api::search::SearchControl,
    /// The API's end of the channel of the DNS client.
    dns_client: api::dns_client::DnsClientControl,
    /// What the probe of the last reload found about the signatures of each route.
    signatures: &'a Arc<tadoru_core::Signatures>,
    /// The clock gate, for the `clock` object of the health report.
    clock: &'a Arc<tadoru_core::ClockGate>,
    /// The negative trust anchors a probe lifted, for the health report.
    lifted: &'a Arc<arc_swap::ArcSwap<HashSet<tadoru_core::NegativeAnchor>>>,
    /// What the anchor task last knew about the root keys, for the health report.
    anchors: &'a Arc<arc_swap::ArcSwap<tadoru_core::AnchorReport>>,
    /// What the listener set knows about the TLS certificate, for the health report.
    certificates: Arc<arc_swap::ArcSwap<Vec<tadoru_core::CertificateReport>>>,
    /// What each commit knows about discovery, for the health report.
    discovery: Arc<arc_swap::ArcSwap<tadoru_core::DiscoveryReport>>,
    /// Each unreadable secret of the node and the fault of the TSIG key file, which the secret task
    /// publishes, for the health report.
    secrets: secret_tasks::SecretHealth,
    /// The channel to the task that hands the changes of a secret of the node to the secret task.
    node_secrets: api::node_secrets::SecretControl,
    /// The door of the client identity of transfers, over the one handle of the process.
    transfer_identity: api::transfer_identity::IdentityControl,
    /// The channel to the task that hands the changes of a TSIG key to the secret task.
    tsig_control: api::tsig_keys::TsigControl,
    /// The listener set, which serves the doors of the API once the API exists.
    listeners: &'a Arc<listeners::Listeners>,
    /// What `GET /api/zones/{id}` reads beside the view of the zones ([`zone_handles`]).
    zones: ZoneHandles,
    /// When `main` started, for `GET /api/info`.
    started: api::info::Started,
    /// The update check, whose slot `GET /api/info` reads, and which the stop closes first.
    update_check: Option<&'a release_check::ReleaseCheck>,
    /// What the process serves that only a restart moves, which each commit writes.
    serving: Arc<arc_swap::ArcSwap<tadoru_core::Serving>>,
    /// The reader of the ring of recent lines of the log, for `GET /api/logs`.
    logs: api::logs::Reader,
    /// The endpoint of the metrics, whose counters `GET /api/debug-report` reads.
    metrics: Arc<std::sync::OnceLock<metric_descriptions::Endpoint>>,
    /// The queue of updates of the query path, which a due expiry sweep gives way to.
    updates: pipeline::UpdateQueue,
    /// The password of the outbound proxy that the fetches of the lists read, which the secret task
    /// sets.
    lists_password: blocklist_sources::Password,
}

async fn run(
    parts: Parts<'_>,
    api_socket: api::Listening,
    stops: &mut Stops,
    mut stopping: tokio::sync::mpsc::UnboundedReceiver<String>,
    begin: impl FnOnce(),
) -> Result<(), Box<dyn std::error::Error>> {
    let Parts {
        live,
        manager,
        auth,
        queries,
        compiled,
        switch,
        loaded,
        cache,
        upstreams,
        search,
        dns_client,
        signatures,
        clock,
        lifted,
        anchors,
        certificates,
        discovery,
        secrets,
        node_secrets,
        transfer_identity,
        tsig_control,
        listeners,
        zones: (stubs_in_force, anames, stub_refresh, copy_refresh),
        started,
        update_check,
        serving,
        logs,
        metrics,
        updates,
        lists_password,
    } = parts;
    held_for_tests("TADORU_TEST_HOLD_IN_RUN");
    // The management API, on a socket in the runtime directory. Not a port: an
    // interface that can change what a network resolves has no business being
    // reachable from that network by default.
    // The blocklist sources, fetched on their own timer. It is not a listener: a source that
    // cannot be fetched is a warning and the server keeps answering, so this task is spawned
    // and never awaited.
    // A machine with no usable certificate store fetches nothing over HTTPS, and it can still
    // read a file source in its own config root. So the fetcher is optional rather than a gate
    // on the whole task. Found by review.
    let fetcher = match blocklist_sources::Fetcher::new(RELEASE_VERSION) {
        Ok(fetcher) => Some(fetcher),
        Err(why) => {
            tracing::warn!(reason = %why, "no blocklist source can be fetched over https");
            None
        }
    };

    // What the last pass over each source did, in memory. The refresh task publishes it, and both
    // the health line and the gauges read it without a lock and without a file.
    let records: Arc<arc_swap::ArcSwap<blocklist::record::Records>> = Arc::new(
        arc_swap::ArcSwap::from_pointee(blocklist::record::Records::new()),
    );
    // One pass over the sources at a time. The refresh task holds it for a sweep, and a refresh
    // somebody asks for is refused while it does.
    let passing = Arc::new(blocklist_sources::Passing::new());
    // Whether that task is still running. A report of numbers nobody keeps current reads exactly
    // like a report of numbers somebody does, so the route that answers them asks this first. Found
    // by review.
    let refreshing = Arc::new(std::sync::atomic::AtomicBool::new(true));

    // What one pass over one source needs, held by the refresh task and by the API. A refresh
    // somebody asks for is the same pass with the same publishing rules, so it is the same handle.
    let refresher = Arc::new(blocklist_sources::Refresher::new(
        Arc::clone(live),
        Arc::clone(manager),
        fetcher,
        Arc::clone(compiled),
        Arc::clone(&records),
        Arc::clone(&passing),
        // Each pass takes the routes of its revision, and each hop the password of now.
        lists_password,
    ));

    // What the expiry sweep and the renewal of the signatures last knew, for the API to read.
    let (expiry_report, signing_report) = (Arc::default(), Arc::default());
    // The zone clock of this run, started once on the active generation. It ticks once a minute.
    let zone_clock = zone_clock::start(
        &manager.roots().state.path,
        &live.snapshot().zones,
        Arc::clone(clock),
        clock::active_witness(Arc::clone(live)),
        zone_clock::EVERY,
    );
    // From here on a save can sign a zone.
    manager.zones().sign_by(Arc::clone(&zone_clock.shared));

    let api = api::ApiState {
        config: Arc::clone(manager),
        live: Arc::clone(live),
        auth: Arc::clone(auth),
        attempts: Arc::new(api::auth::Attempts::default()),
        auth_reads: Arc::default(),
        writing: Arc::new(tokio::sync::Semaphore::new(api::WRITING_AT_ONCE)),
        checking: Arc::new(tokio::sync::Semaphore::new(api::CHECKING_AT_ONCE)),
        looking: Arc::new(tokio::sync::Semaphore::new(api::LOOKING_AT_ONCE)),
        signing_reads: Arc::new(tokio::sync::Semaphore::new(api::SIGNING_READS_AT_ONCE)),
        hashing: Arc::new(tokio::sync::Semaphore::new(api::HASHING_AT_ONCE)),
        comparing: api::difference::places(),
        narrowing: api::difference::places(),
        scanning: Arc::new(tokio::sync::Semaphore::new(api::SCANNING_AT_ONCE)),
        bodies: Arc::default(),
        queries,
        blocking: Some(api::Blocking {
            held: Arc::clone(compiled),
            records: Arc::clone(&records),
            refreshing: Arc::clone(&refreshing),
            refresher: Some(Arc::clone(&refresher)),
        }),
        switch: Arc::clone(switch),
        cache: Some(cache),
        upstreams: Some(upstreams),
        search: Some(search),
        dns_client: Some(dns_client),
        signatures: Some(Arc::clone(signatures)),
        clock: Some(Arc::clone(clock)),
        zone_clock: Some(Arc::clone(&zone_clock.shared)),
        expiry: Some(api::Published::new(Arc::clone(&expiry_report))),
        signing: Some(api::Published::new(Arc::clone(&signing_report))),
        lifted: Arc::clone(lifted),
        anchors: Some(Arc::clone(anchors)),
        certificates: Some(certificates),
        discovery: Some(discovery),
        secrets: Some(api::Published::new(secrets.node)),
        tsig_keys: Some(api::Published::new(secrets.tsig)),
        listener_devices: Some(api::Published::new(listeners.device_report())),
        node_secrets: Some(node_secrets),
        transfer_identity: Some(transfer_identity),
        tsig_control: Some(tsig_control),
        stubs_in_force,
        anames,
        stub_refresh: Some(stub_refresh),
        secondary_refresh: Some(copy_refresh),
        info: Some(Arc::new(process(
            started,
            update_check.map(release_check::ReleaseCheck::slot),
        ))),
        serving: Some(serving),
        logs: Some(api::logs::Served::new(logs)),
        debug_report: Some(api::debug_report::Served::new(move || {
            metrics.get().map(metric_descriptions::Endpoint::text)
        })),
    };
    // The one look for a stop of the start, the last step before anybody outside sees the server. A
    // signal that came at any step of the start up to here stops it before NOTIFY, the updates and
    // the timer begin, and before the doors and the socket of the API serve, so a client that waits
    // on the socket gets no answer and changes nothing. Nothing from this look to the serve below
    // waits, so a later signal is one that came while the server ran: `begin` and the reports spawn
    // tasks; the snapshot is a pointer; a log line goes into the queue of the log, which never
    // waits; `serve_doors` swaps one pointer under the write lock of its channel, which a door
    // holds for the copy of a pointer alone; and the socket of the API is spawned, not served here.
    if let Some(signal) = stops.pending() {
        tracing::info!(%signal, "stopping before the start ends");
        zone_clock.stop().await;
        return Ok(());
    }
    begin();
    // The expiry sweep, on the zone clock of this run, after the updates and the timer of the
    // checkpoints began. It stops before the
    // clock does.
    let sweeping = expiry_sweep::start(expiry_sweep::Sweeper::new(
        Arc::clone(manager),
        Arc::clone(live),
        Arc::clone(&zone_clock.shared),
        Arc::new(move || !updates.is_empty()),
        Arc::clone(&expiry_report),
    ));
    // The signatures of the zones, on the same clock.
    let shared = Arc::clone(&zone_clock.shared);
    let resigning = resign::start(Arc::clone(manager), live, shared, signing_report);

    let snapshot = live.snapshot();
    let listen = snapshot
        .node
        .listen()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let metrics = snapshot
        .node
        .metrics_listen()
        .map_or_else(|| "off".to_string(), |address| address.to_string());

    tracing::info!(
        version = RELEASE_VERSION,
        revision = snapshot.revision.value(),
        %listen,
        %metrics,
        workers = snapshot.node.udp_workers().count(),
        "tadoru started"
    );

    // Outside the refresh-task block below, because the switch exists whether or not anything
    // is keeping a list current.
    report_switch(Arc::clone(switch));
    // The doors of `api_listen` and `console_listen` serve the same state as the socket. The first
    // commit ran before the API existed, so a door it bound starts serving here.
    listeners.serve_doors(api.clone());
    let serving_api = tokio::spawn(api_socket.serve(api));

    {
        {
            let task = tokio::spawn(blocklist_sources::keep_current(
                Arc::clone(&refresher),
                loaded,
            ));
            // Watched rather than forgotten. A task nobody joins can panic without a word,
            // and "the blocklists stopped refreshing" is a thing an operator has to be able
            // to find in the log.
            let alive = Arc::clone(&refreshing);
            tokio::spawn(async move {
                let ended = task.await;
                // Whatever ended it, nothing is fetching a source now, and the routes that report
                // the sources say so rather than answering numbers nobody keeps current.
                alive.store(false, std::sync::atomic::Ordering::Relaxed);
                match ended {
                    Ok(()) => tracing::info!("the blocklist refresh task ended"),
                    Err(error) => {
                        tracing::error!(error = %crate::ended(&error), "the blocklist refresh task stopped, and no source will be fetched again");
                    }
                }
            });
        }
        report_blocklists(Arc::clone(live), Arc::clone(compiled), Arc::clone(&records));
    }

    // A listener stopping means the server no longer does what it promises, so
    // the process ends and reports it. A supervisor that reads the exit status
    // can restart it.
    //
    // The API is one of them. It is not DNS, but a management interface that
    // stopped without saying so is a server nobody can change.
    //
    // And a signal is the ordinary way a server stops: `docker stop` and
    // `systemctl stop` both send one. Without this branch the process is killed
    // where it stands, and the query log's queue goes with it. Found by review.
    let stopped = tokio::select! {
        listener = stopping.recv() => Err(listener.unwrap_or_else(|| "every listener stopped".to_string())),
        api = serving_api => Err(match api {
            Ok(Ok(())) => "the management API stopped".to_string(),
            Ok(Err(error)) => format!("the management API failed: {error}"),
            Err(error) => format!("the management API ended: {}", crate::ended(&error)),
        }),
        signal = stops.asked() => {
            tracing::info!(%signal, "stopping");
            Ok(())
        }
    };
    // The update check first, before any wait of the stop. Then the renewal of the signatures, whose
    // runs were just told to end, and which asks the zone clock. Then the expiry sweep: its stop waits
    // for the sweep in flight, which can wait for a writer, so a second signal ends the process
    // from here on. Then the zone clock, before the process ends. A resume that comes after it is
    // refused, so no write of the zone clock follows its stop. No test drives `run`, so this call
    // of `wind_down` is held by review alone; the tests of `wind_down` hold what it does.
    wind_down(update_check, async {
        stops.begin_stop();
        // No wait below lasts as long as the signatures of a large zone.
        manager.zones().signing().stop_runs();
        resigning.stop().await;
        sweeping.stop().await;
        zone_clock.stop().await;
    })
    .await;
    stopped.map_err(Into::into)
}

/// The stop of a run once it is chosen: the update check closes for good, and then `waits` runs,
/// the waits of the stop. A writer that one of them waits for can commit a revision that turns
/// the check on, and that revision starts no check, so nothing of the check goes out while the
/// stop waits.
async fn wind_down(
    check: Option<&release_check::ReleaseCheck>,
    waits: impl std::future::Future<Output = ()>,
) {
    if let Some(check) = check {
        check.close();
    }
    waits.await;
}

/// The signals that mean "stop": `SIGTERM`, which a supervisor sends, and `SIGINT`, which a
/// terminal sends.
///
/// One collector reads them from [`Stops::listen`] on: one stream of each signal, which a thread of
/// its own with a runtime of its own waits on, so a signal is heard while a step of the start runs
/// and after the runtime of the server stopped. That thread makes the streams, so where it cannot
/// start, nothing listens and each signal keeps its default action. [`Stops::pending`] reads the
/// same streams with no wait for a signal, so a look does not wait for the thread to be scheduled.
/// Whichever of the two reads a signal takes it as a receipt, and counts and judges it under the
/// lock of the streams. So each signal that a stream gives is one receipt, whoever reads it, and a
/// signal that the one reader took is never read again by the other.
///
/// The first receipt is published under that lock, so the stop that it begins comes after it,
/// and it waits for [`Stops::pending`] or [`Stops::asked`]. Any later receipt ends the process at
/// once, with a warning, and so does the first one where the stop began with no signal
/// ([`Stops::begin_stop`]): a stop or a step that waits with no bound can still be ended without
/// SIGKILL. Two signals that come before either reads the stream are one receipt, as tokio gives
/// them, but the stop has not begun on either yet: it begins on them, and the next signal ends it.
/// A signal that this cannot listen for is never heard, so the server keeps running rather than
/// stopping for a reason nobody gave.
struct Stops {
    /// The streams and their receipts, which the thread of the collector shares.
    collector: Arc<Collector>,
    /// The first receipt, as [`Collector::first`] publishes it.
    asked: tokio::sync::watch::Receiver<Option<&'static str>>,
}

/// Whether a second signal ended the stop. The receipt that ends the stop sets it, before the
/// drain of the log, and the exit of a stop that ends first gives status 1 for it, as the exit of
/// the collector does. It is the status of the process, so it is the process's alone.
static FORCED_STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The one collector of the signals: what its thread and [`Stops`] share.
struct Collector {
    /// The first receipt.
    first: tokio::sync::watch::Sender<Option<&'static str>>,
    /// The streams and what they gave. One reader at a time holds it, and never across a wait.
    held: std::sync::Mutex<Collected>,
}

/// What the readers of [`Collector`] read and count under its lock.
#[derive(Default)]
struct Collected {
    /// The one stream of each signal.
    streams: Signals,
    /// The receipts so far, from either reader.
    receipts: u32,
    /// Whether the stop began, after which any receipt ends the process.
    ending: bool,
    /// The receipt that ends the stop, which the thread has yet to act on.
    forced: Option<&'static str>,
    /// The waker of the thread. A look reads with it, so the streams stay set to wake the thread,
    /// and it wakes the thread for each receipt that it took.
    waker: Option<std::task::Waker>,
}

/// What one read of [`Collector`] took.
#[derive(Default)]
struct Read {
    /// The first receipt, where this read took it.
    first: Option<&'static str>,
    /// Whether this read took any receipt.
    took: bool,
}

impl Read {
    /// Say the first receipt in the log once, after the lock went.
    fn say(&self) {
        if let Some(signal) = self.first {
            tracing::info!(%signal, "asked to stop, so the server stops after the step that runs");
        }
    }
}

impl Collector {
    /// A collector with no streams yet.
    fn new(first: tokio::sync::watch::Sender<Option<&'static str>>) -> Self {
        Self {
            first,
            held: std::sync::Mutex::default(),
        }
    }

    /// The streams and their receipts. Nothing panics under the lock, and a poisoned one holds
    /// whole counts all the same.
    fn held(&self) -> std::sync::MutexGuard<'_, Collected> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Take each receipt that the streams of `held` give, count it and judge it. The first one
    /// that nothing ends is published. A later one, or one after a stop that began with no
    /// signal, marks the stop as forced. The streams wait on `context` afterwards. `by` names the
    /// reader, for the marks of a test.
    fn read(&self, held: &mut Collected, context: &mut std::task::Context<'_>, by: &str) -> Read {
        let mut read = Read::default();
        while let std::task::Poll::Ready(signal) = held.streams.poll(context) {
            read.took = true;
            let again = held.receipts > 0 || held.ending;
            held.receipts = held.receipts.saturating_add(1);
            receipt_marked_for_tests(signal, again, by);
            if again {
                FORCED_STOP.store(true, std::sync::atomic::Ordering::SeqCst);
                held.forced.get_or_insert(signal);
            } else {
                self.first.send_replace(Some(signal));
                read.first = Some(signal);
            }
        }
        read
    }

    /// A look: read the streams once with the waker of the thread, so they stay set to wake it, and
    /// wake the thread where the look took a receipt, so it acts on one that ends the stop. Where
    /// the thread read before, the broadcast of tokio that marked the stream woke it already, and
    /// this second wake does not rest on that. The read runs outside the budget of tokio, so a look
    /// in a task that spent its budget still sees a marked stream. It waits for no signal, but it
    /// waits for the lock where the thread holds it.
    fn look(&self) -> Read {
        let mut held = self.held();
        let waker = held
            .waker
            .clone()
            .unwrap_or_else(|| std::task::Waker::noop().clone());
        let read = {
            let mut look = std::pin::pin!(tokio::task::coop::unconstrained(std::future::poll_fn(
                |context| { std::task::Poll::Ready(self.read(&mut held, context, "look")) }
            )));
            match std::future::Future::poll(
                look.as_mut(),
                &mut std::task::Context::from_waker(&waker),
            ) {
                std::task::Poll::Ready(read) => read,
                std::task::Poll::Pending => Read::default(),
            }
        };
        drop(held);
        if read.took {
            waker.wake_by_ref();
        }
        read
    }

    /// The wait of the thread: the receipt that ends the stop, whichever reader took it.
    fn poll_forced(&self, context: &mut std::task::Context<'_>) -> std::task::Poll<&'static str> {
        let (read, forced) = {
            let mut held = self.held();
            match &mut held.waker {
                Some(waker) => waker.clone_from(context.waker()),
                None => held.waker = Some(context.waker().clone()),
            }
            let read = self.read(&mut held, context, "collector");
            (read, held.forced.take())
        };
        read.say();
        forced.map_or(std::task::Poll::Pending, std::task::Poll::Ready)
    }
}

impl Stops {
    /// Whether a second signal ended the stop, so the process ends with status 1.
    fn forced() -> bool {
        FORCED_STOP.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Listen for both signals from now on, with the collector on a thread of its own, and wait
    /// until that thread made its streams. A second signal gives the queue of `log` half a second
    /// before the process ends.
    fn listen(log: logging::Pipe) -> Self {
        let (first, asked) = tokio::sync::watch::channel(None);
        let collector = Arc::new(Collector::new(first));
        let stops = Self {
            collector: Arc::clone(&collector),
            asked,
        };
        observed_for_tests();
        let (ready, listening) = std::sync::mpsc::channel();
        let spawned = if failed_for_tests("TADORU_TEST_FAIL_SIGNALS_THREAD") {
            Err(std::io::Error::other(
                "a test asked the thread of the signals not to start",
            ))
        } else {
            std::thread::Builder::new()
                .name("signals".to_string())
                .spawn(move || collected(&collector, &log, ready))
        };
        match spawned {
            // The thread drops `ready` where it cannot make its streams too.
            Ok(_) => {
                let _ = listening.recv();
            }
            Err(error) => tracing::warn!(%error, "cannot listen for a signal to stop"),
        }
        stops
    }

    /// Wait for the signal that means "stop", and say which one it was.
    async fn asked(&mut self) -> String {
        match self
            .asked
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|signal| *signal)
        {
            Some(signal) => signal.to_string(),
            None => std::future::pending().await,
        }
    }

    /// The signal that came since [`Stops::listen`], where one did. It reads the streams of the
    /// collector with no wait for a signal ([`Collector::look`]), so a signal that a driver marked
    /// counts here even where the thread has not run yet. It can wait for the lock of the
    /// streams, which the thread holds only for reads that never wait.
    fn pending(&self) -> Option<String> {
        self.collector.look().say();
        (*self.asked.borrow()).map(str::to_string)
    }

    /// The stop begins, so the next receipt ends the process at once. The writer that the stop
    /// waits for is cut off, which the operator asked for by asking again.
    fn begin_stop(&self) {
        self.collector.held().ending = true;
    }
}

/// The thread of the collector: make the streams on a runtime of its own and say so on `ready`,
/// wait for the receipt that ends the stop, drain the log for half a second, and end the process
/// with status 1. Where the runtime cannot start, the thread makes no stream and ends.
fn collected(collector: &Collector, log: &logging::Pipe, ready: std::sync::mpsc::Sender<()>) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::warn!(%error, "cannot listen for a signal to stop");
            return;
        }
    };
    {
        let _runtime = runtime.enter();
        collector.held().streams = Signals::listen();
    }
    let _ = ready.send(());
    drop(ready);
    let signal = runtime.block_on(async {
        // A test holds the collector here, before its first read, so a look of the start reads
        // the first signal and the stop begins on it while the collector waits. The
        // hold waits on the runtime, whose driver marks the streams all the while, as it does
        // when the runtime of the server stopped.
        held_for_tests_async("TADORU_TEST_HOLD_COLLECTOR").await;
        let mut polled = false;
        std::future::poll_fn(|context| {
            let forced = collector.poll_forced(context);
            if forced.is_pending() {
                // Each read that found nothing to act on, for a test that waits for one.
                marked_for_tests("TADORU_TEST_MARK_POLLED");
                // A test holds the thread once after its first read, with its waker set in the
                // streams, so a look takes what comes next.
                if !polled {
                    polled = true;
                    held_for_tests("TADORU_TEST_HOLD_AFTER_POLL");
                }
            }
            forced
        })
        .await
    });
    tracing::warn!(%signal, "asked again to stop, so the stop ends here");
    let _ = log.drain(logging::DRAIN_AGAIN);
    // A test holds this exit, so the stop ends first (`tests/log_stuck.rs`).
    held_for_tests("TADORU_TEST_HOLD_BEFORE_EXIT");
    std::process::exit(1);
}

/// The streams of the two signals.
#[derive(Default)]
struct Signals {
    #[cfg(unix)]
    terminate: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    interrupt: Option<tokio::signal::unix::Signal>,
}

impl Signals {
    /// Listen for both signals from now on, and warn where one cannot be listened for. Needs a
    /// runtime to be entered. Tokio keeps its handler of each signal for the rest of the process,
    /// so a stream that nobody reads takes that signal from its default action.
    fn listen() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};

            let terminate = signal(SignalKind::terminate())
                .inspect_err(|error| {
                    tracing::warn!(%error, "cannot listen for SIGTERM, so a stop will be abrupt");
                })
                .ok();
            let interrupt = signal(SignalKind::interrupt())
                .inspect_err(|error| tracing::warn!(%error, "cannot listen for SIGINT"))
                .ok();
            Self {
                terminate,
                interrupt,
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    /// The next signal that a stream gives, by its name. Where none is there, each stream waits
    /// on `context`. The server builds for unix alone, so elsewhere no signal is heard.
    fn poll(&mut self, context: &mut std::task::Context<'_>) -> std::task::Poll<&'static str> {
        #[cfg(unix)]
        {
            let mut received = |signal: &mut Option<tokio::signal::unix::Signal>| {
                signal.as_mut().is_some_and(|signal| {
                    matches!(signal.poll_recv(context), std::task::Poll::Ready(Some(())))
                })
            };
            if received(&mut self.terminate) {
                return std::task::Poll::Ready("SIGTERM");
            }
            if received(&mut self.interrupt) {
                return std::task::Poll::Ready("SIGINT");
            }
        }
        #[cfg(not(unix))]
        let _ = context;
        std::task::Poll::Pending
    }
}

/// A second set of streams of the two signals, for a test of the built binary, in a debug build
/// alone. Where `TADORU_TEST_OBSERVE_SIGNALS` names a path, a thread of its own counts each
/// signal that tokio broadcast and writes the counts there, as `SIGTERM <n> SIGINT <m>`. A count
/// that a test waits for says that tokio marked the streams of the collector for that signal.
/// The streams of the collector are not touched. A test sends the next signal of a kind only
/// once the count of the last one came, so the counts merge nothing.
fn observed_for_tests() {
    #[cfg(all(debug_assertions, unix))]
    {
        let Some(path) = std::env::var_os("TADORU_TEST_OBSERVE_SIGNALS") else {
            return;
        };
        let path = std::path::PathBuf::from(path);
        let (ready, registered) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("signals-observer".to_string())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                let mut streams = {
                    let _runtime = runtime.enter();
                    Signals::listen()
                };
                let _ = ready.send(());
                let (mut terminate, mut interrupt) = (0u32, 0u32);
                runtime.block_on(async {
                    loop {
                        let signal = std::future::poll_fn(|context| streams.poll(context)).await;
                        if signal == "SIGTERM" {
                            terminate += 1;
                        } else {
                            interrupt += 1;
                        }
                        let next = path.with_extension("next");
                        let text = format!("SIGTERM {terminate} SIGINT {interrupt}");
                        if std::fs::write(&next, text).is_ok() {
                            let _ = std::fs::rename(&next, &path);
                        }
                    }
                });
            });
        if spawned.is_ok() {
            let _ = registered.recv();
        }
    }
}

/// A line for each receipt of the collector, for a test of the built binary, in a debug build
/// alone: where `TADORU_TEST_MARK_RECEIPTS` names a path, this appends `<signal> first <by>` or
/// `<signal> again <by>` to it, under the lock of the streams, so the lines keep the order of the
/// receipts.
#[cfg(debug_assertions)]
fn receipt_marked_for_tests(signal: &str, again: bool, by: &str) {
    use std::io::Write as _;

    let Some(path) = std::env::var_os("TADORU_TEST_MARK_RECEIPTS") else {
        return;
    };
    let judged = if again { "again" } else { "first" };
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(file, "{signal} {judged} {by}");
    }
}

#[cfg(not(debug_assertions))]
fn receipt_marked_for_tests(_signal: &str, _again: bool, _by: &str) {}

/// Whether a test of the built binary asks a step to fail, in a debug build alone: where the
/// variable `variable` is set. A release build never fails for it.
#[cfg(debug_assertions)]
fn failed_for_tests(variable: &str) -> bool {
    std::env::var_os(variable).is_some()
}

#[cfg(not(debug_assertions))]
fn failed_for_tests(_variable: &str) -> bool {
    false
}

/// The stop of a start that a signal asked to stop at a step of its own: the step that ran
/// finished, nothing after it starts, and what the start began ends here, in the bounds of the stop
/// of a running server. Nothing writes the configuration yet, so no writer is waited for, but for
/// the writes of the client identity of transfers that the first revision started beside it. The
/// thread of [`Stops`] outlives the runtime, so a second signal still ends the drain of the query
/// log.
fn stopped_early(
    signal: &str,
    stops: &Stops,
    reload: &Reload,
    opened: Opened,
    telemetry: query_log::Running,
) -> Result<(), Box<dyn std::error::Error>> {
    tracing::info!(%signal, "stopping before the start ends");
    stops.begin_stop();
    // `opened` stays whole until the drain below, so an unwind before it drops the guard of the
    // writes before the runtime.
    if failed_for_tests("TADORU_TEST_UNWIND_IN_EARLY_STOP") {
        std::panic::panic_any("the early stop unwound, as a test asked");
    }
    reload.client_identity.stop_writes(&opened.runtime);
    stop_runtime(opened.runtime, opened.metrics);
    held_for_tests("TADORU_TEST_HOLD_AFTER_RUNTIME");
    drop(telemetry);
    Ok(())
}

/// A revision as a gauge value.
///
/// A gauge is a float, and a revision above what a float counts exactly would be
/// reported as a neighbour. That needs 2^53 configuration changes, so the cast
/// is safe and this says why rather than leaving a bare `as`.
#[allow(clippy::cast_precision_loss)]
fn revision_as_f64(revision: u64) -> f64 {
    revision as f64
}

/// What a start says when it cannot adopt the configuration files as its first revision.
///
/// The next start judges the files again, so a cause outside them, such as a build without the
/// console or a port in use, ends once it is put right.
fn refuse_adoption(error: &config::CommandError) -> String {
    format!(
        "the configuration files were not adopted, so nothing was started: {error}. Put it right \
         and start again. Each start judges the files again"
    )
}

/// Refuse a start with no pointer where the store of the generations is not known to be empty.
///
/// No pointer, where the store holds an entry named like a revision, is damage, not a first boot. A
/// store that cannot be listed is not known to be empty either: an adopt over it hides the marks
/// that keep an unfinished update waiting, and the next recovery discards the update. Found by
/// review.
fn refuse_a_lost_pointer(
    generations: &config::Generations,
    state_root: &std::path::Path,
) -> Result<(), String> {
    let pointer = state_root.join("generations").join("current");
    let store = state_root.join("generations");
    match generations.holds_revision() {
        Ok(false) => Ok(()),
        Ok(true) => Err(match generations.revisions().last() {
            Some(newest) => format!(
                "{} names no active revision, and this state root holds generations up to \
                     revision {newest}. A pointer that is gone is damage rather than a first boot, \
                     so nothing here is adopted. Restore from a backup, or move the state root \
                     aside to start fresh",
                pointer.display(),
            ),
            None => format!(
                "{} names no active revision, and {} holds an entry named like a revision but \
                     no directory of a revision, so nothing here is adopted. Look at that entry, \
                     and remove it if it is not a revision, then start again",
                pointer.display(),
                store.display(),
            ),
        }),
        Err(error) => Err(format!(
            "{} names no active revision, and the store of the generations cannot be listed \
             ({error}), so the server cannot tell a lost pointer from a first boot. Make sure that \
             the directory is there and that the server can read it, and look at the disk or the \
             mount that holds it, then start again",
            pointer.display(),
        )),
    }
}

#[cfg(test)]
mod tests;
