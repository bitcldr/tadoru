//! Tadoru: a DNS server.
//!
//! This binary stays thin. It reads the bootstrap configuration, wires the crates together, and
//! runs.

mod accounts;
mod aname;
mod anchors;
mod auth_log;
mod cache_routes;
mod certificates;
mod challenges;
mod cli;
mod clock;
#[cfg(test)]
mod commit;
mod designation;
mod dns01_wait;
mod dns_client_route;
mod expiry_sweep;
mod learned;
mod listeners;
mod logging;
mod metric_descriptions;
mod negative;
mod notify;
mod outbound_ways;
mod record_prune;
mod release_check;
mod renewal;
mod search_route;
mod secrets;
mod self_signed;
mod snapshots;
mod socket;
mod telemetry_place;
mod tlsa;
#[cfg(test)]
mod transfer_rules;
mod trust_store;
mod updates;
mod zone_clock;
mod zone_reach;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use std::sync::Arc;

use blocklist::telemetry as blocklist_telemetry;
use cache::telemetry as cache_telemetry;
use cache::{Ttl, TtlLimits};
use clap::Parser;
use config::{Bootstrap, RootArgs, Roots};
use metrics::gauge;
use metrics_exporter_prometheus::PrometheusBuilder;
use pipeline::{DnsService, Forwarding, telemetry};
use query_log::Retention;
use resolver::{Resolution, RetryPolicy, Upstream, UpstreamClient};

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

/// Stop the runtime: its tasks, and its blocking threads for `STOPPING` at most. A read of
/// `auth.sqlite` that a held store keeps on its blocking thread does not hold the stop past that.
/// Dropping the runtime instead waits for every blocking thread, for ever.
fn stop_runtime(runtime: tokio::runtime::Runtime) {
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
const BUILD: Option<&str> = match env!("TADORU_BUILD").as_bytes() {
    [] => None,
    _ => Some(env!("TADORU_BUILD")),
};

/// The version that this build names, which `build.rs` checked: `TADORU_RELEASE_VERSION` where the
/// release workflow set it, such as `0.1.0-dev.42` for a build of main, and the version of
/// `Cargo.toml` where nothing did. An archive names the version of `Cargo.toml` instead, so that a
/// build of main and the release of its version read each other's archives.
pub(crate) const RELEASE_VERSION: &str = env!("TADORU_EFFECTIVE_VERSION");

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

/// The host name in the file at `path`. None where it cannot be read, as on macOS.
fn read_host_name(path: &std::path::Path) -> Option<String> {
    host_name(&std::fs::read_to_string(path).ok()?)
}

/// The host name in `text`, trimmed. None where it breaks the rule of `name` in `node.toml`, so
/// a control character or a long line reaches no answer of `GET /api/info`.
fn host_name(text: &str) -> Option<String> {
    let name = text.trim();
    config::node::is_node_name(name).then(|| name.to_string())
}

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
    },
    /// Rewrite each state store whole, with the server stopped, so the old copies of deleted and
    /// cleared values that the file still holds go. Every row stays.
    Rewrite {
        /// Rewrite this store alone. It repeats. Without it, every store.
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
             one installation and part another. Run the same archive again to finish it. The \
             mark is {}",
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
fn start_step(step: &'static str) {
    tracing::debug!(target: "tadoru::start", step, "the start reached a step");
}

/// Seconds since the Unix epoch, for the rows the command log stamps.
///
/// Before 1970 is not a time this server runs at, so a clock that says so gets zero rather than a
/// panic: a wrong timestamp in an audit row is better than a server that will not start.
fn unix_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// A task of the binary that ended without its result, by its id and how it ended. A log line or an
/// error names it so, and never by the message of a panic, which the panic hook writes to standard
/// error.
fn ended(error: &tokio::task::JoinError) -> tadoru_core::TaskEnded {
    let id = error.id().to_string().parse().unwrap_or_default();
    match error.is_panic() {
        true => tadoru_core::TaskEnded::panicked(id),
        false => tadoru_core::TaskEnded::cancelled(id),
    }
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

    // One question to one DNS server, from this process. It reads no `bootstrap.toml`, which never
    // moves the config root, so the flags and the built-in default name the `node.toml` of a query
    // with no server.
    if let Some(Command::Dig(dig)) = args.command.clone() {
        return cli::dig(dig, &args.roots());
    }

    // The rewrite of the state stores, with the server stopped.
    if let Some(Command::Rewrite { only }) = args.command.clone() {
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
        return cli::archive(what, &roots, cli::ArchiveVersion::DECLARED);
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
        | Command::RegexTest { .. }
        | Command::Zone { .. }
        | Command::Health { .. }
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
        } => Some(cli::ArchiveCommand::Restore {
            archive,
            passphrase_file,
            yes,
            without_mac,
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

    let _owner = claim_state(&roots)?;
    let opened = open_node(&roots)?;
    let mut path = build_query_path();
    let reloading = build_reload(&roots, &opened, &path, &logged.pipe, logged.log);
    let manager = open_manager(&roots, &path, &reloading)?;
    if let Some(signal) = stops.pending() {
        return stopped_early(&signal, &stops, opened.runtime, path.telemetry);
    }
    open_serial_witness(&manager)?;
    if let Some(signal) = stops.pending() {
        return stopped_early(&signal, &stops, opened.runtime, path.telemetry);
    }
    recover_last_run(&manager, &roots)?;
    if let Some(signal) = stops.pending() {
        return stopped_early(&signal, &stops, opened.runtime, path.telemetry);
    }
    adopt_files(&manager)?;
    if let Some(signal) = stops.pending() {
        return stopped_early(&signal, &stops, opened.runtime, path.telemetry);
    }

    let manager = Arc::new(manager);
    reconcile_files(&manager);
    if let Some(signal) = stops.pending() {
        return stopped_early(&signal, &stops, opened.runtime, path.telemetry);
    }

    let held = read_running(&manager, &roots, &reloading, &mut path.telemetry)?;
    let loaded = load_blocklists(&opened.runtime, &mut stops, &manager, &held, &path.compiled);
    let loaded = match loaded {
        Ok(loaded) => loaded,
        Err(signal) => return stopped_early(&signal, &stops, opened.runtime, path.telemetry),
    };
    held_for_tests("TADORU_TEST_HOLD_EARLY");
    replay_and_serve(&manager, held, &reloading)?;
    if let Some(signal) = stops.pending() {
        return stopped_early(&signal, &stops, opened.runtime, path.telemetry);
    }
    settle_zones(&manager);
    if let Some(signal) = stops.pending() {
        return stopped_early(&signal, &stops, opened.runtime, path.telemetry);
    }
    // One batch of each prune of the record changes, after the recovery settled the rows that the
    // last run left and the replay published the revision whose journals the audit pins, and before
    // the updates and the timer of the checkpoints start below.
    let prune_warnings = record_prune::at_start(&manager);
    start_step("pruned");
    if let Some(signal) = stops.pending() {
        return stopped_early(&signal, &stops, opened.runtime, path.telemetry);
    }
    watch_learned(&opened.runtime, &path, &reloading);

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
    // The directories first, because everything needs them. The default files
    // come after the generation store is open, so that a config file deleted
    // while the server was stopped reaches the reconcile as a deletion rather
    // than being written back before anything sees it.
    config::make_roots(roots)?;

    let owner = owned_and_whole(roots)?;
    // A copy that a rewrite left when it stopped, before any store opens: a copy of `auth.sqlite`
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
fn open_node(roots: &Roots) -> Result<Opened, Box<dyn std::error::Error>> {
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

    // What proves a caller. Opened here because two things
    // need it: the API, and the setup token this start may have to write.
    let auth = Arc::new(state::AuthStore::open(&roots.state.path)?);

    // The runtime first, because the listeners start their tasks on it and the
    // configuration write path can bring a listener up from its own thread.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    // The cut of the write-ahead log of `auth.sqlite` at the start, and its retry every minute.
    runtime.spawn(auth_log::watch(Arc::downgrade(&auth), auth_log::EVERY));
    Ok(Opened {
        runtime,
        auth,
        proxy_ways,
        secret_book,
        secret_files,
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
    /// The runtime of the run.
    runtime: tokio::runtime::Runtime,
    /// The store of the accounts.
    auth: Arc<state::AuthStore>,
    /// The handles of the outbound proxy, which the secret task takes.
    proxy_ways: outbound_ways::Ways,
    /// The secrets that this start read, which the secret task takes.
    secret_book: Arc<secrets::SecretBook>,
    /// The files of the secrets, which the secret task takes.
    secret_files: secrets::Files,
}

/// What the query path answers with, before any configuration is read.
fn build_query_path() -> QueryPath {
    // The query log. Its writer thread waits for its place, which the running revision gives below,
    // settles it, opens the database and runs its migrations, so neither a mount nor a long upgrade
    // holds DNS. Until the open ends, rows wait in its queue and the routes of the log answer 503
    // `query-log-starting`. A place or a database that will not do leaves the server answering and
    // the log off, which is the rule: losing the log is not worth losing DNS.
    let telemetry = query_log::TelemetryStore::start_unplaced(Retention::default());
    let queries = Some(Arc::new(telemetry.store.clone()));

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
    let service = DnsService::new()
        .with_cache(Arc::clone(&cache))
        .with_sources(Arc::clone(&compiled))
        .with_switch(Arc::clone(&switch))
        .with_updates(update_channel)
        .with_learned_stubs(Arc::clone(&learned_stubs))
        .with_query_log(telemetry.log.clone());
    QueryPath {
        service,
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
    queries: Option<Arc<query_log::TelemetryStore>>,
    /// The query log and its writer.
    telemetry: query_log::Telemetry,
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
    // Where the running configuration is published, what binds a listener before
    // a generation becomes current, and what starts serving it afterwards.
    // All three are installed before the manager applies
    // anything, because the first command of this start has to go through them
    // like any other.
    let live = Arc::new(config::Live::starting());
    // The clock gate, built before the first generation is applied, because the first answer is
    // validated against it. The window starts at the longest a revision may ask for, and the first
    // revision shortens it to its own value: `shorten` only moves the deadline earlier, so a
    // shorter start would put a longer window out of reach.
    // It is measured from the start of the
    // process either way.
    let clock = clock::gate(config::Node::LONGEST_GRACE);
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
        Arc::clone(&opened.secret_book),
    );
    listeners.serve_self_signed(&roots.state.path, Arc::clone(&clock));
    let trust = trust_store::TrustStore::load();
    // One line for each file of the store that was refused or did not read, with or without a
    // root left. The read bounds their count and adds one line for the rest.
    for error in trust.errors() {
        tracing::warn!(reason = %error, "a part of the trust store of this machine is not used");
    }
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
        &opened.proxy_ways,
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
            proxy_password: opened.proxy_ways.forwarders().clone(),
            ..Walking::default()
        }),
        metrics: std::sync::OnceLock::new(),
        clock: Arc::clone(&clock),
        signatures: Arc::clone(&signatures),
        runtime: opened.runtime.handle().clone(),
        renewal: renewal::Renewal::new(&roots.state.path),
        file: logging::FileSwitch::new(pipe.clone(), roots.state.path.clone()).in_zone(log.zone()),
        log,
        serving: nothing_served(&clock),
        telemetry: std::sync::OnceLock::new(),
        auth: Some(Arc::clone(&opened.auth)),
        ways: opened.proxy_ways.clone(),
        release_check: Some(updates),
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
    live: Arc<config::Live>,
}

/// The config manager, with the hooks of the server, before the serial witness and the recovery.
fn open_manager(
    roots: &Roots,
    path: &QueryPath,
    reloading: &Reloading,
) -> Result<config::ConfigManager, Box<dyn std::error::Error>> {
    // Finish what the last run left half done, before anything else writes.
    // A command left staged is activated, which is safe to repeat. A change of
    // records whose transaction is in a journal is finished, one whose
    // journals or marks could not all be read waits, and any other command left recorded and never
    // staged is written off.
    //
    // It runs before anything else touches the state root, so the pointer is
    // settled before anything reads it.
    let manager = with_hooks(config::ConfigManager::open(roots)?, &reloading.reload)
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
    Ok(manager)
}

/// The serial witness, opened and settled before the recovery.
fn open_serial_witness(manager: &config::ConfigManager) -> Result<(), Box<dyn std::error::Error>> {
    // The serial witness, before the recovery and before anything publishes a zone: it is made at
    // the first start of this build, made again with the mark of a lost history where it is lost,
    // and each command of `tadoru zone witness` that the last run did not finish is settled.
    // A file that cannot be read for
    // another cause than damage refuses the start, and nothing moves. The error names the stage
    // that failed and what the start left.
    let witness = manager.open_witness(unix_time())?;
    tracing::info!(
        found = ?witness.found,
        rows = witness.rows,
        past_bound = witness.past_bound,
        settled = witness.settled.len(),
        pruned = witness.pruned,
        pruned_quarantine = witness.pruned_quarantine,
        history_lost = witness.history_lost,
        "opened the serial witness"
    );
    start_step("witness");
    Ok(())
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
    let recovered = manager.recover(unix_time())?;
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
        .adopt(unix_time())
        .map_err(|error| refuse_adoption(&error))?
    {
        tracing::info!(
            revision,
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
    match reconciler.reconcile_at_start(unix_time()) {
        // The pass judged nothing, so an edit made while the server was stopped
        // is not a revision, and what `load` reads below is whatever the config
        // root holds. The server still starts: refusing to answer over this
        // turns a recoverable problem into an outage, and the message says what
        // an operator has to put right.
        Ok(done) => {
            if let Some(why) = done.unjudged {
                tracing::error!(
                    %why,
                    "the configuration files were not judged at startup, so no \
                     edit made while this server was stopped became a revision"
                );
            }
        }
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
    telemetry: &mut query_log::Telemetry,
) -> Result<config::Unserved, Box<dyn std::error::Error>> {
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
    let asked = telemetry_place::asked(roots, &held.node, &held.server)?;
    reloading
        .reload
        .serve_telemetry(telemetry_place::served(&asked));
    telemetry.writer.place(asked);
    Ok(held)
}

/// The blocklists that this server already has, before anything is bound. A signal cuts the load,
/// and comes back as the error.
fn load_blocklists(
    runtime: &tokio::runtime::Runtime,
    stops: &mut Stops,
    manager: &Arc<config::ConfigManager>,
    held: &config::Unserved,
    compiled: &Arc<arc_swap::ArcSwap<blocklist::Sources>>,
) -> Result<std::collections::BTreeMap<blocklist::SourceId, i64>, String> {
    // And when the body behind each of them arrived, which a report needs and the record of the
    // last pass cannot say after a restart.
    // A signal cuts it, since it writes nothing.
    runtime.block_on(async {
        tokio::select! {
            biased;
            signal = stops.asked() => Err(signal),
            loaded = async {
                held_for_tests_async("TADORU_TEST_HOLD_IN_LOAD").await;
                blocklist_sources::load(manager, held.revision, &held.blocking, compiled).await
            } => Ok(loaded),
        }
    })
}

/// The journal of each zone replayed onto the zone of the generation, and the running revision
/// bound, committed and published.
fn replay_and_serve(
    manager: &config::ConfigManager,
    held: config::Unserved,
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
    let replayed = manager.replay_and_publish(held, |snapshot| {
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
fn settle_zones(manager: &config::ConfigManager) {
    start_step("published");
    // The change times of the records: the store opens, and each point is judged against the zones
    // that the replay published, before any writer of this process changes a zone. The adoption and
    // the reconcile above ran before it, and the judgment covers them.
    manager.start_record_times();
    // The moves of the serial witness, right after the publish, each under its own hold of the lock
    // of the applier: a zone whose serial must move past the serial that it served waits for it
    // stopped, and serves once its move lands. The adoption of the edits that wait came first, so a
    // hand edit moves in its own text and gets no journal frame. Each move logs its own line.
    // Nothing waits where the start holds no serial witness.
    let moved = manager.run_serial_moves(unix_time());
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
fn watch_learned(runtime: &tokio::runtime::Runtime, path: &QueryPath, reloading: &Reloading) {
    // The refresh of the stub zones that learn their servers, once the start published its
    // revision. Each commit of the start loaded what the stubs kept in `stub.zone`, so a restart
    // does not wait for a primary, and the task follows from the last of them. It gets the client
    // of the walk, with the case marks and the sockets of the run.
    let (marks, sockets) = {
        let walking = reloading
            .reload
            .walking
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (Arc::clone(&walking.case_marks), walking.sockets.clone())
    };
    let _runtime = runtime.enter();
    learned::watch(
        path.service.clone(),
        &reloading.live,
        &reloading.reload.learned,
        move |snapshot: &config::Snapshot| {
            outbound_client(&snapshot.server, &snapshot.node, &sockets, &marks)
        },
    );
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
    loaded: std::collections::BTreeMap<blocklist::SourceId, i64>,
    prune_warnings: record_prune::Warnings,
    roots: &Roots,
    pipe: &logging::Pipe,
    stops: &mut Stops,
) -> Result<(), Box<dyn std::error::Error>> {
    let snapshots = spawn_watches(&opened, &path, &reloading, &manager, roots, pipe);

    // From here on an edit to a config file becomes a command, so the promise
    // that these are text files you edit is one the server keeps while it runs
    // rather than only when it starts.
    let watcher = config::watcher::Watcher::start(Arc::clone(&manager), unix_time);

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
    };

    let routes = spawn_routes(&opened.runtime, &path.service, &snapshots, &reloading);
    let secret_tasks = spawn_secrets(
        &opened.runtime,
        opened.secret_files,
        opened.secret_book,
        opened.proxy_ways,
        &reloading,
    );

    let outcome = match going_on {
        Err(error) => Err(error),
        Ok(api_socket) => opened.runtime.block_on(run(
            Parts {
                live: &reloading.live,
                manager: &manager,
                auth: &opened.auth,
                queries: path.queries.clone(),
                query_log: Some(path.telemetry.log.clone()),
                compiled: &path.compiled,
                switch: &path.switch,
                loaded,
                cache: routes.cache_control,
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
                listeners: &reloading.listeners,
                zones: zone_handles(&path.service, reloading.aname_read),
                started,
                update_check: reloading.reload.release_check.as_ref(),
                serving: Arc::clone(&reloading.reload.serving),
                logs: pipe.logs(),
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
        &opened.runtime,
    );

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
    stop_runtime(opened.runtime);
    // Nothing writes the configuration now: the applier is closed, after the timer, the watcher
    // and the writer that held it. So the revision in force is the last one. A revision that
    // turned the snapshot off after its task ended still deletes the file.
    snapshots::settle(&reloading.live, &roots.state.path);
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
    let set_up: Result<(), Box<dyn std::error::Error>> =
        match api::setup::ensure(&roots.state.path, auth, unix_time()) {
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
) -> impl Fn(&config::Snapshot) -> UpstreamClient + Send + 'static {
    walk_held_for_tests(reload);
    marked_for_tests("TADORU_TEST_MARK_WALK");
    let walking = reload
        .walking
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    clients(walking.sockets.clone(), Arc::clone(&walking.case_marks))
}

/// The three routes that the query path answers: the cache, the blocking search and the DNS client.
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
        cache_control,
    }
}

/// What [`spawn_routes`] made: the ends of the three routes that `run` gives the API.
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
    /// The end of the two cache routes.
    cache_control: api::cache::CacheControl,
}

/// The secret task, the one writer of `secrets/node/` while the server runs, and the task of its
/// routes.
fn spawn_secrets(
    runtime: &tokio::runtime::Runtime,
    secret_files: secrets::Files,
    secret_book: Arc<secrets::SecretBook>,
    proxy_ways: outbound_ways::Ways,
    reloading: &Reloading,
) -> SecretTasks {
    // The one writer of `secrets/node/` while the server runs. Spawned after the last way out of
    // the start, so each stop below passes its own. The handle lives to the end of the start.
    let (secrets, secret_task, secret_health) = secrets::spawn(
        runtime.handle(),
        secret_files,
        secret_book,
        (
            Some(secrets::Certificate {
                listeners: Arc::clone(&reloading.listeners),
                live: Arc::clone(&reloading.live),
            }),
            Some(proxy_ways),
        ),
    );
    // The routes of the secrets reach the secret task through a task of their own, which logs each
    // change with its actor and is stopped before the secret task.
    let (secret_control, secret_asks) = api::node_secrets::SecretControl::channel();
    let secret_routes = secrets::routes::spawn(runtime.handle(), secrets, secret_asks);
    SecretTasks {
        secret_routes,
        secret_control,
        secret_health,
        secret_task,
    }
}

/// What [`spawn_secrets`] made: the secret task, its health, and the task of its routes.
///
/// The fields are in the reverse order of their making, for the drop order: a struct drops its
/// fields in the order of their declaration, and the start dropped these values, as its locals,
/// in the reverse order of their making.
/// The drops of `secret_routes`, `secret_control` and `secret_task` act: they close channels.
struct SecretTasks {
    /// The task of the routes of the secrets, stopped before the secret task.
    secret_routes: secrets::routes::Forwarder,
    /// The end of the routes of the secrets, which the API takes.
    secret_control: api::node_secrets::SecretControl,
    /// The problems of the secrets, for the health report.
    secret_health: Arc<arc_swap::ArcSwap<Vec<tadoru_core::SecretProblem>>>,
    /// The stop of the secret task.
    secret_task: secrets::Stopper,
}

/// The stop of what serves: the update check, NOTIFY, and the doors of the console.
fn stop_serving(
    reload: &Reload,
    listeners: &listeners::Listeners,
    notifying: Option<notify::task::Notifier>,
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
    secret_routes: secrets::routes::Forwarder,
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
fn report_setting(blocking: &config::blocking::Blocking) {
    gauge!(telemetry::BLOCKING_SETTING_DISABLED).set(f64::from(u8::from(!blocking.enabled())));
}

/// Publish the transactions of the journal of each zone past its base, every ten seconds, as
/// `dns_journal_transactions`.
///
/// The count comes from `ConfigManager::journal_transactions` on a blocking thread, because it can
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
                tokio::task::spawn_blocking(move || reading.journal_transactions()).await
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
    live: Arc<config::Live>,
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
fn sample_sets(sources: &[config::blocking::Source], sets: &blocklist::Sources) {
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
    settings: &config::Server,
    node: &config::Node,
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
            config::server::Concurrency::One => pipeline::Concurrency::One,
            config::server::Concurrency::Two => pipeline::Concurrency::Two,
        },
    }
}

/// The walk of a generation: from the root where it recurses, and for its stub zones alone where
/// it forwards.
///
/// One store of zone cuts for the whole run, passed in rather than built here, so a reload keeps
/// what the walk learned. The rest is per generation: the hints, the per-server timeout and the
/// failure time each come from `server.toml`, and a new `Iteration` starts with a priming state of
/// its own. It keeps what the walk before it measured
/// of the servers, in either mode, because that is about the machines. Review found the walk for
/// the stubs forgetting it at each reload.
///
/// The walk for the stub zones alone has no root hints, and it never primes, because every walk
/// made from it starts at the servers of a stub and never goes above the apex.
/// It is built for every revision in forward mode,
/// with a stub zone or without one, and the walk costs nothing until a stub is bound to it: its
/// store is the store of the run, which a walk bound to a stub replaces with one of its own.
fn build_walk_base(
    settings: &config::Server,
    node: &config::Node,
    walking: &Walking,
) -> pipeline::WalkBase {
    let walk = walk_of(settings, node, walking);
    let recurses = *settings.resolving() == config::Resolving::Recurse;
    let walk = match recurses {
        true => walk.with_hints(hints_of(settings)),
        false => walk.with_hints(Vec::new()),
    };
    let walk = match &walking.previous {
        Some(previous) => walk.keeping(previous.iteration()),
        None => walk,
    };
    match recurses {
        true => pipeline::WalkBase::Root(walk),
        false => pipeline::WalkBase::Stubs(walk),
    }
}

/// A walk with the client, the bounds and the family of `server.toml` and `node.toml`, and the
/// default hints, which [`build_walk_base`] sets.
fn walk_of(
    settings: &config::Server,
    node: &config::Node,
    walking: &Walking,
) -> resolver::Iteration {
    let client = outbound_client(settings, node, &walking.sockets, &walking.case_marks);
    resolver::Iteration::new(
        client,
        Arc::clone(&walking.delegations),
        resolver::Limits::default(),
    )
    .with_failure(Duration::from_secs(u64::from(settings.failure_ttl())))
    .with_lame_interval(settings.lame_interval())
    .with_hedge(settings.hedge())
    .with_parallel(match settings.recursion_parallel() {
        config::server::RecursionParallel::One => resolver::Parallel::One,
        config::server::RecursionParallel::Two => resolver::Parallel::Two,
        config::server::RecursionParallel::Three => resolver::Parallel::Three,
    })
    .with_subnet_exclusions(settings.ecs_exclude().to_vec())
    .with_family(match settings.ipv6() {
        config::Ipv6::Enabled => resolver::Family::Enabled,
        config::Ipv6::Disabled => resolver::Family::Disabled,
        config::Ipv6::Preferred => resolver::Family::Preferred,
    })
    .with_minimiser(resolver::Minimiser::new(match settings.minimization() {
        config::Minimization::Relaxed => resolver::Mode::Relaxed,
        config::Minimization::Strict => resolver::Mode::Strict,
        config::Minimization::Off => resolver::Mode::Off,
    }))
}

/// The client of the walk, and of the refresh of a stub that learns its servers: the timeout and
/// the size that each query offers (`edns_upstream_payload`) of `server.toml`, the excluded ports
/// and the source addresses of `node.toml`, the socket budget of the run, and the random case
/// where `server.toml` asks for it, with the marks both modes share.
fn outbound_client(
    settings: &config::Server,
    node: &config::Node,
    sockets: &resolver::SocketBudget,
    marks: &Arc<resolver::CaseMarks>,
) -> UpstreamClient {
    randomising(
        UpstreamClient::new()
            .with_timeout(settings.upstream_timeout())
            .with_payload_size(settings.edns_upstream_payload())
            .with_excluded_ports(node.exclude_ports())
            .with_sources(node.outbound_addresses())
            .with_budget(sockets.clone()),
        settings,
        marks,
    )
}

/// The client of each revision for the task of the binary: the one of the walk, with the source
/// addresses and the excluded ports of the `node.toml` of the revision, and the socket budget of
/// the run, `sockets`, which every revision shares.
fn clients(
    sockets: resolver::SocketBudget,
    marks: Arc<resolver::CaseMarks>,
) -> impl Fn(&config::Snapshot) -> UpstreamClient + Send + 'static {
    move |snapshot| outbound_client(&snapshot.server, &snapshot.node, &sockets, &marks)
}

/// `client`, writing each name in a random case where `server.toml` says so, with the marks both
/// modes share.
fn randomising(
    client: UpstreamClient,
    settings: &config::Server,
    marks: &Arc<resolver::CaseMarks>,
) -> UpstreamClient {
    match settings.case_randomization() {
        true => client.with_case_marks(Arc::clone(marks)),
        false => client,
    }
}

/// The addresses priming asks: the file's, or the list built into the resolver.
fn hints_of(settings: &config::Server) -> Vec<std::net::IpAddr> {
    settings.root_hints().map_or_else(
        || resolver::ROOT_HINTS.to_vec(),
        <[std::net::IpAddr]>::to_vec,
    )
}

/// What the recursive mode carries from one generation to the next.
///
/// The store of zone cuts, for the hints and the budget it was built under, and the walk the last
/// generation ran, whose priming state the next one keeps where nothing it depends on moved. Also
/// the servers known to rewrite the case, which the forwarding path reads as well. Each is about
/// the network rather than about the configuration, so a reload keeps it.
struct Walking {
    delegations: Arc<resolver::Delegations>,
    hints: Vec<std::net::IpAddr>,
    previous: Option<pipeline::WalkBase>,
    case_marks: Arc<resolver::CaseMarks>,
    /// The links the chases of the ordinary route proved, and the trust point they hang under.
    /// A generation that moves the cache generation
    /// gets a new store, because a link is an answer like any other.
    chain: Arc<resolver::Chain>,
    anchors: Arc<resolver::Anchors>,
    /// The active negative trust anchors, which the NTA task publishes. One list for the life of
    /// the process.
    negative: Arc<arc_swap::ArcSwap<tadoru_core::NegativeAnchors>>,
    /// How far the wall clock is trusted, which one gate answers for the life of the process.
    clock: Option<Arc<tadoru_core::ClockGate>>,
    /// The connections of the encrypted forwarders, or `None` where the trust store gave no root.
    /// A revision with an encrypted entry is refused then, so no client needs them.
    encrypted: Option<resolver::Encrypted>,
    /// The socket budget of the run, which the clients of every revision share. The connections
    /// of the encrypted forwarders outlive a revision, so a budget per revision would add a new
    /// allowance on top of the connections of the one before.
    sockets: resolver::SocketBudget,
    /// The password of the outbound proxy for the run, which the client of the forwarders of each
    /// revision holds, and which the secret task sets.
    proxy_password: resolver::ProxyPassword,
}

impl Default for Walking {
    /// Nothing learned yet: an empty store of cuts, no walk, an empty chain, the built-in root
    /// anchors, and no clock gate. The start builds the gate and hands it in.
    ///
    /// The anchors are those valid at the later of the wall clock and the build floor. A board
    /// with no clock battery starts in 1970, and the list is built once. The wall clock alone then
    /// dropped every key, and every signed name failed after the clock was set. Found by review.
    fn default() -> Self {
        let now = clock::floored(std::time::SystemTime::now());
        Self {
            delegations: Arc::default(),
            hints: Vec::new(),
            previous: None,
            case_marks: Arc::default(),
            chain: Arc::default(),
            anchors: Arc::new(resolver::Anchors::new(resolver::TrustAnchors::built_in(
                now,
            ))),
            negative: Arc::default(),
            clock: None,
            encrypted: None,
            sockets: resolver::SocketBudget::default(),
            proxy_password: resolver::ProxyPassword::default(),
        }
    }
}

/// Whether a generation needs a new store of zone cuts: another budget, other hints, or a walk that
/// starts again after a generation that forwarded.
///
/// The last one is for a flush. The forwarding mode has no
/// walk, so a flush then cannot reach the store kept for a later switch back, and a cut from before
/// the flush would come back with it. A new, empty store costs one priming and a few referrals, on
/// a change an operator makes rarely.
fn needs_new_store(
    walking: &Walking,
    budget: usize,
    hints: &[std::net::IpAddr],
    recurses: bool,
) -> bool {
    walking.delegations.budget() != budget
        || walking.hints != hints
        || (recurses && !matches!(walking.previous, Some(pipeline::WalkBase::Root(_))))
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
fn build_groups(snapshot: &config::Snapshot) -> pipeline::Groups {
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

    let built = |group: &config::clients::GroupConfig| pipeline::Group {
        name: group.name.clone(),
        sources: match &group.sources {
            config::clients::Selection::AllEnabled => {
                keys.iter().map(|(_, key)| key.clone()).collect()
            }
            config::clients::Selection::Only(named) => named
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
        // its position. `config::patterns::of`
        // owns what an absent name means, and says so in the log.
        patterns: config::patterns::of(&snapshot.patterns, &group.name, snapshot.revision),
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
fn build_settings(snapshot: &config::Snapshot, walking: &Walking) -> pipeline::Settings {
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
        // Whether a listener reads that list, which the lookup of an ANAME behind a forward
        // checks.
        encrypted_listener: snapshot.node.encrypted_listener(),
        // From `server.toml`, unlike the list above it, because it is about answers rather than
        // about the networks this machine is plugged into. A cluster shares it.
        rebinding: settings.rebinding().clone(),
        // Who gets answers from a zone, from `[zones]` of `server.toml` for the same reason.
        zone_query_from: settings.zone_defaults().query_from().to_vec(),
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
        // The names this server answers for itself, compiled where the revision was checked.
        // The snapshot's own pointer,
        // cloned rather than the zones behind it, so building settings for a revision copies no
        // zone. The revision built the table once, where it was checked.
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
        walk: Some(build_walk_base(settings, &snapshot.node, walking)),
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
        // The bar of a query over plain UDP, on the same count, which is the bar above where the
        // file names none.
        .with_udp_queries(settings.rate_udp_queries_per_minute()),
        // The window those limits count over, which `config` held to 1 to 60 minutes.
        rate_window: pipeline::rate::Window::of_minutes(settings.rate_window_minutes()),
        // The grouping of the clients of those limits, whose lengths `config` held to 8 to 32 and
        // 32 to 128.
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
fn retention(settings: &config::Server) -> Retention {
    const DAY: u64 = 24 * 60 * 60;
    Retention {
        max_age: Duration::from_secs(u64::from(settings.retention_days()) * DAY),
        max_bytes: u64::from(settings.retention_mib()) * 1024 * 1024,
        stats_max_age: Duration::from_secs(u64::from(settings.stats_retention_days()) * DAY),
    }
}

/// What a row of the query log may hold, from the two privacy settings of a generation.
fn privacy_of(settings: &config::Server) -> query_log::Privacy {
    query_log::Privacy {
        store_names: settings.store_names(),
        store_clients: settings.store_clients(),
    }
}

/// The choice of the update check that `node` asks for: `None` while `update_check` is off, so an
/// off check has no choice, and else whether pre-releases count.
fn update_choice(node: &config::Node) -> Option<tadoru_core::Prereleases> {
    node.update_check()
        .then(|| match node.update_prereleases() {
            true => tadoru_core::Prereleases::Count,
            false => tadoru_core::Prereleases::Skip,
        })
}

/// The TTL bounds and the size a generation asks the cache for.
fn cache_policy(settings: &config::Server) -> (TtlLimits, cache::StaleLimits, usize) {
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
    server: &config::Server,
    node: &config::Node,
    zones: &zone::Zones,
) -> Result<(), String> {
    #[cfg(not(feature = "console"))]
    if let Some(address) = node.console_listen().first() {
        return Err(api::refuse_console_not_served(*address));
    }
    // Each name of dns-01 must have a place for its record that the authority can read, so an
    // order never spends a limit of the authority on a record that cannot stand.
    config::cross_file::acme_dns01(config_root, server, node, zones)
        .map_err(|refused| refused.to_string())?;
    not_held(node.outbound_addresses())?;
    config::cross_file::no_forward_points_here(config_root, server, node)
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
    }))
}

/// The warning for `setting` of `node`, which waits for a restart against `serving`. One line for
/// each of the changes that wait.
fn warn_restart(setting: &str, node: &config::Node, serving: &tadoru_core::Serving) {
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
    queries: Option<Arc<query_log::TelemetryStore>>,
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
    metrics: std::sync::OnceLock<SocketAddr>,
    /// The ACME renewal task, which each commit wakes.
    renewal: renewal::Renewal,
    /// The log, which each commit gives the level and the format of `node.toml`.
    log: logging::Log,
    /// The log file, which each commit turns on or off with the settings of `node.toml`.
    file: logging::FileSwitch,
    /// What the process serves that only a restart moves, which each commit writes and the API
    /// reads for `waits_for_restart`.
    serving: Arc<arc_swap::ArcSwap<tadoru_core::Serving>>,
    /// The place of the query log that the start asked for, set once after the reconcile of the
    /// start. Each commit serves it as it is, so a revision that changes the place waits for a
    /// restart.
    telemetry: std::sync::OnceLock<tadoru_core::TelemetryServed>,
    /// The store of the accounts, whose gauge of the cut of its log is set again once the recorder
    /// of metrics is installed. `None` in the tests that build no store.
    auth: Option<Arc<state::AuthStore>>,
    /// The handles of the outbound proxy of the run, which each commit gives the routes of its
    /// revision.
    ways: outbound_ways::Ways,
    /// The update check, which each commit turns on or off by `update_check`, and the stop closes.
    /// `None` in the tests that build no check.
    release_check: Option<release_check::ReleaseCheck>,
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
    fn preflight(&self, snapshot: &config::Snapshot) -> Result<(), config::MachineRefusal> {
        self.0.bind_for(snapshot)
    }
}

impl config::command::Check for Served {
    fn check(&self, snapshot: &config::Snapshot) -> Result<(), config::MachineRefusal> {
        self.0.check_for(snapshot).map(drop)
    }
}

impl config::command::Committed for Served {
    fn commit(&self, snapshot: &config::Snapshot) {
        self.0.commit(snapshot);
    }
}

/// What the config manager calls of the server to serve the zones of an update.
struct ZonesServed {
    reload: Arc<Reload>,
    live: Arc<config::Live>,
}

impl config::command::ZonesCommitted for ZonesServed {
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
    fn bind_for(&self, snapshot: &config::Snapshot) -> Result<(), config::MachineRefusal> {
        let checked = self.check_for(snapshot)?;
        self.bind_checked(snapshot, checked)
    }

    /// Every refusal of this generation that binds nothing, and the certificate it serves.
    ///
    /// It holds no port: the trial bind of `outbound_addresses` and the probe of each device close
    /// their sockets at once. It leaves what an earlier preflight bound as it is, so a dry run
    /// moves nothing.
    fn check_for(&self, snapshot: &config::Snapshot) -> Result<Checked, config::MachineRefusal> {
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
            &snapshot.zones,
        )
        .map_err(config::MachineRefusal::Node)?;
        self.trust
            .refusal(&snapshot.server)
            .map_err(config::MachineRefusal::TrustStore)?;
        // Beside the bind rather than in `node_refusals`, because the owner rule asks which account
        // runs the server. The command line runs as whoever typed it, and it binds nothing either.
        // The files are judged whenever they are named, so a bad file is a refused revision rather
        // than a failed handshake.
        let certificate = self
            .listeners
            .certificate_for(snapshot)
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
        snapshot: &config::Snapshot,
        checked: Checked,
    ) -> Result<(), config::MachineRefusal> {
        self.listeners
            .bind_checked(snapshot, checked.certificate)
            .map_err(config::MachineRefusal::Bind)
    }

    /// The settings for `snapshot`, with the recursive mode's store kept where its budget and its
    /// hints are the same, and the walk remembered for the next generation.
    fn settings_for(&self, snapshot: &config::Snapshot) -> pipeline::Settings {
        // The grace window of this revision. It only moves earlier, so a verdict never goes back
        // from `Assumed` to `Unconfirmed`.
        self.clock.shorten(snapshot.node.clock_grace());
        let mut walking = match self.walking.lock() {
            Ok(walking) => walking,
            Err(poisoned) => poisoned.into_inner(),
        };
        let server = &snapshot.server;
        let hints = hints_of(server);
        let recurses = *server.resolving() == config::Resolving::Recurse;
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

    /// Keep the place of the query log that the start asked for, once, and serve it from now on.
    fn serve_telemetry(&self, asked: tadoru_core::TelemetryServed) {
        let _ = self.telemetry.set(asked);
        self.keep_telemetry();
    }

    /// Put the place that the start asked for into what is served, where a commit stored a value
    /// built before the start asked. Nothing else ever changes it.
    fn keep_telemetry(&self) {
        let Some(asked) = self.telemetry.get().copied() else {
            return;
        };
        self.serving.rcu(|serving| tadoru_core::Serving {
            telemetry: Some(asked),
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
    fn commit_zones(&self, live: &config::Live, zones: &Arc<zone::Zones>) {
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
    fn commit(&self, snapshot: &config::Snapshot) {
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

        // The log's privacy first, before anything else reads the new generation. A query
        // that started under the old policy carries what that policy allowed, and it can
        // finish at any moment during this function. The writer is the last thing before the
        // disk, so tightening it first is what stops that query's name reaching a row.
        // The other order left a window that
        // wrote a name after `store_names` went false. Found by review.
        if let Some(queries) = &self.queries {
            queries.reload(retention(settings), privacy_of(settings));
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

        // The pipeline before the cache. A query that starts now uses the new
        // upstreams, and the bounds that apply to what it stores are the new
        // ones as well. The other order leaves a moment where a query fetched
        // under the old upstreams is stored under the new bounds.
        // The servers that the stubs of the revision kept, while the start loads them, so the
        // pipeline routes each stub from them.
        self.learned.commit(&snapshot.stubs);
        // The setting `enabled` that ran before this revision, and none for the first commit of a
        // start, whose service runs revision 0.
        let enabled_before =
            (self.service.revision() != 0).then(|| self.service.settings().blocking.enabled);
        let reach_before = (self.service.revision() != 0)
            .then(|| zone_reach::took_default(&self.service.settings()));
        self.service
            .reload(snapshot.revision, self.settings_for(snapshot));
        warn_setting(
            enabled_before,
            snapshot.blocking.enabled(),
            snapshot.revision,
        );
        let reach = zone_reach::taking_default(&snapshot.server, &snapshot.zones);
        zone_reach::note(reach_before, reach, &snapshot.node, snapshot.revision);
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
            if let Err(error) = install_metrics(address) {
                tracing::error!(%address, %error, "could not serve /metrics");
            } else {
                let _ = self.metrics.set(address);
                // The stores of sessions served before the recorder ran, so they show again.
                self.listeners.publish_sessions();
                // The buffers of the UDP sockets that the start bound, which it set before the
                // recorder ran, so the gauge shows them.
                self.listeners.publish_buffers();
                // And the gauges of the lists of differences of the zones in force.
                self.service.note_differences();
                // And the state of the cut of the log of the accounts, which the start set
                // before the recorder ran.
                if let Some(auth) = &self.auth {
                    auth.publish_log_cut();
                }
            }
        }

        // What runs now, from the recorder, the binds and the gate rather than from the revision,
        // and each setting of the revision that it does not follow.
        let serving = tadoru_core::Serving {
            metrics: self.metrics.get().copied(),
            udp_workers: self.listeners.udp_workers(),
            devices: self.listeners.devices(),
            clock_grace: self.clock.window(),
            telemetry: self.telemetry.get().copied(),
        };
        for setting in snapshot.node.waits_for_restart(&serving) {
            warn_restart(setting, &snapshot.node, &serving);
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

        gauge!(telemetry::RUNNING_REVISION).set(revision_as_f64(snapshot.revision));
        report_setting(&snapshot.blocking);

        tracing::info!(
            revision = snapshot.revision,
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
    live: &'a Arc<config::Live>,
    manager: &'a Arc<config::ConfigManager>,
    auth: &'a Arc<state::AuthStore>,
    queries: Option<Arc<query_log::TelemetryStore>>,
    query_log: Option<query_log::QueryLog>,
    /// The compiled blocklists, which the refresh task writes and the query path reads.
    compiled: &'a Arc<arc_swap::ArcSwap<blocklist::Sources>>,
    /// Whether blocking is on, which the query path reads and `/api/blocking/state` writes.
    switch: &'a Arc<arc_swap::ArcSwap<tadoru_core::Switch>>,
    /// When the body behind each set that loaded from disk arrived.
    ///
    /// From the artifacts themselves rather than from the record of the last pass, which after a
    /// restart can be about a body that never reached the disk.
    loaded: std::collections::BTreeMap<blocklist::SourceId, i64>,
    /// The API's end of the channel the cache routes travel over.
    cache: api::cache::CacheControl,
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
    /// Each unreadable secret of the node, which the secret task publishes, for the health report.
    secrets: Arc<arc_swap::ArcSwap<Vec<tadoru_core::SecretProblem>>>,
    /// The channel to the task that hands the changes of a secret of the node to the secret task.
    node_secrets: api::node_secrets::SecretControl,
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
    /// The queue of updates of the query path, which a due expiry sweep gives way to.
    updates: pipeline::UpdateQueue,
    /// The password of the outbound proxy that the fetches of the lists read, which the secret task
    /// sets.
    lists_password: blocklist_sources::Password,
}

/// The two read-only handles of the zone routes of the API: the stub routes that the query path has
/// in force, and where each ANAME owner stands.
type ZoneHandles = (
    api::Published<zone::StubsInForce>,
    api::Published<tadoru_core::AnameReport>,
);

/// The handles of the zone routes of the API over what `service` publishes with each policy that
/// it puts in force, and `anames`, the reading end of [`aname_handles`].
/// Built in one place, so a test holds the wiring.
/// Review found that nothing held it.
fn zone_handles(
    service: &DnsService,
    anames: api::Published<tadoru_core::AnameReport>,
) -> ZoneHandles {
    (api::Published::new(service.stubs_in_force()), anames)
}

/// The two ends of the report of the ANAME owners, made together from one pointer: the one that
/// `aname::watch` writes, and the read-only one of the API. So the task and the route cannot be
/// handed two pointers. Review found a test that wrote the pointer of the route itself.
fn aname_handles() -> (
    Arc<arc_swap::ArcSwap<tadoru_core::AnameReport>>,
    api::Published<tadoru_core::AnameReport>,
) {
    let report: Arc<arc_swap::ArcSwap<tadoru_core::AnameReport>> = Arc::default();
    let read = api::Published::new(Arc::clone(&report));
    (report, read)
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
        query_log,
        compiled,
        switch,
        loaded,
        cache,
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
        listeners,
        zones: (stubs_in_force, anames),
        started,
        update_check,
        serving,
        logs,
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

    // What the expiry sweep last knew of each zone, which its task publishes and the API reads.
    let expiry_report: Arc<arc_swap::ArcSwap<tadoru_core::ExpiryReport>> = Arc::default();
    // The zone clock of this run, started once on the active generation, and its tick once a
    // minute. The expiry sweep reads it.
    let zone_clock = zone_clock::start(
        &manager.roots().state.path,
        &live.snapshot().zones,
        Arc::clone(clock),
        zone_clock::EVERY,
    );

    let api = api::ApiState {
        config: Arc::clone(manager),
        live: Arc::clone(live),
        auth: Arc::clone(auth),
        attempts: Arc::new(api::auth::Attempts::default()),
        auth_reads: Arc::default(),
        writing: Arc::new(tokio::sync::Semaphore::new(api::WRITING_AT_ONCE)),
        checking: Arc::new(tokio::sync::Semaphore::new(api::CHECKING_AT_ONCE)),
        hashing: Arc::new(tokio::sync::Semaphore::new(api::HASHING_AT_ONCE)),
        comparing: Arc::new(tokio::sync::Semaphore::new(
            api::difference::COMPARING_AT_ONCE,
        )),
        scanning: Arc::new(tokio::sync::Semaphore::new(api::SCANNING_AT_ONCE)),
        bodies: Arc::default(),
        queries,
        query_log,
        blocking: Some(api::Blocking {
            held: Arc::clone(compiled),
            records: Arc::clone(&records),
            refreshing: Arc::clone(&refreshing),
            refresher: Some(Arc::clone(&refresher)),
        }),
        switch: Arc::clone(switch),
        cache: Some(cache),
        search: Some(search),
        dns_client: Some(dns_client),
        signatures: Some(Arc::clone(signatures)),
        clock: Some(Arc::clone(clock)),
        zone_clock: Some(Arc::clone(&zone_clock.shared)),
        expiry: Some(api::Published::new(Arc::clone(&expiry_report))),
        lifted: Arc::clone(lifted),
        anchors: Some(Arc::clone(anchors)),
        certificates: Some(certificates),
        discovery: Some(discovery),
        secrets: Some(api::Published::new(secrets)),
        listener_devices: Some(api::Published::new(listeners.device_report())),
        node_secrets: Some(node_secrets),
        stubs_in_force,
        anames,
        info: Some(Arc::new(process(
            started,
            update_check.map(release_check::ReleaseCheck::slot),
        ))),
        serving: Some(serving),
        logs: Some(api::logs::Served::new(logs)),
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
        revision = snapshot.revision,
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
    // The update check first, before any wait of the stop. Then the expiry sweep: its stop waits
    // for the sweep in flight, which can wait for a writer, so a second signal ends the process
    // from here on. Then the zone clock, before the process ends. A resume that comes after it is
    // refused, so no write of the zone clock follows its stop. No test drives `run`, so this call
    // of `wind_down` is held by review alone; the tests of `wind_down` hold what it does.
    wind_down(update_check, async {
        stops.begin_stop();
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
/// of a running server. Nothing writes the configuration yet, so no writer is waited for. The
/// thread of [`Stops`] outlives the runtime, so a second signal still ends the drain of the query
/// log.
fn stopped_early(
    signal: &str,
    stops: &Stops,
    runtime: tokio::runtime::Runtime,
    telemetry: query_log::Telemetry,
) -> Result<(), Box<dyn std::error::Error>> {
    tracing::info!(%signal, "stopping before the start ends");
    stops.begin_stop();
    stop_runtime(runtime);
    held_for_tests("TADORU_TEST_HOLD_AFTER_RUNTIME");
    drop(telemetry);
    Ok(())
}

/// [`held_for_tests`] for a future, which waits without holding its thread, so a `select!` beside
/// it still runs. A release build has no such hold.
async fn held_for_tests_async(variable: &str) {
    #[cfg(debug_assertions)]
    {
        let Some(path) = std::env::var_os(variable).map(std::path::PathBuf::from) else {
            return;
        };
        if std::fs::write(&path, b"held").is_err() {
            return;
        }
        let until = tokio::time::Instant::now() + Duration::from_secs(60);
        while path.exists() && tokio::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    #[cfg(not(debug_assertions))]
    let _ = variable;
}

/// A hold of the start or of the stop for a test of the built binary, in a debug build alone.
/// Where the variable `variable` names a path, this writes a file there and waits until the test
/// removes it, a minute at most. A release build has no such hold.
#[cfg(debug_assertions)]
fn held_for_tests(variable: &str) {
    let Some(path) = std::env::var_os(variable).map(std::path::PathBuf::from) else {
        return;
    };
    if std::fs::write(&path, b"held").is_err() {
        return;
    }
    let until = std::time::Instant::now() + Duration::from_secs(60);
    while path.exists() && std::time::Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(not(debug_assertions))]
fn held_for_tests(_variable: &str) {}

/// A mark for a test of the built binary, in a debug build alone: where the variable `variable`
/// names a path, this writes a file there and goes on. It tells a test that the start reached the
/// step after it, such as the lock of the walk, where a hold of another thread keeps it.
#[cfg(debug_assertions)]
fn marked_for_tests(variable: &str) {
    if let Some(path) = std::env::var_os(variable) {
        let _ = std::fs::write(path, b"marked");
    }
}

#[cfg(not(debug_assertions))]
fn marked_for_tests(_variable: &str) {}

/// A hold of the lock of the walk for a test of the built binary, in a debug build alone, as a
/// reconcile of the watcher holds it. Where `TADORU_TEST_HOLD_WALK` names a path, a thread takes
/// the lock, then holds it as [`held_for_tests`] holds, and this returns once the lock is taken.
#[cfg(debug_assertions)]
fn walk_held_for_tests(reload: &Arc<Reload>) {
    const VARIABLE: &str = "TADORU_TEST_HOLD_WALK";
    if std::env::var_os(VARIABLE).is_none() {
        return;
    }
    let reload = Arc::clone(reload);
    let (taken, waiting) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _walking = reload
            .walking
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = taken.send(());
        held_for_tests(VARIABLE);
    });
    let _ = waiting.recv();
}

#[cfg(not(debug_assertions))]
fn walk_held_for_tests(_reload: &Arc<Reload>) {}

/// A revision as a gauge value.
///
/// A gauge is a float, and a revision above what a float counts exactly would be
/// reported as a neighbour. That needs 2^53 configuration changes, so the cast
/// is safe and this says why rather than leaving a bare `as`.
#[allow(clippy::cast_precision_loss)]
fn revision_as_f64(revision: u64) -> f64 {
    revision as f64
}

/// Serve `/metrics` in the Prometheus text format.
///
/// Each histogram gets the bucket edges of `metric_descriptions::with_buckets`.
fn install_metrics(address: SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
    metric_descriptions::with_buckets(PrometheusBuilder::new().with_http_listener(address))?
        .install()?;
    metric_descriptions::register();
    Ok(())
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
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The start logs a damaged anchor file by its line alone, in each form of the log.
    mod damaged_anchor_log;
    /// A start from an expired `stub.zone` answers SERVFAIL through `build_settings`.
    mod expired_start;
    /// Each stage of the checks of this machine refuses with the variant of its cause.
    mod machine_refusals;
    /// The update check through the commit of a revision and the start.
    pub(crate) mod update_check;
    /// `recursion_parallel` through the binary. The routes of the walk need debug
    /// assertions.
    #[cfg(debug_assertions)]
    mod walk_groups;

    /// A task that panics is named by its id and how it ended, in the text form and the JSON form
    /// of the real log, and the message of the panic, with a sentinel, stays out. The panic is
    /// real, from a task of tokio, and the line comes from the sink of the stop. Break: the
    /// `JoinError` logged in `did_not_stop`.
    #[tokio::test(flavor = "current_thread")]
    async fn a_task_that_panics_is_logged_by_its_id_alone() {
        #[allow(clippy::panic)]
        let error = tokio::spawn(async { panic!("hunter2-payload") })
            .await
            .unwrap_err();
        assert!(error.is_panic());
        let task = format!("the task {} panicked", error.id());
        for (writer, line) in [
            (Writer::Watcher, "the watcher did not stop cleanly"),
            (Writer::Applier, "the applier did not close cleanly"),
        ] {
            for format in [config::LogFormat::Text, config::LogFormat::Json] {
                let said = crate::logging::logged_as(format, || did_not_stop(writer, &error));
                assert!(said.contains(line), "{said}");
                assert!(said.contains(&task), "{said}");
                assert!(
                    said.contains("panicked; its message is on standard error"),
                    "{said}"
                );
                assert!(!said.contains("hunter2"), "{format:?}: {said}");
            }
        }
    }

    /// A look takes a signal that tokio marked on its stream even where the task that looks spent
    /// its budget of tokio. The check runs in a child process of its own, bounded to 30 seconds,
    /// because tokio keeps its handler of SIGTERM for the rest of the process that listened. See
    /// [`the_child_that_looks_with_no_budget_left`]. Break: a look that reads inside the budget,
    /// and the child fails.
    #[cfg(unix)]
    #[test]
    fn a_look_with_no_budget_left_still_takes_a_marked_signal() {
        let output = tempfile::tempfile().unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "tests::the_child_that_looks_with_no_budget_left",
                "--nocapture",
                "--test-threads=1",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(output.try_clone().unwrap())
            .stderr(output.try_clone().unwrap())
            .spawn()
            .unwrap();
        let until = std::time::Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if std::time::Instant::now() > until {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut printed = String::new();
        {
            use std::io::{Read as _, Seek as _};
            let mut output = output;
            output.rewind().unwrap();
            output.read_to_string(&mut printed).unwrap();
        }
        assert!(
            status.is_some_and(|status| status.success()),
            "{status:?}\n{printed}"
        );
        assert!(printed.contains("1 passed"), "{printed}");
    }

    /// The child of [`a_look_with_no_budget_left_still_takes_a_marked_signal`], in a process of
    /// its own. It hears its own SIGTERM on a second stream first, so the stream of the collector
    /// is marked too. It then spends the budget of its task on a channel that is always ready, and
    /// looks. Control: the budget is gone before the look. Break: a look that reads inside the
    /// budget, and the watch of the stream answers Pending, so the look takes nothing.
    #[cfg(unix)]
    #[test]
    #[ignore = "the child of a_look_with_no_budget_left_still_takes_a_marked_signal"]
    fn the_child_that_looks_with_no_budget_left() {
        use tokio::signal::unix::{SignalKind, signal};

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (first, asked) = tokio::sync::watch::channel(None);
        let collector = Collector::new(first);
        // SIGTERM alone, so a Ctrl-C of the test run keeps its default action.
        let mut heard = {
            let _runtime = runtime.enter();
            collector.held().streams = Signals {
                terminate: Some(signal(SignalKind::terminate()).unwrap()),
                interrupt: None,
            };
            signal(SignalKind::terminate()).unwrap()
        };
        let read = runtime.block_on(async {
            rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM)
                .unwrap();
            tokio::time::timeout(Duration::from_secs(10), heard.recv())
                .await
                .expect("the test hears its own SIGTERM");
            let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
            for _ in 0..10_000 {
                sender.send(()).unwrap();
            }
            std::future::poll_fn(|context| {
                while tokio::task::coop::has_budget_remaining() {
                    assert!(
                        receiver.poll_recv(context).is_ready(),
                        "the budget never ran out"
                    );
                }
                assert!(!tokio::task::coop::has_budget_remaining());
                std::task::Poll::Ready(collector.look())
            })
            .await
        });
        assert!(read.took);
        assert_eq!(read.first, Some("SIGTERM"));
        assert_eq!(*asked.borrow(), Some("SIGTERM"));
    }

    /// A generation's three bounds of the query log reach the store, each in its own unit: 7 days
    /// of rows, 128 MiB, and 90 days of counts. Three different numbers, so a swap shows. Breaks:
    /// leave `max_bytes` at the default, and it is 512 MiB; read `retention_days` for the counts.
    #[test]
    fn the_bounds_of_the_query_log_come_from_the_generation() {
        let raw: config::raw::Server =
            toml::from_str("retention_days = 7\nretention_mib = 128\nstats_retention_days = 90")
                .unwrap();
        let settings = config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        assert_eq!(
            retention(&settings),
            Retention {
                max_age: Duration::from_secs(7 * 86_400),
                max_bytes: 134_217_728,
                stats_max_age: Duration::from_secs(90 * 86_400),
            }
        );
    }

    /// `dns_blocklist_rules` of a block source counts its block rules, as before a source had an
    /// action, under `action="block"`, and writes 0 under `action="allow"`. The body holds two
    /// block rules and one allow rule, so a count of every rule shows. A source with no set writes
    /// the 0 of the other action alone. A revision that turns the source to `action = "allow"`
    /// writes 0 to the series of the old action at the next sample, while the set of the old
    /// action is still held and before any pass holds a set under the new key. Once the pass holds
    /// the allow set, the allow series counts its three allow rules. Break: count every rule of the
    /// set, leave the label out, drop the 0 of the other action, write it only where a set is held,
    /// or count block rules for an allow source.
    #[test]
    fn the_rules_gauge_counts_the_rules_of_the_action_of_a_source() {
        let file = config::blocking::Blocking::from_text(
            "[[source]]\nid = \"mixed\"\nurl = \"https://lists.example.com/a\"\n\
             [[source]]\nid = \"unread\"\nurl = \"https://lists.example.com/b\"\n",
            std::path::Path::new("/etc/tadoru/blocking.toml"),
        )
        .unwrap();
        let source = &file.sources()[0];
        let mut compiler = blocklist::Compiler::new(source.reading());
        compiler
            .read_body(b"ads.example.com\ntrack.example.com\n@@||ok.ads.example.com^\n")
            .unwrap();
        let (rules, counts) = compiler.finish();
        assert_eq!(rules.len(), 3, "the set holds its allow rule too");
        let sets = blocklist::Sources::empty().with(Arc::new(blocklist::Compiled {
            id: source.id().clone(),
            rules,
            scope: source.scope(),
            counts,
            inputs: source.inputs(),
        }));

        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || sample_sets(file.sources(), &sets));
        let text = handle.render();
        assert!(
            text.contains("dns_blocklist_rules{source=\"mixed\",action=\"block\"} 2\n"),
            "{text}"
        );
        assert!(
            text.contains("dns_blocklist_rules{source=\"mixed\",action=\"allow\"} 0\n"),
            "{text}"
        );
        assert!(
            text.contains("dns_blocklist_rules{source=\"unread\",action=\"allow\"} 0\n"),
            "{text}"
        );
        assert!(
            !text.contains("dns_blocklist_rules{source=\"unread\",action=\"block\"}"),
            "{text}"
        );
        assert!(
            !text.contains("dns_blocklist_bytes{source=\"unread\"}"),
            "{text}"
        );

        // A revision turns the same source to allow. The set of the block source is still held,
        // under its old key, and no pass has compiled the allow set yet.
        let allowed = config::blocking::Blocking::from_text(
            "[[source]]\nid = \"mixed\"\nurl = \"https://lists.example.com/a\"\n\
             action = \"allow\"\n",
            std::path::Path::new("/etc/tadoru/blocking.toml"),
        )
        .unwrap();
        metrics::with_local_recorder(&recorder, || sample_sets(allowed.sources(), &sets));
        let text = handle.render();
        assert!(
            text.contains("dns_blocklist_rules{source=\"mixed\",action=\"block\"} 0\n"),
            "{text}"
        );
        assert!(
            text.contains("dns_blocklist_rules{source=\"mixed\",action=\"allow\"} 0\n"),
            "{text}"
        );

        // The pass compiles the body as allow: every rule allows its name.
        let source = &allowed.sources()[0];
        let mut compiler = blocklist::Compiler::new(source.reading());
        compiler
            .read_body(b"ads.example.com\ntrack.example.com\n@@||ok.ads.example.com^\n")
            .unwrap();
        let (rules, counts) = compiler.finish();
        let sets = sets.with(Arc::new(blocklist::Compiled {
            id: source.id().clone(),
            rules,
            scope: source.scope(),
            counts,
            inputs: source.inputs(),
        }));
        metrics::with_local_recorder(&recorder, || sample_sets(allowed.sources(), &sets));
        let text = handle.render();
        assert!(
            text.contains("dns_blocklist_rules{source=\"mixed\",action=\"allow\"} 3\n"),
            "{text}"
        );
        assert!(
            text.contains("dns_blocklist_rules{source=\"mixed\",action=\"block\"} 0\n"),
            "{text}"
        );
    }

    /// A refused adoption says that the files were not adopted, gives the reason, and says that the
    /// next start judges them again.
    #[test]
    fn a_refused_adoption_says_what_was_not_done() {
        let refused = config::CommandError::Stopping;
        let said = refuse_adoption(&refused);
        assert!(
            said.starts_with("the configuration files were not adopted"),
            "{said}"
        );
        assert!(said.contains(&refused.to_string()), "{said}");
        assert!(said.contains("Each start judges the files again"), "{said}");
    }

    /// `--version` prints the build after the version where the build knew its commit, and the
    /// version alone where it did not.
    #[test]
    fn the_version_names_the_build_where_it_is_known() {
        assert_eq!(version_line("0.1.0", Some("c1847881")), "0.1.0 (c1847881)");
        assert_eq!(version_line("0.1.0", None), "0.1.0");
        assert_eq!(
            version_line("0.1.0-dev.42", Some("c1847881")),
            "0.1.0-dev.42 (c1847881)"
        );
        let printed = <Args as clap::CommandFactory>::command().render_version();
        let want = match BUILD {
            None => format!("tadoru {}", named_version()),
            Some(build) => format!("tadoru {} ({build})", named_version()),
        };
        assert_eq!(printed.trim_end(), want);
    }

    /// The help text names a DNS server, and it names no DHCP, which this server does not run.
    #[test]
    fn the_help_calls_the_product_a_dns_server() {
        let command = <Args as clap::CommandFactory>::command();
        let about = command
            .get_about()
            .expect("the help has an about line")
            .to_string();
        assert!(about.starts_with("The Tadoru DNS server."), "{about}");
        let help = command.clone().render_help().to_string();
        assert!(!help.to_lowercase().contains("dhcp"), "{help}");
        assert!(
            !command
                .clone()
                .render_long_help()
                .to_string()
                .to_lowercase()
                .contains("dhcp")
        );
    }

    /// The version that this build names: the version of the workspace, written here by hand,
    /// where `TADORU_RELEASE_VERSION` did not name another for the build of the tests.
    fn named_version() -> &'static str {
        option_env!("TADORU_RELEASE_VERSION").unwrap_or("0.1.0")
    }

    /// An archive names the version of the workspace, and a release name never reaches it, so a
    /// build of main and the release of its version read each other's archives.
    ///
    /// The type of `cli::archive` keeps the release name from its call site. This holds the one
    /// value of the type: in a build of the tests with `TADORU_RELEASE_VERSION=0.1.0-dev.1`, a
    /// `DECLARED` made from the release name fails it.
    #[test]
    fn an_archive_names_the_version_of_the_workspace() {
        assert_eq!(cli::ArchiveVersion::DECLARED.as_str(), "0.1.0");
        assert_eq!(RELEASE_VERSION, named_version());
    }

    /// The host name is the trimmed text of the file, where it fits the rule of `name`. A file
    /// that cannot be read, and a name that breaks the rule, give none.
    #[test]
    fn the_host_name_is_read_trimmed_and_held_to_the_rule_of_name() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("hostname");
        assert_eq!(read_host_name(&file), None, "no file");
        std::fs::write(&file, "dns1.example.net\n").unwrap();
        assert_eq!(read_host_name(&file).as_deref(), Some("dns1.example.net"));
        assert_eq!(host_name("3f2a9c1d7b44").as_deref(), Some("3f2a9c1d7b44"));
        let too_long = "a".repeat(64);
        for bad in [
            "",
            "\n",
            "dns 1\n",
            "dns\u{1b}1",
            "dn\u{e9}1",
            too_long.as_str(),
        ] {
            assert_eq!(host_name(bad), None, "{bad:?}");
        }
    }

    /// The process the API describes carries the version that this build names.
    #[test]
    fn the_process_names_the_version_of_the_build() {
        let process = process(api::info::Started::now(), None);
        assert_eq!(process.version, named_version());
        assert_eq!(process.build, BUILD);
    }

    /// A sample sets the count of each zone. A zone whose count is unknown keeps its last value,
    /// and a zone that left the snapshot reads 0, at that sample and after it.
    #[test]
    fn an_unknown_count_keeps_its_value_and_a_zone_that_left_reads_zero() {
        use config::JournalCount::{Count, Unknown};
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let zone = |id: &str| zone::ZoneId::new(id).unwrap();
        let line =
            |id: &str, value: u64| format!(r#"dns_journal_transactions{{zone="{id}"}} {value}"#);
        let mut shown = std::collections::BTreeSet::new();
        let sample = |counts: Vec<(&str, config::JournalCount)>,
                      shown: &mut std::collections::BTreeSet<String>| {
            let counts = counts
                .into_iter()
                .map(|(id, count)| (zone(id), count))
                .collect();
            metrics::with_local_recorder(&recorder, || publish_journal_counts(&counts, shown));
            handle.render()
        };
        let text = sample(
            vec![("home-arpa", Count(3)), ("lab-test", Count(5))],
            &mut shown,
        );
        assert!(
            text.contains(&line("home-arpa", 3)) && text.contains(&line("lab-test", 5)),
            "{text}"
        );
        let text = sample(
            vec![("home-arpa", Count(4)), ("lab-test", Unknown)],
            &mut shown,
        );
        assert!(text.contains(&line("home-arpa", 4)), "{text}");
        assert!(
            text.contains(&line("lab-test", 5)),
            "an unknown count keeps its value: {text}"
        );
        for _ in 0..2 {
            let text = sample(vec![("home-arpa", Count(4))], &mut shown);
            assert!(
                text.contains(&line("lab-test", 0)),
                "a zone that left: {text}"
            );
        }
        let text = sample(
            vec![("home-arpa", Unknown), ("new-zone", Unknown)],
            &mut shown,
        );
        assert!(text.contains(&line("home-arpa", 4)), "{text}");
        assert!(
            !text.contains("new-zone"),
            "an unknown zone has no series yet: {text}"
        );
    }

    /// The handles of the zone routes read what the query path puts in force and what the
    /// flattening task publishes, through the same pointers: a stub route that a reload builds, and
    /// a report that the task stores.
    #[test]
    fn the_zone_handles_read_what_the_query_path_and_the_task_publish() {
        let (anames, read) = aname_handles();
        let service = DnsService::new();
        let (stubs, read) = zone_handles(&service, read);
        service.reload(5, service.settings());
        assert_eq!(stubs.load().revision, 5);
        anames.store(Arc::new(tadoru_core::AnameReport {
            revision: 5,
            ..tadoru_core::AnameReport::default()
        }));
        assert_eq!(read.load().revision, 5);
    }

    /// With no pointer, only a store listed whole and empty is a first boot. A revision, an entry
    /// named like one, and a store that cannot be listed each stop the start with their own
    /// message.
    #[test]
    fn a_start_with_no_pointer_refuses_a_store_not_known_to_be_empty() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("generations");
        let generations = config::Generations::new(dir.path());
        let refused = |generations: &config::Generations| {
            refuse_a_lost_pointer(generations, dir.path()).unwrap_err()
        };
        assert!(refused(&generations).contains("cannot be listed"));
        std::fs::create_dir_all(&store).unwrap();
        refuse_a_lost_pointer(&generations, dir.path()).unwrap();
        std::fs::write(store.join("5"), b"").unwrap();
        assert!(refused(&generations).contains("an entry named like a revision"));
        std::fs::create_dir(store.join("1")).unwrap();
        assert!(refused(&generations).contains("generations up to revision 1"));
        #[cfg(unix)]
        {
            std::fs::remove_dir_all(&store).unwrap();
            std::os::unix::fs::symlink(dir.path().join("nowhere"), &store).unwrap();
            let message = refused(&generations);
            assert!(
                message.contains("cannot be listed")
                    && message.contains("names no active revision")
            );
        }
    }

    /// The two node-local refusals, which are what the preflight adds to a validated generation.
    ///
    /// A `[[forward]]` pointing at this machine's own listener cannot be refused while the
    /// generation is checked, because `server.toml` is shared and `listen` is not. So this asserts
    /// the preflight is the place that catches it, through the one function `bind_for` calls.
    #[test]
    fn the_preflight_refuses_a_forward_that_points_at_this_node() {
        let checked = |listen: &str, forwards: &str| {
            let node: config::raw::Node = toml::from_str(listen).expect("valid TOML");
            let node = config::Node::validate(node, std::path::Path::new("node.toml"))
                .expect("valid node.toml");
            let server: config::raw::Server = toml::from_str(forwards).expect("valid TOML");
            let server = config::Server::validate(server, std::path::Path::new("server.toml"))
                .expect("valid server.toml");
            (node, server)
        };
        let root = std::path::Path::new("/etc/tadoru");
        let none = zone::Zones::new(Vec::new(), zone::Served::Locally).expect("no zone");

        let (node, server) = checked(
            "listen = [\"127.0.0.1:5300\"]\n",
            "[[forward]]\nsuffix = \"home.lan\"\nto = [\"127.0.0.1:5300\"]\n",
        );
        let refused = node_refusals(root, &server, &node, &none)
            .expect_err("that destination is this server");
        assert!(refused.contains("127.0.0.1:5300"), "{refused}");
        assert!(refused.contains("home.lan"), "{refused}");
        assert!(refused.contains("server.toml"), "{refused}");

        // The same suffix pointed at the router is fine.
        let (node, server) = checked(
            "listen = [\"127.0.0.1:5300\"]\n",
            "[[forward]]\nsuffix = \"home.lan\"\nto = [\"192.168.1.1\"]\n",
        );
        assert!(node_refusals(root, &server, &node, &none).is_ok());

        // An address of api_listen with a certificate source passes, because its door carries
        // TLS, in the old form of one string and in the list alike.
        for api in ["\"127.0.0.1:8453\"", "[\"127.0.0.1:8453\", \"[::1]:8453\"]"] {
            let (node, server) = checked(
                &format!(
                    "listen = [\"127.0.0.1:5300\"]\napi_listen = {api}\ntls_certificate_file = \"/etc/tadoru/tls/chain.pem\"\ntls_private_key_file = \"/etc/tadoru/tls/key.pem\"\n"
                ),
                "# nothing\n",
            );
            assert!(!node.api_listen().is_empty(), "{api}");
            assert!(node_refusals(root, &server, &node, &none).is_ok(), "{api}");
        }
        // A build without the feature holds no console, refuses an address of console_listen and
        // says what to build. A build with it serves the console there.
        let (node, server) = checked(
            "listen = [\"127.0.0.1:5300\"]\nconsole_listen = [\"127.0.0.1:5343\"]\ntls_certificate_file = \"/etc/tadoru/tls/chain.pem\"\ntls_private_key_file = \"/etc/tadoru/tls/key.pem\"\n",
            "# nothing\n",
        );
        #[cfg(not(feature = "console"))]
        {
            let refusal = node_refusals(root, &server, &node, &none).expect_err("console_listen");
            assert_eq!(
                refusal,
                "console_listen names 127.0.0.1:5343, and this build holds no console. Build with \
                 the console feature, or use api_listen"
            );
        }
        #[cfg(feature = "console")]
        assert!(node_refusals(root, &server, &node, &none).is_ok());

        // A list of load balancers passes, because every DNS listener reads their header.
        let (node, server) = checked("proxy_protocol_from = [\"192.168.1.2\"]\n", "# nothing\n");
        assert!(node_refusals(root, &server, &node, &none).is_ok());

        // ACME passes, because the server orders the certificate.
        let (node, server) = checked(
            "tls_listen = [\"192.168.1.2\"]\nacme_names = [\"dns.example.net\"]\n\
             acme_terms_agreed = true\nacme_http_listen = [\"192.168.1.2\"]\n",
            "# nothing\n",
        );
        assert!(node_refusals(root, &server, &node, &none).is_ok());

        // dns-01 passes where its record has a place, wildcard or not, and with no name at all,
        // where ACME is off.
        let on = |names: &str| {
            format!(
                "tls_listen = [\"192.168.1.2\"]\nacme_names = [{names}]\n\
                 acme_terms_agreed = true\nacme_challenge = \"dns-01\"\n"
            )
        };
        let example = zone::Zone::read(
            zone::ZoneId::new("example-net").expect("an id"),
            dns_proto::Name::from_text("example.net").expect("a name"),
            "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.53\n",
        )
        .expect("the zone this test wrote")
        // The authority asks from the internet, so the zone answers every address.
        .with_overrides(zone::Overrides::new(
            None,
            None,
            Some(vec![
                dns_proto::IpNet::parse("0.0.0.0/0").expect("a range"),
                dns_proto::IpNet::parse("::/0").expect("a range"),
            ]),
        ));
        let zones = zone::Zones::new(vec![example], zone::Served::Locally).expect("one zone");
        for text in [
            on("\"dns.example.net\""),
            on("\"example.net\", \"*.example.net\""),
            String::from("acme_challenge = \"dns-01\"\n"),
        ] {
            let (node, server) = checked(&text, "# nothing\n");
            let taken = node_refusals(root, &server, &node, &zones);
            assert!(taken.is_ok(), "{text}: {taken:?}");
        }
        // A name outside the zones is refused, and the refusal says so.
        let (node, server) = checked(&on("\"dns.example.org\""), "# nothing\n");
        let refused = node_refusals(root, &server, &node, &zones).expect_err("no zone");
        assert!(refused.contains("in no zone of this server"), "{refused}");

        // An encrypted forwarder passes, because the transports exist. The trust store decides
        // whether its certificate can be checked.
        let (node, server) = checked(
            "listen = [\"127.0.0.1:5300\"]\n",
            "forwarders = [\"tls://dns.quad9.net (9.9.9.9)\"]\n",
        );
        assert!(node_refusals(root, &server, &node, &none).is_ok());
    }

    /// A manager whose preflight is `node_refusals`, as `tadoru config apply` opens one, with the
    /// first revision adopted.
    fn preflighted() -> (tempfile::TempDir, config::ConfigManager) {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| config::Decided {
            path: dir.path().join(name),
            source: config::Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        let root = roots.config.path.clone();
        let manager = config::ConfigManager::open(&roots)
            .unwrap()
            .with_preflight(Box::new(move |snapshot: &config::Snapshot| {
                node_refusals(&root, &snapshot.server, &snapshot.node, &snapshot.zones)
                    .map_err(config::MachineRefusal::Node)
            }));
        manager.adopt(100).unwrap();
        (dir, manager)
    }

    /// A revision with `acme_challenge = "dns-01"` and a zone that holds the place of its record
    /// is put in force through the preflight, a name and its wildcard alike. Each refusal of the
    /// pair of `node.toml` and the zones still holds on that path: a name outside every zone, a
    /// zone turned off, a zone that answers only some networks, and a TXT set at the owner with
    /// another lifetime than 60 seconds.
    #[test]
    fn the_preflight_takes_dns01_and_keeps_its_refusals() {
        let node = |names: &str| {
            format!(
                "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                 acme_challenge = \"dns-01\"\nacme_names = [{names}]\n"
            )
        };
        // The authority asks from the internet, so the zone answers every address.
        let plain = "name = \"example.test\"\nkind = \"primary\"\n";
        let zone = format!("{plain}query_from = [\"0.0.0.0/0\", \"::/0\"]\n");
        let zone = zone.as_str();
        let records = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                       ns IN A 192.0.2.1\n";
        let cases = [
            (
                "in-force",
                zone.to_owned(),
                records.to_owned(),
                node("\"example.test\", \"*.example.test\""),
                None,
            ),
            (
                "outside",
                zone.to_owned(),
                records.to_owned(),
                node("\"dns.example.org\""),
                Some("in no zone of this server"),
            ),
            (
                "turned-off",
                format!("{zone}enabled = false\n"),
                records.to_owned(),
                node("\"example.test\""),
                Some("turned off"),
            ),
            (
                "query-from",
                format!("{plain}query_from = [\"192.168.0.0/16\"]\n"),
                records.to_owned(),
                node("\"example.test\""),
                Some("query_from"),
            ),
            (
                "lifetime",
                zone.to_owned(),
                format!("{records}_acme-challenge 300 IN TXT \"held\"\n"),
                node("\"example.test\""),
                Some("has a lifetime of 300 seconds"),
            ),
        ];
        for (case, zone, records, node, refusal) in cases {
            let (_dir, manager) = preflighted();
            let file = |path: &str, content: String| config::Payload::CreateFile {
                path: std::path::PathBuf::from(path),
                content,
            };
            let command = config::Command {
                id: config::CommandId::new(case).unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                revision: None,
                payload: config::Payload::Batch(vec![
                    file("zones/example-test/zone.toml", zone),
                    file("zones/example-test/records.zone", records),
                    config::Payload::ReplaceFile {
                        path: std::path::PathBuf::from("node.toml"),
                        content: node,
                    },
                ]),
            };
            let outcome = manager.submit(command, 150);
            match refusal {
                None => {
                    outcome.unwrap_or_else(|error| panic!("{case}: {error}"));
                }
                Some(words) => {
                    let refused = outcome.expect_err(case).to_string();
                    assert!(refused.contains(words), "{case}: {refused}");
                }
            }
        }
    }

    /// The stop of the writers lets a change that holds the lock land, and refuses the next one.
    /// A command stops in its preflight with the lock while the stop runs, and is let go a moment
    /// later: the stop waits for it, its revision is the current one, and a submit after the stop
    /// answers `Stopping`.
    #[test]
    fn the_stop_lets_a_held_change_land_and_refuses_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| config::Decided {
            path: dir.path().join(name),
            source: config::Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        let (entered, inside) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let released = std::sync::Mutex::new(released);
        let manager = Arc::new(config::ConfigManager::open(&roots).unwrap().with_preflight(
            Box::new(move |_: &config::Snapshot| {
                let _ = entered.send(());
                let _ = released
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .recv_timeout(Duration::from_secs(10));
                Ok(())
            }),
        ));
        let command = |id: &str, text: &str| config::Command {
            id: config::CommandId::new(id).unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            revision: None,
            payload: config::Payload::ReplaceFile {
                path: PathBuf::from("server.toml"),
                content: text.into(),
            },
        };
        let writing = Arc::clone(&manager);
        let held = command("held", "# held\n");
        let writer = std::thread::spawn(move || writing.submit(held, 100));
        inside.recv_timeout(Duration::from_secs(10)).unwrap();

        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (stop, mut stopped) = tokio::sync::watch::channel(false);
        let checkpoints = runtime.spawn(async move {
            let _ = stopped.changed().await;
        });
        let watcher = config::watcher::Watcher::start(Arc::clone(&manager), || 100);
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            let _ = release.send(());
        });
        stop_writers(&runtime, &stop, Some(checkpoints), watcher, &manager);
        releaser.join().unwrap();

        let landed = writer.join().unwrap().expect("the held change landed");
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(landed.revision)
        );
        let refused = manager
            .submit(command("after", "# after\n"), 200)
            .expect_err("a change after the stop");
        assert!(
            matches!(refused, config::CommandError::Stopping),
            "{refused:?}"
        );
    }

    /// What the log said, kept for a test to read.
    #[derive(Clone, Default)]
    struct Logged(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Logged {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Logged {
        /// How many lines of the log hold `text`.
        fn lines_with(&self, text: &str) -> usize {
            let kept = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            String::from_utf8_lossy(&kept)
                .lines()
                .filter(|line| line.contains(text))
                .count()
        }
    }

    /// A wait of the stop that takes longer than its warning says so once and waits on, and the
    /// value it waited for comes back. One that ends first says nothing.
    #[tokio::test]
    async fn wait_for_warns_once_and_waits_on() {
        let logged = Logged::default();
        let writer = logged.clone();
        crate::logging::registered_beside();
        let _log = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .with_max_level(tracing::Level::WARN)
                .finish(),
        );
        let slow = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            7
        };
        assert_eq!(
            wait_for(slow, "a slow writer", Duration::from_millis(10)).await,
            (7, Waited::Long)
        );
        assert_eq!(logged.lines_with("a slow writer"), 1);
        assert_eq!(
            wait_for(async { 8 }, "a ready writer", Duration::from_secs(10)).await,
            (8, Waited::Promptly)
        );
        assert_eq!(logged.lines_with("a ready writer"), 0);
    }

    /// The forwarding of a revision, built from `forwarders` with the run values of `walking`.
    fn forwarding_of(forwarders: &str, walking: &Walking) -> Forwarding {
        let raw: config::raw::Server =
            toml::from_str(&format!("forwarders = {forwarders}\n")).unwrap();
        let server = config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        build_forwarding(&server, &config::Node::default(), walking)
    }

    /// Each encrypted entry becomes one upstream per address, of its protocol, with its name, its
    /// port and, for HTTPS on HTTP/2 or HTTP/3, its path. Eight addresses in all, the most that
    /// `forwarders` holds, make eight upstreams, so the retry floor of one attempt per upstream
    /// reaches the eighth.
    #[test]
    fn each_address_of_an_encrypted_entry_is_an_upstream() {
        let five: Vec<String> = (1..=5).map(|n| format!("192.0.2.{n}")).collect();
        let forwarding = forwarding_of(
            &format!(
                "[\"tls://dns.example.net ({})\", \"https://dns.example.net/q (198.51.100.1)\", \
                 \"quic://dns.example.net:8853 (198.51.100.2)\", \
                 \"h3://dns.example.net/h (198.51.100.3)\"]",
                five.join(", ")
            ),
            &Walking::default(),
        );
        let upstreams = &forwarding.upstreams;
        assert_eq!(upstreams.len(), 8);
        let port = |address: &resolver::UpstreamAddress| match address.peer() {
            tadoru_core::Destination::Address(socket) => socket.port(),
            tadoru_core::Destination::Name { port, .. } => *port,
        };
        for (n, upstream) in upstreams.iter().take(5).enumerate() {
            assert_eq!(upstream.protocol(), resolver::UpstreamProtocol::Tls);
            let address = &upstream.addresses()[0];
            assert_eq!(
                *address.peer(),
                tadoru_core::Destination::Address(
                    format!("192.0.2.{}:853", n + 1).parse().unwrap()
                )
            );
            assert_eq!(
                address.server_name().map(|name| name.to_str().into_owned()),
                Some(String::from("dns.example.net"))
            );
        }
        assert_eq!(upstreams[5].protocol(), resolver::UpstreamProtocol::Https);
        assert_eq!(upstreams[5].addresses()[0].path(), Some("/q"));
        assert_eq!(port(&upstreams[5].addresses()[0]), 443);
        assert_eq!(upstreams[6].protocol(), resolver::UpstreamProtocol::Quic);
        assert_eq!(port(&upstreams[6].addresses()[0]), 8853);
        assert_eq!(upstreams[7].protocol(), resolver::UpstreamProtocol::Http3);
        assert_eq!(upstreams[7].addresses()[0].path(), Some("/h"));
        assert_eq!(port(&upstreams[7].addresses()[0]), 443);
        assert_eq!(
            upstreams[7].addresses()[0]
                .server_name()
                .map(|name| name.to_str().into_owned()),
            Some(String::from("dns.example.net"))
        );
    }

    /// The forwarding and the client of the walk of a `server.toml` of `text`, with the run values
    /// of a fresh run.
    fn forwarding_and_walk(text: &str) -> (Forwarding, UpstreamClient) {
        let raw: config::raw::Server = toml::from_str(text).unwrap();
        let server = config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        let walking = Walking::default();
        let node = config::Node::default();
        let walk = outbound_client(&server, &node, &walking.sockets, &walking.case_marks);
        (build_forwarding(&server, &node, &walking), walk)
    }

    /// The forwarders take the routes of the `node.toml` of their revision: with a proxy and the
    /// kinds of the defaults they go direct, and with `forwarders` added to `outbound_proxy_for`
    /// each entry goes through the proxy, a plain one over TCP, and the routes of the pipeline are
    /// those of the node. Break: build the
    /// forwarders with `Routes::direct()`.
    #[test]
    fn the_forwarders_take_the_routes_of_the_node() {
        let server = |text: &str| {
            let raw: config::raw::Server = toml::from_str(text).unwrap();
            config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap()
        };
        let plain = server("forwarders = [\"192.0.2.53\"]\n");
        let encrypted = server("forwarders = [\"tls://dns.example (192.0.2.54)\"]\n");
        let node = |text: &str| {
            let raw: config::raw::Node = toml::from_str(text).unwrap();
            config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap()
        };
        let proxy = "outbound_proxy = \"socks5://127.0.0.1:9050\"\n";
        let walking = Walking::default();
        let defaults = node(proxy);
        let forwarders = node(&format!("{proxy}outbound_proxy_for = [\"forwarders\"]\n"));
        for server in [&plain, &encrypted] {
            let forwarding = build_forwarding(server, &defaults, &walking);
            assert_eq!(&forwarding.routes, defaults.routes());
            let shown = format!("{:?}", forwarding.upstreams);
            assert!(
                shown.contains("route: Direct") && !shown.contains("Proxy {"),
                "{shown}"
            );

            let forwarding = build_forwarding(server, &forwarders, &walking);
            assert_eq!(&forwarding.routes, forwarders.routes());
            let shown = format!("{:?}", forwarding.upstreams);
            assert!(
                shown.contains("route: Proxy {") && !shown.contains("Direct"),
                "{shown}"
            );
            assert!(!shown.contains("protocol: Udp"), "{shown}");
        }
        let direct = format!(
            "{:?}",
            build_forwarding(&plain, &defaults, &walking).upstreams
        );
        assert!(direct.contains("protocol: Udp"), "{direct}");
    }

    /// A forwarder on loopback that answers each query with SERVFAIL and counts them. A failure
    /// code is no answer, so the resolution goes on to its next attempt at once.
    struct Failing {
        socket: SocketAddr,
        asked: Arc<std::sync::atomic::AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Failing {
        async fn bind() -> Self {
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = udp.local_addr().unwrap();
            let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counted = Arc::clone(&asked);
            let task = tokio::spawn(async move {
                let mut buffer = [0u8; 1500];
                while let Ok((len, from)) = udp.recv_from(&mut buffer).await {
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    // The query back, with QR set and the code SERVFAIL (2): its ID, its question
                    // and the case of its name stay, so the client takes it as the reply.
                    let mut reply = buffer[..len].to_vec();
                    if reply.len() >= 4 {
                        reply[2] |= 0x80;
                        reply[3] = (reply[3] & 0xf0) | 2;
                    }
                    let _ = udp.send_to(&reply, from).await;
                }
            });
            Self {
                socket,
                asked,
                task,
            }
        }

        fn asked(&self) -> usize {
            self.asked.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl Drop for Failing {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// Ask one question of `count` forwarders that all fail, with the settings of `text`, and give
    /// the count of queries that each one got, from the fewest up. The order of the attempts is the
    /// choice of the health of the upstreams, so the counts are sorted.
    async fn asked_of(text: &str, count: usize) -> Vec<usize> {
        let mut failing = Vec::with_capacity(count);
        for _ in 0..count {
            failing.push(Failing::bind().await);
        }
        let list: Vec<String> = failing
            .iter()
            .map(|one| format!("\"{}\"", one.socket))
            .collect();
        let (forwarding, _) =
            forwarding_and_walk(&format!("forwarders = [{}]\n{text}", list.join(", ")));
        let request = resolver::Request::new(dns_proto::Question {
            name: dns_proto::Name::from_text("www.example.net").unwrap(),
            qtype: dns_proto::RecordType::A,
            qclass: dns_proto::Class::IN,
        });
        let health = resolver::UpstreamHealth::new(&forwarding.upstreams);
        let failed = forwarding
            .resolution
            .resolve(&request, &forwarding.upstreams, &health)
            .await;
        // Every forwarder failed, so the resolution gives the code of the last of them.
        assert_eq!(
            failed.map(|reply| reply.rcode()).ok(),
            Some(dns_proto::Rcode::SERVFAIL)
        );
        let mut asked: Vec<usize> = failing.iter().map(Failing::asked).collect();
        asked.sort_unstable();
        asked
    }

    /// A server on loopback that keeps the payload size of the OPT record of each query, or
    /// `None` for a query with no OPT record. Where `rejects_edns` holds, it answers a query with
    /// an OPT record FORMERR with none, as a server that predates EDNS does, and a query without
    /// one NOERROR. Else it answers each NOERROR. The question and its case stay.
    struct Offered {
        socket: SocketAddr,
        seen: Arc<std::sync::Mutex<Vec<Option<u16>>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Offered {
        async fn bind(rejects_edns: bool) -> Self {
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = udp.local_addr().unwrap();
            let seen: Arc<std::sync::Mutex<Vec<Option<u16>>>> = Arc::default();
            let recorder = Arc::clone(&seen);
            let task = tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                while let Ok((len, from)) = udp.recv_from(&mut buffer).await {
                    let Ok(query) = dns_proto::Message::parse(&buffer[..len]) else {
                        continue;
                    };
                    let offered = query.edns.as_ref().map(|edns| edns.payload_size);
                    recorder.lock().unwrap().push(offered);
                    let mut reply = dns_proto::Message::response_to(&query, 512);
                    if rejects_edns && offered.is_some() {
                        reply.edns = None;
                        reply.set_rcode(dns_proto::Rcode::FORMERR);
                    }
                    let mut out = Vec::new();
                    reply.write(&mut out).unwrap();
                    let _ = udp.send_to(&out, from).await;
                }
            });
            Self { socket, seen, task }
        }

        fn seen(&self) -> Vec<Option<u16>> {
            self.seen.lock().unwrap().clone()
        }
    }

    impl Drop for Offered {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn question_of(name: &str) -> resolver::Request<'static> {
        resolver::Request::new(dns_proto::Question {
            name: dns_proto::Name::from_text(name).unwrap(),
            qtype: dns_proto::RecordType::A,
            qclass: dns_proto::Class::IN,
        })
    }

    /// The OPT record of a forwarded query and of a query of the walk offers
    /// `edns_upstream_payload`, 1232 where the file names none.
    #[tokio::test]
    async fn each_upstream_query_offers_the_setting() {
        for (text, size) in [
            ("", 1232),
            ("edns_upstream_payload = 1400\n", 1400),
            ("edns_upstream_payload = 512\n", 512),
            ("edns_upstream_payload = 4096\n", 4096),
        ] {
            let forwarder = Offered::bind(false).await;
            let (forwarding, walk) =
                forwarding_and_walk(&format!("forwarders = [\"{}\"]\n{text}", forwarder.socket));
            let health = resolver::UpstreamHealth::new(&forwarding.upstreams);
            forwarding
                .resolution
                .resolve(
                    &question_of("www.example.net"),
                    &forwarding.upstreams,
                    &health,
                )
                .await
                .unwrap();
            assert_eq!(forwarder.seen(), [Some(size)], "forwarded, {text:?}");

            let server = Offered::bind(false).await;
            walk.resolve(
                &question_of("www.example.org"),
                &resolver::Upstream::udp([server.socket]),
            )
            .await
            .unwrap();
            assert_eq!(server.seen(), [Some(size)], "the walk, {text:?}");
        }
    }

    /// A server that answers FORMERR with no OPT record to a query that offered the setting is
    /// asked once more with no OPT record, as before the setting, on the forwarding and on the
    /// walk.
    #[tokio::test]
    async fn the_fallback_without_opt_keeps_its_rule() {
        let text = "edns_upstream_payload = 1400\n";
        let forwarder = Offered::bind(true).await;
        let (forwarding, walk) =
            forwarding_and_walk(&format!("forwarders = [\"{}\"]\n{text}", forwarder.socket));
        let health = resolver::UpstreamHealth::new(&forwarding.upstreams);
        let reply = forwarding
            .resolution
            .resolve(
                &question_of("www.example.net"),
                &forwarding.upstreams,
                &health,
            )
            .await
            .unwrap();
        assert_eq!(reply.rcode(), dns_proto::Rcode::NOERROR);
        assert_eq!(forwarder.seen(), [Some(1400), None], "forwarded");

        let server = Offered::bind(true).await;
        let reply = walk
            .resolve(
                &question_of("www.example.org"),
                &resolver::Upstream::udp([server.socket]),
            )
            .await
            .unwrap();
        assert_eq!(reply.rcode(), dns_proto::Rcode::NOERROR);
        assert_eq!(server.seen(), [Some(1400), None], "the walk");
    }

    /// Where the client validates, as the pipeline makes it with the default `dnssec_validation`,
    /// every query keeps its OPT record: at 1400, an upstream that answers FORMERR with no OPT
    /// record is asked once, with 1400, and never again without the record (RFC 6891 section
    /// 6.2.2). One attempt, so a retry of the policy does not ask again.
    #[tokio::test]
    async fn a_validating_client_never_falls_back_without_opt() {
        let forwarder = Offered::bind(true).await;
        let (forwarding, walk) = forwarding_and_walk(&format!(
            "forwarders = [\"{}\"]\nforwarder_retries = 0\nedns_upstream_payload = 1400\n",
            forwarder.socket
        ));
        let resolution = forwarding.resolution.clone().with_dnssec(true);
        let health = resolver::UpstreamHealth::new(&forwarding.upstreams);
        let _ = resolution
            .resolve(
                &question_of("www.example.net"),
                &forwarding.upstreams,
                &health,
            )
            .await;
        assert_eq!(forwarder.seen(), [Some(1400)], "forwarded");

        let server = Offered::bind(true).await;
        // The refusal fails the attempt, as `manual/server/troubleshooting.md` says.
        let refused = walk
            .with_dnssec(true)
            .resolve(
                &question_of("www.example.org"),
                &resolver::Upstream::udp([server.socket]),
            )
            .await;
        assert!(
            format!("{refused:?}").contains("EdnsRefused"),
            "{refused:?}"
        );
        assert_eq!(server.seen(), [Some(1400)], "the walk");
    }

    /// A real walk of the recursive mode, from a root hint that a route sends to a server on
    /// loopback, offers the setting in each query that it sends, its priming first. The server
    /// answers nothing useful, so the walk fails, after it asked. The route of a walk needs debug
    /// assertions.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_walk_from_the_root_offers_the_setting() {
        let root = Offered::bind(false).await;
        let raw: config::raw::Server =
            toml::from_str("resolution = \"recurse\"\nedns_upstream_payload = 1400\n").unwrap();
        let server = config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        let hint = std::net::IpAddr::from([192, 0, 2, 1]);
        let walk = walk_of(&server, &config::Node::default(), &Walking::default())
            .with_hints(vec![hint])
            .with_route(hint, root.socket);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let _ = walk
            .resolve(&question_of("www.example.org"), deadline)
            .await;
        let seen = root.seen();
        assert!(!seen.is_empty(), "the walk asked nothing");
        assert!(
            seen.iter().all(|offered| *offered == Some(1400)),
            "{seen:?}"
        );
    }

    /// A server on loopback, over UDP and TCP on one port, that answers each query with
    /// `count` addresses of the name asked. Over UDP it cuts the answer with TC where it is
    /// longer than the size that the query offered, and over TCP it sends it whole. It counts the
    /// queries over TCP.
    struct Large {
        socket: SocketAddr,
        over_tcp: Arc<std::sync::atomic::AtomicUsize>,
        tasks: [tokio::task::JoinHandle<()>; 2],
    }

    impl Large {
        async fn bind(count: u8) -> Self {
            let (udp, tcp) = loop {
                let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let port = udp.local_addr().unwrap().port();
                if let Ok(tcp) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
                    break (udp, tcp);
                }
            };
            let socket = udp.local_addr().unwrap();
            let reply_to = move |bytes: &[u8], room: Option<usize>| -> Vec<u8> {
                let query = dns_proto::Message::parse(bytes).unwrap();
                let mut reply = dns_proto::Message::response_to(&query, 4096);
                let name = query.questions[0].name.clone();
                reply.answers = (1..=count)
                    .map(|n| {
                        dns_proto::Record::new(
                            name.clone(),
                            dns_proto::Class::IN,
                            dns_proto::Ttl::new(60).unwrap(),
                            dns_proto::RData::A(std::net::Ipv4Addr::new(10, 0, 1, n)),
                        )
                    })
                    .collect();
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                if room.is_some_and(|room| out.len() > room) {
                    reply.answers.clear();
                    reply.flags = reply.flags.with_truncated(true);
                    out.clear();
                    reply.write(&mut out).unwrap();
                }
                out
            };
            let by_udp = tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                while let Ok((len, from)) = udp.recv_from(&mut buffer).await {
                    let Ok(query) = dns_proto::Message::parse(&buffer[..len]) else {
                        continue;
                    };
                    let room = usize::from(query.effective_payload_size(u16::MAX));
                    let _ = udp
                        .send_to(&reply_to(&buffer[..len], Some(room)), from)
                        .await;
                }
            });
            let over_tcp: Arc<std::sync::atomic::AtomicUsize> = Arc::default();
            let counted = Arc::clone(&over_tcp);
            let by_tcp = tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                while let Ok((mut stream, _)) = tcp.accept().await {
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let mut length = [0u8; 2];
                    if stream.read_exact(&mut length).await.is_err() {
                        continue;
                    }
                    let mut bytes = vec![0u8; usize::from(u16::from_be_bytes(length))];
                    if stream.read_exact(&mut bytes).await.is_err() {
                        continue;
                    }
                    let reply = reply_to(&bytes, None);
                    let mut framed = u16::try_from(reply.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend_from_slice(&reply);
                    let _ = stream.write_all(&framed).await;
                }
            });
            Self {
                socket,
                over_tcp,
                tasks: [by_udp, by_tcp],
            }
        }
    }

    impl Drop for Large {
        fn drop(&mut self) {
            for task in &self.tasks {
                task.abort();
            }
        }
    }

    /// A large answer arrives whole. At 4096, an answer of 240 addresses, near
    /// 4 KB, comes over UDP and is read whole, with no query over TCP. At 1232 the server cuts the
    /// same answer with TC, and the client reads it whole over TCP.
    #[tokio::test]
    async fn a_large_answer_is_read_whole_over_udp_or_after_tc_over_tcp() {
        for (size, over_tcp) in [(4096, 0), (1232, 1)] {
            let server = Large::bind(240).await;
            let (_, walk) = forwarding_and_walk(&format!("edns_upstream_payload = {size}\n"));
            let reply = walk
                .resolve(
                    &question_of("big.example.org"),
                    &resolver::Upstream::udp([server.socket]),
                )
                .await
                .unwrap();
            assert_eq!(reply.answers.len(), 240, "{size}");
            assert!(!reply.flags.truncated(), "{size}");
            assert_eq!(
                server.over_tcp.load(std::sync::atomic::Ordering::SeqCst),
                over_tcp,
                "{size}"
            );
        }
    }

    /// Where the file names neither key, a forwarder waits `upstream_timeout_ms` and takes
    /// `max_retries`, as before the keys existed: two forwarders and three retries make four
    /// queries, two to each.
    #[tokio::test]
    async fn without_its_keys_a_forwarder_keeps_the_timeout_and_the_retries_of_today() {
        let (forwarding, walk) =
            forwarding_and_walk("upstream_timeout_ms = 1500\nmax_retries = 3\n");
        assert_eq!(
            forwarding.resolution.upstream_timeout(),
            Duration::from_millis(1500)
        );
        assert_eq!(walk.timeout(), Duration::from_millis(1500));
        assert_eq!(
            asked_of("upstream_timeout_ms = 1500\nmax_retries = 3\n", 2).await,
            [2, 2]
        );
    }

    /// Where the file names both keys, a forwarder takes them, and the walk keeps
    /// `upstream_timeout_ms`. Two retries make three queries over two forwarders, where
    /// `max_retries = 5` would make six.
    #[tokio::test]
    async fn a_forwarder_takes_its_own_keys_and_the_walk_keeps_the_old_ones() {
        let text = "upstream_timeout_ms = 1500\nmax_retries = 5\n\
                    forwarder_timeout_ms = 700\nforwarder_retries = 2\n";
        let (forwarding, walk) = forwarding_and_walk(text);
        assert_eq!(
            forwarding.resolution.upstream_timeout(),
            Duration::from_millis(700)
        );
        assert_eq!(walk.timeout(), Duration::from_millis(1500));
        assert_eq!(asked_of(text, 2).await, [1, 2]);
    }

    /// `forwarder_retries = 0` still asks each forwarder of the list once, and no more, whatever
    /// `max_retries` says.
    #[tokio::test]
    async fn no_forwarder_retries_asks_each_upstream_once() {
        assert_eq!(
            asked_of("max_retries = 10\nforwarder_retries = 0\n", 3).await,
            [1, 1, 1]
        );
    }

    /// `forwarder_concurrency` reaches the forwarding: one at a time where the file names none or
    /// says 1, and two where it says 2. Break: build every forwarding with `Concurrency::One`.
    #[test]
    fn the_forwarding_takes_its_concurrency_from_the_file() {
        for (text, concurrency) in [
            ("", pipeline::Concurrency::One),
            ("forwarder_concurrency = 1\n", pipeline::Concurrency::One),
            ("forwarder_concurrency = 2\n", pipeline::Concurrency::Two),
        ] {
            let (forwarding, _) = forwarding_and_walk(text);
            assert_eq!(forwarding.concurrency, concurrency, "{text:?}");
        }
    }

    /// Revision `revision` of the file `text` of `server.toml`, with a `node.toml` that lets the
    /// loopback ask for recursion and an empty `blocking.toml`.
    fn snapshot_of(text: &str, revision: u64) -> config::Snapshot {
        let raw: config::raw::Server = toml::from_str(text).unwrap();
        let server = config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        let blocking = config::Blocking::from_text("", std::path::Path::new("blocking.toml"))
            .expect("a checked file");
        let node: config::raw::Node =
            toml::from_str("allow_recursion = [\"127.0.0.0/8\"]").unwrap();
        let node = config::Node::validate(node, std::path::Path::new("node.toml")).unwrap();
        config::Snapshot::new(
            revision,
            node,
            server,
            blocking,
            Default::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        )
    }

    /// Ask `service` for the address of `name`, with recursion desired, from the loopback, and
    /// check that it answers NOERROR.
    async fn ask_recursively(service: &DnsService, name: &str) {
        let question = dns_proto::Question {
            name: dns_proto::Name::from_text(name).unwrap(),
            qtype: dns_proto::RecordType::A,
            qclass: dns_proto::Class::IN,
        };
        let mut query = dns_proto::Message::query(0x1234, dns_proto::Opcode::QUERY, question);
        query.flags = query.flags.with_recursion_desired(true);
        let mut bytes = Vec::new();
        query.write(&mut bytes).unwrap();
        let context = pipeline::QueryContext {
            client: pipeline::PeerAddress::new(SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                5353,
            )))
            .expect("not mapped"),
            arrived_on: SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 53)),
            transport: pipeline::Transport::Udp,
            max_udp_payload: 1232,
            received_at: std::time::Instant::now(),
            client_address: None,
            relays: pipeline::Relays::Ip {
                proxy_header: false,
                http: None,
            },
            gate: None,
        };
        let mut out = Vec::new();
        service.handle(&bytes, context, &mut out).await;
        let answer = dns_proto::Message::parse(&out).unwrap();
        assert_eq!(answer.rcode(), dns_proto::Rcode::NOERROR, "{name}");
    }

    /// The questions that a service gets for `names` of the file `text`, where `{a}` and `{b}` are
    /// two forwarders on loopback that answer every question with no data. Answers how many
    /// queries each forwarder heard, from the fewest up.
    async fn heard_by_two(text: &str, names: &[&str]) -> Vec<usize> {
        let (one, two) = (Offered::bind(false).await, Offered::bind(false).await);
        let text = text
            .replace("{a}", &one.socket.to_string())
            .replace("{b}", &two.socket.to_string());
        let service = DnsService::new();
        service.reload(
            1,
            build_settings(&snapshot_of(&text, 1), &Walking::default()),
        );
        for name in names {
            ask_recursively(&service, name).await;
        }
        // A loser of a race is dropped once the winner is in, and its datagram is out by then.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut heard = vec![one.seen().len(), two.seen().len()];
        heard.sort_unstable();
        heard
    }

    /// A reload that turns `forwarder_concurrency` from 1 to 2 over the same list reaches the
    /// forwarder in force. The list, the alpha, the timeout and the deadline stay, so the reload
    /// keeps the samples that revision 1 measured one at a time, and the forwarder of revision 2
    /// races: the next question asks both forwarders. Break: keep the concurrency of the old
    /// forwarder where the reload keeps its health.
    #[tokio::test]
    async fn a_reload_to_two_at_once_reaches_the_forwarder_in_force() {
        let (one, two) = (Offered::bind(false).await, Offered::bind(false).await);
        let text = |concurrency: u8| {
            format!(
                "forwarders = [\"{}\", \"{}\"]\nforwarder_concurrency = {concurrency}\n\
                 dnssec_validation = false\n",
                one.socket, two.socket
            )
        };
        let service = DnsService::new();
        service.reload(
            1,
            build_settings(&snapshot_of(&text(1), 1), &Walking::default()),
        );
        for name in ["a.forwarded.net", "b.forwarded.net", "c.forwarded.net"] {
            ask_recursively(&service, name).await;
        }
        let before = (one.seen().len(), two.seen().len());
        assert_eq!(before.0 + before.1, 3, "one at a time: {before:?}");
        assert!(
            before.0 > 0 && before.1 > 0,
            "each has a sample: {before:?}"
        );
        service.reload(
            2,
            build_settings(&snapshot_of(&text(2), 2), &Walking::default()),
        );
        ask_recursively(&service, "d.forwarded.net").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            (one.seen().len(), two.seen().len()),
            (before.0 + 1, before.1 + 1),
            "both heard the question after the reload"
        );
    }

    /// With `forwarder_concurrency = 2`, a question that a client waits for asks two forwarders
    /// of the list at once, once each has a sample: three names make four queries, two to each,
    /// because the first two turns go alone, to sample each forwarder. A `[[forward]]` races
    /// inside its `to` the same way. Control: with 1, three names make three queries. Break:
    /// build every forwarding with `Concurrency::One` (three queries).
    #[tokio::test]
    async fn two_at_once_asks_two_forwarders_of_a_list() {
        let off = "dnssec_validation = false\n";
        let names = ["a.forwarded.net", "b.forwarded.net", "c.forwarded.net"];
        assert_eq!(
            heard_by_two(
                &format!("forwarders = [\"{{a}}\", \"{{b}}\"]\nforwarder_concurrency = 2\n{off}"),
                &names
            )
            .await,
            [2, 2]
        );
        let one = heard_by_two(
            &format!("forwarders = [\"{{a}}\", \"{{b}}\"]\nforwarder_concurrency = 1\n{off}"),
            &names,
        )
        .await;
        assert_eq!(one.iter().sum::<usize>(), 3, "{one:?}");
        let corp = [
            "a.corp.forwarded.net",
            "b.corp.forwarded.net",
            "c.corp.forwarded.net",
        ];
        assert_eq!(
            heard_by_two(
                &format!(
                    "forwarder_concurrency = 2\n{off}\n[[forward]]\nsuffix = \"corp.forwarded.net\"\n\
                     to = [\"{{a}}\", \"{{b}}\"]\ndnssec = \"insecure\"\n"
                ),
                &corp
            )
            .await,
            [2, 2]
        );
    }

    /// The forwarding of each revision sends on the connections of the run, so a revision that
    /// keeps an entry keeps its open connection.
    #[tokio::test]
    async fn every_revision_shares_the_connections_of_the_run() {
        let walking = Walking {
            encrypted: Some(resolver::Encrypted::new(
                &resolver::TlsClients::new(rustls::RootCertStore::empty()).unwrap(),
            )),
            ..Walking::default()
        };
        let entry = "[\"tls://dns.example.net (192.0.2.1)\"]";
        let before = forwarding_of(entry, &walking);
        let after = forwarding_of(entry, &walking);
        let shared = |forwarding: &Forwarding| forwarding.resolution.client().encrypted().cloned();
        let (before, after) = (shared(&before).unwrap(), shared(&after).unwrap());
        assert!(before.shares_connections_with(&after));
    }

    /// A source address this machine does not hold is refused where the generation activates, and
    /// the message names it. 192.0.2.1 is a documentation address, which no machine holds.
    #[test]
    fn the_preflight_refuses_a_source_address_this_machine_does_not_hold() {
        let root = std::path::Path::new("/etc/tadoru");
        let server = config::Server::validate(
            toml::from_str("# nothing\n").expect("valid TOML"),
            std::path::Path::new("server.toml"),
        )
        .expect("valid server.toml");
        let none = zone::Zones::new(Vec::new(), zone::Served::Locally).expect("no zone");
        let node = |text: &str| {
            config::Node::validate(
                toml::from_str(text).expect("valid TOML"),
                std::path::Path::new("node.toml"),
            )
            .expect("valid node.toml")
        };
        let refused = node_refusals(
            root,
            &server,
            &node("outbound_addresses = [\"127.0.0.1\", \"192.0.2.1\"]\n"),
            &none,
        )
        .expect_err("no machine holds 192.0.2.1");
        assert!(refused.contains("192.0.2.1"), "{refused}");
        assert!(refused.contains("outbound_addresses"), "{refused}");
        assert!(
            node_refusals(
                root,
                &server,
                &node("outbound_addresses = [\"127.0.0.1\"]\n"),
                &none,
            )
            .is_ok()
        );
    }

    /// Every `tadoru zone` command that `manual/server/zones.md` names is a command of this binary. The
    /// page of zones is not the page of commands, so a renamed command left it behind before this.
    #[test]
    fn the_zones_page_names_commands_that_exist() {
        use clap::CommandFactory as _;

        let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("the workspace root is one directory up")
            .join("manual/server/zones.md");
        let text = std::fs::read_to_string(&page).expect("the manual page is there");
        let command = Args::command();
        let zone = command
            .find_subcommand("zone")
            .expect("tadoru has a zone command");
        let named: Vec<&str> = text
            .split("tadoru zone ")
            .skip(1)
            .filter_map(|rest| {
                rest.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                    .next()
            })
            .collect();
        assert!(
            !named.is_empty(),
            "manual/server/zones.md names no zone command"
        );
        for name in named {
            assert!(
                zone.find_subcommand(name).is_some(),
                "manual/server/zones.md names `tadoru zone {name}`, which this binary does not have"
            );
        }

        // And each example line parses, its flags and its arguments, up to a redirection of the
        // shell. A flag renamed in the code left the example behind before this. Review found it.
        let mut fenced = false;
        let mut parsed = 0;
        for line in text.lines() {
            if line.starts_with("```") {
                fenced = !fenced;
                continue;
            }
            if !fenced || !line.starts_with("tadoru zone ") {
                continue;
            }
            let words: Vec<&str> = line
                .split_whitespace()
                .take_while(|word| !word.starts_with('>') && !word.starts_with('#'))
                .collect();
            if let Err(error) = <Args as clap::Parser>::try_parse_from(&words) {
                panic!("manual/server/zones.md has `{line}`, which does not parse: {error}");
            }
            parsed += 1;
        }
        assert!(
            parsed > 0,
            "manual/server/zones.md has no example of a zone command"
        );
    }

    /// The manual names every command and every flag.
    ///
    /// `manual/server/cli.md` is written rather than generated, because a page of `--help`
    /// output is not a page anybody reads. The list of commands and flags is still the
    /// code's, so this test owns it: a subcommand or a flag added without its mention in
    /// the manual fails the build.
    #[test]
    fn the_manual_names_every_command_and_flag() {
        use clap::CommandFactory as _;

        let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("the workspace root is one directory up")
            .join("manual/server/cli.md");
        let text = std::fs::read_to_string(&page).expect("the manual page is there");

        let command = Args::command();
        let mut missing = Vec::new();

        // A global flag is on every subcommand, and the page lists those once in a
        // table of its own, so the whole page is where to look for one.
        let global: Vec<String> = command
            .get_arguments()
            .filter_map(clap::Arg::get_long)
            .map(|flag| format!("--{flag}"))
            .collect();
        for flag in &global {
            if !names_flag(&text, flag) {
                missing.push(flag.clone());
            }
        }

        for group in command.get_subcommands() {
            let name = group.get_name();
            // The section for this group of commands, and not the whole page. A flag
            // documented under the wrong command passed before this. Found by review.
            let section = section(&text, name);
            if section.is_empty() {
                missing.push(format!("a section for {name}"));
                continue;
            }
            // A command with no subcommand has a row of its own where its heading is shared with
            // another command, and its flags are in that row, not anywhere in the section.
            let shared = section
                .lines()
                .next()
                .is_some_and(|heading| heading.split('`').skip(1).step_by(2).count() > 1);
            let rows = rows_of(section, &[name]);
            if shared && group.get_subcommands().next().is_none() && rows.is_empty() {
                missing.push(format!("a row for {name}"));
            }
            for flag in group.get_arguments().filter_map(clap::Arg::get_long) {
                let flag = format!("--{flag}");
                let named = if rows.is_empty() {
                    names_flag(section, &flag)
                } else {
                    rows.iter().any(|row| names_flag(row, &flag))
                };
                if !named && !global.contains(&flag) {
                    missing.push(format!("{name} {flag}"));
                }
            }
            walk(group, &mut vec![name], section, &global, &mut missing);
        }
        assert!(
            missing.is_empty(),
            "manual/server/cli.md does not name {missing:?}"
        );
    }

    /// The matchers of the cli.md test refuse what their comments say they refuse.
    #[test]
    fn the_matchers_of_the_cli_page_test_refuse_what_they_should() {
        let table = "| `zone journal remake` | A zone | none |\n\
                     | `zone journal cut` | A zone | `--at` |\n\
                     Run `tadoru zone journal remake` now.\n\
                     | `cache flush NAME` | A name | `--all` |\n\
                     | `cache flush-all` | none | none |\n";
        assert!(rows_of(table, &["zone", "journal"]).is_empty());
        assert_eq!(rows_of(table, &["zone", "journal", "remake"]).len(), 1);
        assert_eq!(rows_of(table, &["cache", "flush"]).len(), 1);
        assert!(
            rows_of(
                "Run `tadoru zone journal cut` now.\n",
                &["zone", "journal", "cut"]
            )
            .is_empty()
        );
        assert!(!has_word("--address", "--add"));
        assert!(has_word("`--add`, `--ttl`", "--add"));
        let page =
            "\n## `tadoru zone journal`\nrows\n\n## `tadoru backup` and `tadoru restore`\nboth\n";
        assert_eq!(section(page, "zone"), "");
        assert!(section(page, "backup").starts_with("## `tadoru backup` and"));
        assert!(section(page, "restore").contains("both"));
    }

    /// Every command under `parent`, at every level, has a row in the table of its group, and the
    /// row names each flag of the command. `path` is the words from the group down to `parent`.
    fn walk<'a>(
        parent: &'a clap::Command,
        path: &mut Vec<&'a str>,
        section: &str,
        global: &[String],
        missing: &mut Vec<String>,
    ) {
        for one in parent.get_subcommands() {
            path.push(one.get_name());
            // A command that only holds other commands has no row: each of those has one.
            let rows = rows_of(section, path);
            if rows.is_empty() && one.get_subcommands().next().is_none() {
                missing.push(format!("a row for {}", path.join(" ")));
            }
            for flag in one.get_arguments().filter_map(clap::Arg::get_long) {
                let flag = format!("--{flag}");
                if !rows.iter().any(|row| names_flag(row, &flag)) && !global.contains(&flag) {
                    missing.push(format!("{} {flag}", path.join(" ")));
                }
            }
            walk(one, path, section, global, missing);
            path.pop();
        }
    }

    /// A character that can be part of the name of a command or a flag.
    fn is_name_char(c: char) -> bool {
        c.is_ascii_alphanumeric() || c == '-' || c == '_'
    }

    /// The text holds `needle` as a whole word: no name character beside it.
    fn has_word(text: &str, needle: &str) -> bool {
        text.match_indices(needle).any(|(at, _)| {
            let before = text[..at].chars().next_back();
            let after = text[at + needle.len()..].chars().next();
            !before.is_some_and(is_name_char) && !after.is_some_and(is_name_char)
        })
    }

    /// The section names this flag as a whole word, so `--add` is not found in `--address`.
    fn names_flag(section: &str, flag: &str) -> bool {
        has_word(section, flag)
    }

    /// The rows of the tables of the section whose first cell is this command: the path from the
    /// group, or the path without the group word, and then the end of the cell or an argument. A
    /// sentence that holds the name of the command is not a row, and neither is a row of a longer
    /// command.
    fn rows_of<'a>(section: &'a str, path: &[&str]) -> Vec<&'a str> {
        let full = path.join(" ");
        let relative = path[1..].join(" ");
        let forms: Vec<&str> = [full.as_str(), relative.as_str()]
            .into_iter()
            .filter(|form| !form.is_empty())
            .collect();
        section
            .lines()
            .filter(|line| {
                let Some(row) = line.trim_start().strip_prefix('|') else {
                    return false;
                };
                let cell = row.split('|').next().unwrap_or_default().replace('`', "");
                let cell = cell.trim();
                forms.iter().any(|form| {
                    cell.strip_prefix(form).is_some_and(|rest| {
                        rest.is_empty()
                            || rest.starts_with(' ')
                                && !rest
                                    .trim_start()
                                    .starts_with(|c: char| c.is_ascii_lowercase())
                    })
                })
            })
            .collect()
    }

    /// The part of the page under a heading that is the command of this group.
    ///
    /// The headings are ``## `tadoru config` `` and the like. One heading can cover two groups
    /// whose commands belong together, as ``## `tadoru backup` and `tadoru restore` `` does, so
    /// the heading is read as code spans, and one of them must be the command itself. A heading
    /// that only mentions the command in a longer span does not match.
    fn section<'a>(text: &'a str, group: &str) -> &'a str {
        for (index, _) in text.match_indices("\n## ") {
            let rest = &text[index + 1..];
            let heading = rest.lines().next().unwrap_or_default();
            let wanted = format!("tadoru {group}");
            if !heading
                .split('`')
                .skip(1)
                .step_by(2)
                .any(|span| span == wanted)
            {
                continue;
            }
            let end = rest[1..].find("\n## ").map_or(rest.len(), |at| at + 1);
            return &rest[..end];
        }
        ""
    }

    /// The bridge from two files to what a request reads: each group gets the keys of the
    /// sources it named, in that order, and the answer it did not write.
    ///
    /// `config` checks one file at a time, so this function is the only place where a group
    /// of `clients.toml` meets the sources of `blocking.toml`.
    /// Found by review: nothing
    /// tested it, and a group resolving to the wrong list blocks the wrong machines.
    #[test]
    fn each_group_gets_the_keys_of_the_sources_it_named() {
        let blocking = {
            let raw: config::raw::Blocking = toml::from_str(
                "mode = \"nxdomain\"\n\
                 [[source]]\nid = \"ads\"\nurl = \"https://example.test/ads.txt\"\n\
                 [[source]]\nid = \"malware\"\nurl = \"https://example.test/bad.txt\"\n\
                 [[regex]]\npattern = \"tracker\"\ngroups = [\"kids\"]\n",
            )
            .unwrap();
            config::Blocking::validate(raw, std::path::Path::new("blocking.toml")).unwrap()
        };
        let clients = {
            let raw: config::raw::Clients = toml::from_str(
                "[[group]]\nname = \"default\"\nsources = \"all\"\n\
                 [[group]]\nname = \"kids\"\nsources = [\"malware\", \"ads\"]\n\
                 mode = \"zero\"\nblock = [\"games.example\"]\ncname_blocking = false\n\
                 [[group]]\nname = \"guest\"\nsources = []\nblocking = false\n",
            )
            .unwrap();
            config::clients::validate(raw, std::path::Path::new("clients.toml")).unwrap()
        };

        let patterns =
            config::patterns::compile(std::path::Path::new("."), &blocking, &clients).unwrap();

        let snapshot = config::Snapshot::new(
            7,
            config::Node::default(),
            config::Server::default(),
            blocking.clone(),
            clients.clone(),
            patterns,
            std::sync::Arc::default(),
        );
        // Through `build_settings` rather than `build_groups`, because that is the seam the
        // server runs and it is where a caller could pair two revisions. Review asked for it.
        let settings = build_settings(&snapshot, &Walking::default());
        let groups = &settings.groups;
        assert_eq!(groups.len(), 3, "one group of the file went missing");

        let ids = |group: &pipeline::Group| -> Vec<String> {
            group
                .sources
                .iter()
                .map(|key| key.id.as_str().to_owned())
                .collect()
        };

        // `all` is every source of the revision, in the order `blocking.toml` named them.
        let default = groups.at(tadoru_core::GroupId::DEFAULT);
        assert_eq!(default.name.as_str(), "default");
        assert_eq!(ids(default), ["ads", "malware"]);
        assert!(default.blocking);
        // The group wrote no mode, so the answer is the one `blocking.toml` gives.
        assert_eq!(default.blocked, blocking.blocked());
        // And the same for the names inside an answer, which this group left to the baseline.
        assert_eq!(default.cname_blocking, blocking.cname_blocking());

        // A named list resolves in the group's own order, and the group's mode wins.
        let kids = groups.at(tadoru_core::GroupId::at(1).unwrap());
        assert_eq!(kids.name.as_str(), "kids");
        assert_eq!(ids(kids), ["malware", "ads"]);
        assert_ne!(
            kids.blocked,
            blocking.blocked(),
            "the group's mode was lost"
        );
        // The group turned the second test off, and the baseline leaves it on. So this asserts
        // the override rather than the value the baseline happens to hold. Found by review, which
        // found nothing here reading `cname_blocking` at all.
        assert!(blocking.cname_blocking(), "the baseline leaves it on");
        assert!(!kids.cname_blocking, "the group's answer was lost");

        // An empty list is no source at all, and the switch travels.
        let guest = groups.at(tadoru_core::GroupId::at(2).unwrap());
        assert_eq!(guest.name.as_str(), "guest");
        assert!(ids(guest).is_empty());
        assert!(!guest.blocking);

        // Every key carries the fingerprint of the settings its source was named under, so
        // two groups naming one list ask for the same compiled set.
        let named = blocking
            .sources()
            .iter()
            .find(|source| source.id().as_str() == "malware")
            .expect("the source is in the file");
        assert_eq!(kids.sources[0].inputs, named.inputs());

        // The pattern rule named one group, so that group carries it and no other does. The
        // lookup is by name, which is what stops a rule landing on the wrong group.
        assert!(!kids.patterns.is_empty(), "the group's rule went missing");
        assert!(default.patterns.is_empty(), "a rule reached another group");
        assert!(guest.patterns.is_empty(), "a rule reached another group");
    }

    /// The query path learns whether a listener of `node.toml` reads `encrypted_allow_recursion`,
    /// which the lookup of an ANAME behind a forward checks.
    #[test]
    fn the_query_path_learns_whether_an_encrypted_listener_answers() {
        let settings = |text: &str| {
            let raw: config::raw::Node = toml::from_str(text).unwrap();
            let node = config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
            let snapshot = config::Snapshot::new(
                1,
                node,
                config::Server::default(),
                config::Blocking::default(),
                Default::default(),
                std::collections::BTreeMap::new(),
                std::sync::Arc::default(),
            );
            build_settings(&snapshot, &Walking::default())
        };
        assert!(!settings("").encrypted_listener);
        assert!(settings("http_socket = true\n").encrypted_listener);
    }

    /// `dnssec_validation` gives the query path a validator, with the gate this process built, the
    /// grace names of `node.toml`, and the `dnssec_sha1` and `aggressive_nsec` of `server.toml`.
    /// Off leaves it without one, and the server answers without validation.
    #[test]
    fn the_dnssec_switch_gives_the_query_path_a_validator() {
        let snapshot = |text: &str| {
            let raw: config::raw::Server = toml::from_str(text).unwrap();
            let server =
                config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
            config::Snapshot::new(
                1,
                config::Node::default(),
                server,
                config::Blocking::default(),
                Default::default(),
                std::collections::BTreeMap::new(),
                std::sync::Arc::default(),
            )
        };
        let walking = Walking {
            clock: Some(clock::gate(std::time::Duration::ZERO)),
            ..Walking::default()
        };
        let on = build_settings(&snapshot(""), &walking);
        let validator = on.dnssec.expect("validation is on by default");
        assert_eq!(
            validator.grace_names.len(),
            config::Node::default().clock_grace_names().len()
        );
        assert!(
            Arc::ptr_eq(&validator.chain, &walking.chain),
            "the route's store"
        );
        assert!(
            Arc::ptr_eq(&validator.negative, &walking.negative),
            "the list the NTA task publishes into"
        );

        assert_eq!(
            validator.support.sha1(),
            resolver::Sha1::Insecure,
            "RFC 9905"
        );
        let sha1 = build_settings(&snapshot("dnssec_sha1 = \"validate\"\n"), &walking);
        let sha1 = sha1.dnssec.expect("validation is on by default");
        assert_eq!(sha1.support.sha1(), resolver::Sha1::Validate);
        assert!(validator.aggressive, "RFC 8198 section 7");
        let plain = build_settings(&snapshot("aggressive_nsec = false\n"), &walking);
        assert!(!plain.dnssec.expect("validation is still on").aggressive);

        let off = build_settings(&snapshot("dnssec_validation = false\n"), &walking);
        assert!(off.dnssec.is_none());

        // A gate this process never built leaves it off too, which is what a test harness gets.
        let nothing = build_settings(&snapshot(""), &Walking::default());
        assert!(nothing.dnssec.is_none());
    }

    /// `edns_answer_payload` of `server.toml` reaches the policy of each revision, and the cap that
    /// the listeners pass holds its largest value, so the setting alone decides the size of an
    /// answer over UDP.
    #[test]
    fn the_answer_size_reaches_the_policy_under_the_cap() {
        let settings = |text: &str| {
            let raw: config::raw::Server = toml::from_str(text).unwrap();
            let server =
                config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
            let snapshot = config::Snapshot::new(
                1,
                config::Node::default(),
                server,
                config::Blocking::default(),
                Default::default(),
                std::collections::BTreeMap::new(),
                std::sync::Arc::default(),
            );
            build_settings(&snapshot, &Walking::default()).edns_answer_payload
        };
        assert_eq!(settings(""), 1232);
        assert_eq!(settings("edns_answer_payload = 1400\n"), 1400);
        let largest = settings("edns_answer_payload = 4096\n");
        assert_eq!(largest, 4096);
        assert!(MAX_UDP_PAYLOAD >= largest, "the cap cuts the setting");
    }

    /// `rate_window_minutes` of `server.toml` reaches the policy of each revision, and one minute
    /// where it is absent. Break: leave `rate_window` of `build_settings` at its default.
    #[test]
    fn the_rate_window_reaches_the_policy() {
        let window = |text: &str| {
            let raw: config::raw::Server = toml::from_str(text).unwrap();
            let server =
                config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
            let snapshot = config::Snapshot::new(
                1,
                config::Node::default(),
                server,
                config::Blocking::default(),
                Default::default(),
                std::collections::BTreeMap::new(),
                std::sync::Arc::default(),
            );
            build_settings(&snapshot, &Walking::default())
                .rate_window
                .minutes()
        };
        assert_eq!(window(""), 1);
        assert_eq!(window("rate_window_minutes = 7\n"), 7);
        assert_eq!(window("rate_window_minutes = 60\n"), 60);
    }

    /// `rate_udp_queries_per_minute` of `server.toml` reaches the limits of each revision, and the
    /// value of `rate_queries_per_minute` where it is absent, so the limits are those of before.
    /// Break: leave out `with_udp_queries` in `build_settings`.
    #[test]
    fn the_bar_of_udp_reaches_the_policy() {
        let rates = |text: &str| {
            let raw: config::raw::Server = toml::from_str(text).unwrap();
            let server =
                config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
            let snapshot = config::Snapshot::new(
                1,
                config::Node::default(),
                server,
                config::Blocking::default(),
                Default::default(),
                std::collections::BTreeMap::new(),
                std::sync::Arc::default(),
            );
            build_settings(&snapshot, &Walking::default()).rates
        };
        let written = rates("rate_udp_queries_per_minute = 100\n");
        assert_eq!(written.udp_queries_per_minute(), Some(100));
        assert_eq!(written.queries_per_minute(), Some(1000));
        assert_eq!(rates("").udp_queries_per_minute(), Some(1000));
        assert_eq!(
            rates("rate_queries_per_minute = 300\n"),
            tadoru_core::RateLimits::new(300, Vec::new())
        );
        assert_eq!(
            rates("rate_udp_queries_per_minute = 0\n").udp_queries_per_minute(),
            None
        );
    }

    /// `rate_prefix` of `server.toml` reaches the policy of each revision, IPv4 then IPv6, and a
    /// /24 and a /56 where it is absent. Break: leave `rate_prefix` of `build_settings` at its
    /// default.
    #[test]
    fn the_rate_prefix_reaches_the_policy() {
        let lengths = |text: &str| {
            let raw: config::raw::Server = toml::from_str(text).unwrap();
            let server =
                config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
            let snapshot = config::Snapshot::new(
                1,
                config::Node::default(),
                server,
                config::Blocking::default(),
                Default::default(),
                std::collections::BTreeMap::new(),
                std::sync::Arc::default(),
            );
            let grouping = build_settings(&snapshot, &Walking::default()).rate_prefix;
            (grouping.v4(), grouping.v6())
        };
        assert_eq!(lengths(""), (24, 56));
        assert_eq!(lengths("rate_prefix = \"16/48\"\n"), (16, 48));
        assert_eq!(lengths("rate_prefix = \"32/128\"\n"), (32, 128));
    }

    /// A server of one node answers IXFR with the differences that it published, and keeps the
    /// lists that those answers read; a server that sends whole zones keeps none, so the gate and
    /// the lists never disagree. Break: the gate
    /// `Whole` in `build_settings`, or the lists of `Whole` kept.
    #[test]
    fn a_server_of_one_node_answers_ixfr_with_its_differences() {
        let snapshot = config::Snapshot::new(
            7,
            config::Node::default(),
            config::Server::default(),
            config::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        );
        assert_eq!(
            build_settings(&snapshot, &Walking::default()).ixfr,
            pipeline::Ixfr::Incremental
        );
        assert_eq!(lists_of(IXFR), config::DifferenceLists::Kept);
        assert_eq!(
            lists_of(pipeline::Ixfr::Whole),
            config::DifferenceLists::Off
        );
    }

    /// An allow source of `blocking.toml` crosses the bridge with its key: a group that uses it and
    /// a block source gets the name that the block source blocks, and a group that uses the block
    /// source alone does not. The sets are compiled as the pass compiles them, with the reading,
    /// the scope and the fingerprint of each checked source, and the search reads what the query
    /// path reads. It names the allow rule as the one that decides, with the origin `source`.
    /// Break: a check that leaves `action` unread, a scope that ignores the action, or a key of the
    /// allow source without its action.
    #[test]
    fn an_allow_source_of_the_file_cancels_the_blocks_of_its_groups() {
        let blocking = config::blocking::Blocking::from_text(
            "[[source]]\nid = \"ads\"\nurl = \"https://example.test/ads.txt\"\n\
             [[source]]\nid = \"fixes\"\nurl = \"https://example.test/fixes.txt\"\n\
             action = \"allow\"\n",
            std::path::Path::new("blocking.toml"),
        )
        .unwrap();
        let clients = {
            let raw: config::raw::Clients = toml::from_str(
                "[[group]]\nname = \"default\"\nsources = [\"ads\"]\n\
                 [[group]]\nname = \"both\"\nsources = \"all\"\n\
                 [[client]]\nname = \"laptop\"\naddresses = [\"192.0.2.7\"]\ngroup = \"both\"\n",
            )
            .unwrap();
            config::clients::validate(raw, std::path::Path::new("clients.toml")).unwrap()
        };
        // Each body names the same name, and each set is compiled from its checked source.
        let mut sets = blocklist::Sources::empty();
        for source in blocking.sources() {
            let mut compiler = blocklist::Compiler::new(source.reading());
            compiler.read_body(b"ads.example.com\n").unwrap();
            let (rules, counts) = compiler.finish();
            sets = sets.with(Arc::new(blocklist::Compiled {
                id: source.id().clone(),
                rules,
                scope: source.scope(),
                counts,
                inputs: source.inputs(),
            }));
        }
        let patterns =
            config::patterns::compile(std::path::Path::new("."), &blocking, &clients).unwrap();
        let snapshot = config::Snapshot::new(
            3,
            config::Node::default(),
            config::Server::default(),
            blocking,
            clients,
            patterns,
            std::sync::Arc::default(),
        );
        let service = pipeline::DnsService::new()
            .with_sources(Arc::new(arc_swap::ArcSwap::from_pointee(sets)));
        service.reload(3, build_settings(&snapshot, &Walking::default()));

        let search = |client: &str| {
            let ask = pipeline::SearchAsk {
                name: dns_proto::Name::from_text("ads.example.com").unwrap(),
                qtype: dns_proto::RecordType::A,
                client: pipeline::SearchClient::Name(tadoru_core::ClientName::new(client).unwrap()),
            };
            match service.search(&ask) {
                pipeline::Searched::Found(search) => search,
                pipeline::Searched::NoClient => panic!("no client {client}"),
            }
        };
        let rule = |list: &str| pipeline::SearchRule {
            origin: query_log::BlockOrigin::Source,
            list: Some(list.to_owned()),
            text: Some(String::from("*.ads.example.com")),
        };

        let both = search("laptop");
        assert_eq!(both.group.as_str(), "both");
        assert_eq!(both.decision, pipeline::Decision::Allowed(rule("fixes")));
        let decides: Vec<(blocklist::Action, &pipeline::SearchRule)> = both
            .matches
            .iter()
            .filter(|entry| entry.effect == blocklist::Effect::Decides)
            .map(|entry| (entry.action, &entry.rule))
            .collect();
        assert_eq!(decides, [(blocklist::Action::Allow, &rule("fixes"))]);

        let alone = search("default");
        assert_eq!(alone.group.as_str(), "default");
        assert_eq!(alone.decision, pipeline::Decision::Blocked(rule("ads")));
    }

    /// The two built-in settings cross the same bridge, in both directions.
    ///
    /// `blocking.toml` here writes the reverse of both defaults, so a group taking the baseline
    /// takes a value the code does not fall back to by accident. One group then overrides each
    /// setting the other way. Found by review, which found the resolution in
    /// `build_groups` tested nowhere: the pipeline tests build a `Group` by hand, and the
    /// config tests stop at `GroupConfig`.
    #[test]
    fn a_group_inherits_or_overrides_the_two_built_in_answers() {
        let blocking = {
            let raw: config::raw::Blocking = toml::from_str(
                "canary = false\nprivate_relay = \"block\"\n\
             [[source]]\nid = \"ads\"\nurl = \"https://example.test/ads.txt\"\n",
            )
            .unwrap();
            config::Blocking::validate(raw, std::path::Path::new("blocking.toml")).unwrap()
        };
        // Both reversed, so neither assertion below can pass on the default.
        assert!(!blocking.canary(), "the file is what sets the baseline");
        assert!(blocking.private_relay_blocked());

        let clients = {
            let raw: config::raw::Clients = toml::from_str(
                "[[group]]\nname = \"default\"\nsources = \"all\"\n\
             [[group]]\nname = \"firefox\"\nsources = \"all\"\ncanary = true\n\
             [[group]]\nname = \"apple\"\nsources = \"all\"\nprivate_relay = \"allow\"\n",
            )
            .unwrap();
            config::clients::validate(raw, std::path::Path::new("clients.toml")).unwrap()
        };

        let patterns =
            config::patterns::compile(std::path::Path::new("."), &blocking, &clients).unwrap();
        let settings = build_settings(
            &config::Snapshot::new(
                9,
                config::Node::default(),
                config::Server::default(),
                blocking,
                clients,
                patterns,
                std::sync::Arc::default(),
            ),
            &Walking::default(),
        );
        let groups = &settings.groups;

        // The default group wrote neither, so it takes both baselines.
        let default = groups.at(tadoru_core::GroupId::DEFAULT);
        assert!(!default.canary, "the baseline canary was lost");
        assert!(default.private_relay_blocked, "the baseline block was lost");

        // One group turns the canary back on for itself, and nothing else moves with it.
        let firefox = groups.at(tadoru_core::GroupId::at(1).unwrap());
        assert!(firefox.canary, "the group's canary was lost");
        assert!(
            firefox.private_relay_blocked,
            "one override moved the other setting"
        );

        // And the other lets Private Relay through, while keeping the baseline canary.
        let apple = groups.at(tadoru_core::GroupId::at(2).unwrap());
        assert!(
            !apple.private_relay_blocked,
            "the group's private_relay was lost"
        );
        assert!(!apple.canary, "one override moved the other setting");
    }

    /// The commit of a revision that turns `metrics_listen` on installs the recorder after the
    /// listeners are served, so their buffers show on `/metrics` only through the call of
    /// `Listeners::publish_buffers` there. A child process runs the real commit, because the
    /// recorder is one for the process: the gauge of both directions of a plain address, a DoQ
    /// address and an HTTP/3 address is on the page, with no buffer setting.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_commit_that_installs_the_recorder_shows_the_buffers() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::a_child_that_commits_with_metrics",
                "--ignored",
                "--test-threads=1",
                "--nocapture",
            ])
            .output()
            .unwrap();
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.status.success(), "{said}");
        assert!(said.contains("1 passed"), "the child ran no test: {said}");
    }

    /// The child of `the_commit_that_installs_the_recorder_shows_the_buffers`.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "the_commit_that_installs_the_recorder_shows_the_buffers runs it in a child process"]
    fn a_child_that_commits_with_metrics() {
        use listeners::tests::free_address;
        use server::handle::Direction;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let reload = test_reload(&runtime, dir.path());
        let (chain, key) = listeners::tests::placed_pair(dir.path(), 0);
        let (plain, quic, http3, metrics) = (
            free_address(),
            free_address(),
            free_address(),
            free_address(),
        );
        let raw: config::raw::Node = toml::from_str(&format!(
            "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"{metrics}\"\n\
             quic_listen = [\"{quic}\"]\nhttp3_listen = [\"{http3}\"]\n\
             tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
            chain.display().to_string(),
            key.display().to_string(),
        ))
        .unwrap();
        let snapshot = config::Snapshot::new(
            1,
            config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
            config::Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        );
        reload.bind_for(&snapshot).unwrap();
        reload.commit(&snapshot);

        let fresh = server::udp::bind_all("127.0.0.1:0".parse().unwrap(), 1).unwrap();
        let kernel = Direction::BOTH.map(|direction| fresh.handles()[0].buffer(direction).unwrap());
        let page = || -> String {
            use std::io::{Read, Write};
            let Ok(mut stream) = std::net::TcpStream::connect(metrics) else {
                return String::new();
            };
            let _ = stream.write_all(
                b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
            let mut text = String::new();
            let _ = stream.read_to_string(&mut text);
            text
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut text = page();
        while !text.contains(server::telemetry::UDP_SOCKET_BUFFER)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(50));
            text = page();
        }
        for address in [plain, quic, http3] {
            for (direction, size) in Direction::BOTH.into_iter().zip(kernel) {
                let series = format!(
                    "{}{{address=\"{address}\",direction=\"{}\"}} {size}",
                    server::telemetry::UDP_SOCKET_BUFFER,
                    direction.label()
                );
                assert!(
                    text.contains(&series),
                    "{series} is not on the page:\n{text}"
                );
            }
        }
        drop(reload);
        runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    }

    /// A reload with no listener bound, for the tests of its preflight.
    fn test_reload(runtime: &tokio::runtime::Runtime, config_root: &std::path::Path) -> Reload {
        let cache = Arc::new(cache::Cache::new(
            TtlLimits::default(),
            cache::StaleLimits::OFF,
            1 << 20,
        ));
        let (listeners, _stopping) = listeners::Listeners::new(
            MAX_UDP_PAYLOAD,
            runtime.handle().clone(),
            config_root.to_path_buf(),
            crate::secrets::SecretBook::unset(),
        );
        let clock = clock::gate(std::time::Duration::ZERO);
        Reload {
            learned: learned::Start::new(config_root.to_path_buf(), Arc::default()),
            trust: trust_store::TrustStore::load(),
            listeners,
            config_root: config_root.to_path_buf(),
            service: DnsService::new().with_cache(Arc::clone(&cache)),
            cache,
            queries: None,
            walking: std::sync::Mutex::default(),
            metrics: std::sync::OnceLock::new(),
            serving: nothing_served(&clock),
            telemetry: std::sync::OnceLock::new(),
            auth: None,
            ways: outbound_ways::Ways::new(&secrets::Held::Unset),
            release_check: None,
            clock,
            signatures: Arc::default(),
            runtime: runtime.handle().clone(),
            renewal: renewal::Renewal::new(config_root),
            log: logging::build(None, None, std::io::sink).1,
            file: logging::FileSwitch::none(),
        }
    }

    /// The A records that `service` answers for `name`, asked over UDP from the loopback.
    async fn addresses_of(service: &DnsService, name: &str) -> Vec<dns_proto::RData<'static>> {
        let question = dns_proto::Question {
            name: dns_proto::Name::from_text(name).unwrap(),
            qtype: dns_proto::RecordType::A,
            qclass: dns_proto::Class::IN,
        };
        let mut bytes = Vec::new();
        dns_proto::Message::query(0x1234, dns_proto::Opcode::QUERY, question)
            .write(&mut bytes)
            .unwrap();
        let context = pipeline::QueryContext {
            client: pipeline::PeerAddress::new(SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                5353,
            )))
            .expect("not mapped"),
            arrived_on: SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 53)),
            transport: pipeline::Transport::Udp,
            max_udp_payload: 1232,
            received_at: std::time::Instant::now(),
            client_address: None,
            relays: pipeline::Relays::Ip {
                proxy_header: false,
                http: None,
            },
            gate: None,
        };
        let mut out = Vec::new();
        service.handle(&bytes, context, &mut out).await;
        let answer = dns_proto::Message::parse(&out).unwrap().into_owned();
        answer
            .answers
            .into_iter()
            .map(|record| record.rdata)
            .collect()
    }

    /// The zones that an update publishes reach the query path: `commit_zones` puts the zone with
    /// the new record in force, and the service answers it. Before, it does not.
    #[test]
    fn the_query_path_serves_an_update() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let reload = test_reload(&runtime, dir.path());
        let live = config::Live::starting();
        live.publish(designation::tests::snapshot("", ""));
        let updated = designation::tests::snapshot("", "a IN A 192.0.2.9\n").zones;
        let before = runtime.block_on(addresses_of(&reload.service, "a.home.arpa"));
        assert!(before.is_empty(), "{before:?}");
        reload.commit_zones(&live, &updated);
        let after = runtime.block_on(addresses_of(&reload.service, "a.home.arpa"));
        let address = dns_proto::RData::A("192.0.2.9".parse().unwrap());
        assert_eq!(after, [address]);
    }

    /// A commit loads what each stub zone that learns its servers kept in `stub.zone` while the
    /// start runs, before the pipeline reloads, so the first revision that the start serves, by
    /// whichever commit, routes the stub from those servers.
    #[test]
    fn a_commit_of_the_start_loads_the_learned_stubs() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let held = Arc::new(pipeline::LearnedStubs::default());
        let reload = Reload {
            learned: learned::Start::new(dir.path().to_path_buf(), Arc::clone(&held)),
            ..test_reload(&runtime, dir.path())
        };
        let primaries: [SocketAddr; 1] = ["192.0.2.53:53".parse().unwrap()];
        let corp = learned::testing::corp();
        let file = learned::testing::learned_at(std::time::SystemTime::now(), &primaries);
        config::learned_stubs::write(dir.path(), &corp, &file).unwrap();
        let wanted = [("corp", "corp.example", &primaries[..], true)];
        reload.commit(&learned::testing::revision(1, &wanted));
        assert_eq!(held.get(&corp).as_deref(), Some(&file));
    }

    /// The commit of a revision writes `dns_blocking_setting_disabled`, 0 for a `blocking.toml` of
    /// today, where the setting `enabled` is true. The gauge of the switch is not written there: it
    /// stays on its own clock.
    ///
    /// Breaks it: delete the call of `report_setting` in `Reload::commit`, or write
    /// `blocking.enabled()` in place of its negation.
    #[test]
    fn a_commit_writes_the_gauge_of_the_setting() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let reload = test_reload(&runtime, dir.path());
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            reload.commit(&learned::testing::revision(1, &[]));
        });
        let text = handle.render();
        assert!(text.contains("dns_blocking_setting_disabled 0\n"), "{text}");
        assert!(!text.contains("dns_blocking_disabled "), "{text}");
    }

    /// `denial_without_soa_ttl` reaches the cache at the commit of a revision, and a revision that
    /// names none sets 0 and drops the bare denial that the cache held. Break: keep `Ttl::ZERO` in
    /// `cache_policy`.
    #[test]
    fn a_commit_sets_the_limit_of_a_bare_denial() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let reload = test_reload(&runtime, dir.path());
        let with = |revision: u64, text: &str| {
            let raw: config::raw::Server = toml::from_str(text).unwrap();
            let server =
                config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
            config::Snapshot::new(
                revision,
                config::Node::default(),
                server,
                config::Blocking::default(),
                Default::default(),
                std::collections::BTreeMap::new(),
                Arc::default(),
            )
        };
        reload.commit(&with(1, "denial_without_soa_ttl = 120\n"));
        assert_eq!(reload.cache.limits().denial_without_soa.seconds(), 120);
        let gone = dns_proto::Name::from_text("gone.example").unwrap();
        let generation = reload.service.cache_generation();
        let answer = tadoru_core::NegativeAnswer {
            name: gone.clone(),
            class: dns_proto::Class::IN,
            rtype: None,
            denial: tadoru_core::Denial::bare(),
            ttl: Ttl::ZERO,
        };
        let now = std::time::Instant::now();
        assert!(reload.cache.insert_bare_denial(
            generation,
            &answer,
            tadoru_core::Kept::UNCHECKED,
            now
        ));
        let key = tadoru_core::CacheKey::new(gone, dns_proto::Class::IN, generation);
        let held = reload.cache.get(&key, dns_proto::RecordType::A, now);
        assert_eq!(held.map(|hit| hit.stored.seconds()), Some(120));

        reload.commit(&with(2, ""));
        assert_eq!(reload.cache.limits().denial_without_soa, Ttl::ZERO);
        assert!(
            reload
                .cache
                .get(&key, dns_proto::RecordType::A, std::time::Instant::now())
                .is_none()
        );
        drop(reload);
        runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    }

    /// A revision whose `blocking.toml` blocks `ads.example.com`, with the setting `enabled` as
    /// given.
    fn blocking_revision(revision: u64, enabled: bool) -> config::Snapshot {
        let blocking = config::Blocking::from_text(
            &format!("enabled = {enabled}\n\n[[block]]\nname = \"ads.example.com\"\n"),
            std::path::Path::new("blocking.toml"),
        )
        .expect("a checked file");
        config::Snapshot::new(
            revision,
            config::Node::default(),
            config::Server::default(),
            blocking,
            Default::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        )
    }

    /// A reload whose service reads `switch`.
    fn reload_with_switch(
        runtime: &tokio::runtime::Runtime,
        config_root: &std::path::Path,
        switch: &Arc<arc_swap::ArcSwap<tadoru_core::Switch>>,
    ) -> Reload {
        let base = test_reload(runtime, config_root);
        Reload {
            service: base.service.clone().with_switch(Arc::clone(switch)),
            ..base
        }
    }

    /// Each pair of the setting `enabled` and the switch: a listed name is blocked only where both
    /// say on, `dns_blocking_setting_disabled` follows the setting alone, and
    /// `dns_blocking_disabled` the switch alone.
    ///
    /// Breaks it: fill `pipeline::Blocking::enabled` with `true`, or write the gauge of the switch
    /// from the setting.
    #[test]
    fn each_pair_of_the_setting_and_the_switch_gives_its_answer_and_both_gauges() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        for enabled in [true, false] {
            for switch_on in [true, false] {
                let dir = tempfile::tempdir().unwrap();
                let switch = Arc::new(arc_swap::ArcSwap::from_pointee(match switch_on {
                    true => tadoru_core::Switch::On,
                    false => tadoru_core::Switch::OffUntilRestart,
                }));
                let reload = reload_with_switch(&runtime, dir.path(), &switch);
                let recorder =
                    metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
                let handle = recorder.handle();
                metrics::with_local_recorder(&recorder, || {
                    reload.commit(&blocking_revision(1, enabled));
                    sample_switch(&switch);
                });
                let text = handle.render();
                let pair = format!("enabled = {enabled}, switch on = {switch_on}");
                assert!(
                    text.contains(&format!(
                        "dns_blocking_setting_disabled {}\n",
                        u8::from(!enabled)
                    )),
                    "{pair}: {text}"
                );
                assert!(
                    text.contains(&format!("dns_blocking_disabled {}\n", u8::from(!switch_on))),
                    "{pair}: {text}"
                );
                let answers = runtime.block_on(addresses_of(&reload.service, "ads.example.com"));
                let blocked = answers == [dns_proto::RData::A(std::net::Ipv4Addr::UNSPECIFIED)];
                assert_eq!(blocked, enabled && switch_on, "{pair}: {answers:?}");
            }
        }
    }

    /// The commit warns at a start with the setting false, says nothing for a revision that keeps
    /// it, logs a line for a revision that turns it on, and warns for one that turns it off. A
    /// restart that keeps the setting false is blocking off from its first commit, and warns once.
    ///
    /// Breaks it: warn only where the setting changes (the start says nothing), read the setting
    /// before it from the new revision, or keep the pipeline at `true`.
    #[test]
    fn the_setting_warns_at_a_start_and_at_a_revision_that_turns_it_off() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let switch = Arc::new(arc_swap::ArcSwap::from_pointee(tadoru_core::Switch::On));
        let kept = aname::testing::Kept::default();
        let lines = |reload: &Reload, revision: u64, enabled: bool| {
            let before = kept.text().len();
            tracing::subscriber::with_default(kept.subscriber(tracing::Level::INFO), || {
                reload.commit(&blocking_revision(revision, enabled));
            });
            kept.text()[before..]
                .lines()
                .filter(|line| line.contains("the setting enabled"))
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        let blocked = |reload: &Reload| {
            runtime.block_on(addresses_of(&reload.service, "ads.example.com"))
                == [dns_proto::RData::A(std::net::Ipv4Addr::UNSPECIFIED)]
        };

        let reload = reload_with_switch(&runtime, dir.path(), &switch);
        let start = lines(&reload, 1, false);
        assert_eq!(start.len(), 1, "{start:?}");
        assert!(start[0].contains("WARN"), "{start:?}");
        assert!(
            start[0].contains("blocking is off for every client"),
            "{start:?}"
        );
        assert!(!blocked(&reload), "the setting false at a start");

        assert_eq!(
            lines(&reload, 2, false),
            [""; 0],
            "a revision that keeps it"
        );
        assert!(!blocked(&reload));

        let on = lines(&reload, 3, true);
        assert_eq!(on.len(), 1, "{on:?}");
        assert!(
            on[0].contains("INFO") && on[0].contains("on again"),
            "{on:?}"
        );
        assert!(blocked(&reload), "a reload that turns the setting on");

        let off = lines(&reload, 4, false);
        assert_eq!(off.len(), 1, "{off:?}");
        assert!(off[0].contains("WARN"), "{off:?}");
        assert!(
            off[0].contains("this revision turns blocking off"),
            "{off:?}"
        );
        assert!(!blocked(&reload));

        // A restart: a new process commits the revision that runs, as its first commit.
        let restarted = reload_with_switch(&runtime, dir.path(), &switch);
        let again = lines(&restarted, 4, false);
        assert_eq!(again.len(), 1, "{again:?}");
        assert!(
            again[0].contains("blocking is off for every client"),
            "{again:?}"
        );
        assert!(!blocked(&restarted), "a restart keeps it off");

        // And a start with the setting true says nothing about it.
        let fresh = reload_with_switch(&runtime, dir.path(), &switch);
        assert_eq!(lines(&fresh, 5, true), [""; 0]);
    }

    /// The lines of the default of `query_from`, end to end through the commit: a start whose zone
    /// takes the default logs the info line and a warning for the network of `allow_recursion` that
    /// the default leaves out, and not for the one it holds. A revision that keeps the zones logs
    /// the warning again, and not the info line. Where `[zones]` writes the world, neither a
    /// revision nor a start logs a line.
    ///
    /// Breaks it: drop the call of `zone_reach::note` from the commit, read the zones that took the
    /// default before from the new revision, or warn with `[zones]` written.
    #[test]
    fn the_default_of_query_from_logs_at_a_start_and_warns_at_each_revision() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let kept = aname::testing::Kept::default();
        let node = zone_reach::tests::node(
            "allow_recursion = [\"192.168.1.0/24\", \"2001:db8:1234::/48\"]\n",
        );
        let zones = Arc::new(zone_reach::tests::zones(None));
        let revision = |revision: u64, server: &str| {
            let raw: config::raw::Server = toml::from_str(server).unwrap();
            config::Snapshot::new(
                revision,
                node.clone(),
                config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap(),
                config::Blocking::default(),
                Default::default(),
                std::collections::BTreeMap::new(),
                Arc::clone(&zones),
            )
        };
        let lines = |reload: &Reload, snapshot: &config::Snapshot| {
            let before = kept.text().len();
            tracing::subscriber::with_default(kept.subscriber(tracing::Level::INFO), || {
                reload.commit(snapshot);
            });
            kept.text()[before..]
                .lines()
                .filter(|line| line.contains("query_from"))
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        let warned = |line: &str| {
            line.contains("WARN")
                && line.contains("allow_recursion names 2001:db8:1234::/48")
                && !line.contains("192.168.1.0/24")
        };
        let world = "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n";

        let reload = test_reload(&runtime, dir.path());
        let start = lines(&reload, &revision(1, ""));
        assert_eq!(start.len(), 2, "{start:?}");
        assert!(
            start[0].contains("INFO")
                && start[0].contains("these zones answer only the private and local ranges"),
            "{start:?}"
        );
        assert!(warned(&start[1]), "{start:?}");

        let kept_zones = lines(&reload, &revision(2, ""));
        assert_eq!(kept_zones.len(), 1, "{kept_zones:?}");
        assert!(warned(&kept_zones[0]), "{kept_zones:?}");

        assert_eq!(lines(&reload, &revision(3, world)), [""; 0], "a revision");
        let fresh = test_reload(&runtime, dir.path());
        assert_eq!(lines(&fresh, &revision(4, world)), [""; 0], "a start");
        drop((reload, fresh));
        runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    }

    /// Each commit writes what runs, from the binds and the gate rather than from the revision,
    /// and warns once for each setting of the revision that waits for a restart. A setting that
    /// applies at once names nothing.
    #[test]
    fn a_commit_writes_what_runs_and_warns_for_what_waits() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let gate = clock::gate(config::Node::LONGEST_GRACE);
        let reload = Reload {
            serving: nothing_served(&gate),
            clock: gate,
            ..test_reload(&runtime, dir.path())
        };
        let address = listeners::tests::free_address();
        let kept = aname::testing::Kept::default();
        // The lines that each commit logged with "needs a restart".
        let commit = |revision: u64, lines: &str| {
            let text = format!("listen = [\"{address}\"]\nmetrics_listen = \"\"\n{lines}");
            let raw: config::raw::Node = toml::from_str(&text).unwrap();
            let node = config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
            let snapshot = config::Snapshot::new(
                revision,
                node,
                config::Server::default(),
                config::Blocking::default(),
                config::clients::Checked::default(),
                std::collections::BTreeMap::new(),
                Arc::default(),
            );
            reload.listeners.bind_for(&snapshot, None).unwrap();
            let before = kept.text().len();
            tracing::subscriber::with_default(kept.subscriber(tracing::Level::WARN), || {
                reload.commit(&snapshot);
            });
            let logged = kept.text()[before..].to_string();
            logged
                .lines()
                .filter(|line| line.contains("needs a restart"))
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        let minutes = |count: u64| std::time::Duration::from_secs(count * 60);

        assert_eq!(
            commit(1, "udp_workers = 1\nclock_grace_minutes = 10"),
            [""; 0]
        );
        let first = tadoru_core::Serving {
            metrics: None,
            udp_workers: [(address, 1)].into(),
            devices: [((tadoru_core::ListenList::Listen, address), None)].into(),
            clock_grace: minutes(10),
            telemetry: None,
        };
        assert_eq!(**reload.serving.load(), first);
        let at_once = "udp_workers = 1\nclock_grace_minutes = 10\nname = \"dns1\"";
        assert_eq!(commit(2, at_once), [""; 0], "a change that applies at once");

        let workers = commit(3, "udp_workers = 2\nclock_grace_minutes = 10");
        assert_eq!(workers.len(), 1, "{workers:?}");
        assert!(workers[0].contains("udp_workers"), "{workers:?}");
        assert!(
            workers[0].contains(&format!("{address} keeps 1")),
            "{workers:?}"
        );
        assert_eq!(
            **reload.serving.load(),
            first,
            "the address keeps its count"
        );

        let grace = commit(4, "udp_workers = 1\nclock_grace_minutes = 20");
        assert_eq!(grace.len(), 1, "{grace:?}");
        assert!(grace[0].contains("clock_grace_minutes"), "{grace:?}");
        assert_eq!(**reload.serving.load(), first, "the window only shortens");
    }

    /// The place of the query log that the start asked for stays in what is served across every
    /// commit: one that changes the place warns and keeps it, an unrelated one keeps it, and a
    /// commit before the start asked serves none. Break: build it from the revision at each commit.
    #[test]
    fn a_commit_keeps_the_place_of_the_query_log_that_the_start_asked_for() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let reload = test_reload(&runtime, dir.path());
        let address = listeners::tests::free_address();
        let kept = aname::testing::Kept::default();
        let commit = |revision: u64, lines: &str| {
            let text = format!("listen = [\"{address}\"]\nmetrics_listen = \"\"\n{lines}");
            let raw: config::raw::Node = toml::from_str(&text).unwrap();
            let node = config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
            let snapshot = config::Snapshot::new(
                revision,
                node,
                config::Server::default(),
                config::Blocking::default(),
                config::clients::Checked::default(),
                std::collections::BTreeMap::new(),
                Arc::default(),
            );
            reload.listeners.bind_for(&snapshot, None).unwrap();
            let before = kept.text().len();
            tracing::subscriber::with_default(kept.subscriber(tracing::Level::WARN), || {
                reload.commit(&snapshot);
            });
            kept.text()[before..].to_string()
        };
        let served = || reload.serving.load().telemetry;

        commit(1, "telemetry_storage = \"memory\"\n");
        assert_eq!(served(), None, "before the start asks");
        reload.serve_telemetry(tadoru_core::TelemetryServed::Disk);
        assert_eq!(served(), Some(tadoru_core::TelemetryServed::Disk));
        let logged = commit(
            2,
            "telemetry_storage = \"memory\"\ntelemetry_memory_mib = 128\n",
        );
        assert!(
            logged.contains("the query log keeps the place and the room of its start"),
            "{logged}"
        );
        assert_eq!(served(), Some(tadoru_core::TelemetryServed::Disk));
        commit(3, "telemetry_storage = \"memory\"\nname = \"dns1\"\n");
        assert_eq!(served(), Some(tadoru_core::TelemetryServed::Disk));
        // A second ask of the same process changes nothing.
        reload.serve_telemetry(tadoru_core::TelemetryServed::Memory { mib: 128 });
        assert_eq!(served(), Some(tadoru_core::TelemetryServed::Disk));
        let logged = commit(4, "");
        assert!(
            !logged.contains("the query log keeps the place"),
            "back to the start: {logged}"
        );
    }

    /// A commit that gives a served address another device warns once, with each address that is
    /// served with another device and the device it keeps, and `Serving` keeps the device of the
    /// bind. A commit that gives back the device that runs warns no more.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_commit_warns_for_a_new_device_of_a_served_address() {
        // A kernel that refuses `lo` to a process with no capability skips the test, and fails it
        // where TADORU_REQUIRE_DEVICE_TESTS is set.
        if !listeners::tests::devices_bind("a_commit_warns_for_a_new_device_of_a_served_address") {
            return;
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        // A gate with the longest window, which each revision shortens, as at a start.
        let gate = clock::gate(config::Node::LONGEST_GRACE);
        let reload = Reload {
            serving: nothing_served(&gate),
            clock: gate,
            ..test_reload(&runtime, dir.path())
        };
        let (plain, on_lo) = (
            listeners::tests::free_address(),
            listeners::tests::free_address(),
        );
        let kept = aname::testing::Kept::default();
        let commit = |revision: u64, listen: &str| {
            let text = format!("listen = [{listen}]\nmetrics_listen = \"\"\n");
            let raw: config::raw::Node = toml::from_str(&text).unwrap();
            let node = config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
            let snapshot = config::Snapshot::new(
                revision,
                node,
                config::Server::default(),
                config::Blocking::default(),
                config::clients::Checked::default(),
                std::collections::BTreeMap::new(),
                Arc::default(),
            );
            reload.bind_for(&snapshot).unwrap();
            let before = kept.text().len();
            tracing::subscriber::with_default(kept.subscriber(tracing::Level::WARN), || {
                reload.commit(&snapshot);
            });
            let logged = kept.text()[before..].to_string();
            logged
                .lines()
                .filter(|line| line.contains("needs a restart"))
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        let lo = || Some(tadoru_core::Device::new("lo").unwrap());
        let served: std::collections::BTreeMap<_, _> = [
            ((tadoru_core::ListenList::Listen, plain), None),
            ((tadoru_core::ListenList::Listen, on_lo), lo()),
        ]
        .into();

        let first = format!("\"{plain}\", \"{on_lo}@lo\"");
        assert_eq!(commit(1, &first), [""; 0]);
        assert_eq!(reload.serving.load().devices, served);
        let moved = commit(2, &format!("\"{plain}@lo\", \"{on_lo}\""));
        assert_eq!(moved.len(), 1, "{moved:?}");
        assert!(moved[0].contains("listen"), "{moved:?}");
        assert!(
            moved[0].contains(&format!("{plain} keeps no device, {on_lo} keeps lo")),
            "{moved:?}"
        );
        assert_eq!(reload.serving.load().devices, served, "the binds keep them");
        assert_eq!(commit(3, &first), [""; 0], "the devices that run");
    }

    /// The discovery report and the designation follow an update of the TLS name. The local
    /// answer of `dns.home.arpa` moves from 192.168.1.2 to 192.168.1.3.
    #[test]
    fn the_discovery_report_follows_an_update_of_the_tls_name() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let reload = test_reload(&runtime, dir.path());
        let live = config::Live::starting();
        let first =
            designation::tests::snapshot(designation::tests::BOTH, "dns IN A 192.168.1.2\n");
        reload
            .listeners
            .publish_discovery(designation::built(&first).1);
        live.publish(first);
        let local = |reload: &Reload| {
            reload
                .listeners
                .discovery_report()
                .load()
                .local_answer
                .clone()
        };
        let two: std::net::IpAddr = "192.168.1.2".parse().unwrap();
        let three: std::net::IpAddr = "192.168.1.3".parse().unwrap();
        assert_eq!(local(&reload), [two]);
        let moved =
            designation::tests::snapshot(designation::tests::BOTH, "dns IN A 192.168.1.3\n");
        reload.commit_zones(&live, &moved.zones);
        assert_eq!(local(&reload), [three]);
        let designation = reload
            .service
            .settings()
            .designation
            .expect("a designation");
        let sets: Vec<_> = designation.sets().iter().map(|set| set.address()).collect();
        assert_eq!(sets, [three]);
    }

    /// A key file other users can read is refused at the bind, before any socket, and the same
    /// files at a tight mode pass.
    #[test]
    fn a_generation_with_a_loose_key_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let reload = test_reload(&runtime, dir.path());
        let chain = certificates::tests::placed(
            dir.path(),
            "chain.pem",
            &certificates::tests::fixture("p256.crt"),
            0o644,
        );
        let key = certificates::tests::placed(
            dir.path(),
            "key.pem",
            &certificates::tests::fixture("p256.key"),
            0o644,
        );
        // A port that is free now, because the default listen of 127.0.0.1:5300 collides with
        // whatever else runs here, and the bind of the control at 0600 then fails.
        let text = node_naming(listeners::tests::free_address(), &chain, &key);
        let raw: config::raw::Node = toml::from_str(&text).unwrap();
        let snapshot = config::Snapshot::new(
            2,
            config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
            config::Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        );
        let refusal = reload
            .bind_for(&snapshot)
            .expect_err("a key other users can read is refused")
            .to_string();
        assert!(refusal.contains("tls_private_key_file"), "{refusal}");
        assert!(refusal.contains("mode 0644"), "{refusal}");

        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        reload
            .bind_for(&snapshot)
            .expect("the same files at 0600 pass");
    }

    /// The roots of a server under `dir`, made, with `node` as the text of `node.toml`.
    fn roots_with(dir: &std::path::Path, node: &str) -> Roots {
        let decided = |name: &str| config::Decided {
            path: dir.join(name),
            source: config::Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        std::fs::write(roots.config.path.join("node.toml"), node).unwrap();
        roots
    }

    /// Whether something holds `address` over TCP.
    fn held(address: SocketAddr) -> bool {
        std::net::TcpListener::bind(address).is_err()
    }

    /// The `node.toml` of `address`, with the two files of a certificate.
    fn node_naming(address: SocketAddr, chain: &std::path::Path, key: &std::path::Path) -> String {
        format!(
            "listen = [\"{address}\"]\ntls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
            chain.display().to_string(),
            key.display().to_string(),
        )
    }

    /// A save runs the check half of the preflight once, and the bind half after it. A save whose
    /// check refuses binds nothing and gives back nothing, and a check alone leaves what the last
    /// save bound.
    #[test]
    fn a_save_runs_the_check_half_once_and_binds_after_it() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let first = listeners::tests::free_address();
        let roots = roots_with(dir.path(), &format!("listen = [\"{first}\"]\n"));
        let reload = Arc::new(test_reload(&runtime, &roots.config.path));
        let manager = with_hooks(config::ConfigManager::open(&roots).unwrap(), &reload);
        manager.adopt(100).unwrap();
        let checks = || CHECKS.with(std::cell::Cell::get);
        let node = |id: &str, content: String| config::Command {
            id: config::CommandId::new(id).unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            revision: None,
            payload: config::Payload::ReplaceFile {
                path: std::path::PathBuf::from("node.toml"),
                content,
            },
        };

        // The save of an address that nothing held before it, so only its own bind holds it.
        let saved = listeners::tests::free_address();
        assert!(!held(saved));
        let before = checks();
        manager
            .submit(node("saved", format!("listen = [\"{saved}\"]\n")), 200)
            .unwrap();
        assert_eq!(checks(), before + 1, "the checks of one save");
        assert!(held(saved), "the save did not bind its listener");

        // A check alone, of a revision that passes it: it binds nothing, and what the save bound
        // stays bound.
        let third = listeners::tests::free_address();
        if let Err(problem) = reload.check_for(&listeners::tests::listening_on(3, &[third])) {
            panic!("the check refused a revision that passes it: {problem}");
        }
        assert_eq!(checks(), before + 2);
        assert!(!held(third), "a check bound an address");
        assert!(held(saved), "a check gave back what the save bound");

        // A save that the check refuses never reaches the bind of its new address, which another
        // socket holds, so a bind before the check would refuse with that bind instead.
        let second = listeners::tests::free_address();
        let _holder = std::net::TcpListener::bind(second).unwrap();
        let missing = dir.path().join("missing.pem");
        let refused = manager
            .submit(
                node("refused", node_naming(second, &missing, &missing)),
                300,
            )
            .expect_err("a certificate file that does not read")
            .to_string();
        assert!(refused.contains("tls_certificate_file"), "{refused}");
        assert!(!refused.contains("cannot listen on"), "{refused}");
        assert_eq!(checks(), before + 3, "the checks of a refused save");
        assert!(held(saved), "a refused check gave back what the save bound");
    }

    /// The dry run of a change runs the check half of the preflight and not its bind half.
    /// A certificate file that does not read is refused by
    /// the dry run and by the save in the same words. A new listener on a port that the test holds
    /// passes the dry run, and the port stays the test's, while the save of it is refused.
    #[test]
    fn a_dry_run_checks_what_a_save_checks_and_binds_nothing() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let first = listeners::tests::free_address();
        let roots = roots_with(dir.path(), &format!("listen = [\"{first}\"]\n"));
        let reload = Arc::new(test_reload(&runtime, &roots.config.path));
        let manager = with_hooks(config::ConfigManager::open(&roots).unwrap(), &reload);
        manager.adopt(100).unwrap();
        let node = |id: &str, content: String| config::Command {
            id: config::CommandId::new(id).unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            revision: None,
            payload: config::Payload::ReplaceFile {
                path: std::path::PathBuf::from("node.toml"),
                content,
            },
        };

        let missing = dir.path().join("missing.pem");
        let unreadable = || node("certificate", node_naming(first, &missing, &missing));
        let checked = manager
            .check(&unreadable(), true, 200)
            .outcome
            .expect_err("a certificate file that does not read")
            .to_string();
        assert!(checked.contains("tls_certificate_file"), "{checked}");
        let saved = manager.submit(unreadable(), 200).expect_err("the save");
        assert_eq!(saved.to_string(), checked);

        // `console_listen` on a network address, which a build without the console refuses, in
        // the same words for the dry run and the save. A build with it serves the console there.
        let fixture = certificates::tests::fixture;
        let chain =
            certificates::tests::placed(dir.path(), "chain.pem", &fixture("p256.crt"), 0o644);
        let key = certificates::tests::placed(dir.path(), "key.pem", &fixture("p256.key"), 0o600);
        let console = listeners::tests::free_address();
        let with_console = || {
            let text = format!(
                "{}console_listen = [\"{console}\"]\n",
                node_naming(first, &chain, &key)
            );
            node("console", text)
        };
        let checked = manager.check(&with_console(), true, 250).outcome;
        let saved = manager.submit(with_console(), 250);
        #[cfg(not(feature = "console"))]
        {
            let checked = checked.expect_err("no console in this build").to_string();
            assert!(
                checked.contains(&format!(
                    "console_listen names {console}, and this build holds no console"
                )),
                "{checked}"
            );
            assert_eq!(saved.expect_err("the save").to_string(), checked);
        }
        #[cfg(feature = "console")]
        {
            assert!(
                matches!(checked, Ok(config::CheckedChange::Passed { .. })),
                "{checked:?}"
            );
            saved.expect("the console is served");
        }

        let held_port = listeners::tests::free_address();
        let holder = std::net::TcpListener::bind(held_port).unwrap();
        let listening = || node("held", format!("listen = [\"{first}\", \"{held_port}\"]\n"));
        // A bind of the held port would refuse, so a pass is a dry run that bound nothing.
        let checked = manager.check(&listening(), true, 300).outcome;
        assert!(
            matches!(checked, Ok(config::CheckedChange::Passed { .. })),
            "{checked:?}"
        );
        let saved = manager
            .submit(listening(), 300)
            .expect_err("the port is the test's")
            .to_string();
        assert!(saved.contains("cannot listen on"), "{saved}");
        drop(holder);
        assert!(!held(held_port), "the dry run or the save kept the port");
    }

    /// A revision the last run staged and did not flip, whose `node.toml` names a certificate file
    /// that does not read, is written off by the recovery with the reason, and the pointer stays
    /// where it was. The check half runs once. Control: the same revision with files that read is
    /// activated.
    #[test]
    fn the_recovery_writes_off_a_staged_revision_whose_certificate_does_not_read() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        for unreadable in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let address = listeners::tests::free_address();
            let roots = roots_with(dir.path(), &format!("listen = [\"{address}\"]\n"));
            let manager = config::ConfigManager::open(&roots).unwrap();
            manager.adopt(100).unwrap();
            let fixture = certificates::tests::fixture;
            let placed = certificates::tests::placed;
            let chain = match unreadable {
                true => dir.path().join("missing.pem"),
                false => placed(dir.path(), "chain.pem", &fixture("p256.crt"), 0o644),
            };
            let key = placed(dir.path(), "key.pem", &fixture("p256.key"), 0o600);

            // What a crash between the stage and the flip leaves: the row staged with revision 2.
            let mut files = manager.files_of(1).unwrap();
            files.insert(
                std::path::PathBuf::from("node.toml"),
                (
                    node_naming(address, &chain, &key).into_bytes(),
                    config::Scope::Local,
                ),
            );
            let control = state::ControlStore::open(&roots.state.path).unwrap();
            let id = config::CommandId::new("staged").unwrap();
            control
                .record(&id, &config::ChangeOrigin::Filesystem, "node.toml", 200)
                .unwrap();
            let staged = manager
                .generations()
                .stage(2, Some(1), &files, Vec::new())
                .unwrap();
            control
                .stage(&id, &staged.generation().to_bytes().unwrap())
                .unwrap();
            drop(manager);

            let reload = Arc::new(test_reload(&runtime, &roots.config.path));
            let manager = with_hooks(config::ConfigManager::open(&roots).unwrap(), &reload);
            let before = CHECKS.with(std::cell::Cell::get);
            let recovered = manager.recover(300).unwrap();
            assert_eq!(CHECKS.with(std::cell::Cell::get), before + 1);
            let row = control.get(&id).unwrap().unwrap();
            if !unreadable {
                assert_eq!(
                    recovered.finished,
                    std::slice::from_ref(&id),
                    "{recovered:?}"
                );
                assert_eq!(manager.generations().current().unwrap(), Some(2));
                assert_eq!(row.state, tadoru_core::CommandState::Activated);
                continue;
            }
            let [(written_off, problem)] = recovered.unfinishable.as_slice() else {
                panic!("{recovered:?}");
            };
            assert_eq!(*written_off, id);
            assert!(recovered.finished.is_empty(), "{recovered:?}");
            assert_eq!(
                *problem,
                format!(
                    "node.toml: tls_certificate_file names {}, which does not open: No such file \
                     or directory (os error 2)",
                    chain.display()
                )
            );
            assert_eq!(row.state, tadoru_core::CommandState::Failed);
            assert_eq!(row.problem.as_ref(), Some(problem));
            assert_eq!(manager.generations().current().unwrap(), Some(1));
        }
    }

    /// In a build without the feature `console`, a generation asking for the console on a network
    /// address is refused by the preflight, and the refusal says what to build. The whole point is
    /// that the operator learns at apply time rather than at the next restart, so the check has to
    /// be in the write path and not only in `main`. A build with the feature binds it. The same
    /// generation with the API alone on that network, over TLS, is bound in both, so the refusal
    /// is about the console and not about every door.
    #[test]
    fn a_generation_that_puts_the_console_on_the_network_needs_the_feature() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let reload = test_reload(&runtime, dir.path());
        let chain = certificates::tests::placed(
            dir.path(),
            "chain.pem",
            &certificates::tests::fixture("p256.crt"),
            0o644,
        );
        let key = certificates::tests::placed(
            dir.path(),
            "key.pem",
            &certificates::tests::fixture("p256.key"),
            0o600,
        );

        // A port that is free over UDP and TCP now, because a generation cannot ask for port
        // zero and a fixed port collides with whatever else runs here. The ports of the tests of
        // the listeners, which no socket bound to port 0 takes: the first version took a port
        // that the kernel lent to such a socket, and another test that bound port 0 could take
        // it before `bind_for` did.
        let free = listeners::tests::free_address;
        let snapshot = |revision: u64, door: &str| {
            let text = format!(
                "listen = [\"{}\"]\n{door} = [\"{}\"]\ntls_certificate_file = {:?}\n\
                 tls_private_key_file = {:?}\n",
                free(),
                free(),
                chain.display().to_string(),
                key.display().to_string(),
            );
            let raw: config::raw::Node = toml::from_str(&text).unwrap();
            config::Snapshot::new(
                revision,
                config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
                config::Server::default(),
                config::Blocking::default(),
                config::clients::Checked::default(),
                std::collections::BTreeMap::new(),
                std::sync::Arc::default(),
            )
        };

        let asked = snapshot(2, "console_listen");
        #[cfg(not(feature = "console"))]
        {
            let refusal = reload
                .bind_for(&asked)
                .expect_err("the console on a network address is refused")
                .to_string();
            assert!(refusal.contains("console_listen"), "{refusal}");
            assert!(
                refusal.contains("Build with the console feature, or use api_listen"),
                "{refusal}"
            );
            assert_eq!(reload.listeners.serving(), 0, "it bound something anyway");
        }
        #[cfg(feature = "console")]
        reload
            .bind_for(&asked)
            .expect("the console is bound, with its certificate");

        reload
            .bind_for(&snapshot(3, "api_listen"))
            .expect("the API alone is bound, with its certificate");
    }

    /// A walk that starts again after a generation that forwarded gets a new store, and a walk
    /// that goes on keeps the one it has.
    #[test]
    fn a_switch_back_to_recursion_starts_a_new_store_of_cuts() {
        let mut walking = Walking::default();
        let budget = walking.delegations.budget();
        let hints = walking.hints.clone();
        assert!(
            needs_new_store(&walking, budget, &hints, true),
            "no walk ran before"
        );
        assert!(
            !needs_new_store(&walking, budget, &hints, false),
            "forwarding keeps it"
        );
        let walk = resolver::Iteration::new(
            resolver::UpstreamClient::new(),
            Arc::clone(&walking.delegations),
            resolver::Limits::default(),
        );
        walking.previous = Some(pipeline::WalkBase::Stubs(walk.clone()));
        assert!(
            needs_new_store(&walking, budget, &hints, true),
            "a walk for the stubs alone keeps no store for the root"
        );
        walking.previous = Some(pipeline::WalkBase::Root(walk));
        assert!(
            !needs_new_store(&walking, budget, &hints, true),
            "a walk that goes on keeps it"
        );
        assert!(
            needs_new_store(&walking, budget + 1, &hints, true),
            "another budget"
        );
    }

    /// The settings of a revision carry its stub zones and the rules of their routes, the same
    /// stubs rather than a copy, so a request routes to the stubs that the revision checked.
    #[test]
    fn the_settings_carry_the_stubs_of_the_revision() {
        let apex = dns_proto::Name::from_text("lab.example").unwrap();
        let servers = zone::StubServers::read(
            &apex,
            "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.9\n",
        )
        .unwrap();
        let stub = zone::StubZone::new(
            zone::ZoneId::new("lab-example").unwrap(),
            apex.clone(),
            true,
            zone::StubSource::Static(servers),
        )
        .unwrap();
        let stubs = Arc::new(zone::Stubs::new(vec![stub], &zone::Zones::default()).unwrap());
        let rule = tadoru_core::StubRule::new(
            apex.clone(),
            tadoru_core::Dnssec::Insecure { note: None },
            false,
        );
        let snapshot = config::Snapshot::new(
            1,
            config::Node::default(),
            config::Server::default(),
            config::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
        .with_stubs(Arc::clone(&stubs), vec![rule.clone()]);
        let settings = build_settings(&snapshot, &Walking::default());
        assert!(
            Arc::ptr_eq(&settings.stubs, &stubs),
            "the stubs were dropped or copied"
        );
        assert_eq!(settings.stub_rules, [rule]);
        let inside = dns_proto::Name::from_text("host.lab.example").unwrap();
        assert!(settings.stubs.covering(&inside).is_some());
    }

    /// A server in forward mode gets a walk for its stub zones alone, with no root hints, and a
    /// recursive server gets none, because its walk from the root is the one the stubs take.
    /// A walk bound to a stub from that base walks
    /// nothing outside the stub.
    #[tokio::test]
    async fn a_forwarding_revision_gets_a_walk_for_its_stubs_alone() {
        let snapshot = |text: &str| {
            let raw: config::raw::Server = toml::from_str(text).unwrap();
            let server =
                config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
            config::Snapshot::new(
                1,
                config::Node::default(),
                server,
                config::Blocking::default(),
                Default::default(),
                std::collections::BTreeMap::new(),
                std::sync::Arc::default(),
            )
        };
        let forwarding = build_settings(&snapshot(""), &Walking::default());
        assert!(forwarding.recurse().is_none());
        let Some(pipeline::WalkBase::Stubs(base)) = &forwarding.walk else {
            panic!("a walk for the stubs: {:?}", forwarding.walk);
        };
        assert!(base.hints().is_empty(), "{:?}", base.hints());
        assert!(std::ptr::eq(forwarding.stub_base().expect("a base"), base));

        let recursive =
            build_settings(&snapshot("resolution = \"recurse\"\n"), &Walking::default());
        let Some(pipeline::WalkBase::Root(walk)) = &recursive.walk else {
            panic!("a walk from the root: {:?}", recursive.walk);
        };
        assert!(!walk.hints().is_empty());
        assert!(std::ptr::eq(recursive.recurse().expect("a walk"), walk));
        assert!(std::ptr::eq(recursive.stub_base().expect("a base"), walk));

        let apex = dns_proto::Name::from_text("corp.example").unwrap();
        let start = resolver::StubStart::new(
            apex.clone(),
            vec![(
                dns_proto::Name::from_text("dc1.corp.example").unwrap(),
                vec![std::net::IpAddr::from([192, 0, 2, 53])],
            )],
        )
        .unwrap();
        let stub = resolver::StubWalk::new(base, start, None).unwrap();
        let outside = resolver::Request::new(dns_proto::Question {
            name: dns_proto::Name::from_text("www.example.net").unwrap(),
            qtype: dns_proto::RecordType::A,
            qclass: dns_proto::Class::IN,
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        assert!(matches!(
            stub.resolve(&outside, deadline).await,
            Err(resolver::IterationError::OutsideStub { apex: at }) if at == apex
        ));
    }

    /// The walk of a revision keeps what the walk of the revision before it measured of the
    /// servers, in forward mode as in recursive mode, and across a switch between the two. Review
    /// found the walk for the stubs forgetting it at each reload.
    #[test]
    fn a_reload_keeps_the_health_of_the_servers_of_the_walk() {
        let snapshot = |text: &str| {
            let raw: config::raw::Server = toml::from_str(text).unwrap();
            let server =
                config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
            config::Snapshot::new(
                1,
                config::Node::default(),
                server,
                config::Blocking::default(),
                Default::default(),
                std::collections::BTreeMap::new(),
                std::sync::Arc::default(),
            )
        };
        let health = |settings: &pipeline::Settings| {
            Arc::clone(settings.stub_base().expect("a walk").health())
        };
        let mut walking = Walking::default();
        for text in ["", "", "resolution = \"recurse\"\n", ""] {
            let first = build_settings(&snapshot(text), &walking);
            walking.previous = first.walk.clone();
            let next = build_settings(&snapshot(""), &walking);
            assert!(Arc::ptr_eq(&health(&first), &health(&next)), "{text:?}");
        }
    }

    /// `--frozen-at` appends a freeze frame, and writes none where the journal ends in that freeze
    /// already. Its help and each page that names it say both. Break: the help or a page that says
    /// it always appends a frame.
    #[test]
    fn the_help_and_the_pages_of_frozen_at_name_both_cases() {
        use clap::CommandFactory as _;
        let both = "where the journal ends in that freeze already, it writes no frame";
        let command = Args::command();
        let help = command
            .find_subcommand("zone")
            .and_then(|zone| zone.find_subcommand("journal"))
            .and_then(|journal| journal.find_subcommand("settle-freeze"))
            .and_then(|settle| {
                settle
                    .get_arguments()
                    .find(|argument| argument.get_long() == Some("frozen-at"))
            })
            .and_then(|argument| argument.get_help())
            .map(ToString::to_string)
            .expect("the help of --frozen-at");
        let folded = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(folded(&help).to_lowercase().contains(both), "{help}");
        let manual = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("the workspace root is one directory up")
            .join("manual/server");
        for (page, words) in [
            ("cli.md", both),
            ("zones.md", both),
            (
                "troubleshooting.md",
                "where the journal ends in that freeze already, writes no frame",
            ),
        ] {
            let text = std::fs::read_to_string(manual.join(page)).expect("the page reads");
            assert!(
                folded(&text).to_lowercase().contains(words),
                "manual/server/{page} does not say {words:?}"
            );
        }
    }

    /// The commands of `tadoru zone witness` and `zone journal settle-freeze` parse. The parser
    /// takes neither and both flags of `settle-freeze`, so the command gives its own message
    /// itself, before it reads a root (`cli::tests::witness_commands`).
    #[test]
    fn the_commands_of_the_witness_parse() {
        use clap::Parser as _;
        let parses = |words: &[&str]| {
            Args::try_parse_from(std::iter::once("tadoru").chain(words.iter().copied())).is_ok()
        };
        assert!(parses(&["zone", "witness", "list"]));
        assert!(parses(&["zone", "witness", "accept"]));
        assert!(parses(&[
            "zone",
            "witness",
            "accept",
            "--max-expire",
            "604800"
        ]));
        assert!(parses(&["zone", "witness", "raise", "home.arpa", "40"]));
        assert!(parses(&[
            "zone",
            "witness",
            "raise",
            "home.arpa",
            "40",
            "--max-expire",
            "3600"
        ]));
        assert!(parses(&["zone", "witness", "reset", "home.arpa"]));
        let raise = [
            "zone",
            "witness",
            "raise",
            "home.arpa",
            "40",
            "--old-serials",
        ];
        assert!(parses(&[&raise[..], &["10..39"]].concat()));
        assert!(
            parses(&[&raise[..], &["4294967295..3"]].concat()),
            "an arc across 0"
        );
        for bad in ["10", "10..", "..39", "10..x", "10-39", "10..4294967296"] {
            assert!(!parses(&[&raise[..], &[bad]].concat()), "{bad} is no arc");
        }
        assert!(
            !parses(&["zone", "witness", "raise", "home.arpa"]),
            "no serial"
        );
        assert!(!parses(&["zone", "witness", "reset"]), "no apex");
        assert!(
            !parses(&["zone", "witness", "list", "home.arpa"]),
            "list takes no apex"
        );
        let settle = ["zone", "journal", "settle-freeze", "home-arpa"];
        assert!(
            parses(&settle),
            "neither flag parses, and the command refuses it"
        );
        assert!(parses(&[&settle[..], &["--not-frozen"]].concat()));
        assert!(parses(&[&settle[..], &["--frozen-at", "7"]].concat()));
        assert!(
            parses(&[&settle[..], &["--not-frozen", "--frozen-at", "7"]].concat()),
            "both flags parse, and the command refuses them"
        );
        assert!(!parses(&[&settle[..], &["--frozen-at", "x"]].concat()));
    }

    /// `cache flush` takes a name or `--all`, not both and not neither, and `--below` goes with a
    /// name.
    #[test]
    fn a_flush_takes_a_name_or_all() {
        use clap::Parser as _;
        let parses = |words: &[&str]| {
            Args::try_parse_from(std::iter::once("tadoru").chain(words.iter().copied())).is_ok()
        };
        assert!(parses(&["cache", "flush", "example.com"]));
        assert!(parses(&["cache", "flush", "example.com", "--below"]));
        assert!(parses(&["cache", "flush", "--all"]));
        assert!(!parses(&["cache", "flush"]), "neither");
        assert!(!parses(&["cache", "flush", "example.com", "--all"]), "both");
        assert!(
            !parses(&["cache", "flush", "--all", "--below"]),
            "below with no name"
        );
        assert!(parses(&["cache", "show"]));
        assert!(parses(&[
            "cache", "show", "com", "--limit", "10", "--after", "a", "--json"
        ]));
    }
}
