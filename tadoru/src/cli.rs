//! `tadoru config`: changing the configuration from a shell.
//!
//! Editing the file directly works, and the watcher notices
//! (`05-file-watcher.md`). These subcommands remove two costs of doing that. A
//! mistake is found before the change reaches the server rather than after it is
//! saved. And a change goes in while the state root is held, so it cannot race
//! another writer.
//!
//! Nothing here writes a config file. Every change goes through
//! `ConfigManager::submit`, which is what keeps one writer, one audit log and one
//! revision sequence. Offline means "run the manager here", not "skip the
//! manager".
//!
//! See `docs/03-config-store-and-api/06-config-cli.md`.

use std::io::Read;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use config::list_import::{self, Pattern};
use config::{ConfigManager, Owner, Payload, Roots};

pub use dig::{DigArgs, dig};
pub use rewrite::{RewriteStore, rewrite};
pub use secret::{SecretCommand, secret};

mod blocklist_import;
mod dig;
mod restore_witness;
mod rewrite;
mod secret;
mod witness;
mod zone_change;
mod zone_merge;

/// What `tadoru config` can do.
#[derive(Debug, Clone, Subcommand)]
pub enum ConfigCommand {
    /// Check a file and say what is wrong, changing nothing.
    ///
    /// A running server checks `server.toml` and `node.toml` as it would apply them. Every other
    /// file, and every file where no server answers, is read alone.
    Validate {
        /// The file to check, as a path or as a config file's name.
        ///
        /// Its name decides how it is read, so a copy has to keep the name:
        /// `server.toml`, not `server.toml.new`. A bare name that is not in the
        /// current directory is looked for in the config root, which is what makes
        /// `tadoru config validate server.toml` mean the same file as
        /// `tadoru config edit server.toml`.
        file: PathBuf,
        /// Print the outcome as JSON, for a script.
        #[arg(long)]
        json: bool,
        /// Read the file alone, and ask no running server. For a file of another node, or a
        /// check that the configuration that runs must not decide.
        #[arg(long)]
        alone: bool,
    },
    /// Print the configuration that is running.
    Show {
        /// One setting, as `<file>.<setting>`, for example `server.max_retries`.
        /// The whole configuration when this is left out.
        setting: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Submit a file as a change, from a path or from standard input.
    Apply {
        /// The file to submit, or `-` for standard input.
        file: String,
        /// Which config file it becomes, when reading standard input.
        #[arg(long, value_name = "NAME")]
        as_file: Option<String>,
    },
    /// Open the file in `$EDITOR`, check what you save, and submit it.
    Edit {
        /// Which config file to edit, by name: `server.toml`.
        file: String,
    },
    /// Run an older revision's configuration again, as a new revision.
    ///
    /// This is the way out of a generation that no longer matches what was recorded
    /// for it: a start refuses one of those, so the API is not there to do it with.
    ///
    /// While the server runs, each run sends one key of its own, and sends the rollback
    /// again with it where an answer is lost, so a run makes one rollback at most. A
    /// new run has a new key, and makes a rollback of its own.
    Rollback {
        /// The revision whose content to run again.
        revision: u64,
    },
    /// Set aside a record of owed lists that does not read, so the watcher applies edits again.
    ///
    /// A record of the lists that a pass of the watcher owes, `pending-lists.toml` in the state
    /// root, that is damaged, too large, or of another history holds every edit of a file, so
    /// nothing writes over a list that it owed. This moves it aside under a name with the time,
    /// and changes nothing else. A list that it owed is then a file that no path source names, kept
    /// as a copy where a change writes over it. Run it with the server stopped.
    RecoverPending,
}

// The design is `04-blocking-and-first-deploy/01-blocklist-engine.md`. The doc comments below
// are what `--help` prints, so they carry no citation.
/// What `tadoru blocklist` can do.
///
/// An operator arriving from another server has a file of names, and typing them into TOML is
/// not a migration. These two commands are the file and the configuration, in both directions.
#[derive(Debug, Clone, Subcommand)]
pub enum BlocklistCommand {
    /// Read a file of names or of blocker patterns in, as one revision.
    ///
    /// `allow` and `block` read a plain list of names into the manual entries. `regex` reads a
    /// blocker regex list into the `[[regex]]` rules. A running server takes the import over its
    /// socket. With none, this takes the state root and writes the revision itself.
    Import {
        /// Where the lines go: one of the two name lists, or the pattern rules.
        #[arg(value_enum)]
        which: Place,
        /// The file to read, or `-` for standard input.
        file: String,
    },
    /// Write the manual entries out, one name per line, sorted.
    Export {
        /// Which list to write.
        #[arg(value_enum)]
        which: Which,
    },
    /// Say what every list is doing: what it serves, when it was read, and why a body was refused.
    Status {
        /// One list rather than every one of them.
        source: Option<String>,
    },
    /// Read one list now, whatever its interval says.
    Refresh {
        /// The id the configuration gave it.
        source: String,
    },
    /// Serve the body the continuity gate refused, named by the checksum the record shows.
    Accept {
        /// The id the configuration gave it.
        source: String,
        /// The checksum of the body to accept, as `status` shows it.
        #[arg(long)]
        checksum: String,
    },
}

/// Which of the two manual lists a command is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Which {
    /// The names this operator allows whatever a list says.
    Allow,
    /// The names this operator blocks whatever a list says.
    Block,
}

impl Which {
    /// The same list, as `config::list_import` names it.
    fn listed(self) -> list_import::Which {
        match self {
            Self::Allow => list_import::Which::Allow,
            Self::Block => list_import::Which::Block,
        }
    }
}

/// Where `import` puts what it reads.
///
/// Wider than `Which`, because a blocker regex list is a third kind of file and it lands in
/// the `[[regex]]` rules rather than in either name list. `export` keeps `Which`, so no
/// command takes a word it then refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Place {
    /// Names, into the entries this operator allows.
    Allow,
    /// Names, into the entries this operator blocks.
    Block,
    /// Blocker regex lines, into the `[[regex]]` rules.
    Regex,
}

impl Place {
    /// Where these lines land, as the report names it.
    fn named(self) -> &'static str {
        match self {
            Self::Allow => "allow list",
            Self::Block => "block list",
            Self::Regex => "pattern rules",
        }
    }
}

/// What `tadoru blocking` can do.
///
/// The switch is runtime state rather than configuration (`04-blocking-and-first-deploy/04-blocking-responses.md`).
/// It lives in the memory of a running server, so none of these has an offline form: a server
/// that is not running has no switch for a command to reach.
#[derive(Debug, Clone, Subcommand)]
pub enum BlockingCommand {
    /// Turn the switch off, for a while or until an `enable`, and print the three lines of
    /// `status`.
    Disable {
        /// How long to stay off, as a number and a unit: `10m`, `2h`, `600s`. Off until an
        /// `enable` with nothing said here. Bounded to 24 hours.
        duration: Option<String>,
    },
    /// Turn the switch on again, and print the three lines of `status`. This may not turn blocking
    /// on: while the setting `enabled` of `blocking.toml` is false, blocking stays off, and the
    /// third line says so.
    Enable,
    /// Print three lines: the switch and how much longer it is off, the setting `enabled` of
    /// `blocking.toml`, and whether blocking is in force.
    Status,
}

/// What an ACME command asks for.
#[derive(Debug, Clone, clap::Subcommand)]
pub enum AcmeCommand {
    /// Replace the key of the account at the ACME authority with a new one.
    ///
    /// It needs the server stopped, because the server's renewal task is the one writer of the
    /// account. It asks the authority of `acme_directory` in the configuration that is running.
    RotateAccountKey,
}

/// What a zone command asks for.
#[derive(Debug, Clone, clap::Subcommand)]
pub enum ZoneCommand {
    /// Print the TLSA record that matches a certificate, for a zone file.
    ///
    /// It reads the first certificate of a PEM file and prints one line of the master file. The
    /// defaults are `3 1 1`: the key of the server's own certificate, as a SHA-256 hash. A
    /// certificate that renews with the same key keeps the record valid.
    Tlsa {
        /// The PEM file that holds the certificate, first in the file.
        #[arg(value_name = "CERTIFICATE")]
        certificate: PathBuf,
        /// How a client uses the record. The command hashes the first certificate of the file, so
        /// for `dane-ta` or `pkix-ta` give the file of the issuing certificate.
        #[arg(long, value_enum, default_value = "dane-ee")]
        usage: crate::tlsa::Usage,
        /// Whether the data stands for the whole certificate or its public key.
        #[arg(long, value_enum, default_value = "spki")]
        selector: crate::tlsa::Selector,
        /// Whether the data is the selected bytes or a hash of them.
        #[arg(long, value_enum, default_value = "sha2-256")]
        matching: crate::tlsa::Matching,
        /// The port of the service.
        #[arg(long, default_value_t = 443)]
        port: u16,
        /// The transport of the service.
        #[arg(long, value_enum, default_value = "tcp")]
        protocol: crate::tlsa::Protocol,
        /// The host name. Without it the line starts with the two labels of the port, which a zone
        /// file completes with its origin.
        #[arg(long)]
        name: Option<String>,
    },
    /// Print a zone as a master file, as the running configuration holds it.
    ///
    /// It reads the active revision and takes no lock, so it works with the server running. BIND
    /// reads the text, and so does `zone import`. ANAME lines are the exception: this server alone
    /// reads them, and the command names them on standard error.
    Export {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
    },
    /// Make a zone from a master file, replace the records of a zone, or merge a file into them.
    ///
    /// For `--name` and `--replace`, the file must hold all the records of the zone, so an
    /// `$INCLUDE` in it is refused. A running server imports it over the socket. With no server, it
    /// takes the lock of the state root. `--merge` needs the server running.
    Import {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
        /// The name a new zone answers for, such as `home.arpa`.
        #[arg(long, value_name = "NAME", required_unless_present_any = ["replace", "merge", "replace_sets"])]
        name: Option<String>,
        /// With `--name`: how the server moves the serial of the new zone, written as `serial`
        /// of its `zone.toml`. Left out, `zones.serial` of `server.toml`.
        // clap lets a needed argument be missing where it conflicts with one given, so `requires`
        // alone lets `--replace --serial` through. The conflicts refuse it.
        #[arg(
            long,
            value_name = "SCHEME",
            requires = "name",
            conflicts_with_all = ["replace", "merge"],
            value_parser = clap::builder::PossibleValuesParser::new(config::zone_defaults::SERIAL_WORDS)
        )]
        serial: Option<String>,
        /// Replace the records of a zone that exists, rather than make a new one.
        #[arg(long, conflicts_with = "name")]
        replace: bool,
        /// Add the records of the file to a zone that exists, and keep its other records. It needs
        /// the server running.
        #[arg(long, conflicts_with_all = ["name", "replace"])]
        merge: bool,
        /// With `--merge`: each set that the file names ends as the file states it, so its other
        /// records leave the zone.
        // clap lets a needed argument be missing where it conflicts with one given, so
        // `requires = "merge"` alone lets `--replace --replace-sets` through, and the conflicts
        // refuse it. `--name` does not need to be given beside it, so the refusal of
        // `--replace-sets` alone names `--merge`.
        #[arg(long, requires = "merge", conflicts_with_all = ["name", "replace"])]
        replace_sets: bool,
        /// The master file, or `-` for standard input.
        #[arg(value_name = "FILE")]
        file: String,
    },
    /// Write the updates of the journal of a zone into its files now, as a new revision.
    ///
    /// The server makes such a checkpoint on its own, but not of a zone that the configuration
    /// lists as unmarked, which this binds to its files again, and not of a zone below its limits.
    /// While the server runs, the server makes it over the socket. With the server stopped, the
    /// command takes the state root itself.
    Checkpoint {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
    },
    /// Freeze a zone: write the updates of its journal into its files, and take no change that
    /// does not come from them, so its files can be edited by hand.
    ///
    /// While the server runs, it goes over the socket to the management API, which waits for the
    /// updates of the zone in the queue first. With the server stopped, it takes the state root.
    Freeze {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
    },
    /// Thaw a frozen zone: check the files of its directory, and make them the zone, so the
    /// changes that do not come from them are taken again.
    ///
    /// While the server runs, it goes over the socket to the management API. With the server
    /// stopped, it takes the state root.
    Thaw {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
        /// Where the records changed and the serial did not move, move it by the scheme of the
        /// zone, in the SOA line of `records.zone`, and keep the rest of the file as it is.
        #[arg(long)]
        serial_bump: bool,
    },
    /// List the zones of the running server: the id, the name, the state, the serial and the count
    /// of records of each.
    ///
    /// The state is `dynamic`, `frozen` with the time of the freeze, or `static`. Where a zone does
    /// not answer as usual, such as one turned off, the line says what it answers and why. It
    /// needs the server running, and goes over the socket to the management API.
    List {
        /// Print the answer of the server as JSON, one object for each zone.
        #[arg(long)]
        json: bool,
    },
    /// Print the records of a zone of the running server, one line of a master file each, with
    /// every update applied.
    ///
    /// A record that an `;off` line turns off prints as that line. It reads the records in pages,
    /// and where they change between two pages, it reads them again from the first. It needs the
    /// server running, and goes over the socket to the management API.
    Records {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
        /// Print the records as JSON: the answer of the server, with the records of every page in
        /// one list.
        #[arg(long)]
        json: bool,
    },
    /// Change the records of a zone of the running server in one step.
    ///
    /// You can add, remove, turn off and turn on records, set the lifetime of a set, replace a
    /// set, and set or clear the comment and the expiry time of a record. Give each option as often
    /// as you need. A record is a master file line with every name absolute, such as
    /// `"www.lab.test. 300 IN A 192.0.2.9"`.
    ///
    /// The command reads the version of the records first, and sends the change against it. If
    /// the zone changed in between, the server refuses the change. A line that the zone follows
    /// already changes nothing, so you can run the command again. It needs the server running,
    /// and goes over the socket to the management API.
    Change {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
        /// A record to add. A line with no lifetime takes the lifetime of its set.
        #[arg(long, value_name = "RECORD")]
        add: Vec<String>,
        /// A record to remove, with or without its lifetime.
        #[arg(long, value_name = "RECORD")]
        remove: Vec<String>,
        /// A record to turn off: the zone keeps it as an `;off` line and serves nothing of it.
        #[arg(long, value_name = "RECORD")]
        off: Vec<String>,
        /// A record turned off to serve again.
        #[arg(long, value_name = "RECORD")]
        on: Vec<String>,
        /// Set the lifetime of a whole set, such as `--ttl www.lab.test. A 600`.
        #[arg(long, num_args = 3, value_names = ["OWNER", "TYPE", "SECONDS"])]
        ttl: Vec<String>,
        /// Replace a whole set, such as `--replace www.lab.test. A`: each record of the set that no
        /// `--add`, `--remove`, `--off` or `--on` of this run names leaves the zone.
        #[arg(long, num_args = 2, value_names = ["OWNER", "TYPE"])]
        replace: Vec<String>,
        /// Set the comment of a record, such as `--comment "www.lab.test. A 192.0.2.9" "the web"`.
        #[arg(long, num_args = 2, value_names = ["RECORD", "TEXT"])]
        comment: Vec<String>,
        /// Clear the comment of a record.
        #[arg(long, value_name = "RECORD")]
        no_comment: Vec<String>,
        /// Set the time a record expires: seconds since 1970, or a time in UTC such as
        /// `2099-01-01T00:00:00Z`.
        #[arg(long, num_args = 2, value_names = ["RECORD", "TIME"])]
        expires: Vec<String>,
        /// Clear the expiry time of a record, so it stays.
        #[arg(long, value_name = "RECORD")]
        no_expires: Vec<String>,
    },
    /// Make a primary zone in the running server, with a `records.zone` of the defaults: the SOA
    /// record, and the NS record of one name server with its addresses where it is inside the zone.
    ///
    /// It needs the server running. A zone of that id that exists is refused, so where the answer
    /// of a create was lost, the refusal says that the create can have landed.
    Create {
        /// The id of the new zone, the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
        /// The name the zone answers for, such as `home.arpa`.
        #[arg(long, value_name = "NAME")]
        name: String,
        /// The name server of the NS record. Left out, `zones.name_server` of `server.toml`.
        #[arg(long, value_name = "HOST")]
        name_server: Option<String>,
        /// An address of the name server, where it is inside the zone. Give it once for each
        /// address.
        #[arg(long = "address", value_name = "ADDRESS")]
        addresses: Vec<std::net::IpAddr>,
    },
    /// Delete a zone from the running server: its directory in the configuration, in one revision.
    ///
    /// It needs the server running. A frozen zone is refused, so thaw it first. A zone that is not
    /// there is refused, so where the answer of a delete was lost, the refusal says that the delete
    /// can have landed.
    Delete {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
    },
    /// Turn a zone on in the running server: `enabled = true` in its `zone.toml`.
    ///
    /// It needs the server running. It sends the revision that it read, so a change that landed
    /// in between is refused rather than overwritten.
    Enable {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
    },
    /// Turn a zone off in the running server: `enabled = false` in its `zone.toml`. A zone turned
    /// off answers no name, and its names go to the next route.
    ///
    /// It needs the server running. It sends the revision that it read, so a change that landed
    /// in between is refused rather than overwritten.
    Disable {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
    },
    /// Make the journal of dynamic updates of a zone again, or cut it, where the server cannot use
    /// it, or state whether a zone was frozen.
    ///
    /// It needs the server stopped, because it writes the journal and `control.sqlite`.
    Journal {
        #[command(subcommand)]
        what: ZoneJournalCommand,
    },
    /// Read or write the serial witness: for the apex of each zone, the first and the last serial
    /// that the zone served, which keeps a serial from going back.
    ///
    /// Each command needs the server stopped, and takes the lock of the state root.
    Witness {
        #[command(subcommand)]
        what: ZoneWitnessCommand,
    },
    /// The zone clock, which the expiry sweep of a record reads.
    Clock {
        #[command(subcommand)]
        what: ZoneClockCommand,
    },
}

/// What a `zone clock` command asks for.
#[derive(Debug, Clone, clap::Subcommand)]
pub enum ZoneClockCommand {
    /// End a hold of the zone clock: trust the wall clock as it is, so a record past its expiry
    /// time goes at the next sweep.
    ///
    /// While the server runs, the server resumes its clock over the socket. With the server
    /// stopped, the command takes the state root and writes `aging.clock` itself. A wall clock
    /// that reads earlier than this build is refused.
    Resume,
}

/// The value of `--old-serials`: two serials, `A..B`, the arc from A forward to B (ADR-322).
fn old_serials(text: &str) -> Result<state::OldSerials, String> {
    let (first, last) = text
        .split_once("..")
        .ok_or_else(|| format!("{text} is no range of serials: write it as A..B"))?;
    let serial = |part: &str| {
        part.parse::<u32>()
            .map_err(|_| format!("{part} is no serial from 0 to 4294967295"))
    };
    Ok(state::OldSerials::new(serial(first)?, serial(last)?))
}

/// What a `zone witness` command asks for.
#[derive(Debug, Clone, clap::Subcommand)]
pub enum ZoneWitnessCommand {
    /// Print each row of the serial witness: the apex, the first and the last serial, whether it
    /// holds a digest, its state, its zone, its time and its largest EXPIRE, and the end of the
    /// whole-zone time of each apex that has one.
    ///
    /// It writes nothing, not even a log beside the file, and needs the server stopped.
    List,
    /// Write a row for each zone of the running revision that the serial witness stops as fenced
    /// or with a lost history, from the serial and the records of the zone now.
    ///
    /// A zone that it cannot write is named with its reason and its way out, the other zones are
    /// written, and the command exits 1. It changes nothing where no zone is stopped so.
    Accept {
        /// The largest SOA EXPIRE, in seconds, that a secondary of these zones can hold. Left
        /// out, the EXPIRE of the SOA of each zone. The server cannot check it.
        #[arg(long, value_name = "SECONDS")]
        max_expire: Option<u32>,
    },
    /// Write the row of one apex at a serial ahead of its row, with no digest.
    ///
    /// The serial must be ahead of the row, with one more serial still inside 2^31 from the first
    /// serial. The next start moves the zone at the apex past it.
    Raise {
        /// The apex, such as `home.arpa`.
        #[arg(value_name = "APEX")]
        apex: String,
        /// The serial to write, such as the serial that a secondary of the zone holds.
        #[arg(value_name = "SERIAL")]
        serial: u32,
        /// The largest SOA EXPIRE, in seconds, that a secondary of the apex can hold. Left out,
        /// the EXPIRE of the SOA of the zone at the apex. An apex that no zone holds needs it.
        #[arg(long, value_name = "SECONDS")]
        max_expire: Option<u32>,
        /// Every serial that a secondary of the apex can still hold of its old history, reachable
        /// or cut off, as `A..B`: from A forward to B. Incremental transfers of the apex then send
        /// differences again once the zone serves past them. Left out, every serial. The server
        /// cannot check it.
        #[arg(long, value_name = "A..B", value_parser = old_serials)]
        old_serials: Option<state::OldSerials>,
    },
    /// Start the history of one apex again on purpose: its first serial becomes its last serial.
    ///
    /// Where no zone holds the apex, the row goes. The command prints what a secondary of the apex
    /// needs after it.
    Reset {
        /// The apex, such as `home.arpa`.
        #[arg(value_name = "APEX")]
        apex: String,
    },
}

/// What a `zone journal` command asks for.
#[derive(Debug, Clone, clap::Subcommand)]
pub enum ZoneJournalCommand {
    /// Make the journal of a zone again, empty, where the server stops the zone for its journal.
    ///
    /// It runs on a zone that the server stops for its journal, and on a zone that no revision
    /// places its journal against, which serves its files and takes no update. The updates that
    /// the old journal held past the files of the zone are gone, and the command says how many it
    /// knows of. It moves the old file to `updates.jnl.replaced`, and decides no waiting update.
    Remake {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
    },
    /// Keep the whole frames of a damaged journal up to a point, and drop the rest.
    ///
    /// It runs on a zone that the server stops for its journal. The default point is the last
    /// good frame. The updates past the point are gone, and the command says how many it knows
    /// of. It moves the old file to `updates.jnl.replaced`, and decides no waiting update.
    Cut {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
        /// The last update to keep. The last good frame where it is left out.
        #[arg(long, value_name = "SEQUENCE")]
        at: Option<u64>,
    },
    /// State whether a zone that the server stops as `freeze-uncertain` was frozen, so that the
    /// next start serves it.
    ///
    /// Give exactly one of the two flags. The server cannot check what you state, so read it from
    /// what you did: a zone that you froze and did not thaw is frozen at the serial at the head of
    /// its journal.
    SettleFreeze {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
        /// State that no freeze stands. The command writes no frame into the journal.
        #[arg(long)]
        not_frozen: bool,
        /// State that the zone is frozen at this serial, the serial at the head of its journal.
        /// The command appends one freeze frame there. Where the journal ends in that freeze
        /// already, it writes no frame and records the statement alone.
        #[arg(long, value_name = "SERIAL")]
        frozen_at: Option<u32>,
    },
}

/// Run a zone command, and say what went wrong the way a person reads it.
///
/// `roots` is called only by the commands that read the configuration, so `zone tlsa` reads no
/// `bootstrap.toml`, and a damaged one does not stop it.
pub fn zone(
    command: ZoneCommand,
    roots: impl FnOnce() -> Result<Roots, String>,
) -> std::process::ExitCode {
    let (word, outcome) = match command {
        ZoneCommand::Tlsa {
            certificate,
            usage,
            selector,
            matching,
            port,
            protocol,
            name,
        } => {
            let request = crate::tlsa::Request {
                usage,
                selector,
                matching,
                port,
                protocol,
                name,
            };
            ("tlsa", tlsa(&certificate, &request))
        }
        ZoneCommand::Export { zone } => (
            "export",
            roots().and_then(|roots| export_zone(&roots, &zone)),
        ),
        ZoneCommand::Import {
            zone,
            name,
            serial,
            replace: _,
            merge,
            replace_sets,
            file,
        } => (
            "import",
            roots().and_then(|roots| match merge {
                true => zone_merge::zone_merge(&roots, &zone, replace_sets, &file),
                false => {
                    let serial = serial.as_deref().map(serial_scheme).transpose()?;
                    import_zone(&roots, &zone, name.as_deref(), serial, &file)
                }
            }),
        ),
        ZoneCommand::Checkpoint { zone } => (
            "checkpoint",
            roots().and_then(|roots| checkpoint_command(&roots, &zone)),
        ),
        ZoneCommand::Freeze { zone } => (
            "freeze",
            roots().and_then(|roots| match answering(&roots)? {
                Some(server) => freeze_online(&server, &zone),
                None => freeze_zone(&roots, &zone),
            }),
        ),
        ZoneCommand::Thaw { zone, serial_bump } => {
            let serial = if serial_bump {
                config::ThawSerial::Bump
            } else {
                config::ThawSerial::AsWritten
            };
            (
                "thaw",
                roots().and_then(|roots| match answering(&roots)? {
                    Some(server) => thaw_online(&server, &zone, serial),
                    None => thaw_zone(&roots, &zone, serial),
                }),
            )
        }
        ZoneCommand::List { json } => ("list", roots().and_then(|roots| list_zones(&roots, json))),
        ZoneCommand::Records { zone, json } => (
            "records",
            roots().and_then(|roots| zone_records(&roots, &zone, json)),
        ),
        ZoneCommand::Change {
            zone,
            add,
            remove,
            off,
            on,
            ttl,
            replace,
            comment,
            no_comment,
            expires,
            no_expires,
        } => (
            "change",
            roots().and_then(|roots| {
                let edits = zone_change::Edits::from_options(zone_change::Options {
                    add,
                    remove,
                    turn_off: off,
                    turn_on: on,
                    ttl,
                    replace,
                    comment,
                    no_comment,
                    expires,
                    no_expires,
                })?;
                zone_change::zone_change(&roots, &zone, &edits)
            }),
        ),
        ZoneCommand::Create {
            zone,
            name,
            name_server,
            addresses,
        } => (
            "create",
            roots().and_then(|roots| {
                create_zone(&roots, &zone, &name, name_server.as_deref(), &addresses)
            }),
        ),
        ZoneCommand::Delete { zone } => (
            "delete",
            roots().and_then(|roots| delete_zone(&roots, &zone)),
        ),
        ZoneCommand::Enable { zone } => (
            "enable",
            roots().and_then(|roots| turn_zone(&roots, &zone, true)),
        ),
        ZoneCommand::Disable { zone } => (
            "disable",
            roots().and_then(|roots| turn_zone(&roots, &zone, false)),
        ),
        ZoneCommand::Clock {
            what: ZoneClockCommand::Resume,
        } => (
            "clock resume",
            roots().and_then(|roots| match answering(&roots)? {
                Some(server) => resume_clock_online(&server),
                None => resume_clock(&roots),
            }),
        ),
        ZoneCommand::Journal {
            what: ZoneJournalCommand::Remake { zone },
        } => (
            "journal remake",
            roots()
                .and_then(|roots| remake_journal(&roots, &zone))
                .map(|said| print!("{said}")),
        ),
        ZoneCommand::Journal {
            what: ZoneJournalCommand::Cut { zone, at },
        } => (
            "journal cut",
            roots()
                .and_then(|roots| cut_journal(&roots, &zone, at))
                .map(|said| print!("{said}")),
        ),
        ZoneCommand::Journal {
            what:
                ZoneJournalCommand::SettleFreeze {
                    zone,
                    not_frozen,
                    frozen_at,
                },
        } => (
            "journal settle-freeze",
            // The flags first, so neither and both refuse before anything is read.
            config::stated_from_flags(not_frozen, frozen_at)
                .and_then(|stated| {
                    roots().and_then(|roots| witness::settle_freeze(&roots, &zone, stated))
                })
                .map(|said| print_lines(&said)),
        ),
        ZoneCommand::Witness { what } => {
            let word = match &what {
                ZoneWitnessCommand::List => "witness list",
                ZoneWitnessCommand::Accept { .. } => "witness accept",
                ZoneWitnessCommand::Raise { .. } => "witness raise",
                ZoneWitnessCommand::Reset { .. } => "witness reset",
            };
            (word, roots().and_then(|roots| witness::run(&roots, what)))
        }
    };
    match outcome {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("tadoru zone {word}: {problem}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// `zone tlsa`, which reads one certificate and no root.
fn tlsa(certificate: &Path, request: &crate::tlsa::Request) -> Result<(), String> {
    let pem = std::fs::read(certificate)
        .map_err(|error| format!("{}: {error}", certificate.display()))?;
    println!("{}", crate::tlsa::line(&pem, request)?);
    Ok(())
}

/// `zone export`: the zone at its head, as master file text on standard output
/// (`09-authoritative-zones/04-zone-files.md`).
///
/// The text goes to standard output alone. The ANAME warning and every note about where the text
/// comes from go to standard error ([`zone_text`]).
fn export_zone(roots: &Roots, zone: &str) -> Result<(), String> {
    let Exported {
        text,
        anames,
        notes,
    } = zone_text(roots, zone)?;
    // Written whole and checked, rather than through `print!`, which panics where the reader of a
    // pipe went away, as `head` does.
    let mut out = std::io::stdout().lock();
    std::io::Write::write_all(&mut out, text.as_bytes())
        .and_then(|()| std::io::Write::flush(&mut out))
        .map_err(|error| format!("standard output: {error}"))?;
    if !anames.is_empty() {
        eprintln!(
            "tadoru zone export: zone {zone} holds ANAME records at {}. This server reads those \
             lines, and another server refuses them",
            anames.join(", ")
        );
    }
    for note in notes {
        eprintln!("tadoru zone export: {note}");
    }
    Ok(())
}

/// What `zone export` prints: the text, the owners of the ANAME records in it, and the notes
/// for standard error about where the text comes from.
#[derive(Debug)]
struct Exported {
    text: String,
    anames: Vec<String>,
    notes: Vec<String>,
}

/// The text of `zone export`.
///
/// A running server answers first, because it serves the zone at its head: the command reads
/// `GET /api/zones/{id}/export` over the socket, which admits the user of the server and root
/// (ADR-087). A server that answers and refuses, as for a zone it does not hold or one it stops,
/// gives that answer, and the command reads nothing else. With no server on the socket, the lock
/// of the state root comes next, before any read of the state:
///
/// - With the lock free, the command takes it, so no append, no command and no restore lands
///   while it reads, and gives the zone at its head with its journal applied
///   ([`config::command::export::zone_at_head`]). A start of the server in that moment fails, so
///   standard error says that the export holds the lock.
/// - Where the lock is held and a server now answers, it started in between, and the command
///   asks it. Where no server answers, another command line holds the state root, and the
///   command refuses.
///
/// A state root that a restore did not finish is refused under the lock. The command runs as the
/// user of the server or as root, because the socket, the record of the revisions and the lock
/// admit them alone.
fn zone_text(roots: &Roots, zone: &str) -> Result<Exported, String> {
    let id = zone_id(zone)?;
    if let Some(server) = answering(roots)? {
        return zone_online(&server, &id);
    }
    if !roots.state.path.is_dir() {
        return Err("there is no configuration yet: nothing has been adopted".into());
    }
    // The lock with no create: run as root, a lock file that the export made would be root's,
    // and the user of the server could not take it again.
    match Owner::take_existing(&roots.state.path) {
        Ok(claim) => {
            restore_finished(roots)?;
            zone_at_head(roots, &id, &claim)
        }
        Err(state::StoreError::Owned { .. }) => match answering(roots)? {
            Some(server) => zone_online(&server, &id),
            None => Err(String::from(
                "the state root is locked and no server answers on the socket, so another \
                 command line holds it. Run this again once it ends",
            )),
        },
        Err(error) if !roots.state.path.join(state::owner::FILE).exists() => Err(error.to_string()),
        Err(error) => Err(format!(
            "{error}\n`tadoru zone export` runs as the user of the server or as root, as in \
             `sudo -u tadoru tadoru zone export {id}`"
        )),
    }
}

/// Refuse a state root that a restore started and did not finish: it holds part of one
/// installation and part of another, and the start refuses it too.
fn restore_finished(roots: &Roots) -> Result<(), String> {
    match state::backup::unfinished(&roots.state.path) {
        false => Ok(()),
        true => Err(format!(
            "a restore of this state root started and did not finish, so it holds part of one \
             installation and part of another. Finish the restore first. The mark is {}",
            state::backup::unfinished_path(&roots.state.path).display()
        )),
    }
}

/// The text of `zone export` under the lock of the state root, which `claim` holds: the zone at
/// its head, with its journal applied as the start applies it, and nothing written.
fn zone_at_head(roots: &Roots, id: &zone::ZoneId, claim: &Owner) -> Result<Exported, String> {
    let head = config::command::export::zone_at_head(roots, id, claim)
        .map_err(|error| error.to_string())?
        .ok_or("there is no configuration yet: nothing has been adopted")?;
    let revision = head.revision;
    let held = head
        .zone
        .ok_or_else(|| format!("revision {revision} holds no zone {id}"))?;
    let mut notes = vec![String::from(
        "this export holds the lock of the state root while it reads, so a start of the server \
         in this moment fails",
    )];
    if let Some(reason) = head.at_files {
        notes.push(format!(
            "zone {id} is at the files of revision {revision}, as the server serves it after a \
             start: {reason}"
        ));
    }
    if let Some(frozen) = head.frozen {
        notes.push(format!(
            "zone {id} is frozen at serial {}, so this is the zone at its freeze. An edit of its \
             files in the config root is not in it until the thaw",
            frozen.serial
        ));
    }
    if head.torn {
        notes.push(format!(
            "the journal of zone {id} ends in a torn append, and the export reads up to it"
        ));
    }
    Ok(zone_exported(&held, notes))
}

/// The text of `zone export` from the running server: the zone at its head, as it serves it
/// (`GET /api/zones/{id}/export`). An answer that is not a success is the refusal, with what the
/// server said. The owners of the ANAME records are read from the text, for the warning.
fn zone_online(server: &crate::socket::Running, id: &zone::ZoneId) -> Result<Exported, String> {
    let answer = asking(server.read(&format!("/api/zones/{id}/export")))?;
    if !answer.ok() {
        return Err(format!(
            "the running server answers {}: {}",
            answer.status,
            answer.problem()
        ));
    }
    let text = answer.body;
    let anames = aname_owners_in(&text);
    Ok(Exported {
        text,
        anames,
        notes: Vec::new(),
    })
}

/// The owners of the ANAME records in `text`, an export of a zone, for the warning of `zone
/// export`. It reads the lines as the export writes them: `$ORIGIN` first, then each record with
/// its owner relative to the apex, a lifetime where it differs from `$TTL`, the class and the
/// type. A line of a SOA after its first starts with blanks, and a directive or an `;off` line
/// holds no ANAME. A read of the whole zone would refuse an export past
/// [`zone::MAX_TEXT_BYTES`], which a zone that reads can give, and lose the warning with it.
/// Review found it.
fn aname_owners_in(text: &str) -> Vec<String> {
    let mut lines = text.lines();
    let Some(apex) = lines
        .next()
        .and_then(|line| line.strip_prefix("$ORIGIN "))
        .and_then(|origin| dns_proto::Name::from_text(origin.trim()))
    else {
        return Vec::new();
    };
    let mut owners: Vec<String> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for line in lines {
        if line.starts_with(char::is_whitespace) || line.starts_with(['$', ';']) {
            continue;
        }
        let mut words = line.split_ascii_whitespace();
        let Some(owner) = words.next() else {
            continue;
        };
        let mut rest = words.skip_while(|word| word.bytes().all(|byte| byte.is_ascii_digit()));
        if rest.next() != Some("IN") || rest.next() != Some("ANAME") {
            continue;
        }
        let absolute = match owner {
            "@" => apex.to_string(),
            absolute if absolute.ends_with('.') => absolute.to_owned(),
            relative if apex.is_root() => format!("{relative}."),
            relative => format!("{relative}.{apex}"),
        };
        if let Some(name) = dns_proto::Name::from_text(&absolute).map(|name| name.to_string())
            && seen.insert(name.clone())
        {
            owners.push(name);
        }
    }
    owners
}

/// `zone` as the text of `zone export`, with `notes`.
fn zone_exported(zone: &zone::Zone, notes: Vec<String>) -> Exported {
    Exported {
        text: zone.export(),
        anames: zone
            .anames()
            .iter()
            .map(|owner| owner.name().to_string())
            .collect(),
        notes,
    }
}

/// What `zone import` says where nothing answers on the socket and another command holds the
/// state root. A running server is asked over its socket instead (`import_online`).
const ZONE_IMPORT_WAY_OUT: &str = "Nothing answers on the socket, so another command holds it. \
                                   Wait for that command to finish, then run this again";

/// `zone import`: a new zone from a master file, or new records for a zone that exists, as one
/// revision.
///
/// `name` is the apex of a new zone. Without it, the zone exists and its records are replaced,
/// and every other master file of the zone goes, because the file holds all the records.
///
/// `serial` names the serial scheme of a new zone, which its `zone.toml` then holds as `serial`. A
/// scheme goes with `name` alone, because a replace keeps the `zone.toml` of the zone.
fn import_zone(
    roots: &Roots,
    zone: &str,
    name: Option<&str>,
    serial: Option<zone::SerialScheme>,
    from: &str,
) -> Result<(), String> {
    let id = zone_id(zone)?;
    if serial.is_some() && name.is_none() {
        return Err(String::from(
            "--serial goes with --name: a replace keeps the zone.toml of the zone",
        ));
    }
    if let Some(server) = answering(roots)? {
        return import_online(&server, &id, name, serial, from);
    }
    // A file is read before the lock is taken, and standard input after it, for the reasons
    // `import` of a blocklist gives.
    let limit = config::zone_import::MAX_IMPORT_BYTES;
    let (body, claim) = match from {
        "-" => {
            let claim = claim(roots, ZONE_IMPORT_WAY_OUT)?;
            let body = bounded_to(&mut std::io::stdin().lock(), "standard input", limit)?;
            (body, claim)
        }
        path => {
            let mut file =
                std::fs::File::open(Path::new(path)).map_err(|error| format!("{path}: {error}"))?;
            let body = bounded_to(&mut file, path, limit)?;
            (body, claim(roots, ZONE_IMPORT_WAY_OUT)?)
        }
    };
    let text = String::from_utf8(body)
        .map_err(|_| format!("{from} is not text, so it is no zone file"))?;

    let manager = open(roots)?;
    // What runs: the active generation, or the config root before the first one, which is the
    // base the write path itself takes then. Review found a first boot read as an empty set, so a
    // zone that the config root held was missing to `--replace` and new to `--name`.
    let revision = manager
        .generations()
        .current()
        .map_err(|error| error.to_string())?;
    let running = match revision {
        Some(revision) => manager
            .files_of(revision)
            .map_err(|error| error.to_string())?,
        None => config::command::read_set(&roots.config.path).map_err(|error| error.to_string())?,
    };
    // The files of the zone in the config root must be what runs, or this cannot tell which of the
    // two the operator means. An edit the server has not applied yet is one, and the import would
    // replace it. Review found `--name` writing over such a zone. The directory of the zone alone,
    // so a file elsewhere in the root does not stop an import, which review found too.
    if let Some(revision) = revision {
        let set = manager.generations().directory(revision);
        let mine =
            config::zones::parts_in_set(&set, &running, &id).map_err(|error| error.to_string())?;
        let checkout = config::zones::parts_in_root(&roots.config.path, &id)
            .map_err(|error| error.to_string())?;
        if mine != checkout {
            return Err(format!(
                "the files of zones/{id} in the config root are not what revision {revision} \
                 holds. The root holds an edit the server has not applied, or misses a revision \
                 the server has not written into it. Nothing was imported. Start the server, which \
                 settles the two, and import again"
            ));
        }
    }
    let directory = PathBuf::from(config::zones::DIR).join(id.as_str());
    let meta_path = directory.join(config::zones::META);
    let held = running.contains_key(&meta_path);

    let payload = match name {
        Some(name) => {
            if held {
                return Err(format!(
                    "zone {id} exists. Give --replace rather than --name to replace its records"
                ));
            }
            let apex = dns_proto::Name::from_text(name)
                .ok_or_else(|| format!("{name} is not a domain name"))?;
            let import = config::zone_import::Import::Make {
                name: name.to_owned(),
                serial,
            };
            config::check_file(&meta_path, &config::zone_import::meta_text(name, serial))
                .map_err(|error| error.to_string())?;
            imported(&id, apex, &text, from)?;
            let digest = config::zone_import::digest(text.as_bytes());
            let none = config::generation::Digests::new();
            let made = config::zone_import::payload(&id, &import, text, &digest, &none);
            made.ok_or_else(|| format!("the import of zone {id} makes no change"))?
        }
        None => {
            let Some((meta, _)) = running.get(&meta_path) else {
                return Err(format!(
                    "there is no zone {id} in the configuration. Give --name with the name it \
                     answers for to make it"
                ));
            };
            let meta = String::from_utf8_lossy(meta);
            let raw: config::raw::Zone =
                toml::from_str(&meta).map_err(|error| error.to_string())?;
            let apex = config::zones::validate_meta(&raw, &meta_path)
                .map_err(|error| error.to_string())?
                .apex()
                .clone();
            imported(&id, apex, &text, from)?;
            // The other master files of the zone go, because the file holds every record and no
            // line of it reads them. The files of the zone alone, with their digests.
            let held: config::generation::Digests = running
                .iter()
                .filter(|(path, _)| path.starts_with(&directory))
                .map(|(path, (bytes, _))| (path.clone(), config::zone_import::digest(bytes)))
                .collect();
            let digest = config::zone_import::digest(text.as_bytes());
            let replace = config::zone_import::Import::Replace;
            match config::zone_import::payload(&id, &replace, text, &digest, &held) {
                Some(payload) => payload,
                None => {
                    say(format_args!("zone {id} is unchanged"));
                    return Ok(());
                }
            }
        }
    };
    let applied = submit_payload(&manager, payload, None)?;
    drop(claim);
    // After the revision landed, so a closed standard output does not report it as a failure.
    say(format_args!("revision {applied}"));
    Ok(())
}

/// The serial scheme that `word` names, one of `config::zone_defaults::SERIAL_WORDS`.
fn serial_scheme(word: &str) -> Result<zone::SerialScheme, String> {
    [
        zone::SerialScheme::Increment,
        zone::SerialScheme::UnixTime,
        zone::SerialScheme::Date,
    ]
    .into_iter()
    .find(|scheme| config::zone_defaults::serial_word(*scheme) == word)
    .ok_or_else(|| {
        format!(
            "{word} is no serial scheme. Give one of {}",
            config::zone_defaults::SERIAL_WORDS.join(", ")
        )
    })
}

/// Read `text` as the records of zone `id` at `apex`, and say what is wrong where it does not
/// read, after `from`. An `$INCLUDE` gets its own refusal: the file it names is on the machine the
/// zone came from, and an imported file holds all its records (`config::zone_import::checked`).
fn imported(
    id: &zone::ZoneId,
    apex: dns_proto::Name<'static>,
    text: &str,
    from: &str,
) -> Result<(), String> {
    config::zone_import::checked(id, apex, text).map_err(|refused| format!("{from}, {refused}"))
}

/// How many times `zone import` sends its import to a running server, with its one key, where the
/// answer is lost or is a 503, which says that nothing is decided yet or that nothing was recorded.
const IMPORT_TRIES: usize = 4;

/// How long `zone import` waits before it sends its import again.
const IMPORT_PAUSE: std::time::Duration = std::time::Duration::from_secs(1);

/// `zone import` against a running server: `PUT /api/zones/{id}/import` with the text of the file
/// over the socket (ADR-150). With `name`, it makes the zone, and sends no `If-Match`. With no
/// `name`, it reads the zone first, and sends the entity tag of that read as `If-Match`, so the
/// records are not written over a change between the two.
///
/// Each run makes one random `Idempotency-Key`, and sends the import with it, with the same body
/// and the same `If-Match`, at each try. Where an answer is lost, or is a 503, it tries again, up
/// to `IMPORT_TRIES` times. A try after one that landed gets the answer of that one, so no try
/// writes over a change that landed after it, and a zone that exists is never this run's own.
/// Review found a retry that read the zone again, and wrote an import whose answer was lost over a
/// newer change.
fn import_online(
    server: &crate::socket::Running,
    id: &zone::ZoneId,
    name: Option<&str>,
    serial: Option<zone::SerialScheme>,
    from: &str,
) -> Result<(), String> {
    let limit = config::zone_import::MAX_IMPORT_BYTES;
    let body = match from {
        "-" => bounded_to(&mut std::io::stdin().lock(), "standard input", limit)?,
        path => {
            let mut file =
                std::fs::File::open(Path::new(path)).map_err(|error| format!("{path}: {error}"))?;
            bounded_to(&mut file, path, limit)?
        }
    };
    let text = String::from_utf8(body)
        .map_err(|_| format!("{from} is not text, so it is no zone file"))?;
    let route = format!("/api/zones/{id}/import");
    let (route, against) = match name {
        Some(name) => {
            dns_proto::Name::from_text(name)
                .ok_or_else(|| format!("{name} is not a domain name"))?;
            let scheme = serial.map_or_else(String::new, |scheme| {
                format!("&serial={}", config::zone_defaults::serial_word(scheme))
            });
            (format!("{route}?name={}{scheme}", query_text(name)), None)
        }
        None => {
            let read = asking(server.read(&format!("/api/zones/{id}")))?;
            if !read.ok() {
                return Err(import_refused(&read, id, from));
            }
            let Some(before) = read.tag else {
                return Err(format!(
                    "the server did not say which revision it read zone {id} at, so this cannot \
                     send the records against it"
                ));
            };
            (route, Some(before))
        }
    };
    let key = import_key()?;
    let mut last = String::new();
    for attempt in 0..IMPORT_TRIES {
        if attempt > 0 {
            std::thread::sleep(IMPORT_PAUSE);
        }
        match asking(server.change_keyed("PUT", &route, &text, against.as_deref(), &key)) {
            Ok(answer) if answer.status == 503 => {
                last = answer.problem();
                eprintln!(
                    "tadoru zone import: {last}. Sending it again with the same key, which answers \
                     what a try that landed got"
                );
            }
            Ok(answer) if !answer.ok() => return Err(import_refused(&answer, id, from)),
            Ok(answer) => {
                let revision = landed(&answer, "the zone was imported")?;
                say(format_args!("revision {revision}"));
                return Ok(());
            }
            Err(lost) => {
                eprintln!(
                    "tadoru zone import: {lost}. Sending it again with the same key, which answers \
                     what a try that landed got"
                );
                last = lost;
            }
        }
    }
    Err(format!(
        "the server gave no settled answer in {IMPORT_TRIES} tries, so the import can have landed. \
         `tadoru zone records {id}` shows what the zone serves. The last answer: {last}"
    ))
}

/// The `Idempotency-Key` of one run of `zone import`: 16 random bytes as hex digits, so no other
/// run, and no other caller, shares it.
fn import_key() -> Result<String, String> {
    random_key("zone-import")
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

/// What `zone import` says of a refusal of the server, with the note of what to do next. Each try
/// of a run sends one key, and a try after one that landed gets the answer of that one, so a
/// refusal is never of an import of this run that landed.
fn import_refused(answer: &crate::socket::Answer, id: &zone::ZoneId, from: &str) -> String {
    let said = answer.problem();
    let note = match (problem_type(answer).as_deref(), answer.status) {
        (Some("/problems/zone-exists"), _) => format!(
            "No try of this run made it. `tadoru zone records {id}` shows what it serves. Where it \
             is the zone you meant, give --replace rather than --name to replace its records"
        ),
        (Some("/problems/invalid-import"), _) => return format!("{from}, {}", answer.problem()),
        (Some("/problems/stale-revision"), _) => format!(
            "The configuration moved after this read zone {id}, and no try of this run landed. \
             Run this again, which reads the zone again"
        ),
        (Some("/problems/zone-frozen"), _) => format!(
            "A frozen zone takes its records from the configuration root: {}, then run `tadoru \
             zone thaw {id}`",
            put_in_root(id, from, "there")
        ),
        (_, 422) if said.contains("freeze the zone first") => format!(
            "No import replaces the records of a zone that takes updates. Run `tadoru zone freeze \
             {id}`, {}, then run `tadoru zone thaw {id}`",
            put_in_root(id, from, "in the configuration root")
        ),
        (_, 404) => format!(
            "There is no zone {id} to replace. Give --name with the name it answers for to make \
             it. Or {id} names a stub zone, which an import does not change"
        ),
        _ => return said,
    };
    format!("{said}. {note}")
}

/// How the file of an import goes into the configuration root as `zones/<id>/records.zone`,
/// `where`: a copy of the file, or, for `-`, the text that standard input gave, which this run read
/// and kept nowhere. Review found the way out saying to copy `-`.
fn put_in_root(id: &zone::ZoneId, from: &str, place: &str) -> String {
    let source = match from {
        "-" => "write the text that you sent on standard input",
        path => return format!("copy {path} to zones/{id}/records.zone {place}"),
    };
    format!("{source} to zones/{id}/records.zone {place}")
}

/// `text` as a value of a query: each octet that is not a letter, a digit, `.`, `-` or `_` as `%`
/// and two hex digits.
fn query_text(text: &str) -> String {
    text.bytes()
        .map(|octet| match octet {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' => {
                char::from(octet).to_string()
            }
            _ => format!("%{octet:02X}"),
        })
        .collect()
}

/// What `zone journal remake` says where the root is held.
const ZONE_JOURNAL_WAY_OUT: &str = "Stop the server, run this again, and start it afterwards";

/// What `zone freeze` says where nothing answers on the socket and another command holds the state
/// root. A running server is asked over its socket instead (`freeze_online`).
const ZONE_FREEZE_WAY_OUT: &str = "Nothing answers on the socket, so another command holds it. \
                                   Wait for that command to finish, then run this again";

/// What `zone thaw` says where nothing answers on the socket and another command holds the state
/// root. A running server is asked over its socket instead (`thaw_online`).
const ZONE_THAW_WAY_OUT: &str = "Nothing answers on the socket, so another command holds it. \
                                 Wait for that command to finish, then run this again";

/// The id of a command of the command line that `verb` names, for zone `id`: unique to the
/// nanosecond, so each run is a command of its own.
fn command_id_of(verb: &str, id: &zone::ZoneId, now: i64) -> Result<config::CommandId, String> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.subsec_nanos());
    config::CommandId::new(format!("zone-{verb}:{id}:{now}.{nanos:09}"))
        .ok_or_else(|| format!("could not name the command that records the {verb}"))
}

/// `zone thaw`: thaw a zone with the server stopped, and say where it stands
/// (`09-authoritative-zones/06-freeze-thaw.md`).
fn thaw_zone(roots: &Roots, zone: &str, serial: config::ThawSerial) -> Result<(), String> {
    let id = zone_id(zone)?;
    let _claim = claim(roots, ZONE_THAW_WAY_OUT)?;
    let manager = open(roots)?;
    let now = state::backup::now();
    let origin = config::ChangeOrigin::Api { user: whoami() };
    let thawed = manager
        .thaw(&id, command_id_of("thaw", &id, now)?, origin, now, serial)
        .map_err(|error| error.to_string())?;
    thaw_said(&id, thawed)
}

/// What `zone thaw` says of the thaw of zone `id`: success where the journal holds the thaw, and a
/// failure where the revision commits it and the start has to write it.
fn thaw_said(id: &zone::ZoneId, thawed: config::Thaw) -> Result<(), String> {
    match thawed {
        config::Thaw::Made(applied) => {
            println!(
                "thawed zone {id} as revision {}. Its files serve, and it takes updates again. \
                 Start the server",
                applied.revision
            );
            Ok(())
        }
        config::Thaw::NotFrozen => Err(format!(
            "zone {id} is not frozen, so there is nothing to thaw, and this run wrote nothing"
        )),
        config::Thaw::Unfinished { applied, why } => Err(format!(
            "revision {} thaws zone {id}, and the thaw could not be written to its journal \
             ({why}). The zone does not serve, and no other change of the configuration comes \
             before the next start, which writes the thaw. Start the server",
            applied.revision
        )),
    }
}

/// What `zone checkpoint` says where nothing answers on the socket and another command holds the
/// state root.
const ZONE_CHECKPOINT_WAY_OUT: &str = "Nothing answers on the socket, so another command holds \
                                       it. Wait for that command to finish, then run this again";

/// `zone checkpoint`, by whether a server answers on the socket: the server makes the checkpoint
/// where one runs, and the command takes the state root itself where none does.
fn checkpoint_command(roots: &Roots, zone: &str) -> Result<(), String> {
    match answering(roots)? {
        Some(server) => checkpoint_online(&server, zone),
        None => checkpoint_zone(roots, zone),
    }
}

/// How many times `zone checkpoint` asks a running server again, under the same key, where the
/// answer is lost or says that the checkpoint has not settled. Each try waits up to the write
/// timeout of the server, so this covers a checkpoint of a large zone (`benchmarks.md`).
const CHECKPOINT_TRIES: usize = 12;

/// How long `zone checkpoint` waits before it asks again, where the server has too many changes
/// waiting.
const CHECKPOINT_PAUSE: std::time::Duration = std::time::Duration::from_secs(2);

/// `zone checkpoint` against a server that is running: `POST /api/zones/{id}/checkpoint` over the
/// socket, whose kernel's word proves an operator (ADR-098). It sends an `Idempotency-Key` of its
/// own run and no `If-Match`. Where the answer is lost, or says `still-writing`, it asks again
/// with the same key, so the server answers what the first try did and makes no second
/// checkpoint. It says whether the new file kept the layout of the old one.
fn checkpoint_online(server: &crate::socket::Running, zone: &str) -> Result<(), String> {
    let id = zone_id(zone)?;
    // One key for this run: the process and the time name it, so two runs never share one.
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let key = format!(
        "zone-checkpoint:{}:{}.{:09}",
        std::process::id(),
        since.as_secs(),
        since.subsec_nanos()
    );
    let route = format!("/api/zones/{id}/checkpoint");
    let mut last = String::new();
    for _ in 0..CHECKPOINT_TRIES {
        match asking(server.change_keyed("POST", &route, "", None, &key)) {
            Ok(answer) if answer.status == 503 && answer.body.contains("still-writing") => {
                eprintln!(
                    "tadoru zone checkpoint: the server has not settled the checkpoint yet. \
                     Asking again with the same key"
                );
                last = answer.problem();
            }
            // The tries before wait for the lock of the server and hold its places for changes,
            // so this waits before it asks again, with the same key. Review found it giving up
            // here and losing the key.
            Ok(answer) if answer.status == 503 && answer.body.contains("too-many-changes") => {
                eprintln!(
                    "tadoru zone checkpoint: the server has too many changes waiting. Asking \
                     again with the same key in a moment"
                );
                last = answer.problem();
                std::thread::sleep(CHECKPOINT_PAUSE);
            }
            Ok(answer) if !answer.ok() => return Err(answer.problem()),
            Ok(answer) => return checkpoint_answered(&id, &answer),
            Err(lost) => {
                eprintln!(
                    "tadoru zone checkpoint: {lost}. Asking again with the same key, which \
                     answers what the first try did"
                );
                last = lost;
            }
        }
    }
    Err(format!(
        "the server gave no settled answer in {CHECKPOINT_TRIES} tries, so the checkpoint can \
         have landed, under the key {key}. `tadoru zone list` shows the revision that runs. A \
         new run of this command sends a key of its own, and a checkpoint that it makes changes \
         no answer. The last answer: {last}"
    ))
}

/// What `zone checkpoint` prints for the answer of a running server.
fn checkpoint_answered(id: &zone::ZoneId, answer: &crate::socket::Answer) -> Result<(), String> {
    let done = serde_json::from_str::<serde_json::Value>(&answer.body).ok();
    let field = |name: &str| done.as_ref().and_then(|done| done.get(name).cloned());
    let result = field("result").and_then(|result| result.as_str().map(str::to_owned));
    let revision = field("revision").and_then(|revision| revision.as_u64());
    let text = field("text").and_then(|text| text.as_str().map(str::to_owned));
    match (result.as_deref(), revision) {
        (Some("made"), Some(revision)) => {
            println!(
                "checkpointed zone {id} as revision {revision}. Its files hold the updates of its \
                 journal"
            );
            if text.as_deref() == Some("export") {
                println!(
                    "The new records.zone of zone {id} is the export of the zone, so it keeps the \
                     comment of each record and drops the other comments and the layout of the old \
                     file. The revisions before {revision} \
                     keep the old text"
                );
            }
        }
        (Some("already"), Some(revision)) => println!(
            "zone {id} is at its files already in revision {revision}, and the server wrote \
             nothing"
        ),
        _ => {
            return Err(format!(
                "the server answered {} and said nothing about a revision, so this cannot say \
                 whether the zone is at its files: {}",
                answer.status,
                answer.body.trim()
            ));
        }
    }
    Ok(())
}

/// `zone checkpoint`: write the updates of the journal of a zone into its files as a revision, with
/// the server stopped (`09-authoritative-zones/05-dynamic-updates.md`).
///
/// It refuses a state root that a restore did not finish, and every state that
/// [`config::ConfigManager::checkpoint_with_server_stopped`] refuses. That serves the running
/// revision first, as the next start serves it and with nothing written, so the checkpoint counts
/// the room that the other zones with updates leave, and keeps the layout of the file where it
/// fits (ADR-096). The audit records the user who ran it.
fn checkpoint_zone(roots: &Roots, zone: &str) -> Result<(), String> {
    let id = zone_id(zone)?;
    let _claim = claim(roots, ZONE_CHECKPOINT_WAY_OUT)?;
    restore_finished(roots)?;
    let live = std::sync::Arc::new(config::Live::starting());
    let manager = open(roots)?.with_live(live);
    let origin = config::ChangeOrigin::Api { user: whoami() };
    let done = manager
        .checkpoint_with_server_stopped(&id, origin, state::backup::now())
        .map_err(|error| error.to_string())?;
    for line in checkpoint_said(&id, &done) {
        println!("{line}");
    }
    Ok(())
}

/// What `zone checkpoint` prints for `done`, line by line. A checkpoint that wrote the export says
/// that the comments of the file are gone, and why where the running revision did not serve.
fn checkpoint_said(id: &zone::ZoneId, done: &config::StoppedCheckpoint) -> Vec<String> {
    match &done.checkpointed {
        config::Checkpointed::Already { revision } => vec![format!(
            "zone {id} is at its files already in revision {revision}, and this run wrote nothing"
        )],
        config::Checkpointed::Made(applied) => {
            let mut lines = vec![format!(
                "checkpointed zone {id} as revision {}. Its files hold the updates of its journal. \
                 Start the server",
                applied.revision
            )];
            if let Some(reason) = &done.unserved {
                lines.push(format!(
                    "The running revision did not serve here ({reason}), so the checkpoint did \
                     not know the room that the other zones leave"
                ));
            }
            if !done.layout_kept {
                lines.push(format!(
                    "The new records.zone of zone {id} is the export of the zone, so it keeps the \
                     comment of each record and drops the other comments and the layout of the old \
                     file. The revisions before {} keep the old text",
                    applied.revision
                ));
            }
            lines
        }
    }
}

/// `zone freeze`: freeze a zone with the server stopped, and say where it stands
/// (`09-authoritative-zones/06-freeze-thaw.md`).
fn freeze_zone(roots: &Roots, zone: &str) -> Result<(), String> {
    let id = zone_id(zone)?;
    let _claim = claim(roots, ZONE_FREEZE_WAY_OUT)?;
    let manager = open(roots)?;
    let now = state::backup::now();
    let origin = config::ChangeOrigin::Api { user: whoami() };
    match manager
        .freeze(&id, command_id_of("freeze", &id, now)?, origin, now)
        .map_err(|error| error.to_string())?
    {
        config::Freeze::Made(frozen) => println!(
            "froze zone {id} at serial {}. Edit its files, then thaw it with `tadoru zone thaw \
             {id}`. Until then it takes no change that does not come from its files. Start the \
             server",
            frozen.serial
        ),
        config::Freeze::Already(frozen) => println!(
            "zone {id} is frozen already, at serial {}, and this run wrote nothing",
            frozen.serial
        ),
    }
    Ok(())
}

/// What `zone clock resume` says where nothing answers on the socket and another command holds the
/// state root.
const ZONE_CLOCK_WAY_OUT: &str = "Nothing answers on the socket, so another command holds it. \
                                  Wait for that command to finish, then run this again";

/// `zone clock resume` with the server stopped: the lock of the state root, then the resume of the
/// file (task 18 of `11-console-parity/01-zone-editing.md`). The gate is the floor of this build
/// alone, which is the one verdict that refuses a resume.
fn resume_clock(roots: &Roots) -> Result<(), String> {
    let _claim = claim(roots, ZONE_CLOCK_WAY_OUT)?;
    let sample = config::zone_clock::Reading::now();
    let gate = match sample.reading().wall() < crate::clock::floor() {
        true => tadoru_core::Clock::Wrong,
        false => tadoru_core::Clock::Assumed,
    };
    let resumed = config::zone_clock::resume_stopped(&roots.state.path, sample, gate)
        .map_err(|refused| resume_refused(&refused))?;
    println!("{}", resumed_line(resumed.held_before));
    Ok(())
}

/// `zone clock resume` against a server that is running: `POST /api/zone-clock/resume` over the
/// socket, whose kernel's word proves an operator (ADR-334 point 7).
fn resume_clock_online(server: &crate::socket::Running) -> Result<(), String> {
    let answer = asking(server.change("POST", "/api/zone-clock/resume", "", None))?;
    if !answer.ok() {
        return Err(answer.problem());
    }
    let held_before = serde_json::from_str::<serde_json::Value>(&answer.body)
        .ok()
        .and_then(|resumed| resumed.get("held_before")?.as_bool())
        .ok_or_else(|| {
            format!(
                "the server answered {} and did not say whether a hold ended: {}",
                answer.status,
                answer.body.trim()
            )
        })?;
    println!("{}", resumed_line(held_before));
    Ok(())
}

/// The line of a resume that ended a hold, or found none.
fn resumed_line(held_before: bool) -> &'static str {
    match held_before {
        true => "resumed the zone clock: it trusts the wall clock now, and holds no record back",
        false => "the zone clock was not held, and it trusts the wall clock now",
    }
}

/// The words of a refused resume with the server stopped.
fn resume_refused(refused: &config::zone_clock::ResumeRefused) -> String {
    use config::zone_clock::ResumeRefused;
    match refused {
        ResumeRefused::Unwritten(error) => format!("{}\n{}", error.still_held(), error.error()),
        ResumeRefused::Unfinished(error) => format!(
            "the resume is written, and {}\n{}",
            error.clear_detail(),
            error.error()
        ),
        other => other.to_string(),
    }
}

/// `zone freeze`, against a server that is running: `POST /api/zones/{id}/freeze` over the socket,
/// whose kernel's word proves an operator (ADR-087). The server waits for the updates of the zone in
/// its queue first. A freeze of a frozen zone is refused there, and the refusal says that a freeze
/// sent before can have landed, so this fails with it rather than saying that nothing was written.
fn freeze_online(server: &crate::socket::Running, zone: &str) -> Result<(), String> {
    let id = zone_id(zone)?;
    let answer = asking(server.change("POST", &format!("/api/zones/{id}/freeze"), "", None))?;
    if !answer.ok() {
        return Err(answer.problem());
    }
    let serial = serde_json::from_str::<serde_json::Value>(&answer.body)
        .ok()
        .and_then(|frozen| frozen.get("serial")?.as_u64())
        .ok_or_else(|| {
            format!(
                "the server answered {} and said nothing about a serial, so this cannot say \
                 whether the zone is frozen: {}",
                answer.status,
                answer.body.trim()
            )
        })?;
    println!(
        "froze zone {id} at serial {serial}. Edit its files in the configuration root, then thaw it \
         with `tadoru zone thaw {id}`. Until then it takes no change that does not come from its \
         files"
    );
    Ok(())
}

/// `zone thaw`, against a server that is running: `POST /api/zones/{id}/thaw` over the socket, with
/// `serial_bump` where it is asked for. A thaw of a zone that is not frozen is refused there, and
/// the refusal says that a thaw sent before can have landed.
fn thaw_online(
    server: &crate::socket::Running,
    zone: &str,
    serial: config::ThawSerial,
) -> Result<(), String> {
    let id = zone_id(zone)?;
    let body = match serial {
        config::ThawSerial::Bump => r#"{"serial_bump": true}"#,
        config::ThawSerial::AsWritten => "",
    };
    let answer = asking(server.change("POST", &format!("/api/zones/{id}/thaw"), body, None))?;
    if !answer.ok() {
        return Err(answer.problem());
    }
    let Some(revision) = revision_of(&answer.body) else {
        return Err(format!(
            "the server answered {} and said nothing about a revision, so this cannot say whether \
             the zone is thawed: {}",
            answer.status,
            answer.body.trim()
        ));
    };
    println!(
        "thawed zone {id} as revision {revision}. Its files serve, and it takes updates again"
    );
    Ok(())
}

/// The server that `tadoru zone <word>` works on, or what to say where none answers on the socket.
/// The command works on the zones of the running server, so with no server it does nothing.
fn zone_server(roots: &Roots, word: &str) -> Result<crate::socket::Running, String> {
    answering(roots)?.ok_or_else(|| {
        format!(
            "no server is answering on {}, and `tadoru zone {word}` works on the zones of the \
             running server. Start the server, then run this again",
            roots.runtime.path.join(crate::socket::SOCKET).display()
        )
    })
}

/// The type of the problem document that `answer` carries, such as `/problems/zone-exists`.
fn problem_type(answer: &crate::socket::Answer) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(&answer.body)
        .ok()?
        .get("type")?
        .as_str()
        .map(str::to_owned)
}

/// The revision that a change that the server took landed as. An answer that names none says that
/// this cannot tell whether `what`.
fn landed(answer: &crate::socket::Answer, what: &str) -> Result<u64, String> {
    revision_of(&answer.body).ok_or_else(|| {
        format!(
            "the server answered {} and said nothing about a revision, so this cannot say whether \
             {what}. `tadoru zone list` shows the zones as they stand: {}",
            answer.status,
            answer.body.trim()
        )
    })
}

/// What `tadoru zone <word>` says where the server refused a change of zone `id`: the words of the
/// server, and a note for the refusals that a change sent before, whose answer was lost, can
/// cause, or that the server gives while it writes (ADR-087 point 3). These commands send no
/// `Idempotency-Key`, so the advice of the server to send the same key again does not apply.
fn zone_refused(answer: &crate::socket::Answer, word: &str, id: &zone::ZoneId) -> String {
    let said = answer.problem();
    let stub = format!(
        "Or {id} names a stub zone, which `tadoru zone {word}` does not make: `tadoru zone \
         delete` deletes one, and `tadoru zone enable` and `disable` turn one on and off"
    );
    let note = match (problem_type(answer).as_deref(), answer.status) {
        (Some("/problems/zone-exists"), _) => format!(
            "A create of zone {id} sent before can have landed: `tadoru zone list` shows the \
             zone. {stub}"
        ),
        // This server deletes a stub as it deletes a zone, so its 404 of a delete names neither.
        // An older server answers a stub with a 404 that says so, and keeps the note of a stub.
        (_, 404) if word == "delete" && !said.contains("is a stub zone") => format!(
            "A delete of zone {id} sent before can have landed: `tadoru zone list` shows the \
             zones that are left"
        ),
        (_, 404) => format!(
            "A delete of zone {id} sent before can have landed: `tadoru zone list` shows the \
             zones that are left. {stub}"
        ),
        (Some("/problems/stale-revision"), _) => format!(
            "The configuration moved after this read zone {id}, and a `tadoru zone {word}` sent \
             before can have landed. Run this again, which reads the zone again"
        ),
        (Some("/problems/still-writing"), _) => String::from(
            "This command sends no Idempotency-Key, so a key does not give its outcome. The \
             change can have landed: `tadoru zone list` shows whether it did, and where it did \
             not, run this again",
        ),
        (Some("/problems/configuration-moving"), _) => String::from(
            "Nothing was applied. `tadoru zone list` shows the zones as they stand, and running \
             this again sends the change again",
        ),
        _ => return said,
    };
    format!("{said}. {note}")
}

/// `zone list`: the zones of the running server (`GET /api/zones`), one line each, or the answer
/// as JSON.
fn list_zones(roots: &Roots, json: bool) -> Result<(), String> {
    let server = zone_server(roots, "list")?;
    let answer = asking(server.read("/api/zones"))?;
    if !answer.ok() {
        return Err(format!(
            "the running server answers {}: {}",
            answer.status,
            answer.problem()
        ));
    }
    if json {
        println!("{}", answer.body.trim());
        return Ok(());
    }
    let rows: Vec<serde_json::Value> = serde_json::from_str(&answer.body)
        .map_err(|error| format!("the list of zones is not JSON this build reads: {error}"))?;
    print!("{}", zone_lines(&rows));
    Ok(())
}

/// The lines of `zone list`, from the rows of `GET /api/zones`: the id, the name, the kind, the
/// state, the serial and the count of records, in columns, and what a zone answers where it is not
/// served as usual. A frozen zone gives the time of its freeze in UTC. A row with no serial and no
/// count, such as a stub zone, leaves those columns empty.
fn zone_lines(rows: &[serde_json::Value]) -> String {
    if rows.is_empty() {
        return String::from("no zone\n");
    }
    let text = |row: &serde_json::Value, key: &str| {
        row.get(key)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let count =
        |row: &serde_json::Value, key: &str| row.get(key).and_then(serde_json::Value::as_u64);
    let cells: Vec<[String; 6]> = rows
        .iter()
        .map(|row| {
            let state = match (text(row, "state").as_str(), row.get("frozen_since")) {
                ("frozen", Some(since)) => match since.as_i64() {
                    Some(since) => format!("frozen since {}", when(since)),
                    None => String::from("frozen"),
                },
                (state, _) => state.to_owned(),
            };
            let serial =
                count(row, "serial").map_or_else(String::new, |serial| format!("serial {serial}"));
            let records = match (count(row, "records"), count(row, "records_off")) {
                (Some(1), off) => records_off("1 record", off),
                (Some(records), off) => records_off(&format!("{records} records"), off),
                (None, _) => String::new(),
            };
            [
                text(row, "id"),
                text(row, "name"),
                text(row, "kind"),
                state,
                serial,
                records,
            ]
        })
        .collect();
    let mut widths = [0; 6];
    for row in &cells {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let mut lines = String::new();
    for (row, cell) in rows.iter().zip(&cells) {
        let mut line = String::new();
        for (width, text) in widths.iter().zip(cell) {
            line.push_str(&format!("{text:<width$}  "));
        }
        if let Some(serving) = row.get("serving").and_then(serde_json::Value::as_str) {
            line.push_str(&format!("{serving}: {}", text(row, "reason")));
        }
        lines.push_str(line.trim_end());
        lines.push('\n');
    }
    lines
}

/// How many times `zone records` reads the records again from the first page, where they changed
/// between two pages.
const RECORDS_READS: usize = 3;

/// `zone records`: the records of a zone of the running server (`GET /api/zones/{id}/records`), in
/// pages, one line each, or the answer as JSON with the records of every page in one list.
fn zone_records(roots: &Roots, zone: &str, json: bool) -> Result<(), String> {
    let id = zone_id(zone)?;
    let server = zone_server(roots, "records")?;
    let read = read_records(&server, &id)?;
    let text = match json {
        true => format!("{read}\n"),
        false => record_lines(&read),
    };
    // Written whole and checked, rather than through `print!`, which panics where the reader of a
    // pipe went away, as `head` does. That reader read what it wanted, so it is no failure.
    let mut out = std::io::stdout().lock();
    match std::io::Write::write_all(&mut out, text.as_bytes())
        .and_then(|()| std::io::Write::flush(&mut out))
    {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(format!("standard output: {error}")),
    }
}

/// Every page of the records of zone `id`, as one answer: the zone, the version that every page
/// came from, and the records of all of them. Each page after the first names the version of the
/// first, so the pages come from the same records. Where the server answers that the version
/// moved, the read starts again from the first page, [`RECORDS_READS`] times at most.
fn read_records(
    server: &crate::socket::Running,
    id: &zone::ZoneId,
) -> Result<serde_json::Value, String> {
    'reads: for _ in 0..RECORDS_READS {
        let mut records: Vec<serde_json::Value> = Vec::new();
        let mut version: Option<String> = None;
        let mut from = 0;
        loop {
            let path = match &version {
                None => format!("/api/zones/{id}/records"),
                Some(version) => format!("/api/zones/{id}/records?from={from}&version={version}"),
            };
            let answer = asking(server.read(&path))?;
            if answer.status == 409
                && problem_type(&answer).as_deref() == Some("/problems/version-moved")
            {
                continue 'reads;
            }
            if !answer.ok() {
                return Err(records_refused(server, &answer, id));
            }
            let page: serde_json::Value = serde_json::from_str(&answer.body).map_err(|error| {
                format!("a page of records is not JSON this build reads: {error}")
            })?;
            let said = page
                .get("version")
                .and_then(serde_json::Value::as_str)
                .filter(|said| {
                    !said.is_empty() && said.bytes().all(|byte| byte.is_ascii_alphanumeric())
                })
                .ok_or_else(|| {
                    String::from("a page of records names no version that this build reads")
                })?;
            if version.as_deref().is_some_and(|version| version != said) {
                continue 'reads;
            }
            version = Some(said.to_owned());
            // Each record a text and a flag, or the page is not one this build reads: printing part
            // of a zone as if it were all of it is worse than no answer.
            let lines = page
                .get("records")
                .and_then(serde_json::Value::as_array)
                .filter(|lines| {
                    lines.iter().all(|line| {
                        line.get("record").is_some_and(serde_json::Value::is_string)
                            && line.get("off").is_some_and(serde_json::Value::is_boolean)
                    })
                })
                .ok_or_else(|| {
                    String::from(
                        "a page of records holds no list of records, each a text and a flag, that \
                         this build reads",
                    )
                })?;
            records.extend(lines.iter().cloned());
            let next = match page.get("next") {
                None => None,
                Some(next) => Some(next.as_u64().ok_or_else(|| {
                    format!("a page of records names {next} as its next page, which is no place")
                })?),
            };
            match next {
                // Ahead of this page, or the read would never end.
                Some(next) if next > from => from = next,
                Some(next) => {
                    return Err(format!(
                        "the page that starts at record {from} names record {next} as the start \
                         of the next, which is not ahead of it"
                    ));
                }
                None => {
                    return Ok(serde_json::json!({
                        "zone": id.as_str(),
                        "version": version,
                        "records": records,
                    }));
                }
            }
        }
    }
    Err(format!(
        "the version of the records of zone {id} moved while this read them, {RECORDS_READS} \
         times. Run this again"
    ))
}

/// What `zone records` says where the server refused a page. A zone that the server does not
/// hold with records can be a stub zone, which the read of the zone tells.
fn records_refused(
    server: &crate::socket::Running,
    answer: &crate::socket::Answer,
    id: &zone::ZoneId,
) -> String {
    let said = format!(
        "the running server answers {}: {}",
        answer.status,
        answer.problem()
    );
    if answer.status != 404 {
        return said;
    }
    let kind = asking(server.read(&format!("/api/zones/{id}")))
        .ok()
        .filter(crate::socket::Answer::ok)
        .and_then(|read| serde_json::from_str::<serde_json::Value>(&read.body).ok())
        .and_then(|row| row.get("kind")?.as_str().map(str::to_owned));
    let servers = "its servers are in the files of its directory under `zones/` in the \
                   configuration root";
    match kind.as_deref() {
        Some("stub") => {
            format!("zone {id} is a stub zone, which holds no records of its own: {servers}")
        }
        // A server that lists no stub answers 404 for one as for no zone, so the refusal keeps
        // both, as the other zone commands do.
        _ => format!(
            "{said}. Or {id} names a stub zone, which holds no records of its own: {servers}. \
             `tadoru zone list` shows the zones of the running server"
        ),
    }
}

/// The lines of `zone records`, from the records that [`read_records`] gives: each record as the
/// server writes it, and a record turned off as its `;off` line. A record with a time ends with
/// `; changed <time>` in UTC.
fn record_lines(read: &serde_json::Value) -> String {
    let mut lines = String::new();
    for record in read
        .get("records")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        let text = record
            .get("record")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if record.get("off").and_then(serde_json::Value::as_bool) == Some(true) {
            lines.push_str(";off ");
        }
        lines.push_str(text);
        // The time of the last change on this server, as a comment that a master file ignores.
        if let Some(seconds) = record
            .get("modified_at")
            .and_then(serde_json::Value::as_u64)
            && let Some(at) =
                std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(seconds))
        {
            lines.push_str(&format!(" ; changed {}", config::moment::to_datetime(at)));
        }
        lines.push('\n');
    }
    lines
}

/// `records`, with how many of them `;off` lines turn off, where any do.
fn records_off(records: &str, off: Option<u64>) -> String {
    match off {
        Some(off) if off > 0 => format!("{records}, {off} off"),
        _ => records.to_owned(),
    }
}

/// `zone create`: `POST /api/zones` with the zone of the defaults, over the socket (ADR-087). It
/// sends no `If-Match` and no key: a zone of that id that exists is refused, so a create whose
/// answer was lost and that is sent again meets that refusal, and this says that the first can
/// have landed.
fn create_zone(
    roots: &Roots,
    zone: &str,
    name: &str,
    name_server: Option<&str>,
    addresses: &[std::net::IpAddr],
) -> Result<(), String> {
    let id = zone_id(zone)?;
    let server = zone_server(roots, "create")?;
    let body = serde_json::json!({
        "id": id.as_str(),
        "name": name,
        "name_server": name_server,
        "addresses": addresses,
    })
    .to_string();
    let answer = asking(server.change("POST", "/api/zones", &body, None))?;
    if !answer.ok() {
        return Err(zone_refused(&answer, "create", &id));
    }
    let revision = landed(&answer, "the zone was made")?;
    println!("made zone {id} for {name} as revision {revision}. `tadoru zone list` shows it");
    Ok(())
}

/// `zone delete`: `DELETE /api/zones/{id}` over the socket (ADR-087). It sends no `If-Match` and no
/// key: a zone that is not there is refused, so a delete whose answer was lost and that is sent
/// again meets that refusal, and this says that the first can have landed.
fn delete_zone(roots: &Roots, zone: &str) -> Result<(), String> {
    let id = zone_id(zone)?;
    let server = zone_server(roots, "delete")?;
    let answer = asking(server.change("DELETE", &format!("/api/zones/{id}"), "", None))?;
    if !answer.ok() {
        return Err(zone_refused(&answer, "delete", &id));
    }
    let revision = landed(&answer, "the zone was deleted")?;
    println!("deleted zone {id} as revision {revision}");
    Ok(())
}

/// `zone enable` and `zone disable`: read the zone (`GET /api/zones/{id}`), and send
/// `PATCH /api/zones/{id}` with `enabled` against the revision of that read, as `If-Match`
/// (ADR-087). The server decides under its lock whether the change changes anything, because the
/// view that the read gives can lag a revision that already serves: a zone that the read shows
/// off can be on. A change that landed after the read, such as this one sent before whose answer
/// was lost, moves the revision, so the server refuses it, and this says so. A stub zone takes the
/// same change: the server refuses one that holds the journal of a primary zone, and this gives
/// its words.
fn turn_zone(roots: &Roots, zone: &str, on: bool) -> Result<(), String> {
    let id = zone_id(zone)?;
    let word = if on { "enable" } else { "disable" };
    let server = zone_server(roots, word)?;
    let read = asking(server.read(&format!("/api/zones/{id}")))?;
    if !read.ok() {
        return Err(zone_refused(&read, word, &id));
    }
    let Some(before) = read.tag.as_deref() else {
        return Err(format!(
            "the server gave no entity tag with its read of zone {id}, so this cannot send the \
             change against it"
        ));
    };
    let body = serde_json::json!({ "enabled": on }).to_string();
    let answer = asking(server.change("PATCH", &format!("/api/zones/{id}"), &body, Some(before)))?;
    println!("{}", turned(&id, on, before, &answer)?);
    Ok(())
}

/// What `zone enable` or `zone disable` of zone `id` says, from the answer to its change, sent
/// against the revision `before` that its read gave. An answer at a revision no newer than
/// `before` is a change that changed nothing, as `config apply` reads it: the zone was on or off
/// already.
fn turned(
    id: &zone::ZoneId,
    on: bool,
    before: &str,
    answer: &crate::socket::Answer,
) -> Result<String, String> {
    let (word, state) = if on {
        ("enable", "on")
    } else {
        ("disable", "off")
    };
    if !answer.ok() {
        return Err(zone_refused(answer, word, id));
    }
    let revision = landed(answer, &format!("zone {id} is {state}"))?;
    if revision_of_tag(before).is_some_and(|before| revision <= before) {
        return Ok(format!(
            "zone {id} is {state} already, and this run changed nothing"
        ));
    }
    let after = if on {
        "It answers its names again"
    } else {
        "It answers no name, and its names go to the next route"
    };
    Ok(format!(
        "turned zone {id} {state} as revision {revision}. {after}"
    ))
}

/// What a journal command that failed in its steps says, with `said`, the lines that it gives
/// once it is made: what it drops and the commands that wait.
///
/// - A write of the new journal that failed recorded nothing, so the next run decides afresh, and
///   nothing is dropped yet (plan pass CBP-003).
/// - A record of the ledger that failed may hold the work or not, so the next run finishes it or
///   decides afresh (review RCB-001).
/// - A move of a journal after the record leaves what the steps before it made, and the next run
///   finishes it.
/// - A record in place that failed leaves the new journal in place, and the ledger may hold the
///   record or not, so a run again or a start records it where the ledger did not (review
///   RCBC-001).
///
/// The last three give the lines, because the run that finishes recorded work names only the new
/// journal and the point (review RCB-002). A refusal or an unreadable ledger made nothing.
fn made_error(error: config::JournalCommandError, said: &[String]) -> String {
    let then = |words: &str| format!("{error}. {words}:\n{}", said.join("\n"));
    match &error {
        config::JournalCommandError::Unmade(_) => {
            format!("{error}. Nothing was recorded, so a run again decides it afresh")
        }
        config::JournalCommandError::Uncertain(_) => then(
            "The ledger may not have recorded it, so a run again finishes it or decides it \
             afresh. Where a run again finishes it",
        ),
        config::JournalCommandError::Unfinished(_) | config::JournalCommandError::Failed(_) => {
            then("Run this again, which finishes what this run made, and then")
        }
        config::JournalCommandError::Placed(_) => then(
            "The new journal is in place. Run this again or start the server, which records it \
             in place where the ledger did not. Now that it is in place",
        ),
        config::JournalCommandError::Refused(_) | config::JournalCommandError::Unreadable(_) => {
            error.to_string()
        }
    }
}

/// `zone journal remake`: decide the remake of the journal of a zone, make it, and give what it
/// says, with the server stopped. What it dropped comes only once the journal is made (plan pass
/// CBP-003). A run that finds a remake that an earlier writer left unfinished finishes it and
/// makes no other.
fn remake_journal(roots: &Roots, zone: &str) -> Result<String, String> {
    let id = zone_id(zone)?;
    let _claim = claim(roots, ZONE_JOURNAL_WAY_OUT)?;
    let manager = open(roots)?;
    let hex = |journal: &[u8; 16]| -> String {
        journal.iter().map(|octet| format!("{octet:02x}")).collect()
    };
    let remake = match manager
        .decide_remake(&id)
        .map_err(|error| error.to_string())?
    {
        config::RemakeDecision::Finished { journal } => {
            return Ok(format!(
                "an earlier writer made the journal of zone {id} again as journal {}, and this \
                 run finished it. Start the server\n",
                hex(&journal)
            ));
        }
        config::RemakeDecision::Remake(remake) => remake,
    };
    let waiting = remake.waiting.clone();
    let gone = remake.gone;
    // Where the remake did not read the journal that it replaces, the freeze state of the zone is
    // not certain, and the next start stops it until a statement (ADR-309, task 15e).
    let freeze_line = remake.freeze_line();
    let now = state::backup::now();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.subsec_nanos());
    let command_id =
        config::CommandId::new(format!("zone-journal-remake:{id}:{now}.{nanos:09}"))
            .ok_or_else(|| String::from("could not name the command that records the remake"))?;
    let origin = config::ChangeOrigin::Api { user: whoami() };
    let summary = format!("zone journal remake {id}");
    let command = state::JournalCommand {
        id: &command_id,
        origin: &origin,
        summary: &summary,
        now,
    };
    let mut said = vec![match gone {
        config::Gone::PastTheFloor { count } => {
            format!("{count} updates of zone {id} that the server knew past its files are gone")
        }
        config::Gone::Replaced {
            journal,
            highest: Some(highest),
        } => format!(
            "journal {} of zone {id} is replaced, which the server knew up to update {highest}",
            hex(&journal)
        ),
        config::Gone::Replaced {
            journal,
            highest: None,
        } => format!(
            "journal {} of zone {id} is replaced, of which the server knew no update",
            hex(&journal)
        ),
        config::Gone::Nothing => format!("zone {id} had no journal, so none is replaced"),
    }];
    said.extend(waiting.iter().map(|command| {
        format!(
            "command {command} waits for zone {id}. The remake leaves it to the next start, \
             which reads it against the new journal"
        )
    }));
    let journal = manager
        .make_remake(remake, &command)
        .map_err(|error| made_error(error, &said))?;
    said.push(format!(
        "made the journal of zone {id} again as journal {}. Start the server",
        hex(&journal)
    ));
    said.extend(freeze_line);
    Ok(said.join("\n") + "\n")
}

/// `zone journal cut`: decide the cut of the journal of a zone, make it, and give what it says,
/// with the server stopped. What it dropped comes only once the journal is made (plan pass
/// CBP-003). A run that finds a cut that an earlier writer left unfinished finishes it and makes no
/// other.
fn cut_journal(roots: &Roots, zone: &str, at: Option<u64>) -> Result<String, String> {
    let id = zone_id(zone)?;
    let _claim = claim(roots, ZONE_JOURNAL_WAY_OUT)?;
    let manager = open(roots)?;
    let hex = |journal: &[u8; 16]| -> String {
        journal.iter().map(|octet| format!("{octet:02x}")).collect()
    };
    let cut = match manager
        .decide_cut(&id, at)
        .map_err(|error| error.to_string())?
    {
        config::CutDecision::Finished { journal, at } => {
            return Ok(format!(
                "an earlier writer cut the journal of zone {id}, and this run finished it. \
                 Journal {} is in place, cut at update {at}. Start the server\n",
                hex(&journal)
            ));
        }
        config::CutDecision::Cut(cut) => cut,
    };
    let waiting = cut.waiting().to_vec();
    let (point, gone) = (cut.at(), cut.gone());
    // As for a remake: a cut that did not read what it replaces leaves the freeze state in doubt.
    let freeze_line = cut.freeze_line();
    let now = state::backup::now();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.subsec_nanos());
    let command_id = config::CommandId::new(format!("zone-journal-cut:{id}:{now}.{nanos:09}"))
        .ok_or_else(|| String::from("could not name the command that records the cut"))?;
    let origin = config::ChangeOrigin::Api { user: whoami() };
    let summary = format!("zone journal cut {id} at {point}");
    let command = state::JournalCommand {
        id: &command_id,
        origin: &origin,
        summary: &summary,
        now,
    };
    let mut said = vec![format!(
        "{gone} updates of zone {id} past update {point} are gone"
    )];
    said.extend(waiting.iter().map(|command| {
        format!(
            "command {command} waits for zone {id}. The cut leaves it to the next start, \
             which reads it against the new journal"
        )
    }));
    let journal = manager
        .make_cut(cut, &command)
        .map_err(|error| made_error(error, &said))?;
    said.push(format!(
        "cut the journal of zone {id} at update {point} as journal {}. Start the server",
        hex(&journal)
    ));
    said.extend(freeze_line);
    Ok(said.join("\n") + "\n")
}

/// A zone id, or a sentence about why the text is not one.
fn zone_id(zone: &str) -> Result<zone::ZoneId, String> {
    zone::ZoneId::new(zone).map_err(|problem| format!("{zone} is not a zone id, because {problem}"))
}

/// What a cache command asks for.
#[derive(Debug, Clone, clap::Subcommand)]
pub enum CacheCommand {
    /// Show what the cache holds at a name, and which labels below it hold something.
    Show {
        /// The name to look at. The root, `.`, where it is left out.
        name: Option<String>,
        /// The most labels to list below the name, from 1 to 1000. 100 where it is left out.
        #[arg(long, value_name = "N")]
        limit: Option<u32>,
        /// List the labels after this one, which the page before names.
        #[arg(long, value_name = "LABEL")]
        after: Option<String>,
        /// Print the server's own answer, for a script to read.
        #[arg(long)]
        json: bool,
    },
    /// Remove entries from the cache: one name, a name and every name below it, or everything.
    Flush {
        /// The name to flush.
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        name: Option<String>,
        /// Flush every name below the name as well.
        #[arg(long, requires = "name", conflicts_with = "all")]
        below: bool,
        /// Flush everything. With the server stopped, this deletes the snapshot on disk.
        #[arg(long)]
        all: bool,
    },
}

/// What a backup or a restore is asked for.
#[derive(Debug, Clone, clap::Subcommand)]
pub enum ArchiveCommand {
    /// Write one archive holding what a rebuilt server needs.
    Backup {
        /// Where to write it. The default is a name with the date in the current
        /// directory.
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
        /// Include the query log, which is the one an operator sometimes wants and
        /// never needs.
        #[arg(long)]
        include_telemetry: bool,
        /// A file holding the passphrase for the secrets. Needed only when this
        /// state root holds any.
        ///
        /// A file rather than an argument, because an argument is in the process
        /// list and in the shell's history.
        #[arg(long, value_name = "PATH")]
        passphrase_file: Option<PathBuf>,
    },
    /// Put an archive back, replacing what is there.
    Restore {
        /// The archive to read.
        archive: PathBuf,
        /// A file holding the passphrase. Without it the configuration is restored
        /// and the secrets are not.
        #[arg(long, value_name = "PATH")]
        passphrase_file: Option<PathBuf>,
        /// Do it. Without this, the files that would be replaced are listed and
        /// nothing is written.
        #[arg(long)]
        yes: bool,
        /// With a passphrase, restore an archive that carries no MAC, such as one that an older
        /// version wrote. Use it only for an archive whose origin you know. A MAC that the
        /// archive carries is checked all the same.
        #[arg(long)]
        without_mac: bool,
    },
}

/// The version that a backup and a restore name: the one of `Cargo.toml`, never the release name of
/// `crate::RELEASE_VERSION`, so a build of main and the release of its version read each other's
/// archives.
///
/// The field is private, and [`ArchiveVersion::DECLARED`] is the one value, so the caller of
/// [`archive`] cannot hand it the release name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveVersion(&'static str);

impl ArchiveVersion {
    /// The version of `Cargo.toml`.
    pub const DECLARED: Self = Self(env!("CARGO_PKG_VERSION"));

    /// The version as text.
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

/// Run a backup or a restore.
pub fn archive(
    command: ArchiveCommand,
    roots: &Roots,
    version: ArchiveVersion,
) -> std::process::ExitCode {
    let version = version.as_str();
    let outcome = match command {
        ArchiveCommand::Backup {
            output,
            include_telemetry,
            passphrase_file,
        } => backup(
            roots,
            output,
            include_telemetry,
            passphrase_file.as_deref(),
            version,
        )
        .into(),
        ArchiveCommand::Restore {
            archive,
            passphrase_file,
            yes,
            without_mac,
        } => restore_checking(
            roots,
            &archive,
            passphrase_file.as_deref(),
            yes,
            version,
            match without_mac {
                true => state::backup::WithoutMac::Accept,
                false => state::backup::WithoutMac::Refuse,
            },
            &mut std::io::stdout(),
        )
        .into(),
    };

    match outcome {
        Outcome::Done => std::process::ExitCode::SUCCESS,
        Outcome::Failed(problem) => {
            eprintln!("tadoru: {problem}");
            std::process::ExitCode::FAILURE
        }
        Outcome::FailedQuietly => std::process::ExitCode::FAILURE,
    }
}

/// Write one archive.
///
/// It takes the state root's lock where that is free, and runs beside the server where it
/// is not (ADR-027). What it needs is not stillness: each database goes through SQLite's own
/// backup interface, and a generation directory never changes after it is written
/// (`14-backup-restore.md`).
fn backup(
    roots: &Roots,
    output: Option<PathBuf>,
    telemetry: bool,
    passphrase_file: Option<&Path>,
    version: &str,
) -> Result<(), String> {
    backup_reporting(
        roots,
        output,
        telemetry,
        passphrase_file,
        version,
        &mut std::io::stdout(),
    )
}

/// Everything `backup` does, with its report written to `report`, so a test reads it.
fn backup_reporting(
    roots: &Roots,
    output: Option<PathBuf>,
    telemetry: bool,
    passphrase_file: Option<&Path>,
    version: &str,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    config::make_roots(roots).map_err(|error| error.to_string())?;

    // The lock when nothing holds it, and no lock when a server does. A backup does not
    // change anything, so it does not need the state root to itself: the databases are
    // copied through SQLite's own backup interface, which is consistent against a live
    // one, and a generation directory never changes after it is written (ADR-027).
    //
    // With the lock, this carries the whole generation store. Without it, it carries the
    // revisions it checked, because nothing is holding the store still.
    let (_claim, online) = match state::Owner::take(&roots.state.path) {
        Ok(claim) => (Some(claim), false),
        // Contention, and a server answering on the socket, is what makes a refusal
        // expected. Any other reason for it is a reason to stop: a state root this
        // cannot lock and cannot explain is not one to read.
        Err(state::StoreError::Owned { .. }) => match answering(roots)? {
            Some(_) => (None, true),
            None => {
                return Err(String::from(
                    "the state root is locked and no server answers on the socket, \
                     so something else holds it",
                ));
            }
        },
        // A damaged lock file or a permission problem is not a running server, and a
        // socket that answers does not make it one. This used to start an online backup
        // on any failure at all. Found by review.
        Err(refused) => return Err(refused.to_string()),
    };

    // Not from a state root that is part one installation and part another. An
    // archive of a mixture carries the mixture and leaves the warning behind, and it
    // starts wherever it is restored. Found by review.
    if state::backup::unfinished(&roots.state.path) {
        return Err(format!(
            "a restore of this state root started and did not finish, so an archive of \
             it would carry part of one installation and part of another. Finish the \
             restore first. The mark is {}",
            state::backup::unfinished_path(&roots.state.path).display()
        ));
    }

    // Beside a running server this opens the store as a reader, which is what keeps it
    // from sweeping the staging directory of a change that server is writing right now.
    // Found by a test that ran a change and a backup together.
    let manager = if online {
        config::make_roots(roots).map_err(|error| error.to_string())?;
        ConfigManager::open_beside(roots).map_err(|error| error.to_string())?
    } else {
        open(roots)?
    };
    // The generation the pointer names, checked against what was recorded for it. Two
    // reasons, and both are about the archive being restorable. A start refuses a
    // generation that does not match its record (`03-generations.md`), so an archive of
    // one replaces a working installation with one that cannot start. And a state root
    // that has adopted nothing has nothing to carry: the restore would replace the
    // databases and find no configuration to serve. Both leave the restore's mark behind.
    // `verified_current` answers the first with an error and the second with `None`.
    // Found by review, twice.
    let Some(revision) = manager
        .verified_current()
        .map_err(|error| error.to_string())?
    else {
        return Err(String::from(
            "this state root has adopted no configuration, so there is nothing to back \
             up yet. Start the server once, which writes the default files and adopts \
             them, and take the backup after that",
        ));
    };

    let passphrase = read_passphrase(passphrase_file)?;
    let archive = output.unwrap_or_else(|| {
        PathBuf::from(format!(
            "tadoru-backup-{}.tar.gz",
            state::backup::stamp(state::backup::now())
        ))
    });

    // Which generations this archive carries. With the lock, all of them. Without it,
    // the ones whose content is what was recorded for them: a generation being staged
    // right now is not recorded yet, and one the server refused does not match, and a
    // restore refuses either of those anyway.
    let carry = if online {
        let checked = manager
            .verified_revisions()
            .map_err(|error| error.to_string())?;
        // Each revision travels with the files it was recorded as holding. That is what
        // says a generation in the archive is whole: pruning deletes a directory file by
        // file, and a reader can find the same subset twice. Found by review.
        let mut wanted = Vec::with_capacity(checked.len());
        for revision in checked {
            let files = manager
                .recorded_files(revision)
                .map_err(|error| error.to_string())?;
            if let Some(files) = files {
                wanted.push(state::backup::Wanted { revision, files });
            }
        }
        state::backup::Carry::These(wanted)
    } else {
        state::backup::Carry::Everything
    };
    // What it is about to try, which is not always what the archive ends up holding.
    let asked = match &carry {
        state::backup::Carry::These(revisions) => Some(revisions.len()),
        state::backup::Carry::Everything => None,
    };

    let what = state::backup::What {
        state_root: roots.state.path.clone(),
        carry,
        telemetry,
        passphrase,
        revision,
        version: version.to_string(),
        // The copy of the serial witness, `witness-copy/serials.sqlite`, after the generations,
        // which a restore merges into the witness of its node (ADR-317 point 1).
        witness: true,
    };
    // A change of the certificate that the node makes holds its store for a moment, and the
    // backup waits for it, and says so here: the command logs nothing, since no subscriber of the
    // log runs before a start (review BL-P-006).
    let backed = state::backup::write_reporting(&what, &archive, &mut |lock| {
        let _ = writeln!(
            report,
            "a change of the certificate that the node makes holds {}. The backup waits for it to \
             finish",
            lock.display()
        );
    })
    .map_err(|error| error.to_string())?;

    // The revision this archive says it carries has to be in it. Pruning never deletes the
    // generation the pointer names, and this one stopped being that the moment a change
    // landed, so ten more changes during one backup can take it. An archive whose pointer
    // names a generation it does not carry is one a restore refuses, and a refusal now is
    // better than a refusal on the day somebody needs it.
    let carried_the_pointer = backed.manifest.entries.iter().any(|entry| {
        entry
            .path
            .starts_with(std::path::Path::new("generations").join(revision.to_string()))
    });
    if !carried_the_pointer {
        let _ = std::fs::remove_file(&archive);
        return Err(format!(
            "revision {revision} was the one running when this started, and it is no \
             longer on disk, so the archive would carry a pointer to nothing. The archive \
             was deleted. Run it again"
        ));
    }

    // A mark that appeared while this ran means a restore started beside it, and half of
    // what this copied can be from before that restore and half from after. Found by
    // review, about the first version of the online path.
    if state::backup::unfinished(&roots.state.path) {
        let _ = std::fs::remove_file(&archive);
        return Err(String::from(
            "a restore of this state root started while this backup ran, so what it \
             copied is part of one installation and part of another. The archive was \
             deleted. Finish the restore and run this again",
        ));
    }

    let mut say = |line: String| {
        writeln!(report, "{line}").map_err(|error| format!("the report failed: {error}"))
    };
    say(format!("wrote {}", backed.archive.display()))?;
    say(format!(
        "revision {}, {} files, {} of them encrypted",
        backed.manifest.revision,
        backed.manifest.entries.len(),
        backed
            .manifest
            .entries
            .iter()
            .filter(|entry| entry.encrypted)
            .count()
    ))?;
    // The revisions the archive holds, from the archive rather than from the list this
    // asked for. Pruning can take one while the copy runs, and a generation copied part
    // way through a delete is left out whole, so the two counts differ. Reporting the
    // list this asked for said the archive carried a revision that is not in it. Found by
    // review.
    if let Some(revisions) = &backed.carried {
        let carried = revisions.len();
        let plural = if carried == 1 {
            "revision"
        } else {
            "revisions"
        };
        say(format!(
            "taken beside a running server, carrying {carried} {plural} of the \
             configuration. One it left out is one a restore of this archive cannot roll \
             back to"
        ))?;
        if let Some(asked) = asked
            && asked > carried
        {
            say(format!(
                "{} more changed while this ran and are not in the archive. The server \
                 deletes old revisions as changes land, and a revision this leaves out \
                 is one a restore of this archive cannot roll back to",
                asked - carried
            ))?;
        }
    }
    // A revision in the archive whose record names a file under a name that the walk of the
    // config root skips, which an older build could write. It verifies, so it travels with its
    // history, and a rollback to it is refused before and after a restore, with these words
    // (`04-command-write-path.md`).
    for revision in archived_revisions(&backed.manifest) {
        if let Some(refused) = manager
            .skipped_refusal(revision)
            .map_err(|error| error.to_string())?
        {
            say(format!(
                "revision {revision} is in the archive with its history, and a rollback to it \
                 is refused, after a restore too: {refused}"
            ))?;
        }
    }
    // A file at the name of the witness that a restore could not read stays out, and the archive
    // restores as one of a node with no witness (C-002 of r-b14).
    if let Some(why) = &backed.witness_left_out {
        say(format!(
            "the archive carries no copy of the serial witness, because {} is no witness that \
             a restore can read: {why}. A restore of this archive keeps the witness of its node, \
             and merges no row into it",
            roots.state.path.join(state::witness::FILE).display()
        ))?;
    }
    // A name of the store of the certificate that the node makes in another case, which is not
    // the store, stays out (task 16a of `11-console-parity/07-web-service.md`).
    for path in &backed.self_signed_left_out {
        say(format!(
            "{} has the name of the store of the certificate that the node makes, pki/self-signed, \
             in another case, and is not that store. The archive does not carry it",
            path.display()
        ))?;
    }
    // A copy of the ACME store whose `current` names no whole certificate, as the store stood when
    // the backup read it (task 16b).
    if let Some(current) = &backed.acme_unserved {
        say(format!(
            "the archive holds a copy of {} that names no ACME certificate whose files the copy \
             holds, as the store stood when the backup read it. A server restored from this \
             archive serves no ACME certificate until its next order works",
            current.display()
        ))?;
    }
    // The query log only in the state root (decision 720, task 18b).
    if let Some(why) = &backed.telemetry_left_out {
        say(format!("{why}. The archive carries no query log"))?;
    }
    if backed.manifest.encryption.is_some() {
        say(String::from(
            "the secrets are encrypted with the passphrase you gave, and a restore with it \
             refuses the archive where it changed. It is not stored, and an archive whose \
             passphrase is lost is a backup of the configuration and not of the secrets",
        ))?;
    }
    Ok(())
}

/// The revisions whose generations `manifest` carries, oldest first.
fn archived_revisions(manifest: &state::backup::Manifest) -> std::collections::BTreeSet<u64> {
    manifest
        .entries
        .iter()
        .filter_map(|entry| {
            let mut parts = entry.path.components();
            (parts.next()?.as_os_str() == "generations")
                .then(|| parts.next()?.as_os_str().to_str()?.parse().ok())
                .flatten()
        })
        .collect()
}

/// Put an archive back.
///
/// It stages, checks every file against the manifest, says what it is about to
/// replace, and only then writes. A restore replaces rather than merges: two
/// configurations mixed together is a third that nobody chose.
// The tests call it. `tadoru restore` calls [`restore_checking`], with its flag.
#[cfg(test)]
fn restore(
    roots: &Roots,
    archive: &Path,
    passphrase_file: Option<&Path>,
    yes: bool,
    version: &str,
) -> Result<(), String> {
    restore_reporting(
        roots,
        archive,
        passphrase_file,
        yes,
        version,
        &mut std::io::stdout(),
    )
}

/// One line of a restore with `--yes` about a frozen journal of the state root: a warning where
/// the restore goes on over it, and a refusal where a thaw takes it ([`frozen_lines`]).
struct FrozenLine {
    /// The zone of the journal, or `None` for the warning that the state root does not say which
    /// zone a frozen journal holds.
    zone: Option<zone::ZoneId>,
    refuses: bool,
    line: String,
}

/// The lines of a restore with `--yes` about the frozen journals that `classified` judges
/// ([`ConfigManager::frozen_at_restore`]), or about why the manager did not judge them: one
/// warning, and the restore goes on. The run and its dry run take their lines from here, so the
/// dry run says what `--yes` does with each journal. `classified` holds the running revision
/// too. `restored` is the revision that the restore puts back, which the start after it serves
/// (R-W14-003, task 19d).
fn frozen_lines(classified: Result<Classified, String>, restored: &Restored) -> Vec<FrozenLine> {
    use config::journal::FrozenAtRestore;
    let (running, journals) = match classified {
        Ok(classified) => classified,
        Err(why) => {
            return vec![FrozenLine {
                zone: None,
                refuses: false,
                line: format!(
                    "warning: a journal here ends in a freeze, and the state root does not say \
                     which zone it holds ({why}). The restore goes on, and the freeze stays in the \
                     journal"
                ),
            }];
        }
    };
    journals
        .into_iter()
        .map(|(zone, at)| {
            let (refuses, line) = match at {
                FrozenAtRestore::Held(freeze) => (
                    true,
                    format!(
                        "zone {zone} is frozen at serial {}, and a restore would leave its files \
                         apart from the revision it puts back: thaw it first with tadoru zone thaw \
                         {zone}, then restore",
                        freeze.serial
                    ),
                ),
                FrozenAtRestore::Orphan(freeze) => (
                    false,
                    orphan(&zone, freeze.serial, restored.zones.contains(&zone)),
                ),
                FrozenAtRestore::HeldStub(freeze) => (
                    false,
                    held_stub(&zone, freeze.serial, restored.zones.contains(&zone)),
                ),
                FrozenAtRestore::Damaged(freeze) => (
                    false,
                    damaged(&zone, freeze.serial, restored.zones.contains(&zone)),
                ),
                FrozenAtRestore::Waiting(freeze) => {
                    (false, waiting(&zone, freeze.serial, running, restored))
                }
            };
            FrozenLine {
                zone: Some(zone),
                refuses,
                line,
            }
        })
        .collect()
}

/// The running revision of `manager`, and how a restore takes each frozen journal of its state
/// root ([`ConfigManager::frozen_at_restore`]).
fn classify(manager: &ConfigManager) -> Result<Classified, config::CommandError> {
    let running = manager
        .generations()
        .current()
        .map_err(config::CommandError::Invalid)?;
    Ok((running, manager.frozen_at_restore()?))
}

/// How the dry run of a restore judges the frozen journals of the state root.
enum Judged<'a> {
    /// Over the scratch copy of the ledger in this directory, as the run judges them.
    Over(&'a Path),
    /// Not at all: a refusal named above stops the run with `--yes` before it judges them.
    StoppedAbove,
    /// Not at all: the dry run could not write its scratch copies of the stores, which the run
    /// makes none of.
    Unwritten,
}

/// What the dry run of a restore says of the frozen journals of the state root, written to
/// `report`. It judges them as the run does, with a manager over the files of the node and the
/// scratch copy of the ledger that `judged` names, which the dry run of the witness settled, so it
/// opens no database of the node (review FR2-002). A journal that the dry run of the witness
/// refused already, by its zone in `refused`, is not named again.
///
/// The run with `--yes` judges no frozen journal past a refusal (R-W14-001). So where a refusal
/// named above stops the run before this check, and where one journal refuses, each journal that
/// does not refuse is named from its file with words that say so, and none with the warning that
/// the restore goes on. The refusals come first, so "above" holds. Where the dry run could not
/// write its copy of the ledger, each journal is named from its file with words that say the dry
/// run could not judge it (task 19b).
fn frozen_preview(
    roots: &Roots,
    judged: Judged<'_>,
    refused: &std::collections::BTreeSet<zone::ZoneId>,
    restored: &Restored,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let journals = config::journal::frozen_zones(&roots.state.path);
    if journals.is_empty() {
        return Ok(());
    }
    let say = |report: &mut dyn std::io::Write, line: &str| {
        writeln!(report, "{line}").map_err(|error| format!("the preview failed: {error}"))
    };
    let serials: Vec<(zone::ZoneId, u32)> = journals
        .into_iter()
        .filter(|(zone, _)| !refused.contains(zone))
        .map(|(zone, journal)| {
            let (config::journal::FrozenJournal::Whole(freeze)
            | config::journal::FrozenJournal::Damaged(freeze)) = journal;
            (zone, freeze.serial)
        })
        .collect();
    let unjudged = |zone: &zone::ZoneId, serial: u32| {
        format!(
            "zone {zone} is frozen at serial {serial} by its journal here. With --yes, the \
             refusal above stops this restore before it judges that journal. Once that refusal \
             is gone, a dry run says whether --yes refuses the restore for it"
        )
    };
    let ledger = match judged {
        Judged::Over(ledger) => ledger,
        Judged::StoppedAbove => {
            for (zone, serial) in &serials {
                say(report, &unjudged(zone, *serial))?;
            }
            return Ok(());
        }
        Judged::Unwritten => {
            for (zone, serial) in &serials {
                say(
                    report,
                    &format!(
                        "zone {zone} is frozen at serial {serial} by its journal here. The dry \
                         run could not write its scratch copies in the staging directory, a \
                         folder under TMPDIR that the restore removes, so it could not judge that \
                         journal. Free space on the disk of TMPDIR, or run the dry run with TMPDIR \
                         on a larger disk, to see whether --yes refuses the restore for it"
                    ),
                )?;
            }
            return Ok(());
        }
    };
    // A refusal names the files of the node, and no path of their copies (A-001 of r-b14).
    let here = |why: String| {
        why.replace(
            &ledger.display().to_string(),
            &roots.state.path.display().to_string(),
        )
    };
    let classified = ConfigManager::open_beside_ledger_at(roots, ledger)
        .and_then(|manager| classify(&manager))
        .map_err(|error| here(error.to_string()));
    let lines: Vec<FrozenLine> = frozen_lines(classified, restored)
        .into_iter()
        .filter(|frozen| {
            frozen
                .zone
                .as_ref()
                .is_none_or(|zone| !refused.contains(zone))
        })
        .collect();
    if !lines.iter().any(|frozen| frozen.refuses) {
        for frozen in &lines {
            say(report, &frozen.line)?;
        }
        return Ok(());
    }
    for frozen in lines.iter().filter(|frozen| frozen.refuses) {
        say(
            report,
            &format!("with --yes, this restore is refused: {}", frozen.line),
        )?;
    }
    for (zone, serial) in &serials {
        let refuses = lines
            .iter()
            .any(|frozen| frozen.refuses && frozen.zone.as_ref() == Some(zone));
        if !refuses {
            say(report, &unjudged(zone, *serial))?;
        }
    }
    Ok(())
}

/// The warning of a restore over the stub `zone` of the running revision, over a whole journal
/// that ends in the freeze at `serial` (ADR-332 point 7). A restore that changes the stub is refused
/// before this, for its trace of a journal ([`stub_lines`]), so the restored revision drops it, or
/// holds it as it is where `restored` says that it holds the zone. A thaw takes no stub, so the
/// way out of a refusal is its deletion, and the restore of such a stub goes on.
fn held_stub(zone: &zone::ZoneId, serial: u32, restored: bool) -> String {
    let what = format!(
        "warning: zone {zone} is a stub zone over a journal that ends in the freeze at serial \
         {serial}"
    );
    match restored {
        true => format!(
            "{what}, and the restored revision holds the stub as it is. A stub reads no journal, \
             so the journal stays. The restore goes on"
        ),
        false => format!(
            "{what}, and the restored revision holds no such zone, so the journal stays, and a \
             primary made again at that id is published frozen. The restore goes on"
        ),
    }
}

/// The lines of a restore about the stub zones of the running revision that `stubs` judges
/// ([`ConfigManager::stubs_at_restore`], ADR-332): a refusal for each stub that holds the journal
/// of a primary zone and that the restore changes, or why the manager could not judge them, as one
/// warning, after which the restore goes on. Where `retry` says that the mark of this archive is
/// here, each refusal is a warning: the first run passed the check before its mark, or a build
/// without it started that restore, and the server does not start under the mark (point 7).
fn stub_lines(
    stubs: Result<Vec<(zone::ZoneId, config::StubAtRestore)>, String>,
    retry: bool,
) -> Vec<FrozenLine> {
    let stubs = match stubs {
        Ok(stubs) => stubs,
        // A first run refuses what it cannot judge, as it refuses a stub that it judges
        // (review SR-001); a run again of the same archive goes on, as for a judged one.
        Err(why) => {
            let cannot = format!(
                "this restore cannot tell which zones of the running revision are stub zones that \
                 hold the journal of a primary zone ({why})"
            );
            return vec![FrozenLine {
                zone: None,
                refuses: !retry,
                line: match retry {
                    false => format!(
                        "{cannot}, so it is refused. Make the record and the files of the running \
                         revision read, or roll back with tadoru config rollback to a revision whose \
                         record reads, then restore"
                    ),
                    true => format!(
                        "warning: {cannot}. A restore of this archive started here and did not \
                         finish, so this run goes on"
                    ),
                },
            }];
        }
    };
    stubs
        .into_iter()
        .filter_map(|(zone, at)| {
            let config::StubAtRestore::Changed { trace, primary } = at else {
                return None;
            };
            let how = match primary {
                true => "makes it a primary zone",
                false => "changes it",
            };
            let refusal = format!(
                "zone {zone} is a stub zone that holds the journal of a primary zone (found: \
                 {trace}), and this restore {how}. Delete the stub first: start the server, delete \
                 it with tadoru zone delete {zone} and stop the server, or with the server stopped \
                 roll back with tadoru config rollback to a revision that does not hold it. Then \
                 restore"
            );
            let line = match retry {
                false => refusal,
                true => format!(
                    "warning: {refusal}. A restore of this archive started here and did not \
                     finish, and its first run judged the stub zones before its mark, so this run \
                     goes on"
                ),
            };
            Some(FrozenLine {
                zone: Some(zone),
                refuses: !retry,
                line,
            })
        })
        .collect()
}

/// The directory of the revision that `staged` puts back, as the restore stages it.
fn restored_directory(staged: &state::backup::Staged) -> PathBuf {
    config::Generations::new(&staged.directory.path().join("state"))
        .directory(staged.manifest.revision)
}

/// What a restore with `--yes` says of the stub zones of the running revision ([`stub_lines`]):
/// the first refusal is the one it gives back, and where none is, each warning goes on `report`.
/// It opens the state root beside its owner, as [`frozen_at_restore`] does.
fn stubs_at_restore(
    roots: &Roots,
    staged: &state::backup::Staged,
    retry: bool,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let stubs = ConfigManager::open_beside(roots)
        .and_then(|manager| manager.stubs_at_restore(&restored_directory(staged)))
        .map_err(|error| error.to_string());
    let lines = stub_lines(stubs, retry);
    if let Some(refusal) = lines.iter().find(|line| line.refuses) {
        return Err(refusal.line.clone());
    }
    for line in lines {
        writeln!(report, "{}", line.line).map_err(|error| format!("the report failed: {error}"))?;
    }
    Ok(())
}

/// What the dry run of a restore says of the stub zones of the running revision, judged over the
/// scratch copy of the ledger in `ledger` as the run judges them over the ledger here, so it opens
/// no database of the node. A dry run with no settled copy says nothing of them.
fn stubs_preview(
    roots: &Roots,
    staged: &state::backup::Staged,
    ledger: Option<&Path>,
    retry: bool,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let Some(ledger) = ledger else {
        return Ok(());
    };
    let here = |why: String| {
        why.replace(
            &ledger.display().to_string(),
            &roots.state.path.display().to_string(),
        )
    };
    let stubs = ConfigManager::open_beside_ledger_at(roots, ledger)
        .and_then(|manager| manager.stubs_at_restore(&restored_directory(staged)))
        .map_err(|error| here(error.to_string()));
    for line in stub_lines(stubs, retry) {
        let line = match line.refuses {
            true => format!("with --yes, this restore is refused: {}", line.line),
            false => line.line,
        };
        writeln!(report, "{line}").map_err(|error| format!("the preview failed: {error}"))?;
    }
    Ok(())
}

/// The warning of a restore over the journal of `zone`, which ends in the freeze at `serial`
/// before a damaged frame. The start after the restore reads the journal of each zone of the
/// restored revision, so it stops the zone where `restored` says that revision holds it. Else no
/// start reads the journal, which stays, until a zone is made again at that id, and the check of
/// that generation stops it (R-W14-003).
fn damaged(zone: &zone::ZoneId, serial: u32, restored: bool) -> String {
    match restored {
        true => format!(
            "warning: the journal of zone {zone} ends in the freeze at serial {serial} before a \
             damaged frame, so the start stops the zone. The restore goes on"
        ),
        false => format!(
            "warning: the journal of zone {zone} ends in the freeze at serial {serial} before a \
             damaged frame, and the restored revision holds no such zone. The restore goes on, \
             the journal stays, and a zone made again at that id stops"
        ),
    }
}

/// The warning of a restore over the whole journal of `zone`, which ends in the freeze at `serial`,
/// of a zone that the running revision does not hold, so no thaw takes it. The start after the
/// restore reads the journal of each zone of the restored revision, so where `restored` says that
/// revision holds it, the start serves it frozen or stops it ([`frozen_after`]). Else the journal
/// stays for a zone made again at that id (task 19d).
fn orphan(zone: &zone::ZoneId, serial: u32, restored: bool) -> String {
    match restored {
        true => format!(
            "warning: the journal of zone {zone} ends in the freeze at serial {serial}, and the \
             running revision holds no such zone, so no thaw takes it. The restored revision holds \
             the zone: {}. The restore goes on",
            frozen_after(zone, "the start after the restore serves it")
        ),
        false => format!(
            "warning: the journal of zone {zone} ends in the freeze at serial {serial}, and \
             neither the running revision nor the restored one holds such a zone. The restore goes \
             on, and the journal stays: {}",
            frozen_after(zone, "a zone made again at that id is served")
        ),
    }
}

/// What a start does with a whole journal that ends in a freeze, for the zone that `served` names.
/// The start holds the journal to the history that the ledger records of it, and the ledger in
/// place after a restore is the archive's, or the one here where the archive carries none, so
/// which of the two it does is not known before the restore (A-19CD-003 of task 19d).
fn frozen_after(zone: &zone::ZoneId, served: &str) -> String {
    format!(
        "{served} frozen where the restored ledger holds the history of that journal, and else \
         the start stops the zone until tadoru zone journal settle-freeze {zone} states its freeze"
    )
}

/// The warning of a restore over the journal of `zone`, frozen at `serial`, whose thaw the
/// running revision `running` records and the journal does not hold yet. The thaw is in the record
/// of that revision, which the restore replaces. A restored revision whose own record holds a thaw
/// that no journal here holds refuses the restore before its mark (task 19e), so this line meets
/// only a restored revision with no such thaw: the start after the restore finds the journal
/// frozen, as for an orphan (task 19d). Whether the restore puts back that revision is the answer
/// of that check, and not the number of the revision, which repeats (A-19CD-002).
fn waiting(zone: &zone::ZoneId, serial: u32, running: Option<u64>, restored: &Restored) -> String {
    let waits = format!("warning: a thaw of zone {zone} from the freeze at serial {serial}");
    match (running, restored.zones.contains(zone)) {
        (running, true) => format!(
            "{waits} waits for the start in {}, which the restore replaces. The restored revision \
             holds the zone and not that thaw: {}. The restore goes on",
            revision_words(running),
            frozen_after(zone, "the start after the restore serves it")
        ),
        (running, false) => format!(
            "{waits} waits for the start in {}, which the restore replaces, and the restored \
             revision holds no such zone. The restore goes on, and the journal stays: {}",
            revision_words(running),
            frozen_after(zone, "a zone made again at that id is served")
        ),
    }
}

/// `revision N`, or the words of no revision.
fn revision_words(revision: Option<u64>) -> String {
    match revision {
        Some(revision) => format!("revision {revision}"),
        None => String::from("the running revision"),
    }
}

/// The running revision, and how a restore takes each frozen journal of the state root.
type Classified = (
    Option<u64>,
    Vec<(zone::ZoneId, config::journal::FrozenAtRestore)>,
);

/// The zones of the revision that a restore puts back.
struct Restored {
    zones: std::collections::BTreeSet<zone::ZoneId>,
}

/// The revision that `manifest` puts back, and its zones, by the `zone.toml` of each under
/// `generations/<revision>/zones/`.
fn restored_of(manifest: &state::backup::Manifest) -> Restored {
    Restored {
        zones: restored_zones(manifest),
    }
}

/// The zones of the revision that `manifest` puts back, by the `zone.toml` of each under
/// `generations/<revision>/zones/`.
fn restored_zones(manifest: &state::backup::Manifest) -> std::collections::BTreeSet<zone::ZoneId> {
    let zones = Path::new("generations")
        .join(manifest.revision.to_string())
        .join(config::zones::DIR);
    manifest
        .entries
        .iter()
        .filter_map(|entry| {
            let inside = entry.path.strip_prefix(&zones).ok()?;
            let mut parts = inside.components();
            let id = parts.next()?.as_os_str().to_str()?;
            let meta = parts.next()?.as_os_str();
            (meta == config::zones::META && parts.next().is_none())
                .then(|| zone::ZoneId::new(id).ok())
                .flatten()
        })
        .collect()
}

/// What a restore with `--yes` says of the frozen journals of the state root: the first one that
/// a thaw takes is the refusal it gives back, and where none is, each one that no thaw takes is a
/// warning on `report`, which says that the restore goes on. A refusal writes no warning, so no
/// line says that a refused restore goes on (R-W14-001). It opens the state root beside its owner ([`ConfigManager::open_beside`]), so it
/// sweeps no staging directory and records no first boot. The opening of `control.sqlite` can
/// apply a migration, which the restore then replaces.
fn frozen_at_restore(
    roots: &Roots,
    restored: &Restored,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    if config::journal::frozen_zones(&roots.state.path).is_empty() {
        return Ok(());
    }
    let classified = ConfigManager::open_beside(roots)
        .and_then(|manager| classify(&manager))
        .map_err(|error| error.to_string());
    let lines = frozen_lines(classified, restored);
    if let Some(refusal) = lines.iter().find(|frozen| frozen.refuses) {
        return Err(refusal.line.clone());
    }
    for frozen in lines {
        writeln!(report, "{}", frozen.line)
            .map_err(|error| format!("the report failed: {error}"))?;
    }
    Ok(())
}

/// [`restore`], with what it says of the records of DNS-01 challenges written to `report`.
#[cfg(test)]
fn restore_reporting(
    roots: &Roots,
    archive: &Path,
    passphrase_file: Option<&Path>,
    yes: bool,
    version: &str,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    let refuse = state::backup::WithoutMac::Refuse;
    restore_checking(
        roots,
        archive,
        passphrase_file,
        yes,
        version,
        refuse,
        report,
    )
}

/// [`restore_reporting`], where `without_mac` says whether a passphrase takes an archive that
/// carries no MAC: `tadoru restore --without-mac` (ADR-380).
fn restore_checking(
    roots: &Roots,
    archive: &Path,
    passphrase_file: Option<&Path>,
    yes: bool,
    version: &str,
    without_mac: state::backup::WithoutMac,
    report: &mut dyn std::io::Write,
) -> Result<(), String> {
    // A state root that is there is opened first, with no link followed, before a root is made or
    // the lock is taken. As root, it refuses a state root that another user owns, and so it makes
    // nothing there: a lock file or a root that root made would be root's, and the server could
    // not open it. Review found the lock made before the refusal (RWC2-001).
    let pinned = match std::fs::symlink_metadata(&roots.state.path) {
        Ok(_) => Some(
            state::backup::PinnedRoot::open(&roots.state.path)
                .map_err(|error| error.to_string())?,
        ),
        Err(_) => None,
    };
    // The directories first, then the lock. A restore is the one command whose
    // whole point is that the state root may not be there, and the lock lives in it.
    config::make_roots(roots).map_err(|error| error.to_string())?;
    let _claim = claim(roots, RESTORE_WAY_OUT)?;
    // The gate and the lock of the accounts, exclusive, right after the claim and until this
    // returns, so the order is the claim, then these, then the lock of the prune (ADR-176). A
    // preview takes them too. An account command holds the lock shared for its whole run, and a
    // change that it made during the staging or the checks would go when the files are replaced,
    // so this waits for one that runs. The gate keeps a new one out while this waits. Nothing
    // until the return starts another process, which would keep them past this one.
    let _accounts = accounts_lock(roots, "restore", |waiting| {
        state::auth_lock::AuthLock::take_waiting(&roots.state.path, waiting)
    })?;
    restore_step("after the claim")?;
    // The state root, held open with no link followed. The mark, the preflight, the sweep and the
    // restored files go through it, so a state root swapped for a link since it was opened sends
    // none of them into the link's target (RRC1-001, RWN1-01). A state root that the restore made
    // is opened now, after its claim.
    let pinned = match pinned {
        Some(pinned) => pinned,
        None => {
            state::backup::PinnedRoot::open(&roots.state.path).map_err(|error| error.to_string())?
        }
    };

    let passphrase = read_passphrase(passphrase_file)?;
    let mut staged = state::backup::stage_with(archive, version, passphrase.as_ref(), without_mac)
        .map_err(|error| error.to_string())?;

    println!(
        "{} holds revision {}, written by version {}",
        archive.display(),
        staged.manifest.revision,
        staged.manifest.version
    );
    let unchecked = match staged.checked {
        state::backup::Checked::Mac => None,
        state::backup::Checked::NoPassphrase => Some(
            "no passphrase was given, so nothing checked the MAC of this archive, and its files \
             are taken as they are",
        ),
        state::backup::Checked::NoMac => Some(
            "this archive carries no MAC, so nothing checked that its files are as they were \
             written",
        ),
    };
    if let Some(line) = unchecked {
        writeln!(report, "{line}").map_err(|error| format!("the report failed: {error}"))?;
    }

    // A mark from another archive means a restore of something else started here and
    // did not finish. Finishing it with this archive would leave the files of this
    // one beside whatever of the other one this does not carry, and would clear the
    // mark that said so. Checked before the listing, so a dry run says it too. Found
    // by review.
    state::backup::mark_allows(&pinned, &staged.manifest, &staged.sealed)
        .map_err(|error| error.to_string())?;
    // A mark that stands here now is the mark of this archive: a run of a restore that did not
    // finish, which skips the refusals of the stub zones (ADR-332 point 8).
    let retry = state::backup::unfinished(&roots.state.path);

    // Intact is not the same as usable. The checksums say the archive is what it was
    // written as; these say the server can run on it. A configuration file that will
    // not parse, or a database this build cannot read, is refused here rather than
    // after it has replaced a working installation. Found by review.
    #[cfg(test)]
    STAGED_HOOK.with(|hook| {
        if let Some(run) = hook.borrow_mut().take() {
            run(&staged.directory.path().join("state"));
        }
    });
    // The query log of the archive goes only into the state root (task 18c, decisions 717, 720 and
    // 722, ADR-368). The plan reads the state root and writes nothing, before `usable`, so a log
    // that it leaves out is neither probed nor named (review PB-A-205). A refusal names its way out,
    // and stops the run with --yes before its mark. A log that the plan leaves out stays in the
    // archive, and the query log here stays as it is.
    let storage = restored_storage(&staged)?;
    let query_log =
        state::backup::plan_query_log(&mut staged, &pinned, &roots.runtime.path, storage)
            .map_err(|error| error.to_string());
    let query_log = match query_log {
        Ok(plan) => Some(plan),
        Err(refusal) if yes => return Err(refusal),
        Err(refusal) => {
            writeln!(report, "with --yes, {refusal}")
                .map_err(|error| format!("the preview failed: {error}"))?;
            staged.hold_back_query_log();
            None
        }
    };
    // What the plan says, which a dry run prints now, and a run with --yes after its mark, so no
    // line says that a restore goes on that a later check refuses (review PB-A-202, R-W14-001).
    let query_log_lines = query_log_lines(query_log.as_ref());
    if !yes {
        for line in &query_log_lines {
            writeln!(report, "{line}").map_err(|error| format!("the preview failed: {error}"))?;
        }
    }
    // A warning of the archive goes in the report, because no log is open while a restore runs
    // (review PS-Y-002). The preview prints it too.
    for warning in usable(&staged)? {
        writeln!(report, "{warning}").map_err(|error| format!("the report failed: {error}"))?;
    }
    if !staged.sealed.is_empty() {
        println!(
            "{} secrets stay in the archive, because no passphrase opened them",
            staged.sealed.len()
        );
    }
    // The copy of the serial witness, which the restore merges and puts in no place (ADR-317
    // points 1 and 2). It opens once, from its manifest entry alone, and before anything else
    // opens it.
    let copy = restore_witness::copy_of(&staged)?;
    let at = state::backup::now();

    let replacing = state::backup::would_replace(&staged, &roots.state.path);
    print_lines(&listing("this replaces", &replacing, ("file", "files")));
    if replacing.is_empty() {
        println!("nothing here will be replaced");
    }
    // What goes, as well as what is replaced. The sweep removes whatever the archive
    // does not carry from the directories it owns, and the preview used to say nothing
    // about those: an operator saw the replacements and not the deletions. Found by
    // review.
    print_lines(&deletion_lines(&staged, &roots.state.path)?);
    // An entry that is neither a file nor a directory, in a directory that goes, stops the
    // restore before its mark and before anything is removed, and the preview names it. Review
    // found the restore stopped after the sweep, at each run of the same archive.
    let blockers = state::backup::sweep_blockers(&staged, &pinned)
        .map_err(|error| format!("what a restore would delete cannot be read: {error}"))?;
    if let Some(refusal) = blocked_restore(&blockers) {
        if yes {
            return Err(refusal);
        }
        print_lines(&blocker_lines(&blockers));
        println!("with --yes, {refusal}");
    }
    // The ledger here, which the check of the frozen zones opens and a restore of an archive with
    // no ledger keeps: its three files are each a regular file of one name, or not there. A link,
    // anything else, or a second name would take those opens and writes to a file that is not
    // the state root's alone, so it refuses the restore, for every archive, before the mark, and
    // the preview names it. Every store also opens with no link followed (`state::open`). Review
    // found the open of the frozen zones following a link (restore-link, RLN-003, RLC-002).
    let ledger_here = ledger_here(&roots.state.path);
    let reported = |report: &mut dyn std::io::Write, line: &str| {
        writeln!(report, "{line}").map_err(|error| format!("the preview failed: {error}"))
    };
    if let Err(refusal) = &ledger_here {
        if yes {
            return Err(refusal.clone());
        }
        reported(report, &format!("with --yes, {refusal}"))?;
    }
    // A name of the times of records that stands as no file, such as a directory, which their
    // delete after the mark cannot remove: it refuses the restore before the mark, and the
    // preview names it (A-RT5-003).
    let times_blockers = state::backup::record_times_blockers(&pinned)
        .map_err(|error| format!("what a restore would delete cannot be read: {error}"))?;
    if let Some(refusal) = times_refusal(&times_blockers) {
        if yes {
            return Err(refusal);
        }
        for line in times_blocker_lines(&times_blockers) {
            reported(report, &line)?;
        }
        reported(report, &format!("with --yes, {refusal}"))?;
    }
    // The side files of each database that the restore puts in place: one that is no file, such as
    // a directory, cannot be removed before the database goes in, so it refuses the restore before
    // the mark, and the preview names it (task 18a, review PB-A-004).
    let side_blockers = state::backup::database_side_blockers(&staged, &pinned)
        .map_err(|error| format!("what a restore would delete cannot be read: {error}"))?;
    if let Some(refusal) = side_refusal(&side_blockers) {
        if yes {
            return Err(refusal);
        }
        for line in times_blocker_lines(&side_blockers) {
            reported(report, &line)?;
        }
        reported(report, &format!("with --yes, {refusal}"))?;
    }
    // The same for the record of the lists that a pass of the watcher owes (task 10d).
    let pending_blockers = state::backup::pending_lists_blockers(&pinned)
        .map_err(|error| format!("what a restore would delete cannot be read: {error}"))?;
    if let Some(refusal) = pending_refusal(&pending_blockers) {
        if yes {
            return Err(refusal);
        }
        for line in times_blocker_lines(&pending_blockers) {
            reported(report, &line)?;
        }
        reported(report, &format!("with --yes, {refusal}"))?;
    }
    reported(
        report,
        &format!(
            "and it writes {} from the restored configuration",
            roots.config.path.display()
        ),
    )?;
    // The archive carries no journal, so a zone frozen here stays frozen over the restore: the
    // projection would leave its files in the config root while the restored revision serves
    // others, and a zone that the archive lacks would come back frozen with no files to thaw
    // (`09-authoritative-zones/06-freeze-thaw.md`). A zone that a thaw can take refuses the
    // restore before any file of the installation is replaced. Every other frozen journal is named,
    // and the restore goes on, because no thaw takes it. A dry run names each frozen journal after
    // its plan, judged as the run judges it, over the scratch copy of the ledger that its dry run of
    // the witness settled, so it opens no database of the node (review FR2-002, task 17g).
    if !yes {
        // The dry run of the serial witness, on scratch copies of its stores, while the claim of
        // the state root holds every writer of them off (R-B14A-C02).
        restore_step("before the dry run")?;
        let preview = restore_witness::preview(roots, &staged, copy.as_ref(), at)?;
        for line in &preview.lines {
            reported(report, line)?;
        }
        // The run with `--yes` reaches the check of the frozen journals only where nothing above
        // refuses it: no entry stops the sweep, the ledger here is taken, the dry run of the
        // witness settled its copy of the ledger, and no frozen journal is past the reach of a
        // thaw (R-W14-001).
        let above = blocked_restore(&blockers).is_some()
            || query_log.is_none()
            || ledger_here.is_err()
            || !times_blockers.is_empty()
            || !side_blockers.is_empty();
        let judged = match &preview.ledger {
            _ if above || !preview.refused.is_empty() => Judged::StoppedAbove,
            restore_witness::DryLedger::Settled(ledger) => Judged::Over(ledger),
            restore_witness::DryLedger::Refused => Judged::StoppedAbove,
            restore_witness::DryLedger::Unwritten => Judged::Unwritten,
        };
        frozen_preview(
            roots,
            judged,
            &preview.refused,
            &restored_of(&staged.manifest),
            report,
        )?;
        let settled = match &preview.ledger {
            restore_witness::DryLedger::Settled(ledger) => Some(ledger.as_path()),
            restore_witness::DryLedger::Refused | restore_witness::DryLedger::Unwritten => None,
        };
        stubs_preview(roots, &staged, settled, retry, report)?;
        // Replaced, rather than written. The roots and the lock file are there by now,
        // which review was right to call a write. Nothing of the installation was
        // touched, and that is what an operator is reading this line for.
        reported(
            report,
            "nothing was replaced. Run it again with --yes to do it",
        )?;
        return Ok(());
    }
    // Whether the ledger here stays, which an archive with no ledger keeps. The check above held
    // it to a regular file (F4-003).
    let keeps_ledger = !carries_ledger(&staged.manifest) && matches!(ledger_here, Ok(true));
    // The lock of the prune of a journal, exclusive, after the lock of the state root and before
    // anything is replaced, until the mark goes (ADR-151, point 6). A backup beside the server
    // that still copies holds it shared, and a restore under it would replace the ledger, the
    // generations and the journals while the backup reads them. So the restore waits for it, and
    // says so. A file that the server never made is held by no backup.
    let prune_lock = roots.state.path.join(state::prune_lock::FILE);
    let _prune = state::prune_lock::PruneLock::take_waiting(&roots.state.path, || {
        eprintln!(
            "tadoru restore: a backup of this state root still copies it, and holds {}. The \
             restore waits for the backup to finish",
            prune_lock.display()
        );
    })
    .map_err(|error| error.to_string())?;

    // An archive with no ledger replaces none and deletes none, so the ledger of this state root
    // stays with its stored answers of record changes, and the restore has to close those
    // (ADR-095 Decision 10). The same rule as for the ledger of an archive, before the mark, so a
    // ledger that cannot be closed refuses the restore while nothing is replaced. Review found
    // those answers left open (E4-001). Here, not in the preview, which opens no database of the
    // installation.
    if keeps_ledger {
        let control = state::ControlStore::open(&roots.state.path).map_err(|error| {
            format!(
                "this archive carries no {}, so the restore keeps the one here, and that one \
                 cannot be opened: {error}. Nothing was replaced",
                state::control::FILE
            )
        })?;
        control.check_record_change_era().map_err(|error| {
            format!(
                "{error}, in the {file} of this state root, which a restore of this archive \
                 keeps, because the archive carries none. Nothing was replaced. Restore an \
                 archive that carries {file}",
                file = state::control::FILE
            )
        })?;
    }

    // The preflight of the serial witness, before the mark, and the check of the frozen journals
    // against the rows after the restore (ADR-317 point 4, task 18b). Then the frozen journals of
    // the running configuration, whose warnings say that the restore goes on, so they come once
    // nothing of the witness refuses it.
    // The stub zones that hold the journal of a primary first (ADR-332): the refusals of the
    // witness below name journal commands, which take no stub (SR-P-003).
    stubs_at_restore(roots, &staged, retry, report)?;
    let here = restore_witness::preflight(roots, &staged, copy.as_ref(), at)?.here;
    frozen_at_restore(roots, &restored_of(&staged.manifest), report)?;
    restore_step("after the preflight")?;

    // Before anything is replaced. A restore is several durability domains and
    // cannot be one atomic step, so a failure halfway leaves configuration from the
    // archive beside credentials from the installation that was here. That mixture
    // starts and looks like a working server. The mark is what stops it, and it goes
    // when the revision is recorded. Found by review.
    state::backup::mark_unfinished(&pinned, archive, &staged.manifest, &staged.sealed)
        .map_err(|error| error.to_string())?;
    for line in &query_log_lines {
        writeln!(report, "{line}").map_err(|error| format!("the report failed: {error}"))?;
    }
    restore_step("after the mark")?;

    // The times of records first, under the mark and before any file is replaced (ADR-307 point
    // 8). They are this node's, and no archive carries them, so a row of the installation that
    // was here would stand beside the records of the archive as a time that no change gave. At
    // each run, so a run after a crash deletes what the run before left.
    state::backup::remove_record_times(&pinned).map_err(|error| error.to_string())?;
    // The record of the lists that a pass of the watcher owes is of the config root that this
    // replaces, so it goes too, under the mark and at each run (task 10d, review PL10-P-003).
    restore_step("before the owed lists")?;
    state::backup::remove_pending_lists(&pinned).map_err(|error| error.to_string())?;
    // `telemetry.place` for the state root before the files, where the plan moves the place or the
    // file is missing: a run of the same archive after a crash then reads the state root as the
    // place that ran, and finds no move and no old copy to refuse (task 18c, review PB-Q-002).
    if let Some(plan) = &query_log {
        state::backup::write_query_log_place(plan, &pinned).map_err(|error| {
            format!("the files are not restored yet, and {error}. Run the same archive again")
        })?;
    }
    restore_step("before the files")?;

    let written =
        state::backup::put_in_place(&staged, &pinned).map_err(|error| error.to_string())?;
    println!("restored {} files", written.len());

    // Right after the files are in place, before any other database of the installation opens
    // and before the mark clears (ADR-095 Decision 10): the archive's ledger is in place with
    // the era that it had, and a move up by one closes every stored answer of the archive. The
    // check in `usable` held the same file to the same rule, and a run of the same archive puts
    // it back and moves it once. Where the archive carries no ledger, the one here stays, which
    // the check above held to the rule, and the move closes its answers. Each run of such an
    // archive moves that era once more, which closes nothing less (F4-001).
    if carries_ledger(&staged.manifest) || keeps_ledger {
        let control = state::ControlStore::open(&roots.state.path).map_err(|error| {
            format!(
                "the files are restored and the ledger could not be opened: {error}. Run the \
                 same archive again"
            )
        })?;
        control.advance_record_change_era().map_err(|error| match keeps_ledger {
            false => format!(
                "the files are restored and the stored answers of the archive are not closed \
                 yet: {error}. Run the same archive again"
            ),
            // The ledger here stays, so a run of the same archive moves its era once more.
            true => format!(
                "the files are restored and the stored answers of the {} of this state root are \
                 not closed yet: {error}",
                state::control::FILE
            ),
        })?;
    }
    restore_step("after the era")?;

    // The merge of the copy into the witness of this node, after its files, which settles the
    // restored ledger and writes the mark that the witness exists where a store stands (ADR-317
    // points 5 and 6).
    let (restored_witness, merged) = restore_witness::merge(roots, copy.as_ref(), here, at)?;
    for line in merged {
        writeln!(report, "{line}").map_err(|error| format!("the report failed: {error}"))?;
    }
    restore_step("after the merge")?;

    // The sessions the archive carried belong to the machine that made them. A session
    // is node-local (ADR-023): a cookie one server issued, which a restore onto another
    // machine has no business handing out again. The accounts stay, because they are
    // what the archive is for. Found by review.
    let restored_auth = written
        .iter()
        .any(|path| path == Path::new(state::auth::FILE));
    if restored_auth {
        let store = state::AuthStore::open(&roots.state.path).map_err(|error| {
            format!("the files are restored and the credentials could not be opened: {error}")
        })?;
        let ended = store.forget_every_session().map_err(|error| {
            format!("the files are restored and the archive's sessions are still here: {error}")
        })?;
        if ended > 0 {
            println!("{ended} sessions from the archive ended, because a session is one node's");
        }
        // A cut of the log after the end of the sessions that did not end, with its reason
        // (ADR-328 point 3).
        if let Some(line) = crate::auth_log::pending_line(&store) {
            writeln!(report, "{line}").map_err(|error| format!("the report failed: {error}"))?;
        }
    }
    restore_step("after the sessions")?;

    let manager = open(roots)?;
    restore_step("after the manager")?;

    // The process of the restore holds the witness while it records its revision, so the gate of
    // that revision moves each restored serial in its text and stops each zone that a fence or a
    // lost history stops (ADR-317 point 7). Only where a store stands after the merge: where the
    // node has no witness and the archive no copy, the next start is a first start (D5).
    if config::restore_holds_witness(&restored_witness, &roots.state.path) {
        manager.open_witness(at).map_err(|error| {
            format!(
                "the files are restored and the serial witness could not be opened: {error}. Run \
                 the same archive again"
            )
        })?;
    }
    restore_step("after the witness")?;

    // A file of the restored revision under a name that the walk skips, read before the adoption,
    // which reads the restored revision by the walk and so leaves the file out of the revision it
    // records. Said once the adoption has named that revision.
    let skipped = skipped_names(&manager);

    // The restore itself becomes a revision, so it is in the history rather than an
    // event outside it. The command log came from the archive, so this is the first
    // entry after whatever the archive held.
    //
    // This is also what writes the config root. An adoption takes the generation the
    // pointer names, which this restore just put back, and publishing a revision
    // projects it into the config root over whatever is there. So the checkout comes
    // from the archive's authoritative generation rather than from a copy of somebody
    // else's checkout, which is the mixing review found: an archive that carried both
    // could restore a hand edit nobody had adopted and then adopt it. Found by review.
    let now = state::backup::now();
    let id = format!("restore:{}", state::backup::stamp(now));
    let command = config::Command {
        id: config::CommandId::new(&id)
            .ok_or_else(|| String::from("could not name the command that records the restore"))?,
        origin: config::ChangeOrigin::Filesystem,
        revision: None,
        payload: Payload::Adopt,
    };
    let revision = match manager.submit(command, now) {
        Ok(applied) => {
            println!(
                "the restored configuration is revision {}, recorded as {id}",
                applied.revision
            );
            applied.revision
        }
        // The archive holds the configuration that is already running, so there is
        // nothing to record and no revision to spend. A restore onto the machine the
        // archive came from is the ordinary way to meet this.
        Err(config::CommandError::AlreadyApplied(applied)) => {
            println!(
                "the restored configuration is what revision {} already holds",
                applied.revision
            );
            applied.revision
        }
        // A thaw of the restored revision that no journal here holds: no start runs while the
        // mark stands, so the way out of the write path, a start, is not one here. The check
        // before the mark keeps a run of this build from it (task 19e). A build before it could
        // reach it, and a run of the same archive meets it again.
        Err(error) => {
            if let Ok(Some((zone, _))) = manager.waiting_thaw() {
                return Err(format!(
                    "the files are restored and the revision could not be recorded: {}",
                    restore_witness::thaw_refusal(
                        &zone,
                        staged.manifest.revision,
                        false,
                        true,
                        &roots.state.path,
                    )
                ));
            }
            return Err(format!(
                "the files are restored and the revision could not be recorded: {error}. \
                 Roll back to a revision that verifies, or run an older archive"
            ));
        }
    };

    for line in skipped_names_at_restore(skipped.as_ref(), revision) {
        writeln!(report, "{line}").map_err(|error| format!("the report failed: {error}"))?;
    }

    restore_step("after the adoption")?;

    // The lines of the DNS-01 challenges and the held adds of the ledger, held to each other
    // (ADR-082). Before the mark goes, so a restore that stops here runs this again.
    let snapshot = manager.snapshot_of(revision).map_err(|error| {
        format!("the files are restored and the configuration cannot be read back: {error}")
    })?;
    let control = state::ControlStore::open(&roots.state.path).map_err(|error| {
        format!("the files are restored and the ledger cannot be opened: {error}")
    })?;
    let reconciled = crate::challenges::reconcile(&roots.state.path, &control, &snapshot)
        .map_err(|error| format!("the files are restored, and {error}"))?;
    crate::challenges::report(&reconciled, report)
        .map_err(|error| format!("the files are restored, and the report failed: {error}"))?;
    if let Some(line) = setting_off_line(&snapshot.blocking) {
        writeln!(report, "{line}").map_err(|error| format!("the report failed: {error}"))?;
    }
    restore_step("after the reconcile")?;

    // Last, so everything before it is done. A failure here leaves a server that
    // refuses to start and an archive that finishes the job when it is run again,
    // which is the safe way round.
    state::backup::mark_finished(&pinned).map_err(|error| {
        format!("the restore finished and the mark it left could not be cleared: {error}")
    })?;
    Ok(())
}

/// The gate and the lock of the accounts, exclusive, for a restore or a rewrite, the `command`,
/// as `take` takes them: it waits for an account command that holds the lock, and says so once on
/// standard error. A restore takes them by the path of the state root. A rewrite takes them under
/// the descriptor of the root that it opened (`state::rewrite::Root::take_accounts_waiting`).
fn accounts_lock(
    roots: &Roots,
    command: &str,
    take: impl FnOnce(&mut dyn FnMut()) -> Result<state::auth_lock::AuthLock, state::StoreError>,
) -> Result<state::auth_lock::AuthLock, String> {
    let lock = roots.state.path.join(state::auth_lock::FILE);
    take(&mut || {
        #[cfg(test)]
        RESTORE_WAITS.with(|told| {
            if let Some(told) = told.borrow_mut().take() {
                let _ = told.send(());
            }
        });
        eprintln!(
            "tadoru {command}: an account command is using {}, and holds {}. The {command} waits \
             for it to finish",
            roots.state.path.join(state::auth::FILE).display(),
            lock.display()
        );
    })
    .map_err(|error| error.to_string())
}

#[cfg(test)]
type Step = (&'static str, Box<dyn FnMut()>);

/// What a test runs on the staged state root of a restore.
#[cfg(test)]
type StagedHook = Box<dyn FnOnce(&Path)>;

thread_local! {
    /// The step of a restore at which a test stops it, as a crash would there.
    #[cfg(test)]
    static RESTORE_STOPS_AT: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
    /// The step of a restore at which a test runs something on the thread of the restore, such as
    /// an account command.
    #[cfg(test)]
    static RESTORE_RUNS_AT: std::cell::RefCell<Option<Step>> =
        const { std::cell::RefCell::new(None) };
    /// Run once by a test on the staged state root of a restore, right before the checks of the
    /// staged files.
    #[cfg(test)]
    static STAGED_HOOK: std::cell::RefCell<Option<StagedHook>> =
        const { std::cell::RefCell::new(None) };
    /// Told once, where a test set it, when a restore finds the lock of the accounts held and is
    /// about to wait for it.
    #[cfg(test)]
    static RESTORE_WAITS: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> =
        const { std::cell::RefCell::new(None) };
}

/// A step of a restore, where a test can stop it to hold what a rerun of the same archive does
/// there, or run something on its thread. Outside tests it does nothing.
fn restore_step(step: &'static str) -> Result<(), String> {
    #[cfg(test)]
    RESTORE_RUNS_AT.with(|runs| {
        if let Some((at, run)) = runs.borrow_mut().as_mut()
            && *at == step
        {
            run();
        }
    });
    #[cfg(test)]
    if RESTORE_STOPS_AT.with(std::cell::Cell::get) == Some(step) {
        return Err(format!("a test stopped the restore {step}"));
    }
    let _ = step;
    Ok(())
}

/// The lines that say what a restore is about to do to `paths`, each named by `kind`, singular
/// and plural: none where `paths` is empty.
fn listing(what: &str, paths: &[PathBuf], (one, many): (&str, &str)) -> Vec<String> {
    if paths.is_empty() {
        return Vec::new();
    }
    let kind = match paths.len() {
        1 => one,
        _ => many,
    };
    let mut lines = vec![format!("{what} {} {kind}, including:", paths.len())];
    lines.extend(
        paths
            .iter()
            .take(REPLACING_SHOWN)
            .map(|path| format!("  {}", path.display())),
    );
    if paths.len() > REPLACING_SHOWN {
        lines.push(format!("  and {} more", paths.len() - REPLACING_SHOWN));
    }
    lines
}

/// The lines of the files and the directories that a restore deletes, read from both lists
/// together, so the preview never says that nothing is deleted where a directory goes. Review
/// found "nothing here will be deleted" above the directories that it removed.
fn deletions(files: &[PathBuf], directories: &[PathBuf]) -> Vec<String> {
    if files.is_empty() && directories.is_empty() {
        return vec![String::from("nothing here will be deleted")];
    }
    let mut lines = listing("this deletes", files, ("file", "files"));
    let what = match files.is_empty() {
        true => "this removes",
        false => "and it removes",
    };
    lines.extend(listing(what, directories, ("directory", "directories")));
    lines
}

/// The lines of what a restore deletes in `state_root`: the times of records first, in the order
/// of their delete, so the cut of a long list never hides them (A-RT5-001), then the files that
/// the sweep removes, then its directories. The preview takes its lines from here, so a test reads
/// what it says.
fn deletion_lines(
    staged: &state::backup::Staged,
    state_root: &Path,
) -> Result<Vec<String>, String> {
    // The times of records, which no archive carries (ADR-307 point 8).
    let mut removing = state::backup::would_remove_record_times(state_root);
    removing.extend(state::backup::would_remove_pending_lists(state_root));
    removing.extend(
        state::backup::would_remove(staged, state_root)
            .map_err(|error| format!("what a restore would delete cannot be read: {error}"))?,
    );
    // And the directories that the sweep removes once their files are gone, such as those of the
    // generations past the archive's revision, so the preview and the sweep stay one plan.
    let emptied = state::backup::would_remove_directories(staged, state_root)
        .map_err(|error| format!("what a restore would delete cannot be read: {error}"))?;
    Ok(deletions(&removing, &emptied))
}

/// The lines of the preview that name the names of the times of records that stand as no file:
/// none where `blockers` is empty.
fn times_blocker_lines(blockers: &[PathBuf]) -> Vec<String> {
    listing(
        "this cannot delete",
        blockers,
        ("entry that is no file", "entries that are no file"),
    )
}

/// The refusal of a restore where `blockers` stand at names of the times of records, naming the
/// first, or `None` where nothing does.
fn times_refusal(blockers: &[PathBuf]) -> Option<String> {
    let first = blockers.first()?;
    Some(format!(
        "the restore cannot delete {}, because it is no file. A restore deletes the times of \
         records and their side files, and removes no directory at their names. Remove it by \
         hand, then run the same archive again",
        first.display()
    ))
}

/// The lines that a restore says of its plan of the query log: why it leaves the log of the archive
/// out, or what the next start reports of the store in memory that it leaves as an old copy (review
/// PB-X-204, task 17f), and an older copy whose record it ends since the record keeps one old copy
/// only (task 17e, review RE-P-002).
fn query_log_lines(plan: Option<&state::backup::QueryLogPlan>) -> Vec<String> {
    use state::telemetry::OldCopy;
    match plan {
        Some(state::backup::QueryLogPlan::LeftOut(why)) => {
            vec![format!(
                "{why}, and the query log of the archive is left out"
            )]
        }
        Some(state::backup::QueryLogPlan::StateRoot {
            old_copy, unkept, ..
        }) => {
            let mut lines: Vec<String> = Vec::new();
            match old_copy {
                Some(OldCopy::Left(left)) => lines.push(format!(
                    "the query log in memory at {} stays as an old copy, which the server reports \
                     and never deletes",
                    left.directory.display()
                )),
                Some(OldCopy::Unread {
                    directory: Some(directory),
                    problem,
                    ..
                }) => lines.push(format!(
                    "the query log in memory at {} can stay as an old copy, which the server \
                     reports and never deletes, but its place does not read: {problem}",
                    directory.display()
                )),
                Some(OldCopy::Unread {
                    directory: None,
                    place,
                    problem,
                }) => lines.push(format!(
                    "the query log in memory, {}, can stay as an old copy at its old path, which \
                     the server reports and never deletes, but the server cannot read it: \
                     {problem}",
                    place.id().directory_name()
                )),
                Some(OldCopy::Unknown { problem }) => lines.push(format!(
                    "where an old copy of the query log is cannot be known: {problem}"
                )),
                None => {}
            }
            if let Some(unkept) = unkept {
                lines.push(format!(
                    "the record of the query log keeps one old copy only, so this restore ends the \
                     record of {}, an older copy of the query log, which can still be at its old \
                     place, such as an old runtime root, and the server no longer reports it. \
                     Check for that directory by hand",
                    unkept.place.id().directory_name()
                ));
            }
            lines
        }
        Some(state::backup::QueryLogPlan::NotCarried) | None => Vec::new(),
    }
}

/// Where the restored configuration keeps the query log: `telemetry_storage` of the `node.toml` of
/// the active generation of the archive, read from the stage. `usable` read that generation before.
fn restored_storage(staged: &state::backup::Staged) -> Result<state::telemetry::Storage, String> {
    let generations = config::Generations::new(&staged.directory.path().join("state"));
    let Some(revision) = generations.current().map_err(|error| error.to_string())? else {
        return Err(String::from(
            "this archive names no active configuration, so nothing was replaced",
        ));
    };
    config::Node::read(&generations.directory(revision).join(config::node::FILE))
        .map(|node| node.telemetry_storage())
        .map_err(|error| {
            format!("this archive holds a configuration this server cannot use: {error}")
        })
}

/// The refusal of a restore where `blockers` stand at the names of the side files of a database
/// that it puts in place, naming the first, or `None` where nothing does (task 18a).
fn side_refusal(blockers: &[PathBuf]) -> Option<String> {
    let first = blockers.first()?;
    Some(format!(
        "the restore cannot delete {}, because it is no file. A restore deletes the -wal, the -shm \
         and the -journal of each database that it puts in place, and removes no directory at their \
         names. Remove it by hand, then run the same archive again",
        first.display()
    ))
}

/// The refusal of a restore where `blockers` stand at the names of the record of the lists that a
/// pass of the watcher owes, naming the first, or `None` where nothing does (task 10d).
fn pending_refusal(blockers: &[PathBuf]) -> Option<String> {
    let first = blockers.first()?;
    Some(format!(
        "the restore cannot delete {}, because it is no file. A restore deletes the record of the \
         lists that a pass of the watcher owes, and removes no directory at its name. Set it \
         aside with `tadoru config recover-pending`, then run the same archive again",
        first.display()
    ))
}

/// The lines of the preview that name the entries that stop a restore: a heading, in the singular
/// or the plural, and the paths. None where nothing stops it. Through here, so a test reads what
/// the preview says (RRC1-003).
fn blocker_lines(blockers: &[PathBuf]) -> Vec<String> {
    listing(
        "this cannot remove",
        blockers,
        (
            "entry that is neither a file nor a directory",
            "entries that are neither a file nor a directory",
        ),
    )
}

/// The refusal of a restore that `blockers` stop, naming the first, or `None` where nothing does.
fn blocked_restore(blockers: &[PathBuf]) -> Option<String> {
    let first = blockers.first()?;
    Some(format!(
        "the restore cannot remove the directories that hold {}, because a restore follows no \
         link and removes only files and directories. Remove it by hand, then run the same archive \
         again",
        first.display()
    ))
}

/// Print each of `lines`.
fn print_lines(lines: &[String]) {
    for line in lines {
        println!("{line}");
    }
}

/// Whether the state root `state_root` holds a ledger, read with no link followed: `false` where
/// `control.sqlite` is not there, `true` where it is, and a refusal where it, its `-wal` or its
/// `-shm` is anything but a regular file of one name. The check of the frozen zones opens that
/// ledger, and a restore of an archive with no ledger keeps it and moves its era, so a link, a
/// file of another kind, or a second name would take those opens and writes to a file that is not
/// the state root's alone. Review found a link to a file elsewhere opened, migrated and moved
/// (F4-003), the same open of the frozen zones for an archive that carries a ledger
/// (restore-link), links at the side files (RLN-003), and hard links (RLC-002).
fn ledger_here(state_root: &Path) -> Result<bool, String> {
    use std::os::unix::fs::MetadataExt;

    let mut ledger = false;
    for side in ["", "-wal", "-shm"] {
        let path = state_root.join(format!("{}{side}", state::control::FILE));
        let found = match std::fs::symlink_metadata(&path) {
            Ok(found) => found,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(format!(
                    "{} cannot be read: {error}. Nothing was replaced",
                    path.display()
                ));
            }
        };
        let kind = found.file_type();
        if kind.is_symlink() {
            return Err(format!(
                "{} is a link, and a restore follows no link in the state root. Nothing was \
                 replaced. Put the file itself there, or remove the link, and run the restore \
                 again",
                path.display()
            ));
        }
        if !kind.is_file() {
            return Err(format!(
                "{} is not a regular file, so it is no part of a ledger that a restore can keep \
                 or replace. Nothing was replaced. Move it away, and run the restore again",
                path.display()
            ));
        }
        if found.nlink() != 1 {
            return Err(format!(
                "{} has {} names, and a restore would change the file under each of them. \
                 Nothing was replaced. Give the state root a copy of its own, and run the restore \
                 again",
                path.display(),
                found.nlink()
            ));
        }
        ledger |= side.is_empty();
    }
    Ok(ledger)
}

/// Whether the manifest of an archive lists `control.sqlite`, so the restore puts it in place.
fn carries_ledger(manifest: &state::backup::Manifest) -> bool {
    manifest
        .entries
        .iter()
        .any(|entry| entry.path == Path::new(state::control::FILE))
}

/// Check that a staged restore is one this server can run on.
///
/// The configuration files go through the same reader the write path uses, and each
/// database is opened, which is what runs its migrations and refuses a schema from a
/// newer build. Both happen on the staged copies, so nothing has been replaced when
/// this refuses.
/// The warnings of the archive, which the restore prints in its report: a forwarder under onion
/// with addresses that the active generation holds (decision 776). Each check runs before anything
/// is replaced.
fn usable(staged: &state::backup::Staged) -> Result<Vec<config::KeptOnion>, String> {
    let mut kept = Vec::new();
    // An archive with no active generation cannot be restored, and finding that out
    // afterwards is the worst way: the restore replaces the databases, then has no
    // configuration to serve, and the mark it wrote stays. A backup taken before a
    // server ever started is one way to get such an archive. Found by review.
    let pointer = Path::new("generations").join("current");
    if !staged
        .manifest
        .entries
        .iter()
        .any(|entry| entry.path == pointer)
    {
        return Err(String::from(
            "this archive names no active configuration, so there would be nothing to \
             serve after it replaced this state root. The server it came from had \
             adopted none. Nothing was written",
        ));
    }

    // Every configuration file in the archive, which now means every file in the
    // generations it carries. They go through the same reader the write path uses, so an
    // archive this build cannot run on is refused before it replaces anything. A
    // generation file is never sealed: only the secret directories are encrypted, so a
    // sealed one means a crafted or damaged archive, and reading its ciphertext here
    // fails to parse, which is the refusal we want.
    //
    // Then each generation as a whole set. A file that reads on its own can still name
    // something another file in the same generation does not define, and the write path
    // refuses that. Meeting it after the restore replaced the state root leaves the mark
    // behind and an archive whose revision cannot be recorded, which is what this
    // function exists to prevent. Found by review.
    //
    // The order of the two steps here is the reverse of the write path, which runs the
    // cross-file checks before it builds the pattern program. A bad archive is refused
    // either way, because both steps run before anything is replaced. What differs is
    // which message an operator reads first when an archive fails both steps. Review
    // asked for this to be written down rather than left to the reader.
    let refuse = |error: String| {
        format!(
            "this archive holds a configuration this server cannot use, so nothing was \
             replaced: {error}"
        )
    };

    // Every generation in the archive, read the way the write path reads a config root. That
    // applies the four bounds a config root carries in one place: the count, the depth, one
    // file's size and the total. A version of this bounded the bytes and nothing else, so an
    // archive of twenty thousand files replaced a working installation with one that refused
    // every change. Review found it.
    //
    // The files on disk rather than the archive's own list of them. The list is what the archive
    // says it holds, and the disk is what the server reads after the restore.
    //
    // One generation at a time, read, checked and dropped before the next, with its text borrowed
    // from the set rather than copied. A generation holds up to `MAX_TOTAL_BYTES`, and an archive
    // carries every kept generation, so holding them all at once was gigabytes. Review found it. So
    // the refusal an operator reads is the first fault of the earliest generation that has one, and
    // a fault of a later generation shows on the next attempt.
    // The generation that the restore makes active gets the whole check, and each other one the
    // check of a generation of the history, which a rollback completes against the zones served
    // at its time (`config::check_set_of_history`).
    let active_revision = config::Generations::new(&staged.directory.path().join("state"))
        .current()
        .map_err(|error| refuse(error.to_string()))?;
    let active =
        active_revision.map(|revision| Path::new("generations").join(revision.to_string()));
    // What the ledger of the archive records for the generation that it makes active, for the
    // count and the moves of the adoption (`config::command::admit_restored`), read once and held
    // to that generation below. An archive with no ledger has no record, and the count of a new
    // set holds. By the entry of the manifest, which is what the restore puts in place (E4-001).
    let active_record = match carries_ledger(&staged.manifest) {
        true => Some(staged_record(&staged.directory.path().join("state"))?),
        false => None,
    };
    for generation in generations_in(&staged.directory.path().join("state"))? {
        let files = config::command::read_set(&generation.path)
            .map_err(|error| refuse(error.to_string()))?;
        let history = active.as_ref() != Some(&generation.name);
        // The generation that the restore makes active is a new set: the count of a new
        // configuration, or of one that its own record holds, and the record of the adoption that
        // follows, before the mark and before anything is replaced. A refusal after the
        // replacement left the mark behind. A generation of the history keeps the count of a set
        // already recorded, and a rollback to it meets the room of a command (task 10e, decisions
        // 682 and 696, reviews FL-P-002 and FL-X-001).
        if !history {
            config::command::admit_restored(&generation.name, &files, active_record.as_ref())
                .map_err(|error| refuse(error.to_string()))?;
        }
        let mut pairs: Vec<(&str, &str)> = Vec::new();
        for (inside, (bytes, _)) in files.iter() {
            // Where the path sits, first, and for every file whatever is in it. This is the
            // rule the write path applies before it reads any bytes
            // (`config::command::validate`). Running it after the text check below let a
            // crafted archive carry `zones/home-arpa/junk` as bytes: not text, so skipped, so
            // never judged, and the write path refuses that path. Found by review.
            config::zones::placement_of(inside).map_err(|error| refuse(error.to_string()))?;
            let Some(key) = inside.to_str() else {
                continue;
            };
            // A file that is not text is not a file this build reads, so it is left out rather
            // than refused: a config root can hold a note or a picture beside the settings, and
            // the write path carries it without reading it. A file this build parses is the
            // exception. Leaving one out makes a later check answer about a file that is not
            // there, which reads as a missing file rather than a damaged one: a zone says "half
            // a zone", and `blocking.toml` says nothing at all and takes its defaults. Review
            // found the second one.
            let text = match std::str::from_utf8(bytes) {
                Ok(text) => text,
                Err(_) if parsed_here(inside) => {
                    return Err(refuse(format!(
                        "{}/{key} is not text, and this server reads that file",
                        generation.name.display()
                    )));
                }
                Err(_) => continue,
            };
            // Only the files the write path itself parses by name, because `check_file` reads
            // the name and a name repeats. `notes/server.toml` is somebody's notes, and parsing
            // it as the server's settings refuses an archive the write path accepts. A path of
            // one component is not the rule either: `check_file` parses any name of `zone.toml`,
            // and the write path reads a top-level `zone.toml` as an ordinary note. The files
            // inside a zone are checked by the set, which knows where they sit. Review found
            // both.
            //
            // A generation of the history is not refused for a list of proxies that trusts a whole
            // family, which a build before decision 321 took in `http_trust`. A rollback to it
            // refuses it (ADR-349). The refusal names the generation, so an operator knows
            // which of the history it is.
            //
            // The generation that the restore makes active is read as the one that runs, which the
            // start after the restore reads it as. So a forwarder under onion with addresses, which
            // a build before 11.08 task 14 took, is not refused, and logs its warning (decision
            // 776).
            if config::ConfigFile::ALL
                .iter()
                .any(|file| file.name() == key)
            {
                let checked = match history {
                    true => config::check_file_of_history(inside, text),
                    false => config::check_file_of_running(inside, text),
                };
                checked.map_err(|mut error| {
                    error.file = generation.name.join(&error.file);
                    refuse(error.to_string())
                })?;
            }
            pairs.push((key, text));
        }
        // A generation the write path would never have committed. `check_set` reads what is
        // there and says nothing about what is absent, so an archive whose generation lost
        // `server.toml` passes every check above, starts on the defaults, and then refuses every
        // change an operator makes, because the write path wants both files in the set. Found by
        // review.
        for wanted in [config::ConfigFile::Node, config::ConfigFile::Server] {
            let name = wanted.name();
            if !pairs.iter().any(|(key, _)| *key == name) {
                return Err(refuse(format!(
                    "{} has no {name}, and every configuration has one",
                    generation.name.display()
                )));
            }
        }
        match history {
            false => kept.extend(
                config::check_set_of_running(&generation.name, &pairs)
                    .map_err(|error| refuse(error.to_string()))?,
            ),
            true => config::check_set_of_history(&generation.name, &pairs)
                .map_err(|error| refuse(error.to_string()))?,
        }
        // The paths of the list files of the generation that the restore makes active, against the
        // whole set: a path that names a file of the set in another case is refused by the check of
        // a generation, which runs only after the restore replaced the state root (review
        // LP-C2-001). A generation of the history passes, and a rollback to it refuses it.
        if !history {
            config::check_list_paths(&generation.name.join(config::blocking::FILE), &files)
                .map_err(|error| refuse(error.to_string()))?;
        }
    }

    let state_root = staged.directory.path().join("state");
    // By the entry of the manifest, which is what the restore puts in place, and not by a file
    // that the staged directory happens to hold. Review found a staged ledger checked that the
    // restore then did not install (E4-001).
    if carries_ledger(&staged.manifest) {
        let control = state::ControlStore::open(&state_root).map_err(|error| {
            format!("this archive's command log is not one this build can read: {error}")
        })?;
        // The rule of the era of record changes, on the staged copy after its migrations: a
        // restore closes every stored answer of the archive by a move of the era up, which
        // only a ledger that holds its own eras and takes the move allows. The same file is put
        // in place, and the move holds it to the same rule, so a copy that passes here passes
        // there (ADR-095 Decision 10).
        control.check_record_change_era().map_err(|error| {
            format!(
                "{error}, in the {} of this archive. Nothing was replaced. Restore another archive",
                state::control::FILE
            )
        })?;
        // And the generation the archive points at has to match what the archive's own
        // command log recorded for it, the record read above. Checking the files parse is not
        // the same check: a start verifies the generation against its record and refuses when
        // they differ (`03-generations.md`), so an archive that fails that check replaces a
        // working installation with one that cannot start, and the mark stays behind. This is
        // the same check, run on the staged copy while nothing has been written. Found by
        // review.
        if let Some(record) = &active_record {
            verifiable(&state_root, record)?;
        }
    }
    // A sealed credentials database is ciphertext, so opening it says it is not a
    // database. What happened is that no passphrase was given, and the restore leaves
    // the file alone for that reason. Checking it here refused a restore that was
    // going to work (`14-backup-restore.md`).
    //
    // `sealed` names paths without the root, but `auth.sqlite` is a state-root file
    // and a config file is always `*.toml`, so this match cannot mistake one for the
    // other.
    let sealed = staged
        .sealed
        .iter()
        .any(|path| path == Path::new(state::auth::FILE));
    if !sealed && state_root.join(state::auth::FILE).exists() {
        state::AuthStore::open(&state_root).map_err(|error| {
            format!("this archive's credentials are not ones this build can read: {error}")
        })?;
    }

    // The query log is in an archive only because the operator asked for it, and a
    // database this build cannot read does not stop a start: the server answers and
    // records nothing (`08-state-stores.md`). So this says so and carries on, rather
    // than refusing a restore over a file the server itself tolerates. Said now,
    // because afterwards the only sign is one line in the server's log.
    // A query log that the plan leaves out is neither probed nor named (review PB-A-205).
    if !staged.holds_back_query_log()
        && let Some(note) = query_log_warning(&state_root)?
    {
        println!("{note}");
    }
    Ok(kept)
}

/// What a restore says of the query log in the staged `state_root`, where it does not open.
///
/// `Ok(None)` where there is no query log, or where it opens, which includes an upgrade that ran.
/// The probe can leave frames in the write-ahead log of the staged file, and the install copies the
/// main file alone. So the frames are folded in after the probe, whatever its outcome, and where
/// some remain this refuses: the restore must not install a file that mixes versions.
fn query_log_warning(state_root: &Path) -> Result<Option<String>, String> {
    if !state_root.join(state::telemetry::FILE).exists() {
        return Ok(None);
    }
    let note = state::TelemetryStore::open(state_root, state::telemetry::Retention::default())
        .err()
        .map(|error| query_log_note(&error));
    state::telemetry::settle(state_root).map_err(|error| {
        format!(
            "the query log of this archive could not be written whole in the staging directory, \
             a folder under TMPDIR that the restore removes ({error}). Nothing was replaced. Free \
             space on the disk of TMPDIR, or run the restore with TMPDIR on a larger disk, and run \
             it again"
        )
    })?;
    Ok(note)
}

/// What a restore says of a query log in the archive that did not open.
///
/// A query log of an older build is upgraded at this open. The open runs on the staged copy, in a
/// temporary directory under `TMPDIR` that the restore removes, so the room it measures is the
/// room there. A step that fails leaves the archive's file whole at the last step that committed
/// (`10-web-console/06-query-log.md`). Five cases differ in what the operator does next:
///
/// - No room for a step that writes much of the log, the copy, the fold of the names or the index
///   of the sort: the restored server needs the room on the state root at its start.
/// - A step that did not finish: the restored server tries again at its start.
/// - A step that found a schema that is not its own: a retry fails again, so the file is replaced.
/// - A file this build cannot read: a newer schema, not a database, or damaged.
/// - Any other failure of the open: it is said to be a failure of the open, not a verdict.
fn query_log_note(error: &state::StoreError) -> String {
    let staging = |path: &Path| path.parent().unwrap_or(path).display().to_string();
    match error {
        state::StoreError::NoRoom { path, needed, free } => format!(
            "this archive's query log comes from an older build, and its upgrade writes much of \
             it: it copies the log, writes its names in lower case, or builds an index. The \
             upgrade needs {needed} bytes free and had {free} in the staging directory {}, \
             a folder under TMPDIR that the restore removes, so it did not run here. The \
             restored server upgrades it at its start, and needs that space free on the state \
             root then. Until it does, it records no queries",
            staging(path)
        ),
        state::StoreError::MigrationFailed {
            path,
            version,
            schema: true,
            ..
        } => format!(
            "the upgrade of this archive's query log to version {version} found a schema that is \
             not the one its version names, in the staging directory {}: {error}. A new try \
             fails the same way, so the restored server records no queries until you replace \
             that file",
            staging(path)
        ),
        state::StoreError::MigrationFailed { path, version, .. } => format!(
            "the upgrade of this archive's query log did not finish in the staging directory {}, \
             a folder under TMPDIR that the restore removes: {error}. The file is whole at the \
             last step that committed, version {}. The restored server tries the upgrade again \
             at its start, and records no queries until an upgrade succeeds",
            staging(path),
            version.saturating_sub(1)
        ),
        state::StoreError::Unopenable { path, .. } => format!(
            "the open of this archive's query log failed in the staging directory {}, a folder \
             under TMPDIR that the restore removes: {error}. The restored server tries to open \
             it at its start, and records no queries until it does",
            staging(path)
        ),
        error => format!(
            "this archive's query log is not one this build can read, so the restored \
             server records no queries until that file is replaced: {error}"
        ),
    }
}

/// Whether this build parses the file at this path inside a generation.
///
/// For a file in an archive that is not text. One this build parses cannot be skipped, because
/// skipping it turns a damaged file into an absent one, and absent is either a default or a
/// missing half. One this build does not parse is carried as bytes and never read, so it is
/// skipped: a config root can hold a note or a picture beside the settings.
fn parsed_here(inside: &Path) -> bool {
    if matches!(
        config::zones::placement_of(inside),
        Ok(config::zones::Placement::Part(..))
    ) {
        return true;
    }
    let Some(name) = inside.to_str() else {
        return false;
    };
    config::ConfigFile::ALL
        .iter()
        .any(|file| file.name() == name)
}

/// How many replaced files are listed before the count takes over.
const REPLACING_SHOWN: usize = 10;

/// One generation directory in a staged archive.
struct StagedGeneration {
    /// What a refusal calls it, which is `generations/<revision>`.
    name: PathBuf,
    /// Where it is on disk, inside the staging directory.
    path: PathBuf,
}

/// Every generation directory a staged archive holds.
///
/// A generation is `generations/<revision>/`, and each one is a whole config root: a zone is
/// `zones/<zone-id>/zone.toml` inside it. So each is checked as one set rather than one set per
/// directory. A version of this keyed a set by a file's name and grouped by its parent, which
/// made a zone's two files two sets of one file. Neither set was a zone, so nothing read the
/// records and an archive holding a master file this build cannot read replaced a working
/// installation. Review found it.
///
/// A name that is not a revision number is left out. The pointer beside them is a file, so it is
/// left out as well.
fn generations_in(state_root: &Path) -> Result<Vec<StagedGeneration>, String> {
    let directory = state_root.join("generations");
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => entries,
        // An archive with no generations at all is refused above, by the check for the pointer.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{}: {error}", directory.display())),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("{}: {error}", directory.display()))?;
        let name = entry.file_name();
        let Some(revision) = name.to_str() else {
            continue;
        };
        // The name the generation store would write, and no other spelling of the number.
        // `01` parses as 1, and the store ignores a directory it cannot name from the number
        // (`config::Generations::revisions`). So reading one here refused an archive over a
        // directory that no start and no rollback would ever open. Found by review.
        let Ok(number) = revision.parse::<u64>() else {
            continue;
        };
        if number.to_string() != revision {
            continue;
        }
        if !entry
            .path()
            .symlink_metadata()
            .map_err(|error| format!("{}: {error}", entry.path().display()))?
            .is_dir()
        {
            continue;
        }
        found.push((
            number,
            StagedGeneration {
                name: Path::new("generations").join(revision),
                path: entry.path(),
            },
        ));
    }
    // By the number of the revision, not by the name: `10` sorts before `2` as text, and the
    // restore refuses with the first fault of the earliest generation. Review found it.
    found.sort_by_key(|(number, _)| *number);
    Ok(found
        .into_iter()
        .map(|(_, generation)| generation)
        .collect())
}

/// The record that the ledger of a staged archive holds for the generation that its pointer names,
/// where the archive carries a ledger. The revision that it names must be the pointer's.
///
/// `usable` reads the record once, here, and judges by it both the room of a larger set and the
/// moves that the adoption carries (`config::command::admit_restored`), and then holds the
/// generation to the same record ([`verifiable`]). So a read that fails is a refusal, never a
/// record that is not there (review FL-Y-002), and a record of another revision under the row of the
/// pointer is refused before it can give room or verify another directory (review FL-Y-001).
fn staged_record(staged_state: &Path) -> Result<config::ConfigGeneration, String> {
    let generations = config::Generations::new(staged_state);
    let Some(revision) = generations
        .current()
        .map_err(|error| format!("this archive's pointer cannot be read: {error}"))?
    else {
        return Err(String::from(
            "this archive names no active configuration, so there would be nothing to \
             serve after it replaced this state root. Nothing was written",
        ));
    };
    let unread = |error: String| format!("this archive's command log cannot be read: {error}");
    #[cfg(test)]
    if LEDGER_READ_FAILS.with(|fails| fails.replace(false)) {
        return Err(unread(String::from("a test failed the read")));
    }
    let control =
        state::ControlStore::open(staged_state).map_err(|error| unread(error.to_string()))?;
    let recorded = control
        .by_revision(revision)
        .map_err(|error| unread(error.to_string()))?
        .and_then(|row| row.generation);
    let Some(bytes) = recorded else {
        return Err(format!(
            "this archive points at revision {revision} and its command log has no \
             record of what that revision held, so a server restored from it could not \
             verify what it serves. Nothing was written"
        ));
    };
    let generation = config::ConfigGeneration::from_bytes(&bytes).map_err(|error| {
        format!("this archive's record of revision {revision} is not readable: {error}")
    })?;
    if generation.revision != revision {
        return Err(format!(
            "this archive points at revision {revision} and its command log records revision {} \
             in its place, so a server restored from it could not verify what it serves. Nothing \
             was written",
            generation.revision
        ));
    }
    Ok(generation)
}

/// Whether the generation a staged archive points at matches its own record, the one that
/// [`staged_record`] read. A start does the same thing to the real state root.
fn verifiable(staged_state: &Path, record: &config::ConfigGeneration) -> Result<(), String> {
    config::Generations::new(staged_state)
        .verify(record)
        .map_err(|error| {
            format!(
                "this archive's revision {} does not match what its own command log \
                 recorded for it, so a server restored from it would refuse to start: \
                 {error}. Nothing was written",
                record.revision
            )
        })
}

#[cfg(test)]
thread_local! {
    /// Whether the next read of the record of a staged archive on this thread fails, as a read of
    /// the ledger that fails once and then works (review FL-Y-002).
    static LEDGER_READ_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The passphrase from a file, with the whitespace at the ends taken off.
///
/// From a file rather than from an argument, because an argument is in the process
/// list and in the shell's history.
fn read_passphrase(file: Option<&Path>) -> Result<Option<tadoru_core::Secret>, String> {
    let Some(file) = file else {
        return Ok(None);
    };
    let text =
        std::fs::read_to_string(file).map_err(|error| format!("{}: {error}", file.display()))?;
    let text = text.trim();
    if text.is_empty() {
        return Err(format!("{} is empty", file.display()));
    }
    Ok(Some(tadoru_core::Secret::new(text)))
}

/// What a subcommand did, as a process exit code.
///
/// A failure is a message on standard error and a non-zero code, because these
/// run in a shell and in a deployment script.
pub fn run(command: ConfigCommand, roots: &Roots) -> std::process::ExitCode {
    match outcome_of(command, roots) {
        Outcome::Done => std::process::ExitCode::SUCCESS,
        Outcome::Failed(problem) => {
            eprintln!("tadoru config: {problem}");
            std::process::ExitCode::FAILURE
        }
        Outcome::FailedQuietly => std::process::ExitCode::FAILURE,
    }
}

/// What one `tadoru config` command ended as, for [`run`] and for a test that reads the words.
fn outcome_of(command: ConfigCommand, roots: &Roots) -> Outcome {
    // A name that the walk of the config root skips, such as `notes~`, is refused by the write
    // path whatever the text holds, so `apply` and `edit` say so first: before the socket is
    // probed, the file or standard input is read, `$EDITOR` is looked up or the state root is
    // claimed, and so before a revision number is spent (`04-command-write-path.md`).
    let named = match &command {
        ConfigCommand::Apply { file, as_file } => submission_name(file, as_file.as_deref())
            .and_then(|name| check_name(&roots.config.path, &name)),
        ConfigCommand::Edit { file } => check_name(&roots.config.path, file),
        _ => Ok(()),
    };
    if let Err(problem) = named {
        return Outcome::Failed(problem);
    }
    // The socket is asked about only by the commands that would use it. `validate`
    // reads one file alone where the socket cannot be reached, and `show` reads the
    // generation, so neither stops because a socket cannot be reached. Found by review.
    match command {
        ConfigCommand::Validate { file, json, alone } => validate(&file, roots, json, alone),
        ConfigCommand::Show { setting, json } => show(roots, setting.as_deref(), json).into(),
        ConfigCommand::Apply { file, as_file } => match answering(roots) {
            Ok(Some(server)) => apply_online(&server, &file, as_file.as_deref()).into(),
            Ok(None) => apply(roots, &file, as_file.as_deref()).into(),
            Err(problem) => Outcome::Failed(problem),
        },
        ConfigCommand::Edit { file } => match answering(roots) {
            Ok(Some(server)) => edit_online(roots, &server, &file).into(),
            Ok(None) => edit(roots, &file).into(),
            Err(problem) => Outcome::Failed(problem),
        },
        ConfigCommand::Rollback { revision } => match answering(roots) {
            Ok(Some(server)) => rollback_online(&server, revision).into(),
            Ok(None) => rollback(roots, revision).into(),
            Err(problem) => Outcome::Failed(problem),
        },
        ConfigCommand::RecoverPending => recover_pending(roots).into(),
    }
}

/// `tadoru config recover-pending`: with the state root to itself, move a record of owed lists
/// aside (task 10d of `11-console-parity/02-allow-and-block-lists.md`). A record that reads is set
/// aside too: a person asked, and the lists it owed stay in the config root.
fn recover_pending(roots: &Roots) -> Result<(), String> {
    print!("{}", recovered_pending(roots, unix_time())?);
    Ok(())
}

/// What [`recover_pending`] prints, at the time `now`.
fn recovered_pending(roots: &Roots, now: i64) -> Result<String, String> {
    let _claim = claim(roots, RESTORE_WAY_OUT)?;
    match config::watcher::pending::set_aside(&roots.state.path, now) {
        Ok(Some(aside)) => Ok(format!(
            "set the record of owed lists aside as {}\na list that it named enters once a path \
             source names it, and a change that writes over it keeps its bytes in \
             overwritten/. Start the server\n",
            aside.display()
        )),
        Ok(None) => Ok(String::from(
            "there is no record of owed lists, so nothing was set aside\n",
        )),
        Err(error) => Err(error.to_string()),
    }
}

/// Run one `tadoru blocklist` command.
pub fn blocklist(command: BlocklistCommand, roots: &Roots) -> std::process::ExitCode {
    let outcome = match command {
        BlocklistCommand::Import { which, file } => import(roots, which, &file),
        BlocklistCommand::Export { which } => export(roots, which),
        BlocklistCommand::Status { source } => status(roots, source.as_deref()),
        BlocklistCommand::Refresh { source } => pass_over(roots, &source, None),
        BlocklistCommand::Accept { source, checksum } => pass_over(roots, &source, Some(&checksum)),
    };
    match outcome {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("tadoru blocklist: {problem}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Turn blocking off for a while, or on again, on a server that is running.
///
/// No offline path, unlike every other command in this file: the switch is runtime state with
/// no file behind it, so a server that is not running has nothing for this to reach.
pub fn blocking(command: BlockingCommand, roots: &Roots) -> std::process::ExitCode {
    let outcome = match answering(roots) {
        Ok(Some(server)) => blocking_online(&server, command),
        Ok(None) => Err(String::from(
            "no server is answering on this runtime directory, and the switch has no file to \
             read or write without one",
        )),
        Err(problem) => Err(problem),
    };
    match outcome {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("tadoru blocking: {problem}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn blocking_online(
    server: &crate::socket::Running,
    command: BlockingCommand,
) -> Result<(), String> {
    let body = match command {
        BlockingCommand::Disable { duration } => {
            let seconds = duration.as_deref().map(parse_duration).transpose()?;
            match seconds {
                Some(seconds) => format!(r#"{{"disabled": true, "seconds": {seconds}}}"#),
                None => String::from(r#"{"disabled": true}"#),
            }
        }
        BlockingCommand::Enable => String::from(r#"{"disabled": false}"#),
        BlockingCommand::Status => {
            let answer = asking(server.read("/api/blocking/state"))?;
            if !answer.ok() {
                return Err(answer.problem());
            }
            return say_switch(&answer.body, Changed::Nothing);
        }
    };
    let answer = asking(server.change("PUT", "/api/blocking/state", &body, None))?;
    if !answer.ok() {
        return Err(answer.problem());
    }
    say_switch(&answer.body, Changed::Switch)
}

/// Show or flush the cache of the server on this runtime directory.
///
/// Both go through the socket, with the connection's own uid, so they need no token on the
/// machine. With no server answering, `flush --all` deletes the snapshot on disk under the state
/// root's lock, which is the cold start that command asks for. Every other form is refused, because
/// no cache is in memory (`06-advanced-cache/04-cache-api.md`).
/// Run an ACME command. The one there is needs the server stopped
/// (`08-encrypted-transports/06-acme.md`).
pub fn acme(command: AcmeCommand, roots: &Roots) -> std::process::ExitCode {
    let outcome = match command {
        AcmeCommand::RotateAccountKey => rotate_account_key(roots),
    };
    match outcome {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("tadoru acme: {problem}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// The state root of a command with the server stopped, held by a descriptor of its own: the
/// directory that the path names when the command starts, opened once, and named from then on
/// through the descriptor, so the configuration files, the password and the stores of files of
/// the command are those of one installation, whatever the path names later (review PW-X-101).
///
/// SQLite resolves the name through the descriptor to a path before it opens a database, the lock
/// of the claim and the ledger of the manager among them, so those two opens go by a path after
/// all. [`Held::verify`] checks, after them, that the path still names the directory of the
/// descriptor, and refuses before any request where it does not (review PW-Z-001). The opens can
/// already have written to the databases of the root that the path named, and a path that is
/// swapped away and back between the open and the check is not caught; the open task 15a of
/// `08-outbound-proxy.md` closes both (review PW-V-001).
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
        // one open of the state root that the command keeps.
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
        // The sandbox of the lanes refuses a file made under `/proc/self/fd/5` and `/proc/self/fd/6`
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

/// What an ACME command says when something holds the state root.
const ACME_WAY_OUT: &str = "Stop the server, run this again, and start the server afterwards. \
                            The server's renewal task writes the account, so the two cannot run \
                            together";

/// Rotate the account key of the authority that the running configuration names, under the
/// state root's lock.
fn rotate_account_key(roots: &Roots) -> Result<(), String> {
    let held = Held::open(roots)?;
    held.shown(rotate_held(&held))
}

/// [`rotate_account_key`] over the state root that `held` holds.
fn rotate_held(held: &Held) -> Result<(), String> {
    let roots = &held.roots;
    let _claim = claim(roots, ACME_WAY_OUT)?;
    let manager = open_made(roots)?;
    #[cfg(test)]
    after_the_opens();
    held.verify()?;
    let node = running_node(&manager, roots)?;
    #[cfg(test)]
    after_the_routes();
    let Some(entries) = node.acme() else {
        return Err(String::from(
            "node.toml names no acme_names, so this server has no ACME account to rotate",
        ));
    };
    let trust = crate::trust_store::TrustStore::load();
    // The routes of `node`, the revision that runs and not the checkout, and the password in
    // `secrets/node/`, read under the claim above, so each request of the rotation leaves this
    // machine as a request of the renewal task would (`08-outbound-proxy.md`, task 15, review
    // AR-P-001).
    let way = acme::client::Way::new(node.routes().clone(), stored_proxy_password(held)?);
    let client = acme::client::Client::new(trust.roots(), crate::RELEASE_VERSION, way);
    let store = acme::store::Store::new(&roots.state.path);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("this needs a runtime to reach the authority: {error}"))?;
    match runtime.block_on(acme::rotate::rotate(&client, &store, entries.directory())) {
        Ok(acme::rotate::Rotated::Rotated { account }) => {
            println!("the account {account} has a new key, and the old one no longer signs for it");
            Ok(())
        }
        Ok(acme::rotate::Rotated::Finished { account }) => {
            println!(
                "a rotation that stopped in the middle had reached the authority. The account \
                 {account} keeps the key it made, and no new one was made"
            );
            Ok(())
        }
        Err(error) => Err(error.to_string()),
    }
}

/// The `node.toml` of the running configuration: the active generation's, or the file in the
/// config root where no generation exists yet.
///
/// The config root only where no revision runs. Every revision holds a `node.toml`, so a running
/// one without it is damaged, and the checkout is not what runs. Review found the checkout read
/// in its place.
fn running_node(manager: &ConfigManager, roots: &Roots) -> Result<config::Node, String> {
    let running = running_bytes(manager, config::node::FILE)?;
    let current = manager
        .generations()
        .current()
        .map_err(|error| error.to_string())?;
    node_of(
        running,
        current,
        &roots.config.path.join(config::node::FILE),
    )
}

/// The node settings from what the running revision holds for `node.toml`, or from `file` in
/// the config root where no revision runs. Apart from [`running_node`] so that a test can hand
/// it a running revision without the file, which no store this server writes can hold.
fn node_of(
    running: Option<Vec<u8>>,
    current: Option<u64>,
    file: &Path,
) -> Result<config::Node, String> {
    match (running, current) {
        (Some(bytes), _) => {
            let text = String::from_utf8(bytes)
                .map_err(|_| String::from("the configuration that is running is not text"))?;
            let raw: config::raw::Node =
                toml::from_str(&text).map_err(|error| format!("{}: {error}", file.display()))?;
            config::Node::validate(raw, file).map_err(|error| error.to_string())
        }
        (None, Some(revision)) => Err(format!(
            "revision {revision} holds no {}, which every configuration holds. Roll back to a \
             revision that verifies, or restore from a backup",
            config::node::FILE
        )),
        (None, None) => config::Node::read(file).map_err(|error| error.to_string()),
    }
}

pub fn cache(command: CacheCommand, roots: &Roots) -> std::process::ExitCode {
    let outcome = match answering(roots) {
        Ok(Some(server)) => cache_online(&server, command),
        Ok(None) => cache_offline(roots, &command),
        Err(problem) => Err(problem),
    };
    match outcome {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("tadoru cache: {problem}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn cache_offline(roots: &Roots, command: &CacheCommand) -> Result<(), String> {
    match command {
        CacheCommand::Flush { all: true, .. } => {
            let _claim = claim(
                roots,
                "Nothing answers on the socket, so another command holds it. Wait for that \
                 command to end, then run this again",
            )?;
            match crate::snapshots::delete_under(&roots.state.path) {
                true => {
                    println!(
                        "no server is running, so the snapshot on disk is deleted. The next start \
                         begins with an empty cache"
                    );
                    Ok(())
                }
                false => Err(String::from(
                    "the snapshot on disk could not be deleted. Delete cache/snapshot.bin under \
                     the state root by hand",
                )),
            }
        }
        _ => Err(String::from(
            "no server is answering on this runtime directory, and the cache is in the memory of \
             a running server. Only `flush --all` works without one",
        )),
    }
}

fn cache_online(server: &crate::socket::Running, command: CacheCommand) -> Result<(), String> {
    match command {
        CacheCommand::Show {
            name,
            limit,
            after,
            json,
        } => {
            let mut route = String::from("/api/cache");
            let mut sep = '?';
            for (key, value) in [
                ("name", name),
                ("limit", limit.map(|limit| limit.to_string())),
                ("after", after),
            ] {
                if let Some(value) = value {
                    route.push(sep);
                    route.push_str(key);
                    route.push('=');
                    route.push_str(&query_value(&value));
                    sep = '&';
                }
            }
            let answer = asking(server.read(&route))?;
            if !answer.ok() {
                return Err(answer.problem());
            }
            if json {
                println!("{}", answer.body);
                return Ok(());
            }
            print_lines(&cache_lines(&answer.body)?);
            Ok(())
        }
        CacheCommand::Flush { name, below, all } => {
            let body = match (all, name) {
                (true, _) => serde_json::json!({ "all": true }),
                (false, Some(name)) => serde_json::json!({ "name": name, "below": below }),
                (false, None) => return Err(String::from("name a name to flush, or --all")),
            };
            let answer =
                asking(server.change("POST", "/api/cache/flush", &body.to_string(), None))?;
            if !answer.ok() {
                return Err(answer.problem());
            }
            let answered: serde_json::Value = serde_json::from_str(&answer.body)
                .map_err(|error| format!("the server's answer is not a flush's counts: {error}"))?;
            // Each count is required. An answer that lacks one is not read as zero, because a
            // flush that says it removed nothing when nobody knows is the wrong direction.
            let count = |store: &str| {
                answered["flushed"][store].as_u64().ok_or_else(|| {
                    format!(
                        "the server's answer has no count of {store}: {}",
                        answer.body
                    )
                })
            };
            println!(
                "flushed {} names, {} tailored answers and {} zone cuts",
                count("answers")?,
                count("tailored")?,
                count("delegations")?
            );
            Ok(())
        }
    }
}

/// A value for a query string, with every byte outside the unreserved set of RFC 3986 section 2.3
/// written as `%XX`.
fn query_value(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte));
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// A browse the way a person reads it, one line each: the name, each entry, the cut, and the labels
/// below.
fn cache_lines(body: &str) -> Result<Vec<String>, String> {
    let answered: serde_json::Value = serde_json::from_str(body)
        .map_err(|error| format!("the server's answer is not a browse of the cache: {error}"))?;
    let mut lines = Vec::new();
    let text = |value: &serde_json::Value| value.as_str().unwrap_or("").to_string();
    let empty = Vec::new();
    let list = |value: &serde_json::Value| value.as_array().unwrap_or(&empty).clone();
    lines.push(text(&answered["name"]));
    let stale = |entry: &serde_json::Value| match entry["stale"].as_bool() {
        Some(true) => " stale",
        _ => "",
    };
    // Every value is `unchecked` until the server validates, so only another word is printed.
    let checked = |entry: &serde_json::Value| match entry["validation"].as_str() {
        Some("unchecked") | None => String::new(),
        Some(other) => format!(" {other}"),
    };
    for entry in list(&answered["entries"]) {
        lines.push(format!(
            "  {:<6} {:<10} {}s{}{}",
            text(&entry["type"]),
            text(&entry["kind"]),
            entry["ttl"],
            stale(&entry),
            checked(&entry)
        ));
        for record in list(&entry["records"]) {
            lines.push(format!("    {}", text(&record)));
        }
        if entry["soa"].is_string() {
            lines.push(format!("    {}", text(&entry["soa"])));
        }
    }
    if answered["does_not_exist"].is_object() {
        let denied = &answered["does_not_exist"];
        lines.push(format!(
            "  does not exist, {}s{}",
            denied["ttl"],
            stale(denied)
        ));
        // A bare denial came with no SOA, so it has no line of one.
        if denied["soa"].is_string() {
            lines.push(format!("    {}", text(&denied["soa"])));
        }
    }
    if answered["denied_by"].is_string() {
        lines.push(format!("  denied by {}", text(&answered["denied_by"])));
    }
    for tailored in list(&answered["tailored"]) {
        let network = match tailored["network"].as_str() {
            Some(network) => format!(" for {network}"),
            None => String::new(),
        };
        lines.push(format!(
            "  {} tailored{network}, {}s",
            text(&tailored["type"]),
            tailored["ttl"]
        ));
        for record in list(&tailored["records"]) {
            lines.push(format!("    {}", text(&record)));
        }
    }
    if answered["delegation"].is_object() {
        let cut = &answered["delegation"];
        let failing = match cut["failing"].as_bool() {
            Some(true) => ", failing",
            _ => "",
        };
        lines.push(format!("  zone cut, {}s{failing}", cut["ttl"]));
        for server in list(&cut["servers"]) {
            let addresses: Vec<String> = list(&server["addresses"]).iter().map(text).collect();
            lines.push(format!(
                "    {} {}",
                text(&server["name"]),
                addresses.join(" ")
            ));
        }
    }
    match answered["names_hidden"].as_bool() {
        Some(true) => lines.push(String::from(
            "  names below are hidden, because store_names is off",
        )),
        _ => {
            let below = list(&answered["below"]);
            if !below.is_empty() {
                lines.push(String::from("  below:"));
            }
            for label in below {
                lines.push(format!(
                    "    {:<24} {}",
                    text(&label["label"]),
                    label["names"]
                ));
            }
            if answered["more"].is_string() {
                lines.push(format!("  more: --after {}", text(&answered["more"])));
            }
        }
    }
    let totals = &answered["totals"];
    lines.push(format!(
        "  in all: {} names ({} older) in {} bytes, {} tailored answers in {} bytes, {} zone cuts \
         in {} bytes",
        totals["answers"]["names"],
        totals["answers"]["older"],
        totals["answers"]["bytes"],
        totals["tailored"]["answers"],
        totals["tailored"]["bytes"],
        totals["delegations"]["cuts"],
        totals["delegations"]["bytes"]
    ));
    Ok(lines)
}

/// Say what one pattern does to the names after it, reading no file.
///
/// The pattern becomes a real rule and the names go through the real matcher. So a pattern this
/// refuses is a pattern `blocking.toml` refuses, and a name this matches is a name the same rule
/// matches in the server. Whether the query loses the name is a longer question, because a list,
/// an allow rule, the kill switch and a `bypass` client all speak as well. A test that compared
/// the two texts itself answers about this function rather than about the server
/// (`07-regex-rules.md`).
pub fn regex_pattern(words: &[String], qtype: &str, invert: bool) -> std::process::ExitCode {
    reported(one_pattern(words, qtype, invert))
}

/// Say what the pattern rules of the running revision do to these names, group by group.
///
/// Read-only, and it takes no lock. It reads the pointer and the generation directory the way
/// `show` does, so it answers while the server runs and it changes nothing in a state root this
/// process has no business writing to.
pub fn regex_running(roots: &Roots, words: &[String], qtype: &str) -> std::process::ExitCode {
    reported(running_patterns(roots, words, qtype))
}

/// Say whether the server on this runtime directory is serving.
///
/// The exit code is the interface, because a supervisor reads a code rather than a line
/// (`04-blocking-and-first-deploy/13-packaging-basics.md`). Zero where the socket answers and the
/// server is serving a revision. Non-zero where nothing answers, where the socket is missing, or
/// where the answer says no revision is current.
///
/// Some things in that answer do not fail it. `last_failure` is the newest change that was
/// refused, and it stays there after the server recovers, so a command that failed on it would
/// report a server as unhealthy for ever because of one bad edit last week. A blocklist serving no
/// rules does not either: the server keeps answering, and the source keeps whatever it held. Nor
/// do the clock and the zones that take no update, because the rest of the server answers. Nor
/// does a listener whose sockets do not hold the device of their name: this command says whether
/// the server answers, and a restart is a choice of its own, which fails while the device is still
/// missing (review DH-X-103).
pub fn health(roots: &Roots, json: bool) -> std::process::ExitCode {
    match healthy(roots, json) {
        Ok(line) => {
            println!("{line}");
            std::process::ExitCode::SUCCESS
        }
        Err(problem) => {
            eprintln!("tadoru: {problem}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// The line to print, or what to say instead.
fn healthy(roots: &Roots, json: bool) -> Result<String, String> {
    let Some(server) = answering(roots)? else {
        return Err(format!(
            "no server is answering on {}. It looked for {}, which a running server holds",
            roots.runtime.path.display(),
            crate::socket::SOCKET
        ));
    };
    let answer = asking(server.read("/api/health"))?;
    if !answer.ok() {
        return Err(format!(
            "the server answered {} for its own health: {}",
            answer.status,
            answer.problem()
        ));
    }
    let health: serde_json::Value = serde_json::from_str(&answer.body)
        .map_err(|error| format!("the health answer is not JSON this build reads: {error}"))?;
    let revision = health.get("revision").and_then(serde_json::Value::as_u64);
    // Zero means nothing is published, which is a server that answers this endpoint and no query.
    // No build reaches it: the socket is bound after the first generation is current, so a server
    // that answers at all is serving one. Review pointed that out, and the guard stays rather than
    // becoming an assumption written nowhere. What this command really proves is that the socket
    // answers, which is the only liveness a server can honestly report about itself.
    match revision {
        Some(revision) if revision > 0 => {}
        _ => {
            return Err(String::from(
                "the server is answering and serving no revision, so it holds no configuration \
                 yet. A start that refused its generation looks like this, and the log says why",
            ));
        }
    }
    if json {
        return Ok(answer.body);
    }
    Ok(health_line(revision.unwrap_or_default(), &health))
}

/// The words of the reasons that this build knows. A later server can send another, which
/// the line shows as `other`, as the schema asks of a client (review QP-X-102). A test holds the
/// list to the enum of the API (review QP-Z-005).
const OFF_WORDS: [&str; 20] = [
    "not_linux",
    "no_store_id",
    "place_unread",
    "place_unwritten",
    "place_unrecorded",
    "unfit",
    "unreachable",
    "not_memory",
    "ramfs",
    "unbounded",
    "one_directory",
    "open_path",
    "directory",
    "store_file",
    "no_room",
    "moved",
    "unopenable",
    "unmeasured",
    "no_thread",
    "panicked",
];

/// What the line says of the place of the query log after its state: `in memory` for a log that
/// runs there, the reason word of a log that is off, `full` for a log in memory that writes no row
/// for want of room, and the directory of an old copy, and `unmeasured` for one that cannot measure its room (task 19e of
/// `11-console-parity/04-logs-and-stats.md`). None of them changes the exit code.
fn telemetry_parts(state: &str, telemetry: Option<&serde_json::Value>) -> String {
    let Some(telemetry) = telemetry else {
        return String::new();
    };
    let word = |value: &serde_json::Value, key: &str| {
        value
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let known = |word: String, known: &[&str]| match known.contains(&word.as_str()) {
        true => word,
        false => String::from("other"),
    };
    let mut said = String::new();
    match (state, telemetry.get("off")) {
        ("off", Some(off)) => {
            if let Some(reason) = word(off, "reason") {
                said.push_str(&format!(": {}", known(reason, &OFF_WORDS)));
            }
        }
        ("ready", _) => {
            match telemetry
                .get("effective")
                .and_then(|effective| word(effective, "storage"))
                .map(|storage| known(storage, &["disk", "memory"]))
                .as_deref()
            {
                Some("memory") => said.push_str(" in memory"),
                Some("other") => said.push_str(" in other storage"),
                _ => {}
            }
            if telemetry.get("full").is_some() {
                said.push_str(", query log full");
            }
            // A store in memory that cannot measure its room writes no row either (review
            // QP-A-111).
            if telemetry.get("unmeasured").is_some() {
                said.push_str(", query log unmeasured");
            }
        }
        _ => {}
    }
    if let Some(old_copy) = telemetry.get("old_copy") {
        match (
            word(old_copy, "state").map(|state| known(state, &["unknown", "left", "unread"])),
            word(old_copy, "directory"),
        ) {
            (Some(state), Some(directory)) if state == "left" => {
                said.push_str(&format!(", an old copy of the query log at {directory}"));
            }
            (Some(state), _) if state == "other" => {
                said.push_str(", an old copy of the query log: other");
            }
            _ => {}
        }
    }
    said
}

/// The one line, from what the endpoint holds rather than from anything this invents.
///
/// The clock gets a part only where the grace policy applies. A clock that a time client set, or
/// one used as it reads after the window, is the normal case, and the line says nothing about it.
/// The exit code does not follow the clock: a restart does not set a clock, so a supervisor that
/// restarts over it restarts for ever.
fn health_line(revision: u64, health: &serde_json::Value) -> String {
    let mut said = format!("ok, revision {revision}");
    if let Some(lists) = health.get("blocking") {
        let count = |name: &str| lists.get(name).and_then(serde_json::Value::as_u64);
        if let (Some(serving), Some(sources)) = (count("serving"), count("sources")) {
            said.push_str(&format!(", {serving} of {sources} blocklists serving"));
        }
    }
    // The query log, after the blocklists. The line says all three states, so a start that waits
    // on a migration reads as that and not as a log that is missing.
    if let Some(state) = health.get("query_log").and_then(serde_json::Value::as_str) {
        said.push_str(&format!(", query log {state}"));
        said.push_str(&telemetry_parts(state, health.get("telemetry")));
    }
    let clock = health
        .get("clock")
        .and_then(|clock| clock.get("state"))
        .and_then(serde_json::Value::as_str);
    match clock {
        Some("unconfirmed") => {
            said.push_str(", clock unconfirmed: time servers answer unvalidated");
        }
        Some("wrong") => {
            said.push_str(", clock wrong: signed names fail, and time servers answer unvalidated");
        }
        _ => {}
    }
    // Each zone that takes no dynamic update as its journal says, counted by what it answers. The
    // `zones` list of `--json` names each one with its reason.
    if let Some(zones) = health.get("zones").and_then(serde_json::Value::as_array) {
        let count = |state: &str| {
            zones
                .iter()
                .filter(|zone| zone.get("state").and_then(serde_json::Value::as_str) == Some(state))
                .count()
        };
        let zones_of = |count: usize| match count {
            1 => String::from("1 zone"),
            more => format!("{more} zones"),
        };
        match count("off") {
            0 => {}
            off => said.push_str(&format!(", {} turned off", zones_of(off))),
        }
        match count("stopped") {
            0 => {}
            stopped => said.push_str(&format!(", {} stopped", zones_of(stopped))),
        }
        match count("at_files") {
            0 => {}
            at_files => said.push_str(&format!(
                ", {} serving files and taking no update",
                zones_of(at_files)
            )),
        }
        match count("unsettled") {
            0 => {}
            unsettled => said.push_str(&format!(
                ", {} unsettled and taking no update",
                zones_of(unsettled)
            )),
        }
        // A frozen zone answers as before, and one frozen for more than a day carries a note,
        // because a freeze that was forgotten refuses every update of a DHCP server. A zone in
        // another state that is frozen too carries the note in that entry, so it counts here too.
        let long = zones
            .iter()
            .filter(|zone| zone.get("note").is_some())
            .count();
        let frozen = zones
            .iter()
            .filter(|zone| {
                zone.get("state").and_then(serde_json::Value::as_str) == Some("frozen")
                    || zone.get("note").is_some()
            })
            .count();
        match (frozen, long) {
            (0, _) => {}
            (frozen, 0) => said.push_str(&format!(", {} frozen", zones_of(frozen))),
            (frozen, long) => said.push_str(&format!(
                ", {} frozen, {long} for more than a day",
                zones_of(frozen)
            )),
        }
    }
    said.push_str(&device_part(health));
    if let Some(expiry) = health.get("expiry") {
        said.push_str(&expiry_part(expiry));
    }
    said.push_str(&self_signed_part(health));
    if health.get("last_failure").is_some() {
        said.push_str(", and a past change was refused");
    }
    if health.get("blocking_disabled").is_some() {
        said.push_str(", with blocking off");
    }
    said
}

/// The states of `listener_devices` that the line knows. A later server can send another, which
/// the line counts apart (review QP-X-102). A test holds the list to the enum of the API.
const DEVICE_WORDS: [&str; 3] = ["gone", "made_again", "renamed"];

/// The parts of the line for `listener_devices` of the health report: the listeners with sockets
/// on an index that no device has, which take no query on those sockets, the listeners whose
/// device has another name, and the listeners in a state that this build does not know (task 18b
/// of `11-console-parity/06-transport-settings.md`, review DH-P-004). A listener with sockets in
/// several states counts once in each part that applies. None of them changes the exit code.
fn device_part(health: &serde_json::Value) -> String {
    let Some(listeners) = health
        .get("listener_devices")
        .and_then(serde_json::Value::as_array)
    else {
        return String::new();
    };
    let count = |applies: &dyn Fn(&str) -> bool| {
        listeners
            .iter()
            .filter(|listener| {
                listener
                    .get("states")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|states| {
                        states.iter().any(|state| {
                            applies(
                                state
                                    .get("state")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or_default(),
                            )
                        })
                    })
            })
            .count()
    };
    let listeners_of = |count: usize| match count {
        1 => String::from("1 listener"),
        more => format!("{more} listeners"),
    };
    let mut said = String::new();
    match count(&|word| word == "gone" || word == "made_again") {
        0 => {}
        lost => said.push_str(&format!(
            ", {} with sockets on a device index that no device has now",
            listeners_of(lost)
        )),
    }
    match count(&|word| word == "renamed") {
        0 => {}
        renamed => said.push_str(&format!(
            ", {} whose device has another name now",
            listeners_of(renamed)
        )),
    }
    match count(&|word| !DEVICE_WORDS.contains(&word)) {
        0 => {}
        other => said.push_str(&format!(
            ", {} in another device state",
            listeners_of(other)
        )),
    }
    said
}

/// The part of the line for a certificate that the server made, with its state and its two
/// fingerprints, which the operator compares with what a browser or a client shows (ADR-344 point
/// 6). The state comes with them, so a renewal that waits or failed shows beside the fingerprints of
/// the certificate that still serves. Before the first certificate serves, the part gives the state
/// alone, so a first activation that waits or failed shows on the line (review SR-X-103). Such a
/// certificate is the one whose file is `pki/self-signed/current`. Empty where there is none.
fn self_signed_part(health: &serde_json::Value) -> String {
    let Some(certificates) = health
        .get("certificates")
        .and_then(serde_json::Value::as_array)
    else {
        return String::new();
    };
    certificates
        .iter()
        .filter_map(|certificate| {
            let text = |value: Option<&serde_json::Value>| {
                value.and_then(serde_json::Value::as_str).map(str::to_owned)
            };
            let fingerprints = certificate.get("fingerprints");
            if fingerprints.is_none()
                && text(certificate.get("file")).as_deref() != Some(tadoru_core::SELF_SIGNED_FILE)
            {
                return None;
            }
            let state = text(certificate.get("state")).unwrap_or_else(|| String::from("unknown"));
            let leaf = fingerprints.and_then(|found| text(found.get("certificate_sha256")));
            let key = fingerprints.and_then(|found| text(found.get("public_key_sha256")));
            Some(match (leaf, key) {
                (Some(leaf), Some(key)) => {
                    format!(", self-signed certificate {state}, SHA-256 {leaf}, key SHA-256 {key}")
                }
                _ => format!(", self-signed certificate {state}, and none serves yet"),
            })
        })
        .collect()
}

/// The parts of the line for `expiry` of the health report: the zone clock, the gate, and the
/// zones whose expiry sweep a check refused or that failed (task 22, review ES22-P-008).
fn expiry_part(expiry: &serde_json::Value) -> String {
    let word = |value: Option<&serde_json::Value>, key: &str| {
        value
            .and_then(|value| value.get(key))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let mut said = String::new();
    let clock = expiry.get("clock");
    match (
        word(clock, "state").as_deref(),
        word(clock, "ends").as_deref(),
    ) {
        (Some("held"), Some("quiet")) => said.push_str(", zone clock held for a quiet hour"),
        (Some("held"), _) => said.push_str(", zone clock held until the resume"),
        (Some("outage"), _) => {
            said.push_str(", zone clock in the outage of the stop: records of it wait");
        }
        (Some("broken"), _) => said.push_str(", zone clock broken until a restart"),
        (Some("ended"), _) => said.push_str(", expiry sweep ended until a restart"),
        (Some("stopped"), _) => said.push_str(", zone clock stopped"),
        (Some("unsampled"), _) => said.push_str(", host clocks gave no coherent reading"),
        _ => {}
    }
    // The fix of the step comes first: a resume on a mount that refuses the sync of a directory
    // fails again (reviews ES22-005, ES22-A-004).
    if let Some(step) = word(clock, "unwritten") {
        let fix = match step.as_str() {
            "directory-sync" | "aside-sync" => {
                "put the state root on a file system that syncs a directory"
            }
            _ => "make sure that the state root takes writes",
        };
        said.push_str(&format!(
            ", aging.clock not written ({step}): {fix}, then run `tadoru zone clock resume`"
        ));
    }
    if let Some(gate) = word(Some(expiry), "gate") {
        said.push_str(&format!(", record expiry held by the clock gate ({gate})"));
    }
    let zones = expiry
        .get("zones")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let count = |reasons: &[&str]| {
        zones
            .iter()
            .filter(|zone| {
                zone.get("blocked")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|blocked| reasons.contains(&blocked))
            })
            .count()
    };
    let zones_of = |count: usize| match count {
        1 => String::from("1 zone"),
        more => format!("{more} zones"),
    };
    match count(&["rule", "cross-file"]) {
        0 => {}
        refused => said.push_str(&format!(
            ", {} with a refused expiry sweep",
            zones_of(refused)
        )),
    }
    match count(&["failed"]) {
        0 => {}
        failed => said.push_str(&format!(
            ", {} with a failed expiry sweep",
            zones_of(failed)
        )),
    }
    said
}

/// Print the report, or the refusal, and say which of the two it was.
///
/// The two forms build their whole report before anything prints it, so a test reads what an
/// operator reads. A version that printed as it went could only be tested by what it refused,
/// which is the half of this command that matters least.
fn reported(report: Result<String, String>) -> std::process::ExitCode {
    match report {
        Ok(text) => {
            print!("{text}");
            std::process::ExitCode::SUCCESS
        }
        Err(problem) => {
            eprintln!("tadoru regex-test: {problem}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn one_pattern(words: &[String], qtype: &str, invert: bool) -> Result<String, String> {
    let qtype = qtype_of(qtype)?;
    let Some((pattern, names)) = words.split_first() else {
        return Err(String::from(
            "takes a pattern and then the names to test it against",
        ));
    };
    if names.is_empty() {
        return Err(format!(
            "names the pattern {pattern} and no name to test it against. Write the names after \
             it, or ask the running configuration with --running"
        ));
    }

    let mut rule = blocklist::RegexRule::new(0, pattern.clone(), blocklist::Action::Block);
    rule.invert = invert;
    // The rule's own check first, because it names the pattern and the limit it passed. The
    // compile below says only that a program would not build.
    rule.check()
        .map_err(|problem| format!("{pattern} is not a rule this server can use: {problem}"))?;
    let group = tadoru_core::GroupName::default_group();
    let refuse = |problem: blocklist::BlocklistError| {
        format!("{pattern} is not a rule this server can use: {problem}")
    };
    // A program of one pattern, which is what a revision holding this one rule would build.
    let programs =
        std::sync::Arc::new(blocklist::Programs::compile([rule.pattern.as_str()]).map_err(refuse)?);
    let block = std::sync::Arc::new(
        blocklist::Patterns::of(
            [std::sync::Arc::new(rule)],
            blocklist::Action::Block,
            &group,
            &programs,
        )
        .map_err(refuse)?,
    );
    // The same pair a group of a revision holds, with nothing in the allow half. `search` below
    // is then the call the query path makes.
    let held =
        blocklist::GroupPatterns::new(programs, Default::default(), block).map_err(refuse)?;

    let kind = match invert {
        true => "an inverted block rule",
        false => "a block rule",
    };
    let mut report = format!("{pattern} as {kind} for query type {qtype}\n");
    for name in names {
        let text = escaped_name(name)?;
        let answer = match held.search(&text).block(qtype).is_some() {
            true => "blocked",
            false => "not blocked",
        };
        report.push_str(&format!("  {name}: {answer}\n"));
    }
    Ok(report)
}

fn running_patterns(roots: &Roots, words: &[String], qtype: &str) -> Result<String, String> {
    let qtype = qtype_of(qtype)?;
    if words.is_empty() {
        return Err(String::from("takes the names to ask about"));
    }

    let generations = config::Generations::new(&roots.state.path);
    let revision = generations
        .current()
        .map_err(|error| error.to_string())?
        .ok_or("there is no configuration yet: nothing has been adopted")?;
    let files = generations
        .files(revision)
        .map_err(|error| error.to_string())?;
    // A file a revision does not hold is a file nobody wrote, which is no rules and the default
    // group. Both files are optional, and this is the same answer the readers give for one that
    // is not on disk.
    let text = |name: &str| {
        files
            .get(&PathBuf::from(name))
            .map(|(contents, _)| String::from_utf8_lossy(contents).into_owned())
    };
    // The path under the config root rather than the bare file name. A `path` source is resolved
    // against the parent of the file it was named in, so a bare name points that at the current
    // directory. Found by review.
    let blocking = match text(config::blocking::FILE) {
        Some(text) => {
            config::Blocking::from_text(&text, &roots.config.path.join(config::blocking::FILE))
                .map_err(|error| error.to_string())?
        }
        None => config::Blocking::default(),
    };
    let clients = match text(config::clients::FILE) {
        Some(text) => {
            config::clients::from_text(&text, &roots.config.path.join(config::clients::FILE))
                .map_err(|error| error.to_string())?
        }
        None => config::clients::Checked::default(),
    };
    // The same builder the validator runs, so the sets here are the sets the server holds. The
    // config root is the argument it names a refusal with, and nothing under it is read.
    let per_group = config::patterns::compile(&roots.config.path, &blocking, &clients)
        .map_err(|error| error.to_string())?;

    // The second line is said once, because the lines below are about the pattern rules and a
    // reader who takes them for the whole decision reads them wrong. A name list can block a
    // name no pattern matches, and a name a list blocked keeps the list's answer rather than the
    // rule's. Review found the first version claiming the rule's answer for that case
    // (`04-blocking-and-first-deploy/06-client-groups.md`).
    let mut report = format!(
        "revision {revision}, query type {qtype}\nthis reads the pattern rules only, and a name \
         list can block or allow a name on its own\n"
    );
    for name in words {
        let text = escaped_name(name)?;
        report.push_str(&format!("{name}\n"));
        // The group list rather than the compiled map, because a group carries two things the
        // answer needs: whether it tests anything at all, and what its blocked answer is.
        // `compile` writes one entry per group of this same revision, so a name it does not hold
        // is a wiring error in this server rather than a configuration somebody wrote.
        for group in clients.groups() {
            let Some(held) = per_group.get(&group.name) else {
                report.push_str(&format!(
                    "  {}: this build compiled no pattern rules for the group\n",
                    group.name
                ));
                continue;
            };
            // A group with `blocking = false` tests nothing, so a rule that matches here is a
            // rule the query path never reaches. Saying which rule would have matched is a lie
            // about what the server does. Found by review.
            if !group.blocking {
                report.push_str(&format!(
                    "  {}: nothing is tested, because the group sets blocking = false\n",
                    group.name
                ));
                continue;
            }
            // One search of the group's program, read by both halves, the same as the query path
            // does it.
            let searched = held.search(&text);
            // The allow half first, because that is the order the query path asks in: an allow
            // pattern is the last chance to cancel a block, and a block pattern cannot beat it.
            let answer = if let Some(rule) = searched.allow(qtype) {
                format!("allow rule {} matches", rule.pattern)
            } else if let Some(rule) = searched.block(qtype) {
                // "matches, and its answer is", rather than "blocked, and the server answers
                // with". A name a list blocked already answers from that list, and the pattern
                // below only matched. Both versions before this one said more than that. Found
                // by review, twice.
                format!(
                    "block rule {} matches, and its answer is {}",
                    rule.pattern,
                    answer_for(rule, group, &blocking, qtype)
                )
            } else {
                String::from("no pattern rule matches")
            };
            report.push_str(&format!("  {}: {answer}\n", group.name));
        }
    }
    Ok(report)
}

/// What this rule answers for this group and this query type.
///
/// This rule rather than this server. The caller reaches here with a pattern that matched, and a
/// name a list blocked first never reaches the pattern at all. So this is the answer of the rule
/// it is given, and the report says so in those words.
///
/// The query type is here because the answer depends on it. A mode carries an address per family,
/// and a question for the other family gets an empty answer rather than that address. A transfer
/// is decided before the rules, whatever the mode says, and `block_report` answers a TXT question
/// ahead of the mode.
/// A version of this that read the mode alone reported an address for every type, which review
/// found.
///
/// It repeats the order of `pipeline`, which is the only place that builds the answer for real.
/// Two copies of one order can differ, so a change there needs a change here. The alternative,
/// asking `pipeline` for a synthesized message, needs a `Question` and a `Hit` that no offline
/// command holds.
fn answer_for(
    rule: &blocklist::RegexRule,
    group: &config::clients::GroupConfig,
    blocking: &config::Blocking,
    qtype: blocklist::RecordType,
) -> String {
    use blocklist::RecordType;

    if matches!(qtype, RecordType::AXFR | RecordType::IXFR) {
        return String::from(
            "the decision of a zone transfer, which comes before the blocking rules: the zone where \
             its transfer rules allow the client, and a refusal where they do not",
        );
    }
    if blocking.block_report() && qtype == RecordType::TXT {
        return String::from("a TXT record explaining the block, because block_report is on");
    }
    // Rule, then group, then global. The rule's own `mode` is the override, and a group that
    // names none takes what `blocking.toml` says.
    let answer = rule
        .mode
        .or(group.blocked)
        .unwrap_or_else(|| blocking.blocked());
    if answer == tadoru_core::Blocked::NxDomain {
        return String::from("NXDOMAIN");
    }
    // The addresses per family, the way `pipeline` reads the mode. `Blocked::v4` is not this:
    // `zero` answers the null address and reports no address of its own.
    let (four, six) = match answer {
        tadoru_core::Blocked::Zero => (
            Some(std::net::Ipv4Addr::UNSPECIFIED.to_string()),
            Some(std::net::Ipv6Addr::UNSPECIFIED.to_string()),
        ),
        tadoru_core::Blocked::NoData | tadoru_core::Blocked::NxDomain => (None, None),
        tadoru_core::Blocked::V4(four) => (Some(four.to_string()), None),
        tadoru_core::Blocked::V6(six) => (None, Some(six.to_string())),
        tadoru_core::Blocked::Both(four, six) => (Some(four.to_string()), Some(six.to_string())),
    };
    let empty = String::from("an empty answer, which is NOERROR and no records");
    match qtype {
        RecordType::A => four.map_or(empty, |four| format!("the address {four}")),
        RecordType::AAAA => six.map_or(empty, |six| format!("the address {six}")),
        RecordType::ANY => match (four, six) {
            (Some(four), Some(six)) => format!("the addresses {four} and {six}"),
            (Some(four), None) => format!("the address {four}"),
            (None, Some(six)) => format!("the address {six}"),
            (None, None) => empty,
        },
        // Every other type gets an empty answer, whatever addresses the mode carries.
        _ => empty,
    }
}

/// One name as the matcher reads it: parsed, then escaped.
///
/// The escaped form rather than the text somebody typed, because that is what a pattern is
/// tested against. A caller cannot pass the other one, because the escaping is a type
/// (`blocklist::EscapedText`).
fn escaped_name(name: &str) -> Result<blocklist::EscapedText, String> {
    let held = blocklist::Name::new(name.as_bytes())
        .map_err(|problem| format!("{name} is not a name: {problem}"))?;
    Ok(blocklist::escaped_text_of(held.encoded()))
}

/// One query type, by word or by number.
fn qtype_of(word: &str) -> Result<blocklist::RecordType, String> {
    blocklist::RecordType::parse(word).ok_or_else(|| {
        format!(
            "{word} is not a query type this build names. Write a type such as A or AAAA, or the \
             number form such as TYPE18"
        )
    })
}

/// A number and a unit, as seconds: `10m` is 600, `2h` is 7200, `600s` is 600.
///
/// One letter, so a caller who means minutes cannot silently mean seconds. The bound on how
/// long a timed disable runs is the server's, and this only turns words into seconds for it to
/// test.
fn parse_duration(text: &str) -> Result<u64, String> {
    let bad = || {
        format!(
            "{text} is not a duration. Write a number and a unit, one of s, m or h: 10m, 2h or \
             600s"
        )
    };
    let (count, scale) = match text.strip_suffix('s') {
        Some(count) => (count, 1),
        None => match text.strip_suffix('m') {
            Some(count) => (count, 60),
            None => match text.strip_suffix('h') {
                Some(count) => (count, 3600),
                None => return Err(bad()),
            },
        },
    };
    let count: u64 = count.parse().map_err(|_| bad())?;
    // Checked, because the multiplication is where a large number goes wrong rather than where
    // it is read. `5124095576030432h` panicked in a debug build, and in a release build it
    // wrapped to 3584 seconds and the server accepted it. Found by review.
    count.checked_mul(scale).ok_or_else(|| {
        format!("{text} is longer than any disable this server takes. The most is 24 hours")
    })
}

/// What the switch is doing, from the server's own JSON.
fn say_switch(body: &str, changed: Changed) -> Result<(), String> {
    let said = switch_said(body);
    print!("{}", said.lines);
    match (said.refused, changed) {
        (None, _) => Ok(()),
        (Some(refused), Changed::Switch) => Err(format!(
            "the server took the change of the switch, but its answer cannot be read: {refused}"
        )),
        (Some(refused), Changed::Nothing) => Err(refused),
    }
}

/// Whether the request before an answer of `/api/blocking/state` changed the switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Changed {
    /// A `PUT` of `disable` or `enable`, which the server took before it answered.
    Switch,
    /// The read of `status`.
    Nothing,
}

/// What `tadoru blocking` prints for an answer of `/api/blocking/state`, and what it refuses.
#[derive(Debug, PartialEq, Eq)]
struct SwitchSaid {
    /// The lines that this build could read, one per state, each ending in a newline.
    lines: String,
    /// The part of the answer that this build does not understand, which the command prints last
    /// and exits non-zero for.
    refused: Option<String>,
}

/// What `tadoru blocking` prints for an answer of `/api/blocking/state`: three lines, for the
/// switch, the setting `enabled` of `blocking.toml`, and blocking in force. Where blocking is not
/// in force, the third line says what keeps it off, so an enable while the setting is false says
/// that the setting does (`11-console-parity/02-allow-and-block-lists.md`).
///
/// The lines that this build can read come first, and the refusal of the rest after them, so an
/// answer with an unknown word of `in_force` still shows the switch and the setting.
///
/// An answer with neither `enabled` nor `in_force` comes from a server of an older build, which
/// runs until its restart after an upgrade. It reports the switch alone, and the lines say so.
fn switch_said(body: &str) -> SwitchSaid {
    let mut said = SwitchSaid {
        lines: String::new(),
        refused: None,
    };
    let answered: serde_json::Value = match serde_json::from_str(body) {
        Ok(answered) => answered,
        Err(error) => {
            said.refused = Some(format!(
                "the server's answer is not the switch's state: {error}"
            ));
            return said;
        }
    };
    // An answer this build does not recognize is refused rather than read as `on`. Printing
    // "blocking is on" for a word nobody understood is the wrong direction for a switch whose
    // whole job is to be loud about being off. Found by review.
    let not_understood = |what: &str, value: Option<&serde_json::Value>| {
        let value = value.map_or_else(
            || String::from("nothing"),
            |value| match value {
                serde_json::Value::String(word) => word.clone(),
                other => other.to_string(),
            },
        );
        Some(format!(
            "the server says {what} is {value}, which this build does not understand"
        ))
    };
    let switch_off = match answered["state"].as_str() {
        Some("off") => {
            said.lines
                .push_str(&match answered["remaining_seconds"].as_u64() {
                    Some(seconds) => {
                        format!(
                            "the switch is off, for {} more\n",
                            duration_as_words(seconds)
                        )
                    }
                    None => String::from("the switch is off, until an enable\n"),
                });
            true
        }
        Some("on") => {
            said.lines.push_str("the switch is on\n");
            false
        }
        _ => {
            said.refused = not_understood("the switch", answered.get("state"));
            return said;
        }
    };
    let enabled = match (answered.get("enabled"), answered.get("in_force")) {
        (None, None) => {
            said.lines.push_str(
                "the server runs an older build, which reports the switch and not the setting \
                 enabled of blocking.toml\n",
            );
            return said;
        }
        (Some(serde_json::Value::Bool(enabled)), _) => *enabled,
        (enabled, _) => {
            said.refused = not_understood("the setting enabled", enabled);
            return said;
        }
    };
    said.lines.push_str(match enabled {
        true => "the setting enabled of blocking.toml is true\n",
        false => "the setting enabled of blocking.toml is false, which turns blocking off\n",
    });
    let in_force = match answered.get("in_force").and_then(serde_json::Value::as_str) {
        Some("on") => "blocking is on\n",
        Some("off") => match (switch_off, enabled) {
            (true, true) => "blocking is off, because the switch is off\n",
            (false, false) => {
                "blocking is off, because the setting enabled of blocking.toml is false\n"
            }
            (true, false) => {
                "blocking is off, because the switch is off and the setting enabled of \
                 blocking.toml is false\n"
            }
            (false, true) => "blocking is off\n",
        },
        _ => {
            said.refused = not_understood("blocking in force", answered.get("in_force"));
            return said;
        }
    };
    said.lines.push_str(in_force);
    said
}

/// Seconds as a person reads them, rounded to the unit that keeps one decimal meaningful.
fn duration_as_words(seconds: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    match seconds {
        under_minute if under_minute < 60 => format!("{under_minute} seconds"),
        under_hour if under_hour < 3600 => format!("{:.1} minutes", under_hour as f64 / 60.0),
        other => format!("{:.1} hours", other as f64 / 3600.0),
    }
}

/// One source, as either path reports it.
///
/// The socket answers JSON and a stopped server has files, and this is what both become so the
/// printing is written once. Every field is optional because both sources of it are: a source
/// nothing has read has no pass to report (`02-atomic-list-compilation.md`).
#[derive(Debug, Default)]
struct Reported {
    id: String,
    origin: String,
    /// What its rules do, `block` or `allow`. `None` where the answer did not say.
    action: Option<String>,
    state: String,
    /// The rules of its action that it serves.
    rules: Option<u64>,
    bytes: Option<u64>,
    fetched_at: Option<i64>,
    last_state: Option<String>,
    checked_at: Option<i64>,
    succeeded_at: Option<i64>,
    problem: Option<String>,
    refused: Option<String>,
    interval_minutes: Option<u64>,
    /// Whether the content the last pass made current also reached the disk. `None` where nothing
    /// said.
    stored: Option<bool>,
}

/// What every list is doing.
///
/// Through the socket where a server is answering, and off the files where none is. The two answers
/// are the same record: the server publishes what it wrote, and with nothing running the files are
/// what it wrote last (ADR-025, ADR-031).
fn status(roots: &Roots, only: Option<&str>) -> Result<(), String> {
    if let Some(named) = only {
        blocklist::SourceId::new(named)
            .map_err(|problem| format!("{named} is not an id a source can have: {problem}"))?;
    }
    let rows = match answering(roots)? {
        Some(server) => status_online(&server)?,
        None => status_offline(roots)?,
    };
    let rows: Vec<Reported> = rows
        .into_iter()
        .filter(|row| only.is_none_or(|named| row.id == named))
        .collect();

    if rows.is_empty() {
        match only {
            Some(named) => {
                return Err(format!(
                    "the configuration names no list called {named}. `tadoru blocklist status` \
                     lists the ones it does"
                ));
            }
            None => {
                println!(
                    "no list is configured. Name one in blocking.toml, and this says what it holds"
                );
                return Ok(());
            }
        }
    }
    for row in rows {
        say_source(&row);
    }
    Ok(())
}

/// One source, printed as a block rather than a row of columns.
///
/// A row would need the widest URL and the longest refusal in it, and a refusal is a sentence. What
/// an operator reads first is the state, so it is on the first line beside the id.
fn say_source(row: &Reported) {
    print!("{}", source_block(row));
}

/// The lines of `say_source`, each with its end of line.
///
/// The action is its own line under the origin, so every line of a block source of before reads as
/// it did, and the count beside `serving` is a count of the rules of that action.
fn source_block(row: &Reported) -> String {
    let mut lines = vec![
        format!("{}  {}", row.id, row.state),
        format!("  from     {}", row.origin),
    ];
    if let Some(action) = &row.action {
        lines.push(format!("  action   {action}"));
    }
    lines.push(match (row.rules, row.bytes) {
        (Some(rules), Some(bytes)) => {
            format!("  serving  {rules} rules, {}", bytes_as_words(bytes))
        }
        _ => String::from("  serving  nothing"),
    });
    if let Some(at) = row.fetched_at {
        lines.push(format!("  body     arrived {}", when(at)));
    }
    lines.push(match (&row.last_state, row.checked_at) {
        (Some(state), Some(at)) => format!("  last     {state}, {}", when(at)),
        _ => String::from("  last     nothing has read it yet"),
    });
    if let Some(at) = row.succeeded_at {
        lines.push(format!("  answered {}", when(at)));
    }
    if let Some(every) = row.interval_minutes {
        lines.push(format!("  read     every {every} minutes"));
    }
    if let Some(problem) = &row.problem {
        lines.push(format!("  problem  {problem}"));
    }
    if let Some(refused) = &row.refused {
        lines.push(format!("  refused  {refused}"));
        lines.push(format!(
            "           accept it with: blocklist accept {} --checksum {refused}",
            row.id
        ));
        lines.push(String::from(
            "           (with the same roots you gave this command)",
        ));
    }
    if row.stored == Some(false) {
        lines.push(String::from(
            "  note     the content is not on disk, so a start will read it again",
        ));
    }
    lines.into_iter().map(|line| line + "\n").collect()
}

/// Bytes as a person reads them, with the exact number where it is small.
fn bytes_as_words(bytes: u64) -> String {
    // One decimal, because the whole number understates by up to half a unit and this number is read
    // to decide whether another list fits on the machine. Found by review of `2097151` printed as
    // `1 MiB`.
    #[allow(clippy::cast_precision_loss)]
    match bytes {
        under if under < 1024 => format!("{under} bytes"),
        under if under < 1024 * 1024 => format!("{:.1} KiB", under as f64 / 1024.0),
        other => format!("{:.1} MiB", other as f64 / (1024.0 * 1024.0)),
    }
}

/// A time in seconds since the epoch, as the local clock reads it.
///
/// The same shape the log uses, because a person reading both compares them. Seconds since the epoch
/// on their own are a number nobody can place.
fn when(at: i64) -> String {
    let Some(moment) = chrono_ish(at) else {
        return format!("at {at} seconds since the epoch");
    };
    moment
}

/// A time as `YYYY-MM-DD HH:MM:SS` in UTC, without a date library.
///
/// UTC rather than the local zone, because a log line is UTC and the two are read together. Nothing
/// here needs a calendar beyond the days in a month, and pulling in a date crate for one line of
/// output is a dependency for a format string.
fn chrono_ish(at: i64) -> Option<String> {
    // Before the epoch is not a time this server wrote, and past the year 9999 is not one either. The
    // walk below is a year per step, so `i64::MAX` would count for ever and overflow the year. Found
    // by review.
    if !(0..=253_402_300_799).contains(&at) {
        return None;
    }
    let seconds = at % 60;
    let minutes = (at / 60) % 60;
    let hours = (at / 3600) % 24;
    let mut days = at / 86_400;
    let mut year = 1970;
    loop {
        let long = match year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
            true => 366,
            false => 365,
        };
        if days < long {
            break;
        }
        days -= long;
        year += 1;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let lengths = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month = 0;
    while month < 12 && days >= lengths[month] {
        days -= lengths[month];
        month += 1;
    }
    Some(format!(
        "{year:04}-{:02}-{:02} {hours:02}:{minutes:02}:{seconds:02} UTC",
        month + 1,
        days + 1
    ))
}

/// The rows a running server answers with.
fn status_online(server: &crate::socket::Running) -> Result<Vec<Reported>, String> {
    let answer = asking(server.read("/api/blocking/sources"))?;
    if !answer.ok() {
        return Err(answer.problem());
    }
    let rows: Vec<serde_json::Value> = serde_json::from_str(&answer.body)
        .map_err(|error| format!("the server's answer is not a list of sources: {error}"))?;
    rows.iter().map(reported_from).collect()
}

/// One row out of the server's own JSON.
///
/// Field by field rather than through a mirror of the API's types. The command line and the API are
/// two programs, and a shared struct would make a field added on one side a compile error on the
/// other rather than a field this ignores.
fn reported_from(row: &serde_json::Value) -> Result<Reported, String> {
    let text = |at: &str| {
        row.get(at)
            .and_then(serde_json::Value::as_str)
            .map(ToString::to_string)
    };
    // The two fields every row has. A row without them is not a source, and printing an empty id
    // beside "unknown" would report a server that answered nothing as a source that holds nothing.
    // The rest stays permissive, so a field this build does not know about is one it ignores rather
    // than a version this cannot talk to. Found by review.
    let (Some(id), Some(state)) = (text("id"), text("state")) else {
        return Err(String::from(
            "the server's answer holds a source with no id or no state, so this build cannot read \
             it. `curl --unix-socket ... /api/blocking/sources` shows what it sent",
        ));
    };
    let under = |group: &str, at: &str| row.get(group).and_then(|group| group.get(at)).cloned();
    let number = |value: Option<serde_json::Value>| value.and_then(|value| value.as_u64());
    let stamp = |value: Option<serde_json::Value>| value.and_then(|value| value.as_i64());
    Ok(Reported {
        id,
        origin: text("origin").unwrap_or_default(),
        action: text("action"),
        state,
        rules: number(under("serving", "rules")),
        bytes: number(under("serving", "bytes")),
        fetched_at: stamp(under("serving", "fetched_at")),
        last_state: under("last_attempt", "state")
            .and_then(|value| value.as_str().map(ToString::to_string)),
        checked_at: stamp(under("last_attempt", "at")),
        succeeded_at: stamp(under("last_attempt", "succeeded_at")),
        problem: under("last_attempt", "problem")
            .and_then(|value| value.as_str().map(ToString::to_string)),
        refused: under("last_attempt", "refused")
            .and_then(|value| value.as_str().map(ToString::to_string)),
        interval_minutes: number(row.get("interval_minutes").cloned()),
        // Absent means true, the way the answer leaves the ordinary case out.
        stored: Some(
            under("last_attempt", "stored")
                .and_then(|value| value.as_bool())
                .unwrap_or(true),
        ),
    })
}

/// The rows the files hold, with no server running, with the lines of [`offline_rows`] said on
/// standard error.
fn status_offline(roots: &Roots) -> Result<Vec<Reported>, String> {
    let (rows, said) = offline_rows(roots)?;
    for line in said {
        eprintln!("{line}");
    }
    Ok(rows)
}

/// The rows the files hold, with no server running, and the lines to say beside them.
///
/// The configuration is the running generation, as [`configured_in`] reads it, and each row is what
/// that revision serves: a stored set of a list file is held to the file of the revision, as
/// `blocklist_sources::load` holds it (decision 428). The status does not guess what the reconcile
/// of the next start makes of a hand edit. Where the checkout differs from the revision, in
/// `blocking.toml` or in the list file of a source, a line says that the edit waits and that the
/// next start judges it. A line also names each list file of the revision that does not read. The
/// lock is taken so that a server cannot start while this reads, which would make the answer a
/// mixture of two states.
fn offline_rows(roots: &Roots) -> Result<(Vec<Reported>, Vec<String>), String> {
    let _claim = claim(roots, STATUS_WAY_OUT)?;
    let manager = std::sync::Arc::new(open(roots)?);
    let blocking = configured_in(&manager, roots)?;
    // The running revision. None on a state root with no generation, whose checkout waits for the
    // first start.
    let revision = manager
        .generations()
        .current()
        .map_err(|error| error.to_string())?;
    // The list files of the running revision, judged by the rule of a start (review LS2-C3-002).
    let mut files = revision.map(|revision| {
        blocklist_sources::RevisionFiles::new(std::sync::Arc::clone(&manager), revision)
    });
    say_unreadable(roots);
    let records = blocklist_sources::recorded(&roots.state.path);

    let mut rows = Vec::with_capacity(blocking.sources().len());
    let mut said = Vec::new();
    match revision {
        None => said.push(String::from(
            "tadoru blocklist: no revision runs yet. The files of the config root wait for the \
             first start, which judges them, so a list with a path serves nothing that is stored \
             until then",
        )),
        Some(revision) => {
            if files
                .as_mut()
                .is_some_and(|files| files.edit_waits(Path::new(config::blocking::FILE)))
            {
                said.push(format!(
                    "tadoru blocklist: a hand edit of {} is waiting, and the next start judges it. \
                     The lists below are what revision {revision} serves",
                    config::blocking::FILE
                ));
            }
        }
    }
    for source in blocking.sources() {
        // A hand edit of the list file of the source, which the next start judges.
        if let (Some(revision), Some(path), Some(files)) =
            (revision, source.list_path(), files.as_mut())
            && files.edit_waits(&path)
        {
            said.push(format!(
                "tadoru blocklist: {}: a hand edit of {} is waiting, and the next start judges it. \
                 Its row is what revision {revision} serves",
                source.id().as_str(),
                path.display()
            ));
        }
        let origin = match source.origin() {
            config::blocking::Origin::Url(url) => url.clone(),
            config::blocking::Origin::Path(path) => path.display().to_string(),
        };
        // The record of this source as it is configured now. The fingerprint covers the settings the
        // compiled bytes depend on and the address covers where it reads from, and a record from
        // before either changed is about another list, the same rule the API's own report follows.
        let last = records.get(source.id()).filter(|attempt| {
            attempt.inputs == Some(source.inputs()) && attempt.origin.as_ref() == Some(&origin)
        });
        // What is on disk, and whether a start would serve it. The fingerprint is not enough: a
        // start holds a stored artifact to the numbers this configuration uses, so an operator who
        // raised `min_rules` while the server was stopped would otherwise read `ok` here and get
        // nothing when they started it. Found by review.
        let stored = blocklist_sources::stored_with_body(&roots.state.path, source.id())
            .filter(|found| found.artifact.inputs == source.inputs())
            .filter(|found| {
                let artifact = &found.artifact;
                let compiled = artifact.clone().compiled(source.scope());
                blocklist::gate::admissible_stored(
                    &artifact.counts,
                    &compiled,
                    source.action(),
                    artifact.record.declared,
                    &blocking.limits_for(source),
                )
                .is_ok()
            })
            // And, for a list file, the rule of a start: the stored set serves only where it was
            // compiled from the file of the running revision, by the one rule that
            // `blocklist_sources::load` follows. Without it, this said `ok` about the set of the
            // file before an upload or a rollback, and a start then served nothing for the source.
            // With no revision, nothing runs.
            .filter(|found| {
                let Some(files) = files.as_mut() else {
                    return source.list_path().is_none();
                };
                match files.matches(source, found.body.as_deref(), &found.artifact.record.body) {
                    Ok(()) => true,
                    Err(why) => {
                        if matches!(why, blocklist_sources::NotTheFile::Unreadable { .. }) {
                            said.push(format!(
                                "tadoru blocklist: {why}. So {} serves nothing of what is stored \
                                 for it until the file reads",
                                source.id().as_str()
                            ));
                        }
                        false
                    }
                }
            })
            .map(|found| found.artifact);
        let state = match (stored.is_some(), last.map(|attempt| attempt.state)) {
            (true, _) => "ok",
            (false, Some(blocklist::record::State::Refused)) => "refused",
            (false, _) => "empty",
        };
        rows.push(Reported {
            id: String::from(source.id().as_str()),
            origin,
            action: Some(String::from(source.action().word())),
            state: String::from(state),
            // The rules of the action of the source, which is what the route answers under this
            // name as well: the block rules of a block source. The count of every rule includes
            // the allow rules of a block source, and "4 rules" beside a list of five names is a
            // number nobody can place.
            rules: stored
                .as_ref()
                .map(|artifact| artifact.rules.rules_of(source.action()) as u64),
            bytes: stored
                .as_ref()
                .map(|artifact| artifact.rules.bytes() as u64),
            fetched_at: stored.as_ref().map(|artifact| artifact.record.fetched),
            last_state: last.map(|attempt| String::from(attempt.state.label())),
            checked_at: last.map(|attempt| attempt.checked_at),
            succeeded_at: last.and_then(|attempt| attempt.succeeded_at),
            problem: last.and_then(|attempt| {
                attempt
                    .problem
                    .as_ref()
                    .map(ToString::to_string)
                    .or_else(|| attempt.unreachable.clone())
            }),
            refused: last.and_then(|attempt| attempt.refused.map(|body| body.to_string())),
            interval_minutes: last.and_then(|attempt| attempt.interval_minutes.map(u64::from)),
            stored: last.map(|attempt| attempt.stored),
        });
    }
    Ok((rows, said))
}

/// Say what a read of the state root could not read, in words a person gets.
///
/// The command line installs no log subscriber, on purpose: a line somebody typed a command to read
/// should not carry a timestamp and a level. So a damaged record or an artifact this build cannot
/// read is silent, and an operator reads "nothing has read it yet" about a file that is there and
/// broken. This says so instead. Found by review.
fn say_unreadable(roots: &Roots) {
    let records = roots
        .state
        .path
        .join(blocklist_sources::DIRECTORY)
        .join(blocklist_sources::ATTEMPTS);
    if records.exists() && blocklist_sources::recorded(&roots.state.path).is_empty() {
        eprintln!(
            "tadoru blocklist: {} is there and holds no record this build can read. What each \
             list is serving is still right below; when it was last read is not",
            records.display()
        );
    }
}

/// The lists the configuration names, with no server running, read through `manager`.
///
/// From the generation rather than from the checkout in the config root, where there is one. The
/// generation is what the server runs and what the artifacts on disk were compiled under, so a
/// report about the checkout would be a report about a configuration nothing has applied, and a pass
/// under it would write an artifact the next start refuses. The checkout is the answer only on a
/// state root with no generation at all, which is a server that has never started
/// (`03-config-store-and-api/06-config-cli.md`).
fn configured_in(
    manager: &ConfigManager,
    roots: &Roots,
) -> Result<config::blocking::Blocking, String> {
    let file = roots.config.path.join(config::blocking::FILE);
    let Some(revision) = manager
        .generations()
        .current()
        .map_err(|error| error.to_string())?
    else {
        // No generation: a server that has never started, whose configuration is the checkout.
        return config::blocking::Blocking::read(&file).map_err(|error| error.to_string());
    };
    match manager
        .file_of(revision, Path::new(config::blocking::FILE))
        .map_err(|error| error.to_string())?
    {
        // Checked against the generation it came from, not the checkout. The check of a `path`
        // looks at each step of it on the disk, and a hand edit of the checkout, such as a link in
        // place of a list file, is no fault of the running revision: it is an edit that waits for
        // the next start (review LS2-C3-001).
        Some(bytes) => {
            let text = String::from_utf8(bytes)
                .map_err(|_| String::from("the configuration that is running is not text"))?;
            let held = manager
                .generations()
                .directory(revision)
                .join(config::blocking::FILE);
            config::blocking::Blocking::from_text(&text, &held).map_err(|error| error.to_string())
        }
        // A generation without this file, which is a configuration that names no list.
        // `Blocking::read` answers the same for a file that is not there.
        None => Ok(config::blocking::Blocking::default()),
    }
}

/// What `status` says when it holds neither the socket nor the lock.
const STATUS_WAY_OUT: &str = "This reads what a running server wrote, so either the server is \
                              answering on its socket or nothing holds the state root";

/// Read one list now, or take the body a gate refused.
///
/// One function for both, because they differ in one argument. Through the socket where a server is
/// answering: the pass belongs to whoever owns `blocklists/`, and while a server runs that is the
/// server (`02-atomic-list-compilation.md`).
fn pass_over(roots: &Roots, source: &str, accept: Option<&str>) -> Result<(), String> {
    let id = blocklist::SourceId::new(source)
        .map_err(|problem| format!("{source} is not an id a source can have: {problem}"))?;
    if let Some(checksum) = accept
        && blocklist::Checksum::parse(checksum).is_none()
    {
        return Err(format!(
            "{checksum} is not a checksum. `tadoru blocklist status` shows the one this list \
             refused, which is 64 hexadecimal characters"
        ));
    }

    match answering(roots)? {
        Some(server) => pass_over_online(&server, &id, accept),
        None => pass_over_offline(roots, &id, accept).map(drop),
    }
}

/// A pass a running server makes, asked for over its socket.
fn pass_over_online(
    server: &crate::socket::Running,
    id: &blocklist::SourceId,
    accept: Option<&str>,
) -> Result<(), String> {
    let route = match accept {
        Some(_) => format!("/api/blocking/sources/{}/accept", id.as_str()),
        None => format!("/api/blocking/sources/{}/refresh", id.as_str()),
    };
    let body = match accept {
        Some(checksum) => format!("{{\"checksum\": \"{checksum}\"}}"),
        None => String::new(),
    };
    let answer = asking(server.change("POST", &route, &body, None))?;
    if !answer.ok() {
        return Err(answer.problem());
    }
    // 202 means the pass is still running, which the server says in its own words.
    if answer.status == 202 {
        say(format_args!("{}", answer.problem()));
        return Ok(());
    }
    let row: serde_json::Value = serde_json::from_str(&answer.body)
        .map_err(|error| format!("the server's answer is not a source: {error}"))?;
    say_source(&reported_from(&row)?);
    Ok(())
}

/// A pass this command makes itself, because no server is running.
///
/// It takes the state root, builds what one pass needs, and runs the same pass the server would:
/// the fetch, the gates, the artifact on disk and the record beside it. The compiled set it
/// publishes lives as long as this process, which is what a pass with no server to serve it means.
///
/// The pass reads the list file of the running revision. Where the checkout differs from it, the
/// lines of [`edits_waiting`] are said on standard error and answered too.
fn pass_over_offline(
    roots: &Roots,
    id: &blocklist::SourceId,
    accept: Option<&str>,
) -> Result<Vec<String>, String> {
    let held = Held::open(roots)?;
    held.shown(pass_over_held(&held, id, accept))
}

/// [`pass_over_offline`] over the state root that `held` holds.
fn pass_over_held(
    held: &Held,
    id: &blocklist::SourceId,
    accept: Option<&str>,
) -> Result<Vec<String>, String> {
    let roots = &held.roots;
    let _claim = claim(roots, PASS_WAY_OUT)?;
    let manager = std::sync::Arc::new(open_made(roots)?);
    #[cfg(test)]
    after_the_opens();
    held.verify()?;
    let blocking = configured_in(&manager, roots)?;
    let Some(source) = blocking.sources().iter().find(|source| source.id() == id) else {
        return Err(format!(
            "the configuration names no list called {}. `tadoru blocklist status` lists the ones \
             it does",
            id.as_str()
        ));
    };
    // The pass reads a list file from the generation of the running revision, as the server does.
    // Before the first start there is none, and the checkout is no file of a revision.
    let running = manager
        .generations()
        .current()
        .map_err(|error| error.to_string())?;
    if running.is_none() && source.list_path().is_some() {
        return Err(format!(
            "no revision runs yet, so the list file of {} is in no revision to read. The first \
             start takes the files of the config root as a revision, and reads the list",
            id.as_str()
        ));
    }
    let said = running.map_or_else(Vec::new, |revision| {
        edits_waiting(&manager, revision, source)
    });
    for line in &said {
        eprintln!("{line}");
    }
    // The node settings of the running revision, whose routes of the outbound proxy each fetch of
    // the pass takes, as the server's would, and not those of the checkout (task 15 of
    // `08-outbound-proxy.md`, review PW-P-002). The rest of the configuration is the defaults,
    // because a pass reads nothing else from it. The snapshot is the running revision, whose list
    // files the pass reads.
    // Before the first start, the `node.toml` of the config root, which that start takes, and the
    // defaults where it holds none.
    let file = roots.config.path.join(config::node::FILE);
    let node = match (running, file.exists()) {
        (None, false) => config::Node::default(),
        _ => node_of(running_bytes(&manager, config::node::FILE)?, running, &file)?,
    };
    #[cfg(test)]
    after_the_routes();
    let live = std::sync::Arc::new(config::Live::new(config::Snapshot::new(
        running.unwrap_or_default(),
        node,
        config::Server::default(),
        blocking,
        config::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    )));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|error| format!("this needs a runtime to fetch a list: {error}"))?;
    let fetcher = match blocklist_sources::Fetcher::new(crate::RELEASE_VERSION) {
        Ok(fetcher) => Some(fetcher),
        Err(why) => {
            eprintln!(
                "tadoru blocklist: nothing can be fetched over https here: {why}. A list with a \
                 path is still read"
            );
            None
        }
    };
    let refresher = std::sync::Arc::new(blocklist_sources::Refresher::new(
        std::sync::Arc::clone(&live),
        manager,
        fetcher,
        std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(blocklist::Sources::empty())),
        std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
            blocklist::record::Records::new(),
        )),
        std::sync::Arc::new(blocklist_sources::Passing::new()),
        // The password in `secrets/node/`, read under the claim above.
        blocklist_sources::Password::new(stored_proxy_password(held)?),
    ));

    let accepting = accept.and_then(blocklist::Checksum::parse);
    let outcome = runtime.block_on(refresher.one(id, accepting));
    let done = match outcome {
        blocklist_sources::Refreshed::Ran(attempt) => {
            say_attempt(id, &attempt);
            Ok(())
        }
        blocklist_sources::Refreshed::Unknown => Err(format!(
            "the configuration names no list called {}",
            id.as_str()
        )),
        blocklist_sources::Refreshed::Busy => Err(String::from(
            "another pass over the lists is running here, which cannot happen with no server. Try \
             again",
        )),
        blocklist_sources::Refreshed::NothingRefused => Err(format!(
            "{} has refused nothing, so there is no body to accept",
            id.as_str()
        )),
        blocklist_sources::Refreshed::NotThatBody { refused } => Err(format!(
            "{} has refused a different body. It is holding {refused}, so look at that one and \
             accept it if it is what you meant",
            id.as_str()
        )),
        blocklist_sources::Refreshed::Superseded => Err(String::from(
            "the configuration changed while that pass ran, so nothing was kept for it",
        )),
        blocklist_sources::Refreshed::Failed => Err(String::from(
            "the pass ended without an answer, and what happened is in this command's own output",
        )),
    };
    done.map(|()| said)
}

/// The lines of a hand edit that waits, for a pass with the server stopped: where the checkout
/// differs from `revision` in `blocking.toml` or in the list file of `source`, the pass reads the
/// revision and the next start judges the edit, as the status says (decision 428).
fn edits_waiting(
    manager: &std::sync::Arc<ConfigManager>,
    revision: u64,
    source: &config::blocking::Source,
) -> Vec<String> {
    let mut files = blocklist_sources::RevisionFiles::new(std::sync::Arc::clone(manager), revision);
    let mut said = Vec::new();
    if files.edit_waits(Path::new(config::blocking::FILE)) {
        said.push(format!(
            "tadoru blocklist: a hand edit of {} is waiting, and the next start judges it. This \
             pass reads what revision {revision} holds",
            config::blocking::FILE
        ));
    }
    if let Some(path) = source.list_path()
        && files.edit_waits(&path)
    {
        said.push(format!(
            "tadoru blocklist: {}: a hand edit of {} is waiting, and the next start judges it. \
             This pass reads the file of revision {revision}",
            source.id().as_str(),
            path.display()
        ));
    }
    said
}

/// What one pass wrote, printed from the record it made.
fn say_attempt(id: &blocklist::SourceId, attempt: &blocklist::record::Attempt) {
    println!("{}  {}", id.as_str(), attempt.state.label());
    if let Some(problem) = &attempt.problem {
        println!("  problem  {problem}");
    }
    if let Some(why) = &attempt.unreachable {
        println!("  problem  {why}");
    }
    if let Some(refused) = attempt.refused {
        println!("  refused  {refused}");
        println!(
            "           `tadoru blocklist accept {} --checksum {refused}` serves it",
            id.as_str()
        );
    }
    if !attempt.stored {
        println!("  note     the content is not on disk, so a start will read it again");
    }
    println!("  read     `tadoru blocklist status` says what it is serving now");
}

/// What a pass says when it holds neither the socket nor the lock.
const PASS_WAY_OUT: &str = "The pass belongs to whoever owns the state root. Ask the running \
                            server instead, or stop the process that holds it";

/// What an import says when it holds neither the socket nor the lock. A running server is asked
/// over its socket instead (`blocklist_import`), so the holder is a server that is starting,
/// another command, or a server over these roots whose socket is in another runtime directory
/// (review IC-A-004). The words name the socket that was probed.
fn import_way_out(roots: &Roots) -> String {
    format!(
        "Nothing answers on {}, so a server that is starting, or another command, holds it. Wait \
         for it to finish, then run this again. Or a server runs over these roots with its socket \
         in another runtime directory: give that directory as --runtime-dir",
        roots.runtime.path.join(crate::socket::SOCKET).display()
    )
}

/// The most an import reads, which is what one configuration file holds.
///
/// The result has to fit in `blocking.toml`, so a list bigger than that file can never land.
/// Reading it whole and refusing afterwards is the wrong order for `/dev/zero`, a pipe with
/// no end, or a file somebody points at by mistake. Found by review.
const MAX_IMPORT_BYTES: u64 = config::MAX_FILE_BYTES;

/// Read a file into one of the blocking lists, as one revision.
///
/// All or nothing. One line the reader cannot take refuses the whole file, because half an allow
/// list is worse than none: the operator believes the file landed
/// (`04-blocking-and-first-deploy/01-blocklist-engine.md`).
///
/// What it reads is added to what is there rather than replacing it. An import that emptied the
/// list would take away entries somebody typed, and adding is what makes a second run of the
/// same file change nothing.
///
/// Three kinds of file, one path. A name list and a blocker regex list differ in the reader and
/// in the part of `blocking.toml` they land in. Everything around that is the same work: the
/// bound on the body, the lock, the agreement between the checkout and the running generation,
/// and the one revision at the end. Two copies of that would drift
/// (`04-blocking-and-first-deploy/07-regex-rules.md`).
///
/// A running server takes the import over its socket, with a key of the run, and the work below is
/// the path where nothing answers there (`11-console-parity/02-allow-and-block-lists.md` task 27).
/// The socket of the runtime directory chooses the server, whatever the roots of the config and
/// the state say. They choose where the path with no server writes.
fn import(roots: &Roots, which: Place, from: &str) -> Result<(), String> {
    import_after(roots, which, from, answering(roots))
}

/// `import` after the probe of the socket answered `probed`. A probe that cannot judge the socket
/// is a refusal, and takes no lock.
fn import_after(
    roots: &Roots,
    which: Place,
    from: &str,
    probed: Result<Option<crate::socket::Running>, String>,
) -> Result<(), String> {
    if let Some(server) = probed? {
        return blocklist_import::import_online(&server, roots, which, from);
    }
    // A file is read before the lock is taken, and standard input after it. Two different
    // reasons. A pipe cannot be rewound, so a refusal after reading one consumes somebody's
    // only copy of the list, which is why `apply` claims first. A file can be read again, and
    // holding the lock while a slow one arrives keeps the server from starting. Found by
    // review of a version that claimed first in both cases.
    let (body, claim) = match from {
        "-" => {
            let claim = claim(roots, &import_way_out(roots))?;
            let body = bounded(&mut std::io::stdin().lock(), "standard input")?;
            (body, claim)
        }
        path => {
            let mut file =
                std::fs::File::open(Path::new(path)).map_err(|error| format!("{path}: {error}"))?;
            let body = bounded(&mut file, path)?;
            (body, claim(roots, &import_way_out(roots))?)
        }
    };
    // Read before the lock is consulted for anything else, so a file this build cannot take
    // costs nothing but the read. The count is what the report says, and it is the count of
    // what the file held rather than of what landed.
    let read = lines_of(which, &body, from)?;

    // The base is the file in the config root, and the check below makes sure that this is
    // also what the configuration holds. So which of the two it reads decides nothing. A file
    // that is not there is an empty one, because `blocking.toml` is optional. The first version
    // of this rebuilt the file from the running generation with no check at all, and it wrote a
    // file holding nothing but the imported names, which took the sources away.
    let file = roots.config.path.join(config::blocking::FILE);
    let current = checkout_text(&file)?;

    let manager = open(roots)?;
    let running = running_bytes(&manager, config::blocking::FILE)?;

    // The two have to agree, or this cannot know which one the operator means. A checkout
    // behind the generation is what a failed projection leaves, and importing on top of it
    // would take away sources the running configuration holds. A checkout ahead of it is an
    // edit nobody has applied yet. Neither is this command's to resolve. Found by review.
    if let Some(running) = &running
        && running.as_slice() != current.as_bytes()
    {
        return Err(format!(
            "{} is not what revision {} of the configuration holds, so this cannot tell which \
             one you mean. Nothing was imported. Run `tadoru config apply {}` to make the file \
             the configuration, or `tadoru config show` to see what is running",
            file.display(),
            manager
                .generations()
                .current()
                .map_err(|error| error.to_string())?
                .unwrap_or(0),
            config::blocking::FILE
        ));
    }

    let place = which.named();
    let written = match &read {
        Lines::Names(which, names) => {
            let which = which.listed();
            list_import::with_names(&current, which, names)
                .map_err(|unwritten| unwritten.said_of_names(which))?
        }
        Lines::Rules(rules) => list_import::with_rules(&current, rules)
            .map_err(|unwritten| unwritten.said_of_rules())?,
    };
    if written.added == 0 {
        say(format_args!(
            "every one of the {} {} already in the {place}, so nothing changed",
            read.count(),
            was_word(read.count())
        ));
        return Ok(());
    }
    let content = written.content;

    // Checked here as well as by the write path, so a refusal arrives before a revision
    // number is spent on it. The full path, because a `path` source inside it is checked
    // against the config root, which is this file's parent. Found by review of a call that
    // passed the bare name and therefore checked against the working directory.
    config::check_file(&file, &content).map_err(|error| error.to_string())?;

    // A file that neither the running revision nor the checkout holds is created rather than
    // replaced. Blocking is optional, so an import is often the first thing that writes it.
    // `ReplaceFile` adds an absent `blocking.toml` too (`04-command-write-path.md`), so the choice
    // no longer decides whether the import lands, only the payload in its audit row. Before the
    // first generation exists there is nothing to ask, and the manager's own base is the
    // checkout, so the file on disk is what decides. The command runs with the server stopped
    // and holds its claim, so nothing writes between this read and the submit.
    let path = PathBuf::from(config::blocking::FILE);
    let held = match &running {
        Some(_) => true,
        None => file.exists(),
    };
    let payload = match held {
        true => Payload::ReplaceFile { path, content },
        false => Payload::CreateFile { path, content },
    };
    let applied = submit_payload(&manager, payload, None)?;
    drop(claim);

    let added = written.added;
    let noun = read.noun(added);
    match written.already {
        0 => say(format_args!(
            "revision {applied}: {added} {noun} added to the {place}"
        )),
        already => say(format_args!(
            "revision {applied}: {added} {noun} added to the {place}, and {already} {} already \
             there",
            was_word(already)
        )),
    }

    // Said after the revision, because it is what the rules now answer rather than a reason to
    // refuse. A blocker `;reply=IP` line names no address, so the address is the one this file
    // already answers with (`04-blocking-and-first-deploy/07-regex-rules.md`).
    if let Some(address) = written.address {
        say(format_args!(
            "the {} that asked for an address answer with {address}, which is what {} holds",
            noun,
            config::blocking::FILE
        ));
    }
    Ok(())
}

/// What the file `from`, with the bytes `body`, holds for `which`, or the first line that the
/// import cannot take, as the message the command prints.
fn lines_of(which: Place, body: &[u8], from: &str) -> Result<Lines, String> {
    Ok(match which {
        Place::Allow => Lines::Names(Which::Allow, names_in(body, from)?),
        Place::Block => Lines::Names(Which::Block, names_in(body, from)?),
        Place::Regex => Lines::Rules(rules_in(body, from)?),
    })
}

/// What an import read, which decides the reader and the words of the report.
enum Lines {
    /// Names, and the list they go into.
    Names(Which, Vec<blocklist::Name>),
    /// Pattern rules, which have one place to go.
    Rules(Vec<Pattern>),
}

impl Lines {
    /// How many the file held, which is what "every one of the N" counts.
    fn count(&self) -> usize {
        match self {
            Self::Names(_, names) => names.len(),
            Self::Rules(rules) => rules.len(),
        }
    }

    /// The word for one of these, so a count of one reads as a sentence.
    fn noun(&self, count: usize) -> &'static str {
        match (self, count) {
            (Self::Names(..), 1) => "name",
            (Self::Names(..), _) => "names",
            (Self::Rules(_), 1) => "rule",
            (Self::Rules(_), _) => "rules",
        }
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

/// The text of `blocking.toml` in the config root, or nothing where there is no such file.
///
/// A regular file, because the manager keeps regular files there and a link is content from
/// somewhere this server does not manage. Refusing here says so, rather than activating the
/// content and letting the next write fail. Found by review.
fn checkout_text(file: &Path) -> Result<String, String> {
    let found = match std::fs::symlink_metadata(file) {
        Ok(found) => found,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(error) => return Err(format!("{}: {error}", file.display())),
    };
    if !found.is_file() {
        return Err(format!(
            "{} is not a regular file, and a configuration file is one. Nothing was imported",
            file.display()
        ));
    }
    std::fs::read_to_string(file).map_err(|error| format!("{}: {error}", file.display()))
}

/// `was` or `were`, so a count of one reads as a sentence.
fn was_word(count: usize) -> &'static str {
    match count {
        1 => "was",
        _ => "were",
    }
}

/// Write the manual entries out, one name per line, sorted.
///
/// The entries only. The names inside a source belong to the source, and writing two million
/// of them makes a copy of somebody else's list with the provenance stripped off
/// (`04-blocking-and-first-deploy/01-blocklist-engine.md`).
///
/// The file in the config root, which is the same thing `import` adds to. It needs no lock and
/// no server: reading a file is not a change, so this works whether the server runs or not.
fn export(roots: &Roots, which: Which) -> Result<(), String> {
    use std::io::Write as _;

    let out = exported(roots, which)?;
    let mut stdout = std::io::stdout().lock();
    match stdout
        .write_all(out.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => Ok(()),
        // `export allow | head` closes the pipe, and that is a normal way to read the first
        // few names rather than a failure. Anything else is one, because a name that did not
        // reach the file is a name missing from the copy somebody is keeping. Found by review
        // of a `print!` that panicked instead.
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(format!("writing the names out: {error}")),
    }
}

/// What `export` writes: the entries of the config root, as `config::list_import` writes them.
fn exported(roots: &Roots, which: Which) -> Result<String, String> {
    let blocking =
        config::blocking::Blocking::read(&roots.config.path.join(config::blocking::FILE))
            .map_err(|error| error.to_string())?;
    Ok(list_import::exported(&blocking, which.listed()))
}

/// The names a file of names holds, or the first line that is not one, as the message the
/// command prints.
fn names_in(body: &[u8], from: &str) -> Result<Vec<blocklist::Name>, String> {
    list_import::names_in(body).map_err(|refused| refused.said_of(from))
}

/// The rules a blocker regex list holds, or the first line this cannot take, as the message the
/// command prints.
fn rules_in(body: &[u8], from: &str) -> Result<Vec<Pattern>, String> {
    list_import::rules_in(body).map_err(|refused| refused.said_of(from))
}

/// The server on this runtime directory, when one is answering.
fn answering(roots: &Roots) -> Result<Option<crate::socket::Running>, String> {
    // One thread and one connection. A command line has no runtime of its own, and
    // building one for a single request is cheaper than making every caller async.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("this needs a runtime to reach the socket: {error}"))?;
    runtime.block_on(crate::socket::Running::on(&roots.runtime.path))
}

/// Run one request against a server, on a runtime of its own.
fn asking<T>(work: impl std::future::Future<Output = Result<T, String>>) -> Result<T, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("this needs a runtime to reach the socket: {error}"))?;
    runtime.block_on(work)
}

/// `apply`, against a server that is running.
///
/// The same meaning as offline: make this file the configuration, whatever is current.
/// So no `If-Match` goes with it, which is what `06-config-cli.md` decided and what
/// makes a deployment script's rerun land rather than conflict with an unrelated
/// change.
fn apply_online(
    server: &crate::socket::Running,
    from: &str,
    as_file: Option<&str>,
) -> Result<(), String> {
    println!("{}", applied_online(server, from, as_file)?);
    Ok(())
}

/// Everything `apply_online` does, with the line that it prints as the result, so a test reads it.
fn applied_online(
    server: &crate::socket::Running,
    from: &str,
    as_file: Option<&str>,
) -> Result<String, String> {
    let (name, text) = read_submission(from, as_file)?;
    config::check_file(Path::new(&name), &text).map_err(|error| error.to_string())?;
    let route = route_of(&name)?;

    // The revision before this change, which is what tells the two outcomes apart
    // afterwards. It never decides whether to send: a comparison of the text here would
    // be a comparison of what was true a moment ago, and another writer landing in
    // between would make "unchanged" a lie about a configuration this never looked at.
    // The server decides that under its own lock. Found by review.
    //
    // A read that the server refuses, or that names no revision, does not stop the write either:
    // `apply` makes the file current whatever runs (ADR-025 point 5). Its tag is then unknown, and
    // the answer of the write is reported without the comparison. Review of 10.05 took back a stop
    // there that the plan pass had asked for (CLI-C01).
    let read = asking(server.read(route))?;
    let before = if read.ok() { read.tag } else { None };

    let answer = asking(server.change("PUT", route, &text, None))?;
    said_line(&name, before.as_deref(), &answer)
}

/// `edit`, against a server that is running.
///
/// The text comes from the server, the editing happens on a copy, and the change goes
/// back with the revision it started from. A change that landed while somebody was
/// typing therefore refuses rather than replacing it, which is what `edit` means and
/// what `If-Match` is for.
///
/// The copy is never the file in the config root. An edit there is an edit the watcher
/// turns into its own revision, and then two writers are racing over one file.
fn edit_online(roots: &Roots, server: &crate::socket::Running, name: &str) -> Result<(), String> {
    let editor = std::env::var("EDITOR")
        .or_else(|_| std::env::var("VISUAL"))
        .map_err(|_| "set $EDITOR to the editor to open".to_string())?;
    edit_online_with(roots, server, name, &editor)
}

/// Everything `edit_online` does, with the editor named, as [`edit_with`] is for `edit`.
///
/// A file of the two that a generation can lack, `blocking.toml` or `clients.toml`, reads as the
/// empty text where the server does not hold it, so the edit starts from nothing and the save adds
/// the file (`10-web-console/05-blocking-and-clients.md`).
fn edit_online_with(
    roots: &Roots,
    server: &crate::socket::Running,
    name: &str,
    editor: &str,
) -> Result<(), String> {
    let route = route_of(name)?;

    let current = asking(server.read(route))?;
    if !current.ok() {
        return Err(format!(
            "the server refused to read {name}: {}",
            current.problem()
        ));
    }
    // Without the revision this read was of, the write that follows would be
    // unconditional, and `edit` is the command that refuses a change which arrived while
    // somebody was typing. The server always sends it, so its absence is a server this
    // command does not understand. Found by review.
    let against = current.tag.clone().ok_or_else(|| {
        format!("the server answered {name} with no entity tag, so a safe edit is not possible")
    })?;
    let scratch = new_scratch(&roots.runtime.path, name, current.body.as_bytes())?;

    // Two attempts, the same as offline: the first refusal goes in front of the
    // editor again with the text still in it, and the second keeps the file.
    let mut attempt = 0;
    let text = loop {
        attempt += 1;
        open_editor(editor, &scratch).map_err(|problem| {
            format!(
                "{problem}\nwhat is in the editor is at {}",
                scratch.display()
            )
        })?;
        let text = std::fs::read_to_string(&scratch)
            .map_err(|error| format!("{}: {error}", scratch.display()))?;
        if text == current.body {
            let _ = std::fs::remove_file(&scratch);
            println!("{name} is unchanged");
            return Ok(());
        }
        match config::check_file(Path::new(name), &text) {
            Ok(()) => break text,
            Err(problem) if attempt < 2 => eprintln!("{problem}"),
            Err(problem) => return Err(kept_at(&problem.to_string(), &scratch, name, roots)),
        }
    };

    // The typing is kept whatever happens next, and every way out names where it is. A
    // failure to reach the server at all used to lose the path. Found by review.
    let kept = |problem: String| kept_at(&problem, &scratch, name, roots);
    let answer = asking(server.change("PUT", route, &text, Some(&against))).map_err(kept)?;
    // A change that landed while somebody typed is in the configuration now. An `apply` of the
    // copy would replace it, so the way back is a new edit (CLI-A01).
    if problem_type(&answer).as_deref() == Some("/problems/stale-revision") {
        return Err(stale_at(&answer.problem(), &scratch, name, roots));
    }
    if !answer.ok() {
        return Err(kept(answer.problem()));
    }
    said(name, Some(&against), &answer).map_err(kept)?;
    let _ = std::fs::remove_file(&scratch);
    Ok(())
}

/// What an edit says where its text did not land: the problem, the way back, and where the text
/// is. A new `edit` opens the text that runs and not the copy, so the copy goes back with `apply`.
/// The plan pass of 10.05 found the way back missing (PLAN-M01).
///
/// The path is the last word of the last line, so a reader of the message finds it at the end.
fn kept_at(problem: &str, scratch: &Path, name: &str, roots: &Roots) -> String {
    let flags = root_flags(roots);
    let quoted = shell_quoted(&scratch.display().to_string());
    format!(
        "{problem}\nTo send it again, fix the copy and run: tadoru{flags} config apply {quoted} \
         --as-file {name}\nA new `tadoru{flags} config edit {name}` opens the text that runs, and \
         not this copy\nwhat you typed is at {}",
        scratch.display()
    )
}

/// What an edit says where a change landed while somebody typed. The copy is not a way back by
/// itself: an `apply` of it replaces the change that landed. So the way back is a new edit, with
/// the change carried over from the copy (CLI-A01).
fn stale_at(problem: &str, scratch: &Path, name: &str, roots: &Roots) -> String {
    format!(
        "{problem}\nThe configuration changed while you typed. Run `tadoru{} config edit {name}` \
         again, and carry your change over from the copy\nwhat you typed is at {}",
        root_flags(roots),
        scratch.display()
    )
}

/// The flags that name each root that a command was given, each with a space in front, so a
/// command that the message shows reaches the same roots. A root of its default or of
/// `bootstrap.toml` needs none, because the command reads the same again.
///
/// Each flag as the command was given it: `--data-dir` where that named a root, as the parent of
/// the root it named, and a flag of one root only where that flag itself was given (CLI-C101).
fn root_flags(roots: &Roots) -> String {
    let mut flags = String::new();
    let data_dir = [&roots.config, &roots.state]
        .into_iter()
        .find(|root| root.source == config::Source::DataDir)
        .and_then(|root| root.path.parent());
    if let Some(data_dir) = data_dir {
        flags.push_str(&format!(
            " --data-dir {}",
            shell_quoted(&data_dir.display().to_string())
        ));
    }
    for (flag, root) in [
        ("--config-dir", &roots.config),
        ("--state-dir", &roots.state),
        ("--runtime-dir", &roots.runtime),
    ] {
        if root.source == config::Source::Flag {
            flags.push_str(&format!(
                " {flag} {}",
                shell_quoted(&root.path.display().to_string())
            ));
        }
    }
    flags
}

/// `text` as one word of a POSIX shell: as it is where every character is plain, and in single
/// quotes otherwise, with each single quote written as `'\''`.
fn shell_quoted(text: &str) -> String {
    let plain = !text.is_empty()
        && text
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "_./-=:,+@%".contains(character));
    if plain {
        return text.to_string();
    }
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// How many times `config rollback` sends its rollback to a running server, with the one key of
/// its run, where the answer is lost, is a 503 other than `stopping`, or is a 500.
const ROLLBACK_TRIES: usize = 4;

/// How long `config rollback` waits before it sends its rollback again.
const ROLLBACK_PAUSE: std::time::Duration = std::time::Duration::from_secs(1);

/// `rollback`, against a server that is running.
fn rollback_online(server: &crate::socket::Running, revision: u64) -> Result<(), String> {
    let key = random_key("config-rollback")?;
    println!(
        "{}",
        rolled_back_online(server, revision, &key, ROLLBACK_PAUSE)?
    );
    Ok(())
}

/// Everything `rollback_online` does with the key `key` of its run, with the line that it prints
/// as the result, so a test reads it. `pause` is the wait between two sends.
///
/// Each send carries the same key, the same route and no `If-Match`. The server names a keyed
/// command by the caller, the key and the change, and not by the revision that runs, so a send
/// after one that landed gets the answer of that one, and the run makes one rollback at most. A
/// rollback with no key was named by the revision that runs, which the first rollback moved, so a
/// run again after a lost answer made a second one (ADR-200).
///
/// So any answer that does not settle the run is safe to send again: a lost one, a 503, and a
/// 500, whatever was recorded before it. A 503 `stopping` ends the run, because the server took no
/// change and is going away. On a later try, a stop and a row that recovery has not settled end
/// the run as an outcome that is not known, because a try before can have landed. The run never
/// falls back to the path with no server: a rollback there
/// is named by the revision that runs, which a send of this run can have moved.
fn rolled_back_online(
    server: &crate::socket::Running,
    revision: u64,
    key: &str,
    pause: std::time::Duration,
) -> Result<String, String> {
    let route = format!("/api/revisions/{revision}/rollback");
    let mut last = String::new();
    for attempt in 0..ROLLBACK_TRIES {
        if attempt > 0 {
            eprintln!(
                "tadoru config rollback: {last}. Sending it again with the same key, which \
                 answers what a try that landed got"
            );
            std::thread::sleep(pause);
        }
        match asking(server.change_keyed("POST", &route, "", None, key)) {
            // A stop, or a row that recovery has not settled, says that this try changed nothing.
            // After a try whose answer was lost, that try can have landed, so the run ends with
            // the words of an outcome that is not known. Review found a stop after a lost try
            // read as "took no change", and a run again then made a second rollback.
            Ok(answer)
                if attempt > 0
                    && matches!(
                        problem_type(&answer).as_deref(),
                        Some("/problems/stopping" | "/problems/unfinished")
                    ) =>
            {
                let why = match problem_type(&answer).as_deref() {
                    Some("/problems/stopping") => {
                        "the server is stopping, after a try of this run whose answer was lost"
                    }
                    _ => "a try of this run has not settled, and recovery has not finished it",
                };
                return Err(not_known(revision, why, &answer.problem()));
            }
            Ok(answer) if answer.status == 503 || answer.status == 500 => {
                if problem_type(&answer).as_deref() == Some("/problems/stopping") {
                    return Err(answer.problem());
                }
                last = answer.problem();
            }
            Ok(answer) if !answer.ok() => return Err(answer.problem()),
            Ok(answer) => return rolled_back(revision, &answer),
            Err(lost) => last = lost,
        }
    }
    Err(not_known(
        revision,
        &format!("the server gave no settled answer in {ROLLBACK_TRIES} tries"),
        &last,
    ))
}

/// What a rollback to `revision` says where a try of its run can have landed and no try settled:
/// `why`, where to look, what a new run does, and `last`, the last answer.
fn not_known(revision: u64, why: &str, last: &str) -> String {
    format!(
        "{why}, so the rollback to revision {revision} can have landed. GET /api/revisions lists \
         the revisions, and a row of a rollback to revision {revision} after the one that ran \
         says whether it did. A new run sends a key of its own, so where this one landed, a new \
         run makes a second revision with the same content. The last answer: {last}"
    )
}

/// The line that a rollback to `revision` prints for `answer`, a success of the server.
///
/// A 200 with no revision in it is not a rollback this command can confirm. Printing the body and
/// exiting zero said "done" about an answer nobody had read. Found by review.
fn rolled_back(revision: u64, answer: &crate::socket::Answer) -> Result<String, String> {
    let Some(applied) = revision_of(&answer.body) else {
        return Err(format!(
            "the server answered {} and said nothing about a revision, so this cannot \
             say whether the rollback happened: {}",
            answer.status,
            answer.body.trim()
        ));
    };
    Ok(format!(
        "revision {applied} holds what revision {revision} held"
    ))
}

/// What the server said about a change, as the line the offline path prints.
///
/// The answer names the revision that holds the change, whether this attempt made it or
/// found it already there. So `before` is what tells the two apart: a revision no newer
/// than the one this command read is a revision it did not make, which is what the
/// offline path calls unchanged.
///
/// An answer with no revision in it is not a success this command can confirm, so it is
/// a failure with the body in it. Found by review.
fn said(name: &str, before: Option<&str>, answer: &crate::socket::Answer) -> Result<(), String> {
    println!("{}", said_line(name, before, answer)?);
    Ok(())
}

/// The line that [`said`] prints.
fn said_line(
    name: &str,
    before: Option<&str>,
    answer: &crate::socket::Answer,
) -> Result<String, String> {
    if !answer.ok() {
        return Err(answer.problem());
    }
    let Some(revision) = revision_of(&answer.body) else {
        return Err(format!(
            "the server answered {} and said nothing about a revision, so this cannot \
             say whether the change was applied. `tadoru config show` says what is \
             running: {}",
            answer.status,
            answer.body.trim()
        ));
    };
    let made_nothing = before
        .and_then(revision_of_tag)
        .is_some_and(|before| revision <= before);
    Ok(if made_nothing {
        format!("{name} is unchanged")
    } else {
        format!("revision {revision}")
    })
}

/// The revision that the entity tag `tag` of a read names, without its quotes: the digits before
/// the dot of `"<revision>.<record>"`, or the whole tag where a server before ADR-099 gave the
/// revision alone. The tag goes back to the server as it came, and only this reads into it.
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

/// Which route carries a file of this name.
fn route_of(name: &str) -> Result<&'static str, String> {
    match name {
        config::server::FILE => Ok("/api/server"),
        config::node::FILE => Ok("/api/node"),
        config::blocking::FILE => Ok("/api/blocking"),
        config::clients::FILE => Ok("/api/clients"),
        other => Err(format!(
            "a running server takes {} over its socket, and not {other}. Stop the server to \
             change a file it does not serve",
            SERVED_FILES
        )),
    }
}

/// The four files that a running server takes and checks over its socket, for a message.
const SERVED_FILES: &str = "node.toml, server.toml, blocking.toml and clients.toml";

/// Whether a generation can lack the file of this name, which then means every default
/// (`00-project/05-storage-layout.md`).
fn may_be_absent(name: &str) -> bool {
    name == config::blocking::FILE || name == config::clients::FILE
}

/// The name a submission carries, from `--as-file` or the name of the path, without reading it.
fn submission_name(from: &str, as_file: Option<&str>) -> Result<String, String> {
    if from == "-" {
        return as_file.map(ToString::to_string).ok_or_else(|| {
            "reading standard input needs --as-file to say which config file it is".to_string()
        });
    }
    Ok(as_file.map(ToString::to_string).unwrap_or_else(|| {
        Path::new(from).file_name().map_or_else(
            || from.to_string(),
            |name| name.to_string_lossy().into_owned(),
        )
    }))
}

/// Refuse a name that a command cannot write, under the config root `root`, with the words of the
/// write path (`config::check_file_name`).
fn check_name(root: &Path, name: &str) -> Result<(), String> {
    config::check_file_name(Path::new(name), root).map_err(|error| error.to_string())
}

/// The name and the text a submission carries, from a path or from standard input.
fn read_submission(from: &str, as_file: Option<&str>) -> Result<(String, String), String> {
    let name = submission_name(from, as_file)?;
    if from == "-" {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .map_err(|error| format!("standard input: {error}"))?;
        return Ok((name, text));
    }
    let text = std::fs::read_to_string(from).map_err(|error| format!("{from}: {error}"))?;
    Ok((name, text))
}

/// Which file a name or a path means.
///
/// An absolute path is a path. A relative one that is not in the current directory is read
/// from the config root, which is what `edit` and `show` already mean by a name. Typing
/// `tadoru config validate server.toml` outside the config root used to answer "No such
/// file or directory" while `tadoru config edit server.toml` worked. Found by the
/// maintainer.
fn found(file: &Path, roots: &Roots) -> Result<PathBuf, String> {
    match std::fs::symlink_metadata(file) {
        Ok(_) => return Ok(file.to_path_buf()),
        // Not there is the one error that means "try the config root". A file that is there and
        // cannot be read has to say so: `exists()` answers false for a permission error too, so
        // the message sent an operator looking for a file they have. Review found that.
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("{}: {error}", file.display()));
        }
        Err(_) => {}
    }
    // A relative path is tried in the config root as well. `server.toml` works from
    // anywhere, and a zone is `zones/home-arpa`, so the rule holds for a path with a
    // directory in front of it or the two files of a zone are the exception nobody expects.
    if file.is_relative() {
        // A path that climbs is refused rather than joined. `../../etc/x` under the config root
        // reads a file outside it while the message says the config root, and the name a file is
        // read by decides how it is read. Review found it.
        if file
            .components()
            .any(|part| part == std::path::Component::ParentDir)
        {
            return Err(format!(
                "{} climbs out of the config root at {}. Pass the whole path instead",
                file.display(),
                roots.config.path.display()
            ));
        }
        let in_root = roots.config.path.join(file);
        // The same three answers as above, for the same reason: a file in the config root that
        // cannot be read is not a file that is absent, and saying it is absent sends an operator
        // looking for what they have.
        match std::fs::symlink_metadata(&in_root) {
            Ok(_) => return Ok(in_root),
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("{}: {error}", in_root.display()));
            }
            Err(_) => {}
        }
        return Err(format!(
            "{} is neither here nor in the config root at {}",
            file.display(),
            roots.config.path.display()
        ));
    }
    // The operating system's own words for it, which is what somebody typing a path
    // expects to read.
    Err(format!(
        "{}: {}",
        file.display(),
        std::io::Error::from(std::io::ErrorKind::NotFound)
    ))
}

/// Check one file, and change nothing.
///
/// No lock and no state root: this is the one to run in a pipeline before a
/// deployment, and it must work when the server is not installed yet.
///
/// A file that a running server takes over its socket, `server.toml` or `node.toml`, goes to the
/// dry run of that server, which checks it as its save would, against the whole configuration that
/// runs (`10-web-console/03-settings-forms.md`, "A dry run"). Every other file, and every file
/// where no server answers, is read alone, as before. The answer says which it was.
///
/// `alone` reads every file alone, whatever runs: `--alone`.
fn validate(file: &Path, roots: &Roots, json: bool, alone: bool) -> Outcome {
    let file = match found(file, roots) {
        Ok(file) => file,
        Err(problem) => return Outcome::Failed(problem),
    };
    let name = file.display().to_string();

    // A zone is two files, and neither says anything on its own: the records are read
    // against the apex that `zone.toml` names, and the directory holding them is the zone's
    // identity. So the argument is the zone's directory, and either file alone says which
    // directory to pass instead. `zone.toml` on its own answered "valid" at first, which
    // reported nothing about the records, the pair or the id. Review found that.
    if file.is_dir() {
        let why = if alone {
            Alone::Asked
        } else {
            Alone::NotServed("a zone")
        };
        return report(&name, json, &why, config::zones::check_one(&file));
    }
    if file
        .file_name()
        .is_some_and(|held| held == config::zones::RECORDS || held == config::zones::META)
    {
        let directory = match file.parent() {
            Some(directory) if !directory.as_os_str().is_empty() => directory.display().to_string(),
            // The file is a bare name, so the directory holding it is the one the operator is in.
            _ => String::from("."),
        };
        let problem = format!("is half a zone. Pass the zone's directory instead: {directory}");
        return refused(&name, json, &problem);
    }

    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) => return Outcome::Failed(format!("{}: {error}", file.display())),
    };

    // A name this build does not check reads as valid otherwise, because nothing looked
    // at it. That is a false pass in a deployment pipeline, which is the place this
    // command is for. Found by review.
    if !config::checks_file(&file) {
        let known = config::checked_files().join(" or ");
        let problem = format!("this build checks {known}, and not a file called this");
        if json {
            println!(
                "{{{},\"valid\":false,{}}}",
                json_field("file", &name),
                json_field("problem", &problem)
            );
            // A refusal, with `--json` or without. This answered 0 with `--json` once, so a
            // pipeline that read the exit code passed a file nothing looked at.
            return Outcome::FailedQuietly;
        }
        return Outcome::Failed(format!("{name}: {problem}"));
    }

    let why = match check_route_of(&file) {
        _ if alone => Alone::Asked,
        None => Alone::NotServed("this file"),
        Some(route) => match answering(roots) {
            Ok(Some(server)) => match asking(server.check(route, &text)) {
                // The socket admits the server's own user and root. Another user who can reach
                // it gets 401 or 403, which says nothing about the file, so the file is read alone
                // and the answer says that the server did not let this user check (maintainer,
                // 2026-10-25).
                Ok(answer) if matches!(answer.status, 401 | 403) => {
                    Alone::NotLetIn(answer.problem())
                }
                // A server from before the dry run, an old process during an upgrade, answers with
                // the 404 of its fallback or a 405. That says nothing about the file either. The
                // 404 `file-missing` of the check itself is a refusal and goes on. Review found it.
                Ok(answer) if has_no_dry_run(&answer) => Alone::NoDryRun(answer.status),
                Ok(answer) => return checked_by_server(&file, json, &answer),
                // A server that took the connection and gave no answer gave no check, and a
                // check changes nothing, so the file is read alone as with no server at all.
                Err(problem) => Alone::Unasked(problem),
            },
            Ok(None) => Alone::NoServer(roots.runtime.path.join(crate::socket::SOCKET)),
            // A socket this cannot reach, `EACCES` for one: `apply` must stop there, because it
            // would take a lock that a server holds, and `validate` takes no lock.
            Err(problem) => Alone::Unasked(problem),
        },
    };
    let deferred = deferred_check(&file, &why);
    report_deferring(
        &name,
        json,
        &why,
        config::check_file(&file, &text),
        deferred,
    )
}

/// The check of one file that `tadoru config apply` and `edit` make with the server stopped,
/// under the claim: `server.toml` against the routes of the `node.toml` that the write pairs it
/// with, that of the generation in force (`11-console-parity/08-outbound-proxy.md`, task 15).
/// `tadoru config check` takes no lock and opens no store, so it checks the file alone, as the
/// commands that send a file to a running server do, and the write judges the routes under its
/// lock (reviews PW-P-003 and PW-X-103).
fn check_file_stopped(
    manager: &ConfigManager,
    roots: &Roots,
    file: &Path,
    text: &str,
) -> Result<(), String> {
    if file.file_name().and_then(std::ffi::OsStr::to_str) != Some(config::server::FILE) {
        return config::check_file(file, text).map_err(|error| error.to_string());
    }
    let node = node_in_force(manager, &roots.config.path)?;
    config::check_file_routed(file, text, node.routes()).map_err(|error| error.to_string())
}

/// The node settings in force under `manager`: the `node.toml` of the active generation, read as
/// its manifest records it, or the one of the config root where no generation is active, or the
/// defaults where neither is. An active generation whose `node.toml` is gone, or whose bytes are
/// not the recorded ones, is refused, never read as the defaults (reviews PW-X-102 and
/// PW-A-104).
fn node_in_force(manager: &ConfigManager, config_root: &Path) -> Result<config::Node, String> {
    let current = manager
        .generations()
        .current()
        .map_err(|error| error.to_string())?;
    let file = config_root.join(config::node::FILE);
    match (current, file.exists()) {
        (None, false) => Ok(config::Node::default()),
        _ => node_of(running_bytes(manager, config::node::FILE)?, current, &file),
    }
}

/// The dry run that checks a file of this name, where a running server serves one.
fn check_route_of(file: &Path) -> Option<&'static str> {
    let name = file.file_name()?;
    // A server from before `POST /api/blocking/check` answers it with the 404 `not-found` of its
    // fallback, and `has_no_dry_run` reads that file alone, with the reason.
    match name.to_str()? {
        config::server::FILE => Some("/api/server/check"),
        config::node::FILE => Some("/api/node/check"),
        config::blocking::FILE => Some("/api/blocking/check"),
        config::clients::FILE => Some("/api/clients/check"),
        _ => None,
    }
}

/// Why `validate` read a file alone, without a running server.
enum Alone {
    /// `--alone` asked for it.
    Asked,
    /// A running server has no dry run of this, which the words name.
    NotServed(&'static str),
    /// Nothing answers on this socket.
    NoServer(PathBuf),
    /// The server could not be asked, with the problem.
    Unasked(String),
    /// The server answered 401 or 403: it does not let this user check, with its problem.
    NotLetIn(String),
    /// The server has no dry run of this file, by the status of its answer.
    NoDryRun(u16),
}

impl Alone {
    /// The reason, as words after "because".
    fn reason(&self) -> String {
        match self {
            Self::NotServed(what) => {
                format!("a running server checks {SERVED_FILES} over its socket, and not {what}")
            }
            Self::NoServer(socket) => format!("no server answers on {}", socket.display()),
            Self::Asked => String::from("--alone asks for that"),
            Self::Unasked(problem) => format!("the running server could not be asked: {problem}"),
            Self::NotLetIn(problem) => {
                format!("the running server did not let this user check it: {problem}")
            }
            Self::NoDryRun(status) => format!(
                "the running server has no dry run of this file: it answered {status}, as a \
                 server from before the dry run does"
            ),
        }
    }
}

/// Whether `answer` says that the server has no dry run at all: the 404 `not-found` of a path
/// it does not serve, or a 405 of a method that the path does not take.
fn has_no_dry_run(answer: &crate::socket::Answer) -> bool {
    answer.status == 405
        || (answer.status == 404 && problem_type(answer).as_deref() == Some("/problems/not-found"))
}

/// Say what the dry run of a running server said about `file`.
fn checked_by_server(file: &Path, json: bool, answer: &crate::socket::Answer) -> Outcome {
    let said = server_said(file, answer);
    if json {
        println!("{}", said.document);
    }
    match said.text {
        Ok(lines) => {
            if !json {
                for line in lines {
                    println!("{line}");
                }
            }
            Outcome::Done
        }
        Err(_) if json => Outcome::FailedQuietly,
        Err(problem) => Outcome::Failed(problem),
    }
}

/// What the command prints of an answer of the dry run: the document of `--json`, and the lines
/// of a pass or the sentence of a failure for a person.
struct ServerSaid {
    document: serde_json::Value,
    text: Result<Vec<String>, String>,
}

/// What the answer of the dry run says about `file`.
///
/// A 200 with a `CheckedChange` is a pass, with what the save would do. A 4xx is a refusal, as the
/// save would refuse the same request. A 5xx did not check the file: the server is stopping, busy,
/// or the check did not finish. Both fail, and only a refusal says `valid: false`, because a file
/// that nothing checked is not invalid. Review found that. A 2xx without an answer this reads is
/// a failure too: it says nothing about the file.
fn server_said(file: &Path, answer: &crate::socket::Answer) -> ServerSaid {
    let name = file.display().to_string();
    let document = serde_json::from_str::<serde_json::Value>(&answer.body).ok();
    let kind = problem_type(answer);
    if answer.ok() {
        if let Some(checked) = document.filter(serde_json::Value::is_object) {
            return ServerSaid {
                document: passed_json(&name, &checked),
                text: Ok(passed_lines(&name, &checked)),
            };
        }
        let problem = format!(
            "the running server answered {} with no answer of a check this reads, so this \
             cannot say whether the file is valid: {}",
            answer.status,
            answer.body.trim()
        );
        return ServerSaid {
            document: serde_json::json!({
                "file": name,
                "valid": false,
                "checked_by": "server",
                "status": answer.status,
                "problem": problem,
            }),
            text: Err(format!("{name}: {problem}")),
        };
    }

    let problem = answer.problem_about(file);
    if answer.status >= 500 {
        let mut unchecked = serde_json::json!({
            "file": name,
            "checked": false,
            "checked_by": "server",
            "status": answer.status,
            "problem": problem,
        });
        insert_type(&mut unchecked, kind.as_deref());
        return ServerSaid {
            document: unchecked,
            text: Err(format!(
                "The running server did not check {name}: {problem}"
            )),
        };
    }

    let owed = document
        .as_ref()
        .and_then(|document| document.get("results_owed"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let mut refusal = serde_json::json!({
        "file": name,
        "valid": false,
        "checked_by": "server",
        "status": answer.status,
        "problem": problem,
        "results_owed": owed,
    });
    insert_type(&mut refusal, kind.as_deref());
    let mut said = format!("{problem}\nThe running server refused {name} as its save would");
    if owed {
        said.push_str(&format!(". {OWED}"));
    }
    ServerSaid {
        document: refusal,
        text: Err(said),
    }
}

/// `"type"` in `document`, where the problem had one.
fn insert_type(document: &mut serde_json::Value, kind: Option<&str>) {
    if let Some(kind) = kind
        && let Some(fields) = document.as_object_mut()
    {
        fields.insert("type".into(), kind.into());
    }
}

/// What an answer that a zone owes a result means, in the words of the command line.
const OWED: &str = "This answer is provisional: a zone owes the result of a change of its \
                    records, and the save settles that first, which can change the answer";

/// What a dry run does not see, in the words of the command line.
const UNBOUND: &str = "The check binds no listener, so a port in use, or a port that the server \
                       may not take, is refused only when the change is applied";

/// The lines of a check that the running server passed, from its `CheckedChange`.
fn passed_lines(name: &str, checked: &serde_json::Value) -> Vec<String> {
    let revision = checked.get("revision").and_then(serde_json::Value::as_u64);
    let mut lines = vec![match revision {
        Some(revision) => {
            format!("{name}: valid. The running server checked it against revision {revision}")
        }
        None => format!("{name}: valid. The running server checked it"),
    }];
    if checked
        .get("unchanged")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        let at = revision.map_or_else(String::new, |revision| format!(" {revision}"));
        lines.push(
            match checked.get("command").and_then(serde_json::Value::as_str) {
                Some(command) => format!(
                    "Revision{at} holds this change already, as command {command}, so applying it \
                 makes no revision"
                ),
                None => format!("Revision{at} runs this already, so applying it makes no revision"),
            },
        );
    }
    let waiting: Vec<&str> = checked
        .get("waits_for_restart")
        .and_then(serde_json::Value::as_array)
        .map(|names| names.iter().filter_map(serde_json::Value::as_str).collect())
        .unwrap_or_default();
    if !waiting.is_empty() {
        lines.push(format!(
            "Applied, these wait for a restart: {}",
            waiting.join(", ")
        ));
    }
    if checked
        .get("results_owed")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        lines.push(OWED.to_string());
    }
    // Only the two files that name listeners bind one when applied.
    if Path::new(name)
        .file_name()
        .is_some_and(|held| held == config::server::FILE || held == config::node::FILE)
    {
        lines.push(UNBOUND.to_string());
    }
    lines
}

/// The JSON of a check that the running server passed: its `CheckedChange`, with the file, that
/// it passed, who checked it, and that no listener was bound.
fn passed_json(name: &str, checked: &serde_json::Value) -> serde_json::Value {
    let mut said = checked.clone();
    if let Some(fields) = said.as_object_mut() {
        fields.insert("file".into(), name.into());
        fields.insert("valid".into(), true.into());
        fields.insert("checked_by".into(), "server".into());
        fields.insert("listeners_bound".into(), false.into());
    }
    said
}

/// Say whether one file or one zone validated alone, where the caller reads it.
///
/// As JSON on standard output for a script, and as a sentence on standard error for a
/// person. Not both, and not `exit` from inside a helper, which review found here.
fn report(
    name: &str,
    json: bool,
    alone: &Alone,
    checked: Result<(), config::ConfigError>,
) -> Outcome {
    report_deferring(name, json, alone, checked, None)
}

/// [`report`], with `deferred`, what the check left to the write, said beside "valid": on the
/// line after it, and in the field `deferred` of `--json` (review PW-V-004).
fn report_deferring(
    name: &str,
    json: bool,
    alone: &Alone,
    checked: Result<(), config::ConfigError>,
    deferred: Option<&str>,
) -> Outcome {
    let reason = alone.reason();
    match checked {
        Ok(()) => {
            print!("{}", valid_text(name, json, &reason, deferred));
            Outcome::Done
        }
        Err(problem) if json => {
            println!("{}", alone_json(name, &reason, Some(&problem.to_string())));
            Outcome::FailedQuietly
        }
        Err(problem) => Outcome::Failed(format!(
            "{problem}\n{name} was read alone, because {reason}"
        )),
    }
}

/// What a check of `file` with no server to ask leaves to the write, said beside "valid": the
/// routes of the forwarders of `server.toml` through the outbound proxy, which the write holds to
/// the `node.toml` that it pairs the file with. `None` for `--alone`, which asks for the file
/// alone, and for every other file (review PW-Z-003).
fn deferred_check(file: &Path, alone: &Alone) -> Option<&'static str> {
    let server = file.file_name().and_then(std::ffi::OsStr::to_str) == Some(config::server::FILE);
    (server && !matches!(alone, Alone::Asked)).then_some(
        "the routes of the forwarders through the outbound proxy were not checked. The write \
         checks them, against the node.toml of the configuration that it changes",
    )
}

/// What a check of a file read alone prints where it is valid, with `deferred` where the check
/// left something to the write.
fn valid_text(name: &str, json: bool, reason: &str, deferred: Option<&str>) -> String {
    match (json, deferred) {
        (true, None) => format!("{}\n", alone_json(name, reason, None)),
        (true, Some(note)) => {
            let document = alone_json(name, reason, None);
            let fields = document.trim_end_matches('}');
            format!("{fields},{}}}\n", json_field("deferred", note))
        }
        (false, None) => format!("{name}: valid. Read alone, because {reason}\n"),
        (false, Some(note)) => {
            format!("{name}: valid. Read alone, because {reason}\n{name}: {note}\n")
        }
    }
}

/// The `--json` document of a file read alone: valid where `problem` is `None`.
fn alone_json(name: &str, reason: &str, problem: Option<&str>) -> String {
    let fields = format!(
        "{},\"checked_by\":\"file\",{}",
        json_field("file", name),
        json_field("read_alone", reason)
    );
    match problem {
        None => format!("{{{fields},\"valid\":true}}"),
        Some(problem) => format!(
            "{{{fields},\"valid\":false,{}}}",
            json_field("problem", problem)
        ),
    }
}

/// Say that the argument itself was wrong, in the shape [`report`] uses.
fn refused(name: &str, json: bool, problem: &str) -> Outcome {
    if json {
        println!(
            "{{{},\"valid\":false,{}}}",
            json_field("file", name),
            json_field("problem", problem)
        );
        return Outcome::FailedQuietly;
    }
    Outcome::Failed(format!("{name}: {problem}"))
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

/// One JSON field, with the escaping JSON asks for.
///
/// Rust's `Debug` for a string is close to JSON and is not JSON: it writes
/// `\u{7f}` where JSON wants `\u007f`. Found by review. A whole serializer for
/// two fields would be a dependency for nothing.
fn json_field(name: &str, value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 2);
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            control if control < ' ' || control == '\u{7f}' => {
                escaped.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => escaped.push(other),
        }
    }
    format!("\"{name}\":\"{escaped}\"")
}

/// Print the configuration that is running.
///
/// Read from the active generation, which is what the server runs
/// (`03-generations.md`). The config root is a copy of it, and reading the copy
/// would show what somebody typed rather than what is being answered with.
///
/// Nothing here writes, and nothing here locks. It reads the pointer and the
/// generation directory, so it works while the server runs and it works on a
/// state root this process has no business changing. Opening the config manager
/// instead would create directories and migrate a database to answer a question.
/// Found by review.
fn show(roots: &Roots, setting: Option<&str>, json: bool) -> Result<(), String> {
    let generations = config::Generations::new(&roots.state.path);
    let revision = generations
        .current()
        .map_err(|error| error.to_string())?
        .ok_or("there is no configuration yet: nothing has been adopted")?;
    let files = generations
        .files(revision)
        .map_err(|error| error.to_string())?;

    let Some(setting) = setting else {
        if json {
            let mut fields = Vec::with_capacity(files.len());
            for (path, (contents, _)) in &files {
                fields.push(json_field(
                    &path.display().to_string(),
                    &String::from_utf8_lossy(contents),
                ));
            }
            println!(
                "{{\"revision\":{revision},\"files\":{{{}}}}}",
                fields.join(",")
            );
        } else {
            println!("# revision {revision}");
            for (path, (contents, _)) in &files {
                println!("\n# --- {} ---", path.display());
                print!("{}", String::from_utf8_lossy(contents));
            }
        }
        return Ok(());
    };

    // `server.max_retries` is the file and then the setting. The file is named by
    // its stem rather than its whole name, because `server.toml.max_retries`
    // reads as a path with a mistake in it.
    let (stem, key) = setting
        .split_once('.')
        .ok_or_else(|| format!("{setting} is not a setting. Write it as <file>.<setting>"))?;
    let name = format!("{stem}.toml");
    let (contents, _) = files
        .get(&PathBuf::from(&name))
        .ok_or_else(|| format!("there is no {name} in revision {revision}"))?;
    let text = String::from_utf8_lossy(contents);

    // What the file says, with the defaults filled in, so a setting nobody wrote
    // still prints the value the server is using. A key of a table is a dotted path, such as
    // `server.zones.default_ttl`.
    if json {
        // As JSON whatever the value is: a table such as `server.zones` is an object, where the
        // TOML text of it was no JSON at all. Review found it.
        let value =
            config::setting_value_of(&name, &text, key).map_err(|error| error.to_string())?;
        let value = serde_json::to_string(&value).map_err(|error| error.to_string())?;
        println!(
            "{{\"revision\":{revision},{},\"value\":{value}}}",
            json_field("setting", setting)
        );
    } else {
        let value = config::setting_of(&name, &text, key).map_err(|error| error.to_string())?;
        println!("{value}");
    }
    Ok(())
}

/// Submit a file as a change.
fn apply(roots: &Roots, from: &str, as_file: Option<&str>) -> Result<(), String> {
    // Before standard input is read. A pipe cannot be rewound, so refusing the
    // change afterwards would consume somebody's only copy of it. Found by
    // review.
    let claim = claim(roots, CONFIG_WAY_OUT)?;

    let (name, text) = read_submission(from, as_file)?;

    // Checked here as well as by the write path. The write path refuses a bad
    // change and records the refusal; saying so before a revision number is spent
    // is what makes this pleasant to use. Under the claim, so the routes of the active
    // generation are those that the write pairs the file with.
    let manager = open(roots)?;
    check_file_stopped(&manager, roots, Path::new(&name), &text)?;

    // The same text as what is running is not a change. Submitting it anyway
    // spends a revision number and writes an audit row about nothing, and a
    // deployment script that runs on every deploy would do that every time.
    if let Some(running) = running_bytes(&manager, &name)?
        && running == text.as_bytes()
    {
        println!("{name} is unchanged");
        return Ok(());
    }

    let applied = submit(&manager, &name, text)?;
    drop(claim);

    println!("revision {applied}");
    Ok(())
}

/// Run an older revision's content again, as a new revision.
///
/// The command line has this because the API cannot always be reached when it is
/// needed. A generation that does not match what was recorded for it stops the start
/// (`03-generations.md`), and a stopped server serves no API. The content comes from the
/// older generation, which is checked against its own record first, so this reads
/// nothing from the damaged one.
fn rollback(roots: &Roots, revision: u64) -> Result<(), String> {
    print!("{}", rolled_back_offline(roots, revision)?);
    Ok(())
}

/// What [`rollback`] prints: the revision that it recorded, and a line where that revision turns
/// blocking off with the setting `enabled` of `blocking.toml`.
fn rolled_back_offline(roots: &Roots, revision: u64) -> Result<String, String> {
    let claim = claim(roots, CONFIG_WAY_OUT)?;
    let manager = open(roots)?;

    let payload = Payload::Rollback { to: revision };
    let command = config::Command {
        id: config::command_id("cli", &payload, attempt_salt(&manager)),
        origin: config::ChangeOrigin::Api { user: whoami() },
        revision: None,
        payload,
    };
    let applied = match manager.submit(command, unix_time()) {
        Ok(applied) => applied.revision,
        Err(config::CommandError::AlreadyApplied(applied)) => applied.revision,
        Err(error) => return Err(error.to_string()),
    };
    let mut said = format!("revision {applied} holds what revision {revision} held\n");
    let blocking = match running_bytes(&manager, config::blocking::FILE)? {
        Some(bytes) => config::Blocking::from_text(
            &String::from_utf8_lossy(&bytes),
            Path::new(config::blocking::FILE),
        )
        .map_err(|error| error.to_string())?,
        None => config::Blocking::default(),
    };
    drop(claim);
    if let Some(line) = setting_off_line(&blocking) {
        said.push_str(line);
        said.push('\n');
    }
    Ok(said)
}

/// The line of an offline command that records a revision with the setting `enabled = false` of
/// `blocking.toml`. No commit of a server runs for such a revision, so its warning comes at the
/// next start, and the command says so now (`11-console-parity/02-allow-and-block-lists.md`).
fn setting_off_line(blocking: &config::Blocking) -> Option<&'static str> {
    (!blocking.enabled()).then_some(
        "warning: this revision turns blocking off for every client with the setting enabled = \
         false of blocking.toml, and the server warns of it again at its next start",
    )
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

/// Open the file in `$EDITOR`, check what comes back, and submit it.
///
/// The state root is claimed for the whole session, so nothing else writes while
/// somebody is typing. It does not stop `vim` on the file itself, and nothing
/// can: the watcher exists because a direct edit is allowed.
fn edit(roots: &Roots, name: &str) -> Result<(), String> {
    let editor = std::env::var("EDITOR")
        .or_else(|_| std::env::var("VISUAL"))
        .map_err(|_| "set $EDITOR to the editor to open".to_string())?;
    edit_with(roots, name, &editor)
}

/// Everything `edit` does, with the editor named.
///
/// The editor arrives as an argument rather than being read here, so a test can
/// pass a script. Reading the environment inside is what would make this need a
/// terminal and a person.
fn edit_with(roots: &Roots, name: &str, editor: &str) -> Result<(), String> {
    let claim = claim(roots, CONFIG_WAY_OUT)?;
    let manager = open(roots)?;
    let revision = manager
        .generations()
        .current()
        .map_err(|error| error.to_string())?
        .ok_or("there is no configuration yet: nothing has been adopted")?;
    // The one file, as `running_bytes` reads it. A generation can lack `blocking.toml` and
    // `clients.toml`, and an absent one means every default, so the edit starts from the empty
    // text and the `ReplaceFile` that follows adds the file, as the edit with the server running
    // does. Every other file that is not there is refused.
    let contents = match manager
        .file_of(revision, Path::new(name))
        .map_err(|error| error.to_string())?
    {
        Some(contents) => contents,
        None if may_be_absent(name) => Vec::new(),
        None => return Err(format!("there is no {name} in revision {revision}")),
    };

    // Beside the runtime directory, and it keeps the file's name so that a `.toml`
    // opens with the right syntax highlighting.
    // Created, never written over. A process identifier is reused and whole
    // seconds repeat, so a name alone is not unique; `create_new` is what makes
    // it so, and it also refuses to follow a link somebody put there. Writing
    // over somebody's kept work would be the one unforgivable thing here.
    // Found by review.
    let scratch = new_scratch(&roots.runtime.path, name, &contents)?;

    // Two attempts. The first failure puts the message in front of the editor
    // again with the text still there, and a second failure keeps the file and
    // says where it is: losing somebody's typing is not acceptable.
    let mut attempt = 0;
    let text = loop {
        attempt += 1;
        // A failure here names the file as well. The editor can have saved before
        // it exited badly, and the work is then in there.
        open_editor(editor, &scratch).map_err(|problem| {
            format!(
                "{problem}\nwhat is in the editor is at {}",
                scratch.display()
            )
        })?;
        let text = std::fs::read_to_string(&scratch)
            .map_err(|error| format!("{}: {error}", scratch.display()))?;

        if text.as_bytes() == contents.as_slice() {
            let _ = std::fs::remove_file(&scratch);
            println!("{name} is unchanged");
            return Ok(());
        }
        match check_file_stopped(&manager, roots, Path::new(name), &text) {
            Ok(()) => break text,
            Err(problem) if attempt < 2 => {
                eprintln!("{problem}");
                eprintln!("opening the editor again. Save it as it is to give up.");
            }
            Err(problem) => return Err(kept_at(&problem.to_string(), &scratch, name, roots)),
        }
    };

    // The revision the copy came from. The claim is held for the whole session,
    // so nothing should have moved it; carrying it means a change that somehow
    // arrived anyway is refused rather than overwritten. The feature file asks
    // for this, and review found it missing.
    match submit_against(&manager, name, text, Some(revision)) {
        Ok(applied) => {
            let _ = std::fs::remove_file(&scratch);
            drop(claim);
            println!("revision {applied}");
            Ok(())
        }
        // The submission failed after the editor closed, so the typing stays
        // somewhere and the message says where.
        Err(problem) => Err(kept_at(&problem, &scratch, name, roots)),
    }
}

/// A scratch file nothing else has, holding what the editor will open.
fn new_scratch(runtime: &Path, name: &str, contents: &[u8]) -> Result<PathBuf, String> {
    use std::io::Write as _;

    let stamp = unix_time();
    for attempt in 0..1000 {
        let path = runtime.join(format!(
            "edit-{}-{stamp}-{attempt}-{name}",
            std::process::id()
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Only the owner reads it. It holds configuration that is not secret,
            // and it is in a directory other services share.
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(mut file) => {
                file.write_all(contents)
                    .map_err(|error| format!("{}: {error}", path.display()))?;
                return Ok(path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(format!("{}: {error}", path.display())),
        }
    }
    Err(format!(
        "{}: cannot make a file to edit in",
        runtime.display()
    ))
}

fn open_editor(editor: &str, path: &Path) -> Result<(), String> {
    // Through a shell, because `$EDITOR` is often a command with arguments, such
    // as `code --wait` or `emacsclient -nw`.
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("{editor} \"$1\"",))
        .arg(editor)
        .arg(path)
        .status()
        .map_err(|error| format!("could not run {editor}: {error}"))?;
    if !status.success() {
        return Err(format!("{editor} exited with {status}"));
    }
    Ok(())
}

/// Submit one file as a `ReplaceFile` command through the manager.
fn submit(manager: &ConfigManager, name: &str, content: String) -> Result<u64, String> {
    submit_against(manager, name, content, None)
}

/// Submit one file, against a revision or against whatever is current.
///
/// `against` is `Some` for `edit`, which copied a specific revision and must not
/// write over a change that arrived while somebody was typing. It is `None` for
/// `apply`, which means "make it this", and a script that wants the other
/// behaviour has `edit` or a revision check of its own.
fn submit_against(
    manager: &ConfigManager,
    name: &str,
    content: String,
    against: Option<u64>,
) -> Result<u64, String> {
    submit_payload(
        manager,
        Payload::ReplaceFile {
            path: PathBuf::from(name),
            content,
        },
        against,
    )
}

/// What an edit with the server stopped read: `revision` and its record, as the entity tag of a
/// read through the API names them, so the applier holds the edit to both (ADR-099). A ledger
/// that does not read is the error, and not a stale edit (ETC2-001). A revision with no record
/// gives no tag, which nothing matches.
fn read_against(manager: &ConfigManager, revision: u64) -> Result<config::Against, String> {
    let tags = manager
        .record_identity(revision)
        .map_err(|error| {
            format!("the record of revision {revision} does not read, so this cannot write against it: {error}")
        })?
        .map(|identity| config::RecordTag::of(revision, &identity))
        .into_iter()
        .collect();
    Ok(config::Against {
        tags,
        said: format!("revision {revision}"),
    })
}

/// Submit one payload through the manager, and say which revision took.
fn submit_payload(
    manager: &ConfigManager,
    payload: Payload,
    against: Option<u64>,
) -> Result<u64, String> {
    let command = config::Command {
        // Unique to this invocation, and deliberately not derived from the
        // content alone. Two properties are wanted and only this gives both. A
        // change that was refused for a transient reason can be tried again,
        // rather than being answered for ever with the recorded refusal. And
        // applying the same text twice is still one change, because the text is
        // compared with what is running before anything is submitted. Found by
        // review.
        id: config::command_id("cli", &payload, attempt_salt(manager)),
        origin: config::ChangeOrigin::Api { user: whoami() },
        revision: against
            .map(|revision| read_against(manager, revision))
            .transpose()?,
        payload,
    };

    match manager.submit(command, unix_time()) {
        Ok(applied) => Ok(applied.revision),
        Err(config::CommandError::AlreadyApplied(applied)) => Ok(applied.revision),
        Err(error) => Err(error.to_string()),
    }
}

/// What makes this attempt's identifier its own.
///
/// The running revision and the moment, mixed into one number. The revision is
/// what the watcher uses, and the moment is what lets a person try the same text
/// again after fixing whatever refused it.
///
/// Its own in practice, not by proof: two runs share a name only with the same change, the same
/// revision and the same nanosecond, and the claim of the state root runs them one at a time. An
/// `apply` and an `edit` also compare the text with what runs before they submit. A rollback does
/// not, and makes a revision of its own each run (ADR-019).
fn attempt_salt(manager: &ConfigManager) -> u64 {
    let revision = manager
        .generations()
        .current()
        .ok()
        .flatten()
        .unwrap_or_default();
    let moment = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos() as u64);
    revision.rotate_left(32) ^ moment
}

/// Who is making the change, for the audit log.
///
/// The shell's idea of the user. There are no accounts until
/// `10-auth-tokens.md`, and an audit row saying `unknown` is more honest than one
/// saying `root` because that is who the process runs as.
fn whoami() -> String {
    std::env::var("SUDO_USER")
        .or_else(|_| std::env::var("USER"))
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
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
/// running server (ADR-025) and a restore has none, so one sentence for both told
/// somebody to use an API route that does not exist. Found by reading what the
/// command prints beside what `manual/cli.md` promises.
fn claim(roots: &Roots, way_out: &str) -> Result<Owner, String> {
    Owner::take(&roots.state.path).map_err(|error| match error {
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
            let line = say(found.revision, path);
            tracing::warn!(revision = found.revision, path = %path.display(), "{line}");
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
/// the console, or a `[[forward]]` pointing at one of this machine's own listeners
/// (`04-blocking-and-first-deploy/12-reverse-forwarding.md`).
///
/// Only an activation reads it. A command that reads the configuration never reaches the preflight,
/// so `config show` and `backup` are unaffected. Review found `config apply` activating a revision
/// the next start then refused, and reporting success.
///
/// The clock gate here has no grace window, because this process did not see the machine start. So
/// a new or changed negative trust anchor is refused only while the clock reads earlier than the
/// build (`07-dnssec-validation/04-trust-anchors.md`).
fn open(roots: &Roots) -> Result<ConfigManager, String> {
    config::make_roots(roots).map_err(|error| error.to_string())?;
    open_made(roots)
}

/// [`open`] over roots that are made already, such as those of [`Held`], whose state root is
/// named through a descriptor, which the judge of a new root reads as a link.
fn open_made(roots: &Roots) -> Result<ConfigManager, String> {
    let root = roots.config.path.clone();
    let trust = crate::trust_store::TrustStore::load();
    Ok(ConfigManager::open(roots)
        .map_err(|error| error.to_string())?
        .with_preflight(Box::new(move |snapshot: &config::Snapshot| {
            crate::node_refusals(&root, &snapshot.server, &snapshot.node, &snapshot.zones)?;
            trust.refusal(&snapshot.server)
        }))
        .with_clock(crate::clock::gate(std::time::Duration::ZERO)))
}

#[cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    /// The note tells three cases apart, and each names what is true. A log with no room for its
    /// upgrade gives the room and the staging folder, and no "copies it once". A migration that
    /// failed names the staging folder and the error, and says the restored server tries again.
    /// A file this build cannot read keeps its note. Break: send `MigrationFailed` to the arm of
    /// an unreadable file, and its note says the file is not one this build can read.
    #[test]
    fn the_note_of_a_query_log_tells_the_three_failures_apart() {
        let path = || std::path::PathBuf::from("/state/telemetry.sqlite");
        let short = super::query_log_note(&state::StoreError::NoRoom {
            path: path(),
            needed: 2_000,
            free: 1_000,
        });
        assert!(
            short.contains("needs 2000 bytes free and had 1000 in the staging directory /state,"),
            "{short}"
        );
        assert!(short.contains("upgrades it at its start"), "{short}");
        assert!(!short.contains("copies it once"), "{short}");
        assert!(!short.contains("not one this build can read"), "{short}");

        let failed = super::query_log_note(&state::StoreError::MigrationFailed {
            path: path(),
            version: 11,
            problem: String::from("database or disk is full"),
            schema: false,
        });
        assert!(
            failed.contains("did not finish in the staging directory /state,"),
            "{failed}"
        );
        assert!(
            failed.contains("migration to version 11 failed"),
            "{failed}"
        );
        assert!(failed.contains("database or disk is full"), "{failed}");
        assert!(
            failed.contains("tries the upgrade again at its start"),
            "{failed}"
        );
        assert!(!failed.contains("not one this build can read"), "{failed}");

        let schema = super::query_log_note(&state::StoreError::MigrationFailed {
            path: path(),
            version: 11,
            problem: String::from("duplicate column name: client_group"),
            schema: true,
        });
        assert!(schema.contains("not the one its version names"), "{schema}");
        assert!(schema.contains("until you replace that file"), "{schema}");
        assert!(!schema.contains("tries the upgrade again"), "{schema}");

        let full = super::query_log_note(&state::StoreError::Unopenable {
            path: path(),
            problem: String::from("database or disk is full"),
        });
        assert!(
            full.contains("the open of this archive's query log failed"),
            "{full}"
        );
        assert!(!full.contains("not one this build can read"), "{full}");
        let damaged = super::query_log_note(&state::StoreError::NotADatabase {
            path: path(),
            problem: String::from("file is not a database"),
        });
        assert!(damaged.contains("not one this build can read"), "{damaged}");

        let other = super::query_log_note(&state::StoreError::SchemaFromTheFuture {
            path: path(),
            found: 12,
            known: 11,
        });
        assert!(other.contains("not one this build can read"), "{other}");
        assert!(!other.contains("staging directory"), "{other}");
    }

    /// The browse prints the SOA of each denial that has one, and no line for a denial that
    /// came with none. The rest of the output is the same either way.
    #[test]
    fn the_cache_lines_print_no_soa_line_for_a_bare_denial() {
        let soa = "example.com. 60 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 \
                   604800 60";
        let body = |soa: Option<&str>| {
            let mut entry = serde_json::json!({
                "type": "MX", "kind": "no-records", "ttl": 50, "stale": false,
                "validation": "unchecked",
            });
            let mut denied = serde_json::json!({
                "ttl": 40, "stale": true, "validation": "unchecked",
            });
            if let Some(soa) = soa {
                entry["soa"] = soa.into();
                denied["soa"] = soa.into();
            }
            serde_json::json!({
                "name": "gone.example.com.",
                "entries": [entry],
                "does_not_exist": denied,
                "tailored": [],
                "names_hidden": true,
                "totals": {
                    "answers": { "names": 2, "older": 0, "bytes": 900 },
                    "tailored": { "answers": 0, "bytes": 0 },
                    "delegations": { "cuts": 0, "bytes": 0 },
                },
            })
            .to_string()
        };
        let totals = "  in all: 2 names (0 older) in 900 bytes, 0 tailored answers in 0 bytes, 0 \
                      zone cuts in 0 bytes";
        let hidden = "  names below are hidden, because store_names is off";
        let shown = format!("    {soa}");
        assert_eq!(
            super::cache_lines(&body(Some(soa))).unwrap(),
            [
                "gone.example.com.",
                "  MX     no-records 50s",
                shown.as_str(),
                "  does not exist, 40s stale",
                shown.as_str(),
                hidden,
                totals,
            ]
        );
        assert_eq!(
            super::cache_lines(&body(None)).unwrap(),
            [
                "gone.example.com.",
                "  MX     no-records 50s",
                "  does not exist, 40s stale",
                hidden,
                totals,
            ]
        );
    }

    /// The line names the clock only where the grace policy applies, and in the place the manual
    /// shows. A server with no `clock` object, which is an older build, gets no part.
    #[test]
    fn the_health_line_names_the_clock_only_under_grace() {
        let with = |state: &str| {
            serde_json::json!({
                "blocking": { "serving": 3, "sources": 3 },
                "clock": { "state": state },
            })
        };
        assert_eq!(
            super::health_line(12, &with("unconfirmed")),
            "ok, revision 12, 3 of 3 blocklists serving, clock unconfirmed: time servers answer \
             unvalidated"
        );
        assert_eq!(
            super::health_line(12, &with("wrong")),
            "ok, revision 12, 3 of 3 blocklists serving, clock wrong: signed names fail, and time \
             servers answer unvalidated"
        );
        for quiet in ["synchronized", "assumed"] {
            assert_eq!(
                super::health_line(12, &with(quiet)),
                "ok, revision 12, 3 of 3 blocklists serving",
                "{quiet} is the normal case"
            );
        }
        assert_eq!(
            super::health_line(12, &serde_json::json!({})),
            "ok, revision 12"
        );
    }

    /// The line gives a certificate that the server made with its state and its two
    /// fingerprints, as the health route writes them, its state alone before its first
    /// certificate, and nothing for a certificate of files. Break: a wrong key of the object, the
    /// part dropped, or the part only where fingerprints are.
    #[test]
    fn the_health_line_names_a_self_signed_certificate() {
        let entry = |fingerprints: Option<api::routes::CertificateFingerprints>| {
            serde_json::to_value(api::routes::CertificateHealth {
                ok: false,
                state: api::routes::CertificateHealthState::from(
                    tadoru_core::CertificateState::RenewalFailing,
                ),
                file: String::from("pki/self-signed/current"),
                expires_at: Some(1_800_000_000),
                problem: Some(String::from("the store is busy")),
                fingerprints,
            })
            .unwrap()
        };
        let fingerprints = api::routes::CertificateFingerprints {
            certificate_sha256: String::from("AB:CD"),
            public_key_sha256: String::from("q83vEjRWeJA="),
        };
        let health = serde_json::json!({ "certificates": [entry(Some(fingerprints))] });
        assert_eq!(
            super::health_line(12, &health),
            "ok, revision 12, self-signed certificate renewal_failing, SHA-256 AB:CD, key SHA-256 \
             q83vEjRWeJA="
        );
        // Before the first certificate serves: the state alone (review SR-X-103).
        let first = serde_json::json!({ "certificates": [entry(None)] });
        assert_eq!(
            super::health_line(12, &first),
            "ok, revision 12, self-signed certificate renewal_failing, and none serves yet"
        );
        let mut files = entry(None);
        files["file"] = serde_json::json!("/etc/tadoru/tls/chain.pem");
        let files = serde_json::json!({ "certificates": [files] });
        assert_eq!(super::health_line(12, &files), "ok, revision 12");
    }

    /// The line reads the zones as the health route writes them: a `Health` of the route,
    /// serialized, with each state of `api::routes::ZoneHealthState`, is counted in its parts.
    #[test]
    fn the_health_line_reads_the_states_the_route_writes() {
        let zone = |state: api::routes::ZoneHealthState| api::routes::ZoneHealth {
            zone: String::from("z"),
            state,
            reason: String::from("r"),
            note: (state == api::routes::ZoneHealthState::Frozen).then(|| String::from("n")),
        };
        let health = serde_json::to_value(api::routes::Health {
            live: true,
            revision: 12,
            listen: Vec::new(),
            upstreams: 0,
            last_failure: None,
            blocking: None,
            blocking_disabled: None,
            dnssec: None,
            clock: None,
            certificates: Vec::new(),
            discovery: None,
            secrets: Vec::new(),
            listener_devices: Vec::new(),
            query_log: api::routes::QueryLogHealth::Ready,
            telemetry: None,
            zones: vec![
                zone(api::routes::ZoneHealthState::Off),
                zone(api::routes::ZoneHealthState::Stopped),
                zone(api::routes::ZoneHealthState::AtFiles),
                zone(api::routes::ZoneHealthState::Unsettled),
                zone(api::routes::ZoneHealthState::Frozen),
            ],
            expiry: None,
        })
        .unwrap();
        assert_eq!(
            super::health_line(12, &health),
            "ok, revision 12, query log ready, 1 zone turned off, 1 zone stopped, 1 zone serving \
             files and taking no update, 1 zone unsettled and taking no update, 1 zone frozen, 1 \
             for more than a day"
        );
    }

    /// The line says the state of the query log as the route writes it, for each of the three
    /// states: a `Health` of the route, serialized, is read back. Break: a state that the line
    /// words as another.
    #[test]
    fn the_health_line_says_the_state_of_the_query_log() {
        for (state, said) in [
            (api::routes::QueryLogHealth::Opening, "opening"),
            (api::routes::QueryLogHealth::Ready, "ready"),
            (api::routes::QueryLogHealth::Off, "off"),
        ] {
            let health = serde_json::to_value(api::routes::Health {
                live: true,
                revision: 12,
                listen: Vec::new(),
                upstreams: 0,
                last_failure: None,
                blocking: None,
                blocking_disabled: None,
                dnssec: None,
                clock: None,
                certificates: Vec::new(),
                discovery: None,
                secrets: Vec::new(),
                listener_devices: Vec::new(),
                zones: Vec::new(),
                expiry: None,
                query_log: state,
                telemetry: None,
            })
            .unwrap();
            assert_eq!(
                super::health_line(12, &health),
                format!("ok, revision 12, query log {said}")
            );
        }
    }

    /// The parts come in the order of the manual: blocklists, query log, clock, zones. Break: the
    /// query log pushed after the clock or the zones.
    #[test]
    fn the_health_line_keeps_the_order_of_the_manual() {
        let line = |health: serde_json::Value| super::health_line(12, &health);
        // The two samples of `manual/cli.md`, word for word.
        assert_eq!(
            line(serde_json::json!({
                "blocking": {"serving": 3, "sources": 3},
                "query_log": "ready",
                "clock": {"state": "unconfirmed"},
            })),
            "ok, revision 12, 3 of 3 blocklists serving, query log ready, clock unconfirmed: \
             time servers answer unvalidated"
        );
        assert_eq!(
            line(serde_json::json!({
                "blocking": {"serving": 3, "sources": 3},
                "query_log": "ready",
                "zones": [{"zone": "z", "state": "stopped", "reason": "r"}],
            })),
            "ok, revision 12, 3 of 3 blocklists serving, query log ready, 1 zone stopped"
        );
        // And all of them at once: the log still comes before the clock and the zones.
        assert_eq!(
            line(serde_json::json!({
                "blocking": {"serving": 3, "sources": 3},
                "query_log": "ready",
                "clock": {"state": "unconfirmed"},
                "zones": [{"zone": "z", "state": "stopped", "reason": "r"}],
            })),
            "ok, revision 12, 3 of 3 blocklists serving, query log ready, clock unconfirmed: \
             time servers answer unvalidated, 1 zone stopped"
        );
    }

    /// The line names a query log in memory, the reason of a log that is off, a full log and an
    /// old copy, as `manual/cli.md` gives them (task 19e). Break: leave the place out of the line.
    #[test]
    fn the_health_line_names_the_place_of_the_query_log() {
        let line = |health: serde_json::Value| super::health_line(12, &health);
        assert_eq!(
            line(serde_json::json!({
                "blocking": {"serving": 3, "sources": 3},
                "query_log": "ready",
                "telemetry": {"requested": {"storage": "memory", "memory_mib": 64},
                              "effective": {"storage": "memory", "directory": "/run/tadoru/t",
                                            "memory_mib": 64}},
            })),
            "ok, revision 12, 3 of 3 blocklists serving, query log ready in memory"
        );
        assert_eq!(
            line(serde_json::json!({
                "blocking": {"serving": 3, "sources": 3},
                "query_log": "off",
                "telemetry": {"requested": {"storage": "memory", "memory_mib": 64},
                              "off": {"reason": "not_memory", "problem": "p"}},
            })),
            "ok, revision 12, 3 of 3 blocklists serving, query log off: not_memory"
        );
        assert_eq!(
            line(serde_json::json!({
                "query_log": "ready",
                "telemetry": {"requested": {"storage": "memory", "memory_mib": 64},
                              "effective": {"storage": "memory", "directory": "/run/tadoru/t",
                                            "memory_mib": 64},
                              "full": {"reason": "mount", "problem": "p"}},
            })),
            "ok, revision 12, query log ready in memory, query log full"
        );
        assert_eq!(
            line(serde_json::json!({
                "query_log": "ready",
                "telemetry": {"requested": {"storage": "disk", "memory_mib": 64},
                              "effective": {"storage": "disk", "directory": "/var/lib/tadoru"},
                              "old_copy": {"state": "left", "storage": "memory",
                                           "directory": "/run/tadoru/telemetry-x",
                                           "files": 2, "bytes": 9}},
            })),
            "ok, revision 12, query log ready, an old copy of the query log at \
             /run/tadoru/telemetry-x"
        );
        assert_eq!(
            line(serde_json::json!({
                "query_log": "ready",
                "telemetry": {"requested": {"storage": "disk", "memory_mib": 64},
                              "effective": {"storage": "disk", "directory": "/var/lib/tadoru"}},
            })),
            "ok, revision 12, query log ready",
            "the disk says nothing more"
        );
        // A store in memory that cannot measure its room (review QP-A-111).
        assert_eq!(
            line(serde_json::json!({
                "query_log": "ready",
                "telemetry": {"requested": {"storage": "memory", "memory_mib": 64},
                              "effective": {"storage": "memory", "directory": "/run/tadoru/t",
                                            "memory_mib": 64},
                              "unmeasured": {"call": "statvfs", "problem": "p"}},
            })),
            "ok, revision 12, query log ready in memory, query log unmeasured"
        );
        // Words of a later server read as other (review QP-X-102).
        assert_eq!(
            line(serde_json::json!({
                "query_log": "off",
                "telemetry": {"requested": {"storage": "memory", "memory_mib": 64},
                              "off": {"reason": "a_later_reason", "problem": "p"},
                              "old_copy": {"state": "a_later_state"}},
            })),
            "ok, revision 12, query log off: other, an old copy of the query log: other"
        );
        assert_eq!(
            line(serde_json::json!({
                "query_log": "ready",
                "telemetry": {"requested": {"storage": "memory", "memory_mib": 64},
                              "effective": {"storage": "a_later_storage", "directory": "/x"}},
            })),
            "ok, revision 12, query log ready in other storage"
        );
    }

    /// QP-Z-005: the words of `off` that the line knows are the words of the API enum, each once,
    /// so a reason of this build never reads as other. Break: add a reason to the enum alone.
    #[test]
    fn the_line_knows_every_reason_of_the_api() {
        let words: Vec<String> = api::telemetry_health::OffReason::ALL
            .iter()
            .map(|reason| {
                serde_json::to_value(reason)
                    .ok()
                    .and_then(|word| word.as_str().map(str::to_owned))
                    .unwrap_or_default()
            })
            .collect();
        assert_eq!(words, super::OFF_WORDS);
    }

    /// The line counts the listeners whose sockets do not hold the device of their name, by what
    /// the sockets show: a listener with sockets in several states counts once in each part that
    /// applies, and once only in a part where two of its states apply (review DH-P-004). A state
    /// of a later server counts apart. Control: no field, no part.
    /// Break: count the states in place of the listeners.
    #[test]
    fn the_health_line_counts_the_listeners_that_lose_their_device() {
        let listener = |states: &[&str]| {
            let states: Vec<serde_json::Value> = states
                .iter()
                .map(|state| serde_json::json!({"state": state, "index": 7}))
                .collect();
            serde_json::json!({"listener": "192.0.2.1:53@wg0", "setting": "listen",
                               "sockets": {"udp": 2, "tcp": 1}, "states": states})
        };
        let line = |listeners: Vec<serde_json::Value>| {
            super::health_line(12, &serde_json::json!({ "listener_devices": listeners }))
        };
        assert_eq!(
            line(vec![listener(&["gone", "made_again"])]),
            "ok, revision 12, 1 listener with sockets on a device index that no device has now"
        );
        assert_eq!(
            line(vec![
                listener(&["gone", "renamed"]),
                listener(&["made_again"]),
                listener(&["renamed", "a_later_state"]),
            ]),
            "ok, revision 12, 2 listeners with sockets on a device index that no device has now, \
             2 listeners whose device has another name now, 1 listener in another device state"
        );
        assert_eq!(
            line(vec![listener(&["renamed"])]),
            "ok, revision 12, 1 listener whose device has another name now"
        );
        assert_eq!(
            super::health_line(12, &serde_json::json!({})),
            "ok, revision 12"
        );
    }

    /// The states that the line knows are the words of the API enum, each once, so a state of
    /// this build never counts as another. Break: add a state to the enum alone.
    #[test]
    fn the_line_knows_every_device_state_of_the_api() {
        let words: Vec<String> = api::listener_device_health::ListenerDeviceState::ALL
            .iter()
            .map(|state| {
                serde_json::to_value(state)
                    .ok()
                    .and_then(|word| word.as_str().map(str::to_owned))
                    .unwrap_or_default()
            })
            .collect();
        assert_eq!(words, super::DEVICE_WORDS);
    }

    /// The line counts the zones by what they answer, each part only where it has a zone.
    #[test]
    fn the_health_line_counts_the_zones_that_take_no_update() {
        let zones = |states: &[&str]| {
            let list: Vec<serde_json::Value> = states
                .iter()
                .map(|state| serde_json::json!({"zone": "z", "state": state, "reason": "r"}))
                .collect();
            serde_json::json!({ "zones": list })
        };
        assert_eq!(
            super::health_line(12, &zones(&["stopped"])),
            "ok, revision 12, 1 zone stopped"
        );
        assert_eq!(
            super::health_line(12, &zones(&["stopped", "stopped", "at_files"])),
            "ok, revision 12, 2 zones stopped, 1 zone serving files and taking no update"
        );
        assert_eq!(
            super::health_line(12, &zones(&["at_files", "at_files"])),
            "ok, revision 12, 2 zones serving files and taking no update"
        );
    }

    /// The line says what blocks the expiry sweep, from `expiry` alone with no other problem: each
    /// state of the zone clock, a failed write of `aging.clock`, the gate, and the count of the
    /// refused and the failed zones apart (review ES22-P-008). No `expiry` says nothing.
    #[test]
    fn the_health_line_says_what_blocks_the_expiry_sweep() {
        let line = |expiry: serde_json::Value| {
            super::health_line(12, &serde_json::json!({ "expiry": expiry }))
        };
        let clock = |state: &str, ends: Option<&str>| {
            let mut clock = serde_json::json!({"state": state, "way_out": "w"});
            if let Some(ends) = ends {
                clock["ends"] = serde_json::json!(ends);
            }
            serde_json::json!({ "clock": clock })
        };
        for (state, ends, said) in [
            ("held", Some("quiet"), "zone clock held for a quiet hour"),
            ("held", Some("resume"), "zone clock held until the resume"),
            (
                "outage",
                None,
                "zone clock in the outage of the stop: records of it wait",
            ),
            ("broken", None, "zone clock broken until a restart"),
            ("ended", None, "expiry sweep ended until a restart"),
            ("stopped", None, "zone clock stopped"),
            ("unsampled", None, "host clocks gave no coherent reading"),
        ] {
            assert_eq!(line(clock(state, ends)), format!("ok, revision 12, {said}"));
        }
        assert_eq!(
            line(serde_json::json!({
                "clock": {"state": "running", "unwritten": "directory-sync", "way_out": "w"},
                "gate": "wrong",
                "zones": [
                    {"zone": "a", "blocked": "rule"},
                    {"zone": "b", "blocked": "cross-file"},
                    {"zone": "c", "blocked": "failed"}
                ]
            })),
            "ok, revision 12, aging.clock not written (directory-sync): put the state root on a \
             file system that syncs a directory, then run `tadoru zone clock resume`, record \
             expiry held by the clock gate (wrong), 2 zones with a refused expiry sweep, 1 zone \
             with a failed expiry sweep"
        );
        assert!(
            line(serde_json::json!({
                "clock": {"state": "running", "unwritten": "before-rename", "way_out": "w"}
            }))
            .ends_with(
                "aging.clock not written (before-rename): make sure that the state root takes \
                 writes, then run `tadoru zone clock resume`"
            )
        );
        assert_eq!(
            super::health_line(12, &serde_json::json!({})),
            "ok, revision 12"
        );
    }

    /// `zone list` prints a line for each zone in columns: the kind, a frozen zone with the time of
    /// its freeze in UTC, a zone turned off with what it answers and why, a zone stopped for its
    /// journal with no count of records, records that `;off` lines turn off, and a stub zone with
    /// no serial and no count. No zone is a line that says so.
    #[test]
    fn the_zone_list_prints_a_line_for_each_zone() {
        let rows = serde_json::json!([
            {"id": "home-arpa", "name": "home.arpa.", "kind": "primary", "enabled": true,
             "state": "dynamic", "serial": 2026101901_u32, "records": 12, "records_off": 0},
            {"id": "lab", "name": "lab.test.", "kind": "primary", "enabled": true,
             "state": "frozen", "frozen_since": 1_792_397_560_u64, "serial": 7, "records": 4,
             "records_off": 1},
            {"id": "old", "name": "old.test.", "kind": "primary", "enabled": false,
             "state": "static", "serving": "off",
             "reason": "zone.toml turns the zone off, so it answers no name and takes no update",
             "serial": 3, "records": 1, "records_off": 0},
            {"id": "broken", "name": "broken.test.", "kind": "primary", "enabled": true,
             "state": "dynamic", "serving": "stopped", "reason": "the journal is damaged",
             "serial": 5},
            {"id": "corp", "name": "corp.example.", "kind": "stub", "enabled": true,
             "state": "static"}
        ]);
        let printed = super::zone_lines(rows.as_array().unwrap());
        let expected = [
            "home-arpa  home.arpa.     primary  dynamic                               serial 2026101901  12 records",
            "lab        lab.test.      primary  frozen since 2026-10-19 08:12:40 UTC  serial 7           4 records, 1 off",
            "old        old.test.      primary  static                                serial 3           1 record          off: zone.toml turns the zone off, so it answers no name and takes no update",
            "broken     broken.test.   primary  dynamic                               serial 5                             stopped: the journal is damaged",
            "corp       corp.example.  stub     static",
        ];
        assert_eq!(printed, format!("{}\n", expected.join("\n")), "{printed}");
        assert_eq!(super::zone_lines(&[]), "no zone\n");
    }

    /// A server on a socket in `runtime` that answers each request with what `answer` gives for its
    /// method, and keeps the text of each request. A connection that sends nothing, as the probe
    /// of `answering` does, is passed over.
    fn fake_server(
        runtime: &Path,
        answer: fn(&str) -> String,
    ) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
        fake_server_of(runtime, move |request| {
            answer(request.split_whitespace().next().unwrap_or_default())
        })
    }

    /// The same, where `answer` reads the whole text of each request, its path included.
    fn fake_server_of(
        runtime: &Path,
        answer: impl Fn(&str) -> String + Send + 'static,
    ) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
        use std::io::{Read as _, Write as _};
        let listener =
            std::os::unix::net::UnixListener::bind(runtime.join(crate::socket::SOCKET)).unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept = std::sync::Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut bytes = Vec::new();
                let mut chunk = [0u8; 4096];
                let request = loop {
                    let Ok(read) = stream.read(&mut chunk) else {
                        break None;
                    };
                    if read == 0 {
                        break None;
                    }
                    bytes.extend_from_slice(&chunk[..read]);
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    let Some(end) = text.find("\r\n\r\n") else {
                        continue;
                    };
                    let length = text[..end]
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    if bytes.len() >= end + 4 + length {
                        break Some(text);
                    }
                };
                let Some(request) = request else { continue };
                let answered = answer(&request);
                kept.lock().unwrap().push(request);
                let _ = stream.write_all(answered.as_bytes());
            }
        });
        seen
    }

    /// An answer of the fake server, with this status line, these headers and this body.
    fn http(status: &str, headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// A problem document of the fake server.
    fn problem(status: &str, kind: &str, detail: &str) -> String {
        http(
            status,
            "Content-Type: application/problem+json\r\n",
            &serde_json::json!({"type": format!("/problems/{kind}"), "title": "t", "detail": detail})
                .to_string(),
        )
    }

    /// The roots of a test whose runtime directory is `dir`, where the fake server listens.
    fn fake_roots(dir: &Path) -> Roots {
        let decided = |path: &Path| config::Decided {
            path: path.to_path_buf(),
            source: Source::Flag,
        };
        Roots {
            config: decided(&dir.join("config")),
            state: decided(&dir.join("state")),
            runtime: decided(dir),
        }
    }

    /// As root, a restore over a state root that another user owns refuses before it makes a root
    /// or takes the lock: the state root stays as it was, with no `owner.sqlite`, and no other root
    /// is made (RWC2-001). It runs only as root, because only root makes a directory that another
    /// user owns, and another user returns at once. The rule itself has its test in
    /// `state::backup` (`root_is_refused_over_a_state_root_of_another_user`).
    #[test]
    fn root_refuses_a_state_root_of_another_user_before_it_writes() {
        if !rustix::process::geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let roots = fake_roots(dir.path());
        std::fs::create_dir(&roots.state.path).unwrap();
        std::os::unix::fs::chown(&roots.state.path, Some(65534), Some(65534)).unwrap();
        let mut report = Vec::new();
        let refused = restore_reporting(
            &roots,
            &dir.path().join("backup.tar.gz"),
            None,
            true,
            "0.1.0",
            &mut report,
        )
        .expect_err("root over the state root of another user");
        assert!(refused.contains("belongs to user 65534"), "{refused}");
        assert_eq!(std::fs::read_dir(&roots.state.path).unwrap().count(), 0);
        assert!(!roots.config.path.exists(), "a root was made");
    }

    /// An edit with the server stopped holds itself to the record of the revision that it read.
    /// A record that does not read is the error of the edit, and not an edit sent against no tag
    /// (ETC2-001).
    #[cfg(debug_assertions)]
    #[test]
    fn an_offline_edit_says_that_the_record_does_not_read() {
        let (_dir, roots) = adopted();
        let manager = open(&roots).unwrap();
        let revision = manager.generations().current().unwrap().unwrap();
        assert!(super::read_against(&manager, revision).is_ok());
        state::ControlStore::open(&roots.state.path)
            .unwrap()
            .lock_for_tests()
            .execute(
                "UPDATE commands SET generation = ?1 WHERE revision = ?2",
                (
                    b"not a generation".to_vec(),
                    i64::try_from(revision).unwrap(),
                ),
            )
            .unwrap();
        let refused =
            super::read_against(&manager, revision).expect_err("a record that does not read");
        assert!(refused.contains("does not read"), "{refused}");
    }

    /// `zone disable` sends the entity tag that its read gave as `If-Match`, as it came, with
    /// `enabled` false and no key, and where the server answers that the revision moved, it says
    /// that a disable sent before can have landed (ADR-087 point 3, ADR-099).
    #[test]
    fn a_disable_sends_the_revision_it_read() {
        let dir = tempfile::tempdir().unwrap();
        let seen = fake_server(dir.path(), |method| match method {
            "GET" => http(
                "200 OK",
                "ETag: \"5.0123456789abcdef0123456789abcdef\"\r\nContent-Type: application/json\r\n",
                r#"{"id": "lab", "name": "lab.test.", "kind": "primary", "enabled": true, "state": "static", "serial": 1}"#,
            ),
            _ => problem(
                "409 Conflict",
                "stale-revision",
                "this change was written against revision 5, and revision 6 is running",
            ),
        });
        let said = super::turn_zone(&fake_roots(dir.path()), "lab", false)
            .expect_err("a revision that moved");
        assert!(
            said.contains("revision 6 is running") && said.contains("can have landed"),
            "{said}"
        );
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert!(
            requests[0].starts_with("GET http://localhost/api/zones/lab "),
            "{requests:?}"
        );
        let patch = requests[1].to_ascii_lowercase();
        assert!(
            patch.starts_with("patch http://localhost/api/zones/lab "),
            "{patch}"
        );
        assert!(
            patch.contains("if-match: \"5.0123456789abcdef0123456789abcdef\""),
            "{patch}"
        );
        assert!(patch.ends_with(r#"{"enabled":false}"#), "{patch}");
        assert!(!patch.contains("idempotency-key"), "{patch}");
    }

    /// A view that shows the zone off already, while a revision that turned it on serves, does not
    /// stop the disable: it still sends the change against the revision that it read, and the
    /// server refuses it as stale, rather than the command saying "off already". Review found the
    /// command deciding that from the view.
    #[test]
    fn a_disable_of_a_zone_that_the_view_shows_off_still_asks_the_server() {
        let dir = tempfile::tempdir().unwrap();
        let seen = fake_server(dir.path(), |method| match method {
            "GET" => http(
                "200 OK",
                "ETag: \"5\"\r\nContent-Type: application/json\r\n",
                r#"{"id": "lab", "name": "lab.test.", "kind": "primary", "enabled": false, "state": "static", "serial": 1}"#,
            ),
            _ => problem(
                "409 Conflict",
                "stale-revision",
                "this change was written against revision 5, and revision 6 is running",
            ),
        });
        let said =
            super::turn_zone(&fake_roots(dir.path()), "lab", false).expect_err("a view that lags");
        assert!(said.contains("can have landed"), "{said}");
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 2, "the PATCH went: {requests:?}");
        assert!(
            requests[1].to_ascii_lowercase().contains("if-match: \"5\""),
            "{requests:?}"
        );
    }

    /// An answer at the revision that the read gave, or an older one, is a change that changed
    /// nothing: the zone was on or off already. A newer one is the change.
    #[test]
    fn a_turn_that_changes_nothing_says_so() {
        let id = zone::ZoneId::new("lab").unwrap();
        let answer = |revision: u64| crate::socket::Answer {
            status: 200,
            tag: None,
            retry_after: None,
            body: format!(r#"{{"revision": {revision}, "command": "api:x"}}"#),
        };
        assert_eq!(
            super::turned(&id, false, "5", &answer(5)).unwrap(),
            "zone lab is off already, and this run changed nothing"
        );
        assert_eq!(
            super::turned(&id, true, "5", &answer(6)).unwrap(),
            "turned zone lab on as revision 6. It answers its names again"
        );
        let unclear = crate::socket::Answer {
            status: 200,
            tag: None,
            retry_after: None,
            body: String::from("{}"),
        };
        let said = super::turned(&id, true, "5", &unclear).expect_err("no revision");
        assert!(said.contains("tadoru zone list"), "{said}");

        // The tag of a revision and its record reads as its revision (ADR-099).
        assert_eq!(
            super::turned(&id, false, "5.0123456789abcdef0123456789abcdef", &answer(5)).unwrap(),
            "zone lab is off already, and this run changed nothing"
        );
        assert_eq!(
            super::turned(&id, true, "5.0123456789abcdef0123456789abcdef", &answer(6)).unwrap(),
            "turned zone lab on as revision 6. It answers its names again"
        );
    }

    /// The revision of an entity tag is the number before its dot, or the whole of a bare
    /// revision, and nothing for a tag that does not start with one (ADR-099).
    #[test]
    fn the_revision_of_a_tag_is_its_number() {
        assert_eq!(
            super::revision_of_tag("5.0123456789abcdef0123456789abcdef"),
            Some(5)
        );
        assert_eq!(super::revision_of_tag("5"), Some(5));
        // As the `ETag` header carries it, in its quotes, which is how the read keeps it.
        assert_eq!(
            super::revision_of_tag("\"5.0123456789abcdef0123456789abcdef\""),
            Some(5)
        );
        for none in ["", ".0123", "x.0123", "five"] {
            assert_eq!(super::revision_of_tag(none), None, "{none}");
        }
    }

    /// A page of records of the fake server, at `version`, with `next` where one follows.
    fn records_page(version: &str, records: &[(&str, bool)], next: Option<u64>) -> String {
        let records: Vec<serde_json::Value> = records
            .iter()
            .map(|(record, off)| serde_json::json!({"record": record, "off": off}))
            .collect();
        let mut page = serde_json::json!({"zone": "lab", "version": version, "records": records});
        if let Some(next) = next {
            page["next"] = serde_json::json!(next);
        }
        http(
            "200 OK",
            "Content-Type: application/json\r\n",
            &page.to_string(),
        )
    }

    /// `zone records` reads every page: the first with no version, each after it from `next` with
    /// the version of the first. It prints one line for each record, a record turned off as its
    /// `;off` line, and `--json` holds the records of every page in one list.
    #[test]
    fn the_records_of_a_zone_are_read_in_pages() {
        let dir = tempfile::tempdir().unwrap();
        let seen = fake_server_of(dir.path(), |request| {
            if request.contains("from=2&version=v1") {
                records_page("v1", &[("ftp.lab.test. 300 IN A 192.0.2.21", false)], None)
            } else {
                records_page(
                    "v1",
                    &[
                        (
                            "lab.test. 300 IN SOA ns.lab.test. admin.lab.test. 1 3600 600 604800 300",
                            false,
                        ),
                        ("www.lab.test. 300 IN A 192.0.2.9", true),
                    ],
                    Some(2),
                )
            }
        });
        let server = super::zone_server(&fake_roots(dir.path()), "records").unwrap();
        let id = zone::ZoneId::new("lab").unwrap();
        let read = super::read_records(&server, &id).unwrap();
        assert_eq!(
            super::record_lines(&read),
            "lab.test. 300 IN SOA ns.lab.test. admin.lab.test. 1 3600 600 604800 300\n\
             ;off www.lab.test. 300 IN A 192.0.2.9\n\
             ftp.lab.test. 300 IN A 192.0.2.21\n"
        );
        assert_eq!(read["version"], "v1");
        assert_eq!(read["records"].as_array().unwrap().len(), 3);
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert!(
            requests[0].starts_with("GET http://localhost/api/zones/lab/records "),
            "{requests:?}"
        );
        assert!(
            requests[1]
                .starts_with("GET http://localhost/api/zones/lab/records?from=2&version=v1 "),
            "{requests:?}"
        );
    }

    /// A record with a time ends its line with `; changed <time>` in UTC, and a record with none
    /// has no comment. `--json` keeps the field as the route gives it. The text reads back as a
    /// master file, with the same records, a record turned off included.
    #[test]
    fn a_record_with_a_time_ends_its_line_with_a_comment() {
        let read = serde_json::json!({"zone": "lab", "version": "v1", "records": [
            {"record": "lab.test. 300 IN SOA ns.lab.test. admin.lab.test. 1 3600 600 604800 300", "off": false},
            {"record": "lab.test. 300 IN NS ns.lab.test.", "off": false},
            {"record": "ns.lab.test. 300 IN A 192.0.2.53", "off": false, "modified_at": 1_793_527_200_u64},
            {"record": "www.lab.test. 300 IN A 192.0.2.9", "off": true, "modified_at": 1_793_527_261_u64},
            {"record": "txt.lab.test. 300 IN TXT \"a ; b\"", "off": false, "modified_at": 1_u64},
        ]});
        let text = super::record_lines(&read);
        assert_eq!(
            text,
            "lab.test. 300 IN SOA ns.lab.test. admin.lab.test. 1 3600 600 604800 300\n\
             lab.test. 300 IN NS ns.lab.test.\n\
             ns.lab.test. 300 IN A 192.0.2.53 ; changed 2026-11-01T10:00:00Z\n\
             ;off www.lab.test. 300 IN A 192.0.2.9 ; changed 2026-11-01T10:01:01Z\n\
             txt.lab.test. 300 IN TXT \"a ; b\" ; changed 1970-01-01T00:00:01Z\n"
        );
        let apex = dns_proto::Name::from_text("lab.test.").unwrap();
        let zone = zone::Zone::read(zone::ZoneId::new("lab").unwrap(), apex, &text).unwrap();
        let lines = |zone: &zone::Zone| {
            let mut lines: Vec<String> = zone.holds().map(zone::Zone::master_line).collect();
            lines.extend(zone.turned_off().iter().map(zone::Zone::master_line));
            lines.sort();
            lines
        };
        assert_eq!(
            lines(&zone),
            [
                "lab.test. 300 IN NS ns.lab.test.",
                "lab.test. 300 IN SOA ns.lab.test. admin.lab.test. 1 3600 600 604800 300",
                "ns.lab.test. 300 IN A 192.0.2.53",
                "txt.lab.test. 300 IN TXT \"a ; b\"",
                "www.lab.test. 300 IN A 192.0.2.9",
            ]
        );
        assert_eq!(zone.turned_off().len(), 1);
    }

    /// A time that no clock holds gives no comment, and the line still reads. Break: add the time
    /// without a check, which panics.
    #[test]
    fn a_time_that_overflows_gives_no_comment() {
        let read = serde_json::json!({"zone": "lab", "version": "v1", "records": [
            {"record": "ns.lab.test. 300 IN A 192.0.2.53", "off": false, "modified_at": u64::MAX},
        ]});
        assert_eq!(
            super::record_lines(&read),
            "ns.lab.test. 300 IN A 192.0.2.53\n"
        );
    }

    /// `--json` gives the time of a record as the route does, and no field where there is none.
    #[test]
    fn the_json_of_records_keeps_the_time_field() {
        let dir = tempfile::tempdir().unwrap();
        fake_server_of(dir.path(), |_| {
            let page = serde_json::json!({"zone": "lab", "version": "v1", "records": [
                {"record": "a.lab.test. 300 IN A 192.0.2.1", "off": false, "modified_at": 1_793_527_200_u64},
                {"record": "b.lab.test. 300 IN A 192.0.2.2", "off": false},
            ]});
            http(
                "200 OK",
                "Content-Type: application/json\r\n",
                &page.to_string(),
            )
        });
        let server = super::zone_server(&fake_roots(dir.path()), "records").unwrap();
        let id = zone::ZoneId::new("lab").unwrap();
        let read = super::read_records(&server, &id).unwrap();
        assert_eq!(read["records"][0]["modified_at"], 1_793_527_200_u64);
        assert!(read["records"][1].get("modified_at").is_none());
    }

    /// Where the version moves between two pages, the read starts again from the first page, and
    /// gives the records of one version. Where it moves at every read, the command stops after
    /// three and says so.
    #[test]
    fn a_read_of_records_that_moved_starts_again() {
        let dir = tempfile::tempdir().unwrap();
        let first = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&first);
        let seen = fake_server_of(dir.path(), move |request| {
            if request.contains("version=") {
                // The page after the first of the first read finds the version moved.
                if request.contains("version=v1") {
                    problem("409 Conflict", "version-moved", "the records moved")
                } else {
                    records_page("v2", &[("b.lab.test. 300 IN A 192.0.2.2", false)], None)
                }
            } else {
                let read = counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let version = if read == 0 { "v1" } else { "v2" };
                records_page(
                    version,
                    &[("a.lab.test. 300 IN A 192.0.2.1", false)],
                    Some(1),
                )
            }
        });
        let server = super::zone_server(&fake_roots(dir.path()), "records").unwrap();
        let id = zone::ZoneId::new("lab").unwrap();
        let read = super::read_records(&server, &id).unwrap();
        assert_eq!(read["version"], "v2");
        assert_eq!(
            super::record_lines(&read),
            "a.lab.test. 300 IN A 192.0.2.1\nb.lab.test. 300 IN A 192.0.2.2\n"
        );
        assert_eq!(seen.lock().unwrap().len(), 4);

        let dir = tempfile::tempdir().unwrap();
        fake_server_of(dir.path(), |request| {
            if request.contains("version=") {
                problem("409 Conflict", "version-moved", "the records moved")
            } else {
                records_page("v1", &[("a.lab.test. 300 IN A 192.0.2.1", false)], Some(1))
            }
        });
        let server = super::zone_server(&fake_roots(dir.path()), "records").unwrap();
        let said = super::read_records(&server, &id).expect_err("records that always move");
        assert!(
            said.contains("the records of zone lab moved") && said.contains("3 times"),
            "{said}"
        );
    }

    /// A stub zone, answered as a server that lists stubs answers it: the records are a 404 that
    /// names a stub, and the read of the zone a row of the kind `stub`. The refusal says where the
    /// servers of a stub are. Where the read of the zone is a 404 too, as on a server that lists no
    /// stub, the refusal gives the words of the server and says that the id can name a stub. Review
    /// found the stub branch fed an answer that no server gave (ZR1-1).
    #[test]
    fn the_records_of_a_stub_zone_are_refused_with_where_they_are() {
        let dir = tempfile::tempdir().unwrap();
        fake_server_of(dir.path(), |request| {
            if request.contains("/records") {
                problem(
                    "404 Not Found",
                    "not-found",
                    "corp is a stub zone, which holds no records that this route reads",
                )
            } else {
                http(
                    "200 OK",
                    "ETag: \"5\"\r\nContent-Type: application/json\r\n",
                    r#"{"id": "corp", "name": "corp.example.", "kind": "stub", "enabled": true, "state": "static"}"#,
                )
            }
        });
        let said =
            super::zone_records(&fake_roots(dir.path()), "corp", false).expect_err("a stub zone");
        assert_eq!(
            said,
            "zone corp is a stub zone, which holds no records of its own: its servers are in the \
             files of its directory under `zones/` in the configuration root"
        );

        let dir = tempfile::tempdir().unwrap();
        fake_server_of(dir.path(), |_| {
            problem("404 Not Found", "not-found", "no zone gone")
        });
        let said =
            super::zone_records(&fake_roots(dir.path()), "gone", false).expect_err("no such zone");
        assert!(
            said.contains("404: ") && said.contains("no zone gone"),
            "{said}"
        );
        assert!(
            said.contains("Or gone names a stub zone") && said.contains("tadoru zone list"),
            "{said}"
        );
    }

    /// A page that does not read is refused, rather than read as part of the zone: records that
    /// are no list, a record with no text, and a next page that is no number (ZR1-6).
    #[test]
    fn a_page_of_records_that_does_not_read_is_refused() {
        for body in [
            r#"{"zone": "lab", "version": "v1", "records": {}}"#,
            r#"{"zone": "lab", "version": "v1", "records": [{"off": false}]}"#,
            r#"{"zone": "lab", "version": "v1", "records": [{"record": "a. 1 IN A 192.0.2.1"}]}"#,
            r#"{"zone": "lab", "version": "v1", "records": [], "next": null}"#,
            r#"{"zone": "lab", "version": "v1", "records": [], "next": "2"}"#,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let page = http("200 OK", "Content-Type: application/json\r\n", body);
            fake_server_of(dir.path(), move |_| page.clone());
            let server = super::zone_server(&fake_roots(dir.path()), "records").unwrap();
            let id = zone::ZoneId::new("lab").unwrap();
            let said = super::read_records(&server, &id).expect_err(body);
            assert!(said.contains("a page of records"), "{body}: {said}");
        }
    }

    /// A stub zone, which the read names with the kind `stub`, takes the change as a primary does:
    /// the command sends `PATCH` with `enabled`, and says the revision. Where the server refuses
    /// the stub, as one that holds the journal of a primary zone, the command gives its words.
    /// Break: the stub refused before anything is sent, as before.
    #[test]
    fn a_stub_zone_is_turned_off_and_its_refusal_is_said() {
        let dir = tempfile::tempdir().unwrap();
        let seen = fake_server(dir.path(), |method| match method {
            "GET" => http(
                "200 OK",
                "ETag: \"5\"\r\nContent-Type: application/json\r\n",
                r#"{"id": "corp", "name": "corp.example.", "kind": "stub", "enabled": true, "state": "static"}"#,
            ),
            _ => http(
                "200 OK",
                "Content-Type: application/json\r\n",
                r#"{"revision": 6, "command": "api:1"}"#,
            ),
        });
        let said = super::turn_zone(&fake_roots(dir.path()), "corp", false);
        assert!(said.is_ok(), "{said:?}");
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert!(
            requests[1].ends_with(r#"{"enabled":false}"#),
            "{requests:?}"
        );

        let dir = tempfile::tempdir().unwrap();
        fake_server(dir.path(), |method| match method {
            "GET" => http(
                "200 OK",
                "ETag: \"5\"\r\nContent-Type: application/json\r\n",
                r#"{"id": "corp", "name": "corp.example.", "kind": "stub", "enabled": true, "state": "static"}"#,
            ),
            _ => problem(
                "422 Unprocessable Entity",
                "invalid-configuration",
                "zone corp: this stub holds the journal of a primary zone; delete the stub first, \
                 then make the zone again",
            ),
        });
        let said = super::turn_zone(&fake_roots(dir.path()), "corp", true).expect_err("refused");
        assert!(
            said.contains("this stub holds the journal of a primary zone"),
            "{said}"
        );
    }

    /// The `Idempotency-Key` of a request the fake server kept, lowercased.
    fn key_of(request: &str) -> Option<String> {
        request
            .to_ascii_lowercase()
            .lines()
            .find_map(|line| line.strip_prefix("idempotency-key: ").map(str::to_owned))
    }

    /// `zone import --name` beside a running server sends the text of the file as the body of
    /// `PUT /api/zones/{id}/import?name=`, as text, with a key of its run and no `If-Match`. A zone
    /// that exists is refused with the note that no try of this run made it, because a try after
    /// one that landed gets its answer (ADR-150).
    #[test]
    fn an_import_with_a_name_sends_the_file_and_a_key() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("lab.zone");
        std::fs::write(&file, "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n").unwrap();
        let seen = fake_server(dir.path(), |_| {
            problem("409 Conflict", "zone-exists", "zone lab exists")
        });
        let from = file.to_str().unwrap();
        let said = import_zone(&fake_roots(dir.path()), "lab", Some("lab.test"), from)
            .expect_err("a zone that exists");
        assert!(
            said.contains("No try of this run made it")
                && said.contains("tadoru zone records lab")
                && said.contains("--replace"),
            "{said}"
        );
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 1, "{requests:?}");
        let put = requests[0].to_ascii_lowercase();
        assert!(
            put.starts_with("put http://localhost/api/zones/lab/import?name=lab.test "),
            "{put}"
        );
        assert!(put.contains("content-type: text/plain"), "{put}");
        assert!(!put.contains("if-match"), "{put}");
        let key = key_of(&put).expect("a key");
        assert!(key.starts_with("zone-import-") && key.len() == 44, "{key}");
        assert!(
            put.ends_with("@ in soa ns admin 1 3600 600 604800 300\n"),
            "{put}"
        );
    }

    /// `zone import --replace` beside a running server reads the zone, and sends the entity tag of
    /// that read as `If-Match`, as it came. A text that is no zone is the refusal of the server,
    /// after the name of the file.
    #[test]
    fn an_import_that_replaces_sends_the_tag_it_read() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("lab.zone");
        std::fs::write(&file, "printer IN A 300.1.1.1\n").unwrap();
        let seen = fake_server(dir.path(), |method| match method {
            "GET" => http(
                "200 OK",
                "ETag: \"5.00112233445566778899aabbccddeeff\"\r\nContent-Type: application/json\r\n",
                r#"{"id": "lab", "name": "lab.test.", "kind": "primary", "enabled": true, "state": "static", "serial": 1}"#,
            ),
            _ => problem(
                "422 Unprocessable Entity",
                "invalid-import",
                "line 1: the address 300.1.1.1 does not read",
            ),
        });
        let from = file.to_str().unwrap();
        let said = import_zone(&fake_roots(dir.path()), "lab", None, from)
            .expect_err("a text that is no zone");
        assert!(said.starts_with(&format!("{from}, line 1:")), "{said}");
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert!(
            requests[0].starts_with("GET http://localhost/api/zones/lab "),
            "{requests:?}"
        );
        let put = requests[1].to_ascii_lowercase();
        assert!(
            put.starts_with("put http://localhost/api/zones/lab/import "),
            "{put}"
        );
        assert!(
            put.contains("if-match: \"5.00112233445566778899aabbccddeeff\""),
            "{put}"
        );
    }

    /// An import whose answer is lost, and whose next answer says that it has not settled, is sent
    /// again, with the same key, the same `If-Match` and the same body each time, and the zone is
    /// not read again. So a try after one that landed gets the answer of that one, and no try
    /// writes over a change that landed after it. Review found a retry that read the zone again
    /// and sent the old import against the tag of a newer change.
    #[test]
    fn an_import_whose_answer_is_lost_is_sent_again_the_same() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("lab.zone");
        std::fs::write(&file, "$TTL 300\n@ IN SOA ns admin 2 3600 600 604800 300\n").unwrap();
        let puts = std::sync::atomic::AtomicUsize::new(0);
        let seen = fake_server_of(dir.path(), move |request| {
            if request.starts_with("GET") {
                return http(
                    "200 OK",
                    "ETag: \"5.00112233445566778899aabbccddeeff\"\r\nContent-Type: application/json\r\n",
                    r#"{"id": "lab", "name": "lab.test.", "kind": "primary", "enabled": true, "state": "static", "serial": 1}"#,
                );
            }
            match puts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                // The answer is lost: the connection closes with nothing sent.
                0 => String::new(),
                1 => problem(
                    "503 Service Unavailable",
                    "still-writing",
                    "the write path has held this for 20 seconds",
                ),
                _ => http(
                    "200 OK",
                    "Content-Type: application/json\r\n",
                    r#"{"revision": 9, "command": "api:first"}"#,
                ),
            }
        });
        let from = file.to_str().unwrap();
        import_zone(&fake_roots(dir.path()), "lab", None, from).expect("the third try");
        let requests = seen.lock().unwrap().clone();
        let gets = requests.iter().filter(|r| r.starts_with("GET")).count();
        assert_eq!(gets, 1, "the zone is read once: {requests:?}");
        let puts: Vec<&String> = requests.iter().filter(|r| r.starts_with("PUT")).collect();
        assert_eq!(puts.len(), 3, "{requests:?}");
        let key = key_of(puts[0]).expect("a key");
        for put in &puts {
            assert_eq!(key_of(put).as_deref(), Some(key.as_str()), "{put}");
            assert!(
                put.to_ascii_lowercase()
                    .contains("if-match: \"5.00112233445566778899aabbccddeeff\""),
                "{put}"
            );
            assert!(put.ends_with("2 3600 600 604800 300\n"), "{put}");
        }
    }

    /// The server that answers on the socket of the fake roots in `dir`.
    fn fake_running(dir: &Path) -> crate::socket::Running {
        super::answering(&fake_roots(dir))
            .unwrap()
            .expect("the fake server answers")
    }

    /// The answer of the fake server to a rollback that landed as revision 9.
    fn rolled_back_as_9() -> String {
        http(
            "200 OK",
            "Content-Type: application/json\r\n",
            r#"{"revision": 9, "command": "api:first"}"#,
        )
    }

    /// `config rollback` beside a running server posts to the route of the revision, with a key of
    /// its run, made at random, and no `If-Match`.
    #[test]
    fn a_rollback_sends_a_key_of_its_run() {
        let dir = tempfile::tempdir().unwrap();
        let seen = fake_server(dir.path(), |_| rolled_back_as_9());
        super::rollback_online(&fake_running(dir.path()), 4).unwrap();
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 1, "{requests:?}");
        let post = &requests[0];
        assert!(
            post.starts_with("POST http://localhost/api/revisions/4/rollback "),
            "{post}"
        );
        assert!(header_of(post, "if-match").is_none(), "{post}");
        let key = key_of(post).expect("a key");
        assert!(
            key.starts_with("config-rollback-") && key.len() == 48,
            "{key}"
        );
    }

    /// A rollback whose answer is lost, or is a 503 or a 500 that settles nothing, is sent again,
    /// with the same key to the same route each time, and the run prints the answer of the try
    /// that settled. So a try after one that landed gets the answer of that one, and the run makes
    /// one rollback. Without the key, a send again after the first landed was named by the
    /// revision that it moved, and made a second rollback (ADR-200).
    #[test]
    fn a_rollback_whose_answer_is_lost_is_sent_again_with_the_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let tries = std::sync::atomic::AtomicUsize::new(0);
        let seen = fake_server_of(dir.path(), move |_| {
            match tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                // The answer is lost: the connection closes with nothing sent.
                0 => String::new(),
                1 => problem(
                    "503 Service Unavailable",
                    "too-many-changes",
                    "8 changes are already waiting for the write path. Try again in a moment",
                ),
                2 => problem(
                    "500 Internal Server Error",
                    "storage",
                    "the ledger could not be written",
                ),
                _ => rolled_back_as_9(),
            }
        });
        let server = fake_running(dir.path());
        let said =
            super::rolled_back_online(&server, 4, "config-rollback-one", std::time::Duration::ZERO)
                .expect("the fourth try");
        assert_eq!(said, "revision 9 holds what revision 4 held");
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 4, "{requests:?}");
        for request in &requests {
            assert!(
                request.starts_with("POST http://localhost/api/revisions/4/rollback "),
                "{request}"
            );
            assert_eq!(
                key_of(request).as_deref(),
                Some("config-rollback-one"),
                "{request}"
            );
        }
    }

    /// A run that gets no settled answer in its tries says that the rollback can have landed,
    /// where to look, and that a new run sends a key of its own and so can make a second revision.
    #[test]
    fn a_rollback_with_no_settled_answer_says_it_can_have_landed() {
        let dir = tempfile::tempdir().unwrap();
        let seen = fake_server(dir.path(), |_| {
            problem(
                "503 Service Unavailable",
                "still-writing",
                "the write path has held this for 20 seconds",
            )
        });
        let said = super::rolled_back_online(
            &fake_running(dir.path()),
            4,
            "config-rollback-one",
            std::time::Duration::ZERO,
        )
        .expect_err("no try settled");
        assert!(
            said.contains("the rollback to revision 4 can have landed")
                && said.contains("GET /api/revisions")
                && said.contains("A new run sends a key of its own")
                && said.contains("a second revision")
                && said.ends_with("the write path has held this for 20 seconds"),
            "{said}"
        );
        // Four tries, as `manual/cli.md` says.
        assert_eq!(seen.lock().unwrap().len(), 4);
    }

    /// A refusal of the rollback, and a 503 that says the server is stopping and took no change,
    /// end the run after one send, with the words of the server. Its control is the test above,
    /// where a 503 that settles nothing is sent again.
    #[test]
    fn a_rollback_that_is_refused_or_meets_a_stop_is_sent_once() {
        for (answer, words) in [
            (
                problem(
                    "422 Unprocessable Entity",
                    "invalid-configuration",
                    "revision 4 failed, so a rollback cannot reach it",
                ),
                "revision 4 failed, so a rollback cannot reach it",
            ),
            (
                problem(
                    "503 Service Unavailable",
                    "stopping",
                    "the server is stopping and took no change",
                ),
                "the server is stopping and took no change",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let seen = fake_server_of(dir.path(), move |_| answer.clone());
            let said = super::rolled_back_online(
                &fake_running(dir.path()),
                4,
                "config-rollback-one",
                std::time::Duration::ZERO,
            )
            .expect_err(words);
            assert_eq!(said, words);
            assert_eq!(seen.lock().unwrap().len(), 1, "{words}");
        }
    }

    /// A stop of the server after a try whose answer was lost ends the run at once, and says that
    /// the rollback can have landed, with the words of the server last. The lost try can have
    /// landed, so "took no change" alone sent the operator to a run again that made a second
    /// rollback. Review found it (RK-A01). Its control is the test above, where a stop on the
    /// first try is the refusal of the server alone.
    #[test]
    fn a_stop_after_a_lost_answer_says_the_rollback_can_have_landed() {
        let dir = tempfile::tempdir().unwrap();
        let tries = std::sync::atomic::AtomicUsize::new(0);
        let seen = fake_server_of(dir.path(), move |_| {
            match tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 => String::new(),
                _ => problem(
                    "503 Service Unavailable",
                    "stopping",
                    "the server is stopping and took no change",
                ),
            }
        });
        let said = super::rolled_back_online(
            &fake_running(dir.path()),
            4,
            "config-rollback-one",
            std::time::Duration::ZERO,
        )
        .expect_err("a stop after a lost answer");
        assert!(
            said.contains("the rollback to revision 4 can have landed")
                && said.contains("GET /api/revisions")
                && said.ends_with("the server is stopping and took no change"),
            "{said}"
        );
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    /// A row that recovery has not settled, met by a later try, ends the run the same way: the
    /// try before can have landed (RK-A02).
    #[test]
    fn an_unsettled_row_after_a_failed_try_says_the_rollback_can_have_landed() {
        let dir = tempfile::tempdir().unwrap();
        let tries = std::sync::atomic::AtomicUsize::new(0);
        let seen = fake_server_of(dir.path(), move |_| {
            match tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 => problem(
                    "500 Internal Server Error",
                    "storage",
                    "the ledger could not be written",
                ),
                _ => problem(
                    "409 Conflict",
                    "unfinished",
                    "it is at staged, and recovery has not finished it",
                ),
            }
        });
        let said = super::rolled_back_online(
            &fake_running(dir.path()),
            4,
            "config-rollback-one",
            std::time::Duration::ZERO,
        )
        .expect_err("an unsettled row");
        assert!(
            said.contains("the rollback to revision 4 can have landed")
                && said.ends_with("it is at staged, and recovery has not finished it"),
            "{said}"
        );
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    /// Each run makes a key of its own, at random.
    #[test]
    fn each_rollback_run_makes_a_key_of_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let seen = fake_server(dir.path(), |_| rolled_back_as_9());
        super::rollback_online(&fake_running(dir.path()), 4).unwrap();
        super::rollback_online(&fake_running(dir.path()), 4).unwrap();
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert_ne!(key_of(&requests[0]), key_of(&requests[1]));
    }

    /// Each run makes a key of its own, at random.
    #[test]
    fn each_import_makes_a_key_of_its_own() {
        let first = super::import_key().unwrap();
        let second = super::import_key().unwrap();
        assert_ne!(first, second);
        assert!(
            first.starts_with("zone-import-") && first.len() == 44,
            "{first}"
        );
    }

    /// A frozen zone, and a zone that takes updates, are refused with the way to put the file in
    /// place: the freeze, a copy of the file into the configuration root, and the thaw.
    #[test]
    fn an_import_refused_for_a_zone_with_updates_names_the_way() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("lab.zone");
        std::fs::write(&file, "$TTL 300\n@ IN SOA ns admin 2 3600 600 604800 300\n").unwrap();
        let from = file.to_str().unwrap();
        let frozen = crate::socket::Answer {
            status: 409,
            tag: None,
            retry_after: None,
            body: serde_json::json!({"type": "/problems/zone-frozen", "title": "t", "detail": "zone lab is frozen"}).to_string(),
        };
        let id = zone::ZoneId::new("lab").unwrap();
        let said = super::import_refused(&frozen, &id, from);
        assert!(
            said.contains(&format!("copy {from} to zones/lab/records.zone"))
                && said.contains("tadoru zone thaw lab"),
            "{said}"
        );
        let updates = crate::socket::Answer {
            status: 422,
            tag: None,
            retry_after: None,
            body: serde_json::json!({"type": "/problems/invalid-configuration", "title": "t", "detail": "zone lab takes updates: freeze the zone first"}).to_string(),
        };
        let said = super::import_refused(&updates, &id, from);
        assert!(
            said.contains("tadoru zone freeze lab")
                && said.contains(&format!("copy {from} to zones/lab/records.zone"))
                && said.contains("tadoru zone thaw lab"),
            "{said}"
        );
        // Standard input is read and gone, so the way names its text, not `-`.
        for answer in [&frozen, &updates] {
            let said = super::import_refused(answer, &id, "-");
            assert!(
                said.contains(
                    "write the text that you sent on standard input to zones/lab/records.zone"
                ) && !said.contains("copy -"),
                "{said}"
            );
        }
    }

    /// A name of a query keeps letters, digits, `.`, `-` and `_`, and writes every other octet as
    /// `%` and two hex digits.
    #[test]
    fn a_name_is_written_as_a_value_of_a_query() {
        assert_eq!(super::query_text("lab.example-1_x"), "lab.example-1_x");
        assert_eq!(super::query_text("a b&c=d"), "a%20b%26c%3Dd");
    }

    /// `zone create` sends the zone as the body of `POST /api/zones`, with no `If-Match` and no
    /// key, and a zone that exists is refused with the note that a create sent before can have
    /// landed, or that the id names a stub zone. Review found no test of the headers.
    #[test]
    fn a_create_sends_the_zone_and_no_condition() {
        let dir = tempfile::tempdir().unwrap();
        let seen = fake_server(dir.path(), |_| {
            problem("409 Conflict", "zone-exists", "zone lab exists")
        });
        let addresses = ["192.0.2.53".parse().unwrap()];
        let said = super::create_zone(
            &fake_roots(dir.path()),
            "lab",
            "lab.test",
            Some("ns.lab.test"),
            &addresses,
        )
        .expect_err("a zone that exists");
        assert!(
            said.contains("can have landed") && said.contains("stub zone"),
            "{said}"
        );
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 1, "{requests:?}");
        let post = requests[0].to_ascii_lowercase();
        assert!(
            post.starts_with("post http://localhost/api/zones "),
            "{post}"
        );
        assert!(!post.contains("if-match"), "{post}");
        assert!(!post.contains("idempotency-key"), "{post}");
        let body: serde_json::Value =
            serde_json::from_str(&requests[0][requests[0].find("\r\n\r\n").unwrap() + 4..])
                .unwrap();
        assert_eq!(
            body,
            serde_json::json!({"id": "lab", "name": "lab.test", "name_server": "ns.lab.test",
                               "addresses": ["192.0.2.53"]})
        );
    }

    /// `zone delete` sends `DELETE` with no `If-Match` and no key, and a zone that is not there is
    /// refused with the note that a delete sent before can have landed. It names no stub zone,
    /// because the server deletes a stub as it deletes a zone. An older server that answers a stub
    /// with a 404 that names it keeps the note of a stub (SDN1-02).
    #[test]
    fn a_delete_sends_no_condition() {
        let dir = tempfile::tempdir().unwrap();
        let seen = fake_server(dir.path(), |_| {
            problem("404 Not Found", "not-found", "no zone lab")
        });
        let said = super::delete_zone(&fake_roots(dir.path()), "lab").expect_err("a zone gone");
        assert!(
            said.contains("can have landed") && !said.contains("stub zone"),
            "{said}"
        );
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 1, "{requests:?}");
        let delete = requests[0].to_ascii_lowercase();
        assert!(
            delete.starts_with("delete http://localhost/api/zones/lab "),
            "{delete}"
        );
        assert!(!delete.contains("if-match"), "{delete}");
        assert!(!delete.contains("idempotency-key"), "{delete}");
        let dir = tempfile::tempdir().unwrap();
        fake_server(dir.path(), |_| {
            problem(
                "404 Not Found",
                "not-found",
                "corp is a stub zone, which holds no records, and this route serves zones with \
                 records alone",
            )
        });
        let said =
            super::delete_zone(&fake_roots(dir.path()), "corp").expect_err("an older server");
        assert!(
            said.contains("can have landed") && said.contains("Or corp names a stub zone"),
            "{said}"
        );
    }

    /// A change that the server has not settled says that it can have landed and that
    /// `tadoru zone list` shows whether it did, rather than leaving the advice of a key that this
    /// command does not send. A change refused because the configuration kept moving says that
    /// nothing was applied.
    #[test]
    fn a_change_that_has_not_settled_says_how_to_tell() {
        let dir = tempfile::tempdir().unwrap();
        fake_server(dir.path(), |_| {
            problem(
                "503 Service Unavailable",
                "still-writing",
                "the write path has held this for 10 seconds. Send it again with the same \
                 Idempotency-Key to get its outcome",
            )
        });
        let said = super::delete_zone(&fake_roots(dir.path()), "lab").expect_err("not settled");
        assert!(
            said.contains("can have landed")
                && said.contains("`tadoru zone list` shows whether it did")
                && said.contains("sends no Idempotency-Key"),
            "{said}"
        );
        let moving = crate::socket::Answer {
            status: 503,
            tag: None,
            retry_after: None,
            body: serde_json::json!({"type": "/problems/configuration-moving", "detail": "d"})
                .to_string(),
        };
        let said = super::zone_refused(&moving, "create", &zone::ZoneId::new("lab").unwrap());
        assert!(said.contains("Nothing was applied"), "{said}");
    }

    /// The line counts the frozen zones, and how many of them have been frozen for more than a
    /// day, which the health route notes.
    #[test]
    fn the_health_line_counts_the_frozen_zones() {
        let frozen = |note: bool| {
            let mut zone = serde_json::json!({"zone": "z", "state": "frozen", "reason": "r"});
            if note {
                zone["note"] = serde_json::json!("frozen for more than a day");
            }
            zone
        };
        assert_eq!(
            super::health_line(12, &serde_json::json!({ "zones": [frozen(false)] })),
            "ok, revision 12, 1 zone frozen"
        );
        assert_eq!(
            super::health_line(
                12,
                &serde_json::json!({ "zones": [frozen(true), frozen(false), frozen(true)] })
            ),
            "ok, revision 12, 3 zones frozen, 2 for more than a day"
        );
        // A zone turned off that is frozen too, with the note in its entry.
        let off = serde_json::json!({"zone": "z", "state": "off", "reason": "r", "note": "n"});
        assert_eq!(
            super::health_line(12, &serde_json::json!({ "zones": [off] })),
            "ok, revision 12, 1 zone turned off, 1 zone frozen, 1 for more than a day"
        );
    }

    /// The generations of an archive come in the order of their numbers, so a restore that
    /// refuses names the fault of the earliest one: `2` before `10`, which sorts first as text.
    #[test]
    fn the_generations_of_an_archive_come_in_the_order_of_their_numbers() {
        let root = tempfile::tempdir().expect("a temporary directory");
        for name in ["10", "2", "1"] {
            std::fs::create_dir_all(root.path().join("generations").join(name))
                .expect("a generation directory");
        }
        let names: Vec<String> = generations_in(root.path())
            .expect("the generations")
            .into_iter()
            .map(|generation| generation.name.display().to_string())
            .collect();
        assert_eq!(names, ["generations/1", "generations/2", "generations/10"]);
    }

    /// A time an operator reads, against times somebody can check by hand.
    ///
    /// The formatter is here rather than from a date crate, so it is held to known answers: the
    /// epoch, a leap day, the end of a leap year, and a number no clock produces.
    #[test]
    fn a_time_is_printed_as_a_date_somebody_can_read() {
        assert_eq!(
            super::chrono_ish(0).as_deref(),
            Some("1970-01-01 00:00:00 UTC")
        );
        // 2026-09-16 20:21:37 UTC, which is what a live run printed.
        assert_eq!(
            super::chrono_ish(1_789_590_097).as_deref(),
            Some("2026-09-16 20:21:37 UTC")
        );
        // The 29th of February 2024, which only a leap year has.
        assert_eq!(
            super::chrono_ish(1_709_164_800).as_deref(),
            Some("2024-02-29 00:00:00 UTC")
        );
        // The last second of a leap year, where the month walk runs to the end.
        assert_eq!(
            super::chrono_ish(1_735_689_599).as_deref(),
            Some("2024-12-31 23:59:59 UTC")
        );
        // And the first second of the year after it.
        assert_eq!(
            super::chrono_ish(1_735_689_600).as_deref(),
            Some("2025-01-01 00:00:00 UTC")
        );
        // A time before the epoch is not one this server wrote, so it says the number instead.
        assert_eq!(super::chrono_ish(-1), None);
        assert!(super::when(-1).contains("-1 seconds since the epoch"));
        // And a time past what a year can hold. The walk is a year per step, so this is the bound
        // that keeps it from counting to `i64::MAX`. Found by review.
        assert_eq!(super::chrono_ish(i64::MAX), None);
        assert_eq!(
            super::chrono_ish(253_402_300_799).as_deref(),
            Some("9999-12-31 23:59:59 UTC")
        );
    }

    /// Bytes are printed with a decimal, because the whole number understates by up to half a unit.
    #[test]
    fn bytes_are_printed_with_enough_of_them() {
        assert_eq!(super::bytes_as_words(512), "512 bytes");
        assert_eq!(super::bytes_as_words(2048), "2.0 KiB");
        // The case review found: this is nearly two mebibytes, and the first version said one.
        assert_eq!(super::bytes_as_words(2_097_151), "2.0 MiB");
        assert_eq!(super::bytes_as_words(1_572_864), "1.5 MiB");
    }

    /// A disable duration is a number and one letter, and a number too large is refused rather
    /// than wrapped.
    ///
    /// The overflow is the case review found. `5124095576030432h` panicked in a debug build, and
    /// in a release build it wrapped to 3584 seconds, which the server accepted as a disable of
    /// under an hour.
    #[test]
    fn a_duration_is_read_or_refused() {
        assert_eq!(super::parse_duration("600s"), Ok(600));
        assert_eq!(super::parse_duration("10m"), Ok(600));
        assert_eq!(super::parse_duration("2h"), Ok(7200));
        assert_eq!(
            super::parse_duration("0s"),
            Ok(0),
            "the server holds the bound"
        );

        for text in ["10", "10x", "m", "-1m", "1.5h", ""] {
            let refused = super::parse_duration(text).expect_err(text);
            assert!(refused.contains("is not a duration"), "{text}: {refused}");
        }

        let refused = super::parse_duration("5124095576030432h").expect_err("an overflow");
        assert!(refused.contains("24 hours"), "{refused}");
        let refused = super::parse_duration("18446744073709551615m").expect_err("an overflow");
        assert!(refused.contains("24 hours"), "{refused}");
    }

    /// The switch's state is printed for a word this build knows, and refused for one it does not.
    ///
    /// The refusal is the case review found. A version of this read anything but `off` as `on`,
    /// so a newer server answering a third word made the command print "blocking is on" while
    /// blocking was off.
    #[test]
    fn an_answer_about_the_switch_is_read_or_refused() {
        super::say_switch(r#"{"state": "on"}"#, super::Changed::Nothing).expect("on");
        super::say_switch(r#"{"state": "off"}"#, super::Changed::Nothing)
            .expect("off until an enable");
        super::say_switch(
            r#"{"state": "off", "remaining_seconds": 600}"#,
            super::Changed::Nothing,
        )
        .expect("a timed one");

        let refused = super::say_switch(r#"{"state": "paused"}"#, super::Changed::Nothing)
            .expect_err("a third word");
        assert!(refused.contains("paused"), "{refused}");
        let refused =
            super::say_switch("{}", super::Changed::Nothing).expect_err("no state at all");
        assert!(refused.contains("nothing"), "{refused}");
        let refused = super::say_switch("{", super::Changed::Nothing).expect_err("not JSON");
        assert!(refused.contains("not the switch"), "{refused}");
    }

    /// `tadoru blocking` prints three lines: the switch, the setting and blocking in force. Where
    /// blocking is not in force, the third line names what keeps it off, so an enable while the
    /// setting is false says that the setting keeps blocking off. An answer of an older server
    /// says that it reports the switch alone. An answer with a part that this build does not know
    /// keeps the lines before that part, and the refusal names the value.
    ///
    /// Breaks it: print the switch alone, read `in_force` as `on` for a word this build does not
    /// know, name the switch where the setting keeps blocking off, drop the lines before a
    /// refusal, or leave the value out of the refusal.
    #[test]
    fn the_answer_of_the_switch_names_the_switch_the_setting_and_both() {
        let said = |body: &str| {
            let said = super::switch_said(body);
            assert_eq!(said.refused, None, "{body}");
            said.lines
        };
        assert_eq!(
            said(r#"{"state": "on", "enabled": true, "in_force": "on"}"#),
            "the switch is on\n\
             the setting enabled of blocking.toml is true\n\
             blocking is on\n"
        );
        assert_eq!(
            said(
                r#"{"state": "off", "remaining_seconds": 600, "enabled": true, "in_force": "off"}"#
            ),
            "the switch is off, for 10.0 minutes more\n\
             the setting enabled of blocking.toml is true\n\
             blocking is off, because the switch is off\n"
        );
        // What an enable prints while the setting is false.
        assert_eq!(
            said(r#"{"state": "on", "enabled": false, "in_force": "off"}"#),
            "the switch is on\n\
             the setting enabled of blocking.toml is false, which turns blocking off\n\
             blocking is off, because the setting enabled of blocking.toml is false\n"
        );
        assert_eq!(
            said(r#"{"state": "off", "enabled": false, "in_force": "off"}"#),
            "the switch is off, until an enable\n\
             the setting enabled of blocking.toml is false, which turns blocking off\n\
             blocking is off, because the switch is off and the setting enabled of blocking.toml \
             is false\n"
        );
        assert_eq!(
            said(r#"{"state": "off"}"#),
            "the switch is off, until an enable\n\
             the server runs an older build, which reports the switch and not the setting \
             enabled of blocking.toml\n"
        );

        // An unknown word of `in_force`: the switch and the setting first, then the refusal.
        let paused = super::switch_said(r#"{"state":"off","enabled":true,"in_force":"paused"}"#);
        assert_eq!(
            paused.lines,
            "the switch is off, until an enable\n\
             the setting enabled of blocking.toml is true\n"
        );
        assert_eq!(
            paused.refused.as_deref(),
            Some(
                "the server says blocking in force is paused, which this build does not understand"
            )
        );
        // A value of `enabled` that is not a bool: the switch, then the refusal with the value.
        let yes = super::switch_said(r#"{"state": "on", "enabled": "yes", "in_force": "on"}"#);
        assert_eq!(yes.lines, "the switch is on\n");
        let refused = yes.refused.expect("a refusal");
        assert!(refused.contains("yes"), "{refused}");
        // A value that is not a string is named as the server wrote it.
        let one = super::switch_said(r#"{"state": "on", "enabled": 1, "in_force": "on"}"#);
        let refused = one.refused.expect("a refusal");
        assert!(refused.contains("enabled is 1,"), "{refused}");
        for body in [
            r#"{"state": "on", "enabled": true}"#,
            r#"{"state": "on", "in_force": "on"}"#,
        ] {
            let refused = super::switch_said(body).refused.expect(body);
            assert!(refused.contains("does not understand"), "{body}: {refused}");
        }
    }

    /// After a `PUT`, a refusal of the answer says that the server took the change of the switch,
    /// so an operator does not send it again. A refusal after a read says nothing of a change.
    ///
    /// Breaks it: refuse the answer of a `PUT` as the answer of a read.
    #[test]
    fn a_refusal_after_a_change_says_that_the_server_took_it() {
        let body = r#"{"state":"off","enabled":true,"in_force":"paused"}"#;
        let changed = super::say_switch(body, super::Changed::Switch).expect_err("a refusal");
        assert!(
            changed.starts_with("the server took the change of the switch, but its answer"),
            "{changed}"
        );
        assert!(changed.contains("paused"), "{changed}");
        let read = super::say_switch(body, super::Changed::Nothing).expect_err("a refusal");
        assert!(!read.contains("took the change"), "{read}");
        assert!(read.contains("paused"), "{read}");
    }

    /// Seconds become words at the unit that keeps the number readable.
    #[test]
    fn a_duration_is_printed_at_a_readable_unit() {
        assert_eq!(super::duration_as_words(59), "59 seconds");
        assert_eq!(super::duration_as_words(60), "1.0 minutes");
        assert_eq!(super::duration_as_words(3599), "60.0 minutes");
        assert_eq!(super::duration_as_words(3600), "1.0 hours");
        assert_eq!(super::duration_as_words(86400), "24.0 hours");
    }

    use super::*;
    use config::{Decided, Source};

    /// `zone import` with no serial scheme, as every test of the import before `--serial` runs it.
    fn import_zone(
        roots: &Roots,
        zone: &str,
        name: Option<&str>,
        from: &str,
    ) -> Result<(), String> {
        super::import_zone(roots, zone, name, None, from)
    }

    /// A backup takes the query log only from the state root (11.04 task 18b).
    mod backup_query_log;
    /// A backup reports its wait for the store of the certificate that the node makes (11.07 task
    /// 16a).
    mod backup_self_signed;
    /// `blocklist import` against a running server, and the choice of the path (11.02 task 27).
    mod blocklist_import;
    /// The options of `zone change` that replace a set and set the notes of a record (11.01 task 26a).
    mod change_notes;
    mod change_run;
    /// `config apply`, `edit` and `validate` of `blocking.toml` and `clients.toml` (10.05).
    mod config_files;
    /// `zone import --name --serial` (11.01 task 26, decision 220).
    mod import_serial;
    /// `zone import --merge` (11.01 task 26b).
    mod merge_run;
    /// The routes of `server.toml` in `config check`, `apply` and `edit` (11.08 task 15).
    mod proxy_routes;
    /// A restore against the commands that can run beside it (ADR-176).
    mod restore_accounts;
    /// What a restore leaves of the sessions of its archive (ADR-328).
    mod restore_credentials;
    /// The era of record changes that a restore moves (ADR-095 Decision 10).
    mod restore_era;
    /// The frozen journals here held to the rows of the serial witness after a restore (18b).
    mod restore_frozen;
    mod restore_ledger;
    /// A restore and the MAC of its archive (ADR-380).
    mod restore_mac;
    /// The notes of records and the zone clock over a backup and a restore (11.01 task 25).
    mod restore_notes;
    /// The restore of an archive with a forwarder under onion that an older build took (11.08
    /// task 14, decision 776).
    mod restore_onion;
    /// The record of the lists that a pass owes, which a restore deletes, and its way out (task
    /// 10d of `11-console-parity/02-allow-and-block-lists.md`).
    mod restore_pending;
    /// Its hooks exist only with debug assertions, so a release build of the tests leaves it out.
    #[cfg(debug_assertions)]
    mod restore_query_log;
    /// A restore takes the query log only into the state root (11.04 task 18c).
    mod restore_query_log_place;
    /// The serial witness of a restore after the call: the dry run, the limit, and a stop at each
    /// step (task 17e2).
    mod restore_runs;
    /// The side files of a database that an archive must not hold (11.04 task 18a).
    mod restore_side_files;
    mod restore_stub;
    /// The times of records that a restore deletes and a backup leaves out (ADR-307 point 8).
    mod restore_times;
    /// The serial witness of a restore: the ledger that it puts in place, and the claim of its dry
    /// run (task 17e1).
    mod restore_witness;
    /// The commands of `tadoru zone witness` and `zone journal settle-freeze` (13k, 15e, 15g).
    mod witness_commands;
    /// The crashes of an audited command of the witness (task 14). Its seam exists only with debug
    /// assertions, so a release build of the tests leaves it out.
    #[cfg(debug_assertions)]
    mod witness_crashes;

    /// In a test build, `Held::open` names the state root by a descriptor number of 7 or more,
    /// whatever other threads hold, because the sandbox of the lanes refuses a file made under
    /// `/proc/self/fd/5` and `/proc/self/fd/6`. Break: take the `fcntl_dupfd_cloexec` out of
    /// `Held::open`. The test then fails when it runs alone (`--exact`), where the root is the
    /// first free number, 3 or 4. In a run of many tests the plain number can be 7 or more by
    /// chance, so only the run alone shows the break.
    #[test]
    fn a_held_root_is_named_by_a_descriptor_of_seven_or_more() {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| Decided {
            path: dir.path().join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        let held = Held::open(&roots).unwrap();
        let name = held.roots.state.path.display().to_string();
        let number: i32 = name
            .strip_prefix("/proc/self/fd/")
            .unwrap()
            .parse()
            .unwrap();
        assert!(number >= 7, "{name}");
    }

    /// A data directory with one adopted generation, the way a first start
    /// leaves it.
    fn adopted() -> (tempfile::TempDir, Roots) {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| Decided {
            path: dir.path().join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        let manager = ConfigManager::open(&roots).unwrap();
        manager.adopt(100).unwrap();
        (dir, roots)
    }

    /// A `blocking.toml` change with the setting `enabled` as given, submitted as the filesystem.
    fn blocking_revision(manager: &ConfigManager, id: &str, enabled: bool, at: i64) -> u64 {
        let command = config::Command {
            id: config::CommandId::new(id).unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            revision: None,
            payload: Payload::ReplaceFile {
                path: PathBuf::from("blocking.toml"),
                content: format!("enabled = {enabled}\n"),
            },
        };
        manager.submit(command, at).unwrap().revision
    }

    /// An offline rollback to a revision with the setting `enabled = false` records it and says
    /// that blocking is off for every client, because no server commit runs to warn of it. A
    /// rollback to a revision with the setting true says nothing of it. The revision that runs
    /// after it holds the setting, which is what the next start reads.
    ///
    /// Breaks it: print no line, or read the setting of the revision before the rollback.
    #[test]
    fn an_offline_rollback_to_the_setting_false_says_that_blocking_is_off() {
        let (_dir, roots) = adopted();
        {
            let manager = ConfigManager::open(&roots).unwrap();
            assert_eq!(blocking_revision(&manager, "off", false, 100), 2);
            assert_eq!(blocking_revision(&manager, "on", true, 110), 3);
        }
        let off = rolled_back_offline(&roots, 2).unwrap();
        assert!(
            off.starts_with("revision 4 holds what revision 2 held\n"),
            "{off}"
        );
        assert!(
            off.contains("turns blocking off for every client with the setting enabled = false"),
            "{off}"
        );
        let manager = ConfigManager::open(&roots).unwrap();
        assert!(!manager.snapshot_of(4).unwrap().blocking.enabled());
        drop(manager);

        let on = rolled_back_offline(&roots, 3).unwrap();
        assert_eq!(on, "revision 5 holds what revision 3 held\n");
        let manager = ConfigManager::open(&roots).unwrap();
        assert!(manager.snapshot_of(5).unwrap().blocking.enabled());
    }

    /// A restore of an archive whose running revision has the setting `enabled = false` says that
    /// blocking is off for every client, and the revision that the next start serves holds the
    /// setting. A restore of the setting true says nothing of it.
    ///
    /// Breaks it: print no line after the restore, or read the setting from the state root before
    /// the restore.
    #[test]
    fn a_restore_of_the_setting_false_says_so_and_the_next_start_serves_it() {
        for enabled in [false, true] {
            let (dir, roots) = adopted();
            {
                let manager = ConfigManager::open(&roots).unwrap();
                assert_eq!(blocking_revision(&manager, "setting", enabled, 100), 2);
            }
            let archive = dir.path().join("backup.tar.gz");
            backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();

            let fresh = tempfile::tempdir().unwrap();
            let elsewhere = |name: &str| Decided {
                path: fresh.path().join(name),
                source: Source::Flag,
            };
            let new_machine = Roots {
                config: elsewhere("config"),
                state: elsewhere("state"),
                runtime: elsewhere("run"),
            };
            let mut report = Vec::new();
            restore_reporting(&new_machine, &archive, None, true, "0.1.0", &mut report).unwrap();
            let report = String::from_utf8(report).unwrap();
            assert_eq!(
                report.contains("turns blocking off for every client"),
                !enabled,
                "enabled = {enabled}: {report}"
            );
            let manager = ConfigManager::open(&new_machine).unwrap();
            let running = manager.generations().current().unwrap().unwrap();
            assert_eq!(
                manager.snapshot_of(running).unwrap().blocking.enabled(),
                enabled,
                "the revision that the next start serves"
            );
        }
    }

    /// Two offline rollbacks to a revision that the machine refuses are two attempts, each judged
    /// on its own, as each run of the command line is named by its moment. Codex DI-08 asked for
    /// it: a rollback does not compare the text with what runs, so only its name keeps a second
    /// run from the refusal of the first.
    #[test]
    fn two_offline_rollbacks_after_a_refusal_are_two_attempts() {
        let (_dir, roots) = adopted();
        {
            // A revision that this machine refuses, written past the checks of the binary.
            let manager = ConfigManager::open(&roots).unwrap();
            let command = |name: &str, setting: &str, value: &str, path: &str| config::Command {
                id: config::CommandId::new(name).unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                revision: None,
                payload: Payload::Set {
                    path: PathBuf::from(path),
                    setting: setting.to_owned(),
                    value: value.to_owned(),
                },
            };
            let held = command(
                "held",
                "outbound_addresses",
                r#"["192.0.2.1"]"#,
                "node.toml",
            );
            assert_eq!(manager.submit(held, 100).unwrap().revision, 2);
            let next = command("next", "max_retries", "7", "server.toml");
            assert_eq!(manager.submit(next, 110).unwrap().revision, 3);
        }
        let first = rollback(&roots, 2).unwrap_err();
        let second = rollback(&roots, 2).unwrap_err();
        for refused in [&first, &second] {
            assert!(refused.contains("cannot send from it"), "{refused}");
            assert!(!refused.contains("already refused"), "{refused}");
        }
        let manager = ConfigManager::open(&roots).unwrap();
        let rows = manager.revisions(None, 10).unwrap();
        assert_eq!(
            rows.iter()
                .map(|row| (row.revision, row.state))
                .collect::<Vec<_>>()[..2],
            [
                (Some(5), tadoru_core::CommandState::Failed),
                (Some(4), tadoru_core::CommandState::Failed)
            ]
        );
        assert_ne!(rows[0].id, rows[1].id, "two runs share a name");
        assert_eq!(manager.generations().current().unwrap(), Some(3));
    }

    /// `blocking.toml` with this text, through the write path, so the config root and the
    /// configuration hold the same file.
    fn applied(roots: &Roots, text: &str) {
        submitted(roots, config::blocking::FILE, text);
    }

    /// An import adds the names and leaves the rest of the file alone.
    ///
    /// The sources, the comments and the entries somebody typed all survive. The first
    /// version of this command rebuilt the file from the running generation, which wrote a
    /// file holding nothing but the imported names. It took the sources away. Found by
    /// running it.
    #[test]
    fn an_import_adds_names_and_keeps_the_rest_of_the_file() {
        let (dir, roots) = adopted();
        let file = roots.config.path.join(config::blocking::FILE);
        // Through the write path, so the config root and the configuration agree about it. An
        // import refuses where they differ.
        applied(
            &roots,
            "# the lists this house uses\n[[source]]\nid = \"ours\"\nurl = \
             \"https://lists.example.com/names.txt\"\n\n[[allow]]\nname = \
             \"clicks.example.com\"\nnote = \"the shop\"\n",
        );

        let list = dir.path().join("names.txt");
        std::fs::write(
            &list,
            "# from the old server\ntracker.example.net\n*.metrics.example.org\n0.0.0.0 \
             ads.example.co.uk\n\nclicks.example.com\n",
        )
        .unwrap();

        import(&roots, Place::Allow, list.to_str().unwrap()).unwrap();

        let after = std::fs::read_to_string(&file).unwrap();
        assert!(after.contains("# the lists this house uses"), "{after}");
        assert!(after.contains("id = \"ours\""), "{after}");
        assert!(after.contains("note = \"the shop\""), "{after}");

        let blocking = config::blocking::Blocking::read(&file).unwrap();
        assert_eq!(blocking.sources().len(), 1, "the source is still there");
        let names: Vec<String> = blocking
            .allows()
            .iter()
            .map(|entry| blocklist::text_of(entry.name().encoded()))
            .collect();
        assert_eq!(
            names,
            vec![
                "clicks.example.com",
                "tracker.example.net",
                "metrics.example.org",
                "ads.example.co.uk",
            ],
            "a `*.name` line and a hosts line are the same name as a plain one"
        );

        // Twice is once. A second run of the same file has nothing to add, so it makes no
        // revision, which is what lets a script run it on every deploy.
        let before = std::fs::read_to_string(&file).unwrap();
        import(&roots, Place::Allow, list.to_str().unwrap()).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
    }

    /// A file that writes its list inline keeps its entries.
    ///
    /// `allow = [{ name = "..." }]` is the same configuration as `[[allow]]`, and TOML lets
    /// somebody write either. Writing an array of tables over the inline array threw the
    /// entries away. Found by review.
    #[test]
    fn an_import_keeps_a_list_that_was_written_inline() {
        let (dir, roots) = adopted();
        let file = roots.config.path.join(config::blocking::FILE);
        applied(&roots, "allow = [{ name = \"kept.example.com\" }]\n");

        let list = dir.path().join("names.txt");
        std::fs::write(&list, "added.example.net\nKEPT.Example.com.\n").unwrap();
        import(&roots, Place::Allow, list.to_str().unwrap()).unwrap();

        let blocking = config::blocking::Blocking::read(&file).unwrap();
        let mut names: Vec<String> = blocking
            .allows()
            .iter()
            .map(|entry| blocklist::text_of(entry.name().encoded()))
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec!["added.example.net", "kept.example.com"],
            "the inline entry is still there, and the name written in upper case with a \
             trailing dot is the one it already held"
        );
        let after = std::fs::read_to_string(&file).unwrap();
        assert!(
            after.contains("allow = ["),
            "the list stays written the way the file writes it: {after}"
        );
    }

    /// A broken `blocking.toml` in a checkout that no revision runs yet is a refusal that names
    /// the file, and the import changes nothing: the checkout keeps its bytes, and no revision and
    /// no row are made. The text, `==\n.=`, panicked `toml_edit` 0.23.10 before the strict read of
    /// `config::toml_text`. The control: the same import over a file that reads adds the name.
    #[test]
    fn an_import_over_a_broken_checkout_is_a_refusal_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| Decided {
            path: dir.path().join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        let file = roots.config.path.join(config::blocking::FILE);
        std::fs::write(&file, "==\n.=").unwrap();
        let list = dir.path().join("names.txt");
        std::fs::write(&list, "tracker.example.net\n").unwrap();

        let refused =
            import(&roots, Place::Allow, list.to_str().unwrap()).expect_err("a broken file");
        assert!(
            refused.starts_with("blocking.toml: TOML parse error at line 1"),
            "{refused}"
        );
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "==\n.=");
        let manager = ConfigManager::open(&roots).unwrap();
        assert_eq!(manager.generations().current().unwrap(), None);
        assert!(manager.revisions(None, 10).unwrap().is_empty());
        drop(manager);

        std::fs::write(&file, "# ours\n").unwrap();
        import(&roots, Place::Allow, list.to_str().unwrap()).unwrap();
        let after = std::fs::read_to_string(&file).unwrap();
        assert!(after.contains("# ours\n"), "{after}");
        assert!(after.contains("name = \"tracker.example.net\""), "{after}");
    }

    /// A hosts line holding several names imports all of them.
    ///
    /// `read_line` gives back the first rule of a line, so the first version of this imported
    /// half of `0.0.0.0 a.example b.example`. Found by review.
    #[test]
    fn a_hosts_line_of_several_names_imports_every_one() {
        let (dir, roots) = adopted();
        let file = roots.config.path.join(config::blocking::FILE);
        let list = dir.path().join("names.txt");
        std::fs::write(
            &list,
            "0.0.0.0 first.example.com second.example.com\n127.0.0.1 third.example.com\n::1 \
             fourth.example.com\n",
        )
        .unwrap();
        import(&roots, Place::Block, list.to_str().unwrap()).unwrap();

        let blocking = config::blocking::Blocking::read(&file).unwrap();
        assert_eq!(
            blocking.blocks().len(),
            4,
            "every name on a hosts line is a rule, and all three null addresses count"
        );
    }

    /// A line that is not text refuses the file, and says which line.
    ///
    /// Reading the file as text refused it before any line was read, with a message about
    /// UTF-8 rather than about the line. Found by review.
    #[test]
    fn a_line_that_is_not_text_names_its_line() {
        let (dir, roots) = adopted();
        let list = dir.path().join("names.txt");
        let mut body = b"good.example.com\n".to_vec();
        body.extend_from_slice(&[0xff, 0xfe, b'\n']);
        std::fs::write(&list, &body).unwrap();

        let said = import(&roots, Place::Block, list.to_str().unwrap()).expect_err("not text");
        assert!(said.contains("line 2"), "{said}");
        assert!(said.contains("nothing was imported"), "{said}");
    }

    /// An import refuses where the file in the config root is not what the configuration holds.
    ///
    /// The two disagree after an edit nobody applied, and after a projection that failed. This
    /// command cannot tell those apart, and building on the wrong one takes away either the
    /// operator's edit or the running configuration's sources. Found by review.
    #[test]
    fn an_import_refuses_a_config_root_that_disagrees_with_the_configuration() {
        let (dir, roots) = adopted();
        let file = roots.config.path.join(config::blocking::FILE);
        applied(&roots, "[[block]]\nname = \"ads.example.net\"\n");

        // An edit by hand, which is not a revision while the server is stopped.
        std::fs::write(&file, "[[block]]\nname = \"other.example.net\"\n").unwrap();
        let before = std::fs::read_to_string(&file).unwrap();

        let list = dir.path().join("names.txt");
        std::fs::write(&list, "third.example.net\n").unwrap();
        let said =
            import(&roots, Place::Block, list.to_str().unwrap()).expect_err("the two disagree");
        assert!(said.contains("is not what revision"), "{said}");
        assert!(said.contains("config apply"), "{said}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);

        // Applying the edit makes them agree, and then the import lands.
        applied(&roots, &before);
        import(&roots, Place::Block, list.to_str().unwrap()).unwrap();
        assert_eq!(
            config::blocking::Blocking::read(&file)
                .unwrap()
                .blocks()
                .len(),
            2
        );
    }

    /// An input longer than one configuration file is refused before it is held in memory.
    #[test]
    fn an_import_of_too_much_is_refused() {
        let (dir, roots) = adopted();
        let list = dir.path().join("names.txt");
        let one = "n.example.com\n";
        let over = one.repeat((config::MAX_FILE_BYTES as usize / one.len()) + 2);
        assert!(over.len() as u64 > config::MAX_FILE_BYTES);
        std::fs::write(&list, &over).unwrap();

        let said = import(&roots, Place::Block, list.to_str().unwrap()).expect_err("too much");
        assert!(said.contains(&config::MAX_FILE_BYTES.to_string()), "{said}");
        assert!(said.contains("Nothing was imported"), "{said}");
    }

    /// An import of a file with one bad line writes nothing, and says which line.
    ///
    /// All or nothing. Half an allow list is worse than none, because the operator believes
    /// the file landed.
    #[test]
    fn an_import_of_a_file_with_one_bad_line_writes_nothing() {
        let (dir, roots) = adopted();
        let file = roots.config.path.join(config::blocking::FILE);
        applied(&roots, "[[block]]\nname = \"ads.example.net\"\n");
        let before = std::fs::read_to_string(&file).unwrap();

        let list = dir.path().join("names.txt");
        std::fs::write(
            &list,
            "good.example.com\nthis is not a name\nalso.good.example\n",
        )
        .unwrap();
        let said = import(&roots, Place::Block, list.to_str().unwrap()).expect_err("one bad line");
        assert!(said.contains("line 2"), "{said}");
        assert!(said.contains("nothing was imported"), "{said}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);

        // A rule in a syntax this build does not read is the same answer, and it names the
        // line rather than counting it as one this build accepted. An element rule is one of those:
        // `03-abp-syntax.md` reads `||name^` and nothing about a page.
        std::fs::write(&list, "good.example.com\nexample.com##.ad-banner\n").unwrap();
        let said = import(&roots, Place::Block, list.to_str().unwrap()).expect_err("an ABP rule");
        assert!(said.contains("line 2"), "{said}");
        assert!(said.contains("does not read"), "{said}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);

        // A `$badfilter` line cancels a rule in the list it came from, and an import has no list to
        // cancel in.
        std::fs::write(&list, "good.example.com\n||ads.example.com^$badfilter\n").unwrap();
        let said =
            import(&roots, Place::Block, list.to_str().unwrap()).expect_err("a cancellation");
        assert!(said.contains("line 2"), "{said}");
        assert!(said.contains("cancels a rule"), "{said}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);

        // And a file of nothing but comments is not an import either.
        std::fs::write(&list, "# nothing here\n\n").unwrap();
        let said = import(&roots, Place::Block, list.to_str().unwrap()).expect_err("no names");
        assert!(said.contains("holds no names"), "{said}");
    }

    /// An import that would pass the entry bound writes nothing, and names both numbers.
    #[test]
    fn an_import_past_the_entry_bound_writes_nothing() {
        let (dir, roots) = adopted();
        let file = roots.config.path.join(config::blocking::FILE);
        let list = dir.path().join("names.txt");

        let names: String = (0..config::blocking::MAX_ENTRIES)
            .map(|at| format!("n{at}.example.com\n"))
            .collect();
        std::fs::write(&list, &names).unwrap();
        import(&roots, Place::Block, list.to_str().unwrap()).unwrap();
        assert_eq!(
            config::blocking::Blocking::read(&file)
                .unwrap()
                .blocks()
                .len(),
            config::blocking::MAX_ENTRIES
        );

        let before = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&list, "one.more.example.com\n").unwrap();
        let said = import(&roots, Place::Block, list.to_str().unwrap()).expect_err("one too many");
        assert!(
            said.contains(&(config::blocking::MAX_ENTRIES + 1).to_string()),
            "{said}"
        );
        assert!(
            said.contains(&config::blocking::MAX_ENTRIES.to_string()),
            "{said}"
        );
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
    }

    /// An import into a config root with no `blocking.toml` creates it.
    ///
    /// Blocking is optional, so an import is often the first thing that writes this file.
    /// A `ReplaceFile` payload refuses a file the configuration does not hold, so the first
    /// version of this command failed on a fresh installation. Found by running it.
    #[test]
    fn an_import_creates_the_file_where_there_is_none() {
        let (dir, roots) = adopted();
        let file = roots.config.path.join(config::blocking::FILE);

        // A configuration with no `blocking.toml` at all, which is what deleting it means
        // and what an installation from before the file existed looks like. Through the
        // write path, so the generation and the config root agree about it being gone.
        let manager = open(&roots).unwrap();
        submit_payload(
            &manager,
            Payload::DeleteFile {
                path: PathBuf::from(config::blocking::FILE),
            },
            None,
        )
        .unwrap();
        drop(manager);
        assert!(!file.exists(), "the delete left the file behind");

        let list = dir.path().join("names.txt");
        std::fs::write(&list, "first.example.com\nsecond.example.com\n").unwrap();
        import(&roots, Place::Block, list.to_str().unwrap()).unwrap();

        let blocking = config::blocking::Blocking::read(&file).unwrap();
        assert_eq!(blocking.blocks().len(), 2);
    }

    /// A blocker regex list imports, with each of the five mappings.
    ///
    /// One file holding all of them, because what the table in `07-regex-rules.md` promises is
    /// the set rather than any one line.
    #[test]
    fn a_blocker_regex_list_imports() {
        let (dir, roots) = adopted();
        let file = roots.config.path.join(config::blocking::FILE);
        applied(
            &roots,
            "# the answer this house gives\nmode = \"address\"\nblock_v4 = \
             \"10.0.0.1\"\n\n[[allow]]\nname = \"clicks.example.com\"\n",
        );

        let list = dir.path().join("regex.list");
        std::fs::write(
            &list,
            "# from the old server\n^ads\\.\n^track\\.;querytype=AAAA\n\
             ^beacon\\.;reply=NXDOMAIN\n^pixel\\.;reply=NODATA\n^banner\\.;reply=IP\n\
             ^(?!www\\.)shop\\.example\\.com$\n",
        )
        .unwrap();

        // The last line uses a lookahead, which this engine has none of, so the file is
        // refused and the line names itself.
        let said = import(&roots, Place::Regex, list.to_str().unwrap())
            .expect_err("a pattern this engine cannot compile");
        assert!(said.contains("line 7"), "{said}");
        assert!(said.contains("nothing was imported"), "{said}");

        std::fs::write(
            &list,
            "# from the old server\n^ads\\.\n^track\\.;querytype=AAAA\n\
             ^beacon\\.;reply=NXDOMAIN\n^pixel\\.;reply=NODATA\n^banner\\.;reply=IP\n\
             ^many\\.;querytype=A,aaaa;invert\n",
        )
        .unwrap();
        import(&roots, Place::Regex, list.to_str().unwrap()).unwrap();

        // The rest of the file survives, the same as a name import.
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("# the answer this house gives"), "{text}");
        let blocking = config::blocking::Blocking::read(&file).unwrap();
        assert_eq!(blocking.allows().len(), 1, "the entry is still there");

        let rules = blocking.patterns();
        assert_eq!(rules.len(), 6);
        assert_eq!(rules[0].pattern, "^ads\\.");
        assert_eq!(rules[0].action, blocklist::Action::Block);
        assert_eq!(
            rules[0].qtype, None,
            "a line with no modifier is every type"
        );
        assert_eq!(rules[0].mode, None, "and the group's answer");
        assert!(!rules[0].invert);

        assert_eq!(rules[1].qtype, Some(vec![blocklist::RecordType::AAAA]));
        assert_eq!(rules[2].mode, Some(tadoru_core::Blocked::NxDomain));
        assert_eq!(rules[3].mode, Some(tadoru_core::Blocked::NoData));

        // `reply=IP` names no address, so the address is the one the file already answers
        // with. A rule with `mode = "address"` and no address of its own is refused by the
        // configuration check, so the mode alone cannot be written.
        assert_eq!(
            rules[4].mode,
            Some(tadoru_core::Blocked::V4(std::net::Ipv4Addr::new(
                10, 0, 0, 1
            )))
        );

        assert_eq!(
            rules[5].qtype,
            Some(vec![blocklist::RecordType::A, blocklist::RecordType::AAAA]),
            "a comma separated list, in any case"
        );
        assert!(rules[5].invert, "and `;invert` is the sixth mapping");

        // Twice is once, which is what `already` counts. A rule is the same rule when every
        // field a rule acts on is the same, whatever the file wrote in what order.
        import(&roots, Place::Regex, list.to_str().unwrap()).unwrap();
        let blocking = config::blocking::Blocking::read(&file).unwrap();
        assert_eq!(blocking.patterns().len(), 6, "a second run added nothing");
    }

    /// A negated query type is refused rather than approximated.
    ///
    /// `;querytype=!A` means every type except A, and no field here writes that. Reading it as
    /// "A" inverts the rule, which blocks what the operator allowed
    /// (`07-regex-rules.md`).
    #[test]
    fn a_negated_query_type_is_refused() {
        let (dir, roots) = adopted();
        let list = dir.path().join("regex.list");
        std::fs::write(&list, "^ads\\.\n^track\\.;querytype=!A\n").unwrap();

        let said = import(&roots, Place::Regex, list.to_str().unwrap())
            .expect_err("a type no field here holds");
        assert!(said.contains("line 2"), "{said}");
        assert!(said.contains("except A"), "{said}");
        assert!(said.contains("nothing was imported"), "{said}");

        let file = roots.config.path.join(config::blocking::FILE);
        let blocking = config::blocking::Blocking::read(&file).unwrap();
        assert!(blocking.patterns().is_empty(), "the first line landed");
    }

    /// A `reply=` value this server has no mode for is refused.
    #[test]
    fn an_unknown_reply_is_refused() {
        let (dir, roots) = adopted();
        let list = dir.path().join("regex.list");
        std::fs::write(&list, "^ads\\.;reply=REFUSED\n").unwrap();

        let said = import(&roots, Place::Regex, list.to_str().unwrap())
            .expect_err("an answer this server does not give");
        assert!(said.contains("reply=REFUSED"), "{said}");
        assert!(said.contains("NXDOMAIN"), "{said}");

        // And a modifier that is not one of the three named.
        std::fs::write(&list, "^ads\\.;querytype=A;wildcard\n").unwrap();
        let said = import(&roots, Place::Regex, list.to_str().unwrap())
            .expect_err("a modifier this does not read");
        assert!(said.contains("wildcard"), "{said}");
    }

    /// `reply=IP` with no address in the file names the fix instead of writing a refused rule.
    #[test]
    fn a_reply_of_ip_without_an_address_says_what_to_write() {
        let (dir, roots) = adopted();
        applied(&roots, "[[block]]\nname = \"ads.example.com\"\n");

        let list = dir.path().join("regex.list");
        std::fs::write(&list, "^ads\\.;reply=IP\n").unwrap();
        let said = import(&roots, Place::Regex, list.to_str().unwrap())
            .expect_err("no address to answer with");
        assert!(said.contains("block_v4"), "{said}");
        assert!(said.contains("Nothing was imported"), "{said}");
        assert!(
            said.contains("line 1"),
            "every other refusal names its line, and so does this one: {said}"
        );
    }

    /// A query type this build does not name is refused with the form that takes it.
    ///
    /// `AFSDB` is a real type and `OTHER` is a blocker class, and one message covers both
    /// because the line cannot say which it meant (`07-regex-rules.md`).
    #[test]
    fn a_query_type_this_build_does_not_name_says_the_number_form() {
        let (dir, roots) = adopted();
        let list = dir.path().join("regex.list");
        std::fs::write(&list, "^ads\\.;querytype=AFSDB\n").unwrap();

        let said = import(&roots, Place::Regex, list.to_str().unwrap())
            .expect_err("a type this build does not name");
        assert!(said.contains("line 1"), "{said}");
        assert!(said.contains("TYPE18"), "{said}");
        assert!(said.contains("OTHER"), "{said}");
    }

    /// A rule the file holds for one group is not the rule an import writes.
    ///
    /// An imported rule names no group, so it covers the house. Counting the narrow rule as this
    /// one leaves every other group uncovered and says nothing changed.
    #[test]
    fn a_rule_for_one_group_is_not_the_imported_rule() {
        let (dir, roots) = adopted();
        let file = roots.config.path.join(config::blocking::FILE);
        applied(
            &roots,
            "[[regex]]\npattern = \"^ads\\\\.\"\ngroups = [\"default\"]\n",
        );

        let list = dir.path().join("regex.list");
        std::fs::write(&list, "^ads\\.\n").unwrap();
        import(&roots, Place::Regex, list.to_str().unwrap()).unwrap();

        let blocking = config::blocking::Blocking::read(&file).unwrap();
        assert_eq!(
            blocking.patterns().len(),
            2,
            "the narrow rule stayed and the house rule landed"
        );
    }

    /// The same address written two ways is one address, so the rule is already there.
    #[test]
    fn an_address_written_another_way_is_not_a_second_rule() {
        let (dir, roots) = adopted();
        let file = roots.config.path.join(config::blocking::FILE);
        applied(
            &roots,
            "mode = \"address\"\nblock_v6 = \"0:0:0:0:0:0:0:1\"\n\n[[regex]]\npattern = \
             \"^ads\\\\.\"\nmode = \"address\"\nblock_v6 = \"::1\"\n",
        );

        let list = dir.path().join("regex.list");
        std::fs::write(&list, "^ads\\.;reply=IP\n").unwrap();
        import(&roots, Place::Regex, list.to_str().unwrap()).unwrap();

        let blocking = config::blocking::Blocking::read(&file).unwrap();
        assert_eq!(blocking.patterns().len(), 1, "one address, one rule");
    }

    /// A `regex` key that is not a list of rules is refused rather than written over.
    ///
    /// The configuration refuses such a file anyway. Replacing it passes the check and takes away
    /// what somebody typed, which is the one outcome worse than a refusal. `list_import::with_rules` rather
    /// than `import`, because such a file never becomes a revision to import against.
    #[test]
    fn a_regex_key_that_is_not_a_list_is_refused() {
        let rule = Pattern {
            at: 1,
            rule: blocklist::RegexRule::new(0, String::from("^ads\\."), blocklist::Action::Block),
            address: false,
        };
        let said = list_import::with_rules("regex = \"keep me\"\n", &[rule])
            .expect_err("a key to keep")
            .said_of_rules();
        assert!(said.contains("regex"), "{said}");
        assert!(said.contains("Nothing was imported"), "{said}");
    }

    /// A line the file holds twice is one rule, and the repeat does not reach the bound.
    #[test]
    fn a_repeated_line_is_one_rule() {
        let (dir, roots) = adopted();
        let file = roots.config.path.join(config::blocking::FILE);

        let mut body = String::new();
        for at in 0..blocklist::pattern::MAX_PATTERNS {
            body.push_str(&format!("^ads{at}\\.\n"));
        }
        body.push_str("^ads0\\.\n");
        let list = dir.path().join("regex.list");
        std::fs::write(&list, &body).unwrap();

        import(&roots, Place::Regex, list.to_str().unwrap()).unwrap();
        let blocking = config::blocking::Blocking::read(&file).unwrap();
        assert_eq!(
            blocking.patterns().len(),
            blocklist::pattern::MAX_PATTERNS,
            "the repeat added nothing and refused nothing"
        );
    }

    /// A regex list writes into the shape the file already uses, as a name list does.
    #[test]
    fn a_regex_list_keeps_rules_that_were_written_inline() {
        let (dir, roots) = adopted();
        let file = roots.config.path.join(config::blocking::FILE);
        applied(
            &roots,
            "regex = [{ pattern = \"^ads\\\\.\", qtype = [\"aaaa\"] }]\n",
        );

        let list = dir.path().join("regex.list");
        // The first line is the inline rule written another way: `action` left out is
        // `block`, and `aaaa` is `AAAA`. So it is already there.
        std::fs::write(&list, "^ads\\.;querytype=AAAA\n^track\\.\n").unwrap();
        import(&roots, Place::Regex, list.to_str().unwrap()).unwrap();

        let text = std::fs::read_to_string(&file).unwrap();
        assert!(
            text.contains("regex = ["),
            "the inline shape survived: {text}"
        );
        let blocking = config::blocking::Blocking::read(&file).unwrap();
        let patterns: Vec<&str> = blocking
            .patterns()
            .iter()
            .map(|rule| rule.pattern.as_str())
            .collect();
        assert_eq!(patterns, vec!["^ads\\.", "^track\\."]);
    }

    /// An import past the pattern bound writes nothing.
    #[test]
    fn a_regex_import_past_the_pattern_bound_writes_nothing() {
        let (dir, roots) = adopted();
        let file = roots.config.path.join(config::blocking::FILE);

        let mut body = String::new();
        for at in 0..blocklist::pattern::MAX_PATTERNS + 1 {
            body.push_str(&format!("^ads{at}\\.\n"));
        }
        let list = dir.path().join("regex.list");
        std::fs::write(&list, &body).unwrap();

        let said =
            import(&roots, Place::Regex, list.to_str().unwrap()).expect_err("one rule too many");
        assert!(
            said.contains(&(blocklist::pattern::MAX_PATTERNS + 1).to_string()),
            "{said}"
        );
        let blocking = config::blocking::Blocking::read(&file).unwrap();
        assert!(blocking.patterns().is_empty());
    }

    /// A pattern on the command line says which of the names it blocks.
    #[test]
    fn a_pattern_says_which_names_it_blocks() {
        let words = words(&[
            r"^ad[sx]?[0-9]*\.",
            "ads.example.com",
            "adx3.example.com",
            "img.example.com",
        ]);
        let report = one_pattern(&words, "A", false).unwrap();
        assert!(
            report.contains("as a block rule for query type A"),
            "{report}"
        );
        assert!(report.contains("  ads.example.com: blocked\n"), "{report}");
        assert!(report.contains("  adx3.example.com: blocked\n"), "{report}");
        assert!(
            report.contains("  img.example.com: not blocked\n"),
            "{report}"
        );
    }

    /// An inverted rule blocks the names the pattern misses, which is the hazard this command
    /// exists to show (`07-regex-rules.md`).
    #[test]
    fn an_inverted_pattern_blocks_what_it_does_not_match() {
        let words = words(&[r"^school\.", "school.example.com", "ads.example.com"]);
        let report = one_pattern(&words, "A", true).unwrap();
        assert!(report.contains("an inverted block rule"), "{report}");
        assert!(
            report.contains("  school.example.com: not blocked\n"),
            "{report}"
        );
        assert!(report.contains("  ads.example.com: blocked\n"), "{report}");
    }

    /// A pattern the engine cannot read is refused with the pattern in the message.
    #[test]
    fn a_pattern_that_does_not_compile_is_refused() {
        let words = words(&[r"^ad[sx", "ads.example.com"]);
        let said = one_pattern(&words, "A", false).expect_err("an unclosed class");
        assert!(said.contains("^ad[sx"), "{said}");
    }

    /// A pattern with no name after it says what to write rather than printing nothing.
    #[test]
    fn a_pattern_with_no_name_says_what_to_write() {
        let words = words(&[r"^ads\."]);
        let said = one_pattern(&words, "A", false).expect_err("no name to test");
        assert!(said.contains("--running"), "{said}");
    }

    /// A query type is read by word or by number, and an unknown word names the number form.
    #[test]
    fn a_query_type_is_read_by_word_or_by_number() {
        let words = words(&[r"^ads\.", "ads.example.com"]);
        let report = one_pattern(&words, "type257", false).unwrap();
        assert!(report.contains("query type CAA"), "{report}");

        let said = one_pattern(&words, "AFSDB", false).expect_err("a word this build lacks");
        assert!(said.contains("TYPE18"), "{said}");
    }

    /// The running form names the rule, the group and what the answer becomes.
    #[test]
    fn the_running_form_names_the_rule_the_group_and_the_answer() {
        let (_dir, roots) = adopted();
        submitted(
            &roots,
            config::clients::FILE,
            "[[group]]\nname = \"kids\"\nsources = \"all\"\n",
        );
        submitted(
            &roots,
            config::blocking::FILE,
            "[[regex]]\npattern = \"^ads\\\\.\"\ngroups = [\"kids\"]\nmode = \
             \"nxdomain\"\n\n[[regex]]\npattern = \"^track\\\\.\"\n",
        );

        let report = running_patterns(&roots, &words(&["ads.example.com"]), "A").unwrap();
        assert!(report.contains("pattern rules only"), "{report}");
        assert!(
            report.contains("  kids: block rule ^ads\\. matches, and its answer is NXDOMAIN\n"),
            "{report}"
        );
        // The rule named one group, so the other group holds it and no other rule matches.
        assert!(
            report.contains("  default: no pattern rule matches\n"),
            "{report}"
        );

        // The rule for every group, and the answer the group decides. `zero` is the default, so
        // an A question answers the null address.
        let report = running_patterns(&roots, &words(&["track.example.com"]), "A").unwrap();
        assert!(
            report.contains(
                "  default: block rule ^track\\. matches, and its answer is the address 0.0.0.0\n"
            ),
            "{report}"
        );
    }

    /// The whole report of the running form, byte for byte, because that is what an operator reads.
    ///
    /// The other tests here read one line each, which passes a report whose shape nobody would
    /// accept. Review asked for one exact read per form.
    ///
    /// Two groups, so the order is pinned as well as the lines. `default` comes first because the
    /// report walks the group list, which is the order the ids number them. Reading the compiled
    /// map instead would sort the groups by name.
    #[test]
    fn the_running_report_reads_as_a_whole() {
        let (_dir, roots) = adopted();
        submitted(
            &roots,
            config::clients::FILE,
            "[[group]]\nname = \"aaa\"\nsources = \"all\"\n",
        );
        submitted(
            &roots,
            config::blocking::FILE,
            "[[regex]]\npattern = \"^ads\\\\.\"\nmode = \"address\"\nblock_v4 = \"10.0.0.1\"\n",
        );
        let revision = config::Generations::new(&roots.state.path)
            .current()
            .unwrap()
            .unwrap();

        let report =
            running_patterns(&roots, &words(&["ads.example.com", "img.example.com"]), "A").unwrap();
        assert_eq!(
            report,
            format!(
                "revision {revision}, query type A\nthis reads the pattern rules only, and a name \
                 list can block or allow a name on its own\nads.example.com\n  default: block \
                 rule ^ads\\. matches, and its answer is the address 10.0.0.1\n  aaa: block rule \
                 ^ads\\. matches, and its answer is the address 10.0.0.1\nimg.example.com\n  \
                 default: no pattern rule matches\n  aaa: no pattern rule matches\n"
            )
        );
    }

    /// The whole report of the first form, byte for byte.
    #[test]
    fn the_pattern_report_reads_as_a_whole() {
        let words = words(&[r"^ads\.", "ads.example.com", "img.example.com"]);
        assert_eq!(
            one_pattern(&words, "A", false).unwrap(),
            "^ads\\. as a block rule for query type A\n  ads.example.com: blocked\n  \
             img.example.com: not blocked\n"
        );
    }

    /// A report exits zero and a refusal exits non-zero, which is what a script reads.
    #[test]
    fn a_report_and_a_refusal_exit_differently() {
        assert_eq!(
            format!("{:?}", reported(Ok(String::from("a report\n")))),
            format!("{:?}", std::process::ExitCode::SUCCESS)
        );
        assert_eq!(
            format!("{:?}", reported(Err(String::from("a refusal")))),
            format!("{:?}", std::process::ExitCode::FAILURE)
        );
    }

    /// A rule with one address answers the other family with an empty answer, and the report says
    /// so rather than naming that address for every type (`07-regex-rules.md`).
    #[test]
    fn the_answer_depends_on_the_query_type() {
        let (_dir, roots) = adopted();
        submitted(
            &roots,
            config::blocking::FILE,
            "block_report = true\n\n[[regex]]\npattern = \"^ads\\\\.\"\nmode = \
             \"address\"\nblock_v4 = \"10.0.0.1\"\n",
        );
        let asked = |qtype: &str| {
            running_patterns(&roots, &words(&["ads.example.com"]), qtype).expect("a report")
        };

        assert!(
            asked("A").contains("the address 10.0.0.1\n"),
            "{}",
            asked("A")
        );
        // The rule carries no IPv6 address, so an AAAA question gets NOERROR and no records.
        assert!(
            asked("AAAA").contains("an empty answer"),
            "{}",
            asked("AAAA")
        );
        assert!(asked("MX").contains("an empty answer"), "{}", asked("MX"));
        // A transfer is decided before the rules, whatever the mode says, and `block_report`
        // answers TXT ahead of the mode.
        assert!(
            asked("AXFR").contains("the decision of a zone transfer, which comes before"),
            "{}",
            asked("AXFR")
        );
        assert!(asked("TXT").contains("a TXT record"), "{}", asked("TXT"));
    }

    /// A group that turns blocking off tests nothing, so the report names no rule for it.
    #[test]
    fn a_group_that_tests_nothing_says_so() {
        let (_dir, roots) = adopted();
        submitted(
            &roots,
            config::clients::FILE,
            "[[group]]\nname = \"open\"\nsources = \"all\"\nblocking = false\n",
        );
        submitted(
            &roots,
            config::blocking::FILE,
            "[[regex]]\npattern = \"^ads\\\\.\"\n",
        );

        let report = running_patterns(&roots, &words(&["ads.example.com"]), "A").unwrap();
        assert!(
            report.contains("  open: nothing is tested, because the group sets blocking = false\n"),
            "{report}"
        );
        assert!(
            report.contains("  default: block rule ^ads\\. matches"),
            "{report}"
        );
    }

    /// An allow rule wins, because the query path asks the allow half first.
    #[test]
    fn an_allow_rule_beats_a_block_rule_in_the_report() {
        let (_dir, roots) = adopted();
        submitted(
            &roots,
            config::blocking::FILE,
            "[[regex]]\npattern = \"^ads\\\\.\"\n\n[[regex]]\npattern = \
             \"^ads\\\\.example\\\\.com\"\naction = \"allow\"\n",
        );

        let report = running_patterns(&roots, &words(&["ads.example.com"]), "A").unwrap();
        assert!(
            report.contains("  default: allow rule ^ads\\.example\\.com matches\n"),
            "{report}"
        );
    }

    /// A rule that names query types answers about those types and no other.
    #[test]
    fn the_running_form_asks_as_the_type_it_was_given() {
        let (_dir, roots) = adopted();
        submitted(
            &roots,
            config::blocking::FILE,
            "[[regex]]\npattern = \"^ads\\\\.\"\nqtype = [\"AAAA\"]\n",
        );

        let report = running_patterns(&roots, &words(&["ads.example.com"]), "AAAA").unwrap();
        assert!(
            report.contains("  default: block rule ^ads\\. matches"),
            "{report}"
        );
        let report = running_patterns(&roots, &words(&["ads.example.com"]), "A").unwrap();
        assert!(
            report.contains("  default: no pattern rule matches\n"),
            "{report}"
        );
    }

    /// A state root nothing was adopted in says so rather than answering about no rules.
    #[test]
    fn the_running_form_without_a_configuration_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| Decided {
            path: dir.path().join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();

        let said = running_patterns(&roots, &words(&["ads.example.com"]), "A")
            .expect_err("nothing is running");
        assert!(said.contains("no configuration yet"), "{said}");
    }

    /// The words clap hands over, as the two forms read them.
    fn words(said: &[&str]) -> Vec<String> {
        said.iter().map(|word| (*word).to_string()).collect()
    }

    /// One config file through the write path, so the generation holds it.
    fn submitted(roots: &Roots, name: &str, text: &str) {
        let manager = open(roots).unwrap();
        submit(&manager, name, text.to_string()).unwrap();
    }

    /// `tadoru blocklist status` with the server stopped counts the block rules of a block source,
    /// as before a source had an action, and prints the action on a line of its own. The body holds
    /// two block rules and one allow rule, so a count of every rule shows, and a floor of two that
    /// counted the allow rule would refuse it. Break: count every rule of the artifact, pass
    /// `Action::Allow` to the gate, or leave the action out of the row or of the lines.
    #[test]
    fn the_status_of_a_stopped_server_counts_the_rules_of_the_action() {
        let (_dir, roots) = adopted();
        submitted(
            &roots,
            config::blocking::FILE,
            "[[source]]\nid = \"mixed\"\npath = \"blocklists/mixed.txt\"\nmin_rules = 2\n",
        );
        // In a revision, because a start serves a stored set of the list file of the revision alone.
        listed(
            &roots,
            "blocklists/mixed.txt",
            "ads.example.com\ntrack.example.com\n@@||ok.ads.example.com^\n",
        );
        let id = blocklist::SourceId::new("mixed").unwrap();
        pass_over_offline(&roots, &id, None).unwrap();

        let rows = status_offline(&roots).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, "ok");
        assert_eq!(rows[0].action.as_deref(), Some("block"));
        assert_eq!(rows[0].rules, Some(2));
        let lines = source_block(&rows[0]);
        assert!(
            lines.starts_with(
                "mixed  ok\n  from     blocklists/mixed.txt\n  action   block\n  serving  2 rules, "
            ),
            "{lines}"
        );
    }

    /// `tadoru blocklist status` with the server stopped counts the allow rules of an allow source,
    /// named so by the key of the file, and prints `allow`. Every rule of the body allows its name,
    /// so the body of two plain names and one `@@` line is three allow rules and passes a floor of
    /// three. Break: read the body as block, count block rules, or hold the gate to block rules.
    #[test]
    fn the_status_of_a_stopped_server_counts_the_rules_of_an_allow_source() {
        let (_dir, roots) = adopted();
        submitted(
            &roots,
            config::blocking::FILE,
            "[[source]]\nid = \"fixes\"\npath = \"blocklists/fixes.txt\"\naction = \"allow\"\n\
             min_rules = 3\n",
        );
        listed(
            &roots,
            "blocklists/fixes.txt",
            "ads.example.com\ntrack.example.com\n@@||ok.ads.example.com^\n",
        );
        let id = blocklist::SourceId::new("fixes").unwrap();
        pass_over_offline(&roots, &id, None).unwrap();

        let rows = status_offline(&roots).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, "ok");
        assert_eq!(rows[0].action.as_deref(), Some("allow"));
        assert_eq!(rows[0].rules, Some(3));
        let lines = source_block(&rows[0]);
        assert!(
            lines.starts_with(
                "fixes  ok\n  from     blocklists/fixes.txt\n  action   allow\n  serving  3 rules, "
            ),
            "{lines}"
        );
    }

    /// A list file as a revision, made or replaced, and the revision. Its projection writes the file
    /// into the checkout, where the pass of today reads it.
    fn listed(roots: &Roots, name: &str, text: &str) -> u64 {
        let manager = open(roots).unwrap();
        let path = PathBuf::from(name);
        let content = String::from(text);
        let payload = match running_bytes(&manager, name).unwrap() {
            Some(_) => Payload::ReplaceFile { path, content },
            None => Payload::CreateFile { path, content },
        };
        submit_payload(&manager, payload, None).unwrap()
    }

    /// The ids of the sources whose stored set a start would serve, by the steps of a start: the
    /// adoption of a first boot, the reconcile of the config root, `verified_current`, and
    /// `blocklist_sources::load`. The reconcile takes an edit made while the server was stopped as
    /// a revision, as a start does, and a start goes on where it fails, so this does too.
    fn a_start_serves(roots: &Roots) -> Vec<String> {
        let manager = std::sync::Arc::new(open(roots).unwrap());
        manager.adopt(unix_time()).unwrap();
        if let Err(error) = config::watcher::Reconciler::new(std::sync::Arc::clone(&manager))
            .reconcile_at_start(unix_time())
        {
            eprintln!("the reconcile failed, and the start goes on: {error}");
        }
        let revision = manager.verified_current().unwrap().unwrap();
        drop(manager);
        load_serves(roots, revision)
    }

    /// The state and the rules of the one row of the status with the server stopped.
    fn one_row(roots: &Roots) -> (String, Option<u64>) {
        let rows = status_offline(roots).unwrap();
        assert_eq!(rows.len(), 1);
        (rows[0].state.clone(), rows[0].rules)
    }

    /// Four names, of which each list below keeps three, so the continuity gate passes each pass.
    fn four(last: &str) -> String {
        format!("a.example.com\nb.example.com\nc.example.com\n{last}.example.com\n")
    }

    /// `tadoru blocklist status` with the server stopped says `ok` for a list file only where the
    /// running revision serves its stored set (review AB-A-009, decision 428), and with no hand edit
    /// a start serves the same. After the revision of an upload with no pass, and after a rollback
    /// to an older file with a newer stored set, it says `empty` and shows no rules. With no edit,
    /// it says no line. Break: leave out the look at the file in `offline_rows`.
    #[test]
    fn the_status_of_a_stopped_server_says_what_the_running_revision_serves() {
        let (_dir, roots) = adopted();
        submitted(
            &roots,
            config::blocking::FILE,
            "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
        );
        let id = blocklist::SourceId::new("ours").unwrap();
        let serving = || (String::from("ok"), Some(4));
        let nothing = || (String::from("empty"), None);
        let quiet = |roots: &Roots| {
            let (_, said) = offline_rows(roots).unwrap();
            assert!(said.is_empty(), "{said:?}");
        };

        let first = listed(&roots, "blocklists/ours.txt", &four("d"));
        pass_over_offline(&roots, &id, None).unwrap();
        assert_eq!(one_row(&roots), serving());
        quiet(&roots);
        assert_eq!(a_start_serves(&roots), ["ours"]);

        // The upload, and a stop before its pass.
        listed(&roots, "blocklists/ours.txt", &four("e"));
        assert_eq!(
            one_row(&roots),
            nothing(),
            "the set of the file before the upload"
        );
        quiet(&roots);
        assert!(a_start_serves(&roots).is_empty());

        // Its pass, then a rollback to the first file.
        pass_over_offline(&roots, &id, None).unwrap();
        assert_eq!(one_row(&roots), serving());
        rolled_back_offline(&roots, first).unwrap();
        assert_eq!(one_row(&roots), nothing(), "the newer set after a rollback");
        quiet(&roots);
        assert!(a_start_serves(&roots).is_empty());
    }

    /// A hand edit made while the server is stopped is not judged by the status (decision 428,
    /// reviews LS2-C2-002 and LS2-C2-003). The row stays what the running revision serves, and a
    /// line says that the edit waits for the next start: an edit of the list file, a deletion of
    /// it, and an edit of `blocking.toml` that raises `min_rules` past the stored set, which the
    /// start then judges. The bytes of the revision back in the checkout are no edit. Break: say
    /// no line, judge the row against the checkout, or compare the wrong file.
    #[test]
    fn the_status_says_that_a_hand_edit_waits_for_the_next_start() {
        let (_dir, roots) = adopted();
        let source = "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n";
        submitted(&roots, config::blocking::FILE, source);
        let revision = listed(&roots, "blocklists/ours.txt", &four("d"));
        let id = blocklist::SourceId::new("ours").unwrap();
        pass_over_offline(&roots, &id, None).unwrap();
        let checkout = roots.config.path.join("blocklists/ours.txt");
        let list_line = format!(
            "tadoru blocklist: ours: a hand edit of blocklists/ours.txt is waiting, and the next \
             start judges it. Its row is what revision {revision} serves"
        );
        let said = |roots: &Roots| {
            let (rows, said) = offline_rows(roots).unwrap();
            assert_eq!(rows.len(), 1);
            ((rows[0].state.clone(), rows[0].rules), said)
        };
        let serving = (String::from("ok"), Some(4));

        // An edit of the list file, and the bytes of the revision back.
        std::fs::write(&checkout, four("e")).unwrap();
        assert_eq!(said(&roots), (serving.clone(), vec![list_line.clone()]));
        std::fs::write(&checkout, four("d")).unwrap();
        assert_eq!(said(&roots), (serving.clone(), Vec::new()));

        // A deletion of it.
        std::fs::remove_file(&checkout).unwrap();
        assert_eq!(said(&roots), (serving.clone(), vec![list_line.clone()]));
        std::fs::write(&checkout, four("d")).unwrap();

        // An edit of `blocking.toml` that raises the floor past the four rules of the stored set.
        std::fs::write(
            roots.config.path.join(config::blocking::FILE),
            format!("{source}min_rules = 5\n"),
        )
        .unwrap();
        assert_eq!(
            said(&roots),
            (
                serving,
                vec![format!(
                    "tadoru blocklist: a hand edit of blocking.toml is waiting, and the next start \
                     judges it. The lists below are what revision {revision} serves"
                )]
            )
        );
        // The start judges it: the floor refuses the stored set.
        assert!(a_start_serves(&roots).is_empty());
    }

    /// With no generation, nothing runs, so the status with the server stopped claims no stored set
    /// of a list file, whatever the checkout holds, and a line says that the config root waits for
    /// the first start (decision 428, review LS2-A-002). The first start then adopts the checkout
    /// and serves the set of its file. A pass with the server stopped has no revision to read the
    /// list file from yet, so it is refused (11.02 task 12). Break: judge against the checkout, say
    /// no line, or read the checkout in the pass.
    #[test]
    fn the_status_before_the_first_start_says_that_the_config_root_waits() {
        let rooted = |dir: &std::path::Path| {
            let decided = |name: &str| Decided {
                path: dir.join(name),
                source: Source::Flag,
            };
            let roots = Roots {
                config: decided("config"),
                state: decided("state"),
                runtime: decided("run"),
            };
            config::prepare(&roots).unwrap();
            std::fs::create_dir_all(roots.config.path.join("blocklists")).unwrap();
            std::fs::write(roots.config.path.join("blocklists/ours.txt"), four("d")).unwrap();
            std::fs::write(
                roots.config.path.join(config::blocking::FILE),
                "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
            )
            .unwrap();
            roots
        };
        let dir = tempfile::tempdir().unwrap();
        let roots = rooted(dir.path());
        let id = blocklist::SourceId::new("ours").unwrap();
        let refused = pass_over_offline(&roots, &id, None).unwrap_err();
        assert!(refused.contains("no revision runs yet"), "{refused}");
        assert!(blocklist_sources::stored(&roots.state.path, &id).is_none());
        // The stored set of the same file, from another state root after its first start.
        let other = tempfile::tempdir().unwrap();
        let started = rooted(other.path());
        ConfigManager::open(&started).unwrap().adopt(100).unwrap();
        pass_over_offline(&started, &id, None).unwrap();
        let (from, to) = (
            started.state.path.join(blocklist_sources::DIRECTORY),
            roots.state.path.join(blocklist_sources::DIRECTORY),
        );
        std::fs::create_dir_all(&to).unwrap();
        for file in std::fs::read_dir(&from).unwrap() {
            let file = file.unwrap();
            std::fs::copy(file.path(), to.join(file.file_name())).unwrap();
        }
        assert!(blocklist_sources::stored(&roots.state.path, &id).is_some());

        let (rows, said) = offline_rows(&roots).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].state.as_str(), rows[0].rules), ("empty", None));
        assert_eq!(
            said,
            [
                "tadoru blocklist: no revision runs yet. The files of the config root wait for the \
                 first start, which judges them, so a list with a path serves nothing that is \
                 stored until then"
            ]
        );
        assert_eq!(a_start_serves(&roots), ["ours"]);
    }

    /// A refresh with the server stopped and a hand edit in the checkout reads the file of the
    /// running revision, and says that the edit waits, as the status does (decision 428, review
    /// LA-A-002). Break: drop the lines, or read the checkout.
    #[test]
    fn a_refresh_of_a_stopped_server_says_that_a_hand_edit_waits() {
        let (_dir, roots) = adopted();
        submitted(
            &roots,
            config::blocking::FILE,
            "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
        );
        listed(&roots, "blocklists/ours.txt", &four("d"));
        let id = blocklist::SourceId::new("ours").unwrap();
        assert_eq!(
            pass_over_offline(&roots, &id, None).unwrap(),
            Vec::<String>::new()
        );

        std::fs::write(roots.config.path.join("blocklists/ours.txt"), four("e")).unwrap();
        let said = pass_over_offline(&roots, &id, None).unwrap();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with(
                "tadoru blocklist: ours: a hand edit of blocklists/ours.txt is \
                                 waiting, and the next start judges it."
            ),
            "{said:?}"
        );
        assert_eq!(
            one_row(&roots).0,
            "ok",
            "the pass did not read the file of the revision"
        );
        let stored = blocklist_sources::stored_with_body(&roots.state.path, &id).unwrap();
        assert_eq!(stored.body, Some(four("d").into_bytes()));
    }

    /// What `blocklist_sources::load` serves under `revision`, with no reconcile and no check of the
    /// generation first: the ids of the sources.
    fn load_serves(roots: &Roots, revision: u64) -> Vec<String> {
        let manager = std::sync::Arc::new(open(roots).unwrap());
        let blocking = manager.snapshot_of(revision).unwrap().blocking;
        let held =
            std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(blocklist::Sources::empty()));
        let loaded = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(blocklist_sources::load(
                &manager, revision, &blocking, &held,
            ));
        loaded.keys().map(|id| String::from(id.as_str())).collect()
    }

    /// A list file of the generation replaced after the check of the revision, with the stored set
    /// of the file that the revision recorded (reviews LS2-C3-002 and LS2-A-004). The status and
    /// `load` judge it by one rule. With the stored body in memory, the recorded manifest proves
    /// it, so both serve it. Without the body, the file of the generation does not read, so
    /// neither serves it, and the status says why. A hand edit of the checkout beside the damage
    /// still prints its line, and the checkout of the recorded bytes prints none (review
    /// LS2-C3-003). Break: judge the status by the read alone, drop the line of the damage, or
    /// compare the checkout with the damaged file.
    #[test]
    fn the_status_and_a_start_judge_a_damaged_list_file_alike() {
        let (_dir, roots) = adopted();
        submitted(
            &roots,
            config::blocking::FILE,
            "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
        );
        let revision = listed(&roots, "blocklists/ours.txt", &four("d"));
        let id = blocklist::SourceId::new("ours").unwrap();
        pass_over_offline(&roots, &id, None).unwrap();
        let (rows, said) = offline_rows(&roots).unwrap();
        assert_eq!(rows[0].state, "ok");
        assert!(said.is_empty(), "{said:?}");

        // The check of the revision, then another inode in place of its file, so no linked copy
        // changes.
        let manager = open(&roots).unwrap();
        assert_eq!(manager.verified_current().unwrap(), Some(revision));
        let file = manager
            .generations()
            .directory(revision)
            .join("blocklists/ours.txt");
        drop(manager);
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, four("e")).unwrap();

        // The stored body in memory: the manifest proves it, for both.
        let (rows, said) = offline_rows(&roots).unwrap();
        assert_eq!((rows[0].state.as_str(), rows[0].rules), ("ok", Some(4)));
        assert!(said.is_empty(), "{said:?}");
        assert_eq!(load_serves(&roots, revision), ["ours"]);

        // Without it: the file of the generation does not read, for both.
        std::fs::remove_file(
            roots
                .state
                .path
                .join(blocklist_sources::DIRECTORY)
                .join("ours.body"),
        )
        .unwrap();
        let damage = |said: &str| {
            said.starts_with(&format!(
                "tadoru blocklist: the file blocklists/ours.txt of revision {revision} does not \
                 read: "
            )) && said
                .ends_with("So ours serves nothing of what is stored for it until the file reads")
        };
        let (rows, said) = offline_rows(&roots).unwrap();
        assert_eq!((rows[0].state.as_str(), rows[0].rules), ("empty", None));
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(damage(&said[0]), "{said:?}");
        assert!(load_serves(&roots, revision).is_empty());

        // A hand edit of the checkout beside the damage.
        std::fs::write(roots.config.path.join("blocklists/ours.txt"), four("f")).unwrap();
        let (_, said) = offline_rows(&roots).unwrap();
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(
            said[0],
            format!(
                "tadoru blocklist: ours: a hand edit of blocklists/ours.txt is waiting, and the \
                 next start judges it. Its row is what revision {revision} serves"
            )
        );
        assert!(damage(&said[1]), "{said:?}");
    }

    /// A link in the checkout in place of a list file, or of its directory, is a hand edit that
    /// waits for the next start, and no fault of the running revision (review LS2-C3-001). The
    /// status still reads the `blocking.toml` of the revision, gives the row of the revision, and
    /// prints the line of the waiting edit. Break: check the paths of the revision against the
    /// checkout, or take a link as no edit.
    #[test]
    fn the_status_takes_a_link_in_the_checkout_as_a_waiting_edit() {
        let (dir, roots) = adopted();
        submitted(
            &roots,
            config::blocking::FILE,
            "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
        );
        let revision = listed(&roots, "blocklists/ours.txt", &four("d"));
        let id = blocklist::SourceId::new("ours").unwrap();
        pass_over_offline(&roots, &id, None).unwrap();
        let line = format!(
            "tadoru blocklist: ours: a hand edit of blocklists/ours.txt is waiting, and the next \
             start judges it. Its row is what revision {revision} serves"
        );
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("ours.txt"), four("d")).unwrap();
        let directory = roots.config.path.join("blocklists");
        let checkout = directory.join("ours.txt");

        // The file itself.
        std::fs::remove_file(&checkout).unwrap();
        std::os::unix::fs::symlink(elsewhere.join("ours.txt"), &checkout).unwrap();
        let (rows, said) = offline_rows(&roots).unwrap();
        assert_eq!((rows[0].state.as_str(), rows[0].rules), ("ok", Some(4)));
        assert_eq!(said, std::slice::from_ref(&line));
        std::fs::remove_file(&checkout).unwrap();
        std::fs::write(&checkout, four("d")).unwrap();
        assert!(offline_rows(&roots).unwrap().1.is_empty());

        // Its directory.
        std::fs::rename(&directory, dir.path().join("moved")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &directory).unwrap();
        let (rows, said) = offline_rows(&roots).unwrap();
        assert_eq!((rows[0].state.as_str(), rows[0].rules), ("ok", Some(4)));
        assert_eq!(said, [line]);
    }

    /// A row of the running server carries its action into the lines, and a row without one, from
    /// a server of before, prints no action line. Break: read the action from another field, or
    /// print the line where the row has none.
    #[test]
    fn a_row_of_the_server_carries_its_action() {
        let row = serde_json::json!({
            "id": "fixes",
            "origin": "https://lists.example.com/a",
            "action": "allow",
            "state": "ok",
            "serving": {"rules": 5, "bytes": 10},
        });
        let reported = reported_from(&row).unwrap();
        assert_eq!(reported.action.as_deref(), Some("allow"));
        assert_eq!(reported.rules, Some(5));
        assert!(
            source_block(&reported).contains(
                "  from     https://lists.example.com/a\n  action   allow\n  serving  5 rules, \
                 10 bytes\n"
            ),
            "{}",
            source_block(&reported)
        );

        let mut older = row;
        older.as_object_mut().unwrap().remove("action");
        let reported = reported_from(&older).unwrap();
        assert_eq!(reported.action, None);
        assert!(
            source_block(&reported)
                .contains("  from     https://lists.example.com/a\n  serving  5 rules, 10 bytes\n"),
            "{}",
            source_block(&reported)
        );
    }

    /// An export reads back in, which is the round trip an operator relies on.
    #[test]
    fn an_export_reads_back_in() {
        let (dir, roots) = adopted();
        let file = roots.config.path.join(config::blocking::FILE);
        applied(
            &roots,
            "[[allow]]\nname = \"b.example.com\"\nnote = \"a reason\"\n\n[[allow]]\nname = \
             \"a.example.net\"\n\n[[block]]\nname = \"c.example.org\"\n",
        );

        // What `export` writes, without capturing standard output: the same text the command
        // prints, built the same way.
        let exported = exported(&roots, Which::Allow).unwrap();
        assert_eq!(
            exported, "a.example.net\n# a reason\nb.example.com\n",
            "sorted, one name per line, with a note as a comment above it"
        );

        // Into an empty configuration, and the names compare equal. The note is a comment,
        // so it does not come back, which `manual/blocking.md` says.
        let (_other, empty) = adopted();
        let list = dir.path().join("exported.txt");
        std::fs::write(&list, &exported).unwrap();
        import(&empty, Place::Allow, list.to_str().unwrap()).unwrap();

        let there = config::blocking::Blocking::read(&file).unwrap();
        let back =
            config::blocking::Blocking::read(&empty.config.path.join(config::blocking::FILE))
                .unwrap();
        let names = |blocking: &config::blocking::Blocking| -> Vec<String> {
            let mut names: Vec<String> = blocking
                .allows()
                .iter()
                .map(|entry| blocklist::text_of(entry.name().encoded()))
                .collect();
            names.sort();
            names
        };
        assert_eq!(names(&there), names(&back));
        assert!(
            back.allows().iter().all(|entry| entry.note().is_none()),
            "a note is a comment on the way out and stays one on the way in"
        );
        assert!(back.blocks().is_empty(), "the block list was not exported");
    }

    /// An archive whose pointer names a revision its own command log does not record is
    /// refused before anything is replaced. A start verifies the generation it serves
    /// against that record, so restoring one of these would replace a working
    /// installation with one that cannot start, and the mark would stay. Found by review.
    #[test]
    fn an_archive_whose_generation_has_no_record_is_refused() {
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        let what = state::backup::What {
            carry: state::backup::Carry::Everything,
            state_root: roots.state.path.clone(),
            telemetry: false,
            passphrase: None,
            revision: 1,
            version: String::from("0.1.0"),
            witness: false,
        };
        state::backup::write(&what, &archive).unwrap();

        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        // The pointer names a revision nothing recorded. The manifest still matches every
        // file, so the checksums pass and this is the check that has to catch it.
        std::fs::write(
            staged
                .directory
                .path()
                .join("state")
                .join("generations")
                .join("current"),
            "7\n",
        )
        .unwrap();

        let refused = usable(&staged).expect_err("that archive cannot be served");
        assert!(refused.contains("revision 7"), "{refused}");
        assert!(refused.contains("Nothing was written"), "{refused}");
    }

    /// An archive whose generation holds two files that disagree is refused here.
    ///
    /// Every file in it reads on its own, so the per-file check passes. The group names a
    /// source `blocking.toml` does not define, which the write path refuses. Without this
    /// check the restore replaces the whole state root and then cannot record its own
    /// revision, which leaves the unfinished mark behind. Found by review.
    #[test]
    fn an_archive_whose_generation_files_disagree_is_refused() {
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        let what = state::backup::What {
            carry: state::backup::Carry::Everything,
            state_root: roots.state.path.clone(),
            telemetry: false,
            passphrase: None,
            revision: 1,
            version: String::from("0.1.0"),
            witness: false,
        };
        state::backup::write(&what, &archive).unwrap();

        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        let generation = staged
            .directory
            .path()
            .join("state")
            .join("generations")
            .join("1");
        std::fs::write(
            generation.join(config::blocking::FILE),
            "[[source]]\nid = \"ads\"\nurl = \"https://example.com/l\"\n",
        )
        .unwrap();
        std::fs::write(
            generation.join(config::clients::FILE),
            "[[group]]\nname = \"kids\"\nsources = [\"add\"]\n",
        )
        .unwrap();

        let refused = usable(&staged).expect_err("that archive cannot be served");
        assert!(refused.contains("group.kids.sources"), "{refused}");
        assert!(refused.contains("nothing was replaced"), "{refused}");
    }

    /// An archive whose master file does not read is refused before anything is replaced.
    ///
    /// A zone is two files, and a generation carries them under `zones/<zone-id>/`. The first
    /// version of this check looked at `*.toml` only and keyed each set by the file's name, so
    /// `records.zone` was never read and `zone.toml` arrived as a set of one file. An archive
    /// holding a master file this build cannot read replaced a working installation, and the
    /// server it left could not start. Review found it.
    #[test]
    fn an_archive_whose_zone_does_not_read_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| Decided {
            path: dir.path().join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        // A good zone, adopted with the rest of the config root, so the generation carries both
        // of its files and the archive carries the generation.
        let zone = roots.config.path.join("zones").join("home-arpa");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("zone.toml"), "name = \"home.arpa\"\n").unwrap();
        std::fs::write(
            zone.join("records.zone"),
            "$TTL 300\n\
             @  IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
             @  IN NS  ns.home.arpa.\n\
             ns IN A   192.168.1.2\n",
        )
        .unwrap();
        let manager = ConfigManager::open(&roots).unwrap();
        manager.adopt(100).unwrap();

        let archive = dir.path().join("backup.tar.gz");
        let what = state::backup::What {
            carry: state::backup::Carry::Everything,
            state_root: roots.state.path.clone(),
            telemetry: false,
            passphrase: None,
            revision: 1,
            version: String::from("0.1.0"),
            witness: false,
        };
        state::backup::write(&what, &archive).unwrap();

        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        let records = staged
            .directory
            .path()
            .join("state")
            .join("generations")
            .join("1")
            .join("zones")
            .join("home-arpa")
            .join("records.zone");
        assert!(records.is_file(), "the archive carries the master file");
        std::fs::write(
            &records,
            "$TTL 300\n\
             @  IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
             @  IN NS  ns.home.arpa.\n\
             ns IN A   not-an-address\n",
        )
        .unwrap();

        let refused = usable(&staged).expect_err("that archive cannot be served");
        assert!(refused.contains("not-an-address"), "{refused}");
        assert!(refused.contains("nothing was replaced"), "{refused}");
    }

    /// An archive holding a generation the write path would refuse, in the two ways that are not
    /// about one file's content: a tree too deep, and a file this build parses that is not text.
    ///
    /// Both reach the same end without this. The restore replaces the state root, the server
    /// starts on defaults or refuses to start, and the mark the restore wrote stays behind.
    #[test]
    fn an_archive_whose_generation_breaks_a_set_rule_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| Decided {
            path: dir.path().join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        let manager = ConfigManager::open(&roots).unwrap();
        manager.adopt(100).unwrap();

        let archive = dir.path().join("backup.tar.gz");
        let what = state::backup::What {
            carry: state::backup::Carry::Everything,
            state_root: roots.state.path.clone(),
            telemetry: false,
            passphrase: None,
            revision: 1,
            version: String::from("0.1.0"),
            witness: false,
        };
        state::backup::write(&what, &archive).unwrap();

        // Not text, and a file this build parses. A version of this skipped it, and `check_set`
        // then read the defaults for a file that is in the archive and damaged.
        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        let generation = staged
            .directory
            .path()
            .join("state")
            .join("generations")
            .join("1");
        std::fs::write(generation.join("blocking.toml"), [0x80, 0x00, 0xff]).unwrap();
        let refused = usable(&staged).expect_err("a damaged blocking.toml");
        assert!(refused.contains("blocking.toml"), "{refused}");
        assert!(refused.contains("is not text"), "{refused}");

        // Deeper than a config root goes. The walk over a config root stops at four, so this
        // generation commits nothing after the restore.
        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        let generation = staged
            .directory
            .path()
            .join("state")
            .join("generations")
            .join("1");
        let deep = generation.join("a").join("b").join("c").join("d");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("notes.txt"), "too deep\n").unwrap();
        let refused = usable(&staged).expect_err("a tree too deep");
        assert!(refused.contains("directories deep"), "{refused}");
        assert!(refused.contains("nothing was replaced"), "{refused}");

        // A stray file under `zones/` that is not text. The write path refuses the path before it
        // reads anything, and this read the bytes first: not text, so skipped, so never judged.
        // Review found it.
        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        let zone = staged
            .directory
            .path()
            .join("state")
            .join("generations")
            .join("1")
            .join("zones")
            .join("home-arpa");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("junk"), [0x80, 0x00, 0xff]).unwrap();
        let refused = usable(&staged).expect_err("a stray file in a zone");
        assert!(refused.contains("junk"), "{refused}");
        assert!(refused.contains("nothing was replaced"), "{refused}");

        // A generation holding nothing this build reads. Every file was skipped, so the
        // generation never reached the check for the two files every configuration has, and an
        // archive of one picture passed. Review found it.
        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        let generation = staged
            .directory
            .path()
            .join("state")
            .join("generations")
            .join("1");
        std::fs::remove_dir_all(&generation).unwrap();
        std::fs::create_dir_all(&generation).unwrap();
        std::fs::write(generation.join("picture.png"), [0x89, 0x50, 0x4e, 0x47]).unwrap();
        let refused = usable(&staged).expect_err("a generation of one picture");
        assert!(
            refused.contains(config::ConfigFile::Node.name()),
            "{refused}"
        );
        assert!(refused.contains("nothing was replaced"), "{refused}");
    }

    /// A restore takes a generation with a list file of 16 MiB under `blocklists/`, and refuses the
    /// same archive where the list holds one byte more, before it replaces anything (ADR-337). The
    /// bound is the one of the walk and of a command, so a restored config root is one that the
    /// next pass reads.
    #[test]
    fn a_restore_takes_a_list_file_at_its_bound_and_not_past_it() {
        let (dir, roots) = adopted();
        let list = "#".repeat(usize::try_from(config::MAX_LIST_FILE_BYTES).unwrap());
        let revision = {
            let manager = open(&roots).unwrap();
            let created = config::Command {
                id: config::CommandId::new("list").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                revision: None,
                payload: Payload::CreateFile {
                    path: PathBuf::from("blocklists/ours.txt"),
                    content: list,
                },
            };
            manager.submit(created, 200).unwrap().revision
        };
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();

        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        usable(&staged).expect("a list file at its bound");

        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        let file = staged
            .directory
            .path()
            .join("state")
            .join("generations")
            .join(revision.to_string())
            .join("blocklists")
            .join("ours.txt");
        {
            use std::io::Write as _;
            let mut grown = std::fs::OpenOptions::new()
                .append(true)
                .open(&file)
                .unwrap();
            grown.write_all(b"#").unwrap();
        }
        let refused = usable(&staged).expect_err("a list file one byte past its bound");
        let limit = config::MAX_LIST_FILE_BYTES;
        assert!(
            refused.contains(&format!("one list file holds {limit}")),
            "{refused}"
        );
        assert!(refused.contains("nothing was replaced"), "{refused}");
    }

    /// A file called `zone.toml` outside `zones/` is a note, on the restore path as well.
    ///
    /// `config::check_file` reads the name, so it parsed any `zone.toml` as a zone's metadata,
    /// while the write path reads a top-level `zone.toml` as an ordinary file and carries it. So
    /// a backup the server itself wrote could not be restored. Review found it.
    #[test]
    fn an_archive_holding_a_note_called_zone_toml_is_restorable() {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| Decided {
            path: dir.path().join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        // In the config root before the first generation, so the generation carries it and its
        // record matches. Not zone metadata at all, and not TOML either.
        std::fs::write(
            roots.config.path.join("zone.toml"),
            "notes about the zone\n",
        )
        .unwrap();
        let manager = ConfigManager::open(&roots).unwrap();
        manager.adopt(100).unwrap();

        let archive = dir.path().join("backup.tar.gz");
        let what = state::backup::What {
            carry: state::backup::Carry::Everything,
            state_root: roots.state.path.clone(),
            telemetry: false,
            passphrase: None,
            revision: 1,
            version: String::from("0.1.0"),
            witness: false,
        };
        state::backup::write(&what, &archive).unwrap();

        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        assert!(
            staged
                .directory
                .path()
                .join("state/generations/1/zone.toml")
                .is_file(),
            "the note is in the generation this checks"
        );
        usable(&staged).expect("a note called zone.toml");
    }

    /// A script that stands in for `$EDITOR`, writing `text` into whatever file
    /// it is given.
    fn editor_writing(dir: &Path, text: &str) -> PathBuf {
        let path = dir.join(format!("editor-{}.sh", text.len()));
        std::fs::write(&path, format!("#!/bin/sh\nprintf '%s' '{text}' > \"$1\"\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    /// A setting's value as `show` prints it.
    fn shown(roots: &Roots, setting: &str) -> String {
        let generations = config::Generations::new(&roots.state.path);
        let revision = generations.current().unwrap().unwrap();
        let files = generations.files(revision).unwrap();
        let (stem, key) = setting.split_once('.').unwrap();
        let name = format!("{stem}.toml");
        let (contents, _) = files.get(&PathBuf::from(&name)).unwrap();
        config::setting_of(&name, &String::from_utf8_lossy(contents), key).unwrap()
    }

    /// A broken file names the file, the setting and the problem, and changes
    /// nothing. This is the one that runs in a pipeline before a deployment.
    #[test]
    fn validate_says_what_is_wrong_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("server.toml");
        std::fs::write(&file, "max_retries = 900\n").unwrap();

        let problem = validate(&file, &Roots::platform_defaults(), false, false)
            .problem()
            .expect("900 is outside the range");
        assert!(problem.contains("max_retries"), "{problem}");
        assert!(problem.contains("server.toml"), "{problem}");
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "max_retries = 900\n",
            "it changed the file it was asked to check"
        );

        std::fs::write(&file, "max_retries = 3\n").unwrap();
        assert!(
            validate(&file, &Roots::platform_defaults(), false, false)
                .problem()
                .is_none(),
            "3 is inside the range"
        );
    }

    /// A file this build does not check is refused rather than called valid.
    ///
    /// This reverses what this test asserted before. The write path still carries a file
    /// this crate does not read, and a zone file belongs to the zone engine. But
    /// `validate` answers one question, "is this file valid?", and answering "valid"
    /// about a file nothing looked at is a false pass in the deployment pipeline this
    /// command is for. A renamed copy, `server.toml.new`, was the case that found it.
    /// Found by review.
    #[test]
    fn validate_refuses_a_file_it_does_not_know() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("notes.txt");
        std::fs::write(&file, "this is not TOML at all: [[[\n").unwrap();
        let problem = validate(&file, &Roots::platform_defaults(), false, false)
            .problem()
            .unwrap_or_default();
        assert!(
            problem.contains("server.toml"),
            "the refusal has to name the files this build checks: {problem}"
        );

        // The same file under a name this build knows is checked, and fails on content.
        let named = dir.path().join("server.toml");
        std::fs::write(&named, "this is not TOML at all: [[[\n").unwrap();
        assert!(
            validate(&named, &Roots::platform_defaults(), false, false)
                .problem()
                .is_some()
        );
    }

    /// A file this build does not check fails with `--json` too, with its document on standard
    /// output and no word on standard error. It exited 0 once, so a pipeline that read the exit
    /// code passed a file that nothing looked at. The control is a file that passes.
    #[test]
    fn validate_with_json_fails_on_a_file_it_does_not_know() {
        let dir = tempfile::tempdir().unwrap();
        let roots = fake_roots(dir.path());
        let file = dir.path().join("notes.txt");
        std::fs::write(&file, "max_retries = 3\n").unwrap();
        assert!(matches!(
            validate(&file, &roots, true, false),
            Outcome::FailedQuietly
        ));
        let named = dir.path().join("server.toml");
        std::fs::write(&named, "max_retries = 3\n").unwrap();
        assert!(matches!(
            validate(&named, &roots, true, false),
            Outcome::Done
        ));
    }

    /// A server that does not let this user check, 401 or 403, gives no check of the file, so
    /// the file is read alone and the answer says so, for a file that passes and for one that
    /// does not. A refusal of another status stays a failure: that is the control.
    #[test]
    fn validate_reads_alone_when_the_server_does_not_let_this_user_check() {
        for (status, kind) in [
            ("401 Unauthorized", "unauthorized"),
            ("403 Forbidden", "forbidden"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let roots = fake_roots(dir.path());
            let seen = fake_server_of(dir.path(), move |_| {
                problem(status, kind, "this uid is not the server's")
            });
            let file = dir.path().join("server.toml");
            std::fs::write(&file, "max_retries = 3\n").unwrap();
            assert_eq!(
                validate(&file, &roots, false, false).problem(),
                None,
                "{status}"
            );

            std::fs::write(&file, "max_retries = 900\n").unwrap();
            let problem = validate(&file, &roots, false, false)
                .problem()
                .unwrap_or_default();
            assert!(problem.contains("max_retries"), "{status}: {problem}");
            assert!(
                problem.ends_with(&format!(
                    "{} was read alone, because the running server did not let this user check \
                     it: this uid is not the server's",
                    file.display()
                )),
                "{status}: {problem}"
            );
            assert_eq!(seen.lock().unwrap().len(), 2, "{status}");
        }

        let dir = tempfile::tempdir().unwrap();
        let roots = fake_roots(dir.path());
        let _seen = fake_server(dir.path(), |_| {
            problem(
                "409 Conflict",
                "already-refused",
                "this change was refused before",
            )
        });
        let file = dir.path().join("server.toml");
        std::fs::write(&file, "max_retries = 3\n").unwrap();
        let problem = validate(&file, &roots, false, false)
            .problem()
            .unwrap_or_default();
        assert!(problem.contains("The running server refused"), "{problem}");
    }

    /// `--alone` reads the file alone with a server running, and asks it nothing. The control is
    /// the same file without `--alone`, which the server refuses.
    #[test]
    fn validate_alone_asks_no_server() {
        let dir = tempfile::tempdir().unwrap();
        let roots = fake_roots(dir.path());
        let seen = fake_server(dir.path(), |_| {
            problem(
                "422 Unprocessable Entity",
                "invalid-configuration",
                "not for this node",
            )
        });
        let file = dir.path().join("node.toml");
        std::fs::write(&file, "udp_workers = 3\n").unwrap();
        assert!(validate(&file, &roots, false, false).problem().is_some());
        assert_eq!(seen.lock().unwrap().len(), 1);

        assert_eq!(validate(&file, &roots, false, true).problem(), None);
        assert_eq!(validate(&file, &roots, true, true).problem(), None);
        assert_eq!(seen.lock().unwrap().len(), 1, "--alone asked the server");

        std::fs::write(&file, "udp_workers = \"many\"\n").unwrap();
        let problem = validate(&file, &roots, false, true)
            .problem()
            .unwrap_or_default();
        assert!(
            problem.ends_with("was read alone, because --alone asks for that"),
            "{problem}"
        );
    }

    /// A bare name means the config file of that name, the same as `edit` means.
    ///
    /// `tadoru config validate server.toml` outside the config root used to answer "No
    /// such file or directory" while `tadoru config edit server.toml` worked. Found by
    /// the maintainer.
    #[test]
    fn validate_takes_a_name_as_well_as_a_path() {
        let (dir, roots) = adopted();

        // The name alone, with nothing of that name in the current directory.
        assert!(
            validate(Path::new("server.toml"), &roots, false, false)
                .problem()
                .is_none(),
            "a bare name did not reach the config root"
        );

        // A path still means that path, and a bad one says so.
        let missing = dir.path().join("nowhere/server.toml");
        let problem = validate(&missing, &roots, false, false)
            .problem()
            .unwrap_or_default();
        assert!(problem.contains("nowhere"), "{problem}");

        // A name that is nowhere says both places it looked. `blocking.toml` is a file this
        // build writes, so it is taken out of the config root first: what is under test is a
        // name that is in neither place.
        std::fs::remove_file(roots.config.path.join("blocking.toml")).unwrap();
        let problem = validate(Path::new("blocking.toml"), &roots, false, false)
            .problem()
            .unwrap_or_default();
        assert!(
            problem.contains("config root") && problem.contains("blocking.toml"),
            "{problem}"
        );

        // And a file in the current directory still wins, so a pipeline that checks the
        // copy it just wrote is unaffected.
        let here = dir.path().join("server.toml");
        std::fs::write(&here, "max_retries = 99\n").unwrap();
        let problem = validate(&here, &roots, false, false)
            .problem()
            .unwrap_or_default();
        assert!(problem.contains("max_retries"), "{problem}");
    }

    /// A zone validates as a directory, and either file alone says so.
    ///
    /// A zone is the pair: the records are read against the apex `zone.toml` names, and the
    /// directory holding them is the zone's identity. `zone.toml` on its own answered
    /// "valid" at first, which reported nothing about the records, the pair or the id. That
    /// is a false pass in the deployment pipeline this command is for. Review found it.
    #[test]
    fn validate_refuses_half_a_zone_and_names_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        let zone = dir.path().join("zones").join("home-arpa");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("zone.toml"), "name = \"home.arpa\"\n").unwrap();
        std::fs::write(
            zone.join("records.zone"),
            "$TTL 300\n\
             @  IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
             @  IN NS  ns.home.arpa.\n\
             ns IN A   192.168.1.2\n",
        )
        .unwrap();
        let roots = Roots::platform_defaults();

        // The directory is what validates, and it reads both files.
        assert!(
            validate(&zone, &roots, false, false).problem().is_none(),
            "the zone directory is what this command takes"
        );

        // Either file alone is refused, with the directory to pass instead.
        for name in [config::zones::META, config::zones::RECORDS] {
            let problem = validate(&zone.join(name), &roots, false, false)
                .problem()
                .unwrap_or_default();
            assert!(problem.contains("half a zone"), "{name}: {problem}");
            assert!(
                problem.contains(&zone.display().to_string()),
                "{name}: the refusal has to name the directory: {problem}"
            );
        }

        // A directory whose records do not read is refused on the records, not on the pair.
        std::fs::write(
            zone.join("records.zone"),
            "$TTL 300\n\
             @  IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
             @  IN NS  ns.home.arpa.\n\
             ns IN A   not-an-address\n",
        )
        .unwrap();
        let problem = validate(&zone, &roots, false, false)
            .problem()
            .unwrap_or_default();
        assert!(problem.contains("not-an-address"), "{problem}");
    }

    /// A relative path that climbs is refused rather than joined to the config root.
    ///
    /// `found` tries a relative path in the config root, so `../../etc/passwd` reached a
    /// file outside it while the message said the config root. The name a file is read by
    /// decides how it is read, so the two have to agree. Review found it.
    #[test]
    fn validate_refuses_a_relative_path_that_climbs() {
        let (dir, roots) = adopted();

        // A real file outside the config root, reachable by climbing out of it.
        let outside = dir.path().join("server.toml");
        std::fs::write(&outside, "max_retries = 900\n").unwrap();

        let climbing = Path::new("..").join("server.toml");
        let problem = validate(&climbing, &roots, false, false)
            .problem()
            .unwrap_or_default();
        assert!(
            problem.contains("climbs out of the config root"),
            "{problem}"
        );
        assert!(
            !problem.contains("max_retries"),
            "it read the file outside the config root: {problem}"
        );
    }

    /// The body of a request that the fake server kept.
    fn body_of(request: &str) -> &str {
        request
            .find("\r\n\r\n")
            .map_or("", |end| &request[end + 4..])
    }

    /// With a server running, `validate` of `node.toml` sends the whole file to the dry run of
    /// that server as text, with no condition and no key, and the answer of the server decides.
    /// The control is the same file with no server, read alone, which refuses it.
    #[test]
    fn validate_asks_a_running_server_and_takes_its_answer() {
        let dir = tempfile::tempdir().unwrap();
        let roots = fake_roots(dir.path());
        let elsewhere = dir.path().join("new");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let file = elsewhere.join("node.toml");
        // A file that the check of the file alone refuses, so a pass can only be the server's.
        let text = "udp_workers = \"many\"\n";
        std::fs::write(&file, text).unwrap();

        let alone = validate(&file, &roots, false, false)
            .problem()
            .expect("read alone, the file does not parse");
        assert!(
            alone.contains("read alone, because no server answers on")
                && alone.contains(crate::socket::SOCKET),
            "{alone}"
        );

        let seen = fake_server_of(dir.path(), |_| {
            http(
                "200 OK",
                "Content-Type: application/json\r\n",
                r#"{"revision":41,"unchanged":false,"waits_for_restart":["udp_workers"],"results_owed":false}"#,
            )
        });
        assert_eq!(validate(&file, &roots, false, false).problem(), None);
        assert_eq!(validate(&file, &roots, true, false).problem(), None);

        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 2, "{requests:?}");
        let post = requests[0].to_ascii_lowercase();
        assert!(
            post.starts_with("post http://localhost/api/node/check "),
            "{post}"
        );
        assert!(post.contains("content-type: text/plain"), "{post}");
        assert!(!post.contains("if-match"), "{post}");
        assert!(!post.contains("idempotency-key"), "{post}");
        assert_eq!(body_of(&requests[0]), text);

        // `server.toml` goes to its own route.
        let server = elsewhere.join("server.toml");
        std::fs::write(&server, "max_retries = 3\n").unwrap();
        assert_eq!(validate(&server, &roots, false, false).problem(), None);
        let requests = seen.lock().unwrap().clone();
        assert!(
            requests[2]
                .to_ascii_lowercase()
                .starts_with("post http://localhost/api/server/check "),
            "{requests:?}"
        );
    }

    /// A refusal of the running server is a failure, though the file alone reads, and it names
    /// the file that was sent, not the server's own file. The control is the same file with no
    /// server, which passes.
    #[test]
    fn validate_fails_on_a_refusal_of_the_running_server() {
        let dir = tempfile::tempdir().unwrap();
        let roots = fake_roots(dir.path());
        let file = dir.path().join("server.toml");
        std::fs::write(&file, "max_retries = 3\n").unwrap();
        assert_eq!(validate(&file, &roots, false, false).problem(), None);

        let _seen = fake_server_of(dir.path(), |_| {
            http(
                "422 Unprocessable Entity",
                "Content-Type: application/problem+json\r\n",
                r#"{"type":"/problems/invalid-configuration","title":"t","detail":"a forward points at this node","file":"/var/lib/tadoru/config/server.toml","setting":"forward","line":1,"results_owed":true}"#,
            )
        });
        let problem = validate(&file, &roots, false, false)
            .problem()
            .expect("the server refused it");
        let expected = format!(
            "{}, setting forward, line 1: a forward points at this node\nThe running server \
             refused {} as its save would. This answer is provisional: a zone owes the result \
             of a change of its records, and the save settles that first, which can change the \
             answer",
            file.display(),
            file.display()
        );
        assert_eq!(problem, expected);
        // The JSON form fails too, with its document on standard output.
        assert_eq!(
            validate(&file, &roots, true, false).problem(),
            Some(String::new())
        );
    }

    /// An answer of the fake server as the socket client reads it.
    fn answer_of(status: u16, body: &str) -> crate::socket::Answer {
        crate::socket::Answer {
            status,
            tag: None,
            retry_after: None,
            body: body.to_string(),
        }
    }

    /// A 5xx did not check the file: a server that is stopping, busy, or a check that did not
    /// finish. It fails, and says that the file was not checked rather than that it is invalid,
    /// in the text and in the JSON. The control is a 4xx, which is a refusal of the file.
    #[test]
    fn validate_fails_when_the_server_will_not_check_now() {
        let dir = tempfile::tempdir().unwrap();
        let roots = fake_roots(dir.path());
        let file = dir.path().join("server.toml");
        std::fs::write(&file, "max_retries = 3\n").unwrap();
        let _seen = fake_server(dir.path(), |_| {
            problem(
                "503 Service Unavailable",
                "stopping",
                "the server is stopping",
            )
        });
        let problem = validate(&file, &roots, false, false)
            .problem()
            .unwrap_or_default();
        assert_eq!(
            problem,
            format!(
                "The running server did not check {}: the server is stopping",
                file.display()
            )
        );
        assert!(matches!(
            validate(&file, &roots, true, false),
            Outcome::FailedQuietly
        ));

        for (status, kind) in [
            (503, "still-checking"),
            (503, "too-many-changes"),
            (500, "internal"),
        ] {
            let body = format!(r#"{{"type":"/problems/{kind}","title":"t","detail":"not now"}}"#);
            let said = super::server_said(&file, &answer_of(status, &body));
            assert_eq!(
                said.document,
                serde_json::json!({
                    "file": file.display().to_string(), "checked": false, "checked_by": "server",
                    "status": status, "type": format!("/problems/{kind}"), "problem": "not now",
                }),
                "{kind}"
            );
            assert!(said.text.is_err(), "{kind}");
        }
        let refused = super::server_said(
            &file,
            &answer_of(
                409,
                r#"{"type":"/problems/already-refused","detail":"refused before"}"#,
            ),
        );
        assert_eq!(refused.document["valid"], false);
        assert!(refused.document.get("checked").is_none());
    }

    /// The JSON of a refusal of the server names the path that was sent, with the status, the
    /// type and `results_owed`. The JSON of a file read alone after a 401 says who read it and
    /// why.
    #[test]
    fn the_json_of_a_refusal_and_of_a_fallback_say_what_happened() {
        let file = Path::new("./new/server.toml");
        let said = super::server_said(
            file,
            &answer_of(
                422,
                r#"{"type":"/problems/invalid-configuration","detail":"900 is outside 0 to 10","file":"/var/lib/tadoru/config/server.toml","setting":"max_retries","line":1,"results_owed":true}"#,
            ),
        );
        assert_eq!(
            said.document,
            serde_json::json!({
                "file": "./new/server.toml", "valid": false, "checked_by": "server", "status": 422,
                "type": "/problems/invalid-configuration", "results_owed": true,
                "problem": "./new/server.toml, setting max_retries, line 1: 900 is outside 0 to 10",
            })
        );

        let reason = Alone::NotLetIn(String::from("no credential")).reason();
        let passed: serde_json::Value =
            serde_json::from_str(&super::alone_json("server.toml", &reason, None)).unwrap();
        assert_eq!(
            passed,
            serde_json::json!({
                "file": "server.toml", "valid": true, "checked_by": "file",
                "read_alone": "the running server did not let this user check it: no credential",
            })
        );
        let failed: serde_json::Value = serde_json::from_str(&super::alone_json(
            "server.toml",
            &reason,
            Some("max_retries is out of range"),
        ))
        .unwrap();
        assert_eq!(failed["valid"], false);
        assert_eq!(failed["problem"], "max_retries is out of range");
        assert_eq!(failed["checked_by"], "file");
    }

    /// A 2xx without a `CheckedChange` says nothing about the file, so it fails, and `--json`
    /// still prints one document.
    #[test]
    fn a_pass_without_an_answer_of_a_check_fails() {
        let dir = tempfile::tempdir().unwrap();
        let roots = fake_roots(dir.path());
        let file = dir.path().join("server.toml");
        std::fs::write(&file, "max_retries = 3\n").unwrap();
        let _seen = fake_server(dir.path(), |_| http("200 OK", "", "fine"));
        assert!(matches!(
            validate(&file, &roots, true, false),
            Outcome::FailedQuietly
        ));
        let said = super::server_said(&file, &answer_of(200, "fine"));
        assert_eq!(said.document["valid"], false);
        assert_eq!(said.document["checked_by"], "server");
        assert_eq!(said.document["status"], 200);
        assert!(
            said.document["problem"]
                .as_str()
                .is_some_and(|problem| problem.ends_with("valid: fine")),
            "{}",
            said.document
        );
    }

    /// A server from before the dry run answers its 404 `not-found` or a 405, so the file is read
    /// alone and the answer says why. The control is the 404 `file-missing` of the check itself,
    /// which stays a failure.
    #[test]
    fn validate_reads_alone_when_the_server_has_no_dry_run() {
        for (status, kind) in [
            ("404 Not Found", "not-found"),
            ("405 Method Not Allowed", "method-not-allowed"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let roots = fake_roots(dir.path());
            let _seen = fake_server_of(dir.path(), move |_| {
                problem(status, kind, "this server serves no POST /api/server/check")
            });
            let file = dir.path().join("server.toml");
            std::fs::write(&file, "max_retries = 3\n").unwrap();
            assert_eq!(
                validate(&file, &roots, false, false).problem(),
                None,
                "{status}"
            );
            std::fs::write(&file, "max_retries = 900\n").unwrap();
            let problem = validate(&file, &roots, false, false)
                .problem()
                .unwrap_or_default();
            assert!(
                problem.contains(
                    "was read alone, because the running server has no dry run of this file"
                ),
                "{status}: {problem}"
            );
        }

        let dir = tempfile::tempdir().unwrap();
        let roots = fake_roots(dir.path());
        let _seen = fake_server(dir.path(), |_| {
            problem("404 Not Found", "file-missing", "zones/lab is not there")
        });
        let file = dir.path().join("server.toml");
        std::fs::write(&file, "max_retries = 3\n").unwrap();
        let problem = validate(&file, &roots, false, false)
            .problem()
            .unwrap_or_default();
        assert!(problem.contains("The running server refused"), "{problem}");
    }

    /// A socket that cannot be reached, a path too long for a socket address, reads the file
    /// alone and names the reason.
    #[test]
    fn validate_reads_alone_when_the_socket_cannot_be_reached() {
        let dir = tempfile::tempdir().unwrap();
        let mut roots = fake_roots(dir.path());
        roots.runtime.path = dir.path().join("r".repeat(200));
        let file = dir.path().join("server.toml");
        std::fs::write(&file, "max_retries = 900\n").unwrap();
        let problem = validate(&file, &roots, false, false)
            .problem()
            .unwrap_or_default();
        assert!(problem.contains("max_retries"), "{problem}");
        assert!(
            problem.contains("was read alone, because the running server could not be asked: ")
                && problem.contains("cannot tell whether a server is answering here"),
            "{problem}"
        );
    }

    /// A socket file that nobody listens on, left by a server that stopped, or a regular file
    /// of that name, reads the file alone and names the reason.
    #[test]
    fn validate_reads_alone_beside_a_stale_socket() {
        let dir = tempfile::tempdir().unwrap();
        let roots = fake_roots(dir.path());
        let socket = dir.path().join(crate::socket::SOCKET);
        blocklist_import::stale_socket(&socket);
        assert!(socket.exists());
        let file = dir.path().join("server.toml");
        std::fs::write(&file, "max_retries = 900\n").unwrap();
        let problem = validate(&file, &roots, false, false)
            .problem()
            .unwrap_or_default();
        assert!(
            problem.ends_with(&format!(
                "was read alone, because no server answers on {}",
                socket.display()
            )),
            "{problem}"
        );

        std::fs::remove_file(&socket).unwrap();
        std::fs::write(&socket, b"not a socket").unwrap();
        let problem = validate(&file, &roots, false, false)
            .problem()
            .unwrap_or_default();
        assert!(problem.contains("max_retries"), "{problem}");
        // `ECONNREFUSED` or `ENOTSOCK`, by the platform: no server, or one that cannot be asked.
        assert!(
            problem.contains(&format!(
                "read alone, because no server answers on {}",
                socket.display()
            )) || problem.contains("read alone, because the running server could not be asked"),
            "{problem}"
        );
    }

    /// A server that takes the connection and gives no answer gave no check, so the file is
    /// read alone and the answer says why.
    #[test]
    fn validate_reads_alone_when_the_server_gives_no_answer() {
        let dir = tempfile::tempdir().unwrap();
        let roots = fake_roots(dir.path());
        let file = dir.path().join("server.toml");
        std::fs::write(&file, "max_retries = 900\n").unwrap();
        let seen = fake_server_of(dir.path(), |_| String::new());
        let problem = validate(&file, &roots, false, false)
            .problem()
            .unwrap_or_default();
        assert!(problem.contains("max_retries"), "{problem}");
        assert!(
            problem.contains("was read alone, because the running server could not be asked"),
            "{problem}"
        );
        assert_eq!(seen.lock().unwrap().len(), 1, "it did not ask");
    }

    /// What a running server has no dry run of, a zone, is read alone, and the server is not
    /// asked. Since 10.05 every single file that `validate` reads has a dry run.
    #[test]
    fn validate_reads_a_file_the_server_does_not_check_alone() {
        let dir = tempfile::tempdir().unwrap();
        let roots = fake_roots(dir.path());
        let seen = fake_server(dir.path(), |_| {
            http(
                "200 OK",
                "",
                r#"{"unchanged":false,"waits_for_restart":[],"results_owed":false}"#,
            )
        });
        let zone = dir.path().join("lab");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("zone.toml"), "this is not toml [[[\n").unwrap();
        let problem = validate(&zone, &roots, false, false)
            .problem()
            .unwrap_or_default();
        assert!(
            problem.contains(
                "was read alone, because a running server checks node.toml, server.toml, \
                 blocking.toml and clients.toml over its socket, and not a zone"
            ),
            "{problem}"
        );
        assert!(seen.lock().unwrap().is_empty());
    }

    /// The lines of a pass name the revision, what the save would make, the settings that wait
    /// for a restart, an answer that a zone can change, and the bind that a check does not see.
    #[test]
    fn a_pass_of_the_server_says_what_the_save_would_do() {
        let passed = serde_json::json!({
            "revision": 41, "unchanged": false, "waits_for_restart": ["udp_workers", "tcp_workers"],
            "results_owed": true,
        });
        assert_eq!(
            super::passed_lines("node.toml", &passed),
            [
                "node.toml: valid. The running server checked it against revision 41",
                "Applied, these wait for a restart: udp_workers, tcp_workers",
                "This answer is provisional: a zone owes the result of a change of its records, \
                 and the save settles that first, which can change the answer",
                "The check binds no listener, so a port in use, or a port that the server may \
                 not take, is refused only when the change is applied",
            ]
        );
        let unchanged = serde_json::json!({
            "revision": 7, "unchanged": true, "waits_for_restart": [], "results_owed": false,
        });
        assert_eq!(
            super::passed_lines("server.toml", &unchanged),
            [
                "server.toml: valid. The running server checked it against revision 7",
                "Revision 7 runs this already, so applying it makes no revision",
                "The check binds no listener, so a port in use, or a port that the server may \
                 not take, is refused only when the change is applied",
            ]
        );
        let repeated = serde_json::json!({
            "revision": 9, "unchanged": true, "command": "api-1f", "waits_for_restart": [],
            "results_owed": false,
        });
        assert_eq!(
            super::passed_lines("server.toml", &repeated)[1],
            "Revision 9 holds this change already, as command api-1f, so applying it makes no \
             revision"
        );
        assert_eq!(
            super::passed_json("server.toml", &passed),
            serde_json::json!({
                "file": "server.toml", "valid": true, "checked_by": "server",
                "listeners_bound": false, "revision": 41, "unchanged": false,
                "waits_for_restart": ["udp_workers", "tcp_workers"], "results_owed": true,
            })
        );
    }

    /// A setting nobody wrote still prints the value the server is using, because
    /// it comes from the checked configuration and not from the text.
    #[test]
    fn show_prints_a_default_that_nobody_wrote() {
        let (_dir, roots) = adopted();
        show(&roots, Some("server.max_retries"), false).unwrap();
        assert_eq!(shown(&roots, "server.max_retries"), "2");
        assert_eq!(shown(&roots, "node.udp_workers"), "0");
    }

    /// A setting that is not there says so rather than printing nothing.
    #[test]
    fn show_refuses_a_setting_that_does_not_exist() {
        let (_dir, roots) = adopted();
        let problem = show(&roots, Some("server.nonsense"), false).expect_err("no such setting");
        assert!(problem.contains("nonsense"), "{problem}");

        let problem = show(&roots, Some("nofile.thing"), false).expect_err("no such file");
        assert!(problem.contains("nofile.toml"), "{problem}");

        let problem = show(&roots, Some("nodots"), false).expect_err("not a setting");
        assert!(problem.contains("<file>.<setting>"), "{problem}");
    }

    /// `config apply` and `config edit` of a name that the walk of the config root skips are
    /// refused with the words of the write path, with the server stopped, before a revision number
    /// is spent: the running revision stays 1 and the next change is revision 2. The file and the
    /// editor are not asked for, so neither a missing file nor a missing `$EDITOR` comes first.
    #[test]
    fn apply_and_edit_refuse_a_name_the_walk_skips() {
        let (dir, roots) = adopted();
        // A file that is not there: the name is refused before the file is read.
        let file = dir.path().join("no-such-file");
        let skipped = ConfigCommand::Apply {
            file: file.to_str().unwrap().to_string(),
            as_file: Some(String::from("notes~")),
        };
        assert_eq!(
            outcome_of(skipped, &roots).problem().unwrap(),
            format!(
                "{}, setting payload: has a name that ends with `~`, and the walk of the config \
                 root skips such a name, so a command cannot write this path. Choose another name",
                roots.config.path.join("notes~").display()
            )
        );
        let edit = ConfigCommand::Edit {
            file: String::from(".server.toml"),
        };
        let refused = outcome_of(edit, &roots).problem().unwrap();
        assert!(refused.contains("starts with `.`"), "{refused}");
        let server = dir.path().join("server.toml");
        std::fs::write(&server, "# after\n").unwrap();
        apply(&roots, server.to_str().unwrap(), None).unwrap();
        let manager = ConfigManager::open(&roots).unwrap();
        assert_eq!(manager.generations().current().unwrap(), Some(2));
    }

    /// A file goes in as a command, so it gets a revision and an audit row with
    /// origin `api`. Nothing writes a config file directly.
    #[test]
    fn apply_goes_through_the_write_path() {
        let (dir, roots) = adopted();
        let file = dir.path().join("server.toml");
        std::fs::write(&file, "# through the command line\nmax_retries = 6\n").unwrap();

        apply(&roots, file.to_str().unwrap(), None).unwrap();

        assert_eq!(shown(&roots, "server.max_retries"), "6");
        let manager = ConfigManager::open(&roots).unwrap();
        let audit = manager.audit(0, 10).unwrap();
        assert!(
            audit
                .iter()
                .any(|row| row.origin.label() == "api" && row.revision == Some(2)),
            "the change is not in the audit log as an api change: {audit:?}"
        );
    }

    /// An offline apply refuses a `[[forward]]` pointing at this machine's own listener.
    ///
    /// The command line writes a revision while the server is stopped, so it carries the refusals
    /// that belong to this node. Without them the revision became current and the next start refused
    /// it, after the command line had already said the change went through. Review found that
    /// (`04-blocking-and-first-deploy/12-reverse-forwarding.md`).
    ///
    /// This drives `apply`, so it proves the preflight is installed rather than that the check
    /// works. `config::cross_file` is where the check itself is tested.
    #[test]
    fn an_offline_apply_refuses_a_forward_that_points_at_this_node() {
        let (dir, roots) = adopted();
        let listener = shown(&roots, "node.listen");
        // The default is a list of one, written the way TOML writes it.
        let mine = listener.trim_matches(|c| c == '[' || c == ']' || c == '"');

        let file = dir.path().join("server.toml");
        std::fs::write(
            &file,
            format!("[[forward]]\nsuffix = \"home.lan\"\nto = [\"{mine}\"]\n"),
        )
        .unwrap();
        let refused = apply(&roots, file.to_str().unwrap(), None)
            .expect_err("that destination is this server's own listener");
        assert!(refused.contains(mine), "{refused}");
        assert!(refused.contains("home.lan"), "{refused}");

        // Nothing was published, so the revision the pointer names has no forward in it.
        assert_eq!(shown(&roots, "server.forward"), "[]");

        // The same suffix pointed somewhere else goes through.
        std::fs::write(
            &file,
            "[[forward]]\nsuffix = \"home.lan\"\nto = [\"192.168.1.1\"]\n",
        )
        .unwrap();
        apply(&roots, file.to_str().unwrap(), None).expect("a destination that is not this server");
    }

    /// The same content twice is one change, and the second says so.
    ///
    /// Not because of the identifier: that carries the revision, so the second
    /// attempt is a different command. It is because the text is compared with
    /// what is running, which is also what makes a deployment script that runs on
    /// every deploy stop spending a revision number each time.
    #[test]
    fn applying_the_same_text_twice_makes_one_revision() {
        let (dir, roots) = adopted();
        let file = dir.path().join("server.toml");
        std::fs::write(&file, "max_retries = 6\n").unwrap();

        apply(&roots, file.to_str().unwrap(), None).unwrap();
        apply(&roots, file.to_str().unwrap(), None).unwrap();

        let manager = ConfigManager::open(&roots).unwrap();
        assert_eq!(manager.generations().current().unwrap(), Some(2));
    }

    /// With the server stopped, `config apply` of a `clients.toml` that the running revision does
    /// not hold adds the file, where it was refused as a file that cannot be replaced
    /// (`03-config-store-and-api/04-command-write-path.md`).
    #[test]
    fn an_offline_apply_adds_a_clients_file_the_revision_does_not_hold() {
        let (dir, roots) = adopted();
        let manager = ConfigManager::open(&roots).unwrap();
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("gone").unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: Payload::DeleteFile {
                        path: PathBuf::from("clients.toml"),
                    },
                },
                150,
            )
            .unwrap();
        drop(manager);
        let file = dir.path().join("clients.toml");
        let text = "[[client]]\nname = \"tv\"\naddresses = [\"192.168.1.20\"]\n";
        std::fs::write(&file, text).unwrap();

        apply(&roots, file.to_str().unwrap(), None).unwrap();

        let manager = ConfigManager::open(&roots).unwrap();
        let revision = manager.generations().current().unwrap().unwrap();
        assert_eq!(revision, 3);
        let held = manager
            .file_of(revision, Path::new("clients.toml"))
            .unwrap()
            .expect("the revision holds the file");
        assert_eq!(held, text.as_bytes());
    }

    /// A change while the state root is held is refused, and the message says
    /// what to do instead.
    #[test]
    fn a_change_is_refused_while_something_else_holds_the_state_root() {
        let (dir, roots) = adopted();
        let held = Owner::take(&roots.state.path).unwrap();
        let file = dir.path().join("server.toml");
        std::fs::write(&file, "max_retries = 6\n").unwrap();

        let problem = apply(&roots, file.to_str().unwrap(), None).expect_err("it is held");
        assert!(
            problem.contains("is locked by another process"),
            "{problem}"
        );
        assert!(problem.contains("management API"), "{problem}");
        drop(held);

        // And it works once the holder is gone.
        apply(&roots, file.to_str().unwrap(), None).unwrap();
    }

    /// An editor that changes nothing makes no revision.
    #[test]
    fn edit_that_changes_nothing_makes_no_revision() {
        let (dir, roots) = adopted();
        let editor = dir.path().join("nothing.sh");
        std::fs::write(&editor, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        edit_with(&roots, "server.toml", editor.to_str().unwrap()).unwrap();

        let manager = ConfigManager::open(&roots).unwrap();
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// The offline edit reads the running file as it was recorded, and refuses a damaged one
    /// rather than open it in the editor as what runs.
    #[test]
    fn edit_refuses_a_damaged_running_file() {
        let (dir, roots) = adopted();
        let manager = ConfigManager::open(&roots).unwrap();
        let revision = manager.generations().current().unwrap().unwrap();
        let copy = manager
            .generations()
            .directory(revision)
            .join("server.toml");
        drop(manager);
        let mut permissions = std::fs::metadata(&copy).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(&copy, permissions).unwrap();
        std::fs::write(&copy, "# damaged on disk\n").unwrap();
        // An editor that leaves a mark, so a damaged file opened in it shows.
        let opened = dir.path().join("opened");
        let editor = dir.path().join("marking.sh");
        std::fs::write(
            &editor,
            format!("#!/bin/sh\ntouch '{}'\n", opened.display()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let problem = edit_with(&roots, "server.toml", editor.to_str().unwrap())
            .expect_err("the running file is damaged");
        assert!(
            problem.contains("does not match what was recorded"),
            "{problem}"
        );
        assert!(
            !opened.exists(),
            "the damaged file was opened in the editor"
        );
    }

    /// Make the copy of `name` in the running generation other than what was recorded for it.
    fn damage_running(roots: &Roots, name: &str) {
        let manager = ConfigManager::open(roots).unwrap();
        let revision = manager.generations().current().unwrap().unwrap();
        let copy = manager.generations().directory(revision).join(name);
        let mut permissions = std::fs::metadata(&copy).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(&copy, permissions).unwrap();
        std::fs::write(&copy, "# damaged on disk\n").unwrap();
    }

    /// Each reader of a running file that the command line holds refuses a damaged one, before
    /// it acts on it: `config apply` for `server.toml`, the node settings for `node.toml`, which
    /// `acme rotate-account-key` reads, and the lists for `blocking.toml`, which the offline
    /// `blocklist` commands read. Each read the whole generation, damaged bytes and all, and the
    /// last two then acted on them.
    #[test]
    fn the_readers_of_a_running_file_refuse_a_damaged_one() {
        let damaged = |problem: &str| {
            assert!(
                problem.contains("does not match what was recorded"),
                "{problem}"
            );
        };

        let (dir, roots) = adopted();
        let rows = |roots: &Roots| {
            ConfigManager::open(roots)
                .unwrap()
                .audit(0, 100)
                .unwrap()
                .len()
        };
        let before = rows(&roots);
        damage_running(&roots, "server.toml");
        let file = dir.path().join("server.toml");
        std::fs::write(&file, "max_retries = 6\n").unwrap();
        damaged(&apply(&roots, file.to_str().unwrap(), None).expect_err("server.toml"));
        assert_eq!(
            rows(&roots),
            before,
            "the change went as far as the write path"
        );

        let (_dir, roots) = adopted();
        damage_running(&roots, config::node::FILE);
        damaged(&running_node(&open(&roots).unwrap(), &roots).expect_err("node.toml"));

        let (_dir, roots) = adopted();
        damage_running(&roots, config::blocking::FILE);
        damaged(&configured_in(&open(&roots).unwrap(), &roots).expect_err("blocking.toml"));
    }

    /// The node settings come from the config root only where no revision runs. A running
    /// revision without a `node.toml` is damaged, and reading the checkout in its place answered
    /// with settings nothing runs.
    #[test]
    fn a_running_revision_without_node_settings_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("node.toml");
        std::fs::write(&file, "").unwrap();

        let problem = node_of(None, Some(3), &file).expect_err("revision 3 runs");
        assert!(
            problem.contains("revision 3 holds no node.toml"),
            "{problem}"
        );
        assert!(
            problem.contains("Roll back to a revision that verifies, or restore from a backup"),
            "{problem}"
        );
        node_of(None, None, &file).expect("no revision runs, so the checkout is the answer");
    }

    /// What the editor saved becomes a revision.
    #[test]
    fn edit_submits_what_the_editor_saved() {
        let (dir, roots) = adopted();
        let editor = editor_writing(dir.path(), "max_retries = 8\n");

        edit_with(&roots, "server.toml", editor.to_str().unwrap()).unwrap();

        assert_eq!(shown(&roots, "server.max_retries"), "8");
    }

    /// An editor that keeps saving something invalid is opened twice, and then
    /// the text is kept where the message says.
    ///
    /// Losing somebody's typing because a value was out of range is not
    /// acceptable, and the path costs one line.
    #[test]
    fn edit_that_stays_invalid_keeps_the_text_and_says_where() {
        let (_dir, roots) = adopted();
        let editor = editor_writing(&roots.runtime.path, "max_retries = 4242\n");

        let problem = edit_with(&roots, "server.toml", editor.to_str().unwrap())
            .expect_err("4242 is outside the range");
        assert!(problem.contains("max_retries"), "{problem}");

        let kept = problem
            .lines()
            .last()
            .and_then(|line| line.split_whitespace().last())
            .expect("the message names the file");
        assert!(
            std::fs::read_to_string(kept).unwrap().contains("4242"),
            "the text was not kept at {kept}"
        );

        let manager = ConfigManager::open(&roots).unwrap();
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// A backup and a restore round trip: configure, back up, wipe, restore, and
    /// find the configuration and the history where they were. This is the phase's
    /// exit criterion.
    #[test]
    fn a_backup_and_a_restore_round_trip() {
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");

        // Something to find again afterwards.
        {
            let manager = open(&roots).unwrap();
            manager
                .submit(
                    config::Command {
                        id: config::CommandId::new("before-the-backup").unwrap(),
                        origin: config::ChangeOrigin::Filesystem,
                        revision: None,
                        payload: Payload::Set {
                            path: PathBuf::from("server.toml"),
                            setting: String::from("max_retries"),
                            value: String::from("7"),
                        },
                    },
                    100,
                )
                .unwrap();
        }

        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        assert!(archive.exists());

        // Wipe both roots, the way a lost volume does.
        std::fs::remove_dir_all(&roots.config.path).unwrap();
        std::fs::remove_dir_all(&roots.state.path).unwrap();

        // Without `--yes`, nothing is written.
        restore(&roots, &archive, None, false, "0.1.0").unwrap();
        assert!(
            !roots.config.path.join("server.toml").exists(),
            "a restore wrote something without being told to"
        );

        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        let text = std::fs::read_to_string(roots.config.path.join("server.toml")).unwrap();
        assert!(text.contains("max_retries = 7"), "{text}");

        // The history came back with it, and the restore is in the history too.
        let manager = open(&roots).unwrap();
        let audit = manager.audit(0, 10).unwrap();
        assert!(
            audit
                .iter()
                .any(|row| row.id.as_str() == "before-the-backup"),
            "the audit history did not come back"
        );
        assert!(
            audit
                .iter()
                .any(|row| row.id.as_str().starts_with("restore:")),
            "the restore left no trace of itself: {:?}",
            audit.iter().map(|row| row.id.as_str()).collect::<Vec<_>>()
        );
        assert!(manager.generations().current().unwrap().is_some());
    }

    /// A restore of an archive whose running revision an older build wrote with `.notes`, a name
    /// that the walk of the config root skips, says so once, with the revision that runs after it:
    /// over the same root, and onto a new machine whose config root never held the file. The file
    /// that the projection wrote stays where it is, and none appears where there was none. The
    /// switch of an older build needs debug assertions.
    #[cfg(debug_assertions)]
    #[test]
    fn a_restore_says_once_that_the_restored_revision_records_a_skipped_name() {
        let (dir, roots) = adopted();
        {
            let manager = open(&roots).unwrap();
            manager.older_build_for_tests(true);
            let created = config::Command {
                id: config::CommandId::new("older-build").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                revision: None,
                payload: Payload::CreateFile {
                    path: PathBuf::from(".notes"),
                    content: "# a note\n".into(),
                },
            };
            assert_eq!(manager.submit(created, 100).unwrap().revision, 2);
        }
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();

        let fresh = tempfile::tempdir().unwrap();
        let elsewhere = |name: &str| Decided {
            path: fresh.path().join(name),
            source: Source::Flag,
        };
        let new_machine = Roots {
            config: elsewhere("config"),
            state: elsewhere("state"),
            runtime: elsewhere("run"),
        };
        for (target, copy) in [(&roots, true), (&new_machine, false)] {
            let mut report = Vec::new();
            restore_reporting(target, &archive, None, true, "0.1.0", &mut report).unwrap();
            let report = String::from_utf8(report).unwrap();
            let lines: Vec<&str> = report
                .lines()
                .filter(|line| line.contains(".notes"))
                .collect();
            // The adoption records revision 3, without the file: read after it, nothing would
            // be said.
            let running = open(target).unwrap().generations().current().unwrap();
            assert_eq!(running, Some(3));
            assert_eq!(
                lines,
                [
                    "revision 2 records .notes, a name that the walk of the config root skips: the \
                  restore records revision 3 without it, and a file at that path in the config \
                  root is left as it is"
                ],
                "{report}"
            );
            assert_eq!(target.config.path.join(".notes").exists(), copy);
        }
    }

    /// A backup beside a running server carries a revision that an older build wrote with
    /// `.notes`, with its history, and says on a line of its own that a rollback to it is refused,
    /// with the words of that rollback. After a restore of the archive, the rollback gives the
    /// same words. Review found the online backup reported it as one to roll back to (RWC-001).
    #[cfg(debug_assertions)]
    #[test]
    fn a_backup_says_which_revision_a_rollback_after_its_restore_refuses() {
        let (dir, roots) = adopted();
        {
            let manager = open(&roots).unwrap();
            manager.older_build_for_tests(true);
            let created = config::Command {
                id: config::CommandId::new("older-build").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                revision: None,
                payload: Payload::CreateFile {
                    path: PathBuf::from(".notes"),
                    content: "# a note\n".into(),
                },
            };
            assert_eq!(manager.submit(created, 100).unwrap().revision, 2);
            manager.older_build_for_tests(false);
            let next = config::Command {
                id: config::CommandId::new("next").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                revision: None,
                payload: Payload::Set {
                    path: PathBuf::from("server.toml"),
                    setting: String::from("max_retries"),
                    value: String::from("7"),
                },
            };
            assert_eq!(manager.submit(next, 200).unwrap().revision, 3);
        }
        let archive = dir.path().join("backup.tar.gz");
        let mut said = Vec::new();
        {
            // The lock held, the lock of pruning made and a server on the socket, as a running
            // server has them.
            let _server = state::Owner::take(&roots.state.path).unwrap();
            state::prune_lock::PruneLock::make(&roots.state.path).unwrap();
            fake_server(&roots.runtime.path, |_| http("200 OK", "", ""));
            backup_reporting(
                &roots,
                Some(archive.clone()),
                false,
                None,
                "0.1.0",
                &mut said,
            )
            .unwrap();
            std::fs::remove_file(roots.runtime.path.join(crate::socket::SOCKET)).unwrap();
        }
        let said = String::from_utf8(said).unwrap();
        assert!(
            said.contains("taken beside a running server, carrying 3 revisions"),
            "{said}"
        );
        let refused = "generations/2/.notes, setting generation: has a name that starts with `.`, \
                       and the walk of the config root skips such a name. Revision 2 was recorded \
                       with the file, so a rollback cannot put back all that it held. Choose \
                       another revision";
        let lines: Vec<&str> = said
            .lines()
            .filter(|line| line.contains(".notes"))
            .collect();
        assert_eq!(
            lines,
            [format!(
                "revision 2 is in the archive with its history, and a rollback to it is \
                 refused, after a restore too: {refused}"
            )],
            "{said}"
        );

        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert_eq!(rollback(&roots, 2).unwrap_err(), refused);
    }

    /// A restore of an older archive over a state root with later generations finishes: the
    /// directories of the generations past the archive go with their files, so the revision that
    /// records the restore, the one after the archive's last, can be written. The mark goes, the
    /// generation of the restore holds the archive's files, and the same archive runs again. Review
    /// found the restore stopped halfway: "revision 2 already exists, and a revision is written
    /// once".
    #[test]
    fn a_restore_of_an_older_archive_over_later_generations_finishes() {
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        let before = open(&roots)
            .unwrap()
            .generations()
            .current()
            .unwrap()
            .unwrap();
        {
            let manager = open(&roots).unwrap();
            manager
                .submit(
                    config::Command {
                        id: config::CommandId::new("after-the-backup").unwrap(),
                        origin: config::ChangeOrigin::Filesystem,
                        revision: None,
                        payload: Payload::Set {
                            path: PathBuf::from("server.toml"),
                            setting: String::from("max_retries"),
                            value: String::from("7"),
                        },
                    },
                    100,
                )
                .unwrap();
        }
        let later = roots.state.path.join(format!("generations/{}", before + 1));
        assert!(later.is_dir());

        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert!(
            !state::backup::unfinished(&roots.state.path),
            "the mark stayed"
        );
        let manager = open(&roots).unwrap();
        assert_eq!(manager.generations().current().unwrap(), Some(before + 1));
        let text = std::fs::read_to_string(later.join("server.toml")).unwrap();
        assert!(
            !text.contains("max_retries = 7"),
            "the later generation stayed: {text}"
        );
        drop(manager);
        // The same archive again is a plain restore.
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert!(!state::backup::unfinished(&roots.state.path));
    }

    /// A link in a directory that the restore would remove refuses the restore with `--yes`
    /// before its mark and before anything is removed, and the dry run says so. Review found the
    /// restore stopped after the sweep, at each run of the same archive (RR1-003).
    #[cfg(unix)]
    #[test]
    fn a_link_in_a_directory_that_goes_refuses_the_restore_before_its_mark() {
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        let current = open(&roots)
            .unwrap()
            .generations()
            .current()
            .unwrap()
            .unwrap();
        let old = roots
            .state
            .path
            .join(format!("generations/{current}/zones/old"));
        std::fs::create_dir_all(&old).unwrap();
        std::os::unix::fs::symlink(dir.path(), old.join("linked")).unwrap();
        let extra = roots
            .state
            .path
            .join(format!("generations/{current}/later.toml"));
        std::fs::write(&extra, "# later\n").unwrap();

        restore(&roots, &archive, None, false, "0.1.0").unwrap();
        let refused =
            restore(&roots, &archive, None, true, "0.1.0").expect_err("a link in the way");
        assert!(refused.contains("zones/old/linked"), "{refused}");
        assert!(refused.contains("Remove it by hand"), "{refused}");
        assert!(
            !state::backup::unfinished(&roots.state.path),
            "the mark was written"
        );
        assert!(extra.exists(), "a file went before the refusal");

        std::fs::remove_file(old.join("linked")).unwrap();
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert!(!extra.exists() && !old.exists());
    }

    /// The preview reads the files and the directories that go together: it never says that
    /// nothing is deleted where a directory goes, and one file or one directory is named in the
    /// singular (RRN1-05).
    #[test]
    fn the_preview_reads_the_files_and_the_directories_together() {
        let one = [PathBuf::from("/s/generations/2")];
        assert_eq!(
            deletions(&[], &one),
            ["this removes 1 directory, including:", "  /s/generations/2"]
        );
        assert_eq!(deletions(&[], &[]), ["nothing here will be deleted"]);
        let files = [PathBuf::from("/s/a"), PathBuf::from("/s/b")];
        assert_eq!(
            deletions(&files, &one),
            [
                "this deletes 2 files, including:",
                "  /s/a",
                "  /s/b",
                "and it removes 1 directory, including:",
                "  /s/generations/2",
            ]
        );
        assert_eq!(
            listing("this replaces", &files[..1], ("file", "files")),
            ["this replaces 1 file, including:", "  /s/a"]
        );
    }

    /// The preview names the entries that stop a restore with a heading in the singular or the
    /// plural and their paths, and nothing where none stops it (RRC1-003).
    #[test]
    fn the_preview_names_the_entries_that_stop_a_restore() {
        let one = [PathBuf::from("/s/generations/1/zones/old/linked")];
        assert_eq!(
            blocker_lines(&one),
            [
                "this cannot remove 1 entry that is neither a file nor a directory, including:",
                "  /s/generations/1/zones/old/linked",
            ]
        );
        let two = [one[0].clone(), PathBuf::from("/s/generations/7/fifo")];
        assert_eq!(
            blocker_lines(&two)[0],
            "this cannot remove 2 entries that are neither a file nor a directory, including:"
        );
        assert!(blocker_lines(&[]).is_empty());
        assert_eq!(blocked_restore(&[]), None);
        assert!(blocked_restore(&two).is_some_and(|refusal| {
            refusal.contains("/s/generations/1/zones/old/linked")
                && refusal.contains("Remove it by hand")
        }),);
    }

    /// A restore that stopped halfway, which left the directory of a later generation empty under
    /// its mark, finishes when the same archive runs again: the directory goes, and the revision
    /// of the restore is written.
    #[test]
    fn the_same_archive_finishes_a_restore_that_left_an_empty_generation() {
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        let next = open(&roots)
            .unwrap()
            .generations()
            .current()
            .unwrap()
            .unwrap()
            + 1;
        // What a restore of the old sweep left: an empty directory with the number the restored
        // ledger gives next, and its mark.
        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
        state::backup::mark_unfinished(&pinned, &archive, &staged.manifest, &staged.sealed)
            .unwrap();
        let empty = roots.state.path.join(format!("generations/{next}/zones"));
        std::fs::create_dir_all(&empty).unwrap();

        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert!(
            !state::backup::unfinished(&roots.state.path),
            "the mark stayed"
        );
        let manager = open(&roots).unwrap();
        assert_eq!(manager.generations().current().unwrap(), Some(next));
        assert!(!empty.exists());
    }

    /// A restore takes an archive whose earlier generation holds `proxy_protocol_from =
    /// ["2000::/3"]`, which an older build took, where the generation that it makes active names
    /// the load balancers. An archive whose active generation holds that list is refused, and the
    /// refusal names the generation (ADR-349, review UC-C-003).
    #[cfg(debug_assertions)]
    #[test]
    fn a_restore_takes_wide_load_balancers_in_the_history_alone() {
        let set = |list: &str| config::Command {
            id: config::CommandId::new(format!("lb-{}", list.len())).unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            revision: None,
            payload: Payload::Set {
                path: PathBuf::from(config::node::FILE),
                setting: String::from("proxy_protocol_from"),
                value: String::from(list),
            },
        };
        let wide = r#"["2000::/3"]"#;
        let named = r#"["192.0.2.10", "192.0.2.11"]"#;
        // The history holds the wide list, and the generation that runs names the load balancers.
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        let earlier = {
            let manager = open(&roots).unwrap();
            let earlier = config::without_whole_family_refusal(|| manager.submit(set(wide), 100))
                .unwrap()
                .revision;
            manager.submit(set(named), 200).unwrap();
            earlier
        };
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        std::fs::remove_dir_all(&roots.config.path).unwrap();
        std::fs::remove_dir_all(&roots.state.path).unwrap();
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        // The restored state runs the named load balancers, and a rollback to the wide list is
        // refused with the message of the family and leaves them running (review UC-C2-002).
        let running = |roots: &Roots| {
            let manager = open(roots).unwrap();
            let revision = manager.generations().current().unwrap().unwrap();
            let text = manager
                .file_of(revision, Path::new(config::node::FILE))
                .unwrap()
                .unwrap();
            config::setting_value_of(
                config::node::FILE,
                &String::from_utf8(text).unwrap(),
                "proxy_protocol_from",
            )
            .unwrap()
        };
        let named_value: toml::Value = toml::from_str(&format!("v = {named}")).unwrap();
        assert_eq!(running(&roots).as_ref(), named_value.get("v"));
        let refused = rollback(&roots, earlier).expect_err("the rollback of the wide list");
        assert!(
            refused.contains("proxy_protocol_from") && refused.contains("2000::/4"),
            "{refused}"
        );
        assert_eq!(running(&roots).as_ref(), named_value.get("v"));

        // The generation that runs holds the wide list: refused, naming it.
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        let active = {
            let manager = open(&roots).unwrap();
            manager.submit(set(named), 100).unwrap();
            config::without_whole_family_refusal(|| manager.submit(set(wide), 200))
                .unwrap()
                .revision
        };
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        let refused = usable(&staged).expect_err("the running list trusts every allocated address");
        let named_file = Path::new("generations")
            .join(active.to_string())
            .join(config::node::FILE);
        assert!(
            refused.contains(&named_file.display().to_string())
                && refused.contains("proxy_protocol_from")
                && refused.contains("2000::/4"),
            "{refused}"
        );
    }

    /// A restore takes an archive whose earlier generation has a source whose `path` the walk
    /// skips, which the build before took (review LP-A-001). A rollback to it is refused with words
    /// that say to choose another revision. An archive whose generation that it makes active has
    /// such a source is refused, and the refusal names that generation.
    #[cfg(debug_assertions)]
    #[test]
    fn a_restore_takes_a_skipped_list_path_in_the_history_alone() {
        let set = |id: &str, text: &str| config::Command {
            id: config::CommandId::new(id).unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            revision: None,
            payload: Payload::ReplaceFile {
                path: PathBuf::from(config::blocking::FILE),
                content: String::from(text),
            },
        };
        let skipped = "[[source]]\nid = \"home\"\npath = \".local-list\"\n";
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        let earlier = {
            let manager = open(&roots).unwrap();
            let earlier =
                config::without_list_path_refusals(|| manager.submit(set("before", skipped), 100))
                    .unwrap()
                    .revision;
            manager.submit(set("after", ""), 200).unwrap();
            earlier
        };
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        std::fs::remove_dir_all(&roots.config.path).unwrap();
        std::fs::remove_dir_all(&roots.state.path).unwrap();
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        let refused = rollback(&roots, earlier).expect_err("the rollback to the skipped path");
        assert!(
            refused.contains("source home names .local-list"),
            "{refused}"
        );
        assert!(
            refused.contains(&format!(
                "Revision {earlier} cannot run again. Choose another revision"
            )),
            "{refused}"
        );

        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        let active = {
            let manager = open(&roots).unwrap();
            config::without_list_path_refusals(|| manager.submit(set("active", skipped), 100))
                .unwrap()
                .revision
        };
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        let refused = usable(&staged).expect_err("the running source names a skipped path");
        let named = Path::new("generations")
            .join(active.to_string())
            .join(config::blocking::FILE);
        assert!(
            refused.contains(&named.display().to_string())
                && refused.contains("source home names .local-list"),
            "{refused}"
        );
    }

    /// A restore refuses an archive whose generation that it makes active has a source whose `path`
    /// names its list file in another case, before it replaces anything, and takes the same source
    /// in an earlier generation, to which a rollback is refused (review LP-C2-001, LP-C2-002).
    #[cfg(debug_assertions)]
    #[test]
    fn a_restore_refuses_a_list_path_in_another_case_where_it_runs_alone() {
        let alias = |id: &str| config::Command {
            id: config::CommandId::new(id).unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            revision: None,
            payload: Payload::Batch(vec![
                Payload::ReplaceFile {
                    path: PathBuf::from(config::blocking::FILE),
                    content: String::from(
                        "[[source]]\nid = \"home\"\npath = \"blocklists/Home.txt\"\n",
                    ),
                },
                Payload::CreateFile {
                    path: PathBuf::from("blocklists/home.txt"),
                    content: String::from("ads.example\n"),
                },
            ]),
        };
        let cleared = config::Command {
            id: config::CommandId::new("cleared").unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            revision: None,
            payload: Payload::ReplaceFile {
                path: PathBuf::from(config::blocking::FILE),
                content: String::new(),
            },
        };

        // Where it runs: refused, naming the generation, and the state root is as it was.
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        let active = {
            let manager = open(&roots).unwrap();
            config::without_list_path_refusals(|| manager.submit(alias("active"), 100))
                .unwrap()
                .revision
        };
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        let refused =
            usable(&staged).expect_err("the running source names its file in another case");
        let named = Path::new("generations")
            .join(active.to_string())
            .join(config::blocking::FILE);
        assert!(
            refused.contains(&named.display().to_string())
                && refused.contains("a name in another case")
                && refused.contains("nothing was replaced"),
            "{refused}"
        );
        let other = adopted();
        let refused = restore(&other.1, &archive, None, true, "0.1.0")
            .expect_err("the restore of that archive");
        assert!(refused.contains("a name in another case"), "{refused}");
        assert!(!state::backup::unfinished(&other.1.state.path), "a mark");
        assert_eq!(
            open(&other.1).unwrap().generations().current().unwrap(),
            Some(1),
            "the revision that ran before the restore"
        );

        // In the history: taken, and a rollback to it is refused with the words of a revision.
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        let earlier = {
            let manager = open(&roots).unwrap();
            let earlier =
                config::without_list_path_refusals(|| manager.submit(alias("earlier"), 100))
                    .unwrap()
                    .revision;
            manager.submit(cleared, 200).unwrap();
            earlier
        };
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        std::fs::remove_dir_all(&roots.config.path).unwrap();
        std::fs::remove_dir_all(&roots.state.path).unwrap();
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        let refused = rollback(&roots, earlier).expect_err("the rollback to the alias");
        assert!(
            refused.contains(&format!(
                "Revision {earlier} cannot run again. Choose another revision, or change path to \
                 blocklists/home.txt in a new revision"
            )),
            "{refused}"
        );
    }

    /// Each file under `root`, by its path, with its bytes: what a refused restore leaves as it was.
    #[cfg(debug_assertions)]
    fn files_under(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
        let mut found = std::collections::BTreeMap::new();
        let mut waiting = vec![root.to_path_buf()];
        while let Some(directory) = waiting.pop() {
            for entry in std::fs::read_dir(&directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    waiting.push(path);
                } else {
                    found.insert(path.clone(), std::fs::read(&path).unwrap());
                }
            }
        }
        found
    }

    /// Make the running set of `roots` hold `total` files with list files that no source names, as
    /// a build before task 10e could, and give its revision.
    #[cfg(debug_assertions)]
    fn older_set_of(roots: &Roots, total: usize, prefix: &str) -> u64 {
        let manager = open(roots).unwrap();
        let running = manager.generations().current().unwrap().unwrap();
        let have = manager.files_of(running).unwrap().len();
        let notes = (have..total)
            .map(|at| Payload::CreateFile {
                path: PathBuf::from(format!("blocklists/{prefix}{at:05}.txt")),
                content: String::from("x\n"),
            })
            .collect();
        config::admit_any_count_for_tests(true);
        let applied = manager.submit(
            config::Command {
                id: config::CommandId::new(format!("{prefix}-older")).unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                revision: None,
                payload: Payload::Batch(notes),
            },
            150,
        );
        config::admit_any_count_for_tests(false);
        let revision = applied.unwrap().revision;
        assert_eq!(manager.files_of(revision).unwrap().len(), total);
        revision
    }

    /// An archive of `roots` with no `control.sqlite`, as `restore_era::archive_with_no_ledger` makes
    /// one, at the revision that runs.
    #[cfg(debug_assertions)]
    fn archive_without_a_ledger(roots: &Roots, archive: &Path) {
        let revision = open(roots)
            .unwrap()
            .generations()
            .current()
            .unwrap()
            .unwrap();
        let carried = roots.state.path.join("carried");
        std::fs::create_dir_all(&carried).unwrap();
        let copied = std::process::Command::new("cp")
            .arg("-a")
            .arg(roots.state.path.join("generations"))
            .arg(carried.join("generations"))
            .status()
            .unwrap();
        assert!(copied.success());
        let what = state::backup::What {
            carry: state::backup::Carry::Everything,
            state_root: carried.clone(),
            telemetry: false,
            passphrase: None,
            revision,
            version: String::from("0.1.0"),
            witness: false,
        };
        state::backup::write(&what, archive).unwrap();
        std::fs::remove_dir_all(&carried).unwrap();
    }

    /// The config root and the generations of `roots`, file by file, which a refused restore
    /// leaves as they were.
    #[cfg(debug_assertions)]
    fn installation_of(
        roots: &Roots,
    ) -> (
        std::collections::BTreeMap<PathBuf, Vec<u8>>,
        std::collections::BTreeMap<PathBuf, Vec<u8>>,
    ) {
        (
            files_under(&roots.config.path),
            files_under(&roots.state.path.join("generations")),
        )
    }

    /// A restore refuses an archive whose active configuration holds more files than a new one
    /// holds and whose ledger does not record them, in its preview and in its run, before its mark
    /// and before it replaces anything (task 10e, review FL-P-002). Break: no `admit_restored` in
    /// `usable`, and the run restores it.
    #[cfg(debug_assertions)]
    #[test]
    fn a_restore_refuses_an_active_set_past_the_count_before_its_mark() {
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        older_set_of(&roots, config::command::MAX_FILES + 1, "n");
        archive_without_a_ledger(&roots, &archive);

        let other = adopted();
        let before = installation_of(&other.1);
        let words = "holds 2001 files, and a restored configuration holds 2000 at most where the \
                     ledger of the archive does not record them";
        for yes in [false, true] {
            let refused = restore(&other.1, &archive, None, yes, "0.1.0")
                .expect_err("an active set past the count");
            assert!(
                refused.contains(words) && refused.contains("nothing was replaced"),
                "{refused}"
            );
            assert!(!state::backup::unfinished(&other.1.state.path), "a mark");
        }
        assert_eq!(
            open(&other.1).unwrap().generations().current().unwrap(),
            Some(1),
            "the revision that ran before the restore"
        );
        assert!(
            before == installation_of(&other.1),
            "the files of the installation changed"
        );
    }

    /// Decision 696 (review FL-A-001). A server that an older build left with 2,500 files restores
    /// its own backup on this build: the record of the archive holds the set. A stop after the
    /// mark, then the same archive again, ends with no mark. A change that grows the set is still
    /// refused. Break: the count of a new set on a set that the record holds, and the restore is
    /// refused.
    #[cfg(debug_assertions)]
    #[test]
    fn a_restore_takes_its_own_backup_of_a_set_past_the_count() {
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        older_set_of(&roots, 2_500, "b");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();

        let other = adopted();
        restore(&other.1, &archive, None, true, "0.1.0").expect("its own backup");
        assert!(!state::backup::unfinished(&other.1.state.path));
        let manager = open(&other.1).unwrap();
        let running = manager.generations().current().unwrap().unwrap();
        assert_eq!(manager.files_of(running).unwrap().len(), 2_500);
        let grown = manager
            .submit(
                config::Command {
                    id: config::CommandId::new("grow").unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: Payload::CreateFile {
                        path: PathBuf::from("blocklists/grown.txt"),
                        content: String::from("x\n"),
                    },
                },
                400,
            )
            .expect_err("a set that grows");
        assert!(
            grown.to_string().contains("would hold 2501 files"),
            "{grown}"
        );
        drop(manager);

        let again = adopted();
        RESTORE_STOPS_AT.with(|at| at.set(Some("after the mark")));
        let stopped = restore(&again.1, &archive, None, true, "0.1.0");
        RESTORE_STOPS_AT.with(|at| at.set(None));
        assert!(stopped.unwrap_err().contains("after the mark"));
        assert!(
            state::backup::unfinished(&again.1.state.path),
            "the mark of the stop"
        );
        restore(&again.1, &archive, None, true, "0.1.0").expect("the same archive again");
        assert!(!state::backup::unfinished(&again.1.state.path));
    }

    /// FL-X-001 and FL-A-002. The adoption of a restore carries the moves of the record of the
    /// archive that no projection here landed. An archive whose record holds that many moves that
    /// it is near the bound of the ledger, with five zones, is refused before the mark, in the
    /// preview and the run, and the installation stays as it was. Break: the moves of the record
    /// left out of the bound, and the restore replaces the files and then fails with its mark.
    #[cfg(debug_assertions)]
    #[test]
    fn a_restore_refuses_a_record_of_many_moves_before_its_mark() {
        let (_dir, archive) = an_archive_of_many_moves();
        let other = adopted();
        let before = installation_of(&other.1);
        for yes in [false, true] {
            let refused = restore(&other.1, &archive, None, yes, "0.1.0")
                .expect_err("a record of many moves");
            assert!(
                refused.contains("setting generation: would need a record of up to")
                    && refused.contains("nothing was replaced"),
                "{refused}"
            );
            assert!(!state::backup::unfinished(&other.1.state.path), "a mark");
        }
        assert!(
            before == installation_of(&other.1),
            "the files of the installation changed"
        );
    }

    /// FL-Y-002. Where the read of the record of the archive fails once, the restore refuses
    /// before the replace, in the preview and in the run, rather than judge the archive with no
    /// record: the fixture of many moves would then pass and fail after its files were in place.
    /// Break: a failed read taken as no record, and the preview passes.
    #[cfg(debug_assertions)]
    #[test]
    fn a_restore_refuses_where_the_read_of_its_record_fails() {
        let (_dir, archive) = an_archive_of_many_moves();
        let other = adopted();
        let before = installation_of(&other.1);
        for yes in [false, true] {
            LEDGER_READ_FAILS.with(|fails| fails.set(true));
            let refused = restore(&other.1, &archive, None, yes, "0.1.0");
            LEDGER_READ_FAILS.with(|fails| fails.set(false));
            let refused = refused.expect_err("a read of the record that fails");
            assert!(
                refused.contains("command log cannot be read: a test failed the read"),
                "{refused}"
            );
            assert!(!state::backup::unfinished(&other.1.state.path), "a mark");
        }
        assert!(
            before == installation_of(&other.1),
            "the files of the installation changed"
        );
    }

    /// An archive of five zones whose record of the running revision holds moves until it is within
    /// 1,000 bytes of the bound of the ledger, and the directory that holds it.
    #[cfg(debug_assertions)]
    fn an_archive_of_many_moves() -> (tempfile::TempDir, PathBuf) {
        let (dir, roots) = adopted();
        for at in 0..5 {
            let file = zone_file(&dir, &format!("z{at}.zone"), ZONE);
            import_zone(
                &roots,
                &format!("z{at}"),
                Some(&format!("z{at}.arpa")),
                &file,
            )
            .unwrap();
        }
        let revision = open(&roots)
            .unwrap()
            .generations()
            .current()
            .unwrap()
            .unwrap();
        {
            let control = state::ControlStore::open(&roots.state.path).unwrap();
            let bytes = control
                .by_revision(revision)
                .unwrap()
                .unwrap()
                .generation
                .unwrap();
            let mut record = config::ConfigGeneration::from_bytes(&bytes).unwrap();
            let mut serial = 0u32;
            loop {
                record.moves.push(config::generation::MoveRecord {
                    zone: format!("z{}", serial % 5),
                    serial_before: serial,
                    serial_after: serial + 1,
                    replaced: [u8::MAX; 32],
                });
                if record.to_bytes().unwrap().len() > state::MAX_GENERATION_BYTES - 1_000 {
                    break;
                }
                serial += 1;
            }
            let bytes = record.to_bytes().unwrap();
            assert!(bytes.len() <= state::MAX_GENERATION_BYTES);
            let written = control
                .lock_for_tests()
                .execute(
                    "UPDATE commands SET generation = ?1 WHERE revision = ?2",
                    (bytes.as_slice(), i64::try_from(revision).unwrap()),
                )
                .unwrap();
            assert_eq!(written, 1);
        }
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        (dir, archive)
    }

    /// FL-Y-001. An archive whose row of the revision that its pointer names holds the record of
    /// another revision is refused before the replace, in the preview and the run: the record of
    /// the other revision would verify the other directory and give its room. Break: no check of
    /// the revision of the record, and the preview passes.
    #[cfg(debug_assertions)]
    #[test]
    fn a_restore_refuses_the_record_of_another_revision_under_its_pointer() {
        let (dir, roots) = adopted();
        let first = open(&roots)
            .unwrap()
            .generations()
            .current()
            .unwrap()
            .unwrap();
        let second = open(&roots)
            .unwrap()
            .submit(
                config::Command {
                    id: config::CommandId::new("second").unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: Payload::CreateFile {
                        path: PathBuf::from("notes/second.txt"),
                        content: String::from("x\n"),
                    },
                },
                200,
            )
            .unwrap()
            .revision;
        // A server refuses to back up a generation that its record does not name, so the archive
        // is made by hand from a copy of the state root, as a crafted one is.
        let carried = dir.path().join("carried");
        std::fs::create_dir_all(&carried).unwrap();
        for name in ["generations", state::control::FILE] {
            let copied = std::process::Command::new("cp")
                .arg("-a")
                .arg(roots.state.path.join(name))
                .arg(carried.join(name))
                .status()
                .unwrap();
            assert!(copied.success());
        }
        {
            let control = state::ControlStore::open(&carried).unwrap();
            let other = control
                .by_revision(first)
                .unwrap()
                .unwrap()
                .generation
                .unwrap();
            let written = control
                .lock_for_tests()
                .execute(
                    "UPDATE commands SET generation = ?1 WHERE revision = ?2",
                    (other.as_slice(), i64::try_from(second).unwrap()),
                )
                .unwrap();
            assert_eq!(written, 1);
        }
        let archive = dir.path().join("backup.tar.gz");
        let what = state::backup::What {
            carry: state::backup::Carry::Everything,
            state_root: carried.clone(),
            telemetry: false,
            passphrase: None,
            revision: second,
            version: String::from("0.1.0"),
            witness: false,
        };
        state::backup::write(&what, &archive).unwrap();

        let other = adopted();
        let before = installation_of(&other.1);
        for yes in [false, true] {
            let refused = restore(&other.1, &archive, None, yes, "0.1.0")
                .expect_err("the record of another revision");
            assert!(
                refused.contains(&format!(
                    "points at revision {second} and its command log records revision {first} in \
                     its place"
                )),
                "{refused}"
            );
            assert!(!state::backup::unfinished(&other.1.state.path), "a mark");
        }
        assert!(
            before == installation_of(&other.1),
            "the files of the installation changed"
        );
    }

    /// A restore takes an archive whose history holds a generation past the count, where the active
    /// one is within it, and a rollback to that generation is then refused (task 10e, review
    /// FL-P-002, decision 696: the rollback grows the set). Break: the count of a new set on each
    /// generation of the archive, and the restore is refused.
    #[cfg(debug_assertions)]
    #[test]
    fn a_restore_takes_a_history_past_the_count_and_refuses_its_rollback() {
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        let larger = older_set_of(&roots, 2_500, "h");
        {
            let manager = open(&roots).unwrap();
            let down = (0..600)
                .map(|at| Payload::DeleteFile {
                    path: PathBuf::from(format!("blocklists/h{:05}.txt", 2_500 - 1 - at)),
                })
                .collect();
            let applied = manager
                .submit(
                    config::Command {
                        id: config::CommandId::new("down").unwrap(),
                        origin: config::ChangeOrigin::Filesystem,
                        revision: None,
                        payload: Payload::Batch(down),
                    },
                    200,
                )
                .unwrap();
            assert_eq!(manager.files_of(applied.revision).unwrap().len(), 1_900);
        }
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        std::fs::remove_dir_all(&roots.config.path).unwrap();
        std::fs::remove_dir_all(&roots.state.path).unwrap();
        restore(&roots, &archive, None, true, "0.1.0").expect("the history travels");
        let refused = rollback(&roots, larger).expect_err("the rollback to the larger set");
        assert!(
            refused.contains(&format!(
                "revision {larger} holds 2500 files, more than the files that run now, and a \
                 configuration holds 2000 at most, so a rollback cannot put it back"
            )),
            "{refused}"
        );
    }

    /// A restore refuses an archive whose active configuration is within the count, and whose
    /// record of the adoption that follows can pass the bound of the ledger: 200 files under names
    /// of control characters, which TOML writes six bytes to each (task 10e, review FL-P-002). The
    /// preview and the run meet the same `usable`, which the test above holds to the mark. Break:
    /// no record in `admit_restored`, and `usable` takes it.
    #[test]
    fn a_restore_refuses_an_active_set_whose_record_cannot_fit() {
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        let generation = staged
            .directory
            .path()
            .join("state")
            .join("generations")
            .join("1");
        // Four parts, each of 245 control characters and a five-digit number.
        let part = |n: usize| {
            let mut text: String = std::iter::repeat_n('\u{1}', 245).collect();
            text.push_str(&format!("{n:05}"));
            text
        };
        for at in 0..200 {
            let directory = generation.join(part(0)).join(part(1)).join(part(2));
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join(part(at)), "x\n").unwrap();
        }
        let refused = usable(&staged).expect_err("a record past the bound");
        assert!(
            refused.contains("generations/1, setting generation: would need a record of up to")
                && refused.contains("nothing was replaced"),
            "{refused}"
        );
    }

    /// A restore takes an archive whose earlier generation trusts a whole family in `http_trust`,
    /// which a build before decision 321 took, where the generation that it makes active names the
    /// proxies. A rollback to the earlier one is refused with the message of a whole family, as a
    /// change to that list is (ADR-349, review HF-A-001). A refusal of a generation of the
    /// history names that generation.
    #[cfg(debug_assertions)]
    #[test]
    fn a_restore_takes_an_earlier_generation_that_trusts_a_whole_family() {
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        let trust = |id: &str, list: &str| config::Command {
            id: config::CommandId::new(id).unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            revision: None,
            payload: Payload::Set {
                path: PathBuf::from(config::node::FILE),
                setting: String::from("http_trust"),
                value: String::from(list),
            },
        };
        let wide = {
            let manager = open(&roots).unwrap();
            let wide = config::without_whole_family_refusal(|| {
                manager.submit(trust("wide", r#"["0.0.0.0/0"]"#), 100)
            })
            .unwrap()
            .revision;
            manager
                .submit(trust("named", r#"["192.0.2.1"]"#), 200)
                .unwrap();
            wide
        };
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();

        // A generation of the history that fails another check of `node.toml` is still refused,
        // and the refusal names it.
        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        let earlier = Path::new("generations").join(wide.to_string());
        std::fs::write(
            staged
                .directory
                .path()
                .join("state")
                .join(&earlier)
                .join(config::node::FILE),
            "http_trust = [\"0.0.0.0/0\", \"proxy.lan\"]\n",
        )
        .unwrap();
        let refused = usable(&staged).expect_err("a node.toml that does not read");
        let named = earlier.join(config::node::FILE);
        assert!(refused.contains(&named.display().to_string()), "{refused}");
        drop(staged);

        std::fs::remove_dir_all(&roots.config.path).unwrap();
        std::fs::remove_dir_all(&roots.state.path).unwrap();
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        let refused = rollback(&roots, wide).expect_err("the rollback of a whole family");
        assert!(
            refused.contains("http_trust")
                && refused.contains("the allow entries together hold every public IPv4 address"),
            "{refused}"
        );
        let manager = open(&roots).unwrap();
        let running = manager.generations().current().unwrap().unwrap();
        let shown = config::setting_value_of(
            config::node::FILE,
            &String::from_utf8(
                manager
                    .file_of(running, Path::new(config::node::FILE))
                    .unwrap()
                    .unwrap(),
            )
            .unwrap(),
            "http_trust",
        )
        .unwrap();
        assert_eq!(shown, Some(toml::Value::Array(vec!["192.0.2.1".into()])));
    }

    /// A restore takes an archive whose history holds a stub at a cut that an update added: the
    /// generation that added the stub reads with that cut in the journal alone, and only the
    /// checkpoint after it wrote the cut into the files. The generation that the restore makes
    /// active gets the whole check, and the start after it serves the stub (ST2-001).
    #[test]
    fn a_restore_takes_a_stub_at_a_cut_that_an_update_added() {
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        {
            let live = std::sync::Arc::new(config::Live::starting());
            let manager = open(&roots).unwrap().with_live(live);
            let file = |path: &str, content: &str| Payload::CreateFile {
                path: PathBuf::from(path),
                content: content.into(),
            };
            let generation = |id: &str, payload: Payload, now: i64| {
                manager
                    .submit(
                        config::Command {
                            id: config::CommandId::new(id).unwrap(),
                            origin: config::ChangeOrigin::Filesystem,
                            revision: None,
                            payload,
                        },
                        now,
                    )
                    .unwrap();
            };
            generation(
                "zone",
                Payload::Batch(vec![
                    file(
                        "zones/example-test/zone.toml",
                        "name = \"example.test\"\nkind = \"primary\"\n[[update.allow]]\n\
                         from = [\"192.0.2.1\"]\nnames = [\"*.example.test\"]\ntypes = [\"NS\"]\n",
                    ),
                    file("zones/example-test/records.zone", ZONE),
                ]),
                100,
            );
            // The cut at `iot`, to a server outside the zone, by an update.
            let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
            bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
            bytes.extend_from_slice(b"\x03iot\x07example\x04test\x00");
            bytes.extend_from_slice(&[0, 2, 0, 1, 0, 0, 1, 0x2c, 0, 16]);
            bytes.extend_from_slice(b"\x02ns\x07example\x03org\x00");
            let update = dns_proto::Update::parse(&bytes).unwrap().into_owned();
            manager
                .submit_update(
                    config::Command {
                        id: config::CommandId::new("cut").unwrap(),
                        origin: config::ChangeOrigin::DynamicUpdate {
                            zone: "example-test".into(),
                        },
                        revision: None,
                        payload: Payload::ZoneUpdate {
                            zone: zone::ZoneId::new("example-test").unwrap(),
                            update,
                            sender: std::net::IpAddr::from([192, 0, 2, 1]),
                            transport: tadoru_core::Transport::Tcp,
                        },
                    },
                    200,
                )
                .unwrap();
            generation(
                "stub",
                Payload::Batch(vec![
                    file(
                        "zones/iot-stub/zone.toml",
                        "name = \"iot.example.test\"\nkind = \"stub\"\n",
                    ),
                    file(
                        "zones/iot-stub/records.zone",
                        "iot.example.test. 300 IN NS ns.iot.example.test.\n\
                         ns.iot.example.test. 300 IN A 192.0.2.53\n",
                    ),
                ]),
                300,
            );
            manager
                .checkpoint(
                    &zone::ZoneId::new("example-test").unwrap(),
                    config::ChangeOrigin::Api {
                        user: "operator".to_string(),
                    },
                    400,
                )
                .unwrap();
        }
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        std::fs::remove_dir_all(&roots.config.path).unwrap();
        std::fs::remove_dir_all(&roots.state.path).unwrap();
        restore(&roots, &archive, None, true, "0.1.0").unwrap();

        let live = std::sync::Arc::new(config::Live::starting());
        let manager = open(&roots)
            .unwrap()
            .with_live(std::sync::Arc::clone(&live));
        manager.recover(500).unwrap();
        let revision = manager.verified_current().unwrap().unwrap();
        let held = manager.snapshot_of(revision).unwrap();
        manager
            .replay_and_publish(held, |snapshot| {
                live.publish(snapshot);
                Ok::<(), config::CommandError>(())
            })
            .unwrap();
        let www = dns_proto::Name::from_text("www.iot.example.test").unwrap();
        assert!(
            live.snapshot().stubs.covering(&www).is_some(),
            "the stub is served"
        );
    }

    /// A backup of a state root with secrets in it needs a passphrase, and the
    /// passphrase comes from a file rather than from an argument.
    #[test]
    fn a_backup_with_secrets_needs_a_passphrase() {
        let (dir, roots) = adopted();
        std::fs::create_dir_all(roots.state.path.join("secrets/dnssec")).unwrap();
        std::fs::write(roots.state.path.join("secrets/dnssec/key"), "a key").unwrap();
        let archive = dir.path().join("backup.tar.gz");

        let problem = backup(&roots, Some(archive.clone()), false, None, "0.1.0")
            .expect_err("that would write a key in the clear");
        assert!(problem.contains("passphrase"), "{problem}");

        let passphrase_file = dir.path().join("passphrase");
        std::fs::write(&passphrase_file, "a long enough passphrase\n").unwrap();
        backup(
            &roots,
            Some(archive.clone()),
            false,
            Some(&passphrase_file),
            "0.1.0",
        )
        .unwrap();

        // And the archive does not hold the key in the clear.
        let bytes = std::fs::read(&archive).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("a key"));
    }

    /// A restore without the passphrase succeeds when the archive's credentials are
    /// encrypted. The staged `auth.sqlite` is ciphertext, so opening it as a database
    /// fails, and the usability check has to leave a sealed secret alone. The
    /// destination credentials survive untouched, rather than being overwritten with
    /// ciphertext or wiped.
    #[test]
    fn a_restore_without_the_passphrase_keeps_the_existing_credentials() {
        let (dir, roots) = adopted();
        // A credentials database, so the archive carries one to encrypt.
        state::AuthStore::open(&roots.state.path).unwrap();
        let archive = dir.path().join("backup.tar.gz");
        let passphrase_file = dir.path().join("passphrase");
        std::fs::write(&passphrase_file, "a long enough passphrase\n").unwrap();

        backup(
            &roots,
            Some(archive.clone()),
            false,
            Some(&passphrase_file),
            "0.1.0",
        )
        .unwrap();

        // The archive really carries the credentials, and encrypted. Without this the
        // test would pass just as well on an archive that left `auth.sqlite` out.
        let inspected = state::backup::stage(&archive, "0.1.0", None).unwrap();
        assert!(
            inspected
                .manifest
                .entries
                .iter()
                .any(|entry| { entry.path == Path::new(state::auth::FILE) && entry.encrypted }),
            "the archive did not carry an encrypted credentials database"
        );
        drop(inspected);

        // The credentials on disk before the restore. A passphrase-less restore must
        // leave this file exactly as it is.
        let before = std::fs::read(roots.state.path.join(state::auth::FILE)).unwrap();

        // No passphrase: the configuration comes back and the credentials stay sealed.
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert!(roots.config.path.join("server.toml").exists());
        let after = std::fs::read(roots.state.path.join(state::auth::FILE)).unwrap();
        assert_eq!(
            before, after,
            "a sealed credentials database was written back over the existing one"
        );
    }

    /// A state root with an archive of it, and the lock of the prune that the server makes at its
    /// start.
    fn archived_with_the_lock() -> (tempfile::TempDir, Roots, PathBuf) {
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        state::prune_lock::PruneLock::make(&roots.state.path).unwrap();
        (dir, roots, archive)
    }

    /// A restore waits for a backup beside the server that still holds the lock of the prune, and
    /// writes nothing until the backup lets it go: no mark, no file (ADR-151, point 6).
    #[test]
    fn a_restore_waits_for_a_backup_that_holds_the_lock_of_the_prune() {
        let (_dir, roots, archive) = archived_with_the_lock();
        let backup = state::prune_lock::PruneLock::share(&roots.state.path)
            .unwrap()
            .expect("made");
        let before = std::fs::read(roots.state.path.join(state::control::FILE)).unwrap();
        let restoring = {
            let roots = roots.clone();
            std::thread::spawn(move || restore(&roots, &archive, None, true, "0.1.0"))
        };
        std::thread::sleep(std::time::Duration::from_secs(2));
        assert!(!restoring.is_finished(), "the restore did not wait");
        assert!(!state::backup::unfinished(&roots.state.path));
        assert_eq!(
            std::fs::read(roots.state.path.join(state::control::FILE)).unwrap(),
            before
        );
        drop(backup);
        restoring.join().unwrap().unwrap();
        assert!(!state::backup::unfinished(&roots.state.path));
    }

    /// A restore holds the lock of the prune from before its mark to after the mark goes, so no
    /// prune and no backup meets a state root that a restore is replacing. The lock file keeps its
    /// inode. Review asked for the hold through `mark_finished` (JPC2-001).
    #[test]
    fn a_restore_holds_the_lock_of_the_prune_until_its_mark_goes() {
        let (_dir, roots, archive) = archived_with_the_lock();
        let lock = roots.state.path.join(state::prune_lock::FILE);
        let inode = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&lock).unwrap());
        let restoring = {
            let roots = roots.clone();
            std::thread::spawn(move || restore(&roots, &archive, None, true, "0.1.0"))
        };
        let (mut seen, mut free) = (0, 0);
        while !restoring.is_finished() {
            if state::backup::unfinished(&roots.state.path) {
                match state::prune_lock::PruneLock::try_take(&roots.state.path).unwrap() {
                    // Seen again after a drop: the mark can go between the two reads.
                    Some(held) => {
                        drop(held);
                        if state::backup::unfinished(&roots.state.path) {
                            free += 1;
                        }
                    }
                    None => seen += 1,
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        restoring.join().unwrap().unwrap();
        assert!(seen > 0, "no look came while the mark was there");
        assert_eq!(free, 0, "the lock was free while the mark was there");
        assert_eq!(
            std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&lock).unwrap()),
            inode
        );
        assert!(
            state::prune_lock::PruneLock::try_take(&roots.state.path)
                .unwrap()
                .is_some()
        );
    }

    /// A restore that finishes leaves no mark, and a dry run leaves none either.
    ///
    /// The mark is what stops a start on a half-restored state root, so a restore
    /// that finished and left it behind would be a server that will not start.
    #[test]
    fn a_finished_restore_leaves_no_mark() {
        let (dir, roots) = adopted();
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();

        // A dry run writes nothing at all, the mark included.
        restore(&roots, &archive, None, false, "0.1.0").unwrap();
        assert!(!state::backup::unfinished(&roots.state.path));

        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert!(
            !state::backup::unfinished(&roots.state.path),
            "a finished restore left the mark, so the server will not start"
        );
    }

    /// The sha-256 of each file under `root`, by its path, to show that nothing was written.
    fn digests_under(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
        let mut found = std::collections::BTreeMap::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(at) = stack.pop() {
            for entry in std::fs::read_dir(&at).unwrap().flatten() {
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    stack.push(path);
                } else {
                    found.insert(path.clone(), std::fs::read(&path).unwrap());
                }
            }
        }
        found
    }

    /// A restore over a frozen zone that a thaw takes is refused before it replaces any file of the
    /// installation, and names the zone and the thaw. The dry run shows its plan and names the
    /// zone, and writes nothing but the roots and the lock. After the thaw, the restore goes
    /// through.
    #[test]
    fn a_restore_over_a_frozen_zone_is_refused() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        freeze_zone(&roots, "home-arpa").unwrap();
        // A staging directory that a run left, which the owner of the state root sweeps.
        let staging = roots.state.path.join("generations").join(".staging.left");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join("server.toml"), "# left\n").unwrap();
        // The count first, because an open of the database can rewrite its pages.
        let rows_before = state::ControlStore::open(&roots.state.path)
            .unwrap()
            .revisions(None, 100)
            .unwrap()
            .len();
        let state_before = digests_under(&roots.state.path);
        let config_before = digests_under(&roots.config.path);
        // The gate and the lock of the accounts, which a preview makes where they are missing
        // (ADR-176), and which hold nothing.
        let without_lock = |set: std::collections::BTreeMap<PathBuf, Vec<u8>>| {
            set.into_iter()
                .filter(|(path, _)| {
                    !path.ends_with(state::auth_lock::FILE)
                        && !path.ends_with(state::auth_lock::GATE)
                })
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        // The dry run writes the roots and the locks, and nothing else: the staging directory and
        // every octet of the databases stay (review FR2-002).
        restore(&roots, &archive, None, false, "0.1.0").unwrap();
        assert_eq!(
            without_lock(digests_under(&roots.state.path)),
            without_lock(state_before.clone())
        );
        assert_eq!(digests_under(&roots.config.path), config_before);
        let error = restore(&roots, &archive, None, true, "0.1.0").expect_err("frozen");
        assert!(
            error.contains("zone home-arpa is frozen")
                && error.contains("tadoru zone thaw home-arpa"),
            "{error}"
        );
        assert_eq!(digests_under(&roots.config.path), config_before);
        // The run with --yes reads the running revision beside the owner, which opens
        // `control.sqlite` and can rewrite its own pages. Nothing else in the state root moves,
        // the staging directory included, and the ledger keeps its rows.
        let kept = |set: std::collections::BTreeMap<PathBuf, Vec<u8>>| {
            set.into_iter()
                .filter(|(path, _)| {
                    let name = path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or("");
                    name != "lock"
                        && name != state::auth_lock::FILE
                        && name != state::auth_lock::GATE
                        && !name.starts_with("control.sqlite")
                })
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        assert_eq!(kept(digests_under(&roots.state.path)), kept(state_before));
        let control = state::ControlStore::open(&roots.state.path).unwrap();
        assert_eq!(control.revisions(None, 100).unwrap().len(), rows_before);
        // A thawed journal stops no restore.
        thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten).unwrap();
        let later = dir.path().join("later.tar.gz");
        backup(&roots, Some(later.clone()), false, None, "0.1.0").unwrap();
        restore(&roots, &later, None, true, "0.1.0").unwrap();
    }

    /// A journal that does not read says nothing of a freeze, as the start reads it, so it does not
    /// stop a restore. The restore leaves the journal as it is.
    #[test]
    fn a_restore_over_a_journal_that_does_not_read_goes_through() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        freeze_zone(&roots, "home-arpa").unwrap();
        let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
        std::fs::write(&journal, b"not a journal").unwrap();
        restore(&roots, &archive, None, false, "0.1.0").unwrap();
    }

    /// The end of a restore holds the lines of the DNS-01 challenges and the held adds of the
    /// restored ledger to each other: a held add with no line gets one, and a line whose add the
    /// ledger does not hold goes (ADR-082). The report lists a TXT record at the owner of a name of
    /// `acme_names`, and the restore leaves the zone files as the archive holds them.
    #[test]
    fn a_restore_gives_each_held_add_a_line() {
        let (dir, roots) = adopted();
        let records = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                       ns IN A 192.0.2.1\n_acme-challenge 60 IN TXT \"left-over\"\n";
        {
            let node = "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                        acme_challenge = \"http-01\"\nacme_http_listen = [\"127.0.0.1:8080\"]\n\
                        acme_names = [\"example.test\"]\n";
            let file = |path: &str, content: &str| Payload::CreateFile {
                path: PathBuf::from(path),
                content: content.into(),
            };
            open(&roots)
                .unwrap()
                .submit(
                    config::Command {
                        id: config::CommandId::new("set-up").unwrap(),
                        origin: config::ChangeOrigin::Filesystem,
                        revision: None,
                        payload: Payload::Batch(vec![
                            file(
                                "zones/example-test/zone.toml",
                                "name = \"example.test\"\nkind = \"primary\"\n",
                            ),
                            file("zones/example-test/records.zone", records),
                            Payload::ReplaceFile {
                                path: PathBuf::from("node.toml"),
                                content: node.into(),
                            },
                        ]),
                    },
                    100,
                )
                .unwrap();
        }
        {
            let control = state::ControlStore::open(&roots.state.path).unwrap();
            let id = config::CommandId::new("acme:held").unwrap();
            let origin = config::ChangeOrigin::Acme {
                zone: "example-test".into(),
            };
            let entry = state::AcmeEntry {
                action: state::AcmeAction::Add,
                digest: [7; 32],
            };
            let record = state::AcmeTxt {
                zone: "example-test".into(),
                owner: "_acme-challenge.example.test.".into(),
                value: "held-value".into(),
            };
            control
                .record_acme(&id, &origin, "held", &entry, &record, 200)
                .unwrap();
            control
                .set_state(&id, tadoru_core::CommandState::Activated, None, 210)
                .unwrap();
        }
        let stale = acme::store::ChallengeLine {
            name: None,
            zone: "example-test".into(),
            owner: "_acme-challenge.example.test.".into(),
            value: "stale-value".into(),
            placement: None,
            add: "acme:gone".into(),
            removal: None,
        };
        let store = acme::store::Store::new(&roots.state.path);
        store.write_challenges(&[stale]).unwrap();
        let passphrase = dir.path().join("passphrase");
        std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
        let archive = dir.path().join("backup.tar.gz");
        backup(
            &roots,
            Some(archive.clone()),
            false,
            Some(&passphrase),
            "0.1.0",
        )
        .unwrap();
        std::fs::remove_dir_all(&roots.config.path).unwrap();
        std::fs::remove_dir_all(&roots.state.path).unwrap();

        let mut report = Vec::new();
        restore_reporting(
            &roots,
            &archive,
            Some(&passphrase),
            true,
            "0.1.0",
            &mut report,
        )
        .unwrap();
        let lines = store.challenges().unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(
            (lines[0].add.as_str(), lines[0].value.as_str()),
            ("acme:held", "held-value")
        );
        let said = String::from_utf8(report).unwrap();
        for words in [
            "1 records of DNS-01 challenges got a line",
            "1 lines of pki/acme/challenges.toml went",
            "  _acme-challenge.example.test. TXT \"left-over\" in zone example-test",
            "  _acme-challenge.example.test. TXT \"stale-value\" in zone example-test",
        ] {
            assert!(said.contains(words), "{words:?} is not in {said}");
        }
        let zone_file = roots.config.path.join("zones/example-test/records.zone");
        assert_eq!(std::fs::read(zone_file).unwrap(), records.as_bytes());
    }

    /// A backup is refused while a restore is unfinished, and a restore of another
    /// archive is refused too. Both would turn a mixture of two installations into
    /// something that looks whole.
    #[test]
    fn a_mark_from_a_restore_stops_a_backup_and_another_archive() {
        let (dir, roots) = adopted();
        let first = dir.path().join("first.tar.gz");
        backup(&roots, Some(first.clone()), false, None, "0.1.0").unwrap();

        // A second archive of the same root, a second apart, so its fingerprint
        // differs from the first one's.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let second = dir.path().join("second.tar.gz");
        backup(&roots, Some(second.clone()), false, None, "0.1.0").unwrap();

        // As though a restore of the first archive stopped halfway.
        let staged = state::backup::stage(&first, "0.1.0", None).unwrap();
        let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
        state::backup::mark_unfinished(&pinned, &first, &staged.manifest, &staged.sealed).unwrap();
        drop(staged);

        let problem = backup(
            &roots,
            Some(dir.path().join("third.tar.gz")),
            false,
            None,
            "0.1.0",
        )
        .expect_err("a backup of a mixture");
        assert!(problem.contains("did not finish"), "{problem}");

        let problem =
            restore(&roots, &second, None, true, "0.1.0").expect_err("another archive's restore");
        assert!(problem.contains("another archive"), "{problem}");

        // The one that left the mark finishes the job and clears it.
        restore(&roots, &first, None, true, "0.1.0").unwrap();
        assert!(!state::backup::unfinished(&roots.state.path));
        backup(
            &roots,
            Some(dir.path().join("fourth.tar.gz")),
            false,
            None,
            "0.1.0",
        )
        .unwrap();
    }

    /// An empty passphrase file is refused, rather than treated as no passphrase.
    #[test]
    fn an_empty_passphrase_file_is_refused() {
        let (dir, _roots) = adopted();
        let file = dir.path().join("passphrase");
        std::fs::write(&file, "   \n").unwrap();

        let problem = read_passphrase(Some(&file)).expect_err("that file is empty");
        assert!(problem.contains("empty"), "{problem}");
    }

    /// A query value keeps the unreserved bytes and writes every other one as `%XX`.
    #[test]
    fn a_query_value_is_percent_encoded() {
        assert_eq!(query_value("www.example-1.com"), "www.example-1.com");
        assert_eq!(query_value("a b&c=d"), "a%20b%26c%3Dd");
        assert_eq!(query_value(r"a\;b"), "a%5C%3Bb");
        assert_eq!(query_value("."), ".");
    }

    /// With no server answering, `flush --all` deletes the snapshot where it takes the state root's
    /// lock, and it is refused where something else holds the lock. Every other form is refused.
    #[test]
    fn an_offline_flush_needs_the_state_root_to_itself() {
        let (_dir, roots) = adopted();
        let directory = roots.state.path.join("cache");
        std::fs::create_dir_all(&directory).unwrap();
        let file = directory.join("snapshot.bin");
        std::fs::write(&file, b"old").unwrap();
        let all = CacheCommand::Flush {
            name: None,
            below: false,
            all: true,
        };

        let held = Owner::take(&roots.state.path).unwrap();
        let refused = cache_offline(&roots, &all).expect_err("the lock is held");
        assert!(refused.contains("another command holds it"), "{refused}");
        assert!(file.exists(), "a refusal deleted the file");
        drop(held);

        let show = CacheCommand::Show {
            name: None,
            limit: None,
            after: None,
            json: false,
        };
        assert!(cache_offline(&roots, &show).is_err());
        cache_offline(&roots, &all).expect("the lock is free");
        assert!(!file.exists());
    }

    /// A rotation of the ACME account key is refused while something holds the state root, and
    /// the message says to stop the server. With the root free, a configuration that names no
    /// ACME entries is refused before any request.
    #[test]
    fn a_key_rotation_needs_the_root_and_an_acme_source() {
        let (_dir, roots) = adopted();
        let held = Owner::take(&roots.state.path).unwrap();
        let problem = rotate_account_key(&roots).expect_err("it is held");
        assert!(problem.contains("Stop the server"), "{problem}");
        drop(held);

        let problem = rotate_account_key(&roots).expect_err("no ACME entries");
        assert!(problem.contains("names no acme_names"), "{problem}");
    }

    /// The records of the zones these tests import, in the layout an operator writes.
    const ZONE: &str = "$TTL 300\n; the house\n@    IN SOA ns admin ( 1 3600 600 604800 300 )\n\
                        @    IN NS  ns\nns   IN A   192.168.1.1\nnas  IN A   192.168.1.10\n";

    /// A master file in the directory of the test, to import.
    fn zone_file(dir: &tempfile::TempDir, name: &str, text: &str) -> String {
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_string()
    }

    /// [`adopted`] of a config root that holds the zone `home-arpa` at `home.arpa`, with no update
    /// rule and with `records` as its `records.zone`, as a first boot takes it.
    fn adopted_with_zone(records: &str) -> (tempfile::TempDir, Roots) {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| Decided {
            path: dir.path().join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        let zone = roots.config.path.join("zones/home-arpa");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(
            zone.join("zone.toml"),
            "name = \"home.arpa\"\nkind = \"primary\"\n",
        )
        .unwrap();
        std::fs::write(zone.join("records.zone"), records).unwrap();
        let adopted = ConfigManager::open(&roots).unwrap().adopt(100).unwrap();
        assert_eq!(adopted, Some(1), "a first boot takes such a file");
        (dir, roots)
    }

    /// The words of the refusal of a new text that ends in a backslash that escapes nothing.
    const DANGLING: &str = "the file ends in a backslash that escapes nothing. Remove it if it was \
                            not meant, or write \"\" for an empty word or \\\\ for a backslash";

    /// `config apply` of a `.zone` file checks the text before its own test of no change, so the
    /// text that runs, which ends in a backslash that escapes nothing, is refused and is not
    /// "unchanged" (review RBSA-003, ADR-173 point 4). The same text with that backslash escaped is
    /// a change, and goes through.
    #[test]
    fn apply_of_the_running_text_that_ends_so_is_refused() {
        let ended = format!("{ZONE}note IN TXT a\\");
        let (dir, roots) = adopted_with_zone(&ended);
        let file = zone_file(&dir, "records.zone", &ended);
        let as_file = Some("zones/home-arpa/records.zone");
        let refused = apply(&roots, &file, as_file).expect_err("the text that runs ends so");
        assert_eq!(
            refused,
            format!("zones/home-arpa/records.zone, line 7: {DANGLING}")
        );
        std::fs::write(&file, format!("{ZONE}note IN TXT a\\\\")).unwrap();
        apply(&roots, &file, as_file).expect("an escaped backslash");
        let manager = open(&roots).unwrap();
        assert_eq!(manager.generations().current().unwrap(), Some(2));
    }

    /// `config apply` of a `.zone` file names the first line that ends in a backslash right before
    /// its line end, an LF or a CRLF, in the order of the lines, before its own test of no change:
    /// one fix at a time, in order (ADR-174 point 3, review REC-001).
    #[test]
    fn apply_names_the_first_line_of_either_line_end() {
        let (dir, roots) = adopted_with_zone(ZONE);
        let as_file = Some("zones/home-arpa/records.zone");
        let both = format!("{ZONE}a IN TXT b\\\nc IN TXT d\\\r\n");
        let file = zone_file(&dir, "records.zone", &both);
        let refused = apply(&roots, &file, as_file).expect_err("both line ends");
        assert_eq!(
            refused,
            "zones/home-arpa/records.zone, line 7: a backslash escapes the end of the line"
        );
        std::fs::write(&file, format!("{ZONE}a IN TXT b\nc IN TXT d\\\r\n")).unwrap();
        let refused = apply(&roots, &file, as_file).expect_err("the CRLF line end");
        assert_eq!(
            refused,
            "zones/home-arpa/records.zone, line 8: a backslash escapes the end of the line"
        );
        let manager = open(&roots).unwrap();
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// `zone import --replace` with the server stopped checks the text before its answer of no
    /// change, so the text that runs, which ends in such a backslash, is refused (review RBSA-003,
    /// ADR-173 point 6).
    #[test]
    fn an_offline_import_of_the_running_text_that_ends_so_is_refused() {
        let ended = format!("{ZONE}note IN TXT a\\");
        let (dir, roots) = adopted_with_zone(&ended);
        let file = zone_file(&dir, "home.zone", &ended);
        let refused =
            import_zone(&roots, "home-arpa", None, &file).expect_err("the text that runs ends so");
        assert_eq!(refused, format!("{file}, line 7: {DANGLING}"));
        let manager = open(&roots).unwrap();
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// A restore of an archive whose running zone ends in such a backslash goes through: the check
    /// of a restore holds a file of a zone to the rules of a start, which take it (review RBSA-003,
    /// ADR-173 point 5).
    #[test]
    fn a_restore_of_an_archive_with_such_a_file_goes_through() {
        let ended = format!("{ZONE}note IN TXT a\\");
        let (dir, roots) = adopted_with_zone(&ended);
        let archive = dir.path().join("backup.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        std::fs::remove_dir_all(&roots.config.path).unwrap();
        std::fs::remove_dir_all(&roots.state.path).unwrap();
        restore(&roots, &archive, None, true, "0.1.0").expect("a restore takes such a file");
        let records = roots.config.path.join("zones/home-arpa/records.zone");
        assert_eq!(std::fs::read_to_string(records).unwrap(), ended);
    }

    /// What the active revision holds at `path`, as text.
    fn held(roots: &Roots, path: &str) -> Option<String> {
        let manager = open(roots).unwrap();
        running_bytes(&manager, path)
            .unwrap()
            .map(|bytes| String::from_utf8(bytes).unwrap())
    }

    /// `zone journal remake` makes the journal of a zone with no anchor again, with one audit row,
    /// and a second run is refused, because the zone then has an anchor that the start does not
    /// stop. It refuses a zone that the configuration does not hold, and a root that another
    /// process holds.
    #[test]
    fn a_journal_remake_makes_the_journal_once_with_the_server_stopped() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();

        let held = claim(&roots, "x").unwrap();
        let error = remake_journal(&roots, "home-arpa").expect_err("the root is held");
        assert!(error.contains(ZONE_JOURNAL_WAY_OUT), "{error}");
        drop(held);

        remake_journal(&roots, "home-arpa").unwrap();
        let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
        let bytes = std::fs::read(&journal).unwrap();
        let (header, _) = zone::journal::Header::read(&bytes).unwrap();
        assert_eq!(
            header.replacement,
            Some(zone::journal::Replacement::Remake { from: None })
        );
        let control = state::ControlStore::open(&roots.state.path).unwrap();
        let row = control.journal(header.id.octets()).unwrap().unwrap();
        assert!(row.remake && row.in_place);
        let audit = control.audit(0, 10).unwrap();
        let rows: Vec<_> = audit
            .iter()
            .filter(|row| row.summary == "zone journal remake home-arpa")
            .collect();
        assert_eq!(rows.len(), 1, "{audit:?}");
        assert_eq!(rows[0].state, tadoru_core::CommandState::Activated);
        drop(control);

        let again = remake_journal(&roots, "home-arpa").expect_err("the zone has an anchor");
        assert!(again.contains("does not stop it"), "{again}");
        let missing = remake_journal(&roots, "lab").expect_err("no such zone");
        assert!(missing.contains("holds no zone"), "{missing}");
    }

    /// `zone freeze` freezes a zone with the server stopped: the journal of the zone ends in a
    /// freeze at the serial of its file, with one audit row. A second run writes nothing. It
    /// refuses a zone that the configuration does not hold, and a root that another process holds,
    /// with the way out and the route that comes later.
    #[test]
    fn a_zone_freeze_freezes_the_zone_with_the_server_stopped() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();

        let held = claim(&roots, "x").unwrap();
        let error = freeze_zone(&roots, "home-arpa").expect_err("the root is held");
        assert!(error.contains(ZONE_FREEZE_WAY_OUT), "{error}");
        drop(held);

        freeze_zone(&roots, "home-arpa").unwrap();
        let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
        let bytes = std::fs::read(&journal).unwrap();
        let reading = zone::journal::outline(&bytes).unwrap();
        let freezing = reading.state().unwrap();
        assert_eq!(freezing.frozen().map(|frozen| frozen.serial), Some(1));
        let control = state::ControlStore::open(&roots.state.path).unwrap();
        let audit = control.audit(0, 10).unwrap();
        let rows: Vec<_> = audit
            .iter()
            .filter(|row| row.summary == "zone freeze home-arpa at serial 1")
            .collect();
        assert_eq!(rows.len(), 1, "{audit:?}");
        assert_eq!(rows[0].state, tadoru_core::CommandState::Activated);
        drop(control);

        freeze_zone(&roots, "home-arpa").unwrap();
        assert_eq!(
            std::fs::read(&journal).unwrap(),
            bytes,
            "a second run writes nothing"
        );
        let missing = freeze_zone(&roots, "lab").expect_err("no such zone");
        assert!(missing.contains("holds no such zone"), "{missing}");
    }

    /// `zone thaw` thaws a frozen zone with the server stopped: its edited file serves in a new
    /// revision and its journal ends in the thaw. It refuses a root that another process holds,
    /// with the way out, an edit whose records changed at the serial of the freeze, and a zone that
    /// is not frozen.
    #[test]
    fn a_zone_thaw_thaws_the_zone_with_the_server_stopped() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        freeze_zone(&roots, "home-arpa").unwrap();
        let records = roots.config.path.join("zones/home-arpa/records.zone");
        let text = std::fs::read_to_string(&records).unwrap();
        std::fs::write(&records, format!("{text}added IN A 192.0.2.7\n")).unwrap();
        let unchanged = thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten)
            .expect_err("the serial did not move");
        assert!(unchanged.contains("the freeze at serial 1"), "{unchanged}");

        let raised = std::fs::read_to_string(&records)
            .unwrap()
            .replacen(" 1 ", " 2 ", 1);
        std::fs::write(&records, raised).unwrap();
        let held = claim(&roots, "x").unwrap();
        let error = thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten)
            .expect_err("the root is held");
        assert!(error.contains(ZONE_THAW_WAY_OUT), "{error}");
        drop(held);
        thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten).unwrap();
        let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
        let reading = zone::journal::outline(&std::fs::read(&journal).unwrap()).unwrap();
        assert_eq!(
            reading.frames.last().unwrap().kind,
            zone::journal::Kind::Thaw
        );
        assert!(reading.state().unwrap().frozen().is_none());
        let again =
            thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten).expect_err("not frozen");
        assert!(again.contains("is not frozen"), "{again}");
    }

    /// `zone thaw --serial-bump` thaws the edit whose serial did not move: the SOA line takes the
    /// next serial, and the comments of the file stay.
    #[test]
    fn a_zone_thaw_with_serial_bump_moves_the_serial_and_keeps_the_file() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        freeze_zone(&roots, "home-arpa").unwrap();
        let records = roots.config.path.join("zones/home-arpa/records.zone");
        let text = std::fs::read_to_string(&records).unwrap();
        std::fs::write(
            &records,
            format!("{text}; added by hand\nadded IN A 192.0.2.7\n"),
        )
        .unwrap();
        thaw_zone(&roots, "home-arpa", config::ThawSerial::Bump).unwrap();
        let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
        let reading = zone::journal::read(&std::fs::read(&journal).unwrap()).unwrap();
        let thaw = &reading.transactions.last().unwrap().0;
        assert_eq!(thaw.kind, zone::journal::Kind::Thaw);
        assert_eq!((thaw.serial_before, thaw.serial_after), (1, 2));
        let generation = config::Generations::new(&roots.state.path);
        let current = generation.current().unwrap().unwrap();
        let written = std::fs::read_to_string(
            generation
                .directory(current)
                .join("zones/home-arpa/records.zone"),
        )
        .unwrap();
        assert!(written.contains("; the house"), "{written}");
        assert!(written.contains("; added by hand"), "{written}");
        assert!(written.contains("( 2 3600"), "{written}");
    }

    /// A thaw whose revision is made and whose journal took no thaw fails the command, and says
    /// that the start finishes it. A thaw that the journal holds succeeds.
    #[test]
    fn a_zone_thaw_that_the_journal_did_not_take_fails_and_says_so() {
        let id = zone::ZoneId::new("home-arpa").unwrap();
        let applied = config::Applied {
            id: config::CommandId::new("zone-thaw:home-arpa:1").unwrap(),
            revision: 7,
        };
        let error = thaw_said(
            &id,
            config::Thaw::Unfinished {
                applied: applied.clone(),
                why: "a disk that is full".into(),
            },
        )
        .expect_err("the start finishes it");
        assert!(error.contains("revision 7 thaws zone home-arpa"), "{error}");
        assert!(error.contains("a disk that is full"), "{error}");
        assert!(error.contains("Start the server"), "{error}");
        thaw_said(&id, config::Thaw::Made(applied)).unwrap();
    }

    /// A thaw whose journal takes no write fails through the manager to the command, and says
    /// why the write failed and that the start finishes the thaw.
    #[cfg(debug_assertions)]
    #[test]
    fn a_zone_thaw_says_why_the_journal_took_no_thaw() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        freeze_zone(&roots, "home-arpa").unwrap();
        let records = roots.config.path.join("zones/home-arpa/records.zone");
        let raised = std::fs::read_to_string(&records)
            .unwrap()
            .replacen(" 1 ", " 2 ", 1);
        std::fs::write(&records, format!("{raised}added IN A 192.0.2.7\n")).unwrap();
        config::fail_next_thaw_append_for_tests();
        let error = thaw_zone(&roots, "home-arpa", config::ThawSerial::AsWritten)
            .expect_err("the journal took no thaw");
        assert!(error.contains("a write that fails, for a test"), "{error}");
        assert!(error.contains("Start the server"), "{error}");
    }

    /// A freeze of a zone whose files hold every update makes no revision.
    #[test]
    fn a_zone_freeze_of_a_zone_at_its_files_makes_no_revision() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        let current = || {
            config::Generations::new(&roots.state.path)
                .current()
                .unwrap()
        };
        let before = current();
        freeze_zone(&roots, "home-arpa").unwrap();
        assert_eq!(current(), before);
    }

    /// The zone `id` of the name `name`, with a policy and three updates in its journal, as a
    /// started server would leave it.
    fn journaled(roots: &Roots, id: &str, name: &str) {
        let live = std::sync::Arc::new(config::Live::starting());
        let manager = open(roots).unwrap().with_live(live);
        let files = |file: &str, content: &str| config::Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/{id}/{file}")),
            content: content.into(),
        };
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new(format!("{id}-add-zone")).unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::Batch(vec![
                        files(
                            "zone.toml",
                            &format!(
                                "name = \"{name}\"\nkind = \"primary\"\n[[update.allow]]\n\
                                 from = [\"192.0.2.1\"]\nnames = [\"*.{name}\"]\ntypes = [\"A\"]\n"
                            ),
                        ),
                        files("records.zone", ZONE),
                    ]),
                },
                150,
            )
            .unwrap();
        let mut wire = Vec::new();
        for label in name.split('.') {
            wire.push(u8::try_from(label.len()).unwrap());
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        for (text, label, last) in [("u1", "a", 1u8), ("u2", "b", 2), ("u3", "c", 3)] {
            let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
            bytes.extend_from_slice(&wire);
            bytes.extend_from_slice(&[0, 6, 0, 1, 1]);
            bytes.extend_from_slice(label.as_bytes());
            bytes.extend_from_slice(&wire);
            bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last]);
            let update = dns_proto::Update::parse(&bytes).unwrap().into_owned();
            manager
                .submit_update(
                    config::Command {
                        id: config::CommandId::new(format!("{id}-{text}")).unwrap(),
                        origin: config::ChangeOrigin::DynamicUpdate { zone: id.into() },
                        revision: None,
                        payload: config::Payload::ZoneUpdate {
                            zone: zone::ZoneId::new(id).unwrap(),
                            update,
                            sender: std::net::IpAddr::from([192, 0, 2, 1]),
                            transport: tadoru_core::Transport::Tcp,
                        },
                    },
                    200,
                )
                .unwrap();
        }
    }

    /// `zone checkpoint` writes the updates of a zone into its files with the server stopped: a
    /// new revision whose `records.zone` holds them, the comment of the file kept, because the
    /// command serves the running revision first and so knows the room that the other zones leave
    /// (ADR-096). A second run writes nothing. It refuses a root that another process holds, with
    /// the way out, a zone that the configuration does not hold, a zone with no journal, a frozen
    /// zone, and a zone whose damaged journal stops it.
    #[test]
    fn a_zone_checkpoint_writes_the_updates_into_the_files_with_the_server_stopped() {
        let (dir, roots) = adopted();
        journaled(&roots, "home-arpa", "home.arpa");
        let current = || {
            open(&roots)
                .unwrap()
                .generations()
                .current()
                .unwrap()
                .unwrap()
        };

        let held = claim(&roots, "x").unwrap();
        let error = checkpoint_zone(&roots, "home-arpa").expect_err("the root is held");
        assert!(error.contains(ZONE_CHECKPOINT_WAY_OUT), "{error}");
        drop(held);
        // A restore that did not finish leaves a mix of two installations, which the start
        // refuses too.
        let mark = state::backup::unfinished_path(&roots.state.path);
        std::fs::write(&mark, b"").unwrap();
        let before = current();
        let error = checkpoint_zone(&roots, "home-arpa").expect_err("a restore did not finish");
        assert!(error.contains("did not finish"), "{error}");
        assert_eq!(current(), before, "nothing written");
        std::fs::remove_file(&mark).unwrap();

        checkpoint_zone(&roots, "home-arpa").unwrap();
        assert_eq!(current(), before + 1, "a revision");
        // The audit names the person who ran it.
        let control = state::ControlStore::open(&roots.state.path).unwrap();
        let rows = control.audit(0, 50).unwrap();
        let row = rows
            .iter()
            .find(|row| row.revision == Some(before + 1))
            .expect("the row of the checkpoint");
        assert_eq!(
            row.origin,
            tadoru_core::ChangeOrigin::Api { user: whoami() },
            "{row:?}"
        );
        drop(control);
        let records = held_text(&roots, "zones/home-arpa/records.zone");
        assert!(records.contains("192.0.2.3"), "the updates: {records}");
        assert!(
            records.contains("; the house"),
            "the layout kept: {records}"
        );
        let root_text =
            std::fs::read_to_string(roots.config.path.join("zones/home-arpa/records.zone"))
                .unwrap();
        assert_eq!(root_text, records, "the configuration root holds it");

        checkpoint_zone(&roots, "home-arpa").unwrap();
        assert_eq!(current(), before + 1, "a second run writes nothing");

        let missing = checkpoint_zone(&roots, "lab").expect_err("no such zone");
        assert!(missing.contains("holds no such zone"), "{missing}");
        let file = zone_file(&dir, "static.zone", ZONE);
        import_zone(&roots, "static-arpa", Some("static.arpa"), &file).unwrap();
        let none = checkpoint_zone(&roots, "static-arpa").expect_err("no journal");
        assert!(none.contains("it has no journal"), "{none}");
        journaled(&roots, "other-arpa", "other.arpa");
        freeze_zone(&roots, "other-arpa").unwrap();
        let frozen = checkpoint_zone(&roots, "other-arpa").expect_err("frozen");
        assert!(frozen.contains("is frozen since the freeze"), "{frozen}");
        damaged_journal(&roots, "lab-arpa", "lab.arpa");
        let damaged = checkpoint_zone(&roots, "lab-arpa").expect_err("damaged");
        assert!(damaged.contains("the zone is stopped"), "{damaged}");
    }

    /// `zone checkpoint` says that the new file is the export where the layout was lost, and why
    /// where the running revision did not serve. It promises nothing where it wrote nothing.
    #[test]
    fn a_zone_checkpoint_says_when_the_layout_of_the_file_was_lost() {
        let id = zone::ZoneId::new("home-arpa").unwrap();
        let made = |layout_kept: bool, unserved: Option<&str>| config::StoppedCheckpoint {
            checkpointed: config::Checkpointed::Made(config::Applied {
                id: config::CommandId::new("checkpoint:home-arpa".to_string()).unwrap(),
                revision: 9,
            }),
            layout_kept,
            unserved: unserved.map(str::to_string),
        };
        let kept = checkpoint_said(&id, &made(true, None));
        assert_eq!(kept.len(), 1, "{kept:?}");
        assert!(kept[0].starts_with("checkpointed zone home-arpa as revision 9"));
        let lost = checkpoint_said(&id, &made(false, Some("no revision serves")));
        assert_eq!(lost.len(), 3, "{lost:?}");
        assert!(lost[1].contains("no revision serves"), "{lost:?}");
        assert!(lost[2].contains("is the export of the zone"), "{lost:?}");
        let already = config::StoppedCheckpoint {
            checkpointed: config::Checkpointed::Already { revision: 9 },
            layout_kept: true,
            unserved: Some("no revision serves".to_string()),
        };
        let said = checkpoint_said(&id, &already);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("this run wrote nothing"), "{said:?}");
    }

    /// The header `name` of the request `request`, as the fake server kept it.
    fn header_of(request: &str, name: &str) -> Option<String> {
        request.lines().find_map(|line| {
            let (field, value) = line.split_once(':')?;
            field
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_string())
        })
    }

    /// `zone checkpoint` against a server that answers on the socket asks the server, with a key
    /// of its run and no `If-Match`, and says what it did. A refusal of the server is the refusal
    /// of the command, and an answer with no revision is no success.
    #[test]
    fn a_zone_checkpoint_goes_to_the_server_while_it_runs() {
        let dir = tempfile::tempdir().unwrap();
        let seen = fake_server(dir.path(), |_| {
            http(
                "200 OK",
                "Content-Type: application/json\r\n",
                r#"{"zone": "home-arpa", "result": "made", "revision": 14, "command": "c", "text": "export"}"#,
            )
        });
        checkpoint_command(&fake_roots(dir.path()), "home-arpa").unwrap();
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert!(
            requests[0].starts_with("POST http://localhost/api/zones/home-arpa/checkpoint "),
            "{requests:?}"
        );
        assert!(
            header_of(&requests[0], "idempotency-key").is_some(),
            "{requests:?}"
        );
        assert!(
            header_of(&requests[0], "if-match").is_none(),
            "{requests:?}"
        );

        let dir = tempfile::tempdir().unwrap();
        fake_server(dir.path(), |_| {
            problem(
                "422 Unprocessable Entity",
                "invalid-configuration",
                "zone home-arpa takes no checkpoint: it has no journal",
            )
        });
        let error = checkpoint_command(&fake_roots(dir.path()), "home-arpa")
            .expect_err("the server refuses");
        assert!(error.contains("it has no journal"), "{error}");

        let dir = tempfile::tempdir().unwrap();
        fake_server(dir.path(), |_| http("200 OK", "", "{}"));
        let error =
            checkpoint_command(&fake_roots(dir.path()), "home-arpa").expect_err("no revision");
        assert!(error.contains("said nothing about a revision"), "{error}");
    }

    /// Where the server answers that its changes are full, or that the checkpoint has not
    /// settled, `zone checkpoint` asks again with the same key, and takes the answer of the first
    /// try. Review found a retry that made a second checkpoint, and one that gave the key up.
    #[test]
    fn a_zone_checkpoint_asks_again_with_the_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let tries = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&tries);
        let seen = fake_server_of(dir.path(), move |_| {
            match counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 => problem(
                    "503 Service Unavailable",
                    "too-many-changes",
                    "8 changes are already waiting for the write path. Try again in a moment",
                ),
                1 => problem(
                    "503 Service Unavailable",
                    "still-writing",
                    "It runs as command api:1. Send the request again with the same \
                     Idempotency-Key, which answers what that command did",
                ),
                _ => http(
                    "200 OK",
                    "Content-Type: application/json\r\n",
                    r#"{"zone": "home-arpa", "result": "made", "revision": 14, "command": "api:1"}"#,
                ),
            }
        });
        checkpoint_command(&fake_roots(dir.path()), "home-arpa").unwrap();
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 3, "{requests:?}");
        let keys: Vec<_> = requests
            .iter()
            .map(|request| header_of(request, "idempotency-key"))
            .collect();
        assert!(keys[0].is_some(), "{requests:?}");
        assert!(
            keys.iter().all(|key| *key == keys[0]),
            "one key for every try"
        );
    }

    /// The text of `path` in the running revision.
    fn held_text(roots: &Roots, path: &str) -> String {
        held(roots, path).unwrap_or_else(|| panic!("no {path} in the running revision"))
    }

    /// A journal of three updates for the zone `id` of the name `name`, the last frame damaged.
    /// A manager with a live pointer serves the zone, as a started server would.
    fn damaged_journal(roots: &Roots, id: &str, name: &str) {
        journaled(roots, id, name);
        let journal = roots.state.path.join(format!("zones/{id}/updates.jnl"));
        let mut bytes = std::fs::read(&journal).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&journal, &bytes).unwrap();
    }

    /// The frames that the journal of a zone holds, as the last sequence in its file.
    fn last_kept(roots: &Roots, id: &str) -> u64 {
        let path = roots.state.path.join(format!("zones/{id}/updates.jnl"));
        let bytes = std::fs::read(path).unwrap();
        let reading = zone::journal::read(&bytes).unwrap();
        reading.header.base + u64::try_from(reading.transactions.len()).unwrap()
    }

    /// `zone journal cut` keeps the whole frames of a damaged journal with one audit row, and a
    /// second run is refused, because the cut journal replays. It refuses a zone that the
    /// configuration does not hold, a root that another process holds, and a point past the good
    /// frames. `--at` picks an earlier point.
    #[test]
    fn a_journal_cut_keeps_the_good_frames_once_with_the_server_stopped() {
        let (_dir, roots) = adopted();
        damaged_journal(&roots, "home-arpa", "home.arpa");

        let held = claim(&roots, "x").unwrap();
        let error = cut_journal(&roots, "home-arpa", None).expect_err("the root is held");
        assert!(error.contains(ZONE_JOURNAL_WAY_OUT), "{error}");
        drop(held);
        let past = cut_journal(&roots, "home-arpa", Some(3)).expect_err("past the good frames");
        assert!(past.contains("whole frames up to transaction 2"), "{past}");

        cut_journal(&roots, "home-arpa", Some(1)).unwrap();
        let journal = roots.state.path.join("zones/home-arpa/updates.jnl");
        let bytes = std::fs::read(&journal).unwrap();
        let (header, _) = zone::journal::Header::read(&bytes).unwrap();
        let control = state::ControlStore::open(&roots.state.path).unwrap();
        let row = control.journal(header.id.octets()).unwrap().unwrap();
        assert!(row.in_place && !row.remake);
        assert!(matches!(
            control.replacement(header.id.octets()).unwrap(),
            Some(state::Replacement::Cut { at: 1, .. })
        ));
        let audit = control.audit(0, 10).unwrap();
        let rows: Vec<_> = audit
            .iter()
            .filter(|row| row.summary == "zone journal cut home-arpa at 1")
            .collect();
        assert_eq!(rows.len(), 1, "{audit:?}");
        assert_eq!(rows[0].state, tadoru_core::CommandState::Activated);
        drop(control);

        let again = cut_journal(&roots, "home-arpa", None).expect_err("the journal replays");
        assert!(again.contains("does not stop it"), "{again}");
        let missing = cut_journal(&roots, "lab", None).expect_err("no such zone");
        assert!(missing.contains("holds no zone"), "{missing}");
    }

    /// A cut with no `--at` keeps the last good frame. Each run records an audit row with the
    /// origin `Api` and the name of the user, and two runs record two ids.
    #[test]
    fn a_journal_cut_at_the_default_point_records_its_origin_and_its_own_id() {
        let (_dir, roots) = adopted();
        damaged_journal(&roots, "home-arpa", "home.arpa");
        damaged_journal(&roots, "lab", "lab.example");
        assert_eq!(last_kept(&roots, "home-arpa"), 2);

        cut_journal(&roots, "home-arpa", None).unwrap();
        cut_journal(&roots, "lab", None).unwrap();
        assert_eq!(last_kept(&roots, "home-arpa"), 2);
        assert_eq!(last_kept(&roots, "lab"), 2);

        let control = state::ControlStore::open(&roots.state.path).unwrap();
        let audit = control.audit(0, 20).unwrap();
        let rows: Vec<_> = audit
            .iter()
            .filter(|row| row.summary.starts_with("zone journal cut "))
            .collect();
        assert_eq!(rows.len(), 2, "{audit:?}");
        let mut summaries: Vec<_> = rows.iter().map(|row| row.summary.as_str()).collect();
        summaries.sort_unstable();
        assert_eq!(
            summaries,
            [
                "zone journal cut home-arpa at 2",
                "zone journal cut lab at 2"
            ]
        );
        assert_ne!(rows[0].id, rows[1].id);
        for row in rows {
            assert_eq!(row.origin, config::ChangeOrigin::Api { user: whoami() });
        }
    }

    /// A root whose zone `home-arpa` takes the journal command `case`: a cut of a damaged
    /// journal, or a remake of a zone with no journal.
    #[cfg(debug_assertions)]
    fn journal_command_root(case: &str) -> (tempfile::TempDir, Roots) {
        let (dir, roots) = adopted();
        match case {
            "cut" => damaged_journal(&roots, "home-arpa", "home.arpa"),
            _ => {
                let file = zone_file(&dir, "home.zone", ZONE);
                import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
            }
        }
        (dir, roots)
    }

    /// The journal command `case` on zone `home-arpa`, as the command line runs it.
    #[cfg(debug_assertions)]
    fn run_journal_command(roots: &Roots, case: &str) -> Result<String, String> {
        match case {
            "cut" => cut_journal(roots, "home-arpa", None),
            _ => remake_journal(roots, "home-arpa"),
        }
    }

    /// The audit rows of the journal command `case`.
    #[cfg(debug_assertions)]
    fn journal_command_rows(roots: &Roots, case: &str) -> usize {
        let control = state::ControlStore::open(&roots.state.path).unwrap();
        let audit = control.audit(0, 10).unwrap();
        audit
            .iter()
            .filter(|row| row.summary.starts_with(&format!("zone journal {case}")))
            .count()
    }

    /// The first line that the journal command `case` of [`journal_command_root`] says once it is
    /// made, what it drops, and the start of its last line.
    #[cfg(debug_assertions)]
    fn journal_command_lines(case: &str) -> (&'static str, &'static str) {
        match case {
            "cut" => (
                "1 updates of zone home-arpa past update 2 are gone",
                "cut the journal of zone home-arpa at update 2 as journal ",
            ),
            _ => (
                "zone home-arpa had no journal, so none is replaced",
                "made the journal of zone home-arpa again as journal ",
            ),
        }
    }

    /// The id of the journal that the file `name` of zone `home-arpa` holds, in hexadecimal.
    #[cfg(debug_assertions)]
    fn journal_id_of(roots: &Roots, name: &str) -> String {
        let bytes = std::fs::read(roots.state.path.join("zones/home-arpa").join(name)).unwrap();
        let (header, _) = zone::journal::Header::read(&bytes).unwrap();
        header
            .id
            .octets()
            .iter()
            .map(|octet| format!("{octet:02x}"))
            .collect()
    }

    /// Whether the line of the journal that a cut or a remake made, which starts with `made`, is the
    /// last of `lines`, or comes right before the line that the freeze state of the zone is not
    /// certain, which a cut or a remake of a damaged journal prints last (task 15e).
    #[cfg(debug_assertions)]
    fn made_last(lines: &[&str], made: &str, case: &str) -> bool {
        let freeze = format!(
            "the freeze state of zone home-arpa is not certain after this {case}, so the next \
             start stops the zone with freeze-uncertain"
        );
        match lines {
            [.., line] if line.starts_with(made) => true,
            [.., line, last] => line.starts_with(made) && last.starts_with(&freeze),
            _ => false,
        }
    }

    /// A cut or a remake whose new journal fails at its write records nothing, and says that a run
    /// again decides afresh. It says nothing of what is gone, because nothing is. The run again
    /// works, and says what it dropped before its last line (plan pass CBP-003).
    #[cfg(debug_assertions)]
    #[test]
    fn a_journal_command_whose_new_journal_fails_records_nothing() {
        for case in ["cut", "remake"] {
            let (_dir, roots) = journal_command_root(case);
            config::fail_next_new_journal_for_tests();
            let error = run_journal_command(&roots, case).expect_err("the new journal fails");
            let words = format!("the {case} of zone home-arpa could not write its new journal: ");
            assert!(error.starts_with(&words), "{case}: {error}");
            assert!(
                error.ends_with("Nothing was recorded, so a run again decides it afresh"),
                "{case}: {error}"
            );
            let new = roots.state.path.join("zones/home-arpa/updates.jnl.new");
            assert!(!new.exists(), "{case}");
            assert_eq!(journal_command_rows(&roots, case), 0, "{case}");
            let said = run_journal_command(&roots, case).unwrap();
            let lines: Vec<&str> = said.lines().collect();
            let (first, last) = journal_command_lines(case);
            assert_eq!(lines.first(), Some(&first), "{case}: {said}");
            assert!(made_last(&lines, last, case), "{case}: {said}");
            assert_eq!(journal_command_rows(&roots, case), 1, "{case}");
        }
    }

    /// A cut or a remake whose record in the ledger fails, inside its transaction and before its
    /// commit, says that the ledger may not hold it, so a run again finishes it or decides
    /// afresh, and what it drops where a run again finishes it. No row holds it, and the new
    /// journal stays in `updates.jnl.new`. The run again moves that file to
    /// `updates.jnl.replaced`, decides afresh, says what it drops, and records one row (review
    /// RCB-001).
    #[cfg(debug_assertions)]
    #[test]
    fn a_journal_command_whose_record_fails_is_decided_afresh() {
        for case in ["cut", "remake"] {
            let (_dir, roots) = journal_command_root(case);
            config::fail_journal_step_for_tests(2);
            let error = run_journal_command(&roots, case).expect_err("the record fails");
            let words = format!(
                "the {case} of zone home-arpa could not record its new journal in the ledger: "
            );
            assert!(error.starts_with(&words), "{case}: {error}");
            let (first, last) = journal_command_lines(case);
            let then = format!(
                "The ledger may not have recorded it, so a run again finishes it or decides it \
                 afresh. Where a run again finishes it:\n{first}"
            );
            assert!(error.ends_with(&then), "{case}: {error}");
            assert_eq!(journal_command_rows(&roots, case), 0, "{case}");
            let left = journal_id_of(&roots, "updates.jnl.new");
            let said = run_journal_command(&roots, case).unwrap();
            let lines: Vec<&str> = said.lines().collect();
            assert_eq!(lines.first(), Some(&first), "{case}: {said}");
            assert!(made_last(&lines, last, case), "{case}: {said}");
            assert_eq!(journal_command_rows(&roots, case), 1, "{case}");
            assert_eq!(
                journal_id_of(&roots, "updates.jnl.replaced"),
                left,
                "{case}"
            );
            assert_ne!(journal_id_of(&roots, "updates.jnl"), left, "{case}");
        }
    }

    /// A cut or a remake that fails after its record, at the move of the old journal aside, says
    /// that the next run finishes it, and what it drops then, with each command that waits: the cut
    /// has one. The run again finishes it and names the new journal and the point alone, with the
    /// one row of the first run (review RCB-002, RCBC-003).
    #[cfg(debug_assertions)]
    #[test]
    fn a_journal_command_that_fails_after_its_record_says_what_it_drops() {
        for case in ["cut", "remake"] {
            let (_dir, roots) = journal_command_root(case);
            let (first, _) = journal_command_lines(case);
            let mut lines = vec![first.to_string()];
            if case == "cut" {
                let control = state::ControlStore::open(&roots.state.path).unwrap();
                let origin = config::ChangeOrigin::DynamicUpdate {
                    zone: "home-arpa".into(),
                };
                let waiting = config::CommandId::new("u0").unwrap();
                control
                    .record_without_revision(&waiting, &origin, "update", &["home-arpa"], 260)
                    .unwrap();
                lines.push(
                    "command u0 waits for zone home-arpa. The cut leaves it to the next start, \
                     which reads it against the new journal"
                        .to_string(),
                );
            }
            config::fail_journal_step_for_tests(3);
            let error = run_journal_command(&roots, case).expect_err("a step fails");
            let start =
                format!("the {case} of zone home-arpa could not move its old journal aside: ");
            assert!(error.starts_with(&start), "{case}: {error}");
            let then = format!(
                "Run this again, which finishes what this run made, and then:\n{}",
                lines.join("\n")
            );
            assert!(error.ends_with(&then), "{case}: {error}");
            assert_eq!(journal_command_rows(&roots, case), 1, "{case}");
            let said = run_journal_command(&roots, case).unwrap();
            let journal = journal_id_of(&roots, "updates.jnl");
            let finished = match case {
                "cut" => format!(
                    "an earlier writer cut the journal of zone home-arpa, and this run finished \
                     it. Journal {journal} is in place, cut at update 2. Start the server\n"
                ),
                _ => format!(
                    "an earlier writer made the journal of zone home-arpa again as journal \
                     {journal}, and this run finished it. Start the server\n"
                ),
            };
            assert_eq!(said, finished, "{case}");
            assert_eq!(journal_command_rows(&roots, case), 1, "{case}");
        }
    }

    /// A cut or a remake whose record in place fails after the update of the ledger landed says
    /// that its new journal is in place, that a run again or a start records it where the ledger
    /// did not, and what it drops. The ledger holds it in place, so the run again finds a zone
    /// that replays, is refused, and changes no file and no row (review RCBC-001).
    #[cfg(debug_assertions)]
    #[test]
    fn a_journal_command_whose_record_in_place_fails_says_its_journal_is_in_place() {
        for case in ["cut", "remake"] {
            let (_dir, roots) = journal_command_root(case);
            config::fail_journal_step_for_tests(5);
            let error = run_journal_command(&roots, case).expect_err("the record in place fails");
            let start = format!(
                "the {case} of zone home-arpa could not record its new journal in place: a \
                 failure after the record, for a test. "
            );
            assert!(error.starts_with(&start), "{case}: {error}");
            let (first, _) = journal_command_lines(case);
            let then = format!(
                "The new journal is in place. Run this again or start the server, which records \
                 it in place where the ledger did not. Now that it is in place:\n{first}"
            );
            assert!(error.ends_with(&then), "{case}: {error}");
            let directory = roots.state.path.join("zones/home-arpa");
            let files = || {
                let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(&directory)
                    .unwrap()
                    .map(|entry| {
                        let entry = entry.unwrap();
                        let name = entry.file_name().to_string_lossy().into_owned();
                        (name, std::fs::read(entry.path()).unwrap_or_default())
                    })
                    .collect();
                files.sort();
                files
            };
            let before = files();
            let control = state::ControlStore::open(&roots.state.path).unwrap();
            let bytes = std::fs::read(directory.join("updates.jnl")).unwrap();
            let (header, _) = zone::journal::Header::read(&bytes).unwrap();
            let row = control.journal(header.id.octets()).unwrap().unwrap();
            assert!(row.in_place, "{case}");
            drop(control);
            let again = run_journal_command(&roots, case).expect_err("the zone replays");
            assert!(again.contains("does not stop it"), "{case}: {again}");
            assert_eq!(files(), before, "{case}");
            assert_eq!(journal_command_rows(&roots, case), 1, "{case}");
        }
    }

    /// A new zone goes in as one revision, `zone.toml` and `records.zone` together, and the
    /// records keep the text as it was written. Its export reads back as the same zone.
    #[test]
    fn an_import_makes_a_zone_in_one_revision() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();

        let manager = open(&roots).unwrap();
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(2),
            "one revision"
        );
        assert_eq!(
            held(&roots, "zones/home-arpa/records.zone").as_deref(),
            Some(ZONE),
            "the text as written, its comment included"
        );
        let meta = held(&roots, "zones/home-arpa/zone.toml").expect("zone.toml");
        assert_eq!(meta, "name = \"home.arpa\"\nkind = \"primary\"\n");
        // The manager writes the record of the revisions, so the export waits for it to close,
        // as an export waits for any writer that holds no lock.
        drop(manager);

        let Exported { text, anames, .. } = zone_text(&roots, "home-arpa").unwrap();
        assert!(anames.is_empty());
        assert!(text.starts_with("$ORIGIN home.arpa.\n"), "{text}");
        let again = zone::Zone::read(
            zone::ZoneId::new("home-arpa").unwrap(),
            dns_proto::Name::from_text("home.arpa").unwrap(),
            &text,
        )
        .expect("the export reads back");
        assert_eq!(again.records(), 4);
    }

    /// `--name` makes a zone and `--replace` replaces one, and each refuses the other's case.
    #[test]
    fn an_import_names_the_zone_it_needs() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        let missing = import_zone(&roots, "home-arpa", None, &file).expect_err("no zone yet");
        assert!(missing.contains("there is no zone home-arpa"), "{missing}");

        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        let exists =
            import_zone(&roots, "home-arpa", Some("home.arpa"), &file).expect_err("a second one");
        assert!(exists.contains("--replace"), "{exists}");

        let bad = import_zone(&roots, "Home_Arpa", Some("home.arpa"), &file).expect_err("an id");
        assert!(bad.contains("is not a zone id"), "{bad}");
    }

    /// `--replace` puts in the new records and takes out every other master file of the zone,
    /// because the imported file holds all the records. The same text again changes nothing.
    #[test]
    fn a_replace_takes_the_included_files_out() {
        let (dir, roots) = adopted();
        let manager = open(&roots).unwrap();
        let directory = PathBuf::from("zones/home-arpa");
        submit_payload(
            &manager,
            Payload::Batch(vec![
                Payload::CreateFile {
                    path: directory.join("zone.toml"),
                    content: "name = \"home.arpa\"\nkind = \"primary\"\n".to_string(),
                },
                Payload::CreateFile {
                    path: directory.join("records.zone"),
                    content: format!("{ZONE}$INCLUDE iot.zone iot\n"),
                },
                Payload::CreateFile {
                    path: directory.join("iot.zone"),
                    content: "plug IN A 192.168.2.1\n".to_string(),
                },
            ]),
            None,
        )
        .unwrap();
        drop(manager);

        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", None, &file).unwrap();
        assert_eq!(
            held(&roots, "zones/home-arpa/records.zone").as_deref(),
            Some(ZONE)
        );
        assert_eq!(
            held(&roots, "zones/home-arpa/iot.zone"),
            None,
            "the included file went"
        );

        let manager = open(&roots).unwrap();
        let before = manager.generations().current().unwrap();
        drop(manager);
        import_zone(&roots, "home-arpa", None, &file).unwrap();
        let manager = open(&roots).unwrap();
        assert_eq!(
            manager.generations().current().unwrap(),
            before,
            "no new revision"
        );
    }

    /// An imported file holds all its records, so an `$INCLUDE` in it is refused with a message
    /// that says so, and nothing is written.
    #[test]
    fn an_import_with_an_include_is_refused() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", &format!("{ZONE}$INCLUDE iot.zone\n"));
        let refused =
            import_zone(&roots, "home-arpa", Some("home.arpa"), &file).expect_err("an include");
        assert!(refused.contains("line 7"), "{refused}");
        assert!(refused.contains("holds all the records"), "{refused}");
        assert_eq!(held(&roots, "zones/home-arpa/zone.toml"), None);

        // A line that does not read names its line and the problem.
        let file = zone_file(
            &dir,
            "bad.zone",
            &format!("{ZONE}lamp IN A not-an-address\n"),
        );
        let refused =
            import_zone(&roots, "home-arpa", Some("home.arpa"), &file).expect_err("a bad line");
        assert!(refused.contains("line 7"), "{refused}");
        assert!(refused.contains("not-an-address"), "{refused}");
    }

    /// The state root held by another command, with nothing that answers on the socket, refuses
    /// the import with the way out: a running server would have taken it over the socket.
    #[test]
    fn an_import_beside_a_held_root_names_the_way_out() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        let _held = Owner::take(&roots.state.path).unwrap();
        let refused = import_zone(&roots, "home-arpa", Some("home.arpa"), &file)
            .expect_err("the lock is taken");
        assert!(
            refused.contains("Nothing answers on the socket"),
            "{refused}"
        );
        assert!(refused.contains("Wait for that command"), "{refused}");
    }

    /// Before the first start, the config root is what runs, so a zone there exists to both forms.
    #[test]
    fn an_import_before_the_first_start_reads_the_config_root() {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| Decided {
            path: dir.path().join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        let zone = roots.config.path.join("zones/home-arpa");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("zone.toml"), "name = \"home.arpa\"\n").unwrap();
        std::fs::write(zone.join("records.zone"), ZONE).unwrap();

        let file = zone_file(
            &dir,
            "new.zone",
            &format!("{ZONE}printer IN A 192.168.1.20\n"),
        );
        let exists =
            import_zone(&roots, "home-arpa", Some("home.arpa"), &file).expect_err("it is there");
        assert!(exists.contains("--replace"), "{exists}");
        import_zone(&roots, "home-arpa", None, &file).unwrap();
        let records = held(&roots, "zones/home-arpa/records.zone").unwrap();
        assert!(records.contains("printer"), "{records}");
    }

    /// A zone in the config root that the server has not applied yet is not written over.
    #[test]
    fn an_import_refuses_a_zone_the_config_root_holds_unapplied() {
        let (dir, roots) = adopted();
        let zone = roots.config.path.join("zones/lab");
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("zone.toml"), "name = \"lab.home.arpa\"\n").unwrap();
        std::fs::write(zone.join("records.zone"), ZONE).unwrap();

        let file = zone_file(&dir, "lab.zone", ZONE);
        let refused =
            import_zone(&roots, "lab", Some("lab.home.arpa"), &file).expect_err("an edit waits");
        assert!(refused.contains("not what revision 1 holds"), "{refused}");
        assert!(refused.contains("Start the server"), "{refused}");
        assert_eq!(
            std::fs::read_to_string(zone.join("records.zone")).unwrap(),
            ZONE
        );
    }

    /// The comparison with the config root reads the directory of the zone alone, so a link
    /// elsewhere in the root, which a read of the whole root refuses, does not stop the import.
    #[cfg(unix)]
    #[test]
    fn an_import_reads_the_directory_of_its_zone_alone() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", roots.config.path.join("notes.toml")).unwrap();

        let file = zone_file(
            &dir,
            "new.zone",
            &format!("{ZONE}printer IN A 192.168.1.20\n"),
        );
        import_zone(&roots, "home-arpa", None, &file).unwrap();
        let records = held(&roots, "zones/home-arpa/records.zone").unwrap();
        assert!(records.contains("printer"), "{records}");
    }

    /// A `zones/` that is a link is refused, as the start refuses it, even where the tree it leads
    /// to holds the same files.
    #[cfg(unix)]
    #[test]
    fn an_import_refuses_a_zones_directory_that_is_a_link() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        let zones = roots.config.path.join("zones");
        let elsewhere = dir.path().join("elsewhere");
        std::fs::rename(&zones, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &zones).unwrap();

        let refused = import_zone(&roots, "home-arpa", None, &file).expect_err("a linked zones/");
        assert!(refused.contains("symbolic link"), "{refused}");
    }

    /// A zone directory spelled in another case is refused, as the start refuses it. On a
    /// filesystem that folds case the path lookup finds it, so only the entry tells.
    #[test]
    fn an_import_refuses_a_zone_directory_spelled_another_way() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        let zones = roots.config.path.join("zones");
        std::fs::rename(zones.join("home-arpa"), zones.join("Home-Arpa")).unwrap();

        let refused = import_zone(&roots, "home-arpa", None, &file).expect_err("another spelling");
        assert!(refused.contains("spelled another way"), "{refused}");
    }

    /// The owners that the warning names come from the lines of the export alone: the owners that
    /// the zone holds, a wildcard owner and the apex included, also past the bound of a file that
    /// the reader of a zone sets. Review found a read of the whole zone, which refused such an
    /// export and lost the warning.
    #[test]
    fn the_aname_owners_of_an_export_are_read_from_its_lines() {
        let apex = dns_proto::Name::from_text("home.arpa.").unwrap();
        let text = format!(
            "{ZONE}@ IN ANAME nas\nwww 60 IN ANAME nas\nwww 60 IN ANAME ns\n*.dyn IN ANAME nas\n"
        );
        let zone = zone::Zone::read(zone_id("home-arpa").unwrap(), apex, &text).unwrap();
        let held: Vec<String> = zone
            .anames()
            .iter()
            .map(|owner| owner.name().to_string())
            .collect();
        let mut found = aname_owners_in(&zone.export());
        found.sort();
        let mut wanted = held.clone();
        wanted.sort();
        assert_eq!(found, wanted);
        assert_eq!(wanted.len(), 3, "{wanted:?}");

        let mut large = zone.export();
        while large.len() <= zone::MAX_TEXT_BYTES {
            large.push_str("host-with-a-long-name-for-the-bound IN A 192.168.1.20\n");
        }
        large.push_str("last IN ANAME nas\n;off old IN ANAME nas\n");
        let found = aname_owners_in(&large);
        assert!(
            found.contains(&String::from("last.home.arpa.")),
            "{found:?}"
        );
        assert_eq!(found.len(), 4, "{found:?}");
        assert!(aname_owners_in("no origin\nwww IN ANAME nas\n").is_empty());
    }

    /// The export names the ANAME owners, which the command prints on standard error, and a zone
    /// that the revision does not hold is refused by name.
    #[test]
    fn an_export_names_the_aname_owners() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", &format!("{ZONE}www IN ANAME nas\n"));
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        let Exported { text, anames, .. } = zone_text(&roots, "home-arpa").unwrap();
        assert_eq!(anames, ["www.home.arpa."]);
        assert!(text.contains("ANAME"), "{text}");

        let missing = zone_text(&roots, "other").expect_err("no such zone");
        assert!(missing.contains("holds no zone other"), "{missing}");
    }

    /// With no server, the export takes the lock and says so on standard error.
    #[test]
    fn an_export_with_no_server_names_the_lock() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        let Exported { notes, .. } = zone_text(&roots, "home-arpa").unwrap();
        assert!(
            notes.iter().any(|note| note.contains("holds the lock")),
            "{notes:?}"
        );
    }

    /// A lock that no server holds is another command line, and the export refuses rather than
    /// read the state root while it works.
    #[test]
    fn an_export_refuses_a_lock_that_no_server_holds() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        let held = Owner::take(&roots.state.path).unwrap();
        let refused = zone_text(&roots, "home-arpa").expect_err("another command line");
        assert!(refused.contains("another command line"), "{refused}");
        drop(held);
    }

    /// A state root with no lock file is refused, and the export makes no file in it: run as root,
    /// a lock file that it made would be root's, and the user of the server could not start.
    /// Review found the lock made with the open.
    #[test]
    fn an_export_makes_no_lock_file() {
        fn tree(dir: &std::path::Path, out: &mut Vec<(std::path::PathBuf, u64)>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let metadata = entry.metadata().unwrap();
                out.push((entry.path(), metadata.len()));
                if metadata.is_dir() {
                    tree(&entry.path(), out);
                }
            }
        }
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        let lock = roots.state.path.join(state::owner::FILE);
        std::fs::remove_file(&lock).unwrap();
        let mut before = Vec::new();
        tree(&roots.state.path, &mut before);
        before.sort();

        let refused = zone_text(&roots, "home-arpa").expect_err("no lock file");
        assert!(refused.contains("no server took"), "{refused}");
        assert!(!refused.contains("sudo -u tadoru"), "{refused}");
        let mut after = Vec::new();
        tree(&roots.state.path, &mut after);
        after.sort();
        assert_eq!(after, before);
        assert!(!lock.exists());
    }

    /// A state root that a restore did not finish is refused under the lock.
    #[test]
    fn an_export_refuses_a_restore_that_did_not_finish() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        std::fs::write(
            state::backup::unfinished_path(&roots.state.path),
            "a mark\n",
        )
        .unwrap();
        let refused = zone_text(&roots, "home-arpa").expect_err("with no server");
        assert!(refused.contains("did not finish"), "{refused}");
    }

    /// A user who cannot take the lock of the state root is told to run the export as the user
    /// of the server or as root.
    #[test]
    fn an_export_names_the_user_to_run_as() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        let lock = roots.state.path.join(state::owner::FILE);
        drop(Owner::take(&roots.state.path).unwrap());
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
        // A process that opens every file, as root does, cannot test this.
        if std::fs::File::open(&lock).is_err() {
            let refused = zone_text(&roots, "home-arpa").expect_err("a lock it cannot take");
            assert!(refused.contains("sudo -u tadoru"), "{refused}");
        }
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// With the lock free, the export takes it and reads the journal of the zone as the start
    /// does, so a journal that does not read refuses it, and the lock is free again after.
    #[test]
    fn an_export_reads_the_journal_under_the_lock() {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        let journal = roots
            .state
            .path
            .join("zones/home-arpa")
            .join(config::journal::FILE);
        std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
        std::fs::write(&journal, [0x55; 200]).unwrap();
        let refused = zone_text(&roots, "home-arpa").expect_err("a journal that does not read");
        assert!(refused.contains("stops the zone"), "{refused}");
        drop(Owner::take(&roots.state.path).expect("the export let the lock go"));
    }
}
