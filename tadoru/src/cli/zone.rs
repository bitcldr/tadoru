//! `tadoru zone`: the commands that read and change the zones from a shell.

use std::path::{Path, PathBuf};
use tadoru_core::UnixSeconds;

use dns_proto::Serial;

use super::blocklist_status::when;
use super::config_command::submit_payload;
use super::{
    Owner, Roots, acting, answering, asking, bounded_to, claim, journal_settle_freeze, open,
    problem_type, random_key, revision_of, revision_of_tag, say, whoami,
};

pub(in crate::cli) mod zone_catalog;
pub(in crate::cli) mod zone_convert;
pub(in crate::cli) mod zone_key;
pub(in crate::cli) mod zone_override;
pub(in crate::cli) mod zone_rollover;
pub(in crate::cli) mod zone_signing;

/// The kind that `zone create` makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum CreateKind {
    /// A primary zone, with a `records.zone` of the defaults.
    Primary,
    /// A secondary zone, which copies its records from its primaries by zone transfer.
    Secondary,
    /// A catalog zone, whose records the server builds from the zones that name it.
    Catalog,
    /// A secondary catalog zone, which copies the catalog zone of its primaries and makes a member
    /// zone for each zone that it lists under `--member-name`.
    SecondaryCatalog,
    /// The local root: a copy of the root zone that the walk reads in place of the root servers.
    LocalRoot,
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
            value_parser = clap::builder::PossibleValuesParser::new(settings::zone_defaults::SERIAL_WORDS)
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
    /// With `--kind secondary` it makes a secondary zone instead, which copies its records from
    /// its primaries. `--kind catalog` makes a catalog zone, `--kind secondary-catalog` a
    /// secondary catalog zone, and `--kind local-root` the local root, a copy of the root zone.
    ///
    /// A secondary zone needs `--primary` and takes no `--name-server` and no `--address`. It
    /// holds no records until its first transfer, so `tadoru zone list` shows it as `unloaded`
    /// until then. A catalog zone takes `--name` alone. A secondary catalog zone needs `--primary`
    /// and `--member-name`, as a secondary zone with the names under which it makes its members.
    /// The local root takes no `--name`, because its name is `.`, and takes one to 16 `--primary`,
    /// or none for the built-in list of the servers that offer the root zone. It needs the server
    /// running. A zone of that id that exists is refused, so where
    /// the answer of a create was lost, the refusal says that the create can have landed.
    Create {
        /// The id of the new zone, the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
        /// The name the zone answers for, such as `home.arpa`. Every kind needs it but the local
        /// root, whose name is `.`.
        #[arg(
            long,
            value_name = "NAME",
            // `--kind` left out is a primary, and `required_if_eq_any` reads no default value.
            required_unless_present = "kind",
            required_if_eq_any([
                ("kind", "primary"),
                ("kind", "secondary"),
                ("kind", "catalog"),
                ("kind", "secondary-catalog"),
            ])
        )]
        name: Option<String>,
        /// The kind of the new zone.
        #[arg(long, value_enum, default_value = "primary")]
        kind: CreateKind,
        /// The name server of the NS record of a primary. Left out, `zones.name_server` of
        /// `server.toml`.
        #[arg(long, value_name = "HOST")]
        name_server: Option<String>,
        /// An address of the name server, where it is inside the zone. Give it once for each
        /// address.
        #[arg(long = "address", value_name = "ADDRESS")]
        addresses: Vec<std::net::IpAddr>,
        /// A primary of a secondary zone or of a secondary catalog zone: an address, with a port
        /// after it or none for 53. Give it once for each primary, one to eight. For the local
        /// root, a source of the root zone, one to 16, or none for the built-in list.
        #[arg(long = "primary", value_name = "ADDRESS")]
        primaries: Vec<String>,
        /// A pin of the key of a primary of a secondary zone over TLS or QUIC: the SHA-256 of its
        /// SubjectPublicKeyInfo, in 44 characters of padded standard base64, as `openssl dgst
        /// -sha256 -binary | base64` prints it. Give it once for each pin, one to eight. With a
        /// pin, a primary is trusted by its key alone, and no chain, name or date is checked.
        #[arg(
            long = "primary-pin",
            value_name = "PIN",
            num_args = 1,
            allow_hyphen_values = true
        )]
        primary_pins: Vec<String>,
        /// Show the client identity of this node to the primaries of a secondary zone over TLS or
        /// QUIC, which asks for mutual TLS. `tadoru transfer identity` prints its key, which each
        /// primary must allow.
        #[arg(long)]
        primary_client_certificate: bool,
        /// A name under which a secondary catalog zone makes its members, such as
        /// `partner.example`, or `.` for every name. Give it once for each name, one to 64.
        #[arg(long = "member-name", value_name = "NAME")]
        member_names: Vec<String>,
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
    /// Change the kind of a zone of the running server, or the source of a stub.
    ///
    /// A primary becomes a stub or a secondary, a stub becomes a primary or a secondary, and a
    /// secondary becomes a primary or a stub. A stub changes between its servers and its
    /// primaries. The zone keeps its apex, and moves to a new id with `--id`.
    ///
    /// The options are the keys of `POST /api/zones/{id}/convert`, which are those of
    /// `POST /api/zones` for the new kind, other than the name. A primary takes `--name-server`,
    /// `--address` and `--serial`. A stub takes `--primary` for a stub that learns its servers, or
    /// `--server` for a stub that holds a list of them. A secondary takes `--primary` alone. A
    /// secondary made a primary takes its records from its copy, so it takes no `--name-server`
    /// and no `--address`, and a secondary that holds no copy yet is refused. The server keeps the
    /// keys of the old `zone.toml` that the new kind takes, and the command prints those that went
    /// over and those that were dropped. With `--check` the server checks the convert as its save
    /// would, and changes nothing. It needs the server running. It reads the zone first and sends
    /// the convert against that read, so a change that landed in between is refused.
    Convert {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
        /// The kind of the zone after the change: `primary`, `stub` or `secondary`. A stub that
        /// changes its source names `stub`.
        #[arg(long, value_enum)]
        kind: zone_convert::ConvertKind,
        /// The name server of the NS record of a primary. Left out, `zones.name_server` of
        /// `server.toml`.
        #[arg(long, value_name = "HOST")]
        name_server: Option<String>,
        /// An address of the name server of a primary, where it is inside the zone. Give it once
        /// for each address.
        #[arg(long = "address", value_name = "ADDRESS")]
        addresses: Vec<std::net::IpAddr>,
        /// How the server moves the serial of a primary.
        #[arg(
            long,
            value_name = "SCHEME",
            value_parser = clap::builder::PossibleValuesParser::new(settings::zone_defaults::SERIAL_WORDS)
        )]
        serial: Option<String>,
        /// A primary of a stub that learns its servers, or of a secondary: an address, with a port
        /// after it or none for 53. Give it once for each primary.
        #[arg(long = "primary", value_name = "ADDRESS")]
        primaries: Vec<String>,
        /// A server of a stub that holds a list of them, as `NAME` or `NAME=ADDRESS,ADDRESS`, where
        /// the addresses are those of a server inside the zone. Give it once for each server.
        #[arg(long = "server", value_name = "SERVER")]
        servers: Vec<String>,
        /// A new id for the zone, the name of its directory under `zones/`.
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        /// Check the convert and print what it would do, and change nothing.
        #[arg(long)]
        check: bool,
    },
    /// Ask a stub zone that learns its servers from primaries, or a secondary zone, to refresh
    /// now, before its timers.
    ///
    /// The server starts a refresh at most once a minute for a zone, and the command prints what
    /// the ask did: whether it started a refresh, whether one runs, whether the zone waits for a
    /// free place, and when the next ask can start one. `GET /api/zones/{id}` shows the result, as
    /// `stub.last_try` or `secondary.last_try`. It needs the server running.
    Refresh {
        /// The zone, by the name of its directory under `zones/`.
        #[arg(value_name = "ZONE")]
        zone: String,
        /// For a secondary zone: take the whole zone by transfer, with no check of the serial
        /// first. A check that finds an equal serial keeps the copy, so this is the way to find a
        /// primary that kept its serial and changed its records.
        #[arg(long)]
        full: bool,
    },
    /// Make the journal of dynamic updates of a zone again, or cut it, where the server cannot use
    /// it, or state whether a zone was frozen.
    ///
    /// It needs the server stopped, because it writes the journal and the state file.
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
    /// The plan of a secondary catalog zone that waits for you.
    Catalog {
        #[command(subcommand)]
        what: zone_catalog::ZoneCatalogCommand,
    },
    /// The signing of a zone: its keys and the DS records for its parent zone.
    Signing {
        #[command(subcommand)]
        what: zone_signing::ZoneSigningCommand,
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

/// The value of `--old-serials`: two serials, `A..B`, the arc from A forward to B.
fn old_serials(text: &str) -> Result<state::OldSerials, String> {
    let (first, last) = text
        .split_once("..")
        .ok_or_else(|| format!("{text} is no range of serials: write it as A..B"))?;
    let serial = |part: &str| {
        part.parse::<u32>()
            .map(Serial::new)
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
    zone_with(command, roots, zone_catalog::Input::stdin)
}

/// [`zone`], where the confirms of `zone catalog release` and `zone signing override` read `input`. Only
/// these two call it, so no other command locks standard input, which `zone import -` reads.
fn zone_with(
    command: ZoneCommand,
    roots: impl FnOnce() -> Result<Roots, String>,
    input: impl FnOnce() -> zone_catalog::Input,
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
                true => super::zone_merge::zone_merge(&roots, &zone, replace_sets, &file),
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
        ZoneCommand::List { json } => (
            "list",
            roots()
                .and_then(|roots| list_text(&roots, json))
                .map(|text| print!("{text}")),
        ),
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
                let edits = super::zone_change::Edits::from_options(super::zone_change::Options {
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
                super::zone_change::zone_change(&roots, &zone, &edits)
            }),
        ),
        ZoneCommand::Create {
            zone,
            name,
            kind,
            name_server,
            addresses,
            primaries,
            primary_pins,
            primary_client_certificate,
            member_names,
        } => {
            let xot = Xot {
                pins: primary_pins,
                certificate: primary_client_certificate,
            };
            (
                "create",
                create_name_checked(kind, name.as_deref())
                    .and_then(|name| {
                        create_kind_checked(
                            kind,
                            name_server.as_deref(),
                            &addresses,
                            &primaries,
                            &member_names,
                        )
                        .map(|()| name)
                    })
                    .and_then(|name| xot.checked(kind, &primaries).map(|()| name))
                    .and_then(|name| {
                        roots().and_then(|roots| match kind {
                            CreateKind::Primary => create_zone(
                                &roots,
                                &zone,
                                &name,
                                name_server.as_deref(),
                                &addresses,
                            ),
                            CreateKind::Secondary => {
                                create_secondary_over(&roots, &zone, &name, &primaries, &xot)
                                    .map(|said| println!("{said}"))
                            }
                            CreateKind::Catalog => {
                                create_catalog(&roots, &zone, &name).map(|said| println!("{said}"))
                            }
                            CreateKind::SecondaryCatalog => create_secondary_catalog(
                                &roots,
                                &zone,
                                &name,
                                &primaries,
                                &member_names,
                            )
                            .map(|said| println!("{said}")),
                            CreateKind::LocalRoot => create_local_root(&roots, &zone, &primaries)
                                .map(|said| println!("{said}")),
                        })
                    }),
            )
        }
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
        ZoneCommand::Convert {
            zone,
            kind,
            name_server,
            addresses,
            serial,
            primaries,
            servers,
            id,
            check,
        } => (
            "convert",
            roots().and_then(|roots| {
                let convert = zone_convert::Convert {
                    kind,
                    name_server,
                    addresses,
                    serial,
                    primaries,
                    servers,
                    id,
                };
                zone_convert::convert_zone(&roots, &zone, &convert, check)
            }),
        ),
        ZoneCommand::Refresh { zone, full } => (
            "refresh",
            roots().and_then(|roots| match full {
                true => refresh_full(&roots, &zone).map(|said| say(format_args!("{said}"))),
                false => zone_convert::refresh_zone(&roots, &zone),
            }),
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
            journal_settle_freeze(&zone, not_frozen, frozen_at, roots),
        ),
        ZoneCommand::Catalog {
            what: zone_catalog::ZoneCatalogCommand::Release { zone, digest },
        } => (
            "catalog release",
            roots().and_then(|roots| {
                zone_catalog::release_zone(&roots, &zone, digest.as_deref(), input)
                    .map(|said| say(format_args!("{said}")))
            }),
        ),
        ZoneCommand::Signing { what } => {
            let (name, said) = zone_signing::run(roots, what, input);
            (
                name,
                said.map(|text| say(format_args!("{}", text.trim_end()))),
            )
        }
        ZoneCommand::Witness { what } => {
            let word = match &what {
                ZoneWitnessCommand::List => "witness list",
                ZoneWitnessCommand::Accept { .. } => "witness accept",
                ZoneWitnessCommand::Raise { .. } => "witness raise",
                ZoneWitnessCommand::Reset { .. } => "witness reset",
            };
            (
                word,
                roots().and_then(|roots| super::witness::run(&roots, what)),
            )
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
    let named = |error: String| format!("{}: {error}", certificate.display());
    let pem = std::fs::read(certificate).map_err(|error| named(error.to_string()))?;
    let certificate = crate::tlsa::certificate(&pem).map_err(named)?;
    println!("{}", crate::tlsa::line(&certificate, request)?);
    Ok(())
}

/// `zone export`: the zone at its head, as master file text on standard output.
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
pub(super) struct Exported {
    text: String,
    anames: Vec<String>,
    notes: Vec<String>,
}

/// The text of `zone export`.
///
/// A running server answers first, because it serves the zone at its head: the command reads
/// `GET /api/zones/{id}/export` over the socket, which admits the user of the server and root.
/// A server that answers and refuses, as for a zone it does not hold or one it stops,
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
pub(super) fn zone_text(roots: &Roots, zone: &str) -> Result<Exported, String> {
    let id = zone_id(zone)?;
    if let Some(server) = answering(roots)? {
        return zone_online(&server, &id);
    }
    if !roots.state.path.is_dir() {
        return Err("there is no configuration yet: nothing has been adopted".into());
    }
    // The lock with no create: run as root, a lock file that the export made would be root's,
    // and the user of the server could not take it again.
    match crate::cli::take_existing(&roots.state.path) {
        Ok(claim) => {
            restore_finished(roots)?;
            zone_at_head(roots, &id, claim)
        }
        Err(state::StoreError::Owned { .. }) => match answering(roots)? {
            Some(server) => zone_online(&server, &id),
            None => Err(String::from(
                "the state root is locked and no server answers on the socket, so another \
                 command line holds it. Run this again once it ends",
            )),
        },
        // A missing lock file, or the lock of an older build: the refusal says what to do.
        Err(error)
            if !roots.state.path.join(state::owner::FILE).exists()
                || roots.state.path.join(state::owner::OLDER).exists() =>
        {
            Err(error.to_string())
        }
        Err(error) => Err(format!(
            "{error}\n`tadoru zone export` runs as the user of the server or as root, as in \
             `sudo -u tadoru tadoru zone export {id}`"
        )),
    }
}

/// Refuse a state root that a restore started and did not finish: it holds part of one
/// installation and part of another, and the start refuses it too.
pub(super) fn restore_finished(roots: &Roots) -> Result<(), String> {
    match state::backup::unfinished(&roots.state.path) {
        false => Ok(()),
        true => Err(format!(
            "a restore of this state root started and did not finish, so it holds part of one \
             installation and part of another. Finish the restore first, or, where it cannot \
             finish, replace it with another archive: tadoru restore <archive> \
             --replace-unfinished, first without --yes. The mark is {}",
            state::backup::unfinished_path(&roots.state.path).display()
        )),
    }
}

/// The text of `zone export` under the lock of the state root, which `claim` holds: the zone at
/// its head, with its journal applied as the start applies it, and nothing written.
fn zone_at_head(roots: &Roots, id: &zone::ZoneId, claim: Owner) -> Result<Exported, String> {
    let claim = std::sync::Arc::new(claim);
    let keys = front::secrets::DnssecFiles::opener(std::sync::Arc::clone(&claim));
    let head = config::command::export::zone_at_head(roots, id, &claim, keys)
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
pub(super) fn import_zone(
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
        let mine = settings::zones::parts_in_set(&set, &running, &id)
            .map_err(|error| error.to_string())?;
        let checkout = config::zone_root::parts_in_root(&roots.config.path, &id)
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
    let directory = PathBuf::from(zone_store::zones::DIR).join(id.as_str());
    let meta_path = directory.join(settings::zones::META);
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
            settings::check_file(&meta_path, &config::zone_import::meta_text(name, serial))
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
            let raw: settings::raw::Zone =
                toml::from_str(&meta).map_err(|error| error.to_string())?;
            let apex = settings::zones::validate_meta(&raw, &meta_path)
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

/// The serial scheme that `word` names, one of `settings::zone_defaults::SERIAL_WORDS`.
fn serial_scheme(word: &str) -> Result<zone::SerialScheme, String> {
    [
        zone::SerialScheme::Increment,
        zone::SerialScheme::UnixTime,
        zone::SerialScheme::Date,
    ]
    .into_iter()
    .find(|scheme| settings::zone_defaults::serial_word(*scheme) == word)
    .ok_or_else(|| {
        format!(
            "{word} is no serial scheme. Give one of {}",
            settings::zone_defaults::SERIAL_WORDS.join(", ")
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
/// over the socket. With `name`, it makes the zone, and sends no `If-Match`. With no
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
                format!("&serial={}", settings::zone_defaults::serial_word(scheme))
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
pub(super) const ZONE_JOURNAL_WAY_OUT: &str =
    "Stop the server, run this again, and start it afterwards";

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

/// `zone thaw`: thaw a zone with the server stopped, and say where it stands.
pub(super) fn thaw_zone(
    roots: &Roots,
    zone: &str,
    serial: config::ThawSerial,
) -> Result<(), String> {
    let id = zone_id(zone)?;
    let _claim = claim(roots, ZONE_THAW_WAY_OUT)?;
    let manager = open(roots)?;
    let now = state::backup::now();
    let origin = config::ChangeOrigin::Api { user: whoami() };
    let thawed = manager
        .zones()
        .thaw(
            &id,
            command_id_of("thaw", &id, now.value())?,
            (origin, tadoru_core::rights::Authority::Socket, acting()),
            now,
            serial,
        )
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
/// timeout of the server, so this covers a checkpoint of a large zone.
const CHECKPOINT_TRIES: usize = 12;

/// How long `zone checkpoint` waits before it asks again, where the server has too many changes
/// waiting.
const CHECKPOINT_PAUSE: std::time::Duration = std::time::Duration::from_secs(2);

/// `zone checkpoint` against a server that is running: `POST /api/zones/{id}/checkpoint` over the
/// socket, whose kernel's word proves an operator. It sends an `Idempotency-Key` of its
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
/// the server stopped.
///
/// It refuses a state root that a restore did not finish, and every state that
/// [`config::StoppedHandle::checkpoint_with_server_stopped`] refuses. That serves the running
/// revision first, as the next start serves it and with nothing written, so the checkpoint counts
/// the room that the other zones with updates leave, and keeps the layout of the file where it
/// fits. The audit records the user who ran it.
pub(super) fn checkpoint_zone(roots: &Roots, zone: &str) -> Result<(), String> {
    let id = zone_id(zone)?;
    let _claim = claim(roots, ZONE_CHECKPOINT_WAY_OUT)?;
    restore_finished(roots)?;
    let live = std::sync::Arc::new(settings::Live::starting());
    let manager = open(roots)?.with_live(live);
    let origin = config::ChangeOrigin::Api { user: whoami() };
    let done = manager
        .stopped()
        .checkpoint_with_server_stopped(
            &id,
            (origin, tadoru_core::rights::Authority::Socket, acting()),
            state::backup::now(),
        )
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

/// `zone freeze`: freeze a zone with the server stopped, and say where it stands.
pub(super) fn freeze_zone(roots: &Roots, zone: &str) -> Result<(), String> {
    let id = zone_id(zone)?;
    let _claim = claim(roots, ZONE_FREEZE_WAY_OUT)?;
    let manager = open(roots)?;
    let now = state::backup::now();
    let origin = config::ChangeOrigin::Api { user: whoami() };
    match manager
        .zones()
        .freeze(
            &id,
            command_id_of("freeze", &id, now.value())?,
            (origin, tadoru_core::rights::Authority::Socket, acting()),
            now,
        )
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
/// file. The gate is the floor of this build
/// alone, which is the one verdict that refuses a resume.
fn resume_clock(roots: &Roots) -> Result<(), String> {
    let _claim = claim(roots, ZONE_CLOCK_WAY_OUT)?;
    let sample = zone_store::zone_clock::Reading::now();
    let gate = match sample.reading().wall() < crate::clock::floor() {
        true => tadoru_core::Clock::Wrong,
        false => tadoru_core::Clock::Assumed,
    };
    let resumed = zone_store::zone_clock::resume_stopped(&roots.state.path, sample, gate)
        .map_err(|refused| resume_refused(&refused))?;
    println!("{}", resumed_line(resumed.held_before));
    println!("{RESUME_AGAIN}");
    Ok(())
}

/// `zone clock resume` against a server that is running: `POST /api/zone-clock/resume` over the
/// socket, whose kernel's word proves an operator.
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

/// What a resume with the server stopped cannot do: the next start opens an outage again, which only
/// a resume ends where no time client sets the clock.
const RESUME_AGAIN: &str = "on a host with no time client, run it again once the server runs";

/// The line of a resume that ended a hold, or found none.
fn resumed_line(held_before: bool) -> &'static str {
    match held_before {
        true => "resumed the zone clock: it trusts the wall clock now, and holds no record back",
        false => "the zone clock was not held, and it trusts the wall clock now",
    }
}

/// The words of a refused resume with the server stopped.
fn resume_refused(refused: &zone_store::zone_clock::ResumeRefused) -> String {
    use zone_store::zone_clock::ResumeRefused;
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
/// whose kernel's word proves an operator. The server waits for the updates of the zone in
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
    println!("{}", thawed_online(&id, revision));
    Ok(())
}

/// What `zone thaw` says of a thaw that the server made. The answer does not say whether the zone
/// serves, and a signed zone that is held serves nothing and takes no update after it.
fn thawed_online(id: &zone::ZoneId, revision: u64) -> String {
    format!("thawed zone {id} as revision {revision}")
}

/// The server that `tadoru zone <word>` works on, or what to say where none answers on the socket.
/// The command works on the zones of the running server, so with no server it does nothing.
pub(super) fn zone_server(roots: &Roots, word: &str) -> Result<crate::socket::Running, String> {
    answering(roots)?.ok_or_else(|| {
        format!(
            "no server is answering on {}, and `tadoru zone {word}` works on the zones of the \
             running server. Start the server, then run this again",
            roots.runtime.path.join(crate::socket::SOCKET).display()
        )
    })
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
/// cause, or that the server gives while it writes. These commands send no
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
/// as JSON, as the text to print.
fn list_text(roots: &Roots, json: bool) -> Result<String, String> {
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
        return Ok(format!("{}\n", answer.body.trim()));
    }
    let rows: Vec<serde_json::Value> = serde_json::from_str(&answer.body)
        .map_err(|error| format!("the list of zones is not JSON this build reads: {error}"))?;
    Ok(zone_lines(&rows))
}

/// The `serving` word of a secondary zone row that holds no usable copy: `unloaded` or `expired`.
fn copy_stop(row: &serde_json::Value) -> Option<&str> {
    let kind = row.get("kind").and_then(serde_json::Value::as_str);
    let serving = row.get("serving").and_then(serde_json::Value::as_str);
    serving.filter(|word| kind == Some("secondary") && matches!(*word, "unloaded" | "expired"))
}

/// The lines of `zone list`, from the rows of `GET /api/zones`: the id, the name, the kind, the
/// state, the serial and the count of records, in columns, and what a zone answers where it is not
/// served as usual. A frozen zone gives the time of its freeze in UTC. A row with no serial and no
/// count, such as a stub zone, leaves those columns empty. Where a row names a catalog or is the
/// local root, a column after the count gives that of each row ([`note_of`]). A list with no such
/// row has no such column.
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
    let linked = rows.iter().any(|row| !note_of(row).is_empty());
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            let state = match (text(row, "state").as_str(), row.get("frozen_since")) {
                ("frozen", Some(since)) => match since.as_i64() {
                    Some(since) => format!("frozen since {}", when(since)),
                    None => String::from("frozen"),
                },
                // A secondary zone with no copy or with an expired one is not `static` to a
                // reader: it serves nothing, so its state is the word of that.
                (_, _) if copy_stop(row).is_some() => text(row, "serving"),
                (state, _) => state.to_owned(),
            };
            let serial =
                count(row, "serial").map_or_else(String::new, |serial| format!("serial {serial}"));
            let records = match (count(row, "records"), count(row, "records_off")) {
                (Some(1), off) => records_off("1 record", off),
                (Some(records), off) => records_off(&format!("{records} records"), off),
                (None, _) => String::new(),
            };
            let mut cells = vec![
                text(row, "id"),
                text(row, "name"),
                text(row, "kind"),
                state,
                serial,
                records,
            ];
            if linked {
                cells.push(note_of(row));
            }
            cells
        })
        .collect();
    let mut widths = vec![0; if linked { 7 } else { 6 }];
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
        if copy_stop(row).is_some() {
            // The state column says `unloaded` or `expired` already.
            line.push_str(&text(row, "reason"));
        } else if let Some(serving) = row.get("serving").and_then(serde_json::Value::as_str) {
            line.push_str(&format!("{serving}: {}", text(row, "reason")));
        }
        lines.push_str(line.trim_end());
        lines.push('\n');
    }
    lines
}

/// The column of a row of `zone list` after the count of records. For the local root, whether the
/// walk reads its copy: `in use`, or `not in use: REASON` with the word of the API. Else the
/// catalog of the zone: `made by Y` where a secondary catalog zone made it (`made_by`), `in
/// catalog X` where a catalog zone of this server lists it (`member_of`), both where both hold,
/// and empty where neither does.
fn note_of(row: &serde_json::Value) -> String {
    if let Some(in_use) = row
        .get("local_root")
        .and_then(|root| root.get("in_use"))
        .and_then(serde_json::Value::as_bool)
    {
        let reason = row
            .get("local_root")
            .and_then(|root| root.get("reason"))
            .and_then(serde_json::Value::as_str);
        return match (in_use, reason) {
            (true, _) => String::from("in use"),
            (false, Some(reason)) => format!("not in use: {reason}"),
            (false, None) => String::from("not in use"),
        };
    }
    let id = |key: &str| row.get(key).and_then(serde_json::Value::as_str);
    match (id("made_by"), id("member_of")) {
        (Some(made_by), Some(member_of)) => format!("made by {made_by}, in catalog {member_of}"),
        (Some(made_by), None) => format!("made by {made_by}"),
        (None, Some(member_of)) => format!("in catalog {member_of}"),
        (None, None) => String::new(),
    }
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
pub(super) fn records_refused(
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
            lines.push_str(&format!(" ; changed {}", file_io::moment::to_datetime(at)));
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

/// `zone create`: `POST /api/zones` with the zone of the defaults, over the socket. It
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

/// The refusals of the options of `zone create` that the kind decides, before a request goes. A
/// secondary zone needs a primary and takes no name server and no address, and a primary takes no
/// primary. A catalog zone takes none of them. A secondary catalog zone is a secondary that also
/// needs a member name, and only it takes one.
fn create_kind_checked(
    kind: CreateKind,
    name_server: Option<&str>,
    addresses: &[std::net::IpAddr],
    primaries: &[String],
    member_names: &[String],
) -> Result<(), String> {
    let copies = matches!(kind, CreateKind::Secondary | CreateKind::SecondaryCatalog);
    match kind {
        CreateKind::Primary if !primaries.is_empty() => Err(String::from(
            "--primary is the primary of a secondary zone: add --kind secondary, or take it out",
        )),
        CreateKind::Catalog
            if name_server.is_some() || !addresses.is_empty() || !primaries.is_empty() =>
        {
            Err(String::from(
                "--kind catalog takes --name alone: the server builds the records of a catalog \
                 zone from the zones that name it",
            ))
        }
        _ if kind != CreateKind::SecondaryCatalog && !member_names.is_empty() => Err(String::from(
            "--member-name is for a secondary catalog zone: add --kind secondary-catalog, or \
                 take it out",
        )),
        CreateKind::Secondary if primaries.is_empty() => Err(String::from(
            "--kind secondary needs --primary ADDRESS: the server to copy the zone from",
        )),
        CreateKind::SecondaryCatalog if primaries.is_empty() => Err(String::from(
            "--kind secondary-catalog needs --primary ADDRESS: the server to copy the catalog \
             zone from",
        )),
        _ if copies && (name_server.is_some() || !addresses.is_empty()) => Err(String::from(
            "--name-server and --address are for a primary: a secondary zone copies its NS record \
             from its primary",
        )),
        CreateKind::SecondaryCatalog if member_names.is_empty() => Err(String::from(
            "--kind secondary-catalog needs --member-name NAME: a name under which it makes its \
             members, or `.` for every name",
        )),
        CreateKind::LocalRoot if name_server.is_some() || !addresses.is_empty() => {
            Err(String::from(
                "--kind local-root takes --primary alone: the copy of the root holds its own NS \
                 records",
            ))
        }
        _ => Ok(()),
    }
}

/// The name of the zone that `zone create` makes, or the refusal of `--name`, before a request
/// goes. The local root is `.`, so it takes no name or `.`. Every other kind needs one, which the
/// command line asks for already.
fn create_name_checked(kind: CreateKind, name: Option<&str>) -> Result<String, String> {
    match (kind, name) {
        (CreateKind::LocalRoot, None | Some(".")) => Ok(String::from(".")),
        (CreateKind::LocalRoot, Some(_)) => Err(String::from(
            "a local root is a copy of the root zone, so its name is `.`: take --name out",
        )),
        (_, Some(name)) => Ok(name.to_owned()),
        (_, None) => Err(String::from(
            "--name NAME is needed: the name that the zone answers for",
        )),
    }
}

/// `zone create --kind local-root`: `POST /api/zones` with `kind` `local_root` and the name `.`,
/// and `primaries` only where they are given: with none, the server takes the built-in list, and
/// it refuses an empty list. Like `create_zone` it sends no `If-Match` and no key.
fn create_local_root(roots: &Roots, zone: &str, primaries: &[String]) -> Result<String, String> {
    let id = zone_id(zone)?;
    let server = zone_server(roots, "create")?;
    let mut body = serde_json::json!({"id": id.as_str(), "name": ".", "kind": "local_root"});
    if !primaries.is_empty() {
        body["primaries"] = serde_json::json!(primaries);
    }
    let answer = asking(server.change("POST", "/api/zones", &body.to_string(), None))?;
    if !answer.ok() {
        return Err(zone_refused(&answer, "create", &id));
    }
    let revision = landed(&answer, "the zone was made")?;
    let from = match primaries.is_empty() {
        true => String::from("the built-in list of root servers"),
        false => primaries.join(", "),
    };
    Ok(format!(
        "made the local root {id} as revision {revision}, from {from}. Where the server walks \
         from the root and checks DNSSEC, the walk reads it once a copy loads and passes its \
         checks: `tadoru zone list` shows whether it is in use"
    ))
}

/// `zone create --kind catalog`: `POST /api/zones` with `kind` `catalog`, the id and the name
/// alone, the keys that the server takes for that kind. Like `create_zone` it sends no `If-Match`
/// and no key.
fn create_catalog(roots: &Roots, zone: &str, name: &str) -> Result<String, String> {
    let id = zone_id(zone)?;
    let server = zone_server(roots, "create")?;
    let body = serde_json::json!({"id": id.as_str(), "name": name, "kind": "catalog"}).to_string();
    let answer = asking(server.change("POST", "/api/zones", &body, None))?;
    if !answer.ok() {
        return Err(zone_refused(&answer, "create", &id));
    }
    let revision = landed(&answer, "the zone was made")?;
    Ok(format!(
        "made catalog zone {id} for {name} as revision {revision}. It lists each zone whose \
         zone.toml names it in `catalog`: `tadoru zone list` shows them"
    ))
}

/// `zone create --kind secondary`: `POST /api/zones` with `kind` `secondary` and the primaries,
/// and no other key, since the server takes no more for that kind. Like `create_zone` it sends no
/// `If-Match` and no key. The copy loads when the zone transfer ends, not when this returns.
#[cfg(test)]
fn create_secondary(
    roots: &Roots,
    zone: &str,
    name: &str,
    primaries: &[String],
) -> Result<String, String> {
    create_secondary_over(roots, zone, name, primaries, &Xot::default())
}

/// The two keys of a secondary zone over TLS or QUIC that `zone create` sends: the pins of the
/// keys of its primaries, and whether it shows the client identity of this node. A key that the
/// command line did not give is left out of the body, never sent as `null`, `[]` or `false`, which
/// the server refuses for plain primaries.
#[derive(Debug, Default)]
struct Xot {
    pins: Vec<String>,
    certificate: bool,
}

impl Xot {
    /// The refusals of the two options before a request goes, by the rules of the server: they are
    /// for a secondary zone alone, take one to eight pins that read, and need every primary to
    /// be a `tls://` or `quic://` entry. The words repeat no byte of a pin, which can be a key
    /// that was pasted at the wrong place. The server stays the authority for the rest.
    fn checked(&self, kind: CreateKind, primaries: &[String]) -> Result<(), String> {
        let named = match (self.pins.is_empty(), self.certificate) {
            (true, false) => return Ok(()),
            (false, false) => "--primary-pin",
            (true, true) => "--primary-client-certificate",
            (false, true) => "--primary-pin and --primary-client-certificate",
        };
        if kind != CreateKind::Secondary {
            return Err(format!(
                "{named} is for a secondary zone over TLS or QUIC: add --kind secondary, or take \
                 it out"
            ));
        }
        if self.pins.len() > 8 {
            return Err(String::from("--primary-pin takes at most 8 pins"));
        }
        if self
            .pins
            .iter()
            .any(|pin| dns_proto::KeyPin::from_text(pin).is_none())
        {
            return Err(String::from(
                "--primary-pin takes the SHA-256 of the key of a primary in 44 characters of \
                 padded standard base64, as `openssl dgst -sha256 -binary | base64` prints it",
            ));
        }
        let encrypted =
            |primary: &String| matches!(primary.split_once("://"), Some(("tls" | "quic", _)));
        if !primaries.iter().all(encrypted) {
            return Err(format!(
                "{named} needs every --primary to be of the form tls://NAME (ADDRESS) or \
                 quic://NAME (ADDRESS): a plain primary has no key to pin and no TLS to show a \
                 certificate in"
            ));
        }
        Ok(())
    }
}

/// [`create_secondary`] with the pins and the client identity of [`Xot`].
fn create_secondary_over(
    roots: &Roots,
    zone: &str,
    name: &str,
    primaries: &[String],
    xot: &Xot,
) -> Result<String, String> {
    let (id, revision) = post_copy(roots, zone, name, primaries, None, xot)?;
    let mut said = format!(
        "made secondary zone {id} for {name} from {} as revision {revision}. It serves nothing \
         until its first transfer ends: `tadoru zone list` shows it as unloaded until then",
        primaries.join(", ")
    );
    if xot.certificate {
        said.push_str(
            ". The zone shows the client identity of this node: `tadoru transfer identity` \
             prints its key, which each primary must allow in client_certificate of its transfer \
             rule",
        );
    }
    Ok(said)
}

/// `zone create --kind secondary-catalog`: the body of a secondary with `kind`
/// `secondary_catalog` and `member_names`. The members come with the sync after the first
/// transfer of the catalog, not when this returns.
fn create_secondary_catalog(
    roots: &Roots,
    zone: &str,
    name: &str,
    primaries: &[String],
    member_names: &[String],
) -> Result<String, String> {
    let (id, revision) = post_copy(
        roots,
        zone,
        name,
        primaries,
        Some(member_names),
        &Xot::default(),
    )?;
    Ok(format!(
        "made secondary catalog zone {id} for {name} from {} as revision {revision}. It makes \
         members under {} once its first transfer ends: `tadoru zone list` shows them",
        primaries.join(", "),
        member_names.join(", ")
    ))
}

/// `POST /api/zones` of a zone that copies its records from `primaries`: a secondary zone, or a
/// secondary catalog zone where `member_names` is given. The id and the revision it landed as.
fn post_copy(
    roots: &Roots,
    zone: &str,
    name: &str,
    primaries: &[String],
    member_names: Option<&[String]>,
    xot: &Xot,
) -> Result<(zone::ZoneId, u64), String> {
    let id = zone_id(zone)?;
    let server = zone_server(roots, "create")?;
    let mut body = serde_json::json!({
        "id": id.as_str(),
        "name": name,
        "kind": "secondary",
        "primaries": primaries,
    });
    if !xot.pins.is_empty() {
        body["primary_pins"] = serde_json::json!(xot.pins);
    }
    if xot.certificate {
        body["primary_client_certificate"] = serde_json::json!(true);
    }
    if let Some(names) = member_names {
        body["kind"] = serde_json::json!("secondary_catalog");
        body["member_names"] = serde_json::json!(names);
    }
    let answer = asking(server.change("POST", "/api/zones", &body.to_string(), None))?;
    if !answer.ok() {
        return Err(zone_refused(&answer, "create", &id));
    }
    let revision = landed(&answer, "the zone was made")?;
    Ok((id, revision))
}

/// `zone refresh --full`: `POST /api/zones/{id}/refresh` with `{"full": true}`, which asks a
/// secondary zone for a whole transfer with no check of the serial first. The route takes no key
/// and no revision. The answer reads as the answer of a refresh without `--full`.
fn refresh_full(roots: &Roots, zone: &str) -> Result<String, String> {
    let id = zone_id(zone)?;
    let server = zone_server(roots, "refresh")?;
    let answer = asking(server.change(
        "POST",
        &format!("/api/zones/{id}/refresh"),
        r#"{"full":true}"#,
        None,
    ))?;
    if !answer.ok() {
        return Err(refresh_full_refused(&answer, &id));
    }
    let said = zone_convert::refreshed_said(&id, &answer.body)?;
    Ok(said.replacen(
        &format!("asked zone {id} to refresh:"),
        &format!("asked zone {id} to refresh with a whole transfer:"),
        1,
    ))
}

/// What `zone refresh --full` says where the server refused. A stub zone that learns its servers
/// takes no whole transfer, and the note of a refresh without `--full` would call it a primary.
fn refresh_full_refused(answer: &crate::socket::Answer, id: &zone::ZoneId) -> String {
    let said = answer.problem();
    match problem_type(answer).as_deref() {
        Some("/problems/zone-kind") if said.contains("only a secondary zone takes") => {
            format!("{said}. `tadoru zone refresh {id}` without --full refreshes a stub")
        }
        Some("/problems/zone-kind") if said.contains("static stub") => format!(
            "{said}. --full is for a secondary zone, and `tadoru zone refresh {id}` with no flag \
             refreshes a stub that learns its servers"
        ),
        _ => zone_convert::refresh_refused(answer, id),
    }
}

/// `zone delete`: `DELETE /api/zones/{id}` over the socket. It sends no `If-Match` and no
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
    println!("{}", deleted(&id, revision, &answer.body));
    Ok(())
}

/// What `zone delete` of zone `id` says, from the `body` of the answer to its change. A zone that was
/// stopped while it was frozen goes with its freeze, so this names what went with it.
fn deleted(id: &zone::ZoneId, revision: u64, body: &str) -> String {
    let said = format!("deleted zone {id} as revision {revision}");
    let body = serde_json::from_str::<serde_json::Value>(body).ok();
    match body.and_then(|body| body.get("dropped_freeze")?.as_u64()) {
        Some(serial) => format!(
            "{said}. The zone was stopped while it was frozen at serial {serial}, so its freeze and \
             each edit of its files that waited for a thaw went with it"
        ),
        None => said,
    }
}

/// `zone enable` and `zone disable`: read the zone (`GET /api/zones/{id}`), and send
/// `PATCH /api/zones/{id}` with `enabled` against the revision of that read, as `If-Match`.
/// The server decides under its lock whether the change changes anything, because the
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
///   nothing is dropped yet.
/// - A record of the ledger that failed may hold the work or not, so the next run finishes it or
///   decides afresh.
/// - A move of a journal after the record leaves what the steps before it made, and the next run
///   finishes it.
/// - A record in place that failed leaves the new journal in place, and the ledger may hold the
///   record or not, so a run again or a start records it where the ledger did not.
///
/// The last three give the lines, because the run that finishes recorded work names only the new
/// journal and the point. A refusal or an unreadable ledger made nothing.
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
/// says, with the server stopped. What it dropped comes only once the journal is made. A run that
/// finds a remake that an earlier writer left unfinished finishes it and makes no other.
pub(super) fn remake_journal(roots: &Roots, zone: &str) -> Result<String, String> {
    let id = zone_id(zone)?;
    let _claim = claim(roots, ZONE_JOURNAL_WAY_OUT)?;
    let manager = open(roots)?;
    let hex = |journal: &[u8; 16]| -> String {
        journal.iter().map(|octet| format!("{octet:02x}")).collect()
    };
    let remake = match manager
        .stopped()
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
    // not certain, and the next start stops it until a statement.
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
        by: &acting(),
        summary: &summary,
        now: UnixSeconds::new(now.value()),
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
        .stopped()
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
/// with the server stopped. What it dropped comes only once the journal is made. A run that finds a
/// cut that an earlier writer left unfinished finishes it and makes no other.
pub(super) fn cut_journal(roots: &Roots, zone: &str, at: Option<u64>) -> Result<String, String> {
    let id = zone_id(zone)?;
    let _claim = claim(roots, ZONE_JOURNAL_WAY_OUT)?;
    let manager = open(roots)?;
    let hex = |journal: &[u8; 16]| -> String {
        journal.iter().map(|octet| format!("{octet:02x}")).collect()
    };
    let cut = match manager
        .stopped()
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
        by: &acting(),
        summary: &summary,
        now: UnixSeconds::new(now.value()),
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
        .stopped()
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
pub(super) fn zone_id(zone: &str) -> Result<zone::ZoneId, String> {
    zone::ZoneId::new(zone).map_err(|problem| format!("{zone} is not a zone id, because {problem}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/zone.rs"]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/zone_secondary.rs"]
mod secondary_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/zone_xot.rs"]
mod xot_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/zone_convert_secondary.rs"]
mod convert_secondary_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/zone_catalog.rs"]
mod catalog_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/zone_local_root.rs"]
mod local_root_tests;
