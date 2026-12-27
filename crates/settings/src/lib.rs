//! What the configuration files say: the raw types of each file and their parse, the checks of
//! one file and of a set of files in memory, the defaults, the edit of one setting in the text of
//! a file, and the snapshot that the server runs, which `Live` publishes.
//!
//! It writes no file and walks no directory. It reads one whole file at a time, by its path, and
//! looks at each step of a path with no link followed. The readers of the config root, the
//! generations, the watcher and the command applier are in `config`, which calls the rules here
//! on what it reads. Each event of this crate keeps its target under `config::`, so a filter
//! `config` of an operator covers it.

pub mod audit;
pub mod below_signed;
pub mod blocking;
pub mod catalog;
pub mod certificate;
pub mod changes;
pub mod check;
pub mod clients;
pub mod cross_file;
pub mod decode_words;
pub mod defaults;
pub mod edit;
pub mod error;
pub mod file_set;
pub mod grants;
pub mod kept;
pub mod list_import;
pub mod live;
pub mod local_root_state;
pub mod logging;
pub mod login_input;
pub mod node;
pub mod notify;
pub mod patterns;
pub mod raw;
pub mod read;
pub mod revision_warnings;
pub mod rules;
pub mod serial_number;
pub mod server;
pub mod shareable;
pub mod sign_in;
pub mod skipped;
pub mod telemetry;
pub mod toml_text;
pub mod transfer;
pub mod xot_input;
pub mod zone_defaults;
pub mod zone_reach;
pub mod zonemd_check;
pub mod zones;

use std::path::Path;

use tadoru_core::Routes;

pub use blocking::Blocking;
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use blocking::hooks::without_list_path_refusals;
pub use certificate::{Acme, AcmeChallenge, AcmeSettings, CertificateSource, ChallengeKind};
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use cross_file::routes::hooks::take_onion_as_an_older_build_for_tests;
pub use cross_file::{KeptOnion, entry_usable};
pub use defaults::ConfigFile;
pub use edit::{PROTECTED, TAKEN_OUT, replaced_whole};
pub use error::{ConfigError, Rule};
pub use live::{Live, Snapshot, Unserved};
pub use logging::{LogFormat, LogLevel};
#[cfg(all(debug_assertions, feature = "test-support"))]
pub use node::hooks::without_whole_family_refusal;
pub use node::{Node, TlsFiles, Workers};
pub use server::{Ipv6, Minimization, RatePrefix, Resolving, Server, Sha1};
pub use tadoru_core::Clients;
pub use tadoru_core::{ChangeOrigin, CommandId, Forwarder};
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub use zones::signing::hooks::{SigningOpen, open_signing_for_tests};

/// How large one configuration file may be.
///
/// A configuration file is text somebody edits. `blocking.toml` is the one that can hold thousands
/// of entries, and 10,000 allow entries with their notes is under a megabyte. Four mebibytes is
/// room for that and a bound on what every generation check has to parse. It is the bound for the
/// first file that could reach it.
///
/// The whole set has its own bound, which is larger. One file could be all of it before this. A
/// master file of a zone has a bound of its own, [`MAX_ZONE_FILE_BYTES`], and so has a file
/// under `blocklists/`, [`MAX_LIST_FILE_BYTES`].
pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// How large one master file of a zone may be: a `*.zone` file under `zones/`.
///
/// Room for 100,000 records with their comments, which is the record limit of one zone.
/// A zone from another server arrives as one file,
/// so the bound of every other configuration file is too small for it.
pub const MAX_ZONE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// How large one list file under `blocklists/` of the config root may be: the file of a
/// `[[source]]` with a `path`, such as an uploaded list.
///
/// The bound of a master file of a zone. A list holds about 25 octets a name, so this is about
/// 600,000 names. A larger published list stays a source with a `url`. A list file at another
/// place keeps [`MAX_FILE_BYTES`].
pub const MAX_LIST_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// The directory of the config root that holds the list files of the sources.
const LIST_DIR: &str = "blocklists";

/// Whether the file at `relative`, a path inside the config root, is a list file: a file at any
/// depth under `blocklists/`, named by plain parts alone. A path that starts with `.`, that holds
/// `..`, or that spells the directory in another case is not one, so it keeps the smaller bound
/// of every other file.
pub fn is_list_file(relative: &std::path::Path) -> bool {
    let mut parts = relative.components();
    matches!(parts.next(), Some(std::path::Component::Normal(first)) if first == LIST_DIR)
        && parts.next().is_some()
        && relative
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
}

/// How large the file at `relative`, a path inside the config root, may be. A file of a zone has
/// the bound of its part, a list file [`MAX_LIST_FILE_BYTES`], and every other file
/// [`MAX_FILE_BYTES`].
pub fn max_bytes_of(relative: &std::path::Path) -> u64 {
    match zones::placement_of(relative) {
        Ok(zones::Placement::Part(_, part)) => part.max_bytes(),
        _ if is_list_file(relative) => MAX_LIST_FILE_BYTES,
        _ => MAX_FILE_BYTES,
    }
}

/// The words that name the bound of the file at `relative` in a refusal.
pub fn kind_of_file(relative: &std::path::Path) -> &'static str {
    if zones::is_zone_file(relative) {
        "one zone file"
    } else if is_list_file(relative) {
        "one list file"
    } else {
        "one configuration file"
    }
}

/// Whether this build checks a file of that name.
///
/// [`check_file`] passes a name it does not know, because the write path carries files
/// this crate does not read: a zone file belongs to the zone engine. A command line
/// asking "is this file valid?" needs the other answer, or a renamed copy reads as
/// valid when nothing looked at it. Found by review.
pub fn checks_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    matches!(
        name.as_str(),
        node::FILE | server::FILE | blocking::FILE | clients::FILE | sign_in::FILE | zones::META
    )
}

/// The files this build checks, for a message that names them.
pub fn checked_files() -> [&'static str; 6] {
    [
        node::FILE,
        server::FILE,
        blocking::FILE,
        clients::FILE,
        sign_in::FILE,
        zones::META,
    ]
}

/// Check one config file's text, the way the write path checks it.
///
/// By the file's **name**, because that is what says how to read it. A file this
/// crate does not know is not this crate's to judge: a zone file belongs to the
/// zone engine, and a file no version knows about is somebody's note.
///
/// The same rule the write path applies, called by
/// the command line so a mistake is found before a revision number is spent on
/// it.
///
/// One file is all it sees, so the `cross_file` checks are not in it. A group naming a
/// source that `blocking.toml` does not define passes here and is refused by the write
/// path, which has both files.
///
/// A `.zone` file of a zone, by its path under `zones/`, meets the one check of its text that the
/// write path makes alone, `zone::Zone::check_new_text`: a backslash right before a line end, a
/// CRLF or an LF, at its first such line, and a backslash at the very end that escapes
/// nothing. The rest of a zone needs its pair and its other files. `tadoru config apply` runs this before its own test
/// of no change, so the same text again is refused too.
///
/// The routes of the forwarders of `server.toml` need `node.toml`, so they are left to the check of
/// the set too: an encrypted entry with no list of addresses reads as the named form, which the set
/// holds to a SOCKS5 route. [`check_file_routed`] judges them against the routes of a `node.toml`.
pub fn check_file(path: &Path, text: &str) -> Result<(), ConfigError> {
    check_file_as(
        path,
        text,
        Held::Active,
        cross_file::Routing::Deferred,
        cross_file::Judged::New,
    )
}

/// [`check_file`], with the forwarders of `server.toml` held to `routes`, the routes of the
/// `node.toml` that the file pairs with, such as that of the active generation where
/// `tadoru config apply` runs with the server stopped. [`routes_of_node`] reads them.
pub fn check_file_routed(path: &Path, text: &str, routes: &Routes) -> Result<(), ConfigError> {
    check_file_as(
        path,
        text,
        Held::Active,
        cross_file::Routing::Node(routes),
        cross_file::Judged::New,
    )
}

/// The routes of the outbound proxy in `text`, the text of a `node.toml` at `path`, or those of
/// the defaults where `text` is `None`, for a set with no `node.toml`. A text that does not read,
/// or that its check refuses, is an error, and never the routes of the defaults: a direct route
/// takes a QUIC forwarder and a split that a proxy refuses.
pub fn routes_of_node(text: Option<&str>, path: &Path) -> Result<Routes, ConfigError> {
    let Some(text) = text else {
        return Ok(Node::default().routes().clone());
    };
    let raw: raw::Node =
        toml::from_str(text).map_err(|error| ConfigError::unparsable(path, &error, text))?;
    Ok(Node::validate_held(raw, path, Held::Active)?
        .routes()
        .clone())
}

/// [`check_file`] for a file of the generation that a restore makes active, which is read as the
/// generation that runs. A forwarder of `server.toml` under `onion` with addresses, which a build
/// from before the refusal of a listed `onion` forwarder took, is not refused, and logs the warning
/// that a start logs for it. Every other check of the file runs, as in [`check_file`], and the
/// routes of the forwarders are left to [`check_set_of_running`], which holds them to the
/// `node.toml` of the same generation.
pub fn check_file_of_running(path: &Path, text: &str) -> Result<(), ConfigError> {
    check_file_as(
        path,
        text,
        Held::Active,
        cross_file::Routing::Deferred,
        cross_file::Judged::Running,
    )
}

/// [`check_file`] for a file of a generation of the history, which a rollback can make active
/// again. A list of proxies whose allow entries hold a whole family, every public address of it,
/// is not refused, in `api_trust`, `http_trust` or `proxy_protocol_from`: an older build
/// took such a list, and a rollback to that generation refuses it. A forwarder of `server.toml`
/// under `onion` with addresses is not refused either, for the same reason, and neither is any
/// `sign-in.toml`.
/// Every other check of the file runs, and the routes of the forwarders are left to
/// [`check_set_of_history`], which holds them to the `node.toml` of the same generation.
pub fn check_file_of_history(path: &Path, text: &str) -> Result<(), ConfigError> {
    check_file_as(
        path,
        text,
        Held::History,
        cross_file::Routing::Deferred,
        cross_file::Judged::History,
    )
}

fn check_file_as(
    path: &Path,
    text: &str,
    held: Held,
    routing: cross_file::Routing<'_>,
    judged: cross_file::Judged,
) -> Result<(), ConfigError> {
    if let Ok(zones::Placement::Part(id, part)) = zones::placement_of(path) {
        let file = match part {
            zones::Part::Records => Some(zones::RECORDS.to_owned()),
            zones::Part::Included(name) => Some(name),
            zones::Part::Meta => None,
        };
        if let Some(file) = file {
            return zone::Zone::check_new_text(&id, &file, text)
                .map_err(|error| zones::refused(path, &error));
        }
    }
    let name = path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    match name.as_str() {
        node::FILE => {
            let raw: raw::Node = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(path, &error, text))?;
            Node::validate_held(raw, path, held)?;
        }
        server::FILE => {
            let raw: raw::Server = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(path, &error, text))?;
            Server::validate_routed(raw, path, routing, judged)?;
        }
        blocking::FILE => {
            let raw: raw::Blocking = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(path, &error, text))?;
            let blocking = Blocking::validate_held(raw, path, held)?;
            // And the one program the pattern rules of this file build. Every pattern of the
            // revision is in it, so its size is the limit this file can pass on its own, and the
            // groups of `clients.toml` change nothing about it. Without this, the command accepted
            // a file the write path then refused. Review found that.
            //
            // The write path builds the program after the cross-file checks, and this has no
            // cross-file check to run. So a file with a group nothing defines and a program over
            // the limit is refused here for the program and there for the group. Both refuse it.
            patterns::program(path, &blocking)?;
        }
        clients::FILE => {
            let raw: raw::Clients = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(path, &error, text))?;
            clients::validate(raw, path)?;
        }
        // A build from before this file had a meaning kept any file of this name.
        sign_in::FILE if held == Held::History => {}
        sign_in::FILE => {
            sign_in::from_text(text, path)?;
        }
        // What a zone is called, what kind it is, and who can update it. The records beside it are
        // not read here, because a zone is the pair and this call has one file. `zone_root::check_one`
        // takes the directory and reads both, which is what the command line uses. A zone turned
        // off is refused once its records read, which this call does not do.
        zones::META => {
            let raw: raw::Zone = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(path, &error, text))?;
            let checked = zones::validate_meta(&raw, path)?;
            zones::policy_of(&raw, path, checked.apex())?;
            zones::overrides_of(&raw, &checked, path)?;
        }
        _ => {}
    }
    Ok(())
}

/// Check a set of config files against each other, from their names and their text.
///
/// [`check_file`] has one file, so it cannot see a group naming a source that is not
/// there. A caller holding a whole set and no directory to read needs the other half, and
/// a restore is that caller: it checks the staged copy before it replaces anything.
///
/// A name this build does not know is skipped, the same as in [`check_file`]. A name the
/// set does not carry stands in as the default, the same as an absent file in `config::load`.
/// `root` is only what a refusal names.
pub fn check_set(root: &Path, files: &[(&str, &str)]) -> Result<(), ConfigError> {
    check_set_as(root, files, Held::Active, cross_file::Judged::New).map(|_| ())
}

/// [`check_set`] for the generation that a restore makes active, which is read as the generation
/// that runs. A forwarder under `onion` with addresses, which a build from before the refusal of a
/// listed `onion` forwarder took, passes with the warning that a start logs for it, and the next
/// change that keeps it is refused. Every other check runs, as in [`check_set`]. A catalog zone, a
/// secondary catalog zone and a local root pass, as the judge of a revision takes them.
///
/// It gives each such entry, so the restore, which runs before any log is open, prints the
/// warning in its report.
pub fn check_set_of_running(
    root: &Path,
    files: &[(&str, &str)],
) -> Result<Vec<cross_file::KeptOnion>, ConfigError> {
    check_set_as(root, files, Held::Active, cross_file::Judged::Running)
}

/// [`check_set`] for a generation of the history, which a rollback can make active again. The
/// stub zones are checked against each other and against `server.toml`, and not against the zones
/// at their files: a stub can sit at a cut that an update added, which the journal holds and the
/// files of that generation do not. A rollback runs the whole check against the zones as they are
/// served at its time. Review found a restore refused
/// for such a generation of its history.
///
/// A `[[forward]]` can sit at such a cut too. So a forward below the name of a zone passes where
/// the files of the zone lack a cut at or above it, and one at the name of a zone is still
/// refused. Every other check of the zones runs on every zone at its files
/// ([`cross_file::check_history`]). A rollback to the generation can still refuse it, because the
/// archive of a restore carries no journal.
///
/// A list of proxies whose allow entries hold a whole family passes too, as in
/// [`check_file_of_history`], and a rollback refuses it.
///
/// The forwarders of its `server.toml` take their routes from the `node.toml` of the same set, so a
/// generation whose two files disagree is refused, as an active one is. A forwarder under `onion`
/// with addresses passes, which a build from before the refusal of a listed `onion` forwarder took,
/// and a rollback refuses it. So does a stub or a `[[forward]]` at or below a member of a secondary
/// catalog zone.
pub fn check_set_of_history(root: &Path, files: &[(&str, &str)]) -> Result<(), ConfigError> {
    check_set_as(root, files, Held::History, cross_file::Judged::History).map(|_| ())
}

/// Check that each `path` source of the `blocking.toml` of `files`, the whole set of the generation
/// that a restore makes active, names its file as the set does: the refusal of a file of the set in
/// another case, which the check of a generation applies. [`check_set`] has
/// the texts alone, so a restore runs this too, before it replaces anything. A generation of the
/// history needs no such check: a rollback to it refuses it. A `blocking.toml` that does not read
/// is refused by the other checks, so it passes here. `file` is what a refusal names.
pub fn check_list_paths(file: &Path, files: &file_set::FileSet) -> Result<(), ConfigError> {
    let Some(text) = files
        .get(Path::new(blocking::FILE))
        .and_then(|(bytes, _)| std::str::from_utf8(bytes).ok())
    else {
        return Ok(());
    };
    let Ok(raw) = toml::from_str::<raw::Blocking>(text) else {
        return Ok(());
    };
    Blocking::validate_held(raw, file, Held::History)?.record_list_digests(files, file)
}

/// Which generation of a set [`check_set_as`] and [`check_file_as`] check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Held {
    /// The generation that the caller makes active.
    Active,
    /// A generation of the history.
    History,
}

fn check_set_as(
    root: &Path,
    files: &[(&str, &str)],
    held: Held,
    judged: cross_file::Judged,
) -> Result<Vec<cross_file::KeptOnion>, ConfigError> {
    let mut kept = Vec::new();
    let mut blocking = Blocking::default();
    let mut clients = clients::Checked::default();
    let mut server = None;
    let mut node = Node::default();
    let mut zone_parts = std::collections::BTreeMap::new();
    for (name, text) in files {
        match *name {
            blocking::FILE => {
                let path = root.join(name);
                let raw: raw::Blocking = toml::from_str(text)
                    .map_err(|error| ConfigError::unparsable(&path, &error, text))?;
                blocking = Blocking::validate_held(raw, &path, held)?;
            }
            clients::FILE => clients = clients::from_text(text, &root.join(name))?,
            // For `local_zones`, which decides which zones the set holds, and for the routes of
            // its forwarders below. Every other setting in this file is checked by `check_file`,
            // one file at a time.
            server::FILE => {
                let path = root.join(name);
                let raw: raw::Server = toml::from_str(text)
                    .map_err(|error| ConfigError::unparsable(&path, &error, text))?;
                server = Some(Server::validate_unrouted(raw, &path)?);
            }
            // For its recursion lists and its listeners, which the check of an ANAME behind a
            // forward reads.
            node::FILE => {
                let path = root.join(name);
                let raw: raw::Node = toml::from_str(text)
                    .map_err(|error| ConfigError::unparsable(&path, &error, text))?;
                node = Node::validate_held(raw, &path, held)?;
            }
            // Every other name, because a zone is a path rather than a name and the two
            // files of one are found by where they are. A path under `zones/` that is
            // neither of them is refused there.
            _ => zones::collect(Path::new(name), text, &mut zone_parts)?,
        }
    }
    // The forwarders on the routes of the `node.toml` of this set, a generation of the history
    // too: its two files must agree with each other, as they did at its time.
    let server = match server {
        Some(server) => cross_file::routed_noting(server, node.routes(), judged, &mut kept)?,
        None => Server::default(),
    };
    // The zones of the set, built and dropped. A restore checks a staged copy rather than
    // publishing it, and what this is here for is the refusal: a master file that does not
    // read, or two zones with one name, must stop the restore rather than the start after it.
    // `local_zones` from the set rather than the default, so a restore checks the zone set the
    // start after it will build. Review found the hard-coded value: the two agree today, because
    // the built-in zones add no refusal of their own, but a check that reads the setting stays
    // right when that stops being true.
    // A generation of the history skips the check of the stubs and the forwards against the
    // members: a build from before the refusal took such a set.
    let forwards = (held == Held::Active).then_some(server.forwards());
    let (stubs, _) = zones::stubs_in(root, &zone_parts, forwards)?;
    // The secondaries of the set, with the bounds of their timers beside `[zones]`.
    zones::secondaries_in(root, &zone_parts, server.zone_defaults())?;
    // Built with no witness: a check of a set judges no serial, so the serial of a catalog zone
    // never decides a refusal.
    let built = zones::Catalogs::of(server.zone_defaults());
    let zones = zones::assemble(root, zone_parts, server.local_zones(), &built)?;
    let stubs =
        zone::Stubs::without_zones(stubs).map_err(|error| zones::stub_set_refused(root, &error))?;
    cross_file::check_stubs(root, &server, &stubs)?;
    // A generation of the history is judged at its time, so the rule of the ANAMEs that reads
    // `node.toml` is left out for it, as its stubs are, and a forward below the name of a zone
    // passes without a cut at its files (`cross_file::check_history`). The routes of its
    // forwarders were read above, with its own `node.toml`.
    match held {
        Held::Active => {
            cross_file::check(
                root,
                &blocking,
                &clients,
                Some(&node),
                &server,
                &zones,
                &stubs,
            )?;
        }
        Held::History => cross_file::check_history(root, &blocking, &clients, &server, &zones)?,
    }
    // The value is dropped, because a restore checks a staged copy rather than publishing it.
    // What the compile is here for is the refusal: a set the engine calls too large must stop
    // the restore rather than the start that follows it.
    patterns::compile(root, &blocking, &clients).map(|_| kept)
}

/// One setting's value, as the text a person or a script reads.
///
/// From the checked value rather than from the file, so a setting nobody wrote
/// prints the default the server is using rather than nothing. TOML syntax,
/// because that is what the reader would type back in.
pub fn setting_of(name: &str, text: &str, key: &str) -> Result<String, ConfigError> {
    Ok(match setting_value_of(name, text, key)? {
        Some(value) => toml_text(&value),
        None => String::from(unset_text(key)),
    })
}

/// The comment that `setting_of` prints for a setting that [`setting_value_of`] gives as `None`:
/// what the server does in place of a value. `zones.ns_ttl` has no one value of its own, because a
/// zone can set `default_ttl` of its own. `outbound_proxy_user` not set asks the proxy for no user, and
/// `console_url` not set lets no login come back from a provider.
/// Every other such setting is `root_hints`.
fn unset_text(key: &str) -> &'static str {
    let keys: Vec<String> = toml_edit::Key::parse(key)
        .map(|keys| keys.iter().map(|key| key.get().to_string()).collect())
        .unwrap_or_default();
    match keys.as_slice() {
        [table, inner] if table == "zones" && inner == "ns_ttl" => {
            "# not set: an NS set takes default_ttl"
        }
        [key] if key == "outbound_proxy_user" => "# not set: the proxy is asked for no user",
        [key] if key == "console_url" => "# not set: no login comes back from a provider",
        _ => "# not set: the list built into the server",
    }
}

/// One setting's value, as the checked value holds it, for a reader that writes it in another
/// form, such as `tadoru config show --json`. `key` is a TOML key path, so `zones.default_ttl`
/// reaches into the `[zones]` table, parsed the way the writer of a setting parses one. `None` for
/// `root_hints` where the file sets none: its default is the list built into the server, which has
/// no spelling in the file. `None` for `zones.ns_ttl` too, where the file sets none: an NS set then
/// takes the `default_ttl` of its zone, which is no one value. `None` for `outbound_proxy_user`
/// and `console_url` of `node.toml` where the file sets none: the proxy is asked for no user, and no
/// login comes back from a provider. `forwarder_timeout_ms` and
/// `forwarder_retries` where the file sets none give the value that a forwarder takes:
/// `upstream_timeout_ms` and `max_retries`. `rate_udp_queries_per_minute` where the file sets
/// none gives the bar that UDP takes, `rate_queries_per_minute`.
pub fn setting_value_of(
    name: &str,
    text: &str,
    key: &str,
) -> Result<Option<toml::Value>, ConfigError> {
    let path = Path::new(name);
    // The checked `server.toml`, for the settings whose value in use the file shape leaves out.
    let mut server = None;
    let table: toml::Table = match name {
        node::FILE => {
            let raw: raw::Node = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(path, &error, text))?;
            let checked = Node::validate(raw, path)?;
            as_table(path, &raw::Node::from(&checked))?
        }
        server::FILE => {
            let raw: raw::Server = toml::from_str(text)
                .map_err(|error| ConfigError::unparsable(path, &error, text))?;
            // A text of a generation that a write took with its `node.toml`: the value of a
            // setting depends on no route, and a forwarder under `onion` with addresses that an
            // older build took still shows. Judged as the history is, which passes that entry
            // with no warning, because this reads a value and serves nothing.
            let checked = Server::validate_deferred(raw, path, cross_file::Judged::History)?;
            let table = as_table(path, &raw::Server::from(&checked))?;
            server = Some(checked);
            table
        }
        // A file this crate does not read has no settings it can name, so the
        // whole text is the answer and the caller asked the wrong question.
        _ => {
            return Err(ConfigError::invalid(
                path,
                "setting",
                "this file has no settings this server reads one at a time",
            ));
        }
    };

    let missing = || {
        ConfigError::invalid(
            path,
            key,
            format!("there is no such setting. `tadoru config show {name}` lists what there is"),
        )
    };
    // The path first, so `"root_hints"` in quotes is the setting below, and a quoted key with a
    // dot in it is one key rather than two. Review found the quoted spelling missing the case.
    let keys = toml_edit::Key::parse(key).map_err(|_| missing())?;
    // The one setting whose default has no spelling in the file. Left out, `root_hints` is the
    // list built into the server, and the checked value writes nothing for it. A comment is TOML
    // that sets nothing, so a reader who types it back changes nothing. Review found `show`
    // calling it no such setting.
    if name == server::FILE
        && let [only] = keys.as_slice()
        && only.get() == "root_hints"
        && !table.contains_key("root_hints")
    {
        return Ok(None);
    }
    // The user of the proxy and the address of the console have no default either.
    if name == node::FILE
        && let [only] = keys.as_slice()
        && matches!(only.get(), "outbound_proxy_user" | "console_url")
        && !table.contains_key(only.get())
    {
        return Ok(None);
    }
    // A key with no default of its own, which the shape of the file writes only where the file
    // names it, so a later change of the setting it falls back to still reaches it. Left out, it
    // prints what the server takes in its place. Review found `show` calling it no such setting.
    if let Some(server) = &server {
        let names: Vec<&str> = keys.iter().map(toml_edit::Key::get).collect();
        let held =
            |table: Option<&toml::Table>, key: &str| table.is_some_and(|t| t.contains_key(key));
        match names.as_slice() {
            [key] if !held(Some(&table), key) => {
                if let Some(value) = taken_from_another(server, key) {
                    return Ok(Some(toml::Value::Integer(value)));
                }
            }
            ["zones", "ns_ttl"]
                if !held(table.get("zones").and_then(toml::Value::as_table), "ns_ttl") =>
            {
                return Ok(None);
            }
            _ => {}
        }
    }
    let mut keys = keys.iter();
    let first = keys.next().ok_or_else(missing)?;
    let mut value = table.get(first.get()).ok_or_else(missing)?;
    for inner in keys {
        value = value
            .as_table()
            .and_then(|table| table.get(inner.get()))
            .ok_or_else(missing)?;
    }
    Ok(Some(value.clone()))
}

/// The settings of `server.toml` that take the value of another setting where the file leaves them
/// out, and that the shape of the file then does not write.
const TAKEN_FROM_ANOTHER: [&str; 3] = [
    "forwarder_timeout_ms",
    "forwarder_retries",
    "rate_udp_queries_per_minute",
];

/// The value in use of `key` where it is one of [`TAKEN_FROM_ANOTHER`].
fn taken_from_another(server: &Server, key: &str) -> Option<i64> {
    let whole = |value: u128| i64::try_from(value).unwrap_or(i64::MAX);
    match key {
        "forwarder_timeout_ms" => Some(whole(server.forwarder_timeout().as_millis())),
        "forwarder_retries" => Some(whole(server.forwarder_retries() as u128)),
        "rate_udp_queries_per_minute" => Some(i64::from(server.rate_udp_queries_per_minute())),
        _ => None,
    }
}

/// A serializable value as a TOML table.
fn as_table<T: serde::Serialize>(path: &Path, value: &T) -> Result<toml::Table, ConfigError> {
    let text = toml::to_string(value).map_err(|error| {
        ConfigError::invalid(path, "configuration", format!("cannot be written: {error}"))
    })?;
    toml::from_str(&text)
        .map_err(|error| ConfigError::invalid(path, "configuration", error.to_string()))
}

/// One value as the TOML a reader would type.
fn toml_text(value: &toml::Value) -> String {
    match value {
        toml::Value::String(text) => format!("{text:?}"),
        other => other.to_string(),
    }
}
