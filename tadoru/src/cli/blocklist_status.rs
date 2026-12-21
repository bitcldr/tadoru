//! `tadoru blocklist status`, `refresh` and `accept`: what the sources serve, from a running server
//! or from the state root, and one pass over a source.

use super::{
    ConfigManager, Held, Path, Roots, Running, answering, asking, claim, node_of, open, open_made,
    running_bytes, say, stored_proxy_password,
};
#[cfg(test)]
use super::{after_the_opens, after_the_routes};
use tadoru_core::Revision;

/// One source, as either path reports it.
///
/// The socket answers JSON and a stopped server has files, and this is what both become so the
/// printing is written once. Every field is optional because both sources of it are: a source
/// nothing has read has no pass to report.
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
/// what it wrote last.
pub(super) fn status(roots: &Roots, only: Option<&str>) -> Result<(), String> {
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
pub(super) fn when(at: i64) -> String {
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
fn status_online(server: &Running) -> Result<Vec<Reported>, String> {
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
/// `blocklist_sources::load` holds it. The status does not guess what the reconcile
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
    // The list files of the running revision, judged by the rule of a start.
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
                .is_some_and(|files| files.edit_waits(Path::new(settings::blocking::FILE)))
            {
                said.push(format!(
                    "tadoru blocklist: a hand edit of {} is waiting, and the next start judges it. \
                     The lists below are what revision {revision} serves",
                    settings::blocking::FILE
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
            settings::blocking::Origin::Url(url) => url.clone(),
            settings::blocking::Origin::Path(path) => path.display().to_string(),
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
/// state root with no generation at all, which is a server that has never started.
pub(super) fn configured_in(
    manager: &ConfigManager,
    roots: &Roots,
) -> Result<settings::blocking::Blocking, String> {
    let file = roots.config.path.join(settings::blocking::FILE);
    let Some(revision) = manager
        .generations()
        .current()
        .map_err(|error| error.to_string())?
    else {
        // No generation: a server that has never started, whose configuration is the checkout.
        return settings::blocking::Blocking::read(&file).map_err(|error| error.to_string());
    };
    match manager
        .file_of(revision.value(), Path::new(settings::blocking::FILE))
        .map_err(|error| error.to_string())?
    {
        // Checked against the generation it came from, not the checkout. The check of a `path`
        // looks at each step of it on the disk, and a hand edit of the checkout, such as a link in
        // place of a list file, is no fault of the running revision: it is an edit that waits for
        // the next start.
        Some(bytes) => {
            let text = String::from_utf8(bytes)
                .map_err(|_| String::from("the configuration that is running is not text"))?;
            let held = manager
                .generations()
                .directory(revision)
                .join(settings::blocking::FILE);
            settings::blocking::Blocking::from_text(&text, &held).map_err(|error| error.to_string())
        }
        // A generation without this file, which is a configuration that names no list.
        // `Blocking::read` answers the same for a file that is not there.
        None => Ok(settings::blocking::Blocking::default()),
    }
}

/// What `status` says when it holds neither the socket nor the lock.
const STATUS_WAY_OUT: &str = "This reads what a running server wrote, so either the server is \
                              answering on its socket or nothing holds the state root";

/// Read one list now, or take the body a gate refused.
///
/// One function for both, because they differ in one argument. Through the socket where a server is
/// answering: the pass belongs to whoever owns `blocklists/`, and while a server runs that is the
/// server.
pub(super) fn pass_over(roots: &Roots, source: &str, accept: Option<&str>) -> Result<(), String> {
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
    server: &Running,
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
pub(super) fn pass_over_offline(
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
    // the pass takes, as the server's would, and not those of the checkout. The rest of the
    // configuration is the defaults, because a pass reads nothing else from it. The snapshot is the
    // running revision, whose list files the pass reads. Before the first start, the `node.toml` of
    // the config root, which that start takes, and the defaults where it holds none.
    let file = roots.config.path.join(settings::node::FILE);
    let node = match (running, file.exists()) {
        (None, false) => settings::Node::default(),
        _ => node_of(
            running_bytes(&manager, settings::node::FILE)?,
            running.map(Revision::value),
            &file,
        )?,
    };
    #[cfg(test)]
    after_the_routes();
    let live = std::sync::Arc::new(settings::Live::new(settings::Snapshot::new(
        running.unwrap_or_default().value(),
        node,
        settings::Server::default(),
        blocking,
        settings::clients::Checked::default(),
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
/// revision and the next start judges the edit, as the status says.
fn edits_waiting(
    manager: &std::sync::Arc<ConfigManager>,
    revision: tadoru_core::Revision,
    source: &settings::blocking::Source,
) -> Vec<String> {
    let mut files = blocklist_sources::RevisionFiles::new(std::sync::Arc::clone(manager), revision);
    let mut said = Vec::new();
    if files.edit_waits(Path::new(settings::blocking::FILE)) {
        said.push(format!(
            "tadoru blocklist: a hand edit of {} is waiting, and the next start judges it. This \
             pass reads what revision {revision} holds",
            settings::blocking::FILE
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/blocklist_status.rs"]
mod tests;
