//! `tadoru cache`: the browse and the flush of the cache, through a running server or with the
//! server stopped.

use super::{Roots, Running, answering, asking, claim, print_lines};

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

/// Show or flush the cache of the server on this runtime directory.
///
/// Both go through the socket, with the connection's own uid, so they need no token on the
/// machine. With no server answering, `flush --all` deletes the snapshot on disk under the state
/// root's lock, which is the cold start that command asks for. Every other form is refused, because
/// no cache is in memory.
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
            match tasks::snapshots::delete_under(&roots.state.path) {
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

fn cache_online(server: &Running, command: CacheCommand) -> Result<(), String> {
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/cache.rs"]
mod tests;
