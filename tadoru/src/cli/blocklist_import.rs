//! `tadoru blocklist import` against a running server: `POST /api/blocking/import` over the socket,
//! with one key for each run and the same bytes at each try (11.02 task 27, ADR-337 point 8,
//! ADR-150 point 9). `manual/cli.md` says what an operator sees.

use std::path::Path;

use super::revision_of_tag;
use super::zone_change::{self as change, CHANGE_TRIES, Waits};
use super::{Lines, Place, Roots, asking, bounded, lines_of, problem_type, random_key};
use super::{list_import, say, was_word};
use crate::socket::{Answer, Running};

/// What the command says before a try that it sends again.
const AGAIN: &str = "Sending it again with the same key, which answers what a try that landed got";

/// `blocklist import` of the file `from`, or of standard input for `-`, into `which`, by `server`.
pub(super) fn import_online(
    server: &Running,
    roots: &Roots,
    which: Place,
    from: &str,
) -> Result<(), String> {
    let body = match from {
        "-" => bounded(&mut std::io::stdin().lock(), "standard input")?,
        path => {
            let mut file =
                std::fs::File::open(Path::new(path)).map_err(|error| format!("{path}: {error}"))?;
            bounded(&mut file, path)?
        }
    };
    let lines = run(server, roots, which, &body, from, Waits::RUN, &mut |note| {
        eprintln!("tadoru blocklist import: {note}");
    })?;
    for line in lines {
        say(format_args!("{line}"));
    }
    Ok(())
}

/// One run: the read of `body`, the key and the tries. `report` gets the note of each try sent
/// again. The lines to print come back, and none holds the key.
pub(super) fn run(
    server: &Running,
    roots: &Roots,
    which: Place,
    body: &[u8],
    from: &str,
    waits: Waits,
    report: &mut dyn FnMut(&str),
) -> Result<Vec<String>, String> {
    let read = lines_of(which, body, from)?;
    // Absolute, the roots and the file, so the command to run again works from any directory and
    // reaches this installation (review IC-K-001).
    let absolute = |path: &Path| std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut roots = roots.clone();
    for root in [&mut roots.config, &mut roots.state, &mut roots.runtime] {
        root.path = absolute(&root.path);
    }
    let again = match from {
        "-" => String::from("-"),
        path => absolute(Path::new(path)).display().to_string(),
    };
    let key = random_key("blocklist-import")?;
    let route = format!("/api/blocking/import?into={}", into_word(which));
    let mut named = Vec::new();
    let sent = change::tries(
        waits,
        report,
        AGAIN,
        || {
            let answer = asking(server.change_keyed_bytes("POST", &route, body, None, &key));
            if let Ok(answer) = &answer {
                commands_in(&answer.body, &mut named);
            }
            answer
        },
        true,
    );
    let run = Run {
        server,
        roots: &roots,
        which,
        read: &read,
        from,
        again: &again,
        named: &named,
    };
    match sent {
        Ok((answer, _)) if answer.ok() => run.imported(&answer),
        Ok((answer, landed)) => Err(run.refused(&answer, landed)),
        Err(gave) => Err(run.gave_up(&gave)),
    }
}

/// The word of `into` for `which`.
fn into_word(which: Place) -> &'static str {
    match which {
        Place::Allow => "allow",
        Place::Block => "block",
        Place::Regex => "regex",
    }
}

/// Keep each command id, `api:` and its hex digits, that `body` names (review IC-P-004).
fn commands_in(body: &str, named: &mut Vec<String>) {
    let mut rest = body;
    while let Some(at) = rest.find("api:") {
        let tail = &rest[at + 4..];
        let digits = tail
            .find(|c: char| !c.is_ascii_hexdigit())
            .unwrap_or(tail.len());
        if digits > 0 {
            let id = format!("api:{}", &tail[..digits]);
            if !named.contains(&id) {
                named.push(id);
            }
        }
        rest = &tail[digits..];
    }
}

/// What one run knows when it says how it ended.
struct Run<'a> {
    server: &'a Running,
    roots: &'a Roots,
    which: Place,
    read: &'a Lines,
    /// The file as the operator named it, and as the command to run again names it.
    from: &'a str,
    again: &'a str,
    named: &'a [String],
}

impl Run<'_> {
    /// The lines of an answer of `200`. One that does not read is no success.
    fn imported(&self, answer: &Answer) -> Result<Vec<String>, String> {
        let unread = || {
            let mut said = format!(
                "the server answered {} and said nothing this build reads about the import, so \
                 this cannot say whether it landed: {}",
                answer.status,
                answer.body.trim()
            );
            said.push_str(". ");
            said.push_str(&self.can_have_landed());
            said
        };
        let document: serde_json::Value =
            serde_json::from_str(&answer.body).map_err(|_| unread())?;
        let number = |name: &str| document.get(name).and_then(serde_json::Value::as_u64);
        let flag = |name: &str| document.get(name).and_then(serde_json::Value::as_bool);
        let Some(revision) = number("revision") else {
            return Err(unread());
        };
        let place = self.which.named();
        let count = self.read.count();
        let noun = |n: usize| self.read.noun(n);
        if flag("repeat") == Some(true) {
            return Ok(vec![format!(
                "revision {revision}: a try of this run whose answer was lost made it, and the \
                 server keeps no count of what it added. The file holds {count} {}",
                noun(count)
            )]);
        }
        if flag("unchanged") == Some(true) {
            return Ok(vec![format!(
                "every one of the {count} {} already in the {place}, so nothing changed",
                was_word(count)
            )]);
        }
        let (Some(added), Some(already), Some(_)) = (
            number("added"),
            number("already"),
            document.get("command").and_then(serde_json::Value::as_str),
        ) else {
            return Err(unread());
        };
        let (added, already) = (to_count(added), to_count(already));
        if added == 0 {
            return Ok(vec![format!(
                "revision {revision} records this import: every one of the {count} {} {} already \
                 in the {place}, so the entries did not change",
                noun(count),
                was_word(count)
            )]);
        }
        let mut lines = vec![match already {
            0 => format!(
                "revision {revision}: {added} {} added to the {place}",
                noun(added)
            ),
            already => format!(
                "revision {revision}: {added} {} added to the {place}, and {already} {} already \
                 there",
                noun(added),
                was_word(already)
            ),
        }];
        if let Some(address) = document.get("address").and_then(serde_json::Value::as_str) {
            lines.push(format!(
                "the {} that asked for an address answer with {address}, which is what {} holds",
                noun(added),
                config::blocking::FILE
            ));
        }
        Ok(lines)
    }

    /// The words of a refusal. Only a `422` and `already-refused` settle an earlier try that can
    /// have landed (review IC-P-001).
    fn refused(&self, answer: &Answer, landed: bool) -> String {
        let document: Option<serde_json::Value> = serde_json::from_str(&answer.body).ok();
        let field = |name: &str| document.as_ref().and_then(|document| document.get(name));
        let detail = field("detail").and_then(serde_json::Value::as_str);
        let kind = problem_type(answer);
        let kind = kind
            .as_deref()
            .map(|kind| kind.trim_start_matches("/problems/"));
        let said = answer.problem();
        let after = |said: String| match landed {
            true => format!("{said}. {}", self.can_have_landed()),
            false => said,
        };
        match (answer.status, kind, detail) {
            // A line that the server refused and the reader here took: another build.
            (422, Some("invalid-import"), Some(detail)) if field("file").is_none() => {
                format!("{} {detail}", self.from)
            }
            (422, Some("invalid-import" | "too-many-entries"), Some(detail)) => detail.to_owned(),
            (422, _, _) => format!("{said}. Nothing was imported"),
            (409, Some("already-refused"), _) => format!(
                "the server refused the first try of this run: {said}. Nothing was imported"
            ),
            (409, Some("unfinished"), _) => {
                format!("{said}. {}", self.can_have_landed())
            }
            (409, Some("stale-revision"), _) => after(format!(
                "{said}. The configuration changed while the server read the entries, and it \
                 kept nothing of this try. Run this again"
            )),
            (429, _, _) => after(match answer.retry_after {
                Some(seconds) => {
                    format!("{said}. The server asks for {seconds} seconds before a try again")
                }
                None => said,
            }),
            (401 | 403, _, _) => after(format!(
                "{said}. On its socket the server takes the word of root and of the user it runs \
                 as. Run this as one of them"
            )),
            _ => after(said),
        }
    }

    /// The words of a run out of tries, or asked to wait past its cap.
    fn gave_up(&self, gave: &change::Gave) -> String {
        let outcome = match gave.landed {
            true => self.can_have_landed(),
            false => String::from("The server kept nothing of this run. Run this again"),
        };
        match gave.wait {
            Some(seconds) => format!(
                "the server asks for {seconds} seconds before it takes the import, which is more \
                 than this run waits. {outcome}. The last answer: {}",
                gave.last
            ),
            None => format!(
                "the server gave no settled answer to the import in {CHANGE_TRIES} tries. \
                 {outcome}. The last answer: {}",
                gave.last
            ),
        }
    }

    /// The words of a run where a try can have landed. The command to run again names every root,
    /// so it reaches this installation after the server stops (reviews IC-X-001, IC-A-001).
    fn can_have_landed(&self) -> String {
        let socket = self.roots.runtime.path.join(crate::socket::SOCKET);
        let mut said = format!(
            "A try of this run can have landed, and no answer says whether it did. {}",
            self.now()
        );
        if !self.named.is_empty() {
            said.push_str(&format!(
                ". The server named the command {}, which GET /api/revisions on {} lists where it \
                 landed",
                self.named.join(", "),
                socket.display()
            ));
        }
        let input = match self.from {
            "-" => String::from(" with the same standard input"),
            _ => String::new(),
        };
        said.push_str(&format!(
            ". Running `tadoru --config-dir {} --state-dir {} --runtime-dir {} blocklist import \
             {} {}`{input} again is safe: it adds what is missing, and where nothing is missing it \
             makes one more revision with the same {}",
            quoted(&self.roots.config.path.display().to_string()),
            quoted(&self.roots.state.path.display().to_string()),
            quoted(&self.roots.runtime.path.display().to_string()),
            into_word(self.which),
            quoted(self.again),
            config::blocking::FILE
        ));
        said
    }

    /// What the running revision holds of the file, read over the same socket.
    fn now(&self) -> String {
        let socket = self.roots.runtime.path.join(crate::socket::SOCKET);
        let unread = |why: String| {
            format!(
                "A read of what runs did not settle either ({why}): GET /api/blocking on {} shows \
                 it",
                socket.display()
            )
        };
        let answer = match asking(self.server.read("/api/blocking")) {
            Ok(answer) if answer.ok() => answer,
            Ok(answer) => return unread(format!("{} {}", answer.status, answer.problem())),
            Err(lost) => return unread(lost),
        };
        let Some(revision) = answer.tag.as_deref().and_then(revision_of_tag) else {
            return unread(String::from("the answer named no revision"));
        };
        let written = match self.read {
            Lines::Names(which, names) => {
                list_import::with_names(&answer.body, which.listed(), names)
            }
            Lines::Rules(rules) => list_import::with_rules(&answer.body, rules),
        };
        let place = self.which.named();
        let count = self.read.count();
        let noun = self.read.noun(count);
        match written {
            Ok(written) if written.added == 0 => format!(
                "Revision {revision} runs now, and its {place} holds every one of the {count} \
                 {noun} of the file. That does not say that this run added them"
            ),
            Ok(written) => format!(
                "Revision {revision} runs now, and {} of the {count} {noun} of the file are not \
                 in its {place}. That does not say that this run added none: another change can \
                 have taken them out",
                written.added
            ),
            Err(_) => unread(format!(
                "{} of revision {revision} does not take the file",
                config::blocking::FILE
            )),
        }
    }
}

/// A count of the answer as a count of this build.
fn to_count(count: u64) -> usize {
    usize::try_from(count).unwrap_or(usize::MAX)
}

/// `word` for a shell: as it is, or in single quotes.
fn quoted(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=+,@".contains(c));
    match plain {
        true => word.to_owned(),
        false => format!("'{}'", word.replace('\'', r"'\''")),
    }
}
