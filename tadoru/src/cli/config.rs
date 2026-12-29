//! `tadoru config`: changing the configuration from a shell.
//!
//! Editing the file directly works, and the watcher notices.
//! These subcommands remove two costs of doing that. A
//! mistake is found before the change reaches the server rather than after it is
//! saved. And a change goes in while the state root is held, so it cannot race
//! another writer.
//!
//! Nothing here writes a config file. Every change goes through
//! `ConfigManager::submit`, which is what keeps one writer, one audit log and one
//! revision sequence. Offline means "run the manager here", not "skip the
//! manager".

use super::config_validate::{check_file_stopped, json_field, validate};
use super::{
    Answer, CONFIG_WAY_OUT, ConfigManager, Outcome, Path, PathBuf, Payload, RESTORE_WAY_OUT, Roots,
    Running, Subcommand, acting, answering, asking, claim, open, problem_type, random_key,
    revision_of, revision_of_tag, running_bytes, unix_time, whoami,
};
use std::io::Read as _;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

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
pub(super) fn outcome_of(command: ConfigCommand, roots: &Roots) -> Outcome {
    // A name that the walk of the config root skips, such as `notes~`, is refused by the write
    // path whatever the text holds, so `apply` and `edit` say so first: before the socket is
    // probed, the file or standard input is read, `$EDITOR` is looked up or the state root is
    // claimed, and so before a revision number is spent.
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
/// aside. A record that reads is set
/// aside too: a person asked, and the lists it owed stay in the config root.
fn recover_pending(roots: &Roots) -> Result<(), String> {
    print!("{}", recovered_pending(roots, unix_time())?);
    Ok(())
}

/// What [`recover_pending`] prints, at the time `now`.
pub(super) fn recovered_pending(roots: &Roots, now: i64) -> Result<String, String> {
    let _claim = claim(roots, RESTORE_WAY_OUT)?;
    match config::watcher::pending::set_aside(&roots.state.path, UnixSeconds::new(now)) {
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

/// `apply`, against a server that is running.
///
/// The same meaning as offline: make this file the configuration, whatever is current. So no
/// `If-Match` goes with it, which makes a deployment script's rerun land rather than conflict with
/// an unrelated change.
pub(super) fn apply_online(
    server: &Running,
    from: &str,
    as_file: Option<&str>,
) -> Result<(), String> {
    println!("{}", applied_online(server, from, as_file)?);
    Ok(())
}

/// Everything `apply_online` does, with the line that it prints as the result, so a test reads it.
pub(super) fn applied_online(
    server: &Running,
    from: &str,
    as_file: Option<&str>,
) -> Result<String, String> {
    let (name, text) = read_submission(from, as_file)?;
    settings::check_file(Path::new(&name), &text).map_err(|error| error.to_string())?;
    let route = route_of(&name)?;

    // The revision before this change, which is what tells the two outcomes apart
    // afterwards. It never decides whether to send: a comparison of the text here would
    // be a comparison of what was true a moment ago, and another writer landing in
    // between would make "unchanged" a lie about a configuration this never looked at.
    // The server decides that under its own lock. Found by review.
    //
    // A read that the server refuses, or that names no revision, does not stop the write either:
    // `apply` makes the file current whatever runs. Its tag is then unknown, and the answer of the
    // write is reported without the comparison. The plan pass asked for a stop there, and review
    // took it back.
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
fn edit_online(roots: &Roots, server: &Running, name: &str) -> Result<(), String> {
    let editor = std::env::var("EDITOR")
        .or_else(|_| std::env::var("VISUAL"))
        .map_err(|_| "set $EDITOR to the editor to open".to_string())?;
    edit_online_with(roots, server, name, &editor)
}

/// Everything `edit_online` does, with the editor named, as [`edit_with`] is for `edit`.
///
/// A file of the two that a generation can lack, `blocking.toml` or `clients.toml`, reads as the
/// empty text where the server does not hold it, so the edit starts from nothing and the save adds
/// the file.
pub(super) fn edit_online_with(
    roots: &Roots,
    server: &Running,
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
        match settings::check_file(Path::new(name), &text) {
            Ok(()) => break text,
            Err(problem) if attempt < 2 => eprintln!("{problem}"),
            Err(problem) => return Err(kept_at(&problem.to_string(), &scratch, name, roots)),
        }
    };

    // The typing is kept whatever happens next, and every way out names where it is. A
    // failure to reach the server at all used to lose the path. Found by review.
    let kept = |problem: String| kept_at(&problem, &scratch, name, roots);
    let answer = asking(server.change("PUT", route, &text, Some(&against))).map_err(kept)?;
    // A change that landed while somebody typed is in the configuration now. An `apply` of the copy
    // would replace it, so the way back is a new edit.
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

/// What an edit says where its text did not land: the problem, the way back, and where the text is.
/// A new `edit` opens the text that runs and not the copy, so the copy goes back with `apply`. The
/// plan pass found the way back missing.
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
/// the change carried over from the copy.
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
/// the root it named, and a flag of one root only where that flag itself was given.
pub(super) fn root_flags(roots: &Roots) -> String {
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
pub(super) fn shell_quoted(text: &str) -> String {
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
fn rollback_online(server: &Running, revision: u64) -> Result<(), String> {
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
/// run again after a lost answer made a second one.
///
/// So any answer that does not settle the run is safe to send again: a lost one, a 503, and a
/// 500, whatever was recorded before it. A 503 `stopping` ends the run, because the server took no
/// change and is going away. On a later try, a stop and a row that recovery has not settled end
/// the run as an outcome that is not known, because a try before can have landed. The run never
/// falls back to the path with no server: a rollback there
/// is named by the revision that runs, which a send of this run can have moved.
fn rolled_back_online(
    server: &Running,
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
fn rolled_back(revision: u64, answer: &Answer) -> Result<String, String> {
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
fn said(name: &str, before: Option<&str>, answer: &Answer) -> Result<(), String> {
    println!("{}", said_line(name, before, answer)?);
    Ok(())
}

/// The line that [`said`] prints.
fn said_line(name: &str, before: Option<&str>, answer: &Answer) -> Result<String, String> {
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

/// Which route carries a file of this name.
pub(super) fn route_of(name: &str) -> Result<&'static str, String> {
    match name {
        settings::server::FILE => Ok("/api/server"),
        settings::node::FILE => Ok("/api/node"),
        settings::blocking::FILE => Ok("/api/blocking"),
        settings::clients::FILE => Ok("/api/clients"),
        other => {
            let signing = match other.ends_with("/zone.toml") {
                true => {
                    ". To turn the signing of a zone on or off, run `tadoru zone signing on` or `off`"
                }
                false => "",
            };
            Err(format!(
                "a running server takes {SERVED_FILES} over its socket, and not {other}. Stop the \
                 server to change a file it does not serve{signing}"
            ))
        }
    }
}

/// The four files that a running server takes and checks over its socket, for a message.
pub(super) const SERVED_FILES: &str = "node.toml, server.toml, blocking.toml and clients.toml";

/// Whether a generation can lack the file of this name, which then means every default.
fn may_be_absent(name: &str) -> bool {
    [
        settings::blocking::FILE,
        settings::clients::FILE,
        settings::sign_in::FILE,
    ]
    .contains(&name)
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

/// Print the configuration that is running.
///
/// Read from the active generation, which is what the server runs.
/// The config root is a copy of it, and reading the copy
/// would show what somebody typed rather than what is being answered with.
///
/// Nothing here writes, and nothing here locks. It reads the pointer and the
/// generation directory, so it works while the server runs and it works on a
/// state root this process has no business changing. Opening the config manager
/// instead would create directories and migrate a database to answer a question.
/// Found by review.
pub(super) fn show(roots: &Roots, setting: Option<&str>, json: bool) -> Result<(), String> {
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
            settings::setting_value_of(&name, &text, key).map_err(|error| error.to_string())?;
        let value = serde_json::to_string(&value).map_err(|error| error.to_string())?;
        println!(
            "{{\"revision\":{revision},{},\"value\":{value}}}",
            json_field("setting", setting)
        );
    } else {
        let value = settings::setting_of(&name, &text, key).map_err(|error| error.to_string())?;
        println!("{value}");
    }
    Ok(())
}

/// Submit a file as a change.
pub(super) fn apply(roots: &Roots, from: &str, as_file: Option<&str>) -> Result<(), String> {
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
/// needed. A generation that does not match what was recorded for it stops the start,
/// and a stopped server serves no API. The content comes from the
/// older generation, which is checked against its own record first, so this reads
/// nothing from the damaged one.
pub(super) fn rollback(roots: &Roots, revision: u64) -> Result<(), String> {
    print!("{}", rolled_back_offline(roots, revision)?);
    Ok(())
}

/// What [`rollback`] prints: the revision that it recorded, a line for each zone whose serial it
/// moved, and a line where that revision turns blocking off with the setting `enabled` of
/// `blocking.toml`.
pub(super) fn rolled_back_offline(roots: &Roots, revision: u64) -> Result<String, String> {
    let claim = claim(roots, CONFIG_WAY_OUT)?;
    let manager = open(roots)?;

    let payload = Payload::Rollback {
        to: Revision::new(revision),
    };
    let command = config::Command {
        id: config::command_id_salted("cli", &payload, attempt_salt(&manager)),
        origin: config::ChangeOrigin::Api { user: whoami() },
        authority: tadoru_core::rights::Authority::Socket,
        acting: acting(),
        revision: None,
        payload,
    };
    let (applied, moved) = match manager.submit(command, UnixSeconds::new(unix_time())) {
        Ok(applied) | Err(config::CommandError::AlreadyApplied(applied)) => {
            (applied.revision, applied.moved_serials)
        }
        Err(error) => return Err(error.to_string()),
    };
    let mut said = format!("revision {applied} holds what revision {revision} held\n");
    for config::MovedSerial { zone, from, to } in moved {
        said.push_str(&format!(
            "zone {zone}: the serial in {} goes from {from} to {to}, past the serials that the \
             zone served\n",
            settings::zones::RECORDS
        ));
    }
    let blocking = match running_bytes(&manager, settings::blocking::FILE)? {
        Some(bytes) => settings::Blocking::from_text(
            &String::from_utf8_lossy(&bytes),
            Path::new(settings::blocking::FILE),
        )
        .map_err(|error| error.to_string())?,
        None => settings::Blocking::default(),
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
/// next start, and the command says so now.
pub(super) fn setting_off_line(blocking: &settings::Blocking) -> Option<&'static str> {
    (!blocking.enabled()).then_some(
        "warning: this revision turns blocking off for every client with the setting enabled = \
         false of blocking.toml, and the server warns of it again at its next start",
    )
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
pub(super) fn edit_with(roots: &Roots, name: &str, editor: &str) -> Result<(), String> {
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

    // Beside the runtime directory, and it keeps the file's own name so that a `.toml`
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

    // The revision the copy came from. The claim is held for the whole session, so nothing should
    // have moved it; carrying it means a change that somehow arrived anyway is refused rather than
    // overwritten. Review found it missing.
    match submit_against(&manager, name, text, Some(revision.value())) {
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
pub(super) fn new_scratch(runtime: &Path, name: &str, contents: &[u8]) -> Result<PathBuf, String> {
    use std::io::Write as _;

    // The name of the file alone. A file of a zone has a path, such as `zones/lab/zone.toml`, and a
    // copy under that path needs directories that are not there.
    let name = Path::new(name)
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("copy");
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
pub(super) fn submit(manager: &ConfigManager, name: &str, content: String) -> Result<u64, String> {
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
/// read through the API names them, so the applier holds the edit to both. A ledger that does not
/// read is the error, and not a stale edit. A revision with no record gives no tag, which nothing
/// matches.
fn read_against(manager: &ConfigManager, revision: u64) -> Result<config::Against, String> {
    let tags = manager
        .record_identity(Revision::new(revision))
        .map_err(|error| {
            format!("the record of revision {revision} does not read, so this cannot write against it: {error}")
        })?
        .map(|identity| config::RecordTag::of(Revision::new(revision), &identity))
        .into_iter()
        .collect();
    // The command line reads the record of the revision itself, as a strong tag names it.
    Ok(config::Against {
        tags,
        said: format!("revision {revision}"),
        named_strong: true,
    })
}

/// Submit one payload through the manager, and say which revision took.
pub(super) fn submit_payload(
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
        id: config::command_id_salted("cli", &payload, attempt_salt(manager)),
        origin: config::ChangeOrigin::Api { user: whoami() },
        authority: tadoru_core::rights::Authority::Socket,
        acting: acting(),
        revision: against
            .map(|revision| read_against(manager, revision))
            .transpose()?,
        payload,
    };

    match manager.submit(command, UnixSeconds::new(unix_time())) {
        Ok(applied) => Ok(applied.revision.value()),
        Err(config::CommandError::AlreadyApplied(applied)) => Ok(applied.revision.value()),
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
/// not, and makes a revision of its own each run.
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
    revision.value().rotate_left(32) ^ moment
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/config.rs"]
mod tests;
