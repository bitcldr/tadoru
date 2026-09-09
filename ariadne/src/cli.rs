//! `ariadne config`: changing the configuration from a shell.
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
use config::{ConfigManager, Owner, Payload, Roots};

/// What `ariadne config` can do.
#[derive(Debug, Clone, Subcommand)]
pub enum ConfigCommand {
    /// Check a file and say what is wrong, changing nothing.
    Validate {
        /// The file to check. Its name decides how it is read, so a copy has to
        /// keep the name: `server.toml`, not `server.toml.new`.
        file: PathBuf,
        /// Print the outcome as JSON, for a script.
        #[arg(long)]
        json: bool,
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
    },
}

/// Run a backup or a restore.
pub fn archive(command: ArchiveCommand, roots: &Roots, version: &str) -> std::process::ExitCode {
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
        } => restore(roots, &archive, passphrase_file.as_deref(), yes, version).into(),
    };

    match outcome {
        Outcome::Done => std::process::ExitCode::SUCCESS,
        Outcome::Failed(problem) => {
            eprintln!("ariadne: {problem}");
            std::process::ExitCode::FAILURE
        }
        Outcome::FailedQuietly => std::process::ExitCode::FAILURE,
    }
}

/// Write one archive.
///
/// It takes the state root's lock, so a backup and the server do not run at once.
/// That is the quiesce: the writers this has to hold still are the ones the lock
/// already holds still, and SQLite's own backup interface handles the databases
/// (`14-backup-restore.md`).
fn backup(
    roots: &Roots,
    output: Option<PathBuf>,
    telemetry: bool,
    passphrase_file: Option<&Path>,
    version: &str,
) -> Result<(), String> {
    config::make_roots(roots).map_err(|error| error.to_string())?;
    let _claim = claim(roots)?;
    let manager = open(roots)?;
    let revision = manager
        .generations()
        .current()
        .map_err(|error| error.to_string())?
        .unwrap_or(0);

    let passphrase = read_passphrase(passphrase_file)?;
    let archive = output.unwrap_or_else(|| {
        PathBuf::from(format!(
            "ariadne-backup-{}.tar.gz",
            state::backup::stamp(state::backup::now())
        ))
    });

    let what = state::backup::What {
        config_root: roots.config.path.clone(),
        state_root: roots.state.path.clone(),
        telemetry,
        passphrase,
        revision,
        version: version.to_string(),
    };
    let backed = state::backup::write(&what, &archive).map_err(|error| error.to_string())?;

    println!("wrote {}", backed.archive.display());
    println!(
        "revision {}, {} files, {} of them encrypted",
        backed.manifest.revision,
        backed.manifest.entries.len(),
        backed
            .manifest
            .entries
            .iter()
            .filter(|entry| entry.encrypted)
            .count()
    );
    if backed.manifest.encryption.is_some() {
        println!(
            "the secrets are encrypted with the passphrase you gave. It is not stored, \
             and an archive whose passphrase is lost is a backup of the configuration \
             and not of the secrets"
        );
    }
    Ok(())
}

/// Put an archive back.
///
/// It stages, checks every file against the manifest, says what it is about to
/// replace, and only then writes. A restore replaces rather than merges: two
/// configurations mixed together is a third that nobody chose.
fn restore(
    roots: &Roots,
    archive: &Path,
    passphrase_file: Option<&Path>,
    yes: bool,
    version: &str,
) -> Result<(), String> {
    // The directories first, then the lock. A restore is the one command whose
    // whole point is that the state root may not be there, and the lock lives in it.
    config::make_roots(roots).map_err(|error| error.to_string())?;
    let _claim = claim(roots)?;

    let passphrase = read_passphrase(passphrase_file)?;
    let staged = state::backup::stage(archive, version, passphrase.as_ref())
        .map_err(|error| error.to_string())?;

    println!(
        "{} holds revision {}, written by version {}",
        archive.display(),
        staged.manifest.revision,
        staged.manifest.version
    );

    // Intact is not the same as usable. The checksums say the archive is what it was
    // written as; these say the server can run on it. A configuration file that will
    // not parse, or a database this build cannot read, is refused here rather than
    // after it has replaced a working installation. Found by review.
    usable(&staged)?;
    if !staged.sealed.is_empty() {
        println!(
            "{} secrets stay in the archive, because no passphrase opened them",
            staged.sealed.len()
        );
    }

    let replacing = state::backup::would_replace(&staged, &roots.config.path, &roots.state.path);
    if replacing.is_empty() {
        println!("nothing here will be replaced");
    } else {
        println!("this replaces {} files, including:", replacing.len());
        for path in replacing.iter().take(REPLACING_SHOWN) {
            println!("  {}", path.display());
        }
        if replacing.len() > REPLACING_SHOWN {
            println!("  and {} more", replacing.len() - REPLACING_SHOWN);
        }
    }
    if !yes {
        println!("nothing was written. Run it again with --yes to do it");
        return Ok(());
    }

    let written = state::backup::put_in_place(&staged, &roots.config.path, &roots.state.path)
        .map_err(|error| error.to_string())?;
    println!("restored {} files", written.len());

    // The restored configuration becomes a revision of its own, so the restore is in
    // the history rather than an event outside it. The command log came from the
    // archive, so this is the first entry after whatever the archive held.
    //
    // Submitted rather than adopted: `adopt` does nothing when a generation is
    // already current, and a restore has just put one there. Review found that,
    // and it meant a restore left no trace of itself.
    let manager = open(roots)?;
    let now = state::backup::now();
    let id = format!("restore:{}", state::backup::stamp(now));
    let command = config::Command {
        id: config::CommandId::new(&id)
            .ok_or_else(|| String::from("could not name the command that records the restore"))?,
        origin: config::ChangeOrigin::Filesystem,
        revision: None,
        payload: Payload::Adopt,
    };
    match manager.submit(command, now) {
        Ok(applied) => println!(
            "the restored configuration is revision {}, recorded as {id}",
            applied.revision
        ),
        Err(error) => {
            return Err(format!(
                "the files are restored and the revision could not be recorded: {error}"
            ));
        }
    }
    Ok(())
}

/// Check that a staged restore is one this server can run on.
///
/// The configuration files go through the same reader the write path uses, and each
/// database is opened, which is what runs its migrations and refuses a schema from a
/// newer build. Both happen on the staged copies, so nothing has been replaced when
/// this refuses.
fn usable(staged: &state::backup::Staged) -> Result<(), String> {
    for entry in &staged.manifest.entries {
        let path = staged.directory.path().join(match entry.root {
            state::backup::Root::Config => Path::new("config").join(&entry.path),
            state::backup::Root::State => Path::new("state").join(&entry.path),
        });
        // A config file is never sealed by a backup this server writes: only the
        // state secrets are encrypted. A sealed config entry means a crafted or a
        // damaged archive, and reading its ciphertext here fails to parse, which is
        // the refusal we want. So config files are always checked.
        if entry.root != state::backup::Root::Config {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("{}: {error}", entry.path.display()))?;
        config::check_file(&entry.path, &text).map_err(|error| {
            format!(
                "this archive holds a configuration this server cannot use, so nothing \
                 was replaced: {error}"
            )
        })?;
    }

    let state_root = staged.directory.path().join("state");
    if state_root.join(state::control::FILE).exists() {
        state::ControlStore::open(&state_root).map_err(|error| {
            format!("this archive's command log is not one this build can read: {error}")
        })?;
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
    Ok(())
}

/// How many replaced files are listed before the count takes over.
const REPLACING_SHOWN: usize = 10;

/// The passphrase from a file, with the whitespace at the ends taken off.
///
/// From a file rather than from an argument, because an argument is in the process
/// list and in the shell's history.
fn read_passphrase(file: Option<&Path>) -> Result<Option<ariadne_core::Secret>, String> {
    let Some(file) = file else {
        return Ok(None);
    };
    let text =
        std::fs::read_to_string(file).map_err(|error| format!("{}: {error}", file.display()))?;
    let text = text.trim();
    if text.is_empty() {
        return Err(format!("{} is empty", file.display()));
    }
    Ok(Some(ariadne_core::Secret::new(text)))
}

/// What a subcommand did, as a process exit code.
///
/// A failure is a message on standard error and a non-zero code, because these
/// run in a shell and in a deployment script.
pub fn run(command: ConfigCommand, roots: &Roots) -> std::process::ExitCode {
    let outcome = match command {
        ConfigCommand::Validate { file, json } => validate(&file, json),
        ConfigCommand::Show { setting, json } => show(roots, setting.as_deref(), json).into(),
        ConfigCommand::Apply { file, as_file } => apply(roots, &file, as_file.as_deref()).into(),
        ConfigCommand::Edit { file } => edit(roots, &file).into(),
    };

    match outcome {
        Outcome::Done => std::process::ExitCode::SUCCESS,
        Outcome::Failed(problem) => {
            eprintln!("ariadne config: {problem}");
            std::process::ExitCode::FAILURE
        }
        Outcome::FailedQuietly => std::process::ExitCode::FAILURE,
    }
}

/// Check one file, and change nothing.
///
/// No lock and no state root: this is the one to run in a pipeline before a
/// deployment, and it must work when the server is not installed yet.
fn validate(file: &Path, json: bool) -> Outcome {
    let text = match std::fs::read_to_string(file) {
        Ok(text) => text,
        Err(error) => return Outcome::Failed(format!("{}: {error}", file.display())),
    };
    let name = file.display().to_string();

    match config::check_file(file, &text) {
        Ok(()) => {
            if json {
                println!("{{{},\"valid\":true}}", json_field("file", &name));
            } else {
                println!("{name}: valid");
            }
            Outcome::Done
        }
        // The message goes where the caller reads it: as JSON on standard output
        // for a script, and as a sentence on standard error for a person. Not
        // both, and not `exit` from inside a helper, which review found here.
        Err(problem) if json => {
            println!(
                "{{{},\"valid\":false,{}}}",
                json_field("file", &name),
                json_field("problem", &problem.to_string())
            );
            Outcome::FailedQuietly
        }
        Err(problem) => Outcome::Failed(problem.to_string()),
    }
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
    // still prints the value the server is using.
    let value = config::setting_of(&name, &text, key).map_err(|error| error.to_string())?;
    if json {
        println!(
            "{{\"revision\":{revision},{},\"value\":{value}}}",
            json_field("setting", setting)
        );
    } else {
        println!("{value}");
    }
    Ok(())
}

/// Submit a file as a change.
fn apply(roots: &Roots, from: &str, as_file: Option<&str>) -> Result<(), String> {
    // Before standard input is read. A pipe cannot be rewound, so refusing the
    // change afterwards would consume somebody's only copy of it. Found by
    // review.
    let claim = claim(roots)?;

    let (name, text) = if from == "-" {
        let name = as_file
            .ok_or("reading standard input needs --as-file to say which config file it is")?;
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .map_err(|error| format!("standard input: {error}"))?;
        (name.to_string(), text)
    } else {
        let path = Path::new(from);
        let name = as_file.map(ToString::to_string).unwrap_or_else(|| {
            path.file_name().map_or_else(
                || from.to_string(),
                |name| name.to_string_lossy().into_owned(),
            )
        });
        let text = std::fs::read_to_string(path).map_err(|error| format!("{from}: {error}"))?;
        (name, text)
    };

    // Checked here as well as by the write path. The write path refuses a bad
    // change and records the refusal; saying so before a revision number is spent
    // is what makes this pleasant to use.
    config::check_file(Path::new(&name), &text).map_err(|error| error.to_string())?;

    let manager = open(roots)?;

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

/// What the running generation holds for this file, if it holds it at all.
///
/// Bytes rather than text. Two files that differ only outside UTF-8 read back as
/// the same lossy string, and comparing those said "unchanged" about a change.
/// Found by review.
fn running_bytes(manager: &ConfigManager, name: &str) -> Result<Option<Vec<u8>>, String> {
    let Some(revision) = manager
        .generations()
        .current()
        .map_err(|error| error.to_string())?
    else {
        return Ok(None);
    };
    let files = manager
        .files_of(revision)
        .map_err(|error| error.to_string())?;
    Ok(files
        .get(&PathBuf::from(name))
        .map(|(contents, _)| contents.clone()))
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
    let claim = claim(roots)?;
    let manager = open(roots)?;
    let revision = manager
        .generations()
        .current()
        .map_err(|error| error.to_string())?
        .ok_or("there is no configuration yet: nothing has been adopted")?;
    let files = manager
        .files_of(revision)
        .map_err(|error| error.to_string())?;
    let (contents, _) = files
        .get(&PathBuf::from(name))
        .ok_or_else(|| format!("there is no {name} in revision {revision}"))?;

    // Beside the runtime directory, and it keeps the file's name so that a `.toml`
    // opens with the right syntax highlighting.
    // Created, never written over. A process identifier is reused and whole
    // seconds repeat, so a name alone is not unique; `create_new` is what makes
    // it so, and it also refuses to follow a link somebody put there. Writing
    // over somebody's kept work would be the one unforgivable thing here.
    // Found by review.
    let scratch = new_scratch(&roots.runtime.path, name, contents)?;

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
        match config::check_file(Path::new(name), &text) {
            Ok(()) => break text,
            Err(problem) if attempt < 2 => {
                eprintln!("{problem}");
                eprintln!("opening the editor again. Save it as it is to give up.");
            }
            Err(problem) => {
                return Err(format!(
                    "{problem}\nwhat you wrote is kept at {}",
                    scratch.display()
                ));
            }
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
        Err(problem) => Err(format!(
            "{problem}\nwhat you wrote is kept at {}",
            scratch.display()
        )),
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
    let payload = Payload::ReplaceFile {
        path: PathBuf::from(name),
        content,
    };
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
        revision: against,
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
/// Talking to a running server over its socket is `09-http-api.md`. Until that
/// exists, a change while the server is running is refused rather than applied
/// behind its back: two managers on one state root would each allocate revisions
/// without seeing the other.
fn claim(roots: &Roots) -> Result<Owner, String> {
    Owner::take(&roots.state.path).map_err(|error| {
        format!(
            "{error}\nthis needs the state root to itself. Use the management API \
             while the server runs, or stop the server first"
        )
    })
}

fn open(roots: &Roots) -> Result<ConfigManager, String> {
    config::make_roots(roots).map_err(|error| error.to_string())?;
    ConfigManager::open(roots).map_err(|error| error.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use config::{Decided, Source};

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

        let problem = validate(&file, false)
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
            validate(&file, false).problem().is_none(),
            "3 is inside the range"
        );
    }

    /// A file this crate does not read is not this crate's to judge. A zone file
    /// belongs to the zone engine, and a note belongs to whoever wrote it.
    #[test]
    fn validate_passes_a_file_it_does_not_know() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("notes.txt");
        std::fs::write(&file, "this is not TOML at all: [[[\n").unwrap();
        assert!(
            validate(&file, false).problem().is_none(),
            "a file this server does not read is not this server's to judge"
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
                .any(|row| row.origin.label() == "api" && row.revision == 2),
            "the change is not in the audit log as an api change: {audit:?}"
        );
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

    /// A change while the state root is held is refused, and the message says
    /// what to do instead.
    #[test]
    fn a_change_is_refused_while_something_else_holds_the_state_root() {
        let (dir, roots) = adopted();
        let held = Owner::take(&roots.state.path).unwrap();
        let file = dir.path().join("server.toml");
        std::fs::write(&file, "max_retries = 6\n").unwrap();

        let problem = apply(&roots, file.to_str().unwrap(), None).expect_err("it is held");
        assert!(problem.contains("another Ariadne process"), "{problem}");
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

    /// An empty passphrase file is refused, rather than treated as no passphrase.
    #[test]
    fn an_empty_passphrase_file_is_refused() {
        let (dir, _roots) = adopted();
        let file = dir.path().join("passphrase");
        std::fs::write(&file, "   \n").unwrap();

        let problem = read_passphrase(Some(&file)).expect_err("that file is empty");
        assert!(problem.contains("empty"), "{problem}");
    }
}
