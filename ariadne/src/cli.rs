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
        /// The file to check, as a path or as a config file's name.
        ///
        /// Its name decides how it is read, so a copy has to keep the name:
        /// `server.toml`, not `server.toml.new`. A bare name that is not in the
        /// current directory is looked for in the config root, which is what makes
        /// `ariadne config validate server.toml` mean the same file as
        /// `ariadne config edit server.toml`.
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
    /// Run an older revision's configuration again, as a new revision.
    ///
    /// This is the way out of a generation that no longer matches what was recorded
    /// for it: a start refuses one of those, so the API is not there to do it with.
    Rollback {
        /// The revision whose content to run again.
        revision: u64,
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
            "ariadne-backup-{}.tar.gz",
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
    };
    let backed = state::backup::write(&what, &archive).map_err(|error| error.to_string())?;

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
        println!(
            "taken beside a running server, carrying {carried} {plural} of the \
             configuration. One it left out is one a restore of this archive cannot roll \
             back to"
        );
        if let Some(asked) = asked
            && asked > carried
        {
            println!(
                "{} more changed while this ran and are not in the archive. The server \
                 deletes old revisions as changes land, and a revision this leaves out \
                 is one a restore of this archive cannot roll back to",
                asked - carried
            );
        }
    }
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
    let _claim = claim(roots, RESTORE_WAY_OUT)?;

    let passphrase = read_passphrase(passphrase_file)?;
    let staged = state::backup::stage(archive, version, passphrase.as_ref())
        .map_err(|error| error.to_string())?;

    println!(
        "{} holds revision {}, written by version {}",
        archive.display(),
        staged.manifest.revision,
        staged.manifest.version
    );

    // A mark from another archive means a restore of something else started here and
    // did not finish. Finishing it with this archive would leave the files of this
    // one beside whatever of the other one this does not carry, and would clear the
    // mark that said so. Checked before the listing, so a dry run says it too. Found
    // by review.
    state::backup::mark_allows(&roots.state.path, &staged.manifest)
        .map_err(|error| error.to_string())?;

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

    let replacing = state::backup::would_replace(&staged, &roots.state.path);
    listing("this replaces", &replacing, "nothing here will be replaced");
    // What goes, as well as what is replaced. The sweep removes whatever the archive
    // does not carry from the directories it owns, and the preview used to say nothing
    // about those: an operator saw the replacements and not the deletions. Found by
    // review.
    let removing = state::backup::would_remove(&staged, &roots.state.path)
        .map_err(|error| format!("what a restore would delete cannot be read: {error}"))?;
    listing("this deletes", &removing, "nothing here will be deleted");
    println!(
        "and it writes {} from the restored configuration",
        roots.config.path.display()
    );
    if !yes {
        // Replaced, rather than written. The roots and the lock file are there by now,
        // which review was right to call a write. Nothing of the installation was
        // touched, and that is what an operator is reading this line for.
        println!("nothing was replaced. Run it again with --yes to do it");
        return Ok(());
    }

    // Before anything is replaced. A restore is several durability domains and
    // cannot be one atomic step, so a failure halfway leaves configuration from the
    // archive beside credentials from the installation that was here. That mixture
    // starts and looks like a working server. The mark is what stops it, and it goes
    // when the revision is recorded. Found by review.
    state::backup::mark_unfinished(&roots.state.path, archive, &staged.manifest)
        .map_err(|error| error.to_string())?;

    let written = state::backup::put_in_place(&staged, &roots.state.path)
        .map_err(|error| error.to_string())?;
    println!("restored {} files", written.len());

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
    }

    let manager = open(roots)?;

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
    match manager.submit(command, now) {
        Ok(applied) => println!(
            "the restored configuration is revision {}, recorded as {id}",
            applied.revision
        ),
        // The archive holds the configuration that is already running, so there is
        // nothing to record and no revision to spend. A restore onto the machine the
        // archive came from is the ordinary way to meet this.
        Err(config::CommandError::AlreadyApplied(applied)) => println!(
            "the restored configuration is what revision {} already holds",
            applied.revision
        ),
        Err(error) => {
            return Err(format!(
                "the files are restored and the revision could not be recorded: {error}. \
                 Roll back to a revision that verifies, or run an older archive"
            ));
        }
    }

    // Last, so everything before it is done. A failure here leaves a server that
    // refuses to start and an archive that finishes the job when it is run again,
    // which is the safe way round.
    state::backup::mark_finished(&roots.state.path).map_err(|error| {
        format!("the restore finished and the mark it left could not be cleared: {error}")
    })?;
    Ok(())
}

/// List what a restore is about to do to a set of files, or say that it does nothing.
fn listing(what: &str, paths: &[PathBuf], nothing: &str) {
    if paths.is_empty() {
        println!("{nothing}");
        return;
    }
    println!("{what} {} files, including:", paths.len());
    for path in paths.iter().take(REPLACING_SHOWN) {
        println!("  {}", path.display());
    }
    if paths.len() > REPLACING_SHOWN {
        println!("  and {} more", paths.len() - REPLACING_SHOWN);
    }
}

/// Check that a staged restore is one this server can run on.
///
/// The configuration files go through the same reader the write path uses, and each
/// database is opened, which is what runs its migrations and refuses a schema from a
/// newer build. Both happen on the staged copies, so nothing has been replaced when
/// this refuses.
fn usable(staged: &state::backup::Staged) -> Result<(), String> {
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
    for entry in &staged.manifest.entries {
        let Some(name) = entry.path.file_name() else {
            continue;
        };
        if !entry.path.starts_with("generations")
            || entry.path.extension().is_none_or(|kind| kind != "toml")
        {
            continue;
        }
        let path = staged.directory.path().join("state").join(&entry.path);
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("{}: {error}", entry.path.display()))?;
        config::check_file(Path::new(name), &text).map_err(|error| {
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
        // And the generation the archive points at has to match what the archive's own
        // command log recorded for it. Checking the files parse is not the same check: a
        // start verifies the generation against its record and refuses when they differ
        // (`03-generations.md`), so an archive that fails that check replaces a working
        // installation with one that cannot start, and the mark stays behind. This is the
        // same check, run on the staged copy while nothing has been written. Found by
        // review.
        verifiable(&state_root)?;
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
    if state_root.join(state::telemetry::FILE).exists()
        && let Err(error) =
            state::TelemetryStore::open(&state_root, state::telemetry::Retention::default())
    {
        println!(
            "this archive's query log is not one this build can read, so the restored \
             server records no queries until that file is replaced: {error}"
        );
    }
    Ok(())
}

/// How many replaced files are listed before the count takes over.
const REPLACING_SHOWN: usize = 10;

/// Whether the generation a staged archive points at matches its own record.
///
/// The archive carries the generation store, the pointer and the command log, so it
/// carries everything this needs. A start does the same thing to the real state root.
fn verifiable(staged_state: &Path) -> Result<(), String> {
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
    let control = state::ControlStore::open(staged_state)
        .map_err(|error| format!("this archive's command log cannot be read: {error}"))?;
    let recorded = control
        .by_revision(revision)
        .map_err(|error| format!("this archive's command log cannot be read: {error}"))?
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
    generations.verify(&generation).map_err(|error| {
        format!(
            "this archive's revision {revision} does not match what its own command log \
             recorded for it, so a server restored from it would refuse to start: \
             {error}. Nothing was written"
        )
    })
}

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
    // The socket is asked about only by the commands that would use it. `validate`
    // reads one file and `show` reads the generation, and neither should stop because a
    // socket cannot be reached. Found by review.
    let outcome = match command {
        ConfigCommand::Validate { file, json } => validate(&file, roots, json),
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
    let (name, text) = read_submission(from, as_file)?;
    config::check_file(Path::new(&name), &text).map_err(|error| error.to_string())?;
    let route = route_of(&name)?;

    // The revision before this change, which is what tells the two outcomes apart
    // afterwards. It never decides whether to send: a comparison of the text here would
    // be a comparison of what was true a moment ago, and another writer landing in
    // between would make "unchanged" a lie about a configuration this never looked at.
    // The server decides that under its own lock. Found by review.
    let before = asking(server.read(route))?.revision;

    let answer = asking(server.change("PUT", route, &text, None))?;
    said(&name, before.as_deref(), &answer)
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
    let against = current.revision.clone().ok_or_else(|| {
        format!("the server answered {name} with no revision, so a safe edit is not possible")
    })?;
    let scratch = new_scratch(&roots.runtime.path, name, current.body.as_bytes())?;

    // Two attempts, the same as offline: the first refusal goes in front of the
    // editor again with the text still in it, and the second keeps the file.
    let mut attempt = 0;
    let text = loop {
        attempt += 1;
        open_editor(&editor, &scratch).map_err(|problem| {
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
            Err(problem) => {
                return Err(format!(
                    "{problem}\nwhat you typed is at {}",
                    scratch.display()
                ));
            }
        }
    };

    // The typing is kept whatever happens next, and every way out names where it is. A
    // failure to reach the server at all used to lose the path. Found by review.
    let kept = |problem: String| format!("{problem}\nwhat you typed is at {}", scratch.display());
    let answer = asking(server.change("PUT", route, &text, Some(&against))).map_err(kept)?;
    if !answer.ok() {
        return Err(kept(answer.problem()));
    }
    said(name, Some(&against), &answer).map_err(kept)?;
    let _ = std::fs::remove_file(&scratch);
    Ok(())
}

/// `rollback`, against a server that is running.
fn rollback_online(server: &crate::socket::Running, revision: u64) -> Result<(), String> {
    let route = format!("/api/revisions/{revision}/rollback");
    let answer = asking(server.change("POST", &route, "", None))?;
    if !answer.ok() {
        return Err(answer.problem());
    }
    // A 200 with no revision in it is not a rollback this command can confirm. Printing
    // the body and exiting zero said "done" about an answer nobody had read. Found by
    // review.
    let Some(applied) = revision_of(&answer.body) else {
        return Err(format!(
            "the server answered {} and said nothing about a revision, so this cannot \
             say whether the rollback happened: {}",
            answer.status,
            answer.body.trim()
        ));
    };
    println!("revision {applied} holds what revision {revision} held");
    Ok(())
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
    if !answer.ok() {
        return Err(answer.problem());
    }
    let Some(revision) = revision_of(&answer.body) else {
        return Err(format!(
            "the server answered {} and said nothing about a revision, so this cannot \
             say whether the change was applied. `ariadne config show` says what is \
             running: {}",
            answer.status,
            answer.body.trim()
        ));
    };
    let made_nothing = before
        .and_then(|before| before.parse::<u64>().ok())
        .is_some_and(|before| revision <= before);
    if made_nothing {
        println!("{name} is unchanged");
    } else {
        println!("revision {revision}");
    }
    Ok(())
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
        other => Err(format!(
            "a running server takes {} and {} over its socket, and not {other}. Stop the \
             server to change a file it does not serve yet",
            config::node::FILE,
            config::server::FILE
        )),
    }
}

/// The name and the text a submission carries, from a path or from standard input.
fn read_submission(from: &str, as_file: Option<&str>) -> Result<(String, String), String> {
    if from == "-" {
        let name = as_file
            .ok_or("reading standard input needs --as-file to say which config file it is")?;
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .map_err(|error| format!("standard input: {error}"))?;
        return Ok((name.to_string(), text));
    }
    let path = Path::new(from);
    let name = as_file.map(ToString::to_string).unwrap_or_else(|| {
        path.file_name().map_or_else(
            || from.to_string(),
            |name| name.to_string_lossy().into_owned(),
        )
    });
    let text = std::fs::read_to_string(path).map_err(|error| format!("{from}: {error}"))?;
    Ok((name, text))
}

/// Which file a name or a path means.
///
/// A path is a path. A bare name that is not in the current directory is the config file
/// of that name, which is what `edit` and `show` already mean by one. Typing
/// `ariadne config validate server.toml` outside the config root used to answer "No such
/// file or directory" while `ariadne config edit server.toml` worked. Found by the
/// maintainer.
fn found(file: &Path, roots: &Roots) -> Result<PathBuf, String> {
    if file.exists() {
        return Ok(file.to_path_buf());
    }
    // A name, not a path: one component and no directory in front of it.
    let bare = file
        .parent()
        .is_none_or(|parent| parent.as_os_str().is_empty());
    if bare {
        let in_root = roots.config.path.join(file);
        if in_root.exists() {
            return Ok(in_root);
        }
        return Err(format!(
            "{} is neither here nor in the config root at {}",
            file.display(),
            roots.config.path.display()
        ));
    }
    // The operating system's own words for it, which is what somebody typing a path
    // expects to read.
    match std::fs::metadata(file) {
        Err(error) => Err(format!("{}: {error}", file.display())),
        Ok(_) => Ok(file.to_path_buf()),
    }
}

/// Check one file, and change nothing.
///
/// No lock and no state root: this is the one to run in a pipeline before a
/// deployment, and it must work when the server is not installed yet.
fn validate(file: &Path, roots: &Roots, json: bool) -> Outcome {
    let file = match found(file, roots) {
        Ok(file) => file,
        Err(problem) => return Outcome::Failed(problem),
    };
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) => return Outcome::Failed(format!("{}: {error}", file.display())),
    };
    let name = file.display().to_string();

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
            return Outcome::Done;
        }
        return Outcome::Failed(format!("{name}: {problem}"));
    }

    match config::check_file(&file, &text) {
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
    let claim = claim(roots, CONFIG_WAY_OUT)?;

    let (name, text) = read_submission(from, as_file)?;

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

/// Run an older revision's content again, as a new revision.
///
/// The command line has this because the API cannot always be reached when it is
/// needed. A generation that does not match what was recorded for it stops the start
/// (`03-generations.md`), and a stopped server serves no API. The content comes from the
/// older generation, which is checked against its own record first, so this reads
/// nothing from the damaged one.
fn rollback(roots: &Roots, revision: u64) -> Result<(), String> {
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
    drop(claim);

    println!("revision {applied} holds what revision {revision} held");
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
    let claim = claim(roots, CONFIG_WAY_OUT)?;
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

        let problem = validate(&file, &Roots::platform_defaults(), false)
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
            validate(&file, &Roots::platform_defaults(), false)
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
        let problem = validate(&file, &Roots::platform_defaults(), false)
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
            validate(&named, &Roots::platform_defaults(), false)
                .problem()
                .is_some()
        );
    }

    /// A bare name means the config file of that name, the same as `edit` means.
    ///
    /// `ariadne config validate server.toml` outside the config root used to answer "No
    /// such file or directory" while `ariadne config edit server.toml` worked. Found by
    /// the maintainer.
    #[test]
    fn validate_takes_a_name_as_well_as_a_path() {
        let (dir, roots) = adopted();

        // The name alone, with nothing of that name in the current directory.
        assert!(
            validate(Path::new("server.toml"), &roots, false)
                .problem()
                .is_none(),
            "a bare name did not reach the config root"
        );

        // A path still means that path, and a bad one says so.
        let missing = dir.path().join("nowhere/server.toml");
        let problem = validate(&missing, &roots, false)
            .problem()
            .unwrap_or_default();
        assert!(problem.contains("nowhere"), "{problem}");

        // A name that is nowhere says both places it looked. `blocking.toml` is a file this
        // build writes, so it is taken out of the config root first: what is under test is a
        // name that is in neither place.
        std::fs::remove_file(roots.config.path.join("blocking.toml")).unwrap();
        let problem = validate(Path::new("blocking.toml"), &roots, false)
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
        let problem = validate(&here, &roots, false).problem().unwrap_or_default();
        assert!(problem.contains("max_retries"), "{problem}");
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
        state::backup::mark_unfinished(&roots.state.path, &first, &staged.manifest).unwrap();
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
}
