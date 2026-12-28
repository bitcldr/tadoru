//! `tadoru backup`, which writes an archive of the state root, and the dispatch of the commands
//! of an archive, whose restore is in `restore.rs`.

use super::watched::{Command, Watched};
use super::{ConfigManager, Outcome, Path, PathBuf, Roots, answering, open};
use state::backup::RunHold;
use tadoru_core::Revision;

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
        /// Leave out each older revision of the archive whose names clash in case, so the restore
        /// takes the rest. A rollback to such a revision is refused after the restore.
        #[arg(long)]
        leave_out_clashing_revisions: bool,
        /// Replace the password of the PKCS #12 file here, `tls_pkcs12_password`, where the
        /// restore finds that it may be the only password that opens the file that the next start
        /// reads. Save a copy of the password and of the file first.
        #[arg(long)]
        replace_pkcs12_password: bool,
        /// Go on where the password of the PKCS #12 file that the restore leaves is proven not to
        /// open the file that the next start reads. The node then needs that password set, with
        /// `tadoru secret set tls_pkcs12_password`, before it starts: the start stops until then.
        #[arg(long)]
        restore_needs_pkcs12_password: bool,
        /// Replace the restore of another archive that started here and cannot finish, with this
        /// archive. It refuses where no such restore stands, and where the restore here is of this
        /// archive. Run it first without --yes, to see what it does.
        #[arg(long)]
        replace_unfinished: bool,
    },
}

/// Run a backup or a restore. Both name the version that the binary names, the version of
/// `Cargo.toml`.
pub fn archive(command: ArchiveCommand, roots: &Roots) -> std::process::ExitCode {
    let version = crate::RELEASE_VERSION;
    let outcome = match command {
        ArchiveCommand::Backup {
            output,
            include_telemetry,
            passphrase_file,
        } => {
            let passphrase_file = passphrase_file.as_deref();
            match backup(roots, output, include_telemetry, passphrase_file, version) {
                Ok(Kept::Whole) => Outcome::Done,
                Ok(Kept::NoSigningKeys) => {
                    return std::process::ExitCode::from(NO_SIGNING_KEYS);
                }
                Err(problem) => Outcome::Failed(problem),
            }
        }
        ArchiveCommand::Restore {
            archive,
            passphrase_file,
            yes,
            without_mac,
            leave_out_clashing_revisions,
            replace_pkcs12_password,
            restore_needs_pkcs12_password,
            replace_unfinished,
        } => super::restore::restore_with(
            roots,
            &archive,
            passphrase_file.as_deref(),
            (yes, version),
            (
                match without_mac {
                    true => state::backup::WithoutMac::Accept,
                    false => state::backup::WithoutMac::Refuse,
                },
                match leave_out_clashing_revisions {
                    true => state::backup::names::Leave::Clashing,
                    false => state::backup::names::Leave::Refuse,
                },
                super::restore_pkcs12::Pkcs12Password::of(
                    replace_pkcs12_password,
                    restore_needs_pkcs12_password,
                ),
            ),
            replace_unfinished,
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

/// The exit code of a backup whose archive is durable and lacks the signing keys of the node,
/// because its serial witness does not read. A timer that sees it knows that the backup is not
/// whole.
const NO_SIGNING_KEYS: u8 = 3;

/// What an archive that a backup wrote holds of the keys of the signed zones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kept {
    /// The key file of each zone that reads.
    Whole,
    /// No key file, because no copy of the serial witness is there to go with it.
    NoSigningKeys,
}

/// Write one archive.
///
/// It takes the state root's lock where that is free, and runs beside the server where it
/// is not. What it needs is not stillness: each database goes through SQLite's own
/// backup interface, and a generation directory never changes after it is written.
pub(super) fn backup(
    roots: &Roots,
    output: Option<PathBuf>,
    telemetry: bool,
    passphrase_file: Option<&Path>,
    version: &str,
) -> Result<Kept, String> {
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
///
/// The watch of the state root runs from before the first lock to right before the archive takes its
/// name. A state root that moved in between gives no archive, and an error of another step says the
/// move too, since the step can have failed in another directory.
pub(super) fn backup_reporting(
    roots: &Roots,
    output: Option<PathBuf>,
    telemetry: bool,
    passphrase_file: Option<&Path>,
    version: &str,
    report: &mut dyn std::io::Write,
) -> Result<Kept, String> {
    // The lock of an older build before a root is made or narrowed, so its refusal changes nothing.
    // Then the state file: a state root that no start made has nothing to back up, and refuses
    // before a root is made. A running server made its state file at its start.
    state::owner::refuse_older(&roots.state.path).map_err(|error| error.to_string())?;
    crate::accounts::made_by_a_start(roots)?;
    config::make_roots(roots).map_err(|error| error.to_string())?;

    let watched =
        Watched::begin(&roots.state.path, Command::Backup).map_err(|error| error.to_string())?;
    watched.warn();
    // Only the real path from here on, so a link above the state root that changes while the
    // backup runs leads it nowhere else.
    let mut roots = roots.clone();
    roots.state.path = watched.watch().path().to_path_buf();
    let wanted = Wanted {
        output,
        telemetry,
        passphrase_file,
        version,
    };
    let made = archived(&roots, wanted, &watched, report).map_err(|error| watched.said(error))?;
    made_said(&made, &roots, report)?;
    let kept = match made.backed.keys_left_out.no_witness {
        true => Kept::NoSigningKeys,
        false => Kept::Whole,
    };
    // The manager closes before the share goes: a restore that takes the lock next replaces the
    // state file, and an open connection would read it through the old side files.
    let Made { manager, share, .. } = made;
    drop(manager);
    hooks::before_the_share_goes();
    drop(share);
    Ok(kept)
}

/// What a backup is asked for.
struct Wanted<'a> {
    output: Option<PathBuf>,
    telemetry: bool,
    passphrase_file: Option<&'a Path>,
    version: &'a str,
}

/// An archive that has its name, with what the report of it needs. The fields drop in this order:
/// the manager closes before the share of the prune goes, and the lock of the state root goes last.
struct Made {
    backed: state::backup::Backed,
    /// How many revisions the backup asked for, beside a running server.
    asked: Option<usize>,
    /// The line of each revision in the archive that no rollback reaches, or why they do not read.
    skipped: Result<Vec<String>, String>,
    manager: ConfigManager,
    share: Option<state::prune_lock::PruneLock>,
    _claim: Option<state::Owner>,
}

/// Take the locks, read the state root and write the archive.
fn archived(
    roots: &Roots,
    wanted: Wanted<'_>,
    watched: &Watched,
    report: &mut dyn std::io::Write,
) -> Result<Made, String> {
    let Wanted {
        output,
        telemetry,
        passphrase_file,
        version,
    } = wanted;
    hooks::before_the_claim();
    // The lock when nothing holds it, and no lock when a server does. A backup does not
    // change anything, so it does not need the state root to itself: the databases are
    // copied through SQLite's own backup interface, which is consistent against a live
    // one, and a generation directory never changes after it is written.
    //
    // With the lock, this carries the whole generation store. Without it, it carries the
    // revisions it checked, because nothing is holding the store still. The lock file is opened
    // with no create: only a start and a restore make it, so a state root that no server took has
    // nothing to back up yet.
    let (claim, online) = match crate::cli::take_existing(&roots.state.path) {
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

    // The passphrase before any hold: a passphrase file that is a pipe can keep its read waiting
    // for as long as nobody writes it, and no restore, start or prune should wait for that.
    let passphrase = read_passphrase(passphrase_file)?;

    // Beside a running server, the share of the lock of the prune before the first look at the
    // state root, held to the end of this function, and let go after the manager closes: a
    // restore takes the lock exclusive before its mark and before it finishes a publication, so
    // no restore replaces a file that this reads and none writes its mark while this holds it,
    // and a restore that ran whole before it left one installation, which this reads whole. A file
    // that the server never made refuses, as the copy refuses it. The wait has a bound. The path
    // of the state root must still name the directory whose lock this holds, after the wait and
    // before the rename. Bound by name, and before the manager, so the manager drops first on
    // every return.
    hooks::before_the_share();
    let share = match online {
        true => {
            let lock = roots.state.path.join(state::prune_lock::FILE);
            let waiting = || {
                eprintln!(
                    "tadoru backup: waiting for the exclusive hold on {} to end",
                    lock.display()
                );
                hooks::waited();
                hooks::share_waits();
            };
            match state::prune_lock::PruneLock::share_waiting(&roots.state.path, waiting) {
                Ok(Some(held)) => {
                    held.holds_in(&roots.state.path)
                        .and_then(|()| held.check_lists(&roots.state.path))
                        .map_err(|error| error.to_string())?;
                    Some(held)
                }
                Ok(None) => return Err(state::prune_lock::missing(&roots.state.path).to_string()),
                Err(refused) => return Err(refused.to_string()),
            }
        }
        false => None,
    };
    hooks::after_the_share();

    // Not from a state root that is part one installation and part another. An
    // archive of a mixture carries the mixture and leaves the warning behind, and it
    // starts wherever it is restored. Found by review.
    if state::backup::unfinished(&roots.state.path) {
        return Err(format!(
            "a restore of this state root started and did not finish, so an archive of \
             it would carry part of one installation and part of another. Finish the \
             restore first, or, where it cannot finish, replace it with another archive: tadoru \
             restore <archive> --replace-unfinished, first without --yes. The mark is {}",
            state::backup::unfinished_path(&roots.state.path).display()
        ));
    }

    // No staged password of a change of the PKCS #12 file: under the share, or the lock of the
    // state root, no writer of the password runs, so a stage seen now stays to the end. An archive
    // holds no stage, and before the pin, so nothing is written.
    stage_refused(&roots.state.path, online)?;

    // Beside a running server this opens the store as a reader, which is what keeps it
    // from sweeping the staging directory of a change that server is writing right now.
    // Found by a test that ran a change and a backup together.
    hooks::before_the_manager();
    let manager = if online {
        config::make_roots(roots).map_err(|error| error.to_string())?;
        ConfigManager::open_beside(roots).map_err(|error| error.to_string())?
    } else {
        open(roots)?
    };
    // The generation the pointer names, checked against what was recorded for it. Two
    // reasons, and both are about the archive being restorable. A start refuses a
    // generation that does not match its record, so an archive of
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
    hooks::after_the_current();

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
        // The copy of the serial witness, the part `serials` alone in `parts/serials.sqlite`,
        // after the generations, which a restore merges into the witness of its node.
        witness: true,
    };
    // Each event of the backup as it happens, flushed, so a line stands while the backup waits and
    // after a kill: the command logs nothing, since no subscriber of the log runs before a start.
    // The checks of the running revision, its pointer, the names and the mark come before the
    // rename, inside the write, so a refusal leaves the file at the output path as it was. No
    // backup deletes an archive that it renamed into place.
    let mut said = Said {
        report,
        manager: &manager,
        watched,
        archive: &archive,
        skipped: Ok(Vec::new()),
        apexes: apexes_of(roots, &manager, revision)?,
    };
    let held = share
        .as_ref()
        .map(RunHold::Share)
        .or(claim.as_ref().map(RunHold::Owner));
    let backed = match held {
        Some(held) => state::backup::write_with_held(&what, &archive, &mut said, held),
        None => state::backup::write_with(&what, &archive, &mut said),
    }
    .map_err(|error| error.to_string())?;
    let skipped = said.skipped;
    Ok(Made {
        backed,
        asked,
        skipped,
        manager,
        share,
        _claim: claim,
    })
}

/// Write the report of the archive of `made` to `report`.
fn made_said(made: &Made, roots: &Roots, report: &mut dyn std::io::Write) -> Result<(), String> {
    let backed = &made.backed;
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
        let more = made.asked.map_or(0, |asked| backed.more_changed(asked));
        if more > 0 {
            say(format!(
                "{} more changed while this ran and are not in the archive. The server \
                 deletes old revisions as changes land, and a revision this leaves out \
                 is one a restore of this archive cannot roll back to",
                more
            ))?;
        }
    }
    // Each older revision that the archive leaves out because two of its names clash in case.
    for left in &backed.clashing_left_out {
        say(left.line())?;
    }
    for line in made.skipped.as_ref().map_err(Clone::clone)? {
        say(line.clone())?;
    }
    // A file at the name of the witness that a restore could not read stays out, and the archive
    // restores as one of a node with no witness.
    if let Some(why) = &backed.witness_left_out {
        say(format!(
            "the archive carries no copy of the serial witness, because {} is no witness that \
             a restore can read: {why}. A restore of this archive keeps the witness of its node, \
             and merges no row into it",
            roots.state.path.join(state::STATE_FILE).display()
        ))?;
    }
    // The key files of the signed zones that the archive lacks.
    for (path, why) in &backed.keys_left_out.files {
        say(format!(
            "the archive does not carry the key file {}: {why}. A restore of this archive on \
             another machine does not bring the keys of that zone",
            path.display()
        ))?;
    }
    if backed.keys_left_out.no_witness {
        say(format!(
            "warning: {} is written without the signing keys of this node, the key files below {}, \
             because it has no copy of the serial witness, which says which zones were served \
             signed. A restore of it holds that these facts are lost. To repair this, stop the \
             server and start it again, which makes the serial witness again where it does not \
             read, then run the backup again. The exit code is {NO_SIGNING_KEYS}",
            backed.archive.display(),
            roots.state.path.join("secrets/dnssec").display()
        ))?;
    }
    // A name of the store of the certificate that the node makes in another case, which is not
    // the store, stays out.
    for path in &backed.self_signed_left_out {
        say(format!(
            "{} has the name of the store of the certificate that the node makes, pki/self-signed, \
             in another case, and is not that store. The archive does not carry it",
            path.display()
        ))?;
    }
    // The same for the store of the client identity of transfers.
    for path in &backed.transfer_client_left_out {
        say(format!(
            "{} has the name of the store of the client identity of transfers, \
             pki/transfer-client, in another case, and is not that store. The archive does not \
             carry it",
            path.display()
        ))?;
    }
    // A copy of the ACME store whose `current` names no whole certificate, as the store stood when
    // the backup read it.
    if let Some(current) = &backed.acme_unserved {
        say(format!(
            "the archive holds a copy of {} that names no ACME certificate whose files the copy \
             holds, as the store stood when the backup read it. A server restored from this \
             archive serves no ACME certificate until its next order works",
            current.display()
        ))?;
    }
    // The part of the query log that does not copy stays out, and the tree still goes in.
    if let Some(why) = &backed.query_log_left_out {
        say(format!(
            "the archive carries the tree of the query log and no copy of its part, because {why}. \
             A restore of this archive makes the part empty: the end of its ids and its records of \
             redactions"
        ))?;
    }
    // The file of the query log of an older build stays out.
    if let Some(path) = &backed.old_log_left_out {
        say(format!(
            "the archive carries no copy of {}, the query log of an older build, which this \
             server no longer reads. It stays in the state root as it is",
            path.display()
        ))?;
    }
    // The query log only in the state root.
    if let Some(why) = &backed.telemetry_left_out {
        say(format!("{why}. The archive carries no query log"))?;
    }
    // The tree of the query log: its count, each name that the copy left out, and a segment whose
    // copy still held damage.
    if let Some(tree) = &backed.tree {
        say(format!(
            "the archive carries {} files of the tree of the query log",
            tree.files.len()
        ))?;
        for (path, why) in &tree.left_out {
            say(format!("the backup left out {path}: {why}"))?;
        }
        if let Some(segment) = &tree.damaged {
            say(format!(
                "the copy of {segment} still held damage after each try, as the server wrote it \
                 in place, so a restored start counts the rows there as rows of an unknown number"
            ))?;
        }
    }
    if let Some(path) = &backed.seal_key_left_out {
        say(format!(
            "the archive does not carry {}, the key of the second factors, because no passphrase \
             was given. On a node with another key or none, no code of an app logs in an account \
             whose second factor is on. Give a passphrase to carry the key",
            path.display()
        ))?;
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

/// The fallback of [`hooks`] in a build without the tests or with no debug assertions.
#[cfg(not(all(test, debug_assertions)))]
mod hooks {
    #[inline(always)]
    pub(super) fn before_the_claim() {}

    #[inline(always)]
    pub(super) fn before_the_share() {}

    #[inline(always)]
    pub(super) fn share_waits() {}

    #[inline(always)]
    pub(super) fn after_the_share() {}

    #[inline(always)]
    pub(super) fn before_the_manager() {}

    #[inline(always)]
    pub(super) fn after_the_current() {}

    #[inline(always)]
    pub(super) fn before_the_last_reads() {}

    #[inline(always)]
    pub(super) fn unread() -> Option<String> {
        None
    }

    #[inline(always)]
    pub(super) fn after_the_last_reads() {}

    #[inline(always)]
    pub(super) fn after_the_last_look() {}

    #[inline(always)]
    pub(super) fn before_the_share_goes() {}

    #[inline(always)]
    pub(super) fn waited() {}
}

/// The points where a test of a backup steps in. Nothing happens at them outside the tests: the
/// fallback of each is a function that does nothing.
#[cfg(all(test, debug_assertions))]
pub(super) mod hooks {
    use std::cell::RefCell;

    /// A hook: what a test runs at one point of a backup on its thread, once.
    pub(crate) type Hook = std::thread::LocalKey<RefCell<Option<Box<dyn FnOnce()>>>>;

    thread_local! {
        /// Right after the watch of the state root began, before its lock.
        pub(crate) static BEFORE_THE_CLAIM: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        /// Right after the online decision, before the share.
        pub(crate) static BEFORE_THE_SHARE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        /// Where the first try of the share finds the lock held.
        pub(crate) static SHARE_WAITS: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        /// Right after the share is taken.
        pub(crate) static AFTER_THE_SHARE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        /// Right before the manager opens.
        pub(crate) static BEFORE_THE_MANAGER: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        /// Right after `verified_current`.
        pub(crate) static AFTER_THE_CURRENT: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        /// Once the archive is packed, before the last reads.
        pub(crate) static BEFORE_THE_LAST_READS: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        /// Right after the last reads, before the last looks.
        pub(crate) static AFTER_THE_LAST_READS: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        /// Right after a last look that found no move, before the archive takes its name.
        pub(crate) static AFTER_THE_LAST_LOOK: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        /// Between the close of the manager and the drop of the share.
        pub(crate) static BEFORE_THE_SHARE_GOES: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    thread_local! {
        /// How many times a backup on this thread said that it waits for the share.
        pub(crate) static WAITED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        /// Why the last reads fail, once.
        pub(crate) static UNREAD: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    /// Why the last reads fail, where a test set it.
    pub(crate) fn unread() -> Option<String> {
        UNREAD.with(|why| why.borrow_mut().take())
    }

    /// Count one line of the wait for the share.
    pub(crate) fn waited() {
        WAITED.with(|waited| waited.set(waited.get() + 1));
    }

    /// Run the hook of `point`, where a test set one.
    pub(crate) fn run(point: &'static Hook) {
        if let Some(hook) = point.with(|hook| hook.borrow_mut().take()) {
            hook();
        }
    }

    /// Set the hook of `point` to `hook`.
    pub(crate) fn set(point: &'static Hook, hook: impl FnOnce() + 'static) {
        point.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    /// Run the hook of the point `BEFORE_THE_CLAIM`, where a test set one.
    pub(crate) fn before_the_claim() {
        run(&BEFORE_THE_CLAIM);
    }

    /// Run the hook of the point `BEFORE_THE_SHARE`, where a test set one.
    pub(crate) fn before_the_share() {
        run(&BEFORE_THE_SHARE);
    }

    /// Run the hook of the point `SHARE_WAITS`, where a test set one.
    pub(crate) fn share_waits() {
        run(&SHARE_WAITS);
    }

    /// Run the hook of the point `AFTER_THE_SHARE`, where a test set one.
    pub(crate) fn after_the_share() {
        run(&AFTER_THE_SHARE);
    }

    /// Run the hook of the point `BEFORE_THE_MANAGER`, where a test set one.
    pub(crate) fn before_the_manager() {
        run(&BEFORE_THE_MANAGER);
    }

    /// Run the hook of the point `AFTER_THE_CURRENT`, where a test set one.
    pub(crate) fn after_the_current() {
        run(&AFTER_THE_CURRENT);
    }

    /// Run the hook of the point `BEFORE_THE_LAST_READS`, where a test set one.
    pub(crate) fn before_the_last_reads() {
        run(&BEFORE_THE_LAST_READS);
    }

    /// Run the hook of the point `AFTER_THE_LAST_READS`, where a test set one.
    pub(crate) fn after_the_last_reads() {
        run(&AFTER_THE_LAST_READS);
    }

    /// Run the hook of the point `AFTER_THE_LAST_LOOK`, where a test set one.
    pub(crate) fn after_the_last_look() {
        run(&AFTER_THE_LAST_LOOK);
    }

    /// Run the hook of the point `BEFORE_THE_SHARE_GOES`, where a test set one.
    pub(crate) fn before_the_share_goes() {
        run(&BEFORE_THE_SHARE_GOES);
    }
}

/// What a backup says while it runs, each line written to the report and flushed at once.
/// It does the last reads of the backup and its last look at the state root too.
struct Said<'a> {
    report: &'a mut dyn std::io::Write,
    manager: &'a ConfigManager,
    watched: &'a Watched,
    archive: &'a Path,
    /// As in [`Made`].
    skipped: Result<Vec<String>, String>,
    /// The apex of each zone of the running configuration, by its id.
    apexes: std::collections::BTreeMap<String, dns_proto::Name<'static>>,
}

impl Said<'_> {
    fn line(&mut self, line: &str) {
        let _ = writeln!(self.report, "{line}").and_then(|()| self.report.flush());
    }
}

/// The line for the archive `archive`, which `how` can open to another account of this machine.
pub(super) fn opened_line(archive: &Path, how: &state::Exposed) -> String {
    // Absolute, so a name that starts with `-` is no option of the command.
    let archive = &std::path::absolute(archive).unwrap_or_else(|_| archive.to_path_buf());
    let word = super::config_command::shell_quoted(&archive.to_string_lossy());
    match how {
        state::Exposed::Volume(volume) => format!(
            "the volume {} ignores the owners of files, so each account of this machine can read \
             the archive {}. A passphrase seals the secrets in it",
            volume.display(),
            archive.display()
        ),
        state::Exposed::List => format!(
            "the folder of the archive gives it an access control list, which can let another \
             account of this machine read or change the archive. After the backup, ls -le {word} \
             shows the list, and chmod -N {word} removes it"
        ),
        state::Exposed::Unread(error) => format!(
            "the backup could not read who can open the archive {}: {error}. After the backup, \
             ls -le {word} shows its access control list",
            archive.display()
        ),
    }
}

impl state::backup::Report for Said<'_> {
    fn certificate_waits(&mut self, lock: &Path) {
        self.line(&format!(
            "a change of the certificate that the node makes holds {}. The backup waits for it to \
             finish",
            lock.display()
        ));
    }

    fn months_wait(&mut self, lock: &Path) {
        self.line(&format!(
            "the query log writes its month files and holds {}. The backup waits for it to finish",
            lock.display()
        ));
    }

    fn key_file(&mut self, zone: &str, octets: &[u8]) -> Result<(), String> {
        let apex = self.apexes.get(zone).ok_or_else(|| {
            String::from("the running configuration has no zone with the id of its directory")
        })?;
        config::key_file_reads(apex, octets).map_err(|error| error.to_string())
    }

    fn stale(&mut self, stale: &state::backup::Stale) {
        self.line(&stale.to_string());
    }

    fn staging(&mut self, folder: &Path, fell_back: Option<&str>, unclaimed: Option<&str>) {
        if let Some(why) = fell_back {
            self.line(&format!(
                "the backup does not stage beside the archive, because {why}. It stages in TMPDIR"
            ));
        }
        self.line(&format!(
            "the backup stages in {}, which it removes when it ends",
            folder.display()
        ));
        if let Some(why) = unclaimed {
            self.line(why);
        }
    }

    fn partial(&mut self, path: &Path) {
        self.line(&format!(
            "the backup writes the archive as {}, mode 0600, and renames it when it is whole. A \
             backup that is killed leaves that file, and no later backup removes it there",
            path.display()
        ));
    }

    fn archive_opened(&mut self, archive: &Path, how: &state::Exposed) {
        self.line(&opened_line(archive, how));
    }

    fn ready(&mut self, manifest: &state::backup::Manifest) {
        hooks::before_the_last_reads();
        self.skipped = match hooks::unread() {
            Some(why) => Err(why),
            None => skipped_lines(self.manager, manifest),
        };
        hooks::after_the_last_reads();
    }

    fn last(&mut self) -> Result<(), state::StoreError> {
        let Err(moved) = self.watched.last() else {
            hooks::after_the_last_look();
            return Ok(());
        };
        // The report that says this error comes only after an archive.
        let unread = match &self.skipped {
            Ok(_) => String::new(),
            Err(why) => format!(
                ". Also, the records of the revisions in the archive did not read: {}",
                why.trim_end_matches('.')
            ),
        };
        Err(state::StoreError::failed(
            "writing the backup",
            &format!(
                "{moved}. No archive was written, and {} is as it was. Make sure that the right \
                 directory is at that path, and run the backup again{unread}",
                self.archive.display()
            ),
        ))
    }
}

/// The apex of each zone of the operator in `revision`, by its id, for the judge of the key files.
/// Nothing is read where no key file can be.
fn apexes_of(
    roots: &Roots,
    manager: &ConfigManager,
    revision: Revision,
) -> Result<std::collections::BTreeMap<String, dns_proto::Name<'static>>, String> {
    if !roots.state.path.join("secrets/dnssec").exists() {
        return Ok(std::collections::BTreeMap::new());
    }
    let running = manager
        .snapshot_of(revision)
        .map_err(|error| error.to_string())?;
    let zones = running.zones.iter();
    Ok(zones
        .filter(|zone| zone.origin() == zone::Origin::Operator)
        .map(|zone| (zone.id().to_string(), zone.apex().clone().into_owned()))
        .collect())
}

/// A line for each revision in the archive of `manifest` whose record names a file under a name that
/// the walk of the config root skips, which an older build could write. It verifies, so it travels
/// with its history, and a rollback to it is refused before and after a restore, with these words.
fn skipped_lines(
    manager: &ConfigManager,
    manifest: &state::backup::Manifest,
) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    for revision in archived_revisions(manifest) {
        if let Some(refused) = manager
            .skipped_refusal(Revision::new(revision))
            .map_err(|error| error.to_string())?
        {
            lines.push(format!(
                "revision {revision} is in the archive with its history, and a rollback to it is \
                 refused, after a restore too: {refused}"
            ));
        }
    }
    Ok(lines)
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

/// The passphrase from a file, with the whitespace at the ends taken off.
///
/// From a file rather than from an argument, because an argument is in the process
/// list and in the shell's history.
pub(super) fn read_passphrase(file: Option<&Path>) -> Result<Option<tadoru_core::Secret>, String> {
    let Some(file) = file else {
        return Ok(None);
    };
    passphrase_in(file, std::fs::read_to_string(file)).map(Some)
}

/// The passphrase in `text`, which was read from `file`, by the rules of [`read_passphrase`].
pub(super) fn passphrase_in(
    file: &Path,
    text: std::io::Result<String>,
) -> Result<tadoru_core::Secret, String> {
    let text = text.map_err(|error| format!("{}: {error}", file.display()))?;
    let text = text.trim();
    if text.is_empty() {
        return Err(format!("{} is empty", file.display()));
    }
    Ok(tadoru_core::Secret::new(text))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/archive.rs"]
mod tests;

/// The refusal of a backup of a state root where a staged password of a change of the PKCS #12
/// file is there, readable or not, or where `secrets/node/` does not list. `online` says that a
/// server runs, which settles the stage itself.
fn stage_refused(state_root: &std::path::Path, online: bool) -> Result<(), String> {
    #[cfg(test)]
    if STAGE_CHECK_OFF.with(std::cell::Cell::get) {
        return Ok(());
    }
    let root = rustix::fs::open(
        state_root,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|errno| {
        format!(
            "the state root does not open: {}",
            std::io::Error::from(errno)
        )
    })?;
    match front::secrets::stage_seen(std::os::fd::AsFd::as_fd(&root)) {
        Ok(None) => Ok(()),
        Ok(Some(file)) => {
            let way_on = match online {
                true => {
                    "The running server settles it, and tries every 30 seconds: its log names \
                     each settle and what keeps a stage. Back up again once it is gone"
                }
                false => {
                    "Start the server once, or run tadoru secret set tls_pkcs12_password with the \
                     server stopped, and back up again"
                }
            };
            Err(format!(
                "{file} is a staged password of a change of the PKCS #12 file that waits for its \
                 settle, and no archive holds one. Nothing was written. {way_on}"
            ))
        }
        Err(error) => Err(format!(
            "secrets/node does not list, so whether a staged password is there is not known, and \
             nothing was written: {error}"
        )),
    }
}

#[cfg(test)]
thread_local! {
    /// Set by a test that makes an archive by hand that holds a stage, as no backup writes one.
    pub(crate) static STAGE_CHECK_OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
