//! `tadoru blocklist`: the command and its dispatch, the import with the server stopped, and the
//! export of the manual entries. The import through a running server is in `blocklist_import.rs`.

use super::blocklist_status::{pass_over, status};
use super::config_command::submit_payload;
use super::{
    Path, PathBuf, Pattern, Payload, Roots, Running, Subcommand, answering, blocklist_import,
    bounded, claim, list_import, open, running_bytes, say, was_word,
};

// The doc comments below are what `--help` prints.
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
    /// The same list, as `settings::list_import` names it.
    pub(super) fn listed(self) -> list_import::Which {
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
    pub(super) fn named(self) -> &'static str {
        match self {
            Self::Allow => "allow list",
            Self::Block => "block list",
            Self::Regex => "pattern rules",
        }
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

/// What an import says when it holds neither the socket nor the lock. A running server is asked
/// over its socket instead (`blocklist_import`), so the holder is a server that is starting,
/// another command, or a server over these roots whose socket is in another runtime directory.
/// The words name the socket that was probed.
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
pub(super) const MAX_IMPORT_BYTES: u64 = settings::MAX_FILE_BYTES;

/// Read a file into one of the blocking lists, as one revision.
///
/// All or nothing. One line the reader cannot take refuses the whole file, because half an allow
/// list is worse than none: the operator believes the file landed.
///
/// What it reads is added to what is there rather than replacing it. An import that emptied the
/// list would take away entries somebody typed, and adding is what makes a second run of the
/// same file change nothing.
///
/// Three kinds of file, one path. A name list and a blocker regex list differ in the reader and
/// in the part of `blocking.toml` they land in. Everything around that is the same work: the
/// bound on the body, the lock, the agreement between the checkout and the running generation,
/// and the one revision at the end. Two copies of that would drift.
///
/// A running server takes the import over its socket, with a key of the run, and the work below is
/// the path where nothing answers there.
/// The socket of the runtime directory chooses the server, whatever the roots of the config and
/// the state say. They choose where the path with no server writes.
pub(super) fn import(roots: &Roots, which: Place, from: &str) -> Result<(), String> {
    import_after(roots, which, from, answering(roots))
}

/// `import` after the probe of the socket answered `probed`. A probe that cannot judge the socket
/// is a refusal, and takes no lock.
pub(super) fn import_after(
    roots: &Roots,
    which: Place,
    from: &str,
    probed: Result<Option<Running>, String>,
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
    let file = roots.config.path.join(settings::blocking::FILE);
    let current = checkout_text(&file)?;

    let manager = open(roots)?;
    let running = running_bytes(&manager, settings::blocking::FILE)?;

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
                .unwrap_or_default(),
            settings::blocking::FILE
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
    settings::check_file(&file, &content).map_err(|error| error.to_string())?;

    // A file that neither the running revision nor the checkout holds is created rather than
    // replaced. Blocking is optional, so an import is often the first thing that writes it.
    // `ReplaceFile` adds an absent `blocking.toml` too, so the choice
    // no longer decides whether the import lands, only the payload in its audit row. Before the
    // first generation exists there is nothing to ask, and the manager's own base is the
    // checkout, so the file on disk is what decides. The command runs with the server stopped
    // and holds its claim, so nothing writes between this read and the submit.
    let path = PathBuf::from(settings::blocking::FILE);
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
    // already answers with.
    if let Some(address) = written.address {
        say(format_args!(
            "the {} that asked for an address answer with {address}, which is what {} holds",
            noun,
            settings::blocking::FILE
        ));
    }
    Ok(())
}

/// What the file `from`, with the bytes `body`, holds for `which`, or the first line that the
/// import cannot take, as the message the command prints.
pub(super) fn lines_of(which: Place, body: &[u8], from: &str) -> Result<Lines, String> {
    Ok(match which {
        Place::Allow => Lines::Names(Which::Allow, names_in(body, from)?),
        Place::Block => Lines::Names(Which::Block, names_in(body, from)?),
        Place::Regex => Lines::Rules(rules_in(body, from)?),
    })
}

/// What an import read, which decides the reader and the words of the report.
pub(super) enum Lines {
    /// Names, and the list they go into.
    Names(Which, Vec<blocklist::Name>),
    /// Pattern rules, which have one place to go.
    Rules(Vec<Pattern>),
}

impl Lines {
    /// How many the file held, which is what "every one of the N" counts.
    pub(super) fn count(&self) -> usize {
        match self {
            Self::Names(_, names) => names.len(),
            Self::Rules(rules) => rules.len(),
        }
    }

    /// The word for one of these, so a count of one reads as a sentence.
    pub(super) fn noun(&self, count: usize) -> &'static str {
        match (self, count) {
            (Self::Names(..), 1) => "name",
            (Self::Names(..), _) => "names",
            (Self::Rules(_), 1) => "rule",
            (Self::Rules(_), _) => "rules",
        }
    }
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

/// Write the manual entries out, one name per line, sorted.
///
/// The entries only. The names inside a source belong to the source, and writing two million
/// of them makes a copy of somebody else's list with the provenance stripped off.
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

/// What `export` writes: the entries of the config root, as `settings::list_import` writes them.
pub(super) fn exported(roots: &Roots, which: Which) -> Result<String, String> {
    let blocking =
        settings::blocking::Blocking::read(&roots.config.path.join(settings::blocking::FILE))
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/blocklist.rs"]
mod tests;
