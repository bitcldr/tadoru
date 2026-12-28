//! `tadoru secret set`, `clear` and `list`, for the secrets of this node and the ones that all
//! nodes share.
//!
//! The lock of the state root and its owner choose the path, and the socket follows them:
//!
//! - The user of the command owns the state root. It takes the lock. Free, the command writes the
//!   file itself, with the server stopped: the way out of a start that a secret of the node stops.
//!   Held, it asks the socket.
//! - The user does not own it, such as root. It takes no lock, and asks the socket. Nobody there,
//!   or a free lock, is the refusal of the owner.
//!
//! Either way, the process on the socket gets a request only where it is of the owner of the state
//! root and holds its lock, so a process on the socket beside a free lock never
//! gets a value. A command that went to the socket never falls back to the files (`online`). The
//! list goes the same way, so it never reads the files beside a server that starts, runs or stops,
//! or below a restore that did not finish.
//!
//! With the server stopped, the command writes the file through [`Files`], in the order of a write
//! of the secret task. It opens the state root once, and every step after goes through that
//! descriptor: the owner rule, the proof that the lock it took is the lock of that root, the mark
//! of a restore, and the files. A path that names another directory after the check sends nothing
//! there.
//!
//! No text here holds a byte of a value: a result is a step and a code of the system, a word of a
//! closed set, or fixed words.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use tadoru_core::Revision;

use api::secrets::{Listed, ListedFault, ListedState, SecretScope};
use clap::Subcommand;
use config::Roots;
use rustix::fs::{AtFlags, Mode, OFlags};
use rustix::io::Errno;
use tadoru_core::{NodeSecret, ServerSecret, SharedSecret};

use crate::secrets::{Cause, Failed, Files, Outcome, Step};
use online::Online;
use value::read_value;

/// The proof that the process on the socket holds the lock of the state root.
mod holder;
/// The commands against a running server, over the socket.
pub(super) mod online;
/// The reader of an answer of the server.
mod reply;
/// The terminal: its echo off while it asks, and the signals at its prompt.
mod terminal;
/// The reader of a value, into one wiped buffer.
mod value;

/// What a command says after the write of a client secret that is set for no provider.
const NOT_BOUND: &str = "It is not set for a provider: set issuer and client_id in [oidc] of \
     sign-in.toml, then run this again";

/// What a command says after the write of a client secret that is set for a provider.
fn set_for(issuer: &str, client_id: Option<&str>) -> String {
    let id = client_id.map_or_else(String::new, |id| format!(" with the client id {id}"));
    format!("It is set for the provider {issuer}{id}")
}

/// What `tadoru secret` can do.
#[derive(Debug, Clone, Subcommand)]
pub enum SecretCommand {
    /// Write a secret of the server. The value comes from standard input.
    ///
    /// On a terminal the value is asked for and not shown. One final line break is removed. While
    /// the server runs, it writes the value. It tries a password of this node first. It does not
    /// try oidc_client_secret. It writes that one for the provider of sign-in.toml, so set the
    /// provider first.
    Set {
        /// The name of the secret: tls_pkcs12_password, outbound_proxy_password or
        /// oidc_client_secret.
        #[arg(value_parser = secret_name)]
        name: ServerSecret,
    },
    /// Clear a secret of the server.
    Clear {
        /// The name of the secret: tls_pkcs12_password, outbound_proxy_password or
        /// oidc_client_secret.
        #[arg(value_parser = secret_name)]
        name: ServerSecret,
    },
    /// Say which secrets of the server are set and readable, and which nodes have them.
    ///
    /// It has a line for each kind that no account holds, with the keys too. It shows no value.
    List,
}

/// The name of a secret, one of [`ServerSecret::all`].
fn secret_name(name: &str) -> Result<ServerSecret, String> {
    let mut every = ServerSecret::all();
    every.find(|secret| secret.name() == name).ok_or_else(|| {
        let names: Vec<&str> = ServerSecret::all().map(ServerSecret::name).collect();
        format!(
            "no secret that this command writes is named so. The names are {}",
            names.join(", ")
        )
    })
}

/// Run a `tadoru secret` command.
pub fn secret(command: SecretCommand, roots: &Roots) -> std::process::ExitCode {
    let said = match command {
        SecretCommand::Set { name } => set(
            roots,
            name,
            std::io::stdin().as_fd(),
            std::io::stderr().as_fd(),
        ),
        SecretCommand::Clear { name } => clear(roots, name),
        SecretCommand::List => list(roots),
    };
    match said.result {
        Ok(ref line) => println!("{line}"),
        Err(ref stop) => eprintln!("tadoru secret: {}", stop.text),
    }
    if let Some(after) = said.after {
        eprintln!("tadoru secret: {after}");
    }
    match said.result {
        Ok(_) => std::process::ExitCode::SUCCESS,
        Err(stop) => std::process::ExitCode::from(stop.code),
    }
}

/// What a command said: its line or its refusal, and what follows them.
#[derive(Debug)]
pub(crate) struct Said {
    pub(crate) result: Result<String, Stop>,
    /// A warning after the result: the terminal may have kept its echo off.
    pub(crate) after: Option<&'static str>,
}

impl Said {
    fn of(result: Result<String, Stop>) -> Self {
        Self {
            result,
            after: None,
        }
    }
}

/// A refusal or a failure, with the code that the process exits with.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Stop {
    pub(crate) text: String,
    pub(crate) code: u8,
}

impl Stop {
    pub(super) fn failed(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            code: 1,
        }
    }
}

/// Which change, for the words that name the command and the route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    Set,
    Clear,
}

impl Change {
    fn command(self, secret: ServerSecret) -> String {
        match self {
            Self::Set => format!("tadoru secret set {secret}"),
            Self::Clear => format!("tadoru secret clear {secret}"),
        }
    }
}

/// Write `secret` from `input`. `prompt` is where a terminal is asked.
pub(crate) fn set(
    roots: &Roots,
    secret: impl Into<ServerSecret>,
    input: BorrowedFd<'_>,
    prompt: BorrowedFd<'_>,
) -> Said {
    let secret = secret.into();
    let bound = match Bound::open(roots, &Change::Set.command(secret)) {
        Ok(Taken::Stopped(bound)) => bound,
        Ok(Taken::Running(online)) => return online.set(secret, input, prompt),
        Err(stop) => return Said::of(Err(stop)),
    };
    let read = read_value(input, prompt, secret);
    let after = read.echo_kept_off.then_some(terminal::ECHO_KEPT_OFF);
    let value = match read.value {
        Ok(value) => value,
        Err(unread) => {
            drop(bound);
            return Said {
                result: Err(unread.stop()),
                after,
            };
        }
    };
    // The try of the stopped server: the kind of the proxy of the active generation of the root
    // that is held, which the next start runs, must carry the value. No request tests it.
    if secret == NodeSecret::OutboundProxyPassword.into()
        && let Err(stop) = bound.fits_the_proxy(roots, &value)
    {
        drop(value);
        drop(bound);
        return Said {
            result: Err(stop),
            after,
        };
    }
    // The client secret is set for the provider of the active configuration of the held root. A
    // start makes a hand edit of `sign-in.toml` a new revision first, so `provider` refuses
    // where that file names another provider.
    let client = secret == ServerSecret::Shared(SharedSecret::OidcClientSecret);
    let binding = match client {
        true => match bound.provider(roots) {
            Ok(binding) => binding,
            Err(stop) => {
                drop(value);
                drop(bound);
                return Said {
                    result: Err(stop),
                    after,
                };
            }
        },
        false => None,
    };
    let files = bound.files();
    #[cfg(test)]
    FILES_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook(&files);
        }
    });
    // The value is read: only now is `prune.lock` taken, so no wait for input holds it.
    let result = files.and_then(|files| {
        let held = bound.settled(roots, &files, secret, Some(&value))?;
        held.still_judged().map_err(Stop::failed)?;
        let written = match client {
            true => files.write_client_secret(&value, binding.as_ref()),
            false => files.write(secret, &value),
        };
        let mut said = said_of_write(secret, &roots.state.path, written);
        if client && let Ok(line) = &mut said {
            let of = match &binding {
                None => NOT_BOUND.to_owned(),
                Some(at) => set_for(at.issuer(), Some(at.client_id())),
            };
            *line = format!("{line}. {of}");
        }
        if said.is_ok()
            && let Err(warning) = held.replaced(&files)
        {
            eprintln!("tadoru secret: {warning}");
        }
        said
    });
    drop(value);
    drop(bound);
    Said { result, after }
}

/// Clear `secret`.
pub(crate) fn clear(roots: &Roots, secret: impl Into<ServerSecret>) -> Said {
    let secret = secret.into();
    let bound = match Bound::open(roots, &Change::Clear.command(secret)) {
        Ok(Taken::Stopped(bound)) => bound,
        Ok(Taken::Running(online)) => return online.clear(secret),
        Err(stop) => return Said::of(Err(stop)),
    };
    let files = bound.files();
    #[cfg(test)]
    FILES_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook(&files);
        }
    });
    let result = files.and_then(|files| {
        let _held = bound.settled(roots, &files, secret, None)?;
        said_of_clear(secret, &roots.state.path, files.clear(secret))
    });
    drop(bound);
    Said::of(result)
}

/// List the secrets: the answer of the running server, or, with the server stopped, what a start
/// would find. The claim of the state root is held to the last look at a file.
pub(crate) fn list(roots: &Roots) -> Said {
    let bound = match Bound::open(roots, "tadoru secret list") {
        Ok(Taken::Stopped(bound)) => bound,
        Ok(Taken::Running(online)) => return online.list(),
        Err(stop) => return Said::of(Err(stop)),
    };
    let files = bound.files();
    #[cfg(test)]
    FILES_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook(&files);
        }
    });
    let listed = files.map(|files| crate::secrets::list::stopped(&files));
    drop(bound);
    Said::of(listed.map(|listed| lines(&listed)))
}

/// One line for each kind of the list: its name, which nodes have it, whether it is set and
/// readable, the reason where it is not, and the time of its last change. Each word comes from a
/// closed set.
fn lines(listed: &[Listed]) -> String {
    let lines: Vec<String> = listed.iter().map(line).collect();
    lines.join("\n")
}

fn line(Listed { secret, state }: &Listed) -> String {
    let scope = match secret.scope() {
        SecretScope::Node => "node",
        SecretScope::Cluster => "cluster",
    };
    let state = match state {
        ListedState::Unset => String::from("not set"),
        ListedState::Set { changed_at: None } => String::from("set"),
        ListedState::Set {
            changed_at: Some(at),
        } => format!(
            "set, changed {}",
            crate::cli::blocklist_status::when(at.value())
        ),
        // Whether it is set is not known.
        ListedState::Unreadable(ListedFault::Unfinished) => String::from("not known (unfinished)"),
        ListedState::Unreadable(fault) => format!("set, unreadable ({})", fault.word()),
    };
    format!("{} ({scope}): {state}", secret.name())
}

/// The state root at `path`, opened once, following a link at its path as the server does.
fn open_root(path: &Path) -> Result<OwnedFd, Stop> {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| match errno {
        Errno::NOENT => Stop::failed(format!(
            "there is no state root at {}. A start of the server makes it, also a start that \
             fails, such as one that a password stops. Start it once, then run this again",
            path.display()
        )),
        errno => Stop::failed(format!(
            "{}: {}",
            path.display(),
            std::io::Error::from(errno)
        )),
    })
}

/// The owner of the state root `root` at `path`, which the server of that root runs as.
fn owner_of(root: &OwnedFd, path: &Path) -> Result<u32, Stop> {
    let stat = rustix::fs::fstat(root).map_err(|errno| {
        Stop::failed(format!(
            "{}: {}",
            path.display(),
            std::io::Error::from(errno)
        ))
    })?;
    Ok(seen_owner(stat.st_uid))
}

fn said_of_write(
    secret: ServerSecret,
    state_root: &Path,
    outcome: Outcome<Option<std::time::SystemTime>>,
) -> Result<String, Stop> {
    match outcome {
        Outcome::Committed { synced: Ok(()), .. } => Ok(format!(
            "{secret} is written. The server reads it at its next start"
        )),
        Outcome::Committed {
            synced: Err(failed),
            ..
        } => Err(Stop::failed(format!(
            "{secret} is written, and a crash can still lose it: {failed}. Run this again"
        ))),
        Outcome::Uncommitted(failed) => Err(Stop::failed(unchanged(secret, state_root, failed))),
        Outcome::Unknown(failed) => Err(Stop::failed(unknown(secret, failed))),
    }
}

fn said_of_clear(
    secret: ServerSecret,
    state_root: &Path,
    outcome: Outcome<bool>,
) -> Result<String, Stop> {
    match outcome {
        Outcome::Committed {
            done: true,
            synced: Ok(()),
        } => Ok(format!(
            "{secret} is cleared. The server finds it not set at its next start"
        )),
        Outcome::Committed {
            done: false,
            synced: Ok(()),
        } => Ok(format!("{secret} was not set, so nothing changed")),
        Outcome::Committed {
            synced: Err(failed),
            ..
        } => Err(Stop::failed(format!(
            "{secret} is cleared, and a crash can still bring it back: {failed}. Run this again"
        ))),
        Outcome::Uncommitted(failed) => Err(Stop::failed(unchanged(secret, state_root, failed))),
        Outcome::Unknown(failed) => Err(Stop::failed(unknown(secret, failed))),
    }
}

/// The words of a change that did not take, under the state root `state_root`.
fn unchanged(secret: ServerSecret, state_root: &Path, failed: Failed) -> String {
    let directory = matches!(
        failed,
        Failed {
            step: Step::Rename | Step::Remove,
            cause: Cause::System(Some(code)),
        } if code == Errno::ISDIR.raw_os_error()
    );
    match (directory, failed.cause) {
        // A directory at the name: the rename cannot replace it and the unlink cannot remove it,
        // and this command removes no directory. The way out stays in the state
        // root, which the account that runs this can write.
        (true, _) => {
            let at = state_root
                .join("secrets")
                .join(secret.directory())
                .join(secret.name());
            let away = state_root.join(format!("{secret}.moved"));
            format!(
                "nothing changed: a directory stands at {}, and this command does not remove a \
                 directory. With the server stopped, move it away as this account, as in `mv {} \
                 {}`, then run this again",
                at.display(),
                at.display(),
                away.display()
            )
        }
        (false, Cause::Judged(_)) => format!(
            "nothing changed: {failed}. Nothing here changes the owner or the mode of a directory \
             of the secrets: fix it as the server's troubleshooting page says for a secret \
             that is unreadable, then run this again"
        ),
        (false, Cause::System(_)) => format!("nothing changed: {failed}"),
    }
}

/// The words of a change whose result is not known.
fn unknown(secret: ServerSecret, failed: Failed) -> String {
    format!(
        "it is not known whether {secret} changed: {failed}. Run this again: the same change run \
         again ends in the same state"
    )
}

/// Where a change goes: to the files, with the server stopped, or to the server of the state root.
pub(super) enum Taken {
    Stopped(Bound),
    Running(Online),
}

/// The state root of one command: a descriptor of it, opened and judged once, and the lock of the
/// same directory.
pub(super) struct Bound {
    root: OwnedFd,
    _claim: state::Owner,
}

/// A reader of the generations of a held state root ([`Bound::active_reader`]), and its active
/// revision. `None` before the first, which needs no reader.
pub(super) struct Active {
    pub(super) active: Option<(config::ConfigManager, Revision)>,
    /// The path of the descriptor that the reader reads through, and the path of the state root
    /// that the words name in its place.
    through: std::path::PathBuf,
    shown: String,
    /// The descriptor of the root, held as long as the reader reads through it.
    _held: OwnedFd,
}

impl Active {
    /// `problem` with the path of the state root where it names the descriptor.
    pub(super) fn shown(&self, problem: &str) -> String {
        problem.replace(&self.through.display().to_string(), &self.shown)
    }

    /// After a read: the path that was read still names the held root.
    pub(super) fn proven(&self, roots: &Roots) -> Result<(), Stop> {
        names_held(&self._held, &self.through, roots)
    }
}

/// Why the active generation of a held root does not read: the root could not be held, with the
/// words of the command, or the reader refused, with its problem.
pub(super) enum Unread {
    Held(Stop),
    Read(String),
}

impl Bound {
    /// Open the state root of `roots`, judge its owner, take its lock and prove that the lock is
    /// the lock of that directory, and refuse a restore that did not finish.
    /// Where the user does not own the state root, or a server holds its lock, the server of the
    /// state root on the socket takes the change instead. `command` is the command, for the
    /// example of a refusal.
    pub(super) fn open(roots: &Roots, command: &str) -> Result<Taken, Stop> {
        let path = &roots.state.path;
        // A link at the path is followed here, once, as the server and the walk of the secrets do.
        // From here on, only the descriptor names the root.
        let root = open_root(path)?;
        let owner = owner_of(&root, path)?;
        if let Some(refusal) = refusal_of_owner(euid(), owner, path, command) {
            // No lock is taken here, as before the rule of the owner. The server that holds the
            // state root writes as itself, so the change goes to it. Where nobody answers, no server
            // runs, and the rule of the owner stands. A process on the socket that holds no `flock` of
            // the lock file is not that server, and gets nothing.
            let reached = online::reach(roots, root.as_fd(), owner);
            let unasked = |error| {
                format!(
                    "{refusal}. The socket could not be asked whether that server runs: {error}"
                )
            };
            return online::refusal(reached, roots, owner, || refusal.clone(), unasked)
                .map(Taken::Running);
        }
        #[cfg(test)]
        hook(&AFTER_THE_CHECK);
        // The lock of an older build first: its refusal says to stop that build, and the words of a
        // missing lock file below would say to start a server.
        state::owner::refuse_older_in(root.as_fd(), path)
            .map_err(|error| Stop::failed(error.to_string()))?;
        // The lock file that a start makes. This command makes none, in this root or in any root
        // that the path names by now.
        let lock = match rustix::fs::statat(&root, state::owner::FILE, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(lock) => lock,
            Err(Errno::NOENT) => {
                return Err(Stop::failed(format!(
                    "{} holds no {}, so no server started here yet. A start of the server makes \
                     it, also a start that fails, such as one that a password stops. Start it \
                     once, then run this again",
                    path.display(),
                    state::owner::FILE
                )));
            }
            Err(errno) => {
                return Err(Stop::failed(format!(
                    "{}: {}",
                    path.join(state::owner::FILE).display(),
                    std::io::Error::from(errno)
                )));
            }
        };
        // The widths differ between systems, so the casts are not needless everywhere.
        #[allow(clippy::unnecessary_cast)]
        let identity = (lock.st_dev as u64, lock.st_ino as u64);
        // The descriptors of that lock file that this process holds before the lock is taken, such
        // as one inherited on standard input. None of them is the connection of the lock.
        let held_before = state::descriptors_of(identity).map_err(Stop::failed)?;
        let claim = match crate::cli::take_existing(path) {
            Ok(claim) => claim,
            Err(state::StoreError::Owned { .. }) => return held(roots, root.as_fd(), owner),
            // Not a running server: its own words, and no advice to stop one (the rule of `claim`).
            Err(error) => return Err(Stop::failed(error.to_string())),
        };
        // The proof: the connection that the lock opened is a descriptor of the lock file of the
        // directory that was judged. So it is a new descriptor of that file, which was not there
        // before the lock. A path that named another root at the lock opens no such descriptor,
        // and nothing is written.
        let held_after = state::descriptors_of(identity).map_err(Stop::failed)?;
        if held_after.iter().all(|number| held_before.contains(number)) {
            return Err(Stop::failed(format!(
                "the state root moved while this ran: {} no longer names the directory that was \
                 checked, and the lock was taken there. Nothing was written",
                path.display()
            )));
        }
        #[cfg(test)]
        hook(&AFTER_THE_CLAIM);
        // The mark of a restore that did not finish, in the same directory. Fail closed, as
        // `state::backup::unfinished` does: a look that fails is not an answer of no.
        let mark = state::backup::unfinished_path(Path::new(""));
        match rustix::fs::statat(&root, &mark, AtFlags::empty()) {
            Err(Errno::NOENT) => {}
            _ => {
                return Err(Stop::failed(format!(
                    "a restore of this state root started and did not finish, or its mark cannot \
                     be read, so it holds part of one installation and part of another. Finish \
                     the restore first, or, where it cannot finish, replace it with another \
                     archive: tadoru restore <archive> --replace-unfinished, first without \
                     --yes. The mark is {}",
                    path.join(&mark).display()
                )));
            }
        }
        Ok(Taken::Stopped(Self {
            root,
            _claim: claim,
        }))
    }

    /// Whether the proxy of the active generation of this root carries `value`, the password of
    /// `outbound_proxy_password`, as the try of a running server asks it of the revision in force.
    /// The generation is read through the descriptor of the root that was judged and locked, never
    /// by the path, so a path that names another installation by now cannot lend its proxy to the
    /// check. No active generation, or one with no proxy, takes any value that the
    /// rule of the store takes. The words name the state root of `roots`.
    fn fits_the_proxy(&self, roots: &Roots, value: &tadoru_core::Secret) -> Result<(), Stop> {
        let shown = &roots.state.path;
        let unread = |problem: String| {
            Stop::failed(format!(
                "nothing changed: the proxy of the active configuration of {} does not read, so \
                 the password cannot be checked against it: {problem}",
                shown.display(),
            ))
        };
        let active = self
            .active_reader(roots)
            .map_err(|unread_by| match unread_by {
                Unread::Held(stop) => stop,
                Unread::Read(problem) => unread(problem),
            })?;
        let Some((manager, revision)) = &active.active else {
            return Ok(());
        };
        let revision = *revision;
        let unread = |problem: String| unread(active.shown(&problem));
        let bytes = manager
            .file_of(revision, Path::new(settings::node::FILE))
            .map_err(|error| unread(error.to_string()))?
            .ok_or_else(|| {
                unread(format!(
                    "revision {revision} holds no {}, which every configuration holds",
                    settings::node::FILE
                ))
            })?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| unread(format!("its {} is not text", settings::node::FILE)))?;
        let routes = settings::routes_of_node(
            Some(text),
            &manager
                .generations()
                .directory(revision)
                .join(settings::node::FILE),
        )
        .map_err(|error| unread(error.to_string()))?;
        active.proven(roots)?;
        let Some(proxy) = crate::secrets::RunningProxy::of(&routes) else {
            return Ok(());
        };
        proxy.kind.carries_password(value).map_err(|misfit| {
            Stop::failed(format!(
                "nothing changed: {misfit}, and the active configuration sends it to a {} proxy \
                 (outbound_proxy). Write a password that the proxy carries, or change the proxy \
                 first",
                proxy.kind.scheme()
            ))
        })
    }

    /// The provider that the sign-in settings of the active configuration of the held root name,
    /// or `None` where they name none or no configuration is active. `sign-in.toml` of the config
    /// root has to name the same one: else a hand edit that no start took yet names the provider
    /// that the next start runs, and the command refuses, also where that file does not read.
    fn provider(&self, roots: &Roots) -> Result<Option<tadoru_core::SecretBinding>, Stop> {
        let shown = &roots.state.path;
        let unread = |problem: String| {
            Stop::failed(format!(
                "nothing changed: the sign-in settings of the active configuration of {} do not \
                 read, so the secret cannot be set for their provider: {problem}",
                shown.display(),
            ))
        };
        let active = self
            .active_reader(roots)
            .map_err(|unread_by| match unread_by {
                Unread::Held(stop) => stop,
                Unread::Read(problem) => unread(problem),
            })?;
        let in_force = match &active.active {
            None => None,
            Some((manager, revision)) => crate::secrets::sign_in_of(manager, *revision)
                .map_err(|problem| unread(active.shown(&problem)))?,
        };
        active.proven(roots)?;
        let file = roots.config.path.join(settings::sign_in::FILE);
        let edited = |why: &str| {
            Stop::failed(format!(
                "nothing changed: {why}: start the server once, so that it takes the edit, then run \
                 this again"
            ))
        };
        let root = settings::sign_in::read(&file)
            .map_err(|error| edited(&format!("{} does not read: {error}", file.display())))?;
        // Each of the three settings on its own: two files with no client id name no provider,
        // and can still differ in the issuer or the address of the metadata.
        let named = |settings: Option<&settings::sign_in::SignIn>| {
            let oidc = settings.map(settings::sign_in::SignIn::oidc);
            [
                oidc.and_then(|oidc| oidc.issuer())
                    .map_or("", |issuer| issuer.as_str()),
                oidc.map_or("", |oidc| oidc.client_id()),
                oidc.and_then(|oidc| oidc.metadata_url())
                    .map_or("", |url| url.as_str()),
            ]
            .map(str::to_owned)
        };
        let in_force = in_force.as_ref().map(|file| file.settings());
        if named(Some(root.settings())) != named(in_force) {
            return Err(edited(&format!(
                "{} names another provider than the active configuration",
                file.display()
            )));
        }
        Ok(in_force.and_then(crate::secrets::binding_of))
    }

    /// A reader of the generations of this root and its active revision, through a descriptor of
    /// the root of its own, which the reader holds. The generation is read through the descriptor
    /// of the root that was judged and locked, never by the path, so a path that names another
    /// installation by now cannot lend its configuration. The reader recovers nothing: a file is
    /// read as its manifest records it, and a generation whose file is gone, or holds other bytes,
    /// is refused and never read as the defaults. Each problem names the state root of `roots`, and
    /// never the descriptor.
    pub(super) fn active_reader(&self, roots: &Roots) -> Result<Active, Unread> {
        let held = rustix::io::fcntl_dupfd_cloexec(&self.root, 0).map_err(|errno| {
            Unread::Held(Stop::failed(format!(
                "nothing changed: the state root could not be held: {}",
                std::io::Error::from(errno)
            )))
        })?;
        // In a test build the descriptor is a number of 7 or more, as in `Held::open`: a test
        // sandbox refuses a file made under `/proc/self/fd/5` and `/proc/self/fd/6`.
        #[cfg(test)]
        let held = rustix::io::fcntl_dupfd_cloexec(&held, 7).map_err(|errno| {
            Unread::Held(Stop::failed(format!(
                "nothing changed: the state root could not be held: {}",
                std::io::Error::from(errno)
            )))
        })?;
        let through = through(&held, roots).map_err(Unread::Held)?;
        #[cfg(test)]
        AFTER_THROUGH.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        let mut held_roots = roots.clone();
        held_roots.state.path = through.clone();
        let replaced = |problem: String| {
            problem.replace(
                &through.display().to_string(),
                &roots.state.path.display().to_string(),
            )
        };
        // The pointer first, so a root with no active generation opens no store to say so.
        let pointer = config::Generations::new(&held_roots.state.path).current();
        // Also where it is missing: another directory at the path has no pointer.
        names_held(&held, &through, roots).map_err(Unread::Held)?;
        let revision = pointer.map_err(|error| Unread::Read(replaced(error.to_string())))?;
        let active = match revision {
            None => None,
            Some(revision) => Some((
                config::ConfigManager::open_beside(&held_roots)
                    .map_err(|error| Unread::Read(replaced(error.to_string())))?,
                revision,
            )),
        };
        Ok(Active {
            through,
            shown: roots.state.path.display().to_string(),
            active,
            _held: held,
        })
    }

    /// Before a write or a clear of `tls_pkcs12_password`: `prune.lock` exclusive, held to the
    /// write, and the settle of a staged password of a change of the PKCS #12 file, with a manager
    /// that writes through the held root and has no `Live`. A stage that the settle keeps refuses,
    /// and nothing changes. Nothing for another name.
    pub(super) fn settled(
        &self,
        roots: &Roots,
        files: &Files,
        secret: ServerSecret,
        value: Option<&tadoru_core::Secret>,
    ) -> Result<front::secrets::OfflineHold, Stop> {
        if secret != NodeSecret::TlsPkcs12Password.into() {
            return Ok(front::secrets::OfflineHold::nothing());
        }
        let held = rustix::io::fcntl_dupfd_cloexec(&self.root, 7).map_err(|errno| {
            Stop::failed(format!(
                "nothing changed: the state root could not be held: {}",
                std::io::Error::from(errno)
            ))
        })?;
        let through = through(&held, roots)?;
        let mut held_roots = roots.clone();
        held_roots.state.path = through.clone();
        let shown = |problem: String| {
            Stop::failed(problem.replace(
                &through.display().to_string(),
                &roots.state.path.display().to_string(),
            ))
        };
        let pointer = config::Generations::new(&held_roots.state.path)
            .current()
            .map_err(|error| shown(error.to_string()))?;
        names_held(&held, &through, roots)?;
        if pointer.is_none() {
            // No revision ever ran here, so no change of the PKCS #12 file can have staged one.
            return Ok(front::secrets::OfflineHold::nothing());
        }
        let manager =
            config::ConfigManager::open(&held_roots).map_err(|error| shown(error.to_string()))?;
        front::secrets::settle_offline(files, &manager, value, || {
            eprintln!(
                "tadoru secret: waiting for prune.lock, which a backup holds, before the change"
            );
        })
        .map_err(shown)
    }

    /// The files of the secrets of this root, through a descriptor of their own.
    pub(super) fn files(&self) -> Result<Files, Stop> {
        rustix::io::fcntl_dupfd_cloexec(&self.root, 0)
            .map(Files::at)
            .map_err(|errno| {
                Stop::failed(format!(
                    "nothing changed: the state root could not be held: {}",
                    std::io::Error::from(errno)
                ))
            })
    }
}

/// The path to read the held root `held` by: through its descriptor, and where the system has no
/// directory of the descriptors, by the path of `roots`. Either way the path names the held
/// directory, or nothing is read: a root that does not read is never a root with no configuration.
fn through(held: &OwnedFd, roots: &Roots) -> Result<std::path::PathBuf, Stop> {
    use std::os::fd::AsRawFd as _;
    let descriptors = std::path::PathBuf::from("/proc/self/fd");
    #[cfg(test)]
    let descriptors = DESCRIPTORS
        .with(|at| at.borrow().clone())
        .unwrap_or(descriptors);
    let path = match descriptors.is_dir() {
        true => descriptors.join(held.as_raw_fd().to_string()),
        false => roots.state.path.clone(),
    };
    names_held(held, &path, roots)?;
    Ok(path)
}

/// Refuse where `path` does not name the directory of `held`, by its device and inode.
fn names_held(held: &OwnedFd, path: &Path, roots: &Roots) -> Result<(), Stop> {
    let same = match (rustix::fs::fstat(held), rustix::fs::stat(path)) {
        (Ok(held), Ok(named)) => (held.st_dev, held.st_ino) == (named.st_dev, named.st_ino),
        _ => false,
    };
    match same {
        true => Ok(()),
        false => Err(Stop::failed(format!(
            "nothing changed: the state root {} could not be read as the directory that the command \
             locked, so its configuration is not known. Run this again",
            roots.state.path.display()
        ))),
    }
}

/// A state root of `owner` whose lock somebody holds. The lock has decided already that the files
/// are not this command's: the server of the state root on the socket takes the change, and
/// otherwise the words say what was seen.
fn held(roots: &Roots, root: BorrowedFd<'_>, owner: u32) -> Result<Taken, Stop> {
    let nobody = || {
        format!(
            "the state root is locked, and no server answers on {}. Another command may hold the \
             lock, or a server is starting or stopping, or runs with another runtime directory. \
             Nothing was written. Run this again once it ends",
            roots.runtime.path.join(crate::socket::SOCKET).display()
        )
    };
    let unasked = |problem| {
        format!(
            "the state root is locked, and the socket could not be asked whether a server holds \
             it: {problem}. Nothing was written. Stop the server, or wait for the command that \
             holds it, then run this again"
        )
    };
    let reached = online::reach(roots, root, owner);
    online::refusal(reached, roots, owner, nobody, unasked).map(Taken::Running)
}

/// The server of the state root on the socket, judged now, for a command that sends a private key to
/// it: its user owns the state root, and it holds the lock of that root ([`online::reach`]).
pub(in crate::cli) fn server_of_root(roots: &Roots) -> Result<online::Online, Stop> {
    let path = &roots.state.path;
    let root = open_root(path)?;
    let owner = owner_of(&root, path)?;
    let socket = roots.runtime.path.join(crate::socket::SOCKET);
    let nobody = || format!("no server answers on {}", socket.display());
    let unasked = |problem| {
        format!(
            "the socket could not be asked whether a server holds the state root: {problem}. Nothing \
             was sent"
        )
    };
    let reached = online::reach(roots, root.as_fd(), owner);
    online::refusal(reached, roots, owner, nobody, unasked)
}

/// Refuses where the user of this command does not own the state root at `path`, as
/// [`refusal_of_owner`] says. A root that is not there is left to the caller.
pub(crate) fn refusal_of_root(path: &Path, command: &str) -> Result<(), String> {
    let owner = match std::fs::metadata(path) {
        Ok(root) => seen_owner(std::os::unix::fs::MetadataExt::uid(&root)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    refusal_of_owner(euid(), owner, path, command).map_or(Ok(()), Err)
}

/// The effective uid of the command. A test can name another.
pub(crate) fn euid() -> u32 {
    #[cfg(test)]
    if let Some(uid) = EUID.with(std::cell::Cell::get) {
        return uid;
    }
    rustix::process::geteuid().as_raw()
}

/// The owner of the state root, as its descriptor says. A test can name another.
fn seen_owner(owner: u32) -> u32 {
    #[cfg(test)]
    if let Some(uid) = OWNER.with(std::cell::Cell::get) {
        return uid;
    }
    owner
}

/// The refusal of a state root that the user `euid` does not own: `owner` owns it. A file that this
/// command writes is a file of `euid`, and the next start, as `owner`, finds it unreadable.
/// `command` is the command, for the example.
pub(crate) fn refusal_of_owner(
    euid: u32,
    owner: u32,
    path: &Path,
    command: &str,
) -> Option<String> {
    if euid == owner {
        return None;
    }
    let why = match euid {
        0 => {
            "a secret that root writes is a file of root, which the server of that user cannot read"
        }
        _ => "the server of that user reads only its own files",
    };
    Some(format!(
        "{} belongs to user {owner}, and {why}. Run it as that user, with the server stopped, as \
         in `sudo -u tadoru {command}`",
        path.display()
    ))
}

/// A hook of a test: what runs once at a step.
#[cfg(test)]
pub(crate) type Hook = std::cell::RefCell<Option<Box<dyn FnOnce()>>>;

/// A hook of a test that gets the files of a change.
#[cfg(test)]
pub(crate) type FilesHook = std::cell::RefCell<Option<Box<dyn FnOnce(&Result<Files, Stop>)>>>;

#[cfg(test)]
thread_local! {
    /// The directory of the descriptors of this process, where a test names another one.
    pub(crate) static DESCRIPTORS: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
    /// Runs once the path to read the held root by is chosen: a test moves the state root there.
    pub(crate) static AFTER_THROUGH: Hook = const { std::cell::RefCell::new(None) };
    /// Runs after the owner check, before the lock: a test swaps the state root there.
    pub(crate) static AFTER_THE_CHECK: Hook = const { std::cell::RefCell::new(None) };
    /// Runs after the proof of the lock, before the mark and the files.
    pub(crate) static AFTER_THE_CLAIM: Hook = const { std::cell::RefCell::new(None) };
    /// Runs just before the prompt shows on a terminal: a test reads the mode there.
    pub(crate) static PROMPTED: Hook = const { std::cell::RefCell::new(None) };
    /// Gets the files of a change before it runs, so a test sets their faults.
    pub(crate) static FILES_HOOK: FilesHook = const { std::cell::RefCell::new(None) };
    /// The effective uid that a test gives the command.
    pub(crate) static EUID: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
    /// The owner of the state root that a test makes the command see.
    pub(crate) static OWNER: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn hook(hook: &'static std::thread::LocalKey<Hook>) {
    hook.with(|hook| {
        if let Some(run) = hook.borrow_mut().take() {
            run();
        }
    });
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "tests/secret.rs"]
mod tests;
