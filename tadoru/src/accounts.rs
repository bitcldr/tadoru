//! `tadoru accounts`, and the one-time move off `users.toml`.
//!
//! An account is one row in the part `auth` of the state file, so changing one is a store
//! operation and not a configuration change. That is why this does not go through
//! the config write path the way `tadoru config` does.
//!
//! Only a start of the server and a restore make the state file. So these commands make no root
//! and no file: on a state root or a state file that no start made, they refuse, and say to start
//! the server once. A command that made the file would hide a lost one.
//!
//! These subcommands take no lock of the state root, except `totp-off --all`, so they run while the server runs.
//! SQLite orders their statements against the server's own. Each one holds
//! `auth.lock` shared for the whole command, after it passes `auth.gate`, and refuses at once where
//! a restore holds either or where a restore stopped half-way, because a restore can replace
//! `state.sqlite`.
//! They are the way back in when nobody can log in, and the everyday way is the API.

use std::path::Path;
use tadoru_core::UnixSeconds;

use config::Roots;
use state::{AccountChange, AuthStore};
use tadoru_core::Role;

/// What `tadoru accounts` can do.
#[derive(Debug, Clone, clap::Subcommand)]
pub enum AccountCommand {
    /// List who has an account, with the role and the groups of each.
    List,
    /// Make an account.
    Add {
        /// The name to log in with: lower case letters, digits, and `-` `_` `.`.
        name: String,
        /// `admin`, `operator`, `viewer` or `limited`.
        #[arg(long)]
        role: String,
        /// A file holding the password. Without it the account exists and cannot
        /// log in until somebody sets one.
        ///
        /// A file rather than an argument, because an argument is in the process
        /// list and in the shell's history.
        #[arg(long, value_name = "PATH")]
        password_file: Option<std::path::PathBuf>,
        /// The name to show a person instead of the login name.
        #[arg(long)]
        display: Option<String>,
    },
    /// Change what an account may do.
    Role {
        name: String,
        /// `admin`, `operator`, `viewer` or `limited`.
        role: String,
    },
    /// Set an account's password, without needing the one being replaced.
    ///
    /// This is the recovery path, and it needs no password to be given up. It runs
    /// while the server runs. Over the API, changing your own password needs the
    /// current one. The sessions and the API tokens of the account end, as they do
    /// for a change over the API.
    Password {
        name: String,
        /// A file holding the new password.
        #[arg(long, value_name = "PATH")]
        password_file: std::path::PathBuf,
    },
    /// Turn an account off. Its sessions end, and its API tokens rest until it is on again.
    ///
    /// Nobody logs in to an account that is off. The last administrator who can log in stays on.
    Disable { name: String },
    /// Turn an account on again. Its API tokens work again at once.
    Enable { name: String },
    /// Take the second factor away from an account, or from every account.
    ///
    /// This is the way back where a phone is lost. The recovery codes of the account go too, and its
    /// sessions end. A login then asks for no second factor. Its API tokens stay, an account that is off
    /// stays off, and one with no password still needs one.
    TotpOff {
        #[arg(required_unless_present = "all")]
        name: Option<String>,
        /// Every account, and the key that seals the second factors. This is for after a leak of that
        /// key, and it needs the server stopped. Run it as the user that owns the state root.
        #[arg(long, conflicts_with = "name")]
        all: bool,
    },
    /// Remove an account, its tokens and its sessions.
    Remove { name: String },
}

/// Run one accounts subcommand.
pub fn run(command: AccountCommand, roots: &Roots, now: i64) -> std::process::ExitCode {
    match with_store(command, roots, now) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("tadoru accounts: {problem}");
            std::process::ExitCode::FAILURE
        }
    }
}

pub(crate) fn with_store(command: AccountCommand, roots: &Roots, now: i64) -> Result<(), String> {
    // What the command does with the store, made before the lock: a password is read and hashed
    // here, so a restore never waits for a hash, and a file that does not read refuses before
    // anything is opened. Found by review.
    let job: Job<'_> = match command {
        AccountCommand::List => Box::new(list),
        AccountCommand::Add {
            name,
            role,
            password_file,
            display,
        } => {
            // Hashed before anything is written, so a password this build cannot hash does not
            // leave an account behind.
            let verifier = password_file.as_deref().map(hashed).transpose()?;
            Box::new(move |store| {
                settle(
                    store,
                    roots,
                    now,
                    add(
                        store,
                        &name,
                        &role,
                        verifier.as_deref(),
                        display.as_deref(),
                        now,
                    ),
                )
            })
        }
        AccountCommand::Role { name, role } => {
            Box::new(move |store| settle(store, roots, now, change_role(store, &name, &role, now)))
        }
        AccountCommand::Password {
            name,
            password_file,
        } => {
            let verifier = hashed(&password_file)?;
            Box::new(move |store| {
                settle(
                    store,
                    roots,
                    now,
                    set_password(store, &name, &verifier, now),
                )
            })
        }
        AccountCommand::Disable { name } => {
            Box::new(move |store| turn(store, roots, &name, true, now))
        }
        AccountCommand::Enable { name } => {
            Box::new(move |store| turn(store, roots, &name, false, now))
        }
        AccountCommand::TotpOff { name: None, .. } => return every_factor_off(roots, now),
        AccountCommand::TotpOff {
            name: Some(name), ..
        } => Box::new(move |store| factor_off(store, &name, now)),
        AccountCommand::Remove { name } => Box::new(move |store| remove(store, &name, now)),
    };

    // Before any lock file is made: a state root that no start made gets no file from here.
    made_by_a_start(roots)?;
    let _held = beside_no_restore(roots)?;

    // No lock of the state root, for a read or for a write. These commands work beside a running
    // server, which holds no lock of the accounts.
    //
    // The state root's lock exists because two processes writing configuration
    // generations would each stage directories and flip one pointer without seeing the
    // other, and no database serializes that. An account is not configuration:
    // a change to one is a few statements in the state file, and SQLite is what orders
    // them. Every write here takes the write lock for its whole transaction, checks what
    // it needs inside that transaction, and waits its turn when the server is writing
    // (`state::open::BUSY_TIMEOUT`).
    //
    // So the rule that this needed the server stopped was a rule about the wrong thing.
    // The last-administrator guard is the one invariant that a second writer could have
    // broken, and it holds because the read and the write are one transaction. Found by
    // the maintainer.
    let store = AuthStore::open(&roots.state.path).map_err(|error| error.to_string())?;
    let outcome = job(&store);
    // A cut of the log after this change that did not end, with its reason.
    if let Some(line) = tasks::auth_log::pending_line(&store) {
        eprintln!("tadoru accounts: {line}");
    }
    held_for_tests();
    outcome
}

/// The lock of the accounts for one command, or the refusal beside a restore.
fn beside_no_restore(roots: &Roots) -> Result<state::auth_lock::AuthLock, String> {
    // The lock of the accounts, shared, before anything opens the state file, and held until the
    // store has closed: the caller declares it before the store, so it drops after it. A restore holds it
    // exclusive from its claim on the state root to its end, and replaces the state file in between,
    // so a command beside it would change a database that is about to go, or leave its write-ahead
    // log beside the restored one. So this refuses at once rather than waiting for a restore that
    // can take minutes, and refuses too where a restore waits for the commands that hold the lock
    // (its gate). A read refuses too: its open makes the files of the write-ahead log, and can
    // migrate. No account command starts another process, which would keep the
    // lock past this one ([`state::auth_lock`]).
    let held = match shared_now(&roots.state.path).map_err(|error| error.to_string())? {
        state::auth_lock::Shared::Held(held) => held,
        state::auth_lock::Shared::Busy => return Err(restore_running(roots)),
    };
    // A restore that stopped half-way lets the lock go and leaves its mark. Under the shared lock no
    // restore can write the mark or clear it, so this answer holds for the whole command.
    if state::backup::unfinished(&roots.state.path) {
        return Err(restore_unfinished(roots));
    }
    Ok(held)
}

/// The gate and the lock of the accounts, shared with no wait.
///
/// A test build tries again for a moment while another process holds the gate, because a child
/// that another test forks holds a copy of every descriptor of the process until it runs its
/// program: the gate that a start of a test held a moment before stays held by that copy. Where
/// this process itself holds the gate or the lock, as a restore or a salvage of a test does, it
/// refuses at once, as a build for use does.
fn shared_now(state_root: &Path) -> Result<state::auth_lock::Shared, state::StoreError> {
    #[cfg(test)]
    {
        let began = std::time::Instant::now();
        loop {
            match state::auth_lock::AuthLock::share_now(state_root)? {
                state::auth_lock::Shared::Busy
                    if began.elapsed() < GATE_AGAIN_FOR && !held_here(state_root) =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                shared => return Ok(shared),
            }
        }
    }
    #[cfg(not(test))]
    state::auth_lock::AuthLock::share_now(state_root)
}

/// How long a test build tries the gate again ([`shared_now`]).
#[cfg(test)]
const GATE_AGAIN_FOR: std::time::Duration = std::time::Duration::from_secs(2);

/// Whether an open descriptor of this process names the gate or the lock of the accounts in
/// `state_root`. A descriptor that does not read counts as held, so a test build never waits on
/// a holder that it cannot see.
#[cfg(test)]
fn held_here(state_root: &Path) -> bool {
    let named = [state::auth_lock::GATE, state::auth_lock::FILE]
        .map(|name| std::fs::canonicalize(state_root.join(name)).ok());
    let Ok(entries) = std::fs::read_dir("/proc/self/fd") else {
        return true;
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| std::fs::read_link(entry.path()).ok())
        .any(|open| named.iter().flatten().any(|name| *name == open))
}

/// Refuse a state root, or a state file, that no start of the server made, before anything is made
/// or opened. The open of the part refuses a missing file too, under the lock: this look keeps the
/// lock files of the accounts from being made in a state root that no start made. The commands
/// with the server stopped look the same way before they make a root.
pub(crate) fn made_by_a_start(roots: &Roots) -> Result<(), String> {
    let file = roots.state.path.join(state::publish::FILE);
    match std::fs::symlink_metadata(&file) {
        Ok(_) => Ok(()),
        // A publication that a stop cut short between its moves and its rename: a start finishes
        // it, and the file is there again.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let marker = roots.state.path.join(state::publish::MARKER);
            Err(match std::fs::symlink_metadata(&marker) {
                Ok(_) => state::StoreError::PublicationPending { marker }.to_string(),
                Err(_) => state::StoreError::NoStateFile { path: file }.to_string(),
            })
        }
        Err(error) => Err(format!("{}: {error}", file.display())),
    }
}

/// What an account command does with the store, once it holds the lock.
type Job<'a> = Box<dyn FnOnce(&AuthStore) -> Result<(), String> + 'a>;

/// The token goes when somebody can administer, whichever command got them there.
fn settle(
    store: &AuthStore,
    roots: &Roots,
    now: i64,
    outcome: Result<(), String>,
) -> Result<(), String> {
    outcome?;
    settle_setup_token(store, roots, now);
    Ok(())
}

/// The verifier of the password in `file`.
fn hashed(file: &Path) -> Result<String, String> {
    let password = read_password(file)?;
    tadoru_core::hash_password(&password)
        .map_err(|error| format!("that password could not be hashed: {error}"))
}

/// The refusal while a restore, a rewrite or the step of a start that opens the state file holds the
/// gate of the accounts, which each holds from before it waits for the lock to its end.
fn restore_running(roots: &Roots) -> String {
    format!(
        "a restore, a rewrite or a start of the server that opens the state file holds {}, and a \
         restore or a rewrite can replace {}, so this command neither read nor changed an \
         account. Run it again when it has finished",
        roots.state.path.join(state::auth_lock::GATE).display(),
        roots.state.path.join(state::STATE_FILE).display()
    )
}

/// The refusal after a restore that stopped half-way.
fn restore_unfinished(roots: &Roots) -> String {
    format!(
        "a restore of this state root started and did not finish, so {} can belong to either \
         installation, and the next run of that restore can replace it. This command neither read \
         nor changed an account. Run the same archive again with tadoru restore --yes, with the \
         passphrase file of the first run where it had one, then this command. Where that \
         restore cannot finish, replace it with another archive: tadoru restore <archive> \
         --replace-unfinished, first without --yes. The mark is {}",
        roots.state.path.join(state::STATE_FILE).display(),
        state::backup::unfinished_path(&roots.state.path).display()
    )
}

#[cfg(test)]
thread_local! {
    /// What a test runs at the end of an account command on this thread, with the lock and the store
    /// still held, so it can pause a real command there. `totp-off --all` runs it also where it waits
    /// for a backup, before it opens the store.
    pub(crate) static HELD: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// The end of an account command, or its wait for a backup, where a test pauses it.
/// Outside tests it does nothing.
fn held_for_tests() {
    #[cfg(test)]
    HELD.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook();
        }
    });
}

fn list(store: &AuthStore) -> Result<(), String> {
    for line in lines(store)? {
        println!("{line}");
    }
    Ok(())
}

/// The lines of the list, one for each account.
fn lines(store: &AuthStore) -> Result<Vec<String>, String> {
    let accounts = store
        .accounts_with_groups()
        .map_err(|error| error.to_string())?;
    if accounts.is_empty() {
        let nobody = "nobody has an account. A start writes a setup token for that";
        return Ok(vec![String::from(nobody)]);
    }
    Ok(accounts
        .iter()
        .map(|(account, groups)| listed(account, groups))
        .collect())
}

/// The line of one account in the list: its name, its own role, whether it can log in, the name to show,
/// and each group that it is in with the role of the group. A group adds its role and its rights to those
/// of the account, so the role alone does not say all that the account can do.
fn listed(account: &state::Account, groups: &[state::GroupLabel]) -> String {
    use state::GroupLabel;

    let mut named: Vec<String> = groups
        .iter()
        .take(state::MAX_GROUPS_OF_ACCOUNT)
        .map(|group| match group {
            GroupLabel::There { name, role } => format!("{} ({})", plain(name), plain(role)),
            GroupLabel::Gone { id } => format!("{} (a group that is not there)", plain(id)),
        })
        .collect();
    if groups.len() > state::MAX_GROUPS_OF_ACCOUNT {
        named.push(String::from("and more than an account can have"));
    }
    let groups = match named.is_empty() {
        true => String::new(),
        false => format!("  in {}", named.join(", ")),
    };
    format!(
        "{:<20} {:<9} {}{}{}{groups}",
        plain(&account.name),
        account.role.label(),
        if account.has_password() {
            "has a password"
        } else {
            "no password yet"
        },
        match account.disabled_at {
            Some(_) => "  off",
            None => "",
        },
        account
            .display
            .as_deref()
            .map(|display| format!("  ({})", plain(display)))
            .unwrap_or_default(),
    )
}

/// `text` of the store with no control character, which a damaged file can hold and a terminal obeys.
fn plain(text: &str) -> String {
    text.chars()
        .map(|sign| match sign.is_control() {
            true => '?',
            false => sign,
        })
        .collect()
}

fn add(
    store: &AuthStore,
    name: &str,
    role: &str,
    verifier: Option<&str>,
    display: Option<&str>,
    now: i64,
) -> Result<(), String> {
    let role = role_named(role)?;
    tadoru_core::check_name(name).map_err(|error| error.to_string())?;
    if let Some(display) = display {
        tadoru_core::check_display(display).map_err(|error| error.to_string())?;
    }

    // One call: the account, its password and its history in one transaction.
    store
        .create_account(
            name,
            role,
            display,
            verifier,
            state::Vouch::Host,
            &by_the_command_line(),
            UnixSeconds::new(now),
        )
        .map_err(|error| format!("{name} could not be added: {error}"))?
        .map_err(|_| unproved())?;

    match verifier {
        Some(_) => println!("{name} can log in with the {} role", role.label()),
        None => println!(
            "{name} has the {} role and no password yet. Set one with \
             `tadoru accounts password {name} --password-file FILE`",
            role.label()
        ),
    }
    Ok(())
}

/// Take the setup token away once somebody can administer this server.
///
/// A start with no administrator writes a token, and redeeming it makes one.
/// Making one here does the same job, so the token has nothing left to do, and a secret
/// with nothing left to do is a secret to remove. The API's setup route already does this
/// after it redeems one.
///
/// It became reachable when these commands stopped needing the server stopped: the token
/// a start wrote could sit in the state root, still redeemable, after somebody made an
/// administrator beside the running server. Found by review.
fn settle_setup_token(store: &AuthStore, roots: &Roots, now: i64) {
    // The question that the start asks, so the two never disagree. This process counts no login from outside, so an
    // administrator of a login provider is "not known" here, and the token stays for the server to settle.
    if !matches!(
        store.administrator_login(UnixSeconds::new(now)),
        Ok(state::AdministratorLogin::Can)
    ) {
        return;
    }
    if let Err(error) = api::setup::forget(&roots.state.path, store) {
        // Said rather than returned: the account is made, and a token that outlives it is
        // worth an operator's attention rather than a failed command.
        eprintln!("tadoru accounts: the setup token could not be removed: {error}");
    }
}

fn change_role(store: &AuthStore, name: &str, role: &str, now: i64) -> Result<(), String> {
    let role = role_named(role)?;
    let account = found(store, name)?;

    // One call, which checks inside its transaction that this is not the last
    // administrator who can log in. The server would otherwise have nobody who can
    // change who exists, and the way back is a setup token rather than a file to edit.
    let change = state::Change {
        role: Some(role),
        ..state::Change::default()
    };
    match store
        .change_account(
            &account.id,
            &change,
            state::Vouch::Host,
            &by_the_command_line(),
            UnixSeconds::new(now),
        )
        .map_err(|error| error.to_string())?
    {
        // The account the store changed, by the name it has now. A name is resolved
        // once, before the write, so a rename that landed in between means this reached
        // the account that had the name. Saying which account it was is what makes that
        // visible instead of silent. The API acts by identifier for the same reason.
        // Found by review.
        state::Changed::Applied { account, .. } => {
            if account.name == name {
                println!("{name} has the {} role now", role.label());
            } else {
                println!(
                    "the account that was called {name} is called {} now, and it has the \
                     {} role",
                    account.name,
                    role.label()
                );
            }
        }
        state::Changed::Missing => return Err(no_such_account(name)),
        state::Changed::LastAdministrator => return Err(last_administrator(name)),
        state::Changed::Unproved(_) => return Err(unproved()),
        state::Changed::NameTaken => {
            return Err(String::from("another account already has that name"));
        }
    }
    Ok(())
}

/// Turn an account off or on. The store decides whether the switch moves, in the transaction that moves it,
/// so the line says what this command did and nothing that another one did before it.
fn turn(store: &AuthStore, roots: &Roots, name: &str, off: bool, now: i64) -> Result<(), String> {
    let account = found(store, name)?;
    let change = state::Change {
        disabled: Some(off),
        ..state::Change::default()
    };
    match store
        .change_account(
            &account.id,
            &change,
            state::Vouch::Host,
            &by_the_command_line(),
            UnixSeconds::new(now),
        )
        .map_err(|error| error.to_string())?
    {
        state::Changed::Applied { account, switched } => {
            // An admin that is on again can be the one that the setup token waits for.
            if matches!(switched, Some(state::Switched::On { .. })) {
                settle_setup_token(store, roots, now);
            }
            println!("{}", turned(name, &account, switched));
            Ok(())
        }
        state::Changed::Missing => Err(no_such_account(name)),
        state::Changed::LastAdministrator => Err(last_administrator(name)),
        state::Changed::Unproved(_) => Err(unproved()),
        state::Changed::NameTaken => Err(String::from("another account already has that name")),
    }
}

/// The line of an account that went off or on, or that already was as asked. It names the account by the
/// name that it has now, and by `asked` too where a rename landed in between.
fn turned(asked: &str, account: &state::Account, switched: Option<state::Switched>) -> String {
    let name = &account.name;
    let who = who(asked, account);
    match switched {
        None => {
            let state = match account.disabled_at {
                Some(_) => "off",
                None => "on",
            };
            format!("{who} is {state} already, so nothing changed")
        }
        Some(state::Switched::Off { sessions }) => {
            let sessions = sessions_ended(sessions);
            format!(
                "{who} is off now. {sessions}, and the API tokens of the account rest until \
                 `tadoru accounts enable {name}`"
            )
        }
        Some(state::Switched::On { tokens, resting }) => {
            // The host cannot judge a login at the provider.
            let when = match resting {
                0 => "again",
                _ => "while a login at the provider counts",
            };
            let tokens = match tokens {
                0 => String::from("It has no API token that works"),
                1 => format!("1 API token works {when}"),
                many => format!("{many} API tokens work {when}"),
            };
            let password = match account.has_password() {
                true => "",
                false => ". It has no password yet, so nobody can log in to it",
            };
            format!("{who} is on again. {tokens}{password}")
        }
    }
}

/// What no command meets, because the host stands behind each write of one.
fn unproved() -> String {
    String::from("the write asked for a proof of a person, so nothing was written")
}

/// Take the second factor of one account away. The key that seals the second factors stays, because the one of
/// another account can need it.
fn factor_off(store: &AuthStore, name: &str, now: i64) -> Result<(), String> {
    let account = found(store, name)?;
    let removed = store
        .remove_factor(&account.id, &by_the_command_line(), UnixSeconds::new(now))
        .map_err(|error| error.to_string())?;
    match removed {
        state::FactorRemoved::Missing => return Err(no_such_account(name)),
        state::FactorRemoved::Nothing(account) => println!(
            "{} has no second factor, so nothing changed",
            who(name, &account)
        ),
        state::FactorRemoved::Applied { account, sessions } => println!(
            "{} has no second factor now, and no recovery code. {}, and the API tokens stay. A login to the \
             account asks for no second factor",
            who(name, &account),
            sessions_ended(sessions)
        ),
    }
    Ok(())
}

/// The way out where a server holds the state root.
const FACTORS_WAY_OUT: &str = "Stop the server, or let the backup or the restore that holds it end, then run this \
                               command again. To take the second factor of one account away, use `tadoru accounts \
                               totp-off NAME`, which works beside the server";

/// Take the second factor of every account away, and then the key that seals them. The rows go first: a stop
/// between the two leaves a key that seals nothing, and a second run removes it. The other order leaves factors
/// that nothing opens. The key goes only once the log of the store holds no older copy of a row that it opens.
fn every_factor_off(roots: &Roots, now: i64) -> Result<(), String> {
    // The locks of a restore, in its order. With the first one, no server runs and none starts.
    let owner = crate::cli::claim(roots, FACTORS_WAY_OUT)?;
    can_take_the_key(&owner)?;
    let _held = beside_no_restore(roots)?;
    // A backup copies the accounts first and the key later, so this waits for one that copies.
    let state_root = &roots.state.path;
    let _backups = state::prune_lock::PruneLock::take_waiting(state_root, || {
        eprintln!(
            "tadoru accounts: a backup of this state root still copies it, and holds {}. This waits for the \
             backup to finish",
            state_root.join(state::prune_lock::FILE).display()
        );
        held_for_tests();
    })
    .map_err(|error| error.to_string())?;

    let store = AuthStore::open(state_root).map_err(|error| error.to_string())?;
    // Again, because the store opens by its path. In a state root that somebody put there since, no row goes.
    can_take_the_key(&owner)?;
    println!(
        "{}",
        holding(store.factor_holders().map_err(|error| error.to_string())?)
    );
    let removed = store
        .remove_every_factor(&by_the_command_line(), UnixSeconds::new(now))
        .map_err(|error| format!("{error}. Nothing changed, and the key stays"))?;
    if removed.accounts > 0 {
        println!(
            "their second factors and recovery codes are gone. {}, and the API tokens stay",
            sessions_ended(removed.sessions)
        );
    }
    // Also where this run found no row: the run before it can have left the log as it was.
    if let state::LogCut::Pending(reason) = store.cut_log() {
        return Err(log_not_cut(store.path(), &reason));
    }
    held_for_tests();
    let key = key_off(&store, &owner)?;
    if let Some(line) = what_comes_next(removed.accounts, key) {
        println!("{line}");
    }
    Ok(())
}

/// Refuse where the key could not go after the rows. Nothing changed yet.
fn can_take_the_key(owner: &state::owner::Owner) -> Result<(), String> {
    front::secrets::seal_key::removable(owner).map_err(|failed| {
        format!(
            "the key that seals the second factors cannot be removed: {failed}. Nothing changed. {}",
            way_on(&failed)
        )
    })
}

/// What to do about a key that cannot go.
fn way_on(failed: &front::secrets::Failed) -> &'static str {
    use front::secrets::{Cause, Step};

    match (failed.step, failed.cause) {
        (_, Cause::Judged(tadoru_core::SecretFault::DirectoryWrongOwner)) => {
            "Run this command as the user that owns the state root, as in `sudo -u tadoru tadoru accounts \
             totp-off --all`"
        }
        (Step::RootMoved, _) => "Put the state root back at its path, then run this again",
        _ => "Correct that, then run this again",
    }
}

/// The words of a run whose removal stands and whose cut of the log did not end.
fn log_not_cut(store: &Path, reason: &str) -> String {
    format!(
        "no account has a second factor now, but the write-ahead log of {} was not cut ({reason}). It can keep \
         older copies of the second factors, so the key that sealed them stays. Stop the program that reads the \
         file, then run this again",
        store.display()
    )
}

/// What the operator does after a run that removed something. A run that found only the key ends the work of one
/// that stopped, which did not say it.
fn what_comes_next(accounts: usize, key: bool) -> Option<&'static str> {
    (accounts > 0 || key).then_some(
        "start the server, and have each person set up a second factor again. An archive from before this brings \
         the old ones back, so run this again after a restore of one",
    )
}

/// Take the key away that seals the second factors, once no row stands under it. `true` where a key was there.
fn key_off(store: &AuthStore, owner: &state::owner::Owner) -> Result<bool, String> {
    let left = store.factor_holders().map_err(|error| {
        format!("whether a second factor is left could not be read, so the key stays: {error}")
    })?;
    if left > 0 {
        return Err(format!(
            "{}, so the key that seals them stays. Run this again",
            holding(left)
        ));
    }
    let key = front::secrets::seal_key::remove(owner).map_err(|failed| {
        format!(
            "no account has a second factor now, but the key that sealed them can still be there: {failed}. {}",
            way_on(&failed)
        )
    })?;
    println!(
        "{}",
        match key {
            true =>
                "the key that sealed the second factors is gone. The next one that somebody sets up makes a new key",
            false => "no key that seals second factors was there",
        }
    );
    Ok(key)
}

/// How many accounts have something of a second factor.
fn holding(accounts: usize) -> String {
    match accounts {
        0 => String::from("no account has a second factor or a recovery code"),
        1 => String::from("1 account has a second factor or a recovery code"),
        many => format!("{many} accounts have a second factor or a recovery code"),
    }
}

/// How many sessions a change ended.
fn sessions_ended(sessions: usize) -> String {
    match sessions {
        0 => String::from("No session was open"),
        1 => String::from("1 session ended"),
        many => format!("{many} sessions ended"),
    }
}

/// The account by the name that it has now, and by `asked` too where a rename landed in between.
fn who(asked: &str, account: &state::Account) -> String {
    let name = &account.name;
    match name == asked {
        true => name.clone(),
        false => format!("the account that was called {asked} is called {name} now, and it"),
    }
}

fn set_password(store: &AuthStore, name: &str, verifier: &str, now: i64) -> Result<(), String> {
    let account = found(store, name)?;

    // The mark this read, so a password the API replaced in between is not written
    // over. Passing nothing here was safe while this command held the state root to
    // itself, and it stopped being safe when it let go of it: the server could set a
    // password between the read above and the write below, and this would replace it
    // without either side knowing. Found by review.
    match store
        .set_password(
            &account.id,
            verifier,
            Some(state::Stood::Mark(&account.mark)),
            state::Vouch::Host,
            &by_the_command_line(),
            UnixSeconds::new(now),
        )
        .map_err(|error| error.to_string())?
    {
        state::Replaced::Applied { tokens_ended } => {
            println!("{}", password_set(name, tokens_ended));
        }
        state::Replaced::Missing => return Err(no_such_account(name)),
        state::Replaced::Unproved(_) => return Err(unproved()),
        state::Replaced::Moved => {
            return Err(format!(
                "somebody changed the account {name} while this ran, so nothing was \
                 written. Run it again"
            ));
        }
        // Only a change that stands on the current password meets this one, and the command stands on none.
        state::Replaced::FactorOn | state::Replaced::CodeUsed => {
            return Err(format!(
                "the second factor of the account {name} is on, so nothing was written"
            ));
        }
    }
    Ok(())
}

/// The line of a new password: the sessions and the API tokens of the account ended with the old
/// one, and how many tokens that was, so the owner of a script that stops knows why.
fn password_set(name: &str, tokens_ended: usize) -> String {
    let tokens = match tokens_ended {
        0 => String::from("they had no API token"),
        1 => String::from("their 1 API token ended too"),
        many => format!("their {many} API tokens ended too"),
    };
    format!("{name} has a new password. Their sessions ended, and {tokens}")
}

fn remove(store: &AuthStore, name: &str, now: i64) -> Result<(), String> {
    let account = found(store, name)?;
    match store
        .remove_account(
            &account.id,
            state::Vouch::Host,
            &by_the_command_line(),
            UnixSeconds::new(now),
        )
        .map_err(|error| error.to_string())?
    {
        // By the name it had when it went, which is not always the name that was typed:
        // see the note in `change_role`.
        state::Removed::Applied(account) => {
            if account.name == name {
                println!("{name} is gone, with their tokens and their sessions");
            } else {
                println!(
                    "the account that was called {name} is gone, and it was called {} by \
                     then, with its tokens and its sessions",
                    account.name
                );
            }
        }
        state::Removed::Missing => return Err(no_such_account(name)),
        state::Removed::LastAdministrator => return Err(last_administrator(name)),
        state::Removed::Unproved(_) => return Err(unproved()),
    }
    Ok(())
}

/// Who the history says made a change from a shell.
fn by_the_command_line() -> tadoru_core::Acting {
    tadoru_core::Acting::cli(AccountChange::CLI, AccountChange::CLI)
}

/// What to say about an account this command cannot find.
fn no_such_account(name: &str) -> String {
    format!("{name} has no account")
}

/// What to say about the last administrator who can log in.
fn last_administrator(name: &str) -> String {
    format!(
        "{name} is the only account that can change who exists and has a password. \
         Give somebody else that role and a password first"
    )
}

/// The role a label names.
fn role_named(label: &str) -> Result<Role, String> {
    Role::from_label(label)
        .ok_or_else(|| format!("{label:?} is not a role. It is one of {}", Role::labels()))
}

/// The account a name has.
fn found(store: &AuthStore, name: &str) -> Result<state::Account, String> {
    store
        .account_named(name)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("{name} has no account"))
}

/// The password from a file, with the whitespace at the ends taken off.
fn read_password(file: &Path) -> Result<tadoru_core::Secret, String> {
    let text =
        std::fs::read_to_string(file).map_err(|error| format!("{}: {error}", file.display()))?;
    let password = text.trim();
    if password.is_empty() {
        return Err(format!("{} is empty", file.display()));
    }
    // Characters, not bytes, which is what the API counts and what the manual says.
    // `len()` here let three four-byte characters pass a rule about twelve. Found by
    // review.
    let counted = password.chars().count();
    if counted < PASSWORD_LENGTH {
        return Err(format!(
            "that password is {counted} characters, and the shortest this server \
             accepts is {PASSWORD_LENGTH}"
        ));
    }
    Ok(tadoru_core::Secret::new(password))
}

/// The shortest password, which is the API's rule as well.
const PASSWORD_LENGTH: usize = api::routes::PASSWORD_LENGTH;

#[cfg(test)]
#[path = "accounts_tests.rs"]
mod tests;
