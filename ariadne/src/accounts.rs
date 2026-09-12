//! `ariadne accounts`, and the one-time move off `users.toml`.
//!
//! An account is one row in `auth.sqlite` (ADR-021), so changing one is a store
//! operation and not a configuration change. That is why this does not go through
//! the config write path the way `ariadne config` does.
//!
//! These subcommands need the state root to themselves, which means the server
//! stopped. They are the way back in when nobody can log in, and the everyday way
//! is the API, which works while the server runs.
//!
//! See `docs/03-config-store-and-api/10-auth-tokens.md`.

use std::path::Path;

use ariadne_core::Role;
use config::Roots;
use state::{AccountChange, AuthStore};

/// What `ariadne accounts` can do.
#[derive(Debug, Clone, clap::Subcommand)]
pub enum AccountCommand {
    /// List who has an account, and what they may do.
    List,
    /// Make an account.
    Add {
        /// The name to log in with: lower case letters, digits, and `-` `_` `.`.
        name: String,
        /// `admin`, `operator` or `viewer`.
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
        /// `admin`, `operator` or `viewer`.
        role: String,
    },
    /// Set an account's password, without needing the one being replaced.
    ///
    /// This is the recovery path, and it takes the state root, so the server is
    /// stopped while it runs. Over the API, changing your own password needs the
    /// current one.
    Password {
        name: String,
        /// A file holding the new password.
        #[arg(long, value_name = "PATH")]
        password_file: std::path::PathBuf,
    },
    /// Remove an account, its tokens and its sessions.
    Remove { name: String },
}

/// Run one accounts subcommand.
pub fn run(command: AccountCommand, roots: &Roots, now: i64) -> std::process::ExitCode {
    match with_store(command, roots, now) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("ariadne accounts: {problem}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn with_store(command: AccountCommand, roots: &Roots, now: i64) -> Result<(), String> {
    config::make_roots(roots).map_err(|error| error.to_string())?;
    // The same lock every other writer takes, so this cannot run beside the server
    // (`06-config-cli.md`).
    let _claim = state::Owner::take(&roots.state.path).map_err(|error| {
        format!(
            "{error}\nthis needs the state root to itself. Use the management API \
             while the server runs, or stop the server first"
        )
    })?;
    let store = AuthStore::open(&roots.state.path).map_err(|error| error.to_string())?;

    match command {
        AccountCommand::List => list(&store),
        AccountCommand::Add {
            name,
            role,
            password_file,
            display,
        } => add(
            &store,
            &name,
            &role,
            password_file.as_deref(),
            display.as_deref(),
            now,
        ),
        AccountCommand::Role { name, role } => change_role(&store, &name, &role, now),
        AccountCommand::Password {
            name,
            password_file,
        } => set_password(&store, &name, &password_file, now),
        AccountCommand::Remove { name } => remove(&store, &name, now),
    }
}

fn list(store: &AuthStore) -> Result<(), String> {
    let accounts = store.accounts().map_err(|error| error.to_string())?;
    if accounts.is_empty() {
        println!("nobody has an account. A start writes a setup token for that");
        return Ok(());
    }
    for account in accounts {
        println!(
            "{:<20} {:<9} {}{}",
            account.name,
            account.role.label(),
            if account.can_log_in() {
                "has a password"
            } else {
                "no password yet"
            },
            account
                .display
                .map(|display| format!("  ({display})"))
                .unwrap_or_default()
        );
    }
    Ok(())
}

fn add(
    store: &AuthStore,
    name: &str,
    role: &str,
    password_file: Option<&Path>,
    display: Option<&str>,
    now: i64,
) -> Result<(), String> {
    let role = role_named(role)?;
    ariadne_core::check_name(name).map_err(|error| error.to_string())?;
    if let Some(display) = display {
        ariadne_core::check_display(display).map_err(|error| error.to_string())?;
    }
    // Hashed before anything is written, so a password this build cannot hash does not
    // leave an account behind.
    let verifier = match password_file {
        Some(file) => {
            let password = read_password(file)?;
            Some(
                ariadne_core::hash_password(&password)
                    .map_err(|error| format!("that password could not be hashed: {error}"))?,
            )
        }
        None => None,
    };

    // One call: the account, its password and its history in one transaction.
    store
        .create_account(
            name,
            role,
            display,
            verifier.as_deref(),
            &by_the_command_line(),
            now,
        )
        .map_err(|error| format!("{name} could not be added: {error}"))?;

    match verifier {
        Some(_) => println!("{name} can log in with the {} role", role.label()),
        None => println!(
            "{name} has the {} role and no password yet. Set one with \
             `ariadne accounts password {name} --password-file FILE`",
            role.label()
        ),
    }
    Ok(())
}

fn change_role(store: &AuthStore, name: &str, role: &str, now: i64) -> Result<(), String> {
    let role = role_named(role)?;
    let account = found(store, name)?;

    // One call, which checks inside its transaction that this is not the last
    // administrator who can log in. The server would otherwise have nobody who can
    // change who exists, and the way back is a setup token rather than a file to edit
    // (ADR-021).
    let change = state::Change {
        role: Some(role),
        ..state::Change::default()
    };
    match store
        .change_account(&account.id, &change, &by_the_command_line(), now)
        .map_err(|error| error.to_string())?
    {
        state::Changed::Applied(_) => println!("{name} has the {} role now", role.label()),
        state::Changed::Missing => return Err(no_such_account(name)),
        state::Changed::LastAdministrator => return Err(last_administrator(name)),
        state::Changed::NameTaken => {
            return Err(String::from("another account already has that name"));
        }
    }
    Ok(())
}

fn set_password(store: &AuthStore, name: &str, file: &Path, now: i64) -> Result<(), String> {
    let account = found(store, name)?;
    let password = read_password(file)?;
    let verifier = ariadne_core::hash_password(&password)
        .map_err(|error| format!("that password could not be hashed: {error}"))?;

    // No expected verifier: this is the recovery path, and whoever runs it holds the
    // state root rather than the password. The sessions opened with the old one go with
    // it, in the same transaction.
    match store
        .set_password(&account.id, &verifier, None, &by_the_command_line(), now)
        .map_err(|error| error.to_string())?
    {
        state::Replaced::Applied => {
            println!("{name} has a new password, and their sessions ended");
        }
        state::Replaced::Missing => return Err(no_such_account(name)),
        state::Replaced::Moved => {
            return Err(String::from("that password was changed while this ran"));
        }
    }
    Ok(())
}

fn remove(store: &AuthStore, name: &str, now: i64) -> Result<(), String> {
    let account = found(store, name)?;
    match store
        .remove_account(&account.id, &by_the_command_line(), now)
        .map_err(|error| error.to_string())?
    {
        state::Removed::Applied(_) => {
            println!("{name} is gone, with their tokens and their sessions");
        }
        state::Removed::Missing => return Err(no_such_account(name)),
        state::Removed::LastAdministrator => return Err(last_administrator(name)),
    }
    Ok(())
}

/// Who the history says made a change from a shell.
fn by_the_command_line() -> state::Actor {
    state::Actor::nobody(AccountChange::CLI)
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
fn read_password(file: &Path) -> Result<ariadne_core::Secret, String> {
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
    Ok(ariadne_core::Secret::new(password))
}

/// The shortest password, which is the API's rule as well.
const PASSWORD_LENGTH: usize = api::routes::PASSWORD_LENGTH;
