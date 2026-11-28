//! `tadoru acme`: the rotation of the account key of the ACME client, with the server stopped.

use super::{Held, Roots, claim, open_made, running_node, stored_proxy_password};
#[cfg(test)]
use super::{after_the_opens, after_the_routes};

/// What an ACME command asks for.
#[derive(Debug, Clone, clap::Subcommand)]
pub enum AcmeCommand {
    /// Replace the key of the account at the ACME authority with a new one.
    ///
    /// It needs the server stopped, because the server's renewal task is the one writer of the
    /// account. It asks the authority of `acme_directory` in the configuration that is running.
    RotateAccountKey,
}

/// Run an ACME command. The one there is needs the server stopped.
pub fn acme(command: AcmeCommand, roots: &Roots) -> std::process::ExitCode {
    let outcome = match command {
        AcmeCommand::RotateAccountKey => rotate_account_key(roots),
    };
    match outcome {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("tadoru acme: {problem}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// What an ACME command says when something holds the state root.
const ACME_WAY_OUT: &str = "Stop the server, run this again, and start the server afterwards. \
                            The server's renewal task writes the account, so the two cannot run \
                            together";

/// Rotate the account key of the authority that the running configuration names, under the
/// state root's lock.
pub(super) fn rotate_account_key(roots: &Roots) -> Result<(), String> {
    let held = Held::open(roots)?;
    held.shown(rotate_held(&held))
}

/// [`rotate_account_key`] over the state root that `held` holds.
fn rotate_held(held: &Held) -> Result<(), String> {
    let roots = &held.roots;
    let _claim = claim(roots, ACME_WAY_OUT)?;
    let manager = open_made(roots)?;
    #[cfg(test)]
    after_the_opens();
    held.verify()?;
    let node = running_node(&manager, roots)?;
    #[cfg(test)]
    after_the_routes();
    let Some(entries) = node.acme() else {
        return Err(String::from(
            "node.toml names no acme_names, so this server has no ACME account to rotate",
        ));
    };
    let trust = crate::trust_store::TrustStore::load();
    // The routes of `node`, the revision that runs and not the checkout, and the password in
    // `secrets/node/`, read under the claim above, so each request of the rotation leaves this
    // machine as a request of the renewal task would.
    let way = acme::client::Way::new(node.routes().clone(), stored_proxy_password(held)?);
    let client = acme::client::Client::new(trust.roots(), crate::RELEASE_VERSION, way);
    let store = acme::store::Store::new(&roots.state.path);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("this needs a runtime to reach the authority: {error}"))?;
    match runtime.block_on(acme::rotate::rotate(&client, &store, entries.directory())) {
        Ok(acme::rotate::Rotated::Rotated { account }) => {
            println!("the account {account} has a new key, and the old one no longer signs for it");
            Ok(())
        }
        Ok(acme::rotate::Rotated::Finished { account }) => {
            println!(
                "a rotation that stopped in the middle had reached the authority. The account \
                 {account} keeps the key it made, and no new one was made"
            );
            Ok(())
        }
        Err(error) => Err(error.to_string()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/acme.rs"]
mod tests;
