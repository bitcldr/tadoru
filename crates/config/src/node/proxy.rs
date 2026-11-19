//! The four settings of the outbound proxy in `node.toml`, read into one [`Routes`]
//! (`11-console-parity/08-outbound-proxy.md`, "The proxy and its user", ADR-346 point 8).
//!
//! The pure rules are in `tadoru_core::route`: the form of the proxy, the normal form of a bypass
//! entry, and the bounds of the user for each kind. This module adds what one file can check: the
//! limit of 64 entries, an empty `outbound_proxy_for` beside a proxy, and each kind once. The routes
//! of the forwarders of `server.toml` need both files, so the read of a set gives them
//! (`cross_file::routed`).

use std::path::Path;

use tadoru_core::{Bypass, BypassProblem, Proxy, RequestKind, Routes};

use crate::error::ConfigError;

/// The most entries of `outbound_proxy_bypass`.
pub(crate) const MOST_BYPASS: usize = 64;

/// The kinds of request that use a proxy where `outbound_proxy_for` is not written: every kind but
/// the forwarders, which are opt-in (decision 337). Many HTTP proxies tunnel to port 443 alone.
pub(crate) const DEFAULT_KINDS: [RequestKind; 3] = [
    RequestKind::Blocklists,
    RequestKind::Acme,
    RequestKind::Updates,
];

/// The routes of the defaults: no proxy, and the kinds of [`DEFAULT_KINDS`].
pub(super) fn default_routes() -> Routes {
    // With no bypass entry, `Routes::new` has nothing to refuse.
    Routes::new(None, DEFAULT_KINDS.to_vec(), Vec::new(), None).unwrap_or_default()
}

/// The four settings as the file writes them.
pub(super) struct Written {
    /// `outbound_proxy`.
    pub(super) proxy: Option<String>,
    /// `outbound_proxy_for`.
    pub(super) kinds: Option<Vec<String>>,
    /// `outbound_proxy_bypass`.
    pub(super) bypass: Option<Vec<String>>,
    /// `outbound_proxy_user`.
    pub(super) user: Option<String>,
}

/// The four settings, read and checked, in the order of the file: the proxy, the kinds, the bypass
/// list and the user. A proxy that is not empty is refused last, until the binary serves it (task
/// 15), so each check before it can be reached.
pub(super) fn routes(file: &Path, raw: Written) -> Result<Routes, ConfigError> {
    let proxy = match raw.proxy.as_deref() {
        None | Some("") => None,
        Some(text) => Some(Proxy::parse(text).map_err(|problem| {
            ConfigError::invalid(file, "outbound_proxy", problem.to_string())
        })?),
    };
    let kinds = match &raw.kinds {
        None => DEFAULT_KINDS.to_vec(),
        Some(words) => kinds(file, words)?,
    };
    let bypass = match &raw.bypass {
        None => Vec::new(),
        Some(entries) => bypass(file, entries)?,
    };
    let user = match raw.user {
        None => None,
        Some(user) => {
            // Without a proxy, the bounds that both kinds share, so a user that fits stays where
            // an operator turns the proxy off for a while.
            let fits = match proxy {
                Some(proxy) => proxy.kind().carries_user(&user),
                None => tadoru_core::route::user_bounds(&user),
            };
            fits.map_err(|misfit| {
                ConfigError::invalid(file, "outbound_proxy_user", misfit.to_string())
            })?;
            Some(user)
        }
    };
    if proxy.is_some() && kinds.is_empty() {
        return Err(ConfigError::invalid(
            file,
            "outbound_proxy_for",
            "is empty, so the proxy carries no request. Name the requests that use it, such as \
             [\"blocklists\", \"acme\", \"updates\"], or leave outbound_proxy empty",
        ));
    }
    if proxy.is_some() && !gate::served() {
        return Err(ConfigError::invalid(
            file,
            "outbound_proxy",
            "is not served yet. This version reads and checks the settings of the proxy, and \
             sends no request through one, so outbound_proxy stays empty for now",
        ));
    }
    Routes::new(proxy, kinds, bypass, user).map_err(|problem| bypass_refused(file, &problem))
}

/// `outbound_proxy_for`: each word once, of the four.
fn kinds(file: &Path, words: &[String]) -> Result<Vec<RequestKind>, ConfigError> {
    let setting = "outbound_proxy_for";
    if words.len() > RequestKind::WORDS.len() {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "holds {} entries, and there are {} kinds of request: {}",
                words.len(),
                RequestKind::WORDS.len(),
                RequestKind::WORDS.join(", ")
            ),
        ));
    }
    let mut kinds = Vec::with_capacity(words.len());
    for word in words {
        let Some(kind) = RequestKind::parse(word) else {
            return Err(ConfigError::invalid(
                file,
                setting,
                format!(
                    "names {word:?}, which is not a kind of request. Write {}, in lower case",
                    RequestKind::WORDS.join(", ")
                ),
            ));
        };
        if kinds.contains(&kind) {
            return Err(ConfigError::invalid(
                file,
                setting,
                format!("names {word} twice. Name each kind once"),
            ));
        }
        kinds.push(kind);
    }
    Ok(kinds)
}

/// `outbound_proxy_bypass`: at most [`MOST_BYPASS`] entries, each in its normal form and once.
fn bypass(file: &Path, entries: &[String]) -> Result<Vec<Bypass>, ConfigError> {
    if entries.len() > MOST_BYPASS {
        return Err(ConfigError::invalid(
            file,
            "outbound_proxy_bypass",
            format!(
                "holds {} entries, and this file carries {MOST_BYPASS}",
                entries.len()
            ),
        ));
    }
    let mut read: Vec<Bypass> = Vec::with_capacity(entries.len());
    for text in entries {
        let entry = Bypass::parse(text).map_err(|problem| bypass_refused(file, &problem))?;
        if read.contains(&entry) {
            return Err(bypass_refused(file, &BypassProblem::NamedTwice(entry)));
        }
        read.push(entry);
    }
    Ok(read)
}

/// The refusal of an entry of `outbound_proxy_bypass`, in the words of `tadoru_core`.
fn bypass_refused(file: &Path, problem: &BypassProblem) -> ConfigError {
    ConfigError::invalid(file, "outbound_proxy_bypass", problem.to_string())
}

/// Whether this build sends requests through a proxy: not before task 15 of
/// `08-outbound-proxy.md`, which deletes this gate with the refusal above. A test of this crate can
/// open the gate on its own thread, so the checks across the files can be tested through every
/// reader of a set with a proxy set. Nothing outside the tests of this crate opens it.
pub(crate) mod gate {
    /// Whether a proxy is served.
    #[cfg(not(test))]
    pub(crate) fn served() -> bool {
        false
    }

    /// Whether a proxy is served: on this thread, inside [`open`] alone.
    #[cfg(test)]
    pub(crate) fn served() -> bool {
        OPEN.with(std::cell::Cell::get)
    }

    #[cfg(test)]
    thread_local! {
        static OPEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Run `body` with the gate open on this thread, and close it after.
    #[cfg(test)]
    pub(crate) fn open<T>(body: impl FnOnce() -> T) -> T {
        OPEN.with(|open| open.set(true));
        let given = body();
        OPEN.with(|open| open.set(false));
        given
    }
}

#[cfg(test)]
mod tests;
