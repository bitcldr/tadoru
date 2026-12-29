//! Who is calling, and what they are allowed to do.
//!
//! One place, called twice. The guard of the role (`crate::guard::role`) calls it before the
//! handler, after the route matched and before axum reads the path, the query or the body. So a
//! caller who is not allowed gets 401 or 403 and never a 400 about a body they had no right to
//! send. Each handler calls it again in its first lines, so a handler that decided for itself
//! would still have to decide, and its caller is the one it acts for.
//!
//! Two ways in. A program sends `Authorization: Bearer <id>.<secret>`. A browser
//! sends a session cookie and, for anything that changes something, a header
//! carrying the session's forgery token. The difference is not decoration: a
//! browser sends a cookie whether or not the page meant to, so a cookie alone
//! lets another site make a request in this user's name.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tadoru_core::UnixSeconds;

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use state::TokenKind;
use tadoru_core::rights::{Level, Rights, Section, Touched, Word};
use tadoru_core::{Presented, Role, Secret, token_matches};

use crate::ApiState;
use crate::guard::Needs;
use crate::problem::Problem;

#[allow(
    dead_code,
    reason = "the login and the proof take it with the next commits"
)]
pub(crate) mod codes;
pub(crate) mod factor_rule;
mod guessed;
mod reads;
pub(crate) mod rehash;

pub(crate) use factor_rule::Proven;
pub(crate) use guessed::Named;
pub use reads::Reads;
pub(crate) use reads::{read, to_its_end, with_budget};

/// The session cookie of the socket.
///
/// It carries no prefix: a browser on a bridge of plain HTTP refuses a `__Host-` cookie, which needs
/// `Secure`, and the bridge would lose its login.
pub const COOKIE: &str = "tadoru_session";

/// The session cookie of a TCP door, `api_listen` and `console_listen`.
///
/// A browser stores a cookie whose name starts with `__Host-` only with `Secure` and `Path=/` and no
/// `Domain`. So a page of another host name, or of plain HTTP, cannot set it, and a page of another
/// port of the same host cannot set one with a longer path that the browser sends first.
pub const TCP_COOKIE: &str = "__Host-tadoru_session";

/// The name of the session cookie of `door`. Each door reads its own name alone.
#[must_use]
pub const fn cookie_name(door: crate::Door) -> &'static str {
    match door {
        crate::Door::Socket => COOKIE,
        crate::Door::Api | crate::Door::Console => TCP_COOKIE,
    }
}

/// The name of the session cookie of a request whose client is `client`: [`TCP_COOKIE`] where it
/// has one, and [`COOKIE`] where it has none. [`crate::guard::Client`] holds a client on a
/// TCP door alone, and answers 500 on a TCP door with none, so the client tells the door.
fn cookie_name_of(client: Option<IpAddr>) -> &'static str {
    match client {
        Some(_) => TCP_COOKIE,
        None => COOKIE,
    }
}

/// The header a page echoes the session's forgery token in.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// How long a session lasts.
///
/// Eight hours: a working day, and not a browser tab left open for a month.
pub const SESSION_LIFETIME: i64 = 8 * 60 * 60;

/// How long the setup token lasts.
pub const SETUP_LIFETIME: i64 = 24 * 60 * 60;

/// Who is calling.
#[derive(Debug, Clone)]
pub struct Caller {
    /// Which account, by identifier. What a change is recorded against, because a
    /// name can be renamed and the identifier cannot.
    pub id: String,
    /// The name the account has right now, for a message and for the audit row.
    pub name: String,
    /// The role of the account itself, to show it. No check reads it: the rights hold what the role
    /// gives, and what the groups give too.
    pub role: Role,
    /// What this caller can do, read from the store for this request.
    pub rights: Rights,
    /// A moment before the store was asked for `rights`.
    pub read: std::time::Instant,
    /// How they proved it, which decides whether a forgery token is needed.
    pub how: How,
    /// Who they are for the audit: the account or the peer of the socket, the credential that proved
    /// them, by its public identifier, and the address of the client. Nothing decides by it.
    pub acting: tadoru_core::Acting,
    /// What proved them, for a write that asks for it again. The kernel gives none.
    pub proved: Option<state::ProvedBy>,
}

/// What proved the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// A bearer token, which a browser does not send by itself.
    Token,
    /// A session cookie, which a browser does send by itself.
    Session,
    /// The kernel, about a connection on the socket. No account behind it: this is
    /// the uid the server runs as, asking the server to do what it could do offline.
    Local,
}

impl Caller {
    /// The credential that proved this caller, for a write that asks for it again. The kernel gives none.
    pub(crate) fn credential(&self) -> Option<state::AccountCredential> {
        let id = self.acting.credential()?.to_string();
        match self.how {
            How::Token => Some(state::AccountCredential::Token(id)),
            How::Session => Some(state::AccountCredential::Session(id)),
            How::Local => None,
        }
    }

    /// What a write asks again in its own transaction: this account and its credential. `None` for a caller with
    /// no account.
    pub(crate) fn asker(&self) -> Option<state::Asker> {
        Some(state::Asker {
            account: self.id.clone(),
            proved: self.proved.clone()?,
        })
    }

    /// The caller that the kernel names on the socket. It has each right of an operator: enough to
    /// change the configuration and to roll back, and not enough to touch who exists.
    pub(crate) fn local(local: crate::Local) -> Self {
        Self {
            id: local.actor(),
            name: local.actor(),
            role: Role::Operator,
            rights: Rights::of_role(Role::Operator),
            read: std::time::Instant::now(),
            how: How::Local,
            acting: tadoru_core::Acting::socket(local.actor()),
            proved: None,
        }
    }

    /// Refuse unless this caller has what `need` names, and say in the log who lacked what. For a need
    /// of one zone, a right on any zone can pass here, and [`Caller::zone`] then decides for the zone.
    pub(crate) fn has(&self, state: &ApiState, need: Needs) -> Result<(), Problem> {
        let allowed = match need {
            Needs::Open | Needs::Own => true,
            Needs::Admin => self.administers(),
            Needs::Right(section, level) => self.on_section(section, level),
            Needs::Zones => self.views_every_zone() || self.rights.on_a_zone(Level::View),
            Needs::Zone(level) => {
                self.on_section(Section::Zones, level)
                    || self.rights.on_a_zone(level)
                    || self.asks_for_a_zone()
            }
            Needs::OfZone(level) => {
                self.on_section(Section::Zones, level) || self.asks_for_a_zone()
            }
        };
        if allowed {
            hooks::passed(need);
            return Ok(());
        }
        let missing = need.missing();
        self.refused(state, &missing);
        Err(Problem::forbidden(format!(
            "{} does not have {missing}, and this needs it",
            self.name
        )))
    }

    /// Whether this caller has the right on a section that `need` names, with no line in the log.
    pub(crate) fn covers(&self, need: Needs) -> bool {
        matches!(need, Needs::Right(section, level) if self.on_section(section, level))
    }

    fn on_section(&self, section: Section, level: Level) -> bool {
        self.rights.allows(&Touched::Section(section, level))
    }

    /// Whether no zone is hidden from this caller.
    pub(crate) fn views_every_zone(&self) -> bool {
        self.on_section(Section::Zones, Level::View)
    }

    /// Whether some zones are hidden from this caller and some are not. Then the guard cannot refuse for
    /// a level alone: a hidden zone has to answer as one that is not there.
    fn asks_for_a_zone(&self) -> bool {
        !self.views_every_zone() && self.rights.on_a_zone(Level::View)
    }

    /// Whether this caller can view each part of the configuration that has a file, so nothing of the
    /// history is hidden from it.
    pub(crate) fn views_every_file(&self) -> bool {
        let mut parts = config::command::parts::WITH_FILES.into_iter();
        parts.all(|section| self.on_section(section, Level::View))
    }

    /// The answer of `error` for this caller: its words, where the caller can view each part that they
    /// can come from, and else fixed words of the same status and type.
    pub(crate) fn told(&self, state: &ApiState, error: &config::CommandError) -> Problem {
        match self.hears(state, error) {
            true => Problem::in_full(error),
            false => {
                // Nothing else keeps why the ledger failed.
                if let config::CommandError::Storage(failed) = error {
                    self.reason(failed);
                }
                Problem::withheld(error)
            }
        }
    }

    /// [`Caller::told`], with the line of a right that was missing in the log.
    pub(crate) fn heard_and_told(&self, state: &ApiState, error: &config::CommandError) -> Problem {
        self.heard(state, error);
        self.told(state, error)
    }

    /// [`Caller::told`], in the words that `refine` gives `error` where the caller can read them.
    pub(crate) fn told_in(
        &self,
        state: &ApiState,
        error: &config::CommandError,
        refine: crate::routes::Refinement,
    ) -> Problem {
        let own = self.hears(state, error).then(|| refine(error)).flatten();
        own.unwrap_or_else(|| self.told(state, error))
    }

    /// The words of `error`, a failure of this server that an answer quotes: the whole of it for who can
    /// view each part of the configuration, because it can name a file of any part. The log keeps it for
    /// the others.
    pub(crate) fn reason(&self, error: &dyn std::fmt::Display) -> String {
        let words = error.to_string();
        if self.views_every_file() {
            return words;
        }
        tracing::warn!(
            error = words.as_str(),
            "a request failed, and its account cannot read why"
        );
        String::from("the log of the server has the reason")
    }

    /// Whether this caller can read the words of `error`. A route that gives a refusal words of its own
    /// asks it first. Each error is named, so a new one says here what its words can hold.
    pub(crate) fn hears(&self, state: &ApiState, error: &config::CommandError) -> bool {
        use config::CommandError as Refused;
        use settings::error::Reads;
        if self.views_every_file() {
            return true;
        }
        match error {
            Refused::Invalid(inner) | Refused::ZoneState(inner) => match inner.reads {
                Reads::File => self.views_file(state, &inner.file),
                Reads::Groups => {
                    self.on_section(Section::Clients, Level::View)
                        && self.on_section(Section::Blocking, Level::View)
                }
                // A rule with a name of its own is about the zone of its file.
                Reads::Unknown => inner.rule.is_some() && self.views_file(state, &inner.file),
            },
            Refused::Frozen(inner) | Refused::Exists(inner) | Refused::Missing(inner) => {
                self.views_file(state, &inner.file)
            }
            // The words that stand in place of a reason that the server no longer keeps name nothing.
            Refused::AlreadyFailed { problem, .. } => problem == state::REASON_GONE,
            Refused::NotSettled { .. }
            | Refused::Busy
            | Refused::Storage(_)
            | Refused::Downgrade { .. } => false,
            // Fixed words, a revision, or the id of the command of this caller.
            Refused::Moved { .. }
            | Refused::NotAllowed { .. }
            | Refused::TooLate
            | Refused::NotFit { .. }
            | Refused::Stale { .. }
            | Refused::AlreadyApplied(_)
            | Refused::Unfinished { .. }
            | Refused::NotARevision { .. }
            | Refused::Stopping => true,
        }
    }

    /// The warnings of `list` that this caller can read: those about a file that it can view, whose words
    /// come from no part that it cannot view. A warning about a file outside the directory of a zone can
    /// name a zone, so it takes the right to view each of them, unless it is one of the exposures of the
    /// node. The entry that counts the rest stays, with no count, so the caller knows that the list was
    /// cut.
    pub(crate) fn warned(
        &self,
        state: &ApiState,
        list: Vec<settings::revision_warnings::RevisionWarning>,
    ) -> Vec<settings::revision_warnings::RevisionWarning> {
        use settings::revision_warnings::{RevisionWarning, WarningCode};
        if self.views_every_file() {
            return list;
        }
        let snapshot = state.live.snapshot();
        // A member takes rules and targets from the secondary catalog zone that made it, so a warning
        // about it can hold values of that zone.
        let sees_the_catalog = |file: &std::path::Path| {
            let id = file.components().nth(1).map(|id| id.as_os_str());
            let zone = snapshot
                .zones
                .iter()
                .find(|zone| id == Some(zone.id().as_str().as_ref()));
            zone.and_then(|zone| zone.overrides().consumer())
                .is_none_or(|made| self.sees(&snapshot, made.catalog()))
        };
        let shown = |warning: RevisionWarning| {
            if warning.code == WarningCode::More {
                return Some(RevisionWarning {
                    detail: String::from("the list of the warnings of this server was cut"),
                    ..warning
                });
            }
            let of_a_zone = warning.file.starts_with(tadoru_core::zone_folder::DIR);
            let of_the_node = matches!(
                warning.code,
                WarningCode::ExposurePrivateRange
                    | WarningCode::ExposureOpenRecursion
                    | WarningCode::ExposureOpenBypass
            );
            let mut beside = warning.code.reads_beside().iter();
            let reads = self.views_file(state, &warning.file)
                && beside.all(|section| self.on_section(*section, Level::View))
                && (of_a_zone || of_the_node || self.views_every_zone())
                && (!of_a_zone || sees_the_catalog(&warning.file));
            reads.then_some(warning)
        };
        list.into_iter().filter_map(shown).collect()
    }

    /// Whether this caller can view the part that `file` belongs to: one zone of the revision that runs,
    /// or a section. A file that belongs to no part is one that the caller cannot view.
    fn views_file(&self, state: &ApiState, file: &std::path::Path) -> bool {
        let root = &state.config.roots().config.path;
        let file = file.strip_prefix(root).unwrap_or(file);
        // The refusal of a zone can name its directory.
        let mut names = file.components().map(std::path::Component::as_os_str);
        if names.next() == Some(tadoru_core::zone_folder::DIR.as_ref()) {
            let id = names.next().and_then(std::ffi::OsStr::to_str);
            let id = id.and_then(|id| zone::ZoneId::new(id).ok());
            return id.is_some_and(|id| self.sees(&state.live.snapshot(), &id));
        }
        config::command::parts::section_of(file)
            .is_some_and(|section| self.on_section(section, Level::View))
    }

    /// The words for `reason`, why a zone that this caller views is not served as usual. Where the zone
    /// waits for an earlier change, `waits`, or such a change holds every zone, the reason can name a
    /// change of a zone that is hidden from the caller, so it is fixed words. So is the reason of a stop
    /// that names the key file of any zone.
    pub(crate) fn state_reason(&self, state: &ApiState, waits: bool, reason: String) -> String {
        if self.views_every_zone() {
            return reason;
        }
        if waits || state.config.zones().held_whole() {
            return String::from(
                "an earlier change has not settled, so the zone takes no change until the server \
                 settles it. An account that can view every zone reads which one",
            );
        }
        config::SigningStop::in_place_of(&reason).map_or(reason, String::from)
    }

    /// Whether this caller can view the zone `id` of `snapshot`.
    pub(crate) fn sees(&self, snapshot: &settings::Snapshot, id: &zone::ZoneId) -> bool {
        self.views_every_zone()
            || config::apex_in(snapshot, id)
                .is_some_and(|apex| self.rights.allows(&Touched::Zone(apex, Level::View)))
    }

    /// Whether this caller can view a zone with the name `apex`.
    pub(crate) fn views_name(&self, apex: &dns_proto::Name<'static>) -> bool {
        self.views_every_zone()
            || self
                .rights
                .allows(&Touched::Zone(apex.clone(), Level::View))
    }

    /// Whether this caller has what `need` names for the zone `id` of a path. A zone that the caller
    /// cannot view answers as one that is not there, to the byte. Where the caller can view it, the
    /// refusal says which right is missing.
    ///
    /// Each route of one zone asks it before it looks at anything that depends on the zone: the kind,
    /// the state, the key, the tag and the body. A caller with the right on the section is asked for
    /// nothing here, so the route answers them as ever.
    pub(crate) fn zone(
        &self,
        state: &ApiState,
        id: &zone::ZoneId,
        need: Needs,
    ) -> Result<(), Problem> {
        let (level, on_the_zone) = match need {
            Needs::Zone(level) => (level, true),
            Needs::OfZone(level) => (level, false),
            // Another need says nothing of one zone, and `has` answered it.
            other => return self.has(state, other),
        };
        if self.on_section(Section::Zones, level) {
            return Ok(());
        }
        let Some(view) = state.config.zones().zone_view() else {
            return Err(Problem::unavailable(
                "the state of the zones is not published yet",
            ));
        };
        self.zone_in(state, &view.snapshot, id, (level, on_the_zone))
    }

    /// [`Caller::zone`] for `snapshot`, which a route takes its answer from: the zone can have got
    /// another name since the first question. `on_the_zone` says whether a right on the zone is enough.
    pub(crate) fn zone_in(
        &self,
        state: &ApiState,
        snapshot: &settings::Snapshot,
        id: &zone::ZoneId,
        (level, on_the_zone): (Level, bool),
    ) -> Result<(), Problem> {
        let section = Touched::Section(Section::Zones, level);
        if self.rights.allows(&section) {
            return Ok(());
        }
        let missing = match config::apex_in(snapshot, id) {
            Some(apex) if self.sees(snapshot, id) => {
                let own = Touched::Zone(apex, level);
                if on_the_zone && self.rights.allows(&own) {
                    return Ok(());
                }
                match on_the_zone {
                    true => own,
                    false => section,
                }
            }
            None if self.views_every_zone() => section,
            _ => {
                self.refused_hidden(state, id);
                return Err(crate::zones::absent(id));
            }
        };
        self.lacked(state, &missing);
        Err(Problem::withheld(&config::CommandError::NotAllowed {
            missing,
        }))
    }

    /// Whether this caller has the role `admin`, of its own or from a group. The word of the kernel
    /// does not.
    pub(crate) fn administers(&self) -> bool {
        self.rights
            .allows(&Touched::AdminOnly { needs: Word::Role })
    }

    /// On whose word a command of this caller changes the server: the word of the kernel, or the
    /// account with the rights that it has at this request. The applier asks it for each thing that
    /// the command touches. The one place of this crate that makes a word.
    pub(crate) fn authority(&self) -> config::Authority {
        match self.how {
            How::Local => config::Authority::Socket,
            How::Token | How::Session => config::Authority::Account {
                rights: self.rights.clone(),
                word: Word::Role,
                read: self.read,
            },
        }
    }

    /// Who asks and on whose word, for a change that makes its own command.
    pub(crate) fn by(&self) -> config::By {
        // By name. The audit trail says which identity made a change.
        let origin = config::ChangeOrigin::Api {
            user: self.name.clone(),
        };
        (origin, self.authority(), self.acting.clone())
    }

    /// The command `id` of this caller.
    pub(crate) fn command(
        &self,
        id: config::CommandId,
        revision: Option<config::Against>,
        payload: config::Payload,
    ) -> config::Command {
        let (origin, authority, acting) = self.by();
        config::Command {
            id,
            origin,
            authority,
            acting,
            revision,
            payload,
        }
    }

    /// Say in the log what this caller lacked, where `error` is a refusal of the applier for a missing
    /// right. The line has the name of the zone, which the answer does not.
    pub(crate) fn heard(&self, state: &ApiState, error: &config::CommandError) {
        if let config::CommandError::NotAllowed { missing } = error {
            self.lacked(state, missing);
        }
    }

    /// The answer of `error`, which a step after [`Caller::zone`] gave for the zone `id` of a path. The
    /// zone can have another name by then, so where a right was missing, the caller is asked for the zone
    /// that has the id now, and hears of a hidden one what it hears of one that is not there.
    pub(crate) fn refusal(
        &self,
        state: &ApiState,
        id: &zone::ZoneId,
        error: &config::CommandError,
    ) -> Problem {
        if !matches!(error, config::CommandError::NotAllowed { .. }) {
            return self.told(state, error);
        }
        self.heard(state, error);
        match self.zone(state, id, Needs::Zone(Level::Modify)) {
            Ok(()) => self.told(state, error),
            Err(refused) => refused,
        }
    }

    /// Whether this caller can change the records or the state of zone `id` as `snapshot` holds it, and
    /// where not, the refusal, with its line in the log. A route asks it for the snapshot that its answer
    /// comes from, before the answer says anything of the zone.
    pub(crate) fn may_change(
        &self,
        state: &ApiState,
        snapshot: &settings::Snapshot,
        id: &zone::ZoneId,
    ) -> Result<(), config::CommandError> {
        config::ask_in(snapshot, &self.by(), id).inspect_err(|error| self.heard(state, error))
    }

    /// Whether this caller can change every zone, for a change of one zone that a right on it does not
    /// cover. The refusal has its line in the log.
    pub(crate) fn may_change_zones(&self, state: &ApiState) -> Result<(), config::CommandError> {
        let missing = Touched::Section(Section::Zones, Level::Modify);
        match self.authority().allows(&missing) {
            true => Ok(()),
            false => {
                let error = config::CommandError::NotAllowed { missing };
                self.heard(state, &error);
                Err(error)
            }
        }
    }

    /// Say in the log that this caller asked for a zone that it cannot view, or that is not there. The
    /// words are fixed, so an account that tries many ids has one line in a minute, with the first id.
    fn refused_hidden(&self, state: &ApiState, id: &zone::ZoneId) {
        let refusals = &state.attempts.refusals;
        refusals.say(self, "the right `view` on a zone", Some(id.as_str()));
    }

    /// Say in the log that this caller lacks a right on `missing`.
    pub(crate) fn lacked(&self, state: &ApiState, missing: &Touched) {
        let words = match missing {
            Touched::Section(section, level) => {
                format!("the right `{}` on `{}`", level.label(), section.label())
            }
            Touched::Zone(apex, level) => {
                format!("the right `{}` on the zone {apex}", level.label())
            }
            Touched::AdminOnly { needs } => String::from(match needs {
                Word::Role => "the role `admin`, for a setting",
                Word::Proof => "the role `admin` and a fresh proof, for a setting",
                Word::ProofByPhone => {
                    "the role `admin` and a fresh proof with a code of the phone, for a setting"
                }
            }),
        };
        self.refused(state, &words);
    }

    /// Say in the log that this caller was refused for `missing`, which is fixed words and nothing of
    /// a request.
    pub(crate) fn refused(&self, state: &ApiState, missing: &str) {
        state.attempts.refusals.say(self, missing, None);
    }

    /// Say in the log that this caller asked for a change that needs a proof of the person, and gave none.
    pub(crate) fn gave_no_proof(&self, state: &ApiState) {
        state.attempts.refusals.unproved(self);
    }
}

/// The local caller on this connection, when the accept loop accepted one.
///
/// Only the accept loop of the socket inserts it, so it is a fact of the socket's door alone. The
/// guard of the role reads the door as well, and a TCP door must never insert it. The loop inserts
/// it only into a request that [`kernels_word_counts`] passes, so a request that a browser can
/// have sent holds `None` here, in the guard and in every handler alike.
///
/// An extractor rather than an argument threaded through the router, because the
/// decision belongs to one connection and not to the process. It cannot fail: a
/// request that arrived without one holds `None`, which is every request over a
/// listener that is not this crate's socket and every request a test builds.
#[derive(Debug, Clone, Copy)]
pub struct FromSocket(pub Option<crate::Local>);

/// The host names that a request on the socket may name and keep the kernel's word. Each may
/// carry a port.
const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// Whether the kernel's word on the socket counts for this request: whether it is a request that
/// no browser can have sent.
///
/// The kernel names the uid on the other end of the socket. A bridge from a TCP port to the
/// socket, such as `socat`, connects as the uid that runs it, so without this every page of a
/// browser on the machine would reach the socket with that word. Three rules, and each must hold:
///
/// - No `Origin`, whatever its value, `null` too. A browser sends it on each request that is not a
///   GET or a HEAD, and on a read of `fetch` from another origin, and a page cannot remove it.
/// - No header whose name starts with `Sec-Fetch-`. A browser sends them to `localhost`,
///   `127.0.0.1` and `[::1]`, so they mark a read of a page that sends no `Origin`.
/// - The host that the request names is absent, or one of [`LOOPBACK_HOSTS`], with or without a
///   port. A page that makes its own name resolve to `127.0.0.1` reaches the bridge from its own
///   origin, so its reads carry neither header, but its `Host` is its own name. The host is read
///   from the `Host` header, and from the authority of a target in absolute form, which HTTP reads
///   in place of `Host`. Each that is there must pass, and two `Host` headers fail.
///
/// The command line sends `Host: localhost`, the target `http://localhost/...`, and neither
/// header, so it keeps the word with nothing new to send. A request that fails is judged as any
/// request with no kernel's word: by its credential, or as an anonymous caller. So a bridge must
/// pass `Host` on as the browser sent it: one that rewrites it to `localhost` hides a page that
/// rebinds its name.
pub(crate) fn kernels_word_counts(uri: &axum::http::Uri, headers: &HeaderMap) -> bool {
    if headers.contains_key(header::ORIGIN) {
        return false;
    }
    if headers
        .keys()
        .any(|name| name.as_str().starts_with("sec-fetch-"))
    {
        return false;
    }
    let mut hosts = headers.get_all(header::HOST).iter();
    let host = match (hosts.next(), hosts.next()) {
        (None, _) => true,
        (Some(host), None) => host.to_str().is_ok_and(loopback_host),
        (Some(_), Some(_)) => false,
    };
    host && uri
        .authority()
        .is_none_or(|authority| loopback_host(authority.as_str()))
}

/// Whether `host` is one of [`LOOPBACK_HOSTS`], in any case, alone or with `:` and a port of
/// digits. An empty port counts as no port, as a URI allows. Anything else fails: a trailing dot,
/// user information, another address of the loopback range, or another spelling of `::1`.
fn loopback_host(host: &str) -> bool {
    LOOPBACK_HOSTS.iter().any(|name| {
        let named = host
            .get(..name.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(name));
        let port = host.get(name.len()..).is_some_and(|rest| {
            rest.is_empty()
                || rest
                    .strip_prefix(':')
                    .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
        });
        named && port
    })
}

/// The uid of the caller on this connection, trusted for nothing.
///
/// [`FromSocket`] answers with a decision, and this answers with the kernel's word. Only
/// the failed-attempt limiter reads it: it has to tell two callers apart without acting
/// for either of them.
#[derive(Debug, Clone, Copy)]
pub struct FromPeer(pub Option<crate::Peer>);

impl<S> axum::extract::FromRequestParts<S> for FromPeer
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.extensions.get::<crate::Peer>().copied()))
    }
}

impl<S> axum::extract::FromRequestParts<S> for FromSocket
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        // The kernel's word counts on the socket alone. A request of a TCP door, or of no door,
        // never carries it, whatever its extensions hold, so a handler that a guard does not
        // cover still refuses an anonymous caller there. Review found the handler trusting the
        // extension on any door.
        let socket = parts.extensions.get::<crate::Door>() == Some(&crate::Door::Socket);
        Ok(Self(
            parts
                .extensions
                .get::<crate::Local>()
                .copied()
                .filter(|_| socket),
        ))
    }
}

/// Who is calling, when a change to the configuration may come from the socket.
///
/// A credential wins over the kernel's word. Somebody who sends a token means to act
/// as that account, and answering as `uid:998` instead would put the wrong name in the
/// audit row. So this only looks at the connection when no credential arrived at all.
///
/// The role is `operator`: enough to change the configuration and to roll back, and
/// not enough to touch who exists. The command line has `tadoru accounts` for that,
/// which writes the accounts directly. Making this an administrator would hand every
/// local process in the service uid the accounts as well, for no workflow that needs
/// it.
pub async fn writer_or_socket(
    state: &ApiState,
    headers: &HeaderMap,
    local: FromSocket,
    client: crate::guard::Client,
    need: Needs,
    now: impl Fn() -> i64,
) -> Result<Caller, Problem> {
    match local.0 {
        Some(local) if !presented(crate::Door::Socket, headers) => {
            asked(client, need)?;
            let caller = Caller::local(local);
            caller.has(state, need)?;
            Ok(caller)
        }
        _ => writer(state, headers, client, need, now).await,
    }
}

/// Who is calling, for a read that may come from the socket.
pub async fn reader_or_socket(
    state: &ApiState,
    headers: &HeaderMap,
    local: FromSocket,
    client: crate::guard::Client,
    need: Needs,
    now: impl Fn() -> i64,
) -> Result<Caller, Problem> {
    match local.0 {
        Some(local) if !presented(crate::Door::Socket, headers) => {
            asked(client, need)?;
            let caller = Caller::local(local);
            caller.has(state, need)?;
            Ok(caller)
        }
        _ => reader(state, headers, client, need, now).await,
    }
}

/// Whether this request carries a credential at all, readable or not.
///
/// The header being there is the caller's intent. A token this build cannot parse is a
/// token somebody meant to use, and answering as `uid:998` instead would act as the
/// wrong identity and record the wrong actor. So a malformed credential is refused by
/// the credential path rather than passed over. Found by review.
///
/// Every `Cookie` header counts, as [`cookie`] reads every one, and the name of the session
/// cookie of `door` is matched whole, as there. A header that is not text counts too: it can hold
/// the session, and the credential path then refuses it. Review found a session in a second
/// `Cookie` header passed over for the kernel's word. The session cookie of another door is no
/// credential here, as it is none for [`cookie`].
pub(crate) fn presented(door: crate::Door, headers: &HeaderMap) -> bool {
    headers.contains_key(axum::http::header::AUTHORIZATION) || carries_session(door, headers)
}

/// Whether this request carries a session cookie, live, dead or unreadable.
///
/// The name with no `=` counts too: a session cookie with no value is a credential that arrived,
/// and the credential path refuses it. Review found it passed over. It reads the header as bytes,
/// as [`cookie`] does, so another cookie with a byte that is not ASCII neither hides the session
/// nor stands for one. Found by review.
pub fn carries_session(door: crate::Door, headers: &HeaderMap) -> bool {
    session_values(cookie_name(door), headers).next().is_some()
}

/// The value of each cookie named `name` in the `Cookie` headers, as bytes, in order. A cookie
/// with no `=` has an empty value.
fn session_values<'a>(name: &'a str, headers: &'a HeaderMap) -> impl Iterator<Item = &'a [u8]> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b';'))
        .filter_map(|pair| {
            let (named, value) = match pair.iter().position(|byte| *byte == b'=') {
                Some(at) => (&pair[..at], &pair[at + 1..]),
                None => (pair, &pair[pair.len()..]),
            };
            (named.trim_ascii() == name.as_bytes()).then_some(value.trim_ascii())
        })
}

/// Whether the credential that this request is judged by is its session cookie: it carries one,
/// and no bearer token that reads as one, which `caller` would judge first. An `Authorization`
/// header that is not a bearer token is not in front of the cookie, because `caller` passes over
/// it to the cookie as well.
pub fn judged_by_session(door: crate::Door, headers: &HeaderMap) -> bool {
    bearer(headers).is_none() && carries_session(door, headers)
}

/// Who is calling, for a request that reads. A failure counts under `client` as well, which a
/// handler takes from its request even after the guard let it in: the credential can end while
/// the body arrives. Found by review.
///
/// The store is read on a blocking thread, within the budget of the request, because a write or
/// a cut of its log can hold it for seconds, and a worker that waits for it holds DNS too.
/// `now` is the clock, read after the read of the credential.
pub async fn reader(
    state: &ApiState,
    headers: &HeaderMap,
    client: crate::guard::Client,
    need: Needs,
    now: impl Fn() -> i64,
) -> Result<Caller, Problem> {
    asked(client, need)?;
    let caller = caller(state, headers, client, now, Changes::No).await?;
    caller.has(state, need)?;
    Ok(caller)
}

/// Who is calling, for a request that changes something.
///
/// Two things follow from changing something: a session has to echo its forgery
/// token, and the caller has to have what `need` names. Both are here rather than in
/// each handler, because a handler that forgets one of them looks exactly like a
/// handler that does not need it. A change of one's own credentials needs [`Needs::Own`], so a
/// person with no right at all can still log out.
pub async fn writer(
    state: &ApiState,
    headers: &HeaderMap,
    client: crate::guard::Client,
    need: Needs,
    now: impl Fn() -> i64,
) -> Result<Caller, Problem> {
    asked(client, need)?;
    let caller = caller(state, headers, client, now, Changes::Yes).await?;
    caller.has(state, need)?;
    Ok(caller)
}

/// Refuse where the row of the route needs something else than `need`, which the handler asks for: the
/// guard let the request in for another right than the one that the handler means. It is a fault of
/// the table or of the handler, so nobody passes.
fn asked(client: crate::guard::Client, need: Needs) -> Result<(), Problem> {
    match client.1 {
        Some(row) if row != need => {
            tracing::error!(
                row = row.missing(),
                handler = need.missing(),
                "a route asks for one right and its handler for another, so the request is refused"
            );
            Err(Problem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "The request could not be checked",
                "the server asks for two different rights on this route, which is a fault of the \
                 server",
            ))
        }
        _ => Ok(()),
    }
}

/// The word of the kernel on the socket for a change that is else of an admin alone: the need of the row
/// is compared, as [`reader`] and [`writer`] compare it, and nothing of an account is asked.
pub(crate) fn kernel_for_admin(client: crate::guard::Client) -> Result<(), Problem> {
    asked(client, Needs::Admin)?;
    hooks::passed(Needs::Admin);
    Ok(())
}

/// The needs that a check let pass on this thread, for the walk of the routes in the tests.
#[cfg(test)]
pub(crate) mod hooks {
    use crate::guard::Needs;

    thread_local! {
        static PASSED: std::cell::RefCell<Vec<Needs>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    pub(crate) fn passed(need: Needs) {
        PASSED.with_borrow_mut(|passed| passed.push(need));
    }

    pub(crate) fn forget() {
        PASSED.with_borrow_mut(Vec::clear);
    }

    pub(crate) fn since() -> Vec<Needs> {
        PASSED.with_borrow(Clone::clone)
    }
}

/// Outside the tests, nothing keeps what a check let pass.
#[cfg(not(test))]
pub(crate) mod hooks {
    #[inline(always)]
    pub(crate) fn passed(_: crate::guard::Needs) {}
}

/// Whether the request being authenticated changes something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Changes {
    Yes,
    No,
}

/// Who is calling, proved from the headers. A failure counts under the keys of its credential and
/// of the address of `client`, the client of a TCP door (`guard::Remote`), or of none on the socket. A session
/// that has to turn a second factor on first passes only where the row of the request says so.
async fn caller(
    state: &ApiState,
    headers: &HeaderMap,
    client: crate::guard::Client,
    now: impl Fn() -> i64,
    changes: Changes,
) -> Result<Caller, Problem> {
    prove(state, headers, client.0, now, changes)
        .await?
        .through(state, client.2)
        .map(|(caller, _)| caller)
}

/// The session of a cookie, for `GET /api/session`. It has no `Debug`, because it holds the forgery token.
pub struct CurrentSession {
    pub caller: Caller,
    pub session: state::Session,
    /// Whether the server asks for a second factor and the account has none. The caller then has no right.
    pub must_enroll: bool,
}

/// Who is calling, for `GET /api/session`: the caller of a session cookie and the row of its
/// session, read once. It proves the caller as [`reader`] does, so a failure counts the same. A
/// bearer token that proves somebody is 400, as for `DELETE /api/session`: it has no session to
/// read back. The session is not touched, so the read does not move its end.
pub async fn current_session(
    state: &ApiState,
    headers: &HeaderMap,
    client: crate::guard::Client,
    now: impl Fn() -> i64,
) -> Result<CurrentSession, Problem> {
    asked(client, Needs::Own)?;
    let proven = prove(state, headers, client.0, now, Changes::No).await?;
    let must_enroll = matches!(proven, Proven::MustEnroll(..));
    match proven.through(state, client.2)? {
        (caller, Some(session)) => {
            caller.has(state, Needs::Own)?;
            Ok(CurrentSession {
                caller,
                session,
                must_enroll,
            })
        }
        (_, None) => Err(not_a_session()),
    }
}

/// Who is calling for a change of the own session, with its forgery token, and the row of the session as this
/// request proved it. An API token is refused.
pub(crate) async fn changing_session(
    state: &ApiState,
    headers: &HeaderMap,
    client: crate::guard::Client,
    now: impl Fn() -> i64,
) -> Result<(Caller, state::Session), Problem> {
    asked(client, Needs::Own)?;
    let (caller, session) = prove(state, headers, client.0, now, Changes::Yes)
        .await?
        .through(state, client.2)?;
    caller.has(state, Needs::Own)?;
    crate::routes::session_alone(&caller)?;
    Ok((caller, session.ok_or_else(not_a_session)?))
}

/// The 400 of a route for a session cookie that a bearer token called.
pub(crate) fn not_a_session() -> Problem {
    Problem::bad_request("this is for a session cookie, and you sent a token")
}

/// Who is calling, and the row of the session where a session cookie proved them, with each read
/// of the store on a blocking thread, within the budget of the request.
///
/// It keeps the order of the proof: the credential, its verdict and the forgery token, then the
/// account. So a wrong secret or a missing forgery token never meets the read of the account.
/// `now` is read after the read of the credential, so a credential that ends while its read waits
/// is refused, and again after the read of the account, so a session that ends during that read is
/// refused too. The keys of the address are reserved before the read, and the key of the identifier
/// is checked before it and reserved after it, with the verdict ([`token_of`]). A read that runs
/// out of the budget answers 503 `accounts-busy` and counts nothing.
///
/// Whether the server asks the account for a second factor is judged here too, after the read of the account and
/// with the setting of that moment. So each request of a session gets the answer of now.
pub(crate) async fn prove(
    state: &ApiState,
    headers: &HeaderMap,
    address: Option<std::net::IpAddr>,
    now: impl Fn() -> i64,
    changes: Changes,
) -> Result<Proven, Problem> {
    // The session cookies first, so two of them are refused beside a bearer token too, before any
    // read of the store. The guard refuses them before this on every route.
    let session = cookie(cookie_name_of(address), headers)?;
    let proof = if let Some(presented) = bearer(headers) {
        let (account, expires_at) = token_of(state, &presented, address, &now).await?;
        Proof::Token {
            account,
            id: presented.id,
            expires_at,
        }
    } else if let Some(presented) = session {
        Proof::Session(session_of(state, &presented, headers, address, &now, changes).await?)
    } else {
        return Err(no_credentials());
    };
    let id = proof.account().to_string();
    let asked = id.clone();
    let proved = proof.proved_by();
    let before = std::time::Instant::now();
    // The time that a login from outside is judged by. The read waits a few seconds at most, and the login counts for days.
    let at = UnixSeconds::new(now());
    let behind = match read(state, move |store| store.rights_behind(&asked, &proved, at)).await? {
        Ok(behind) => behind,
        Err(error) => return Err(rights_unread(state, &id, &error)),
    };
    // The read of the account can wait too, and a session or a token can end while it does.
    let now = UnixSeconds::new(now());
    match &proof {
        Proof::Session(session) if !session.usable_at(now) => return Err(no_session()),
        Proof::Token {
            expires_at: Some(end),
            ..
        } if *end <= now => return Err(unknown_token()),
        _ => {}
    }
    // The credential proved its caller, also where the guard then refuses for a right.
    let credential = proof.credential();
    let answer = answered(state, proof, behind, before, address)?;
    state.auth.note_use(credential, now);
    Ok(answer)
}

/// The answer where the account or what gives it a right does not read. It has no word of the store,
/// which names a group and the text of its row, because the caller has no right to see them.
/// Each request of the account comes here, so the log has one line a minute for it.
pub(crate) fn rights_unread(state: &ApiState, account: &str, error: &state::StoreError) -> Problem {
    if let Some(left_out) = state
        .attempts
        .refusals
        .place(account, "its rights do not read")
    {
        // An operator reads the log and does not see the groups, so the text of the row stays out. Its
        // place is what a person needs to mend it.
        // Any other error can hold the words of the store about a query, so its line says that alone.
        let (table, row) = match error {
            state::StoreError::Unreadable { table, id, .. } => (*table, id.as_str()),
            _ => ("the state file", "the store gave no answer"),
        };
        tracing::error!(
            account,
            table,
            row,
            left_out,
            "the rights of an account do not read, so its request is refused. If it is in too many groups, an old link \
             to a login provider can be the cause, and the removal of the link is the way out"
        );
    }
    unread_account()
}

/// The answer where what an account can do does not read. The log has the cause.
fn unread_account() -> Problem {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage",
        "The account could not be read",
        "the server cannot read what this account can do. The log of the server says why",
    )
}

/// The answer to a right token whose account waits for a login at the provider. A script can ask all day, so the log
/// has one line a minute for each account.
fn token_rests(state: &ApiState, account: &str) -> Problem {
    if let Some(left_out) = state.attempts.refusals.place(account, "its tokens rest") {
        tracing::warn!(
            account,
            left_out,
            "a token of an account with no password is refused, because no login of its person at the login provider \
             counts now: the last one is too long ago, or the provider is off or another one. A new login there makes \
             the token work again"
        );
    }
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "outside-login-needed",
        "The person of this token has to log in again",
        "the account of this token has no password here, and no login of its person at the login provider counts now: \
         the last one is too long ago, or the provider is off or another one. The token works again after a new login \
         there",
    )
}

/// The one answer to a session that proves nobody: not known, ended, or a wrong secret.
fn no_session() -> Problem {
    unauthenticated("that session is not one this server knows, or it has ended")
}

/// The one answer to a token that proves nobody.
fn unknown_token() -> Problem {
    unauthenticated("that API token is not one this server knows")
}

/// The reservations of one try of a token or a session: those of the keys of its address, taken
/// before the read of the store, and that of the key of its identifier, taken after it.
struct Try {
    origin: Reservation,
    credential: Reservation,
}

impl Try {
    /// A wrong credential: a failure on every key.
    fn failed(self) {
        self.origin.failed();
        self.credential.failed();
    }

    /// The credential proved a caller.
    fn succeeded(self) {
        self.origin.succeeded();
        self.credential.succeeded();
    }
}

/// The keys of a try of a credential, apart: those of its identifier, then those of its address.
fn keys_of(presented: &Presented, address: Option<std::net::IpAddr>) -> (Vec<Key>, Vec<Key>) {
    Key::of(Class::Credential, address, &presented.id)
        .into_iter()
        .partition(|key| key.clears)
}

/// The answer to a request with no credential at all.
fn no_credentials() -> Problem {
    unauthenticated(
        "this request carries no credentials. Send Authorization: Bearer with \
         an API token, or log in for a session cookie",
    )
}

/// The caller that `proof` and the row of its account make.
fn answered(
    state: &ApiState,
    proof: Proof,
    behind: Option<state::Behind>,
    read: std::time::Instant,
    client: Option<std::net::IpAddr>,
) -> Result<Proven, Problem> {
    // One read. The name, the role, the groups and the rights are of one moment, so this cannot see
    // the old role with the new groups. The earlier design read the role from the published
    // configuration and the credential from the store, and a token whose account had
    // been renamed in between named nobody.
    let Some(state::Behind {
        rights: account,
        factor,
        outside,
    }) = behind
    else {
        // The credential proved somebody a moment ago. Since then it was revoked or ended, an enrollment
        // gave its cookie a new secret, or its account went or was turned off. The words are those of a
        // credential that nobody knows.
        return Err(match proof {
            Proof::Token { .. } => unknown_token(),
            Proof::Session(_) => no_session(),
        });
    };
    let proved = Some(proof.proved_by());
    // From the proof that won and never from the door: a token on the socket is a token.
    let (who, name) = (&account.account.id, &account.account.name);
    let (how, acting, session) = match proof {
        Proof::Token { id, .. } => (
            How::Token,
            tadoru_core::Acting::token(who, name, id, client),
            None,
        ),
        Proof::Session(session) => (
            How::Session,
            tadoru_core::Acting::session(who, name, &session.id, client),
            Some(session),
        ),
    };
    let caller = Caller {
        rights: account.rights(),
        read,
        id: account.account.id,
        name: account.account.name,
        role: account.account.role,
        how,
        acting,
        proved,
    };
    Ok(Proven::of(state, caller, session, factor, outside))
}

/// What a credential proved: the account of a bearer token with the public identifier and the end of the
/// token, or the row of a session.
enum Proof {
    Token {
        account: String,
        id: String,
        expires_at: Option<UnixSeconds>,
    },
    Session(state::Session),
}

impl Proof {
    /// The identifier of the account the credential acts as.
    fn account(&self) -> &str {
        match self {
            Self::Token { account, .. } => account,
            Self::Session(session) => &session.account,
        }
    }

    /// What the read of the rights asks again: the credential, and the verifier that the cookie of a session met.
    fn proved_by(&self) -> state::ProvedBy {
        match self {
            Self::Token { id, .. } => state::ProvedBy::token(id),
            Self::Session(session) => state::ProvedBy::session(session),
        }
    }

    /// The credential itself, for the note of its use.
    fn credential(&self) -> state::AccountCredential {
        match self {
            Self::Token { id, .. } => state::AccountCredential::Token(id.clone()),
            Self::Session(session) => state::AccountCredential::Session(session.id.clone()),
        }
    }
}

/// Which account a bearer token acts as, with the read on a blocking thread and the clock read
/// after it.
async fn token_of(
    state: &ApiState,
    presented: &Presented,
    address: Option<std::net::IpAddr>,
    now: &impl Fn() -> i64,
) -> Result<(String, Option<UnixSeconds>), Problem> {
    // The keys of the address are reserved before the read, so the tries in flight of one address
    // count against its limits and a flood from a few addresses is cut before it reads. The key of
    // the identifier is checked before the read, so a credential past its limit costs no read, and
    // reserved after it, in one step with the verdict. So many requests of one credential at once
    // are not refused as tries in flight: the socket has no key of an address.
    let (credential, origin) = keys_of(presented, address);
    state.attempts.check(&credential)?;
    let origin = state.attempts.allow(&origin)?;
    let asked = presented.clone();
    // The time that the login behind an account from outside is judged by, as in `prove`.
    let at = UnixSeconds::new(now());
    let read = read(state, move |store| {
        store.token_in_use(&asked.id, at, |token| is_right(token, &asked, at))
    });
    let token = match read.await {
        // The reservations drop and count nothing: the store did not answer.
        Err(problem) => return Err(problem),
        Ok(Err(error)) => return Err(Problem::storage("The token could not be read", error)),
        Ok(Ok(token)) => token,
    };
    let attempt = Try {
        origin,
        credential: state.attempts.allow(&credential)?,
    };
    match judge_token(token, attempt, now())? {
        Judged::Works(account, end) => Ok((account, end)),
        Judged::Rests(account) => Err(token_rests(state, &account)),
    }
}

/// What a right token is good for.
enum Judged {
    /// It acts as this account until this time.
    Works(String, Option<UnixSeconds>),
    /// It proves nobody until the person of this account logs in at the provider again.
    Rests(String),
}

/// Whether `token`, the row of the identifier of `presented`, is an API token with that secret that did not end at `now`.
/// The store asks this before it reads anything of the account.
fn is_right(token: &state::Token, presented: &Presented, now: UnixSeconds) -> bool {
    token.kind == TokenKind::Api
        && token.usable_at(now)
        && token_matches(&presented.secret, &token.verifier)
}

/// What `token` is good for at `now`: the row that the store found and that [`is_right`] took, or none.
///
/// Every reason to refuse gives the same answer. Saying "expired" rather than "unknown" tells somebody probing that the
/// identifier was real.
///
/// A token that rests is told so only here, after its secret was right and its end did not come. Somebody who knows
/// the identifier alone gets the answer of every other wrong token. It is no failed try, so a script that goes on does
/// not lock its address, and it clears no count either.
fn judge_token(
    token: Option<state::TokenInUse>,
    attempt: Try,
    now: i64,
) -> Result<Judged, Problem> {
    let found = token
        // The read can wait, and a token can end while it does.
        .filter(|found| found.token.usable_at(UnixSeconds::new(now)))
        .and_then(|found| Some((found.token.account?, found.token.expires_at, found.rests)));
    let Some((account, end, rests)) = found else {
        attempt.failed();
        return Err(unknown_token());
    };
    if rests {
        // The reservations drop and count nothing.
        return Ok(Judged::Rests(account));
    }
    attempt.succeeded();
    Ok(Judged::Works(account, end))
}

/// The session of a session cookie, with the forgery check, with the read on a blocking thread
/// and the clock read after it.
async fn session_of(
    state: &ApiState,
    presented: &Presented,
    headers: &HeaderMap,
    address: Option<std::net::IpAddr>,
    now: &impl Fn() -> i64,
    changes: Changes,
) -> Result<state::Session, Problem> {
    // The checks and the reservations of `token_of`.
    let (credential, origin) = keys_of(presented, address);
    state.attempts.check(&credential)?;
    let origin = state.attempts.allow(&origin)?;
    let id = presented.id.clone();
    let session = match read(state, move |store| store.session_in_use(&id)).await {
        Err(problem) => return Err(problem),
        Ok(Err(error)) => return Err(Problem::storage("The session could not be read", error)),
        Ok(Ok(session)) => session,
    };
    let attempt = Try {
        origin,
        credential: state.attempts.allow(&credential)?,
    };
    judge_session(session, presented, headers, attempt, now(), changes)
}

/// `session`, the row of the identifier of `presented`, where it proves the caller at `now`, with
/// the forgery check of a request that `changes` something.
fn judge_session(
    session: Option<state::Session>,
    presented: &Presented,
    headers: &HeaderMap,
    attempt: Try,
    now: i64,
    changes: Changes,
) -> Result<state::Session, Problem> {
    let refuse = no_session;
    let Some(session) = session else {
        attempt.failed();
        return Err(refuse());
    };
    if !session.usable_at(UnixSeconds::new(now))
        || !token_matches(&presented.secret, &session.verifier)
    {
        attempt.failed();
        return Err(refuse());
    }
    // The cookie proved the caller. A missing forgery token below is a refusal of the request,
    // not a guess at the session.
    attempt.succeeded();

    // The forgery token, for anything that changes something. A read is not
    // protected by it, because a read another site provokes tells that site
    // nothing: it cannot see the answer.
    if changes == Changes::Yes {
        let echoed = headers
            .get(CSRF_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(Secret::new);
        let matches = echoed.is_some_and(|echoed| echoed == Secret::new(session.csrf.clone()));
        if !matches {
            return Err(Problem::new(
                StatusCode::FORBIDDEN,
                "forgery-token",
                "This request needs the session's forgery token",
                format!(
                    "a cookie is sent by the browser whether or not the page meant \
                     to, so a change made with one has to echo the token the login \
                     answered with, in the {CSRF_HEADER} header"
                ),
            ));
        }
    }
    Ok(session)
}

/// The identifier of the bearer token of `headers`, through the parser that the proof reads, for a
/// caller that a token proved. The identifier is no secret: `GET /api/tokens` lists it.
pub(crate) fn bearer_id(headers: &HeaderMap) -> Option<String> {
    bearer(headers).map(|presented| presented.id)
}

/// The token in `Authorization: Bearer`, when there is one.
fn bearer(headers: &HeaderMap) -> Option<Presented> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))?;
    Presented::parse(token.trim())
}

/// The session in the cookie named `name`, when there is one, or 400 where the request carries more
/// than one value of that name.
///
/// Parsed by hand rather than with a cookie library: this reads one name out of
/// one header, and the library would arrive with a middleware stack for it.
///
/// A browser sends one cookie of a name for a host and path, and the one with the longer path first.
/// So a second value says that another page set one, and the first value can be the cookie of that
/// page. Neither is read: the request is refused before any read of the store, and counts no
/// failure.
fn cookie(name: &str, headers: &HeaderMap) -> Result<Option<Presented>, Problem> {
    let mut values = session_values(name, headers);
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(two_sessions(name));
    }
    Ok(std::str::from_utf8(value).ok().and_then(Presented::parse))
}

/// Refuse with 400 a request of `door` that carries more than one value of the session cookie of
/// its door, whatever else it carries. The guard asks it first on every route, open or not, so
/// neither value acts, no store is read, and no failure is counted. A cookie of the name of another
/// door counts for nothing here, as it does in the proof.
pub(crate) fn one_session_cookie(door: crate::Door, headers: &HeaderMap) -> Result<(), Problem> {
    cookie(cookie_name(door), headers).map(|_| ())
}

/// The answer to a request that carries more than one session cookie of its door.
fn two_sessions(name: &str) -> Problem {
    Problem::new(
        StatusCode::BAD_REQUEST,
        "two-session-cookies",
        "This request carries two session cookies",
        format!(
            "the browser sent {name} more than once, so a page of another site or port set one. \
             Clear the cookies of this site in the browser, and log in again"
        ),
    )
}

/// The identifier of the session in the cookie of `door`, when there is one alone.
pub fn session_id(door: crate::Door, headers: &HeaderMap) -> Option<String> {
    cookie(cookie_name(door), headers)
        .ok()
        .flatten()
        .map(|presented| presented.id)
}

/// The `Set-Cookie` value of the session cookie on `door`: `value` for `max_age` seconds, or an
/// empty value with a `max_age` of 0 to end it in the browser. Every form of the cookie comes from
/// here, so no handler writes the flags itself.
///
/// A TCP door names it [`TCP_COOKIE`] with `Path=/` and `Secure`, which its prefix needs, so a
/// browser sends it over TLS alone. The socket names it [`COOKIE`] with `Path=/api` and no
/// `Secure`, for a bridge of plain HTTP on the same machine, where Safari sends no `Secure` cookie.
/// A TLS proxy in front of the socket adds the flag itself (`docs/server/accounts.md`).
///
/// `value` is a credential this server made, or empty. It holds the octets of a cookie value of
/// RFC 6265 section 4.1.1 alone, so nothing in it splits the attributes.
pub fn session_cookie(door: crate::Door, value: &str, max_age: i64) -> HeaderValue {
    debug_assert!(
        value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b',' | b';' | b'\\')),
        "a cookie value that would split its attributes"
    );
    let place = match door {
        crate::Door::Socket => "Path=/api;",
        crate::Door::Api | crate::Door::Console => "Path=/; Secure;",
    };
    let name = cookie_name(door);
    cookie_header(format!(
        "{name}={value}; {place} HttpOnly; SameSite=Strict; Max-Age={max_age}"
    ))
}

/// The header of a cookie. It is marked as sensitive, so no `Debug` text of the headers shows it, and no peer of
/// HTTP/2 or HTTP/3 keeps it in a table.
fn cookie_header(text: String) -> HeaderValue {
    // The octets of a cookie are those of a header, so the empty value is not reachable.
    let mut value = HeaderValue::try_from(text).unwrap_or_else(|_| HeaderValue::from_static(""));
    value.set_sensitive(true);
    value
}

/// The `Set-Cookie` value that ends a session cookie of the socket's name in a browser of a TCP
/// door, where a release before this one set it with `Path=/api` and `Secure`, or `None` on the
/// socket, whose name it is. A login and a logout send it beside the cookie of the door, so the
/// browser drops the old cookie, which counts for nothing there.
#[must_use]
pub fn old_cookie_ended(door: crate::Door) -> Option<HeaderValue> {
    match door {
        crate::Door::Socket => None,
        crate::Door::Api | crate::Door::Console => Some(cookie_header(format!(
            "{COOKIE}=; Path=/api; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
        ))),
    }
}

/// The one answer every failure to authenticate gives.
fn unauthenticated(detail: impl Into<String>) -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "This server does not know who you are",
        detail,
    )
}

/// How many failures one name or one identifier gets in a window before it waits.
const FAILURES: u32 = 10;

/// How many failures one prefix gets in a window, over every name or identifier of one class.
const PREFIX_FAILURES: u32 = 30;

/// How many failures one IPv6 `/48` gets in a window, over every name or identifier of one class.
const WIDE_FAILURES: u32 = 120;

/// The window failures are counted in.
const WINDOW: Duration = Duration::from_secs(60);

/// The most identifiers to remember at once.
///
/// A caller chooses the identifiers, so this map is memory somebody else decides
/// the size of. Past this the oldest entries go: forgetting a count lets an
/// attacker keep guessing, and running out of memory lets them stop the server.
const TRACKED: usize = 4096;

/// The most keys with an attempt in flight at once.
///
/// A key with an attempt in flight is never dropped, so these entries are the part of the map
/// that pruning cannot reclaim. Half of it stays for keys with nothing in flight. Without this
/// bound, thousands of tries held open filled the map, so it grew past `TRACKED`, or the one
/// entry left to drop was a victim at the limit, whose count then started again. Found by review.
const IN_FLIGHT: usize = TRACKED / 2;

/// The longest key this map holds.
///
/// The count is bounded and the keys were not, so `TRACKED` entries of a key the
/// caller chose the length of is still memory somebody else decides the size of. A
/// login carries a user name, and no account has one past 64 characters, because the server
/// refuses such a name when it makes the account. A login may send a longer name, and its key
/// then passes this bound and counts in the shared bucket below: no account answers to it. A
/// token carries an identifier, which the server refuses past 64 as well. The longest key of an
/// account's name is a change of one's own password over TCP: `name `, a `/64` of up to 24
/// characters, ` account ` and the identifier, which is 102. So no name of an account and no
/// identifier reaches this bound, with room to spare.
/// Found by review, three times: once for the bound, and twice for a prefix that pushed a
/// long name over it and into the shared bucket below.
const KEY_LONGEST: usize = 128;

/// What a key too long to hold is counted under.
///
/// One bucket for all of them rather than one each. Every such key belongs to a
/// credential this server would refuse anyway, so sharing a count makes the limit
/// stricter for those and cannot reach a name a person has.
const TOO_LONG: &str = "\0too-long";

/// Which budget an attempt spends.
///
/// Each class has keys of its own, so a stranger who sends bad tokens to every route cannot use up
/// the budget that a login needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// A password, a setup token, or the current password of a change of one's own password.
    Login,
    /// A bearer token or a session cookie.
    Credential,
}

impl Class {
    fn word(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Credential => "cred",
        }
    }
}

/// One key that an attempt counts under, with its limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    text: String,
    limit: u32,
    /// Whether a success clears the failures of this key. It does for a name or an identifier. It
    /// does not for an address, whose failures age out with the window, so a caller with one good
    /// account cannot clear its count between guesses at other names.
    clears: bool,
    /// The class of the attempt, which a refusal names to the count of its door.
    class: Class,
}

impl Key {
    /// The keys of one attempt of `class` at `what`, from `address`.
    ///
    /// `what` is the name or the identifier. On a TCP door, the address is the client's, and the
    /// key of the name or the identifier carries its prefix. So a stranger who locks a name from one
    /// address leaves it open from another, and so does somebody with an old cookie, which has the
    /// identifier of the session and a secret that is not good any more. The secret of a credential
    /// has 32 random bytes, so guesses from many addresses find none. No key counts one name across
    /// addresses: such a key lets any
    /// stranger lock that name out for everybody. The count of each account over every address
    /// ([`Attempts::account_open`]) is no key, and it holds a login only from a prefix that did not
    /// log in to that account lately. With no address, which is the socket, there is
    /// no key of an address, and the caller puts the uid in front of a name.
    ///
    /// Each kind of key has a first word of its own: `name` for a login's name, `login` for the
    /// budget of logins of an address, `id` for a token or a session, and `cred` for the budget of
    /// credentials of an address. A caller chooses `what`, so a key that began with `what`, or
    /// shared its first word with another kind, could be made to equal a key of an address or of
    /// another uid. Found by review.
    pub fn of(class: Class, address: Option<IpAddr>, what: &str) -> Vec<Self> {
        let prefix = address.map(Prefix::of);
        let origin = prefix.map_or_else(|| String::from("socket"), |prefix| prefix.to_string());
        let mut keys = vec![Self {
            text: match class {
                Class::Login => format!("name {origin} {what}"),
                Class::Credential => format!("id {origin} {what}"),
            },
            limit: FAILURES,
            clears: true,
            class,
        }];
        let Some(prefix) = prefix else {
            return keys;
        };
        let word = class.word();
        keys.push(Self {
            text: format!("{word} {prefix}"),
            limit: PREFIX_FAILURES,
            clears: false,
            class,
        });
        if let Some(wide) = prefix.wide() {
            keys.push(Self {
                text: format!("{word} {wide}"),
                limit: WIDE_FAILURES,
                clears: false,
                class,
            });
        }
        keys
    }
}

/// The part of an address that one key of an address counts: the whole IPv4 address, or the
/// first 64 bits of an IPv6 address. One host or one home network holds a whole `/64`, so a key per
/// IPv6 address gives an attacker 2^64 fresh counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prefix {
    V4(std::net::Ipv4Addr),
    V6(Ipv6Addr),
}

impl Prefix {
    fn of(address: IpAddr) -> Self {
        match address.to_canonical() {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => Self::V6(Self::masked(v6, 4)),
        }
    }

    /// The `/48` of an IPv6 prefix, which a home connection often gets whole.
    fn wide(self) -> Option<String> {
        match self {
            Self::V4(_) => None,
            Self::V6(v6) => Some(format!("{}/48", Self::masked(v6, 3))),
        }
    }

    /// `address` with all but its first `segments` groups of 16 bits zero.
    fn masked(address: Ipv6Addr, segments: usize) -> Ipv6Addr {
        let mut kept = [0u16; 8];
        kept[..segments].copy_from_slice(&address.segments()[..segments]);
        Ipv6Addr::from(kept)
    }
}

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V4(v4) => write!(f, "{v4}"),
            Self::V6(v6) => write!(f, "{v6}/64"),
        }
    }
}

/// What a line of the log says of a key: its kind and its address. The name or the identifier of
/// the key is the caller's, and an identifier is half of a credential, so no line carries it.
fn shown(text: &str) -> &str {
    let mut words = text.splitn(3, ' ');
    match (words.next(), words.next()) {
        (Some(kind @ ("id" | "name")), Some(origin)) => &text[..kind.len() + 1 + origin.len()],
        _ => text,
    }
}

/// The key an attempt is counted under.
fn bucket(key: &str) -> &str {
    if key.len() > KEY_LONGEST {
        TOO_LONG
    } else {
        key
    }
}

/// Failed attempts, counted per key, with the attempts in flight reserved.
///
/// Each key holds two numbers in its window: the failures that are done, and the reservations of
/// attempts in flight. [`Attempts::allow`] reserves one attempt on every key of it, under one lock,
/// where every key has room. So a hundred guesses at once cannot all pass before one of them is
/// counted, and a good try that finishes beside a bad one clears nothing but its own reservation.
#[derive(Debug, Default)]
pub struct Attempts {
    counted: Mutex<HashMap<String, Count>>,
    /// The failed logins of each account over every address, and the prefixes that logged in to
    /// each account lately. Past its count of an hour, an account takes a login from those
    /// prefixes alone.
    accounts: guessed::Accounts,
    /// The wrong codes of the second factor of each account over every address.
    pub(crate) codes: std::sync::Arc<codes::Codes>,
    /// The new hashes of the passwords that run now.
    pub(crate) rehashes: std::sync::Arc<rehash::Rehashes>,
    /// The lines of the log about callers without a right.
    refusals: Refusals,
}

/// The lines of the log about refused callers, one a minute for each account and each thing that it
/// lacked, and [`Refusals::LINES`] a minute for all of them, so no account fills the log.
#[derive(Debug, Default)]
struct Refusals(Mutex<Said>);

/// What the log said in the minute that runs.
#[derive(Debug, Default)]
struct Said {
    since: Option<Instant>,
    /// The identifier of the account and what it lacked, for each line. At most
    /// [`Refusals::LINES`].
    lines: std::collections::HashSet<(String, String)>,
    /// The refusals with no line since the last one.
    left_out: u64,
}

impl Refusals {
    /// The most lines of one minute.
    const LINES: usize = 60;

    /// Whether the log has room for a line of `account` about `what`, and then how many had none
    /// since the last line.
    fn place(&self, account: &str, what: &str) -> Option<u64> {
        let mut said = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let over = |since: Instant| since.elapsed() >= Duration::from_secs(60);
        if said.since.is_none_or(over) {
            said.since = Some(Instant::now());
            said.lines.clear();
        }
        let line = (account.to_string(), what.to_string());
        if said.lines.len() >= Self::LINES || !said.lines.insert(line) {
            said.left_out = said.left_out.saturating_add(1);
            return None;
        }
        Some(std::mem::take(&mut said.left_out))
    }

    /// The line of a change that needs a proof of the person, where the caller gave none. It lacks no right.
    fn unproved(&self, caller: &Caller) {
        if let Some(left_out) = self.place(&caller.id, "a proof of the person") {
            tracing::warn!(
                account = caller.id,
                name = caller.name,
                left_out,
                "a request was refused, because it needs a proof of the person"
            );
        }
    }

    /// The line of a session that has to turn a second factor on first. It lacks no right that it can ask for.
    fn enrolls_first(&self, caller: &Caller) {
        if let Some(left_out) = self.place(&caller.id, "a second factor") {
            tracing::warn!(
                account = caller.id,
                name = caller.name,
                left_out,
                "a request was refused, because the account has to turn a second factor on"
            );
        }
    }

    fn say(&self, caller: &Caller, missing: &str, zone: Option<&str>) {
        if let Some(left_out) = self.place(&caller.id, missing) {
            tracing::warn!(
                account = caller.id,
                name = caller.name,
                missing,
                zone,
                left_out,
                "a request was refused, because the account lacks a right"
            );
        }
    }
}

/// What one key holds in its window.
#[derive(Debug, Clone, Copy)]
struct Count {
    /// The failures that are done.
    failures: u32,
    /// The limit of the key, which pruning reads to keep a key at its limit.
    limit: u32,
    /// The attempts in flight that [`Attempts::allow`] reserved and nothing settled yet.
    reserved: u32,
    /// When the window of the failures started.
    since: Instant,
    /// Whether a refusal of this key for its failures logged in this window, so a flood logs one
    /// line.
    warned_locked: bool,
    /// Whether a refusal of this key for its attempts in flight logged in this window. A flag of
    /// its own, so a key refused in flight first still logs the lockout that follows.
    warned_in_flight: bool,
}

impl Count {
    fn new(limit: u32) -> Self {
        Self {
            failures: 0,
            limit,
            reserved: 0,
            since: Instant::now(),
            warned_locked: false,
            warned_in_flight: false,
        }
    }

    /// Start a new window where the old one has passed. The reservations stay, because their
    /// attempts are still in flight.
    fn age(&mut self) {
        if self.since.elapsed() >= WINDOW {
            self.restart();
        }
    }

    /// Start a new window: no failures, and no line logged in it yet.
    fn restart(&mut self) {
        self.failures = 0;
        self.since = Instant::now();
        self.unwarned();
    }

    /// Let the next refusal of each kind log again.
    fn unwarned(&mut self) {
        self.warned_locked = false;
        self.warned_in_flight = false;
    }
}

/// One attempt in flight, reserved on each of its keys.
///
/// It ends in one of three ways. [`Reservation::failed`] turns it into a failure on each key, and
/// [`Reservation::succeeded`] gives it back and clears the failures of its keys. A drop, for any
/// other end such as an error of the store, a 503 or a client that went away, gives it back and
/// counts nothing. So a server that is busy locks nobody out, and a request that the runtime
/// cancels leaks no reservation.
#[derive(Debug)]
#[must_use = "a reservation that is not settled counts nothing"]
pub struct Reservation {
    attempts: std::sync::Arc<Attempts>,
    keys: Vec<Key>,
}

impl Reservation {
    /// A wrong credential: the reservation becomes a failure on each key.
    pub fn failed(mut self) {
        let keys = std::mem::take(&mut self.keys);
        let mut counted = self.attempts.locked();
        for key in keys {
            let count = counted
                .entry(key.text)
                .or_insert_with(|| Count::new(key.limit));
            count.reserved = count.reserved.saturating_sub(1);
            count.age();
            if count.failures == 0 {
                // The window starts at the first failure, not at the first try.
                count.restart();
            }
            count.failures = count.failures.saturating_add(1);
        }
    }

    /// The credential proved a caller: the reservation goes, and so do the failures of the keys of
    /// a name or an identifier. The failures of an address stay, and so do the reservations of
    /// other attempts in flight.
    pub fn succeeded(mut self) {
        let keys = std::mem::take(&mut self.keys);
        let mut counted = self.attempts.locked();
        for key in keys {
            if let Some(count) = counted.get_mut(&key.text) {
                count.reserved = count.reserved.saturating_sub(1);
                if key.clears {
                    count.failures = 0;
                    count.unwarned();
                }
                if count.reserved == 0 && count.failures == 0 {
                    counted.remove(&key.text);
                }
            }
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.keys.is_empty() {
            return;
        }
        let mut counted = self.attempts.locked();
        for key in self.keys.drain(..) {
            if let Some(count) = counted.get_mut(&key.text) {
                count.reserved = count.reserved.saturating_sub(1);
                if count.reserved == 0 && count.failures == 0 {
                    counted.remove(&key.text);
                }
            }
        }
    }
}

impl Attempts {
    /// Reserve one attempt on every key of it, or refuse it with 429 where one key has had too
    /// many, the reservations of attempts in flight included.
    ///
    /// Every key is checked before any is reserved, so a refusal reserves nothing on any key, and
    /// before anything is dropped, so a refusal costs nobody else their count. A key that appears
    /// twice, or two keys that share a bucket, count once. It refuses with 429 as well where the
    /// tries in flight have no room for a new one, rather than grow past `TRACKED` or drop a key
    /// that matters.
    pub fn allow(self: &std::sync::Arc<Self>, keys: &[Key]) -> Result<Reservation, Problem> {
        let keys = normal(keys);
        let mut counted = self.locked();
        counted.retain(|_, count| count.reserved > 0 || count.since.elapsed() < WINDOW);
        if let Err(refused) = over_limit(&mut counted, &keys) {
            drop(counted);
            return Err(refused.logged());
        }
        make_room(&mut counted, &keys)?;
        for key in &keys {
            let count = counted
                .entry(key.text.clone())
                .or_insert_with(|| Count::new(key.limit));
            count.limit = key.limit;
            count.reserved = count.reserved.saturating_add(1);
        }
        Ok(Reservation {
            attempts: std::sync::Arc::clone(self),
            keys,
        })
    }

    /// A failed login at `account`, its id and its stored name, or at a name with no account, in
    /// the count of each account over every address. The caller settles its reservation first, so
    /// the two locks are never held together.
    ///
    /// [`login_failed`] calls it, and writes the row of the alarm that this gives.
    pub(crate) fn account_failed(&self, account: Option<(&str, &str)>) -> Option<u32> {
        self.accounts.failed(account, Instant::now())
    }

    /// A failed login at `typed`, a name that no account has, in the count of that name, which
    /// holds the name as the count of an account holds the account. A login calls it beside
    /// [`Attempts::account_failed`] with no account.
    pub(crate) fn name_failed(&self, typed: &str) {
        self.accounts.name_failed(typed, Instant::now());
    }

    /// Refuse with 429 a login that names `named` from `address`, where the failed logins of that
    /// account, or of that name with no account, reached the count of an hour over every address,
    /// and the prefix of `address` did not log in to that account in the last 30 days. A login on
    /// the socket, with no address, is never refused here.
    ///
    /// A refusal counts one failure on the keys of the address of the login, and none on its
    /// name or on the count of the account. Each refusal reads the store once, so an address that
    /// sends them reaches the limit of its keys as it would with wrong passwords. A failure on the
    /// count of the account would let refusals, which cost no hash, hold the account past it.
    pub(crate) fn account_open(
        self: &std::sync::Arc<Self>,
        named: Named<'_>,
        address: Option<IpAddr>,
    ) -> Result<(), Problem> {
        if self
            .accounts
            .open(named, address.map(Prefix::of), Instant::now())
        {
            return Ok(());
        }
        let origin: Vec<Key> = Key::of(Class::Login, address, "")
            .into_iter()
            .filter(|key| !key.clears)
            .collect();
        // Where the keys of the address have no room left, the next login meets their 429 first.
        if let Ok(reservation) = self.allow(&origin) {
            reservation.failed();
        }
        Err(guessed_from_afar())
    }

    /// A good login at the account `id` from `address`, which checked the password against
    /// `verifier`. It lets the prefix of `address` log in to the account past its count for 30
    /// days, while the account keeps that verifier. It clears no failure.
    pub(crate) fn account_succeeded(&self, id: &str, verifier: &str, address: Option<IpAddr>) {
        self.accounts
            .succeeded(id, verifier, address.map(Prefix::of), Instant::now());
    }

    /// The store wrote the verifier `after` in the place of `before` at the account `id`, and the password is
    /// the same. So each address that logged in with `before` keeps its place.
    pub(crate) fn verifier_renewed(&self, id: &str, before: &str, after: &str) {
        self.accounts.renewed(id, before, after);
    }

    /// The name and the failed logins in the last hour of each account past its count, by name.
    pub(crate) fn accounts_past(&self) -> Vec<(String, u32)> {
        self.accounts.past(Instant::now())
    }

    /// The prefixes kept for the account `id`, for a test.
    #[cfg(test)]
    pub(crate) fn accounts_kept(&self, id: &str) -> usize {
        self.accounts.kept(id)
    }

    /// The entries of the count of each account, and whether one is the entry of every name with
    /// no account, for a test.
    #[cfg(test)]
    pub(crate) fn accounts_counted(&self) -> (usize, bool) {
        self.accounts.counted()
    }

    /// Refuse an attempt with 429 where one of its keys has had too many, as [`Attempts::allow`]
    /// would, but reserve nothing.
    ///
    /// A login checks here before it waits for the hashing permit, so a stranger past a limit
    /// costs no hash, and it reserves after the permit. So the permits bound the tries
    /// that hash, and a flood of logins that wait cannot fill the room of the tries in flight that a
    /// token or a session needs. A try with a right password that goes on to its write stays open
    /// past its permit, until the write ends. One that the second look at the factor refuses is
    /// counted before the permit of a login is back. Found by review.
    pub fn check(&self, keys: &[Key]) -> Result<(), Problem> {
        let keys = normal(keys);
        // The lock is released at the end of this block, before the line is written.
        let refused = {
            let mut counted = self.locked();
            over_limit(&mut counted, &keys)
        };
        refused.map_err(Refused::logged)
    }

    /// [`Attempts::allow`] for identifiers on the socket, one key each, for a test.
    #[cfg(test)]
    fn allow_ids(self: &std::sync::Arc<Self>, whats: &[&str]) -> Result<Reservation, Problem> {
        let keys: Vec<Key> = whats
            .iter()
            .flat_map(|what| Key::of(Class::Credential, None, what))
            .collect();
        self.allow(&keys)
    }

    /// [`Attempts::check`] for identifiers on the socket, one key each, for a test.
    #[cfg(test)]
    fn check_ids(&self, whats: &[&str]) -> Result<(), Problem> {
        let keys: Vec<Key> = whats
            .iter()
            .flat_map(|what| Key::of(Class::Credential, None, what))
            .collect();
        self.check(&keys)
    }

    /// The failures that are done for the identifier `what` on the socket, for a test.
    #[cfg(test)]
    fn failures(&self, what: &str) -> u32 {
        self.count(&format!("id socket {what}")).0
    }

    /// The reservations in flight for the identifier `what` on the socket, for a test.
    #[cfg(test)]
    fn reserved(&self, what: &str) -> u32 {
        self.count(&format!("id socket {what}")).1
    }

    /// The failures and the reservations of the identifier `id` over every address, for a test.
    #[cfg(test)]
    pub(crate) fn count_of_id(&self, id: &str) -> (u32, u32) {
        let end = format!(" {id}");
        self.locked()
            .iter()
            .filter(|(key, _)| key.starts_with("id ") && key.ends_with(&end))
            .fold((0, 0), |(failures, reserved), (_, count)| {
                (failures + count.failures, reserved + count.reserved)
            })
    }

    /// The failures and the reservations of the key whose text is `text`, for a test.
    #[cfg(test)]
    pub(crate) fn count(&self, text: &str) -> (u32, u32) {
        self.locked()
            .get(bucket(text))
            .map_or((0, 0), |count| (count.failures, count.reserved))
    }

    /// The failures and the reservations of each key, by its text, for a test.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn count_all(&self) -> std::collections::BTreeMap<String, (u32, u32)> {
        let counted = self.locked();
        let of =
            |(text, count): (&String, &Count)| (text.clone(), (count.failures, count.reserved));
        counted.iter().map(of).collect()
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, HashMap<String, Count>> {
        self.counted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The answer to an attempt that one of its keys has no room for.
fn too_many(class: Class, detail: String) -> Problem {
    Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "too-many-attempts",
        "Too many failed attempts",
        detail,
    )
    .counted(crate::telemetry::Counted::Refused(class))
}

/// The longest pause before the row of an alarm.
const ALARM_SPREAD: std::time::Duration = match cfg!(test) {
    true => std::time::Duration::from_millis(50),
    false => std::time::Duration::from_secs(60),
};

/// Count a failed login at `account`, its id and its stored name, or at a name with no account.
/// The failure that raises the alarm of an account writes its row in the audit, in a task of its
/// own, after a random pause of up to [`ALARM_SPREAD`]: a login reads the accounts through the
/// connection that the write takes, so a write at once could tell by the time of the next login that
/// the account is real. The line and the metric of the alarm come also where the row cannot be
/// written.
pub(crate) fn login_failed(state: &ApiState, account: Option<(&str, &str)>) {
    let Some(failures) = state.attempts.account_failed(account) else {
        return;
    };
    let Some((id, _)) = account else { return };
    let (store, id) = (std::sync::Arc::clone(&state.auth), id.to_owned());
    let now = UnixSeconds::new(crate::routes::now_seconds());
    tokio::spawn(async move {
        tokio::time::sleep(tadoru_core::retry::Draw::random().part_of(ALARM_SPREAD)).await;
        let wrote = crate::acts::tried(move || store.login_guessed(&id, failures, now).map(drop));
        if let Err(error) = wrote.await {
            tracing::error!(
                error,
                "the audit has no row of the guessed logins at an account"
            );
        }
    });
}

/// Give the alarm that the account `id` owes for the wrong codes of its second factor, where it owes one: a line, and
/// its row in the audit after a pause, as [`login_failed`] writes one. `GET /api/health` has the account by itself. It
/// runs inside the runtime.
pub(crate) fn codes_guessed(
    attempts: &Attempts,
    store: &std::sync::Arc<state::AuthStore>,
    (id, name): (&str, &str),
) {
    let Some(wrong) = attempts.codes.alarm(id) else {
        return;
    };
    tracing::warn!(
        target: "api::auth",
        user = name,
        wrong,
        "the wrong codes of a second factor since the last good one reached the threshold, so somebody has the password"
    );
    let (store, id) = (std::sync::Arc::clone(store), id.to_owned());
    let now = UnixSeconds::new(crate::routes::now_seconds());
    tokio::spawn(async move {
        tokio::time::sleep(tadoru_core::retry::Draw::random().part_of(ALARM_SPREAD)).await;
        let wrote = crate::acts::tried(move || store.codes_guessed(&id, wrong, now).map(drop));
        if let Err(error) = wrote.await {
            tracing::error!(
                error,
                "the audit has no row of the guessed codes at an account"
            );
        }
    });
}

/// The answer to a login of an account past its count of an hour, from a prefix that did not log
/// in to it lately. A name with no account gets the same words, so they tell nothing of which names
/// are real.
fn guessed_from_afar() -> Problem {
    Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "too-many-attempts",
        "Too many failed attempts",
        "this name had too many failed logins in the last hour, from every address together, and \
         this address has not logged in with it in the last 30 days. Log in from an address that \
         has, or try again within the hour",
    )
    .counted(crate::telemetry::Counted::Refused(Class::Login))
}

/// The answer to an attempt that the tries in flight have no room for.
fn in_flight(class: Class) -> Problem {
    Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "too-many-in-flight",
        "Too many attempts at once",
        "too many tries are in flight at once. Wait a second and try again",
    )
    .counted(crate::telemetry::Counted::Refused(class))
}

/// The keys of one attempt, each in its bucket, each once. Two keys of one text, such as two long
/// ones in the shared bucket, count once, under the stricter of the two.
fn normal(keys: &[Key]) -> Vec<Key> {
    let mut keys: Vec<Key> = keys
        .iter()
        .map(|key| Key {
            text: bucket(&key.text).to_string(),
            ..key.clone()
        })
        .collect();
    keys.sort_unstable_by(|one, other| one.text.cmp(&other.text));
    keys.dedup_by(|gone, kept| {
        let same = gone.text == kept.text;
        if same {
            kept.limit = kept.limit.min(gone.limit);
            kept.clears &= gone.clears;
        }
        same
    });
    keys
}

/// The refusal of an attempt one of whose keys has had too many.
fn over_limit(counted: &mut HashMap<String, Count>, keys: &[Key]) -> Result<(), Refused> {
    for key in keys {
        let Some(count) = counted.get_mut(&key.text) else {
            continue;
        };
        count.age();
        if count.failures.saturating_add(count.reserved) >= key.limit {
            let locked = count.failures >= key.limit;
            let warned = if locked {
                &mut count.warned_locked
            } else {
                &mut count.warned_in_flight
            };
            let warning = (!*warned).then(|| Warning {
                class: key.class,
                key: shown(&key.text).to_string(),
                locked,
            });
            *warned = true;
            let problem = if locked {
                let waiting = WINDOW.saturating_sub(count.since.elapsed()).as_secs() + 1;
                too_many(key.class, format!("wait {waiting} seconds and try again"))
            } else {
                in_flight(key.class)
            };
            return Err(Refused { problem, warning });
        }
    }
    Ok(())
}

/// A refusal of [`over_limit`], with the line it logs where it is the first of its key in its
/// window. The line is written once the lock of the counts is dropped, so a log writer that blocks
/// stalls no attempt of any door.
#[must_use = "the line of the first refusal is written by `logged`"]
struct Refused {
    problem: Problem,
    warning: Option<Warning>,
}

/// What the first refusal of a key in its window logs: bounded fields alone.
struct Warning {
    class: Class,
    key: String,
    /// Whether the failures reached the limit, rather than the attempts in flight.
    locked: bool,
}

impl Refused {
    /// Write the line, outside the lock, and give the answer.
    fn logged(self) -> Problem {
        if let Some(Warning { class, key, locked }) = self.warning {
            let class = crate::telemetry::class(class);
            if locked {
                tracing::warn!(
                    %class,
                    ?key,
                    refusal = "attempts",
                    "a key of failed attempts reached its limit, so its attempts wait"
                );
            } else {
                tracing::warn!(
                    %class,
                    ?key,
                    refusal = "in_flight",
                    "a key has as many attempts in flight as its limit, so new ones wait"
                );
            }
        }
        self.problem
    }
}

/// Drop what matters least until the map has room for the new ones of `keys`. Refuse where the
/// tries in flight have no room.
///
/// A key with an attempt in flight is never dropped, because its reservation would then count
/// nothing when it settles. `IN_FLIGHT` bounds those, so the rest of the map always has room to
/// drop. A key below the limit goes first, then a key at the limit. Of each, the key with the fewest
/// failures goes first, and of those the oldest, which has the least of its window left. So to
/// flush a victim with some failures, an attacker must hold every other idle key of the map at as
/// many failures or more. With tries held in flight, half of the map is idle, so a flush costs at
/// least 2,048 failures for each failure that it clears. Dropping the oldest below the limit let
/// 4,096 single failures flush a victim at nine. Dropping the newest at the limit let one fresh key
/// flush a victim that the attacker had just filled. Refusing new keys instead lets the same fill
/// lock out every new key. Found by review, four times.
fn make_room(counted: &mut HashMap<String, Count>, keys: &[Key]) -> Result<(), Problem> {
    // The keys of one attempt share its class.
    let class = keys.first().map_or(Class::Credential, |key| key.class);
    let keys: Vec<String> = keys.iter().map(|key| key.text.clone()).collect();
    let busy = counted.values().filter(|count| count.reserved > 0).count();
    let idle_keys = keys
        .iter()
        .filter(|key| counted.get(*key).is_none_or(|count| count.reserved == 0))
        .count();
    if busy + idle_keys > IN_FLIGHT {
        return Err(in_flight(class));
    }
    let new = keys
        .iter()
        .filter(|key| !counted.contains_key(*key))
        .count();
    while counted.len() + new > TRACKED {
        let Some(least) = counted
            .iter()
            .filter(|(key, count)| count.reserved == 0 && !keys.contains(key))
            .min_by_key(|(_, count)| (count.failures >= count.limit, count.failures, count.since))
            .map(|(key, _)| key.clone())
        else {
            return Err(in_flight(class));
        };
        counted.remove(&least);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tadoru_core::UnixSeconds;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        headers
    }

    /// The read of a session does not move its end. Two reads an hour apart give the end of the
    /// login and leave the row as it was, and a read at that end is refused.
    #[tokio::test]
    async fn reading_the_session_does_not_move_its_end() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let tester = state.auth.account_named("tester").unwrap().unwrap();
        let (presented, whole) = Presented::generate();
        let login = 1_789_137_416;
        let row = state::Session {
            id: presented.id.clone(),
            verifier: tadoru_core::hash_token(&presented.secret),
            account: tester.id.clone(),
            csrf: String::from("the-forgery-token"),
            created_at: UnixSeconds::new(login),
            expires_at: UnixSeconds::new(login + SESSION_LIFETIME),
        };
        assert!(
            state
                .auth
                .start_session(
                    &row,
                    &state.auth.account(&row.account).unwrap().unwrap().mark,
                    None
                )
                .unwrap()
                .is_done()
        );
        let cookie = format!("{COOKIE}={}", whole.expose());
        let headers = headers(&[("cookie", &cookie)]);
        let read = |now: i64| {
            current_session(
                &state,
                &headers,
                crate::guard::Client(None, None, false),
                move || now,
            )
        };
        for now in [login, login + 3600] {
            let CurrentSession {
                caller,
                session,
                must_enroll,
            } = read(now).await.unwrap();
            assert!(!must_enroll);
            assert_eq!(
                (caller.id.as_str(), caller.how),
                (tester.id.as_str(), How::Session)
            );
            assert_eq!(
                session.expires_at,
                UnixSeconds::new(login + SESSION_LIFETIME)
            );
            assert_eq!(session.csrf, "the-forgery-token");
        }
        let stored = state.auth.session(&presented.id).unwrap().unwrap();
        assert_eq!(
            (stored.created_at, stored.expires_at),
            (row.created_at, row.expires_at)
        );
        let refused = read(login + SESSION_LIFETIME)
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(refused.status, 401);
    }

    /// The kernel's word counts on the socket door alone. A request of a TCP door, or of no door,
    /// that carries it as an extension reads as no kernel's word. Review found it read on any door.
    #[tokio::test]
    async fn the_kernels_word_counts_on_the_socket_door_alone() {
        use axum::extract::FromRequestParts as _;
        let read = |door: Option<crate::Door>| async move {
            let mut request = axum::http::Request::builder()
                .uri("/api/zones")
                .body(())
                .unwrap();
            request.extensions_mut().insert(crate::Local {
                uid: 998,
                pid: None,
            });
            if let Some(door) = door {
                request.extensions_mut().insert(door);
            }
            let (mut parts, ()) = request.into_parts();
            FromSocket::from_request_parts(&mut parts, &())
                .await
                .unwrap()
                .0
        };
        assert!(read(Some(crate::Door::Socket)).await.is_some());
        for door in [Some(crate::Door::Api), Some(crate::Door::Console), None] {
            assert!(read(door).await.is_none(), "{door:?}");
        }
    }

    /// The kernel's word counts for a host of the loopback, in any case and with any port, and
    /// for no `Host` at all. Every other host fails it, so a page that rebinds its own name to
    /// `127.0.0.1` gets no word. Break: return true from `loopback_host`, or drop its port check.
    #[test]
    fn the_kernels_word_counts_for_a_host_of_the_loopback_alone() {
        let origin_form: axum::http::Uri = "/api/server".parse().unwrap();
        assert!(kernels_word_counts(&origin_form, &HeaderMap::new()));
        for host in [
            "localhost",
            "LocalHost",
            "localhost:8080",
            "localhost:",
            "127.0.0.1",
            "127.0.0.1:80",
            "[::1]",
            "[::1]:8080",
        ] {
            let sent = headers(&[("host", host)]);
            assert!(kernels_word_counts(&origin_form, &sent), "{host}");
        }
        for host in [
            "evil.example:8080",
            "evil.example",
            "localhost.",
            "localhost.evil.example",
            "evil.localhost",
            "localhost:8080:1",
            "localhost:80a",
            "localhost:-1",
            "user@localhost",
            "127.0.0.2",
            "127.0.0.1.evil.example",
            "0.0.0.0:8080",
            "[::2]",
            "[0:0:0:0:0:0:0:1]",
            "::1",
            "",
        ] {
            let sent = headers(&[("host", host)]);
            assert!(!kernels_word_counts(&origin_form, &sent), "{host}");
        }
        // Two `Host` headers fail, even where each is of the loopback.
        let twice = headers(&[("host", "localhost"), ("host", "localhost")]);
        assert!(!kernels_word_counts(&origin_form, &twice));
    }

    /// The host of a target in absolute form must pass as well, because HTTP reads it in place of
    /// `Host`, and `Host` still must. The command line sends `http://localhost/...` with
    /// `Host: localhost`, and keeps the word. Break: drop the check of `uri.authority()`.
    #[test]
    fn the_host_of_an_absolute_target_must_be_of_the_loopback_too() {
        let local = headers(&[("host", "localhost")]);
        for (target, counts) in [
            ("http://localhost/api/server", true),
            ("http://127.0.0.1:8080/api/server", true),
            ("http://[::1]/api/server", true),
            ("http://evil.example/api/server", false),
            ("http://evil.example:8080/api/server", false),
            ("http://user@localhost/api/server", false),
        ] {
            let uri: axum::http::Uri = target.parse().unwrap();
            assert_eq!(kernels_word_counts(&uri, &local), counts, "{target}");
            assert_eq!(
                kernels_word_counts(&uri, &HeaderMap::new()),
                counts,
                "{target} with no Host"
            );
        }
        // A target of the loopback does not stand for a `Host` that is not: both must pass. Break:
        // check the authority in place of `Host` where the target has one.
        let rebound = headers(&[("host", "evil.example:8080")]);
        let target: axum::http::Uri = "http://localhost/api/server".parse().unwrap();
        assert!(!kernels_word_counts(&target, &rebound));
    }

    /// `Origin`, whatever its value, and each header whose name starts with `Sec-Fetch-`, take the
    /// word away from a request that would keep it otherwise. A name that only starts like one
    /// does not. Break: drop the check of `Origin`, or of the prefix.
    #[test]
    fn a_header_that_a_browser_sends_takes_the_kernels_word_away() {
        let target: axum::http::Uri = "http://localhost/api/blocking/import".parse().unwrap();
        let local = ("host", "localhost");
        assert!(kernels_word_counts(&target, &headers(&[local])));
        for sent in [
            ("origin", "http://evil.example"),
            ("origin", "null"),
            ("Origin", "http://localhost:5173"),
            ("sec-fetch-site", "cross-site"),
            ("Sec-Fetch-Mode", "no-cors"),
            ("sec-fetch-dest", "image"),
            ("sec-fetch-user", "?1"),
            ("sec-fetch-storage-access", "none"),
        ] {
            assert!(
                !kernels_word_counts(&target, &headers(&[local, sent])),
                "{sent:?}"
            );
        }
        for kept in [("sec-fetchy", "1"), ("x-sec-fetch-site", "none")] {
            assert!(
                kernels_word_counts(&target, &headers(&[local, kept])),
                "{kept:?}"
            );
        }
    }

    /// A bearer token is read out of the header, in either spelling, and anything
    /// that is not one is not read as one.
    #[test]
    fn a_bearer_token_is_two_halves_of_one_header() {
        let read = bearer(&headers(&[("authorization", "Bearer abc.def")])).expect("a token");
        assert_eq!(read.id, "abc");
        assert_eq!(read.secret, Secret::new("def"));
        assert!(bearer(&headers(&[("authorization", "bearer abc.def")])).is_some());

        for value in [
            "",
            "Basic abc.def",
            "Bearer nodot",
            "Bearer .def",
            "abc.def",
        ] {
            assert!(
                bearer(&headers(&[("authorization", value)])).is_none(),
                "{value:?} was read as a token"
            );
        }
    }

    /// The session cookie is found among others, and a cookie header without it is
    /// not mistaken for one. A cookie of the name of another door is none either: the name of a
    /// TCP door does not match the name of the socket inside it, nor the other way round.
    #[test]
    fn the_session_cookie_is_found_among_others() {
        let read = cookie(
            COOKIE,
            &headers(&[("cookie", "theme=dark; tadoru_session=sid.secret; other=1")]),
        )
        .unwrap()
        .expect("a session");
        assert_eq!(read.id, "sid");
        assert_eq!(read.secret, Secret::new("secret"));

        let none = |name, value| cookie(name, &headers(&[("cookie", value)])).unwrap();
        assert!(none(COOKIE, "theme=dark").is_none());
        assert!(none(COOKIE, "tadoru_session=nodot").is_none());
        assert!(none(TCP_COOKIE, "tadoru_session=sid.secret").is_none());
        assert!(none(COOKIE, "__Host-tadoru_session=sid.secret").is_none());
        let read = none(
            TCP_COOKIE,
            "tadoru_session=a.b; __Host-tadoru_session=sid.secret",
        );
        assert_eq!(read.expect("a session").id, "sid");
    }

    /// A flood of refusals leaves at most [`Refusals::LINES`] lines in a minute, however many accounts
    /// and rights it names. Break: bound the lines of one account alone.
    #[test]
    fn many_refused_accounts_do_not_fill_the_log() {
        let (kept, guard) = crate::testing::capture();
        let refusals = Refusals::default();
        for account in 0..500 {
            let caller = Caller {
                read: std::time::Instant::now(),
                id: format!("account-{account}"),
                name: String::from("v"),
                role: Role::Limited,
                rights: Rights::default(),
                how: How::Token,
                acting: tadoru_core::Acting::server(),
                proved: None,
            };
            refusals.say(&caller, "the right `view` on `zones`", None);
        }
        drop(guard);
        let lines = kept.text().matches("lacks a right").count();
        assert_eq!(lines, Refusals::LINES);
    }

    /// One wrong try: reserve, then fail.
    fn fail(attempts: &std::sync::Arc<Attempts>, key: &str) {
        attempts.allow_ids(&[key]).expect("still allowed").failed();
    }

    /// Failures are counted per identifier, refused past the limit, and forgotten
    /// when the identifier succeeds.
    #[test]
    fn too_many_failures_wait() {
        let attempts = std::sync::Arc::new(Attempts::default());
        for _ in 0..FAILURES {
            fail(&attempts, "t1");
        }
        let problem = attempts.allow_ids(&["t1"]).expect_err("that is enough");
        assert_eq!(problem.status, StatusCode::TOO_MANY_REQUESTS.as_u16());

        // Another identifier is unaffected, which is what "per identifier" means.
        drop(attempts.allow_ids(&["t2"]).expect("a different token"));
    }

    /// Ten wrong tries reach the limit, not five: a failure adds nothing to the count that its
    /// reservation already took. The numbers are written out, so a change of `FAILURES` fails here.
    #[test]
    fn ten_wrong_tries_and_not_five_reach_the_limit() {
        let attempts = std::sync::Arc::new(Attempts::default());
        for _ in 0..9 {
            fail(&attempts, "alice");
        }
        assert_eq!(attempts.failures("alice"), 9);
        fail(&attempts, "alice");
        assert_eq!(attempts.failures("alice"), 10);
        attempts.allow_ids(&["alice"]).expect_err("the eleventh");
    }

    /// A key twice in one attempt, or two long keys that share the bucket, count once.
    #[test]
    fn a_key_twice_counts_once() {
        let attempts = std::sync::Arc::new(Attempts::default());
        for _ in 0..9 {
            fail(&attempts, "x");
        }
        let both = attempts.allow_ids(&["x", "x"]).expect("the tenth try");
        assert_eq!(attempts.reserved("x"), 1);
        both.failed();
        assert_eq!(attempts.failures("x"), 10);

        let long = |n: usize| format!("{}{n}", "a".repeat(KEY_LONGEST));
        attempts
            .allow_ids(&[&long(1), &long(2)])
            .expect("room")
            .failed();
        assert_eq!(attempts.failures(&long(3)), 1);
    }

    /// The tries in flight cannot fill the map. Past `IN_FLIGHT` keys held open, a new key is
    /// refused, and the map stays bounded.
    #[test]
    fn the_tries_in_flight_cannot_fill_the_map() {
        let attempts = std::sync::Arc::new(Attempts::default());
        let names: Vec<String> = (0..IN_FLIGHT).map(|n| format!("held{n}")).collect();
        let held: Vec<Reservation> = names
            .iter()
            .map(|name| attempts.allow_ids(&[name]).expect("room"))
            .collect();
        let problem = attempts
            .allow_ids(&["one more"])
            .expect_err("the tries in flight have no room for it");
        assert_eq!(problem.status, StatusCode::TOO_MANY_REQUESTS.as_u16());
        assert_eq!(problem.kind, "/problems/too-many-in-flight");
        assert_eq!(attempts.locked().len(), IN_FLIGHT);
        // A key already in flight can take another try.
        drop(attempts.allow_ids(&["held0"]).expect("a key already held"));
        drop(held);
        drop(
            attempts
                .allow_ids(&["one more"])
                .expect("the room came back"),
        );
    }

    /// A full map of keys at their limit drops the oldest, so a victim whose count an attacker
    /// fills last keeps it while fresh keys come. Dropping the newest let one fresh key flush the
    /// victim each cycle. Found by review.
    #[test]
    fn a_full_map_drops_the_oldest_key_at_the_limit_and_not_the_newest() {
        let attempts = std::sync::Arc::new(Attempts::default());
        for n in 0..(TRACKED - 1) {
            for _ in 0..10 {
                fail(&attempts, &format!("t{n}"));
            }
        }
        for _ in 0..10 {
            fail(&attempts, "victim");
        }
        assert_eq!(attempts.locked().len(), TRACKED);
        for n in 0..100 {
            fail(&attempts, &format!("fresh{n}"));
        }
        assert_eq!(attempts.locked().len(), TRACKED);
        assert_eq!(attempts.failures("t0"), 0, "the oldest went first");
        assert_eq!(
            attempts.failures("victim"),
            10,
            "the victim's count was flushed"
        );
        attempts
            .allow_ids(&["victim"])
            .expect_err("the victim still waits");
    }

    /// A victim below the limit keeps its count against keys with fewer failures, though it is
    /// the oldest of them. Found by review.
    #[test]
    fn a_full_map_drops_the_key_with_the_fewest_failures_first() {
        let attempts = std::sync::Arc::new(Attempts::default());
        for _ in 0..9 {
            fail(&attempts, "victim");
        }
        for n in 0..(TRACKED - 1) {
            fail(&attempts, &format!("t{n}"));
        }
        fail(&attempts, "fresh");
        assert_eq!(attempts.locked().len(), TRACKED);
        assert_eq!(
            attempts.failures("victim"),
            9,
            "the victim's count was flushed"
        );
        assert_eq!(
            attempts.failures("t0"),
            0,
            "the oldest key of one failure went"
        );
    }

    /// A refused attempt drops nothing from a full map.
    #[test]
    fn a_refusal_drops_nothing() {
        let attempts = std::sync::Arc::new(Attempts::default());
        for _ in 0..10 {
            fail(&attempts, "b");
        }
        for n in 0..(TRACKED - 1) {
            fail(&attempts, &format!("t{n}"));
        }
        assert_eq!(attempts.locked().len(), TRACKED);
        attempts
            .allow_ids(&["fresh", "b"])
            .expect_err("b is at its limit");
        assert_eq!(attempts.locked().len(), TRACKED);
        assert!(!attempts.locked().contains_key("id socket fresh"));
        assert_eq!(
            attempts.failures("t0"),
            1,
            "the refusal dropped another key"
        );
    }

    /// `check` refuses as `allow` would, and reserves nothing.
    /// Each kind of refusal logs once in a window, so a key refused in flight first still logs the
    /// lockout that follows, where its failures never went back to 0. Each line is written with
    /// the lock of the counts free, through `allow` and through `check`. Found by review.
    #[test]
    fn each_kind_of_refusal_logs_once_with_the_lock_free() {
        /// Records, for each event, whether the lock of the counts was free.
        struct Probe(Arc<Attempts>, Arc<Mutex<Vec<bool>>>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Probe {
            fn on_event(
                &self,
                _: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                let free = self.0.counted.try_lock().is_ok();
                self.1.lock().unwrap().push(free);
            }
        }
        use std::sync::Arc;
        use tracing_subscriber::layer::SubscriberExt as _;
        let (kept, _logging) = crate::testing::capture();
        let attempts = Arc::new(Attempts::default());
        let free = Arc::new(Mutex::new(Vec::new()));
        let sink = kept.clone();
        let subscriber = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(move || sink.clone()),
            )
            .with(Probe(Arc::clone(&attempts), Arc::clone(&free)));
        let _probing = tracing::subscriber::set_default(subscriber);
        for _ in 0..3 {
            fail(&attempts, "k");
        }
        let held: Vec<_> = (0..FAILURES - 3)
            .map(|_| attempts.allow_ids(&["k"]).expect("room"))
            .collect();
        attempts
            .allow_ids(&["k"])
            .expect_err("the tries in flight fill the key");
        attempts.check_ids(&["k"]).expect_err("still full");
        for attempt in held {
            attempt.failed();
        }
        attempts.check_ids(&["k"]).expect_err("at the limit");
        attempts.allow_ids(&["k"]).expect_err("still at the limit");
        let logged = kept.text();
        let lines: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("WARN"))
            .collect();
        assert_eq!(lines.len(), 2, "{logged}");
        assert!(lines[0].contains(r#"refusal="in_flight""#), "{logged}");
        assert!(lines[1].contains(r#"refusal="attempts""#), "{logged}");
        assert_eq!(
            *free.lock().unwrap(),
            [true, true],
            "a line was written under the lock"
        );
    }

    /// The first refusal of a key logs, after the lock is dropped, and so does the first once its
    /// window starts again: here the first failure restarts the window that the attempts in flight
    /// refused in. Each line names its refusal, and a flood adds none.
    #[test]
    fn the_first_refusal_of_a_window_logs() {
        let (kept, _logging) = crate::testing::capture();
        let attempts = std::sync::Arc::new(Attempts::default());
        let held: Vec<_> = (0..FAILURES)
            .map(|_| attempts.allow_ids(&["k"]).expect("room"))
            .collect();
        attempts
            .check_ids(&["k"])
            .expect_err("the tries in flight fill the key");
        attempts.check_ids(&["k"]).expect_err("still full");
        for attempt in held {
            attempt.failed();
        }
        attempts.check_ids(&["k"]).expect_err("at the limit");
        attempts.check_ids(&["k"]).expect_err("still at the limit");
        let logged = kept.text();
        let lines: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("WARN"))
            .collect();
        assert_eq!(lines.len(), 2, "{logged}");
        assert!(lines[0].contains(r#"refusal="in_flight""#), "{logged}");
        assert!(lines[1].contains(r#"refusal="attempts""#), "{logged}");
        assert!(
            lines.iter().all(|line| line.contains(r#"key="id socket""#)),
            "{logged}"
        );
    }

    #[test]
    fn a_check_reserves_nothing() {
        let attempts = std::sync::Arc::new(Attempts::default());
        attempts.check_ids(&["alice"]).expect("nothing counted yet");
        assert!(attempts.locked().is_empty());
        for _ in 0..10 {
            fail(&attempts, "alice");
        }
        attempts.check_ids(&["alice"]).expect_err("at the limit");
        assert_eq!(attempts.reserved("alice"), 0);
    }

    /// A success forgets the failures, so somebody who types their password wrong
    /// twice and then right is not held up.
    #[test]
    fn a_success_forgets_the_failures() {
        let attempts = std::sync::Arc::new(Attempts::default());
        for _ in 0..(FAILURES - 1) {
            fail(&attempts, "t1");
        }
        attempts.allow_ids(&["t1"]).expect("one more").succeeded();
        assert_eq!(attempts.failures("t1"), 0);
        for _ in 0..(FAILURES - 1) {
            fail(&attempts, "t1");
        }
    }

    /// Good and bad tries of one identifier at once count the bad ones alone. A success that
    /// lands beside them clears the failures that are done, and leaves the reservations of the
    /// tries still in flight, which then count as they settle.
    #[test]
    fn good_and_bad_tries_at_once_count_the_bad_ones() {
        let attempts = std::sync::Arc::new(Attempts::default());
        let bad: Vec<Reservation> = (0..3)
            .map(|_| attempts.allow_ids(&["t1"]).expect("room"))
            .collect();
        let good = attempts.allow_ids(&["t1"]).expect("room");
        assert_eq!(attempts.reserved("t1"), 4);
        good.succeeded();
        assert_eq!(attempts.reserved("t1"), 3, "the success took the others");
        for reservation in bad {
            reservation.failed();
        }
        assert_eq!(attempts.failures("t1"), 3);
        assert_eq!(attempts.reserved("t1"), 0);
    }

    /// The tries in flight count against the limit, so a hundred guesses at once cannot all pass
    /// before one of them is counted.
    #[test]
    fn tries_in_flight_count_against_the_limit() {
        let attempts = std::sync::Arc::new(Attempts::default());
        let held: Vec<Reservation> = (0..FAILURES)
            .map(|_| attempts.allow_ids(&["t1"]).expect("room"))
            .collect();
        attempts
            .allow_ids(&["t1"])
            .expect_err("ten in flight fill the key");
        drop(held);
        assert_eq!(attempts.reserved("t1"), 0);
        drop(
            attempts
                .allow_ids(&["t1"])
                .expect("the drops gave the room back"),
        );
    }

    /// A dropped reservation counts nothing, such as a 503 of the hashing permit or an error of
    /// the store, so a busy server locks nobody out.
    #[test]
    fn a_dropped_reservation_counts_nothing() {
        let attempts = std::sync::Arc::new(Attempts::default());
        for _ in 0..(FAILURES * 3) {
            drop(
                attempts
                    .allow_ids(&["alice"])
                    .expect("a drop never fills the key"),
            );
        }
        assert_eq!(attempts.failures("alice"), 0);
        assert_eq!(attempts.reserved("alice"), 0);
        assert!(attempts.locked().is_empty(), "an empty entry stayed");
    }

    /// A refusal on a later key reserves nothing on the keys before it.
    #[test]
    fn a_refusal_on_one_key_reserves_nothing_on_the_others() {
        let attempts = std::sync::Arc::new(Attempts::default());
        for _ in 0..FAILURES {
            fail(&attempts, "full");
        }
        attempts
            .allow_ids(&["first", "full"])
            .expect_err("the second key is at its limit");
        assert_eq!(attempts.reserved("first"), 0);
        assert_eq!(attempts.failures("first"), 0);
        assert!(
            !attempts.locked().contains_key("id socket first"),
            "an empty entry stayed"
        );

        // Both keys reserve and settle together.
        attempts.allow_ids(&["a", "b"]).expect("room").failed();
        assert_eq!((attempts.failures("a"), attempts.failures("b")), (1, 1));
    }

    /// A key longer than any credential this server accepts is counted under one
    /// shared bucket, so the map is bounded by its length as well as by its count.
    /// A login carries a user name and a bearer token carries an identifier, and both
    /// arrive before anything has authenticated the caller. Found by review.
    #[test]
    fn a_key_too_long_to_be_a_credential_shares_one_count() {
        let attempts = std::sync::Arc::new(Attempts::default());
        let long = |n: usize| format!("{}{n}", "a".repeat(KEY_LONGEST));

        for n in 0..FAILURES {
            fail(&attempts, &long(n as usize));
        }
        assert_eq!(
            attempts.locked().len(),
            1,
            "each long key kept its own entry"
        );

        // Every key that long is now at the limit, which is stricter and is the point:
        // none of them can be a name or an identifier this server issued.
        attempts
            .allow_ids(&[&long(999)])
            .expect_err("a key that long shares a count that is spent");

        // And a name a person can have is untouched by it.
        drop(
            attempts
                .allow_ids(&["alice"])
                .expect("a real name is unaffected"),
        );
    }

    fn address(text: &str) -> Option<IpAddr> {
        Some(text.parse().unwrap())
    }

    /// The prefix of IPv4 is the whole address, of IPv6 the first 64 bits, and a mapped IPv4
    /// address counts as its IPv4 address. Only IPv6 has a key of the `/48`.
    #[test]
    fn the_keys_of_an_address_name_its_prefix() {
        let texts = |class, from: &str, what| -> Vec<String> {
            Key::of(class, address(from), what)
                .into_iter()
                .map(|key| key.text)
                .collect()
        };
        assert_eq!(
            texts(Class::Login, "192.0.2.7", "alice"),
            ["name 192.0.2.7 alice", "login 192.0.2.7"]
        );
        assert_eq!(
            texts(Class::Login, "::ffff:192.0.2.7", "alice"),
            ["name 192.0.2.7 alice", "login 192.0.2.7"]
        );
        assert_eq!(
            texts(Class::Credential, "2001:db8:1:2:3:4:5:6", "tok"),
            [
                "id 2001:db8:1:2::/64 tok",
                "cred 2001:db8:1:2::/64",
                "cred 2001:db8:1::/48"
            ]
        );
        assert_eq!(texts(Class::Login, "::1", "x")[0], "name ::/64 x");
        let socket: Vec<String> = Key::of(Class::Login, None, "uid:1000 alice")
            .into_iter()
            .map(|key| key.text)
            .collect();
        assert_eq!(socket, ["name socket uid:1000 alice"]);
        let prefix = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().ok();
        for (what, widest) in [
            ("a login", format!("user {}", "a".repeat(64))),
            (
                "a change of a password",
                format!("account {}", "a".repeat(64)),
            ),
            ("a setup", format!("setup {}", "a".repeat(64))),
        ] {
            let key = &Key::of(Class::Login, prefix, &widest)[0].text;
            assert!(
                key.len() <= KEY_LONGEST,
                "{what} falls in the shared bucket"
            );
        }
    }

    /// Two addresses of one `/64` share every count, and two `/64`s of one `/48` share the count
    /// of the `/48` alone.
    #[test]
    fn one_slash_64_shares_its_counts() {
        let texts = |from: &str| -> Vec<String> {
            Key::of(Class::Login, address(from), "alice")
                .into_iter()
                .map(|key| key.text)
                .collect()
        };
        assert_eq!(
            texts("2001:db8:1:2::1"),
            texts("2001:db8:1:2:ffff:ffff:ffff:ffff")
        );
        let (one, other) = (texts("2001:db8:1:2::1"), texts("2001:db8:1:3::1"));
        assert_ne!(one[0], other[0]);
        assert_ne!(one[1], other[1]);
        assert_eq!(one[2], other[2]);
    }

    /// No text that a caller sends makes a key of another kind: a setup token on the socket that
    /// names a prefix, or a name that names one, counts under its own key. Found by review.
    #[test]
    fn a_caller_cannot_spend_a_key_of_another_kind() {
        let attempts = std::sync::Arc::new(Attempts::default());
        let from = address("2001:db8:1:2::9");
        for id in [
            "2001:db8:1:2::/64",
            "2001:db8:1::/48",
            "2001:db8:1:2::/64 alice",
            "uid:1000 alice",
        ] {
            for _ in 0..10 {
                let setup = Key::of(Class::Login, None, &format!("setup {id}"));
                attempts.allow(&setup).unwrap().failed();
                // The old setup route sent the identifier bare. With one first word for every key
                // of the login class, these spent the keys of alice's prefix.
                if id.contains('/') {
                    attempts
                        .allow(&Key::of(Class::Login, None, id))
                        .unwrap()
                        .failed();
                }
                attempts
                    .allow(&Key::of(Class::Credential, None, id))
                    .unwrap()
                    .failed();
            }
        }
        let alice = Key::of(Class::Login, from, "alice");
        for key in &alice {
            assert_eq!(attempts.count(&key.text), (0, 0), "{}", key.text);
        }
        attempts
            .allow(&Key::of(Class::Login, None, "uid:1000 alice"))
            .expect("alice from her own uid")
            .succeeded();
    }

    /// A full map reads the limit of each key: an address below its limit of 30 goes before an
    /// identifier at its limit of 10, though its count is higher.
    #[test]
    fn a_full_map_reads_the_limit_of_each_key() {
        let attempts = std::sync::Arc::new(Attempts::default());
        for n in 0..(TRACKED - 1) {
            for _ in 0..10 {
                fail(&attempts, &format!("t{n}"));
            }
        }
        // Twenty failures of one address, each under a name of its own, newest of all.
        let from = address("192.0.2.7");
        for n in 0..20 {
            let keys = Key::of(Class::Credential, from, &format!("t{n}"));
            if let Ok(attempt) = attempts.allow(&keys[1..]) {
                attempt.failed();
            }
        }
        assert_eq!(attempts.count("cred 192.0.2.7"), (20, 0));
        fail(&attempts, "fresh");
        assert_eq!(
            attempts.count("cred 192.0.2.7"),
            (0, 0),
            "the address below its limit went first"
        );
        assert_eq!(attempts.failures("t0"), 10, "a key at its limit went first");
    }

    /// A console that polls with a good token from one address is never refused.
    #[test]
    fn a_hundred_good_tokens_from_one_address_all_answer() {
        let attempts = std::sync::Arc::new(Attempts::default());
        for _ in 0..100 {
            attempts
                .allow(&Key::of(Class::Credential, address("192.0.2.7"), "tok"))
                .expect("a good token is never refused")
                .succeeded();
        }
        assert!(attempts.locked().is_empty(), "a success left a count");
    }

    /// Thirty-one bad tokens at once from one address: the key of the address refuses one, even
    /// though each token is new.
    #[test]
    fn thirty_one_bad_tokens_at_once_reach_the_limit_of_the_address() {
        let attempts = std::sync::Arc::new(Attempts::default());
        let names: Vec<String> = (0..31).map(|n| format!("tok{n}")).collect();
        let answers: Vec<_> = names
            .iter()
            .map(|name| attempts.allow(&Key::of(Class::Credential, address("192.0.2.7"), name)))
            .collect();
        let refused: Vec<&Problem> = answers
            .iter()
            .filter_map(|answer| answer.as_ref().err())
            .collect();
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].status, StatusCode::TOO_MANY_REQUESTS.as_u16());
        assert_eq!(refused[0].kind, "/problems/too-many-in-flight");
        for answer in answers.into_iter().flatten() {
            answer.failed();
        }
        assert_eq!(attempts.count("cred 192.0.2.7"), (30, 0));
    }

    /// A stranger who locks a name from one address leaves it open from another, and a success
    /// clears the name but not the failures of its address.
    #[test]
    fn a_name_locked_from_one_address_is_open_from_another() {
        let attempts = std::sync::Arc::new(Attempts::default());
        let login = |from: &str| Key::of(Class::Login, address(from), "alice");
        for _ in 0..10 {
            attempts.allow(&login("198.51.100.9")).unwrap().failed();
        }
        attempts
            .allow(&login("198.51.100.9"))
            .expect_err("the stranger's address is at the limit of the name");
        attempts
            .allow(&login("192.0.2.7"))
            .expect("alice from her own address")
            .succeeded();

        for _ in 0..3 {
            attempts.allow(&login("192.0.2.7")).unwrap().failed();
        }
        attempts.allow(&login("192.0.2.7")).unwrap().succeeded();
        assert_eq!(attempts.count("name 192.0.2.7 alice"), (0, 0));
        assert_eq!(
            attempts.count("login 192.0.2.7"),
            (3, 0),
            "the address kept its count"
        );
    }

    /// Failures from 200 `/64`s of one `/48` reach the limit of the `/48`, 120, though no `/64`
    /// reaches its own.
    #[test]
    fn many_slash_64s_of_one_slash_48_reach_its_limit() {
        let attempts = std::sync::Arc::new(Attempts::default());
        let mut refused = 0;
        for n in 0..200u16 {
            let from = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 7, n, 0, 0, 0, 1));
            match attempts.allow(&Key::of(Class::Login, Some(from), "alice")) {
                Ok(attempt) => attempt.failed(),
                Err(_) => refused += 1,
            }
        }
        assert_eq!(refused, 80);
        assert_eq!(attempts.count("login 2001:db8:7::/48"), (120, 0));
    }

    /// Bad tokens spend the budget of credentials and leave the budget of a login whole.
    #[test]
    fn bad_tokens_leave_the_login_budget_whole() {
        let attempts = std::sync::Arc::new(Attempts::default());
        for n in 0..30 {
            attempts
                .allow(&Key::of(
                    Class::Credential,
                    address("192.0.2.7"),
                    &format!("tok{n}"),
                ))
                .unwrap()
                .failed();
        }
        attempts
            .allow(&Key::of(
                Class::Credential,
                address("192.0.2.7"),
                "one more",
            ))
            .expect_err("the credentials of the address are spent");
        attempts
            .allow(&Key::of(Class::Login, address("192.0.2.7"), "alice"))
            .expect("a login has a budget of its own")
            .succeeded();
    }

    /// The map cannot grow without bound, because a caller chooses the keys. And an
    /// identifier that has reached the limit survives the pruning: otherwise
    /// somebody could flush a victim's count with invented identifiers. A key with a try in
    /// flight survives it too.
    #[test]
    fn the_count_is_bounded_and_keeps_what_matters() {
        let attempts = std::sync::Arc::new(Attempts::default());
        for _ in 0..FAILURES {
            fail(&attempts, "victim");
        }
        let in_flight = attempts.allow_ids(&["in flight"]).expect("room");
        for n in 0..(TRACKED + 100) {
            fail(&attempts, &format!("t{n}"));
        }

        assert!(
            attempts.locked().len() <= TRACKED,
            "it remembered {} identifiers",
            attempts.locked().len()
        );
        attempts
            .allow_ids(&["victim"])
            .expect_err("the victim's count was flushed");
        assert_eq!(
            attempts.reserved("in flight"),
            1,
            "a try in flight was dropped"
        );
        in_flight.failed();
        assert_eq!(attempts.failures("in flight"), 1);
    }
}
