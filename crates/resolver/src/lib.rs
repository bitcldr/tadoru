mod alias_chain;
pub mod allowance;
pub mod anchors;
pub mod assemble;
mod budget;
pub mod cacheable;
pub mod case;
pub mod chain;
pub mod chase;
pub mod check_soa;
pub mod client;
mod connect_exact;
mod connections;
mod crypto;
pub mod delegation;
pub mod delegations;
pub mod denial;
pub mod dns_client;
mod doh;
mod doq;
mod dot;
pub mod edns_marks;
pub mod error;
mod evidence;
pub mod gate;
pub mod health;
mod hop_proofs;
mod http3;
mod http3_cut;
mod http3_quic;
pub mod inflight;
pub mod iterate;
pub mod keys;
pub mod local_root;
pub mod look;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod lossy;
pub mod minimise;
pub mod notify;
pub mod nsec3;
pub mod offer;
pub mod path;
pub mod payload_marks;
pub mod ports;
pub mod priming;
mod proxy;
mod quic;
mod recent;
pub mod request;
pub mod resolution;
mod rest;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod scripted;
pub mod selection;
pub mod serial_time;
pub mod signature;
mod spend;
pub mod step;
pub mod stub;
pub mod subnet;
pub mod synthesis;
mod tcp;
pub mod telemetry;
#[cfg(any(test, feature = "test-signing"))]
pub mod testing;
pub mod tls;
pub mod transfer;
pub mod update_forward;
pub mod upstream;
pub mod walk;
#[cfg(any(test, all(debug_assertions, feature = "test-routes")))]
mod walk_routes;
// A build without debug assertions does not hold the module above. This empty one of its name makes
// such a build fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-routes"))]
mod walk_routes {}
pub mod wall;
pub mod xot;
pub mod zonemd;

/// The target of the four log lines that report a fault of one resolution: three about an alias
/// chain, written by `pipeline`, and one about a reply that changed the case of the question. The
/// setting `log_resolution_errors` drops them by this target, and the ring takes it as the server's.
pub const RESOLUTION_TARGET: &str = "resolution";

pub use alias_chain::{AliasWalk, ChainEnd, MOST_ALIASES, Unreadable, WalkEnd};
pub use allowance::{Allowance, BoundStep, Used};
pub use anchors::{
    AnchorKey, Anchors, BuiltIn, Change, Effect, KeyState, Observed, ROOT_ANCHORS, Tracker,
    TrustAnchors,
};
pub use assemble::{
    Aggressive, CachedAnswer, Due, assemble, assemble_reaching, assemble_stale, due_at,
};
pub use budget::{DEFAULT_MAX_SOCKETS, SocketBudget};
pub use cacheable::{Cacheable, cacheable};
pub use case::CaseMarks;
pub use chain::{Above, Chain, ChainReply, Epoch, Heard, KeptBytes, Link, Proved, ReplyBound};
pub use chase::{
    Chase, Chased, CopyFailure, DecidedBy, DenialSets, Judged, MOST_QUESTIONS, Share, Speaker,
    Trust, Validator, Verdict,
};
pub use check_soa::{CheckFailed, Checked};
pub use client::{Ask, Encrypted, Exchange, UpstreamClient};
pub use delegation::{Delegation, Known, Signer, Source};
pub use delegations::Delegations;
pub use denial::Unproven;
pub use edns_marks::EdnsMarks;
pub use error::UpstreamError;
pub use health::{DEFAULT_ALPHA_PERCENT, UpstreamHealth};
pub use hop_proofs::hop_proofs;
pub use inflight::{Admitted, Answered, InFlight, Joined, Leader, Waiting};
pub use iterate::{Iteration, IterationError, Parallel, Walked, Withdraw, WithdrawFlush};
pub use keys::{
    CandidateKeys, DsMatch, EntryKeys, Sha1, Support, Unmatched, UnsupportedWhy, Unusable, ZoneKeys,
};
pub use local_root::{
    CopyExpiry, CopyGeneration, LocalRoot, LocalRootReport, Placement, RootIndex, RootShapeError,
};
pub use minimise::{Minimiser, Mode};
pub use notify::{NotifyExchange, NotifyOutcome};
pub use offer::Offer;
pub use path::Path;
pub use payload_marks::PayloadMarks;
pub use ports::PortSet;
pub use priming::{DEFAULT_RETRY_FLOOR, PrimingError, ROOT_HINTS, Refused, primed};
pub use proxy::ProxyPassword;
pub use request::{Recursion, Request, Sending};
pub use resolution::{
    Candidate, Entrant, Judgement, Race, RaceEnd, RaceFailure, RaceJudge, RacePick, RaceRuling,
    Resolution, RetryPolicy, fallback, is_failure_code, pick_in_race,
};
pub use selection::{Family, ServerHealth};
pub use serial_time::{SerialTime, Window};
pub use signature::{CryptoBudget, CryptoLimits, Expansion, Unverified, Verified};
pub use spend::{Spend, offer_of};
pub use step::{Asked, Denial, DenialKind, Intermediate, Query, Reading, Step, Useless};
pub use stub::{ProbeReply, StubStart, StubWalk};
pub use synthesis::{Synthesis, Synthesized, Wildcard, learn, synthesize};
pub use tls::TlsClients;
#[cfg(fuzzing)]
pub use transfer::fuzzing::transfer_in_for_fuzzing;
pub use transfer::{Received, TransferAsk, TransferFailed};
pub use update_forward::{
    Delivery, ForwardFailed, ForwardRequest, ForwardWay, Forwarded, Listening, Plain,
    SocketReservation, signed_mac_fits,
};
pub use upstream::{Upstream, UpstreamAddress, UpstreamProtocol};
pub use walk::{Bound, Limits, Spent, Walk};
pub use wall::{Wall, grace_name};
pub use zonemd::ApexSets;
