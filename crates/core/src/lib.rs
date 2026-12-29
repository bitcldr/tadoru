//! Shared domain types: cache keys, access lists, clients, command ids, the clock gate, the
//! revision of the configuration, times of the wall clock, the destinations of a query, the class
//! of an address, the bands of time that the statistics count in, the figures of each upstream, the
//! rights of a caller, and the keys of TSIG with their HMAC.
//!
//! This crate exists to keep dependency arrows pointing one way (for example, cache keys live here
//! so `resolver` can depend on `cache` and never the reverse).
pub mod access;
pub mod account;
pub mod acme;
pub mod acting;
pub mod address;
pub mod aname;
pub mod anchors;
pub mod bands;
#[cfg(test)]
mod bands_tests;
pub mod blocked;
pub mod cached;
pub mod certificate;
pub mod client;
pub mod client_query;
pub mod client_secret;
pub mod client_target;
pub mod clock;
pub mod command;
pub mod destination;
pub mod discovery;
pub mod expiry;
pub mod exposure;
pub mod forward;
pub mod forwarder;
pub mod hops;
pub mod identity;
pub mod key;
pub mod listen_entry;
pub mod listener_device;
pub mod local_use;
pub mod login_provider;
pub mod negative;
pub mod node_secret;
pub mod prefetch;
pub mod primary;
pub mod query_log_settings;
pub mod rates;
pub mod rebinding;
pub mod recursion;
pub mod redact;
pub mod release;
pub mod retry;
pub mod revision;
pub mod rights;
pub mod route;
pub mod secret;
pub mod serial_date;
pub mod serving;
pub mod shared_secret;
pub mod signatures;
pub mod signing_looks;
pub mod signing_report;
pub mod subnet;
pub mod switch;
pub mod task_ended;
pub mod totp;
pub mod transport;
pub mod tsig;
pub mod upstream_report;
pub mod value;
pub mod verifier;
pub mod wall_time;
pub mod zone_folder;

pub use access::{AccessEntry, AccessList, AccessProblem, AccessRefusal, Sign};
pub use account::{Role, check_display, check_name};
pub use acting::{Acting, WayIn};
pub use aname::{AnameOwnerReport, AnameReport, AnameSetState};
pub use anchors::{AnchorProblem, AnchorReport, AnchorStates, PendingAnchor};
pub use blocked::Blocked;
pub use cached::{Flushes, Seen};
pub use certificate::{
    CertificateOrigin, CertificateReport, CertificateState, Fingerprints, SELF_SIGNED_FILE,
    Validity,
};
pub use client::{
    ClientId, ClientName, Clients, GroupId, GroupName, NameProblem, NotAdded, Selectors,
    WrittenTwice,
};
pub use client_query::{AttemptTime, ClientQuestion, PayloadSize, QuestionRefusal};
pub use client_secret::{
    CLIENT_SECRET_FILE_MAX, SecretBinding, SignInWithheld, client_secret_file,
    split_client_secret_file,
};
pub use client_target::{
    ClientTarget, ClientTargetError, ClientTransport, NamedTarget, PlainTarget, PlainTransport,
};
pub use clock::{Clock, ClockGate, ClockReport};
pub use command::{Again, ChangeOrigin, CommandId, CommandState};
pub use discovery::{CertificateFit, DiscoveryReport, Upgrade};
pub use expiry::{ExpiryBlocked, ExpiryGate, ExpiryReport, ExpiryState, ExpiryTask, ZoneExpiry};
pub use exposure::{ExposedSetting, Exposure, ExposureReason};
pub use forward::{Dnssec, Forward, Forwards, StubRule, Via};
pub use forwarder::{
    Addresses, EncryptedForwarder, Encryption, Forwarder, ForwarderError, HostName,
    ListedAddresses, PeerName, UrlPath, Withheld,
};
pub use identity::{Delegated, Derived, Identity, Observed, PeerAddress};
pub use key::{CacheKey, Generation, PartRoute, Partition};
pub use listen_entry::{Device, ListenEntry, ListenEntryProblem, ListenList};
pub use listener_device::{DeviceFault, DeviceHeld, DeviceState, SocketCounts};
pub use negative::{NegativeAnchor, NegativeAnchorState, NegativeAnchors};
pub use node_secret::{
    BadValue, NodeSecret, Refusal, Reload, ReloadFailure, SecretFault, SecretProblem,
};
pub use prefetch::Prefetch;
pub use primary::{EncryptedPrimary, PrimaryError, PrimaryProtocol};
pub use rates::RateLimits;
pub use rebinding::{Reach, Rebinding};
pub use recursion::Recursion;
pub use release::{
    Newest, Prereleases, RELEASE_TAG_FORMS, Release, ReleaseFlags, ReleaseTagProblem, Version,
    VersionPart, VersionProblem,
};
pub use revision::Revision;
pub use route::{
    Bypass, BypassProblem, Destination, PasswordMisfit, Proxy, ProxyKind, ProxyProblem,
    RequestKind, Route, RouteProblem, Routes, Target, UserMisfit,
};
pub use secret::Secret;
pub use serving::{RetentionServed, Serving, TelemetryServed};
pub use shared_secret::{ServerSecret, SharedSecret};
pub use signatures::{Report, Signatures};
pub use signing_looks::{
    AskedParent, LookSources, MOST_MISSING, MOST_UNCONFIRMED, ParentEdit, ParentEdits,
    ParentShowed, RolloverWait, ServerDoubt, ServerOrigin, SigningLooks, StepDoubt, StepLook,
    StepMissing, StepServer, StepWait, StepWaitKind, UnconfirmedServer, ZoneLook, ZoneServer,
};
pub use signing_report::{
    RenewalFault, SigningReport, SigningTask, SigningTrouble, ZoneSigningReport,
};
pub use subnet::{DeclaredNetwork, SendBits, SubnetPolicy};
pub use switch::Switch;
pub use task_ended::TaskEnded;
pub use transport::Transport;
#[cfg(fuzzing)]
pub use tsig::fuzzing::tsig_stream_for_fuzzing;
pub use tsig::{
    TsigAlgorithm, TsigFileFault, TsigHmac, TsigKey, TsigKeyProblem, TsigKeys, TsigMac,
    TsigNotAdded,
};
pub use value::{
    BadAnswer, CryptoLimit, Denial, Evidence, Fault, Kept, NegativeAnswer, RecordSet, Undecided,
    Unsigned, Validation, Value,
};
pub use verifier::{
    Presented, VerifierError, hash_password, hash_token, token_matches, verifier_is_usable,
    verifier_is_weaker, verify_password,
};
pub use wall_time::{UnixMillis, UnixSeconds};
