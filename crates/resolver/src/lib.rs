pub mod client;
pub mod error;
pub mod resolution;
pub mod telemetry;
pub mod upstream;

pub use client::UpstreamClient;
pub use error::UpstreamError;
pub use resolution::{Resolution, RetryPolicy};
pub use upstream::{Upstream, UpstreamAddress, UpstreamProtocol};
