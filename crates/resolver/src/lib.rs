pub mod client;
pub mod error;
pub mod request;
pub mod resolution;
pub mod telemetry;
pub mod upstream;

pub use client::UpstreamClient;
pub use error::UpstreamError;
pub use request::Request;
pub use resolution::{Resolution, RetryPolicy};
pub use upstream::{Upstream, UpstreamAddress, UpstreamProtocol};
