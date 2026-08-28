//! The transport-neutral request pipeline: parsed query in, response out.
//!
//! Every transport (UDP, TCP, later DoT/DoH/DoQ) calls `DnsService::handle`.
//! Stages: decode -> policy -> route -> answer -> finalize.
//! See docs/01-wire-format-and-transports/07-request-pipeline.md.
