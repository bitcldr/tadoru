//! Ariadne: DNS and DHCP server.
//!
//! This binary stays thin: read the bootstrap config (phase 03), wire the
//! crates together, run. See docs/00-project/01-architecture.md.

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    tracing::info!(version = env!("CARGO_PKG_VERSION"), "ariadne starting");

    // Phase 01: build the tokio runtime, spawn UDP/TCP listeners onto the
    // pipeline. Entry point: docs/01-wire-format-and-transports/00-phase.md.
}
