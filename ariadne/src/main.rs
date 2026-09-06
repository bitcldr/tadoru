//! Ariadne: a DNS and DHCP server.
//!
//! This binary stays thin. It reads the bootstrap configuration in phase 03,
//! wires the crates together, and runs. See `docs/00-project/01-architecture.md`.

use std::net::SocketAddr;

use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};
use pipeline::{DnsService, telemetry};

/// Where to listen until phase 03 reads a configuration file.
///
/// Port 5300 rather than 53, because 53 needs privilege that a development run
/// does not have. Phase 04 binds 53 and then drops privilege.
const DEFAULT_ADDRESS: &str = "127.0.0.1:5300";

/// The largest UDP answer we send. 1232 is the DNS Flag Day 2020 value.
const MAX_UDP_PAYLOAD: u16 = 1232;

/// Where `/metrics` is served during development.
///
/// Bound to the loopback address, because these numbers describe the inside of
/// the server and belong to whoever runs it. Phase 03 moves this behind the
/// management API, which has authentication.
const METRICS_ADDRESS: &str = "127.0.0.1:9153";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let address: SocketAddr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| DEFAULT_ADDRESS.to_string())
        .parse()?;

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(address))
}

async fn run(address: SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
    install_metrics()?;

    let service = DnsService::new();
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get());

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        %address,
        metrics = METRICS_ADDRESS,
        workers,
        "ariadne starting"
    );

    let udp = tokio::spawn(server::udp::serve(
        address,
        service,
        MAX_UDP_PAYLOAD,
        workers,
    ));
    let tcp = tokio::spawn(server::tcp::serve(address, service, MAX_UDP_PAYLOAD));

    // Either listener stopping means the server no longer does what it promises,
    // so the process ends and reports the failure. A supervisor that reads the
    // exit status can then restart it.
    let (name, outcome) = tokio::select! {
        result = udp => ("UDP", result),
        result = tcp => ("TCP", result),
    };

    match outcome {
        Ok(Ok(())) => Err(format!("the {name} listener stopped").into()),
        Ok(Err(error)) => Err(format!("the {name} listener failed: {error}").into()),
        Err(error) => Err(format!("the {name} listener panicked: {error}").into()),
    }
}

/// Serve `/metrics` in the Prometheus text format.
///
/// The histogram gets bucket edges chosen for DNS. An exporter's defaults start
/// at a few milliseconds, which puts every cached answer in one bucket and shows
/// nothing.
fn install_metrics() -> Result<(), Box<dyn std::error::Error>> {
    let address: SocketAddr = METRICS_ADDRESS.parse()?;
    PrometheusBuilder::new()
        .with_http_listener(address)
        .set_buckets_for_metric(
            Matcher::Full(telemetry::QUERY_DURATION.to_string()),
            telemetry::DURATION_BUCKETS,
        )?
        .install()?;
    Ok(())
}
