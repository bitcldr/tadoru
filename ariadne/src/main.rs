//! Ariadne: a DNS and DHCP server.
//!
//! This binary stays thin. It reads the bootstrap configuration in phase 03,
//! wires the crates together, and runs. See `docs/00-project/01-architecture.md`.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use cache::telemetry as cache_telemetry;
use clap::Parser;
use config::{Bootstrap, RootArgs, Roots};
use metrics::gauge;
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};
use pipeline::{DnsService, telemetry};
use resolver::Upstream;

/// Where to listen until phase 03 reads a configuration file.
///
/// Port 5300 rather than 53, because 53 needs privilege that a development run
/// does not have. Phase 04 binds 53 and then drops privilege.
const DEFAULT_ADDRESS: &str = "127.0.0.1:5300";

/// The port an upstream listens on when the entry names no port.
const DNS_PORT: u16 = 53;

/// The largest UDP answer we send. 1232 is the DNS Flag Day 2020 value.
const MAX_UDP_PAYLOAD: u16 = 1232;

/// Where `/metrics` is served during development.
///
/// Bound to the loopback address, because these numbers describe the inside of
/// the server and belong to whoever runs it. Phase 03 moves this behind the
/// management API, which has authentication.
const METRICS_ADDRESS: &str = "127.0.0.1:9153";

/// Ariadne: a DNS and DHCP server.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Args {
    /// Where to answer DNS. Phase 03 moves this into node.toml.
    #[arg(default_value = DEFAULT_ADDRESS)]
    listen: SocketAddr,

    /// Set both storage roots underneath one directory. This is what the
    /// container image uses: one volume, two subdirectories.
    #[arg(long, value_name = "DIR")]
    data_dir: Option<PathBuf>,

    /// The config root, holding text you edit.
    #[arg(long, value_name = "DIR")]
    config_dir: Option<PathBuf>,

    /// The state root, holding what the server manages.
    #[arg(long, value_name = "DIR")]
    state_dir: Option<PathBuf>,

    /// Where the Unix sockets and the PID file go.
    #[arg(long, value_name = "DIR")]
    runtime_dir: Option<PathBuf>,
}

impl Args {
    fn roots(&self) -> RootArgs {
        RootArgs {
            data_dir: self.data_dir.clone(),
            config_dir: self.config_dir.clone(),
            state_dir: self.state_dir.clone(),
            runtime_dir: self.runtime_dir.clone(),
        }
    }
}

/// Print what went wrong the way a person reads it, and stop.
///
/// Returning the error from `main` would print its `Debug`, and a configuration
/// error's `Display` is the sentence that names the file, the setting and the
/// problem. That sentence is the whole reason the type carries those fields.
fn main() -> std::process::ExitCode {
    match start() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ariadne: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn start() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();
    let address = args.listen;

    // Where everything lives, before anything writes anything. `bootstrap.toml`
    // is looked for with the flags and the platform default, and nothing in it
    // can move the directory it is looked for in.
    let root_args = args.roots();
    let bootstrap = Bootstrap::read(&Roots::bootstrap_path(&root_args))?;
    let roots = Roots::resolve(&root_args, &bootstrap);
    tracing::info!(
        config = %roots.config,
        state = %roots.state,
        runtime = %roots.runtime,
        "storage roots"
    );

    let prepared = config::prepare(&roots)?;
    if prepared.was_first_boot() {
        tracing::info!(
            files = prepared.written.len(),
            path = %roots.config.path.display(),
            "first boot: wrote the default configuration"
        );
    }

    let upstreams = upstreams_from_env()?;

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(address, upstreams))
}

/// Upstream resolvers, from `ARIADNE_UPSTREAMS`, comma separated.
///
/// An environment variable and not a file, because `config` does not exist
/// until phase 03. `01-upstream-client.md` says the list is passed in for now,
/// and this is the passing in.
///
/// Unset means no forwarding, which is what the server did before this existed.
fn upstreams_from_env() -> Result<Vec<Upstream>, Box<dyn std::error::Error>> {
    let Ok(raw) = std::env::var("ARIADNE_UPSTREAMS") else {
        return Ok(Vec::new());
    };
    Ok(parse_upstreams(&raw)?)
}

/// Parse the list itself. An entry is an address, with the port after it or
/// left to default to 53.
fn parse_upstreams(raw: &str) -> Result<Vec<Upstream>, String> {
    let mut addresses = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        // A bare address first. An IPv6 address is full of colons, so looking
        // for a colon to decide whether a port is present reads `2001:db8::1`
        // as an address with a port on it and rejects the whole entry.
        let address = match entry.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, DNS_PORT),
            Err(_) => entry.parse::<SocketAddr>().map_err(|error| {
                format!("ARIADNE_UPSTREAMS entry {entry:?} is not an address: {error}")
            })?,
        };
        addresses.push(address);
    }
    // One upstream per address rather than one holding them all. They are
    // separate operators as far as this server knows, and phase 03 is where a
    // configuration file can say otherwise.
    Ok(addresses.into_iter().map(|a| Upstream::udp([a])).collect())
}

/// Publish how much the cache holds, every ten seconds.
///
/// A gauge is a number sampled rather than counted, and reading it costs a read
/// lock on every shard. Doing that on the query path would put the cost of
/// reporting on the thing being reported, so a task does it on its own clock.
/// Ten seconds is shorter than any dashboard's refresh and long enough that the
/// cost does not matter.
fn report_cache_size(cache: std::sync::Arc<cache::Cache>) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            every.tick().await;
            #[allow(clippy::cast_precision_loss)]
            {
                gauge!(cache_telemetry::ENTRIES).set(cache.len() as f64);
                gauge!(cache_telemetry::BYTES).set(cache.accounted_bytes() as f64);
            }
        }
    });
}

async fn run(
    address: SocketAddr,
    upstreams: Vec<Upstream>,
) -> Result<(), Box<dyn std::error::Error>> {
    install_metrics()?;

    let forwarding = upstreams.len();
    let service = DnsService::new().with_upstreams(upstreams);
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get());

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        %address,
        metrics = METRICS_ADDRESS,
        workers,
        upstreams = forwarding,
        "ariadne starting"
    );

    report_cache_size(service.cache().clone());

    let udp = tokio::spawn(server::udp::serve(
        address,
        service.clone(),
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The addresses `parse_upstreams` found, in order.
    fn addresses(raw: &str) -> Vec<SocketAddr> {
        parse_upstreams(raw)
            .unwrap()
            .iter()
            .map(|upstream| upstream.addresses[0].socket)
            .collect()
    }

    #[test]
    fn a_bare_address_gets_the_default_port() {
        assert_eq!(addresses("1.1.1.1"), ["1.1.1.1:53".parse().unwrap()]);
    }

    /// An IPv6 address is full of colons. Deciding "this entry has a port" by
    /// looking for one rejects every bare IPv6 upstream.
    #[test]
    fn a_bare_ipv6_address_gets_the_default_port() {
        assert_eq!(
            addresses("2606:4700:4700::1111"),
            ["[2606:4700:4700::1111]:53".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn a_port_that_is_given_is_kept() {
        assert_eq!(
            addresses("1.1.1.1:5353, [::1]:5354"),
            [
                "1.1.1.1:5353".parse::<SocketAddr>().unwrap(),
                "[::1]:5354".parse().unwrap(),
            ]
        );
    }

    /// Names need a resolver to turn into addresses, which is the thing this
    /// list configures. Phase 03 accepts them for DNS-over-TLS, where the name
    /// is what the certificate is checked against.
    #[test]
    fn a_name_that_is_not_an_address_is_an_error() {
        assert!(parse_upstreams("dns.example.com").is_err());
    }

    #[test]
    fn an_empty_list_forwards_nowhere() {
        assert!(parse_upstreams("").unwrap().is_empty());
        assert!(parse_upstreams(" , ").unwrap().is_empty());
    }
}
