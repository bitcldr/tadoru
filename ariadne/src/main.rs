//! Ariadne: a DNS and DHCP server.
//!
//! This binary stays thin. It reads the bootstrap configuration in phase 03,
//! wires the crates together, and runs. See `docs/00-project/01-architecture.md`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use std::sync::Arc;

use cache::telemetry as cache_telemetry;
use cache::{Ttl, TtlLimits};
use clap::Parser;
use config::{Bootstrap, RootArgs, Roots};
use metrics::gauge;
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};
use pipeline::{DnsService, Forwarding, telemetry};
use resolver::{Resolution, RetryPolicy, Upstream, UpstreamClient};
use tokio::task::JoinSet;

/// The largest UDP answer we send. 1232 is the DNS Flag Day 2020 value.
const MAX_UDP_PAYLOAD: u16 = 1232;

/// What the whole query gets on top of the resolution it is waiting for.
///
/// The pipeline abandons a query at its own deadline, and the resolution has to
/// finish inside that or the answer arrives after the client was told SERVFAIL.
/// A fixed allowance rather than a setting: an operator tuning how long a
/// resolution may take is not also tuning how long encoding an answer may take,
/// and the second is not a number anybody has an opinion about.
///
/// Found by review. The deadline used to be a constant four seconds while
/// `resolution_deadline_ms` allowed ten, so a configured six seconds produced a
/// server that gave up at four and cached the answer nobody received.
const ANSWER_ALLOWANCE: Duration = Duration::from_millis(500);

/// Ariadne: a DNS and DHCP server.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Args {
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

/// Seconds since the Unix epoch, for the rows the command log stamps.
///
/// Before 1970 is not a time this server runs at, so a clock that says so gets
/// zero rather than a panic: a wrong timestamp in an audit row is better than a
/// server that will not start.
fn unix_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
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

    // The directories first, because everything needs them. The default files
    // come after the generation store is open, so that a config file deleted
    // while the server was stopped reaches the reconcile as a deletion rather
    // than being written back before anything sees it.
    config::make_roots(&roots)?;

    // Finish what the last run left half done, before anything else writes.
    // A command left staged is activated, which is safe to repeat, and one left
    // recorded and never staged is written off.
    //
    // It runs before anything else touches the state root, so the pointer is
    // settled before anything reads it. What `load` reads below is still the
    // config root: projecting an activated generation back into it is
    // `05-file-watcher.md`, and until that exists the two can differ after a
    // recovery.
    let manager = config::ConfigManager::open(&roots)?;

    // Only when there is no configuration yet. Afterwards the generation is
    // what the configuration is, and a missing file is somebody's deletion.
    if manager.generations().current()?.is_none() {
        let prepared = config::write_missing_defaults(&roots)?;
        if prepared.was_first_boot() {
            tracing::info!(
                files = prepared.written.len(),
                path = %roots.config.path.display(),
                "first boot: wrote the default configuration"
            );
        }
    }
    let recovered = manager.recover(unix_time())?;
    if !recovered.is_empty() {
        tracing::warn!(
            finished = recovered.finished.len(),
            discarded = recovered.discarded.len(),
            unfinishable = recovered.unfinishable.len(),
            "recovered commands the last run did not finish"
        );
    }

    // The configuration files as they stand become the first generation, if
    // there is not one already. Everything after this compares against a
    // generation, and on a first boot there is none to compare against.
    if let Some(revision) = manager.adopt(unix_time())?
        && revision == 1
    {
        tracing::info!(revision, "adopted the configuration files as revision 1");
    }

    // One pass over the config root before anything reads it, so an edit made
    // while the server was stopped is already a revision by the time the
    // configuration is loaded. Loading first meant a config file deleted while
    // stopped stopped the server before the reconcile could record the
    // deletion. Found by review.
    let manager = Arc::new(manager);
    let reconciler = config::watcher::Reconciler::new(Arc::clone(&manager));
    match reconciler.reconcile(unix_time()) {
        // The pass judged nothing, so an edit made while the server was stopped
        // is not a revision, and what `load` reads below is whatever the config
        // root holds. The server still starts: refusing to answer over this
        // turns a recoverable problem into an outage, and the message says what
        // an operator has to put right.
        Ok(done) => {
            if let Some(why) = done.unjudged {
                tracing::error!(
                    %why,
                    "the configuration files were not judged at startup, so no \
                     edit made while this server was stopped became a revision"
                );
            }
        }
        Err(error) => {
            tracing::error!(%error, "could not read the configuration files at startup");
        }
    }

    // No fallback to the defaults here, and that is the point. Once a
    // generation is running, a file that is missing is somebody's deletion:
    // either the pass above judged it, or the pass above failed and nothing has
    // judged it yet. Writing a default in the second case undoes a deletion
    // nobody looked at, and the next pass then imports that default as an edit.
    // The defaults are written on a first boot and nowhere else.
    // Found by review.
    //
    // A config root still missing a file the server needs stops the start, with
    // `load` saying which file. That is the honest answer: the operator's
    // configuration exists, and running on the shipped defaults instead would
    // be a different server than the one they configured.

    // Everything the files said, checked. Nothing below this line reads a
    // constant that an operator could have set.
    let config = config::load(&roots)?;

    // From here on an edit to a config file becomes a command, so the promise
    // that these are text files you edit is one the server keeps while it runs
    // rather than only when it starts.
    let watcher = config::watcher::Watcher::start(manager, unix_time);

    let outcome = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(config));

    // Held until the runtime stops, because dropping it stops the watching.
    drop(watcher);
    outcome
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

/// Build the cache the way `server.toml` asked for it.
///
/// Built here rather than inside the pipeline because this is also what reports
/// its size on a timer, and two caches would mean reporting the wrong one.
fn build_cache(settings: &config::Server) -> Arc<cache::Cache> {
    let limits = TtlLimits {
        minimum: Ttl::new(settings.minimum_ttl()).unwrap_or(Ttl::ZERO),
        maximum: Ttl::new(settings.maximum_ttl()).unwrap_or(Ttl::ZERO),
    };
    Arc::new(cache::Cache::new(limits, settings.cache_bytes()))
}

/// Turn the forwarder list and its policy into what the pipeline takes.
fn build_forwarding(settings: &config::Server) -> Forwarding {
    // One upstream per address rather than one holding them all. They are
    // separate operators as far as this server knows.
    let upstreams: Vec<Upstream> = settings
        .forwarders()
        .iter()
        .map(|address| Upstream::udp([*address]))
        .collect();

    let policy = RetryPolicy {
        deadline: settings.resolution_deadline(),
        max_retries: settings.max_retries(),
        ..RetryPolicy::default()
    };
    let client = UpstreamClient::new().with_timeout(settings.upstream_timeout());

    Forwarding {
        upstreams,
        resolution: Resolution::new(client, policy),
        latency_alpha: settings.latency_alpha(),
    }
}

async fn run(config: config::Config) -> Result<(), Box<dyn std::error::Error>> {
    let node = &config.node;
    let settings = &config.server;

    if let Some(address) = node.metrics_listen() {
        install_metrics(address)?;
    }

    let forwarding = build_forwarding(settings);
    let upstreams = forwarding.upstreams.len();
    let workers = node.udp_workers().count();

    let cache = build_cache(settings);
    let service = DnsService::new()
        .with_cache(cache.clone())
        .with_forwarding(forwarding)
        .with_failure_ttl(Ttl::new(settings.failure_ttl()).unwrap_or(Ttl::ZERO))
        // Derived, not configured. The resolution is the long part and this is
        // the whole query, so the second must outlast the first.
        .with_deadline(settings.resolution_deadline() + ANSWER_ALLOWANCE);

    // Written out rather than through `Debug`, because this line is read by a
    // person: `Some(127.0.0.1:9153)` and `None` say less than the address and
    // the word "off".
    let listen = node
        .listen()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let metrics = node
        .metrics_listen()
        .map_or_else(|| "off".to_string(), |address| address.to_string());

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        %listen,
        %metrics,
        workers,
        upstreams,
        cache_bytes = settings.cache_bytes(),
        "ariadne starting"
    );

    report_cache_size(cache);

    // Every address gets both transports, because a client that gets a
    // truncated answer over UDP asks again over TCP and expects the same server
    // to be there. `node.toml` refuses an empty list, so this starts something.
    let mut listeners = JoinSet::new();
    for address in node.listen() {
        let address = *address;
        let udp = service.clone();
        listeners.spawn(async move {
            (
                format!("UDP {address}"),
                server::udp::serve(address, udp, MAX_UDP_PAYLOAD, workers).await,
            )
        });
        let tcp = service.clone();
        listeners.spawn(async move {
            (
                format!("TCP {address}"),
                server::tcp::serve(address, tcp, MAX_UDP_PAYLOAD).await,
            )
        });
    }

    // Any listener stopping means the server no longer does what it promises,
    // so the process ends and reports the failure. A supervisor that reads the
    // exit status can then restart it. The first to finish is the one reported,
    // because the ones that follow are usually consequences of it.
    let outcome = listeners.join_next().await;

    match outcome {
        Some(Ok((name, Ok(())))) => Err(format!("the {name} listener stopped").into()),
        Some(Ok((name, Err(error)))) => Err(format!("the {name} listener failed: {error}").into()),
        Some(Err(error)) => Err(format!("a listener panicked: {error}").into()),
        None => Err("no listener was started".into()),
    }
}

/// Serve `/metrics` in the Prometheus text format.
///
/// The histogram gets bucket edges chosen for DNS. An exporter's defaults start
/// at a few milliseconds, which puts every cached answer in one bucket and shows
/// nothing.
fn install_metrics(address: SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
    PrometheusBuilder::new()
        .with_http_listener(address)
        .set_buckets_for_metric(
            Matcher::Full(telemetry::QUERY_DURATION.to_string()),
            telemetry::DURATION_BUCKETS,
        )?
        .install()?;
    Ok(())
}
