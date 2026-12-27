//! The log of the server: how a line is written, and how a revision of `node.toml` changes it.
//!
//! The log starts from `node.toml` as the start finds it on disk, read before anything else
//! logs, so the first line is already in the chosen form. The first revision then gives it
//! `log_level` and `log_format` of the running configuration, and each later revision can change
//! them with no restart. A variable that is set and reads wins over the file, because the
//! operator who sets one has decided for this run.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use settings::{LogFormat, LogLevel};
use tracing::level_filters::LevelFilter;
use tracing::span;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::Layered;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::{EnvFilter, Layer, Registry, reload};

mod errors;
mod file;
mod pipe;
mod zone;

pub(crate) use errors::Errors;
pub(crate) use pipe::{DRAIN, DRAIN_AGAIN, Pipe};
pub(crate) use zone::Zone;

/// The log file of each revision: it starts the thread `log-file` once, at the first revision that
/// turns the file on, and tells the distributor what each revision wants. It never waits: the
/// distributor reads the latest state at its next item.
pub(crate) struct FileSwitch {
    /// The pipe, or none for a test of the applier that runs no log.
    pipe: Option<Pipe>,
    state_root: std::path::PathBuf,
    /// The zone whose day names the files (`log_local_time`).
    zone: zone::Zone,
    /// The revision of the last call, which only grows.
    revision: std::sync::atomic::AtomicU64,
    /// The worker and the way to it, once it started. A worker that ends in a panic stays gone
    /// until a restart, and its lines count as `writer_gone`.
    worker: Mutex<Option<(pipe::FileLink, file::FileWorker)>>,
    /// The next start of the worker fails, as a test asks.
    #[cfg(test)]
    fail_start: AtomicBool,
}

impl FileSwitch {
    pub(crate) fn new(pipe: Pipe, state_root: std::path::PathBuf) -> Self {
        Self {
            pipe: Some(pipe),
            state_root,
            zone: zone::Zone::default(),
            revision: std::sync::atomic::AtomicU64::new(0),
            worker: Mutex::new(None),
            #[cfg(test)]
            fail_start: AtomicBool::new(false),
        }
    }

    /// The same switch, with the day of its files in `zone`, which is the zone of the log lines
    /// (`Log::zone`). Without it the day is the day in UTC.
    pub(crate) fn in_zone(mut self, zone: Zone) -> Self {
        self.zone = zone;
        self
    }

    /// A switch that does nothing, for a test of the applier.
    #[cfg(test)]
    pub(crate) fn none() -> Self {
        Self {
            pipe: None,
            state_root: std::path::PathBuf::new(),
            zone: zone::Zone::default(),
            revision: std::sync::atomic::AtomicU64::new(0),
            worker: Mutex::new(None),
            fail_start: AtomicBool::new(false),
        }
    }

    /// Start the worker of the file, unless a test made the start fail.
    fn start(&self, limits: file::Limits) -> std::io::Result<(pipe::FileLink, file::FileWorker)> {
        #[cfg(test)]
        if self.fail_start.swap(false, Ordering::SeqCst) {
            return Err(std::io::Error::other("a test made the start fail"));
        }
        pipe::start_file(self.state_root.clone(), limits, self.zone.clone())
    }

    /// Say what the log file of `node` wants: no file where `log_file_days` is 0, and otherwise the
    /// file with its limits. The worker starts at the first revision that wants the file. A start
    /// that fails warns and leaves the file off, and the next revision tries again.
    pub(crate) fn apply(&self, node: &settings::Node) {
        let Some(pipe) = &self.pipe else {
            return;
        };
        let revision = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        let Some(days) = node.log_file_days() else {
            return pipe.want_file(pipe::Wanted {
                revision,
                file: pipe::Want::Off,
            });
        };
        let limits = file::Limits {
            bytes: node.log_file_bytes(),
            days,
        };
        let mut worker = match self.worker.lock() {
            Ok(worker) => worker,
            Err(poisoned) => poisoned.into_inner(),
        };
        let link = match worker.as_ref() {
            Some((link, _)) => link.clone(),
            None => match self.start(limits) {
                Ok((link, started)) => {
                    *worker = Some((link.clone(), started));
                    link
                }
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "the thread log-file could not start, so the log writes no file until \
                         the next revision"
                    );
                    return;
                }
            },
        };
        drop(worker);
        pipe.want_file(pipe::Wanted {
            revision,
            file: pipe::Want::On { link, limits },
        });
    }
}

/// The environment variable that chooses what the server logs, in the syntax of `RUST_LOG`. It
/// carries the name of the product, because many Rust programs of a host or a container read
/// `RUST_LOG`, and a value meant for another one would change what this server logs.
pub(crate) const LEVEL_ENV: &str = "TADORU_LOG";

/// The environment variable that chooses how a log line is written: `text` or `json`.
pub(crate) const FORMAT_ENV: &str = "TADORU_LOG_FORMAT";

/// What the server logs for a value of [`LEVEL_ENV`]: the filter where the value reads, and `None`
/// where the variable is not set or does not read, so that `node.toml` chooses. A value that does
/// not read also gives the warning to log once the log is up.
pub(crate) fn env_filter(value: Option<&str>) -> (Option<EnvFilter>, Option<String>) {
    let Some(value) = value else {
        return (None, None);
    };
    match EnvFilter::try_new(value) {
        Ok(filter) => (Some(filter), None),
        // The value and the text of the parser stay out of the warning: an environment can hold
        // anything, and a log line holds no outside text.
        Err(_) => (
            None,
            Some(format!(
                "{LEVEL_ENV} does not read as a level or a list of directives, so log_level in \
                 node.toml chooses what is logged"
            )),
        ),
    }
}

/// The roots of the targets of the HTTP and QUIC libraries, which the log keeps at `info` where the
/// level asks for more. A directive matches each target that starts with its name, so
/// `quinn` covers `quinn_proto` and `quinn_udp`, `hyper` covers `hyper_util`, and `tower` covers
/// `tower_http`. At `debug` and `trace` these libraries write each frame and each packet, which
/// hides the lines of the server. The input and output libraries `mio` and `notify` are outside
/// the list.
const QUIET_LIBRARIES: [&str; 7] = [
    "h2",
    "h3",
    "hyper",
    "quinn",
    "rustls",
    "tokio_rustls",
    "tower",
];

/// The crates of this workspace, as the roots of their targets. The ring of recent lines takes an
/// event only where its target starts with one of these and no span around it belongs to another
/// target. An event of a library, such as a warning of rustls with the bytes of a name, or a line
/// of the `log` bridge, can hold any text that a peer sent, and the console shows the ring to an
/// operator. Standard output keeps such an event where `TADORU_LOG` names its library, because the
/// operator of the machine asked for it there. A test holds this list to the members of the
/// workspace.
pub(crate) const SERVER_CRATES: [&str; 27] = [
    "acme",
    "api",
    "blocklist",
    "blocklist_sources",
    "cache",
    "cert_files",
    "config",
    "console_files",
    "dns_proto",
    "file_io",
    "front",
    "http3_quic",
    "identity",
    "outbound",
    "pipeline",
    "query_log",
    "resolver",
    "server",
    "settings",
    "signer",
    "sqlite_base",
    "state",
    "tadoru",
    "tadoru_core",
    "tasks",
    "zone",
    "zone_store",
];

/// Whether `target` belongs to a crate of [`SERVER_CRATES`]: its first segment is one of them. The
/// target of the four lines about a fault of one resolution is the server's too: its crates write
/// it, and each line keeps its guard of `store_names`.
pub(crate) fn of_the_server(target: &str) -> bool {
    let root = target.split("::").next().unwrap_or_default();
    SERVER_CRATES.contains(&root) || root == resolver::RESOLUTION_TARGET
}

/// Whether the ring takes `event`: its target, or the target of the record of the `log` crate that
/// it carries, belongs to the server, and so does each span of its scope and each span from the one
/// that is current to its root. The JSON form writes the current span, which for a root event, or
/// an event with an explicit parent, is not its scope, so both are read.
fn ring_takes<S>(event: &tracing::Event<'_>, target: Option<&str>, ctx: &Context<'_, S>) -> bool
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
{
    if !of_the_server(target.unwrap_or_else(|| event.metadata().target())) {
        return false;
    }
    let scope_is_ours = ctx
        .event_scope(event)
        .is_none_or(|mut scope| scope.all(|span| of_the_server(span.metadata().target())));
    let current_is_ours = ctx.lookup_current().is_none_or(|current| {
        current
            .scope()
            .all(|span| of_the_server(span.metadata().target()))
    });
    scope_is_ours && current_is_ours
}

/// The targets that a filter names, as the filter itself reads them. `EnvFilter` writes the
/// directives it parsed (`Display`) as `target=level`, `target[span]=level`, `[span]=level`, or a
/// bare level. The text is cut at every comma, because a span name can hold a `[` that the
/// display does not escape, so that counting brackets loses a separator. A piece names a target
/// where it holds a `=` and has text before its first `[` or `=`. A piece that a comma cut from
/// inside a span or a field can only add a name, and a name only lifts the cap of a root.
fn named_targets(filter: &EnvFilter) -> Vec<String> {
    filter
        .to_string()
        .split(',')
        .filter(|piece| piece.contains('='))
        .map(|piece| {
            piece
                .split(['[', '='])
                .next()
                .unwrap_or_default()
                .trim()
                .to_owned()
        })
        .filter(|target| !target.is_empty())
        .collect()
}

/// The cap as a layer. On events it holds [`QUIET_LIBRARIES`] at `info`. On spans it holds the
/// spans of libraries: a span passes where it belongs to a crate of the server, where the filter
/// names the family of its library, or where the filter has a directive of a span, which needs the
/// spans that it names. So under a bare `debug` or `trace` no span of a library exists, and an
/// event of the server that runs inside one, such as the warning of a ticket key in the handshake
/// that the driver of quinn polls in its span `drive`, stays a line of the ring with no field of
/// that span.
struct Cap {
    targets: Targets,
    /// The most that the `EnvFilter` shows, which is the level hint of the cap.
    most: LevelFilter,
    /// Which spans pass.
    spans: Spans,
}

/// Which spans the cap lets through.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Spans {
    /// Every span: the filter has a directive of a span.
    All,
    /// The spans of the crates of the server, and of the families of these targets, which the
    /// filter names.
    Ours(Vec<String>),
}

impl Spans {
    /// Whether a span of `target` passes.
    fn pass(&self, target: &str) -> bool {
        match self {
            Self::All => true,
            Self::Ours(named) => {
                let root = target.split("::").next().unwrap_or_default();
                of_the_server(target)
                    || named.iter().any(|name| {
                        let family = name.split("::").next().unwrap_or_default();
                        root.starts_with(family) || family.starts_with(root)
                    })
            }
        }
    }
}

impl Cap {
    /// Whether the cap lets `metadata` through.
    fn lets(&self, metadata: &tracing::Metadata<'_>) -> bool {
        match metadata.is_span() {
            true => self.spans.pass(metadata.target()),
            false => self
                .targets
                .would_enable(metadata.target(), metadata.level()),
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for Cap {
    fn enabled(&self, metadata: &tracing::Metadata<'_>, _: Context<'_, S>) -> bool {
        self.lets(metadata)
    }

    fn register_callsite(
        &self,
        metadata: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        match self.lets(metadata) {
            true => tracing::subscriber::Interest::always(),
            false => tracing::subscriber::Interest::never(),
        }
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.most)
    }
}

/// The cap of [`QUIET_LIBRARIES`], to be anded with the `EnvFilter`: each root is held at `info`,
/// and every other target is allowed up to `most`, the most that the `EnvFilter` shows, so that
/// the cap never shows what the `EnvFilter` hides and adds nothing to the level hint. A directive
/// of a span cannot lift it, because the `EnvFilter` checks the span scope and the cap does not.
/// Only a target of the operator in the same family lifts a root, whichever way the prefix goes:
/// `quinn=debug` would otherwise leave a more specific `quinn_proto=info` in force, and so the
/// root is left out.
fn cap(named: &[String], most: LevelFilter, spans: Spans) -> Cap {
    let held = most.min(LevelFilter::INFO);
    let targets = QUIET_LIBRARIES
        .into_iter()
        .filter(|library| {
            !named
                .iter()
                .any(|target| library.starts_with(target.as_str()) || target.starts_with(library))
        })
        .fold(Targets::new().with_default(most), |targets, library| {
            targets.with_target(library, held)
        });
    Cap {
        targets,
        most,
        spans,
    }
}

/// The cap that goes with a filter that the environment wrote.
fn cap_of(filter: &EnvFilter) -> Cap {
    let named = named_targets(filter);
    // A directive of a span is written with `[`, and a field of one can hold a `[` too, which
    // reads as one more directive of a span and lets the spans through, as before this rule.
    let spans = match filter.to_string().contains('[') {
        true => Spans::All,
        false => Spans::Ours(named.clone()),
    };
    cap(
        &named,
        filter.max_level_hint().unwrap_or(LevelFilter::TRACE),
        spans,
    )
}

/// Whether the lines of the target `resolution` pass the filter (`log_resolution_errors`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolutionLines {
    Kept,
    Dropped,
}

impl ResolutionLines {
    fn of(setting: bool) -> Self {
        if setting { Self::Kept } else { Self::Dropped }
    }
}

/// The filter of a `log_level`, and of `log_resolution_errors`: with it off, the directive
/// `resolution=off` drops the lines of that target before any form formats them. Its cap is made
/// from it, by [`cap_of`], wherever the filter is set.
fn level_filter(level: LogLevel, lines: ResolutionLines) -> EnvFilter {
    match lines {
        ResolutionLines::Kept => EnvFilter::new(level.word()),
        ResolutionLines::Dropped => EnvFilter::new(format!(
            "{},{}=off",
            level.word(),
            resolver::RESOLUTION_TARGET
        )),
    }
}

/// The format for a value of [`FORMAT_ENV`]: the format where the value reads, and `None` where the
/// variable is not set or is neither `text` nor `json`, so that `node.toml` chooses. A value that
/// does not read also gives the warning to log once the log is up.
pub(crate) fn env_format(value: Option<&str>) -> (Option<LogFormat>, Option<String>) {
    let Some(value) = value else {
        return (None, None);
    };
    match LogFormat::from_word(value) {
        Some(format) => (Some(format), None),
        None => (
            None,
            Some(format!(
                "{FORMAT_ENV} is not a format, so log_format in node.toml chooses how the log is \
                 written. The formats are \"text\" and \"json\""
            )),
        ),
    }
}

/// The two forms of the log as one layer, which writes each event in the form that is on.
///
/// Both forms stay installed for the life of the process, and both see every span open. A swap of
/// one layer for the other is not safe: each form keeps the fields of an open span in its own type,
/// and the JSON form panics at an event inside a span that opened under the text form. One layer
/// that holds both also reads the flag once for each event. Two layers behind a filter each would
/// read it twice, and a flip between the two reads writes the event in both forms or in neither.
struct Forms<T, J> {
    text: T,
    json: J,
    /// Whether the JSON form writes events. The text form writes them otherwise.
    json_on: Arc<AtomicBool>,
}

impl<S, T, J> Layer<S> for Forms<T, J>
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    T: Layer<S>,
    J: Layer<S>,
{
    fn on_register_dispatch(&self, subscriber: &tracing::Dispatch) {
        self.text.on_register_dispatch(subscriber);
        self.json.on_register_dispatch(subscriber);
    }

    fn on_layer(&mut self, subscriber: &mut S) {
        self.text.on_layer(subscriber);
        self.json.on_layer(subscriber);
    }

    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, ctx: Context<'_, S>) {
        self.text.on_new_span(attrs, id, ctx.clone());
        self.json.on_new_span(attrs, id, ctx);
    }

    fn on_record(&self, id: &span::Id, values: &span::Record<'_>, ctx: Context<'_, S>) {
        self.text.on_record(id, values, ctx.clone());
        self.json.on_record(id, values, ctx);
    }

    fn on_follows_from(&self, id: &span::Id, follows: &span::Id, ctx: Context<'_, S>) {
        self.text.on_follows_from(id, follows, ctx.clone());
        self.json.on_follows_from(id, follows, ctx);
    }

    fn on_event(&self, event: &tracing::Event<'_>, ctx: Context<'_, S>) {
        let target = log_target(event);
        let ring = ring_takes(event, target.as_deref(), &ctx);
        let place = place_of(event, target.as_deref());
        pipe::with_event(target, place, ring, || {
            match self.json_on.load(Ordering::Relaxed) {
                true => self.json.on_event(event, ctx),
                false => self.text.on_event(event, ctx),
            }
        })
    }

    fn on_enter(&self, id: &span::Id, ctx: Context<'_, S>) {
        self.text.on_enter(id, ctx.clone());
        self.json.on_enter(id, ctx);
    }

    fn on_exit(&self, id: &span::Id, ctx: Context<'_, S>) {
        self.text.on_exit(id, ctx.clone());
        self.json.on_exit(id, ctx);
    }

    fn on_close(&self, id: span::Id, ctx: Context<'_, S>) {
        self.text.on_close(id.clone(), ctx.clone());
        self.json.on_close(id, ctx);
    }

    fn on_id_change(&self, old: &span::Id, new: &span::Id, ctx: Context<'_, S>) {
        self.text.on_id_change(old, new, ctx.clone());
        self.json.on_id_change(old, new, ctx);
    }
}

/// The place in the source of `event`, or `None` for a record of the `log` crate with the target
/// `record`. The metadata of such an event names no file and no line, and a place there could only be
/// one of the bridge.
fn place_of(event: &tracing::Event<'_>, record: Option<&str>) -> Option<api::logs::Place> {
    if record.is_some() {
        return None;
    }
    let metadata = event.metadata();
    Some(api::logs::Place {
        file: in_repository(metadata.file()?)?,
        line: metadata.line()?,
    })
}

/// `file` where it is a path from the root of the repository. A build outside of a checkout, such as
/// `cargo install --git`, gives the compiler absolute paths, which name the home of who built it.
fn in_repository(file: &'static str) -> Option<&'static str> {
    std::path::Path::new(file).is_relative().then_some(file)
}

/// The target of the record of the `log` crate that `event` carries, where it is one. The bridge
/// gives such an event the target `log` and puts the target of the record in the field `log.target`.
fn log_target(event: &tracing::Event<'_>) -> Option<String> {
    struct Find(Option<String>);
    impl tracing::field::Visit for Find {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "log.target" {
                self.0 = Some(value.to_owned());
            }
        }

        fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
    }
    if event.metadata().target() != "log" {
        return None;
    }
    let mut find = Find(None);
    event.record(&mut find);
    find.0
}

/// The handles that change the log after it starts.
pub(crate) struct Log {
    filter: reload::Handle<EnvFilter, Registry>,
    /// The cap of the HTTP and QUIC libraries, which reloads with the filter.
    cap: reload::Handle<Cap, Layered<reload::Layer<EnvFilter, Registry>, Registry>>,
    /// Whether the JSON form writes events, shared with the layer.
    json_on: Arc<AtomicBool>,
    /// Whether the environment chose the level, and so the file does not.
    level_fixed: bool,
    /// Whether the environment chose the format, and so the file does not.
    format_fixed: bool,
    /// What the last revision asked for, so that a revision that changes neither does not rebuild
    /// the log.
    applied: Mutex<(LogLevel, LogFormat)>,
    /// The zone of the time of each line, shared with the timer of both forms and with the day of
    /// the log file (`log_local_time`).
    zone: Zone,
    /// Whether the last revision turned `log_local_time` on.
    local: AtomicBool,
    /// Whether the filter keeps the lines of the target `resolution`: the setting
    /// `log_resolution_errors` as it was applied. It is written where the filter took it, and
    /// where the environment fixes the filter, after the warning, so the warning comes once for
    /// each change.
    resolution_errors: AtomicBool,
}

/// The level and the format that the start finds on disk, before the log is up.
///
/// Two files count. The `node.toml` of the config root is the one the operator edits, and the start
/// adopts it in the reconcile. The `node.toml` of the active generation is what runs when the
/// reconcile refuses that edit.
///
/// The format comes from the config root, then from the active generation, then the default. A
/// format cannot hide a line, so the edit decides it at once.
///
/// The level is the louder of the two files. An edit that asks for `error` and is refused must not
/// hide its own refusal, which is a warning. A file that is missing or does not read counts as
/// absent, and with neither file the default applies.
///
/// Both files are read the way the reconcile reads them, so a pipe or a link cannot hold the start.
/// Nothing here can log, because the log does not exist yet. A file that does not read is refused
/// later, by the path that owns it, with its own message.
pub(crate) fn on_disk(config_root: &Path, state_root: &Path) -> (LogLevel, LogFormat) {
    let name = settings::ConfigFile::Node.name();
    let read = |path: &Path| settings::Node::read_regular(path).ok();
    let edited = read(&config_root.join(name));
    let generations = config::Generations::new(state_root);
    let running = generations
        .current()
        .ok()
        .flatten()
        .and_then(|revision| read(&generations.directory(revision).join(name)));
    let level = [&edited, &running]
        .into_iter()
        .flatten()
        .map(settings::Node::log_level)
        .max()
        .unwrap_or_default();
    let format = edited
        .as_ref()
        .or(running.as_ref())
        .map_or_else(LogFormat::default, settings::Node::log_format);
    (level, format)
}

/// The level and the format found on disk, with the level raised to `warn` where a warning about the
/// environment waits to be written. That warning is the one sign that a variable the operator set
/// does nothing, and a file at `error` would hide it. The first revision then moves the log to the
/// level of the file, and says so.
pub(crate) fn at_least_warn_if(
    warned: bool,
    found: (LogLevel, LogFormat),
) -> (LogLevel, LogFormat) {
    match warned {
        true => (found.0.max(LogLevel::Warn), found.1),
        false => found,
    }
}

/// The subscriber that writes to `writer`, with the level and the format that the environment fixed
/// or, where it fixed none, those that the start found on disk.
#[cfg(test)]
pub(crate) fn build<W>(
    level: Option<EnvFilter>,
    format: Option<LogFormat>,
    writer: W,
) -> (Box<dyn tracing::Subscriber + Send + Sync>, Log)
where
    W: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Clone + Send + Sync + 'static,
{
    build_from(level, format, Default::default(), writer)
}

/// The subscriber that writes to `writer`, and the handles that change it. A `None` is a choice
/// the environment did not make, and `found` gives it instead.
///
/// The JSON form flattens the event, so the message and each field of the event are keys of the
/// object, beside `timestamp`, `level` and `target`.
pub(crate) fn build_from<W>(
    level: Option<EnvFilter>,
    format: Option<LogFormat>,
    found: (LogLevel, LogFormat),
    writer: W,
) -> (Box<dyn tracing::Subscriber + Send + Sync>, Log)
where
    W: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Clone + Send + Sync + 'static,
{
    let level_fixed = level.is_some();
    let format_fixed = format.is_some();
    let env = level.unwrap_or_else(|| level_filter(found.0, ResolutionLines::Kept));
    let held = cap_of(&env);
    let (filter_layer, filter) = reload::Layer::new(env);
    let (cap_layer, cap) = reload::Layer::new(held);
    let json_on = Arc::new(AtomicBool::new(
        format.unwrap_or(found.1) == LogFormat::Json,
    ));
    let zone = Zone::default();
    let forms = Forms {
        // No colour codes in either form: the journal and `docker logs` keep them as text. Both
        // take the timer of the zone, which writes UTC with a `Z` until `log_local_time` is on.
        text: tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_timer(zone::Stamp(zone.clone()))
            .with_writer(writer.clone()),
        json: tracing_subscriber::fmt::layer()
            .json()
            .flatten_event(true)
            .with_timer(zone::Stamp(zone.clone()))
            .with_writer(writer),
        json_on: Arc::clone(&json_on),
    };
    // The filter is the inner layer, so that the level hint of the subscriber is the level of the
    // filter and not the unknown one of the forms. A level that no layer shows is then dropped
    // before it reaches the forms, and the `log` bridge drops it before it reaches the subscriber.
    let subscriber = Registry::default()
        .with(filter_layer)
        .with(cap_layer)
        .with(forms);
    let log = Log {
        filter,
        cap,
        json_on,
        level_fixed,
        format_fixed,
        zone,
        local: AtomicBool::new(false),
        resolution_errors: AtomicBool::new(true),
        // What the log runs on. A value that the environment fixed starts from the default, so
        // that the first revision that names another value says that it changes nothing.
        applied: Mutex::new((
            if level_fixed {
                LogLevel::default()
            } else {
                found.0
            },
            if format_fixed {
                LogFormat::default()
            } else {
                found.1
            },
        )),
    };
    (Box::new(subscriber), log)
}

impl Log {
    /// The zone of the time of each line, for the log file to take its day from.
    pub(crate) fn zone(&self) -> Zone {
        self.zone.clone()
    }

    /// Set the filter and, with it, the cap that its level allows. The cap follows the filter, so
    /// a filter is never set without it.
    pub(crate) fn reload(&self, filter: EnvFilter) -> Result<(), reload::Error> {
        let held = cap_of(&filter);
        self.filter.reload(filter)?;
        self.cap.reload(held)
    }

    /// Take the level, the format and the zone of the time that a revision names. A value that the environment fixed is
    /// left alone, and the log says so, as a warning, once for each change of the file.
    pub(crate) fn apply(&self, node: &settings::Node) {
        // The zone first, so a line about the other changes already has its time in it.
        match (
            node.log_local_time(),
            self.local.swap(node.log_local_time(), Ordering::SeqCst),
        ) {
            (true, false) => self.zone.turn_on(),
            (false, true) => self.zone.turn_off(),
            _ => {}
        }
        let (level, format) = (node.log_level(), node.log_format());
        let resolution_errors = node.log_resolution_errors();
        let mut applied = match self.applied.lock() {
            Ok(applied) => applied,
            Err(poisoned) => poisoned.into_inner(),
        };
        if level != applied.0 {
            if self.level_fixed {
                applied.0 = level;
                tracing::warn!(
                    "{LEVEL_ENV} is set, so log_level = {:?} in node.toml changes nothing",
                    level.word()
                );
            } else {
                // The line is at `info`. A change to a quieter level says it before the change,
                // while the old level still shows it, and any other change says it after.
                let quieter = level < applied.0;
                if quieter {
                    tracing::info!(level = level.word(), "the log level changes");
                }
                // The new level is recorded only where it took effect, so that the next revision
                // with the same value tries again.
                match self.reload(level_filter(level, ResolutionLines::of(resolution_errors))) {
                    Ok(()) => {
                        applied.0 = level;
                        self.resolution_errors
                            .store(resolution_errors, Ordering::SeqCst);
                        if !quieter {
                            tracing::info!(level = level.word(), "the log level changed");
                        }
                    }
                    Err(error) => tracing::warn!(%error, "the log level could not change"),
                }
            }
        }
        if format != applied.1 {
            applied.1 = format;
            if self.format_fixed {
                tracing::warn!(
                    "{FORMAT_ENV} is set, so log_format = {:?} in node.toml changes nothing",
                    format.word()
                );
            } else {
                self.json_on
                    .store(format == LogFormat::Json, Ordering::Relaxed);
                tracing::info!(format = format.word(), "the log format changed");
            }
        }
        // The setting changes the filter, so a level that took the new filter above took it too.
        if resolution_errors != self.resolution_errors.load(Ordering::SeqCst) {
            if self.level_fixed {
                self.resolution_errors
                    .store(resolution_errors, Ordering::SeqCst);
                tracing::warn!(
                    "{LEVEL_ENV} is set, so log_resolution_errors = {resolution_errors} in node.toml \
                     changes nothing"
                );
            } else {
                match self.reload(level_filter(
                    applied.0,
                    ResolutionLines::of(resolution_errors),
                )) {
                    Ok(()) => self
                        .resolution_errors
                        .store(resolution_errors, Ordering::SeqCst),
                    Err(error) => {
                        tracing::warn!(%error, "log_resolution_errors could not change");
                    }
                }
            }
        }
    }
}

/// Keep a second subscriber registered for the whole run of the tests, once. Every capture of a
/// test of this binary that reads a log calls it first: `logged_as`, `Captured` of this file,
/// `capture` of `logging/file/tests.rs`, `log_in` of `logging/zone/tests.rs`, the two pipe captures
/// and `wait_for_warns_once_and_waits_on` of `main.rs`. `aname::testing::Kept` of the crate
/// `tasks` holds a second subscriber of its own. The captures of the listeners run in the tests of
/// the crate `front`, another process.
///
/// `tracing` keeps one interest per log line for the whole process. Where one subscriber alone is
/// registered, the first thread that meets a line decides that interest by its own subscriber. A
/// thread of another test has none, so it decides "never", and the capture of a test then loses
/// the line. With a second subscriber that never goes, every live subscriber, the capture
/// included, decides each line met after the first capture registers.
#[cfg(test)]
pub(crate) fn registered_beside() {
    static BESIDE: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    BESIDE.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new()));
}

/// The log under `run`, at `info`, through the real forms of this binary in `format`, for a test of
/// another module that holds a line of its own to the rule that no value from outside the code goes
/// in a log line.
#[cfg(test)]
pub(crate) fn logged_as(format: LogFormat, run: impl FnOnce()) -> String {
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    registered_beside();
    let kept = Kept::default();
    let writer = {
        let kept = kept.clone();
        move || kept.clone()
    };
    let (subscriber, _log) = build_from(None, None, (LogLevel::Info, format), writer);
    tracing::subscriber::with_default(subscriber, run);
    let bytes = kept
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tadoru_core::Revision;

    /// A capture holds a line that another thread met first, and not the line of that thread.
    /// The body runs in a child
    /// process of this binary with one test thread, so its capture is the first subscriber that
    /// the child registers, whatever other tests of this run hold. Break: empty
    /// `registered_beside`.
    #[test]
    fn a_capture_holds_a_line_that_another_thread_met_first() {
        use std::io::Read;
        const CHILD: &str = "TADORU_TEST_CAPTURE_CHILD";
        const LINE: &str = "a line that another thread met first";
        if std::env::var_os(CHILD).is_some() {
            fn warn() {
                tracing::warn!("a line that another thread met first");
            }
            let text = logged_as(LogFormat::Text, || {
                // The first sight of the line is on a thread with no subscriber of its own.
                std::thread::spawn(warn).join().unwrap();
                warn();
            });
            assert_eq!(text.matches(LINE).count(), 1, "{text}");
            return;
        }
        let test = "logging::tests::a_capture_holds_a_line_that_another_thread_met_first";
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--test-threads=1", "--nocapture"])
            .env(CHILD, "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // The output of the child is small, so its pipes never fill while the parent polls.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the child of {test} did not end within a minute");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let mut text = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert!(status.success(), "{status}: {text}");
        // The child ran the test, rather than a filter that matched nothing.
        assert!(text.contains("1 passed; 0 failed"), "{text}");
    }

    /// A writer that keeps what the log writes, for a test to read.
    #[derive(Clone)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Default for Captured {
        /// Every capture of this module starts here, so it holds the second subscriber first.
        fn default() -> Self {
            registered_beside();
            Self(Arc::default())
        }
    }

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Captured {
        /// The writer that `build` takes, which hands out a handle to this buffer.
        fn writer(&self) -> impl Fn() -> Captured + Clone + Send + Sync + 'static {
            let sink = self.clone();
            move || sink.clone()
        }

        fn lines(&self) -> Vec<String> {
            String::from_utf8(self.0.lock().unwrap().clone())
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect()
        }
    }

    /// A node that names a level and a format.
    fn node(level: &str, format: &str) -> settings::Node {
        let raw: settings::raw::Node =
            toml::from_str(&format!("log_level = {level:?}\nlog_format = {format:?}\n")).unwrap();
        settings::Node::validate(raw, std::path::Path::new("node.toml")).unwrap()
    }

    /// A config root and a state root, with a `node.toml` in the config root and one in an active
    /// generation, each where the text is not `None`.
    fn roots(config: Option<&str>, active: Option<&str>) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("config")).unwrap();
        std::fs::create_dir_all(dir.path().join("state")).unwrap();
        if let Some(text) = config {
            std::fs::write(dir.path().join("config/node.toml"), text).unwrap();
        }
        if let Some(text) = active {
            let generation =
                config::Generations::new(&dir.path().join("state")).directory(Revision::new(3));
            std::fs::create_dir_all(&generation).unwrap();
            std::fs::write(generation.join("node.toml"), text).unwrap();
            std::fs::write(generation.parent().unwrap().join("current"), "3\n").unwrap();
        }
        dir
    }

    fn found(dir: &tempfile::TempDir) -> (LogLevel, LogFormat) {
        on_disk(&dir.path().join("config"), &dir.path().join("state"))
    }

    /// The file of the config root decides, because the start adopts it.
    #[test]
    fn the_config_root_decides_the_first_lines() {
        let dir = roots(
            Some("log_level = \"debug\"\nlog_format = \"json\"\n"),
            Some("log_level = \"warn\"\n"),
        );
        assert_eq!(found(&dir), (LogLevel::Debug, LogFormat::Json));
    }

    /// A config root that is missing or does not read leaves the active generation to decide.
    #[test]
    fn the_active_generation_decides_where_the_config_root_does_not_read() {
        let active = Some("log_format = \"json\"\n");
        let dir = roots(None, active);
        assert_eq!(found(&dir), (LogLevel::Info, LogFormat::Json));
        let dir = roots(Some("log_format = \"yaml\"\n"), active);
        assert_eq!(found(&dir), (LogLevel::Info, LogFormat::Json));
        let dir = roots(Some("not toml ["), active);
        assert_eq!(found(&dir), (LogLevel::Info, LogFormat::Json));
    }

    /// An edit that asks for a quieter level than the running one starts at the running one, so a
    /// refusal of that edit, which is a warning, still shows. The format of the edit applies at once.
    #[test]
    fn an_edit_cannot_hide_its_own_refusal() {
        let dir = roots(
            Some("log_level = \"error\"\nlog_format = \"json\"\n"),
            Some("log_level = \"info\"\n"),
        );
        assert_eq!(found(&dir), (LogLevel::Info, LogFormat::Json));
        // With no generation, the edit alone decides.
        let dir = roots(Some("log_level = \"error\"\n"), None);
        assert_eq!(found(&dir), (LogLevel::Error, LogFormat::Text));
    }

    /// A damaged pointer, or a pointer to a generation that is not there, counts as no generation.
    #[test]
    fn a_damaged_pointer_counts_as_no_generation() {
        let dir = roots(None, Some("log_format = \"json\"\n"));
        let pointer = config::Generations::new(&dir.path().join("state"))
            .directory(Revision::new(3))
            .parent()
            .unwrap()
            .join("current");
        std::fs::write(&pointer, "abc\n").unwrap();
        assert_eq!(found(&dir), (LogLevel::Info, LogFormat::Text));
        std::fs::write(&pointer, "9\n").unwrap();
        assert_eq!(found(&dir), (LogLevel::Info, LogFormat::Text));
    }

    /// A file larger than the reconcile takes is not read, and counts as absent.
    #[test]
    fn a_file_past_the_limit_counts_as_absent() {
        let mut text = String::from("log_format = \"json\"\n");
        text.push_str(&"#".repeat(usize::try_from(settings::MAX_FILE_BYTES).unwrap()));
        let dir = roots(Some(&text), None);
        assert_eq!(found(&dir), (LogLevel::Info, LogFormat::Text));
    }

    /// A link named `node.toml` is not followed, as the reconcile does not follow one.
    #[cfg(unix)]
    #[test]
    fn a_link_in_the_config_root_is_not_followed() {
        let dir = roots(None, None);
        let target = dir.path().join("elsewhere.toml");
        std::fs::write(&target, "log_format = \"json\"\n").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("config/node.toml")).unwrap();
        assert_eq!(found(&dir), (LogLevel::Info, LogFormat::Text));
    }

    /// A pipe named `node.toml` does not hold the start: it is refused without a wait for a writer.
    #[cfg(unix)]
    #[test]
    fn a_pipe_in_the_config_root_does_not_hold_the_start() {
        let dir = roots(None, None);
        let pipe = dir.path().join("config/node.toml");
        let made = std::process::Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap();
        assert!(made.success());
        // On a thread with a bound, so that a reader that waits on the pipe fails this test rather
        // than holding the whole run.
        let (sent, received) = std::sync::mpsc::channel();
        std::thread::spawn(move || sent.send(found(&dir)));
        let result = received
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the read of a pipe returns");
        assert_eq!(result, (LogLevel::Info, LogFormat::Text));
    }

    /// A first start, with no file anywhere, logs at `info` and as text.
    #[test]
    fn a_first_start_logs_the_defaults() {
        let dir = roots(None, None);
        assert_eq!(found(&dir), (LogLevel::Info, LogFormat::Text));
    }

    /// The first line is already in the form the file found, and the first revision that names the
    /// same values says nothing.
    #[test]
    fn the_first_line_follows_the_file_and_the_first_revision_is_quiet() {
        let sink = Captured::default();
        let (subscriber, log) =
            build_from(None, None, (LogLevel::Info, LogFormat::Json), sink.writer());
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("storage roots");
            log.apply(&node("info", "json"));
        });
        let lines = sink.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            serde_json::from_str::<serde_json::Value>(&lines[0]).is_ok(),
            "{lines:?}"
        );
    }

    /// A warning about the environment that waits to be written raises a quiet level to `warn`, and
    /// leaves a louder level and the format alone.
    #[test]
    fn a_pending_warning_raises_a_quiet_level_to_warn() {
        let found = (LogLevel::Error, LogFormat::Json);
        assert_eq!(
            at_least_warn_if(true, found),
            (LogLevel::Warn, LogFormat::Json)
        );
        assert_eq!(at_least_warn_if(false, found), found);
        let loud = (LogLevel::Debug, LogFormat::Text);
        assert_eq!(at_least_warn_if(true, loud), loud);
    }

    /// A level found on disk is the level the log starts at, and the first revision that names it
    /// says nothing.
    #[test]
    fn the_first_lines_take_the_level_found_on_disk() {
        let sink = Captured::default();
        let (subscriber, log) = build_from(
            None,
            None,
            (LogLevel::Debug, LogFormat::Text),
            sink.writer(),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!("a detail");
            log.apply(&node("debug", "text"));
        });
        let written = sink.lines().join("\n");
        assert!(written.contains("a detail"), "{written}");
        assert!(!written.contains("the log level"), "{written}");
    }

    /// A level fixed by the variable wins over the level on disk, and a revision that names the
    /// level on disk still says that the file changes nothing.
    #[test]
    fn the_environment_fixes_the_level_over_the_level_on_disk() {
        let sink = Captured::default();
        let (subscriber, log) = build_from(
            env_filter(Some("warn")).0,
            None,
            (LogLevel::Debug, LogFormat::Text),
            sink.writer(),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!("a detail");
            log.apply(&node("debug", "text"));
        });
        let written = sink.lines().join("\n");
        assert!(!written.contains("a detail"), "{written}");
        assert!(written.contains("changes nothing"), "{written}");
    }

    /// One event of each real root target, as the libraries write them.
    const ROOT_TARGETS: [&str; 9] = [
        "h2::codec::framed_read",
        "hyper_util::client::legacy",
        "quinn::connection",
        "quinn_proto::connection",
        "quinn_udp",
        "rustls::client::hs",
        "tokio_rustls::common",
        "tower::buffer",
        "tower_http::trace",
    ];

    /// Write one debug event of each of [`ROOT_TARGETS`] and one of the server through `filter`,
    /// and give back what the log wrote.
    fn written_through(filter: Option<EnvFilter>, found: (LogLevel, LogFormat)) -> String {
        let sink = Captured::default();
        let (subscriber, _log) = build_from(filter, None, found, sink.writer());
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(target: "tadoru", "server detail");
            for_each_root(|target| match target {
                "h2::codec::framed_read" => {
                    tracing::debug!(target: "h2::codec::framed_read", "from {}", "h2::codec::framed_read")
                }
                "hyper_util::client::legacy" => {
                    tracing::debug!(target: "hyper_util::client::legacy", "from {}", "hyper_util::client::legacy")
                }
                "quinn::connection" => {
                    tracing::debug!(target: "quinn::connection", "from {}", "quinn::connection")
                }
                "quinn_proto::connection" => {
                    tracing::debug!(target: "quinn_proto::connection", "from {}", "quinn_proto::connection")
                }
                "quinn_udp" => tracing::debug!(target: "quinn_udp", "from {}", "quinn_udp"),
                "rustls::client::hs" => {
                    tracing::debug!(target: "rustls::client::hs", "from {}", "rustls::client::hs")
                }
                "tokio_rustls::common" => {
                    tracing::debug!(target: "tokio_rustls::common", "from {}", "tokio_rustls::common")
                }
                "tower::buffer" => {
                    tracing::debug!(target: "tower::buffer", "from {}", "tower::buffer")
                }
                _ => tracing::debug!(target: "tower_http::trace", "from {}", "tower_http::trace"),
            });
        });
        sink.lines().join("\n")
    }

    fn for_each_root(mut write: impl FnMut(&str)) {
        for target in ROOT_TARGETS {
            write(target);
        }
    }

    /// An event of an HTTP or QUIC library at `debug` is dropped under `log_level`, and one of the
    /// server is kept. Each real root target is quiet, and `info` of a library still shows.
    #[test]
    fn log_level_keeps_the_libraries_at_info() {
        for level in [LogLevel::Debug, LogLevel::Trace] {
            let written = written_through(None, (level, LogFormat::Text));
            assert!(written.contains("server detail"), "{written}");
            for target in ROOT_TARGETS {
                assert!(
                    !written.contains(&format!("from {target}")),
                    "{target}: {written}"
                );
            }
        }
        let sink = Captured::default();
        let (subscriber, _log) = build_from(
            None,
            None,
            (LogLevel::Debug, LogFormat::Text),
            sink.writer(),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "h2", "h2 notice");
        });
        assert!(sink.lines().join("\n").contains("h2 notice"));
    }

    /// The cap never shows what the filter hides: at `warn` and `error` a library shows no `info`,
    /// and its `warn` and `error` lines show at every level.
    #[test]
    fn the_cap_never_raises_a_level() {
        for level in [LogLevel::Error, LogLevel::Warn] {
            let sink = Captured::default();
            let (subscriber, _log) =
                build_from(None, None, (level, LogFormat::Text), sink.writer());
            tracing::subscriber::with_default(subscriber, || {
                tracing::info!(target: "h2", "h2 notice");
                tracing::warn!(target: "h2", "h2 warning");
                tracing::error!(target: "h2", "h2 failure");
            });
            let written = sink.lines().join("\n");
            assert!(!written.contains("h2 notice"), "{written}");
            assert_eq!(
                written.contains("h2 warning"),
                level == LogLevel::Warn,
                "{written}"
            );
            assert!(written.contains("h2 failure"), "{written}");
        }
        // The same holds for a value of the operator, whatever it says for every target.
        let sink = Captured::default();
        let (subscriber, _log) = build_from(
            env_filter(Some("warn,debug ")).0,
            None,
            Default::default(),
            sink.writer(),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "h2", "h2 notice");
            tracing::warn!(target: "h2", "h2 warning");
        });
        let written = sink.lines().join("\n");
        assert!(!written.contains("h2 notice"), "{written}");
        assert!(written.contains("h2 warning"), "{written}");
    }

    /// The cap holds in the log of `log_level` and of `TADORU_LOG` against a span directive, which
    /// the filter checks before its targets, in both forms of a directive of a span.
    /// Only a name of the library lifts it. `warn` and `error` pass inside the span too.
    #[test]
    fn a_span_directive_cannot_lift_the_cap() {
        for value in ["debug,[request]=trace", "debug,tadoru[request]=trace"] {
            let sink = Captured::default();
            let (subscriber, _log) = build_from(
                env_filter(Some(value)).0,
                None,
                Default::default(),
                sink.writer(),
            );
            tracing::subscriber::with_default(subscriber, || {
                let span = tracing::trace_span!("request");
                let _entered = span.enter();
                tracing::debug!(target: "h2::codec", "frame in a span");
                tracing::trace!(target: "tower::buffer", "tower trace in a span");
                tracing::warn!(target: "h2::codec", "warning in a span");
                tracing::error!(target: "h2::codec", "error in a span");
                tracing::debug!(target: "tadoru", "server in a span");
                // Only the directive of the span enables this: a bare `debug` cannot.
                tracing::trace!(target: "tadoru", "server trace in a span");
                assert!(span.metadata().is_some(), "the span is enabled");
            });
            let written = sink.lines().join("\n");
            assert!(!written.contains("frame in a span"), "{value}: {written}");
            assert!(
                !written.contains("tower trace in a span"),
                "{value}: {written}"
            );
            assert!(written.contains("warning in a span"), "{value}: {written}");
            assert!(written.contains("error in a span"), "{value}: {written}");
            assert!(written.contains("server in a span"), "{value}: {written}");
            assert!(
                written.contains("server trace in a span"),
                "{value}: {written}"
            );
        }
        // A literal bracket in a span name, and a field pattern, before a name of the library.
        for value in [
            "debug,tadoru[[]=trace,h2[request]=trace",
            "debug,tadoru[request{a=2}]=trace,h2=debug",
        ] {
            let written = written_through(env_filter(Some(value)).0, Default::default());
            assert!(
                written.contains("from h2::codec::framed_read"),
                "{value}: {written}"
            );
        }
        // Naming the library lifts the cap inside a span too.
        let sink = Captured::default();
        let (subscriber, _log) = build_from(
            env_filter(Some("debug,h2=debug,[request]=trace")).0,
            None,
            Default::default(),
            sink.writer(),
        );
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::trace_span!("request");
            let _entered = span.enter();
            tracing::debug!(target: "h2::codec", "frame in a span");
        });
        assert!(sink.lines().join("\n").contains("frame in a span"));
    }

    /// A filter with a directive of a span keeps the spans of the libraries: a span of a library
    /// that the filter needs stays enabled, so its `warn` and `error` events show, and the cap
    /// still hides its `debug` and `trace` events. A `debug` span and a `trace` span of target
    /// `h2`, under a filter that is off for every target and names the span alone. Under a filter
    /// with no such directive and no name of the library, the span does not exist
    /// (`an_event_of_the_server_in_a_span_of_a_library_reaches_the_ring_under_a_bare_level`).
    #[test]
    fn a_span_of_a_library_stays_enabled_for_the_events_in_it() {
        for value in [
            "off,[request]=trace",
            "off,[request{id=1}]=trace",
            "debug,[request]=trace",
        ] {
            let sink = Captured::default();
            let (subscriber, _log) = build_from(
                env_filter(Some(value)).0,
                None,
                Default::default(),
                sink.writer(),
            );
            tracing::subscriber::with_default(subscriber, || {
                let debug_span = tracing::debug_span!(target: "h2::proto", "request", id = 1);
                let trace_span = tracing::trace_span!(target: "h2::proto", "request", id = 1);
                for span in [debug_span, trace_span] {
                    assert!(!span.is_disabled(), "{value}: the span is enabled");
                    let _entered = span.enter();
                    tracing::trace!(target: "h2::proto", "library trace in a span");
                    tracing::debug!(target: "h2::proto", "library debug in a span");
                    tracing::warn!(target: "h2::proto", "library warning in a span");
                    tracing::error!(target: "h2::proto", "library error in a span");
                }
            });
            let written = sink.lines().join("\n");
            assert!(
                !written.contains("library trace in a span"),
                "{value}: {written}"
            );
            assert!(
                !written.contains("library debug in a span"),
                "{value}: {written}"
            );
            assert!(
                written.contains("library warning in a span"),
                "{value}: {written}"
            );
            assert!(
                written.contains("library error in a span"),
                "{value}: {written}"
            );
        }
    }

    /// The same, for the log of `log_level`: a revision to `debug` caps the libraries inside a span.
    #[test]
    fn the_cap_holds_in_a_span_under_log_level() {
        let sink = Captured::default();
        let (subscriber, log) =
            build_from(None, None, (LogLevel::Info, LogFormat::Json), sink.writer());
        tracing::subscriber::with_default(subscriber, || {
            log.apply(&node("trace", "json"));
            let span = tracing::trace_span!("request");
            let _entered = span.enter();
            tracing::debug!(target: "h2::codec", "frame in a span");
            tracing::warn!(target: "h2::codec", "warning in a span");
        });
        let written = sink.lines().join("\n");
        assert!(!written.contains("frame in a span"), "{written}");
        assert!(written.contains("warning in a span"), "{written}");
    }

    /// What the filter reads from a value of the operator decides the cap, so a stray comma or a
    /// space does not lift it. A part that is empty is not a level, and a
    /// target with a space in it names no library.
    #[test]
    fn a_value_with_stray_parts_keeps_the_cap() {
        for value in [
            "debug,",
            ",debug",
            "debug,,resolver=trace",
            "trace,,",
            "debug, info",
            "debug,   ",
            "debug, ,resolver=trace",
            "warn,debug ",
        ] {
            let written = written_through(env_filter(Some(value)).0, Default::default());
            for target in ROOT_TARGETS {
                assert!(
                    !written.contains(&format!("from {target}")),
                    "{value:?}: {target}: {written}"
                );
            }
        }
        // A value that is only parts that are empty reads as the filter reads it, and so does a
        // value that does not read.
        assert!(env_filter(Some("debug,")).0.is_some());
        assert!(env_filter(Some("resolver=loud")).0.is_none());
    }

    /// The names that a filter reads, as the cap sees them.
    #[test]
    fn the_cap_reads_the_targets_of_the_filter() {
        let named = |value: &str| {
            let mut targets = named_targets(&EnvFilter::try_new(value).unwrap());
            targets.sort();
            targets
        };
        assert_eq!(named("debug"), Vec::<String>::new());
        assert_eq!(named("h2=debug"), ["h2"]);
        assert_eq!(named("[request]=trace"), Vec::<String>::new());
        assert_eq!(named("tadoru[request]=trace"), ["tadoru"]);
        assert_eq!(named("h2[request{a=2}]=trace"), ["h2"]);
        assert_eq!(named("debug,resolver"), ["resolver"]);
        // A `[` in the name of a span does not hide the directive after it.
        assert_eq!(
            named("debug,tadoru[[]=trace,h2[request]=trace"),
            ["h2", "tadoru"]
        );
        assert_eq!(
            named("debug,tadoru[request{a=2}]=trace,h2=debug"),
            ["h2", "tadoru"]
        );
    }

    /// `TADORU_LOG` composes with the cap: the libraries stay at `info` under a level for
    /// every target, and a name of the operator brings the library back.
    #[test]
    fn tadoru_log_composes_with_the_cap() {
        let through = |value: &str| written_through(env_filter(Some(value)).0, Default::default());
        let kept = |written: &str, target: &str| written.contains(&format!("from {target}"));
        // A bare `debug` is capped.
        let plain = through("debug");
        assert!(plain.contains("server detail"), "{plain}");
        assert!(!kept(&plain, "h2::codec::framed_read"), "{plain}");
        // A name brings the library back, and only that family.
        let named = through("debug,h2=debug");
        assert!(kept(&named, "h2::codec::framed_read"), "{named}");
        assert!(!kept(&named, "quinn::connection"), "{named}");
        // `quinn` covers `quinn_proto` and `quinn_udp`, whichever way the prefix goes.
        let quinn = through("debug,quinn=debug");
        for target in ["quinn::connection", "quinn_proto::connection", "quinn_udp"] {
            assert!(kept(&quinn, target), "{target}: {quinn}");
        }
        let proto = through("debug,quinn_proto=debug");
        assert!(kept(&proto, "quinn_proto::connection"), "{proto}");
        assert!(!kept(&proto, "tower::buffer"), "{proto}");
        // The family is the operator's: a longer name leaves the root cap out.
        assert!(kept(&proto, "quinn::connection"), "{proto}");
        // A level of `warn` shows nothing of the server at debug.
        let warn = through("warn");
        assert!(!warn.contains("server detail"), "{warn}");
        // A value with no level for every target is taken as written.
        let only = through("resolver=debug");
        assert!(!only.contains("server detail"), "{only}");
        let info = through("info,h2=debug");
        assert!(
            kept(&info, "h2::codec::framed_read") && !info.contains("server detail"),
            "{info}"
        );
        // A trailing level for every target is read too.
        let late = through("h2=debug,trace");
        assert!(kept(&late, "h2::codec::framed_read"), "{late}");
        assert!(!kept(&late, "tower::buffer"), "{late}");
    }

    /// A revision that changes `log_level` keeps the libraries at `info`, to a louder level and
    /// back to a quieter one.
    #[test]
    fn a_revision_keeps_the_quiet_directives() {
        let sink = Captured::default();
        let (subscriber, log) =
            build_from(None, None, (LogLevel::Info, LogFormat::Text), sink.writer());
        tracing::subscriber::with_default(subscriber, || {
            log.apply(&node("debug", "text"));
            tracing::debug!(target: "h2", "frame=Headers");
            tracing::debug!(target: "tadoru", "server detail");
            log.apply(&node("trace", "text"));
            tracing::debug!(target: "h2", "frame=Data");
            tracing::trace!(target: "tadoru", "server trace");
            log.apply(&node("warn", "text"));
            tracing::info!(target: "h2", "h2 notice after warn");
            tracing::warn!(target: "h2", "h2 warning after warn");
        });
        let written = sink.lines().join("\n");
        assert!(written.contains("server detail"), "{written}");
        assert!(written.contains("server trace"), "{written}");
        assert!(!written.contains("frame="), "{written}");
        assert!(!written.contains("h2 notice after warn"), "{written}");
        assert!(written.contains("h2 warning after warn"), "{written}");
    }

    /// A revision that raises the level also lets the records of the `log` crate through, such as
    /// those of `notify`, which the start at `info` dropped. The `reload` of the
    /// filter calls `log::set_max_level` itself, in `reload::Handle::modify` of tracing-subscriber
    /// 0.3.23, after it rebuilds the interest of the callsites, so `apply` needs no call of its
    /// own. It runs in a process of its own, because the bridge is global. The child prints a
    /// marker after its assertions, and the parent needs it, because the harness exits with success
    /// where `--exact` matches no test.
    #[test]
    fn a_louder_revision_reaches_the_records_of_the_log_crate() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "logging::tests::the_child_that_raises_the_level",
                "--nocapture",
                "--test-threads=1",
            ])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&status.stdout);
        assert!(
            status.status.success() && stdout.contains(CHILD_RAN),
            "{stdout}{}",
            String::from_utf8_lossy(&status.stderr)
        );
    }

    /// What the child prints after its assertions.
    const CHILD_RAN: &str = "the child that raises the level ran to its end";

    /// The child of the test above: the start at `info`, a revision at `debug`, and a `log::debug!`
    /// record of `notify` that must reach the log.
    #[test]
    #[ignore = "a child of a_louder_revision_reaches_the_records_of_the_log_crate"]
    fn the_child_that_raises_the_level() {
        let sink = Captured::default();
        let (subscriber, log) =
            build_from(None, None, (LogLevel::Info, LogFormat::Text), sink.writer());
        tracing_subscriber::util::SubscriberInitExt::try_init(subscriber).unwrap();
        log::debug!(target: "notify", "before the revision");
        log.apply(&node("debug", "text"));
        log::debug!(target: "notify", "after the revision");
        log::debug!(target: "h2::codec", "frame from the log crate");
        let written = sink.lines().join("\n");
        assert!(!written.contains("before the revision"), "{written}");
        assert!(written.contains("after the revision"), "{written}");
        assert!(!written.contains("frame from the log crate"), "{written}");
        println!("{CHILD_RAN}");
    }

    /// A variable that is set still wins over the file found on disk.
    #[test]
    fn the_environment_wins_over_the_file_on_disk() {
        let sink = Captured::default();
        let (subscriber, _log) = build_from(
            None,
            Some(LogFormat::Text),
            (LogLevel::Info, LogFormat::Json),
            sink.writer(),
        );
        tracing::subscriber::with_default(subscriber, || tracing::info!("storage roots"));
        let lines = sink.lines();
        assert!(
            serde_json::from_str::<serde_json::Value>(&lines[0]).is_err(),
            "{lines:?}"
        );
    }

    /// The server logs by `TADORU_LOG` where it reads, and a value that does not read gives no
    /// filter and a warning that names the variable and not its value, so that the file chooses.
    #[test]
    fn the_log_follows_its_own_variable() {
        assert_eq!(LEVEL_ENV, "TADORU_LOG");
        let filter = |value| env_filter(value).0.map(|filter| filter.to_string());
        assert_eq!(filter(None), None);
        assert_eq!(filter(Some("info")).as_deref(), Some("info"));
        assert_eq!(
            filter(Some("resolver=debug")).as_deref(),
            Some("resolver=debug")
        );
        assert_eq!(env_filter(None).1, None);
        assert_eq!(env_filter(Some("debug")).1, None);
        assert_eq!(filter(Some("resolver=loud")), None);
        let warning = env_filter(Some("resolver=loud")).1.unwrap();
        // The warning names the variable and its rule, and never the value.
        assert!(!warning.contains("resolver=loud"), "{warning}");
        assert!(warning.contains("TADORU_LOG"), "{warning}");
        assert!(warning.contains("log_level"), "{warning}");
    }

    /// `TADORU_LOG_FORMAT` fixes the format where it says `text` or `json`. A value that is
    /// neither gives no format and one warning that names the variable and both choices, and not
    /// the value.
    #[test]
    fn the_log_format_follows_its_variable() {
        assert_eq!(FORMAT_ENV, "TADORU_LOG_FORMAT");
        assert_eq!(env_format(None), (None, None));
        assert_eq!(env_format(Some("text")), (Some(LogFormat::Text), None));
        assert_eq!(env_format(Some("json")), (Some(LogFormat::Json), None));
        let (format, warning) = env_format(Some("yaml"));
        assert_eq!(format, None);
        let warning = warning.unwrap();
        // The warning names the variable and its rule, and never the value.
        assert!(!warning.contains("yaml"), "{warning}");
        assert!(warning.contains("TADORU_LOG_FORMAT"), "{warning}");
        assert!(
            warning.contains("text") && warning.contains("json"),
            "{warning}"
        );
        // The names are exact: a different case is not a format.
        assert_eq!(env_format(Some("JSON")).0, None);
    }

    /// The JSON log is one object per line, and the message and the fields of the event are keys
    /// of it. The text log of the same event is not JSON.
    #[test]
    fn a_json_line_holds_the_message_and_the_fields() {
        let json = Captured::default();
        let (subscriber, _log) = build(
            env_filter(Some("info")).0,
            Some(LogFormat::Json),
            json.writer(),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(state = "/var/lib/tadoru", count = 3, "storage roots");
            tracing::debug!("below the filter");
        });
        let lines = json.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        let line: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(line["level"], "INFO");
        assert_eq!(line["message"], "storage roots");
        assert_eq!(line["state"], "/var/lib/tadoru");
        assert_eq!(line["count"], 3);
        assert!(line["timestamp"].is_string() && line["target"].is_string());

        let text = Captured::default();
        let (subscriber, _log) = build(
            env_filter(Some("info")).0,
            Some(LogFormat::Text),
            text.writer(),
        );
        tracing::subscriber::with_default(subscriber, || tracing::info!("storage roots"));
        let written = text.lines().join("\n");
        assert!(written.contains("storage roots"), "{written}");
        assert!(serde_json::from_str::<serde_json::Value>(&written).is_err());
    }

    /// A revision that names a level changes what the log shows at once, in both directions, and
    /// the log says so.
    #[test]
    fn a_revision_changes_the_level() {
        let sink = Captured::default();
        let (subscriber, log) = build(None, None, sink.writer());
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!("before");
            log.apply(&node("debug", "text"));
            tracing::debug!("while debug");
            log.apply(&node("warn", "text"));
            tracing::info!("while warn");
            tracing::warn!("a warning");
        });
        let written = sink.lines().join("\n");
        assert!(!written.contains("before"), "{written}");
        assert!(written.contains("while debug"), "{written}");
        assert!(written.contains("the log level changed"), "{written}");
        assert!(!written.contains("while warn"), "{written}");
        assert!(written.contains("a warning"), "{written}");
    }

    /// A node that names a level and `log_resolution_errors`.
    fn node_with_errors(level: &str, errors: bool) -> settings::Node {
        let raw: settings::raw::Node = toml::from_str(&format!(
            "log_level = {level:?}\nlog_resolution_errors = {errors}\n"
        ))
        .unwrap();
        settings::Node::validate(raw, std::path::Path::new("node.toml")).unwrap()
    }

    /// One line of the target `resolution` and one about the server itself, at `warn`.
    fn both_lines() {
        tracing::warn!(target: resolver::RESOLUTION_TARGET, "a fault of one resolution");
        tracing::warn!("a line about the server");
    }

    /// With `log_resolution_errors` off, a line of the target `resolution` reaches no form and no
    /// ring, a line about the server itself still does, and the setting holds through a change of
    /// level and comes back with `true`. Break: no directive in `level_filter`, or a directive
    /// that a new level drops.
    #[test]
    fn resolution_errors_off_drops_the_target_and_keeps_the_server() {
        let sink = Captured::default();
        let (subscriber, log) = build(None, None, sink.writer());
        tracing::subscriber::with_default(subscriber, || {
            both_lines();
            log.apply(&node_with_errors("info", false));
            both_lines();
            log.apply(&node_with_errors("debug", false));
            both_lines();
            log.apply(&node_with_errors("debug", true));
            both_lines();
        });
        let written = sink.lines();
        let fault = |line: &&String| line.contains("a fault of one resolution");
        let server = |line: &&String| line.contains("a line about the server");
        // Shown at the start, hidden under both levels of the off setting, shown again.
        assert_eq!(written.iter().filter(fault).count(), 2, "{written:?}");
        assert_eq!(written.iter().filter(server).count(), 4, "{written:?}");
    }

    /// With `TADORU_LOG` set, the setting changes nothing, and one warning says so: the second
    /// revision with the same value says nothing. Break: reload the filter where the level is
    /// fixed, or warn at each revision.
    #[test]
    fn the_environment_fixes_resolution_errors_and_says_so_once() {
        let sink = Captured::default();
        let (subscriber, log) = build(env_filter(Some("info")).0, None, sink.writer());
        tracing::subscriber::with_default(subscriber, || {
            log.apply(&node_with_errors("info", false));
            both_lines();
            log.apply(&node_with_errors("info", false));
        });
        let written = sink.lines();
        let says = |line: &&String| line.contains("log_resolution_errors");
        assert_eq!(written.iter().filter(says).count(), 1, "{written:?}");
        let warning = written.iter().find(says).unwrap();
        assert!(warning.contains(LEVEL_ENV), "{warning}");
        assert!(
            written
                .iter()
                .any(|line| line.contains("a fault of one resolution")),
            "{written:?}"
        );
    }

    /// The ring takes the target `resolution` as the server's, and no other target by its prefix.
    #[test]
    fn the_ring_takes_the_target_resolution() {
        assert!(of_the_server("resolution"));
        assert!(!of_the_server("resolutions"));
        assert!(!of_the_server("resolution_x::a"));
    }

    /// The subscriber reports the level of its filter as the most it shows, so that a callsite
    /// below it and a record of the `log` bridge below it are dropped before any layer sees them.
    #[test]
    fn the_subscriber_reports_the_level_of_its_filter() {
        let (subscriber, _log) = build(None, None, Captured::default().writer());
        assert_eq!(
            subscriber.max_level_hint(),
            Some(tracing::level_filters::LevelFilter::INFO)
        );
    }

    /// Each event is written once, in the form that is on, across changes of the form.
    #[test]
    fn an_event_is_written_once() {
        let sink = Captured::default();
        let (subscriber, log) = build(None, None, sink.writer());
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("one");
            log.apply(&node("info", "json"));
            tracing::info!("two");
        });
        let lines = sink.lines();
        let count = |text: &str| lines.iter().filter(|line| line.contains(text)).count();
        assert_eq!((count("one"), count("two")), (1, 1), "{lines:?}");
    }

    /// A change to a quieter level says so before it takes effect, because afterwards the line is
    /// below the level. A variable that fixes a quiet level still shows that the file changed
    /// nothing, because that line is a warning.
    #[test]
    fn a_change_to_a_quiet_level_is_still_said() {
        let sink = Captured::default();
        let (subscriber, log) = build(None, None, sink.writer());
        tracing::subscriber::with_default(subscriber, || log.apply(&node("error", "text")));
        let written = sink.lines().join("\n");
        assert!(written.contains("the log level changes"), "{written}");

        let sink = Captured::default();
        let (subscriber, log) = build(env_filter(Some("warn")).0, None, sink.writer());
        tracing::subscriber::with_default(subscriber, || log.apply(&node("debug", "text")));
        let written = sink.lines().join("\n");
        assert!(written.contains("changes nothing"), "{written}");
    }

    /// A revision that names a format changes how the next line is written. A line before it keeps
    /// the form it had.
    #[test]
    fn a_revision_changes_the_format() {
        let sink = Captured::default();
        let (subscriber, log) = build(None, None, sink.writer());
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("as text");
            log.apply(&node("info", "json"));
            tracing::info!("as json");
            log.apply(&node("info", "text"));
            tracing::info!("as text again");
        });
        let lines = sink.lines();
        let is_json = |line: &String| serde_json::from_str::<serde_json::Value>(line).is_ok();
        let found = |text: &str| lines.iter().position(|line| line.contains(text)).unwrap();
        assert!(!is_json(&lines[found("as text")]), "{lines:?}");
        assert!(is_json(&lines[found("as json")]), "{lines:?}");
        assert!(!is_json(&lines[found("as text again")]), "{lines:?}");
    }

    /// A span that opened under one form still writes under the other. The JSON form reads the
    /// fields of each open span, so a form that is swapped in while a query is in flight must have
    /// seen that span open.
    #[test]
    fn a_span_open_across_a_change_of_format_still_writes() {
        let sink = Captured::default();
        let (subscriber, log) = build(None, None, sink.writer());
        tracing::subscriber::with_default(subscriber, || {
            log.apply(&node("trace", "text"));
            let span = tracing::trace_span!("query", client = "192.0.2.1", transport = "udp");
            let _entered = span.enter();
            log.apply(&node("trace", "json"));
            tracing::info!("inside");
        });
        let lines = sink.lines();
        let line: serde_json::Value = serde_json::from_str(lines.last().unwrap()).unwrap();
        assert_eq!(line["message"], "inside");
        assert_eq!(line["span"]["client"], "192.0.2.1", "{lines:?}");
    }

    /// A variable that is set wins over the file, for the level and for the format, and the log
    /// says once that the file changed nothing.
    #[test]
    fn the_environment_wins_over_the_file() {
        let sink = Captured::default();
        let (subscriber, log) = build(
            env_filter(Some("info")).0,
            Some(LogFormat::Text),
            sink.writer(),
        );
        tracing::subscriber::with_default(subscriber, || {
            log.apply(&node("trace", "json"));
            tracing::debug!("below info");
            tracing::info!("still text");
            // The same revision again says nothing more.
            log.apply(&node("trace", "json"));
        });
        let lines = sink.lines();
        let written = lines.join("\n");
        assert!(!written.contains("below info"), "{written}");
        assert!(written.contains("still text"), "{written}");
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.contains("changes nothing"))
                .count(),
            2,
            "{written}"
        );
        assert!(
            lines
                .iter()
                .all(|line| serde_json::from_str::<serde_json::Value>(line).is_err()),
            "{written}"
        );
    }

    /// A file that names neither setting leaves the log as it started, and says nothing.
    #[test]
    fn a_revision_with_the_defaults_changes_nothing() {
        let sink = Captured::default();
        let (subscriber, log) = build(None, None, sink.writer());
        tracing::subscriber::with_default(subscriber, || {
            log.apply(&settings::Node::default());
            tracing::debug!("below info");
        });
        assert!(sink.lines().is_empty(), "{:?}", sink.lines());
    }
}
