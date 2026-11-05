//! The log of the server: how a line is written, and how a revision of `node.toml` changes it
//! (`01-wire-format-and-transports/09-observability-skeleton.md`).
//!
//! The log starts from `node.toml` as the start finds it on disk, read before anything else
//! logs, so the first line is already in the chosen form. The first revision then gives it
//! `log_level` and `log_format` of the running configuration, and each later revision can change
//! them with no restart (ADR-085). A variable that is set and reads wins over the file, because the
//! operator who sets one has decided for this run.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use config::{LogFormat, LogLevel};
use tracing::span;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::{EnvFilter, Layer, Registry, reload};

mod errors;
mod pipe;

pub(crate) use errors::Errors;
pub(crate) use pipe::{DRAIN, DRAIN_AGAIN, Pipe};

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
        Err(error) => (
            None,
            Some(format!(
                "{LEVEL_ENV} is {value:?}, which does not read ({error}), so log_level in \
                 node.toml chooses what is logged"
            )),
        ),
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
                "{FORMAT_ENV} is {value:?}, which is not a format, so log_format in node.toml \
                 chooses how the log is written. The formats are \"text\" and \"json\""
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
        match self.json_on.load(Ordering::Relaxed) {
            true => self.json.on_event(event, ctx),
            false => self.text.on_event(event, ctx),
        }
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

/// The handles that change the log after it starts.
pub(crate) struct Log {
    filter: reload::Handle<EnvFilter, Registry>,
    /// Whether the JSON form writes events, shared with the layer.
    json_on: Arc<AtomicBool>,
    /// Whether the environment chose the level, and so the file does not.
    level_fixed: bool,
    /// Whether the environment chose the format, and so the file does not.
    format_fixed: bool,
    /// What the last revision asked for, so that a revision that changes neither does not rebuild
    /// the log.
    applied: Mutex<(LogLevel, LogFormat)>,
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
    let name = config::ConfigFile::Node.name();
    let read = |path: &Path| config::Node::read_regular(path).ok();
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
        .map(config::Node::log_level)
        .max()
        .unwrap_or_default();
    let format = edited
        .as_ref()
        .or(running.as_ref())
        .map_or_else(LogFormat::default, config::Node::log_format);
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
    let (filter_layer, filter) =
        reload::Layer::new(level.unwrap_or_else(|| EnvFilter::new(found.0.word())));
    let json_on = Arc::new(AtomicBool::new(
        format.unwrap_or(found.1) == LogFormat::Json,
    ));
    let forms = Forms {
        text: tracing_subscriber::fmt::layer().with_writer(writer.clone()),
        json: tracing_subscriber::fmt::layer()
            .json()
            .flatten_event(true)
            .with_writer(writer),
        json_on: Arc::clone(&json_on),
    };
    // The filter is the inner layer, so that the level hint of the subscriber is the level of the
    // filter and not the unknown one of the forms. A level that no layer shows is then dropped
    // before it reaches the forms, and the `log` bridge drops it before it reaches the subscriber.
    let subscriber = Registry::default().with(filter_layer).with(forms);
    let log = Log {
        filter,
        json_on,
        level_fixed,
        format_fixed,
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
    /// Take the level and the format that a revision names. A value that the environment fixed is
    /// left alone, and the log says so, as a warning, once for each change of the file.
    pub(crate) fn apply(&self, node: &config::Node) {
        let (level, format) = (node.log_level(), node.log_format());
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
                match self.filter.reload(EnvFilter::new(level.word())) {
                    Ok(()) => {
                        applied.0 = level;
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
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A writer that keeps what the log writes, for a test to read.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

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
    fn node(level: &str, format: &str) -> config::Node {
        let raw: config::raw::Node =
            toml::from_str(&format!("log_level = {level:?}\nlog_format = {format:?}\n")).unwrap();
        config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap()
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
            let generation = config::Generations::new(&dir.path().join("state")).directory(3);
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
            .directory(3)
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
        text.push_str(&"#".repeat(usize::try_from(config::MAX_FILE_BYTES).unwrap()));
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
    /// filter and a warning that names the value, so that the file chooses.
    #[test]
    fn the_log_follows_its_own_variable() {
        assert_eq!(LEVEL_ENV, "TADORU_LOG");
        let filter = |value| env_filter(value).0.map(|filter| filter.to_string());
        assert_eq!(filter(None), None);
        assert_eq!(filter(Some("debug")).as_deref(), Some("debug"));
        assert_eq!(
            filter(Some("resolver=debug")).as_deref(),
            Some("resolver=debug")
        );
        assert_eq!(env_filter(None).1, None);
        assert_eq!(env_filter(Some("debug")).1, None);
        assert_eq!(filter(Some("resolver=loud")), None);
        let warning = env_filter(Some("resolver=loud")).1.unwrap();
        assert!(warning.contains("resolver=loud"), "{warning}");
        assert!(warning.contains("log_level"), "{warning}");
    }

    /// `TADORU_LOG_FORMAT` fixes the format where it says `text` or `json`. A value that is
    /// neither gives no format and one warning that names the value and both choices.
    #[test]
    fn the_log_format_follows_its_variable() {
        assert_eq!(FORMAT_ENV, "TADORU_LOG_FORMAT");
        assert_eq!(env_format(None), (None, None));
        assert_eq!(env_format(Some("text")), (Some(LogFormat::Text), None));
        assert_eq!(env_format(Some("json")), (Some(LogFormat::Json), None));
        let (format, warning) = env_format(Some("yaml"));
        assert_eq!(format, None);
        let warning = warning.unwrap();
        assert!(warning.contains("yaml"), "{warning}");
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
            log.apply(&config::Node::default());
            tracing::debug!("below info");
        });
        assert!(sink.lines().is_empty(), "{:?}", sink.lines());
    }
}
