//! The host name of the machine, for `GET /api/info`.

/// The host name in the file at `path`. None where it cannot be read, as on macOS.
pub(crate) fn read_host_name(path: &std::path::Path) -> Option<String> {
    host_name(&std::fs::read_to_string(path).ok()?)
}

/// The host name in `text`, trimmed. None where it breaks the rule of `name` in `node.toml`, so
/// a control character or a long line reaches no answer of `GET /api/info`.
pub(crate) fn host_name(text: &str) -> Option<String> {
    let name = text.trim();
    settings::node::is_node_name(name).then(|| name.to_string())
}
