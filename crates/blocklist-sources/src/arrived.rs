//! The times that a start reads from the stored sets.

use tadoru_core::UnixSeconds;

/// When the body behind each stored set that loaded arrived, by source, in Unix seconds.
///
/// A bare number is not one, and neither is a time in milliseconds:
///
/// ```compile_fail
/// use blocklist_sources::ArrivedAt;
/// fn takes(id: blocklist::SourceId) {
///     let mut at = ArrivedAt::new();
///     at.insert(id, 1_i64);
/// }
/// ```
///
/// ```compile_fail
/// use blocklist_sources::ArrivedAt;
/// fn takes(id: blocklist::SourceId) {
///     let mut at = ArrivedAt::new();
///     at.insert(id, tadoru_core::UnixMillis::new(1));
/// }
/// ```
///
/// The same line with seconds builds:
///
/// ```
/// use blocklist_sources::ArrivedAt;
/// fn takes(id: blocklist::SourceId) {
///     let mut at = ArrivedAt::new();
///     at.insert(id, tadoru_core::UnixSeconds::new(1));
/// }
/// ```
pub type ArrivedAt = std::collections::BTreeMap<blocklist::SourceId, UnixSeconds>;
