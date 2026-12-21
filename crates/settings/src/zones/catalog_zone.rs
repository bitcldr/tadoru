//! The kind `catalog` of `zone.toml`: a catalog zone (RFC 9432) that this server builds from the
//! zones that name it, rather than reads from a `records.zone`.
//!
//! A catalog zone holds `zone.toml` alone. The records come from `zone::catalog::build`, and the
//! build needs two inputs from outside the file: the refresh and the retry of its SOA, which are
//! `zones.refresh` and `zones.retry` of `server.toml`, and its serial, which is the serial of the
//! row of its apex in the serial witness. So the zones of a set build each catalog zone at the
//! level of the set ([`Catalogs`]), after its own file is read and checked ([`Unbuilt`]). Its
//! members are the zones of the set that name it in their own `zone.toml`
//! (`super::catalog_member`).
//!
//! A catalog zone has no source of its own, so its build is where its serial moves. The build at
//! the serial of the row is judged against the row. Where the records are those of the row, the
//! build serves at that serial. Else it is built again at the larger of the seconds since 1970 and
//! the row plus 1, by RFC 1982, which the serve gate then judges ahead of the row: the gate writes
//! the row before the publish. A crash between the row and the publish gives the same build at
//! the same serial at the next build, which is then the build of the row.

use std::path::Path;

use dns_proto::{IpNet, Name, Serial};
use zone::catalog::Salted;
use zone::{Judgment, RowState, SerialScheme, Witnessed, Zone, ZoneId};

use super::catalog_member::Placed;

use crate::error::ConfigError;

/// The most octets of the name of a catalog zone in wire form. Its deepest name,
/// `group.<label>.zones.<name>`, adds 21 octets, and a name holds 255 at most.
pub const MAX_APEX: usize = 234;

/// The networks whose clients get answers from a catalog zone whose `zone.toml` writes no
/// `query_from`: loopback alone, not the `query_from` of `[zones]`. The list of the zones of this
/// server is no answer for every client of the network.
pub const QUERY_FROM: [&str; 2] = ["127.0.0.0/8", "::1/128"];

/// A lookup of the row of an apex in the serial witness, as the judgment reads it: `None` where the
/// apex has no row, where its row lies past the bound, or where the caller holds no witness.
pub type Rows<'a> = &'a dyn Fn(&Name<'_>) -> Option<Witnessed>;

/// What the catalog zones of a set take from outside their own `zone.toml`: the timers of their
/// SOA, from the `[zones]` of the set, and the rows of the serial witness.
#[derive(Clone, Copy)]
pub struct Catalogs<'a> {
    timers: zone::catalog::Timers,
    rows: Rows<'a>,
}

impl std::fmt::Debug for Catalogs<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Catalogs")
            .field("timers", &self.timers)
            .finish_non_exhaustive()
    }
}

impl Catalogs<'static> {
    /// The catalog zones of a set whose `[zones]` is `defaults`, read by a caller that holds no
    /// serial witness, such as a check of a set: each takes the serial of [`serial_without_row`].
    pub fn of(defaults: &crate::zone_defaults::ZoneDefaults) -> Self {
        let [_, refresh, retry, _, _] = defaults.soa_times();
        Self {
            timers: zone::catalog::Timers::new(refresh, retry),
            rows: &no_row,
        }
    }
}

impl Default for Catalogs<'static> {
    /// [`Catalogs::of`] the `[zones]` that a `server.toml` with no such table gives.
    fn default() -> Self {
        Self::of(&crate::zone_defaults::ZoneDefaults::default())
    }
}

impl<'a> Catalogs<'a> {
    /// These catalog zones with the rows of the serial witness that `rows` gives.
    #[must_use]
    pub fn with_rows<'b>(self, rows: Rows<'b>) -> Catalogs<'b> {
        Catalogs {
            timers: self.timers,
            rows,
        }
    }

    /// The row of the catalog zone at `apex`, where it has one.
    fn row_of(&self, apex: &Name<'_>) -> Option<Witnessed> {
        (self.rows)(apex)
    }
}

/// The serial that a catalog zone `built` at the serial of its row `row` moves to, or `None` where
/// it stays: its records are those of the row, or no serial past the row has room inside the
/// bound, which the serve gate stops. The target is the larger of the seconds since 1970 at `now`
/// and the row plus 1, by RFC 1982 arithmetic: the row plus 1 where the seconds are behind the
/// row, exactly 2^31 from it, or past the bound from its first serial.
///
/// A fenced row chooses the serial as a served row does. The serve gate stops the zone until
/// `accept`, which then takes the serial and the digest of this build, and a serial past the row
/// is one that `accept` takes.
pub(crate) fn moved_past(
    row: &Witnessed,
    built: &Zone,
    now: std::time::SystemTime,
) -> Option<Serial> {
    let served = Witnessed::new(
        row.first(),
        row.serial(),
        row.digest(),
        row.digest_version(),
        RowState::Served,
    )
    .ok()?;
    let candidate = (built.soa().serial, built.digest());
    match Witnessed::judge(Some(&served), false, candidate, SerialScheme::UnixTime, now) {
        Judgment::MovePast { to, .. } => Some(to),
        Judgment::Same | Judgment::Ahead | Judgment::Stop(_) => None,
    }
}

/// The serial of a catalog zone whose apex has no row in the serial witness, or whose reader holds
/// no witness: the seconds since 1970, as a serial. The serve gate writes the row of a zone with no
/// row, so the next build takes the serial of that row.
pub fn serial_without_row() -> Serial {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    // RFC 1982 arithmetic wraps, so the serial is the seconds modulo 2^32.
    Serial::new(u32::try_from(seconds % (1 << 32)).unwrap_or(0))
}

/// The lookup of a caller that holds no serial witness.
pub fn no_row(_: &Name<'_>) -> Option<Witnessed> {
    None
}

/// A catalog zone whose `zone.toml` is read and checked, before the set builds its records.
#[derive(Debug, Clone)]
pub(crate) struct Unbuilt {
    pub(crate) id: ZoneId,
    pub(crate) apex: Name<'static>,
    pub(crate) enabled: bool,
    pub(crate) overrides: zone::Overrides,
}

impl Unbuilt {
    /// The zone of this catalog zone, which lists `members`, with the timers of `catalogs`, and
    /// each member that took a salt. It is built at the serial of the row of its apex in
    /// `catalogs`, and built again at the serial of [`moved_past`] where its records are not those
    /// of the row. An apex with no row takes [`serial_without_row`]. A refusal names the
    /// `zone.toml` under `root` of the member that it is about, or else of the catalog zone.
    pub(crate) fn build(
        self,
        catalogs: &Catalogs<'_>,
        members: &[Placed],
        root: &Path,
    ) -> Result<(Zone, Vec<Salted>), ConfigError> {
        let row = catalogs.row_of(&self.apex);
        let listings = super::catalog_member::listings(members);
        let built = |serial| {
            zone::catalog::build_salted(
                self.id.clone(),
                self.apex.clone(),
                &listings,
                serial,
                catalogs.timers,
            )
            .map_err(|error| super::catalog_member::refused_build(root, &self.id, members, &error))
        };
        let serial = row.map_or_else(serial_without_row, |row| row.serial());
        let (mut zone, mut salted) = built(serial)?;
        let now = std::time::SystemTime::now();
        if let Some(to) = row.and_then(|row| moved_past(&row, &zone, now)) {
            (zone, salted) = built(to)?;
        }
        let zone = zone
            .with_enabled(self.enabled)
            .with_overrides(self.overrides);
        Ok((zone, salted))
    }
}

/// The refusal of a name that cannot be the name of a catalog zone: a wildcard name, or a name of
/// more than [`MAX_APEX`] octets. The root and the reserved names are refused for every kind
/// before this.
pub(crate) fn check_apex(apex: &Name<'_>, meta: &Path) -> Result<(), ConfigError> {
    if apex.labels().next() == Some(&b"*"[..]) {
        return Err(ConfigError::invalid(
            meta,
            "name",
            format!(
                "is a wildcard name, and a catalog zone cannot be one: a wildcard name cannot \
                 hold the NS set of a zone. Name the catalog zone, such as catalog.invalid, or \
                 set kind = {:?}",
                super::KIND
            ),
        ));
    }
    let octets = apex.wire_len();
    if octets > MAX_APEX {
        return Err(ConfigError::invalid(
            meta,
            "name",
            format!(
                "is {octets} octets in wire form, and the name of a catalog zone holds at most \
                 {MAX_APEX}: the name group.<label>.zones.<name> of a member below it would pass \
                 the 255 octets of a name. Give the catalog zone a shorter name"
            ),
        ));
    }
    Ok(())
}

/// The ranges of [`QUERY_FROM`].
pub(crate) fn loopback() -> Vec<IpNet> {
    QUERY_FROM
        .iter()
        .filter_map(|text| IpNet::parse(text))
        .collect()
}
