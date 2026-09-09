//! Opening a database the way every store here opens one.
//!
//! Write-ahead logging on all of them, a durability setting per database, and
//! forward-only migrations. The parts that differ between the four are
//! arguments; the parts that do not are here once.
//!
//! See `docs/03-config-store-and-api/08-state-stores.md`.

use std::path::Path;

use rusqlite::Connection;

use crate::error::StoreError;

/// How much a database is willing to lose in a power failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Durability {
    /// Flush on every commit. For the databases where losing the last write
    /// means a wrong answer rather than a missing note: a lost revision
    /// allocation is a generation directory nothing knows about, a lost lease
    /// is two machines told to use one address.
    Flush,
    #[allow(
        dead_code,
        reason = "the query log is the only user, and it is 11-query-log.md"
    )]
    /// Let the operating system decide when. For the query log, where a lost
    /// row after a power failure costs a line in a log and the volume makes
    /// flushing on every batch expensive.
    Relaxed,
}

impl Durability {
    fn setting(self) -> &'static str {
        match self {
            Self::Flush => "FULL",
            Self::Relaxed => "NORMAL",
        }
    }
}

/// The mode a state database is created with.
///
/// Readable by the service account and nobody else. These hold what the server
/// manages rather than what a person edits, and `auth` holds credential
/// verifiers, so the whole set takes the stricter of the two modes in the
/// storage layout.
pub const DATABASE_MODE: u32 = 0o600;

/// One migration: the version it produces and the statements that get there.
pub(crate) struct Migration {
    pub version: u32,
    pub statements: &'static str,
}

/// Open a database, set it up, and bring it to the newest schema.
pub(crate) fn open(
    path: &Path,
    durability: Durability,
    migrations: &[Migration],
) -> Result<Connection, StoreError> {
    let connection =
        Connection::open(path).map_err(|error| StoreError::unopenable(path, &error))?;

    narrow_mode(path)?;

    // Space a deletion frees goes back to the filesystem rather than staying in
    // the file as free pages. It only takes effect on a database with no tables
    // yet, which is why it is here and not where the pruning is: the query log
    // prunes by file size, and without this the file never shrinks and the
    // pruning deletes every row trying to make it. Found by review.
    //
    // `execute_batch`, because this pragma returns nothing.
    connection
        .execute_batch("PRAGMA auto_vacuum = INCREMENTAL")
        .map_err(|error| StoreError::unopenable(path, &error))?;

    // Write-ahead logging, so a reader does not block the writer. This is a
    // property of the database file and survives closing it, but setting it
    // every time costs nothing and means a file restored from a backup gets it.
    let mode: String = connection
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .map_err(|error| StoreError::unopenable(path, &error))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(StoreError::Unopenable {
            path: path.to_path_buf(),
            problem: format!("would not use write-ahead logging, and reports {mode:?}"),
        });
    }

    connection
        .pragma_update(None, "synchronous", durability.setting())
        .map_err(|error| StoreError::unopenable(path, &error))?;

    // Referential integrity is off by default in SQLite, and a foreign key that
    // is not enforced is documentation.
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .map_err(|error| StoreError::unopenable(path, &error))?;

    migrate(&connection, path, migrations)?;
    Ok(connection)
}

/// Bring a database forward to the newest migration, one transaction each.
///
/// Forward only. A database at a version this binary does not know is a refusal
/// to start naming both versions, because an older binary reading a newer
/// schema misreads columns and says nothing.
fn migrate(
    connection: &Connection,
    path: &Path,
    migrations: &[Migration],
) -> Result<(), StoreError> {
    connection
        .execute_batch("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
        .map_err(|error| StoreError::unopenable(path, &error))?;

    let current: Option<u32> = connection
        .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
            row.get(0)
        })
        .map_err(|error| StoreError::unopenable(path, &error))?;
    let current = current.unwrap_or(0);

    let known = migrations.iter().map(|m| m.version).max().unwrap_or(0);
    if current > known {
        return Err(StoreError::SchemaFromTheFuture {
            path: path.to_path_buf(),
            found: current,
            known,
        });
    }

    for migration in migrations.iter().filter(|m| m.version > current) {
        // One transaction per migration, so an interrupted upgrade leaves the
        // database at the version it was rather than halfway to the next.
        let apply = || -> rusqlite::Result<()> {
            connection.execute_batch("BEGIN")?;
            connection.execute_batch(migration.statements)?;
            connection.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                [migration.version],
            )?;
            connection.execute_batch("COMMIT")
        };
        if let Err(error) = apply() {
            let _ = connection.execute_batch("ROLLBACK");
            return Err(StoreError::MigrationFailed {
                path: path.to_path_buf(),
                version: migration.version,
                problem: error.to_string(),
            });
        }
        tracing::info!(
            database = %path.display(),
            version = migration.version,
            "migrated"
        );
    }
    Ok(())
}

/// Narrow a database file to the mode the layout asks for.
///
/// Narrowing only, the same rule the config root follows: a file somebody made
/// stricter stays stricter, and one left readable by an unset umask does not.
#[cfg(unix)]
fn narrow_mode(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = std::fs::metadata(path).map_err(|error| StoreError::unopenable(path, &error))?;
    let current = metadata.permissions().mode() & 0o777;
    let narrowed = current & DATABASE_MODE;
    if narrowed == current {
        return Ok(());
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(narrowed))
        .map_err(|error| StoreError::unopenable(path, &error))
}

#[cfg(not(unix))]
fn narrow_mode(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const ONE: &[Migration] = &[Migration {
        version: 1,
        statements: "CREATE TABLE thing (a INTEGER)",
    }];

    const TWO: &[Migration] = &[
        Migration {
            version: 1,
            statements: "CREATE TABLE thing (a INTEGER)",
        },
        Migration {
            version: 2,
            statements: "ALTER TABLE thing ADD COLUMN b TEXT",
        },
    ];

    fn version(connection: &Connection) -> u32 {
        connection
            .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    #[test]
    fn a_new_database_runs_every_migration() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let connection = open(&path, Durability::Flush, TWO).unwrap();
        assert_eq!(version(&connection), 2);
    }

    /// Forward only, and only the ones that are missing.
    #[test]
    fn an_old_database_is_brought_forward_and_no_further() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");

        let connection = open(&path, Durability::Flush, ONE).unwrap();
        assert_eq!(version(&connection), 1);
        connection
            .execute("INSERT INTO thing (a) VALUES (1)", [])
            .unwrap();
        drop(connection);

        let connection = open(&path, Durability::Flush, TWO).unwrap();
        assert_eq!(version(&connection), 2);
        // The row that was there before is still there: a migration adds, it
        // does not rebuild.
        let rows: i64 = connection
            .query_row("SELECT COUNT(*) FROM thing", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 1);
    }

    /// A database written by a newer build stops this one, naming both
    /// versions. Reading a newer schema with an older binary misreads columns
    /// and says nothing, which is worse than not starting.
    #[test]
    fn a_schema_from_the_future_is_refused_and_the_message_names_both() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        drop(open(&path, Durability::Flush, TWO).unwrap());

        let error = open(&path, Durability::Flush, ONE).expect_err("2 is newer than 1");
        let text = error.to_string();
        assert!(text.contains('2'), "{text}");
        assert!(text.contains('1'), "{text}");
        assert!(matches!(error, StoreError::SchemaFromTheFuture { .. }));
    }

    /// A migration that fails undoes the part that had worked.
    ///
    /// Its first two statements succeed before the third fails, so this fails
    /// if the `BEGIN` and `ROLLBACK` are removed: the new table and the new row
    /// would survive. A migration whose first statement fails proves nothing,
    /// which is what the first version of this test did. Found by review.
    #[test]
    fn a_migration_that_fails_undoes_the_part_that_worked() {
        const BROKEN: &[Migration] = &[
            Migration {
                version: 1,
                statements: "CREATE TABLE thing (a INTEGER)",
            },
            Migration {
                version: 2,
                statements: "
                    CREATE TABLE another (b TEXT);
                    INSERT INTO thing (a) VALUES (99);
                    CREATE TABLE thing (a INTEGER);
                ",
            },
        ];

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let error = open(&path, Durability::Flush, BROKEN).expect_err("thing exists already");
        assert!(matches!(
            error,
            StoreError::MigrationFailed { version: 2, .. }
        ));

        let connection = open(&path, Durability::Flush, ONE).unwrap();
        assert_eq!(version(&connection), 1, "the version moved anyway");

        let half_done: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = 'another'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(half_done, 0, "a table the failed migration made survived");

        let rows: i64 = connection
            .query_row("SELECT COUNT(*) FROM thing", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 0, "a row the failed migration wrote survived");
    }

    #[test]
    fn a_database_uses_write_ahead_logging_and_the_durability_it_was_given() {
        let dir = tempfile::tempdir().unwrap();
        for (name, durability, expected) in [
            ("flush.sqlite", Durability::Flush, 2),
            ("relaxed.sqlite", Durability::Relaxed, 1),
        ] {
            let path = dir.path().join(name);
            let connection = open(&path, durability, ONE).unwrap();

            let mode: String = connection
                .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                .unwrap();
            assert!(mode.eq_ignore_ascii_case("wal"), "{name}: {mode}");

            // 2 is FULL and 1 is NORMAL, which is what SQLite reports back.
            let synchronous: i64 = connection
                .query_row("PRAGMA synchronous", [], |row| row.get(0))
                .unwrap();
            assert_eq!(synchronous, expected, "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_database_is_not_readable_by_anybody_else() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        drop(open(&path, Durability::Flush, ONE).unwrap());

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "somebody else can read it: {mode:o}");
    }
}
