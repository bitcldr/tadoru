//! The step of the tables for the end of signing.

/// The tenth migration of the part `serials`: a target with no zone, a key file that stays with its
/// reason, the last frame of a journal, evidence beside an override, and whether a change that a
/// restore ended was made. SQLite changes no CHECK in place, so the table of the targets is made
/// again with each of its rows. No old row gets a reason or an end that nobody wrote.
pub(in crate::witness) const MIGRATION_10: &str = "
    -- Whether the change of a decision that a restore ended was made. NULL: nothing says it.
    ALTER TABLE signing_decisions ADD COLUMN made INTEGER
        CHECK (made IS NULL OR (made IN (0, 1) AND result IS 'void'));

    CREATE TABLE signing_targets_new (
        command        TEXT    NOT NULL REFERENCES signing_decisions (command) ON DELETE CASCADE,
        apex           BLOB    NOT NULL,
        name           TEXT    NOT NULL,
        -- NULL for an end of signing with no zone here, so with no files.
        zone_id        TEXT    CHECK (zone_id IS NULL OR length(zone_id) BETWEEN 1 AND 255),
        -- The row of the witness that the target replaces. All NULL for no row.
        base_serial    INTEGER CHECK (base_serial IS NULL OR base_serial BETWEEN 0 AND 4294967295),
        base_digest    BLOB    CHECK (base_digest IS NULL OR length(base_digest) = 32),
        base_version   INTEGER CHECK (base_version IS NULL OR base_version BETWEEN 0 AND 65535),
        -- The row after it: of a signed version, of an unsigned one, or the row stays.
        row            TEXT    NOT NULL CHECK (row IN ('signed', 'unsigned', 'stays')),
        serial         INTEGER CHECK (serial IS NULL OR serial BETWEEN 0 AND 4294967295),
        digest         BLOB    CHECK (digest IS NULL OR length(digest) = 32),
        digest_version INTEGER CHECK (digest_version IS NULL OR digest_version BETWEEN 0 AND 65535),
        max_expire     INTEGER CHECK (max_expire IS NULL OR max_expire BETWEEN 0 AND 4294967295),
        -- What happens to `served_signed`.
        fact           TEXT    NOT NULL CHECK (fact IN ('keep', 'set', 'end')),
        -- Whether the target ends the hold of the apex, and the restore of that hold.
        ends_hold      INTEGER NOT NULL CHECK (ends_hold IN (0, 1)),
        hold_restore   BLOB    CHECK (hold_restore IS NULL OR length(hold_restore) = 16),
        -- The digest of the source after the change, and the identities of the key file.
        source         BLOB    CHECK (source IS NULL OR length(source) = 32),
        key_before     BLOB    CHECK (key_before IS NULL OR length(key_before) = 32),
        key_after      BLOB    CHECK (key_after IS NULL OR length(key_after) = 32),
        -- The frames that the source needs: their octets, or for a thaw their checksum.
        journal        BLOB    CHECK (journal IS NULL OR length(journal) = 16),
        first_sequence INTEGER CHECK (first_sequence IS NULL OR first_sequence >= 0),
        frames         BLOB    CHECK (frames IS NULL OR length(frames) BETWEEN 1 AND 16384),
        frame_checksum BLOB    CHECK (frame_checksum IS NULL OR length(frame_checksum) = 32),
        -- The permission: what the parent showed and when, or the audit row of an override.
        evidence       TEXT    CHECK (evidence IS NULL OR length(evidence) <= 4096),
        evidence_at    INTEGER,
        audit          BLOB    CHECK (audit IS NULL OR length(audit) = 16),
        -- The name of the key file after its retirement, or NULL for no key file. The cleanup of an
        -- end of signing takes the signed file away and retires that key file.
        retired_name   TEXT    CHECK (retired_name IS NULL OR length(retired_name) BETWEEN 1 AND 128),
        cleanup        TEXT    NOT NULL CHECK (cleanup IN ('none', 'left', 'done', 'missing', 'stays')),
        state          TEXT    NOT NULL CHECK (state IN ('owed', 'done', 'failed')),
        problem        TEXT    CHECK (problem IS NULL OR length(problem) <= 1024),
        -- Why the key file stays, for a cleanup that says it or that is left and will.
        key_note       TEXT    CHECK (key_note IS NULL
                                      OR length(CAST(key_note AS BLOB)) BETWEEN 1 AND 1024),
        -- The last frame of the journal once the source is there.
        end_sequence   INTEGER CHECK (end_sequence IS NULL OR end_sequence >= 0),
        end_checksum   BLOB    CHECK (end_checksum IS NULL OR length(end_checksum) = 32),
        PRIMARY KEY (command, apex),
        CHECK ((base_serial IS NULL) = (base_version IS NULL)),
        CHECK (base_serial IS NOT NULL OR base_digest IS NULL),
        CHECK ((row = 'stays') = (serial IS NULL)),
        CHECK ((serial IS NULL) = (digest IS NULL)),
        CHECK ((serial IS NULL) = (digest_version IS NULL)),
        CHECK ((serial IS NULL) = (max_expire IS NULL)),
        CHECK (row <> 'signed' OR (fact = 'set' AND key_after IS NOT NULL)),
        CHECK (row = 'signed' OR fact <> 'set'),
        CHECK (ends_hold = 1 OR hold_restore IS NULL),
        CHECK ((frames IS NOT NULL) + (frame_checksum IS NOT NULL) = (first_sequence IS NOT NULL)),
        CHECK ((end_sequence IS NULL) = (end_checksum IS NULL)),
        CHECK ((journal IS NOT NULL) = (first_sequence IS NOT NULL OR end_sequence IS NOT NULL)),
        CHECK ((evidence IS NULL) = (evidence_at IS NULL)),
        CHECK (retired_name IS NULL OR key_before IS NOT NULL),
        CHECK (cleanup = 'none' OR fact = 'end'),
        CHECK (key_note IS NULL OR cleanup IN ('left', 'stays')),
        CHECK (cleanup <> 'stays' OR key_note IS NOT NULL),
        CHECK (zone_id IS NOT NULL
               OR (row = 'stays' AND fact = 'end' AND cleanup = 'none' AND source IS NULL
                   AND key_before IS NULL AND key_after IS NULL AND journal IS NULL
                   AND retired_name IS NULL)),
        -- What a start needs to prove a target, and the reason of an end that the guard asks for.
        CHECK (state <> 'owed' OR row <> 'signed' OR source IS NOT NULL),
        CHECK (state <> 'owed' OR ends_hold = 0 OR evidence IS NOT NULL OR audit IS NOT NULL)
    ) STRICT;
    INSERT INTO signing_targets_new (
        command, apex, name, zone_id, base_serial, base_digest, base_version, row, serial,
        digest, digest_version, max_expire, fact, ends_hold, hold_restore, source,
        key_before, key_after, journal, first_sequence, frames, frame_checksum, evidence,
        evidence_at, audit, retired_name, cleanup, state, problem
    ) SELECT
        command, apex, name, zone_id, base_serial, base_digest, base_version, row, serial,
        digest, digest_version, max_expire, fact, ends_hold, hold_restore, source,
        key_before, key_after, journal, first_sequence, frames, frame_checksum, evidence,
        evidence_at, audit, retired_name, cleanup, state, problem
    FROM signing_targets;
    DROP TABLE signing_targets;
    ALTER TABLE signing_targets_new RENAME TO signing_targets;

    -- No apex is owed by two decisions.
    CREATE UNIQUE INDEX signing_targets_owed ON signing_targets (apex)
        WHERE state = 'owed' OR cleanup = 'left';
";
