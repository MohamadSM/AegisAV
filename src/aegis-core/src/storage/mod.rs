use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension};

use crate::scan::types::{RecordStatus, ScanRecord, ScanSource, ScanType};
use crate::system::now_unix_ms;

pub const DB_FILE_NAME: &str = "aegis.db";
pub const SCHEMA_VERSION: i64 = 1;
pub const DEFAULT_HISTORY_LIMIT: usize = 20;
pub const MAX_HISTORY_LIMIT: usize = 100;

#[derive(Debug)]
pub enum StorageError {
    Unavailable(String),
    Sqlite(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(message) | Self::Sqlite(message) => f.write_str(message),
        }
    }
}

impl From<rusqlite::Error> for StorageError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(format!("Scan history database error: {err}"))
    }
}

/// A record to insert or merge into the history table.
#[derive(Debug, Clone)]
pub struct ScanRecordDraft {
    pub scan_id: Option<String>,
    pub scan_type: ScanType,
    pub source: ScanSource,
    pub status: RecordStatus,
    pub started_at_unix_ms: Option<i64>,
    pub ended_at_unix_ms: Option<i64>,
    pub scan_time_seconds: Option<i64>,
    pub initiator: Option<String>,
    pub trigger: Option<String>,
    pub resources: Option<String>,
    pub stop_reason: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
}

impl ScanRecordDraft {
    pub fn new(scan_type: ScanType, source: ScanSource, status: RecordStatus) -> Self {
        Self {
            scan_id: None,
            scan_type,
            source,
            status,
            started_at_unix_ms: None,
            ended_at_unix_ms: None,
            scan_time_seconds: None,
            initiator: None,
            trigger: None,
            resources: None,
            stop_reason: None,
            error_code: None,
            error_message: None,
        }
    }

    pub fn with_scan_id(mut self, scan_id: impl Into<String>) -> Self {
        self.scan_id = Some(scan_id.into());
        self
    }

    #[cfg(test)]
    pub fn with_started_at(mut self, unix_ms: i64) -> Self {
        self.started_at_unix_ms = Some(unix_ms);
        self
    }

    #[cfg(test)]
    pub fn with_ended_at(mut self, unix_ms: i64) -> Self {
        self.ended_at_unix_ms = Some(unix_ms);
        self
    }
}

/// SQLite-backed scan history that survives event-log rotation and Core restarts.
pub struct ScanHistoryStore {
    conn: Mutex<Connection>,
}

impl ScanHistoryStore {
    /// Opens (and migrates) the default database at `%LOCALAPPDATA%\AegisAV\aegis.db`
    /// or under `AEGIS_DATA_DIR` when set.
    pub fn open_default() -> Result<Self, StorageError> {
        let dir = default_data_dir()
            .ok_or_else(|| StorageError::Unavailable("Data directory is not available.".to_string()))?;
        Self::open_in_dir(&dir)
    }

    pub fn open_in_dir(dir: &Path) -> Result<Self, StorageError> {
        fs::create_dir_all(dir).map_err(|err| {
            StorageError::Unavailable(format!(
                "Could not create the data directory: {}",
                sanitize(&err.to_string())
            ))
        })?;
        Self::open(&dir.join(DB_FILE_NAME))
    }

    pub fn open(path: &Path) -> Result<Self, StorageError> {
        let conn = Connection::open(path)?;
        Self::from_connection(conn)
    }

    fn from_connection(conn: Connection) -> Result<Self, StorageError> {
        conn.busy_timeout(std::time::Duration::from_millis(3000))?;
        let _: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0)).unwrap_or_else(|_| "memory".to_string());
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&self) -> Result<(), StorageError> {
        let conn = self.lock()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at_unix_ms INTEGER NOT NULL
            );",
        )?;
        let current: Option<i64> = conn
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| row.get(0))
            .optional()?
            .flatten();
        if current.unwrap_or(0) < SCHEMA_VERSION {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS scan_runs (
                    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id            TEXT UNIQUE,
                    scan_type          TEXT NOT NULL,
                    source             TEXT NOT NULL,
                    status             TEXT NOT NULL,
                    started_at_unix_ms INTEGER,
                    ended_at_unix_ms   INTEGER,
                    scan_time_seconds  INTEGER,
                    initiator          TEXT,
                    trigger            TEXT,
                    resources          TEXT,
                    stop_reason        TEXT,
                    error_code         TEXT,
                    error_message      TEXT,
                    created_at_unix_ms INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_scan_runs_status ON scan_runs(status);",
            )?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at_unix_ms) VALUES (?1, ?2)",
                params![SCHEMA_VERSION, now_unix_ms() as i64],
            )?;
            tx.commit()?;
        }
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StorageError> {
        self.conn
            .lock()
            .map_err(|_| StorageError::Sqlite("Scan history database lock was poisoned.".to_string()))
    }

    /// Inserts a record, or merges into the existing row for the same Scan ID.
    /// Later terminal events never erase start-time/initiator fields learned from event 1000.
    pub fn upsert(&self, draft: &ScanRecordDraft) -> Result<i64, StorageError> {
        let conn = self.lock()?;
        let created_at = now_unix_ms() as i64;
        match &draft.scan_id {
            Some(scan_id) => {
                conn.execute(
                    "INSERT INTO scan_runs (
                        scan_id, scan_type, source, status, started_at_unix_ms, ended_at_unix_ms,
                        scan_time_seconds, initiator, trigger, resources, stop_reason, error_code,
                        error_message, created_at_unix_ms
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                    ON CONFLICT(scan_id) DO UPDATE SET
                        scan_type = CASE WHEN excluded.scan_type = 'unknown' THEN scan_runs.scan_type ELSE excluded.scan_type END,
                        status = CASE
                            WHEN excluded.status = 'running' THEN scan_runs.status
                            WHEN excluded.status = 'interrupted' AND scan_runs.status NOT IN ('running', 'interrupted') THEN scan_runs.status
                            ELSE excluded.status END,
                        started_at_unix_ms = COALESCE(excluded.started_at_unix_ms, scan_runs.started_at_unix_ms),
                        ended_at_unix_ms = COALESCE(excluded.ended_at_unix_ms, scan_runs.ended_at_unix_ms),
                        scan_time_seconds = COALESCE(excluded.scan_time_seconds, scan_runs.scan_time_seconds),
                        initiator = COALESCE(excluded.initiator, scan_runs.initiator),
                        trigger = COALESCE(excluded.trigger, scan_runs.trigger),
                        resources = COALESCE(excluded.resources, scan_runs.resources),
                        stop_reason = CASE
                            WHEN excluded.status IN ('completed', 'stopped', 'failed') THEN excluded.stop_reason
                            WHEN excluded.status = 'interrupted' AND scan_runs.status NOT IN ('running', 'interrupted') THEN scan_runs.stop_reason
                            ELSE COALESCE(excluded.stop_reason, scan_runs.stop_reason) END,
                        error_code = CASE
                            WHEN excluded.status IN ('completed', 'stopped', 'failed') THEN excluded.error_code
                            WHEN excluded.status = 'interrupted' AND scan_runs.status NOT IN ('running', 'interrupted') THEN scan_runs.error_code
                            ELSE COALESCE(excluded.error_code, scan_runs.error_code) END,
                        error_message = CASE
                            WHEN excluded.status IN ('completed', 'stopped', 'failed') THEN excluded.error_message
                            WHEN excluded.status = 'interrupted' AND scan_runs.status NOT IN ('running', 'interrupted') THEN scan_runs.error_message
                            ELSE COALESCE(excluded.error_message, scan_runs.error_message) END,
                        source = CASE WHEN scan_runs.source = 'aegisav' THEN 'aegisav' ELSE excluded.source END",
                    params![
                        scan_id,
                        draft.scan_type.as_str(),
                        draft.source.as_str(),
                        draft.status.as_str(),
                        draft.started_at_unix_ms,
                        draft.ended_at_unix_ms,
                        draft.scan_time_seconds,
                        draft.initiator,
                        draft.trigger,
                        draft.resources,
                        draft.stop_reason,
                        draft.error_code,
                        draft.error_message,
                        created_at,
                    ],
                )?;
                let id: i64 = conn.query_row(
                    "SELECT id FROM scan_runs WHERE scan_id = ?1",
                    params![scan_id],
                    |row| row.get(0),
                )?;
                Ok(id)
            }
            None => {
                conn.execute(
                    "INSERT INTO scan_runs (
                        scan_id, scan_type, source, status, started_at_unix_ms, ended_at_unix_ms,
                        scan_time_seconds, initiator, trigger, resources, stop_reason, error_code,
                        error_message, created_at_unix_ms
                    ) VALUES (NULL, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    params![
                        draft.scan_type.as_str(),
                        draft.source.as_str(),
                        draft.status.as_str(),
                        draft.started_at_unix_ms,
                        draft.ended_at_unix_ms,
                        draft.scan_time_seconds,
                        draft.initiator,
                        draft.trigger,
                        draft.resources,
                        draft.stop_reason,
                        draft.error_code,
                        draft.error_message,
                        created_at,
                    ],
                )?;
                Ok(conn.last_insert_rowid())
            }
        }
    }

    /// Returns one page of terminal history, newest first by local row id.
    pub fn list_history(
        &self,
        limit: usize,
        before_id: Option<i64>,
    ) -> Result<(Vec<ScanRecord>, bool), StorageError> {
        let limit = limit.clamp(1, MAX_HISTORY_LIMIT);
        let conn = self.lock()?;
        let fetch_limit = (limit + 1) as i64;
        let mut rows = Vec::new();
        if let Some(before) = before_id {
            let mut stmt = conn.prepare(&format!("{SELECT_COLUMNS} WHERE status != 'running' AND id < ?1 ORDER BY id DESC LIMIT ?2"))?;
            let mapped = stmt.query_map(params![before, fetch_limit], map_record)?;
            for row in mapped {
                rows.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(&format!("{SELECT_COLUMNS} WHERE status != 'running' ORDER BY id DESC LIMIT ?1"))?;
            let mapped = stmt.query_map(params![fetch_limit], map_record)?;
            for row in mapped {
                rows.push(row?);
            }
        }
        let has_more = rows.len() as i64 > fetch_limit - 1;
        if has_more {
            rows.truncate(limit);
        }
        Ok((rows, has_more))
    }

    pub fn latest_terminal(&self) -> Result<Option<ScanRecord>, StorageError> {
        let conn = self.lock()?;
        let record = conn
            .query_row(
                &format!("{SELECT_COLUMNS} WHERE status != 'running' ORDER BY id DESC LIMIT 1"),
                [],
                map_record,
            )
            .optional()?;
        Ok(record)
    }

    pub fn find_by_scan_id(&self, scan_id: &str) -> Result<Option<ScanRecord>, StorageError> {
        let conn = self.lock()?;
        let record = conn
            .query_row(
                &format!("{SELECT_COLUMNS} WHERE scan_id = ?1 LIMIT 1"),
                params![scan_id],
                map_record,
            )
            .optional()?;
        Ok(record)
    }

    pub fn find_by_id(&self, id: i64) -> Result<Option<ScanRecord>, StorageError> {
        let conn = self.lock()?;
        let record = conn
            .query_row(
                &format!("{SELECT_COLUMNS} WHERE id = ?1 LIMIT 1"),
                params![id],
                map_record,
            )
            .optional()?;
        Ok(record)
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> Result<bool, StorageError> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM scan_runs", [], |row| row.get(0))?;
        Ok(count == 0)
    }

    /// Marks rows left in the `running` state from before the last system boot as interrupted.
    pub fn mark_orphaned_running(&self, boot_unix_ms: i64, message: &str) -> Result<usize, StorageError> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE scan_runs SET status = 'interrupted', error_message = ?1
             WHERE status = 'running' AND (started_at_unix_ms IS NULL OR started_at_unix_ms < ?2)",
            params![message, boot_unix_ms],
        )?;
        Ok(changed)
    }
}

const SELECT_COLUMNS: &str = "SELECT id, scan_id, scan_type, source, status, started_at_unix_ms, ended_at_unix_ms, scan_time_seconds, initiator, trigger, resources, stop_reason, error_code, error_message FROM scan_runs";

fn map_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<ScanRecord> {
    let scan_type: String = row.get(2)?;
    let source: String = row.get(3)?;
    let status: String = row.get(4)?;
    Ok(ScanRecord {
        id: row.get(0)?,
        scan_id: row.get(1)?,
        scan_type: ScanType::from_str(&scan_type),
        source: ScanSource::from_str(&source),
        status: RecordStatus::from_str(&status),
        started_at_unix_ms: row.get(5)?,
        ended_at_unix_ms: row.get(6)?,
        scan_time_seconds: row.get(7)?,
        initiator: row.get(8)?,
        trigger: row.get(9)?,
        resources: row.get(10)?,
        stop_reason: row.get(11)?,
        error_code: row.get(12)?,
        error_message: row.get(13)?,
    })
}

fn default_data_dir() -> Option<PathBuf> {
    std::env::var_os("AEGIS_DATA_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("AegisAV")))
}

fn sanitize(text: &str) -> String {
    crate::error::sanitize_message(text, 200)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_dir() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("aegis-storage-test-{}-{nanos}", std::process::id()))
    }

    fn open_temp() -> (ScanHistoryStore, PathBuf) {
        let dir = unique_dir();
        let store = ScanHistoryStore::open_in_dir(&dir).expect("open history store");
        (store, dir)
    }

    fn completed_draft(scan_id: &str, started: i64, ended: i64) -> ScanRecordDraft {
        let mut draft = ScanRecordDraft::new(ScanType::Quick, ScanSource::External, RecordStatus::Completed)
            .with_scan_id(scan_id)
            .with_started_at(started)
            .with_ended_at(ended);
        draft.scan_time_seconds = Some(ended - started);
        draft.initiator = Some("DEVBOX\\MohamadSM".to_string());
        draft
    }

    #[test]
    fn migration_is_idempotent_and_records_version() {
        let dir = unique_dir();
        {
            let store = ScanHistoryStore::open_in_dir(&dir).expect("first open");
            assert!(store.is_empty().unwrap());
        }
        {
            let store = ScanHistoryStore::open_in_dir(&dir).expect("second open");
            assert!(store.is_empty().unwrap());
            let conn = store.lock().unwrap();
            let versions: i64 = conn
                .query_row("SELECT COUNT(*) FROM schema_migrations WHERE version = 1", [], |row| row.get(0))
                .unwrap();
            assert_eq!(versions, 1);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn upsert_merges_start_and_terminal_events_by_scan_id() {
        let (store, dir) = open_temp();
        let running = ScanRecordDraft::new(ScanType::Quick, ScanSource::Aegisav, RecordStatus::Running)
            .with_scan_id("{AAA}")
            .with_started_at(1000);
        let id_running = store.upsert(&running).unwrap();

        let mut terminal = ScanRecordDraft::new(ScanType::Quick, ScanSource::Aegisav, RecordStatus::Completed)
            .with_scan_id("{AAA}")
            .with_ended_at(2000);
        terminal.scan_time_seconds = Some(1000);
        let id_terminal = store.upsert(&terminal).unwrap();
        assert_eq!(id_running, id_terminal);

        let (items, has_more) = store.list_history(10, None).unwrap();
        assert!(!has_more);
        assert_eq!(items.len(), 1);
        let record = &items[0];
        assert_eq!(record.status, RecordStatus::Completed);
        assert_eq!(record.started_at_unix_ms, Some(1000));
        assert_eq!(record.ended_at_unix_ms, Some(2000));
        assert_eq!(record.scan_time_seconds, Some(1000));
        assert_eq!(record.source, ScanSource::Aegisav);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn running_rows_are_excluded_from_history_and_latest() {
        let (store, dir) = open_temp();
        store
            .upsert(
                &ScanRecordDraft::new(ScanType::Full, ScanSource::External, RecordStatus::Running)
                    .with_scan_id("{RUN}")
                    .with_started_at(500),
            )
            .unwrap();
        let (items, _) = store.list_history(10, None).unwrap();
        assert!(items.is_empty());
        assert!(store.latest_terminal().unwrap().is_none());

        store.upsert(&completed_draft("{DONE}", 10, 20)).unwrap();
        let latest = store.latest_terminal().unwrap().expect("latest");
        assert_eq!(latest.scan_id.as_deref(), Some("{DONE}"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_paginates_newest_first_with_before_id() {
        let (store, dir) = open_temp();
        for index in 0..5 {
            let scan_id = format!("{{S{index}}}");
            store
                .upsert(&completed_draft(&scan_id, 100 + index, 200 + index))
                .unwrap();
        }
        let (page1, has_more) = store.list_history(2, None).unwrap();
        assert!(has_more);
        assert_eq!(page1.len(), 2);
        assert_eq!(page1[0].scan_id.as_deref(), Some("{S4}"));
        assert_eq!(page1[1].scan_id.as_deref(), Some("{S3}"));

        let (page2, has_more) = store.list_history(2, Some(page1[1].id)).unwrap();
        assert!(has_more);
        assert_eq!(page2[0].scan_id.as_deref(), Some("{S2}"));

        let (page3, has_more) = store.list_history(2, Some(page2[1].id)).unwrap();
        assert!(!has_more);
        assert_eq!(page3.len(), 1);
        assert_eq!(page3[0].scan_id.as_deref(), Some("{S0}"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn limit_is_clamped_and_start_failed_rows_without_scan_id_are_allowed() {
        let (store, dir) = open_temp();
        let mut failed = ScanRecordDraft::new(ScanType::Full, ScanSource::Aegisav, RecordStatus::StartFailed);
        failed.error_message = Some("Windows denied the operation.".to_string());
        let id = store.upsert(&failed).unwrap();
        assert!(id > 0);
        let (items, _) = store.list_history(0, None).unwrap();
        assert_eq!(items.len(), 1);
        let (_, has_more) = store.list_history(1_000, None).unwrap();
        assert!(!has_more);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn terminal_transition_clears_interrupted_error_and_is_not_downgraded_by_replay() {
        let (store, dir) = open_temp();
        let mut interrupted = ScanRecordDraft::new(ScanType::Full, ScanSource::External, RecordStatus::Interrupted)
            .with_scan_id("{OLD}");
        interrupted.started_at_unix_ms = Some(100);
        interrupted.error_message = Some("System restarted before Defender reported the scan finished.".to_string());
        store.upsert(&interrupted).unwrap();

        let mut completed = ScanRecordDraft::new(ScanType::Full, ScanSource::External, RecordStatus::Completed)
            .with_scan_id("{OLD}");
        completed.ended_at_unix_ms = Some(500);
        completed.scan_time_seconds = Some(400);
        store.upsert(&completed).unwrap();
        let record = store.find_by_scan_id("{OLD}").unwrap().unwrap();
        assert_eq!(record.status, RecordStatus::Completed);
        assert_eq!(record.error_message, None, "stale interrupted message must be cleared");
        assert_eq!(record.started_at_unix_ms, Some(100));

        // Replaying the stale start event (interrupted) must not downgrade a terminal record.
        store.upsert(&interrupted).unwrap();
        let record = store.find_by_scan_id("{OLD}").unwrap().unwrap();
        assert_eq!(record.status, RecordStatus::Completed);
        assert_eq!(record.error_message, None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn data_persists_across_reopen() {
        let dir = unique_dir();
        {
            let store = ScanHistoryStore::open_in_dir(&dir).unwrap();
            store.upsert(&completed_draft("{PERSIST}", 1, 2)).unwrap();
        }
        {
            let store = ScanHistoryStore::open_in_dir(&dir).unwrap();
            let record = store.find_by_scan_id("{PERSIST}").unwrap().expect("record");
            assert_eq!(record.status, RecordStatus::Completed);
            assert_eq!(record.started_at_unix_ms, Some(1));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn opening_an_invalid_path_returns_storage_error() {
        let dir = unique_dir();
        fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("not-a-directory");
        fs::write(&file_path, b"x").unwrap();
        let err = match ScanHistoryStore::open_in_dir(&file_path) {
            Ok(_) => panic!("opening a file path as a directory must fail"),
            Err(err) => err,
        };
        assert!(matches!(err, StorageError::Unavailable(_) | StorageError::Sqlite(_)));
        let _ = fs::remove_dir_all(&dir);
    }
}
