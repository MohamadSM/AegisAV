use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use crate::actions::types::{ActionRecord, ActionStatus};
use crate::scan::types::{RecordStatus, ScanRecord, ScanSource, ScanType};
use crate::startup::types::StartupIsolation;
use crate::system::now_unix_ms;
use crate::threats::types::{
    ThreatDetectionRecord, ThreatRecord, ThreatSeverity, ThreatSummary, UnresolvedThreat,
};

pub const DB_FILE_NAME: &str = "aegis.db";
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageCounts {
    pub scan_runs: i64,
    pub threats: i64,
    pub threat_detections: i64,
    pub actions: i64,
    pub active_startup_isolations: i64,
}

/// SQLite-backed local store (scan history, threat snapshot, actions, startup isolations).
pub struct ScanHistoryStore {
    conn: Mutex<Connection>,
    path: Option<PathBuf>,
}

impl ScanHistoryStore {
    /// Opens (and migrates) the default database at `%LOCALAPPDATA%\AegisAV\aegis.db`
    /// or under `AEGIS_DATA_DIR` when set.
    pub fn open_default() -> Result<Self, StorageError> {
        let dir = default_data_dir().ok_or_else(|| {
            StorageError::Unavailable("Data directory is not available.".to_string())
        })?;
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
        Self::from_connection(conn, Some(path.to_path_buf()))
    }

    fn from_connection(conn: Connection, path: Option<PathBuf>) -> Result<Self, StorageError> {
        conn.busy_timeout(std::time::Duration::from_millis(3000))?;
        let _: String = conn
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
            .unwrap_or_else(|_| "memory".to_string());
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        let store = Self {
            conn: Mutex::new(conn),
            path,
        };
        store.migrate()?;
        Ok(store)
    }

    pub fn database_size_bytes(&self) -> Option<u64> {
        self.path
            .as_ref()
            .and_then(|path| fs::metadata(path).ok())
            .map(|meta| meta.len())
    }

    pub fn counts(&self) -> Result<StorageCounts, StorageError> {
        let conn = self.lock()?;
        let count = |sql: &str| -> Result<i64, StorageError> {
            Ok(conn.query_row(sql, [], |row| row.get(0))?)
        };
        Ok(StorageCounts {
            scan_runs: count("SELECT COUNT(*) FROM scan_runs")?,
            threats: count("SELECT COUNT(*) FROM threats")?,
            threat_detections: count("SELECT COUNT(*) FROM threat_detections")?,
            actions: count("SELECT COUNT(*) FROM actions")?,
            active_startup_isolations: count(
                "SELECT COUNT(*) FROM startup_isolations WHERE restored_at_unix_ms IS NULL",
            )?,
        })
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
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
                row.get(0)
            })
            .optional()?
            .flatten();
        let current = current.unwrap_or(0);
        if current < 1 {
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
                "INSERT INTO schema_migrations (version, applied_at_unix_ms) VALUES (1, ?1)",
                params![now_unix_ms() as i64],
            )?;
            tx.commit()?;
        }
        if current < 2 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS threat_snapshot_meta (
                    id                  INTEGER PRIMARY KEY CHECK (id = 1),
                    captured_at_unix_ms INTEGER NOT NULL,
                    duration_ms         INTEGER NOT NULL,
                    threats_total       INTEGER NOT NULL,
                    active_threats      INTEGER NOT NULL,
                    executed_threats    INTEGER NOT NULL,
                    detections_total    INTEGER NOT NULL,
                    failed_actions      INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS threats (
                    threat_id         INTEGER PRIMARY KEY,
                    threat_name       TEXT NOT NULL,
                    severity_id       INTEGER NOT NULL,
                    category_id       INTEGER NOT NULL,
                    is_active         INTEGER NOT NULL,
                    did_threat_execute INTEGER NOT NULL,
                    rollup_status     INTEGER NOT NULL,
                    type_id           INTEGER NOT NULL,
                    resources_json    TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS threat_detections (
                    detection_id                 TEXT PRIMARY KEY,
                    threat_id                    INTEGER NOT NULL,
                    initial_detection_unix_ms    INTEGER,
                    last_status_change_unix_ms   INTEGER,
                    remediation_unix_ms          INTEGER,
                    threat_status_id             INTEGER NOT NULL,
                    cleaning_action_id           INTEGER NOT NULL,
                    action_success               INTEGER NOT NULL,
                    detection_source_type_id     INTEGER NOT NULL,
                    current_execution_status_id  INTEGER NOT NULL,
                    additional_actions_bitmask   INTEGER NOT NULL,
                    threat_status_error_code     INTEGER NOT NULL,
                    am_product_version           TEXT,
                    process_name                 TEXT,
                    domain_user                  TEXT,
                    resources_json               TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_threat_detections_time ON threat_detections(initial_detection_unix_ms DESC);
                CREATE INDEX IF NOT EXISTS idx_threat_detections_threat ON threat_detections(threat_id);",
            )?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at_unix_ms) VALUES (2, ?1)",
                params![now_unix_ms() as i64],
            )?;
            tx.commit()?;
        }
        if current < 3 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS actions (
                    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
                    action_type            TEXT NOT NULL,
                    target                 TEXT,
                    status                 TEXT NOT NULL,
                    requested_at_unix_ms   INTEGER NOT NULL,
                    completed_at_unix_ms   INTEGER,
                    outcome                TEXT,
                    error_code             TEXT,
                    reversible             INTEGER NOT NULL DEFAULT 0,
                    undo_info              TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_actions_requested ON actions(requested_at_unix_ms DESC);
                CREATE INDEX IF NOT EXISTS idx_actions_type ON actions(action_type);",
            )?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at_unix_ms) VALUES (3, ?1)",
                params![now_unix_ms() as i64],
            )?;
            tx.commit()?;
        }
        if current < 4 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS startup_isolations (
                    id                  TEXT PRIMARY KEY,
                    location            TEXT NOT NULL,
                    name                TEXT NOT NULL,
                    command             TEXT NOT NULL,
                    backup_kind         INTEGER,
                    backup_path         TEXT,
                    original_path       TEXT,
                    isolated_at_unix_ms INTEGER NOT NULL,
                    restored_at_unix_ms INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_startup_isolations_active ON startup_isolations(restored_at_unix_ms);",
            )?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at_unix_ms) VALUES (4, ?1)",
                params![now_unix_ms() as i64],
            )?;
            tx.commit()?;
        }
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StorageError> {
        self.conn.lock().map_err(|_| {
            StorageError::Sqlite("Scan history database lock was poisoned.".to_string())
        })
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
            let mut stmt = conn.prepare(&format!(
                "{SELECT_COLUMNS} WHERE status != 'running' AND id < ?1 ORDER BY id DESC LIMIT ?2"
            ))?;
            let mapped = stmt.query_map(params![before, fetch_limit], map_record)?;
            for row in mapped {
                rows.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(&format!(
                "{SELECT_COLUMNS} WHERE status != 'running' ORDER BY id DESC LIMIT ?1"
            ))?;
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

    /// Replaces the cached Defender threat snapshot atomically and returns its summary counts.
    pub fn replace_threat_snapshot(
        &self,
        threats: &[ThreatRecord],
        detections: &[ThreatDetectionRecord],
        captured_at_unix_ms: i64,
        duration_ms: i64,
    ) -> Result<ThreatSummary, StorageError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM threats", [])?;
        tx.execute("DELETE FROM threat_detections", [])?;
        {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO threats (threat_id, threat_name, severity_id, category_id, is_active, did_threat_execute, rollup_status, type_id, resources_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            for threat in threats {
                let resources =
                    serde_json::to_string(&threat.resources).unwrap_or_else(|_| "[]".to_string());
                stmt.execute(params![
                    threat.threat_id,
                    threat.threat_name,
                    threat.severity_id,
                    threat.category_id,
                    threat.is_active,
                    threat.did_threat_execute,
                    threat.rollup_status,
                    threat.type_id,
                    resources,
                ])?;
            }
        }
        {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO threat_detections (
                    detection_id, threat_id, initial_detection_unix_ms, last_status_change_unix_ms, remediation_unix_ms,
                    threat_status_id, cleaning_action_id, action_success, detection_source_type_id,
                    current_execution_status_id, additional_actions_bitmask, threat_status_error_code,
                    am_product_version, process_name, domain_user, resources_json
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            )?;
            for detection in detections {
                let resources = serde_json::to_string(&detection.resources)
                    .unwrap_or_else(|_| "[]".to_string());
                stmt.execute(params![
                    detection.detection_id,
                    detection.threat_id,
                    detection.initial_detection_unix_ms,
                    detection.last_status_change_unix_ms,
                    detection.remediation_unix_ms,
                    detection.threat_status_id,
                    detection.cleaning_action_id,
                    detection.action_success,
                    detection.detection_source_type_id,
                    detection.current_execution_status_id,
                    detection.additional_actions_bitmask,
                    detection.threat_status_error_code,
                    detection.am_product_version,
                    detection.process_name,
                    detection.domain_user,
                    resources,
                ])?;
            }
        }
        let summary = ThreatSummary {
            threats_total: threats.len() as i64,
            active_threats: threats.iter().filter(|t| t.is_active).count() as i64,
            executed_threats: threats.iter().filter(|t| t.did_threat_execute).count() as i64,
            detections_total: detections.len() as i64,
            failed_actions: detections.iter().filter(|d| !d.action_success).count() as i64,
        };
        tx.execute(
            "INSERT INTO threat_snapshot_meta (id, captured_at_unix_ms, duration_ms, threats_total, active_threats, executed_threats, detections_total, failed_actions)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                captured_at_unix_ms = excluded.captured_at_unix_ms,
                duration_ms = excluded.duration_ms,
                threats_total = excluded.threats_total,
                active_threats = excluded.active_threats,
                executed_threats = excluded.executed_threats,
                detections_total = excluded.detections_total,
                failed_actions = excluded.failed_actions",
            params![
                captured_at_unix_ms,
                duration_ms,
                summary.threats_total,
                summary.active_threats,
                summary.executed_threats,
                summary.detections_total,
                summary.failed_actions,
            ],
        )?;
        tx.commit()?;
        Ok(summary)
    }

    pub fn threat_snapshot_meta(&self) -> Result<Option<ThreatSnapshotMeta>, StorageError> {
        let conn = self.lock()?;
        let meta = conn
            .query_row(
                "SELECT captured_at_unix_ms, duration_ms, threats_total, active_threats, executed_threats, detections_total, failed_actions
                 FROM threat_snapshot_meta WHERE id = 1",
                [],
                |row| {
                    Ok(ThreatSnapshotMeta {
                        captured_at_unix_ms: row.get(0)?,
                        duration_ms: row.get(1)?,
                        summary: ThreatSummary {
                            threats_total: row.get(2)?,
                            active_threats: row.get(3)?,
                            executed_threats: row.get(4)?,
                            detections_total: row.get(5)?,
                            failed_actions: row.get(6)?,
                        },
                    })
                },
            )
            .optional()?;
        Ok(meta)
    }

    pub fn list_threats(
        &self,
        limit: usize,
        offset: i64,
        only_active: bool,
    ) -> Result<(Vec<ThreatRecord>, i64), StorageError> {
        let conn = self.lock()?;
        let where_clause = if only_active {
            "WHERE is_active = 1"
        } else {
            ""
        };
        let total: i64 = conn.query_row(
            &format!("SELECT COUNT(*) FROM threats {where_clause}"),
            [],
            |row| row.get(0),
        )?;
        let mut stmt = conn.prepare(&format!(
            "SELECT t.threat_id, t.threat_name, t.severity_id, t.category_id, t.is_active, t.did_threat_execute,
                    t.rollup_status, t.type_id, t.resources_json,
                    (SELECT COUNT(*) FROM threat_detections d WHERE d.threat_id = t.threat_id) AS detection_count
             FROM threats t {where_clause}
             ORDER BY t.is_active DESC, t.severity_id DESC, lower(t.threat_name) ASC, t.threat_id ASC
             LIMIT ?1 OFFSET ?2"
        ))?;
        let mapped = stmt.query_map(params![limit as i64, offset], |row| {
            let severity_id: i64 = row.get(2)?;
            let resources_json: String = row.get(8)?;
            Ok(ThreatRecord {
                threat_id: row.get(0)?,
                threat_name: row.get(1)?,
                severity: ThreatSeverity::from_id(severity_id),
                severity_id,
                category_id: row.get(3)?,
                is_active: row.get(4)?,
                did_threat_execute: row.get(5)?,
                rollup_status: row.get(6)?,
                type_id: row.get(7)?,
                resources: serde_json::from_str(&resources_json).unwrap_or_default(),
                detection_count: row.get(9)?,
            })
        })?;
        let mut items = Vec::new();
        for item in mapped {
            items.push(item?);
        }
        Ok((items, total))
    }

    pub fn list_threat_detections(
        &self,
        limit: usize,
        offset: i64,
        threat_id: Option<i64>,
    ) -> Result<(Vec<ThreatDetectionRecord>, i64), StorageError> {
        let conn = self.lock()?;
        let total: i64 = match threat_id {
            Some(id) => conn.query_row(
                "SELECT COUNT(*) FROM threat_detections WHERE threat_id = ?1",
                params![id],
                |row| row.get(0),
            )?,
            None => conn.query_row("SELECT COUNT(*) FROM threat_detections", [], |row| {
                row.get(0)
            })?,
        };
        let sql = if threat_id.is_some() {
            "SELECT d.detection_id, d.threat_id, t.threat_name, d.initial_detection_unix_ms, d.last_status_change_unix_ms,
                    d.remediation_unix_ms, d.threat_status_id, d.cleaning_action_id, d.action_success,
                    d.detection_source_type_id, d.current_execution_status_id, d.additional_actions_bitmask,
                    d.threat_status_error_code, d.am_product_version, d.process_name, d.domain_user, d.resources_json
             FROM threat_detections d LEFT JOIN threats t ON t.threat_id = d.threat_id
             WHERE d.threat_id = ?1
             ORDER BY (d.initial_detection_unix_ms IS NULL) ASC, d.initial_detection_unix_ms DESC, d.detection_id DESC
             LIMIT ?2 OFFSET ?3"
        } else {
            "SELECT d.detection_id, d.threat_id, t.threat_name, d.initial_detection_unix_ms, d.last_status_change_unix_ms,
                    d.remediation_unix_ms, d.threat_status_id, d.cleaning_action_id, d.action_success,
                    d.detection_source_type_id, d.current_execution_status_id, d.additional_actions_bitmask,
                    d.threat_status_error_code, d.am_product_version, d.process_name, d.domain_user, d.resources_json
             FROM threat_detections d LEFT JOIN threats t ON t.threat_id = d.threat_id
             ORDER BY (d.initial_detection_unix_ms IS NULL) ASC, d.initial_detection_unix_ms DESC, d.detection_id DESC
             LIMIT ?1 OFFSET ?2"
        };
        let mut items = Vec::new();
        if let Some(id) = threat_id {
            let mut stmt = conn.prepare(sql)?;
            let mapped = stmt.query_map(params![id, limit as i64, offset], map_detection)?;
            for item in mapped {
                items.push(item?);
            }
        } else {
            let mut stmt = conn.prepare(sql)?;
            let mapped = stmt.query_map(params![limit as i64, offset], map_detection)?;
            for item in mapped {
                items.push(item?);
            }
        }
        Ok((items, total))
    }

    /// Threats that are active in Defender or have detections whose action did not succeed.
    pub fn list_unresolved_threats(
        &self,
        limit: usize,
    ) -> Result<(Vec<UnresolvedThreat>, i64), StorageError> {
        let conn = self.lock()?;
        let unresolved_where = "t.is_active = 1 OR (SELECT COUNT(*) FROM threat_detections f WHERE f.threat_id = t.threat_id AND f.action_success = 0) > 0";
        let total: i64 = conn.query_row(
            &format!("SELECT COUNT(*) FROM threats t WHERE {unresolved_where}"),
            [],
            |row| row.get(0),
        )?;
        let mut stmt = conn.prepare(&format!(
            "SELECT t.threat_id, t.threat_name, t.severity_id, t.is_active,
                    (SELECT COUNT(*) FROM threat_detections f WHERE f.threat_id = t.threat_id AND f.action_success = 0) AS failed,
                    (SELECT COUNT(*) FROM threat_detections d WHERE d.threat_id = t.threat_id) AS detections
             FROM threats t
             WHERE {unresolved_where}
             ORDER BY t.is_active DESC, failed DESC, t.severity_id DESC, lower(t.threat_name) ASC
             LIMIT ?1"
        ))?;
        let mapped = stmt.query_map(params![limit as i64], |row| {
            let severity_id: i64 = row.get(2)?;
            Ok(UnresolvedThreat {
                threat_id: row.get(0)?,
                threat_name: row.get(1)?,
                severity: ThreatSeverity::from_id(severity_id),
                severity_id,
                is_active: row.get(3)?,
                failed_detections: row.get(4)?,
                detections: row.get(5)?,
            })
        })?;
        let mut items = Vec::new();
        for item in mapped {
            items.push(item?);
        }
        Ok((items, total))
    }

    pub fn begin_action(
        &self,
        action_type: &str,
        target: Option<&str>,
        reversible: bool,
        undo_info: Option<&str>,
        requested_at_unix_ms: i64,
    ) -> Result<i64, StorageError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO actions (action_type, target, status, requested_at_unix_ms, reversible, undo_info)
             VALUES (?1, ?2, 'pending', ?3, ?4, ?5)",
            params![action_type, target, requested_at_unix_ms, reversible, undo_info],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn finish_action(
        &self,
        id: i64,
        status: &str,
        outcome: Option<&str>,
        error_code: Option<&str>,
        completed_at_unix_ms: i64,
    ) -> Result<(), StorageError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE actions SET status = ?1, outcome = ?2, error_code = ?3, completed_at_unix_ms = ?4 WHERE id = ?5",
            params![status, outcome, error_code, completed_at_unix_ms, id],
        )?;
        Ok(())
    }

    pub fn list_actions(
        &self,
        limit: usize,
        offset: i64,
        action_type: Option<&str>,
    ) -> Result<(Vec<ActionRecord>, i64), StorageError> {
        let conn = self.lock()?;
        let total: i64 = match action_type {
            Some(kind) => conn.query_row(
                "SELECT COUNT(*) FROM actions WHERE action_type = ?1",
                params![kind],
                |row| row.get(0),
            )?,
            None => conn.query_row("SELECT COUNT(*) FROM actions", [], |row| row.get(0))?,
        };
        let sql = if action_type.is_some() {
            "SELECT id, action_type, target, status, requested_at_unix_ms, completed_at_unix_ms, outcome, error_code, reversible, undo_info
             FROM actions WHERE action_type = ?1 ORDER BY id DESC LIMIT ?2 OFFSET ?3"
        } else {
            "SELECT id, action_type, target, status, requested_at_unix_ms, completed_at_unix_ms, outcome, error_code, reversible, undo_info
             FROM actions ORDER BY id DESC LIMIT ?1 OFFSET ?2"
        };
        let mut items = Vec::new();
        if let Some(kind) = action_type {
            let mut stmt = conn.prepare(sql)?;
            let mapped = stmt.query_map(params![kind, limit as i64, offset], map_action)?;
            for item in mapped {
                items.push(item?);
            }
        } else {
            let mut stmt = conn.prepare(sql)?;
            let mapped = stmt.query_map(params![limit as i64, offset], map_action)?;
            for item in mapped {
                items.push(item?);
            }
        }
        Ok((items, total))
    }

    pub fn insert_startup_isolation(&self, record: &StartupIsolation) -> Result<(), StorageError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO startup_isolations (id, location, name, command, backup_kind, backup_path, original_path, isolated_at_unix_ms, restored_at_unix_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                record.id,
                record.location,
                record.name,
                record.command,
                record.backup_kind,
                record.backup_path,
                record.original_path,
                record.isolated_at_unix_ms,
                record.restored_at_unix_ms,
            ],
        )?;
        Ok(())
    }

    pub fn active_startup_isolations(&self) -> Result<Vec<StartupIsolation>, StorageError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, location, name, command, backup_kind, backup_path, original_path, isolated_at_unix_ms, restored_at_unix_ms
             FROM startup_isolations WHERE restored_at_unix_ms IS NULL ORDER BY isolated_at_unix_ms DESC",
        )?;
        let mapped = stmt.query_map([], map_startup_isolation)?;
        let mut items = Vec::new();
        for item in mapped {
            items.push(item?);
        }
        Ok(items)
    }

    pub fn active_startup_isolation(
        &self,
        id: &str,
    ) -> Result<Option<StartupIsolation>, StorageError> {
        let conn = self.lock()?;
        let record = conn
            .query_row(
                "SELECT id, location, name, command, backup_kind, backup_path, original_path, isolated_at_unix_ms, restored_at_unix_ms
                 FROM startup_isolations WHERE id = ?1 AND restored_at_unix_ms IS NULL LIMIT 1",
                params![id],
                map_startup_isolation,
            )
            .optional()?;
        Ok(record)
    }

    pub fn mark_startup_restored(
        &self,
        id: &str,
        restored_at_unix_ms: i64,
    ) -> Result<bool, StorageError> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE startup_isolations SET restored_at_unix_ms = ?1 WHERE id = ?2 AND restored_at_unix_ms IS NULL",
            params![restored_at_unix_ms, id],
        )?;
        Ok(changed > 0)
    }

    /// Marks rows left in the `running` state from before the last system boot as interrupted.
    pub fn mark_orphaned_running(
        &self,
        boot_unix_ms: i64,
        message: &str,
    ) -> Result<usize, StorageError> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE scan_runs SET status = 'interrupted', error_message = ?1
             WHERE status = 'running' AND (started_at_unix_ms IS NULL OR started_at_unix_ms < ?2)",
            params![message, boot_unix_ms],
        )?;
        Ok(changed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatSnapshotMeta {
    pub captured_at_unix_ms: i64,
    pub duration_ms: i64,
    pub summary: ThreatSummary,
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.and_then(|v| {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn map_action(row: &rusqlite::Row<'_>) -> rusqlite::Result<ActionRecord> {
    let status: String = row.get(3)?;
    Ok(ActionRecord {
        id: row.get(0)?,
        action_type: row.get(1)?,
        target: row.get(2)?,
        status: ActionStatus::from_str(&status),
        requested_at_unix_ms: row.get(4)?,
        completed_at_unix_ms: row.get(5)?,
        outcome: row.get(6)?,
        error_code: row.get(7)?,
        reversible: row.get(8)?,
        undo_info: row.get(9)?,
    })
}

fn map_startup_isolation(row: &rusqlite::Row<'_>) -> rusqlite::Result<StartupIsolation> {
    Ok(StartupIsolation {
        id: row.get(0)?,
        location: row.get(1)?,
        name: row.get(2)?,
        command: row.get(3)?,
        backup_kind: row.get(4)?,
        backup_path: row.get(5)?,
        original_path: row.get(6)?,
        isolated_at_unix_ms: row.get(7)?,
        restored_at_unix_ms: row.get(8)?,
    })
}

fn map_detection(row: &rusqlite::Row<'_>) -> rusqlite::Result<ThreatDetectionRecord> {
    let resources_json: String = row.get(16)?;
    Ok(ThreatDetectionRecord {
        detection_id: row.get(0)?,
        threat_id: row.get(1)?,
        threat_name: non_empty(row.get(2)?),
        initial_detection_unix_ms: row.get(3)?,
        last_status_change_unix_ms: row.get(4)?,
        remediation_unix_ms: row.get(5)?,
        threat_status_id: row.get(6)?,
        cleaning_action_id: row.get(7)?,
        action_success: row.get(8)?,
        detection_source_type_id: row.get(9)?,
        current_execution_status_id: row.get(10)?,
        additional_actions_bitmask: row.get(11)?,
        threat_status_error_code: row.get(12)?,
        am_product_version: non_empty(row.get(13)?),
        process_name: non_empty(row.get(14)?),
        domain_user: non_empty(row.get(15)?),
        resources: serde_json::from_str(&resources_json).unwrap_or_default(),
    })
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
        let mut draft = ScanRecordDraft::new(
            ScanType::Quick,
            ScanSource::External,
            RecordStatus::Completed,
        )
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
                .query_row(
                    "SELECT COUNT(*) FROM schema_migrations WHERE version = 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(versions, 1);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn upsert_merges_start_and_terminal_events_by_scan_id() {
        let (store, dir) = open_temp();
        let running =
            ScanRecordDraft::new(ScanType::Quick, ScanSource::Aegisav, RecordStatus::Running)
                .with_scan_id("{AAA}")
                .with_started_at(1000);
        let id_running = store.upsert(&running).unwrap();

        let mut terminal = ScanRecordDraft::new(
            ScanType::Quick,
            ScanSource::Aegisav,
            RecordStatus::Completed,
        )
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
        let mut failed = ScanRecordDraft::new(
            ScanType::Full,
            ScanSource::Aegisav,
            RecordStatus::StartFailed,
        );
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
        let mut interrupted = ScanRecordDraft::new(
            ScanType::Full,
            ScanSource::External,
            RecordStatus::Interrupted,
        )
        .with_scan_id("{OLD}");
        interrupted.started_at_unix_ms = Some(100);
        interrupted.error_message =
            Some("System restarted before Defender reported the scan finished.".to_string());
        store.upsert(&interrupted).unwrap();

        let mut completed = ScanRecordDraft::new(
            ScanType::Full,
            ScanSource::External,
            RecordStatus::Completed,
        )
        .with_scan_id("{OLD}");
        completed.ended_at_unix_ms = Some(500);
        completed.scan_time_seconds = Some(400);
        store.upsert(&completed).unwrap();
        let record = store.find_by_scan_id("{OLD}").unwrap().unwrap();
        assert_eq!(record.status, RecordStatus::Completed);
        assert_eq!(
            record.error_message, None,
            "stale interrupted message must be cleared"
        );
        assert_eq!(record.started_at_unix_ms, Some(100));

        // Replaying the stale start event (interrupted) must not downgrade a terminal record.
        store.upsert(&interrupted).unwrap();
        let record = store.find_by_scan_id("{OLD}").unwrap().unwrap();
        assert_eq!(record.status, RecordStatus::Completed);
        assert_eq!(record.error_message, None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn schema_v2_upgrades_an_existing_v1_database_without_losing_scans() {
        let dir = unique_dir();
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join(DB_FILE_NAME);
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at_unix_ms INTEGER NOT NULL);
                 CREATE TABLE scan_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT UNIQUE, scan_type TEXT NOT NULL, source TEXT NOT NULL,
                    status TEXT NOT NULL, started_at_unix_ms INTEGER, ended_at_unix_ms INTEGER, scan_time_seconds INTEGER,
                    initiator TEXT, trigger TEXT, resources TEXT, stop_reason TEXT, error_code TEXT, error_message TEXT,
                    created_at_unix_ms INTEGER NOT NULL);
                 INSERT INTO schema_migrations (version, applied_at_unix_ms) VALUES (1, 1);
                 INSERT INTO scan_runs (scan_id, scan_type, source, status, created_at_unix_ms) VALUES ('{V1}', 'quick', 'external', 'completed', 1);",
            )
            .unwrap();
        }
        {
            let store = ScanHistoryStore::open_in_dir(&dir).expect("upgrade to v2");
            let conn = store.lock().unwrap();
            let versions: Vec<i64> = conn
                .prepare("SELECT version FROM schema_migrations ORDER BY version")
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert_eq!(versions, vec![1, 2, 3, 4]);
            drop(conn);
            let record = store
                .find_by_scan_id("{V1}")
                .unwrap()
                .expect("v1 scan preserved");
            assert_eq!(record.status, RecordStatus::Completed);
            assert!(store.threat_snapshot_meta().unwrap().is_none());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    fn threat_row(
        id: i64,
        name: &str,
        severity_id: i64,
        active: bool,
        executed: bool,
    ) -> ThreatRecord {
        ThreatRecord {
            threat_id: id,
            threat_name: name.to_string(),
            severity: ThreatSeverity::from_id(severity_id),
            severity_id,
            category_id: 9,
            is_active: active,
            did_threat_execute: executed,
            rollup_status: 0,
            type_id: 1,
            resources: vec![format!("C:\\bad\\{id}.exe")],
            detection_count: 0,
        }
    }

    fn detection_row(
        id: &str,
        threat_id: i64,
        time: Option<i64>,
        success: bool,
    ) -> ThreatDetectionRecord {
        ThreatDetectionRecord {
            detection_id: id.to_string(),
            threat_id,
            threat_name: None,
            initial_detection_unix_ms: time,
            last_status_change_unix_ms: None,
            remediation_unix_ms: None,
            threat_status_id: 3,
            cleaning_action_id: 2,
            action_success: success,
            detection_source_type_id: 2,
            current_execution_status_id: 0,
            additional_actions_bitmask: 0,
            threat_status_error_code: 0,
            am_product_version: Some("4.18".to_string()),
            process_name: None,
            domain_user: None,
            resources: vec!["C:\\bad\\x.exe".to_string()],
        }
    }

    #[test]
    fn threat_snapshot_replaces_atomically_and_queries_filter_and_paginate() {
        let (store, dir) = open_temp();
        let threats = vec![
            threat_row(1, "Beta", 4, false, false),
            threat_row(2, "Alpha", 3, true, true),
            threat_row(3, "Gamma", 1, false, false),
        ];
        let detections = vec![
            detection_row("{D1}", 2, Some(3000), false),
            detection_row("{D2}", 2, Some(1000), true),
            detection_row("{D3}", 1, Some(2000), true),
            detection_row("{D4}", 1, None, true),
        ];
        let summary = store
            .replace_threat_snapshot(&threats, &detections, 5000, 1200)
            .unwrap();
        assert_eq!(
            summary,
            ThreatSummary {
                threats_total: 3,
                active_threats: 1,
                executed_threats: 1,
                detections_total: 4,
                failed_actions: 1,
            }
        );
        let meta = store.threat_snapshot_meta().unwrap().expect("meta");
        assert_eq!(meta.captured_at_unix_ms, 5000);
        assert_eq!(meta.duration_ms, 1200);
        assert_eq!(meta.summary, summary);

        let (items, total) = store.list_threats(10, 0, false).unwrap();
        assert_eq!(total, 3);
        assert_eq!(items[0].threat_id, 2, "active threats sort first");
        assert_eq!(items[0].detection_count, 2);
        assert_eq!(
            items[1].threat_id, 1,
            "higher severity first among inactive"
        );
        assert_eq!(items[2].threat_id, 3);

        let (active, active_total) = store.list_threats(10, 0, true).unwrap();
        assert_eq!(active_total, 1);
        assert_eq!(active[0].threat_id, 2);

        let (page, total) = store.list_threats(1, 1, false).unwrap();
        assert_eq!(total, 3);
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].threat_id, 1);

        let (dets, det_total) = store.list_threat_detections(10, 0, None).unwrap();
        assert_eq!(det_total, 4);
        assert_eq!(dets[0].detection_id, "{D1}");
        assert_eq!(dets[0].threat_name.as_deref(), Some("Alpha"));
        assert_eq!(dets[1].detection_id, "{D3}");
        assert_eq!(dets[2].detection_id, "{D2}");
        assert_eq!(dets[3].detection_id, "{D4}");
        assert_eq!(dets[3].initial_detection_unix_ms, None);

        let (filtered, filtered_total) = store.list_threat_detections(10, 0, Some(1)).unwrap();
        assert_eq!(filtered_total, 2);
        assert!(filtered.iter().all(|d| d.threat_id == 1));

        // Replacing the snapshot removes stale rows entirely.
        store
            .replace_threat_snapshot(&[threat_row(9, "Only", 2, false, false)], &[], 6000, 10)
            .unwrap();
        let (items, total) = store.list_threats(10, 0, false).unwrap();
        assert_eq!(total, 1);
        assert_eq!(items[0].threat_id, 9);
        let (dets, det_total) = store.list_threat_detections(10, 0, None).unwrap();
        assert_eq!(det_total, 0);
        assert!(dets.is_empty());
        let meta = store.threat_snapshot_meta().unwrap().unwrap();
        assert_eq!(meta.captured_at_unix_ms, 6000);
        assert_eq!(meta.summary.detections_total, 0);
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
        assert!(matches!(
            err,
            StorageError::Unavailable(_) | StorageError::Sqlite(_)
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
