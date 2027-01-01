pub mod types;

use std::sync::Arc;

use crate::error::{sanitize_message, CoreError};
use crate::log;
use crate::storage::ScanHistoryStore;
use types::*;

pub const DEFAULT_ACTION_PAGE_LIMIT: usize = 50;
pub const MAX_ACTION_PAGE_LIMIT: usize = 100;
pub const MAX_ACTION_PAGE_OFFSET: i64 = 1_000_000;

/// Durable record of every sensitive operation AegisAV initiates, with honest outcomes.
pub struct ActionLog {
    store: Option<Arc<ScanHistoryStore>>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl ActionLog {
    pub fn new(
        store: Option<Arc<ScanHistoryStore>>,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Arc<Self> {
        Arc::new(Self { store, clock })
    }

    /// Creates a pending action row. Returns its id, or None when storage is unavailable.
    pub fn begin(
        &self,
        action_type: &str,
        target: Option<&str>,
        reversible: bool,
        undo_info: Option<&str>,
    ) -> Option<i64> {
        let store = self.store.as_ref()?;
        let now = (self.clock)() as i64;
        match store.begin_action(action_type, target, reversible, undo_info, now) {
            Ok(id) => Some(id),
            Err(err) => {
                log::warn(
                    "action_begin_failed",
                    &sanitize_message(&err.to_string(), 200),
                );
                None
            }
        }
    }

    /// Completes an action row. A `None` id is ignored (storage was unavailable at begin).
    pub fn finish(
        &self,
        id: Option<i64>,
        status: ActionStatus,
        outcome: Option<&str>,
        error_code: Option<&str>,
    ) {
        let (Some(store), Some(id)) = (self.store.as_ref(), id) else {
            return;
        };
        let now = (self.clock)() as i64;
        let clean_outcome = outcome.map(|text| sanitize_message(text, 300));
        if let Err(err) = store.finish_action(
            id,
            status.as_str(),
            clean_outcome.as_deref(),
            error_code,
            now,
        ) {
            log::warn(
                "action_finish_failed",
                &sanitize_message(&err.to_string(), 200),
            );
        }
    }

    pub fn list(
        &self,
        limit: Option<usize>,
        offset: Option<i64>,
        action_type: Option<&str>,
    ) -> Result<ActionPage, CoreError> {
        let limit = limit.unwrap_or(DEFAULT_ACTION_PAGE_LIMIT);
        if limit == 0 || limit > MAX_ACTION_PAGE_LIMIT {
            return Err(CoreError::invalid_params(format!(
                "'limit' must be between 1 and {MAX_ACTION_PAGE_LIMIT}."
            )));
        }
        let offset = offset.unwrap_or(0);
        if !(0..=MAX_ACTION_PAGE_OFFSET).contains(&offset) {
            return Err(CoreError::invalid_params(format!(
                "'offset' must be between 0 and {MAX_ACTION_PAGE_OFFSET}."
            )));
        }
        let filter = match action_type {
            None => None,
            Some(value) => {
                let trimmed = value.trim();
                if trimmed.is_empty()
                    || trimmed.len() > 64
                    || !trimmed
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
                {
                    return Err(CoreError::invalid_params(
                        "'type' must be a short action type identifier.",
                    ));
                }
                Some(trimmed.to_string())
            }
        };
        let store = self.store.as_ref().ok_or_else(|| {
            CoreError::storage_unavailable("Action history storage is not available.")
        })?;
        let (items, total) = store
            .list_actions(limit, offset, filter.as_deref())
            .map_err(|err| {
                CoreError::storage_unavailable(format!(
                    "Action history is unavailable: {}",
                    sanitize_message(&err.to_string(), 200)
                ))
            })?;
        let has_more = (offset + items.len() as i64) < total;
        Ok(ActionPage {
            items,
            total,
            offset,
            limit: limit as i64,
            has_more,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::error::ErrorCode;

    fn unique_dir() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("aegis-actions-test-{}-{nanos}", std::process::id()))
    }

    struct TempLog {
        log: Arc<ActionLog>,
        clock: Arc<AtomicU64>,
        dir: Option<PathBuf>,
    }

    impl TempLog {
        fn new() -> Self {
            let dir = unique_dir();
            let store = Arc::new(ScanHistoryStore::open_in_dir(&dir).unwrap());
            let clock = Arc::new(AtomicU64::new(10_000));
            let clock_c = Arc::clone(&clock);
            let log = ActionLog::new(
                Some(store),
                Arc::new(move || clock_c.load(Ordering::SeqCst)),
            );
            Self {
                log,
                clock,
                dir: Some(dir),
            }
        }
    }

    impl Drop for TempLog {
        fn drop(&mut self) {
            if let Some(dir) = &self.dir {
                let _ = fs::remove_dir_all(dir);
            }
        }
    }

    #[test]
    fn begin_finish_list_roundtrip_and_filtering() {
        let temp = TempLog::new();
        let id1 = temp
            .log
            .begin(ACTION_SCAN_START, Some("quick"), false, None)
            .expect("id");
        temp.clock.store(11_000, Ordering::SeqCst);
        temp.log.finish(
            Some(id1),
            ActionStatus::Succeeded,
            Some("Quick scan started"),
            None,
        );

        temp.clock.store(12_000, Ordering::SeqCst);
        let id2 = temp
            .log
            .begin(ACTION_UPDATE_SIGNATURES, Some("signatures"), false, None)
            .expect("id");
        temp.log.finish(
            Some(id2),
            ActionStatus::Declined,
            Some("UAC declined"),
            Some("elevation_cancelled"),
        );

        temp.clock.store(13_000, Ordering::SeqCst);
        let id3 = temp
            .log
            .begin(ACTION_SCAN_CANCEL, Some("quick"), false, None)
            .expect("id");
        assert!(id3 > id2 && id2 > id1);

        let page = temp.log.list(None, None, None).unwrap();
        assert_eq!(page.total, 3);
        assert_eq!(page.items[0].id, id3);
        assert_eq!(page.items[0].status, ActionStatus::Pending);
        assert_eq!(page.items[0].completed_at_unix_ms, None);
        assert_eq!(page.items[1].id, id2);
        assert_eq!(page.items[1].status, ActionStatus::Declined);
        assert_eq!(
            page.items[1].error_code.as_deref(),
            Some("elevation_cancelled")
        );
        assert_eq!(page.items[1].completed_at_unix_ms, Some(12_000));
        assert_eq!(page.items[2].id, id1);
        assert_eq!(page.items[2].action_type, ACTION_SCAN_START);
        assert_eq!(page.items[2].outcome.as_deref(), Some("Quick scan started"));

        let page1 = temp.log.list(Some(2), None, None).unwrap();
        assert!(page1.has_more);
        assert_eq!(page1.items.len(), 2);
        let page2 = temp.log.list(Some(2), Some(2), None).unwrap();
        assert!(!page2.has_more);
        assert_eq!(page2.items.len(), 1);
        assert_eq!(page2.items[0].id, id1);

        let filtered = temp
            .log
            .list(Some(10), None, Some(ACTION_SCAN_START))
            .unwrap();
        assert_eq!(filtered.total, 1);
        assert_eq!(filtered.items[0].id, id1);
    }

    #[test]
    fn missing_storage_is_handled_honestly() {
        let log = ActionLog::new(None, Arc::new(|| 1));
        assert_eq!(log.begin(ACTION_SCAN_START, None, false, None), None);
        log.finish(Some(1), ActionStatus::Succeeded, Some("noop"), None);
        let err = log.list(None, None, None).unwrap_err();
        assert_eq!(err.code, ErrorCode::StorageUnavailable);
    }

    #[test]
    fn list_validation_errors() {
        let temp = TempLog::new();
        for (limit, offset, kind) in [
            (Some(0), None, None),
            (Some(101), None, None),
            (None, Some(-1), None),
            (None, Some(1_000_001), None),
            (None, None, Some("")),
            (None, None, Some("bad type!")),
        ] {
            let err = temp.log.list(limit, offset, kind).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidParams);
        }
    }
}
