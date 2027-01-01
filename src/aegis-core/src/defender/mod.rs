pub mod powershell;
pub mod provider;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::defender::provider::DefenderOverview;
use crate::error::CoreError;

/// Short-lived cache so rapid UI navigation does not spawn a PowerShell query each time.
pub const CACHE_TTL: Duration = Duration::from_secs(5);

/// Gates Defender operations so only one runs at a time.
pub struct DefenderCoordinator {
    in_flight: AtomicUsize,
}

impl DefenderCoordinator {
    pub const MAX_IN_FLIGHT: usize = 1;

    pub fn new() -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
        }
    }

    pub fn try_acquire(&self) -> bool {
        let mut current = self.in_flight.load(Ordering::SeqCst);
        while current < Self::MAX_IN_FLIGHT {
            match self.in_flight.compare_exchange(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
        false
    }

    pub fn release(&self) {
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

struct CachedOverview {
    stored_at: Instant,
    overview: DefenderOverview,
}

/// Read-only Defender overview provider with a short TTL cache.
pub struct DefenderService {
    cache: Mutex<Option<CachedOverview>>,
}

impl DefenderService {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(None),
        }
    }

    pub fn invalidate_cache(&self) {
        if let Ok(mut guard) = self.cache.lock() {
            *guard = None;
        }
    }

    pub fn get_overview(
        &self,
        force_refresh: bool,
        shutdown: &AtomicBool,
    ) -> Result<DefenderOverview, CoreError> {
        if !force_refresh {
            if let Ok(guard) = self.cache.lock() {
                if let Some(entry) = guard.as_ref() {
                    if entry.stored_at.elapsed() < CACHE_TTL {
                        let mut cached = entry.overview.clone();
                        cached.from_cache = true;
                        return Ok(cached);
                    }
                }
            }
        }

        let overview = provider::query_overview(shutdown)?;
        if let Ok(mut guard) = self.cache.lock() {
            *guard = Some(CachedOverview {
                stored_at: Instant::now(),
                overview: overview.clone(),
            });
        }
        Ok(overview)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::defender::provider::{DefenderPreferences, DefenderStatus};
    use crate::error::ErrorCode;

    fn sample_overview() -> DefenderOverview {
        DefenderOverview {
            status: DefenderStatus {
                am_service_enabled: true,
                antivirus_enabled: true,
                real_time_protection_enabled: true,
                is_tamper_protected: Some(true),
                tamper_protection_source: None,
                behavior_monitor_enabled: true,
                ioav_protection_enabled: true,
                nis_enabled: true,
                antispyware_enabled: None,
                on_access_protection_enabled: None,
                running_mode: Some("Normal".to_string()),
                antivirus_signature_version: "1.0".to_string(),
                antivirus_signature_last_updated: None,
                antivirus_signature_age: 0,
                am_engine_version: "e".to_string(),
                am_product_version: "p".to_string(),
                am_service_version: "s".to_string(),
                defender_signatures_out_of_date: false,
                full_scan_required: false,
                reboot_required: false,
                quick_scan_age: None,
                full_scan_age: None,
                quick_scan_start_time: None,
                quick_scan_end_time: None,
                full_scan_start_time: None,
                full_scan_end_time: None,
                quick_scan_overdue: None,
                full_scan_overdue: None,
                captured_at_unix_ms: 1234,
            },
            preferences: Some(DefenderPreferences {
                maps_reporting: Some(2),
                submit_samples_consent: Some(2),
                cloud_block_level: Some(0),
                pua_protection: Some(1),
                enable_network_protection: Some(0),
            }),
            from_cache: false,
        }
    }

    #[test]
    fn invalidate_cache_forces_next_query() {
        let service = DefenderService::new();
        {
            let mut guard = service.cache.lock().unwrap();
            *guard = Some(CachedOverview {
                stored_at: Instant::now(),
                overview: sample_overview(),
            });
        }
        service.invalidate_cache();
        let shutdown = AtomicBool::new(true);
        let err = service.get_overview(false, &shutdown).unwrap_err();
        assert_eq!(err.code, ErrorCode::ShuttingDown);
    }

    #[test]
    fn coordinator_allows_single_flight() {
        let coordinator = DefenderCoordinator::new();
        assert!(coordinator.try_acquire());
        assert!(!coordinator.try_acquire());
        coordinator.release();
        assert!(coordinator.try_acquire());
        coordinator.release();
    }

    #[test]
    fn fresh_cache_is_served_without_querying() {
        let service = DefenderService::new();
        let overview = sample_overview();
        {
            let mut guard = service.cache.lock().unwrap();
            *guard = Some(CachedOverview {
                stored_at: Instant::now(),
                overview: overview.clone(),
            });
        }

        // Shutdown is set: a real query would immediately fail, so success proves the cache was used.
        let shutdown = AtomicBool::new(true);
        let result = service
            .get_overview(false, &shutdown)
            .expect("cached overview");
        assert!(result.from_cache);
        assert_eq!(result.status.captured_at_unix_ms, 1234);
        assert_eq!(result.preferences, overview.preferences);
    }

    #[test]
    fn forced_refresh_bypasses_fresh_cache() {
        let service = DefenderService::new();
        {
            let mut guard = service.cache.lock().unwrap();
            *guard = Some(CachedOverview {
                stored_at: Instant::now(),
                overview: sample_overview(),
            });
        }

        let shutdown = AtomicBool::new(true);
        let err = service.get_overview(true, &shutdown).unwrap_err();
        assert_eq!(err.code, ErrorCode::ShuttingDown);
    }

    #[test]
    fn expired_cache_is_not_served() {
        let service = DefenderService::new();
        let expired = Instant::now()
            .checked_sub(CACHE_TTL + Duration::from_secs(1))
            .expect("system uptime is long enough");
        {
            let mut guard = service.cache.lock().unwrap();
            *guard = Some(CachedOverview {
                stored_at: expired,
                overview: sample_overview(),
            });
        }

        let shutdown = AtomicBool::new(true);
        let err = service.get_overview(false, &shutdown).unwrap_err();
        assert_eq!(err.code, ErrorCode::ShuttingDown);
    }
}
