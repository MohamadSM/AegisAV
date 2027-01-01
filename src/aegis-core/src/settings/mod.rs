use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

use crate::error::sanitize_message;
use crate::log;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ThemePreference {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiSettings {
    pub theme: ThemePreference,
}

pub struct SettingsStore {
    path: Option<PathBuf>,
}

impl SettingsStore {
    pub fn new() -> Self {
        let dir = std::env::var_os("AEGIS_DATA_DIR")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("AegisAV")));
        Self {
            path: dir.map(|d| d.join("settings.json")),
        }
    }

    #[cfg(test)]
    pub fn with_path(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub fn load(&self) -> UiSettings {
        let Some(path) = &self.path else {
            return UiSettings::default();
        };
        match fs::read_to_string(path) {
            Ok(text) => match serde_json::from_str::<UiSettings>(&text) {
                Ok(settings) => settings,
                Err(err) => {
                    log::warn(
                        "settings_parse_failed",
                        &format!("kind={:?}", err.classify()),
                    );
                    UiSettings::default()
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => UiSettings::default(),
            Err(err) => {
                log::warn("settings_read_failed", &format!("kind={:?}", err.kind()));
                UiSettings::default()
            }
        }
    }

    pub fn save(&self, settings: &UiSettings) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Err("Settings directory is not available.".to_string());
        };
        let Some(dir) = path.parent() else {
            return Err("Settings path is invalid.".to_string());
        };
        fs::create_dir_all(dir).map_err(|e| {
            format!(
                "Could not create settings directory: {}",
                sanitize_message(&e.to_string(), 160)
            )
        })?;
        let json = serde_json::to_string_pretty(settings)
            .map_err(|_| "Could not serialize settings.".to_string())?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json.as_bytes()).map_err(|e| {
            format!(
                "Could not write settings: {}",
                sanitize_message(&e.to_string(), 160)
            )
        })?;
        fs::rename(&tmp, path).map_err(|e| {
            format!(
                "Could not save settings: {}",
                sanitize_message(&e.to_string(), 160)
            )
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_path() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir()
            .join(format!(
                "aegis-settings-test-{}-{nanos}",
                std::process::id()
            ))
            .join("settings.json")
    }

    #[test]
    fn theme_wire_names_are_lowercase() {
        assert_eq!(
            serde_json::to_string(&ThemePreference::System).unwrap(),
            "\"system\""
        );
        assert_eq!(
            serde_json::to_string(&ThemePreference::Light).unwrap(),
            "\"light\""
        );
        assert_eq!(
            serde_json::to_string(&ThemePreference::Dark).unwrap(),
            "\"dark\""
        );
        assert!(serde_json::from_str::<ThemePreference>("\"blue\"").is_err());
    }

    #[test]
    fn missing_file_loads_defaults() {
        let store = SettingsStore::with_path(unique_path());
        assert_eq!(store.load(), UiSettings::default());
        assert_eq!(store.load().theme, ThemePreference::System);
    }

    #[test]
    fn save_and_load_roundtrip() {
        let path = unique_path();
        let store = SettingsStore::with_path(path.clone());
        let settings = UiSettings {
            theme: ThemePreference::Dark,
        };
        store.save(&settings).expect("save settings");
        assert_eq!(store.load(), settings);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn corrupt_file_falls_back_to_defaults() {
        let path = unique_path();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"{not json").unwrap();
        let store = SettingsStore::with_path(path.clone());
        assert_eq!(store.load(), UiSettings::default());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
