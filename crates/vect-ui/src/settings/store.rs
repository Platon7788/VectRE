//! Config store: `VectRE.app` in the app dir (APPDIR, `vect_perf::app_dir`:
//! `VECTRE_APP_DIR`, else next to the executable when it is writable —
//! portable — else `%LOCALAPPDATA%\VectRE`). Load never fails (defaults on
//! any error); save writes atomically (temp file + rename).

use std::path::{Path, PathBuf};

use crate::settings::{format, model::Settings};

/// Config file name, in the app dir.
pub const FILE_NAME: &str = "VectRE.app";

/// Full path to the config file, or `None` if there is no app dir.
#[must_use]
pub fn path() -> Option<PathBuf> {
    vect_perf::app_dir::app_dir().map(|d| d.join(FILE_NAME))
}

/// Load settings from a specific path. Any error (missing, IO, parse) yields
/// defaults; parse errors are logged.
#[must_use]
pub fn load_from(path: &Path) -> Settings {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return Settings::default(),
    };
    match format::parse(&text) {
        Ok(doc) => Settings::from_document(&doc),
        Err(e) => {
            tracing::warn!(
                line = e.line,
                reason = %e.reason,
                "VectRE.app parse error; using defaults"
            );
            Settings::default()
        }
    }
}

/// Load settings, creating the file with defaults on first run.
///
/// On first launch (`VectRE.app` absent) the defaults are written to disk
/// (best-effort — a write failure is logged, not fatal), so the config file
/// exists from the first run onward. An existing file is loaded normally.
#[must_use]
pub fn load_or_init() -> Settings {
    match path() {
        Some(p) => load_or_init_at(&p),
        None => {
            tracing::warn!("cannot resolve exe path; using default settings");
            Settings::default()
        }
    }
}

/// [`load_or_init`] against a specific path (seeds defaults if `path` is
/// absent). Split out so the seeding behaviour is unit-testable.
#[must_use]
pub fn load_or_init_at(path: &Path) -> Settings {
    if path.exists() {
        load_from(path)
    } else {
        let settings = Settings::default();
        if let Err(e) = save_to(path, &settings) {
            tracing::warn!("failed to seed default VectRE.app at {}: {e}", path.display());
        }
        settings
    }
}

/// Save settings to the default path. A missing exe path is a no-op (logged).
///
/// # Errors
/// Propagates IO errors from writing/renaming the file.
pub fn save(settings: &Settings) -> std::io::Result<()> {
    match path() {
        Some(p) => save_to(&p, settings),
        None => {
            tracing::warn!("cannot resolve exe path; settings not saved");
            Ok(())
        }
    }
}

/// Save settings to a specific path, atomically (write temp, then rename).
///
/// UI-C-17 (аудит 2026-09-23): `std::fs::rename` replaces an existing
/// destination on Windows too (`MoveFileExW` + `MOVEFILE_REPLACE_EXISTING`);
/// the old `remove_file` before it only opened a window in which a crash
/// left no settings file at all.
///
/// # Errors
/// Propagates IO errors from writing/renaming the file.
pub fn save_to(path: &Path, settings: &Settings) -> std::io::Result<()> {
    let text = format::serialize(&settings.to_document());
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nav::NavVisibility;
    use crate::settings::model::{ApplicationSettings, Settings};

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        p.push(format!("vectre-test-{tag}-{nanos}.app"));
        p
    }

    #[test]
    fn save_then_load_roundtrips() {
        let p = temp_path("roundtrip");
        let s = Settings {
            application: ApplicationSettings {
                nav_visibility: NavVisibility::AlwaysVisible,
                language: crate::i18n::Locale::En,
                ..Default::default()
            },
            ..Default::default()
        };
        save_to(&p, &s).unwrap();
        let back = load_from(&p);
        let _ = std::fs::remove_file(&p);
        assert_eq!(back, s);
    }

    #[test]
    fn missing_file_loads_defaults() {
        let p = temp_path("missing");
        let _ = std::fs::remove_file(&p);
        assert_eq!(load_from(&p), Settings::default());
    }

    #[test]
    fn corrupt_file_loads_defaults() {
        let p = temp_path("corrupt");
        std::fs::write(&p, "this is not valid = = =\n[").unwrap();
        let back = load_from(&p);
        let _ = std::fs::remove_file(&p);
        assert_eq!(back, Settings::default());
    }

    #[test]
    fn path_ends_with_file_name() {
        if let Some(p) = path() {
            assert!(p.ends_with(FILE_NAME));
        }
    }

    #[test]
    fn load_or_init_seeds_file_on_first_run() {
        let p = temp_path("seed");
        let _ = std::fs::remove_file(&p);
        assert!(!p.exists());
        let seeded = load_or_init_at(&p);
        assert_eq!(seeded, Settings::default());
        assert!(p.exists(), "first run must create the config file");
        let reloaded = load_from(&p);
        let _ = std::fs::remove_file(&p);
        assert_eq!(reloaded, Settings::default());
    }

    #[test]
    fn save_then_load_roundtrips_nav_visibility_and_panel_sizes() {
        let p = temp_path("layout-roundtrip");
        let s = Settings {
            application: ApplicationSettings {
                nav_visibility: NavVisibility::AutoHide,
                language: crate::i18n::Locale::En,
                ..Default::default()
            },
            layout: crate::settings::model::LayoutSettings {
                left_width: 470,
                segments_height: 210,
                hub_split: 420,
            },
            ..Default::default()
        };
        save_to(&p, &s).unwrap();
        let back = load_from(&p);
        let _ = std::fs::remove_file(&p);
        assert_eq!(back.application.nav_visibility, NavVisibility::AutoHide);
        assert_eq!(back.application.language, crate::i18n::Locale::En);
        assert_eq!(back.layout, s.layout);
    }

    /// UI-7: `[windows]` переживает запись и чтение файла; файл без неё
    /// (до UI-7) читается без ошибки с пустой секцией.
    #[test]
    fn save_then_load_roundtrips_window_geometry() {
        let p = temp_path("windows-roundtrip");
        let mut s = Settings::default();
        let hex = egui_window::WindowState {
            pos: Some(egui::pos2(120.0, -16.0)),
            size: Some(egui::vec2(640.0, 420.0)),
            collapsed: true,
            ..Default::default()
        };
        assert!(s.windows.remember("hex", hex));
        save_to(&p, &s).unwrap();
        let back = load_from(&p);
        assert_eq!(back, s);
        assert_eq!(back.windows.get("hex"), Some(hex));
        std::fs::write(&p, "[meta]\nschema = 1\n[application]\nlanguage = \"en\"\n").unwrap();
        let old = load_from(&p);
        let _ = std::fs::remove_file(&p);
        assert_eq!(old.windows, Default::default());
        assert_eq!(old.application.language, crate::i18n::Locale::En);
    }

    #[test]
    fn save_overwrites_existing() {
        let p = temp_path("overwrite");
        let first = Settings {
            application: ApplicationSettings {
                nav_visibility: NavVisibility::AutoHide,
                language: crate::i18n::Locale::Ru,
                ..Default::default()
            },
            ..Default::default()
        };
        let second = Settings {
            application: ApplicationSettings {
                nav_visibility: NavVisibility::AlwaysVisible,
                language: crate::i18n::Locale::En,
                ..Default::default()
            },
            ..Default::default()
        };
        save_to(&p, &first).unwrap();
        save_to(&p, &second).unwrap();
        let back = load_from(&p);
        let _ = std::fs::remove_file(&p);
        assert_eq!(back, second);
    }
}
