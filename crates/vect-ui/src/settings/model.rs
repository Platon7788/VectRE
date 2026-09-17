//! Typed settings model and its mapping to/from the `.app` [`Document`].
//! Schema 1: `[meta]` + `[application] nav_visibility` + `language` +
//! optional `[tiles]`. No `[proxy]`.

use crate::i18n::Locale;
use crate::nav::NavVisibility;
use crate::settings::format::{Document, Value};

/// Current config schema version, written under `[meta]`.
pub const SCHEMA: i64 = 1;

/// All persisted settings.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Settings {
    pub application: ApplicationSettings,
    pub tiles: TilesSettings,
}

/// `[application]` — general app preferences.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ApplicationSettings {
    pub nav_visibility: NavVisibility,
    /// UI language. Default [`Locale::Ru`].
    pub language: Locale,
}

/// `[tiles]` — serialized `egui_tiles` workspace tree.
///
/// Empty `layout` means "use the default listing|graph / C|hex split".
/// Corrupt JSON is kept here (load of the `.app` file never fails) and
/// interpreted as default by [`crate::tiles::load`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TilesSettings {
    pub layout: String,
}

impl Settings {
    /// Read settings from a document, tolerating missing/invalid fields by
    /// falling back to defaults (never fails).
    #[must_use]
    pub fn from_document(doc: &Document) -> Self {
        if let Some(schema) = doc.get_int("meta", "schema")
            && schema != SCHEMA
        {
            tracing::warn!(schema, "VectRE.app schema is not 1; loading known keys");
        }
        let nav_visibility = doc
            .get_str("application", "nav_visibility")
            .and_then(NavVisibility::from_code)
            .unwrap_or_default();
        let language =
            doc.get_str("application", "language").and_then(Locale::from_code).unwrap_or_default();
        let layout = doc.get_str("tiles", "layout").unwrap_or("").to_owned();
        Self {
            application: ApplicationSettings { nav_visibility, language },
            tiles: TilesSettings { layout },
        }
    }

    /// Serialize the known schema: `[meta]`, `[application]`, and `[tiles]`
    /// when a layout JSON is present.
    #[must_use]
    pub fn to_document(&self) -> Document {
        let mut doc = Document::new();
        doc.set("meta", "schema", Value::Int(SCHEMA));
        doc.set(
            "application",
            "nav_visibility",
            Value::Str(self.application.nav_visibility.code().to_owned()),
        );
        doc.set("application", "language", Value::Str(self.application.language.code().to_owned()));
        if !self.tiles.layout.is_empty() {
            doc.set("tiles", "layout", Value::Str(self.tiles.layout.clone()));
        }
        doc
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_manual_nav() {
        let s = Settings::default();
        assert_eq!(s.application.nav_visibility, NavVisibility::Manual);
        assert_eq!(s.application.language, Locale::Ru);
        assert!(s.tiles.layout.is_empty());
    }

    #[test]
    fn document_roundtrip_including_nav_visibility_and_language() {
        let s = Settings {
            application: ApplicationSettings {
                nav_visibility: NavVisibility::AlwaysVisible,
                language: Locale::En,
            },
            ..Default::default()
        };
        let back = Settings::from_document(&s.to_document());
        assert_eq!(back, s);
        assert_eq!(back.application.language, Locale::En);
    }

    #[test]
    fn document_roundtrip_including_tiles_json() {
        let s = Settings {
            tiles: TilesSettings { layout: r#"{"root":1,"note":"a\"b"}"#.into() },
            ..Default::default()
        };
        let back = Settings::from_document(&s.to_document());
        assert_eq!(back, s);
        let text = crate::settings::format::serialize(&s.to_document());
        assert!(text.contains("[tiles]"));
        assert!(text.contains("layout = "));
    }

    #[test]
    fn to_document_has_meta_schema_and_no_proxy() {
        let doc = Settings::default().to_document();
        assert_eq!(doc.get_int("meta", "schema"), Some(SCHEMA));
        assert_eq!(doc.get_str("application", "nav_visibility"), Some("manual"));
        assert_eq!(doc.get_str("application", "language"), Some("ru"));
        assert!(doc.get_str("tiles", "layout").is_none());
        let text = crate::settings::format::serialize(&doc);
        assert!(!text.contains("[proxy]"));
        assert_eq!(
            text,
            "[meta]\nschema = 1\n\n[application]\nnav_visibility = \"manual\"\nlanguage = \"ru\"\n"
        );
    }

    #[test]
    fn unknown_or_missing_fields_fall_back_to_defaults() {
        let doc =
            crate::settings::format::parse("[application]\nnav_visibility = \"bogus\"\n").unwrap();
        let s = Settings::from_document(&doc);
        assert_eq!(s.application.nav_visibility, NavVisibility::Manual);
        assert_eq!(s.application.language, Locale::Ru);
        assert!(s.tiles.layout.is_empty());

        let empty = crate::settings::format::parse("[meta]\nschema = 1\n").unwrap();
        let s = Settings::from_document(&empty);
        assert_eq!(s.application.nav_visibility, NavVisibility::Manual);
        assert_eq!(s.application.language, Locale::Ru);
        assert!(s.tiles.layout.is_empty());

        let bogus_lang =
            crate::settings::format::parse("[application]\nlanguage = \"de\"\n").unwrap();
        let s = Settings::from_document(&bogus_lang);
        assert_eq!(s.application.language, Locale::Ru);
    }

    #[test]
    fn corrupt_tiles_layout_is_kept_on_the_model() {
        let doc = crate::settings::format::parse("[tiles]\nlayout = \"{\"\n").unwrap();
        let s = Settings::from_document(&doc);
        assert_eq!(s.tiles.layout, "{");
    }
}
