//! Typed settings model and its mapping to/from the `.app` [`Document`].
//! Schema 1: `[meta]` + `[application] nav_visibility`. No `[proxy]`.

use crate::nav::NavVisibility;
use crate::settings::format::{Document, Value};

/// Current config schema version, written under `[meta]`.
pub const SCHEMA: i64 = 1;

/// All persisted settings.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Settings {
    pub application: ApplicationSettings,
}

/// `[application]` — general app preferences.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ApplicationSettings {
    pub nav_visibility: NavVisibility,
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
        Self { application: ApplicationSettings { nav_visibility } }
    }

    /// Serialize the known schema: `[meta]` and `[application]`.
    #[must_use]
    pub fn to_document(&self) -> Document {
        let mut doc = Document::new();
        doc.set("meta", "schema", Value::Int(SCHEMA));
        doc.set(
            "application",
            "nav_visibility",
            Value::Str(self.application.nav_visibility.code().to_owned()),
        );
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
    }

    #[test]
    fn document_roundtrip_including_nav_visibility() {
        let s = Settings {
            application: ApplicationSettings { nav_visibility: NavVisibility::AlwaysVisible },
        };
        let back = Settings::from_document(&s.to_document());
        assert_eq!(back, s);
    }

    #[test]
    fn to_document_has_meta_schema_and_no_proxy() {
        let doc = Settings::default().to_document();
        assert_eq!(doc.get_int("meta", "schema"), Some(SCHEMA));
        assert_eq!(doc.get_str("application", "nav_visibility"), Some("manual"));
        let text = crate::settings::format::serialize(&doc);
        assert!(!text.contains("[proxy]"));
        assert_eq!(text, "[meta]\nschema = 1\n\n[application]\nnav_visibility = \"manual\"\n");
    }

    #[test]
    fn unknown_or_missing_fields_fall_back_to_defaults() {
        let doc =
            crate::settings::format::parse("[application]\nnav_visibility = \"bogus\"\n").unwrap();
        let s = Settings::from_document(&doc);
        assert_eq!(s.application.nav_visibility, NavVisibility::Manual);

        let empty = crate::settings::format::parse("[meta]\nschema = 1\n").unwrap();
        let s = Settings::from_document(&empty);
        assert_eq!(s.application.nav_visibility, NavVisibility::Manual);
    }
}
