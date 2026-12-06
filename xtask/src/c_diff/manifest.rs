//! Rebase sanctioned workspace dependencies in a trusted, isolated Git archive.
//!
//! This is a byte splice, not a TOML formatter. The capture caller supplies a
//! local sibling parent already bound to the live dependency provenance; it
//! must check for reparse points and guard all other archived manifests/configs.
use std::ops::Range;
use std::path::Path;

use toml_edit::{Document, Item, TableLike, Value};

#[derive(Clone, Copy, Eq, PartialEq)]
enum Scope {
    Root,
    Workspace,
    Dependencies,
    Dependency,
    Other,
}

impl Scope {
    fn child(self, key: &str) -> Self {
        match (self, key) {
            (Self::Root, "workspace") => Self::Workspace,
            (Self::Workspace, "dependencies") => Self::Dependencies,
            (Self::Dependencies, _) => Self::Dependency,
            _ => Self::Other,
        }
    }
}

#[derive(Default)]
struct Edits {
    replacements: Vec<(Range<usize>, String)>,
    allow_relocated: bool,
}

pub(super) fn rebase_manifest(source: &str, sibling_parent: &Path) -> Result<String, String> {
    rebase(source, sibling_parent, false)
}

/// A local linked checkout may already contain the known sibling adapter.
/// Do not extend that allowance to archived revisions or other absolute paths.
pub(super) fn rebase_working_manifest(
    source: &str,
    sibling_parent: &Path,
) -> Result<String, String> {
    rebase(source, sibling_parent, true)
}

fn rebase(source: &str, sibling_parent: &Path, allow_relocated: bool) -> Result<String, String> {
    let parent = sibling_text(sibling_parent)?;
    let doc = Document::parse(source).map_err(|error| format!("archived Cargo.toml: {error}"))?;
    let root = doc.as_table();
    if root.contains_key("patch") || root.contains_key("replace") {
        return Err("archived Cargo.toml must not contain [patch] or [replace]".into());
    }
    if root
        .get("workspace")
        .and_then(Item::as_table_like)
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(Item::as_table_like)
        .is_none()
    {
        return Err("expected [workspace.dependencies] in the archived Cargo.toml".into());
    }
    let mut edits = Edits { allow_relocated, ..Edits::default() };
    edits.table(root, Scope::Root, 0, &parent)?;
    edits.replacements.sort_unstable_by_key(|(span, _)| span.start);
    let mut cursor = 0;
    let mut output = String::with_capacity(source.len());
    for (span, value) in edits.replacements {
        let unchanged = source
            .get(cursor..span.start)
            .ok_or("overlapping or invalid archived dependency spans")?;
        let token = source.get(span.clone()).ok_or("invalid archived path span")?;
        if token.len() < 2 || !(token.starts_with('"') || token.starts_with('\'')) {
            return Err("archived dependency path span does not point to a string".into());
        }
        output.push_str(unchanged);
        output.push('"');
        output.push_str(&value);
        output.push('"');
        cursor = span.end;
    }
    output.push_str(&source[cursor..]);
    Ok(output)
}

impl Edits {
    fn table(
        &mut self,
        table: &dyn TableLike,
        scope: Scope,
        depth: usize,
        parent: &str,
    ) -> Result<(), String> {
        let depth = next_depth(depth)?;
        for (key, item) in table.iter() {
            if key == "path" && scope != Scope::Dependencies {
                if scope != Scope::Dependency {
                    return Err("Cargo path outside a direct [workspace.dependencies] entry".into());
                }
                // A direct dependency has at most one source. A Cargo version
                // combined with a path is ordinary and remains untouched.
                if ["git", "registry", "registry-index", "workspace", "branch", "tag", "rev"]
                    .iter()
                    .any(|key| table.contains_key(key))
                {
                    return Err("workspace dependency path conflicts with another source".into());
                }
                let value = item.as_value().ok_or("workspace dependency path must be a string")?;
                let text = value.as_str().ok_or("workspace dependency path must be a string")?;
                if let Some(rebased) = dependency_path(text, parent, self.allow_relocated)? {
                    let span =
                        value.span().ok_or("workspace dependency path has no source span")?;
                    self.replacements.push((span, rebased));
                }
                continue;
            }
            let child = scope.child(key);
            if child == Scope::Dependency
                && item.as_table_like().is_none()
                && item.as_str().is_none()
            {
                return Err(format!("workspace dependency {key:?} is not a version or a table"));
            }
            match item {
                Item::Table(nested) => self.table(nested, child, depth, parent)?,
                Item::ArrayOfTables(array) => {
                    for nested in array.iter() {
                        self.table(nested, Scope::Other, depth, parent)?;
                    }
                }
                Item::Value(value) => self.value(value, child, depth, parent)?,
                Item::None => {}
            }
        }
        Ok(())
    }

    fn value(
        &mut self,
        value: &Value,
        scope: Scope,
        depth: usize,
        parent: &str,
    ) -> Result<(), String> {
        match value {
            Value::InlineTable(table) => self.table(table, scope, depth, parent)?,
            Value::Array(array) => {
                let depth = next_depth(depth)?;
                for item in array.iter() {
                    self.value(item, Scope::Other, depth, parent)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn next_depth(depth: usize) -> Result<usize, String> {
    if depth < 64 {
        Ok(depth + 1)
    } else {
        Err("archived Cargo.toml has unsupported nesting".into())
    }
}

fn dependency_path(
    text: &str,
    parent: &str,
    allow_relocated: bool,
) -> Result<Option<String>, String> {
    if let Some(local) = text.strip_prefix("crates/")
        && local.split('/').all(plain_component)
    {
        return Ok(None);
    }
    let already = allow_relocated
        .then(|| text.strip_prefix(parent).and_then(|suffix| suffix.strip_prefix('/')))
        .flatten();
    if let Some(relative) = text.strip_prefix("../").or(already)
        && let Some((repo, child)) = relative.split_once('/')
        && matches!(repo, "remu64" | "egui-custom-mods" | "useful-lib" | "xshm")
        && child.split('/').all(plain_component)
    {
        return Ok(Some(format!("{parent}/{relative}")));
    }
    Err(format!("unsupported archived workspace dependency path {text:?}"))
}

fn sibling_text(parent: &Path) -> Result<String, String> {
    let text = parent.to_str().ok_or("sibling parent is not UTF-8")?.replace('\\', "/");
    // Check spelling, not Path::components: on Windows that iterator can
    // elide repeated separators or dot components in a supplied path.
    let bytes = text.as_bytes();
    if !matches!(bytes, [b'D' | b'd' | b'E' | b'e', b':', b'/', ..])
        || (bytes.len() > 3 && !text[3..].split('/').all(plain_component))
    {
        return Err(format!("expected a plain absolute D:/ or E:/ sibling parent, got {text:?}"));
    }
    Ok(text.trim_end_matches('/').to_owned())
}

fn plain_component(part: &str) -> bool {
    if part.is_empty()
        || part.ends_with(['.', ' '])
        || part.starts_with(char::is_whitespace)
        || part
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | ':' | '"' | '<' | '>' | '|' | '*' | '?'))
    {
        return false;
    }
    let base = part.split_once('.').map_or(part, |(stem, _)| stem).trim_end().to_ascii_uppercase();
    !matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$")
        && !(base.strip_prefix("COM").or_else(|| base.strip_prefix("LPT")).is_some_and(|tail| {
            matches!(tail, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_every_untouched_byte_including_comments_unicode_and_crlf() {
        let source = concat!(
            "# Привет: path = \"../unknown/nope\"\r\n",
            "[workspace]\r\nmembers = [\"crates/*\", \"xtask\"]  # keep\r\n",
            "[workspace.dependencies]\r\n",
            "remu = { path = '../remu64/remu64', default-features = false } # remain\r\n",
            "widget = {path=\"../egui-custom-mods/Theme/Test\", features=[\"path\"]}\r\n",
            "loc = { path = 'crates/local' }\r\n",
            "path = \"1.0\" # dependency name, not a path value\r\n",
            "[workspace.dependencies.prof]\r\npath    = \"../useful-lib/prof\" # line comment\r\n",
            "[workspace.dependencies.native]\r\n\"path\" = '../xshm/wrapper'\r\n",
            "[workspace.package]\r\ndescription = 'a literal path = ../private/thing'\r\n",
        );
        let before = source;
        let expected = before
            .replace("'../remu64/remu64'", "\"D:/Git Work/Сборка/remu64/remu64\"")
            .replace(
                "\"../egui-custom-mods/Theme/Test\"",
                "\"D:/Git Work/Сборка/egui-custom-mods/Theme/Test\"",
            )
            .replace("\"../useful-lib/prof\"", "\"D:/Git Work/Сборка/useful-lib/prof\"")
            .replace("'../xshm/wrapper'", "\"D:/Git Work/Сборка/xshm/wrapper\"");
        assert_eq!(rebase_manifest(source, Path::new(r"D:\Git Work\Сборка")).unwrap(), expected);
        assert_eq!(source, before);
    }

    #[test]
    fn handles_dotted_and_multiline_value_spans_without_reformatting() {
        let old = "workspace.dependencies.rdex.path = \"\"\"\\\n    ../remu64/rdex\"\"\" # keep\nworkspace.dependencies.local.path = 'crates/foo'\n";
        let expected = "workspace.dependencies.rdex.path = \"E:/repo/remu64/rdex\" # keep\nworkspace.dependencies.local.path = 'crates/foo'\n";
        assert_eq!(rebase_manifest(old, Path::new("E:/repo")).unwrap(), expected);
    }

    #[test]
    fn rejects_all_external_path_spellings_outside_the_allowlist() {
        for path in [
            "../vendor/a",
            "../../remu64/rdex",
            "../remu64/./rdex",
            "../remu64/rdex/../a",
            "../remu64//rdex",
            "../remu64/rdex/",
            "../remu64/rdex.",
            "../remu64",
            "../remu64/CON.txt",
            "crates/../a",
            "crates//a",
            "crates/a:stream",
            "../remu64/ rdx",
            "../remu64/rdx ",
            "/root/lib",
            "E:/outside/lib",
            "D:relative",
            "//host/share/lib",
            r"\\?\D:\a",
            r"..\remu64\rdex",
            "a/local",
        ] {
            let text = format!("[workspace.dependencies]\ndep = {{ path = '{path}' }}\n");
            assert!(rebase_manifest(&text, Path::new("D:/siblings")).is_err(), "accepted {path:?}");
        }
        for parent in [
            "C:/siblings",
            "D:siblings",
            "D:/../siblings",
            "D:/a//sibling",
            "D:/a/./siblings",
            "D:/a:stream",
            "D:/a.",
            "//host/share",
            r"\\?\E:\siblings",
            r"\\.\D:\siblings",
        ] {
            assert!(
                rebase_manifest("[workspace.dependencies]\n", Path::new(parent)).is_err(),
                "accepted {parent:?}"
            );
        }
    }

    #[test]
    fn refuses_ambiguous_path_scope_and_dependency_sources() {
        for tail in [
            "\n[patch.crates-io]\nfoo = { version = '1' }\n",
            "\n[replace]\n'foo:1.0.0' = { version = '1' }\n",
            "\n[dependencies]\nfoo = { path = 'crates/a' }\n",
            "\n[target.'cfg(windows)'.dependencies]\nfoo = { path = '../remu64/rdex' }\n",
            "\n[package.metadata]\nitems = [{ path = 'crates/a' }]\n",
            "\n[[bin]]\npath = 'src/main.rs'\n",
            "foo = { path = '../remu64/rdex', git = 'ssh://example.invalid/repo' }\n",
            "foo = { path = '../remu64/rdex', registry = 'custom' }\n",
            "foo = { path = 3 }\n",
            "foo = [{ path = '../remu64/rdex' }]\n",
            "foo = { metadata = { path = '../remu64/rdex' } }\n",
            "foo = { path = '../remu64/rdex', path = 'crates/foo' }\n",
        ] {
            let text = format!("[workspace.dependencies]\n{tail}");
            assert!(rebase_manifest(&text, Path::new("D:/siblings")).is_err(), "accepted {tail:?}");
        }
    }
}

#[cfg(test)]
mod working_tests {
    use super::*;

    #[test]
    fn only_a_working_copy_can_keep_the_known_local_adapter() {
        let local = Path::new("D:/Projects");
        let text = "[workspace.dependencies]\nrdex={ path=\"D:/Projects/remu64/rdex\" }\n";
        assert!(rebase_manifest(text, local).is_err());
        assert_eq!(rebase_working_manifest(text, local).unwrap(), text);
        assert!(rebase_working_manifest(text, Path::new("D:/Another")).is_err());
    }
}
