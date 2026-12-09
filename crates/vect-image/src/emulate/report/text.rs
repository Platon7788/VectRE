//! Names that come from the analysed binary: import names, library names, a
//! refused shim's API. They reach the MCP client, the GUI and stdout, so each
//! one passes this filter once, in the model, and is marked when altered.

/// Longest name kept, in characters.
const MAX_CHARS: usize = 96;

/// A name from the guest, reduced to a safe character set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestText {
    /// The name, every character outside the allowed set replaced by `?`
    /// and cut at 96 characters.
    pub shown: String,
    /// Whether `shown` differs from what the guest gave.
    pub altered: bool,
}

impl GuestText {
    pub fn new(raw: &str) -> Self {
        let mut shown = String::with_capacity(raw.len().min(MAX_CHARS));
        let mut altered = false;
        for (i, c) in raw.chars().enumerate() {
            if i == MAX_CHARS {
                altered = true;
                break;
            }
            if allowed(c) {
                shown.push(c);
            } else {
                shown.push('?');
                altered = true;
            }
        }
        Self { shown, altered }
    }

    /// The name, with a trailing `~` when it was altered.
    pub fn display(&self) -> String {
        if self.altered { format!("{}~", self.shown) } else { self.shown.clone() }
    }
}

/// Printable ASCII of identifiers, decorated C++ names and DLL file names.
fn allowed(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_.#@?$<>:~-".contains(c)
}

#[cfg(test)]
mod tests {
    use super::GuestText;

    #[test]
    fn plain_names_pass_and_others_are_marked() {
        let t = GuestText::new("KERNEL32.dll");
        assert_eq!((t.shown.as_str(), t.altered), ("KERNEL32.dll", false));
        let t = GuestText::new("?f@@YAXH@Z");
        assert!(!t.altered);
        let t = GuestText::new("a\u{1b}[31mb\n");
        assert_eq!(t.shown, "a??31mb?");
        assert!(t.altered);
        assert_eq!(t.display(), "a??31mb?~");
        let t = GuestText::new(&"x".repeat(200));
        assert_eq!(t.shown.len(), 96);
        assert!(t.altered);
    }
}
