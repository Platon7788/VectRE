//! Text that comes from the analysed binary: import names, library names, a
//! refused shim's API, section names, file findings. It reaches the MCP
//! client, the GUI and stdout, so each piece passes this filter once, in the
//! model, and is marked when altered.

/// Longest name kept, in characters.
const MAX_CHARS: usize = 96;
/// Longest sentence kept, in characters.
const MAX_LINE_CHARS: usize = 240;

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
    /// A name: identifier, decorated C++ name or file name characters.
    pub fn new(raw: &str) -> Self {
        Self::filtered(raw, MAX_CHARS, allowed)
    }

    /// A sentence: printable ASCII with spaces, cut at 240 characters. For
    /// text VectRE or rdex wrote around names from the file, such as a
    /// finding's description.
    pub fn line(raw: &str) -> Self {
        Self::filtered(raw, MAX_LINE_CHARS, |c| c == ' ' || c.is_ascii_graphic())
    }

    fn filtered(raw: &str, max: usize, allowed: impl Fn(char) -> bool) -> Self {
        let mut shown = String::with_capacity(raw.len().min(max));
        let mut altered = false;
        for (i, c) in raw.chars().enumerate() {
            if i == max {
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

    #[test]
    fn a_line_keeps_spaces_and_drops_control_and_non_ascii() {
        let t = GuestText::line("section `.text` is W+X (0x60000020)");
        assert_eq!((t.shown.as_str(), t.altered), ("section `.text` is W+X (0x60000020)", false));
        let t = GuestText::line("a\u{1b}[2J b\u{202e}c\td");
        assert_eq!(t.shown, "a?[2J b?c?d");
        assert!(t.altered);
        assert_eq!(GuestText::line(&"y".repeat(300)).shown.len(), 240);
    }
}
