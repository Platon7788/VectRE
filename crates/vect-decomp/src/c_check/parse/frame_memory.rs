//! Definedness of generated frame helpers is tracked for each backing byte.
use super::*;

pub(super) fn array_declaration(line: &str) -> Option<(&str, usize)> {
    let rest = line.strip_prefix("    uint8_t ")?.strip_suffix(";")?;
    let (name, size) = rest.split_once('[')?;
    if !name.starts_with("__vect_frame_") || !is_ident(name) {
        return None;
    }
    Some((name, size.strip_suffix(']')?.parse().ok()?))
}

/// End of a balanced call and its top-level arguments, allowing nested loads.
fn call(text: &str, name_end: usize) -> Option<(usize, Vec<&str>)> {
    let open = text[name_end..].find('(')? + name_end;
    if !text[name_end..open].trim().is_empty() {
        return None;
    }
    let mut depth = 1;
    for (relative, ch) in text[open + 1..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    let end = open + 1 + relative;
                    return Some((end + 1, split_top(&text[open + 1..end], ',')));
                }
            }
            _ => {}
        }
    }
    None
}

impl Parser {
    /// Exact emitted zero-fill spelling, not a general library-call summary.
    /// A symbolic count, unknown fill, offset overflow or out-of-area write
    /// must not mark any frame bytes as definitely initialized.
    pub(super) fn frame_zero16(&mut self, text: &str, line: u32) -> Option<S> {
        let (end, args) = call(text, "memset".len())?;
        let [destination, fill, size] = args.as_slice() else { return None };
        if end != text.len() || fill.trim() != "0" || size.trim() != "16" {
            return None;
        }
        let (name, offset) = destination.trim().split_once(" + ")?;
        let offset: usize = offset.trim().parse().ok()?;
        let capacity = *self.frame_arrays.get(name)?;
        let end = offset.checked_add(16)?;
        if end > capacity {
            return None;
        }
        let defs = (offset..end).map(|k| self.declare(&format!("{name}[{k}]"))).collect();
        Some(S::MemoryStore { reads: Vec::new(), defs, line })
    }

    fn frame_bytes(&mut self, name: &str, offset: &str, size: usize) -> Option<Vec<usize>> {
        let name = name.trim();
        let offset: usize = offset.trim().parse().ok()?;
        let capacity = *self.frame_arrays.get(name)?;
        let end = offset.checked_add(size)?;
        if end > capacity || !matches!(size, 1 | 2 | 4 | 8) {
            return None;
        }
        Some((offset..end).map(|k| self.declare(&format!("{name}[{k}]"))).collect())
    }

    pub(super) fn frame_load(
        &mut self,
        text: &str,
        start: usize,
        name_end: usize,
        line: u32,
    ) -> Option<(usize, Reads)> {
        let size: usize = text[start..name_end].strip_prefix("__vect_frame_load")?.parse().ok()?;
        let (end, args) = call(text, name_end)?;
        let [name, offset] = args.as_slice() else { return None };
        let bytes = self.frame_bytes(name, offset, size)?;
        Some((end, bytes.into_iter().map(|v| (v, line)).collect()))
    }

    pub(super) fn frame_store(&mut self, text: &str, line: u32) -> Option<S> {
        let name_end = text.find('(')?;
        let size: usize = text[..name_end].strip_prefix("__vect_frame_store")?.parse().ok()?;
        let (end, args) = call(text, name_end)?;
        if end != text.len() {
            return None;
        }
        let [name, offset, value] = args.as_slice() else { return None };
        let defs = self.frame_bytes(name, offset, size)?;
        let reads = self.reads(value, line);
        Some(S::MemoryStore { reads, defs, line })
    }
}
