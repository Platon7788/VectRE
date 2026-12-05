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

    /// The bytes of a `__vect_frame_load/storeN` access: `N` is a scalar
    /// width.
    fn frame_bytes(&mut self, name: &str, offset: &str, size: usize) -> Option<Vec<usize>> {
        if !matches!(size, 1 | 2 | 4 | 8) {
            return None;
        }
        self.frame_range(name, offset, size)
    }

    /// The bytes `[offset, offset + size)` of a frame array, any length (a
    /// callee fills a whole `luaL_Buffer`, 16 bytes).
    fn frame_range(&mut self, name: &str, offset: &str, size: usize) -> Option<Vec<usize>> {
        let name = name.trim();
        let offset: usize = offset.trim().parse().ok()?;
        let capacity = *self.frame_arrays.get(name)?;
        let end = offset.checked_add(size)?;
        if end > capacity || size == 0 {
            return None;
        }
        Some((offset..end).map(|k| self.declare(&format!("{name}[{k}]"))).collect())
    }

    /// The bytes a call statement on line `no` defines through `&frame[k]`
    /// arguments: those marked [`crate::c_check::WRITTEN_BY_CALLEE`], and,
    /// for each `&array[d]` the statement passes ([`escaped_to_callee`]),
    /// bytes `[d, top)` of the array — `top` the frame offset its
    /// declaration says it reaches ([`crate::c_check::FRAME_TOP`]), and only
    /// when the array covers `top` and `d` lies below it.
    ///
    /// The bytes are defined after the call statement, never before: the
    /// statement's own reads (its argument list) come first. In C the callee
    /// writes through the pointer into that same array object — which spans
    /// every byte up to the top of the local area, so the callee cannot
    /// write past it — or writes nothing and the original program reads the
    /// same indeterminate bytes. Bytes below `d`, a neighbouring array, a
    /// byte past the declared extent, or an array without a declared top
    /// stay undefined. Only a call that is the whole statement counts
    /// ([`statement_call_argument`]): an address in an `if`/`while`/`for`
    /// header or a `} while (…);` line defines nothing.
    pub(super) fn callee_writes(&mut self, no: u32) -> Vec<S> {
        let writes = self.callee_writes.remove(&no).unwrap_or_default();
        let escapes = self.callee_escapes.remove(&no).unwrap_or_default();
        let mut out: Vec<S> = writes
            .into_iter()
            .filter_map(|(name, offset, size)| {
                let defs = self.frame_range(&name, &offset, size)?;
                Some(S::MemoryStore { reads: Vec::new(), defs, line: no })
            })
            .collect();
        for (name, d) in escapes {
            let Some(range) = self.escape_range(&name, d) else { continue };
            let Some(&(low, first)) = self.passed_bytes.get(&name) else { continue };
            let (start, end) = (first + range.start - low, first + range.end - low);
            out.push(S::CalleeWrites(start..end));
        }
        out
    }

    /// Number the bytes of a just declared array that some call defines, one
    /// after another: a call defines a range, however long the array is.
    pub(super) fn number_passed_bytes(&mut self, name: &str) {
        let passed = self.callee_escapes.values().flatten().filter(|(n, _)| n == name);
        let ranges = passed.filter_map(|&(_, d)| self.escape_range(name, d));
        let Some(range) = ranges.reduce(|a, b| a.start.min(b.start)..a.end) else { return };
        self.passed_bytes.insert(name.to_owned(), (range.start, self.names.len()));
        for k in range {
            self.declare(&format!("{name}[{k}]"));
        }
    }

    /// Bytes `[d, top - start)` of `name` that a call getting `&name[d]`
    /// defines: the declaration names its top, the array covers it, and `d`
    /// lies below it.
    fn escape_range(&self, name: &str, d: usize) -> Option<std::ops::Range<usize>> {
        let capacity = i128::try_from(*self.frame_arrays.get(name)?).ok()?;
        let start = i128::from(frame_array_start(name)?);
        let top = i128::from(*self.frame_tops.get(name)?) - start;
        let d = i128::try_from(d).ok()?;
        (d < top && top <= capacity).then_some(d as usize..top as usize)
    }

    pub(super) fn frame_load(
        &mut self,
        text: &str,
        start: usize,
        name_end: usize,
        line: u32,
    ) -> Option<(usize, Reads)> {
        let size = text[start..name_end].strip_prefix("__vect_frame_load")?;
        let size: usize = size.trim_start_matches('f').parse().ok()?;
        let (end, args) = call(text, name_end)?;
        let [name, offset] = args.as_slice() else { return None };
        let bytes = self.frame_bytes(name, offset, size)?;
        Some((end, bytes.into_iter().map(|v| (v, line)).collect()))
    }

    pub(super) fn frame_store(&mut self, text: &str, line: u32) -> Option<S> {
        let name_end = text.find('(')?;
        let size = text[..name_end].strip_prefix("__vect_frame_store")?;
        let size: usize = size.trim_start_matches('f').parse().ok()?;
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

/// `(frame array, offset, bytes)` of each `&NAME[OFFSET] /* written by
/// callee: N bytes */` in a raw line (before comments are stripped).
pub(super) fn written_by_callee(line: &str) -> Vec<(String, String, usize)> {
    let marker = crate::c_check::WRITTEN_BY_CALLEE;
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(k) = line[from..].find(marker).map(|k| k + from) {
        from = k + marker.len();
        let size = line[from..].split_once(" bytes */").and_then(|(n, _)| n.parse().ok());
        let before = line[..k].trim_end();
        let Some(inner) = before.strip_suffix(']') else { continue };
        let Some(open) = inner.rfind('[') else { continue };
        let name_start = inner[..open]
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .map_or(0, |i| i + 1);
        let addressed = inner[..name_start].ends_with('&')
            && !inner[..name_start].ends_with("&&")
            && statement_call_argument(line, name_start - 1, k);
        if let (Some(size), true) = (size, addressed) {
            out.push((inner[name_start..open].to_owned(), inner[open + 1..].to_owned(), size));
        }
    }
    out
}

/// Frame arrays and displacements whose address a call statement passes as
/// an argument: each `&NAME[k]` immediately followed by the printer's
/// call-argument note (`/* may be written by callee */` or
/// [`crate::c_check::WRITTEN_BY_CALLEE`]), in a raw line (before comments
/// are stripped). The printer writes those notes only after a stack address
/// it emits as a call argument; an address stored to memory or assigned
/// carries no note and is no escape here. Only a direct argument of a call
/// that is the whole statement counts ([`statement_call_argument`]): a call
/// under `&&`, `||` or `?:` may not run.
pub(in crate::c_check) fn escaped_to_callee(line: &str) -> Vec<(String, usize)> {
    const MAY: &str = "/* may be written by callee */";
    let mut out: Vec<(String, usize)> = Vec::new();
    for marker in [MAY, crate::c_check::WRITTEN_BY_CALLEE] {
        let mut from = 0;
        while let Some(k) = line[from..].find(marker).map(|k| k + from) {
            from = k + marker.len();
            let before = line[..k].trim_end();
            let Some(inner) = before.strip_suffix(']') else { continue };
            let Some(open) = inner.rfind('[') else { continue };
            let Ok(d) = inner[open + 1..].parse::<usize>() else { continue };
            let name_start = inner[..open]
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map_or(0, |i| i + 1);
            let name = &inner[name_start..open];
            // Unary `&` right before the name; `&&` is a binary operator.
            let addressed = inner[..name_start].ends_with('&')
                && !inner[..name_start].ends_with("&&")
                && statement_call_argument(line, name_start - 1, k);
            if addressed && name.starts_with("__vect_frame_") {
                out.push((name.to_owned(), d));
            }
        }
    }
    out
}

/// The argument `&NAME[k]` at byte `amp` of `line`, followed by the
/// printer's note starting at byte `note` (an optional cast before it) — is
/// a whole, direct argument of a call that is the whole statement, as the
/// printer writes one: `[v = ][return ]callee(…, (uintN_t)&NAME[k] /* … */,
/// …);[ return;]`, the callee a name or one parenthesized expression. The
/// call then runs whenever the statement does; under `&&`, `||`, `?:`, or
/// nested in another expression it may not run, or not before the reads
/// that follow.
fn statement_call_argument(line: &str, amp: usize, note: usize) -> bool {
    // Comments blanked byte for byte: positions stay, parentheses or commas
    // inside a comment do not count.
    let mut text = line.as_bytes().to_vec();
    let mut from = 0;
    while let Some(open) = line[from..].find("/*").map(|i| i + from) {
        let close = line[open..].find("*/").map_or(line.len(), |i| open + i + 2);
        text[open..close].fill(b' ');
        from = close;
    }
    let Ok(text) = String::from_utf8(text) else { return false };
    let body = text.trim_end();
    let body = body.strip_suffix("return;").map_or(body, str::trim_end);
    let Some(body) = body.strip_suffix(");") else { return false };
    // `v = __vect_f64_to_bits(callee(…));`, `v = (uint64_t)memcpy(…);`: what
    // the printer puts around a whole call (`c_print::callees`).
    let value = body.split_once(" = ").map_or(body, |(_, rhs)| rhs).trim_start();
    let value = value.strip_prefix("return ").unwrap_or(value);
    let around = ["__vect_f64_to_bits(", "__vect_f32_to_bits(", "(uint64_t)mem", "(uint32_t)mem"];
    let around = around.into_iter().find(|a| value.starts_with(a)).unwrap_or("");
    let around = around.strip_suffix("mem").unwrap_or(around);
    let body = if around.ends_with('(') { body.strip_suffix(')') } else { Some(body) };
    let Some(body) = body else { return false };
    // The parenthesis opening the outermost call's argument list.
    let mut depth = 0usize;
    let mut open = None;
    for (i, c) in body.char_indices().rev() {
        match c {
            ')' => depth += 1,
            '(' if depth == 0 => {
                open = Some(i);
                break;
            }
            '(' => depth -= 1,
            _ => {}
        }
    }
    let Some(open) = open else { return false };
    if !(open < amp && amp < note && note <= body.len()) {
        return false;
    }
    // The argument holding the address: depth 0 inside the list, bounded by
    // top-level commas; nothing but a cast before `&`, nothing after the note.
    let mut depth = 0usize;
    let mut start = open + 1;
    for (i, c) in body[open + 1..amp].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => start = open + 1 + i + 1,
            _ => {}
        }
    }
    let rest = &body[note..];
    let after = rest.find(',').map_or(rest, |i| &rest[..i]);
    let cast = body[start..amp].trim();
    let cast_ok = cast.is_empty()
        || cast.strip_prefix('(').and_then(|c| c.strip_suffix(')')).is_some_and(|ty| {
            !ty.is_empty() && ty.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
    if depth != 0 || !cast_ok || !after.trim().is_empty() {
        return false;
    }
    // Before the list: `[v = ][return ]callee`, nothing else.
    let mut callee = body[..open].trim();
    if let Some((lhs, rhs)) = callee.split_once(" = ")
        && is_ident(lhs)
    {
        callee = rhs.trim_start();
    }
    callee = callee.strip_prefix("return ").map_or(callee, str::trim_start);
    callee = callee.strip_prefix(around).unwrap_or(callee);
    match callee.strip_prefix('(') {
        // One parenthesized expression (`((void (*)(void))v3)`): its first
        // parenthesis closes at its last character.
        Some(_) => {
            let mut depth = 0usize;
            callee.char_indices().all(|(i, c)| {
                match c {
                    '(' => depth += 1,
                    ')' => depth = depth.saturating_sub(1),
                    _ => {}
                }
                depth > 0 || i + 1 == callee.len()
            })
        }
        None => {
            !callee.is_empty()
                && !callee.chars().any(|c| c.is_whitespace() || "()=,;&|".contains(c))
        }
    }
}

/// `(array, top)` of a frame array declaration carrying
/// [`crate::c_check::FRAME_TOP`], in a raw line.
pub(super) fn frame_top(line: &str) -> Option<(String, i64)> {
    let (decl, note) = line.split_once(crate::c_check::FRAME_TOP)?;
    let (name, _) = array_declaration(decl.trim_end())?;
    let top = note.strip_suffix(" */")?.parse().ok()?;
    Some((name.to_owned(), top))
}

/// Frame offset of a frame array's first byte from its name:
/// `__vect_frame_s_m24` → -24, `__vect_frame_s8` → 8.
fn frame_array_start(name: &str) -> Option<i64> {
    let slot = name.strip_prefix("__vect_frame_s")?;
    match slot.strip_prefix("_m") {
        Some(n) => n.parse::<i64>().ok()?.checked_neg(),
        None => slot.parse().ok(),
    }
}
