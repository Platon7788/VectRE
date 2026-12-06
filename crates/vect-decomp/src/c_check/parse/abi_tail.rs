//! Recognize only the printer's one-entry, one-jump ABI transfer.

const GUARD: &str = "#if defined(_MSC_VER) && defined(_M_IX86)";
const PURE: &str = "__declspec(naked) double __cdecl ";
const HELPER: &str = "static __declspec(naked) double __cdecl ";
const PRELUDE: usize = 5;

pub(super) fn bad_helper(lines: &[&str], header: usize) -> Option<usize> {
    let mut scope = Scope::default();
    let mut scanned = 0;
    for (i, line) in lines[..header].iter().enumerate() {
        if !line.starts_with("static __declspec(naked)") {
            continue;
        }
        let Some(guard) = i.checked_sub(PRELUDE) else { return Some(i) };
        // The helper headers (and guards) come in order. Never scan a
        // prefix twice; the guard belongs to the next prefix, not this one.
        scope.scan(&lines[scanned..guard]);
        scanned = guard;
        if !scope.at_top_level() || !valid_scaffold(lines, guard, i, i + 2) {
            return Some(i);
        }
    }
    None
}

pub(super) fn valid(lines: &[&str], header: usize, end: usize) -> bool {
    let Some(guard) = header.checked_sub(PRELUDE) else { return false };
    if !valid_scaffold(lines, guard, header, end) {
        return false;
    }
    let mut scope = Scope::default();
    scope.scan(&lines[..guard]);
    scope.at_top_level()
}

fn valid_scaffold(lines: &[&str], guard: usize, header: usize, end: usize) -> bool {
    if end != header + 2
        || lines.get(end) != Some(&"}")
        || lines[guard] != GUARD
        || lines[header - 2..header] != ["#pragma warning(push)", "#pragma warning(disable: 4100)"]
    {
        return false;
    }
    let (line, helper) = if let Some(line) = lines[header].strip_prefix(PURE) {
        (line, false)
    } else if let Some(line) = lines[header].strip_prefix(HELPER) {
        (line, true)
    } else {
        return false;
    };
    let Some((name, params)) = line.strip_suffix(") {").and_then(|line| line.split_once('('))
    else {
        return false;
    };
    if !ident(name) {
        return false;
    }
    let proto = match (helper, params) {
        (false, "double a0") | (true, "uint64_t a0") => "double",
        (false, "double a0, double a1") | (true, "uint64_t a0, uint64_t a1") => "double, double",
        _ => return false,
    };
    let error = if helper {
        "#error PE32 raw double call requires MS x86 asm"
    } else {
        "#error PE32 double thunk requires MS x86 asm"
    };
    if lines.get(end + 1..end + 5) != Some(&["#pragma warning(pop)", "#else", error, "#endif"]) {
        return false;
    }
    let Some(cell) = lines[header + 1]
        .strip_prefix("    __asm { jmp dword ptr [")
        .and_then(|line| line.strip_suffix("] }"))
    else {
        return false;
    };
    let suffix = if helper {
        let Some(suffix) = name.strip_prefix("__vect_pe32_raw_") else { return false };
        if cell.strip_prefix("__vect_pe32_call_target_") != Some(suffix) {
            return false;
        }
        let Some(suffix) = suffix.strip_prefix(['I', 'F']) else { return false };
        suffix
    } else {
        let Some(suffix) = cell.strip_prefix("__vect_pe32_target_") else { return false };
        suffix
    };
    if suffix.is_empty() || suffix.len() > 16 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let prefix = format!("static double (__cdecl *const {cell})({proto}) = ");
    let Some(target) = lines[header - 3].strip_prefix(&prefix).and_then(|s| s.strip_suffix(';'))
    else {
        return false;
    };
    if !ident(target) || target == name || target == cell {
        return false;
    }
    let declaration = format!("double __cdecl {target}({proto});");
    lines[header - 4] == declaration
}

/// Never accept an exact-looking scaffold buried in another preprocessor
/// region or a block comment. C literals cannot open a block comment.
#[derive(Default)]
struct Scope {
    depth: usize,
    in_comment: bool,
    poisoned: bool,
}

impl Scope {
    fn at_top_level(&self) -> bool {
        self.depth == 0 && !self.in_comment && !self.poisoned
    }

    fn scan(&mut self, lines: &[&str]) {
        for line in lines {
            if self.poisoned {
                break;
            }
            self.step(line);
        }
    }

    fn step(&mut self, line: &str) {
        if !self.in_comment
            && let Some(directive) = line.trim_start().strip_prefix('#')
        {
            match directive.split_ascii_whitespace().next() {
                Some("if" | "ifdef" | "ifndef") => self.depth += 1,
                Some("endif") if self.depth > 0 => self.depth -= 1,
                Some("endif") => {
                    // A later matching conditional cannot repair this prefix.
                    self.poisoned = true;
                    return;
                }
                _ => {}
            }
        }
        let mut bytes = line.bytes().peekable();
        let mut quoted = None;
        while let Some(c) = bytes.next() {
            if self.in_comment {
                if c == b'*' && bytes.peek() == Some(&b'/') {
                    bytes.next();
                    self.in_comment = false;
                }
            } else if let Some(q) = quoted {
                if c == b'\\' {
                    bytes.next();
                } else if c == q {
                    quoted = None;
                }
            } else if c == b'"' || c == b'\'' {
                quoted = Some(c);
            } else if c == b'/' {
                match bytes.peek() {
                    Some(b'/') => break,
                    Some(b'*') => {
                        bytes.next();
                        self.in_comment = true;
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Unlike ordinary address-of, the exact emitted bit copy reads the object.
pub(super) fn reads_address_operand(prefix: &str, suffix: &str) -> bool {
    let Some(callee_start) =
        prefix.strip_suffix("(&").and_then(|p| p.strip_suffix(crate::c_check::PE32_ADDRESS_BITS))
    else {
        return false;
    };
    if !suffix.starts_with(')')
        || callee_start.bytes().next_back().is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return false;
    }
    let before = callee_start.trim_end();
    !before.ends_with('.') && !before.ends_with("->")
}

fn ident(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXACT: &str = "#if defined(_MSC_VER) && defined(_M_IX86)\n\
double __cdecl ceil(double);\n\
static double (__cdecl *const __vect_pe32_target_AB)(double) = ceil;\n\
#pragma warning(push)\n\
#pragma warning(disable: 4100)\n\
__declspec(naked) double __cdecl sub_AB(double a0) {\n\
    __asm { jmp dword ptr [__vect_pe32_target_AB] }\n}\n\
#pragma warning(pop)\n\
#else\n\
#error PE32 double thunk requires MS x86 asm\n\
#endif\n";

    #[test]
    fn only_a_declared_single_transfer_is_a_supported_naked_body() {
        // The literal continuation in EXACT strips indentation; the printer's
        // body has exactly four spaces, which is part of the proof grammar.
        let text = EXACT.replace("\n__asm", "\n    __asm");
        assert!(valid(&text.lines().collect::<Vec<_>>(), 5, 7));
        for bad in [
            text.replace("jmp dword ptr", "call dword ptr"),
            text.replace(" = ceil;", " = unbound;"),
            text.replace("ceil(double);", "ceil(void);"),
            text.replace("\n}\n", "\n    return a0;\n}\n"),
            text.replace("[__vect_pe32_target_AB]", "[esp+4]"),
            text.replace("\ndouble __cdecl ceil", "\n/* double __cdecl ceil"),
            text.replace("\n#pragma warning(push)", "\n#if 0\n#pragma warning(push)"),
        ] {
            let lines = bad.lines().collect::<Vec<_>>();
            let header = lines.iter().position(|l| l.starts_with(PURE)).unwrap();
            let end = lines.iter().position(|l| *l == "}").unwrap();
            assert!(!valid(&lines, header, end), "{bad}");
        }
        for hide in ["/*", "#if 0"] {
            let hidden = format!("{hide}\n{text}");
            assert!(!valid(&hidden.lines().collect::<Vec<_>>(), 6, 8));
        }
    }

    #[test]
    fn raw_helpers_also_require_exact_typed_bindings() {
        let exact = raw_helper();
        let text = format!("{exact}double f(void) {{\n    return 0;\n}}\n");
        assert_eq!(bad_helper(&text.lines().collect::<Vec<_>>(), 12), None);
        for bad in [
            text.replace("[__vect_pe32_call_target_IAB]", "[eax]"),
            text.replace("= ceil;", "= missing;"),
        ] {
            assert_eq!(bad_helper(&bad.lines().collect::<Vec<_>>(), 12), Some(5));
        }
    }

    fn raw_helper() -> String {
        EXACT
            .replace(PURE, HELPER)
            .replace("sub_AB(double a0)", "__vect_pe32_raw_IAB(uint64_t a0)")
            .replace("__vect_pe32_target_AB", "__vect_pe32_call_target_IAB")
            .replace("double thunk requires", "raw double call requires")
            .replace("\n__asm", "\n    __asm")
    }

    #[test]
    fn raw_helper_scope_cursor_checks_the_complete_prefix_once() {
        let first = raw_helper();
        let second = first.replace("IAB", "FBC").replace("ceil", "floor");
        let check = |between: &str, after: &str, valid: bool| {
            let prefix = format!("{first}{between}");
            let main = "double f(void) {\n    return 0;\n}\n";
            let text = format!("{prefix}{second}{after}{main}");
            let lines = text.lines().collect::<Vec<_>>();
            let header = lines.iter().position(|l| *l == "double f(void) {").unwrap();
            assert_eq!(
                bad_helper(&lines, header),
                (!valid).then_some(prefix.lines().count() + PRELUDE),
                "{text}"
            );
        };
        check("", "", true);
        check("static const char *s = \"/*\";\n/*\n#endif\n*/\n#if 0\n#endif\n", "", true);
        check("#if 0\n", "#endif\n", false);
        check("/*\n", "*/\n", false);
        check("#endif\n#if 1\n#endif\n", "", false);
    }
}
