//! Removes the helper functions, the names of data and the locals the text does
//! not use.
//!
//! Helpers are declared before the function is printed, for every operation
//! that might need one. What the function then says is known only afterwards.
use super::*;
use vect_ir::ImageHashSet;

/// One declaration above the function: its lines and the names it defines.
struct Helper<'t> {
    lines: std::ops::Range<usize>,
    names: Vec<&'t str>,
}

/// The name a helper's line declares: the one before its first `(`.
fn declared(line: &str) -> Option<&str> {
    if let Some(data) = line.strip_prefix("#define ").filter(|d| !d.starts_with("__VECT_")) {
        // The name of an address: `offsetof(…)` serves the types above.
        return data.split(' ').next().filter(|name| !name.contains('('));
    }
    let before = line.split_once('(')?.0;
    let name = before.rsplit([' ', '*']).next()?;
    let ours = name.starts_with("__vect_") && !line.starts_with(' ');
    let library = matches!(name, "memcpy" | "memset") && line.starts_with("void *");
    (ours || library).then_some(name)
}

fn helpers<'t>(lines: &[&'t str]) -> Vec<Helper<'t>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < lines.len() {
        let line = lines[at];
        let last = |end: &str| lines[at..].iter().position(|l| *l == end).map(|n| at + n + 1);
        let end = if line.starts_with("#ifndef __VECT_") {
            last("#endif")
        } else if line.starts_with("static ") && line.ends_with('{') {
            last("}")
        } else {
            Some(at + 1)
        };
        let Some(end) = end else { break };
        let names: Vec<&str> = lines[at..end].iter().filter_map(|l| declared(l)).collect();
        if !names.is_empty() {
            out.push(Helper { lines: at..end, names });
        }
        at = end;
    }
    out
}

/// The identifiers of `text`.
fn words(text: &str) -> impl Iterator<Item = &str> {
    let other = |c: char| !c.is_ascii_alphanumeric() && c != '_';
    text.split(other).filter(|w| w.starts_with(|c: char| !c.is_ascii_digit()))
}

/// The variable a line of `locals` declares without giving it a value.
fn declared_local(line: &str) -> Option<&str> {
    let line = line.strip_suffix(';').filter(|l| !l.contains(['=', '[', '(']))?;
    line.rsplit([' ', '*']).next()
}

/// Remove the helpers among the lines before byte `body` of the text that
/// nothing calls, and the declarations in `locals` nothing uses.
pub(super) fn remove(p: &mut Printer, body: usize, locals: std::ops::Range<usize>) {
    if p.truncated {
        return;
    }
    let declarations = &p.text[locals.clone()];
    let mut used: ImageHashSet<&str> = words(&p.text[body..locals.start]).collect();
    used.extend(words(&p.text[locals.end..]));
    // An initial value is a use.
    used.extend(declarations.lines().filter(|l| declared_local(l).is_none()).flat_map(words));
    let above: Vec<&str> = p.text[..body].lines().collect();
    let mut kept = vec![true; above.len()];
    // Helpers call those declared before them.
    for helper in helpers(&above).iter().rev() {
        let lines = helper.lines.clone();
        if helper.names.iter().any(|n| used.contains(n)) {
            used.extend(above[lines].iter().flat_map(|l| words(l)));
        } else {
            kept[lines].fill(false);
        }
    }
    let header = p.text[body..locals.start].lines().count();
    kept.extend(std::iter::repeat_n(true, header));
    kept.extend(
        declarations.lines().map(|l| declared_local(l).is_none_or(|name| used.contains(name))),
    );
    p.observation_filter(&kept);
    if kept.iter().all(|k| *k) {
        return;
    }
    let mut text = String::with_capacity(p.text.len());
    // Lines removed before each line.
    let mut removed = vec![0u32; kept.len() + 1];
    for (i, line) in p.text[..locals.end].split_inclusive('\n').enumerate() {
        removed[i + 1] = removed[i] + u32::from(!kept[i]);
        if kept[i] {
            text.push_str(line);
        }
    }
    text.push_str(&p.text[locals.end..]);
    let shift = |line: &mut u32| *line -= removed[(*line as usize - 1).min(kept.len())];
    p.spans.iter_mut().for_each(|s| shift(&mut s.line));
    p.symbols.iter_mut().for_each(|s| shift(&mut s.line));
    p.text = text;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_helper_stays_for_the_function_or_for_another_helper() {
        let mut p = Printer::new(Abi::for_bits(64), None, None);
        p.write("void *memcpy(void *, const void *, uintptr_t);\n");
        p.write("#ifndef __VECT_A\n#define __VECT_A\nstatic int __vect_a(int x) { memcpy(&x, &x, 4); return x; }\n#endif\n");
        p.write("static int __vect_b(int x) {\n    return x;\n}\n");
        p.write("int callee(int);\n#define offsetof(type, field) 0\n#define gone 0x1000\n");
        let body = p.text.len();
        p.write("int f() {\n");
        let start = p.text.len();
        p.write("    int v1;\n    int v2;\n    int v3 = 0;\n");
        let locals = start..p.text.len();
        p.write("    return callee(__vect_a(1) + __vect_bb(v2));\n}\n");
        p.push_span(16, 1, Vec::new(), None);
        remove(&mut p, body, locals);
        assert!(!p.text.contains("v1") && p.text.contains("int v2;") && p.text.contains("v3 = 0"));
        assert!(p.text.contains("memcpy") && p.text.contains("int __vect_a("));
        assert!(p.text.contains("int callee(int);") && !p.text.contains("__vect_b("));
        assert!(p.text.contains("offsetof") && !p.text.contains("gone"));
        assert_eq!(p.spans[0].line, 11);
    }
}
