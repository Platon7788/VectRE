//! Printed-C readability metrics, not general C name/type checking.
//! Uses measured statement ranges plus the printer's explicit type spellings.
use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;

use super::super::lex::Lexed;
use super::{CReadability, stmts::Outline};

#[derive(Clone, Copy)]
enum Binding {
    Type { scalar: bool },
    Object { scalar: bool },
}

struct Introduced<'s> {
    at: usize,
    name: &'s str,
    binding: Binding,
    local: bool,
    copy_rhs: Option<&'s str>,
}

impl<'s> Introduced<'s> {
    fn apply(self, names: &mut Names<'s>, measured: &mut CReadability) {
        names.insert(self.name, self.binding);
        measured.locals += usize::from(self.local);
        if self.copy_rhs.is_some_and(|rhs| names.scalar_object(rhs)) {
            measured.copies += 1;
        }
    }
}

#[derive(Default)]
struct Names<'s> {
    by_name: BTreeMap<&'s str, Vec<Binding>>,
    scopes: Vec<Vec<&'s str>>,
}

impl<'s> Names<'s> {
    fn push(&mut self) {
        self.scopes.push(Vec::new());
    }

    fn pop(&mut self) {
        for name in self.scopes.pop().expect("scope").into_iter().rev() {
            let bindings = self.by_name.get_mut(name).expect("binding");
            bindings.pop();
            if bindings.is_empty() {
                self.by_name.remove(name);
            }
        }
    }

    fn insert(&mut self, name: &'s str, binding: Binding) {
        self.scopes.last_mut().expect("scope").push(name);
        self.by_name.entry(name).or_default().push(binding);
    }

    fn get(&self, name: &str) -> Option<Binding> {
        self.by_name.get(name)?.last().copied()
    }

    fn scalar_object(&self, name: &str) -> bool {
        matches!(self.get(name), Some(Binding::Object { scalar: true }))
    }
}

pub(super) fn count(
    lexed: &Lexed<'_>,
    params: Range<usize>,
    body: Range<usize>,
    outline: &Outline,
) -> CReadability {
    let (open, close) = (body.start, body.end);
    let c = C { lexed };
    let mut m = CReadability::default();
    let mut names = Names::default();
    names.push();
    c.prelude_aliases(open, &mut names);
    names.push();
    for arg in c.split(params, ",") {
        if let Some((head, scalar, _)) = c.spec(arg.clone(), &names, true)
            && let Some((name, scalar, _)) = c.declarator(head..arg.end, scalar)
        {
            names.insert(name, Binding::Object { scalar });
        }
    }
    let mut next_statement = outline.statements.iter().peekable();
    let mut hidden = outline.opaque.iter().peekable();
    let mut next_for = outline.for_scopes.iter().peekable();
    let mut cast_end = vec![false; close - open];
    let mut for_scopes = Vec::new();
    let mut pending = VecDeque::<Introduced<'_>>::new();
    let mut i = open + 1;
    while i < close {
        while for_scopes.last() == Some(&i) {
            for_scopes.pop();
            names.pop();
        }
        while pending.front().is_some_and(|binding| binding.at <= i) {
            pending.pop_front().expect("ready binding").apply(&mut names, &mut m);
        }
        if let Some(scope) = next_for.peek()
            && scope.start == i
        {
            names.push();
            for_scopes.push(scope.end);
            next_for.next();
        }
        if let Some(r) = hidden.peek()
            && r.start == i
        {
            i = r.end;
            hidden.next();
            continue;
        }
        while next_statement.peek().is_some_and(|r| r.start < i) {
            next_statement.next();
        }
        let begins_statement = if let Some(r) = next_statement.peek()
            && r.start == i
        {
            c.statement(r.start..r.end, &names, &mut pending, &mut m);
            next_statement.next();
            true
        } else {
            false
        };
        match c.at(i) {
            "{" => names.push(),
            "}" => names.pop(),
            "(" => {
                let end = c.mate(i);
                if end + 1 < close
                    && (begins_statement || cast_end[i - open - 1] || prefix(c.at(i - 1)))
                    && c.operand(end + 1)
                    && c.type_name(i + 1..end, &names, 0)
                {
                    m.casts += 1;
                    cast_end[end - open] = true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    m
}

struct C<'a, 's> {
    lexed: &'a Lexed<'s>,
}

impl<'s> C<'_, 's> {
    fn at(&self, i: usize) -> &'s str {
        self.lexed.tokens.get(i).map_or("", |t| t.text)
    }

    fn ident(&self, i: usize) -> bool {
        self.lexed.tokens.get(i).is_some_and(|t| t.ident)
    }

    fn mate(&self, i: usize) -> usize {
        self.lexed.mates[i]
    }

    fn skip(&self, i: usize) -> usize {
        if matches!(self.at(i), "(" | "[" | "{") { self.mate(i) + 1 } else { i + 1 }
    }

    fn split<'a>(
        &'a self,
        r: Range<usize>,
        sep: &'static str,
    ) -> impl Iterator<Item = Range<usize>> + 'a {
        let mut start = Some(r.start);
        std::iter::from_fn(move || {
            let lo = start?;
            let mut hi = lo;
            while hi < r.end && self.at(hi) != sep {
                hi = self.skip(hi);
            }
            start = (hi < r.end).then_some(hi + 1);
            Some(lo..hi.min(r.end))
        })
    }

    fn separator(&self, r: Range<usize>, sep: &'static str) -> Option<usize> {
        let first = self.split(r.clone(), sep).next()?;
        (first.end < r.end).then_some(first.end)
    }

    fn operand(&self, at: usize) -> bool {
        let s = self.at(at);
        matches!(s, "(" | "+" | "-" | "~" | "!" | "*" | "&" | "++" | "--")
            || (self.ident(at) && !matches!(s, "else" | "while" | "case" | "default"))
            || s.as_bytes().first().is_some_and(|&b| {
                b.is_ascii_digit() || matches!(b, b'\'' | b'"') || b == b'.' && s.len() > 1
            })
    }

    /// The type specifier sequence and flags; no unbound identifier becomes a type.
    fn spec(
        &self,
        r: Range<usize>,
        names: &Names<'_>,
        declaration: bool,
    ) -> Option<(usize, bool, Decl)> {
        let mut i = r.start;
        let mut ty = None;
        let mut builtin = false;
        let mut decl = Decl::default();
        while i < r.end {
            let s = self.at(i);
            match s {
                s if qualifier(s) => {}
                "typedef" if declaration => decl.alias = true,
                "extern" if declaration => decl.external = true,
                "static" | "register" | "auto" | "_Thread_local" if declaration => {}
                "__declspec" | "_Alignas" if declaration && self.at(i + 1) == "(" => {
                    let end = self.mate(i + 1);
                    if end >= r.end {
                        return None;
                    }
                    i = end;
                }
                "struct" | "union" | "enum" if ty.is_none() => {
                    ty = Some(s == "enum");
                    let mut has_tag = false;
                    if i + 1 < r.end && self.ident(i + 1) {
                        i += 1;
                        has_tag = true;
                    }
                    if declaration && i + 1 < r.end && self.at(i + 1) == "{" {
                        i = self.mate(i + 1);
                        if i >= r.end {
                            return None;
                        }
                    } else if !has_tag {
                        return None;
                    }
                }
                s if scalar_type(s).is_some()
                    && (ty.is_none() || builtin)
                    && names.get(s).is_none() =>
                {
                    ty = scalar_type(s);
                    builtin = true;
                }
                s if ty.is_none() => match names.get(s) {
                    Some(Binding::Type { scalar }) => ty = Some(scalar),
                    _ => break,
                },
                _ => break,
            }
            i += 1;
        }
        ty.map(|scalar| (i, scalar, decl))
    }

    fn pointer(&self, mut i: usize, end: usize) -> (usize, bool) {
        let mut pointer = false;
        while i < end {
            match self.at(i) {
                "*" => pointer = true,
                s if qualifier(s) || convention(s) => {}
                _ => break,
            }
            i += 1;
        }
        (i, pointer)
    }

    /// The limited abstract declarators the printer emits: qualified object
    /// pointers and e.g. uint32_t (__stdcall *)(uint32_t, uint32_t).
    fn type_name(&self, r: Range<usize>, names: &Names<'_>, depth: usize) -> bool {
        if depth == 12 {
            return false;
        }
        let Some((head, _, _)) = self.spec(r.clone(), names, false) else {
            return false;
        };
        let (head, _) = self.pointer(head, r.end);
        if head == r.end {
            return true;
        }
        if self.at(head) != "(" {
            return false;
        }
        let ptr = self.mate(head);
        if ptr >= r.end || self.pointer(head + 1, ptr) != (ptr, true) {
            return false;
        }
        if ptr + 1 == r.end {
            return true;
        }
        if self.at(ptr + 1) != "(" || self.mate(ptr + 1) + 1 != r.end {
            return false;
        }
        ptr + 3 == r.end
            || self.split(ptr + 2..r.end - 1, ",").all(|arg| {
                (arg.len() == 1 && self.at(arg.start) == "...")
                    || self.type_name(arg, names, depth + 1)
            })
    }

    /// Returns object name, whether it is scalar, and whether it is a
    /// function declarator instead of an object (a function pointer is scalar).
    fn declarator(&self, r: Range<usize>, scalar: bool) -> Option<(&'s str, bool, bool)> {
        let (head, p) = self.pointer(r.start, r.end);
        if head >= r.end {
            return None;
        }
        let (name, mut i, grouped_ptr) = if self.at(head) == "(" {
            let end = self.mate(head);
            if end >= r.end {
                return None;
            }
            let (name, pointer) = self.pointer(head + 1, end);
            if !pointer || name + 1 != end || !self.ident(name) {
                return None;
            }
            (self.at(name), end + 1, true)
        } else if self.ident(head) {
            (self.at(head), head + 1, false)
        } else {
            return None;
        };
        let mut is_scalar = scalar || p || grouped_ptr;
        let mut function = false;
        while i < r.end {
            match self.at(i) {
                "[" => is_scalar = false,
                "(" if !grouped_ptr => function = true,
                "(" => {}
                _ => return None,
            }
            i = self.skip(i);
        }
        (i == r.end).then_some((name, is_scalar, function))
    }

    fn bare(&self, mut r: Range<usize>) -> Option<&'s str> {
        while r.len() > 2 && self.at(r.start) == "(" && self.mate(r.start) == r.end - 1 {
            r.start += 1;
            r.end -= 1;
        }
        (r.len() == 1 && self.ident(r.start)).then(|| self.at(r.start))
    }

    fn statement(
        &self,
        r: Range<usize>,
        names: &Names<'s>,
        pending: &mut VecDeque<Introduced<'s>>,
        m: &mut CReadability,
    ) {
        if let Some((head, scalar, decl)) = self.spec(r.clone(), names, true) {
            for item in self.split(head..r.end, ",") {
                let equals = self.separator(item.clone(), "=");
                // In C the name comes into scope after its declarator and
                // before its own initializer, not at the start of the line.
                let at = equals.unwrap_or(item.end);
                let Some((name, scalar, function)) = self.declarator(item.start..at, scalar) else {
                    continue;
                };
                if decl.alias {
                    pending.push_back(Introduced {
                        at,
                        name,
                        binding: Binding::Type { scalar: scalar && !function },
                        local: false,
                        copy_rhs: None,
                    });
                } else if !function {
                    let copy_rhs =
                        if scalar { equals.and_then(|i| self.bare(i + 1..item.end)) } else { None };
                    pending.push_back(Introduced {
                        at,
                        name,
                        binding: Binding::Object { scalar },
                        local: !decl.external,
                        copy_rhs,
                    });
                }
            }
        } else if let Some(eq) = self.separator(r.clone(), "=")
            && self.bare(r.start..eq).is_some_and(|a| names.scalar_object(a))
            && self.bare(eq + 1..r.end).is_some_and(|b| names.scalar_object(b))
        {
            m.copies += 1;
        }
    }

    fn prelude_aliases(&self, end: usize, names: &mut Names<'s>) {
        let mut i = 0;
        let mut pending = VecDeque::new();
        let mut ignored = CReadability::default();
        while i < end {
            if self.at(i) == "typedef" {
                let mut last = i + 1;
                while last < end && self.at(last) != ";" {
                    let after = self.skip(last);
                    if matches!(self.at(last), "(" | "{") && after > end {
                        break;
                    }
                    last = after;
                }
                if last < end && self.at(last) == ";" {
                    self.statement(i..last, names, &mut pending, &mut ignored);
                    for binding in pending.drain(..) {
                        binding.apply(names, &mut ignored);
                    }
                    i = last + 1;
                    continue;
                }
            }
            i = self.skip(i);
        }
    }
}

#[derive(Default)]
struct Decl {
    alias: bool,
    external: bool,
}

fn prefix(s: &str) -> bool {
    matches!(
        s,
        "(" | "["
            | "{"
            | ";"
            | ","
            | "="
            | "?"
            | ":"
            | "return"
            | "case"
            | "+"
            | "-"
            | "*"
            | "/"
            | "%"
            | "&"
            | "|"
            | "^"
            | "!"
            | "~"
            | "&&"
            | "||"
            | "<<"
            | ">>"
            | "=="
            | "!="
            | "<"
            | ">"
            | "<="
            | ">="
            | "+="
            | "-="
            | "*="
            | "/="
            | "%="
            | "&="
            | "|="
            | "^="
            | "<<="
            | ">>="
    )
}

fn convention(s: &str) -> bool {
    matches!(s, "__cdecl" | "__stdcall" | "__fastcall" | "__thiscall" | "__vectorcall")
}

fn qualifier(s: &str) -> bool {
    matches!(s, "const" | "volatile" | "restrict" | "__restrict" | "__restrict__")
}

fn scalar_type(s: &str) -> Option<bool> {
    match s {
        "void" => Some(false),
        "_Bool" | "bool" | "char" | "short" | "int" | "long" | "signed" | "unsigned" | "float"
        | "double" | "__int8" | "__int16" | "__int32" | "__int64" | "int8_t" | "int16_t"
        | "int32_t" | "int64_t" | "intptr_t" | "uint8_t" | "uint16_t" | "uint32_t" | "uint64_t"
        | "uintptr_t" | "size_t" | "ptrdiff_t" => Some(true),
        "__m64" | "__m128" | "__m128d" | "__m128i" | "__m256" | "__m256d" | "__m256i" => {
            Some(false)
        }
        _ => None,
    }
}
