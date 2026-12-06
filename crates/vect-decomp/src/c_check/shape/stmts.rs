//! Statement topology for the corpus C subset, not a C type/expression parser.
//! The caller's lexer removes trivia and pairs delimiters for the whole input.
//! One monotone statement walk and one token-count walk are O(body tokens).
//! Unsupported statement shapes are errors, never partial zero-filled scores.

use crate::c_check::lex::Token;
use std::ops::Range;

use super::{CShape, CShapeError};

const MAX_NESTING: usize = 128;

pub(super) fn measure(
    tokens: &[Token<'_>],
    mates: &[usize],
    open: usize,
    close: usize,
) -> Result<CShape, CShapeError> {
    Ok(inspect(tokens, mates, open, close, false)?.shape)
}

pub(super) struct Outline {
    pub shape: CShape,
    pub statements: Vec<Range<usize>>,
    pub opaque: Vec<Range<usize>>,
    pub for_scopes: Vec<Range<usize>>,
}

pub(super) fn inspect(
    tokens: &[Token<'_>],
    mates: &[usize],
    open: usize,
    close: usize,
    keep_statements: bool,
) -> Result<Outline, CShapeError> {
    let mut p = Parser {
        tokens,
        mates,
        pos: open,
        shape: CShape::default(),
        statements: keep_statements.then(Vec::new),
        opaque: Vec::new(),
        for_scopes: Vec::new(),
    };
    if p.text(open) != Some("{")
        || p.text(close) != Some("}")
        || p.mates.get(open) != Some(&close)
        || p.mates.get(close) != Some(&open)
        || open >= close
    {
        return Err(p.syntax(open, "paired function body"));
    }
    p.pos += 1;
    p.region(close, 0, 0)?;
    let mut hidden = p.opaque.iter().peekable();
    let mut i = open + 1;
    while i < close {
        if let Some(span) = hidden.peek()
            && i == span.start
        {
            i = span.end;
            hidden.next();
            continue;
        }
        match tokens[i].text {
            "&&" => p.shape.logical_and += 1,
            "||" => p.shape.logical_or += 1,
            "?" => p.shape.ternary += 1,
            "(" if p.text(i + 1) == Some("{") => {
                return Err(p.syntax(i, "C expression, not a GNU statement expression"));
            }
            "(" => p.shape.parentheses += 1,
            _ => {}
        }
        i += 1;
    }
    Ok(Outline {
        shape: p.shape,
        statements: p.statements.unwrap_or_default(),
        opaque: p.opaque,
        for_scopes: p.for_scopes,
    })
}

struct Parser<'a, 'src> {
    tokens: &'a [Token<'src>],
    mates: &'a [usize],
    pos: usize,
    shape: CShape,
    /// Simple statement and for-initializer spans, collected only on request.
    statements: Option<Vec<Range<usize>>>,
    /// Assembler and compiler directives are not C expressions.
    opaque: Vec<Range<usize>>,
    /// The lexical scope of a for initializer extends through the body.
    for_scopes: Vec<Range<usize>>,
}

impl Parser<'_, '_> {
    fn text(&self, at: usize) -> Option<&str> {
        self.tokens.get(at).map(|t| t.text)
    }

    fn peek(&self, end: usize) -> Option<&str> {
        if self.pos < end { self.text(self.pos) } else { None }
    }

    fn syntax(&self, at: usize, expected: &'static str) -> CShapeError {
        let byte = self.tokens.get(at).or_else(|| self.tokens.last()).map_or(0, |t| t.byte);
        CShapeError::Syntax { byte, expected }
    }

    fn eat(&mut self, end: usize, word: &str) -> bool {
        if self.peek(end) == Some(word) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn need(&mut self, end: usize, word: &'static str) -> Result<(), CShapeError> {
        if self.eat(end, word) { Ok(()) } else { Err(self.syntax(self.pos, word)) }
    }

    fn mate(&self, at: usize, end: usize, closer: &'static str) -> Result<usize, CShapeError> {
        self.mates
            .get(at)
            .copied()
            .filter(|&j| at < j && j < end && self.text(j) == Some(closer))
            .filter(|&j| self.mates.get(j) == Some(&at))
            .ok_or_else(|| self.syntax(at, closer))
    }

    fn group(
        &mut self,
        end: usize,
        opener: &'static str,
        closer: &'static str,
    ) -> Result<usize, CShapeError> {
        if self.peek(end) != Some(opener) {
            return Err(self.syntax(self.pos, opener));
        }
        let close = self.mate(self.pos, end, closer)?;
        self.pos = close + 1;
        Ok(close)
    }

    fn parens(&mut self, end: usize) -> Result<(), CShapeError> {
        let open = self.pos;
        let close = self.group(end, "(", ")")?;
        if close == open + 1 {
            return Err(self.syntax(close, "control expression"));
        }
        Ok(())
    }

    fn pragmas(&mut self, end: usize) -> Result<(), CShapeError> {
        while self.peek(end) == Some("__pragma") {
            let at = self.pos;
            self.pos += 1;
            self.group(end, "(", ")")?;
            self.opaque.push(at..self.pos);
        }
        Ok(())
    }

    fn region(&mut self, end: usize, nesting: usize, ifs: usize) -> Result<(), CShapeError> {
        loop {
            self.pragmas(end)?;
            if self.pos == end {
                return Ok(());
            }
            self.statement(end, nesting, ifs)?;
        }
    }

    fn compound(&mut self, end: usize, nesting: usize, ifs: usize) -> Result<(), CShapeError> {
        if self.peek(end) != Some("{") {
            return Err(self.syntax(self.pos, "{"));
        }
        let close = self.mate(self.pos, end, "}")?;
        self.pos += 1;
        self.region(close, nesting, ifs)?;
        self.pos = close + 1;
        Ok(())
    }

    fn statement(&mut self, end: usize, nesting: usize, ifs: usize) -> Result<(), CShapeError> {
        if nesting >= MAX_NESTING {
            return Err(self.syntax(self.pos, "statement nesting within corpus limit"));
        }
        self.labels(end)?;
        let child = nesting + 1;
        match self.peek(end) {
            Some("{") => self.compound(end, child, ifs),
            Some("if") => {
                self.pos += 1;
                self.parens(end)?;
                self.shape.if_depth = self.shape.if_depth.max(ifs + 1);
                // The inner statement consumes its own else before this one
                // looks for one. An else-if is nested just like else { if }.
                self.statement(end, child, ifs + 1)?;
                self.pragmas(end)?;
                if self.eat(end, "else") {
                    self.statement(end, child, ifs + 1)?;
                }
                Ok(())
            }
            Some("for") => self.for_statement(end, child, ifs),
            Some("while") => {
                self.pos += 1;
                self.parens(end)?;
                self.shape.while_loops += 1;
                self.statement(end, child, ifs)
            }
            Some("do") => {
                self.pos += 1;
                self.shape.do_loops += 1;
                self.statement(end, child, ifs)?;
                self.pragmas(end)?;
                self.need(end, "while")?;
                self.parens(end)?;
                self.need(end, ";")
            }
            Some("switch") => {
                self.pos += 1;
                self.parens(end)?;
                self.statement(end, child, ifs)
            }
            Some("goto") => {
                self.pos += 1;
                if self.pos >= end || !self.tokens.get(self.pos).is_some_and(|t| t.ident) {
                    return Err(self.syntax(self.pos, "goto label"));
                }
                self.pos += 1;
                self.need(end, ";")?;
                self.shape.gotos += 1;
                Ok(())
            }
            Some("__try") => {
                self.pos += 1;
                self.compound(end, child, ifs)?;
                self.pragmas(end)?;
                if self.eat(end, "__except") {
                    self.parens(end)?;
                } else {
                    self.need(end, "__finally")?;
                }
                self.compound(end, child, ifs)
            }
            Some("__asm" | "_asm") => {
                let at = self.pos;
                self.pos += 1;
                self.group(end, "{", "}")?;
                self.opaque.push(at..self.pos);
                Ok(())
            }
            None | Some("else" | "__except" | "__finally" | "__if_exists" | "__if_not_exists") => {
                Err(self.syntax(self.pos, "statement"))
            }
            _ => self.simple(end),
        }
    }

    fn labels(&mut self, end: usize) -> Result<(), CShapeError> {
        loop {
            self.pragmas(end)?;
            if self.eat(end, "case") {
                self.case_expression(end)?;
            } else if self.eat(end, "default") {
                self.need(end, ":")?;
            } else if self.pos + 1 < end
                && self.tokens.get(self.pos).is_some_and(|t| t.ident)
                && self.text(self.pos + 1) == Some(":")
                && !matches!(
                    self.peek(end),
                    Some(
                        "if" | "else"
                            | "for"
                            | "while"
                            | "do"
                            | "switch"
                            | "goto"
                            | "return"
                            | "break"
                            | "continue"
                            | "__try"
                            | "__except"
                            | "__finally"
                    )
                )
            {
                self.pos += 2;
            } else {
                return Ok(());
            }
        }
    }

    fn case_expression(&mut self, end: usize) -> Result<(), CShapeError> {
        let start = self.pos;
        let mut ternaries = 0;
        loop {
            match self.peek(end) {
                Some("?") => ternaries += 1,
                Some(":") if ternaries == 0 && self.pos > start => {
                    self.pos += 1;
                    return Ok(());
                }
                Some(":") if ternaries != 0 => ternaries -= 1,
                Some("(" | "[") => {
                    self.expr_group(end)?;
                    continue;
                }
                None | Some(":" | ";" | "{" | "}" | ")" | "]") => {
                    return Err(self.syntax(self.pos, "case expression followed by label colon"));
                }
                _ => {}
            }
            self.pos += 1;
        }
    }

    fn for_header(&mut self, end: usize) -> Result<(), CShapeError> {
        if self.peek(end) != Some("(") {
            return Err(self.syntax(self.pos, "("));
        }
        let close = self.mate(self.pos, end, ")")?;
        self.pos += 1;
        let init = self.pos;
        let mut semicolons = 0;
        while self.pos < close {
            match self.peek(close) {
                Some("(" | "[" | "{") => self.expr_group(close)?,
                Some(";") => {
                    if semicolons == 0 {
                        self.remember_statement(init);
                    }
                    semicolons += 1;
                    self.pos += 1;
                }
                _ => self.pos += 1,
            }
        }
        if semicolons != 2 {
            return Err(self.syntax(close, "three for clauses separated by semicolons"));
        }
        self.pos = close + 1;
        Ok(())
    }

    fn for_statement(&mut self, end: usize, nesting: usize, ifs: usize) -> Result<(), CShapeError> {
        let scope = self.statements.is_some().then(|| {
            let index = self.for_scopes.len();
            self.for_scopes.push(self.pos..self.pos);
            index
        });
        self.pos += 1;
        self.for_header(end)?;
        self.shape.for_loops += 1;
        self.statement(end, nesting, ifs)?;
        if let Some(index) = scope {
            self.for_scopes[index].end = self.pos;
        }
        Ok(())
    }

    fn expr_group(&mut self, end: usize) -> Result<(), CShapeError> {
        match self.peek(end) {
            Some("(") => self.group(end, "(", ")")?,
            Some("[") => self.group(end, "[", "]")?,
            Some("{") => self.group(end, "{", "}")?,
            _ => return Err(self.syntax(self.pos, "balanced expression delimiter")),
        };
        Ok(())
    }

    fn simple(&mut self, end: usize) -> Result<(), CShapeError> {
        let start = self.pos;
        loop {
            match self.peek(end) {
                Some(";") => {
                    self.remember_statement(start);
                    self.pos += 1;
                    return Ok(());
                }
                Some("(" | "[") => self.expr_group(end)?,
                Some("{") if self.expression_brace(start) => self.expr_group(end)?,
                Some(
                    "if" | "for" | "while" | "do" | "switch" | "case" | "default" | "goto"
                    | "return" | "break" | "continue" | "__try" | "__except" | "__finally"
                    | "__asm" | "_asm",
                ) if self.pos > start => {
                    return Err(self.syntax(self.pos, "; before the next statement"));
                }
                None | Some("{" | "}" | ")" | "]" | "#" | "else") => {
                    return Err(
                        self.syntax(self.pos, "ordinary declaration/expression ending in ;")
                    );
                }
                _ => self.pos += 1,
            }
        }
    }

    fn remember_statement(&mut self, start: usize) {
        if start < self.pos
            && let Some(spans) = &mut self.statements
        {
            spans.push(start..self.pos);
        }
    }

    // Only skip opaque braces where an initializer, tag definition, or
    // compound literal can start. Do not swallow unknown block statements.
    fn expression_brace(&self, start: usize) -> bool {
        if self.pos == start {
            return false;
        }
        let prev = self.pos - 1;
        let tag = |at| matches!(self.text(at), Some("struct" | "union" | "enum"));
        if self.text(prev) == Some("=")
            || tag(prev)
            || (prev > start && self.tokens[prev].ident && tag(prev - 1))
        {
            return true;
        }
        if self.text(prev) != Some(")") {
            return false;
        }
        let Some(open) = self.mates.get(prev).copied().filter(|&i| start <= i && i < prev) else {
            return false;
        };
        // A call or an unsupported nested function declaration has an
        // identifier before the group, unlike an operand-position type name.
        open == start
            || matches!(self.text(open - 1), Some("return" | "sizeof" | "_Alignof"))
            || (!self.tokens[open - 1].ident
                && !matches!(self.text(open - 1), Some(")" | "]" | "++" | "--")))
    }
}
