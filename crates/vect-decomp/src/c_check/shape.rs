//! Shape measurements of complete, selected C function definitions.
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use super::lex::{Lexed, tokenize};

mod readability;
mod stmts;

/// Construct counts for one C function body.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CShape {
    /// Logical conjunction operators.
    pub logical_and: usize,
    /// Logical disjunction operators.
    pub logical_or: usize,
    /// Conditional expression operators.
    pub ternary: usize,
    /// For statements.
    pub for_loops: usize,
    /// Standalone while statements, not do-while tails.
    pub while_loops: usize,
    /// Do-while statements.
    pub do_loops: usize,
    /// Maximum enclosing if depth; an else-if is an if in the else arm.
    pub if_depth: usize,
    /// Goto statements, not just labels.
    pub gotos: usize,
    /// Opening parentheses in the body, for the separate readability metric.
    pub parentheses: usize,
}

/// Textual readability metrics for one function, excluding its prelude.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CReadability {
    /// Explicit C casts with a recognized type operand, not groupings.
    pub casts: usize,
    /// Printed block-scope object declarations, including local arrays.
    pub locals: usize,
    /// Scalar copies between bound names, without a printed cast or operator.
    pub copies: usize,
}

/// Shape and readability of a single printed function body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CPrintedShape {
    /// Structural counts measured the same way as they are for the source.
    pub shape: CShape,
    /// Additional, diagnostic-only metrics on the printed body.
    pub readability: CReadability,
}

/// Failure to obtain a faithful measurement. A missing measurement is not zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CShapeError {
    /// The requested translation unit has no definition for this name.
    MissingFunction(String),
    /// Multiple possible definitions would make the measurement ambiguous.
    DuplicateFunction(String),
    /// The token stream or supported statement shape did not parse.
    Syntax {
        /// Offset in the original UTF-8 input.
        byte: usize,
        /// What was expected at that position.
        expected: &'static str,
    },
}

impl std::fmt::Display for CShapeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingFunction(name) => write!(f, "C definition not found: {name}"),
            Self::DuplicateFunction(name) => write!(f, "C definition is ambiguous: {name}"),
            Self::Syntax { byte, expected } => {
                write!(f, "C shape at byte {byte}: expected {expected}")
            }
        }
    }
}

impl std::error::Error for CShapeError {}

/// The name and source offset of a top-level function definition.
///
/// The offset designates the name token in the supplied text, not an
/// original file after preprocessing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CFunctionHeader<'s> {
    /// Name of the C function.
    pub name: &'s str,
    /// Offset of the name in the UTF-8 input.
    pub byte: usize,
}

/// Enumerate direct named C definitions in translation-unit order.
///
/// Prototypes, initializers and nested uses of a name are not definitions.
/// Preprocessed text can contain header bodies; callers must separately
/// establish which output names belong to the translation unit being measured.
pub fn c_function_headers(source: &str) -> Result<Vec<CFunctionHeader<'_>>, CShapeError> {
    let lexed = tokenize(source)?;
    Ok(definitions(&lexed).into_iter().map(|d| d.header).collect())
}

/// Measure C bodies for the requested function names, in name order.
///
/// This read-only analysis is separate from the strict emitted-C checker.
/// Unknown or ambiguous definitions never turn into zero counts.
pub fn c_function_shapes<'s>(
    source: &'s str,
    functions: &[&str],
) -> Result<BTreeMap<&'s str, CShape>, CShapeError> {
    let wanted: BTreeSet<_> = functions.iter().copied().collect();
    let lexed = tokenize(source)?;
    let mut found = BTreeMap::new();
    for def in definitions(&lexed) {
        let name = def.header.name;
        if !wanted.contains(name) {
            continue;
        }
        if found.insert(name, (def.open, def.close)).is_some() {
            return Err(CShapeError::DuplicateFunction(name.to_owned()));
        }
    }
    if let Some(&name) = wanted.iter().find(|&&name| !found.contains_key(name)) {
        return Err(CShapeError::MissingFunction(name.to_owned()));
    }
    found
        .into_iter()
        .map(|(name, (open, close))| {
            stmts::measure(&lexed.tokens, &lexed.mates, open, close).map(|shape| (name, shape))
        })
        .collect()
}

/// Measure the selected definition in emitted C, not its helper bodies.
pub fn c_printed_shape(source: &str, function: &str) -> Result<CPrintedShape, CShapeError> {
    let lexed = tokenize(source)?;
    let mut defs = definitions(&lexed).into_iter().filter(|d| d.header.name == function);
    let def = defs.next().ok_or_else(|| CShapeError::MissingFunction(function.to_owned()))?;
    if defs.next().is_some() {
        return Err(CShapeError::DuplicateFunction(function.to_owned()));
    }
    let outline = stmts::inspect(&lexed.tokens, &lexed.mates, def.open, def.close, true)?;
    let readability = readability::count(&lexed, def.params, def.open..def.close, &outline);
    Ok(CPrintedShape { shape: outline.shape, readability })
}

struct Definition<'s> {
    header: CFunctionHeader<'s>,
    params: Range<usize>,
    open: usize,
    close: usize,
}

fn definitions<'s>(lexed: &Lexed<'s>) -> Vec<Definition<'s>> {
    let mut out = Vec::new();
    let mut i = 0;
    let mut initializer = false;
    while let Some(token) = lexed.tokens.get(i) {
        match token.text {
            "=" => initializer = true,
            ";" => initializer = false,
            "(" | "[" => i = lexed.mates[i],
            "{" => {
                let close = lexed.mates[i];
                if !initializer && let Some((header, params)) = direct_header(lexed, i) {
                    out.push(Definition { header, params, open: i, close });
                }
                i = close;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

fn direct_header<'s>(
    lexed: &Lexed<'s>,
    mut before: usize,
) -> Option<(CFunctionHeader<'s>, Range<usize>)> {
    loop {
        let close = before.checked_sub(1)?;
        if lexed.tokens[close].text != ")" {
            return None;
        }
        let name_index = lexed.mates[close].checked_sub(1)?;
        let name = &lexed.tokens[name_index];
        if matches!(name.text, "__declspec" | "__attribute__" | "__pragma") {
            before = name_index;
            continue;
        }
        if matches!(name.text, "if" | "while" | "for" | "switch" | "sizeof" | "_Alignof") {
            return None;
        }
        return name.ident.then_some((
            CFunctionHeader { name: name.text, byte: name.byte },
            lexed.mates[close] + 1..close,
        ));
    }
}

#[cfg(test)]
mod tests;
