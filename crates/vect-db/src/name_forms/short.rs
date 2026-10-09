//! Короткая форма как у IDA: из структуры демангла MSVC или из текста.

use rdex::facts::{
    MsvcFunction, MsvcName, MsvcSymbol, MsvcType, NameComponent, SymbolArgumentKind,
    TemplateArgument, Thunk,
};

use super::NameForms;
use super::text::{from_text, strip_parameters};

/// Формы искажённого имени; `None` — демангер отказал или вернул то же.
pub(super) fn forms_of(name: &str) -> Option<NameForms> {
    if name.starts_with('?') {
        let answer = rdex::facts::msvc_structured(name).ok()?;
        let full = answer.name;
        if full.is_empty() || full == name {
            return None;
        }
        let (short, bare) = match &answer.structure {
            Ok(symbol) => symbol_forms(symbol).unwrap_or_else(|| text_forms(&full)),
            Err(_) => text_forms(&full),
        };
        // LST-4: `std::` — typedef и аргументы по умолчанию, как у IDA.
        let short = super::std_names::std_short(&short);
        // R28 (rdex eb905e80): хвост после конца искажённого имени (`_SEH`,
        // `_1` — метки IDA) — во всех формах, иначе `…@Z` и `…@Z_1`
        // показывались бы одним именем. Сырое имя (подсказка, MCP) — как есть.
        let tail = answer.unconsumed.as_str();
        if !tail.is_empty() {
            return Some(NameForms {
                full: format!("{full}{tail}"),
                short: format!("{short}{tail}"),
                bare: format!("{bare}{tail}"),
            });
        }
        return Some(NameForms { full, short, bare });
    }
    let full = crate::demangle(name)?;
    if name.starts_with(".?A") {
        let (short, bare) = text_forms(&full);
        return Some(NameForms { full, short, bare });
    }
    // Itanium и Rust: текст rdex у функции уже без возвращаемого типа.
    let bare = strip_parameters(&full).to_owned();
    Some(NameForms { short: full.clone(), full, bare })
}

/// Короткая форма и имя без параметров по структуре; `None` — в ней есть
/// вид узла, которого этот модуль не знает (rdex добавил), — тогда по тексту.
fn symbol_forms(symbol: &MsvcSymbol) -> Option<(String, String)> {
    match symbol {
        MsvcSymbol::Function(f) => {
            let bare = function_name(f)?;
            let short = format!("{bare}{}", parameters(f));
            Some((short, bare))
        }
        MsvcSymbol::Variable(v) => {
            // Тип вокруг имени (массив, указатель на функцию) — из текста:
            // имя в нём — его полный вид, меняем на короткий.
            let bare = name_text(&v.name)?;
            let text = symbol.to_string().replacen(&v.name.to_string(), &bare, 1);
            Some((from_text(&text), bare))
        }
        _ => None,
    }
}

/// Без структуры (RTTI, `vftable`, отказ): короткая — правила над текстом.
fn text_forms(full: &str) -> (String, String) {
    let short = from_text(full);
    (short.clone(), short)
}

/// `[thunk]:` + имя + сдвиг thunk'а — всё, кроме параметров.
fn function_name(f: &MsvcFunction) -> Option<String> {
    let mut out = String::new();
    if f.class.thunk.is_some() {
        out.push_str("[thunk]:");
    }
    out.push_str(&name_text(&f.name)?);
    if matches!(f.name.components.last(), Some(NameComponent::Conversion { .. }))
        && let Some(ret) = &f.signature.return_type
    {
        out.push_str(&type_text(ret));
    }
    match f.class.thunk {
        Some(Thunk::Adjustor { this_offset, .. }) => {
            out.push_str(&format!("`adjustor{{{this_offset}}}'"));
        }
        Some(Thunk::Vtordisp { vtordisp_offset, this_offset, .. }) => {
            out.push_str(&format!("`vtordisp{{{vtordisp_offset},{this_offset}}}'"));
        }
        Some(Thunk::VtordispEx {
            vbptr_offset,
            vbase_offset,
            vtordisp_offset,
            this_offset,
            ..
        }) => {
            out.push_str(&format!(
                "`vtordispex{{{vbptr_offset},{vbase_offset},{vtordisp_offset},{this_offset}}}'"
            ));
        }
        None => {}
        Some(_) => return None,
    }
    Some(out)
}

/// `(int,char *)`, `(void)`, `(int,...)` — без `const` у `this` (IDA).
fn parameters(f: &MsvcFunction) -> String {
    let sig = &f.signature;
    let mut parts: Vec<String> = sig.parameters.iter().map(type_text).collect();
    if sig.variadic {
        parts.push("...".to_owned());
    }
    if parts.is_empty() {
        return "(void)".to_owned();
    }
    format!("({})", parts.join(","))
}

/// Имя по компонентам: шаблоны и область внутри функции — короткие.
fn name_text(name: &MsvcName) -> Option<String> {
    let mut out = String::new();
    for (i, c) in name.components.iter().enumerate() {
        if i > 0 {
            out.push_str("::");
        }
        let before = i.checked_sub(1).and_then(|j| name.components.get(j));
        component(&mut out, c, before)?;
    }
    Some(out)
}

/// Один компонент имени; `None` — вид, которого модуль не знает.
fn component(out: &mut String, c: &NameComponent, before: Option<&NameComponent>) -> Option<()> {
    match c {
        NameComponent::Identifier { name, template_arguments, .. } => {
            out.push_str(name);
            template_args(out, template_arguments.as_deref())?;
        }
        NameComponent::AnonymousNamespace { .. } => out.push_str("`anonymous namespace'"),
        NameComponent::LocalScope { scope, index, .. } => {
            out.push('`');
            out.push_str(&symbol_forms(scope)?.0);
            out.push_str(&format!("'::`{index}'"));
        }
        NameComponent::Operator { operator, template_arguments, .. } => {
            out.push_str(operator.spelling());
            template_args(out, template_arguments.as_deref())?;
        }
        NameComponent::LiteralOperator { suffix, template_arguments, .. } => {
            out.push_str("operator \"\" ");
            out.push_str(suffix);
            template_args(out, template_arguments.as_deref())?;
        }
        NameComponent::Constructor { template_arguments, .. }
        | NameComponent::Destructor { template_arguments, .. } => {
            if matches!(c, NameComponent::Destructor { .. }) {
                out.push('~');
            }
            if let Some(class) = before {
                component(out, class, None)?;
            }
            template_args(out, template_arguments.as_deref())?;
        }
        NameComponent::Conversion { template_arguments, .. } => {
            out.push_str("operator");
            template_args(out, template_arguments.as_deref())?;
            out.push(' ');
        }
        _ => return None,
    }
    Some(())
}

fn template_args(out: &mut String, args: Option<&[TemplateArgument]>) -> Option<()> {
    let Some(args) = args else { return Some(()) };
    out.push('<');
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        match arg {
            TemplateArgument::Type(ty) => out.push_str(&type_text(ty)),
            TemplateArgument::Integer { value, negative, .. } => {
                if *negative {
                    out.push('-');
                }
                out.push_str(&value.to_string());
            }
            TemplateArgument::Alias(name) => out.push_str(&name_text(name)?),
            TemplateArgument::Symbol { kind, symbol, offsets, .. } => {
                if !offsets.is_empty() {
                    out.push('{');
                } else if *kind == SymbolArgumentKind::Address {
                    out.push('&');
                }
                if let Some(symbol) = symbol {
                    out.push_str(&symbol_forms(symbol)?.0);
                    if !offsets.is_empty() {
                        out.push(',');
                    }
                }
                if !offsets.is_empty() {
                    let o: Vec<String> = offsets.iter().map(i64::to_string).collect();
                    out.push_str(&o.join(","));
                    out.push('}');
                }
            }
            _ => return None,
        }
    }
    out.push('>');
    Some(())
}

/// Тип в словах IDA: текст rdex без `class`/`struct`/… и с `uint`.
fn type_text(ty: &MsvcType) -> String {
    from_text(&ty.to_string())
}
