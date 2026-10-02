//! `cargo xtask split-verify --base <rev> --crate <path>` — проверка чистого
//! переноса кода между файлами (SPLIT, план `docs/superpowers/plans/2026-10-02-split.md` §3).
//!
//! Берёт все `.rs` крейта на ревизии `<rev>` (`git show`) и в рабочем
//! дереве, разбирает `syn` и сравнивает мультимножества элементов. Ключ —
//! (заголовок `impl` для методов, вид, имя, `#[cfg]` элемента и его `impl`);
//! значение — токены элемента (`to_token_stream().to_string()`: формат и
//! переносы rustfmt не влияют, доки — атрибуты `#[doc]` — сравниваются).
//! Путь модуля в ключ не входит: функция, перенесённая из `foo.rs` в
//! `foo/bar.rs`, и тест из встроенного `mod tests { }` в `foo/tests.rs` —
//! один и тот же элемент. Путь `include_str!`/`include_bytes!` сравнивается
//! разрешённым от файла (фикстура теста после выноса — та же).
//!
//! Видимость элемента нормализуется (перенос требует `pub(super)`), но
//! каждое её изменение печатается для ревью. `use`, `mod x;`, `#[path]` не
//! сравниваются. Доки модулей (`//!` файла и встроенного `mod`, `///` над
//! `mod`) сравниваются отдельно: пропавшая — ошибка, новая (одна-три строки
//! «что здесь» у нового файла) — печатается списком.
//!
//! Итог: `identical: N; visibility changed: […]; new module docs: […];
//! added: […]; removed: […]`; непустые `added`/`removed` — ненулевой код
//! выхода. Сборка не нужна.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, bail, ensure};
use proc_macro2::{Delimiter, Group, Literal, TokenStream, TokenTree};
use quote::ToTokens;
use syn::{Attribute, ImplItem, Item, Visibility};

use crate::corpus::repo_root;
use crate::size_guard;

/// Элемент крейта: где он, ключ, видимость и нормализованные токены.
#[derive(Debug, Clone)]
struct Entry {
    file: String,
    key: String,
    vis: String,
    value: String,
}

/// Итог сравнения двух версий крейта.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub identical: usize,
    /// `ключ: старая -> новая (файл -> файл)`.
    pub visibility: Vec<String>,
    /// Первая строка каждой новой доки модуля, с файлом.
    pub new_docs: Vec<String>,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

impl Report {
    pub fn is_pure_move(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }
}

/// Сравнение двух наборов исходников `(путь, текст)`.
pub fn compare(base: &[(String, String)], new: &[(String, String)]) -> anyhow::Result<Report> {
    let (base_items, base_docs) = collect_all(base)?;
    let (new_items, new_docs) = collect_all(new)?;
    let mut report = Report::default();

    let mut by_key: BTreeMap<&str, (Vec<&Entry>, Vec<&Entry>)> = BTreeMap::new();
    for e in &base_items {
        by_key.entry(&e.key).or_default().0.push(e);
    }
    for e in &new_items {
        by_key.entry(&e.key).or_default().1.push(e);
    }
    for (key, (olds, mut news)) in by_key {
        for old in olds {
            match news.iter().position(|n| n.value == old.value) {
                Some(i) => {
                    let n = news.swap_remove(i);
                    report.identical += 1;
                    if n.vis != old.vis {
                        report.visibility.push(format!(
                            "{key}: {} -> {} ({} -> {})",
                            vis_word(&old.vis),
                            vis_word(&n.vis),
                            old.file,
                            n.file
                        ));
                    }
                }
                None => report.removed.push(format!("{key} ({})", old.file)),
            }
        }
        report.added.extend(news.iter().map(|n| format!("{key} ({})", n.file)));
    }

    let mut docs: BTreeMap<&str, (Vec<&Doc>, Vec<&Doc>)> = BTreeMap::new();
    for d in &base_docs {
        docs.entry(&d.1).or_default().0.push(d);
    }
    for d in &new_docs {
        docs.entry(&d.1).or_default().1.push(d);
    }
    for (text, (olds, news)) in docs {
        let first = text.lines().next().unwrap_or_default().trim();
        for d in olds.iter().skip(news.len()) {
            report.removed.push(format!("module doc «{first}» ({})", d.0));
        }
        for d in news.iter().skip(olds.len()) {
            report.new_docs.push(format!("{}: «{first}»", d.0));
        }
    }
    Ok(report)
}

/// `pub (super)` (так печатает токены `proc-macro2`) → `pub(super)`.
fn vis_word(v: &str) -> String {
    if v.is_empty() {
        "private".to_owned()
    } else {
        v.replace("pub (", "pub(").replace(" :: ", "::")
    }
}

/// Дока модуля: `(файл, текст)`.
type Doc = (String, String);

type Collected = (Vec<Entry>, Vec<Doc>);

fn collect_all(files: &[(String, String)]) -> anyhow::Result<Collected> {
    let mut items = Vec::new();
    let mut docs = Vec::new();
    for (path, text) in files {
        let file = syn::parse_file(text).with_context(|| format!("parse {path}"))?;
        push_doc(&mut docs, path, &file.attrs, true);
        push_inner_attrs(&mut items, path, &file.attrs);
        collect(&mut items, &mut docs, path, &file.items);
    }
    Ok((items, docs))
}

/// Доки модуля из атрибутов `#[doc]` одного стиля: внутренние (`//!`) или
/// внешние (`///` над `mod`) — отдельными записями, потому что при выносе
/// встроенного `mod` в файл `///` остаётся на `mod x;`, а `//!` уходит в файл.
fn push_doc(docs: &mut Vec<Doc>, file: &str, attrs: &[Attribute], inner: bool) {
    let text = attrs
        .iter()
        .filter(|a| a.path().is_ident("doc"))
        .filter(|a| matches!(a.style, syn::AttrStyle::Inner(_)) == inner)
        .map(|a| match &a.meta {
            syn::Meta::NameValue(syn::MetaNameValue {
                value: syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(s), .. }),
                ..
            }) => s.value(),
            other => other.to_token_stream().to_string(),
        })
        .collect::<Vec<_>>()
        .join(
            "
",
        );
    if !text.is_empty() {
        docs.push((file.to_owned(), text));
    }
}

/// Внутренние атрибуты модуля, кроме доков (`#![allow(…)]`): элементы.
fn push_inner_attrs(items: &mut Vec<Entry>, file: &str, attrs: &[Attribute]) {
    for a in attrs
        .iter()
        .filter(|a| matches!(a.style, syn::AttrStyle::Inner(_)) && !a.path().is_ident("doc"))
    {
        let value = a.to_token_stream().to_string();
        items.push(Entry {
            file: file.to_owned(),
            key: format!("inner attr {value}"),
            vis: String::new(),
            value,
        });
    }
}

/// `#[cfg(…)]` элемента — в ключ, по порядку.
fn cfgs(attrs: &[Attribute]) -> Vec<String> {
    let mut out: Vec<String> = attrs
        .iter()
        .filter(|a| a.path().is_ident("cfg"))
        .map(|a| a.meta.to_token_stream().to_string())
        .collect();
    out.sort();
    out
}

fn key_of(kind: &str, scope: &str, name: &str, cfg: &[String]) -> String {
    let mut k = if scope.is_empty() {
        format!("{kind} {name}")
    } else {
        format!("{kind} <{scope}>::{name}")
    };
    if !cfg.is_empty() {
        k.push_str(&format!(" [{}]", cfg.join(", ")));
    }
    k
}

/// Токены элемента строкой, без следов rustfmt и места файла:
/// - путь `include_str!`/`include_bytes!`/`include!` отсчитывается от файла,
///   где стоит вызов, — он заменяется путём от корня репозитория: тест с
///   фикстурой, переехавший из `foo.rs` в `foo/tests.rs` (`"../x"` →
///   `"../../x"`), остаётся тем же элементом;
/// - висячая запятая списка (`f(a, b,)`, `<T,>`, `where T: X, {`)
///   опускается: rustfmt ставит её сам, когда после смены отступа строка
///   переносится. Запятая кортежа из одного элемента (`(x,)`) остаётся.
fn tokens(item: &impl ToTokens, file: &str) -> String {
    let dir = file.rsplit_once('/').map_or("", |(d, _)| d);
    normalize(item.to_token_stream(), dir, false).to_string()
}

/// Слова, после которых `( … )` — не список аргументов/параметров, а
/// выражение или образец (там `(x,)` — кортеж).
const NOT_A_CALLEE: &[&str] =
    &["let", "return", "in", "match", "if", "while", "for", "mut", "ref", "move", "else", "break"];

fn is_comma(t: &TokenTree) -> bool {
    matches!(t, TokenTree::Punct(p) if p.as_char() == ',')
}

/// `may_be_tuple` — группа `( … )` не после имени: одна висячая запятая в
/// ней делает кортеж и остаётся.
fn normalize(ts: TokenStream, dir: &str, may_be_tuple: bool) -> TokenStream {
    let mut out: Vec<TokenTree> = Vec::new();
    for tt in ts {
        let tt = match tt {
            TokenTree::Group(g) => {
                let after_include = matches!(
                    out.as_slice(),
                    [.., TokenTree::Ident(id), TokenTree::Punct(p)]
                        if p.as_char() == '!'
                            && ["include_str", "include_bytes", "include"]
                                .iter()
                                .any(|n| id == n)
                );
                let after_name = match out.last() {
                    Some(TokenTree::Ident(id)) => !NOT_A_CALLEE.iter().any(|k| id == k),
                    Some(TokenTree::Punct(p)) => p.as_char() == '>',
                    _ => false,
                };
                let inner = if after_include {
                    resolve_literal(g.stream(), dir)
                } else {
                    let tuple = g.delimiter() == Delimiter::Parenthesis && !after_name;
                    normalize(g.stream(), dir, tuple)
                };
                let mut ng = Group::new(g.delimiter(), inner);
                ng.set_span(g.span());
                TokenTree::Group(ng)
            }
            other => other,
        };
        out.push(tt);
    }
    let commas = out.iter().filter(|t| is_comma(t)).count();
    let mut seen_where = false;
    let mut kept = Vec::with_capacity(out.len());
    for (i, t) in out.iter().enumerate() {
        if matches!(t, TokenTree::Ident(id) if id == "where") {
            seen_where = true;
        }
        if is_comma(t) {
            let trailing = match out.get(i + 1) {
                None => !(may_be_tuple && commas == 1),
                Some(TokenTree::Punct(p)) => p.as_char() == '>',
                Some(TokenTree::Group(g)) => seen_where && g.delimiter() == Delimiter::Brace,
                Some(_) => false,
            };
            if trailing {
                continue;
            }
        }
        kept.push(t.clone());
    }
    kept.into_iter().collect()
}

/// Первый токен — строковый литерал пути: заменить путём от корня.
fn resolve_literal(ts: TokenStream, dir: &str) -> TokenStream {
    let mut it = ts.into_iter();
    let Some(first) = it.next() else { return TokenStream::new() };
    let first = match syn::parse2::<syn::LitStr>(first.clone().into()) {
        Ok(lit) => {
            let mut at: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
            let rel = lit.value();
            for seg in rel.split(['/', '\\']) {
                match seg {
                    "" | "." => {}
                    ".." => {
                        at.pop();
                    }
                    s => at.push(s),
                }
            }
            TokenTree::Literal(Literal::string(&at.join("/")))
        }
        Err(_) => first,
    };
    std::iter::once(first).chain(it).collect()
}

fn take_vis(vis: &mut Visibility) -> String {
    let s = vis.to_token_stream().to_string();
    *vis = Visibility::Inherited;
    s
}

fn collect(items: &mut Vec<Entry>, docs: &mut Vec<Doc>, file: &str, list: &[Item]) {
    for item in list {
        let mut it = item.clone();
        let (kind, name, vis) = match &mut it {
            Item::Use(_) | Item::ExternCrate(_) => continue,
            Item::Mod(m) => {
                // Доки модуля — отдельно; `#[cfg]`/`#[path]` у `mod` не
                // сравниваются (переезжают на объявление `mod x;`).
                push_doc(docs, file, &m.attrs, false);
                push_doc(docs, file, &m.attrs, true);
                if let Some((_, inner)) = &m.content {
                    push_inner_attrs(items, file, &m.attrs);
                    collect(items, docs, file, inner);
                }
                continue;
            }
            Item::Impl(imp) => {
                collect_impl(items, file, imp);
                continue;
            }
            Item::Fn(f) => ("fn", f.sig.ident.to_string(), take_vis(&mut f.vis)),
            Item::Struct(s) => ("struct", s.ident.to_string(), take_vis(&mut s.vis)),
            Item::Enum(e) => ("enum", e.ident.to_string(), take_vis(&mut e.vis)),
            Item::Union(u) => ("union", u.ident.to_string(), take_vis(&mut u.vis)),
            Item::Trait(t) => ("trait", t.ident.to_string(), take_vis(&mut t.vis)),
            Item::TraitAlias(t) => ("trait alias", t.ident.to_string(), take_vis(&mut t.vis)),
            Item::Type(t) => ("type", t.ident.to_string(), take_vis(&mut t.vis)),
            Item::Const(c) => ("const", c.ident.to_string(), take_vis(&mut c.vis)),
            Item::Static(s) => ("static", s.ident.to_string(), take_vis(&mut s.vis)),
            Item::Macro(m) => match &m.ident {
                Some(id) => ("macro_rules!", id.to_string(), String::new()),
                None => ("macro!", m.mac.path.to_token_stream().to_string(), String::new()),
            },
            Item::ForeignMod(f) => ("extern", f.abi.to_token_stream().to_string(), String::new()),
            other => ("item", other.to_token_stream().to_string(), String::new()),
        };
        items.push(Entry {
            file: file.to_owned(),
            key: key_of(kind, "", &name, &cfgs(item_attrs(item))),
            vis,
            value: tokens(&it, file),
        });
    }
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Fn(x) => &x.attrs,
        Item::Struct(x) => &x.attrs,
        Item::Enum(x) => &x.attrs,
        Item::Union(x) => &x.attrs,
        Item::Trait(x) => &x.attrs,
        Item::TraitAlias(x) => &x.attrs,
        Item::Type(x) => &x.attrs,
        Item::Const(x) => &x.attrs,
        Item::Static(x) => &x.attrs,
        Item::Macro(x) => &x.attrs,
        Item::ForeignMod(x) => &x.attrs,
        _ => &[],
    }
}

/// Методы `impl` — каждый отдельно (inherent-`impl` одного типа делится
/// между файлами); ключ — заголовок `impl` (обобщения, трейт, тип, `where`),
/// значение — прочие атрибуты `impl` и токены метода. Трейт-`impl` ещё и
/// сам по себе элемент (пустой `impl Send for X {}` тоже не теряется).
fn collect_impl(items: &mut Vec<Entry>, file: &str, imp: &mut syn::ItemImpl) {
    let body = std::mem::take(&mut imp.items);
    let cfg = cfgs(&imp.attrs);
    let impl_attrs: Vec<Attribute> = std::mem::take(&mut imp.attrs);
    let header = tokens(imp, file);
    let header = header.strip_suffix("{ }").unwrap_or(&header).trim().to_owned();
    let other_attrs: String = impl_attrs
        .iter()
        .filter(|a| !a.path().is_ident("cfg"))
        .map(|a| a.to_token_stream().to_string())
        .collect::<Vec<_>>()
        .join(" ");
    if imp.trait_.is_some() {
        items.push(Entry {
            file: file.to_owned(),
            key: key_of("impl", "", &header, &cfg),
            vis: String::new(),
            value: other_attrs.clone(),
        });
    }
    for mut m in body {
        let (kind, name, vis, attrs) = match &mut m {
            ImplItem::Fn(f) => {
                ("fn", f.sig.ident.to_string(), take_vis(&mut f.vis), f.attrs.clone())
            }
            ImplItem::Const(c) => {
                ("const", c.ident.to_string(), take_vis(&mut c.vis), c.attrs.clone())
            }
            ImplItem::Type(t) => {
                ("type", t.ident.to_string(), take_vis(&mut t.vis), t.attrs.clone())
            }
            ImplItem::Macro(x) => {
                ("macro!", x.mac.path.to_token_stream().to_string(), String::new(), x.attrs.clone())
            }
            other => ("item", other.to_token_stream().to_string(), String::new(), Vec::new()),
        };
        let mut key_cfg = cfgs(&attrs);
        key_cfg.extend(cfg.iter().cloned());
        key_cfg.sort();
        items.push(Entry {
            file: file.to_owned(),
            key: key_of(kind, &header, &name, &key_cfg),
            vis,
            value: format!("{other_attrs} {}", tokens(&m, file)),
        });
    }
}

/// `.rs` крейта `krate` (путь от корня с '/') на ревизии `rev`.
fn files_at(root: &Path, rev: &str, krate: &str) -> anyhow::Result<Vec<(String, String)>> {
    let out = Command::new("git")
        .current_dir(root)
        .args(["ls-tree", "-r", "--name-only", rev, "--", &format!("{krate}/")])
        .output()
        .context("run git ls-tree")?;
    ensure!(out.status.success(), "git ls-tree {rev}: {}", String::from_utf8_lossy(&out.stderr));
    let mut files = Vec::new();
    for path in String::from_utf8_lossy(&out.stdout).lines() {
        let skipped = path.split('/').any(|c| c == "target" || c.starts_with('.'));
        if skipped || !path.ends_with(".rs") {
            continue;
        }
        let show = Command::new("git")
            .current_dir(root)
            .args(["show", &format!("{rev}:{path}")])
            .output()
            .context("run git show")?;
        ensure!(show.status.success(), "git show {rev}:{path} failed");
        files.push((path.to_owned(), String::from_utf8_lossy(&show.stdout).into_owned()));
    }
    Ok(files)
}

/// `.rs` крейта в рабочем дереве.
fn files_now(root: &Path, krate: &str) -> anyhow::Result<Vec<(String, String)>> {
    let mut found = Vec::new();
    size_guard::walk(root, &root.join(krate), &mut found)?;
    found.sort();
    found
        .into_iter()
        .map(|(p, _)| {
            let text =
                std::fs::read_to_string(root.join(&p)).with_context(|| format!("read {p}"))?;
            Ok((p, text))
        })
        .collect()
}

fn print_list(title: &str, list: &[String]) {
    if list.is_empty() {
        println!("{title}: []");
    } else {
        println!("{title}: [");
        for l in list {
            println!("  {l}");
        }
        println!("]");
    }
}

/// `cargo xtask split-verify --base <rev> --crate <path>`.
pub fn split_verify(args: &[String]) -> anyhow::Result<()> {
    let (mut base, mut krate) = (None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--base" => base = it.next().cloned(),
            "--crate" => krate = it.next().cloned(),
            other => {
                bail!("unknown argument {other:?}; usage: split-verify --base <rev> --crate <path>")
            }
        }
    }
    let (Some(base), Some(krate)) = (base, krate) else {
        bail!("usage: cargo xtask split-verify --base <rev> --crate <path>");
    };
    let krate = krate.replace('\\', "/").trim_end_matches('/').to_owned();
    let root = repo_root();
    ensure!(root.join(&krate).is_dir(), "{krate}: no such directory under {}", root.display());
    let old = files_at(&root, &base, &krate)?;
    let new = files_now(&root, &krate)?;
    ensure!(!old.is_empty(), "{krate} has no .rs files at {base}");
    println!("{krate}: {} file(s) at {base}, {} in the working tree", old.len(), new.len());
    let r = compare(&old, &new)?;
    println!("identical: {}", r.identical);
    print_list("visibility changed", &r.visibility);
    print_list("new module docs", &r.new_docs);
    print_list("added", &r.added);
    print_list("removed", &r.removed);
    if !r.is_pure_move() {
        bail!("not a pure move: {} added, {} removed", r.added.len(), r.removed.len());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
