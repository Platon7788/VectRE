//! Строки и ссылки на данные (MCP-2, дизайн §6.3 — форма; детектор —
//! сегодняшний `vect_db::strings`, его правильность — STR-1/2):
//! `strings` с фильтрами (вид, кодировка, regex, подстрока, длина,
//! секция, есть ли ссылки, уверенность) и явными полями кодировки,
//! терминатора и длины; `string_xrefs` — кто ссылается на адрес; `xrefs` с
//! `kind=data|all` — ссылки на данные рядом с кодовыми.

use regex::RegexBuilder;

use super::args::{
    DataXrefOut, StringOut, StringXrefsArgs, StringXrefsOut, StringsArgs, StringsOut, XrefsArgs,
};
use super::*;
use vect_db::{DataRef, DataRefKind, StringKind};

/// Предел скомпилированного выражения `regex` (байт): враждебный шаблон —
/// отказ аргумента, а не память сервера.
const REGEX_SIZE: usize = 1 << 20;

/// Вид строки в ответе. `utf16` — UTF-16LE, имя прежнее (до STR-1 других
/// UTF-16 не было): подключённые агенты фильтруют по нему.
fn kind_word(k: StringKind) -> &'static str {
    match k {
        StringKind::Ascii => "ascii",
        StringKind::Utf8 => "utf8",
        StringKind::Utf16Le => "utf16",
        StringKind::Utf16Be => "utf16be",
        StringKind::Utf32Le => "utf32",
        _ => "other",
    }
}

fn encoding_word(k: StringKind) -> &'static str {
    match k {
        StringKind::Ascii => "ascii",
        StringKind::Utf8 => "utf-8",
        StringKind::Utf16Le => "utf-16le",
        StringKind::Utf16Be => "utf-16be",
        StringKind::Utf32Le => "utf-32le",
        _ => "other",
    }
}

fn ref_kind(k: DataRefKind) -> &'static str {
    match k {
        DataRefKind::Offset => "offset",
        DataRefKind::Access => "access",
        DataRefKind::Pointer => "pointer",
        DataRefKind::Rva => "rva",
    }
}

/// Ссылка `r` для ответа; функция — ближайшее начало из `found` не выше
/// `from` у инструкций.
pub(crate) fn data_xref(r: &DataRef, found: &[u64]) -> DataXrefOut {
    let in_code = matches!(r.kind, DataRefKind::Offset | DataRefKind::Access);
    let function = in_code
        .then(|| found.partition_point(|&a| a <= r.from).checked_sub(1).map(|i| found[i]))
        .flatten();
    DataXrefOut {
        from: r.from,
        to: r.to,
        kind: ref_kind(r.kind).to_owned(),
        size: r.size,
        function,
    }
}

/// Строки текста ссылок на данные.
fn data_lines(text: &mut String, title: &str, refs: &[DataXrefOut]) {
    let _ = writeln!(text, "{title}: {}", refs.len());
    for r in refs {
        let at = r.function.map(|f| format!(" in {f:#x}")).unwrap_or_default();
        let _ = writeln!(text, "  {:#x} -> {:#x}  {}:{}{at}", r.from, r.to, r.kind, r.size);
    }
}

/// Проверенные фильтры `strings`.
struct Filters {
    min_len: usize,
    kinds: Option<Vec<String>>,
    encodings: Option<Vec<String>>,
    regex: Option<regex::Regex>,
    contains: Option<String>,
    section: Option<String>,
    has_xrefs: Option<bool>,
    with_xrefs: bool,
    /// STR-2: строки по ссылке (`sources` с `reference`).
    by_ref: bool,
    /// Строки скана (`sources` со `scan`).
    scan: bool,
}

impl Filters {
    fn of(a: &StringsArgs) -> Result<Self, McpError> {
        let words = |list: &Option<Vec<String>>, known: &[&str], what: &str| {
            if let Some(l) = list
                && let Some(bad) = l.iter().find(|w| !known.contains(&w.as_str()))
            {
                return Err(invalid(format!("{what} {bad:?}: expected one of {known:?}")));
            }
            Ok(list.clone())
        };
        let regex = a
            .regex
            .as_deref()
            .map(|r| {
                RegexBuilder::new(r)
                    .size_limit(REGEX_SIZE)
                    .dfa_size_limit(REGEX_SIZE)
                    .build()
                    .map_err(|e| invalid(format!("regex: {e}")))
            })
            .transpose()?;
        if let Some(c) = &a.confidence_min
            && !matches!(c.as_str(), "detected" | "inferred")
        {
            return Err(invalid(format!(
                "confidence_min {c:?}: expected `detected` or `inferred`"
            )));
        }
        let sources = words(&a.sources, &["scan", "reference"], "source")?;
        Ok(Self {
            min_len: a.min_len.unwrap_or(DEFAULT_MIN_LEN),
            kinds: words(&a.kinds, &["ascii", "utf8", "utf16", "utf16be", "utf32"], "kind")?,
            encodings: words(
                &a.encodings,
                &["ascii", "utf-8", "utf-16le", "utf-16be", "utf-32le"],
                "encoding",
            )?,
            regex,
            contains: a.contains.as_ref().map(|c| c.to_lowercase()),
            section: a.section.as_ref().map(|s| s.to_lowercase()),
            has_xrefs: a.has_xrefs,
            with_xrefs: a.with_xrefs.unwrap_or(false) || a.has_xrefs.is_some(),
            by_ref: sources.as_ref().is_none_or(|s| s.iter().any(|w| w == "reference")),
            scan: sources.as_ref().is_none_or(|s| s.iter().any(|w| w == "scan")),
        })
    }

    /// Ключ курсора: всё, что меняет список (без фильтров — `min_len=N`, как
    /// до MCP-2).
    fn key(&self, a: &StringsArgs) -> String {
        let mut key = format!("min_len={}", self.min_len);
        let mut add = |name: &str, v: Option<String>| {
            if let Some(v) = v {
                key.push_str(&format!(";{name}={v}"));
            }
        };
        add("kinds", a.kinds.as_ref().map(|k| k.join(",")));
        add("encodings", a.encodings.as_ref().map(|k| k.join(",")));
        add("regex", a.regex.clone());
        add("contains", a.contains.clone());
        add("section", a.section.clone());
        add("has_xrefs", a.has_xrefs.map(|b| b.to_string()));
        add("with_xrefs", a.with_xrefs.map(|b| b.to_string()));
        add("confidence_min", a.confidence_min.clone());
        add("sources", a.sources.as_ref().map(|k| k.join(",")));
        key
    }

    fn fits(&self, s: &vect_db::FoundString, section: &str) -> bool {
        s.text.chars().count() >= self.min_len
            && self.kinds.as_ref().is_none_or(|k| k.iter().any(|w| w == kind_word(s.kind)))
            && self.encodings.as_ref().is_none_or(|e| e.iter().any(|w| w == encoding_word(s.kind)))
            && self.regex.as_ref().is_none_or(|r| r.is_match(&s.text))
            && self.contains.as_ref().is_none_or(|c| s.text.to_lowercase().contains(c.as_str()))
            && self.section.as_ref().is_none_or(|w| section.to_lowercase() == *w)
    }
}

/// Секция адреса (у дампа — модуль региона).
fn section_of(image: &vect_image::Image, addr: u64) -> String {
    image.sections().iter().find(|s| s.contains(addr)).map(|s| s.name.clone()).unwrap_or_default()
}

/// Строка ответа: длины, терминатор, секция.
fn string_out(
    image: &vect_image::Image,
    s: &vect_db::FoundString,
    by_ref: bool,
    xrefs: Option<usize>,
) -> StringOut {
    let chars = s.text.chars().count();
    let unit = s.kind.unit() as usize;
    let len_bytes = s.bytes as usize;
    let terminated = image
        .bytes_at(s.addr.saturating_add(len_bytes as u64), unit)
        .is_some_and(|b| b.iter().all(|&x| x == 0));
    StringOut {
        addr: s.addr,
        kind: kind_word(s.kind).to_owned(),
        text: s.text.clone(),
        section: section_of(image, s.addr),
        encoding: encoding_word(s.kind).to_owned(),
        found_by: if by_ref { "reference" } else { "scan" }.to_owned(),
        codepage: None,
        encoding_confidence: "detected".to_owned(),
        len_bytes,
        len_chars: chars,
        terminated,
        xrefs,
        alt: Vec::new(),
    }
}

impl VectServer {
    /// `xrefs` с `kind` = `data` / `all`: кодовая часть (если `addr` —
    /// функция) и ссылки на данные: на `addr` и, у функции, — её.
    pub(super) async fn read_xrefs_with_data(
        &self,
        image: &str,
        addr: u64,
        code: bool,
        ct: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(image)?;
        let path = slot.path.clone();
        let is_function = {
            let p = path.clone();
            slot.with_db(ct.clone(), move |db, img| listed(db, img, &p).0.contains(&addr))
                .await
                .map_err(read_failed)?
        };
        let mut result = if code && is_function {
            self.read_xrefs(image, addr, ct.clone()).await?
        } else {
            let empty =
                XrefsOut { addr, from: Vec::new(), to: Vec::new(), data_from: None, data_to: None };
            both(format!("{addr:#x}: code xrefs: none (not a function)\n"), &empty)?
        };
        if result.is_error == Some(true) {
            return Ok(result);
        }
        let (into, out_of) = slot
            .with_db(ct, move |db, img| {
                let (found, _) = listed(db, img, &path);
                let refs = vect_db::data_refs(db, img);
                let into: Vec<DataXrefOut> =
                    refs.to(addr).iter().map(|r| data_xref(r, found)).collect();
                let out_of: Option<Vec<DataXrefOut>> = is_function.then(|| {
                    let f = vect_db::queries::Function::new(db, addr);
                    vect_db::function_data_refs(db, img, f)
                        .iter()
                        .map(|r| data_xref(r, found))
                        .collect()
                });
                (into, out_of)
            })
            .await
            .map_err(read_failed)?;
        let mut text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .unwrap_or_default();
        data_lines(&mut text, &format!("data refs to {addr:#x}"), &into);
        if let Some(o) = &out_of {
            data_lines(&mut text, &format!("data refs of {addr:#x}"), o);
        }
        if let Some(serde_json::Value::Object(map)) = result.structured_content.as_mut() {
            map.insert("data_from".into(), serde_json::to_value(&into).unwrap_or_default());
            if let Some(o) = &out_of {
                map.insert("data_to".into(), serde_json::to_value(o).unwrap_or_default());
            }
        }
        result.content = vec![ContentBlock::text(text)];
        Ok(result)
    }
}

#[tool_router(router = strings_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "strings",
        description = "Строки образа по адресу, страницами: вид и кодировка явно, длины, терминатор, секция, `found_by`; фильтры `kinds`, `encodings`, `regex`, `contains`, `min_len` (по умолчанию 5), `section`, `has_xrefs`, `sources` (`scan` — скан вне кода, сразу; `reference` — по ссылке кода или слота: короткие, в коде, иероглифы без каны, нужен поиск функций; по умолчанию оба); `with_xrefs` — число ссылок кода. Виды / кодировки: `ascii`, `utf8` / `utf-8`, `utf16` / `utf-16le`, `utf16be` / `utf-16be`, `utf32` / `utf-32le`.",
        output_schema = schema_for_type::<StringsOut>()
    )]
    async fn strings(
        &self,
        Parameters(args): Parameters<StringsArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&args.image)?;
        let limit = page_limit(args.limit)?;
        let filters = Filters::of(&args)?;
        let key = filters.key(&args);
        let path = slot.path.clone();
        let versioned = slot.clone();
        let cursor = args.cursor.clone();
        let min_len = filters.min_len;
        let (items, total, next_cursor) = slot
            .with_db(ctx.ct, move |db, img| {
                let version = versioned.version();
                let image = img.parsed(db);
                let found_refs = filters.with_xrefs.then(|| vect_db::data_refs(db, img));
                let count = |addr: u64| found_refs.as_ref().map(|r| r.to(addr).len());
                // Сначала отбор ссылок, потом копии страницы: список строк
                // образа (сотни тысяч у дампа) на страницу не копируется.
                // STR-2: с `reference` — строки окна после анализа (нужен
                // поиск функций); только `scan` — сразу.
                let list: Vec<(&vect_db::FoundString, bool)> = if filters.by_ref {
                    vect_db::strings_with_refs(db, img).iter().map(|(s, r)| (s, *r)).collect()
                } else {
                    vect_db::strings(db, img).iter().map(|s| (s, false)).collect()
                };
                let all: Vec<(&vect_db::FoundString, bool)> = list
                    .into_iter()
                    .filter(|&(_, r)| if r { filters.by_ref } else { filters.scan })
                    .filter(|(s, _)| filters.fits(s, &section_of(image, s.addr)))
                    .filter(|(s, _)| {
                        filters
                            .has_xrefs
                            .is_none_or(|want| (count(s.addr).unwrap_or(0) > 0) == want)
                    })
                    .collect();
                let scope = scope_of("strings", versioned.id(), &key);
                cursor::page(&all, cursor.as_deref(), &scope, limit, version).map(|(page, next)| {
                    let items: Vec<StringOut> = page
                        .into_iter()
                        .map(|(s, r)| string_out(image, s, r, count(s.addr)))
                        .collect();
                    (items, all.len(), next)
                })
            })
            .await
            .map_err(read_failed)?
            .map_err(invalid)?;
        let mut text = format!("{path}: {total} strings of {min_len}+ characters\n");
        for s in &items {
            let _ = writeln!(text, "  {:#018x}  {:<5}  {}", s.addr, s.kind, s.text);
        }
        both(text, &StringsOut { items, total, next_cursor })
    }

    #[tool(
        name = "string_xrefs",
        description = "Кто ссылается на строку (или любые данные) по адресу `addr`: инструкции (`offset` — адрес как значение, `access` — обращение) с ближайшим началом функции, слоты-указатели (`pointer`) и поля-RVA (`rva`). Считает ссылки всех функций образа (первый вызов на большом образе — долгий).",
        output_schema = schema_for_type::<StringXrefsOut>()
    )]
    async fn string_xrefs(
        &self,
        Parameters(StringXrefsArgs { image, addr }): Parameters<StringXrefsArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        if slot.image().bytes_from(addr, 1).is_none() {
            return Ok(refused(format!("{addr:#x} is not in {path}")));
        }
        let p = path.clone();
        let out = slot
            .with_db(ctx.ct, move |db, img| {
                let (found, _) = listed(db, img, &p);
                let strings = vect_db::strings_with_refs(db, img);
                let i = strings.partition_point(|(s, _)| s.addr < addr);
                let string =
                    strings.get(i).filter(|(s, _)| s.addr == addr).map(|(s, _)| s.text.clone());
                let refs = vect_db::data_refs(db, img)
                    .to(addr)
                    .iter()
                    .map(|r| data_xref(r, found))
                    .collect();
                StringXrefsOut { addr, string, refs }
            })
            .await
            .map_err(read_failed)?;
        let mut text = format!("{path}: {addr:#x}");
        if let Some(s) = &out.string {
            let _ = write!(text, " {s:?}");
        }
        text.push('\n');
        data_lines(&mut text, "refs", &out.refs);
        both(text, &out)
    }

    #[tool(
        name = "xrefs",
        description = "Ссылки: `kind=code` (по умолчанию) — кто зовёт функцию `addr` и кого зовёт она (`from` / `to`, имена с overlay проекта; текст — как `vectre xrefs --project`); `kind=data` — ссылки на данные: кто ссылается на `addr` (`data_from`), у функции — и на что ссылается она (`data_to`); `all` — оба. Для `data` `addr` не обязан быть функцией.",
        output_schema = schema_for_type::<XrefsOut>()
    )]
    async fn xrefs(
        &self,
        Parameters(XrefsArgs { image, addr, kind }): Parameters<XrefsArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        match kind.as_deref().unwrap_or("code") {
            "code" => self.read_xrefs(&image, addr, ctx.ct).await,
            "data" => self.read_xrefs_with_data(&image, addr, false, ctx.ct).await,
            "all" => self.read_xrefs_with_data(&image, addr, true, ctx.ct).await,
            other => Err(invalid(format!("kind {other:?}: expected `code`, `data` or `all`"))),
        }
    }
}
