//! Классы и vtable (MCP-2, дизайн 2026-10-05 §7; формы, совместимые с CLS):
//! `classes`, `class`, `vtables` — факты rdex (RTTI трёх ABI и vtable без
//! RTTI, P2) одного модуля; `virtual_call` — кандидаты целей `call
//! [reg+N]` по `VirtualCallIndex` rdex. Статический тип получателя (`this`)
//! — стадия CLS: до неё получатель неизвестен, и ответ всегда открыт.
//! Ключ класса — `PersistableClassKey::key_bytes()` (hex), никогда индекс.

use std::collections::BTreeMap;

use rdex::facts::{Completeness, ProofStep, TypeInfo, VirtualTarget};

use super::args::{
    CandidateOut, ClassArgs, ClassDetailOut, ClassOut, ClassesArgs, ClassesOut, OpenReasonOut,
    SlotOut2, VirtualCallArgs, VirtualCallOut, VtableOut, VtablesOut,
};
use super::*;

/// Кандидатов `virtual_call` по умолчанию.
const CANDIDATES: usize = 64;

/// Слово из `Debug` варианта rdex: `SlotRunCut { .. }` → `slot_run_cut`.
fn snake(debug: &str) -> String {
    let head = debug.split(['{', '(', ' ']).next().unwrap_or(debug);
    let mut out = String::new();
    for (i, c) in head.chars().enumerate() {
        if c.is_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.extend(c.to_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// База модуля вопроса: у PE — образ; у дампа — `module` (имя файла или
/// база) обязателен.
fn module_base(image: &vect_image::Image, module: Option<&str>) -> Result<u64, McpError> {
    if image.dump_meta().is_none() {
        return Ok(image.base());
    }
    let Some(m) = module.map(str::trim).filter(|m| !m.is_empty()) else {
        return Err(invalid(
            "a minidump has many modules: pass `module` (its file name or base, see `modules`)",
        ));
    };
    let number = m
        .strip_prefix("0x")
        .map_or_else(|| m.parse::<u64>().ok(), |h| u64::from_str_radix(h, 16).ok());
    image
        .modules()
        .iter()
        .find(|x| {
            Some(x.base) == number
                || x.name.eq_ignore_ascii_case(m)
                || x.name.rsplit(['\\', '/']).next().is_some_and(|n| n.eq_ignore_ascii_case(m))
        })
        .map(|x| x.base)
        .ok_or_else(|| invalid(format!("no module {m:?} in this minidump (see `modules`)")))
}

/// Ключ класса или его отказ.
fn key_of(rtti: Option<&str>, member: Option<&str>) -> (Option<String>, Option<String>) {
    match vect_db::class_key_hex(rtti, member) {
        Ok(k) => (Some(k), None),
        Err(e) => (None, Some(e)),
    }
}

/// Классы модуля: RTTI и P2, сливая одноимённые.
fn classes_of(types: &TypeInfo) -> Vec<ClassOut> {
    let vt_va: Vec<u64> = types.vtables.iter().map(|v| v.va).collect();
    let mut keys: Vec<String> = Vec::with_capacity(types.classes.len());
    let mut out: Vec<ClassOut> = types
        .classes
        .iter()
        .map(|c| {
            let (class_key, key_refusal) = key_of(Some(&c.raw_name), None);
            keys.push(class_key.clone().unwrap_or_else(|| c.name.clone()));
            ClassOut {
                class_key,
                key_refusal,
                name: c.name.clone(),
                raw_name: Some(c.raw_name.clone()),
                tier: "proven".to_owned(),
                source: "rtti".to_owned(),
                abi: Some(snake(&format!("{:?}", c.abi))),
                vtables: c
                    .vtables
                    .iter()
                    .filter_map(|id| vt_va.get(id.0 as usize).copied())
                    .collect(),
                bases: Vec::new(),
                derived: types.hierarchy.derived_of(c.id).len(),
            }
        })
        .collect();
    for (c, out) in types.classes.iter().zip(out.iter_mut()) {
        out.bases = c.bases.iter().filter_map(|b| keys.get(b.base.0 as usize).cloned()).collect();
    }
    let mut by_name: BTreeMap<String, usize> =
        out.iter().enumerate().map(|(i, c)| (c.name.clone(), i)).collect();
    for v in &types.rttiless {
        for name in &v.classes {
            let i = *by_name.entry(name.clone()).or_insert_with(|| {
                let (class_key, key_refusal) = key_of(None, v.symbols.first().map(String::as_str));
                out.push(ClassOut {
                    class_key,
                    key_refusal,
                    name: name.clone(),
                    raw_name: None,
                    tier: v.tier.name().to_owned(),
                    source: "rttiless".to_owned(),
                    abi: None,
                    vtables: Vec::new(),
                    bases: Vec::new(),
                    derived: 0,
                });
                out.len() - 1
            });
            let c = &mut out[i];
            if !c.vtables.contains(&v.va) {
                c.vtables.push(v.va);
            }
            if c.source == "rtti" {
                c.source = "rtti+rttiless".to_owned();
            }
        }
    }
    out
}

fn tier_rank(t: &str) -> u8 {
    match t {
        "proven" => 3,
        "inferred" => 2,
        "candidate" => 1,
        _ => 0,
    }
}

/// Предложения доказательства rdex.
fn proof_text(steps: &[ProofStep]) -> Vec<String> {
    steps.iter().map(ToString::to_string).collect()
}

fn class_lines(text: &mut String, c: &ClassOut) {
    let vt: Vec<String> = c.vtables.iter().map(|v| format!("{v:#x}")).collect();
    let _ = writeln!(text, "  {}  [{} {}]  vtables {}", c.name, c.source, c.tier, vt.join(","));
}

/// Кандидат rdex для ответа.
fn candidate(types: &TypeInfo, t: &VirtualTarget) -> CandidateOut {
    let class = types.try_class(t.class);
    CandidateOut {
        target: t.target,
        slot_value: t.slot_value,
        class_key: class.and_then(|c| vect_db::class_key_hex(Some(&c.raw_name), None).ok()),
        class: class.map(|c| c.name.clone()).unwrap_or_default(),
        vtable: types.vtables.get(t.vtable.0 as usize).map_or(0, |v| v.va),
        index: t.index,
        slot_kind: snake(&format!("{:?}", t.kind)),
        tier: t.tier.name().to_owned(),
        abstract_vtable: t.abstract_vtable,
        proof: proof_text(&t.proof),
    }
}

impl VectServer {
    /// Типы модуля `module` образа на снимке; `Ok(None)` — rdex типов не дал.
    async fn with_types<T: Send + 'static>(
        &self,
        image: &str,
        module: Option<&str>,
        ct: CancellationToken,
        f: impl Fn(&Database, ImageInput, u64, &TypeInfo) -> T + Send + Sync + 'static,
    ) -> Result<(Arc<ImageSlot>, u64, Option<T>), McpError> {
        let slot = self.slot(image)?;
        let base = module_base(slot.image(), module)?;
        let got = slot
            .with_db(ct, move |db, img| {
                let m = vect_db::ModuleBase::new(db, base);
                vect_db::module_types(db, img, m).as_deref().map(|t| f(db, img, base, t))
            })
            .await
            .map_err(read_failed)?;
        Ok((slot, base, got))
    }
}

#[tool_router(router = classes_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "classes",
        description = "Классы модуля по фактам rdex: RTTI (ярус `proven`) и vtable без RTTI (P2, `proven`/`inferred`) — ключ класса (hex `key_bytes`), имя, источник, ABI, vtable, прямые базы, число наследников. Фильтры `filter`, `source`, `tier_min`; у дампа — `module`. `coverage` — какие анализы прошли: поля, которых нет (размер, ctor/dtor), — стадия CLS. Страницами.",
        output_schema = schema_for_type::<ClassesOut>()
    )]
    async fn classes(
        &self,
        Parameters(ClassesArgs { image, module, filter, source, tier_min, cursor, limit }): Parameters<
            ClassesArgs,
        >,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let limit = page_limit(limit)?;
        let source = source.unwrap_or_else(|| "any".to_owned());
        if !matches!(source.as_str(), "rtti" | "rttiless" | "any") {
            return Err(invalid(format!(
                "source {source:?}: expected `rtti`, `rttiless` or `any`"
            )));
        }
        let min = tier_min.as_deref().map_or(0, tier_rank);
        if tier_min.is_some() && min == 0 {
            return Err(invalid("tier_min: expected `proven`, `inferred` or `candidate`"));
        }
        let (slot, base, got) = self
            .with_types(&image, module.as_deref(), ctx.ct, |_, _, _, t| {
                let abi: Vec<String> =
                    t.abi_seen.iter().map(|a| snake(&format!("{a:?}"))).collect();
                (classes_of(t), abi)
            })
            .await?;
        let (mut all, abi_seen) = got.unwrap_or_default();
        let needle = filter.as_ref().map(|f| f.to_lowercase());
        all.retain(|c| {
            needle.as_ref().is_none_or(|n| c.name.to_lowercase().contains(n.as_str()))
                && (source == "any" || c.source.split('+').any(|s| s == source))
                && tier_rank(&c.tier) >= min
        });
        let key = format!("m={base:#x};f={filter:?};s={source};t={tier_min:?}");
        let scope = scope_of("classes", slot.id(), &key);
        let (items, next_cursor) =
            cursor::page(&all, cursor.as_deref(), &scope, limit, slot.version())
                .map_err(invalid)?;
        let mut text = format!("{}: module {base:#x}: {} classes\n", slot.path, all.len());
        for c in &items {
            class_lines(&mut text, c);
        }
        let out = ClassesOut {
            module: base,
            items,
            total: all.len(),
            next_cursor,
            coverage: vec!["rtti".to_owned(), "p2".to_owned()],
            abi_seen,
        };
        both(text, &out)
    }

    #[tool(
        name = "class",
        description = "Один класс модуля по `class_key` (из `classes`) или точному `name`: поля `classes`, слоты его vtable (адрес, цель, имя цели, вид слота), цепочка доказательства rdex (предложения), прямые наследники. У дампа — `module`.",
        output_schema = schema_for_type::<ClassDetailOut>()
    )]
    async fn class(
        &self,
        Parameters(ClassArgs { image, class_key, name, module }): Parameters<ClassArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        if class_key.is_none() && name.is_none() {
            return Err(invalid("pass `class_key` or `name`"));
        }
        let want_key = class_key.clone();
        let want_name = name.clone();
        let overlay = {
            let slot = self.slot(&image)?;
            self.overlay_of(&slot).await?.unwrap_or_default()
        };
        let (slot, base, got) = self
            .with_types(&image, module.as_deref(), ctx.ct, move |db, img, _, t| {
                let all = classes_of(t);
                let i = all.iter().position(|c| {
                    want_key.as_ref().is_some_and(|k| c.class_key.as_deref() == Some(k.as_str()))
                        || want_name.as_ref().is_some_and(|n| c.name == *n)
                })?;
                let class = all[i].clone();
                let width: u64 = if t.is_64_bit { 8 } else { 4 };
                let mut slots = Vec::new();
                let mut proof = Vec::new();
                let mut derived = Vec::new();
                if let Some(rc) = t.classes.get(i).filter(|c| c.name == class.name) {
                    for id in &rc.vtables {
                        let Some(v) = t.vtables.get(id.0 as usize) else { continue };
                        for (k, s) in v.slots.iter().enumerate() {
                            slots.push((v.va, k, s.va, format!("{:?}", s.kind), s.symbol.clone()));
                        }
                    }
                    proof.push(format!(
                        "RTTI type descriptor {:#x} `{}` names the class",
                        rc.type_descriptor_va, rc.raw_name
                    ));
                    derived = t
                        .hierarchy
                        .derived_of(rc.id)
                        .iter()
                        .filter_map(|d| all.get(d.0 as usize))
                        .map(|d| d.class_key.clone().unwrap_or_else(|| d.name.clone()))
                        .collect();
                }
                for v in t.rttiless.iter().filter(|v| v.classes.contains(&class.name)) {
                    for (k, s) in v.slots.iter().enumerate() {
                        slots.push((v.va, k, s.va, format!("{:?}", s.kind), s.symbol.clone()));
                    }
                    proof.extend(proof_text(&v.proof));
                }
                let (found, _) = listed(db, img, "");
                let targets: Vec<u64> = slots.iter().map(|s| s.2).collect();
                let names = vect_db::FoldedNames::new(db, img, found, &overlay).of(&targets);
                let slots = slots
                    .into_iter()
                    .map(|(vt, k, target, kind, symbol)| SlotOut2 {
                        vtable: vt,
                        index: k,
                        addr: vt + k as u64 * width,
                        target,
                        name: names.get(&target).cloned(),
                        slot_kind: snake(&kind),
                        symbol,
                    })
                    .collect();
                Some(ClassDetailOut { module: 0, class, slots, proof, derived })
            })
            .await?;
        let Some(mut out) = got.flatten() else {
            let what = class_key.or(name).unwrap_or_default();
            return Ok(refused(format!(
                "no class {what:?} in module {base:#x} of {} (see `classes`)",
                slot.path
            )));
        };
        out.module = base;
        let mut text = format!("{}: module {base:#x}\n", slot.path);
        class_lines(&mut text, &out.class);
        for s in &out.slots {
            let _ = writeln!(
                text,
                "    [{}] {:#x} -> {:#x} {} ({})",
                s.index,
                s.addr,
                s.target,
                s.name.as_deref().unwrap_or(""),
                s.slot_kind
            );
        }
        for p in &out.proof {
            let _ = writeln!(text, "    proof: {p}");
        }
        both(text, &out)
    }

    #[tool(
        name = "vtables",
        description = "vtable модуля как факты rdex, в том числе без класса: адрес, источник (`rtti` / `rttiless` P2), ярус, классы, символы `??_7`, число слотов, почему кончились слоты (`not_read` — страницы нет в дампе), секция; `diagnostics` — что rdex сказал о типах модуля. У дампа — `module`. Страницами.",
        output_schema = schema_for_type::<VtablesOut>()
    )]
    async fn vtables(
        &self,
        Parameters(ClassesArgs { image, module, cursor, limit, .. }): Parameters<ClassesArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let limit = page_limit(limit)?;
        let (slot, base, got) = self
            .with_types(&image, module.as_deref(), ctx.ct.clone(), |_, _, _, t| {
                let mut all: Vec<VtableOut> = t
                    .vtables
                    .iter()
                    .map(|v| VtableOut {
                        addr: v.va,
                        source: "rtti".to_owned(),
                        tier: "proven".to_owned(),
                        classes: v
                            .class
                            .and_then(|c| t.try_class(c))
                            .map(|c| vec![c.name.clone()])
                            .unwrap_or_default(),
                        symbols: v.symbol.clone().into_iter().collect(),
                        slots: v.slots.len(),
                        ended_by: snake(&format!("{:?}", v.ended_by)),
                        section: v.section.clone(),
                    })
                    .collect();
                all.extend(t.rttiless.iter().map(|v| VtableOut {
                    addr: v.va,
                    source: "rttiless".to_owned(),
                    tier: v.tier.name().to_owned(),
                    classes: v.classes.clone(),
                    symbols: v.symbols.clone(),
                    slots: v.slots.len(),
                    ended_by: snake(&format!("{:?}", v.ended_by)),
                    section: v.section.clone(),
                }));
                all.sort_by_key(|v| v.addr);
                all
            })
            .await?;
        let all = got.unwrap_or_default();
        // F22: что rdex сказал о типах модуля (`PE0046` о непрочитанной
        // странице — там слоты кончились, `not_read`; отказ целиком) —
        // у дампа это единственный путь к этим строкам из MCP.
        let diagnostics = slot
            .with_db(ctx.ct.clone(), move |db, img| {
                let m = vect_db::ModuleBase::new(db, base);
                vect_db::module_types_answer(db, img, m).diagnostics.clone()
            })
            .await
            .map_err(read_failed)?;
        let scope = scope_of("vtables", slot.id(), &format!("m={base:#x}"));
        let (items, next_cursor) =
            cursor::page(&all, cursor.as_deref(), &scope, limit, slot.version())
                .map_err(invalid)?;
        let mut text = format!("{}: module {base:#x}: {} vtables\n", slot.path, all.len());
        for v in &items {
            let _ = writeln!(
                text,
                "  {:#x}  [{} {}]  {} slots  {}",
                v.addr,
                v.source,
                v.tier,
                v.slots,
                v.classes.join(", ")
            );
        }
        for d in &diagnostics {
            let _ = writeln!(text, "  diagnostic: {d}");
        }
        both(text, &VtablesOut { module: base, items, total: all.len(), next_cursor, diagnostics })
    }

    #[tool(
        name = "virtual_call",
        description = "Куда может вести виртуальный вызов `call [reg+N]` по адресу `addr`: кандидаты rdex (цель после thunk'а, класс и его ключ, vtable, вид слота, ярус, доказательство) и `completeness` (`closed` / `open` с причинами-кодами). Тип `this` до стадии CLS неизвестен — получатель `unknown`, ответ открыт.",
        output_schema = schema_for_type::<VirtualCallOut>()
    )]
    async fn virtual_call(
        &self,
        Parameters(VirtualCallArgs { image, addr, limit }): Parameters<VirtualCallArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let limit = limit.unwrap_or(CANDIDATES).clamp(1, 1000);
        let slot = self.slot(&image)?;
        let index = match vect_db::virtual_slot(slot.image(), addr) {
            Ok(i) => i,
            Err(text) => return Ok(refused(text)),
        };
        let module = vect_db::module_base_of(slot.image(), addr);
        let Some(base) = module else {
            return Ok(refused(format!("{addr:#x} is not in a module of {}", slot.path)));
        };
        let (slot, _, got) = self
            .with_types(&image, Some(&format!("{base:#x}")), ctx.ct, move |_, _, _, t| {
                let answer = vect_db::virtual_call(t, index, limit);
                let reasons: Vec<OpenReasonOut> = answer
                    .completeness
                    .reasons()
                    .iter()
                    .map(|r| OpenReasonOut { code: snake(&format!("{r:?}")), text: r.to_string() })
                    .collect();
                VirtualCallOut {
                    addr,
                    slot: index,
                    completeness: match answer.completeness {
                        Completeness::Closed => "closed".to_owned(),
                        _ => "open".to_owned(),
                    },
                    reasons,
                    candidates: answer.candidates.iter().map(|c| candidate(t, c)).collect(),
                    targets: answer.targets(),
                }
            })
            .await?;
        let Some(out) = got else {
            return Ok(refused(format!(
                "rdex recovered no types for the module at {base:#x} of {}: no vtables to read",
                slot.path
            )));
        };
        let mut text = format!(
            "{}: {addr:#x} calls slot {} — {} ({} candidates)\n",
            slot.path,
            out.slot,
            out.completeness,
            out.candidates.len()
        );
        for r in &out.reasons {
            let _ = writeln!(text, "  open: {} — {}", r.code, r.text);
        }
        for c in &out.candidates {
            let target = c.target.map_or_else(|| "-".to_owned(), |t| format!("{t:#x}"));
            let _ = writeln!(text, "  {target}  {} [{}] {}", c.class, c.tier, c.slot_kind);
        }
        both(text, &out)
    }
}
