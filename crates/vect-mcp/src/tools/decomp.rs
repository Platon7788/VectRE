//! Инструменты конвейера декомпиляции одной функции: `cfg`, `vir`, `ssa`,
//! `signature`, `frame`, `high`, `structure`, `decompile`, `deobf`, `types`.
//! Чистый перенос из `tools/mod.rs` (MCP-2, сторож размера); маршрутизатор —
//! `decomp_tool_router`.

use super::*;

/// MCP-2 (находка d MCP-1): печать C с именами проекта
/// (`decompile_with_names`) в мемо базы не ложится — имена не вход базы.
/// Мемо здесь: ключ — слот, адрес, версия слота (патчи, seed'ы) и
/// отпечаток overlay (переименование — новый ключ); не больше
/// [`NAMED_C_CAP`] ответов на процесс, вытесняется старейший.
static NAMED_C: std::sync::Mutex<std::collections::VecDeque<(NamedKey, DecompileOut)>> =
    std::sync::Mutex::new(std::collections::VecDeque::new());

/// Сколько напечатанных с именами функций держит мемо.
const NAMED_C_CAP: usize = 256;

/// Ключ мемо печати с именами.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NamedKey {
    slot: usize,
    addr: u64,
    version: u64,
    overlay: u64,
}

/// Отпечаток overlay имён (FNV-1a по ключам и именам).
fn overlay_print(overlay: &BTreeMap<u64, String>) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for (k, v) in overlay {
        eat(&k.to_le_bytes());
        eat(v.as_bytes());
        eat(&[0]);
    }
    h
}

fn named_c_get(key: NamedKey) -> Option<DecompileOut> {
    let memo = NAMED_C.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    memo.iter().find(|(k, _)| *k == key).map(|(_, v)| v.clone())
}

fn named_c_put(key: NamedKey, out: &DecompileOut) {
    let mut memo = NAMED_C.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    memo.retain(|(k, _)| *k != key);
    memo.push_back((key, out.clone()));
    while memo.len() > NAMED_C_CAP {
        memo.pop_front();
    }
}

#[tool_router(router = decomp_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "cfg",
        description = "CFG функции: блоки с преемниками и предшественниками; текст — как `vectre cfg`",
        output_schema = schema_for_type::<CfgOut>()
    )]
    async fn cfg(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<CfgOut> {
                let graph = cfg(db, img, Function::new(db, addr));
                let Some(entry) = graph.entry() else {
                    return Err(not_code(addr, &path));
                };
                let text = vect_print::cfg(addr, graph);
                let edges: Vec<(u64, Vec<u64>)> = graph
                    .blocks()
                    .map(|(_, b)| {
                        (b.start, b.succs.iter().map(|s| graph.block(*s).start).collect())
                    })
                    .collect();
                let preds = preds_of(&edges);
                let blocks = graph
                    .blocks()
                    .zip(edges)
                    .map(|((_, b), (start, succs))| CfgBlock {
                        start,
                        end: b.end,
                        succs,
                        preds: preds.get(&start).cloned().unwrap_or_default(),
                    })
                    .collect();
                Ok((text, CfgOut { addr, entry: graph.block(entry).start, blocks }))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "vir",
        description = "VIR-Low входного блока функции, инструкция за инструкцией; текст — как `vectre vir`",
        output_schema = schema_for_type::<VirOut>()
    )]
    async fn vir(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<VirOut> {
                let f = Function::new(db, addr);
                let graph = cfg(db, img, f);
                // Текст `vectre vir` на адресе вне кода: `context("не код")`.
                let Some(entry) = graph.entry() else {
                    return Err("не код".to_owned());
                };
                let block = graph.block(entry);
                let bits = img.parsed(db).bits();
                // Счёт операций и отказов — из того же обхода, что и текст.
                let vect_print::VirText { text, ops, refused } = vect_print::vir_counted(
                    &path,
                    bits,
                    block,
                    &PageSource::new(db, img),
                    &disassembler(bits),
                    &X86Lifter::new(bits),
                );
                let out = VirOut { addr, start: block.start, end: block.end, ops, refused, text };
                Ok((out.text.clone(), out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "ssa",
        description = "SSA функции после проходов (`raw` — до них); текст — как `vectre ssa`; функция с отказами лифтера или без SSA — ответ с is_error и текстом отказа",
        output_schema = schema_for_type::<SsaOut>()
    )]
    async fn ssa(
        &self,
        Parameters(SsaArgs { image, addr, raw }): Parameters<SsaArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.read_ssa(&image, addr, raw, ctx.ct).await
    }

    #[tool(
        name = "signature",
        description = "Сигнатура функции: параметры, возврат, соглашение, сохраняемые регистры; текст — как `vectre signature`. `min_arity` (= прежнее `confirmed`) — старшая подтверждённая позиция + 1, `confirmed_params` — сколько позиций подтверждено: rcx, rdx — гипотезы, r8 подтверждён → 3 и 1 (дыры). Неразобранная функция тоже отвечает: `done` = false, причина в `diagnostics`",
        output_schema = schema_for_type::<SignatureOut>()
    )]
    async fn signature(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<SignatureOut> {
                let f = Function::new(db, addr);
                if cfg(db, img, f).is_empty() {
                    return Err(not_code(addr, &path));
                }
                // MEM-1a / MCP-2: замыкание вызываемых — сигнатуры снизу вверх.
                let _ = vect_db::warm_closure(db, img, addr);
                let bits = img.parsed(db).bits();
                let abi = abi_of(db, img);
                let p = signature_of(db, img, f);
                let text = vect_print::signature(&path, bits, addr, p, &abi);
                let v = &p.value;
                let out = SignatureOut {
                    addr,
                    convention: format!("{:?}", v.convention).to_lowercase(),
                    convention_confidence: confidence_word(v.convention_confidence),
                    confidence: confidence_word(v.confidence),
                    params: v
                        .params
                        .iter()
                        .map(|p| ParamOut {
                            index: p.index,
                            loc: vect_print::param_location(p.loc, &abi),
                            kind: format!("{:?}", p.kind).to_lowercase(),
                            size: p.size,
                            confidence: confidence_word(p.confidence),
                        })
                        .collect(),
                    confirmed: v.confirmed_count(),
                    min_arity: v.confirmed_count(),
                    confirmed_params: v.confirmed_params(),
                    ret: v.ret.map(|r| RetOut {
                        kind: format!("{:?}", r.kind).to_lowercase(),
                        size: r.size,
                        confidence: confidence_word(r.confidence),
                    }),
                    purge: v.purge,
                    preserved: v
                        .preserved
                        .iter()
                        .map(|vn| abi.name(*vn).map_or_else(|| format!("{vn}"), str::to_owned))
                        .collect(),
                    noreturn: v.noreturn,
                    done: p.done,
                    diagnostics: diagnostics_out(&p.diagnostics),
                };
                Ok((text, out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "frame",
        description = "Кадр стека функции: слоты, точки вызова, выходы; текст — как `vectre frame`. Как и `signature`, отвечает на любую функцию — неполный ответ объясняется в `diagnostics`",
        output_schema = schema_for_type::<FrameOut>()
    )]
    async fn frame(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<FrameOut> {
                let f = Function::new(db, addr);
                if cfg(db, img, f).is_empty() {
                    return Err(not_code(addr, &path));
                }
                // MEM-1a / MCP-2: замыкание вызываемых — сигнатуры снизу вверх.
                let _ = vect_db::warm_closure(db, img, addr);
                let bits = img.parsed(db).bits();
                let abi = abi_of(db, img);
                let p = frame_of(db, img, f);
                let text = vect_print::frame(&path, bits, addr, p, &abi);
                let v = &p.value;
                let exits = |xs: &[(u64, vect_decomp::Rel)]| -> Vec<ExitOut> {
                    xs.iter().map(|(at, r)| ExitOut { at: *at, sp: known_of(*r) }).collect()
                };
                let out = FrameOut {
                    addr,
                    balanced: v.balanced,
                    purge: v.purge,
                    slots: v
                        .slots
                        .iter()
                        .map(|s| SlotOut {
                            offset: s.offset,
                            size: s.size,
                            kind: vect_print::slot_kind(&s.kind, &abi),
                            reads: s.reads,
                            writes: s.writes,
                            indexed: s.indexed,
                        })
                        .collect(),
                    calls: v
                        .calls
                        .iter()
                        .map(|c| CallOut {
                            at: c.at,
                            sp: c.sp,
                            target: c.target,
                            stack_args: c.stack_args.iter().map(|a| (a.index, a.size)).collect(),
                            cleanup: c.cleanup,
                            purge: c.purge,
                        })
                        .collect(),
                    returns: exits(&v.returns),
                    tails: exits(&v.tails),
                    done: p.done,
                    diagnostics: diagnostics_out(&p.diagnostics),
                };
                Ok((text, out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "high",
        description = "VIR-High функции: деревья выражений, переменные, операторы блоков; текст — как `vectre high`. Функция, которую разобрать не удалось, тоже отвечает: `done` = false и причина в `diagnostics`",
        output_schema = schema_for_type::<HighOut>()
    )]
    async fn high(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<HighOut> {
                let f = Function::new(db, addr);
                if cfg(db, img, f).is_empty() {
                    return Err(not_code(addr, &path));
                }
                // MEM-1a / MCP-2: замыкание вызываемых — сигнатуры снизу вверх.
                let _ = vect_db::warm_closure(db, img, addr);
                let bits = img.parsed(db).bits();
                let abi = abi_of(db, img);
                let p = high_of(db, img, f);
                let text = vect_print::high(&path, bits, addr, p);
                let v = &p.value;
                let out = HighOut {
                    addr,
                    vars: v
                        .vars
                        .iter()
                        .map(|var| HighVarOut {
                            name: var.name.clone(),
                            origin: vect_print::high_origin(var.origin, &abi),
                            hint: vect_print::high_hint(var.hint),
                        })
                        .collect(),
                    blocks: v
                        .blocks
                        .iter()
                        .map(|b| HighBlockOut {
                            start: b.start,
                            end: b.end,
                            stmts: b.stmts.iter().map(|s| vect_print::high_stmt(v, s)).collect(),
                        })
                        .collect(),
                    done: p.done,
                    diagnostics: diagnostics_out(&p.diagnostics),
                };
                Ok((text, out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "structure",
        description = "Дерево регионов функции: `if`/`while`/`switch` как слова дерева, не C; текст — как `vectre structure`. Функция, которую разобрать не удалось, тоже отвечает: `done` = false и причина в `diagnostics`",
        output_schema = schema_for_type::<StructureOut>()
    )]
    async fn structure(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<StructureOut> {
                let f = Function::new(db, addr);
                if cfg(db, img, f).is_empty() {
                    return Err(not_code(addr, &path));
                }
                // MEM-1a / MCP-2: замыкание вызываемых — сигнатуры снизу вверх.
                let _ = vect_db::warm_closure(db, img, addr);
                let bits = img.parsed(db).bits();
                let h = high_of(db, img, f);
                let p = structure_of(db, img, f);
                let text = vect_print::structure(&path, bits, addr, p, &h.value);
                let out = StructureOut {
                    addr,
                    regions: p
                        .value
                        .regions
                        .iter()
                        .map(|r| vect_print::structure_region(&h.value, r))
                        .collect(),
                    done: p.done,
                    diagnostics: diagnostics_out(&p.diagnostics),
                    text,
                };
                Ok((out.text.clone(), out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "decompile",
        description = "Печать C функции; текст — как `vectre decompile`. Функция, которую разобрать не удалось, тоже отвечает: `done` = false и причина в `diagnostics`",
        output_schema = schema_for_type::<DecompileOut>()
    )]
    async fn decompile(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let overlay = self.overlay_of(&slot).await?;
        let memo_slot = Arc::as_ptr(&slot) as usize;
        let versioned = slot.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<DecompileOut> {
                let f = Function::new(db, addr);
                if cfg(db, img, f).is_empty() {
                    return Err(not_code(addr, &path));
                }
                // MEM-1a: замыкание вызываемых — сигнатуры снизу вверх.
                let _ = vect_db::warm_closure(db, img, addr);
                let bits = img.parsed(db).bits();
                let p = if let Some(ref overlay) = overlay {
                    let key = NamedKey {
                        slot: memo_slot,
                        addr,
                        version: versioned.version(),
                        overlay: overlay_print(overlay),
                    };
                    if let Some(out) = named_c_get(key) {
                        return Ok((out.text.clone(), out));
                    }
                    let found = listed(db, img, &path).0;
                    let names = vect_db::FoldedNames::new(db, img, found, overlay);
                    let named = decompile_with_names(db, img, f, Some(&names));
                    let text = vect_print::decompile_text(&path, bits, addr, &named);
                    let out = DecompileOut {
                        addr,
                        done: named.done,
                        diagnostics: diagnostics_out(&named.diagnostics),
                        span_count: named.value.spans.len(),
                        text,
                    };
                    named_c_put(key, &out);
                    return Ok((out.text.clone(), out));
                } else {
                    decompile_of(db, img, f)
                };
                let text = vect_print::decompile_text(&path, bits, addr, p);
                let out = DecompileOut {
                    addr,
                    done: p.done,
                    diagnostics: diagnostics_out(&p.diagnostics),
                    span_count: p.value.spans.len(),
                    text,
                };
                Ok((out.text.clone(), out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "deobf",
        description = "Диагностики деобфа (`recovered` / Flattening / OpaquePredicate / VmDispatcher) и краткий C; текст — как `vectre deobf`. Функция, которую разобрать не удалось, тоже отвечает: `done` = false и причина в `diagnostics`",
        output_schema = schema_for_type::<DeobfOut>()
    )]
    async fn deobf(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<DeobfOut> {
                let f = Function::new(db, addr);
                if cfg(db, img, f).is_empty() {
                    return Err(not_code(addr, &path));
                }
                // MEM-1a / MCP-2: замыкание вызываемых — сигнатуры снизу вверх.
                let _ = vect_db::warm_closure(db, img, addr);
                let bits = img.parsed(db).bits();
                let p = decompile_of(db, img, f);
                let text = vect_print::deobf_text(&path, bits, addr, p);
                let out = DeobfOut {
                    addr,
                    done: p.done,
                    diagnostics: diagnostics_out(&p.diagnostics),
                    recovered: vect_print::deobf_recovered(&p.diagnostics),
                    text,
                };
                Ok((out.text.clone(), out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }

    #[tool(
        name = "types",
        description = "Типы функции: PDB TPI и вывод по High; текст — как `vectre types`. Нет PDB — выведенные типы, не ошибка. Функция, которую разобрать не удалось, тоже отвечает: `done` = false и причина в `diagnostics`",
        output_schema = schema_for_type::<TypesOut>()
    )]
    async fn types(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ctx.ct, move |db, img| -> Answer<TypesOut> {
                let f = Function::new(db, addr);
                if cfg(db, img, f).is_empty() {
                    return Err(not_code(addr, &path));
                }
                // MEM-1a / MCP-2: замыкание вызываемых — сигнатуры снизу вверх.
                let _ = vect_db::warm_closure(db, img, addr);
                let bits = img.parsed(db).bits();
                let p = types_of(db, img, f);
                let text = vect_print::types(&path, bits, addr, p);
                let mut structs: Vec<String> = p
                    .value
                    .iter()
                    .filter_map(|(id, _)| vect_print::type_struct_line(&p.value, id))
                    .collect();
                structs.sort();
                let out = TypesOut {
                    addr,
                    structs,
                    done: p.done,
                    diagnostics: diagnostics_out(&p.diagnostics),
                };
                Ok((text, out))
            })
            .await
            .map_err(read_failed)?;
        finish(answer)
    }
}
