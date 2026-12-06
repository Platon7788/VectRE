//! Printer state helpers: text, spans, names and the byte cap.
use super::*;

impl<'a> Printer<'a> {
    /// Выражение за пределом печати: компилируемая заглушка и одна
    /// диагностика на функцию — текст неполон, `done` снимается.
    pub(super) fn elide_expr(&mut self) {
        self.write("0 /* выражение за пределом печати */");
        if !self.elided_noted {
            self.elided_noted = true;
            self.diagnostics.push(Diagnostic {
                kind: DiagnosticKind::BudgetExhausted,
                addr: self.func_addr,
                message: format!(
                    "печать C: выражение глубже {MAX_PRINT_DEPTH} или больше {MAX_PRINT_NODES} \
                     узлов заменено заглушкой"
                ),
            });
        }
    }

    /// One more level of an expression; `false`: past the limits, and a stub is
    /// printed instead. The caller leaves the level.
    pub(super) fn enter_expr(&mut self) -> bool {
        if self.expr_depth == 0 {
            self.expr_nodes = 0;
        }
        self.expr_nodes = self.expr_nodes.saturating_add(1);
        if self.expr_depth >= MAX_PRINT_DEPTH || self.expr_nodes > MAX_PRINT_NODES {
            self.elide_expr();
            self.last_out = UNKNOWN;
            return false;
        }
        self.expr_depth += 1;
        true
    }

    pub(super) fn new(
        abi: Abi,
        types: Option<&'a TypeStore>,
        names: Option<&'a dyn crate::NameLookup>,
    ) -> Self {
        Printer {
            text: String::new(),
            spans: Vec::new(),
            symbols: Vec::new(),
            observations: None,
            line: 1,
            col: 1,
            abi,
            cur_leaf: None,
            returns: rustc_hash::FxHashMap::default(),
            ret_blocks: rustc_hash::FxHashMap::default(),
            void_returns: rustc_hash::FxHashSet::default(),
            wide_ret: false,
            ret_ty: None,
            own_returns: Default::default(),
            own_convention: Default::default(),
            callees: Default::default(),
            raw_double_calls: None,
            raw_bridges: Default::default(),
            libc: BTreeSet::new(),
            tail_jumps: HashSet::new(),
            elided_noted: false,
            last_assign: None,
            emitted_labels: HashSet::new(),
            used_vars: HashSet::new(),
            environment: HashMap::new(),
            frame: FrameUse::default(),
            type_tags: HashMap::new(),
            type_fields: HashMap::new(),
            invalid_types: HashSet::new(),
            types,
            names,
            imports: None,
            data: None,
            single_defs: HashMap::new(),
            elided_vars: HashSet::new(),
            floats: HashMap::new(),
            seen_bits: HashSet::new(),
            sse_sqrt: Default::default(),
            uses: None,
            unread_rets: HashSet::new(),
            param_ty: HashMap::new(),
            param_alias: crate::infer::ParamAliases::default(),
            expr_depth: 0,
            expr_nodes: 0,
            last_out: UNKNOWN,
            last_depth: 0,
            var_tys: None,
            bare_next: false,
            top_bare: false,
            call_arg: false,
            diagnostics: Vec::new(),
            func_addr: 0,
            labels_of: None,
            cap: MAX_C_BYTES,
            truncated: false,
        }
    }

    /// The C identifier of the function at `addr` (C2,
    /// [`crate::c_function_name`]); `sub_{ADDR}` without a name.
    pub(super) fn func_name(&self, addr: u64) -> String {
        self.names
            .and_then(|m| m.function_name(addr))
            .and_then(|n| crate::c_function_name(&n))
            .unwrap_or_else(|| format!("sub_{addr:X}"))
    }

    /// `/* name */` over a declaration of `symbol` whose name C cannot
    /// write as it is (C2): the readable name, `*/` broken.
    pub(super) fn name_comment(&mut self, symbol: Symbol) {
        let raw = match symbol {
            Symbol::Function(a) => self.names.and_then(|m| m.function_name(a)),
            Symbol::Import(slot) => self.imports.and_then(|m| m.get(&slot)).cloned(),
        };
        let Some(raw) = raw else { return };
        if crate::c_function_name(&raw).as_deref() != Some(raw.as_str()) {
            self.write(&format!("/* {} */\n", raw.replace("*/", "* /")));
        }
    }

    /// Имя импорта, если цель косвенного вызова — чтение указательной
    /// ширины по константному адресу ячейки IAT: прямо (`call [slot]`,
    /// свёрнутое в выражение) или через переменную с единственным
    /// определением (`v = *(slot); call v`). Ответ — адрес ячейки и имя;
    /// иначе `None`.
    pub(super) fn import_name(&self, high: &HighFunc, target: ExprId) -> Option<(u64, &'a str)> {
        let imports = self.imports?;
        let ptr = self.abi.ptr;
        let mut e = target;
        if let ExprKind::Var(v) = high.expr(e) {
            e = *self.single_defs.get(v)?;
        }
        let ExprKind::Load { addr, size, .. } = high.expr(e) else { return None };
        if *size != ptr {
            return None;
        }
        let ExprKind::Const { value, .. } = high.expr(*addr) else { return None };
        imports.get(value).map(|name| (*value, name.as_str()))
    }

    /// Имя символа и его спан ([`SymbolSpan`]); обрыв по пределу спана не
    /// оставляет.
    pub(super) fn write_symbol(&mut self, name: &str, symbol: Symbol) {
        let (line, col_start) = (self.line, self.col);
        self.write(name);
        if !self.truncated && !name.is_empty() {
            self.symbols.push(SymbolSpan { line, col_start, col_end: self.col, symbol });
        }
    }

    pub(super) fn write(&mut self, s: &str) {
        if self.truncated {
            return;
        }
        if self.text.len().saturating_add(s.len()) > self.cap {
            self.truncated = true;
            return;
        }
        for ch in s.chars() {
            if ch == '\n' {
                self.text.push('\n');
                self.line += 1;
                self.col = 1;
            } else {
                self.text.push(ch);
                self.col += ch.len_utf8() as u32;
            }
        }
    }

    pub(super) fn indent(&mut self, n: u32) {
        for _ in 0..n {
            self.write("    ");
        }
    }

    pub(super) fn push_span(
        &mut self,
        line: u32,
        col_start: u32,
        addrs: Vec<u64>,
        expr: Option<ExprId>,
    ) {
        if self.truncated {
            return;
        }
        self.spans.push(Span { line, col_start, col_end: self.col, addrs, expr });
    }

    pub(super) fn finish(mut self) -> Decompiled {
        if self.truncated {
            // Отметка обрыва — сверх предела: текст должен сказать, что он
            // неполон, а не кончиться на полуслове.
            let cap = self.cap;
            self.truncated = false;
            self.cap = usize::MAX;
            if !self.text.ends_with('\n') {
                self.write("\n");
            }
            self.write(&format!(
                "    /* печать C прервана: текст больше {cap} байт (предел печати) */\n}}\n"
            ));
            self.diagnostics.push(Diagnostic {
                kind: DiagnosticKind::BudgetExhausted,
                addr: self.func_addr,
                message: format!("печать C: текст больше {cap} байт — оборван"),
            });
        }
        Decompiled {
            text: self.text,
            spans: self.spans,
            symbols: self.symbols,
            diagnostics: self.diagnostics,
        }
    }
}
