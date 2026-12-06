//! SSA-форма: значения вместо слотов, φ на входе блока.
//!
//! Единица версионирования — **слот** регистрового файла
//! ([`RegisterLayout`]), не байтовый варнод: каждое значение — либо полный
//! слот ([`Location::Slot`]), либо [`Location::Scratch`] — результат, которому
//! в машине нет имени (кусок слота от частичного доступа, значение,
//! рождённое проходом вроде свёртки условий). `Entry`-значение — слот на
//! входе функции; куски и синтетика — `Scratch`, писать их сквозь некуда.
//!
//! [`SsaBlock::live_out_candidates`] — не часть SSA, а корни для DCE: текущее
//! значение каждого **регистрового** слота (временные не в счёт) на выходе
//! блока. Построитель заполняет его полным списком слотов (рулинг R5: DCE в
//! `vect-analysis` на это опирается), [`SsaFunc::replace_uses`] обновляет,
//! [`SsaFunc::compact`] выбрасывает записи об удалённых значениях — после DCE
//! список поэтому **неполон**, и никто, кроме DCE, его не читает; `validate()`
//! его не проверяет.
//!
//! Инварианты, которые проверяет [`SsaFunc::validate`] (спек §5.3): (1)
//! каждое значение определено ровно один раз — операцией, φ или самим
//! `Origin::Entry`; (2) у каждой φ по аргументу на каждого предшественника
//! блока, и блок аргумента — среди `preds`; (3) операция не читает значение,
//! определённое позже в том же блоке (её собственный выход — тоже «позже»);
//! (4) `Entry`-значения — только слоты регистров; (5) `succs`/`preds`
//! симметричны; (6) синтетический входной блок, если он есть, пуст и ведёт
//! ровно в настоящий вход.
//!
//! **Синтетический входной блок** (стадия B0, задача 4). Функция, на чью
//! точку входа ведёт ребро — вход внутри цикла, — не имеет блока, через
//! который φ во входном блоке назвала бы значение слота *на входе в
//! функцию*: аргументы φ — по одному на предшественника, а у входа в
//! функцию предшественника нет. Построитель ставит перед настоящим входом
//! блок без операций — `start = end = entry_addr`, единственный преемник —
//! настоящий вход, предшественников нет, — и делает его [`SsaFunc::entry`];
//! [`SsaFunc::synthetic_entry`] говорит, что вход такой. Через него φ
//! настоящего входа получает `Entry`-значение, как через любого другого
//! предшественника. Исполнитель начинает с него и проваливается в преемник,
//! не тратя топлива — в Low этого перехода нет; печать называет его одной
//! строкой перед блоками. Идентификатор у него **последний**: настоящие
//! блоки нумеруются как в CFG, и печать функции без синтетического входа
//! не меняется ни на байт.
//!
//! Спек §5.1 кладёт операции в общую арену `SsaFunc::ops: Vec<SsaOp>` с
//! диапазонами по блокам — как `FuncIr`. Здесь сознательное отступление:
//! операции лежат **в блоках** (`SsaBlock::ops: Vec<SsaOp>`). Проходы (копии,
//! условия, DCE) вставляют и удаляют операции внутри блока, и диапазоны в
//! общей арене ломались бы на каждой вставке — сдвигать половину функции ради
//! одной вставленной операции того не стоит. По той же причине `Origin::Op` и
//! `Origin::Phi` не несут индекса определяющей операции: индекс истёк бы при
//! первой же вставке перед ним, а `validate()` находит определение обходом,
//! а не поиском по индексу.

use rustc_hash::FxHashMap;
use smallvec::SmallVec;

use crate::hash::{ImageHashMap, ImageHashSet};
use crate::{BlockId, CallKeeps, Cfg, CompleteIndirect, OpCode, RegisterLayout, Space, Varnode};

mod control;

/// Идентификатор SSA-значения: индекс в `SsaFunc::values`.
///
/// Как и `BlockId`/`OpId`, снаружи не конструируется — единственный источник
/// — [`SsaFunc::new_value`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ValueId(u32);

impl ValueId {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

/// Вход операции: либо версия значения, либо константа со своим размером.
///
/// Константа не заводит `ValueId` — ей нечего версионировать, и заводить ради
/// неё запись в `values` значило бы платить индирекцией за число.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operand {
    Value(ValueId),
    Const { value: u64, size: u16 },
}

/// Операция SSA: тот же `OpCode`, что и в `Op`, но входы и выход — версии
/// значений, а не варноды.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsaOp {
    pub code: OpCode,
    pub output: Option<ValueId>,
    pub inputs: SmallVec<[Operand; 2]>,
    /// Адрес инструкции, породившей операцию — как `FuncIr::addr_of`, но
    /// хранится рядом, потому что операции уже не лежат в общей арене.
    pub addr: u64,
}

/// φ-функция: одно значение на выходе, по одному аргументу на предшественника
/// блока.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Phi {
    pub output: ValueId,
    pub args: Vec<(BlockId, ValueId)>,
}

/// Блок SSA-функции. A continuation within an instruction can share `start`
/// with its original block; `BlockId` distinguishes them. Address transfers
/// enter the original (first) block, fallthrough follows the successor edge.
/// A guard ending within the same instruction may have `start == end`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsaBlock {
    pub id: BlockId,
    pub start: u64,
    pub end: u64,
    pub phis: Vec<Phi>,
    pub ops: Vec<SsaOp>,
    pub succs: Vec<BlockId>,
    pub preds: Vec<BlockId>,
    /// Значение, текущее для каждого слота **регистра** (временные не
    /// в счёт) на выходе блока — корни DCE (§6.3): с них, объединив по всем
    /// предшественникам, DCE начинает обход преемника и укореняет то, что
    /// достигает `Return`, `Call`/`CallInd` и ухода наружу функции.
    /// Заполняет построитель полным списком слотов; `validate()` его не
    /// проверяет, и после DCE он неполон (см. [`SsaFunc::compact`]).
    pub live_out_candidates: Vec<(Varnode, ValueId)>,
}

/// Где живёт значение, помимо самой SSA-версии.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Location {
    /// Полный слот регистрового файла — или временная лифтера
    /// (`Space::Temp`): у неё тоже есть имя, но регистром она не является,
    /// и `Origin::Entry` над ней не бывает.
    Slot(Varnode),
    /// Значение, которому в машине нет имени: результат прохода вроде
    /// свёртки условий, живущий только в SSA.
    Scratch,
}

/// Чем определено значение — без индекса на саму операцию/φ (см. модульный
/// комментарий: индексы истекали бы при вставке).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Op,
    Phi,
    Entry,
    /// Значение слота после **возврата** из вызова по адресу `at` — то, что
    /// вызываемый оставил в волатильном регистре ABI. Как `Entry`, оно не
    /// определяется операцией: его владелец — `Call`/`CallInd` с тем же
    /// `addr`, и он обязан быть в функции ([`SsaFunc::validate`]). Адрес, а
    /// не индекс операции, по той же причине, что и у `Op`: индекс истёк бы
    /// при первой вставке, а адрес инструкции у вызова один и навсегда.
    /// Исполнитель (`run_ssa`) присваивает этим значениям синтетику по
    /// адресу вызова; печать — `CALL_RESULT` строками вслед за вызовом.
    Call {
        at: u64,
    },
}

/// Определение одного SSA-значения.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Def {
    pub location: Location,
    pub size: u16,
    pub origin: Origin,
}

/// SSA-функция целиком.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsaFunc {
    pub values: Vec<Def>,
    pub blocks: Vec<SsaBlock>,
    /// Входной блок — синтетический, если [`Self::synthetic_entry`].
    pub entry: BlockId,
    /// `entry` — синтетический блок без операций перед настоящим входом
    /// (см. модульный комментарий): заводится [`Self::add_synthetic_entry`].
    pub synthetic_entry: bool,
    pub layout: RegisterLayout,
    pub entry_addr: u64,
    pub end: u64,
    /// CS-3: слоты, которые вызовы сохраняют (вне таблицы — порча по ABI);
    /// с ней построена SSA, с ней же её исполняют и выводят из SSA.
    pub call_keeps: CallKeeps,
    /// Instruction addresses of the stores some load took its value from
    /// directly, ascending: they may be there for nothing else.
    pub spills: Vec<u64>,
    complete_indirects: Vec<CompleteIndirect>,
}

impl SsaFunc {
    pub fn new(layout: RegisterLayout, entry: BlockId, entry_addr: u64, end: u64) -> Self {
        Self {
            values: Vec::new(),
            blocks: Vec::new(),
            entry,
            synthetic_entry: false,
            layout,
            entry_addr,
            end,
            call_keeps: CallKeeps::default(),
            spills: Vec::new(),
            complete_indirects: Vec::new(),
        }
    }

    /// Carry forward proved targets. SSA transforms do not prove any new
    /// indirects; consumers recheck the branch and edges after normalization.
    pub fn copy_indirect_completeness(&mut self, cfg: &Cfg) {
        self.complete_indirects = cfg.complete_indirects().to_vec();
    }

    pub fn indirect_targets_complete(&self, block: &SsaBlock) -> bool {
        let Some(known) = self.blocks.get(block.id.index()) else { return false };
        if !std::ptr::eq(known, block) {
            return false;
        }
        let Some(jmp) = block.ops.last() else { return false };
        if jmp.code != OpCode::BranchInd || !(block.start..block.end).contains(&jmp.addr) {
            return false;
        }
        let Ok(cert) = self.complete_indirects.binary_search_by_key(&jmp.addr, |cert| cert.at)
        else {
            return false;
        };
        let Some(actual) = block
            .succs
            .iter()
            .map(|succ| self.blocks.get(succ.index()).map(|b| b.start))
            .collect::<Option<_>>()
        else {
            return false;
        };
        self.complete_indirects[cert].matches_successor_starts(actual)
    }

    /// Завести новое значение и вернуть его id.
    pub fn new_value(&mut self, location: Location, size: u16, origin: Origin) -> ValueId {
        let id = ValueId(self.values.len() as u32);
        self.values.push(Def { location, size, origin });
        id
    }

    /// # Panics
    ///
    /// Паникует, если `id` получен от другой функции. `BlockId` снаружи не
    /// сконструировать — единственный источник — `CfgBuilder::add_block`.
    pub fn block(&self, id: BlockId) -> &SsaBlock {
        &self.blocks[id.index()]
    }

    pub fn block_mut(&mut self, id: BlockId) -> &mut SsaBlock {
        &mut self.blocks[id.index()]
    }

    /// Добавить блок.
    ///
    /// # Panics
    ///
    /// Паникует, если `block.id.index()` не равен текущему числу блоков:
    /// блоки кладутся по возрастанию `id`, без пропусков и перестановок — как
    /// `FuncIr::add_block` — так что `block(id)` всегда индексирует напрямую.
    pub fn add_block(&mut self, block: SsaBlock) {
        assert_eq!(
            block.id.index(),
            self.blocks.len(),
            "блок с id {} добавлен не по порядку — сейчас блоков {}",
            block.id.index(),
            self.blocks.len()
        );
        self.blocks.push(block);
    }

    /// Поставить перед входным блоком синтетический (см. модульный
    /// комментарий): блок без операций и φ, `start = end` — начало
    /// нынешнего входа, единственный преемник — нынешний вход, у которого он
    /// становится **первым** предшественником. Идентификатор — следующий за
    /// последним блоком; после этого `entry` — он, и `synthetic_entry`
    /// выставлен.
    ///
    /// # Panics
    ///
    /// Паникует, если синтетический вход уже есть: второго не бывает.
    pub fn add_synthetic_entry(&mut self) -> BlockId {
        assert!(!self.synthetic_entry, "синтетический вход уже есть");
        let real = self.entry;
        let start = self.block(real).start;
        let id = BlockId::from_index(self.blocks.len());
        self.blocks.push(SsaBlock {
            id,
            start,
            end: start,
            phis: Vec::new(),
            ops: Vec::new(),
            succs: vec![real],
            preds: Vec::new(),
            live_out_candidates: Vec::new(),
        });
        self.block_mut(real).preds.insert(0, id);
        self.entry = id;
        self.synthetic_entry = true;
        id
    }

    /// Значения `Origin::Call` по адресу вызова — в порядке `values`, то
    /// есть в порядке, в котором их завёл построитель (общие, xmm, флаги).
    /// Одна карта на обход: её читают исполнитель, DCE и печать, и каждому
    /// нужна она целиком.
    pub fn call_results(&self) -> ImageHashMap<u64, Vec<ValueId>> {
        let mut by_call: ImageHashMap<u64, Vec<ValueId>> = ImageHashMap::default();
        for (i, def) in self.values.iter().enumerate() {
            if let Origin::Call { at } = def.origin {
                by_call.entry(at).or_default().push(ValueId(i as u32));
            }
        }
        by_call
    }

    /// Сколько раз `v` встречается как вход операции или аргумент φ.
    ///
    /// Не считает `live_out_candidates`: это не чтение внутри SSA, а список
    /// корней для DCE, и передачи владения счётчику использований отсюда не
    /// требуется ни одним потребителем.
    pub fn uses_of(&self, v: ValueId) -> usize {
        let mut count = 0;
        for block in &self.blocks {
            for phi in &block.phis {
                count += phi.args.iter().filter(|(_, arg)| *arg == v).count();
            }
            for op in &block.ops {
                count += op
                    .inputs
                    .iter()
                    .filter(|input| matches!(input, Operand::Value(id) if *id == v))
                    .count();
            }
        }
        count
    }

    /// Заменить все использования `from` на `to` — во входах операций, в
    /// аргументах φ и в `live_out_candidates` (рулинг R2: DCE читает его как
    /// использование, и после протяжки копий оно обязано указывать на
    /// актуальную версию, а не на ту, что скоро удалит DCE).
    ///
    /// Не трогает `output`/`phi.output`: это определения, а не использования.
    pub fn replace_uses(&mut self, from: ValueId, to: ValueId) {
        for block in &mut self.blocks {
            for phi in &mut block.phis {
                for (_, arg) in &mut phi.args {
                    if *arg == from {
                        *arg = to;
                    }
                }
            }
            for op in &mut block.ops {
                for input in &mut op.inputs {
                    if let Operand::Value(id) = input
                        && *id == from
                    {
                        *id = to;
                    }
                }
            }
            for (_, id) in &mut block.live_out_candidates {
                if *id == from {
                    *id = to;
                }
            }
        }
    }

    /// Перенумеровать значения, выбросив те, что помечены в `removed`
    /// (индекс — `ValueId`; хвост короче `values` считается «не удалено»).
    /// Порядок остальных сохраняется — номера версий в печати не
    /// перескакивают.
    ///
    /// Кому это нужно: построителю после удаления тривиальных φ и DCE после
    /// удаления операций — в обоих случаях в `values` остаются определения,
    /// которых больше ничто не определяет, и `validate()` справедливо
    /// считает это нарушением.
    ///
    /// Записи `live_out_candidates`, называющие удалённое значение,
    /// выбрасываются: после DCE это флаги и версии, не дошедшие ни до одной
    /// точки выхода, — их значения мертвы, и список после прохода
    /// **неполон**. Никто, кроме DCE, его не читает.
    ///
    /// Возвращает карту перенумерации: по старому `ValueId` — новый, либо
    /// `None`, если значение удалено. Она полная и тогда, когда удалять
    /// нечего (тождественная): вызывающему, который держит номера до
    /// перенумерации, всё равно, было ли что выбрасывать.
    ///
    /// # Panics
    ///
    /// Паникует, если удалённое значение всё ещё читает операция или φ:
    /// это ошибка вызывающего — использования обязаны быть заменены или
    /// удалены раньше, чем определение.
    pub fn compact(&mut self, removed: &[bool]) -> Vec<Option<ValueId>> {
        match self.try_compact(removed) {
            Ok(remap) => remap,
            Err(e) => panic!("{e}"),
        }
    }

    /// [`SsaFunc::compact`] без паники (ENG-10): если удалённое значение
    /// всё ещё читает операция или φ, — `Err` с его номером, и функция не
    /// тронута (проверка идёт до перенумерации).
    pub fn try_compact(&mut self, removed: &[bool]) -> Result<Vec<Option<ValueId>>, String> {
        let is_removed = |v: ValueId| removed.get(v.index()).copied().unwrap_or(false);
        for block in &self.blocks {
            // Всё, что `compact` перенумерует, кроме `live_out_candidates`
            // (их удалённые значения просто выбрасываются): выходы и входы.
            let read = block
                .phis
                .iter()
                .flat_map(|phi| std::iter::once(phi.output).chain(phi.args.iter().map(|&(_, a)| a)))
                .chain(block.ops.iter().flat_map(|op| {
                    op.output.into_iter().chain(op.inputs.iter().filter_map(|i| match i {
                        Operand::Value(v) => Some(*v),
                        _ => None,
                    }))
                }));
            for v in read {
                if is_removed(v) {
                    return Err(format!("значение #{} удалено, но читается", v.index()));
                }
            }
        }
        let mut remap: Vec<Option<ValueId>> = Vec::with_capacity(self.values.len());
        let mut kept: Vec<Def> = Vec::with_capacity(self.values.len());
        for (i, def) in self.values.iter().enumerate() {
            if removed.get(i).copied().unwrap_or(false) {
                remap.push(None);
            } else {
                remap.push(Some(ValueId(kept.len() as u32)));
                kept.push(*def);
            }
        }
        if kept.len() == self.values.len() {
            return Ok(remap);
        }
        self.values = kept;
        let map = |v: ValueId| {
            remap[v.index()]
                .unwrap_or_else(|| panic!("значение #{} удалено, но читается", v.index()))
        };
        for block in &mut self.blocks {
            for phi in &mut block.phis {
                phi.output = map(phi.output);
                for (_, arg) in &mut phi.args {
                    *arg = map(*arg);
                }
            }
            for op in &mut block.ops {
                op.output = op.output.map(map);
                for input in &mut op.inputs {
                    if let Operand::Value(v) = input {
                        *v = map(*v);
                    }
                }
            }
            block.live_out_candidates.retain(|(_, v)| remap[v.index()].is_some());
            for (_, v) in &mut block.live_out_candidates {
                *v = map(*v);
            }
        }
        Ok(remap)
    }

    /// Проверяет инварианты SSA (спек §5.3). Возвращает первое найденное
    /// нарушение с сообщением, что именно сломано.
    pub fn validate(&self) -> Result<(), String> {
        self.validate_control_exits()?;
        self.validate_single_definitions()?;
        self.validate_phi_args()?;
        self.validate_no_forward_reads()?;
        self.validate_entry_locations()?;
        self.validate_symmetric_edges()?;
        self.validate_synthetic_entry()?;
        Ok(())
    }

    /// (1) Каждое значение определено ровно один раз: одной операцией, одним
    /// φ, либо самим `Origin::Entry` (значение слота на входе функции — уже
    /// определение, отдельной операции ему не требуется), либо вызовом
    /// (`Origin::Call { at }`) — если `Call`/`CallInd` с адресом `at` в
    /// функции есть; нет его — значение не определено. `Entry`- или
    /// `Call`-значение, у которого при этом есть ещё и определяющая операция
    /// или φ, — тоже двойное определение.
    fn validate_single_definitions(&self) -> Result<(), String> {
        let calls: ImageHashSet<u64> = self
            .blocks
            .iter()
            .flat_map(|b| b.ops.iter())
            .filter(|op| matches!(op.code, OpCode::Call | OpCode::CallInd))
            .map(|op| op.addr)
            .collect();
        let mut def_count = vec![0u32; self.values.len()];
        for (i, def) in self.values.iter().enumerate() {
            match def.origin {
                Origin::Entry => def_count[i] += 1,
                Origin::Call { at } => {
                    if !calls.contains(&at) {
                        return Err(format!(
                            "значение #{i}: Origin::Call по адресу {at:#x}, а вызова там нет"
                        ));
                    }
                    def_count[i] += 1;
                }
                Origin::Op | Origin::Phi => {}
            }
        }
        for block in &self.blocks {
            for phi in &block.phis {
                let i = phi.output.index();
                let Some(slot) = def_count.get_mut(i) else {
                    return Err(format!(
                        "блок {}: φ определяет несуществующее значение #{i}",
                        block.id.index()
                    ));
                };
                *slot += 1;
            }
            for op in &block.ops {
                if let Some(out) = op.output {
                    let i = out.index();
                    let Some(slot) = def_count.get_mut(i) else {
                        return Err(format!(
                            "блок {}: операция определяет несуществующее значение #{i}",
                            block.id.index()
                        ));
                    };
                    *slot += 1;
                }
            }
        }
        for (i, &count) in def_count.iter().enumerate() {
            if count != 1 {
                return Err(format!(
                    "значение #{i} определено {count} раз(а), а должно ровно один"
                ));
            }
        }
        Ok(())
    }

    /// (2) У каждого φ ровно по аргументу на каждого предшественника блока;
    /// порядок значения не имеет, но блок каждого аргумента обязан быть
    /// среди `preds`.
    fn validate_phi_args(&self) -> Result<(), String> {
        for block in &self.blocks {
            for phi in &block.phis {
                if phi.args.len() != block.preds.len() {
                    return Err(format!(
                        "блок {}: φ значения #{} имеет {} аргумент(ов) при {} предшественник(ах)",
                        block.id.index(),
                        phi.output.index(),
                        phi.args.len(),
                        block.preds.len()
                    ));
                }
                let mut remaining = block.preds.clone();
                for (pred, _) in &phi.args {
                    match remaining.iter().position(|p| p == pred) {
                        Some(pos) => {
                            remaining.remove(pos);
                        }
                        None => {
                            return Err(format!(
                                "блок {}: аргумент φ значения #{} от блока {}, который не входит в preds",
                                block.id.index(),
                                phi.output.index(),
                                pred.index()
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// (3) Внутри блока операция не читает значение, определённое позже в
    /// том же блоке — и не читает своё же ещё не произведённое значение:
    /// `def_idx >= idx`, а не строгое `>`, потому что операция с выходом `v`
    /// производит `v` только по завершении, и собственный вход с тем же `v`
    /// читает то, чего в момент чтения ещё нет. φ считаются определёнными
    /// раньше всех операций блока — поэтому в проверке участвуют только
    /// выходы операций.
    fn validate_no_forward_reads(&self) -> Result<(), String> {
        for block in &self.blocks {
            let mut defined_at: FxHashMap<ValueId, usize> = FxHashMap::default();
            for (idx, op) in block.ops.iter().enumerate() {
                if let Some(out) = op.output {
                    defined_at.insert(out, idx);
                }
            }
            for (idx, op) in block.ops.iter().enumerate() {
                for input in &op.inputs {
                    if let Operand::Value(v) = input
                        && let Some(&def_idx) = defined_at.get(v)
                        && def_idx >= idx
                    {
                        return Err(format!(
                            "блок {}: операция #{idx} читает значение #{}, определённое позже — операцией #{def_idx}",
                            block.id.index(),
                            v.index()
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// (4) `Entry`- и `Call`-значения — только полный слот регистра: и то,
    /// и другое — «регистр после того, чего в функции нет», и писать их
    /// сквозь больше некуда.
    fn validate_entry_locations(&self) -> Result<(), String> {
        for (i, def) in self.values.iter().enumerate() {
            let name = match def.origin {
                Origin::Entry => "Origin::Entry",
                Origin::Call { .. } => "Origin::Call",
                Origin::Op | Origin::Phi => continue,
            };
            match def.location {
                Location::Slot(vn) if vn.space == Space::Register => {}
                _ => {
                    return Err(format!(
                        "значение #{i}: {name} требует Location::Slot над регистром"
                    ));
                }
            }
        }
        Ok(())
    }

    /// (5) `succs`/`preds` симметричны по всем блокам.
    fn validate_symmetric_edges(&self) -> Result<(), String> {
        for block in &self.blocks {
            for succ in &block.succs {
                if !self.block(*succ).preds.contains(&block.id) {
                    return Err(format!(
                        "блок {} числит {} преемником, но {} не числит {} предшественником",
                        block.id.index(),
                        succ.index(),
                        succ.index(),
                        block.id.index()
                    ));
                }
            }
            for pred in &block.preds {
                if !self.block(*pred).succs.contains(&block.id) {
                    return Err(format!(
                        "блок {} числит {} предшественником, но {} не числит {} преемником",
                        block.id.index(),
                        pred.index(),
                        pred.index(),
                        block.id.index()
                    ));
                }
            }
        }
        Ok(())
    }
}

impl SsaFunc {
    /// (6) Синтетический вход, если он есть, — блок без φ и операций, без
    /// предшественников, с единственным преемником, начинающимся на его
    /// `start = end`: всё, на что опираются исполнитель (проваливание без
    /// топлива) и печать (одна строка вместо блока).
    fn validate_synthetic_entry(&self) -> Result<(), String> {
        if !self.synthetic_entry {
            return Ok(());
        }
        let b = self.block(self.entry);
        let i = b.id.index();
        if !b.phis.is_empty() || !b.ops.is_empty() {
            return Err(format!("синтетический вход {i}: есть φ или операции"));
        }
        if !b.preds.is_empty() {
            return Err(format!("синтетический вход {i}: есть предшественники"));
        }
        let [succ] = b.succs[..] else {
            return Err(format!("синтетический вход {i}: преемников {}, а не один", b.succs.len()));
        };
        let real = self.block(succ);
        if b.start != b.end || real.start != b.start {
            return Err(format!(
                "синтетический вход {i}: {:#x}..{:#x}, а настоящий вход начинается на {:#x}",
                b.start, b.end, real.start
            ));
        }
        Ok(())
    }
}

/// Имя слота без размера: `reg[0]`, `ram[0x1000]` — та же раскладка, что у
/// `Varnode::fmt`, но без `:size`, потому что размер печатается отдельно,
/// рядом с номером версии.
fn slot_name(vn: Varnode) -> String {
    let full = vn.to_string();
    match full.rfind(':') {
        Some(pos) => full[..pos].to_string(),
        None => full,
    }
}

/// Печать SSA-функции: блок за блоком, в каждом — φ, затем операции.
///
/// Значение на месте **определения** (слева от `=`, выход φ) печатается с
/// размером: `reg[0]#1:8`. То же значение на месте **чтения** (вход операции,
/// аргумент φ) печатается без размера — он уже известен из определения:
/// `reg[0]#1`. Константы печатаются с размером всегда — им, в отличие от
/// значений, негде показать его один раз в определении: `0x8:8`.
///
/// Значения `Origin::Call` — строками сразу за своим `Call`/`CallInd`, по
/// одной на слот: `reg[0]#2:8 = CALL_RESULT reg[0]`. Это единственная
/// печать SSA — `vectre ssa` и MCP печатают ею же, — и функция без вызовов
/// печатается ровно как раньше.
///
/// Синтетический вход — одной строкой **перед** блоками, а не заголовком
/// блока без тела на своём (последнем) месте:
/// `; block 3: synthetic entry -> block 0 @ 0x1800022f5`. Номер нужен:
/// φ настоящего входа называет его как предшественника. Функция без
/// синтетического входа печатается ровно как раньше.
impl std::fmt::Display for SsaFunc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let call_results = self.call_results();
        let synthetic = self.synthetic_entry.then_some(self.entry);
        if let Some(id) = synthetic {
            let b = self.block(id);
            let real = b.succs.first().copied().unwrap_or(id);
            writeln!(
                f,
                "; block {}: synthetic entry -> block {} @ {:#x}",
                id.index(),
                real.index(),
                b.start
            )?;
        }
        // Номер версии — по порядку появления значений одного слота в
        // `values`; `Scratch` версий не имеет, для него `id` — номер значения.
        let mut slot_versions: ImageHashMap<Varnode, u32> = ImageHashMap::default();
        let mut use_label: Vec<String> = Vec::with_capacity(self.values.len());
        for (i, def) in self.values.iter().enumerate() {
            let label = match def.location {
                Location::Slot(vn) => {
                    let n = slot_versions.entry(vn).or_insert(0);
                    let s = format!("{}#{n}", slot_name(vn));
                    *n += 1;
                    s
                }
                Location::Scratch => format!("s{i}"),
            };
            use_label.push(label);
        }
        let def_label =
            |v: ValueId| format!("{}:{}", use_label[v.index()], self.values[v.index()].size);
        let operand_label = |op: &Operand| match op {
            Operand::Value(v) => use_label[v.index()].clone(),
            Operand::Const { value, size } => format!("{value:#x}:{size}"),
        };

        for block in &self.blocks {
            if Some(block.id) == synthetic {
                continue;
            }
            writeln!(f, "block {} @ {:#x}:", block.id.index(), block.start)?;
            for phi in &block.phis {
                write!(f, "{} = PHI [", def_label(phi.output))?;
                for (i, (pred, v)) in phi.args.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{}: {}", pred.index(), use_label[v.index()])?;
                }
                writeln!(f, "]")?;
            }
            for op in &block.ops {
                if let Some(out) = op.output {
                    write!(f, "{} = ", def_label(out))?;
                }
                match op.code {
                    OpCode::Intrinsic(id) => write!(f, "INTRINSIC#{}", id.0)?,
                    code => write!(f, "{code:?}")?,
                }
                for (i, input) in op.inputs.iter().enumerate() {
                    write!(f, "{} {}", if i == 0 { "" } else { "," }, operand_label(input))?;
                }
                writeln!(f)?;
                if matches!(op.code, OpCode::Call | OpCode::CallInd)
                    && let Some(results) = call_results.get(&op.addr)
                {
                    for &v in results {
                        let slot = match self.values[v.index()].location {
                            Location::Slot(vn) => slot_name(vn),
                            Location::Scratch => "?".to_owned(),
                        };
                        writeln!(f, "{} = CALL_RESULT {slot}", def_label(v))?;
                    }
                }
            }
        }
        Ok(())
    }
}
