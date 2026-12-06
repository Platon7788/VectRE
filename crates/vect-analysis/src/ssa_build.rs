//! Построение SSA по Braun et al. «Simple and Efficient Construction of
//! Static Single Assignment Form» (CC 2013): локальная нумерация, чтение
//! переменной через предшественников, незавершённые φ для блоков, у
//! которых ещё не все предшественники заполнены, удаление тривиальных φ.
//! Доминаторы не нужны.
//!
//! Переменные — слоты `RegisterLayout` (и временные, каждый сам себе слот).
//! Частичные доступы — явными кусками (спек §5.2).
//!
//! Два места, где это построение отходит от бумаги, потому что значения
//! здесь — индексы в `SsaFunc::values`, а не узлы графа с переписываемыми
//! ссылками:
//!
//! - Удалённая тривиальная φ остаётся в `current_def` тех блоков, которые
//!   успели её прочитать. В бумаге узел φ превращается в прокси на замену;
//!   здесь замена записывается в `forwarded`, и всякое чтение из
//!   `current_def` проходит через неё.
//! - Удалённая φ оставляет в `values` определение без определяющей φ, и
//!   `validate()` справедливо считает это нарушением. Поэтому `finish`
//!   перенумеровывает значения через `SsaFunc::compact`, выбрасывая
//!   удалённые.
//!
//! Точка входа внутри цикла — на входной блок ведёт ребро — получает
//! синтетический входной блок ([`SsaFunc::add_synthetic_entry`]): без
//! операций, `start = end = entry_addr`, запечатан и заполнен до всего,
//! единственный преемник — настоящий вход, у которого он первый
//! предшественник. Без него алгоритм читал бы слот во входном блоке через
//! единственного предшественника — по обратному ребру — и молча терял бы
//! значение на входе в функцию: у φ по аргументу на предшественника, а у
//! входа в функцию блока нет. Через синтетический блок φ настоящего входа
//! получает `Entry`-значение, как через любого предшественника без
//! определений. `live_out_candidates` у него пуст: на его выходе только
//! `Entry`-значения, которые DCE не удаляет и рулинг R11 не проверяет.
//!
//! Вызов (`Call`/`CallInd`) — не уход из функции, а возврат с порчей: вслед
//! за самой операцией каждый волатильный слот режима
//! ([`clobber::volatile_slots`]) получает новую версию `Origin::Call { at }`
//! — как `Entry`, без определяющей операции, но с владельцем-вызовом, — а
//! `rsp` — явную операцию `rsp = rsp + ширина указателя + purge`: вызываемый
//! снял адрес возврата, который лифтер положил перед `Call`, и — если
//! таблица снятий ([`build_ssa_with_purges`]) знает этот вызов — свои
//! аргументы (`ret N`). Чтение `rax` после вызова читает версию вызова, а
//! не ту, что была до него; исполнитель присваивает версиям вызова синтетику
//! по адресу, а стек двигает этой операцией — без таблицы, она уже в SSA.
//!
//! CS-3: слоты из таблицы [`build_ssa_with_keeps`] вызываемый доказанно
//! сохраняет — за таким вызовом их версий нет, и чтение после вызова видит
//! значение до него. Таблица остаётся в [`SsaFunc::call_keeps`]: исполнитель
//! и выход из SSA портят за вызовом ровно то же.

use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::{SmallVec, smallvec};
use vect_ir::{
    BlockId, BlockIr, CallKeeps, Cfg, ImageHashMap, Location, Op, OpCode, Operand, Origin, Phi,
    RegisterLayout, Space, SsaBlock, SsaFunc, SsaOp, ValueId, Varnode,
};

use vect_vir_interp::clobber;

use crate::LiftedFunc;

mod control;

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum SsaBuildError {
    /// Функция поднялась не целиком: SSA по функции с дырами лгала бы о
    /// том, какая версия куда доходит.
    #[error("функция поднята не целиком")]
    Incomplete,
    /// Варнод не лежит целиком ни в одном слоте раскладки — или он вообще не
    /// регистр и не временная величина.
    #[error("варнод {0} не лежит ни в одном слоте раскладки")]
    NoSlot(Varnode),
    /// У CFG нет входного блока.
    #[error("у функции нет входного блока")]
    NoEntry,
    /// Временная величина прочитана раньше, чем записана в той же
    /// инструкции. Лифтер нумерует временные с нуля в каждой инструкции, и
    /// чтение через предшественников или из предыдущей инструкции молча
    /// подсунуло бы чужое значение — а `validate()` этого не видит.
    #[error("временная {0} прочитана раньше записи в своей инструкции")]
    TempReadBeforeWrite(Varnode),
    /// Нарушен собственный инвариант построителя (ENG-10): удалённая
    /// тривиальная φ всё ещё читается. Ошибка этого кода, а не входа, — но
    /// отказ одной функции, а не паника всего анализа.
    #[error("внутренний инвариант построения SSA: {0}")]
    Internal(String),
    /// MEM-1b: функция больше бюджета SSA — операций Low больше предела
    /// (дизайн 2026-10-05 §2.6: «ядро ≤ 512 МБ на вызов»; SSA функции из
    /// 1,65 млн операций — 579 МиБ за вызов). Отказ с числами, а не ядро на
    /// гигабайты; порог — у вызывающего (`vect_db::SSA_OPS_MAX`).
    #[error("функция больше бюджета SSA: {ops} операций Low > {limit}")]
    TooLarge { ops: usize, limit: usize },
}

/// Построить SSA по поднятой функции.
///
/// Блоки заполняются в порядке арены `func.ir` — по адресам. Блок считается
/// заполненным после перевода всех его операций и запечатывается, когда
/// заполнены все его предшественники, — тогда φ в нём можно завершить.
/// Точка входа, на которую ведёт ребро, получает синтетический входной блок
/// (см. модульный комментарий); [`SsaFunc::entry`] тогда — он.
///
/// Инварианты результата (`SsaFunc::validate`) проверяются только под
/// `debug_assert!`: в release построение им не платит, и тот, кому нужна
/// гарантия там, зовёт `validate()` сам.
///
/// # Errors
///
/// `Incomplete`, если хоть одна инструкция отказана лифтером; `NoEntry`,
/// если у CFG нет входного блока; `NoSlot`, если операция читает или пишет
/// варнод вне слотов раскладки; `TempReadBeforeWrite`, если временная
/// читается раньше записи в своей инструкции.
pub fn build_ssa(
    func: &LiftedFunc,
    cfg: &Cfg,
    layout: &RegisterLayout,
) -> Result<SsaFunc, SsaBuildError> {
    build_ssa_with_purges(func, cfg, layout, &ImageHashMap::default())
}

/// Как [`build_ssa`], но за `Call` по адресу `at` из `purges` построитель
/// ставит `sp = sp + ширина указателя + purges[at]`: вызываемый снял со стека
/// не только адрес возврата, но и `purges[at]` байт аргументов (`ret N`).
/// Вызова нет в таблице — только ширина указателя, как у [`build_ssa`].
/// Ключ — адрес инструкции вызова, не цели: у `CallInd` цели нет, а у
/// `Call` она есть, но снятие — свойство точки вызова.
///
/// # Errors
///
/// Те же, что у [`build_ssa`].
pub fn build_ssa_with_purges(
    func: &LiftedFunc,
    cfg: &Cfg,
    layout: &RegisterLayout,
    purges: &ImageHashMap<u64, u32>,
) -> Result<SsaFunc, SsaBuildError> {
    build_ssa_with_keeps(func, cfg, layout, purges, &CallKeeps::default())
}

/// Как [`build_ssa_with_purges`], но вызов по адресу `at` не заводит версий
/// слотов `keeps.at(at)` (CS-3): вызываемый доказанно их сохраняет, и
/// значение до вызова живёт сквозь него. Таблица ложится в
/// [`SsaFunc::call_keeps`] — по ней SSA исполняют и выводят из SSA.
///
/// # Errors
///
/// Те же, что у [`build_ssa`].
pub fn build_ssa_with_keeps(
    func: &LiftedFunc,
    cfg: &Cfg,
    layout: &RegisterLayout,
    purges: &ImageHashMap<u64, u32>,
    keeps: &CallKeeps,
) -> Result<SsaFunc, SsaBuildError> {
    if !func.is_complete() {
        return Err(SsaBuildError::Incomplete);
    }
    let entry = cfg.entry().ok_or(SsaBuildError::NoEntry)?;
    let mut b = Builder::new(func, cfg, layout.clone(), entry, purges)?;
    b.ssa.call_keeps = keeps.clone();
    for bi in std::mem::take(&mut b.plan) {
        // Блок без предшественников — вход или недостижимый — запечатан
        // до заполнения: тогда чтения в нём сразу дают Entry-значения,
        // а не φ, которую тут же пришлось бы удалять как тривиальную.
        b.seal_if_ready(bi.id);
        b.fill_block(&bi)?;
        b.mark_filled_and_seal_ready(bi.id);
    }
    b.seal_all_remaining();
    let ssa = b.finish()?;
    debug_assert_eq!(ssa.validate(), Ok(()));
    Ok(ssa)
}

struct Builder<'a> {
    plan: Vec<BlockIr>,
    continuation: Vec<Option<BlockId>>,
    /// Операции Low с адресами, по индексу арены: `BlockIr::ops` — диапазон
    /// в ней.
    ops: Vec<(u64, &'a Op)>,
    ssa: SsaFunc,
    /// Идентификаторы блоков по индексу: `BlockId` снаружи не конструируется.
    ids: Vec<BlockId>,
    /// Текущее значение каждого слота — по блокам.
    current_def: Vec<ImageHashMap<Varnode, ValueId>>,
    sealed: Vec<bool>,
    filled: Vec<bool>,
    /// φ, заведённые до запечатывания блока: аргументы им добавит `seal_block`.
    incomplete: Vec<Vec<(Varnode, ValueId)>>,
    /// `Origin::Entry` по слоту — одно значение на слот.
    entry_values: ImageHashMap<Varnode, ValueId>,
    /// Чем заменена удалённая тривиальная φ (см. модульный комментарий).
    forwarded: FxHashMap<ValueId, ValueId>,
    /// Удалённые φ — выбрасываются из `values` в `finish`.
    removed: Vec<bool>,
    /// Где читается каждое φ-значение: φ (блок, её выход), у которых оно
    /// среди аргументов, и операции (блок, индекс), у которых оно на входе.
    /// Заменять при удалении тривиальной φ приходится только φ-значения, и
    /// список использований делает замену пропорциональной им, а не всей
    /// функции: обход функции на каждое удаление — это шестнадцать тысяч
    /// удалений на сто тысяч операций у самой большой функции notepad.
    /// Списки только растут; запись, уже заменённая, при следующей замене
    /// просто не совпадёт.
    phi_uses: FxHashMap<ValueId, Vec<(BlockId, ValueId)>>,
    op_uses: FxHashMap<ValueId, Vec<(BlockId, usize)>>,
    /// Адрес инструкции, чья операция переводится сейчас: его получают
    /// синтетические `SubPiece`/`Piece` кусков.
    addr: u64,
    /// Инструкция, чьи операции переводятся сейчас: на её границе из
    /// `current_def` выбрасываются временные — они живут внутри одной
    /// инструкции, и версия из предыдущей не должна быть видна следующей.
    insn: Option<(BlockId, u64)>,
    /// Что вызов портит — по режиму функции; только слоты раскладки.
    volatile: Vec<Varnode>,
    /// Режим функции: ширина указателя для возврата стека после вызова.
    bits: u32,
    /// Снятие аргументов вызываемым по адресу вызова — сверх ширины
    /// указателя (см. [`build_ssa_with_purges`]).
    purges: &'a ImageHashMap<u64, u32>,
    /// φ, чьи аргументы сейчас собираются (`Frame::Operands`): каскад
    /// удаления тривиальных φ их не трогает (ANA-6).
    phi_in_progress: FxHashSet<ValueId>,
    /// Переиспользуемые буферы `run_frames`.
    scratch_frames: Vec<Frame>,
    scratch_results: Vec<ValueId>,
    scratch_pending: ImageHashMap<(BlockId, Varnode), u64>,
}

/// Кадр развёрнутой рекурсии `readVariable` / `addPhiOperands` (ANA-4).
#[derive(Clone, Copy)]
enum Frame {
    /// Прочитать `slot` в `block`; результат — на стек результатов.
    Read { block: BlockId, slot: Varnode },
    /// Результат чтения у единственного предшественника (на вершине стека
    /// результатов) — записать и в `block`.
    WriteBack { block: BlockId, slot: Varnode },
    /// Аргументы φ по предшественникам: `next` — индекс следующего
    /// предшественника; при `next > 0` на вершине стека результатов —
    /// аргумент от предшественника `next - 1`. `write_back` — записать итог
    /// в `current_def` блока (чтение), или нет (запечатывание).
    Operands { block: BlockId, slot: Varnode, phi: ValueId, next: usize, write_back: bool },
}

impl<'a> Builder<'a> {
    fn new(
        func: &'a LiftedFunc,
        cfg: &Cfg,
        layout: RegisterLayout,
        entry: BlockId,
        purges: &'a ImageHashMap<u64, u32>,
    ) -> Result<Self, SsaBuildError> {
        // Волатильный слот, которого в раскладке нет, не версионируется
        // вовсе — как и любой регистр вне раскладки.
        let volatile: Vec<Varnode> = clobber::volatile_slots(func.bits)
            .into_iter()
            .filter(|&s| layout.slot_of(s) == Some(s))
            .collect();
        let mut ssa = SsaFunc::new(layout, entry, func.entry, func.end);
        ssa.copy_indirect_completeness(cfg);
        let mut ids = Vec::with_capacity(cfg.len());
        for (id, bb) in cfg.blocks() {
            ids.push(id);
            ssa.add_block(SsaBlock {
                id,
                start: bb.start,
                end: bb.end,
                phis: Vec::new(),
                ops: Vec::new(),
                succs: bb.succs.to_vec(),
                preds: Vec::new(),
                live_out_candidates: Vec::new(),
            });
        }
        let ops: Vec<_> = func.ir.ops().map(|(id, op)| (func.ir.addr_of(id), op)).collect();
        let (plan, mut continuation) = control::normalize(&mut ssa, func, cfg, &ops)?;
        ids = ssa.blocks.iter().map(|b| b.id).collect();
        // `preds` — из `succs`, по возрастанию id предшественника.
        for &id in &ids {
            for succ in ssa.block(id).succs.clone() {
                ssa.block_mut(succ).preds.push(id);
            }
        }
        // Вход внутри цикла: синтетический блок перед ним — последним
        // идентификатором, без операций, а потому заполнен и запечатан с
        // самого начала; чтение в нём даёт `Entry`-значение.
        let synthetic = (!ssa.block(entry).preds.is_empty()).then(|| ssa.add_synthetic_entry());
        ids.extend(synthetic);
        continuation.extend(synthetic.map(|_| None));
        let n = ids.len();
        let mut sealed = vec![false; n];
        let mut filled = vec![false; n];
        if let Some(s) = synthetic {
            sealed[s.index()] = true;
            filled[s.index()] = true;
        }
        Ok(Self {
            plan,
            continuation,
            ops,
            ssa,
            ids,
            current_def: vec![ImageHashMap::default(); n],
            sealed,
            filled,
            incomplete: vec![Vec::new(); n],
            entry_values: ImageHashMap::default(),
            forwarded: FxHashMap::default(),
            removed: Vec::new(),
            phi_uses: FxHashMap::default(),
            op_uses: FxHashMap::default(),
            addr: 0,
            insn: None,
            volatile,
            bits: func.bits,
            purges,
            phi_in_progress: FxHashSet::default(),
            scratch_frames: Vec::new(),
            scratch_results: Vec::new(),
            scratch_pending: ImageHashMap::default(),
        })
    }

    // ── Переменные (Braun et al., §2) ────────────────────────────────────

    fn write_variable(&mut self, block: BlockId, slot: Varnode, v: ValueId) {
        self.current_def[block.index()].insert(slot, v);
    }

    /// `readVariable` бумаги — без рекурсии (ANA-4).
    ///
    /// Рекурсивный вариант уходит в глубину на длину цепочки блоков: чтение
    /// слота, не тронутого с входа, идёт через предшественников до самого
    /// входа, и на ста тысячах блоков это переполнение стека — аварийное
    /// завершение процесса, а не паника. Здесь рекурсия развёрнута в явный
    /// стек кадров [`Frame`] и стек результатов; порядок действий — ровно
    /// тот же, что у рекурсии (значения заводятся в том же порядке, и
    /// нумерация SSA не меняется).
    fn read_variable(&mut self, block: BlockId, slot: Varnode) -> ValueId {
        // Быстрый путь — слот уже определён в блоке: без кадров.
        if let Some(&v) = self.current_def[block.index()].get(&slot) {
            let v = self.resolve(v);
            self.write_variable(block, slot, v);
            return v;
        }
        self.run_frames(Frame::Read { block, slot })
    }

    /// `addPhiOperands` бумаги для φ, заведённой до запечатывания блока:
    /// результат (сама φ или её замена) вызывающему не нужен.
    fn add_phi_operands(&mut self, block: BlockId, slot: Varnode, phi: ValueId) {
        self.phi_in_progress.insert(phi);
        self.run_frames(Frame::Operands { block, slot, phi, next: 0, write_back: false });
    }

    /// Исполнить кадр `root` и всё, что он породит; вернуть его результат.
    fn run_frames(&mut self, root: Frame) -> ValueId {
        // Буферы — из построителя: `run_frames` не реентерабелен (ни
        // каскад, ни `entry_value` чтений не запускают), и чтение на каждый
        // операнд не должно стоить трёх выделений.
        let mut frames = std::mem::take(&mut self.scratch_frames);
        let mut results = std::mem::take(&mut self.scratch_results);
        // Блоки с единственным предшественником, чьё чтение ещё ждёт ответа
        // (`WriteBack` на стеке), с «эпохой» — числом φ со многими
        // предшественниками, заведённых к моменту входа. Повторный вход в
        // такой блок в той же эпохе — цикл из одних блоков с одним
        // предшественником, в котором слот нигде не определён: рекурсия
        // бумаги здесь не останавливалась. До такого цикла не дойти от
        // входа, значение не определено ни на одном пути — это значение слота
        // на входе, как у φ без настоящих аргументов. Если же с тех пор
        // заведена φ, цепочка упрётся в неё (её блок уже в `current_def`), и
        // повторный вход — обычное чтение, как у рекурсии.
        let mut pending = std::mem::take(&mut self.scratch_pending);
        let mut epoch = 0u64;
        frames.clear();
        results.clear();
        pending.clear();
        if matches!(root, Frame::Operands { .. }) {
            epoch += 1;
        }
        frames.push(root);
        while let Some(frame) = frames.pop() {
            match frame {
                Frame::Read { block, slot } => {
                    if let Some(&v) = self.current_def[block.index()].get(&slot) {
                        let v = self.resolve(v);
                        self.write_variable(block, slot, v);
                        results.push(v);
                        continue;
                    }
                    if pending.get(&(block, slot)) == Some(&epoch) {
                        let v = self.entry_value(slot);
                        results.push(v);
                        continue;
                    }
                    let n_preds = self.ssa.block(block).preds.len();
                    if !self.sealed[block.index()] {
                        let phi = self.new_phi(block, slot);
                        self.incomplete[block.index()].push((slot, phi));
                        self.write_variable(block, slot, phi);
                        results.push(phi);
                    } else if n_preds == 0 {
                        // Вход функции — или недостижимый блок.
                        let v = self.entry_value(slot);
                        self.write_variable(block, slot, v);
                        results.push(v);
                    } else if n_preds == 1 {
                        let pred = self.ssa.block(block).preds[0];
                        pending.insert((block, slot), epoch);
                        frames.push(Frame::WriteBack { block, slot });
                        frames.push(Frame::Read { block: pred, slot });
                    } else {
                        let phi = self.new_phi(block, slot);
                        // Записать до обхода предшественников: цикл вернётся
                        // сюда и прочитает эту же φ, а не заведёт вторую.
                        self.write_variable(block, slot, phi);
                        self.phi_in_progress.insert(phi);
                        epoch += 1;
                        frames.push(Frame::Operands {
                            block,
                            slot,
                            phi,
                            next: 0,
                            write_back: true,
                        });
                    }
                }
                Frame::WriteBack { block, slot } => {
                    pending.remove(&(block, slot));
                    let v = *results.last().expect("кадр чтения оставил результат");
                    self.write_variable(block, slot, v);
                }
                Frame::Operands { block, slot, phi, next, write_back } => {
                    if next > 0 {
                        let arg = results.pop().expect("кадр чтения оставил результат");
                        let pred = self.ssa.block(block).preds[next - 1];
                        // ANA-6: φ в процессе заполнения каскад не удаляет
                        // (`phi_in_progress`), так что она на месте; но и
                        // если нет — аргумент удалённой φ просто не нужен.
                        if let Some(p) = self.phi_mut(block, phi) {
                            p.args.push((pred, arg));
                            self.note_phi_use(arg, block, phi);
                        }
                    }
                    if let Some(&pred) = self.ssa.block(block).preds.get(next) {
                        frames.push(Frame::Operands {
                            block,
                            slot,
                            phi,
                            next: next + 1,
                            write_back,
                        });
                        frames.push(Frame::Read { block: pred, slot });
                    } else {
                        self.phi_in_progress.remove(&phi);
                        let v = self.try_remove_trivial_phi(block, phi);
                        if write_back {
                            self.write_variable(block, slot, v);
                        }
                        results.push(v);
                    }
                }
            }
        }
        debug_assert_eq!(results.len(), 1, "один корневой кадр — один результат");
        let v = results.pop().expect("корневой кадр оставил результат");
        self.scratch_frames = frames;
        self.scratch_results = results;
        self.scratch_pending = pending;
        v
    }

    /// φ, все аргументы которой — она сама или одно и то же значение,
    /// заменяется этим значением. Если после замены тривиальной стала
    /// другая φ, читавшая эту, — и она тоже.
    ///
    /// Каскад — явным стеком, в том же порядке, что у рекурсии бумаги
    /// (прямой обход: пользователь и весь его каскад — раньше следующего
    /// пользователя). φ, чьи аргументы ещё собираются (`phi_in_progress`),
    /// каскад не трогает (ANA-6): по неполному списку аргументов она может
    /// выглядеть тривиальной, а вызывающий ещё допишет в неё аргументы.
    /// Её проверит сам вызывающий, когда список будет полон.
    fn try_remove_trivial_phi(&mut self, block: BlockId, phi: ValueId) -> ValueId {
        let Some(same) = self.remove_if_trivial(block, phi, &mut Vec::new()) else {
            // Не тривиальна — или уже удалена раньше.
            return self.resolve(phi);
        };
        // `same` может быть одной из этих же φ — и уже удалённой каскадом:
        // φ₁ = φ(φ₂, φ₂) заменяется на φ₂, а φ₂ = φ(φ₁, x) после замены
        // становится φ(φ₂, x) и уходит вслед за ней. Вернуть φ₂ значило бы
        // отдать вызывающему значение, которого больше нет.
        self.resolve(same)
    }

    /// Удалить `phi`, если она тривиальна, и прогнать каскад по её
    /// пользователям. `Some(same)` — чем она заменена.
    fn remove_if_trivial(
        &mut self,
        block: BlockId,
        phi: ValueId,
        stack: &mut Vec<(BlockId, ValueId)>,
    ) -> Option<ValueId> {
        let first = self.remove_one_trivial(block, phi, stack)?;
        while let Some((ub, u)) = stack.pop() {
            if self.phi_in_progress.contains(&u) {
                continue;
            }
            self.remove_one_trivial(ub, u, stack);
        }
        Some(first)
    }

    /// Один шаг каскада: если `phi` ещё в блоке и тривиальна — заменить и
    /// удалить её, а её пользователей положить на `stack` (в обратном
    /// порядке, чтобы первый снялся первым).
    fn remove_one_trivial(
        &mut self,
        block: BlockId,
        phi: ValueId,
        stack: &mut Vec<(BlockId, ValueId)>,
    ) -> Option<ValueId> {
        // Уже удалена вложенным шагом — как пользователь другой
        // тривиальной φ.
        let p = self.phi_ref(block, phi)?;
        let mut same: Option<ValueId> = None;
        for &(_, arg) in &p.args {
            if Some(arg) == same || arg == phi {
                continue;
            }
            if same.is_some() {
                return None;
            }
            same = Some(arg);
        }
        let same = match same {
            Some(s) => s,
            // Ни одного настоящего аргумента: φ читает только себя — значение
            // не определено ни на одном пути, и это значение слота на входе.
            None => self.entry_value(self.slot_of_value(phi)),
        };
        let users = self.replace_uses(phi, same);
        self.remove_phi(block, phi, same);
        stack.extend(users.into_iter().rev().filter(|&(_, u)| u != phi));
        Some(same)
    }

    // ── Запечатывание ────────────────────────────────────────────────────

    fn seal_block(&mut self, block: BlockId) {
        for (slot, phi) in std::mem::take(&mut self.incomplete[block.index()]) {
            self.add_phi_operands(block, slot, phi);
        }
        self.sealed[block.index()] = true;
    }

    fn seal_if_ready(&mut self, block: BlockId) {
        if !self.sealed[block.index()]
            && self.ssa.block(block).preds.iter().all(|p| self.filled[p.index()])
        {
            self.seal_block(block);
        }
    }

    fn mark_filled_and_seal_ready(&mut self, block: BlockId) {
        self.filled[block.index()] = true;
        // Запечатать всех преемников, у которых все предшественники
        // заполнены, — и себя, если цикл замкнут на себя.
        for cand in std::iter::once(block).chain(self.ssa.block(block).succs.clone()) {
            self.seal_if_ready(cand);
        }
    }

    /// Хвосты: блоки, чей предшественник так и не заполнился, — быть их не
    /// должно, потому что заполняются все блоки, но незапечатанный блок
    /// оставил бы φ без аргументов.
    fn seal_all_remaining(&mut self) {
        for i in 0..self.ids.len() {
            if !self.sealed[i] {
                self.seal_block(self.ids[i]);
            }
        }
    }

    // ── Значения и φ ─────────────────────────────────────────────────────

    fn new_phi(&mut self, block: BlockId, slot: Varnode) -> ValueId {
        let output = self.ssa.new_value(Location::Slot(slot), slot.size, Origin::Phi);
        self.ssa.block_mut(block).phis.push(Phi { output, args: Vec::new() });
        output
    }

    fn entry_value(&mut self, slot: Varnode) -> ValueId {
        if let Some(&v) = self.entry_values.get(&slot) {
            return v;
        }
        let v = self.ssa.new_value(Location::Slot(slot), slot.size, Origin::Entry);
        self.entry_values.insert(slot, v);
        v
    }

    fn slot_of_value(&self, v: ValueId) -> Varnode {
        match self.ssa.values[v.index()].location {
            Location::Slot(s) => s,
            Location::Scratch => unreachable!("у φ всегда есть слот"),
        }
    }

    /// Куда в конце концов ведёт замена: φ могла быть заменена φ, которую
    /// потом заменили тоже.
    ///
    /// With path compression: every φ on the way is forwarded to the end
    /// straight away (the same end — the answer does not change). A chain
    /// of blocks each reached from the one after it (`jmp L_n`, `L_i: jmp
    /// L_(i-1)`) forwards the φ of each block to the next one's; walked in
    /// full at each read of the final pass, that was quadratic in the blocks
    /// (50 000 blocks: minutes).
    fn resolve(&mut self, v: ValueId) -> ValueId {
        let mut end = v;
        while let Some(&to) = self.forwarded.get(&end) {
            end = to;
        }
        let mut cur = v;
        while let Some(&to) = self.forwarded.get(&cur) {
            if to == end {
                break;
            }
            self.forwarded.insert(cur, end);
            cur = to;
        }
        end
    }

    fn phi_ref(&self, block: BlockId, phi: ValueId) -> Option<&Phi> {
        self.ssa.block(block).phis.iter().find(|p| p.output == phi)
    }

    fn phi_mut(&mut self, block: BlockId, phi: ValueId) -> Option<&mut Phi> {
        self.ssa.block_mut(block).phis.iter_mut().find(|p| p.output == phi)
    }

    fn is_phi(&self, v: ValueId) -> bool {
        self.ssa.values[v.index()].origin == Origin::Phi
    }

    fn note_phi_use(&mut self, v: ValueId, block: BlockId, user: ValueId) {
        if self.is_phi(v) {
            self.phi_uses.entry(v).or_default().push((block, user));
        }
    }

    fn note_op_use(&mut self, v: ValueId, block: BlockId, index: usize) {
        if self.is_phi(v) {
            self.op_uses.entry(v).or_default().push((block, index));
        }
    }

    /// Заменить все чтения `phi` на `to` — по спискам использований, а не
    /// обходом функции, — и вернуть φ, которые её читали: им предстоит
    /// проверка на тривиальность. `live_out_candidates` здесь не трогается:
    /// он заполняется в `finish`, когда удалять уже нечего.
    fn replace_uses(&mut self, phi: ValueId, to: ValueId) -> Vec<(BlockId, ValueId)> {
        let users = self.phi_uses.remove(&phi).unwrap_or_default();
        for &(ub, u) in &users {
            if let Some(p) = self.phi_mut(ub, u) {
                for (_, arg) in &mut p.args {
                    if *arg == phi {
                        *arg = to;
                    }
                }
                self.note_phi_use(to, ub, u);
            }
        }
        for (ob, index) in self.op_uses.remove(&phi).unwrap_or_default() {
            for input in &mut self.ssa.block_mut(ob).ops[index].inputs {
                if *input == Operand::Value(phi) {
                    *input = Operand::Value(to);
                }
            }
            self.note_op_use(to, ob, index);
        }
        users
    }

    fn remove_phi(&mut self, block: BlockId, phi: ValueId, replacement: ValueId) {
        self.ssa.block_mut(block).phis.retain(|p| p.output != phi);
        self.forwarded.insert(phi, replacement);
        if self.removed.len() <= phi.index() {
            self.removed.resize(phi.index() + 1, false);
        }
        self.removed[phi.index()] = true;
    }

    fn emit(&mut self, block: BlockId, op: SsaOp) {
        let index = self.ssa.block(block).ops.len();
        for input in &op.inputs {
            if let Operand::Value(v) = *input {
                self.note_op_use(v, block, index);
            }
        }
        self.ssa.block_mut(block).ops.push(op);
    }

    // ── Перевод операций ─────────────────────────────────────────────────

    fn fill_block(&mut self, bi: &BlockIr) -> Result<(), SsaBuildError> {
        // Temps survive only a continuation of the SAME instruction. Their
        // unique incoming edge dominates every use; registers use normal phis.
        if let Some(pred) = self.continuation[bi.id.index()]
            && let Some(&(addr, _)) = self.ops.get(bi.ops.start)
            && self.insn == Some((pred, addr))
        {
            let temps: Vec<_> = self.current_def[pred.index()]
                .iter()
                .filter(|(v, _)| v.space == Space::Temp)
                .map(|(&v, &id)| (v, id))
                .collect();
            self.current_def[bi.id.index()].extend(temps);
            self.insn = Some((bi.id, addr));
        }
        for i in bi.ops.clone() {
            let (addr, op) = self.ops[i];
            self.lower_op(bi.id, op, addr)?;
        }
        Ok(())
    }

    fn lower_op(&mut self, block: BlockId, op: &Op, addr: u64) -> Result<(), SsaBuildError> {
        self.addr = addr;
        if self.insn != Some((block, addr)) {
            self.insn = Some((block, addr));
            self.current_def[block.index()].retain(|vn, _| vn.space != Space::Temp);
        }
        // Все входы читаются до записи выхода — так же, как в Low.
        let inputs: SmallVec<[Operand; 2]> =
            op.inputs.iter().map(|vn| self.read_operand(block, *vn)).collect::<Result<_, _>>()?;
        // Место уточнит `write_operand`: полная запись слота — версия слота,
        // частичная — кусок, из которого версию соберёт `Piece`.
        let output = op.output.map(|vn| self.ssa.new_value(Location::Scratch, vn.size, Origin::Op));
        self.emit(block, SsaOp { code: op.code, output, inputs, addr });
        if let (Some(vn), Some(out)) = (op.output, output) {
            self.write_operand(block, vn, out)?;
        }
        if matches!(op.code, OpCode::Call | OpCode::CallInd) {
            self.call_returns(block, addr)?;
        }
        Ok(())
    }

    /// Вызов по адресу `addr` вернулся: каждый волатильный слот — новая
    /// версия `Origin::Call { at: addr }` (см. модульный комментарий), затем
    /// `rsp = rsp + ширина указателя + purges[addr]` — той же дорогой, что и
    /// `add rsp, 8` лифтера, так что под 32-битным режимом это частичная
    /// запись слота с `SubPiece`/`Piece`, как у самого лифтера.
    fn call_returns(&mut self, block: BlockId, addr: u64) -> Result<(), SsaBuildError> {
        for slot in self.volatile.clone() {
            if self.ssa.call_keeps.keeps(addr, slot) {
                continue;
            }
            let v = self.ssa.new_value(Location::Slot(slot), slot.size, Origin::Call { at: addr });
            self.write_variable(block, slot, v);
        }
        let sp = clobber::stack_pointer(self.bits);
        let purge = self.purges.get(&addr).copied().unwrap_or(0);
        let step = u64::from(clobber::pointer_size(self.bits)) + u64::from(purge);
        let step = Varnode::constant(step, sp.size);
        let pop = Op::with_output(OpCode::IntAdd, sp, &[sp, step]);
        self.lower_op(block, &pop, addr)
    }

    fn read_operand(&mut self, block: BlockId, vn: Varnode) -> Result<Operand, SsaBuildError> {
        match vn.space {
            Space::Const => Ok(Operand::Const { value: vn.offset, size: vn.size }),
            // Временная — сама себе слот и живёт внутри инструкции: читается
            // только то, что эта же инструкция уже записала, и никогда —
            // через предшественников.
            Space::Temp => match self.current_def[block.index()].get(&vn) {
                Some(&v) => Ok(Operand::Value(v)),
                None => Err(SsaBuildError::TempReadBeforeWrite(vn)),
            },
            Space::Register => {
                let slot = self.ssa.layout.slot_of(vn).ok_or(SsaBuildError::NoSlot(vn))?;
                let cur = self.read_variable(block, slot);
                if slot == vn {
                    return Ok(Operand::Value(cur));
                }
                // Кусок слота — явным SubPiece; его результат — не слот, а
                // синтетическое значение (Scratch): в регистровый файл его
                // писать некуда.
                let out = self.ssa.new_value(Location::Scratch, vn.size, Origin::Op);
                self.emit(block, subpiece(out, cur, vn.offset - slot.offset, self.addr));
                Ok(Operand::Value(out))
            }
            // Память в Low всегда через Load/Store с варнодом-адресом; прямых
            // Ram-варнодов лифтер не порождает, а Stack в A2 не заведён.
            Space::Ram | Space::Stack => Err(SsaBuildError::NoSlot(vn)),
        }
    }

    /// Записать значение `x` (шириной `vn.size`) в `vn`: полная запись
    /// делает `x` версией слота, частичная собирает новую версию из
    /// нетронутых краёв текущей и `x` (спек §5.2).
    fn write_operand(
        &mut self,
        block: BlockId,
        vn: Varnode,
        x: ValueId,
    ) -> Result<(), SsaBuildError> {
        let slot = self.ssa.layout.slot_of(vn).ok_or(SsaBuildError::NoSlot(vn))?;
        if slot == vn {
            self.ssa.values[x.index()].location = Location::Slot(slot);
            self.write_variable(block, slot, x);
            return Ok(());
        }
        let cur = self.read_variable(block, slot);
        let addr = self.addr;
        let lo_w = (vn.offset - slot.offset) as u16;
        let hi_w = (slot.end() - vn.end()) as u16;
        let mut acc = x;
        if lo_w > 0 {
            let lo = self.ssa.new_value(Location::Scratch, lo_w, Origin::Op);
            self.emit(block, subpiece(lo, cur, 0, addr));
            let joined = self.ssa.new_value(Location::Scratch, lo_w + vn.size, Origin::Op);
            self.emit(block, piece(joined, acc, lo, addr));
            acc = joined;
        }
        if hi_w > 0 {
            let hi = self.ssa.new_value(Location::Scratch, hi_w, Origin::Op);
            self.emit(block, subpiece(hi, cur, vn.end() - slot.offset, addr));
            let joined = self.ssa.new_value(Location::Scratch, slot.size, Origin::Op);
            self.emit(block, piece(joined, hi, acc, addr));
            acc = joined;
        }
        self.ssa.values[acc.index()].location = Location::Slot(slot);
        self.write_variable(block, slot, acc);
        Ok(())
    }

    // ── Завершение ───────────────────────────────────────────────────────

    /// Заполнить `live_out_candidates` и выбросить удалённые φ из `values`.
    fn finish(mut self) -> Result<SsaFunc, SsaBuildError> {
        // Текущее значение каждого регистрового слота на выходе каждого
        // блока — включая слоты, которых блок не касался: их версия
        // доходит от предшественников, и DCE, укореняясь в этом списке,
        // обязан её увидеть. Все блоки запечатаны, так что чтение здесь
        // заводит только те φ, что действительно сливают разные версии.
        // Синтетический вход не в счёт: на его выходе одни `Entry`-значения,
        // которые DCE не удаляет, — его список остаётся пустым, и чтение
        // в нём заводило бы `Entry`-значения, которых никто не читает.
        //
        // Сначала все чтения, потом снимок: удаление тривиальной φ при
        // чтении в одном блоке не должно застать уже записанный список
        // другого.
        let slots = self.ssa.layout.slots().to_vec();
        let synthetic = self.ssa.synthetic_entry.then_some(self.ssa.entry);
        let ids: Vec<BlockId> =
            self.ids.iter().copied().filter(|&b| Some(b) != synthetic).collect();
        for &block in &ids {
            for &s in &slots {
                self.read_variable(block, s);
            }
        }
        for &block in &ids {
            let out: Vec<(Varnode, ValueId)> =
                slots.iter().map(|&s| (s, self.read_variable(block, s))).collect();
            self.ssa.block_mut(block).live_out_candidates = out;
        }
        let mut ssa = self.ssa;
        ssa.try_compact(&self.removed).map_err(SsaBuildError::Internal)?;
        Ok(ssa)
    }
}

fn subpiece(out: ValueId, from: ValueId, byte_offset: u64, addr: u64) -> SsaOp {
    SsaOp {
        code: OpCode::SubPiece,
        output: Some(out),
        inputs: smallvec![Operand::Value(from), Operand::Const { value: byte_offset, size: 1 }],
        addr,
    }
}

/// `out = hi:lo` — старшая часть первым входом, как у `mul`.
fn piece(out: ValueId, hi: ValueId, lo: ValueId, addr: u64) -> SsaOp {
    SsaOp {
        code: OpCode::Piece,
        output: Some(out),
        inputs: smallvec![Operand::Value(hi), Operand::Value(lo)],
        addr,
    }
}
