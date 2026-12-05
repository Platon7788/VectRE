//! Исполнение SSA — второй исполнитель на той же машине.
//!
//! [`Machine::run_ssa`] гоняет [`SsaFunc`] на той же регистровой машине, что
//! и `run` гоняет Low: φ разрешаются по предшественнику (из какого блока
//! пришли), каждое определение со слотом пишется **сквозь** в регистровый
//! файл — так регистры после исполнения сравнимы с исполнением Low тем же
//! кодом, — а `Call`/`CallInd` возвращается: волатильные слоты получают
//! синтетику по адресу вызова ([`crate::clobber`]), значения `Origin::Call`
//! этого вызова — те же числа, исполнение идёт дальше. Разбор адресов — по
//! началам блоков; чем это отличается от `run`, сказано у самого метода.
//!
//! Арифметика здесь не переписывается: каждая `SsaOp` переводится в `Op`
//! над временными варнодами и отдаётся `step_op`. Так у оракула 2 две
//! стороны отличаются только тем, что проверяется, — построением SSA и
//! проходами, — а не второй редакцией семантики операций.

use vect_ir::{
    BlockId, ImageHashMap, Location, Op, Operand, Origin, SsaFunc, SsaOp, ValueId, Varnode,
};

use crate::{InterpError, Machine, Stop, clobber};

/// Смещение временных, через которые SSA-значения проходят в `step_op`.
/// Заведомо выше временных лифтера: те нумеруются с нуля внутри инструкции.
const SCRATCH: u64 = 1 << 40;

/// Временная под значение `v` шириной `size`.
///
/// Шаг в шестнадцать байт — ширина самого широкого значения; временные в
/// машине ключуются смещением, а не байтами, так что перекрытие не
/// случилось бы и без шага, но с ним смещения читаются как адреса.
fn scratch(v: ValueId, size: u16) -> Varnode {
    Varnode::temp(SCRATCH + v.index() as u64 * 16, size)
}

/// Куда ведёт адрес: в блок, на выход или наружу функции.
enum Target {
    Block(BlockId),
    Stop(Stop),
}

impl Machine {
    /// Исполнить SSA `f` с `entry` до `exit`.
    ///
    /// Значения лежат в таблице по `ValueId`. `Entry`-значения снимаются с
    /// регистрового файла до первой операции: это значение слота **на
    /// входе**, и читать его позже — после того, как какое-то определение
    /// того же слота уже записано сквозь, — значило бы прочитать не то.
    /// Каждое определение со слотом пишется и в регистровый файл — так после
    /// исполнения регистры машины сравнимы с исполнением Low тем же кодом.
    /// φ разрешаются параллельно: сначала все аргументы читаются, потом все
    /// выходы пишутся.
    ///
    /// Переходы — по адресу: `exit` — выход, **начало блока** — этот блок,
    /// всё остальное — `Left`. Блок, чья последняя операция перехода не
    /// взяла, проваливается в блок, начинающийся на его `end`; нет такого
    /// блока — `end` разбирается как цель перехода. Косвенный переход и
    /// возврат (`BranchInd`, `Return`) — переход, если цель — начало
    /// преемника текущего блока; иначе `Left(цель)`: нет дуги — нет
    /// аргумента φ (kernel32 `0x180004391`). Правило — по дуге,
    /// `is_indirect` только классификатор. Обе стороны одинаковы
    /// ([`Machine::run`]).
    /// Вызов — возврат, а не
    /// переход, даже когда цель — блок этой же функции: у такого блока нет
    /// предшественника «середина вызывающего», и его версии там ещё не
    /// произведены (см. [`Machine::run`]). На вызове машина портит
    /// волатильные слоты ([`Machine::clobber`] по `op.addr`) — независимо от
    /// того, какие из значений `Origin::Call` этого вызова пережили DCE:
    /// регистровый файл обязан совпасть с `run`, а мёртвое определение
    /// никто не читает; выжившим присваиваются те же числа. Возврат стека —
    /// явная операция построителя вслед за вызовом, машина его здесь не
    /// двигает.
    ///
    /// Синтетический вход ([`SsaFunc::synthetic_entry`]) начинается там же,
    /// где настоящий, и по адресу не находится: `entry`, равный его началу,
    /// — это он сам, а всякий переход на тот же адрес — настоящий вход, φ
    /// которого ждут предшественника-по-ребру, а не синтетику. Операций у
    /// него нет, так что он проваливается в настоящий вход, не тратя
    /// топлива: в Low такого перехода нет, и счёт обеих сторон совпадает.
    ///
    /// **Отличие от [`Machine::run`].** `run` при блоках разбирает цель
    /// *внутри* блока (адрес не на начале — `nop`, первая операция по адресу
    /// `>= t`); `run_ssa` знает только **начала** блоков — цель в середине
    /// блока для него `Left`. Разницы у оракула 2 не возникает: цели
    /// переходов в Low — константы на начала блоков, а функция с косвенным
    /// переходом в середину блока в корпусе не встретилась (встреться — это
    /// читалось бы как расхождение; сделать `run` симметричным `run_ssa`
    /// записано в план как следующий шаг).
    ///
    /// # Errors
    ///
    /// Те же, что у `run`: `Unmapped`, `DivideByZero`, `Unsupported` на
    /// интринсике, `OutOfFuel`. Сверх них — `UndefinedValue`: операция или
    /// φ читает значение, которого исполнение ещё не произвело, — это
    /// нарушение инвариантов SSA, а не свойство кода.
    pub fn run_ssa(
        &mut self,
        f: &SsaFunc,
        entry: u64,
        exit: u64,
        fuel: usize,
    ) -> Result<Stop, InterpError> {
        self.run_ssa_values(f, entry, exit, fuel).0
    }

    /// То же, что [`Machine::run_ssa`], плюс значения всех `ValueId` на
    /// момент остановки (`None` — не вычислялось). При `Err` — то, что
    /// успело вычислиться до отказа: `vals` передаётся в
    /// `Machine::run_ssa_inner` по мутируемой ссылке и остаётся заполненным
    /// ровно настолько, насколько дошло исполнение.
    pub fn run_ssa_values(
        &mut self,
        f: &SsaFunc,
        entry: u64,
        exit: u64,
        fuel: usize,
    ) -> (Result<Stop, InterpError>, Vec<Option<u128>>) {
        let mut vals: Vec<Option<u128>> = vec![None; f.values.len()];
        let result = self.run_ssa_inner(f, entry, exit, fuel, &mut vals);
        (result, vals)
    }

    fn run_ssa_inner(
        &mut self,
        f: &SsaFunc,
        entry: u64,
        exit: u64,
        fuel: usize,
        vals: &mut [Option<u128>],
    ) -> Result<Stop, InterpError> {
        for (i, def) in f.values.iter().enumerate() {
            if let (Origin::Entry, Location::Slot(slot)) = (def.origin, def.location) {
                vals[i] = Some(self.read_wide(&slot)?);
            }
        }
        let call_results = f.call_results();

        let synthetic = f.synthetic_entry.then_some(f.entry);
        // Continuations of one instruction can share its address. A machine
        // address enters the original block, never a continuation.
        let mut by_start: ImageHashMap<u64, BlockId> = ImageHashMap::default();
        for b in f.blocks.iter().filter(|b| Some(b.id) != synthetic) {
            by_start.entry(b.start).or_insert(b.id);
        }
        let resolve = |t: u64| -> Target {
            if t == exit {
                return Target::Stop(Stop::Exit);
            }
            match by_start.get(&t) {
                Some(&b) => Target::Block(b),
                None => Target::Stop(Stop::Left(t)),
            }
        };

        let mut cur = match synthetic {
            Some(s) if f.block(s).start == entry && entry != exit => s,
            _ => match resolve(entry) {
                Target::Block(b) => b,
                Target::Stop(s) => return Ok(s),
            },
        };
        let mut prev: Option<BlockId> = None;
        let mut spent = 0usize;
        loop {
            let block = f.block(cur);

            // φ — параллельно: все аргументы читаются до первой записи.
            let mut chosen: Vec<(ValueId, u128)> = Vec::with_capacity(block.phis.len());
            for phi in &block.phis {
                let arg = prev
                    .and_then(|p| phi.args.iter().find(|(b, _)| *b == p))
                    .map(|(_, v)| *v)
                    .ok_or(InterpError::UndefinedValue(phi.output.index() as u32))?;
                chosen.push((phi.output, value(vals, arg)?));
            }
            for (out, v) in chosen {
                self.define(f, vals, out, v)?;
            }

            let mut taken: Option<u64> = None;
            for op in &block.ops {
                self.next = None;
                let low = self.materialize(f, vals, op)?;
                if crate::is_control(&low) && !self.joined_jumps.contains(&op.addr) {
                    if spent == fuel {
                        return Err(InterpError::OutOfFuel { fuel, at: Some(op.addr) });
                    }
                    spent += 1;
                }
                self.step_op(&low)?;
                if let Some(out) = op.output {
                    let v = self.read_wide(&scratch(out, f.values[out.index()].size))?;
                    self.define(f, vals, out, v)?;
                }
                if let Some(t) = self.next.take() {
                    if crate::is_call(&low) {
                        self.clobber_except(op.addr, f.call_keeps.at(op.addr))?;
                        for &v in call_results.get(&op.addr).into_iter().flatten() {
                            if let Location::Slot(slot) = f.values[v.index()].location {
                                self.define(f, vals, v, clobber::synthetic(op.addr, &slot))?;
                            }
                        }
                        continue;
                    }
                    if crate::is_indirect(&low)
                        && !block.succs.iter().any(|&s| f.block(s).start == t)
                    {
                        return Ok(Stop::Left(t));
                    }
                    taken = Some(t);
                    break;
                }
            }

            prev = Some(cur);
            let target = match taken {
                Some(t) => resolve(t),
                // Проваливание: следующая инструкция — блок, начинающийся на
                // `end`. Именно по адресу, а не «единственный преемник»: у
                // невзятого `CBranch` преемников два. Блок без преемников
                // (вызов, который не возвращается) дальше не идёт: `end` —
                // уход, даже если там начинается другой блок (как `run`).
                None if block.succs.is_empty() => {
                    Target::Stop(if block.end == exit { Stop::Exit } else { Stop::Left(block.end) })
                }
                None if block.end == exit => Target::Stop(Stop::Exit),
                None => block
                    .succs
                    .iter()
                    .rev()
                    .find(|&&s| f.block(s).start == block.end)
                    .map_or_else(|| resolve(block.end), |&s| Target::Block(s)),
            };
            cur = match target {
                Target::Block(b) => b,
                Target::Stop(s) => return Ok(s),
            };
        }
    }

    /// `SsaOp` → `Op` над временными: входы-значения записываются в свои
    /// временные, константы идут как есть, выход — временная по размеру
    /// значения.
    fn materialize(
        &mut self,
        f: &SsaFunc,
        vals: &[Option<u128>],
        op: &SsaOp,
    ) -> Result<Op, InterpError> {
        let mut inputs: Vec<Varnode> = Vec::with_capacity(op.inputs.len());
        for input in &op.inputs {
            inputs.push(match *input {
                Operand::Const { value, size } => Varnode::constant(value, size),
                Operand::Value(v) => {
                    let vn = scratch(v, f.values[v.index()].size);
                    self.write_wide(&vn, value(vals, v)?)?;
                    vn
                }
            });
        }
        Ok(match op.output {
            Some(out) => {
                Op::with_output(op.code, scratch(out, f.values[out.index()].size), &inputs)
            }
            None => Op::new(op.code, &inputs),
        })
    }

    /// Записать определение: в таблицу — и сквозь, в слот, если он есть.
    fn define(
        &mut self,
        f: &SsaFunc,
        vals: &mut [Option<u128>],
        out: ValueId,
        v: u128,
    ) -> Result<(), InterpError> {
        vals[out.index()] = Some(v);
        if let Location::Slot(slot) = f.values[out.index()].location {
            self.write_wide(&slot, v)?;
        }
        Ok(())
    }
}

/// Значение, которое исполнение уже произвело.
fn value(vals: &[Option<u128>], v: ValueId) -> Result<u128, InterpError> {
    vals.get(v.index()).copied().flatten().ok_or(InterpError::UndefinedValue(v.index() as u32))
}
