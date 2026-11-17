//! Соглашения о вызовах как данные: `Abi` называет регистры и слоты кадра,
//! которыми пользуются `frame` и `signature`, не давая им знать про x86.
//!
//! Все константы регистров — восьмибайтовые слоты регистрового файла
//! (`crates/vect-lift/src/x86/regfile.rs::layout()`), а не варноды конкретной
//! ширины имени: `ecx` на x86 и `rcx` на x64 — одно и то же смещение `8`,
//! только имя разное. Поэтому `X86_FASTCALL_ARGS` держит те же варноды, что
//! `WIN64_INT_ARGS` — совпадение не случайно, это один и тот же слот под
//! разными именами; и поэтому же тест на этот модуль сверяет каждый варнод
//! отсюда с `layout().slot_of`, а не верит числам в комментарии.
//!
//! `Varnode::reg` не `const fn` (см. `vect-ir/src/varnode.rs`), поэтому
//! регистровые константы здесь — литералы структуры, а не вызовы `reg()`.

use vect_ir::{Space, Varnode};

/// Соглашение о передаче параметров и очистке стека.
///
/// `Unknown` — не шестое соглашение, а честный "не знаю": `signature` кладёт
/// его, когда пролог/эпилог не похож ни на одно из пяти (например, тело
/// ещё не проанализировано или это внешний импорт).
///
/// `Thiscall` — метод C++ на x86 (MSVC): `this` в `ecx`, остальное на стеке,
/// снимает вызываемый. `edx` у него не параметр — модель `Fastcall`
/// приписывала каждому такому методу лишний `edx`, а с ним — неопределённый
/// аргумент у каждого вызова после другого вызова.
///
/// `Vectorcall` — MSVC `__vectorcall` на x86: целые как у `Fastcall`
/// (`ecx`, `edx`), вещественные в `xmm0..xmm5`, вещественный возврат в
/// `xmm0`, а не в `ST0` ([`Abi::ret_float_of`]); снимает вызываемый. Вывод
/// его не назначает — только объявление импорта (`__libm_sse2_sin_precise`
/// берёт и возвращает `double` в `xmm0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Convention {
    Win64,
    Cdecl,
    Stdcall,
    Fastcall,
    Thiscall,
    Vectorcall,
    Unknown,
}

/// Описание ABI для одной разрядности: регистры аргументов и возврата,
/// сохраняемые вызываемым, домашние слоты и правило нумерации стековых
/// аргументов. Данные, не поведение анализа — `frame`/`signature` решают,
/// что с этим делать.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Abi {
    pub bits: u32,
    /// Размер указателя в байтах: 8 на x64, 4 на x86. Он же — шаг стековых
    /// слотов и делитель в `stack_arg_index`.
    pub ptr: u16,
    pub sp: Varnode,
    pub fp: Varnode,
    /// Регистры целочисленных/указательных аргументов по позиции. Win64:
    /// rcx rdx r8 r9; на x86 их нет — там либо стек, либо `fastcall_args`.
    pub int_args: &'static [Varnode],
    /// Регистровые аргументы `__fastcall` на x86: ecx, edx — как слоты
    /// `reg[8]:8`, `reg[16]:8` (те же варноды, что `RCX`, `RDX`).
    pub fastcall_args: &'static [Varnode],
    /// Регистры вещественных аргументов по позиции. Win64: xmm0..xmm3
    /// (позиция общая с целыми — четвёртый параметр занимает либо `r9`,
    /// либо `xmm3`, никогда оба); x86 передаёт вещественные на стеке.
    pub float_args: &'static [Varnode],
    pub ret_int: Varnode,
    /// Старшая половина 64-битного целого возврата на x86 (`edx:eax`).
    /// На Win64 `rax` уже держит всё целое целиком — `None`.
    pub ret_hi: Option<Varnode>,
    /// Регистр вещественного возврата: Win64 — `xmm0`; x86 — `ST0`, вершина
    /// стека x87 ([`ST0`], восемь байт double — модель `vect-lift`
    /// `x86::x87`).
    pub ret_float: Option<Varnode>,
    /// Домашняя область в байтах, которую вызывающий резервирует под
    /// регистровые аргументы Win64. 32 на Win64, 0 на x86.
    pub shadow: i64,
    /// Регистры, которые вызываемый обязан вернуть с тем же значением.
    pub nonvolatile: &'static [Varnode],
}

/// Слот общего регистра номер `n` (в порядке кодирования x86): смещение
/// `n * 8`, ширина 8 — как в `regfile::layout()`. Приватная: наружу смотрят
/// только именованные константы ниже, у самой функции нет причин быть
/// частью API.
const fn gp(n: u64) -> Varnode {
    Varnode { space: Space::Register, offset: n * 8, size: 8 }
}

pub const RAX: Varnode = gp(0);
pub const RCX: Varnode = gp(1);
pub const RDX: Varnode = gp(2);
pub const RBX: Varnode = gp(3);
pub const RSP: Varnode = gp(4);
pub const RBP: Varnode = gp(5);
pub const RSI: Varnode = gp(6);
pub const RDI: Varnode = gp(7);
pub const R8: Varnode = gp(8);
pub const R9: Varnode = gp(9);
pub const R10: Varnode = gp(10);
pub const R11: Varnode = gp(11);
pub const R12: Varnode = gp(12);
pub const R13: Varnode = gp(13);
pub const R14: Varnode = gp(14);
pub const R15: Varnode = gp(15);

/// `ST0`, the top of the x87 stack (`vect-lift` `regfile::st(0)`): eight
/// bytes, the double the position holds.
pub const ST0: Varnode = Varnode { space: Space::Register, offset: 160, size: 8 };

/// The x87 stack slots `ST0..ST7` (offsets 160..224, eight bytes each):
/// each holds a whole double, so on x86 such a slot is as wide as its value,
/// unlike a general register's eight-byte slot.
pub fn is_x87_slot(offset: u64) -> bool {
    (ST0.offset..ST0.offset + 64).contains(&offset)
}

const X87_NAMES: [&str; 8] = ["st0", "st1", "st2", "st3", "st4", "st5", "st6", "st7"];

/// Linear FS base supplied by the target environment, matching the x86 lifter.
pub const FS_BASE: Varnode = Varnode { space: Space::Register, offset: 144, size: 8 };
/// Linear GS base supplied by the target environment, matching the x86 lifter.
pub const GS_BASE: Varnode = Varnode { space: Space::Register, offset: 152, size: 8 };
/// Флаг направления (`regfile::DF`). Соглашения Windows x86 и x64 требуют
/// `DF = 0` на входе в функцию и на выходе из неё: значение на входе — 0
/// по ABI, а не неизвестный вход.
pub const DF: Varnode = Varnode { space: Space::Register, offset: 134, size: 1 };

/// Варнод регистра `xmm{n}` целиком — то же смещение и шаг, что у
/// `regfile::xmm` (`XMM_BASE = 256`, шестнадцать байт на регистр); тест
/// `every_abi_register_is_a_slot_of_the_lifter_layout` проверяет равенство
/// напрямую, а не полагается на совпадение констант.
pub const fn xmm(n: u8) -> Varnode {
    Varnode { space: Space::Register, offset: 256 + (n as u64) * 16, size: 16 }
}

static WIN64_INT_ARGS: [Varnode; 4] = [RCX, RDX, R8, R9];
static WIN64_FLOAT_ARGS: [Varnode; 4] = [xmm(0), xmm(1), xmm(2), xmm(3)];
static WIN64_NONVOLATILE: [Varnode; 18] = [
    RBX,
    RBP,
    RSI,
    RDI,
    R12,
    R13,
    R14,
    R15,
    xmm(6),
    xmm(7),
    xmm(8),
    xmm(9),
    xmm(10),
    xmm(11),
    xmm(12),
    xmm(13),
    xmm(14),
    xmm(15),
];
static X86_FASTCALL_ARGS: [Varnode; 2] = [RCX, RDX];
static X86_NONVOLATILE: [Varnode; 4] = [RBX, RBP, RSI, RDI];

/// Имена общих регистров по индексу слота (`offset / 8`), для 64- и
/// 32-битных имён. У x86-таблицы восемь имён, а не шестнадцать: `r8`..`r15`
/// не существуют в 32-битном режиме, и `[T; 8]::get` уже отдаёт `None` за
/// концом — отдельная проверка индекса не нужна.
const GP_NAMES_64: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];
const GP_NAMES_32: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];

/// Имена xmm — одни и те же на обеих разрядностях.
const XMM_NAMES: [&str; 16] = [
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
    "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
];

impl Abi {
    /// ABI для разрядности образа: 64 — Win64 (единственное соглашение x64
    /// в этом корпусе — `__vectorcall` вне области B1), 32 — общий регистровый
    /// набор x86, из которого `Convention` выбирает, что аргумент, а что нет.
    ///
    /// `bits` вне `{32, 64}` — ошибка вызова (разобранный образ отдаёт одно
    /// из двух): в отладочной сборке `debug_assert` её ловит, в выпуске —
    /// набор x86, а не аварийный останов процесса по чужой ошибке (ENG-10).
    pub fn for_bits(bits: u32) -> Abi {
        debug_assert!(bits == 32 || bits == 64, "unsupported bitness: {bits} (expected 32 or 64)");
        match bits {
            64 => Abi {
                bits: 64,
                ptr: 8,
                sp: RSP,
                fp: RBP,
                int_args: &WIN64_INT_ARGS,
                fastcall_args: &[],
                float_args: &WIN64_FLOAT_ARGS,
                ret_int: RAX,
                ret_hi: None,
                ret_float: Some(xmm(0)),
                shadow: 32,
                nonvolatile: &WIN64_NONVOLATILE,
            },
            _ => Abi {
                bits: 32,
                ptr: 4,
                sp: RSP,
                fp: RBP,
                int_args: &[],
                fastcall_args: &X86_FASTCALL_ARGS,
                float_args: &[],
                ret_int: RAX,
                ret_hi: Some(RDX),
                ret_float: Some(ST0),
                shadow: 0,
                nonvolatile: &X86_NONVOLATILE,
            },
        }
    }

    /// Имя слота на этой разрядности, или `None`, если это не слот с именем
    /// (флаг, `rip`, база сегмента) либо регистр, которого на этой
    /// разрядности не существует (`r8`..`r15` на x86).
    pub fn name(&self, slot: Varnode) -> Option<&'static str> {
        if slot.space != Space::Register {
            return None;
        }
        if slot.size == 8 && is_x87_slot(slot.offset) {
            return X87_NAMES.get(((slot.offset - ST0.offset) / 8) as usize).copied();
        }
        if slot.size == 8 && slot.offset.is_multiple_of(8) {
            let idx = (slot.offset / 8) as usize;
            return if self.bits == 32 { GP_NAMES_32.get(idx) } else { GP_NAMES_64.get(idx) }
                .copied();
        }
        if slot.size == 16 && slot.offset >= 256 && (slot.offset - 256).is_multiple_of(16) {
            let idx = ((slot.offset - 256) / 16) as usize;
            return XMM_NAMES.get(idx).copied();
        }
        None
    }

    /// Обязан ли вызываемый вернуть `slot` с тем же значением.
    pub fn is_nonvolatile(&self, slot: Varnode) -> bool {
        self.nonvolatile.contains(&slot)
    }

    /// Регистр вещественного возврата функции соглашения `conv`: x86
    /// `__vectorcall` возвращает в `xmm0`, прочие — [`Abi::ret_float`].
    pub fn ret_float_of(&self, conv: Convention) -> Option<Varnode> {
        match conv {
            Convention::Vectorcall if self.bits == 32 => Some(xmm(0)),
            _ => self.ret_float,
        }
    }

    /// Целочисленные регистры аргументов по позиции для соглашения `conv`:
    /// Win64 — `rcx rdx r8 r9`; x86 `fastcall` — `ecx edx`; `thiscall` —
    /// только `ecx` (`this`); прочие x86 — ни одного (всё на стеке).
    pub fn reg_args(&self, conv: Convention) -> &'static [Varnode] {
        if self.bits == 64 {
            return self.int_args;
        }
        match conv {
            Convention::Fastcall | Convention::Vectorcall => self.fastcall_args,
            Convention::Thiscall => &self.fastcall_args[..1],
            _ => &[],
        }
    }

    /// Смещение слота кадра для позиционного стекового аргумента `index`
    /// (0-based по всей сигнатуре, включая те, что ушли в регистры).
    /// `None`, если по этой позиции и этому соглашению аргумент лежит в
    /// регистре, а не на стеке.
    ///
    /// Win64 всегда резервирует домашнюю область (32 байта под четыре
    /// регистровых аргумента) сразу за адресом возврата, поэтому пятый
    /// параметр (`index == 4`) лежит по `8 + 32`, а не по `8 + 8`.
    pub fn stack_arg_offset(&self, conv: Convention, index: usize) -> Option<i64> {
        match conv {
            Convention::Win64 if index < 4 => None,
            Convention::Win64 => Some(40 + 8 * (index - 4) as i64),
            Convention::Cdecl | Convention::Stdcall => Some(4 + 4 * index as i64),
            Convention::Fastcall | Convention::Vectorcall if index < 2 => None,
            Convention::Fastcall | Convention::Vectorcall => Some(4 + 4 * (index - 2) as i64),
            Convention::Thiscall if index < 1 => None,
            Convention::Thiscall => Some(4 + 4 * (index - 1) as i64),
            Convention::Unknown if self.bits == 64 => {
                self.stack_arg_offset(Convention::Win64, index)
            }
            Convention::Unknown => self.stack_arg_offset(Convention::Cdecl, index),
        }
    }

    /// Обратная функция к [`Abi::stack_arg_offset`]: индекс аргумента по
    /// смещению слота кадра выше адреса возврата (0 — сам адрес возврата,
    /// не аргумент).
    ///
    /// `None`, если `offset` не кратно `ptr` или меньше `ptr`: такой слот не
    /// может быть позиционным аргументом ни при одном соглашении. На Win64
    /// `8..40` — домашние слоты, где лежат копии регистровых параметров;
    /// `stack_arg_index` называет их индекс так же, как назвал бы регистр,
    /// потому что читающий эти байты код не отличает домашнюю копию от
    /// настоящего стекового аргумента.
    pub fn stack_arg_index(&self, conv: Convention, offset: i64) -> Option<usize> {
        let ptr = i64::from(self.ptr);
        if offset < ptr || offset % ptr != 0 {
            return None;
        }
        match conv {
            Convention::Win64 if offset < 40 => Some(((offset - 8) / 8) as usize),
            Convention::Win64 => Some((((offset - 40) / 8) + 4) as usize),
            Convention::Cdecl | Convention::Stdcall => Some(((offset - 4) / 4) as usize),
            Convention::Fastcall | Convention::Vectorcall => {
                Some((((offset - 4) / 4) + 2) as usize)
            }
            Convention::Thiscall => Some((((offset - 4) / 4) + 1) as usize),
            Convention::Unknown if self.bits == 64 => {
                self.stack_arg_index(Convention::Win64, offset)
            }
            Convention::Unknown => self.stack_arg_index(Convention::Cdecl, offset),
        }
    }
}
