//! Модель вызова: что вызов портит по ABI и чем это заполнить.
//!
//! Исполнитель на уровне функции не заходит в вызываемого — его тела может и
//! не быть (импорт). Вместо этого вызов **возвращается**: волатильные
//! регистры ABI получают синтетические значения, неволатильные не тронуты,
//! вызываемый снимает адрес возврата со стека, исполнение продолжается со
//! следующей операции. Оба исполнителя — `run` по Low и `run_ssa` по SSA —
//! пишут в те же слоты те же числа, так что оракул 2 сравнивает не только
//! до первого вызова, а функцию целиком.
//!
//! Синтетическое значение — не ноль и не случайность: [`synthetic`]
//! детерминированно зависит от адреса вызова и слота. Два вызова одной
//! функции в разных местах дают разные `rax`, а один и тот же вызов на двух
//! прогонах — одинаковый. Так код после вызова, читающий `rax`, исполняется
//! на осмысленном значении, а расхождение воспроизводится по адресу.
//!
//! Слоты названы смещениями регистрового файла x86 (`vect-lift`'s
//! `regfile`): общий регистр `n` — `n * 8` по 8 байт, флаги — с 128 по
//! одному байту, `xmm{n}` — с 256 по 16. Этот крейт не зависит от
//! `vect-lift`; что константы совпадают, проверяет тест в `vect-lift`
//! (`regfile_test.rs`).

use vect_ir::Varnode;

use crate::eval::mask;

/// Общие регистры, которые Win64 ABI не сохраняет через вызов: `rax rcx rdx
/// r8 r9 r10 r11` — индексы регистрового файла (смещение `n * 8`).
pub const WIN64_VOLATILE_GP: [u64; 7] = [0, 1, 2, 8, 9, 10, 11];
/// Волатильные xmm по Win64: `xmm0`–`xmm5`; `xmm6`–`xmm15` вызываемый
/// сохраняет.
pub const WIN64_VOLATILE_XMM: std::ops::Range<u8> = 0..6;
/// Общие регистры, которые 32-битные соглашения Windows (cdecl, stdcall,
/// fastcall) не сохраняют: `eax ecx edx`.
pub const X86_VOLATILE_GP: [u64; 3] = [0, 1, 2];
/// Волатильные xmm под Win32: все восемь — соглашения x86 не обязывают
/// вызываемого сохранять ни один.
pub const X86_VOLATILE_XMM: std::ops::Range<u8> = 0..8;

/// Смещение флагов в регистровом файле — `regfile::FLAGS_BASE`.
const FLAGS_BASE: u64 = 128;
/// Начало xmm — `regfile::XMM_BASE`.
const XMM_BASE: u64 = 256;
/// Арифметические флаги, которые вызов портит: `CF PF AF ZF SF OF` — по
/// порядку в регистровом файле. `DF` не в списке: ABI требует его сброшенным
/// и на входе в вызываемого, и на возврате, так что вызов его не меняет.
const VOLATILE_FLAGS: std::ops::Range<u64> = 0..6;

/// Слот указателя стека — `rsp`/`esp` шириной указателя режима.
pub fn stack_pointer(bits: u32) -> Varnode {
    Varnode::reg(32, pointer_size(bits))
}

/// Ширина указателя режима в байтах.
pub fn pointer_size(bits: u32) -> u16 {
    if bits == 64 { 8 } else { 4 }
}

/// Слоты, которые вызов портит, — по режиму (`64` или иначе 32): общие
/// регистры полным слотом по 8 байт (и под 32-битным режимом тоже — слот
/// один, версионируется он целиком), xmm по 16, флаги по байту.
///
/// Порядок фиксирован — общие, xmm, флаги — и определения `Origin::Call` в
/// SSA идут в нём же.
pub fn volatile_slots(bits: u32) -> Vec<Varnode> {
    let (gp, xmm): (&[u64], std::ops::Range<u8>) = if bits == 64 {
        (&WIN64_VOLATILE_GP, WIN64_VOLATILE_XMM)
    } else {
        (&X86_VOLATILE_GP, X86_VOLATILE_XMM)
    };
    let mut out = Vec::with_capacity(gp.len() + xmm.len() + 6);
    out.extend(gp.iter().map(|&n| Varnode::reg(n * 8, 8)));
    out.extend(xmm.map(|n| Varnode::reg(XMM_BASE + u64::from(n) * 16, 16)));
    out.extend(VOLATILE_FLAGS.map(|k| Varnode::reg(FLAGS_BASE + k, 1)));
    out
}

/// Синтетическое значение, которое вызов по адресу `call_addr` оставляет в
/// слоте `slot`.
///
/// Первое состояние — `call_addr ^ slot.offset.rotate_left(17)`: адрес и
/// слот перемешаны так, что соседние смещения (`rax`, `rcx`) не дают
/// соседних чисел. Дальше splitmix64: один раунд на слот до восьми байт,
/// два — на шестнадцатибайтный (младшие восемь — первый раунд); флаг —
/// младший бит первого раунда. Результат обрезан по ширине слота.
pub fn synthetic(call_addr: u64, slot: &Varnode) -> u128 {
    let mut state = call_addr ^ slot.offset.rotate_left(17);
    let lo = splitmix64(&mut state);
    match slot.size {
        1 => u128::from(lo & 1),
        16 => u128::from(lo) | (u128::from(splitmix64(&mut state)) << 64),
        size => mask(u128::from(lo), size),
    }
}

/// Выход непрозрачного интринсика номер `id` на входах `inputs`
/// ([`Machine::set_opaque_intrinsics`]) шириной `size` байт: каждый байт —
/// 0 или 1, бит раунда splitmix64 над номером, входами и позицией байта.
///
/// Байты 0/1, а не произвольные: выход интринсика раздаётся кусками, и
/// младшие из них бывают флагами (`ucomisd`, `rdrand`), а флаг проходы SSA
/// вправе считать булевым. Функция входов — вот что здесь важно: Low и SSA,
/// подавшие интринсику разные входы, получают разные выходы.
///
/// [`Machine::set_opaque_intrinsics`]: crate::Machine::set_opaque_intrinsics
pub fn synthetic_intrinsic(id: u32, inputs: &[u128], size: u16) -> u128 {
    let mut state = u64::from(id).rotate_left(29) ^ inputs.len() as u64;
    for &v in inputs {
        state ^= splitmix64(&mut (state ^ v as u64));
        state ^= splitmix64(&mut (state ^ (v >> 64) as u64));
    }
    let mut out = 0u128;
    for i in 0..u32::from(size.min(16)) {
        let bit = splitmix64(&mut (state ^ u64::from(i))) & 1;
        out |= u128::from(bit) << (i * 8);
    }
    out
}

/// Байт памяти, которого машина не видела (рулинг B0-R3, [`Machine::set_lazy_memory`]):
/// младший байт раунда splitmix64 над адресом. Детерминированно и
/// побайтно: слово из восьми байт — восемь раундов над восемью адресами,
/// так что одно и то же слово читается одинаково, откуда бы к нему ни
/// подошли — целиком, половиной или по байту.
///
/// [`Machine::set_lazy_memory`]: crate::Machine::set_lazy_memory
pub fn synthetic_mem(addr: u64) -> u8 {
    let mut state = addr;
    splitmix64(&mut state) as u8
}

/// Раунд splitmix64 (Steele, Lea, Flood, 2014): шаг состояния и
/// перемешивание. Выбран за то, что он короткий, известный и битово точен
/// на всех платформах — синтетика обязана быть одной и той же в тесте, в
/// переписи и в декомпиляторе.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
