//! Классы и vtable модуля — факты rdex запросом (MCP-2, дизайн 2026-10-05
//! §7): типы RTTI трёх ABI и vtable'ы без RTTI (P2) — одним
//! [`rdex::facts::TypeInfo`] на модуль, раз на образ; ключ класса —
//! `PersistableClassKey::key_bytes()` (никогда индекс `ClassId`); вопрос
//! «куда ведёт этот `call [reg+N]`» — `VirtualCallIndex` rdex.
//!
//! Граница с rdex: что за структуры, их классы, слоты, ярусы и
//! доказательства — rdex; здесь только выбор модуля, кэш и форма ключа.
//! Типизация `this` (статический тип получателя) — стадия CLS: до неё
//! получатель вызова неизвестен, и ответ всегда открыт.

use std::sync::Arc;

use iced_x86::{Code, Decoder, DecoderOptions, Mnemonic, OpKind, Register};
use rdex::facts::{
    PersistableClassKey, Receiver, SlotRef, TypeInfo, VirtualCallAnswer, VirtualCallIndex,
    VirtualCallQuery,
};

use crate::layout_query::ModuleBase;
use crate::{Db, ImageInput};

/// Типы модуля с базой `m` (RTTI и P2) — `None`, если модуля нет или rdex
/// отказал в восстановлении. Считается раз на образ; [`crate::module_layout`]
/// берёт отсюда же.
#[salsa::tracked(returns(ref))]
pub fn module_types<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    m: ModuleBase<'db>,
) -> Option<Arc<TypeInfo>> {
    let base = m.base(db);
    let image = img.parsed(db);
    image.module_at(base).filter(|x| x.base == base)?;
    crate::cancel::rdex(db, |cancel| image.module_types(base, cancel)).map(Arc::new)
}

/// Типы модуля, которому принадлежит `addr` (PE — сам образ).
pub fn types_near(db: &dyn Db, img: ImageInput, addr: u64) -> Option<&Arc<TypeInfo>> {
    let base = crate::module_base_of(img.parsed(db), addr)?;
    module_types(db, img, ModuleBase::new(db, base)).as_ref()
}

/// Ключ класса по декорированному имени RTTI (`.?AVFoo@@`) или по
/// искажённому члену (`?f@Foo@@…`, `??_7Foo@@6B@`) — hex байтов
/// `PersistableClassKey::key_bytes()`; отказ rdex — его текст.
///
/// # Errors
/// Имя не MSVC или без структуры (Itanium, отказ демангла): ключа нет.
pub fn class_key_hex(rtti_name: Option<&str>, member: Option<&str>) -> Result<String, String> {
    let key = match (rtti_name, member) {
        (Some(n), _) => PersistableClassKey::RttiName(n.to_owned()),
        (None, Some(m)) => PersistableClassKey::MangledClass(m.to_owned()),
        (None, None) => return Err("no name to key the class by".to_owned()),
    };
    let bytes = key.key_bytes().map_err(|e| e.to_string())?;
    Ok(bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
        s
    }))
}

/// Слот виртуального вызова по адресу `addr`: `call`/`jmp` по памяти
/// `[reg + disp]` — базовый регистр (не `rip`), без индекса, смещение — целое
/// число указателей; или (Control Flow Guard) загрузка слота `mov reg,
/// [reg + disp]` перед `call [__guard_dispatch_icall_fptr]`. Ответ — номер
/// слота.
///
/// # Errors
/// Байтов нет, это не такой вызов — текст отказа.
pub fn virtual_slot(image: &vect_image::Image, addr: u64) -> Result<u32, String> {
    let bits = image.bits();
    let n = usize::try_from(image.readable_len(addr, 16)).unwrap_or(0);
    let bytes = image
        .bytes_at(addr, n)
        .filter(|b| !b.is_empty())
        .ok_or_else(|| format!("{addr:#x} is not in the image"))?;
    let mut decoder = Decoder::with_ip(bits, &bytes, addr, DecoderOptions::NONE);
    let insn = decoder.decode();
    if insn.code() == Code::INVALID {
        return Err(format!("{addr:#x}: not an instruction"));
    }
    let indirect = matches!(insn.mnemonic(), Mnemonic::Call | Mnemonic::Jmp)
        && insn.op_count() == 1
        && insn.op0_kind() == OpKind::Memory;
    // Под Control Flow Guard вызов идёт через `__guard_dispatch_icall_fptr`,
    // а слот читает загрузка перед ним: `mov rax, [rax+N]` — её адрес.
    let slot_load = insn.mnemonic() == Mnemonic::Mov
        && insn.op_count() == 2
        && insn.op0_kind() == OpKind::Register
        && insn.op1_kind() == OpKind::Memory
        && insn.op0_register().size() * 8 == bits as usize;
    let indirect = indirect || slot_load;
    let base = insn.memory_base();
    let ptr = u64::from(bits / 8);
    let disp = insn.memory_displacement64();
    let shaped = indirect
        && base != Register::None
        && base != Register::RIP
        && base != Register::EIP
        && insn.memory_index() == Register::None
        && insn.segment_prefix() == Register::None
        && disp.is_multiple_of(ptr)
        && disp / ptr <= u64::from(u32::MAX);
    if !shaped {
        return Err(format!(
            "{addr:#x} is not a virtual call: expected `call [reg+N]` through a vtable slot, \
             or (Control Flow Guard) the slot load `mov reg, [reg+N]` before \
             `call [__guard_dispatch_icall_fptr]`"
        ));
    }
    u32::try_from(disp / ptr).map_err(|e| e.to_string())
}

/// Ответ rdex о вызове через слот `index` первичного vtable при
/// неизвестном получателе (до CLS) — не больше `limit` кандидатов.
#[must_use]
pub fn virtual_call(types: &TypeInfo, index: u32, limit: usize) -> VirtualCallAnswer {
    let built = VirtualCallIndex::build(types);
    built.resolve(&VirtualCallQuery::new(Receiver::Unknown { limit }, SlotRef::Primary { index }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_class_key_comes_from_either_spelling_and_is_the_same() {
        let rtti = class_key_hex(Some(".?AVAController@@"), None).unwrap();
        let member = class_key_hex(None, Some("?Tick@AController@@UAEHMW4ELevelTick@@@Z")).unwrap();
        assert_eq!(rtti, member);
        assert!(rtti.starts_with(&"RCLS".bytes().map(|b| format!("{b:02x}")).collect::<String>()));
        assert!(class_key_hex(Some("_ZTS3Foo"), None).is_err(), "Itanium has no key bytes yet");
        assert!(class_key_hex(None, None).is_err());
    }
}
