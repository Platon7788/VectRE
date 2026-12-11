//! Остановка и её диагноз словами интерфейса. Поля — из общего отчёта
//! (`vect_image::emulate::report`), те же, что MCP и CLI видят строками
//! `diagnosis.*`; здесь из них собираются фразы и кнопки.

use vect_image::Image;
use vect_image::emulate::report::{Cause, Hint, Slot, Stop, gpr_name};

use crate::i18n::{Key, Locale};

/// Повтор прогона с изменением: открывает форму, заполненную параметрами
/// исполненного прогона и этим изменением. Запускает человек — кнопкой
/// формы.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Retry {
    /// Ничего не менять — только открыть форму.
    Edit,
    /// `thiscall`, первым аргументом — объект 4 КиБ.
    Thiscall,
    /// Буфер 4 КиБ в аргументе `n` (с единицы).
    Pointer(u16),
    /// Лимит инструкций.
    Steps(u64),
    /// Лимит времени, мс.
    Wall(u64),
}

/// Объект и буфер, которые подставляют кнопки: страница.
pub(super) const OBJECT_BYTES: usize = 0x1000;

/// Остановка одной строкой.
pub(super) fn stop_label(loc: Locale, stop: &Stop) -> String {
    if let Stop::EnvironmentRefused { syscall: Some(call), .. } = stop {
        let name = match &call.service {
            Some(service) => service.display(),
            None => format!("{:#x}", call.number),
        };
        return format!("{}: {name}", loc.t(Key::EmulateService));
    }
    if let Stop::UnmodelledImport { name, libraries, .. } = stop {
        let name = match libraries.first() {
            Some(lib) => format!("{}!{}", lib.display(), name.display()),
            None => name.display(),
        };
        return format!("{}: {name}", loc.t(Key::EmulateImport));
    }
    let key = match stop {
        Stop::InstructionLimit { .. } => Key::EmulateStepLimit,
        Stop::Budget { resource, .. } => match resource {
            rdex::facts::BudgetResource::Instructions => Key::EmulateStepLimit,
            rdex::facts::BudgetResource::WallTime => Key::EmulateWallLimit,
            rdex::facts::BudgetResource::Calls => Key::EmulateCallLimit,
            rdex::facts::BudgetResource::HostMemory => Key::EmulateMemoryLimit,
        },
        Stop::GuestException { .. } | Stop::FastFail { .. } => Key::EmulateGuestException,
        Stop::UnmappedAccess { .. } => Key::EmulateUnmapped,
        Stop::UnsupportedInstruction { .. } => Key::EmulateUnsupported,
        Stop::UnmodelledImport { .. } | Stop::UnboundSlot { .. } => Key::EmulateImport,
        Stop::HandlerLoop { .. } => Key::EmulateHandlerLoop,
        _ => Key::EmulateOtherStop,
    };
    loc.t(key).to_owned()
}

fn access_word(loc: Locale, access: &str) -> &'static str {
    loc.t(match access {
        "write" => Key::EmuAccessWrite,
        "fetch" => Key::EmuAccessFetch,
        _ => Key::EmuAccessRead,
    })
}

/// `ECX`, `аргумент 2 (слово стека 1)`, `ECX (аргумент 1)`.
pub(super) fn slot_text(loc: Locale, slot: Slot, argument: Option<u16>, bits: u32) -> String {
    let own = match slot {
        Slot::Register(r) => gpr_name(bits, r).to_uppercase(),
        Slot::StackWord(k) => loc.t(Key::EmuSlotStackWord).replace("{k}", &k.to_string()),
        Slot::Argument(j) => {
            loc.t(Key::EmuSlotArgument).replace("{n}", &(u16::from(j) + 1).to_string())
        }
        Slot::Home(h) => loc.t(Key::EmuSlotHome).replace("{h}", &h.to_string()),
    };
    match (slot, argument) {
        (Slot::Argument(_), _) | (_, None) => own,
        (_, Some(n)) => {
            format!("{} ({own})", loc.t(Key::EmuSlotArgument).replace("{n}", &n.to_string()))
        }
    }
}

/// `+0xc`, `-0x4`, пусто для нуля.
pub(super) fn offset_text(offset: i64) -> String {
    match offset {
        0 => String::new(),
        o if o < 0 => format!("-{:#x}", o.unsigned_abs()),
        o => format!("+{o:#x}"),
    }
}

/// Причина остановки фразой; второе — достоверность слота (`Some(true)` —
/// факт, `Some(false)` — вывод, `None` — неприменимо).
pub(super) fn cause_text(loc: Locale, cause: &Cause, bits: u32) -> (String, Option<bool>) {
    let addr = |a: u64| format!("{a:#x}");
    match cause {
        Cause::Unset { address, access, slot, offset, via, argument, certain } => {
            let mut t = loc
                .t(Key::EmuCauseUnset)
                .replace("{access}", access_word(loc, access))
                .replace("{address}", &addr(*address))
                .replace("{slot}", &slot_text(loc, *slot, *argument, bits))
                .replace("{offset}", &offset_text(*offset));
            if let Some(via) = via.filter(|v| Some(*v) != own_register(*slot)) {
                t.push(' ');
                t.push_str(
                    &loc.t(Key::EmuCauseUnsetVia)
                        .replace("{via}", &gpr_name(bits, via).to_uppercase()),
                );
            }
            (t, Some(*certain))
        }
        Cause::NullPointer { address, access } => (
            loc.t(Key::EmuCauseNull)
                .replace("{access}", access_word(loc, access))
                .replace("{address}", &addr(*address)),
            None,
        ),
        Cause::OutsideImage { address, access } => {
            let key = if *access == "fetch" {
                Key::EmuCauseOutsideFetch
            } else {
                Key::EmuCauseOutsideData
            };
            (
                loc.t(key)
                    .replace("{access}", access_word(loc, access))
                    .replace("{address}", &addr(*address)),
                None,
            )
        }
        Cause::NotCaptured { address, access } => (
            loc.t(Key::EmuCauseNotCaptured)
                .replace("{access}", access_word(loc, access))
                .replace("{address}", &addr(*address)),
            None,
        ),
        Cause::HandlerLoop { code, fault, handler, repeats } => (
            loc.t(Key::EmuCauseHandlerLoop)
                .replace("{code}", &vect_image::exception_label(*code))
                .replace("{address}", &addr(*fault))
                .replace("{handler}", &addr(*handler))
                .replace("{repeats}", &repeats.to_string()),
            None,
        ),
        Cause::Steps { limit } => {
            (loc.t(Key::EmuCauseSteps).replace("{limit}", &group(*limit)), None)
        }
        Cause::Wall { limit_ms } => {
            (loc.t(Key::EmuCauseWall).replace("{limit}", &group(*limit_ms)), None)
        }
        Cause::Exception { code, .. } => (
            loc.t(Key::EmuCauseException).replace("{name}", &vect_image::exception_label(*code)),
            None,
        ),
        Cause::Stack { requested, .. } => {
            (loc.t(Key::EmuCauseStack).replace("{requested}", &addr(*requested)), None)
        }
    }
}

fn own_register(slot: Slot) -> Option<u8> {
    match slot {
        Slot::Register(r) => Some(r),
        _ => None,
    }
}

/// Подсказка фразой и, если её можно исполнить, кнопка: подпись и повтор.
pub(super) fn hint(loc: Locale, hint: Hint, bits: u32) -> (String, Option<(String, Retry)>) {
    match hint {
        Hint::Thiscall => (
            loc.t(Key::EmuHintThiscall).to_owned(),
            Some((loc.t(Key::EmuHintThiscallRun).to_owned(), Retry::Thiscall)),
        ),
        Hint::PassPointer { n } => (
            loc.t(Key::EmuHintPointer).replace("{n}", &n.to_string()),
            Some((loc.t(Key::EmuHintPointerRun).replace("{n}", &n.to_string()), Retry::Pointer(n))),
        ),
        Hint::RegisterInput { register } => (
            loc.t(Key::EmuHintRegister).replace("{reg}", &gpr_name(bits, register).to_uppercase()),
            None,
        ),
        Hint::RaiseSteps { to } => {
            let label = loc.t(Key::EmuHintSteps).replace("{to}", &group(to));
            (String::new(), Some((label, Retry::Steps(to))))
        }
        Hint::RaiseWall { to_ms } => {
            let label = loc.t(Key::EmuHintWall).replace("{to}", &group(to_ms));
            (String::new(), Some((label, Retry::Wall(to_ms))))
        }
        Hint::ProcessContext => (loc.t(Key::EmuHintProcess).to_owned(), None),
        Hint::CheckConvention => (
            loc.t(Key::EmuHintConvention).to_owned(),
            Some((loc.t(Key::EmuRetry).to_owned(), Retry::Edit)),
        ),
    }
}

/// Где лежит адрес: секция PE (`.text+0x1a`) или модуль дампа
/// (`Engine.dll+0x46f40`); `None` — вне секций и модулей.
pub(super) fn place(image: &Image, va: u64) -> Option<String> {
    if image.is_dump() {
        let m = image.module_at(va)?;
        let name = m.name.rsplit(['\\', '/']).next().unwrap_or(&m.name);
        return Some(format!("{name}+{:#x}", va - m.base));
    }
    let s = image.sections().iter().find(|s| s.contains(va))?;
    Some(format!("{}+{:#x}", s.name, va - s.start))
}

/// Число с пробелами по три разряда: `10 000 000`.
pub(super) fn group(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push('\u{a0}');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_engine_dll_method_stop_reads_as_a_sentence() {
        let cause = Cause::Unset {
            address: 0x5EED_010C,
            access: "read",
            slot: Slot::Register(1),
            offset: 0xC,
            via: Some(1),
            argument: None,
            certain: true,
        };
        let (text, certain) = cause_text(Locale::En, &cause, 32);
        assert_eq!(
            text,
            "Read at 0x5eed010c: that is ECX+0xc, and ECX was not set — it holds the emulator's marker."
        );
        assert_eq!(certain, Some(true));
        let (text, action) = hint(Locale::En, Hint::Thiscall, 32);
        assert!(text.contains("C++ method"));
        assert_eq!(action.map(|a| a.1), Some(Retry::Thiscall));
    }

    #[test]
    fn a_stack_word_names_its_argument_and_a_via_register() {
        let cause = Cause::Unset {
            address: 0x5EED_1104,
            access: "write",
            slot: Slot::StackWord(1),
            offset: 4,
            via: Some(6),
            argument: Some(2),
            certain: false,
        };
        let (text, certain) = cause_text(Locale::En, &cause, 32);
        assert!(
            text.starts_with("Write at 0x5eed1104: that is argument 2 (stack word 1)+0x4"),
            "{text}"
        );
        assert!(text.ends_with("The address came through ESI."), "{text}");
        assert_eq!(certain, Some(false));
    }

    #[test]
    fn numbers_are_grouped_by_thousands() {
        assert_eq!(group(0), "0");
        assert_eq!(group(999), "999");
        assert_eq!(group(10_000_000), "10\u{a0}000\u{a0}000");
    }
}
