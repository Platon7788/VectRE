//! Почему прогон оракула не дал ответа — типом: сравнение двух отказов не
//! читает текст (ни `Debug` чужого enum, ни фразу ошибки remu64).

use std::fmt;

use remu64::{AccessKind, EmulatorError, RunStop};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunError {
    /// remu64 остановился до адреса возврата: регистры и память — не ответ.
    Stopped { stop: RunStop, rip: u64, entry: u64 },
    /// Гость обратился к неотображённой памяти.
    Unmapped(String),
    /// Гость ушёл исполнять неисполняемую страницу по этому адресу: вызвал
    /// указатель из данных.
    Left(u64),
    /// Прочее: сбой гостя другого рода, харнесс, компилятор.
    Other(String),
}

impl RunError {
    /// Обе стороны кончились одинаково — не расхождение: обе не уложились в
    /// лимит инструкций, обе ушли в неотображённую память или обе вызвали
    /// один и тот же указатель. Прочее — расхождение, даже когда тексты
    /// совпали.
    #[must_use]
    pub fn same_end(&self, other: &Self) -> bool {
        let fuel = |e: &Self| matches!(e, Self::Stopped { stop: RunStop::InstructionLimit, .. });
        let unmapped = |e: &Self| matches!(e, Self::Unmapped(_));
        let left = matches!((self, other), (Self::Left(a), Self::Left(b)) if a == b);
        (fuel(self) && fuel(other)) || (unmapped(self) && unmapped(other)) || left
    }
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped { stop, rip, entry } => {
                write!(f, "stopped early ({stop:?}) at {rip:#x}, entry {entry:#x}")
            }
            Self::Left(address) => write!(f, "called data at {address:#x}"),
            Self::Unmapped(text) | Self::Other(text) => f.write_str(text),
        }
    }
}

impl From<EmulatorError> for RunError {
    fn from(e: EmulatorError) -> Self {
        match e {
            EmulatorError::UnmappedMemory { .. } => Self::Unmapped(e.to_string()),
            EmulatorError::PermissionDenied { address, kind: AccessKind::Fetch, .. } => {
                Self::Left(address)
            }
            _ => Self::Other(e.to_string()),
        }
    }
}

impl From<String> for RunError {
    fn from(text: String) -> Self {
        Self::Other(text)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{run_text, states};
    use super::*;

    /// Цикл без конца, чтение неотображённой памяти и `ud2` — три разных
    /// конца; совпадают только одинаковые, и не по тексту.
    #[test]
    fn two_runs_end_the_same_way_only_by_type() {
        let seed = &states::states()[0];
        let run = |code: &[u8]| run_text(code, 64, seed).expect_err("no answer");
        let fuel = run(&[0xEB, 0xFE]);
        let stopped = matches!(fuel, RunError::Stopped { stop: RunStop::InstructionLimit, .. });
        assert!(stopped, "{fuel:?}");
        // xor eax, eax; mov eax, [rax]; ret
        let unmapped = run(&[0x31, 0xC0, 0x8B, 0x00, 0xC3]);
        assert!(matches!(unmapped, RunError::Unmapped(_)), "{unmapped:?}");
        let other = run(&[0x0F, 0x0B]);
        assert!(matches!(other, RunError::Other(_)), "{other:?}");
        // mov eax, DATA; jmp rax
        let left = run(&[0xB8, 0, 0, 2, 0, 0xFF, 0xE0]);
        assert_eq!(left, RunError::Left(0x2_0000));
        assert!(left.same_end(&left) && !left.same_end(&RunError::Left(0x2_0010)));
        assert!(fuel.same_end(&run(&[0x90, 0xEB, 0xFD])), "another loop, another address");
        assert!(unmapped.same_end(&unmapped));
        assert!(!fuel.same_end(&unmapped) && !other.same_end(&other));
        // Текст про лимит сам по себе — не лимит.
        assert!(!fuel.same_end(&RunError::Other(fuel.to_string())));
        let timeout = RunError::Stopped { stop: RunStop::Timeout, rip: 0, entry: 0 };
        assert!(!timeout.same_end(&fuel));
    }
}
