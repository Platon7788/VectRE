//! Наши коды `RGN…`: сырой регион, открытый один (RGN-3, `RGN0030`…`RGN0037`
//! и его `RGN0011` / `RGN0023`), и политика анализа папки `RGN0038`…`RGN0040`. Коды
//! папки дампа `RGN0001`…`RGN0029` ушли к rdex (`PE0280`…`PE0289`, таблица
//! RGN → PE — `../remu64/docs/VECTRE-HANDOFF.md` §1.6); их номера не
//! переиспользуются. Строка — на код, а не на регион: «3804 раза одно и то
//! же» читается одной строкой со счётом и примерами.

use std::collections::BTreeMap;

/// Код находки. Номер стабилен (документация — `docs/files.md`): новый код
/// — новый номер, старые не переиспользуются.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Code {
    /// Файла региона нет или он не открывается. Отказ.
    FileMissing,
    /// Права в имени региона не разобраны: считается «только чтение».
    UnknownProtection,
    /// Сырой регион без разбираемого имени и без ответа — нужны база и
    /// разрядность. Отказ.
    RegionNeedsParams,
    /// Файл региона пуст. Отказ.
    RegionEmpty,
    /// База + длина за адресным пространством разрядности. Отказ.
    RegionOutOfSpace,
    /// Разрядность не 32 и не 64. Отказ.
    RegionBitness,
    /// Длина файла не равна размеру из имени.
    RegionSize,
    /// Разрядность не названа (ни ответа, ни манифеста рядом, регион ниже
    /// 4 ГиБ): принято 32.
    RegionBitsAssumed,
    /// Файл лежит в папке дампа — её можно открыть целиком.
    RegionInFolder,
    /// База ответа не та, что в имени файла; ответ сильнее.
    RegionBaseDiffers,
    /// RGN-2: исполняемая отображённая секция файла (регион `kind = Mapped`:
    /// v2 `type: mapped`, v1 `MappedSection`) не разбирается как код по
    /// умолчанию.
    MappedExecutable,
    /// F24: страницы секции модуля, исполняемой по его таблице секций, на
    /// момент снятия без права исполнения (карта памяти процесса: RW / R) —
    /// разбираются как код, таблица — свидетель.
    ExecutableByTable,
    /// F24: 64-битный модуль в 32-битном виде процесса WOW64 (`wow64cpu.dll`,
    /// `wow64*.dll`): байты, экспорты и импорты есть, 32-битным кодом не
    /// разбирается.
    ForeignWorld,
}

impl Code {
    /// `RGN0011`…
    pub(crate) fn id(self) -> &'static str {
        match self {
            Code::FileMissing => "RGN0011",
            Code::UnknownProtection => "RGN0023",
            Code::RegionNeedsParams => "RGN0030",
            Code::RegionEmpty => "RGN0031",
            Code::RegionOutOfSpace => "RGN0032",
            Code::RegionBitness => "RGN0033",
            Code::RegionSize => "RGN0034",
            Code::RegionBitsAssumed => "RGN0035",
            Code::RegionInFolder => "RGN0036",
            Code::RegionBaseDiffers => "RGN0037",
            Code::MappedExecutable => "RGN0038",
            Code::ExecutableByTable => "RGN0039",
            Code::ForeignWorld => "RGN0040",
        }
    }

    /// Что значит находка — начало строки диагностики.
    fn summary(self) -> &'static str {
        match self {
            Code::FileMissing => "file missing or unreadable",
            Code::UnknownProtection => "unknown protection, read as R",
            Code::RegionNeedsParams => {
                "a raw memory region needs a base and a bitness: the file name is not \
                 region_<BASE16>_<SIZE8>_<PROT>.bin and no answer was given"
            }
            Code::RegionEmpty => "the region file is empty",
            Code::RegionOutOfSpace => "base + length runs past the address space of the bitness",
            Code::RegionBitness => "bitness must be 32 or 64",
            Code::RegionSize => {
                "file length differs from the size in its name; bytes past the region are not mapped"
            }
            Code::RegionBitsAssumed => {
                "bitness is not in the file name and no dump manifest lies next to it: 32 assumed \
                 (give --bits 64 / bits: 64 if the process was 64-bit)"
            }
            Code::RegionInFolder => {
                "the region lies in a dump folder: open the folder for the whole process \
                 (modules, imports, other regions)"
            }
            Code::RegionBaseDiffers => {
                "the base given differs from the base in the file name; the given base wins"
            }
            Code::MappedExecutable => {
                "an executable mapped section (a file mapping, not the process's own memory) is \
                 not analysed as code; open its region file alone to read it as code"
            }
            Code::ExecutableByTable => {
                "a section executable by the module's section table had non-executable pages at \
                 capture (RW/R in the process's memory map, as protectors and unpackers set them): \
                 analysed as code"
            }
            Code::ForeignWorld => {
                "a 64-bit module in the 32-bit view of a WOW64 process: its bytes, exports and \
                 imports are shown, its code is not decoded as 32-bit"
            }
        }
    }
}

/// Сколько примеров назвать в строке кода; остальные — числом.
const EXAMPLES: usize = 4;

/// Находки открытия, по коду.
#[derive(Debug, Default)]
pub(crate) struct Diags {
    by_code: BTreeMap<Code, (usize, Vec<String>)>,
}

impl Diags {
    pub(crate) fn push(&mut self, code: Code, example: impl Into<String>) {
        let (n, examples) = self.by_code.entry(code).or_default();
        *n += 1;
        if examples.len() < EXAMPLES {
            examples.push(example.into());
        }
    }

    /// Строки диагностики образа: `RGN0038: <что> (N): пример; …and K more`.
    pub(crate) fn lines(&self) -> Vec<String> {
        self.by_code
            .iter()
            .map(|(code, (n, examples))| {
                let mut line =
                    format!("{}: {} ({n}): {}", code.id(), code.summary(), examples.join("; "));
                if *n > examples.len() {
                    line.push_str(&format!("; …and {} more", n - examples.len()));
                }
                line
            })
            .collect()
    }
}

/// Фраза отказа открытия: `RGN0030: <что>: <подробность>`.
pub(crate) fn refusal(code: Code, detail: impl std::fmt::Display) -> String {
    format!("{}: {}: {detail}", code.id(), code.summary())
}
