//! Коды папки дампа (`RGN0001`…): отказ открытия или строка диагностики
//! образа. Строка — на код, а не на регион: у папки тысячи регионов, и
//! «3804 раза одно и то же» читается одной строкой со счётом и примерами.

use std::collections::BTreeMap;

/// Код находки. Номер стабилен (документация — `docs/files.md`, «Папка
/// дампа»): новый код — новый номер, старые не переиспользуются.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Code {
    /// Нет `dump_manifest.json` (дампер пишет его последним: папка не
    /// дописана) или он не читается. Отказ.
    NoManifest,
    /// Манифест — не JSON нужной формы или больше потолка. Отказ.
    BadManifest,
    /// Нет `schema_version` (отказ) или версия новее известной (строка).
    Schema,
    /// Разрядность процесса не названа и не выводится. Отказ.
    NoBitness,
    /// После проверок не осталось ни одного куска памяти. Отказ.
    NothingMapped,
    /// Путь файла выходит из папки (абсолютный, `..`, диск). Кусок пропущен.
    UnsafePath,
    /// Файла нет или он не открывается. Кусок пропущен.
    FileMissing,
    /// Длина файла не равна размеру из манифеста.
    SizeMismatch,
    /// Файл модуля — не PE, базы не узнать. Модуль пропущен.
    NotAPe,
    /// База модуля в манифесте (v2) и в его заголовке расходятся.
    BaseConflict,
    /// Адрес — не адрес (`"0xZZ"`, отрицательное число).
    BadAddress,
    /// Кусок кончается за адресным пространством процесса. Пропущен.
    OutOfSpace,
    /// Модуль пропущен дампером (`status`, `skip_reason`).
    ModuleSkipped,
    /// Регион перечислен, но не записан (v2, `file: null`).
    RegionNotDumped,
    /// Манифест называет файл регионов, а его нет.
    NoRegionsFile,
    /// Файл модуля заходит на базу следующего модуля: хвост обрезан.
    ModuleOverlap,
    /// Регион пересекает модуль: байты модуля остаются, регион обрезан.
    RegionOverlapsModule,
    /// Регионы пересекаются: позже начавшийся обрезан.
    RegionOverlap,
    /// Права региона не разобраны: считается «только чтение».
    UnknownProtection,
    /// v1: в регионе есть нерезидентные байты, но где — не сказано.
    NonResident,
    /// v2: дыра региона за его концом.
    BadHole,
    /// Разрядность модуля не та, что у процесса.
    ModuleBitness,
    /// `dump_status` — не `ok`.
    DumpStatus,
    /// v2: потоки не были остановлены — регионы сняты в разные моменты.
    NotSuspended,
    /// v2: модуль записан с раскладкой файла, а не памяти. Пропущен.
    FileLayout,
    /// RGN-3: сырой регион без разбираемого имени и без ответа — нужны база
    /// и разрядность. Отказ.
    RegionNeedsParams,
    /// RGN-3: файл региона пуст. Отказ.
    RegionEmpty,
    /// RGN-3: база + длина за адресным пространством разрядности. Отказ.
    RegionOutOfSpace,
    /// RGN-3: разрядность не 32 и не 64. Отказ.
    RegionBitness,
    /// RGN-3: длина файла не равна размеру из имени.
    RegionSize,
    /// RGN-3: разрядность не названа (ни ответа, ни манифеста рядом, регион
    /// ниже 4 ГиБ): принято 32.
    RegionBitsAssumed,
    /// RGN-3: файл лежит в папке дампа — её можно открыть целиком.
    RegionInFolder,
    /// RGN-3: база ответа не та, что в имени файла; ответ сильнее.
    RegionBaseDiffers,
    /// RGN-2: исполняемая отображённая секция файла (v2 `type: mapped`, v1
    /// `MappedSection`) не разбирается как код по умолчанию.
    MappedExecutable,
}

impl Code {
    /// `RGN0001`…
    pub(crate) fn id(self) -> &'static str {
        match self {
            Code::NoManifest => "RGN0001",
            Code::BadManifest => "RGN0002",
            Code::Schema => "RGN0003",
            Code::NoBitness => "RGN0004",
            Code::NothingMapped => "RGN0005",
            Code::UnsafePath => "RGN0010",
            Code::FileMissing => "RGN0011",
            Code::SizeMismatch => "RGN0012",
            Code::NotAPe => "RGN0013",
            Code::BaseConflict => "RGN0014",
            Code::BadAddress => "RGN0015",
            Code::OutOfSpace => "RGN0016",
            Code::ModuleSkipped => "RGN0017",
            Code::RegionNotDumped => "RGN0018",
            Code::NoRegionsFile => "RGN0019",
            Code::ModuleOverlap => "RGN0020",
            Code::RegionOverlapsModule => "RGN0021",
            Code::RegionOverlap => "RGN0022",
            Code::UnknownProtection => "RGN0023",
            Code::NonResident => "RGN0024",
            Code::BadHole => "RGN0025",
            Code::ModuleBitness => "RGN0026",
            Code::DumpStatus => "RGN0027",
            Code::NotSuspended => "RGN0028",
            Code::FileLayout => "RGN0029",
            Code::RegionNeedsParams => "RGN0030",
            Code::RegionEmpty => "RGN0031",
            Code::RegionOutOfSpace => "RGN0032",
            Code::RegionBitness => "RGN0033",
            Code::RegionSize => "RGN0034",
            Code::RegionBitsAssumed => "RGN0035",
            Code::RegionInFolder => "RGN0036",
            Code::RegionBaseDiffers => "RGN0037",
            Code::MappedExecutable => "RGN0038",
        }
    }

    /// Что значит находка — начало строки диагностики.
    fn summary(self) -> &'static str {
        match self {
            Code::NoManifest => "no readable dump manifest",
            Code::BadManifest => "the manifest is not a dump manifest",
            Code::Schema => "manifest schema",
            Code::NoBitness => "the process bitness is unknown",
            Code::NothingMapped => "nothing to map",
            Code::UnsafePath => "file path leaves the dump folder, piece skipped",
            Code::FileMissing => "file missing or unreadable, piece skipped",
            Code::SizeMismatch => {
                "file length differs from the manifest size; bytes past the shorter are not mapped"
            }
            Code::NotAPe => "module file has no readable PE header, module skipped",
            Code::BaseConflict => {
                "module base in the manifest differs from its header; the manifest wins"
            }
            Code::BadAddress => "not an address, entry skipped",
            Code::OutOfSpace => "piece ends past the process address space, skipped",
            Code::ModuleSkipped => "module skipped by the dumper",
            Code::RegionNotDumped => "region listed but not written by the dumper",
            Code::NoRegionsFile => "the regions manifest named by the dump manifest is missing",
            Code::ModuleOverlap => {
                "module file runs into the next module's base; its tail is not mapped \
                 (a dumper-added section, such as a rebuilt import table, past SizeOfImage)"
            }
            Code::RegionOverlapsModule => "region overlaps a module; the module's bytes are kept",
            Code::RegionOverlap => "regions overlap; the later one is cut",
            Code::UnknownProtection => "unknown protection, read as R",
            Code::NonResident => {
                "region holds non-resident bytes at offsets the manifest does not give; \
                 they read as the dumper's filler"
            }
            Code::BadHole => "hole outside its region, ignored",
            Code::ModuleBitness => "module bitness differs from the process",
            Code::DumpStatus => "dump status is not ok",
            Code::NotSuspended => {
                "the process was not suspended: regions were taken at different moments"
            }
            Code::FileLayout => "module written in file layout, not memory layout; skipped",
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
                "an executable mapped section (a file mapping, not the process's own memory) is                  not analysed as code; open its region file alone to read it as code"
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

    /// Строки диагностики образа: `RGN0021: <что> (N): пример; …and K more`.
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

/// Фраза отказа открытия: `RGN0001: <что>: <подробность>`.
pub(crate) fn refusal(code: Code, detail: impl std::fmt::Display) -> String {
    format!("{}: {}: {detail}", code.id(), code.summary())
}
