//! Харнесс оракула 3: `cl /c /Od /TC /std:c11 /GS-` → COFF → `remu64::Engine`.
//!
//! Remu не DLL и не rdex-процесс: объект мапится по секциям (`.text` / `.rdata` /
//! `.data` / `.bss`), к нему применяются релоки, VirtualSize добивается нулями.
//! CODE = `0x1_0000`, как у оракула 1. DATA/PAGE — из `vect_vir_interp::states`.
//! x64: RSP вызывающего 16-выровнен, тень 0x20, RCX = a0.

#![allow(dead_code)]

mod crt32;
pub mod physical;
mod runtime;
pub mod witness;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use object::{
    Object, ObjectSection, ObjectSymbol, RelocationKind, RelocationTarget, SectionIndex,
    SectionKind, SymbolSection,
};
use remu64::memory::{MemoryTrait, OwnedMemory};
use remu64::{Engine, EngineMode, Permission, Register as RemuReg};
use vect_image::Image;
use vect_vir_interp::states::{self, DATA, PAGE, State};

/// Куда кладётся `.text` объектного файла.
pub const CODE: u64 = 0x1_0000;
/// Стек вне страницы DATA: пролог оригинала и нашего `.obj` разный, и сравнивать
/// EAX нельзя было бы, если бы spill попадал в ту же страницу, что и оверлеи 2′.
const STACK_PAGE: u64 = 0x3_0000;
/// RSP вызывающего до `call`: 16-выровнен. После имитации `call` входной RSP
/// равен `STACK - 8` (8 по модулю 16), тень 0x20 лежит выше адреса возврата.
const STACK: u64 = STACK_PAGE + 0x800;
const SHADOW: u64 = 0x20;
/// Адрес, который кладём на стек как возврат; `emu_start(..., until)` стопорится.
const RET_ADDR: u64 = 0x4_0000;
/// Детерминированный лимит insn remu. Наш C многословнее оригинала: collatz
/// на 1000 шагов в `.obj` легко съедает десятки тысяч insn на итерацию.
const FUEL: usize = 1_000_000;
/// CS-0: входы машины печатного C (`__vect_entry_<reg>()`,
/// `__vect_return_address()`). Страница значений регистров на входе в
/// функцию (слот — [`entry_slot`]) и заглушки `mov rax/eax, [слот]; ret`.
const PROVIDER: u64 = 0x5_0000;
const STUBS: u64 = 0x5_1000;
/// Слоты страницы входа: 16 GP по порядку [`GP`], адрес возврата, флаги.
const ENTRY_SLOTS: usize = 24;
const FLAG_BITS: [(&str, u32); 6] =
    [("cf", 0), ("pf", 2), ("af", 4), ("zf", 6), ("sf", 7), ("of", 11)];

/// Слот значения входа по имени поставщика без префикса: `rax`/`eax` → 0, …
fn entry_slot(reg: &str) -> Option<usize> {
    const R64: [&str; 16] = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];
    const R32: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
    if reg == "return_address" {
        return Some(16);
    }
    if let Some(i) = FLAG_BITS.iter().position(|(n, _)| *n == reg) {
        return Some(17 + i);
    }
    R64.iter().position(|n| *n == reg).or_else(|| R32.iter().position(|n| *n == reg))
}

/// Имя поставщика входа (`__vect_entry_rax`, `___vect_entry_eax` x86) → слот.
fn provider_slot(name: &str) -> Option<usize> {
    let name = name.strip_prefix('_').filter(|n| n.starts_with("__vect")).unwrap_or(name);
    if name == "__vect_return_address" {
        return entry_slot("return_address");
    }
    entry_slot(name.strip_prefix("__vect_entry_")?)
}

/// Заглушки поставщиков: по 16 байт на слот.
fn provider_stubs(bits: u32) -> Vec<u8> {
    let mut out = vec![0xCCu8; ENTRY_SLOTS * 16];
    for i in 0..ENTRY_SLOTS {
        let slot = PROVIDER + 8 * i as u64;
        let code: Vec<u8> = if bits == 64 {
            [&[0x48, 0xA1][..], &slot.to_le_bytes(), &[0xC3]].concat()
        } else {
            [&[0xA1][..], &(slot as u32).to_le_bytes(), &[0xC3]].concat()
        };
        out[i * 16..i * 16 + code.len()].copy_from_slice(&code);
    }
    out
}

/// Страница значений входа для поставщиков: регистры `seed`, RSP входа,
/// адрес возврата, флаги.
fn provider_page(seed: &State, rsp: u64) -> Vec<u8> {
    let mut page = vec![0u8; PAGE];
    for i in 0..16 {
        let v = if i == 4 { rsp } else { seed.gp[i] };
        page[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    page[16 * 8..17 * 8].copy_from_slice(&RET_ADDR.to_le_bytes());
    for (k, (_, bit)) in FLAG_BITS.iter().enumerate() {
        let v = (seed.flags >> bit) & 1;
        page[(17 + k) * 8..(18 + k) * 8].copy_from_slice(&v.to_le_bytes());
    }
    page
}

const GP: [RemuReg; 16] = [
    RemuReg::RAX,
    RemuReg::RCX,
    RemuReg::RDX,
    RemuReg::RBX,
    RemuReg::RSP,
    RemuReg::RBP,
    RemuReg::RSI,
    RemuReg::RDI,
    RemuReg::R8,
    RemuReg::R9,
    RemuReg::R10,
    RemuReg::R11,
    RemuReg::R12,
    RemuReg::R13,
    RemuReg::R14,
    RemuReg::R15,
];

/// Секция COFF или PE, уже по адресу гостя.
#[derive(Clone, Debug)]
pub struct MappedSection {
    pub name: String,
    pub va: u64,
    pub bytes: Vec<u8>,
}

/// Объект после раскладки секций и релоков.
#[derive(Clone, Debug)]
pub struct CoffImage {
    pub sections: Vec<MappedSection>,
    pub symbols: HashMap<String, u64>,
}

impl CoffImage {
    /// Байты первой секции `.text*`, уже с релоками.
    pub fn text_bytes(&self) -> Result<Vec<u8>, String> {
        self.sections
            .iter()
            .find(|s| section_stem(&s.name) == ".text")
            .map(|s| s.bytes.clone())
            .ok_or_else(|| "COFF: нет секции .text".into())
    }

    /// VA символа `name` или `_name` (декорация x86).
    pub fn symbol(&self, name: &str) -> Result<u64, String> {
        self.symbols
            .get(name)
            .or_else(|| self.symbols.get(&format!("_{name}")))
            .copied()
            .ok_or_else(|| format!("COFF: нет символа {name}"))
    }
}

/// `cl /c /Od /TC` → байты `.text` после релоков.
pub fn cl_od_obj(src: &str, bits: u32) -> Result<Vec<u8>, String> {
    load_coff(&compile_od(src, bits)?)?.text_bytes()
}

/// Исполнить `.text` с CODE, снять EAX/RAX и страницу DATA.
pub fn run_text(text: &[u8], bits: u32, seed: &State) -> Result<(u64, Vec<u8>), String> {
    let text_sec = MappedSection { name: ".text".into(), va: CODE, bytes: text.to_vec() };
    run_mapped(&[text_sec], CODE, bits, seed)
}

/// Скомпилировать C, исполнить функцию `name` на полном COFF (все секции).
///
/// Компилирует на каждый вызов. Для 32 состояний — [`compile_od`] + [`load_coff`]
/// один раз и [`run_coff`] на состояние (задача 5, не `cl` на каждое).
pub fn run_c_function(
    src: &str,
    name: &str,
    bits: u32,
    seed: &State,
) -> Result<(u64, Vec<u8>), String> {
    let image = load_coff(&compile_od(src, bits)?)?;
    let entry = image.symbol(name)?;
    run_coff(&image, entry, bits, seed)
}

/// Исполнить уже загруженный COFF: секции и релоки готовы, `cl` не зовётся.
pub fn run_coff(
    image: &CoffImage,
    entry: u64,
    bits: u32,
    seed: &State,
) -> Result<(u64, Vec<u8>), String> {
    run_mapped(&image.sections, entry, bits, seed)
}

/// Как [`run_coff`], но рядом с объектом замаплены секции PE `pe`: печать C
/// читает глобалы образа по абсолютным адресам (`*(uint8_t *)(5368920192 +
/// x)` — таблица `log_2` в `luaO_ceillog2`), и без них перекомпилированная
/// функция падает на чтении, а не расходится по значению. COFF лежит с
/// CODE (`0x1_0000`), образ — по своей базе; пересечения нет.
pub fn run_coff_with_pe(
    image: &CoffImage,
    entry: u64,
    bits: u32,
    seed: &State,
    pe: &[u8],
) -> Result<(u64, Vec<u8>), String> {
    let img = Image::open(pe).map_err(|e| e.to_string())?;
    let mut sections = image.sections.clone();
    sections.extend(pe_sections(&img)?);
    run_mapped(&sections, entry, bits, seed)
}

/// Имя, которое [`vect_decomp::emit_c`] даёт функции по VA.
pub fn emit_c_fn_name(addr: u64) -> String {
    format!("sub_{addr:X}")
}

/// Исполнить функцию PE по VA, секции — как `vect-image` (raw + нулевой хвост).
pub fn run_pe_function(
    pe: &[u8],
    entry: u64,
    bits: u32,
    seed: &State,
) -> Result<(u64, Vec<u8>), String> {
    let image = Image::open(pe).map_err(|e| e.to_string())?;
    if image.bits() != bits {
        return Err(format!("PE bits {} != {bits}", image.bits()));
    }
    run_mapped(&pe_sections(&image)?, entry, bits, seed)
}

/// Тело `sign` из `corpus/src/cond.c`, без `NOINLINE` и без соседей по TU.
pub fn extract_sign_c() -> Result<String, String> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("corpus/src/cond.c");
    let tu = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    extract_c_function(&tu, "sign")
}

/// `sign` с переставленными ветками внешнего `if` — саботаж оракула 3.
pub fn sabotaged_sign_c() -> Result<String, String> {
    let mut out = extract_sign_c()?;
    // Сначала `return -1` → `return 1` в then; потом последний `return 1` (else)
    // → `return -1`. Два глобальных `replace` схлопнули бы обе ветки в -1.
    if let Some(i) = out.find("return -1;") {
        out.replace_range(i..i + "return -1;".len(), "return 1;");
    }
    if let Some(i) = out.rfind("return 1;") {
        out.replace_range(i..i + "return 1;".len(), "return -1;");
    }
    Ok(out)
}

/// Найти `cl.exe` так же, как `xtask corpus`: `vswhere` → `vcvarsall` → PATH.
pub fn find_msvc(bits: u32) -> Option<Msvc> {
    let arch = Arch::from_bits(bits)?;
    let env = msvc_env(arch)?;
    let path = env.iter().find(|(k, _)| k.eq_ignore_ascii_case("PATH")).map(|(_, v)| v.as_str())?;
    let cl = path.split(';').map(|dir| Path::new(dir).join("cl.exe")).find(|p| p.is_file())?;
    Some(Msvc { cl, env })
}

/// Компилятор и среда `vcvarsall`.
#[derive(Clone, Debug)]
pub struct Msvc {
    pub cl: PathBuf,
    pub env: HashMap<String, String>,
}

impl Msvc {
    fn cl_command(&self) -> Command {
        let mut cmd = Command::new(&self.cl);
        cmd.env_clear().envs(&self.env);
        cmd
    }
}

#[derive(Clone, Copy)]
enum Arch {
    X86,
    X64,
}

impl Arch {
    fn from_bits(bits: u32) -> Option<Self> {
        match bits {
            32 => Some(Arch::X86),
            64 => Some(Arch::X64),
            _ => None,
        }
    }

    fn vcvars_arg(self) -> &'static str {
        match self {
            Arch::X86 => "x64_x86",
            Arch::X64 => "x64",
        }
    }
}

const VSWHERE: &str = r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe";
const VCVARSALL_FALLBACK: &str =
    r"C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Auxiliary\Build\vcvarsall.bat";

fn find_vcvarsall() -> Option<PathBuf> {
    if let Ok(out) =
        Command::new(VSWHERE).args(["-latest", "-property", "installationPath"]).output()
        && out.status.success()
    {
        let root = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !root.is_empty() {
            let candidate = Path::new(&root).join(r"VC\Auxiliary\Build\vcvarsall.bat");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let fallback = PathBuf::from(VCVARSALL_FALLBACK);
    fallback.is_file().then_some(fallback)
}

fn msvc_env(arch: Arch) -> Option<HashMap<String, String>> {
    let vcvarsall = find_vcvarsall()?;
    let out = run_vcvars_and_set(&vcvarsall, arch.vcvars_arg())?;
    if !out.status.success() {
        return None;
    }
    let env = parse_set_output(&String::from_utf8_lossy(&out.stdout));
    env.keys().any(|k| k.eq_ignore_ascii_case("INCLUDE")).then_some(env)
}

#[cfg(windows)]
fn run_vcvars_and_set(vcvarsall: &Path, arch: &str) -> Option<std::process::Output> {
    use std::os::windows::process::CommandExt;
    let script = format!("/S /C \"\"{}\" {arch} >nul && set\"", vcvarsall.display());
    Command::new("cmd").raw_arg(script).output().ok()
}

#[cfg(not(windows))]
fn run_vcvars_and_set(_vcvarsall: &Path, _arch: &str) -> Option<std::process::Output> {
    None
}

fn parse_set_output(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim_end_matches('\r');
            let (k, v) = line.split_once('=')?;
            (!k.is_empty()).then(|| (k.to_string(), v.to_string()))
        })
        .collect()
}

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// `cl /c /Od /TC` → сырой COFF. Нет `cl` — `Err`, не паника.
pub fn compile_od(src: &str, bits: u32) -> Result<Vec<u8>, String> {
    compile_opt(src, bits, "/Od")
}

/// Compile one witness with the requested optimization level.
pub fn compile_opt(src: &str, bits: u32, opt: &str) -> Result<Vec<u8>, String> {
    if !matches!(opt, "/Od" | "/O2") {
        return Err(format!("unsupported optimization {opt}"));
    }
    let msvc = find_msvc(bits).ok_or_else(|| "MSVC не найден".to_string())?;
    let n = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vectre-oracle3-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let c_path = dir.join("t.c");
    let obj_path = dir.join("t.obj");
    std::fs::write(&c_path, runtime::with_memcpy(src)).map_err(|e| e.to_string())?;
    let mut cmd = msvc.cl_command();
    // vcvarsall's environment must not restore a full system-drive TEMP.
    cmd.env("TMP", &dir).env("TEMP", &dir);
    // The witness is freestanding COFF, without Windows security-cookie
    // runtime initialization/checking. Addressable frame byte arrays must not
    // inject CRT dependencies unrelated to the emitted function's semantics.
    cmd.current_dir(&dir).args(["/nologo", "/c", opt, "/TC", "/std:c11", "/GS-"]).arg({
        let mut a = std::ffi::OsString::from("/Fo");
        a.push(&obj_path);
        a
    });
    cmd.arg(&c_path);
    let out = cmd.output().map_err(|e| format!("spawning {}: {e}", msvc.cl.display()))?;
    if !out.status.success() {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(format!(
            "cl failed:\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let bytes = std::fs::read(&obj_path).map_err(|e| format!("{}: {e}", obj_path.display()))?;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(bytes)
}

/// Разобрать COFF, назначить VA от CODE, применить релоки, добить BSS нулями.
pub fn load_coff(obj: &[u8]) -> Result<CoffImage, String> {
    let file = object::File::parse(obj).map_err(|e| e.to_string())?;
    let mut loadable: Vec<SectionIndex> = Vec::new();
    for section in file.sections() {
        if section.size() == 0 || !is_loadable(section.kind()) {
            continue;
        }
        loadable.push(section.index());
    }
    let mut va = CODE;
    let mut vas = HashMap::new();
    let mut sections = Vec::new();
    for idx in &loadable {
        let section = file.section_by_index(*idx).map_err(|e| e.to_string())?;
        va = align_up(va, 0x1000);
        vas.insert(*idx, va);
        let bytes = section_bytes(&section)?;
        let span = align_up(bytes.len() as u64, 0x1000).max(0x1000);
        sections.push(MappedSection { name: section.name().unwrap_or("").to_string(), va, bytes });
        va = va.checked_add(span).ok_or("COFF: VA overflow")?;
        if va > DATA {
            return Err(format!("COFF: секции залезли на DATA ({va:#x})"));
        }
    }

    // MSVC /O2 can retain an undefined symbol-table entry for a call even
    // though the same named function is defined in another COMDAT section.
    // Resolve it like the linker: to actual mapped code, never a stand-in.
    let mut definitions: vect_ir::ImageHashMap<String, u64> = vect_ir::ImageHashMap::default();
    for symbol in file.symbols().filter(|symbol| symbol.is_global()) {
        let va = match symbol.section() {
            SymbolSection::Section(index) => {
                let Some(&base) = vas.get(&index) else { continue };
                base.checked_add(symbol.address()).ok_or("COFF: definition overflow")?
            }
            SymbolSection::Absolute => symbol.address(),
            _ => continue,
        };
        let name = symbol.name().map_err(|e| e.to_string())?;
        // Duplicate section names are local COFF symbols and are excluded.
        // Different actual definitions of one external name are ambiguous.
        if definitions.insert(name.to_owned(), va).is_some_and(|old| old != va) {
            return Err(format!("COFF: ambiguous local definition of {name}"));
        }
    }
    for (i, idx) in loadable.iter().enumerate() {
        let section = file.section_by_index(*idx).map_err(|e| e.to_string())?;
        let place_base = vas[idx];
        for (offset, reloc) in section.relocations() {
            let addend = reloc.addend()
                + if reloc.has_implicit_addend() {
                    read_implicit(&sections[i].bytes, offset, reloc.size())
                } else {
                    0
                };
            let s = reloc_symbol_va(&file, &vas, &definitions, reloc.target())?;
            let p = place_base + offset;
            let value = match reloc.kind() {
                RelocationKind::Absolute => s as i64 + addend,
                RelocationKind::Relative => s as i64 + addend - p as i64,
                RelocationKind::ImageOffset => s as i64 + addend - CODE as i64,
                RelocationKind::Unknown if reloc.size() == 0 => continue,
                other => {
                    return Err(format!(
                        "COFF: неподдерживаемый reloc {other:?} в {}",
                        sections[i].name
                    ));
                }
            };
            write_place(&mut sections[i].bytes, offset, reloc.size(), value)?;
        }
    }

    let mut symbols = HashMap::new();
    for sym in file.symbols() {
        if !sym.is_definition() {
            continue;
        }
        let Ok(name) = sym.name() else { continue };
        if name.is_empty() {
            continue;
        }
        let SymbolSection::Section(idx) = sym.section() else { continue };
        let Some(&base) = vas.get(&idx) else { continue };
        let addr = base + sym.address();
        symbols.insert(name.to_string(), addr);
        if let Some(stripped) = name.strip_prefix('_')
            && !stripped.is_empty()
        {
            symbols.entry(stripped.to_string()).or_insert(addr);
        }
    }
    let bits = if file.architecture() == object::Architecture::X86_64 { 64 } else { 32 };
    sections.push(MappedSection {
        name: ".vect_entry".into(),
        va: STUBS,
        bytes: provider_stubs(bits),
    });
    if bits == 32 {
        sections.push(MappedSection {
            name: ".vect_crt".into(),
            va: crt32::CRT32,
            bytes: crt32::bytes(),
        });
    }
    Ok(CoffImage { sections, symbols })
}

fn is_loadable(kind: SectionKind) -> bool {
    matches!(
        kind,
        SectionKind::Text
            | SectionKind::Data
            | SectionKind::ReadOnlyData
            | SectionKind::ReadOnlyString
            | SectionKind::UninitializedData
            | SectionKind::Tls
    )
}

fn section_stem(name: &str) -> &str {
    name.split('$').next().unwrap_or(name)
}

fn section_bytes(section: &object::Section<'_, '_>) -> Result<Vec<u8>, String> {
    let size = usize::try_from(section.size()).map_err(|e| e.to_string())?;
    let mut bytes = vec![0u8; size];
    if let Ok(raw) = section.data() {
        let n = raw.len().min(size);
        bytes[..n].copy_from_slice(&raw[..n]);
    }
    Ok(bytes)
}

fn reloc_symbol_va(
    file: &object::File<'_>,
    vas: &HashMap<SectionIndex, u64>,
    definitions: &vect_ir::ImageHashMap<String, u64>,
    target: RelocationTarget,
) -> Result<u64, String> {
    match target {
        RelocationTarget::Symbol(id) => {
            let sym = file.symbol_by_index(id).map_err(|e| e.to_string())?;
            match sym.section() {
                SymbolSection::Section(idx) => {
                    let base = vas.get(&idx).ok_or_else(|| {
                        format!(
                            "reloc к немаппленной секции {}",
                            file.section_by_index(idx)
                                .ok()
                                .and_then(|s| s.name().ok())
                                .unwrap_or("?")
                        )
                    })?;
                    Ok(base + sym.address())
                }
                SymbolSection::Absolute => Ok(sym.address()),
                SymbolSection::Undefined => {
                    let name = sym.name().unwrap_or("?");
                    if let Some(&va) = definitions.get(name) {
                        Ok(va)
                    } else if name == "__ImageBase" || name == "___ImageBase" {
                        Ok(CODE)
                    } else if let Some(slot) = provider_slot(name) {
                        Ok(STUBS + 16 * slot as u64)
                    } else if let Some(va) = crt32::helper(name) {
                        Ok(va)
                    } else {
                        Err(format!("неразрешённый символ {name}"))
                    }
                }
                other => Err(format!("reloc: цель {other:?}")),
            }
        }
        RelocationTarget::Section(idx) => {
            vas.get(&idx).copied().ok_or_else(|| "reloc к немаппленной секции".into())
        }
        RelocationTarget::Absolute => Ok(0),
        _ => Err("reloc: неизвестная цель".into()),
    }
}

fn read_implicit(bytes: &[u8], offset: u64, size_bits: u8) -> i64 {
    let off = offset as usize;
    match size_bits {
        16 if off + 2 <= bytes.len() => {
            i16::from_le_bytes(bytes[off..off + 2].try_into().unwrap()) as i64
        }
        32 if off + 4 <= bytes.len() => {
            i32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as i64
        }
        64 if off + 8 <= bytes.len() => i64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()),
        _ => 0,
    }
}

fn write_place(bytes: &mut [u8], offset: u64, size_bits: u8, value: i64) -> Result<(), String> {
    let off = usize::try_from(offset).map_err(|e| e.to_string())?;
    match size_bits {
        16 => {
            let slice = bytes.get_mut(off..off + 2).ok_or("reloc за секцией")?;
            slice.copy_from_slice(&(value as i16).to_le_bytes());
        }
        32 => {
            let slice = bytes.get_mut(off..off + 4).ok_or("reloc за секцией")?;
            slice.copy_from_slice(&(value as i32).to_le_bytes());
        }
        64 => {
            let slice = bytes.get_mut(off..off + 8).ok_or("reloc за секцией")?;
            slice.copy_from_slice(&value.to_le_bytes());
        }
        0 => {}
        n => return Err(format!("reloc size {n}")),
    }
    Ok(())
}

fn align_up(x: u64, a: u64) -> u64 {
    debug_assert!(a.is_power_of_two());
    (x + a - 1) & !(a - 1)
}

fn pe_sections(image: &Image) -> Result<Vec<MappedSection>, String> {
    let mut out = Vec::new();
    for s in image.sections() {
        let len = usize::try_from(s.end.saturating_sub(s.start)).map_err(|e| e.to_string())?;
        if len == 0 {
            continue;
        }
        let bytes = image
            .bytes_at(s.start, len)
            .ok_or_else(|| format!("PE: секция {} вне образа", s.name))?
            .to_vec();
        out.push(MappedSection { name: s.name.clone(), va: s.start, bytes });
    }
    Ok(out)
}

fn run_mapped(
    sections: &[MappedSection],
    entry: u64,
    bits: u32,
    seed: &State,
) -> Result<(u64, Vec<u8>), String> {
    run_mapped_args(sections, entry, bits, seed, None)
}

fn run_mapped_args(
    sections: &[MappedSection],
    entry: u64,
    bits: u32,
    seed: &State,
    c_args: Option<&[u32]>,
) -> Result<(u64, Vec<u8>), String> {
    run_mapped_full(sections, entry, bits, seed, c_args).map(|(rax, _, data)| (rax, data))
}

/// x86: EDX:EAX of a compiled function returning an eight-byte integer, and
/// the DATA page ([`run_coff`] reports EAX only).
pub fn run_coff_edx_eax(
    image: &CoffImage,
    entry: u64,
    seed: &State,
) -> Result<(u64, Vec<u8>), String> {
    run_mapped_full(&image.sections, entry, 32, seed, None)
        .map(|(rax, rdx, data)| ((rdx & 0xFFFF_FFFF) << 32 | (rax & 0xFFFF_FFFF), data))
}

/// [`run_mapped_args`] with RDX too.
fn run_mapped_full(
    sections: &[MappedSection],
    entry: u64,
    bits: u32,
    seed: &State,
    c_args: Option<&[u32]>,
) -> Result<(u64, u64, Vec<u8>), String> {
    let mode = match bits {
        64 => EngineMode::Mode64,
        32 => EngineMode::Mode32,
        _ => return Err(format!("bits {bits}")),
    };
    let mut engine = Engine::<OwnedMemory>::new(mode);
    map_bytes(&mut engine, DATA, &seed.page)?;
    map_bytes(&mut engine, STACK_PAGE, &vec![0u8; PAGE])?;
    map_bytes(&mut engine, RET_ADDR, &[0u8; 16])?;
    for s in sections {
        if s.bytes.is_empty() {
            continue;
        }
        map_bytes(&mut engine, s.va, &s.bytes)?;
    }

    for (i, reg) in GP.iter().enumerate() {
        engine.reg_write(*reg, seed.gp[i]);
    }
    engine.reg_write(RemuReg::RFLAGS, seed.flags | states::IF);
    engine.reg_write(RemuReg::RCX, seed.gp[1]);

    if bits == 64 {
        // Вызывающий: RSP 16-выровнен, `sub rsp, 0x20`, `call` → вход 8 по модулю 16.
        let caller_rsp = STACK - SHADOW;
        debug_assert_eq!(STACK % 16, 0);
        debug_assert_eq!(caller_rsp % 16, 0);
        let rsp = caller_rsp - 8;
        debug_assert_eq!(rsp % 16, 8);
        engine.reg_write(RemuReg::RSP, rsp);
        engine.memory.write(rsp, &RET_ADDR.to_le_bytes()).map_err(|e| e.to_string())?;
    } else {
        // cdecl: [esp]=ret, дальше a0..a3 как RCX/RDX/R8/R9 на x64 (тот же seed).
        let args = [seed.gp[1] as u32, seed.gp[2] as u32, seed.gp[8] as u32, seed.gp[9] as u32];
        let esp = STACK - 4;
        engine.reg_write(RemuReg::RSP, esp);
        engine.memory.write(esp, &(RET_ADDR as u32).to_le_bytes()).map_err(|e| e.to_string())?;
        for (i, a) in c_args.unwrap_or(&args).iter().enumerate() {
            engine
                .memory
                .write(esp + 4 + (i as u64) * 4, &a.to_le_bytes())
                .map_err(|e| e.to_string())?;
        }
    }

    let rsp = engine.reg_read(RemuReg::RSP);
    map_bytes(&mut engine, PROVIDER, &provider_page(seed, rsp))?;
    engine.emu_start(entry, RET_ADDR, 0, FUEL).map_err(|e| e.to_string())?;
    let rip = engine.reg_read(RemuReg::RIP);
    if rip != RET_ADDR {
        return Err(format!("fuel exhausted at {rip:#x}, entry {entry:#x}"));
    }
    let ret = engine.reg_read(RemuReg::RAX);
    let hi = engine.reg_read(RemuReg::RDX);
    let mut data = vec![0u8; PAGE];
    engine.memory.read(DATA, &mut data).map_err(|e| e.to_string())?;
    Ok((ret, hi, data))
}

fn map_bytes(engine: &mut Engine<OwnedMemory>, va: u64, data: &[u8]) -> Result<(), String> {
    if data.is_empty() {
        return Ok(());
    }
    let page = 0x1000u64;
    let start = va & !(page - 1);
    let end = align_up(va.checked_add(data.len() as u64).ok_or("map overflow")?, page);
    let mut addr = start;
    while addr < end {
        if !engine.memory.is_mapped(addr) {
            engine.memory.map(addr, page as usize, Permission::ALL).map_err(|e| e.to_string())?;
        }
        addr += page;
    }
    engine.memory.write(va, data).map_err(|e| e.to_string())
}

fn extract_c_function(tu: &str, name: &str) -> Result<String, String> {
    let marker = format!("{name}(");
    let at = tu.find(&marker).ok_or_else(|| format!("в исходнике нет {name}"))?;
    let line = tu[..at].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let brace = tu[at..].find('{').map(|i| at + i).ok_or("нет тела функции")?;
    let mut depth = 0i32;
    let mut end = None;
    for (i, c) in tu[brace..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(brace + i + 1);
                    break;
                }
            }
            _ => {}
        }
    }
    let end = end.ok_or("незакрытая функция")?;
    let mut body = tu[line..end].to_string();
    body = body.replace("NOINLINE ", "").replace("__declspec(noinline) ", "");
    Ok(body)
}

#[cfg(test)]
mod compile_contract_tests {
    use super::*;

    #[test]
    fn c11_layout_assertions_compile_and_false_assertions_are_rejected() {
        let source = "#include <stddef.h>\n#pragma pack(push,1)\n\
            struct S { char x; unsigned y; };\n#pragma pack(pop)\n\
            _Static_assert(sizeof(struct S) == 5, \"size\");\n\
            _Static_assert(offsetof(struct S, y) == 1, \"offset\");\n\
            unsigned probe(void) { return sizeof(struct S); }\n";
        for bits in [32, 64] {
            if find_msvc(bits).is_none() {
                vect_image::test_input::missing(format_args!(
                    "MSVC {bits} absent for C11 contract"
                ));
                continue;
            }
            let correct = compile_od(source, bits).unwrap();
            assert!(!correct.is_empty());
            assert!(compile_od(&source.replace("== 5", "== 7"), bits).is_err());
        }
    }

    #[test]
    fn address_taken_frame_arrays_are_closed_freestanding_coff() {
        let source = r#"
__declspec(noinline) static void patch(unsigned char *bytes, unsigned value) {
    bytes[0] = (unsigned char)value;
    bytes[31] = (unsigned char)(value >> 8);
}
unsigned probe(unsigned value) {
    unsigned char bytes[32];
    patch(bytes, value);
    return (unsigned)bytes[0] + bytes[31];
}
"#;
        for bits in [32, 64] {
            if find_msvc(bits).is_none() {
                vect_image::test_input::missing(format_args!(
                    "MSVC {bits} absent for freestanding frame-array contract"
                ));
                continue;
            }
            for opt in ["/Od", "/O2"] {
                let object = compile_opt(source, bits, opt).unwrap();
                let coff = load_coff(&object).unwrap_or_else(|e| panic!("{bits} {opt}: {e}"));
                let entry = coff.symbol("probe").unwrap();
                for value in [0u32, 1, 0x1234, 0x80FF, u32::MAX] {
                    let mut seed = states::states()[0].clone();
                    seed.gp[1] = u64::from(value);
                    let actual = run_coff(&coff, entry, bits, &seed).unwrap();
                    let expected = (value & 255) + ((value >> 8) & 255);
                    assert_eq!(actual.0 as u32, expected, "{bits} {opt} {value:#x}");
                    assert_eq!(actual.1, seed.page, "{bits} {opt}: DATA changed");
                }
            }
        }
    }
}
