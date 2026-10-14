//! Lightweight sample probe: PE/MDMP headers + optional VERSION_INFO.
//!
//! Runs before function discovery so the open-sample modal can show primary
//! facts without waiting for the full functions list.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use rdex::facts::PeInspect;
use vect_project::ImageKind;

/// VERSIONINFO strings when the PE resource is present and readable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionInfo {
    pub file_version: Option<String>,
    pub product_version: Option<String>,
    pub company: Option<String>,
    pub description: Option<String>,
    pub original_filename: Option<String>,
}

/// One PE/minidump section for the left-stack table.
///
/// `executable` — из characteristic'ов секции PE (IMAGE_SCN_MEM_EXECUTE),
/// нужен для B9b «Make function here», чтобы отбросить P на data-адресе
/// без дорогой перепробы. Для минидампов, где `sections()` парсится
/// иначе, поле выставляется по эвристике: `.text*` — да, остальное — нет.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionInfo {
    pub name: String,
    /// Virtual address (preferred base + RVA).
    pub start: u64,
    pub end: u64,
    pub executable: bool,
}

/// Primary facts for the open-sample modal (pre-functions).
#[derive(Debug, Clone)]
pub struct SampleProbe {
    pub path: PathBuf,
    pub name: String,
    pub kind: ImageKind,
    pub bits: u32,
    pub base: u64,
    pub entry: Option<u64>,
    pub entry_rva: Option<u32>,
    pub size_of_image: u64,
    pub file_size: u64,
    /// COFF TimeDateStamp (seconds since 1970), when present.
    pub timestamp: Option<u32>,
    /// IMAGE_SUBSYSTEM_* value.
    pub subsystem: Option<u16>,
    pub sections: Vec<SectionInfo>,
    pub pdb: Option<PathBuf>,
    pub version: VersionInfo,
    /// For minidumps: module count when cheap to know; else None.
    pub module_count: Option<usize>,
    pub captured_bytes: Option<u64>,
}

/// Первое чтение заголовков: DOS-заголовок, NT-заголовки и таблица секций
/// обычного образа. Дальше — только если таблица лежит дальше.
const HEAD_READ: u64 = 4096;
/// Предел заголовков пробы: таблица секций или `SizeOfHeaders` за ним —
/// отказ пробы (для `load_refusal` такая голова — файл, обрезанный внутри
/// заголовков; полное открытие образа разберёт такой файл само).
const HEAD_LIMIT: u64 = 16 << 20;
/// Предел блока `VS_VERSIONINFO` (настоящие — единицы килобайт).
const VERSION_LIMIT: u32 = 1 << 20;
/// `IMAGE_SCN_MEM_EXECUTE`.
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// `RT_VERSION`.
const RT_VERSION: u32 = 16;

impl SampleProbe {
    /// Факты для окна открытия — по заголовкам, без чтения образа целиком
    /// (RV-F1: раньше `std::fs::read` всего файла ради заголовка, и
    /// многогигабайтный дамп копировался в память, чтобы сверить магию).
    /// PE: заголовки и таблица секций, ресурс версии — ограниченными
    /// чтениями ([`pe_facts`]); дамп — по пути (rdex отображает файл, не
    /// копируя).
    pub fn probe(path: &Path) -> Result<Self, String> {
        // RGN-1: папка дампа регионов (каталог или её манифест) — образ
        // по пути, как дамп.
        if let Some(folder) = vect_image::snapshot_folder(path) {
            let name = folder.file_name().and_then(|s| s.to_str()).unwrap_or("dump").to_string();
            return probe_minidump(&folder, name, 0, None);
        }
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("sample").to_string();
        let meta = std::fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        let file_size = meta.len();
        // RGN-3: сырой регион (имя дампера или ответ «база и разрядность»)
        // — образ по пути, как дамп: окна по требованию, без чтения целиком.
        if matches!(vect_image::raw_region(path), vect_image::RawRegion::Region(_)) {
            return probe_minidump(path, name, file_size, None);
        }
        let read_err = |e: std::io::Error| format!("read {}: {e}", path.display());
        let mut file = std::fs::File::open(path).map_err(read_err)?;
        let magic = read_at(&mut file, file_size, 0, 4).map_err(read_err)?;
        let pdb = {
            let p = path.with_extension("pdb");
            p.is_file().then_some(p)
        };
        if magic.starts_with(b"MDMP") {
            drop(file);
            return probe_minidump(path, name, file_size, pdb);
        }
        if magic.starts_with(b"MZ") {
            let facts = pe_facts(&mut file, file_size)?;
            return Ok(probe_pe(path, name, file_size, facts, pdb));
        }
        Err(format!("not a PE or minidump: {}", path.display()))
    }
}

fn probe_minidump(
    path: &Path,
    name: String,
    file_size: u64,
    pdb: Option<PathBuf>,
) -> Result<SampleProbe, String> {
    // Dumps go through the path-open path: rdex maps the file with mmap
    // instead of copying its bytes (a real minidump can be gigabytes).
    // `Image::open` on bytes deliberately refuses `MDMP` with
    // "opened by path", which used to surface here as
    // "not a usable minidump" for every real cdb-produced dump — the
    // reason Grok's 2026-09-22 minidump gap-list saw
    // `sample probe: not a usable minidump` on his sleeper.exe .dmp.
    // R8: с флагом отмены задания — закрытая вкладка останавливает разбор.
    let image = crate::worker::open_job_image(path).map_err(|e| e.to_string())?;
    let modules = image.modules();
    // Папка дампа: отображено — сумма модулей и регионов паспорта.
    let snapshot = image.dump_meta().and_then(|m| m.snapshot.as_deref());
    let captured = snapshot.map_or(file_size, |s| {
        s.modules.iter().map(|m| m.mapped).sum::<u64>()
            + s.regions.iter().map(|r| r.mapped).sum::<u64>()
    });
    // RGN-3: у региона — отображённые байты (не больше размера из имени).
    let captured = image.region().map_or(captured, |r| r.mapped);
    Ok(SampleProbe {
        path: path.to_path_buf(),
        name,
        kind: vect_project::ImageKind::of(&image),
        bits: image.bits(),
        base: image.base(),
        entry: image.entry_point(),
        entry_rva: image.entry_point().map(|e| e.saturating_sub(image.base()) as u32),
        size_of_image: image.end().saturating_sub(image.base()),
        file_size,
        timestamp: None,
        subsystem: None,
        // D2-B2 (аудит 2026-09-23): без cap. Раньше стояло `.take(32)` —
        // packed DLL (VMProtect: `.vmp0..vmp7` + host-секции) имеют > 32
        // и все секции за 32-й индексом становились невидимыми для
        // навигатора и `ListingDoc` (chunks для них не запрашивались).
        // PE-спека ограничивает `.NumberOfSections` 16-битным полем, а на
        // практике сотни секций — редкость; полный список не создаёт
        // проблем.
        // Регионы модулей — по их таблице секций (`Image::listing_sections`):
        // навигатор и документ листинга видят те же куски, что воркер.
        sections: image
            .listing_sections()
            .iter()
            .map(|s| SectionInfo {
                name: s.name.clone(),
                start: s.start,
                end: s.end,
                executable: s.executable,
            })
            .collect(),
        pdb,
        version: VersionInfo::default(),
        module_count: Some(modules.len()),
        captured_bytes: Some(captured), // approximate for a minidump: its file size
    })
}

/// Что проба PE знает по заголовкам и ресурсу версии.
struct PeFacts {
    info: PeInspect,
    sections: Vec<SectionInfo>,
    version: VersionInfo,
}

fn probe_pe(
    path: &Path,
    name: String,
    file_size: u64,
    facts: PeFacts,
    pdb: Option<PathBuf>,
) -> SampleProbe {
    let PeFacts { info, sections, version } = facts;
    let entry_rva = info.entry_point_rva;
    SampleProbe {
        path: path.to_path_buf(),
        name,
        kind: ImageKind::Pe,
        bits: info.bits(),
        base: info.preferred_base,
        entry: info.entry_va(),
        entry_rva: (entry_rva != 0).then_some(entry_rva),
        size_of_image: u64::from(info.size_of_image),
        file_size,
        timestamp: (info.time_date_stamp != 0).then_some(info.time_date_stamp),
        subsystem: (info.subsystem != 0).then_some(info.subsystem),
        // D2-B2: cap `.take(32)` снят — см. `probe_minidump`.
        sections,
        pdb,
        version,
        module_count: None,
        captured_bytes: None,
    }
}

/// До `n` байт файла длиной `len` с `off` (меньше — у конца файла).
fn read_at<R: Read + Seek>(r: &mut R, len: u64, off: u64, n: u64) -> std::io::Result<Vec<u8>> {
    let n = n.min(len.saturating_sub(off));
    let mut out = Vec::with_capacity(usize::try_from(n).unwrap_or(0));
    r.seek(SeekFrom::Start(off))?;
    r.by_ref().take(n).read_to_end(&mut out)?;
    Ok(out)
}

fn u16_at(b: &[u8], at: u64) -> Option<u16> {
    let at = usize::try_from(at).ok()?;
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: u64) -> Option<u32> {
    let at = usize::try_from(at).ok()?;
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// Сколько байт от начала файла нужно, чтобы в них вошли NT-заголовки,
/// таблица секций и все `SizeOfHeaders` байт, — по тому, что уже прочитано
/// в `head`.
///
/// F14: `PeInspect::load_refusal` отвечает на голову короче
/// `SizeOfHeaders` как на файл, обрезанный внутри заголовков (так их
/// видел бы загрузчик), поэтому проба читает заголовки целиком, а не до
/// конца таблицы секций. `SizeOfHeaders` лежит на `+60` опционального
/// заголовка у обеих разрядностей.
fn headers_end(head: &[u8]) -> Option<u64> {
    let nt = u64::from(u32_at(head, 0x3C)?);
    let (Some(sections), Some(optional)) = (u16_at(head, nt + 6), u16_at(head, nt + 20)) else {
        // COFF-заголовок ещё не прочитан: сначала — до его конца.
        return Some(nt + 24);
    };
    let table_end = nt + 24 + u64::from(optional) + 40 * u64::from(sections);
    let size_of_headers = u32_at(head, nt + 24 + 60).map_or(0, u64::from);
    Some(table_end.max(size_of_headers))
}

/// Факты PE ограниченными чтениями: заголовки до конца таблицы секций
/// (обычно одна страница), таблица секций и ресурс `RT_VERSION` — каталог
/// ресурсов и один блок. Тело образа и хвост файла (оверлей) не читаются.
fn pe_facts<R: Read + Seek>(r: &mut R, len: u64) -> Result<PeFacts, String> {
    let io = |e: std::io::Error| e.to_string();
    let mut head = read_at(r, len, 0, HEAD_READ).map_err(io)?;
    // Не больше четырёх шагов: DOS → COFF → таблица секций →
    // `SizeOfHeaders` (поле могло лечь за прочитанное).
    for _ in 0..4 {
        match headers_end(&head) {
            Some(end) if end > head.len() as u64 && (head.len() as u64) < len.min(HEAD_LIMIT) => {
                head = read_at(r, len, 0, end.min(HEAD_LIMIT)).map_err(io)?;
            }
            _ => break,
        }
    }
    let info = PeInspect::from_bytes(&head).map_err(|e| e.to_string())?;
    // F12 → F14 (rdex 14, R25.1): заголовки, которые загрузчик rdex
    // отвергает (`PeImage::load`: `PE0005`, `PE0013` — и конец образа за
    // 2^64, — `PE0015`, `PE0003`, `PE0004`), проба отвергает сразу — тостом
    // при открытии, а не отказом анализа после «Анализировать». Правило и
    // предложение — самого загрузчика (`load_refusal`), префикс — как у
    // ошибки открытия (`ImageError::NotAPe`).
    if let Some(refusal) = info.load_refusal() {
        return Err(format!("not a usable PE image: {refusal}"));
    }
    let table = SectionTable::read(&head);
    let sections =
        table.as_ref().and_then(|t| t.mapped(info.preferred_base)).unwrap_or_else(|| {
            info.section_names
                .iter()
                .map(|name| SectionInfo {
                    // Fallback без разбора образа: адресов у нас нет
                    // → `executable` роли не играет (B9b проверит по
                    // диапазону, а диапазон нулевой — не пройдёт).
                    executable: name.starts_with(".text"),
                    name: name.clone(),
                    start: 0,
                    end: 0,
                })
                .collect()
        });
    let version = table
        .as_ref()
        .and_then(|t| t.version_block(r, len))
        .map(|block| extract_version_info(&block))
        .unwrap_or_default();
    Ok(PeFacts { info, sections, version })
}

/// Поля заголовков PE, которые проба берёт сама: таблица секций с
/// выравниваниями и две директории. Разбор и проверки самих заголовков —
/// у `PeInspect`; здесь только чтение полей по их местам.
struct SectionTable {
    section_alignment: u32,
    file_alignment: u32,
    size_of_image: u32,
    /// `(rva, size)` директорий ресурсов и CLR (`None` — слота нет).
    resources: Option<(u32, u32)>,
    clr: Option<(u32, u32)>,
    rows: Vec<SectionRow>,
}

struct SectionRow {
    name: String,
    virtual_size: u32,
    rva: u32,
    raw_size: u32,
    raw_ptr: u32,
    characteristics: u32,
}

impl SectionTable {
    fn read(head: &[u8]) -> Option<Self> {
        let nt = u64::from(u32_at(head, 0x3C)?);
        let count = u16_at(head, nt + 6)?;
        let optional_size = u64::from(u16_at(head, nt + 20)?);
        let oh = nt + 24;
        let pe64 = match u16_at(head, oh)? {
            0x10b => false,
            0x20b => true,
            _ => return None,
        };
        let (count_at, dirs_at) = if pe64 { (oh + 108, oh + 112) } else { (oh + 92, oh + 96) };
        let dir_count = u32_at(head, count_at)?;
        let dir = |i: u32| -> Option<(u32, u32)> {
            let at = dirs_at + 8 * u64::from(i);
            (i < dir_count && at + 8 <= oh + optional_size)
                .then(|| Some((u32_at(head, at)?, u32_at(head, at + 4)?)))
                .flatten()
        };
        let table = oh + optional_size;
        let rows = (0..u64::from(count))
            .map(|i| {
                let e = table + 40 * i;
                let raw = head.get(usize::try_from(e).ok()?..usize::try_from(e + 8).ok()?)?;
                Some(SectionRow {
                    name: String::from_utf8_lossy(raw).trim_end_matches('\0').to_string(),
                    virtual_size: u32_at(head, e + 8)?,
                    rva: u32_at(head, e + 12)?,
                    raw_size: u32_at(head, e + 16)?,
                    raw_ptr: u32_at(head, e + 20)?,
                    characteristics: u32_at(head, e + 36)?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            section_alignment: u32_at(head, oh + 32)?,
            file_alignment: u32_at(head, oh + 36)?,
            size_of_image: u32_at(head, oh + 56)?,
            resources: dir(2),
            clr: dir(14),
            rows,
        })
    }

    /// Секции так, как их отобразит загрузчик (`vect_image::Image::sections`
    /// через rdex `PeImage`): начало `база + RVA`, размер — `VirtualSize`
    /// (ноль — `SizeOfRawData`), выровненный до `SectionAlignment`.
    /// `None` — там, где загрузчик образ отверг бы по тем же полям
    /// (управляемый образ, секция вне `SizeOfImage`, невыровненное начало
    /// или сырой указатель, переполнение адреса): тогда, как и раньше,
    /// только имена.
    fn mapped(&self, base: u64) -> Option<Vec<SectionInfo>> {
        if self.clr.is_some_and(|(rva, _)| rva != 0) {
            return None;
        }
        base.checked_add(u64::from(self.size_of_image))?;
        let mut out = Vec::with_capacity(self.rows.len());
        for s in &self.rows {
            let declared = if s.virtual_size == 0 { s.raw_size } else { s.virtual_size };
            let mapped = declared.checked_next_multiple_of(self.section_alignment)?;
            if u64::from(s.rva) + u64::from(mapped) > u64::from(self.size_of_image)
                || !s.rva.is_multiple_of(self.section_alignment)
                || (s.raw_size > 0
                    && s.raw_ptr != 0
                    && (self.file_alignment == 0 || !s.raw_ptr.is_multiple_of(self.file_alignment)))
            {
                return None;
            }
            let start = base.checked_add(u64::from(s.rva))?;
            out.push(SectionInfo {
                name: s.name.clone(),
                start,
                end: start.checked_add(u64::from(mapped))?,
                executable: s.characteristics & SCN_MEM_EXECUTE != 0,
            });
        }
        Some(out)
    }

    /// Смещение в файле `n` байт по RVA — внутри сырых данных секции.
    fn file_offset(&self, rva: u32, n: u32) -> Option<u64> {
        let end = u64::from(rva) + u64::from(n);
        self.rows
            .iter()
            .find(|s| {
                s.rva <= rva && end <= u64::from(s.rva) + u64::from(s.raw_size) && s.raw_ptr != 0
            })
            .map(|s| u64::from(s.raw_ptr) + u64::from(rva - s.rva))
    }

    /// Блок `VS_VERSIONINFO`: каталог ресурсов → `RT_VERSION` → первое имя
    /// → первый язык → запись данных. Читаются только эти узлы и сам блок.
    fn version_block<R: Read + Seek>(&self, r: &mut R, len: u64) -> Option<Vec<u8>> {
        let (root, _) = self.resources.filter(|&(rva, _)| rva != 0)?;
        let mut read = |rva: u32, n: u32| -> Option<Vec<u8>> {
            let off = self.file_offset(rva, n)?;
            let bytes = read_at(r, len, off, u64::from(n)).ok()?;
            (bytes.len() == n as usize).then_some(bytes)
        };
        // Каталог: 16 байт заголовка, затем записи по 8 байт — сначала
        // именованные, потом по номеру. `want` — номер записи или любая
        // первая. Ответ — смещение (от корня) и флаг «подкаталог».
        let mut entry = |dir: u32, want: Option<u32>| -> Option<(u32, bool)> {
            let at = root.checked_add(dir)?;
            let header = read(at, 16)?;
            let named = u32::from(u16_at(&header, 12)?);
            let ids = u32::from(u16_at(&header, 14)?);
            let total = named + ids;
            let entries = read(at.checked_add(16)?, total.checked_mul(8)?)?;
            (0..total).find_map(|i| {
                let id = u32_at(&entries, u64::from(i) * 8)?;
                let to = u32_at(&entries, u64::from(i) * 8 + 4)?;
                let matches = match want {
                    Some(w) => i >= named && id == w,
                    None => true,
                };
                matches.then_some((to & 0x7FFF_FFFF, to & 0x8000_0000 != 0))
            })
        };
        let (types, true) = entry(0, Some(RT_VERSION))? else { return None };
        let (names, true) = entry(types, None)? else { return None };
        let (data, false) = entry(names, None)? else { return None };
        let record = read(root.checked_add(data)?, 16)?;
        let (rva, size) = (u32_at(&record, 0)?, u32_at(&record, 4)?);
        read(rva, size.min(VERSION_LIMIT))
    }
}

/// Best-effort UTF-16LE StringFileInfo keys inside the `VS_VERSIONINFO` block.
fn extract_version_info(bytes: &[u8]) -> VersionInfo {
    VersionInfo {
        file_version: utf16_value_after(bytes, "FileVersion"),
        product_version: utf16_value_after(bytes, "ProductVersion"),
        company: utf16_value_after(bytes, "CompanyName"),
        description: utf16_value_after(bytes, "FileDescription"),
        original_filename: utf16_value_after(bytes, "OriginalFilename"),
    }
}

fn utf16_value_after(hay: &[u8], key: &str) -> Option<String> {
    let mut pat = Vec::with_capacity(key.len() * 2 + 2);
    for c in key.encode_utf16() {
        pat.extend_from_slice(&c.to_le_bytes());
    }
    pat.extend_from_slice(&0u16.to_le_bytes());
    let mut i = 0usize;
    while let Some(rel) = find_slice(&hay[i..], &pat) {
        let start = i + rel + pat.len();
        // Align to 4 (VS_VERSION_INFO padding), then read UTF-16 string.
        let mut p = (start + 3) & !3;
        if p + 2 > hay.len() {
            return None;
        }
        // Sometimes an extra NUL word of padding.
        if p + 2 <= hay.len() && hay[p] == 0 && hay[p + 1] == 0 {
            p += 2;
        }
        let s = read_utf16z(hay, p)?;
        if !s.is_empty() {
            return Some(s);
        }
        i = start;
    }
    None
}

fn find_slice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn read_utf16z(bytes: &[u8], mut at: usize) -> Option<String> {
    let mut units = Vec::new();
    while at + 1 < bytes.len() {
        let u = u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        at += 2;
        if u == 0 {
            break;
        }
        // Stop on clearly non-printable control-ish (except common ones)
        if units.len() > 256 {
            break;
        }
        units.push(u);
    }
    if units.is_empty() {
        return None;
    }
    String::from_utf16(&units).ok()
}

pub fn subsystem_label(sub: u16) -> &'static str {
    match sub {
        1 => "Native",
        2 => "Windows GUI",
        3 => "Windows CUI",
        5 => "OS/2 CUI",
        7 => "POSIX CUI",
        9 => "Windows CE",
        10 => "EFI app",
        11 => "EFI boot",
        12 => "EFI runtime",
        13 => "EFI ROM",
        14 => "Xbox",
        16 => "Windows boot",
        _ => "Unknown",
    }
}

pub fn format_timestamp(ts: u32) -> String {
    // COFF TimeDateStamp is seconds since 1970-01-01 UTC.
    let secs = i64::from(ts);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} UTC")
}

/// Howard Hinnant civil_from_days: z = days since Unix epoch → (Y, M, D).
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64 + era * 400) as i32;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subsystem_native_label() {
        assert_eq!(subsystem_label(1), "Native");
    }

    #[test]
    fn timestamp_epoch() {
        let s = format_timestamp(0);
        assert!(s.starts_with("1970-01-01"), "{s}");
    }

    #[test]
    fn probe_corpus_pe_headers() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/cond-x64-Od.exe");
        if !vect_image::test_input::present(&path) {
            return;
        }
        let p = SampleProbe::probe(&path).expect("probe");
        assert_eq!(p.kind, ImageKind::Pe);
        assert_eq!(p.bits, 64);
        assert!(p.base > 0, "base");
        assert!(p.entry.is_some(), "entry");
        assert!(p.entry_rva.is_some(), "entry_rva");
        assert!(p.file_size > 0);
        assert!(p.size_of_image > 0);
        assert!(p.timestamp.is_some(), "timestamp");
        assert!(p.subsystem.is_some(), "subsystem");
        assert!(!p.sections.is_empty(), "sections");
    }

    /// Прежняя проба (до RV-F1): файл целиком в память, секции —
    /// `vect_image::Image::open`, ключи версии — поиском по всему файлу.
    /// Эталон для новой на настоящих образах.
    fn whole_file_facts(bytes: &[u8]) -> (Vec<SectionInfo>, VersionInfo) {
        let info = PeInspect::from_bytes(bytes).expect("a PE");
        let sections = match vect_image::Image::open(bytes) {
            Ok(image) => image
                .sections()
                .iter()
                .map(|s| SectionInfo {
                    name: s.name.clone(),
                    start: s.start,
                    end: s.end,
                    executable: s.executable,
                })
                .collect(),
            Err(_) => info
                .section_names
                .into_iter()
                .map(|name| SectionInfo {
                    executable: name.starts_with(".text"),
                    name,
                    start: 0,
                    end: 0,
                })
                .collect(),
        };
        (sections, extract_version_info(bytes))
    }

    fn samples() -> Vec<PathBuf> {
        let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build");
        vec![
            corpus.join("cond-x64-Od.exe"),
            corpus.join("lua-x64-O2.exe"),
            PathBuf::from(r"C:\Windows\System32\notepad.exe"),
            PathBuf::from(r"C:\Windows\System32\kernel32.dll"),
            PathBuf::from(r"C:\Windows\System32\shell32.dll"),
            PathBuf::from(r"C:\Windows\SysWOW64\kernel32.dll"),
        ]
    }

    /// RV-F1: проба по заголовкам и блоку версии даёт то же, что прежняя по
    /// всему файлу, — секции (адреса, права, имена) и строки версии.
    #[test]
    fn the_bounded_probe_matches_the_whole_file_parse_on_real_images() {
        let mut checked = 0;
        for path in samples() {
            if !vect_image::test_input::present(&path) {
                continue;
            }
            let bytes = std::fs::read(&path).expect("read");
            let len = bytes.len() as u64;
            let facts = pe_facts(&mut std::io::Cursor::new(&bytes), len).expect("probe");
            let (sections, version) = whole_file_facts(&bytes);
            assert_eq!(facts.sections, sections, "{}: sections", path.display());
            // Версия: прежний поиск по всему файлу брал первое вхождение
            // ключа где угодно — на kernel32 `FileVersion` = «\SystemRoot\»,
            // `CompanyName` = «InternalName» (строки кода и соседние ключи).
            // Теперь ключи ищутся только в блоке `RT_VERSION`: у образов
            // Windows — настоящие строки; где прежний поиск не ошибался
            // (корпус без ресурса, notepad), — то же, что он.
            let v = &facts.version;
            if path.starts_with(r"C:\Windows") {
                assert_eq!(v.company.as_deref(), Some("Microsoft Corporation"), "{path:?}");
                let digits = v.file_version.as_deref().and_then(|s| s.chars().next());
                assert!(digits.is_some_and(|c| c.is_ascii_digit()), "{path:?}: {v:?}");
                assert!(v.original_filename.is_some(), "{path:?}: {v:?}");
            }
            if path.ends_with("notepad.exe") || !path.starts_with(r"C:\Windows") {
                assert_eq!(v, &version, "{}: version", path.display());
            }
            checked += 1;
        }
        assert!(checked > 0);
    }

    /// Файл `head`, дополненный нулями до `len` байт, без памяти под нули;
    /// считает прочитанное.
    struct Padded {
        head: Vec<u8>,
        len: u64,
        pos: u64,
        read: u64,
    }

    impl Read for Padded {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = (buf.len() as u64).min(self.len.saturating_sub(self.pos));
            for (i, b) in buf.iter_mut().take(n as usize).enumerate() {
                *b = usize::try_from(self.pos + i as u64)
                    .ok()
                    .and_then(|at| self.head.get(at))
                    .copied()
                    .unwrap_or(0);
            }
            self.pos += n;
            self.read += n;
            Ok(n as usize)
        }
    }

    impl Seek for Padded {
        fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
            self.pos = match to {
                SeekFrom::Start(at) => at,
                SeekFrom::End(d) => self.len.saturating_add_signed(d),
                SeekFrom::Current(d) => self.pos.saturating_add_signed(d),
            };
            Ok(self.pos)
        }
    }

    /// RV-F1: образ с оверлеем в 8 ГиБ (инсталлятор, образ с приклеенным
    /// архивом) пробуется по заголовкам и блоку версии — прочитано не больше
    /// 64 КиБ, факты те же, что у того же образа без хвоста.
    #[test]
    fn a_huge_file_is_probed_from_its_headers_and_version_block_only() {
        let path = PathBuf::from(r"C:\Windows\System32\kernel32.dll");
        if !vect_image::test_input::present(&path) {
            return;
        }
        let head = std::fs::read(&path).expect("read");
        let plain = pe_facts(&mut std::io::Cursor::new(&head), head.len() as u64).expect("probe");
        assert!(plain.version.file_version.is_some(), "kernel32 has a version block");
        let len = 8u64 << 30;
        let mut file = Padded { head, len, pos: 0, read: 0 };
        let facts = pe_facts(&mut file, len).expect("probe");
        assert_eq!(facts.sections, plain.sections);
        assert_eq!(facts.version, plain.version);
        assert!(file.read <= 64 << 10, "read {} bytes of an {len}-byte file", file.read);
    }

    /// F14 (rdex 14, R25.1): проба отвергает ровно те заголовки, что
    /// загрузчик, и тем же текстом — правило одно (`load_refusal`), копии в
    /// пробе нет. Заголовки длиннее 4 КиБ (`SizeOfHeaders` 0x1400) проба
    /// читает целиком: с головой до конца таблицы секций rdex ответил бы
    /// «обрезан внутри заголовков», а загрузчик говорит о другом.
    #[test]
    fn the_probe_refuses_what_the_loader_refuses_with_its_sentence() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/cond-x64-Od.exe");
        if !vect_image::test_input::present(&path) {
            return;
        }
        let file = std::fs::read(&path).expect("read");
        let oh = u32::from_le_bytes(file[0x3C..0x40].try_into().unwrap()) as usize + 24;
        let patched = |fields: &[(usize, &[u8])]| {
            let mut f = file.clone();
            for &(at, bytes) in fields {
                f[oh + at..oh + at + bytes.len()].copy_from_slice(bytes);
            }
            f
        };
        let top = 0xFFFF_FFFF_FFFF_0000u64.to_le_bytes();
        let big = 0x0010_0000u32.to_le_bytes();
        let cases = [
            ("as built", file.clone()),
            // ImageBase у потолка, SizeOfImage 1 МиБ: конец за 2^64.
            ("image end past 2^64", patched(&[(0x18, &top), (56, &big)])),
            ("SizeOfHeaders past 4 KiB", patched(&[(60, &0x1400u32.to_le_bytes())])),
            ("sub-page SectionAlignment", patched(&[(32, &0x200u32.to_le_bytes())])),
        ];
        let mut refused = 0;
        for (what, bytes) in cases {
            let probe = pe_facts(&mut std::io::Cursor::new(&bytes), bytes.len() as u64)
                .map(|_| ())
                .map_err(|e| e.to_string());
            let loader = vect_image::Image::open(&bytes).map(|_| ()).map_err(|e| e.to_string());
            assert_eq!(probe, loader, "{what}");
            refused += usize::from(loader.is_err());
        }
        assert_eq!(refused, 3, "every patched header is refused");
    }
}
