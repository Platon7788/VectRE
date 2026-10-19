//! Запись базы сигнатур — функция пакета одного из четырёх семейств
//! `vectre-sigpack/2` (§5.4–§5.7), без `demangled`: на деманглированном
//! тексте ничего не хранится, ключи — mangled имя и хэши (правило UND-1).

use crate::codec::{Reader, Truncated, Writer};

/// Семейство записей — способ сопоставления.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    /// Свои сборки и извлечения: байты тела и релокации.
    Raw,
    /// Импорт Ghidra FunctionID: хэши full/specific и связи.
    GhidraFid,
    /// Шаблоны FLIRT (публичные `.pat`/`.sig`).
    Flirt,
    /// Binary Ninja BNSG: шаблон с маской и callees.
    Bnsig,
}

impl Family {
    pub const ALL: [Self; 4] = [Self::Raw, Self::GhidraFid, Self::Flirt, Self::Bnsig];

    /// Имя семейства в словаре sigpack (`raw`, `ghidra-fid`, `flirt`, `bnsig`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::GhidraFid => "ghidra-fid",
            Self::Flirt => "flirt",
            Self::Bnsig => "bnsig",
        }
    }

    /// Семейство по имени словаря.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.name() == s)
    }

    const fn code(self) -> u8 {
        match self {
            Self::Raw => 1,
            Self::GhidraFid => 2,
            Self::Flirt => 3,
            Self::Bnsig => 4,
        }
    }

    pub(crate) fn from_code(c: u8) -> Result<Self, Truncated> {
        Self::ALL.into_iter().find(|f| f.code() == c).ok_or(Truncated)
    }

    pub(crate) fn write(self, w: &mut Writer) {
        w.u8(self.code());
    }
}

impl std::fmt::Display for Family {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Ссылка по имени со смещением (callee, public, ref).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedOff {
    pub name: String,
    pub off: u32,
}

/// Релокация тела `raw` (нормализованный тип §5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reloc {
    pub off: u32,
    pub size: u32,
    pub kind: String,
    pub target: Option<String>,
    pub target_kind: String,
}

/// Библиотека записи FID (как в FidDB).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FidLibrary {
    pub family: Option<String>,
    pub version: Option<String>,
    pub variant: Option<String>,
}

/// Тело записи по семейству.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Raw {
        kind: String,
        object: Option<String>,
        section: Option<String>,
        size: u32,
        align: Option<u32>,
        bytes: Vec<u8>,
        relocs: Vec<Reloc>,
        callees: Vec<NamedOff>,
    },
    GhidraFid {
        code_unit_size: u32,
        full_hash: u64,
        specific_hash: u64,
        specific_hash_additional_size: u32,
        parent_hashes: Vec<u64>,
        child_hashes: Vec<u64>,
        library: Option<FidLibrary>,
        domain_path: Option<String>,
    },
    Flirt {
        /// Байты шаблона; неизвестный байт — 0 и бит маски 0.
        pattern: Vec<u8>,
        /// Бит на байт шаблона: 1 — байт значим.
        mask: Vec<bool>,
        crc_len: u32,
        crc16: u16,
        total_len: u32,
        tail: Vec<(u32, u8)>,
        publics: Vec<NamedOff>,
        refs: Vec<NamedOff>,
    },
    Bnsig {
        pattern: Vec<u8>,
        mask: Vec<u8>,
        pattern_offset: u32,
        callees: Vec<NamedOff>,
        is_bridge: bool,
    },
}

impl Body {
    #[must_use]
    pub const fn family(&self) -> Family {
        match self {
            Self::Raw { .. } => Family::Raw,
            Self::GhidraFid { .. } => Family::GhidraFid,
            Self::Flirt { .. } => Family::Flirt,
            Self::Bnsig { .. } => Family::Bnsig,
        }
    }
}

/// Запись: функция пакета.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Номер пакета в таблице пакетов сегмента.
    pub pack: u32,
    /// Символ ровно как в источнике (mangled).
    pub name: String,
    /// Другие имена того же тела (`raw`).
    pub aliases: Vec<String>,
    /// Флаги записи из словаря sigpack (`tiny`, `compiler_generated`, …).
    pub flags: Vec<String>,
    pub body: Body,
}

fn write_named(w: &mut Writer, v: &[NamedOff]) {
    w.var(v.len() as u64);
    for n in v {
        w.str(&n.name);
        w.var(u64::from(n.off));
    }
}

fn read_named(r: &mut Reader<'_>) -> Result<Vec<NamedOff>, Truncated> {
    let n = r.len()?;
    (0..n).map(|_| Ok(NamedOff { name: r.str()?, off: r.var32()? })).collect()
}

fn write_opt_u32(w: &mut Writer, v: Option<u32>) {
    // 0 — нет, иначе значение + 1.
    w.var(v.map_or(0, |v| u64::from(v) + 1));
}

fn read_opt_u32(r: &mut Reader<'_>) -> Result<Option<u32>, Truncated> {
    match r.var()? {
        0 => Ok(None),
        v => u32::try_from(v - 1).map(Some).map_err(|_| Truncated),
    }
}

impl Record {
    pub(crate) fn write(&self, w: &mut Writer) {
        self.body.family().write(w);
        w.var(u64::from(self.pack));
        w.str(&self.name);
        w.strs(&self.aliases);
        w.strs(&self.flags);
        match &self.body {
            Body::Raw { kind, object, section, size, align, bytes, relocs, callees } => {
                w.str(kind);
                w.opt_str(object.as_deref());
                w.opt_str(section.as_deref());
                w.var(u64::from(*size));
                write_opt_u32(w, *align);
                w.bytes(bytes);
                w.var(relocs.len() as u64);
                for r in relocs {
                    w.var(u64::from(r.off));
                    w.var(u64::from(r.size));
                    w.str(&r.kind);
                    w.opt_str(r.target.as_deref());
                    w.str(&r.target_kind);
                }
                write_named(w, callees);
            }
            Body::GhidraFid {
                code_unit_size,
                full_hash,
                specific_hash,
                specific_hash_additional_size,
                parent_hashes,
                child_hashes,
                library,
                domain_path,
            } => {
                w.var(u64::from(*code_unit_size));
                w.u64(*full_hash);
                w.u64(*specific_hash);
                w.var(u64::from(*specific_hash_additional_size));
                w.u64s(parent_hashes);
                w.u64s(child_hashes);
                match library {
                    None => w.u8(0),
                    Some(l) => {
                        w.u8(1);
                        w.opt_str(l.family.as_deref());
                        w.opt_str(l.version.as_deref());
                        w.opt_str(l.variant.as_deref());
                    }
                }
                w.opt_str(domain_path.as_deref());
            }
            Body::Flirt { pattern, mask, crc_len, crc16, total_len, tail, publics, refs } => {
                w.bytes(pattern);
                let bits: Vec<u8> = mask
                    .chunks(8)
                    .map(|c| c.iter().enumerate().fold(0u8, |a, (i, &b)| a | (u8::from(b) << i)))
                    .collect();
                w.var(mask.len() as u64);
                w.buf.extend_from_slice(&bits);
                w.var(u64::from(*crc_len));
                w.var(u64::from(*crc16));
                w.var(u64::from(*total_len));
                w.var(tail.len() as u64);
                for &(off, byte) in tail {
                    w.var(u64::from(off));
                    w.u8(byte);
                }
                write_named(w, publics);
                write_named(w, refs);
            }
            Body::Bnsig { pattern, mask, pattern_offset, callees, is_bridge } => {
                w.bytes(pattern);
                w.bytes(mask);
                w.var(u64::from(*pattern_offset));
                write_named(w, callees);
                w.u8(u8::from(*is_bridge));
            }
        }
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, Truncated> {
        let family = Family::from_code(r.u8()?)?;
        let pack = r.var32()?;
        let name = r.str()?;
        let aliases = r.strs()?;
        let flags = r.strs()?;
        let body = match family {
            Family::Raw => {
                let kind = r.str()?;
                let object = r.opt_str()?;
                let section = r.opt_str()?;
                let size = r.var32()?;
                let align = read_opt_u32(r)?;
                let bytes = r.bytes()?.to_vec();
                let n = r.len()?;
                let relocs = (0..n)
                    .map(|_| {
                        Ok(Reloc {
                            off: r.var32()?,
                            size: r.var32()?,
                            kind: r.str()?,
                            target: r.opt_str()?,
                            target_kind: r.str()?,
                        })
                    })
                    .collect::<Result<_, _>>()?;
                let callees = read_named(r)?;
                Body::Raw { kind, object, section, size, align, bytes, relocs, callees }
            }
            Family::GhidraFid => Body::GhidraFid {
                code_unit_size: r.var32()?,
                full_hash: r.u64()?,
                specific_hash: r.u64()?,
                specific_hash_additional_size: r.var32()?,
                parent_hashes: r.u64s()?,
                child_hashes: r.u64s()?,
                library: match r.u8()? {
                    0 => None,
                    1 => Some(FidLibrary {
                        family: r.opt_str()?,
                        version: r.opt_str()?,
                        variant: r.opt_str()?,
                    }),
                    _ => return Err(Truncated),
                },
                domain_path: r.opt_str()?,
            },
            Family::Flirt => {
                let pattern = r.bytes()?.to_vec();
                let bits = r.len()?;
                let mut mask = Vec::with_capacity(bits);
                for _ in 0..bits.div_ceil(8) {
                    let byte = r.u8()?;
                    for i in 0..8 {
                        if mask.len() < bits {
                            mask.push(byte >> i & 1 == 1);
                        }
                    }
                }
                let crc_len = r.var32()?;
                let crc16 = u16::try_from(r.var()?).map_err(|_| Truncated)?;
                let total_len = r.var32()?;
                let n = r.len()?;
                let tail = (0..n).map(|_| Ok((r.var32()?, r.u8()?))).collect::<Result<_, _>>()?;
                Body::Flirt {
                    pattern,
                    mask,
                    crc_len,
                    crc16,
                    total_len,
                    tail,
                    publics: read_named(r)?,
                    refs: read_named(r)?,
                }
            }
            Family::Bnsig => Body::Bnsig {
                pattern: r.bytes()?.to_vec(),
                mask: r.bytes()?.to_vec(),
                pattern_offset: r.var32()?,
                callees: read_named(r)?,
                is_bridge: r.bool()?,
            },
        };
        Ok(Self { pack, name, aliases, flags, body })
    }

    /// Все имена записи: `name` и `aliases` (индекс имени).
    pub fn names(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.name.as_str()).chain(self.aliases.iter().map(String::as_str))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn samples() -> Vec<Record> {
        let named = |n: &str, off| NamedOff { name: n.into(), off };
        vec![
            Record {
                pack: 0,
                name: "_tr_align".into(),
                aliases: vec!["_tr_align2".into()],
                flags: vec!["tiny".into()],
                body: Body::Raw {
                    kind: "function".into(),
                    object: Some("trees.obj".into()),
                    section: Some(".text$mn".into()),
                    size: 4,
                    align: Some(16),
                    bytes: vec![0xe8, 0, 0, 0],
                    relocs: vec![Reloc {
                        off: 1,
                        size: 4,
                        kind: "rel32".into(),
                        target: Some("bi_flush".into()),
                        target_kind: "function".into(),
                    }],
                    callees: vec![named("bi_flush", 1)],
                },
            },
            Record {
                pack: 3,
                name: "?f@@YAXXZ".into(),
                aliases: vec![],
                flags: vec![],
                body: Body::GhidraFid {
                    code_unit_size: 34,
                    full_hash: 0x4873_578e_ec80_c6c3,
                    specific_hash: u64::MAX,
                    specific_hash_additional_size: 19,
                    parent_hashes: vec![1, 2],
                    child_hashes: vec![],
                    library: Some(FidLibrary {
                        family: Some("Visual Studio".into()),
                        version: None,
                        variant: Some("Release".into()),
                    }),
                    domain_path: None,
                },
            },
            Record {
                pack: 1,
                name: "PowerOf10".into(),
                aliases: vec![],
                flags: vec!["name_flattened".into()],
                body: Body::Flirt {
                    pattern: vec![0x8b, 0, 0x83, 0, 0, 0, 0, 0, 0x7d],
                    mask: vec![true, false, true, false, false, false, false, false, true],
                    crc_len: 4,
                    crc16: 0x2f6c,
                    total_len: 83,
                    tail: vec![(40, 0x8b)],
                    publics: vec![named("PowerOf10", 0)],
                    refs: vec![named("x", 24)],
                },
            },
            Record {
                pack: 2,
                name: "FTC_CMapCache_New".into(),
                aliases: vec![],
                flags: vec![],
                body: Body::Bnsig {
                    pattern: vec![0x8b, 0x4c, 0, 0],
                    mask: vec![0xff, 0xff, 0, 0],
                    pattern_offset: 0,
                    callees: vec![named("FT_Set_Charmap", 469)],
                    is_bridge: true,
                },
            },
        ]
    }

    #[test]
    fn every_family_round_trips_and_a_cut_record_is_refused() {
        for rec in samples() {
            let mut w = Writer::default();
            rec.write(&mut w);
            let mut r = Reader::new(&w.buf);
            assert_eq!(Record::read(&mut r).as_ref(), Ok(&rec));
            assert!(r.is_empty());
            for cut in 0..w.buf.len() {
                assert!(Record::read(&mut Reader::new(&w.buf[..cut])).is_err(), "cut {cut}");
            }
        }
    }
}
