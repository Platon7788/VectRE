//! Экспорт IDA (`xtask/ida/export_ida.py`, схема 1): чтение JSON Lines.
//!
//! Файл без ссылок на остальной `xtask` (только `std`, `serde`,
//! `serde_json`, `anyhow`): его читает и тест имён листинга в `vect-ui`
//! (`#[path]` из крейта наружу, как общие фикстуры тестов).
//!
//! Типы — зеркало схемы целиком: поля, которых сверка пока не читает
//! (`md5`, сегменты, `user`, …), описаны тоже, отсюда `dead_code`.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::BufRead;

use anyhow::{Context, bail, ensure};
use serde::Deserialize;

/// Версия схемы, которую понимает этот читатель.
pub const SCHEMA: u32 = 1;

/// Шапка экспорта: кто, что и с какой базой.
#[derive(Debug, Clone, Deserialize)]
pub struct Header {
    pub schema: u32,
    /// Версия ядра IDA (`9.2`).
    pub ida: String,
    /// Имя входного файла, как его помнит база.
    pub input: String,
    pub sha256: Option<String>,
    pub md5: Option<String>,
    pub base: u64,
    pub bits: u32,
    pub proc: String,
}

/// Сегмент IDA.
#[derive(Debug, Clone, Deserialize)]
pub struct Seg {
    pub start: u64,
    pub end: u64,
    pub name: String,
    pub class: String,
    pub perm: u32,
    pub bits: u32,
}

/// Как IDA приходит к началу функции: ссылки на него.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
pub struct Refs {
    pub call: u32,
    pub jump: u32,
    /// Ссылки-значения из кода (`push offset f`, `mov eax, offset f`).
    pub code_data: u32,
    /// Ссылки из данных (таблицы указателей, vftable).
    pub data: u32,
}

impl Refs {
    pub fn total(&self) -> u32 {
        self.call + self.jump + self.code_data + self.data
    }
}

/// Функция IDA.
#[derive(Debug, Clone, Deserialize)]
pub struct Func {
    pub start: u64,
    /// Конец основного куска.
    pub end: u64,
    /// Все куски `[start, end)` по возрастанию, основной среди них.
    pub chunks: Vec<(u64, u64)>,
    /// Сырое имя (искажённое, как в базе).
    pub name: Option<String>,
    /// Короткий демангл (`INF_SHORT_DN`), если отличается от сырого.
    pub short: Option<String>,
    /// Полный демангл, если отличается от короткого.
    #[serde(default)]
    pub long: Option<String>,
    /// Имя дал пользователь (в базе владельца).
    pub user: bool,
    /// `lib`, `thunk`, `noret`, `bp`, `lumina`, `outline`, `unwind`, `catch`.
    pub flags: Vec<String>,
    pub refs: Refs,
}

impl Func {
    pub fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f == flag)
    }

    /// Покрывает ли какой-нибудь кусок адрес.
    pub fn covers(&self, addr: u64) -> bool {
        self.chunks.iter().any(|&(s, e)| s <= addr && addr < e)
    }
}

/// Вид операнда IDA, сведённый к тому, что различает и наш декодер.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OpKind {
    Reg,
    /// `o_mem`, `o_phrase`, `o_displ` — обращение к памяти.
    Mem,
    Imm,
    /// `o_near`, `o_far` — цель перехода или вызова.
    Branch,
    Other,
}

impl OpKind {
    pub fn of_ida(k: &str) -> Self {
        match k {
            // Особые регистры x86 процессорного модуля IDA (`o_idpspec*`):
            // отладочные, управляющие, `st(i)`, MMX, XMM.
            "reg" | "other:8" | "other:9" | "other:10" | "other:11" | "other:12" | "other:13" => {
                Self::Reg
            }
            "mem" | "phrase" | "displ" => Self::Mem,
            "imm" => Self::Imm,
            "near" | "far" => Self::Branch,
            _ => Self::Other,
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Reg => "reg",
            Self::Mem => "mem",
            Self::Imm => "imm",
            Self::Branch => "branch",
            Self::Other => "other",
        }
    }
}

/// Операнд инструкции IDA.
#[derive(Debug, Clone, Deserialize)]
pub struct Op {
    /// Вид как в экспорте (`reg`, `mem`, `phrase`, `displ`, `imm`, `near`, …).
    pub k: String,
    /// Текст, как IDA его печатает (без цветовых тегов).
    pub text: String,
    /// Адрес, который операнд называет (память, цель, `offset`).
    pub to: Option<u64>,
    /// Сырое имя адреса `to`.
    pub name: Option<String>,
    /// Короткий демангл имени, если отличается от сырого.
    pub short: Option<String>,
    /// Полный демангл, если отличается от короткого.
    #[serde(default)]
    pub long: Option<String>,
    /// Операнд — переменная кадра (`[ebp+arg_4]`).
    #[serde(default)]
    pub stkvar: bool,
}

impl Op {
    pub fn kind(&self) -> OpKind {
        OpKind::of_ida(&self.k)
    }
}

/// Инструкция IDA.
#[derive(Debug, Clone, Deserialize)]
pub struct Insn {
    pub ea: u64,
    pub len: u8,
    /// Каноническая мнемоника IDA (`retn`, `jz`).
    pub mnem: String,
    /// Начало функции, которой принадлежит инструкция.
    pub func: Option<u64>,
    pub ops: Vec<Op>,
    /// Ссылки из инструкции без проваливания: `(куда, вид)`, вид — буква
    /// IDA (`p` вызов, `j` переход, `o`/`r`/`w` данные).
    #[serde(default)]
    pub xrefs: Vec<(u64, String)>,
}

/// Элемент данных IDA.
#[derive(Debug, Clone, Deserialize)]
pub struct Data {
    pub ea: u64,
    pub size: u64,
    /// `byte`, `word`, `dword`, `qword`, `strlit`, `struct`, `align`, …
    pub kind: String,
    pub name: Option<String>,
    pub short: Option<String>,
    #[serde(default)]
    pub xrefs: Vec<(u64, String)>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
enum Record {
    Header(Header),
    Seg(Seg),
    Func(Func),
    Insn(Insn),
    Data(Data),
    End { functions: usize, insns: usize, data: usize },
}

/// Весь экспорт: записи по видам, каждая — по возрастанию адреса.
#[derive(Debug, Clone)]
pub struct Export {
    pub header: Header,
    pub segs: Vec<Seg>,
    pub funcs: Vec<Func>,
    pub insns: Vec<Insn>,
    pub data: Vec<Data>,
}

impl Export {
    /// Прочитать экспорт; запись `end` проверяет, что файл не обрезан.
    pub fn read(r: impl BufRead) -> anyhow::Result<Export> {
        let mut header = None;
        let (mut segs, mut funcs, mut insns, mut data) = (vec![], vec![], vec![], vec![]);
        let mut end = None;
        for (i, line) in r.lines().enumerate() {
            let line = line.context("read the IDA export")?;
            if line.is_empty() {
                continue;
            }
            let rec: Record = serde_json::from_str(&line)
                .with_context(|| format!("IDA export line {}", i + 1))?;
            match rec {
                Record::Header(h) => {
                    ensure!(
                        h.schema == SCHEMA,
                        "IDA export schema {} (this reader knows {SCHEMA}): re-run export_ida.py",
                        h.schema
                    );
                    header = Some(h);
                }
                Record::Seg(s) => segs.push(s),
                Record::Func(f) => funcs.push(f),
                Record::Insn(x) => insns.push(x),
                Record::Data(d) => data.push(d),
                Record::End { functions, insns: n, data: d } => end = Some((functions, n, d)),
            }
        }
        let Some(header) = header else { bail!("IDA export without a header") };
        let Some((nf, ni, nd)) = end else { bail!("IDA export is cut short: no `end` record") };
        ensure!(
            (nf, ni, nd) == (funcs.len(), insns.len(), data.len()),
            "IDA export counts {nf}/{ni}/{nd} != records {}/{}/{}",
            funcs.len(),
            insns.len(),
            data.len()
        );
        funcs.sort_by_key(|f| f.start);
        insns.sort_by_key(|x| x.ea);
        data.sort_by_key(|d| d.ea);
        Ok(Export { header, segs, funcs, insns, data })
    }

    pub fn read_str(s: &str) -> anyhow::Result<Export> {
        Self::read(std::io::Cursor::new(s))
    }

    pub fn func_at(&self, start: u64) -> Option<&Func> {
        self.funcs.binary_search_by_key(&start, |f| f.start).ok().map(|i| &self.funcs[i])
    }

    pub fn insn_at(&self, ea: u64) -> Option<&Insn> {
        self.insns.binary_search_by_key(&ea, |x| x.ea).ok().map(|i| &self.insns[i])
    }

    /// Инструкция IDA, покрывающая `addr` (не обязательно начинающаяся там).
    pub fn insn_covering(&self, addr: u64) -> Option<&Insn> {
        let i = self.insns.partition_point(|x| x.ea <= addr).checked_sub(1)?;
        let x = &self.insns[i];
        (addr < x.ea + u64::from(x.len)).then_some(x)
    }

    /// Элемент данных IDA, покрывающий `addr`.
    pub fn data_covering(&self, addr: u64) -> Option<&Data> {
        let i = self.data.partition_point(|d| d.ea <= addr).checked_sub(1)?;
        let d = &self.data[i];
        (addr < d.ea + d.size.max(1)).then_some(d)
    }

    /// Инструкция перед `ea` (предыдущая голова кода IDA).
    pub fn insn_before(&self, ea: u64) -> Option<&Insn> {
        let i = self.insns.partition_point(|x| x.ea < ea).checked_sub(1)?;
        Some(&self.insns[i])
    }

    /// Ссылки на адрес из инструкций: `куда → [(откуда, вид)]`.
    pub fn code_refs_to(&self) -> BTreeMap<u64, Vec<(u64, char)>> {
        let mut m: BTreeMap<u64, Vec<(u64, char)>> = BTreeMap::new();
        for x in &self.insns {
            for (to, k) in &x.xrefs {
                m.entry(*to).or_default().push((x.ea, k.chars().next().unwrap_or('?')));
            }
        }
        m
    }
}
