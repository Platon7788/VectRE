//! Таблица слотов IAT образа ([`crate::iat_name`] по каждому): MCP
//! `imports`, сверка и счётчики. Слоты — записи импорта и все обращения
//! кода к памяти шириной указателя в неисполняемую память модуля
//! ([`crate::data_refs`]: `call [slot]`, `jmp [slot]`, `mov reg, [slot]`,
//! `push [slot]`, `cmp`…): что это слот IAT, решает его значение (путь 2)
//! или запись импорта (путь 1), а не форма инструкции. На пути первого
//! экрана не стоит: тянет функции образа.

use iced_x86::{Code, Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};

use crate::iat_query::{IatName, IatSource, IatUnnamed, iat_name};
use crate::{Db, ImageInput, data_refs};

/// Как код обращается к слоту.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IatSites {
    /// `call [slot]`.
    pub call: u32,
    /// `jmp [slot]`.
    pub jmp: u32,
    /// `mov reg, [slot]`.
    pub load: u32,
    /// Из них за которыми в той же прямой ветке `call reg` (MSVC `/O2`).
    pub load_then_call: u32,
    /// Прочие чтения (`push [slot]`, `cmp`…).
    pub other: u32,
}

impl IatSites {
    #[must_use]
    pub fn total(&self) -> u32 {
        self.call + self.jmp + self.load + self.other
    }
}

/// Строка таблицы.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IatRow {
    pub slot: u64,
    pub name: Result<IatName, IatUnnamed>,
    pub sites: IatSites,
}

/// Таблица слотов образа по возрастанию адреса.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IatTable {
    pub rows: Vec<IatRow>,
}

impl IatTable {
    /// Счёт строк по источнику имени и по причине отказа:
    /// `(both, loader, loader_over_dumper, dumper, table, not_export,
    /// outside, no_path, stub)`.
    #[must_use]
    pub fn counts(&self) -> [usize; 9] {
        let mut c = [0usize; 9];
        for r in &self.rows {
            let i = match &r.name {
                Ok(n) => match n.source {
                    IatSource::Both => 0,
                    IatSource::Loader => 1,
                    IatSource::LoaderOverDumper(_) => 2,
                    IatSource::Dumper => 3,
                    IatSource::Table => 4,
                    IatSource::Stub(_) => 8,
                },
                Err(IatUnnamed::NotAnExport { .. }) => 5,
                Err(IatUnnamed::OutsideModules { .. }) => 6,
                Err(IatUnnamed::NoPath) => 7,
            };
            c[i] += 1;
        }
        c
    }
}

fn decode(image: &vect_image::Image, at: u64) -> Option<Instruction> {
    let bytes = image.bytes_at(at, 15).or_else(|| image.bytes_at(at, 8))?;
    let mut d = Decoder::with_ip(image.bits(), &bytes, at, DecoderOptions::NONE);
    let i = d.decode();
    (!i.is_invalid()).then_some(i)
}

/// `mov reg, [slot]` в `at`: за ним до восьми инструкций прямой ветки — ни
/// записи в `reg`, ни перехода — и `call reg`.
fn load_then_call(image: &vect_image::Image, first: &Instruction) -> bool {
    let reg: Register = first.op0_register();
    let mut at = first.next_ip();
    for _ in 0..8 {
        let Some(i) = decode(image, at) else { return false };
        if i.mnemonic() == Mnemonic::Call {
            return i.op0_kind() == OpKind::Register
                && i.op0_register().full_register() == reg.full_register();
        }
        let writes_reg = i.op_count() > 0
            && i.op0_kind() == OpKind::Register
            && i.op0_register().full_register() == reg.full_register()
            && i.mnemonic() != Mnemonic::Cmp
            && i.mnemonic() != Mnemonic::Test
            && i.mnemonic() != Mnemonic::Push;
        if writes_reg || i.flow_control() != iced_x86::FlowControl::Next {
            return false;
        }
        at = i.next_ip();
    }
    false
}

fn classify(image: &vect_image::Image, from: u64, sites: &mut IatSites) {
    let Some(i) = decode(image, from) else {
        sites.other += 1;
        return;
    };
    match i.mnemonic() {
        Mnemonic::Call => sites.call += 1,
        Mnemonic::Jmp => sites.jmp += 1,
        Mnemonic::Mov if i.op0_kind() == OpKind::Register && i.code() != Code::INVALID => {
            sites.load += 1;
            if load_then_call(image, &i) {
                sites.load_then_call += 1;
            }
        }
        _ => sites.other += 1,
    }
}

#[salsa::tracked(returns(ref))]
pub fn iat_table(db: &dyn Db, img: ImageInput) -> IatTable {
    let image = img.parsed(db);
    let width: u8 = if image.bits() == 64 { 8 } else { 4 };
    let ix = crate::iat_query::iat_index(db, img);
    let mut slots: std::collections::BTreeMap<u64, IatSites> =
        image.imports_slice().iter().map(|i| (i.iat_addr, IatSites::default())).collect();
    for r in data_refs(db, img).all() {
        if r.kind != crate::DataRefKind::Access || r.size != width {
            continue;
        }
        let known = slots.contains_key(&r.to);
        if !known && (image.is_executable(r.to) || !ix.contains(r.to)) {
            continue;
        }
        classify(image, r.from, slots.entry(r.to).or_default());
    }
    let rows = slots
        .into_iter()
        .filter_map(|(slot, sites)| {
            let name = iat_name(db, img, slot);
            // Ссылка шириной указателя без записи импорта, которую путь 2 не
            // назвал (обычная глобальная переменная модуля), — строка таблицы,
            // только если через неё зовут (hook / trampoline в слоте).
            let is_import = ix.imports_at(slot);
            let called = sites.call + sites.jmp + sites.load_then_call > 0;
            let is_slot = match &name {
                Ok(_) => true,
                Err(IatUnnamed::NoPath) => is_import,
                Err(_) => is_import || called,
            };
            is_slot.then_some(IatRow { slot, name, sites })
        })
        .collect();
    IatTable { rows }
}
