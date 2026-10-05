// MEM-1a: генератор враждебных PE (дизайн 2026-10-05 §2.4) — образы, на
// которых межпроцедурный анализ без бюджетов исчерпывал бы память, время или
// стек: (h1) компонента сильной связности графа вызовов в десятки тысяч
// функций, (h2) цепочка вызовов глубиной 200 000, (h3) веер — одна функция
// с 100 000 вызовов, (h4) секция из перекрывающихся инструкций, (h5) порча
// заголовков и секций (детерминированная, по зерну).
//
// Раскладка — одна исполняемая секция `.text` (RVA 0x1000, файл 0x400),
// вход — её начало, без импортов, экспортов и `.pdata`: функции находит
// discovery по прямым вызовам от входа, как у обфусцированного образа без
// таблиц (L2Reborn `L2.exe`). x86 — как L2.exe; `bits64` — тот же код (вызовы
// `E8 rel32` и `ret` одинаковы в обоих режимах).

#![allow(dead_code)]

pub const TEXT_RVA: u32 = 0x1000;
const FILE_ALIGNMENT: u32 = 0x200;
const SECTION_ALIGNMENT: u32 = 0x1000;
const SIZE_OF_HEADERS: u32 = 0x400;

fn align(v: u32, a: u32) -> u32 {
    v.div_ceil(a) * a
}

fn put16(f: &mut [u8], at: usize, v: u16) {
    f[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(f: &mut [u8], at: usize, v: u32) {
    f[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// PE с одной секцией кода `text`; вход — `TEXT_RVA + entry`.
pub fn pe(bits64: bool, text: &[u8], entry: u32) -> Vec<u8> {
    let raw_size = align(text.len().max(1) as u32, FILE_ALIGNMENT);
    let image_size = align(TEXT_RVA + raw_size, SECTION_ALIGNMENT);
    let mut f = vec![0u8; (SIZE_OF_HEADERS + raw_size) as usize];
    f[0..2].copy_from_slice(b"MZ");
    put32(&mut f, 0x3C, 0x80);
    let nt = 0x80;
    f[nt..nt + 4].copy_from_slice(b"PE\0\0");
    let fh = nt + 4;
    put16(&mut f, fh, if bits64 { 0x8664 } else { 0x014C });
    put16(&mut f, fh + 2, 1);
    let optional: u16 = if bits64 { 0xF0 } else { 0xE0 };
    put16(&mut f, fh + 16, optional);
    put16(&mut f, fh + 18, 0x0022);
    let oh = fh + 20;
    put16(&mut f, oh, if bits64 { 0x020B } else { 0x010B });
    put32(&mut f, oh + 0x04, raw_size);
    put32(&mut f, oh + 0x10, TEXT_RVA + entry);
    put32(&mut f, oh + 0x14, TEXT_RVA);
    let tail = oh + 0x20;
    if bits64 {
        f[oh + 0x18..oh + 0x20].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    } else {
        put32(&mut f, oh + 0x1C, 0x0040_0000);
    }
    put32(&mut f, tail, SECTION_ALIGNMENT);
    put32(&mut f, tail + 4, FILE_ALIGNMENT);
    put16(&mut f, tail + 8, 6);
    put16(&mut f, tail + 16, 6);
    put32(&mut f, tail + 24, image_size);
    put32(&mut f, tail + 28, SIZE_OF_HEADERS);
    put16(&mut f, tail + 36, 3);
    let dirs = if bits64 {
        put32(&mut f, tail + 0x4C, 16);
        tail + 0x50
    } else {
        put32(&mut f, tail + 0x3C, 16);
        tail + 0x40
    };
    let sec = dirs + 16 * 8;
    f[sec..sec + 5].copy_from_slice(b".text");
    put32(&mut f, sec + 8, text.len().max(1) as u32);
    put32(&mut f, sec + 12, TEXT_RVA);
    put32(&mut f, sec + 16, raw_size);
    put32(&mut f, sec + 20, SIZE_OF_HEADERS);
    // CNT_CODE | MEM_EXECUTE | MEM_READ
    put32(&mut f, sec + 36, 0x6000_0020);
    let at = SIZE_OF_HEADERS as usize;
    f[at..at + text.len()].copy_from_slice(text);
    f
}

/// Кодовый буфер с функциями по смещениям и вызовами `E8 rel32`.
#[derive(Default)]
pub struct Code {
    pub bytes: Vec<u8>,
}

impl Code {
    pub fn at(&self) -> u32 {
        self.bytes.len() as u32
    }

    /// `call` на смещение `target` в той же секции.
    pub fn call(&mut self, target: u32) {
        let next = self.at() + 5;
        self.bytes.push(0xE8);
        self.bytes.extend_from_slice(&(target.wrapping_sub(next)).to_le_bytes());
    }

    pub fn ret(&mut self) {
        self.bytes.push(0xC3);
    }
}

/// Детерминированный генератор (xorshift64*): зерно → те же образы.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// Функции фиксированного размера: `calls` вызовов и `ret` — смещение
/// функции `i` — `i * (5 * calls + 1)`.
fn fixed_functions(n: u32, calls: u32, mut callee: impl FnMut(u32, u32) -> u32) -> Code {
    let size = 5 * calls + 1;
    let mut code = Code { bytes: Vec::with_capacity((n * size) as usize) };
    for i in 0..n {
        debug_assert_eq!(code.at(), i * size);
        for j in 0..calls {
            code.call(callee(i, j) * size);
        }
        code.ret();
    }
    code
}

/// (h1) Компонента сильной связности из `n` функций: функция `i` зовёт
/// `i + 1` (кольцо — связность) и ещё `calls - 1` псевдослучайных.
pub fn h1_scc(bits64: bool, n: u32, calls: u32) -> Vec<u8> {
    let mut rng = Rng::new(0x5CC);
    let code = fixed_functions(n, calls, |i, j| {
        if j == 0 { (i + 1) % n } else { rng.below(u64::from(n)) as u32 }
    });
    pe(bits64, &code.bytes, 0)
}

/// (h2) Цепочка: функция `i` зовёт `i + 1`, последняя — `ret`.
pub fn h2_chain(bits64: bool, n: u32) -> Vec<u8> {
    let size = 6;
    let mut code = Code { bytes: Vec::with_capacity((n * size) as usize) };
    for i in 0..n {
        if i + 1 < n {
            code.call((i + 1) * size);
        } else {
            code.bytes.extend_from_slice(&[0x90; 5]);
        }
        code.ret();
    }
    pe(bits64, &code.bytes, 0)
}

/// (h3) Веер в обе стороны: вход зовёт `n` разных функций-заглушек, каждая
/// заглушка зовёт один общий сток (`ret`) — у входа `n` вызываемых, у стока
/// `n` вызывающих.
pub fn h3_fan(bits64: bool, n: u32) -> Vec<u8> {
    let stubs = 5 * n + 1;
    let sink = stubs + 6 * n;
    let mut code = Code { bytes: Vec::with_capacity((sink + 1) as usize) };
    for i in 0..n {
        code.call(stubs + 6 * i);
    }
    code.ret();
    for _ in 0..n {
        code.call(sink);
        code.ret();
    }
    code.ret();
    pe(bits64, &code.bytes, 0)
}

/// (h4) Перекрывающиеся инструкции: вход зовёт каждое смещение блока из
/// `segments` отрезков по 64 байта — `mov eax, imm32` вперемешку с
/// переходами в середину предыдущих инструкций и `ret` в конце отрезка:
/// каждое смещение — своя функция, и все их инструкции делят одни байты.
pub fn h4_overlap(bits64: bool, segments: u32) -> Vec<u8> {
    const SEG: u32 = 64;
    let blob_len = segments * SEG;
    let dispatcher = 5 * blob_len + 1;
    let mut code = Code { bytes: Vec::with_capacity((dispatcher + blob_len) as usize) };
    for off in 0..blob_len {
        code.call(dispatcher + off);
    }
    code.ret();
    for _ in 0..segments {
        let mut seg = vec![0xB8u8; SEG as usize];
        // je -16, jne -23 (в середину `mov`), затем `ret` хвостом.
        seg[40..42].copy_from_slice(&[0x74, 0xF0]);
        seg[50..52].copy_from_slice(&[0x75, 0xE9]);
        seg[59..64].copy_from_slice(&[0xC3; 5]);
        code.bytes.extend_from_slice(&seg);
    }
    pe(bits64, &code.bytes, 0)
}

/// (h5) Порча: копия `base` с `flips` байтами заголовков и таблицы секций
/// (первые 0x400) и `flips` байтами кода, заменёнными по зерну.
pub fn h5_corrupt(base: &[u8], seed: u64, flips: u32) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut f = base.to_vec();
    let head = (SIZE_OF_HEADERS as usize).min(f.len());
    for _ in 0..flips {
        let at = rng.below(head as u64) as usize;
        f[at] = rng.next() as u8;
        let at = rng.below(f.len() as u64) as usize;
        f[at] = rng.next() as u8;
    }
    f
}
