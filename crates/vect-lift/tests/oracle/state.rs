//! Начальные состояния оракула.
//!
//! Одно состояние ловит неверную семантику; верную на этом состоянии и
//! неверную на другом оно не ловит — `sbb` при CF = 1, `ror` на ноль,
//! `imul` за границей ширины. Поэтому состояний много, и они
//! детерминированы: упавший номер воспроизводится без генератора.

/// Сколько состояний прогоняет каждая проверка.
pub const STATES: usize = 32;
/// Размер страницы данных — тот же, что `PAGE` в `mod.rs`.
pub const PAGE: usize = 0x1000;

/// Биты RFLAGS, которые оракул задаёт и сравнивает.
pub const CF: u64 = 1 << 0;
pub const PF: u64 = 1 << 2;
pub const AF: u64 = 1 << 4;
pub const ZF: u64 = 1 << 6;
pub const SF: u64 = 1 << 7;
pub const DF: u64 = 1 << 10;
pub const OF: u64 = 1 << 11;
/// Бит 1 RFLAGS зарезервирован и всегда установлен.
pub const RESERVED: u64 = 1 << 1;

#[derive(Clone, Debug)]
pub struct State {
    /// Шестнадцать общих регистров в порядке нашего регистрового файла
    /// (`rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15`). `rsp` заменяется
    /// харнессом на адрес внутри страницы — случайный стек законным не бывает.
    pub gp: [u64; 16],
    /// Начальные флаги — только биты из списка выше плюс `RESERVED`.
    pub flags: u64,
    /// Содержимое страницы данных.
    pub page: Vec<u8>,
    /// Шестнадцать xmm. До задачи 9 — нули; заведены сейчас, чтобы форма
    /// состояния не менялась посреди стадии.
    pub xmm: [u128; 16],
}

/// xorshift64* — детерминированный, без зависимостей, достаточно хороший
/// для перебора состояний. Не для криптографии.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Значение с перекосом к интересным: четверть — малые (0..16), четверть
    /// — у границ ширины, половина — равномерные.
    pub fn value(&mut self) -> u64 {
        match self.next_u64() % 4 {
            0 => self.next_u64() % 16,
            1 => {
                const EDGES: [u64; 12] = [
                    0,
                    1,
                    0x7F,
                    0x80,
                    0xFF,
                    0x7FFF,
                    0x8000,
                    0xFFFF,
                    0x7FFF_FFFF,
                    0x8000_0000,
                    0xFFFF_FFFF,
                    0x8000_0000_0000_0000,
                ];
                let e = EDGES[(self.next_u64() % EDGES.len() as u64) as usize];
                if self.next_u64().is_multiple_of(2) { e } else { e.wrapping_sub(1) }
            }
            _ => self.next_u64(),
        }
    }
}

/// Узор A2: каждый байт различим, так что перепутанная ширина видна в разнице.
pub fn seed(i: usize) -> u64 {
    0x0102_0304_0506_0700u64.wrapping_add((i as u64) << 4).rotate_left((i as u32) % 17)
}

fn page_from(rng: &mut Rng) -> Vec<u8> {
    let mut page = vec![0u8; PAGE];
    for chunk in page.chunks_mut(8) {
        let v = rng.next_u64().to_le_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
    page
}

/// Все состояния: восемь граничных, затем случайные до `STATES`.
///
/// Порядок фиксирован, и номер состояния в сообщении о расхождении — это
/// индекс здесь.
pub fn states() -> Vec<State> {
    let mut out = Vec::with_capacity(STATES);
    let zero_page = vec![0u8; PAGE];
    let mut boundary = |gp: [u64; 16], flags: u64, page: Vec<u8>| {
        out.push(State { gp, flags: flags | RESERVED, page, xmm: [0; 16] });
    };

    // 0: узор A2 — ровно то состояние, на котором стадия A2 проверялась.
    let mut a2 = [0u64; 16];
    for (i, r) in a2.iter_mut().enumerate() {
        *r = seed(i);
    }
    boundary(a2, 0, zero_page.clone());
    // 1: нули.
    boundary([0; 16], 0, zero_page.clone());
    // 2: все единицы.
    boundary([u64::MAX; 16], 0, vec![0xFF; PAGE]);
    // 3: знаковая граница сверху.
    boundary([0x8000_0000_0000_0000; 16], 0, zero_page.clone());
    // 4: знаковая граница снизу.
    boundary([0x7FFF_FFFF_FFFF_FFFF; 16], 0, zero_page.clone());
    // 5: чередование.
    let mut alt = [0u64; 16];
    for (i, r) in alt.iter_mut().enumerate() {
        *r = if i % 2 == 0 { 0xAAAA_AAAA_AAAA_AAAA } else { 0x5555_5555_5555_5555 };
    }
    boundary(alt, 0, zero_page.clone());
    // 6: нули при CF = 1 — то, что ловит adc/sbb/rcl без единой ненулевой
    // величины в регистрах.
    boundary([0; 16], CF, zero_page.clone());
    // 7: все флаги подняты, DF в том числе.
    boundary([1; 16], CF | PF | AF | ZF | SF | DF | OF, zero_page);

    let mut rng = Rng::new(0xA2B0_2026_0911);
    while out.len() < STATES {
        let mut gp = [0u64; 16];
        for r in gp.iter_mut() {
            *r = rng.value();
        }
        let bits = rng.next_u64();
        let mut flags = RESERVED;
        for (i, bit) in [CF, PF, AF, ZF, SF, DF, OF].iter().enumerate() {
            if bits & (1 << i) != 0 {
                flags |= bit;
            }
        }
        let page = page_from(&mut rng);
        out.push(State { gp, flags, page, xmm: [0; 16] });
    }
    out
}

#[test]
fn states_are_deterministic_and_the_count_is_the_constant() {
    let a = states();
    let b = states();
    assert_eq!(a.len(), STATES);
    for (x, y) in a.iter().zip(&b) {
        assert_eq!(x.gp, y.gp);
        assert_eq!(x.flags, y.flags);
        assert_eq!(x.page, y.page);
    }
}

#[test]
fn boundary_states_cover_zero_all_ones_and_carry_set() {
    let s = states();
    assert!(s.iter().any(|x| x.gp.iter().all(|&r| r == 0) && x.flags & CF == 0));
    assert!(s.iter().any(|x| x.gp.iter().all(|&r| r == u64::MAX)));
    assert!(s.iter().any(|x| x.gp.iter().all(|&r| r == 0) && x.flags & CF != 0));
}
