//! Начальные состояния оракулов.
//!
//! Одни и те же для оракула 1 (`vect-lift/tests/oracle`, подъём против
//! remu64), оракула 2 (`vect-analysis/tests/oracle2`, SSA против Low) и
//! переписи `vectre ssa-census`: расхождение воспроизводится по номеру
//! состояния тем же генератором, где бы оно ни нашлось. Лежат в этом крейте,
//! а не в тестах лифтера, потому что бинарю `vect-cli` тестовый файл через
//! `#[path]` недоступен, а интерпретатор — общая зависимость всех трёх.
//!
//! Одно состояние ловит неверную семантику; верную на этом состоянии и
//! неверную на другом оно не ловит — `sbb` при CF = 1, `ror` на ноль,
//! `imul` за границей ширины. Поэтому состояний много, и они
//! детерминированы: упавший номер воспроизводится без генератора.

/// Сколько состояний прогоняет каждая проверка.
pub const STATES: usize = 32;
/// Размер страницы данных.
pub const PAGE: usize = 0x1000;
/// Страница, которую оба исполнителя видят как записываемую память.
pub const DATA: u64 = 0x2_0000;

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

/// `IF` — бит 9. Пользовательский код видит прерывания включёнными, и
/// `pushf` кладёт на стек единицу в этом бите; эмулятор получает его в
/// начальном RFLAGS, чтобы его слово совпало со словом лифтера. Модель
/// этот бит не хранит — он константа `regfile::EFLAGS_FIXED`.
pub const IF: u64 = 1 << 9;

/// Базы сегментов `fs` и `gs` — внутри страницы данных.
///
/// Фиксированные, а не случайные: случайная база — не состояние, а ошибка
/// страницы при первом же `gs:[0x30]`, и падение эмулятора на ней ничего не
/// сказало бы о лифтере. Две разные, чтобы подъём, перепутавший `fs` с
/// `gs`, читал не то же самое место: страница в случайных состояниях не
/// нулевая, и такая путаница расходится по прочитанному значению (проверено
/// мутацией — состояние #8, первое со случайной страницей). Подъём с базой
/// ноль падает раньше сравнения — на неотображённом адресе 0x60.
pub const FS_BASE: u64 = DATA + 0x100;
pub const GS_BASE: u64 = DATA + 0x900;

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
    /// Шестнадцать xmm в порядке номеров.
    ///
    /// Заполнены всегда, а не только в тестах про SSE: инструкция, которая
    /// пишет в xmm мимо своего операнда — или скалярная, задевшая варнод
    /// выше 256, — расходится с эмулятором на любом тесте, а не на том,
    /// который случайно об этом спросил.
    pub xmm: [u128; 16],
    /// Базы `fs` и `gs`. Сегодня во всех состояниях одни и те же — `FS_BASE`
    /// и `GS_BASE`, — но лежат в состоянии, а не в харнессе: это то, что
    /// обе стороны получают перед исполнением, как регистры и страница.
    pub fs_base: u64,
    pub gs_base: u64,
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
    let mut boundary = |gp: [u64; 16], flags: u64, page: Vec<u8>, xmm: [u128; 16]| {
        out.push(State {
            gp,
            flags: flags | RESERVED,
            page,
            xmm,
            fs_base: FS_BASE,
            gs_base: GS_BASE,
        });
    };

    // 0: узор A2 — ровно то состояние, на котором стадия A2 проверялась.
    // В xmm — тот же узор, две половины из соседних номеров: каждый байт
    // всех шестнадцати регистров различим, и пересылка, перепутавшая
    // половины или регистр, видна в разнице.
    let mut a2 = [0u64; 16];
    for (i, r) in a2.iter_mut().enumerate() {
        *r = seed(i);
    }
    let mut a2_xmm = [0u128; 16];
    for (i, r) in a2_xmm.iter_mut().enumerate() {
        *r = u128::from(seed(i)) | (u128::from(seed(i + 16)) << 64);
    }
    boundary(a2, 0, zero_page.clone(), a2_xmm);
    // 1: нули.
    boundary([0; 16], 0, zero_page.clone(), [0; 16]);
    // 2: все единицы.
    boundary([u64::MAX; 16], 0, vec![0xFF; PAGE], [u128::MAX; 16]);
    // 3: знаковая граница сверху.
    boundary([0x8000_0000_0000_0000; 16], 0, zero_page.clone(), [0; 16]);
    // 4: знаковая граница снизу.
    boundary([0x7FFF_FFFF_FFFF_FFFF; 16], 0, zero_page.clone(), [0; 16]);
    // 5: чередование.
    let mut alt = [0u64; 16];
    for (i, r) in alt.iter_mut().enumerate() {
        *r = if i % 2 == 0 { 0xAAAA_AAAA_AAAA_AAAA } else { 0x5555_5555_5555_5555 };
    }
    boundary(alt, 0, zero_page.clone(), [0; 16]);
    // 6: нули при CF = 1 — то, что ловит adc/sbb/rcl без единой ненулевой
    // величины в регистрах.
    boundary([0; 16], CF, zero_page.clone(), [0; 16]);
    // 7: все флаги подняты, DF в том числе.
    boundary([1; 16], CF | PF | AF | ZF | SF | DF | OF, zero_page, [0; 16]);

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
        // Две половины из `value()` каждая, а не одно случайное число: перекос
        // к нулям и границам ширины нужен и здесь — `movsd xmm, m64`, не
        // обнуливший верх, на равномерном шуме виден всегда, а на нулевом
        // верхе не виден никогда, и обе крайности должны встречаться.
        let mut xmm = [0u128; 16];
        for r in xmm.iter_mut() {
            *r = (u128::from(rng.value()) << 64) | u128::from(rng.value());
        }
        out.push(State { gp, flags, page, xmm, fs_base: FS_BASE, gs_base: GS_BASE });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_are_deterministic_and_the_count_is_the_constant() {
        let a = states();
        let b = states();
        assert_eq!(a.len(), STATES);
        for (x, y) in a.iter().zip(&b) {
            assert_eq!(x.gp, y.gp);
            assert_eq!(x.flags, y.flags);
            assert_eq!(x.page, y.page);
            assert_eq!(x.xmm, y.xmm);
            assert_eq!((x.fs_base, x.gs_base), (y.fs_base, y.gs_base));
        }
    }

    #[test]
    fn segment_bases_lie_inside_the_data_page_and_apart() {
        // За страницей — ошибка эмулятора вместо сравнения; одна и та же база у
        // обоих — слепота к перепутанному сегменту.
        for st in states() {
            for base in [st.fs_base, st.gs_base] {
                assert!(base >= DATA && base < DATA + PAGE as u64, "{base:#x} вне страницы");
            }
            assert_ne!(st.fs_base, st.gs_base);
        }
    }

    #[test]
    fn vector_registers_are_filled_not_left_at_zero() {
        // Состояние с нулевыми xmm пропускает всё, что забывает обнулить верх;
        // с одними случайными — всё, что обнуляет лишнее там, где верх и так
        // ноль. Нужны оба края и узор, и они есть.
        let s = states();
        assert!(s.iter().any(|x| x.xmm.iter().all(|&r| r == 0)));
        assert!(s.iter().any(|x| x.xmm.iter().all(|&r| r == u128::MAX)));
        assert!(s[0].xmm.iter().all(|&r| (r >> 64) != 0 && (r as u64) != 0));
        assert!(s.iter().skip(8).any(|x| x.xmm.iter().any(|&r| (r >> 64) != 0)));
    }

    #[test]
    fn boundary_states_cover_zero_all_ones_and_carry_set() {
        let s = states();
        assert!(s.iter().any(|x| x.gp.iter().all(|&r| r == 0) && x.flags & CF == 0));
        assert!(s.iter().any(|x| x.gp.iter().all(|&r| r == u64::MAX)));
        assert!(s.iter().any(|x| x.gp.iter().all(|&r| r == 0) && x.flags & CF != 0));
    }
}
