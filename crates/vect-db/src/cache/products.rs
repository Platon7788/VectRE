//! Продукты кэша (дизайн §9.2): тег, версия и форма хранения каждого.
//!
//! **Версия продукта** поднимается, когда при тех же входах меняется ответ
//! запроса (алгоритм, форма значения). Ворота `cache_versions` пинуют
//! дайджест каждого продукта по корпусу (`xtask/cache_digests.txt`):
//! дайджест сменился, версия нет — красная проверка «подними версию».
//! Эпоха включает и отпечаток кода (`ANALYZER_BUILD`), поэтому забытая
//! версия не портит кэш этой сборки — версии нужны CAS-2 (общие сегменты
//! между сборками) и как явная запись «ответ продукта сменился».

use std::sync::atomic::Ordering;

use serde::Serialize;
use serde::de::DeserializeOwned;
use vect_cas::{Tag, tag};
use vect_decomp::signature::Signature;
use vect_decomp::{Decompiled, Partial};
use vect_ir::{Cfg, CfgParts, ImageHashMap};

use super::CasState;
use crate::{CallFacts, CrtFacts, FoundString, FunctionFingerprint, LocalFacts, RdexNames};

/// Когда самопроверка пересчитывает попадание.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Check {
    /// Тут же, в запросе (продукт по функции — дёшево).
    Now,
    /// В очереди хоста (продукт образа — дорого, `signature` — неподвижная
    /// точка; [`super::run_deferred_checks`]).
    Later,
}

/// Продукт кэша.
pub(crate) trait Product {
    const INDEX: usize;
    const NAME: &'static str;
    const TAG: Tag;
    const VERSION: u32;
    const CHECK: Check;
    /// Предел записей в эпохе (последние [`super::DECOMPILES_KEPT`]).
    const KEEP: bool = false;
    /// Продукт образа (один ключ на образ, дорогой): записать сегмент
    /// сразу после вычисления, не дожидаясь буфера.
    const IMAGE: bool = false;
    type Value: PartialEq;
    fn encode(v: &Self::Value) -> Option<Vec<u8>>;
    fn decode(b: &[u8]) -> Option<Self::Value>;
}

/// Описание продукта (статус, ворота версий).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProductInfo {
    pub name: &'static str,
    pub tag: Tag,
    pub version: u32,
}

/// Счёт продукта в процессе: попадания и вычисления.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductStats {
    pub name: &'static str,
    pub hits: u64,
    pub computed: u64,
}

fn postcard_of<T: Serialize>(v: &T) -> Option<Vec<u8>> {
    postcard::to_allocvec(v).ok()
}

/// Значение целиком — хвоста быть не должно (порча длины — промах).
fn from_postcard<T: DeserializeOwned>(b: &[u8]) -> Option<T> {
    match postcard::take_from_bytes::<T>(b) {
        Ok((v, [])) => Some(v),
        _ => None,
    }
}

/// Продукт, чьё значение хранится как есть (serde).
macro_rules! plain {
    ($ty:ident, $index:literal, $name:literal, $tag:literal, $ver:literal, $check:ident, $image:literal, $val:ty) => {
        pub(crate) struct $ty;
        impl Product for $ty {
            const INDEX: usize = $index;
            const NAME: &'static str = $name;
            const TAG: Tag = tag($tag);
            const VERSION: u32 = $ver;
            const CHECK: Check = Check::$check;
            const IMAGE: bool = $image;
            type Value = $val;
            fn encode(v: &Self::Value) -> Option<Vec<u8>> {
                postcard_of(v)
            }
            fn decode(b: &[u8]) -> Option<Self::Value> {
                from_postcard(b)
            }
        }
    };
}

// F24: версия 2 — поздние затравки `hole_prologue` ([`HoleFunctions`]).
// F30c: 3 — затравки `crt_helper` (тела помощников CRT rdex, `crt_query`).
plain!(Functions, 0, "functions", "funcs", 3, Later, true, Vec<u64>);
// F30: голая проверка `/GS` больше не обработчик (rdex `frame_facts`) —
// `noreturn` выводится и у таких функций, и CFG/сводки за ним меняются;
// лифтер поднимает `clc`/`stc`/`cmc`.
// F30c: 3 — отчёт о сбое /GS с наблюдённым rdex невозвратом — затравка
// точки (`crt_noreturn`); x86-проба alloca сдвигает `esp` в Low.
// purge-infer: 4 — `SelfTerminate` и `RpcRaiseException` (см. `CfgOf`).
// guard-between: 5 — таблица переходов, между охраной которой и переходом
// стоят `push` (см. `CfgOf`).
// x87: 6 — лифтер поднимает пересылки double x87 (`fld`/`fstp m64`, ...):
// функции, отказывавшие на них, получают CFG, сводки и невозврат.
plain!(NoReturn, 2, "noreturn_functions", "noret", 6, Later, true, Vec<u64>);
// Задача purge-infer: 4 — `StackEffect` вместо `Option<u32>`: функция,
// пишущая SP из памяти (`__EH_prolog3`), — не «ret 0», а `Reshapes`.
// guard-between: 5 (см. `CfgOf`).
// x87: 6 (см. `NoReturn`).
plain!(StackPurge, 3, "stack_purge", "purge", 6, Now, false, vect_analysis::StackEffect);
// CS-1: версия 2 — поле `summary` (локальная сводка); CS-2: 3 — зависимости
// регистров и транзитивные входы сводки (`deps`, `passes`); F30: 4.
// F30c: Local 5, Calls 3, Sig 3 — сдвиг x86-пробы alloca в Low, кадр видит
// вычитание значения, равного константе (`sub rsp, rax`).
// purge-infer: Local 6, Calls 4, Sig 4 — выведенные снятия вызовов (SP за
// импортом stdcall) и новый невозврат.
// x86-return: Local 7, Sig 5 — `edx`, испорченный вызовом, не делает возврат
// восьмибайтным, если вызываемая сама не возвращает больше слова.
// x86-wide: Local 8, Calls 5, Sig 6 — точка вызова несёт, что вызывающий
// делает с `edx` (`HighHalf`); ширина возврата x86 — по чтению `edx`
// вызывающими и по тому, вычислен ли свой `edx` ради выхода.
// x86-wide-2: Local 9, Calls 6, Sig 7 — пересборка слота регистра
// (`mov dl, x`) не чтение `edx`; регистровый аргумент вызова x86 — слово.
// x86-wide-3: Local 10, Sig 8 — свой `edx` старшая половина только по форме
// (старшее слово значения шире слова или константа).
// thiscall: Local 11, Calls 7, Sig 9 — соглашение `Thiscall` (`this` в `ecx`,
// `edx` не параметр); перечисление `Convention` выросло.
// import-purge: Local 12, Calls 8, Sig 10 — снятия импортов по именам
// меняют SP за вызовами, а с ним кадр и всё ниже.
// entry-reach: Local 13, Calls 9, Sig 11 — регистр без версии до вызова —
// входное значение только по путям без портящего вызова.
// varargs: Local 14, Calls 10, Sig 12 — вариадическая часть домашней
// области (`va_start`) не параметры.
// unread-regs: Sig 13 — регистр, который видимая целиком функция не читает,
// не параметр, что бы ни клали в него вызывающие.
// tail-callees: Local 15, Calls 11, Sig 14 — `CallFacts::tails`: хвостовой
// переход отдаёт регистры цели, как вызов; домашний слот, ставший локалом
// с убегающим адресом, — не `va_start`.
// x86-reserve: Local 16, Calls 12, Sig 15 — SSA сворачивает срез собранного
// значения (`mov cl, x; and cl` не читает `ecx`); `push ecx`-резерв,
// перезаписанный после вызова, чьи аргументы ниже слота, — не вход;
// `add esp, N` / `ret N` за вызовом ограничивает его стековые аргументы.
// early-push: Local 17, Calls 13, Sig 16 — окно аргументов x86-вызова —
// байты, снятые сразу за ним (`frame_dead::arguments_window`).
// byte-demand: Local 18, Calls 14, Sig 17 — входной регистр читается, только
// если настоящая операция требует его именуемый байт (через φ и сборки).
// guard-between: Local 19, Calls 15, Sig 18 — границы таблицы переходов с
// `push` между охраной и переходом (см. `CfgOf`).
// out-params: Local 20, Calls 16, Sig 19 — `Signature::out_params` (через
// указатель пишут до каждого возврата); `push ecx`-резерв, который вызываемый
// заполняет через адрес раньше любого чтения, — не вход.
// overwrite-window: Local 21, Sig 21 — доказательство перезаписи
// резерва смотрит вперёд на 32 машинные инструкции, а не на 64 операции SSA.
// popped-reservation: Local 22, Sig 22 — `push ecx`-резерв, снятый обратно в
// волатильный регистр без чтения (`pop ecx` перед `ret`), — не вход.
// reservation-liveness: Local 23, Sig 23 — резерв не наблюдается, если до
// каждого настоящего чтения на каждом пути его накрыла запись.
// x87: Local 24, Calls 18, Sig 24 — `ST0` — вещественный возврат x86 и
// волатильный слот вызова; вызывающий, кладущий `ST0` вызова в память и не
// читающий `eax`, — свидетель `double`.
// wide-params: Local 25, Sig 26 — стековый параметр шире слова (x86
// `double`) накрывает следующее слово: оно не параметр, индексы без
// пропусков (после него индекс отстаёт от позиции слова).
// out-compose: Local 26, Sig 28 — out-параметр пишется и полями (`p + k`,
// поле, прочитанное до записи, — вне префикса), и вызываемым, которому
// функция отдаёт `p + k` с его out-параметром (`luaL_checklstring` →
// `lua_tolstring`); `edx` с указателем — возврат лишь у широкого возврата.
// out-leak: Local 27, Sig 29 — указатель может уйти (в вызов, в регистр
// аргумента, в память, в возврат), если префикс записан на всех путях до
// утечки: размер режется по покрытию в точках утечки; аргумент, который
// функция переписывает своим же значением (`luaL_buffinit` перед хвостом),
// остаётся параметром.
// crt-imports: Local 28, Sig 30 — функция из одного `jmp [слот]`
// (переходник импорта) берёт сигнатуру импорта; объявления C-рантайма по
// имени (`floor`, `_time64`, `__libm_sse2_sin_precise` — `__vectorcall`,
// `double` в `xmm0`).
// realign: Local 29, Calls 21, Sig 31 — выровненный кадр (`and esp, -64`):
// локальные под выровненным SP — слоты от нижней границы выровненного SP,
// а не «смещение потеряно».
// choice: Local 30, Calls 22, Sig 32 — указатель, выбирающий между местом
// кадра и чужой памятью (`cmov`, φ), — выбор с возможными доступами в
// слоты-кандидаты, а не потеря; указатель, шагающий вверх по локальному
// буферу, — `Indexed`.
plain!(Local, 5, "local_facts", "local", 30, Now, false, LocalFacts);
// saved-not-args: Calls 17, Sig 20 — слот `Saved` (входное значение
// сохраняемого регистра) не исходящий аргумент точки вызова, даже если его
// не сняли (функция кончается невозвратным вызовом).
// x87-x86: Calls 19, Sig 25 — `ST0` портит вызов только на x86.
// x86-void: Calls 20, Sig 27 — точка вызова говорит, что вызывающий делает
// с `eax` (`CallerSite::ret_lo`: читает, отдаёт в свой выход, нет); возврат
// решает спрос по графу вызывающих (`ret_demand`), остаток `void`-вызова у
// выхода — не признак, вызов, сохраняющий `eax` (/GS), прозрачен.
plain!(Calls, 6, "call_facts", "calls", 22, Now, false, CallFacts);
plain!(Sig, 7, "signature", "sig", 32, Later, false, Partial<Signature>);
// STR-2: версия 2 — письменности вне прежней таблицы. F30c: 3 и у трёх
// ниже — корпус ворот версий вырос (`frames-*`): дайджест по корпусу другой
// при прежнем ответе на прежних образцах.
plain!(Strings, 9, "all_strings", "strings", 3, Later, true, Vec<FoundString>);
// F30c: Fingerprints 3, RefStrings 2 — список функций (затравки `crt_helper`).
plain!(Fingerprints, 10, "fingerprints", "fprints", 3, Later, true, Vec<FunctionFingerprint>);
plain!(RefStrings, 11, "referenced_strings", "refstr", 2, Later, true, Vec<FoundString>);
// CAS-1b: что открытие больше не считает само — карта функций rdex (имена),
// штамп индекса функций и отказы читателей семян стоят секунды rdex на
// большом образе (R39), а переоткрытие с кэшем их не ждёт.
plain!(RdexNamesOf, 12, "rdex_names", "rnames", 2, Later, true, RdexNames);
// F24: версия 2 — штамп пишет `FACTS_VERSION` (23 -> 24): ответ меняется с
// каждой версией фактов по построению (индекс функций пересчитается раз).
// F25: версия 3 — то же, 24 -> 25. F30: 4 — 25 -> 30. F30c: 5 — корпус
// (`frames-*`, см. `Strings`).
plain!(DiscoveryFacts, 13, "discovery_facts", "dfacts", 5, Later, true, String);
// F30c: 2 — корпус (`frames-*`, см. `Strings`).
plain!(SeedNotes, 14, "seed_diagnostics", "seednote", 2, Later, true, Vec<String>);
// F24: функции, найденные только с затравок `hole_prologue` (подмножество
// `functions`; провенанс без пересчёта обхода на тёплом открытии). F30c: 2 —
// затравки `crt_helper` раньше поздних.
plain!(HoleFunctions, 15, "hole_functions", "holes", 2, Later, true, Vec<u64>);
// F30c: факты помощников CRT rdex (`crt_query`) — сдвиги x86-проб alloca,
// невозврат отчёта /GS, затравки; без продукта подъём x86-функции на
// тёплом открытии строил бы карту функций rdex (как `rdex_names`).
plain!(CrtFactsOf, 16, "crt_facts", "crt", 1, Later, true, CrtFacts);

/// CFG: блоки и вход ([`Cfg::to_parts`]); производные таблицы — заново.
pub(crate) struct CfgOf;
impl Product for CfgOf {
    const INDEX: usize = 1;
    const NAME: &'static str = "cfg";
    const TAG: Tag = tag("cfg");
    // F30: 2 — блоки кончаются у вызовов новых `noreturn` (см. `NoReturn`).
    // F30c: 3 — то же для отчёта о сбое /GS (`crt_noreturn`).
    // purge-infer: 4 — `TerminateProcess` своего процесса и
    // `RpcRaiseException` кончают блок (`SelfTerminate`).
    // guard-between: 5 — охрана таблицы переходов доказывает её границу и
    // через `push` между `ja` и `jmp` (MSVC); прежде таблицу дочитывали до
    // соседней, и блок получал чужие цели.
    // x87: 6 (см. `NoReturn`).
    const VERSION: u32 = 6;
    const CHECK: Check = Check::Now;
    type Value = Cfg;
    fn encode(v: &Cfg) -> Option<Vec<u8>> {
        postcard_of(&v.to_parts())
    }
    fn decode(b: &[u8]) -> Option<Cfg> {
        Cfg::from_parts(from_postcard::<CfgParts>(b)?)
    }
}

/// Снятия по точкам вызова: по возрастанию адреса (порядок таблицы с
/// ключом из образа случаен от запуска к запуску — байты были бы разными).
pub(crate) struct CallPurges;
impl Product for CallPurges {
    const INDEX: usize = 4;
    const NAME: &'static str = "call_purges";
    const TAG: Tag = tag("cpurges");
    /// 2 — F30c: вызов x86-пробы alloca снятия не спрашивает (сдвиг в Low).
    /// 3 — purge-infer: снятия импортов и `call reg` выводятся из баланса
    /// стека (только доказанные, `purge_infer_gate`). 4 — снятие импорта по
    /// декорированному имени (`__thiscall`/`__stdcall` MSVC, `_Name@N`),
    /// в том числе через переходник `jmp [slot]`. 5 — guard-between (см.
    /// `CfgOf`).
    // x87: 6 (см. `NoReturn`).
    const VERSION: u32 = 6;
    const CHECK: Check = Check::Now;
    type Value = ImageHashMap<u64, u32>;
    fn encode(v: &Self::Value) -> Option<Vec<u8>> {
        let mut pairs: Vec<(u64, u32)> = v.iter().map(|(&k, &p)| (k, p)).collect();
        pairs.sort_unstable();
        postcard_of(&pairs)
    }
    fn decode(b: &[u8]) -> Option<Self::Value> {
        let pairs: Vec<(u64, u32)> = from_postcard(b)?;
        let n = pairs.len();
        let map: ImageHashMap<u64, u32> = pairs.into_iter().collect();
        (map.len() == n).then_some(map)
    }
}

/// Декомпиляция функции — с пределом записей в эпохе (LRU).
pub(crate) struct Decompile;
impl Product for Decompile {
    const INDEX: usize = 8;
    const NAME: &'static str = "decompile";
    const TAG: Tag = tag("decomp");
    /// 2 — CS-3: SSA декомпиляции сохраняет сквозь вызов то, что сводка
    /// вызываемого доказанно не трогает. 3 — F30c (сдвиг пробы alloca,
    /// кадр через `sub rsp, rax`, невозврат отчёта /GS). 4 — purge-infer
    /// (выведенные снятия, мёртвые записи исходящих аргументов не печатаются).
    /// 5 — печать C по типам (без лишних приведений, шестнадцатеричные
    /// адреса, слияние частей регистра, `while (1)`), упрощения сравнений,
    /// имена данных образа (`aFoo`, `dword_X`) макросами. 6 — слот стекового
    /// параметра, который C только читает, печатается `aN`; x86-возврат не
    /// раздувается `edx`, испорченным вызовом. 7 — ширина x86-возврата по
    /// чтению `edx` вызывающими (`HighHalf`). 8 — на x86 настоящие 64-битные
    /// значения печатаются `uint64_t` (стековый параметр, qword, `Piece`),
    /// регистр — слово; младшее слово модульной арифметики считается в 32
    /// битах; `xmm` с одним узким скаляром — этот скаляр. 9 — x86-возврат
    /// EDX:EAX собирается в один `uint64_t` на каждом выходе. 10 — свой `edx`
    /// старшая половина только по форме. 11 — `thiscall`: у метода C++ нет
    /// параметра `edx` и неопределённого аргумента после вызова. 12 — узкая
    /// запись берёт срез значения (`mov al, [s]; mov [d], al` — копия байта).
    /// 13 — снятие стека импорта по декорированному имени. 14 — сигнатура
    /// импорта по имени (`this` в `ecx`, параметры, возврат) у `call [slot]`;
    /// диагностики вызываемых подписаны вызываемой. 15 — переменная, что
    /// только несёт цель вызова импорта, не печатается. 16 — непрочитанный
    /// результат вызова: вызов — оператор, без `v = `. 17 — локал, что
    /// копия неизменного параметра, печатается именем параметра. 18 —
    /// сигнатуры без протёкших через испорченный регистр параметров. 19 —
    /// вариадическая часть домашней области не параметры. 20 — регистр,
    /// который видимая целиком функция не читает, не параметр. 21 —
    /// хвостовой переход отдаёт регистры цели, как вызов. 22 — векторный
    /// регистр с узким скаляром сужается и при непрочитанном φ на слиянии.
    /// 23 — Win64: векторный аргумент вызова, возврат и результат вызова —
    /// скаляр младшей дорожки; `Piece(hi, lo)` сужается, как `IntZExt(lo)`.
    /// 24 — скалярная арифметика и преобразования SSE печатаются через
    /// `double`/`float`-помощники. 25 — флаги скалярного сравнения
    /// (`ucomisd`/`comisd`) — по одному, своими помощниками; вещественный
    /// параметр Win64 — `double` в заголовке, биты на входе. 26 — хвостовой
    /// переход на функцию с известной сигнатурой — `return f(args);`. 27 —
    /// и хвостовой `jmp [slot]` импорта. 28 — остаток вызовов через φ
    /// (две ветки, разные вызовы, слияние) — не аргумент гипотезы. 29 —
    /// срез 16-байтной константы (`xorps`) — константа. 30 — регистр-
    /// аргумент, заданный по-разному на сходящихся путях, — переменная
    /// слияния, записанная на каждом ребре, а не значение одного пути. 31 —
    /// SSA сворачивает срезы собранных значений; `push ecx`-резерв за
    /// вызовом — не вход; `aN = <слот aN>` не печатается; очистка за
    /// вызовом ограничивает аргументы гипотезы; байт стекового параметра —
    /// не параметр; деление 32 бит доказывается по снимку расширения. 32 —
    /// стековый аргумент, положенный до предыдущего вызова (x86, выше его
    /// аргументов, адрес кадра не утекал), переживает этот вызов. 33 —
    /// вызов без сигнатуры, чей регистр возврата читают, — с результатом;
    /// остаток регистра возврата, который прошлый вызов не возвращает, — не
    /// аргумент вызова без сигнатуры. 34 — сигнатуры по байтовому спросу
    /// входных регистров (`signature::entry_uses`). 35 — узкий стековый
    /// параметр, положенный целым словом (`push 0` для `char`), — аргумент;
    /// границы таблицы переходов с `push` между охраной и переходом. 36 —
    /// `push ecx`-резерв локальной, которую вызываемый заполняет через её
    /// адрес (`Signature::out_params`), — не параметр (`ecx` пишется как
    /// входное значение машины); байты, которые вызываемый пишет через
    /// аргумент, определены за вызовом (`/* written by callee: N bytes */`).
    /// 37 — x86 вызов, возвращающий 8-байтное целое в EDX:EAX: одна
    /// 8-байтная переменная результата, `eax`/`edx` — её половины. 38 —
    /// неснятый слот сохранения над аргументами — не аргумент вызова. 39 —
    /// окно доказательства перезаписи — 32 инструкции, не 64 операции.
    /// 40 — резерв, снятый обратно без чтения (`pop ecx`), — не вход.
    /// 41 — то же, если настоящее чтение на каждом пути идёт после записи.
    /// 42 — срез переменной с единственным определением широкой константой
    /// (`xorps xmm0, xmm0`, дошедший до слияния) — константа. 43 — x87:
    /// пересылки double подняты, `ST0` — вещественный возврат x86. 44 —
    /// `ST0` портит вызов только на x86 (Win64 без слота x87). 45 — слот
    /// стека x87 держит double целиком: не «шире регистра», имя `st0..st7`.
    /// 46 — x86 хвостовой переход в импорт без объявления (переходник
    /// `jmp [strstr]`) передаёт свои стековые параметры: `return strstr(a0,
    /// a1);`; стековый параметр цели читается в слоте кадра у перехода.
    /// 47 — стековый параметр шире слова накрывает следующее слово.
    /// 48 — стековый аргумент, записанный по-разному на путях до вызова
    /// (`push 1` / `push 2`), — переменная слияния, как регистровый.
    /// 49 — x86 `void` по спросу вызывающих; результат неизвестного вызова,
    /// отданный в свой целый выход, связан (`return import(x)`).
    /// 50 — out-параметры полями и через вызываемого: чтение локала после
    /// `luaL_checklstring(L, i, &l)` определено.
    /// 51 — out-параметр с утечкой указателя после записи префикса
    /// (`luaL_buffinit`); локал, который вызываемый заполняет целиком, —
    /// одна память в C, а не отдельные скаляры; проверка C принимает запись
    /// вызываемого любой длины.
    /// 52 — объявления импортов C-рантайма и переходников к ним; x86
    /// `double` в `xmm0` (`__vectorcall`) — параметр `double` и скаляр в
    /// младшей полосе, как на Win64.
    /// 53 — выровненный кадр x86 (`and esp, -64`): локальные под
    /// выравниванием — слоты.
    /// 54 — выбор между местом кадра и чужой памятью (`cmov`, φ) и
    /// указатель, шагающий по локальному буферу, — не «смещение потеряно».
    /// 55 — младшая полоса побитовой операции над `xmm` (`andps`/`xorps`/
    /// `orps`) — та же операция над младшими байтами; непрочитанная
    /// векторная переменная — 8 байт.
    /// 56 — деление 128/64 над расширениями 8-байтных значений (`cqo; idiv`,
    /// `xor edx, edx; div`) — 8-байтное деление; младшая полоса `+`/`-`/`*`.
    /// 57 — группы векторных переменных (φ, копии, `Piece`), чью старшую
    /// полосу никто не читает, сужаются вместе; `cvtdq2pd`/`cvtps2pd` —
    /// скалярное преобразование младшей полосы.
    /// 58 — 16-байтные значения, которые только перемещаются (загрузка,
    /// запись, копия, φ), делятся на две 8-байтные половины.
    /// 59 — тип параметра-структуры только из прототипа процедуры PDB (или
    /// `T_N` вывода), не по совпадению смещений с чужой структурой;
    /// указатель на функцию в поле — `void *`, и агрегат с ним представим.
    /// 60 — аргумент прототипа PDB связывается с параметром по месту, что
    /// даёт ему соглашение о вызове (скрытый буфер возврата, `this` в `ecx`,
    /// fastcall, `double` на стеке x86); сдвинутый `this`, переприсвоенный
    /// параметр и неизвестное соглашение типа из прототипа не получают.
    /// 61 — прототип не связывает ничего при неуверенном возврате (векторный
    /// `__m128`, размер 0, `T_NOTYPE`, малый не-POD агрегат) и после
    /// аргумента неизвестного места (вектор x86, неизвестный тип при
    /// свободных регистрах fastcall); запись в стековый слот параметра
    /// снимает его тип, запись в домашний слот Win64 — имена полей через
    /// перезагрузку.
    /// 62 — копия параметра с другими определениями (шаг цикла, условное
    /// переприсваивание, результат вызова) не называет полей; одноимённые
    /// C-структуры разной раскладки не разрешаются ни в одну; тело,
    /// свёрнутое ICF под несколько публичных имён, прототипа не имеет;
    /// указатель на член — не указатель; чужая запись в домашний слот
    /// снимает подсказку и у снимка слота.
    const VERSION: u32 = 62;
    const CHECK: Check = Check::Now;
    const KEEP: bool = true;
    type Value = Partial<Decompiled>;
    fn encode(v: &Self::Value) -> Option<Vec<u8>> {
        postcard_of(v)
    }
    fn decode(b: &[u8]) -> Option<Self::Value> {
        from_postcard(b)
    }
}

/// Все продукты — по индексу.
pub const PRODUCTS: [ProductInfo; 17] = [
    info::<Functions>(),
    info::<CfgOf>(),
    info::<NoReturn>(),
    info::<StackPurge>(),
    info::<CallPurges>(),
    info::<Local>(),
    info::<Calls>(),
    info::<Sig>(),
    info::<Decompile>(),
    info::<Strings>(),
    info::<Fingerprints>(),
    info::<RefStrings>(),
    info::<RdexNamesOf>(),
    info::<DiscoveryFacts>(),
    info::<SeedNotes>(),
    info::<HoleFunctions>(),
    info::<CrtFactsOf>(),
];

const fn info<P: Product>() -> ProductInfo {
    ProductInfo { name: P::NAME, tag: P::TAG, version: P::VERSION }
}

const _: () = {
    // Индекс продукта — его место в `PRODUCTS`.
    assert!(Functions::INDEX == 0 && CfgOf::INDEX == 1 && NoReturn::INDEX == 2);
    assert!(StackPurge::INDEX == 3 && CallPurges::INDEX == 4 && Local::INDEX == 5);
    assert!(Calls::INDEX == 6 && Sig::INDEX == 7 && Decompile::INDEX == 8);
    assert!(Strings::INDEX == 9 && Fingerprints::INDEX == 10 && RefStrings::INDEX == 11);
    assert!(RdexNamesOf::INDEX == 12 && DiscoveryFacts::INDEX == 13 && SeedNotes::INDEX == 14);
    assert!(HoleFunctions::INDEX == 15 && CrtFactsOf::INDEX == 16);
};

/// Предел записей продуктов с LRU (`vect_cas::Limits::keep`).
pub const KEEP: &[(Tag, usize)] = &[(Decompile::TAG, super::DECOMPILES_KEPT)];

pub(crate) fn stats(cas: &CasState) -> Vec<ProductStats> {
    PRODUCTS
        .iter()
        .enumerate()
        .map(|(i, p)| ProductStats {
            name: p.name,
            hits: cas.hits[i].load(Ordering::Relaxed),
            computed: cas.computed[i].load(Ordering::Relaxed),
        })
        .collect()
}
