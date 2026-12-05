//! Сигнатуры против PDB корпуса. Правда — типы процедур модулей корпуса
//! (`pdb_signatures`, фильтр по `corpus_objects`, как в `corpus_gate` и
//! `frame_gate`). Пять долей на бинарь под порогом, ещё две — печатью, и
//! разбор промахов по механизмам прямо в выводе: регресс должен читаться с
//! первой строки, а не из разницы средних.
//!
//! # Единица счёта
//!
//! Правда перечисляет типы, мы — позиции. Приводим к одному: **позиция —
//! слот аргумента**, восемь байт на Win64 и четыре на x86. Поэтому `double`
//! и `long long` на x86 занимают по две позиции, а на Win64 — по одной; и
//! наш параметр (`index`, `size`) занимает `ceil(size / ptr)` позиций,
//! начиная со своей. Считать восьмибайтовый стековый параметр x86 за одну
//! позицию, когда правда считает его за две, значило бы мерить разными
//! линейками: [`our_positions`] и [`pdb_positions`] обязаны быть одной.
//!
//! # Колонки
//!
//! - `conv` — соглашение совпало с `CV_call_e` PDB. Своя колонка, потому
//!   что на x86 это сегодня самое слабое место вывода и прятать его в
//!   среднем нельзя. **На x64 колонка меряет конструктор, а не вывод** —
//!   подробности в `FLOORS`, и без этой оговорки её число цитировать
//!   нельзя.
//! - `count` — [`our_positions`] подтверждённых равно числу позиций правды.
//! - `bracket` — подтверждённых ≤ правды ≤ всех наших: правда лежит между
//!   тем, что мы доказали, и тем, что допустили.
//! - `ret` — **класс** возврата совпал (включая «обоим void»); ширина не
//!   сверяется вовсе, её держат пять утверждений `decomp_query_test`.
//! - `strict` — `conv` и `ret`, и все наши позиции совпали с правдой по
//!   числу и по роду каждой.
//! - `noreturn` — совпал флаг «не возвращает».
//! - `refused` — сигнатур, у которых `done == false` (лифтер или SSA
//!   отказали): на x86 это почти целиком x87, который лифтер не поднимает.
//!
//! **Отказ — промах во всех колонках.** `Signature::bottom` («ничего не
//! знаю») против `void f(void)` совпал бы по `count`, `bracket`, `ret` и
//! `noreturn`, и первая редакция этих ворот такой кредит начисляла: доли
//! x64 включали 168 отказов, из них 155 на одном `lua-x64-O2`. Считаем
//! отказ промахом везде и печатаем его отдельной колонкой — так доля
//! отвечает на вопрос «сколько функций мы описали верно», а не «сколько
//! не переврали». Второй набор долей (только по `done`) не заводился: он
//! растёт от каждого нового отказа лифтера, и порог на нём поощрял бы
//! молчание.

mod common;
use common::corpus::*;

use std::collections::BTreeSet;

use vect_db::queries::{Function, functions};
use vect_db::{ImageInput, signature};
use vect_decomp::abi::Convention;
use vect_decomp::signature::{Confidence, Signature, ValueKind};
use vect_symbols::{ArgClass, PdbArg, PdbConvention, PdbSignature, pdb_modules, pdb_signatures};

/// Пороги на бинарь: (`бинарь`, `conv`, `count`, `ret`, `strict`,
/// `noreturn`).
///
/// Заполнено **замером** задачи 7, а не желаемым: `conv` — ровно измеренное
/// (с точностью печати), четыре остальные — измеренное минус 0.01. Числа
/// перезаписаны после правки «отказ — промах во всех колонках» (см. шапку
/// файла): первая редакция начисляла кредит за `Signature::bottom`, и
/// пороги на ней были выше измеримого.
///
/// `noreturn` под порогом потому, что печать регресса не ловит; но кусается
/// он **только на `conv-*`** — ни одна другая функция корпуса не помечена
/// `never`, и до задачи 7 колонка была тождественной единицей. Сегодня её
/// двигают `die` и отказы; на остальных бинарях порог — украшение, которое
/// ловит разве что новый отказ.
///
/// Бинаря нет в таблице — порога нет, только печать; так судятся `traps-*`:
/// их CFG неполны намеренно, и стадия B3, разрешив таблицы переходов,
/// сдвинет эти числа в обе стороны — порог тут мешал бы работе, а не ловил
/// регресс.
///
/// **Чем держится каждое число.** Разбор с именами функций — в журнале
/// (`## Задача 7`); коротко, по убыванию веса:
///
/// 1. *`xor reg, reg` читает регистр* — главная причина завышенного `count`
///    на x64 `-O1`/`-O2` и ложного `Fastcall` на x86 `-O1`/`-O2`. Идиома
///    обнуления читает свой операнд по-настоящему, значение при этом
///    мёртвое: `sum_to(int)` из `loops-x64-O1` начинается с `xor eax,eax;
///    xor edx,edx`, и `edx` становится **подтверждённым** вторым
///    параметром. Отсюда `loops-x64-O1` `count` 0.375 и `loops-x86-O1`
///    `conv` 0.25. Лечится либо сворачиванием `x ^ x` в ноль (лифтер), либо
///    правилом «операция, чей результат не зависит от значения, регистра не
///    читает» (ядро) — и то и другое требует рулинга, здесь не делалось.
/// 2. *Возврат у void-функции* — мёртвая запись `eax`/`rax` перед `ret`
///    неотличима от настоящего возврата, пока вызывающих нет или они
///    результат не читают: `nothing` из `conv.c`, `fill`, `to_upper`, в lua
///    — 180 функций на `lua-x64-O2`, 421 на `lua-x64-Od`, 216 и 379 на
///    x86 (колонка `ret extra`). Это почти весь промах колонки `ret`.
/// 3. *Окно исходящих аргументов достаёт до локальных вызывающего* — на
///    x64 `-Od` `main` пишет свои локальные в `[rsp + 0x20 …]`, куда на
///    Win64 кладут пятый и далее аргументы; одна такая запись даёт гипотезу
///    о позиции 8–11, и пропуски до неё достраиваются. Отсюда `count()` 11
///    у трёхаргументного `std3` и 12 у одноаргументного `chain_sum`. Бьёт
///    по `strict`, не по `count`: подтверждённых ровно столько, сколько
///    надо.
/// 4. *x87 не поднимается* — `float-x86-*` целиком (шесть функций из семи)
///    и `main`/`mixed`/`single` из `conv-x86-*`: `Unsupported("Fld")`, SSA
///    нет, сигнатуры нет. Это отказ лифтера, а не вывода, но с задачи 7 он
///    стоит промаха во всех пяти колонках сразу (и виден отдельно счётчиком
///    `refused`) — отсюда `float-x86-*` по 0.1429 всюду. Он же гасит
///    свидетельства вызывающих для остальных функций такого образа: их
///    единственный вызывающий — `main`.
/// 5. *Ложный `Fastcall` на x86 помимо `xor`* — два механизма, названные
///    замером задачи 5b и подтверждённые здесь: `push ecx` как резерв
///    локальной при `-Od` (`dense`/`sparse`/`ranges` из `switch-x86-Od`,
///    `die` из `conv-x86-Od`) и запись подрегистра `mov cl, x` (`wide` из
///    `conv-x86-Od`, `rotl`, `fill`). Оба требуют побайтовой живости —
///    работа за пределами B1.
/// 6. *Неиспользуемый параметр* — `unused_second` из `conv.c`: читается
///    только `a`, и подтвердить вторую позицию некому (см. п. 4).
/// 7. *Агрегат по значению на x86* — `scale`/`weigh` из `structs-x86-*`:
///    правда знает только forward-reference размера 0 (задача 6), а машина
///    кладёт восемь байт двумя словами. Две точки зрения на одну запись;
///    [`arg_positions`] считает такой аргумент за одну позицию и на x86
///    заведомо занижает.
///
/// **У колонки `conv` зубы только на `conv-x86-*`, а на x64 их нет вовсе.**
/// Два разных утверждения, и второе важнее.
///
/// На x64 `infer_signature` отвечает `(Win64, Confirmed)` до всякого
/// разбора (`vect-decomp/src/signature.rs`, ветка `abi.bits == 64`), и то
/// же самое отдаёт `Signature::bottom`: **никакой x64-путь другого
/// соглашения выдать не может**. Колонка там меряет не вывод, а
/// конструктор, и единственное, что её двигает, — отказы (они теперь
/// промах везде). Сорок один x64-порог — заглушка: ниже измеренного они
/// опустятся только от новых отказов лифтера. Это не дефект вывода —
/// на Win64 соглашение действительно одно, — но и не достижение, и
/// цитировать x64 `conv` как меру распознавания соглашений нельзя.
///
/// На x86 зубы есть, но только на `conv-x86-{Od,O1,O2}`: проверено
/// подменой — если вывод соглашения сломать так, что всё станет `Cdecl`,
/// покраснеют ровно они. На остальном x86-корпусе `__cdecl` и есть правда,
/// наш ответ по умолчанию тоже, и потеря распознавания
/// `__stdcall`/`__fastcall` там невидима. Ради этого `conv.c` и добавлена.
///
/// **`noreturn` кусается тоже только на `conv-*`.** Ни одна другая функция
/// корпуса не помечена `never`, и до задачи 7 колонка была тождественной
/// единицей; теперь её двигают `die` и отказы. Порог на остальных
/// бинарях — украшение, и снимать его не стоит только потому, что он
/// ловит отказ.
///
/// **`ret` сверяет класс, но не ширину.** `Int 4` против `Int 8` — совпало;
/// регресс, объявивший всякий возврат четырёхбайтовым, не сдвинул бы ни
/// одного порога. Ширину пинают три утверждения в `decomp_query_test`:
/// `three` → `(Int, 8)` и `five` → `(Int, 4)` в
/// `signatures_of_calls_x64_od_match_the_source`, и `mixed` → `(Float, 8)`,
/// `single` → `(Float, 4)`, `wide` → `(Int, 8)` в
/// `mixed_int_and_double_parameters_land_in_the_right_files_on_win64`.
/// Ширина возврата — вопрос стадии C, и мерить её долей на корпусе
/// осмысленно только вместе с шириной параметров.
const FLOORS: &[(&str, f64, f64, f64, f64, f64)] = &[
    ("arrays-x64-O1.exe", 1.0000, 0.2756, 0.8470, 0.1328, 0.9899),
    ("arrays-x64-O2.exe", 0.5713, 0.5613, 0.4185, 0.1328, 0.5613),
    ("arrays-x64-Od.exe", 1.0000, 0.9899, 0.7042, 0.4185, 0.9899),
    ("arrays-x86-O1.exe", 0.4285, 0.2756, 0.7042, 0.1328, 0.9899),
    ("arrays-x86-O2.exe", 0.5713, 0.4185, 0.5613, 0.1328, 0.7042),
    ("arrays-x86-Od.exe", 0.7142, 0.5613, 0.7042, 0.2756, 0.9899),
    ("bits-x64-O1.exe", 1.0000, 0.8788, 0.9899, 0.8788, 0.9899),
    ("bits-x64-O2.exe", 1.0000, 0.8788, 0.9899, 0.8788, 0.9899),
    ("bits-x64-Od.exe", 1.0000, 0.9899, 0.9899, 0.8788, 0.9899),
    ("bits-x86-O1.exe", 0.7777, 0.6566, 0.9899, 0.6566, 0.9899),
    ("bits-x86-O2.exe", 0.7777, 0.6566, 0.9899, 0.6566, 0.9899),
    ("bits-x86-Od.exe", 0.4443, 0.3232, 0.9899, 0.2121, 0.9899),
    ("calls-x64-O1.exe", 1.0000, 0.8788, 0.9899, 0.7677, 0.9899),
    ("calls-x64-O2.exe", 1.0000, 0.8788, 0.9899, 0.7677, 0.9899),
    ("calls-x64-Od.exe", 1.0000, 0.9899, 0.9899, 0.8788, 0.9899),
    ("calls-x86-O1.exe", 1.0000, 0.8788, 0.9899, 0.8788, 0.9899),
    ("calls-x86-O2.exe", 1.0000, 0.8788, 0.9899, 0.8788, 0.9899),
    ("calls-x86-Od.exe", 1.0000, 0.8788, 0.9899, 0.8788, 0.9899),
    ("cond-x64-O1.exe", 1.0000, 0.8470, 0.9899, 0.8470, 0.9899),
    ("cond-x64-O2.exe", 1.0000, 0.8470, 0.9899, 0.8470, 0.9899),
    ("cond-x64-Od.exe", 1.0000, 0.9899, 0.9899, 0.8470, 0.9899),
    ("cond-x86-O1.exe", 0.8570, 0.8470, 0.9899, 0.8470, 0.9899),
    ("cond-x86-O2.exe", 0.8570, 0.8470, 0.9899, 0.8470, 0.9899),
    ("cond-x86-Od.exe", 1.0000, 0.8470, 0.9899, 0.7042, 0.9899),
    ("conv-x64-O1.exe", 0.9374, 0.8024, 0.9274, 0.8024, 0.9274),
    ("conv-x64-O2.exe", 0.9374, 0.8024, 0.9274, 0.8024, 0.9274),
    ("conv-x64-Od.exe", 0.9374, 0.9274, 0.8649, 0.7399, 0.9274),
    ("conv-x86-O1.exe", 0.7499, 0.6774, 0.6774, 0.5524, 0.7399),
    ("conv-x86-O2.exe", 0.7499, 0.6774, 0.6774, 0.5524, 0.7399),
    ("conv-x86-Od.exe", 0.6874, 0.6149, 0.6774, 0.4899, 0.7399),
    ("float-x64-O1.exe", 1.0000, 0.7042, 0.9899, 0.5613, 0.9899),
    ("float-x64-O2.exe", 1.0000, 0.7042, 0.9899, 0.4185, 0.9899),
    ("float-x64-Od.exe", 1.0000, 0.9899, 0.9899, 0.4185, 0.9899),
    ("float-x86-O1.exe", 0.1428, 0.1328, 0.1328, 0.0000, 0.1328),
    ("float-x86-O2.exe", 0.1428, 0.1328, 0.1328, 0.0000, 0.1328),
    ("float-x86-Od.exe", 0.1428, 0.1328, 0.1328, 0.0000, 0.1328),
    ("fptr-x64-O1.exe", 0.8332, 0.7399, 0.8232, 0.7399, 0.8232),
    ("fptr-x64-O2.exe", 0.8332, 0.7399, 0.8232, 0.7399, 0.8232),
    ("fptr-x64-Od.exe", 1.0000, 0.9899, 0.9899, 0.9066, 0.9899),
    ("fptr-x86-O1.exe", 0.9166, 0.8232, 0.9899, 0.8232, 0.9899),
    ("fptr-x86-O2.exe", 1.0000, 0.9066, 0.9899, 0.9066, 0.9899),
    ("fptr-x86-Od.exe", 0.8332, 0.7399, 0.9899, 0.7399, 0.9899),
    // `main(int argc, char **argv)` never reads `argv` (`(void)argv;`): the
    // old count 2 came from reading `rdx`'s home slot, which holds `rbx`
    // (`mov [rsp+10h], rbx`); that is a save, not a parameter (2026-11-13).
    ("goto-x64-O1.exe", 1.0000, 0.7399, 0.9899, 0.7399, 0.9899),
    ("goto-x64-O2.exe", 0.7499, 0.7399, 0.7399, 0.4899, 0.7399),
    ("goto-x64-Od.exe", 1.0000, 0.9899, 0.9899, 0.7399, 0.9899),
    ("goto-x86-O1.exe", 0.4999, 0.4899, 0.9899, 0.4899, 0.9899),
    ("goto-x86-O2.exe", 1.0000, 0.7399, 0.9899, 0.4899, 0.9899),
    ("goto-x86-Od.exe", 0.7499, 0.4899, 0.9899, 0.4899, 0.9899),
    ("loops-x64-O1.exe", 1.0000, 0.3649, 0.9899, 0.3649, 0.9899),
    ("loops-x64-O2.exe", 1.0000, 0.3649, 0.9899, 0.3649, 0.9899),
    ("loops-x64-Od.exe", 1.0000, 0.9899, 0.9899, 0.8649, 0.9899),
    ("loops-x86-O1.exe", 0.2499, 0.1149, 0.9899, 0.1149, 0.9899),
    ("loops-x86-O2.exe", 0.3749, 0.2399, 0.9899, 0.2399, 0.9899),
    ("loops-x86-Od.exe", 0.7499, 0.6149, 0.9899, 0.4899, 0.9899),
    // C4 (2026-09-22): фрагменты `.pdata` `UNW_FLAG_CHAININFO` больше не
    // функции; денаминатор упал (1233→821), 5 из 777 real recall — conv
    // 0.7893 → 0.7840. Пол опущен ровно на этот шаг; остальные колонки
    // (count/ret/strict/noreturn) прошли без правки.
    ("lua-x64-O2.exe", 0.8120, 0.5443, 0.5634, 0.1123, 0.8052),
    // После рёбер jump-table (G) case-тела в CFG. Не ложный Fastcall:
    // сверка с `table_targets` выключенным — x86 false-fastcall 85 / 231
    // как без рёбер. Пять клеток ниже — замер минус 0.01.
    // x86-O2/Od: +10 отказов FrameUnbalanced на switch, чьи руки зовут
    // noreturn (`read_string`/`simpleexp`/`luaT_trybinTM`/`luaV_equalobj`/
    // `luaK_posfix`/… — та же причина, что потолок кадра). Отказ — промах
    // во всех колонках, отсюда conv/count/noreturn.
    // x64-Od strict: case-scratch `r8`/`r9` завышает confirmed
    // (`luaV_execute` 4 vs 2, `statement` 4 vs 1); kinds не сходится.
    // Игнор table-arm регистров ломает настоящие параметры, живые только
    // в case (`intarith` v1/v2). Остальные строки lua не трогали.
    // Модель `noreturn` (CFG режет блок на вызове, который не
    // возвращается; кадр функции без выхода сбалансирован по пустоте): отказы
    // по FrameUnbalanced 154→133 / 128→66 / 97→51, и вывод `noreturn`
    // совпадает с `never` PDB у каждой `l_noret`. Полы четырёх строк lua —
    // новый замер минус 0.0005.
    ("lua-x64-Od.exe", 0.9995, 0.8190, 0.6220, 0.2840, 0.9921),
    ("lua-x86-O2.exe", 0.7964, 0.7873, 0.5959, 0.4587, 0.9051),
    ("lua-x86-Od.exe", 0.7350, 0.7295, 0.5866, 0.3755, 0.9451),
    ("recursion-x64-O1.exe", 1.0000, 0.8470, 0.9899, 0.7042, 0.9899),
    ("recursion-x64-O2.exe", 0.8570, 0.7042, 0.8470, 0.7042, 0.8470),
    ("recursion-x64-Od.exe", 1.0000, 0.9899, 0.9899, 0.8470, 0.9899),
    ("recursion-x86-O1.exe", 1.0000, 0.8470, 0.9899, 0.8470, 0.9899),
    ("recursion-x86-O2.exe", 1.0000, 0.8470, 0.9899, 0.8470, 0.9899),
    ("recursion-x86-Od.exe", 1.0000, 0.8470, 0.9899, 0.7042, 0.9899),
    ("strings-x64-O1.exe", 1.0000, 0.5613, 0.8470, 0.4185, 0.9899),
    ("strings-x64-O2.exe", 1.0000, 0.8470, 0.8470, 0.5613, 0.9899),
    ("strings-x64-Od.exe", 1.0000, 0.9899, 0.8470, 0.7042, 0.9899),
    ("strings-x86-O1.exe", 0.4285, 0.4185, 0.8470, 0.4185, 0.9899),
    ("strings-x86-O2.exe", 0.5713, 0.5613, 0.8470, 0.4185, 0.9899),
    ("strings-x86-Od.exe", 0.7142, 0.7042, 0.8470, 0.4185, 0.9899),
    ("structs-x64-O1.exe", 1.0000, 0.8232, 0.8232, 0.4899, 0.9899),
    ("structs-x64-O2.exe", 1.0000, 0.8232, 0.8232, 0.4899, 0.9899),
    ("structs-x64-Od.exe", 1.0000, 0.9899, 0.8232, 0.3232, 0.9899),
    ("structs-x86-O1.exe", 1.0000, 0.6566, 0.8232, 0.4899, 0.9899),
    ("structs-x86-O2.exe", 1.0000, 0.6566, 0.8232, 0.4899, 0.9899),
    ("structs-x86-Od.exe", 0.6666, 0.3232, 0.8232, 0.3232, 0.9899),
    ("switch-x64-O1.exe", 1.0000, 0.6566, 0.9899, 0.6566, 0.9899),
    ("switch-x64-O2.exe", 1.0000, 0.6566, 0.9899, 0.6566, 0.9899),
    ("switch-x64-Od.exe", 1.0000, 0.9899, 0.9899, 0.8232, 0.9899),
    ("switch-x86-O1.exe", 1.0000, 0.8232, 0.9899, 0.8232, 0.9899),
    ("switch-x86-O2.exe", 0.8332, 0.6566, 0.9899, 0.6566, 0.9899),
    ("switch-x86-Od.exe", 0.4999, 0.3232, 0.9899, 0.3232, 0.9899),
];

/// Одна строка замера — доли считаются от `total`.
#[derive(Default)]
struct Tally {
    total: usize,
    refused: usize,
    conv: usize,
    count_confirmed: usize,
    count_bracket: usize,
    ret: usize,
    strict: usize,
    noreturn_ok: usize,
    /// Промахи соглашения: мы сказали `Fastcall`, правда — `__cdecl`.
    false_fastcall: usize,
    /// Промахи возврата: правда `void`, у нас значение.
    ret_extra: usize,
    /// Промахи возврата: правда со значением, у нас `None`.
    ret_missing: usize,
    /// Промахи числа: подтверждено **больше** позиций, чем в правде, —
    /// свидетельство есть там, где параметра нет.
    count_over: usize,
    /// Промахи числа: подтверждено меньше — параметр есть, доказать нечем.
    count_under: usize,
}

fn share(n: usize, total: usize) -> f64 {
    if total == 0 { 1.0 } else { n as f64 / total as f64 }
}

/// Как соглашение B1 называется на языке PDB. `Unknown` — отказ, а не
/// соглашение: сверять нечего, и запись идёт в промах.
fn our_convention(c: Convention) -> Option<PdbConvention> {
    match c {
        // На x64 соглашение одно, и MSVC записывает его тем же `NEAR_C`:
        // `__stdcall`/`__fastcall` там игнорируются компилятором.
        Convention::Win64 | Convention::Cdecl => Some(PdbConvention::NearC),
        Convention::Stdcall => Some(PdbConvention::NearStd),
        Convention::Fastcall => Some(PdbConvention::NearFast),
        Convention::Thiscall => Some(PdbConvention::ThisCall),
        // `CV_call_e::NEAR_VECTOR`.
        Convention::Vectorcall => Some(PdbConvention::Other(0x18)),
        Convention::Unknown => None,
    }
}

fn class_of(k: ValueKind) -> ArgClass {
    match k {
        ValueKind::Int => ArgClass::Int,
        ValueKind::Float => ArgClass::Float,
    }
}

/// Агрегат правды сводится к `Int`: B1 знает два регистровых файла, и
/// агрегат едет либо в общем регистре, либо скрытым указателем — и то и
/// другое для нас `Int`.
fn same_class(ours: ArgClass, pdb: ArgClass) -> bool {
    ours == pdb || (ours == ArgClass::Int && pdb == ArgClass::Struct)
}

/// Сколько позиций занимают аргументы прототипа (см. «Единица счёта»).
fn pdb_positions(sig: &PdbSignature, bits: u32) -> usize {
    sig.args.iter().map(|a| arg_positions(a, bits)).sum()
}

/// Сколько позиций занимает один аргумент правды.
///
/// Агрегат по значению — особый случай, и он **занижен**: MSVC ссылается на
/// тип параметра forward-reference'ом, у которого `size == 0` (задача 6), и
/// настоящей ширины в правде нет. Считаем его за одну позицию — верно на
/// Win64 (регистр или скрытый указатель) и мало на x86, где восьмибайтовый
/// `struct point` кладётся двумя словами. Это две точки зрения на одну
/// запись, а не ошибка правды.
fn arg_positions(a: &PdbArg, bits: u32) -> usize {
    let ptr = bits / 8;
    let size = if a.class == ArgClass::Struct && a.size == 0 { ptr } else { a.size };
    (size.max(1) as usize).div_ceil(ptr as usize)
}

/// Позиция (слово) каждого нашего параметра: сумма ширин в словах тех, что
/// перед ним. Параметры нумеруются без пропусков, а стековый `double` x86
/// занимает два слова — после него индекс отстаёт от позиции.
fn word_positions(s: &Signature, bits: u32) -> Vec<usize> {
    let ptr = (bits / 8) as usize;
    let mut at = 0usize;
    s.params
        .iter()
        .map(|p| {
            let here = at;
            at += usize::from(p.size).max(1).div_ceil(ptr);
            here
        })
        .collect()
}

/// Сколько позиций занимает наш список параметров: наибольшее «позиция плюс
/// ширина в позициях». Стековый `double` x86 стоит на позиции `i` и
/// занимает `i` и `i + 1` — ровно так же, как его считает правда.
fn our_positions(s: &Signature, bits: u32, only_confirmed: bool) -> usize {
    let ptr = (bits / 8) as usize;
    s.params
        .iter()
        .zip(word_positions(s, bits))
        .filter(|(p, _)| !only_confirmed || p.confidence == Confidence::Confirmed)
        .map(|(p, at)| at + usize::from(p.size).max(1).div_ceil(ptr))
        .max()
        .unwrap_or(0)
}

fn show_ours(s: &Signature, positions: usize, confirmed: usize) -> String {
    format!(
        "{:?}/{:?} positions {positions} confirmed {confirmed} ret {:?} purge {} noreturn {}",
        s.convention,
        s.convention_confidence,
        s.ret.map(|r| (r.kind, r.size)),
        s.purge,
        s.noreturn
    )
}

fn show_pdb(t: &PdbSignature, positions: usize) -> String {
    format!(
        "{:?} args {:?} positions {positions} ret {:?} variadic {} noreturn {}",
        t.convention,
        t.args.iter().map(|a| (a.class, a.size)).collect::<Vec<_>>(),
        t.ret.map(|r| (r.class, r.size)),
        t.variadic,
        t.noreturn
    )
}

/// Адреса процедур из модулей корпуса — то же множество, что судят
/// `corpus_gate` и `frame_gate` (без CRT).
fn corpus_addrs(exe: &std::path::Path, pdb_bytes: &[u8], base: u64) -> BTreeSet<u64> {
    let objects = corpus_objects(exe);
    pdb_modules(pdb_bytes, base)
        .unwrap()
        .iter()
        .filter(|m| objects.contains(&module_file(&m.name)))
        .flat_map(|m| m.functions.iter().map(|f| f.addr))
        .collect()
}

#[test]
fn signatures_match_the_pdb_on_every_corpus_binary() {
    let pairs = corpus_pairs();
    assert!(!pairs.is_empty(), "corpus/build is empty — run `cargo xtask corpus`");
    let mut violations: Vec<String> = Vec::new();
    for (exe, pdb) in pairs {
        let name = exe.file_name().unwrap().to_str().unwrap().to_owned();
        let file = std::fs::read(&exe).unwrap();
        let (db, img): (vect_db::Database, ImageInput) = vect_db::open(&file).unwrap();
        let bits = img.parsed(&db).bits();
        let base = img.parsed(&db).base();
        let pdb_bytes = std::fs::read(&pdb).unwrap();

        let addrs = corpus_addrs(&exe, &pdb_bytes, base);
        let truth: Vec<PdbSignature> = pdb_signatures(&pdb_bytes, base)
            .unwrap()
            .into_iter()
            .filter(|s| addrs.contains(&s.addr))
            .collect();
        assert!(!truth.is_empty(), "{}: no corpus prototypes in the PDB", exe.display());
        let found: BTreeSet<u64> = functions(&db, img).iter().copied().collect();

        let mut t = Tally::default();
        let mut misses: Vec<String> = Vec::new();
        for p in &truth {
            t.total += 1;
            if !found.contains(&p.addr) {
                misses.push(format!("{}: not a function of ours", p.name));
                continue;
            }
            let partial = signature(&db, img, Function::new(&db, p.addr));
            // Отказ — промах во **всех** колонках, а не нейтральный ответ.
            // `Signature::bottom` — это `params: []`, `ret: None`,
            // `noreturn: false`, и против `void f(void)` такой ответ
            // «совпал» бы по `count`, `bracket`, `ret` и `noreturn`, хотя
            // сказано не было ничего. Кредит за молчание — ровно тот способ
            // польстить себе, ради запрета которого эти ворота и написаны:
            // на `lua-x64-O2` отказов 155 из 736.
            if !partial.done {
                t.refused += 1;
                misses.push(format!(
                    "{}: refused ({:?}) vs pdb {}",
                    p.name,
                    partial.diagnostics.iter().map(|d| &d.kind).collect::<Vec<_>>(),
                    show_pdb(p, pdb_positions(p, bits))
                ));
                continue;
            }
            let s = &partial.value;
            let positions = pdb_positions(p, bits);
            let ours = our_positions(s, bits, false);
            let confirmed = our_positions(s, bits, true);

            // `thiscall` and a one-register `fastcall` are the same machine
            // contract (`ecx`, then the stack, callee pops): nothing in the
            // code tells them apart, so either name matches either.
            let one_register = positions <= 1;
            let conv = our_convention(s.convention) == Some(p.convention)
                || (one_register
                    && matches!(
                        (s.convention, p.convention),
                        (Convention::Thiscall, PdbConvention::NearFast)
                            | (Convention::Fastcall, PdbConvention::ThisCall)
                    ));
            let ret = match (s.ret.map(|r| class_of(r.kind)), p.ret.map(|r| r.class)) {
                (None, None) => true,
                (Some(o), Some(pc)) => same_class(o, pc),
                (Some(_), None) => {
                    t.ret_extra += 1;
                    false
                }
                (None, Some(_)) => {
                    t.ret_missing += 1;
                    false
                }
            };
            // Род каждой позиции правды — по нашему параметру, стоящему на
            // ней; широкий аргумент x86 занимает две, класс сверяем по первой.
            let mut at = 0usize;
            let words = word_positions(s, bits);
            let kinds = ours == positions
                && p.args.iter().all(|a| {
                    let ok = words
                        .iter()
                        .position(|&w| w == at)
                        .is_some_and(|i| same_class(class_of(s.params[i].kind), a.class));
                    at += arg_positions(a, bits);
                    ok
                });
            let strict = conv && kinds && ret;

            t.conv += usize::from(conv);
            t.false_fastcall += usize::from(
                !conv
                    && s.convention == Convention::Fastcall
                    && p.convention == PdbConvention::NearC,
            );
            t.count_confirmed += usize::from(confirmed == positions);
            t.count_over += usize::from(confirmed > positions);
            t.count_under += usize::from(confirmed < positions);
            t.count_bracket += usize::from(confirmed <= positions && positions <= ours);
            t.ret += usize::from(ret);
            t.strict += usize::from(strict);
            t.noreturn_ok += usize::from(s.noreturn == p.noreturn);
            if !strict {
                misses.push(format!(
                    "{}: ours {} vs pdb {}",
                    p.name,
                    show_ours(s, ours, confirmed),
                    show_pdb(p, positions)
                ));
            }
        }

        let (conv, count, ret, strict) = (
            share(t.conv, t.total),
            share(t.count_confirmed, t.total),
            share(t.ret, t.total),
            share(t.strict, t.total),
        );
        eprintln!(
            "{name}: n {} conv {conv:.4} count {count:.4} bracket {:.4} ret {ret:.4} strict {strict:.4} noreturn {:.4} | refused {} false-fastcall {} ret extra {} missing {} count over {} under {}",
            t.total,
            share(t.count_bracket, t.total),
            share(t.noreturn_ok, t.total),
            t.refused,
            t.false_fastcall,
            t.ret_extra,
            t.ret_missing,
            t.count_over,
            t.count_under,
        );
        for m in misses.iter().take(10) {
            eprintln!("    {m}");
        }

        if let Some(&(_, fc, fcount, fr, fs, fnoret)) = FLOORS.iter().find(|(n, ..)| *n == name) {
            for (what, got, floor) in [
                ("conv", conv, fc),
                ("count", count, fcount),
                ("ret", ret, fr),
                ("strict", strict, fs),
                ("noreturn", share(t.noreturn_ok, t.total), fnoret),
            ] {
                if got + 1e-9 < floor {
                    violations.push(format!("{name}: {what} {got:.4} < floor {floor:.4}"));
                }
            }
        }
    }
    assert!(violations.is_empty(), "{violations:#?}");
}

// ── Время (метрика 4 журнала; ворота скорости — B4) ──────────────────────────

/// Сигнатуры всех функций образа на чистой базе: сколько это времени и
/// сколько исполнений `signature` на функцию. Второе число — цена цикла по
/// графу вызовов: единица значит «каждая функция посчитана ровно раз».
fn time_signatures(path: &std::path::Path) {
    let Ok(file) = std::fs::read(path) else {
        vect_image::test_input::missing(format_args!(
            "{}: not present on this host",
            path.display()
        ));
        return;
    };
    let (db, img) = vect_db::open(&file).expect("valid PE");
    // Прогрев: обнаружение функций и всё, от чего зависит `signature`, кроме
    // самой `signature`, — иначе в замер попадёт разбор образа.
    let entries: Vec<u64> = functions(&db, img).clone();
    for &e in &entries {
        let _ = vect_db::frame(&db, img, Function::new(&db, e));
    }
    db.take_executed();

    let started = std::time::Instant::now();
    for &e in &entries {
        let _ = signature(&db, img, Function::new(&db, e));
    }
    let elapsed = started.elapsed();
    let executed = db.take_executed().iter().filter(|e| e.starts_with("signature(")).count();
    eprintln!(
        "{}: {} functions, signature in {elapsed:?} ({:.1} µs each), executed {executed} (×{:.3})",
        path.display(),
        entries.len(),
        elapsed.as_secs_f64() * 1e6 / entries.len().max(1) as f64,
        executed as f64 / entries.len().max(1) as f64,
    );
}

#[test]
#[ignore = "замер времени, не ворота: запускать `-- --ignored --nocapture`"]
fn time_signatures_of_lua_x64_o2() {
    time_signatures(&corpus_dir().join("build").join("lua-x64-O2.exe"));
}

#[test]
#[ignore = "замер времени, не ворота: запускать `-- --ignored --nocapture`"]
fn time_signatures_of_kernel32_if_it_is_on_this_host() {
    time_signatures(std::path::Path::new(r"C:\Windows\System32\kernel32.dll"));
}

/// MEM-1a: максимумы замера `call_budgets` (корпус + все 3145 нативных x64
/// DLL System32, 2026-10-05) — компонента, вызывающих, глубина без бюджета,
/// замыкание. Пороги `call_budget` выведены из них; меняешь порог — меняй и
/// замер, а не только число.
const NORMAL_MAX: (u32, usize, u32, usize) = (2492, 31_093, 2618, 14_733);

/// MEM-1b: замер `ssa_budget` — операций Low наибольшей функции System32
/// ниже порога (`sppobjs.dll`); выше порога — только две сгенерированные
/// (`nvcuda.dll` 1,22 млн, `NlsData0009.dll` 2,41 млн). Порог `SSA_OPS_MAX`
/// выведен из памяти ядер (`call_budget`), и он обязан оставаться выше этой.
const NORMAL_SSA_OPS: usize = 388_049;

/// MEM-1a: бюджеты межпроцедурного анализа выше всего нормального — на
/// каждом образе корпуса ни один не срабатывает (ответы ворот не меняются),
/// и пороги стоят на своих местах относительно замера System32.
#[test]
fn budgets_are_above_every_normal_image() {
    use vect_db::{CALLERS_MAX, CLOSURE_MAX, DEPTH_BAND, SCC_MAX, call_graph, call_sccs};
    const {
        assert!(
            SCC_MAX >= NORMAL_MAX.0 + NORMAL_MAX.0 / 2,
            "SCC_MAX must stay well above the measure"
        )
    };
    const { assert!(CALLERS_MAX >= 4 * NORMAL_MAX.1, "CALLERS_MAX < 4 x the measure") };
    const { assert!(DEPTH_BAND >= 4 * NORMAL_MAX.2, "DEPTH_BAND < 4 x the measure") };
    const { assert!(CLOSURE_MAX >= 4 * NORMAL_MAX.3, "CLOSURE_MAX < 4 x the measure") };
    const { assert!(vect_db::SSA_OPS_MAX > NORMAL_SSA_OPS, "SSA_OPS_MAX below a System32 function") };
    for (exe, _) in corpus_pairs() {
        let file = std::fs::read(&exe).unwrap();
        let (db, img) = vect_db::open(&file).unwrap();
        let sccs = call_sccs(&db, img);
        let graph = call_graph(&db, img);
        let most_callers = graph.callers.values().map(Vec::len).max().unwrap_or(0);
        assert!(sccs.largest() <= SCC_MAX, "{}: SCC {}", exe.display(), sccs.largest());
        assert!(sccs.max_depth() < DEPTH_BAND, "{}: depth {}", exe.display(), sccs.max_depth());
        assert!(most_callers <= CALLERS_MAX, "{}: callers {most_callers}", exe.display());
        // MEM-1b: компиляторный код не исключается (правдоподобие областей).
        let regions = vect_db::region_plausibility(&db, img);
        let excluded: Vec<String> =
            regions.iter().filter(|r| r.excluded).map(|r| r.proof()).collect();
        assert!(excluded.is_empty(), "{}: {excluded:?}", exe.display());
        for &f in functions(&db, img) {
            let sig = signature(&db, img, Function::new(&db, f));
            assert!(
                !sig.diagnostics.iter().any(|d| d.message.starts_with("сигнатура: ")),
                "{} {f:#x}: a call budget fired on a normal image: {:?}",
                exe.display(),
                sig.diagnostics
            );
        }
    }
}

/// MEM-1a: транзитный конвейер (Low → SSA → кадр без мемо, которым живут
/// L1-запросы) отвечает то же, что мемо `vir_low` / `vir_ssa` / `frame`, —
/// на каждой функции корпуса.
#[test]
fn transient_matches_memo() {
    let mut checked = 0;
    for (exe, _) in corpus_pairs() {
        let file = std::fs::read(&exe).unwrap();
        let (db, img) = vect_db::open(&file).unwrap();
        for &f in functions(&db, img) {
            let what = vect_db::transient_divergence(&db, img, Function::new(&db, f));
            assert_eq!(what, None, "{} {f:#x}: transient differs from the memo", exe.display());
            checked += 1;
        }
    }
    assert!(checked > 0, "corpus/build is empty — run `cargo xtask corpus`");
}

/// Review 3c504270: a `Confirmed` return rests on proven facts alone — on
/// every function of the lua corpus (x86 and x64, `-O2` and `-Od`) its
/// proof record holds the rule, and every callee's or tail target's fact
/// it counts as proven is a `Confirmed` return of that target; the x64
/// readers' take and the x86 own `edx` facts are recomputed by analyses of
/// their own (review b936bcd4, [`common::ret_proof`]), and checked by
/// execution against changed caller inputs (review c9a9b390,
/// [`common::ret_dyn`]).
#[test]
fn a_confirmed_return_rests_on_proven_facts_on_the_lua_corpus() {
    for stem in ["lua-x86-O2", "lua-x86-Od", "lua-x64-O2", "lua-x64-Od"] {
        let exe = corpus_dir().join("build").join(format!("{stem}.exe"));
        let file = std::fs::read(&exe).unwrap();
        let (db, img) = vect_db::open(&file).unwrap();
        let bits = img.parsed(&db).bits() as u8;
        let t = common::ret_proof::check_image(&db, img, bits);
        println!(
            "{stem}: {} functions, {} Confirmed returns, {} callee facts, {} oracle checks and {} pairs of runs compared",
            t.functions, t.confirmed, t.callee_facts, t.oracle_checks, t.dynamic_pairs
        );
        println!(
            "{stem}: dynamic: {} facts, {} without a compared pair ({:.1}% covered), {} pairs/sites/callers without a verdict",
            t.dynamic_facts,
            t.uncovered.len(),
            100.0 * t.coverage(),
            t.dynamic_no_verdict
        );
        for u in &t.uncovered {
            println!("  uncovered {u}");
        }
        // The dynamic line's floor (review 0631c4c0 #6), at the numbers of
        // 2026-12-02: facts with a compared pair, of those it checks. A pair
        // without a verdict (a run that does not return, diverging paths,
        // the upper half handed past the depth, callers and sites past the
        // caps) never counts; fewer covered facts is a weaker oracle.
        // The x86 images have one fact more since functions with an unknown
        // instruction are analysed (14 and 21); as many are covered as before.
        let (covered, share) = match stem {
            "lua-x86-O2" => (5, 0.35),
            "lua-x86-Od" => (6, 0.28),
            "lua-x64-O2" => (6, 0.07),
            _ => (27, 0.10),
        };
        let have = t.dynamic_facts - t.uncovered.len();
        assert!(
            have >= covered && t.coverage() >= share,
            "{stem}: the dynamic oracle covers {have} facts ({:.1}%), the floor is {covered} ({:.0}%)",
            100.0 * t.coverage(),
            100.0 * share
        );
        assert!(t.confirmed > 0, "{stem}: no Confirmed return");
        // The dynamic oracle ran: every x64 dword claim has callers to run.
        assert!(bits == 32 || t.dynamic_pairs > 0, "{stem}: no run compared");
        assert!(t.violations.is_empty(), "{stem}: {:#?}", t.violations);
    }
}
