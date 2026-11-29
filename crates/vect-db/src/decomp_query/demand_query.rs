//! Спрос на целый возврат функции (x86 и x64) — по точкам вызова вызывающих, без
//! их сигнатур: ограниченный обход вверх по графу вызывающих.

use std::collections::VecDeque;

use vect_decomp::signature::{CallerSite, Demand, HighHalf, ReadWidth};
use vect_ir::ImageHashSet;

use super::signature_query::{call_facts, sites_for};
use crate::call_budget::CALLERS_MAX;
use crate::calls_query::{call_graph, jump_callers};
use crate::plausibility::excluded_region;
use crate::queries::Function;
use crate::{Db, ImageInput};

/// Сколько функций обход [`ret_demand`] посещает, не больше: цепочка
/// отдающих результат дальше длиннее — `Unknown` (решают свои признаки).
pub(crate) const DEMAND_VISITS_MAX: usize = 64;

/// Нужен ли кому-нибудь целый возврат `f` ([`Demand`]).
///
/// Обход вверх от `f` по тем, кто отдаёт результат дальше: вызывающий,
/// чей `eax` вызова уходит в его собственный выход (`CallerSite::ret_lo`
/// = `Forwarded`), и переходящий на вход прямым `jmp` (хвост отдаёт
/// результат как есть) — нужен ровно настолько, насколько нужен его
/// собственный возврат. По всем посещённым:
///
/// - `Read` — какой-то вызывающий читает `eax` вызова операцией
///   ([`HighHalf::Read`]).
/// - `Unknown` — вызывающих не видно целиком: их нет вовсе (вход образа,
///   вызов только по указателю), функция экспортирована или её адрес взят
///   (`push offset f`, указатель в данных — `lua_CFunction` в таблице),
///   вызывающих больше [`CALLERS_MAX`], вызывающий в исключённой области или
///   без точки вызова (SSA не построилась), или обход вышел за
///   [`DEMAND_VISITS_MAX`].
/// - `Unused` — иначе: все вызывающие известны, и ни один результат не
///   читает.
///
/// **Допущение «все вызывающие известны».** Граф вызовов — прямые `call` и
/// `jmp` найденного кода (`functions`). `Unused` требует хотя бы одного
/// известного вызывающего (или перехода) и ни одного признака вызова мимо
/// графа: ни взятого адреса (значение в коде, указатель в данных, экспорт,
/// точка входа, семя таблиц загрузчика и указателей), ни вызывающего в
/// исключённой области или без SSA. Не видно и потому не учтено: прямой
/// `call f` из кода, который обнаружение не нашло, и косвенный вызов по
/// адресу, который образ не хранит готовым (вычисленный `база + смещение`,
/// RVA в таблице, разобранной не как указатели). Такой вызывающий, читающий
/// `eax`/`rax`, увидел бы `void` — на x86 и на x64 одинаково.
///
/// **Без сигнатур — и это рулинг**, как у `signature` (читаются только
/// `call_facts` вызывающих: их SSA и кадр, L1): спрос не зависит ни от
/// одной сигнатуры, поэтому новых циклов в неподвижной точке сигнатур нет.
/// **И без рекурсии запросов**: цепочка отдающих дальше — обход с
/// посещёнными внутри одного запроса, а не запрос на каждого вызывающего
/// (враждебный образ с цепочкой в десятки тысяч функций переполнял стек,
/// `hostile_gate`).
///
/// Последствие для сигнатуры (`exit_paths::infer_return`): `Read` —
/// возврат целый и подтверждён; `Unused` — `void`; `Unknown` — решают
/// собственные признаки, где результат `void`-вызываемого у выхода — не
/// признак. Так у функции с целым возвратом каждый лист `eax` у выхода —
/// своя операция, целый или неизвестный вызываемый: отдающий `g()` дальше
/// нужен — значит, нужен и `g`.
#[salsa::tracked]
pub(crate) fn ret_demand<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Demand {
    walk(db, img, f, |site| site.ret_lo, |_, _, _| false)
}

/// x64: нужен ли кому-нибудь вещественный возврат `f` — тот же обход по
/// `xmm0` вызова (`CallerSite::ret_xmm`): читающий или передающий его
/// прямо в следующий вызов первым вещественным аргументом — `Read`,
/// отдающий в свой выход — нужен настолько, насколько нужен его возврат.
/// Спрос [`ret_demand`] — о `rax`, о `xmm0` он не говорит.
///
/// Отдающий `xmm0` дальше, чей целый возврат читают (`ret_demand` — `Read`),
/// возвращает целое, а не `double`: `xmm0` у его выхода — остаток, и спроса
/// он не несёт. Обратного правила нет: [`ret_demand`] этого запроса не
/// спрашивает — циклу между ними не из чего взяться.
#[salsa::tracked]
pub(crate) fn float_demand<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Demand {
    walk(
        db,
        img,
        f,
        |site| site.ret_xmm,
        |db, img, entry| *ret_demand(db, img, Function::new(db, entry)) == Demand::Read,
    )
}

/// x64: what the readers of `f`'s integer return take of `rax`
/// ([`ReadWidth`]): the walk of [`ret_demand`] up through the callers
/// handing the result on (`return f(x)`, a tail onto the entry), by every
/// reading site's width — one taking all of `rax`
/// ([`CallerSite::ret_full`]) decides `Full`, a reader of the low dword
/// alone ([`CallerSite::ret_dword`]) makes `Dword`, one whose take no
/// operation shows `Unproven`. What the walk does not see (a caller past
/// [`CALLERS_MAX`] or in an excluded region, a forwarder whose address is
/// taken, the visits past [`DEMAND_VISITS_MAX`]) may read all of `rax`:
/// `Unproven` ([`width_walk`]) — a missing reader proves no width. No
/// signature is read, as for the demand.
#[salsa::tracked]
pub(crate) fn read_width<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> ReadWidth {
    let graph = call_graph(db, img);
    let jumps = jump_callers(db, img);
    width_walk(
        f.entry(db),
        |entry| graph.callers.get(&entry).map_or(&[][..], Vec::as_slice),
        |entry| jumps.get(&entry).map_or(&[][..], Vec::as_slice),
        |caller| excluded_region(db, img, caller).is_some(),
        |caller, entry| {
            let facts = call_facts(db, img, Function::new(db, caller));
            sites_for(&facts.sites, entry).map(|s| (s.ret_lo, s.ret_full, s.ret_dword)).collect()
        },
        |entry| address_taken(db, img, entry),
    )
}

/// [`read_width`] over what the base says: the direct `callers` of a
/// function, those `jumpers` onto its entry, which caller lies in an
/// `excluded` region, a caller's `sites` for a callee (`ret_lo`, `ret_full`,
/// `ret_dword`), and which forwarder's address is `taken` (its callers not
/// all seen). The walk cut short by [`DEMAND_VISITS_MAX`] is `Unproven` (a
/// `Full` seen decides before): it visits the callers of address-taken
/// forwarders [`ret_demand`] skips, so it may run out of visits before a
/// reader `ret_demand` found within them — `None` there let the own eight
/// bytes be confirmed past a reader of the low dword alone, and `Dword`
/// four bytes past a reader of all of `rax` not visited.
fn width_walk<'g>(
    f: u64,
    callers: impl Fn(u64) -> &'g [u64],
    jumpers: impl Fn(u64) -> &'g [u64],
    excluded: impl Fn(u64) -> bool,
    sites: impl Fn(u64, u64) -> Vec<(HighHalf, bool, bool)>,
    taken: impl Fn(u64) -> bool,
) -> ReadWidth {
    let mut width = ReadWidth::None;
    let mut seen: ImageHashSet<u64> = ImageHashSet::default();
    let mut work: VecDeque<u64> = VecDeque::from([f]);
    while let Some(entry) = work.pop_front() {
        if !seen.insert(entry) {
            continue;
        }
        if seen.len() > DEMAND_VISITS_MAX {
            return ReadWidth::Unproven;
        }
        if taken(entry) {
            width = width.max(ReadWidth::Unproven);
        }
        let of = callers(entry);
        if of.len() > CALLERS_MAX {
            width = width.max(ReadWidth::Unproven);
            continue;
        }
        for &caller in of {
            if excluded(caller) {
                width = width.max(ReadWidth::Unproven);
                continue;
            }
            for (ret_lo, ret_full, ret_dword) in sites(caller, entry) {
                match ret_lo {
                    HighHalf::Read if ret_full => return ReadWidth::Full,
                    HighHalf::Read if ret_dword => width = width.max(ReadWidth::Dword),
                    HighHalf::Read => width = width.max(ReadWidth::Unproven),
                    HighHalf::Forwarded => work.push_back(caller),
                    HighHalf::Unused => {}
                }
            }
        }
        for &from in jumpers(entry) {
            if excluded(from) {
                width = width.max(ReadWidth::Unproven);
            } else {
                work.push_back(from);
            }
        }
    }
    width
}

/// Обход [`ret_demand`] по слоту, который `pick` берёт у точки вызова;
/// отдающий дальше, о котором `returns_other` (кроме самой `f`), спроса не
/// несёт.
fn walk(
    db: &dyn Db,
    img: ImageInput,
    f: Function<'_>,
    pick: fn(&CallerSite) -> HighHalf,
    returns_other: fn(&dyn Db, ImageInput, u64) -> bool,
) -> Demand {
    let graph = call_graph(db, img);
    let jumps = jump_callers(db, img);
    let mut demand = Demand::Unused;
    let mut seen: ImageHashSet<u64> = ImageHashSet::default();
    let mut work: VecDeque<u64> = VecDeque::from([f.entry(db)]);
    while let Some(entry) = work.pop_front() {
        if !seen.insert(entry) {
            continue;
        }
        if seen.len() > DEMAND_VISITS_MAX {
            return Demand::Unknown;
        }
        if entry != f.entry(db) && returns_other(db, img, entry) {
            continue;
        }
        if address_taken(db, img, entry) {
            demand = Demand::Unknown;
            continue;
        }
        let callers = graph.callers.get(&entry).map_or(&[][..], Vec::as_slice);
        let jumpers = jumps.get(&entry).map_or(&[][..], Vec::as_slice);
        if (callers.is_empty() && jumpers.is_empty()) || callers.len() > CALLERS_MAX {
            demand = Demand::Unknown;
            continue;
        }
        for &caller in callers {
            if excluded_region(db, img, caller).is_some() {
                demand = Demand::Unknown;
                continue;
            }
            let facts = call_facts(db, img, Function::new(db, caller));
            let mut sited = false;
            for site in sites_for(&facts.sites, entry) {
                sited = true;
                match pick(&site) {
                    HighHalf::Read => return Demand::Read,
                    HighHalf::Forwarded => work.push_back(caller),
                    HighHalf::Unused => {}
                }
            }
            // A caller without a site for `entry` (its SSA refused) gives
            // no evidence: not knowing is not unused.
            if !sited {
                demand = Demand::Unknown;
            }
        }
        // A jump onto `entry` hands its result on as is, like `return f()`.
        for &from in jumpers {
            if excluded_region(db, img, from).is_some() {
                demand = Demand::Unknown;
            } else {
                work.push_back(from);
            }
        }
    }
    demand
}

/// Whether the call sites of `f` are every call of it
/// (`ReturnHints::callers_complete`): the checks [`walk`] makes of `f`
/// itself — its address not taken ([`address_taken`]), known callers, no
/// more than [`CALLERS_MAX`], none in an excluded region, each with a site
/// for `f` — and nobody jumping onto its entry: a jump hands the result on
/// to callers this answer does not look at, and is no site. [`ret_demand`]
/// gives no `Read` for a function whose address is taken or whose callers
/// pass the cap; the checks are repeated so the flag means what it says
/// whatever the demand.
pub(crate) fn callers_complete(db: &dyn Db, img: ImageInput, entry: u64) -> bool {
    let callers = call_graph(db, img).callers.get(&entry).map_or(&[][..], Vec::as_slice);
    let jumpers = jump_callers(db, img).get(&entry).map_or(0, Vec::len);
    complete_set(
        callers,
        jumpers,
        || address_taken(db, img, entry),
        |caller| excluded_region(db, img, caller).is_some(),
        |caller| {
            sites_for(&call_facts(db, img, Function::new(db, caller)).sites, entry).next().is_some()
        },
    )
}

/// [`callers_complete`] over what the base says of `f`: its direct
/// `callers`, how many jump onto it, whether its address is `taken`, which
/// caller lies in an `excluded` region and which has a site for `f`
/// (`sited`).
fn complete_set(
    callers: &[u64],
    jumpers: usize,
    taken: impl FnOnce() -> bool,
    excluded: impl Fn(u64) -> bool,
    sited: impl Fn(u64) -> bool,
) -> bool {
    complete_counts(callers.len(), jumpers)
        && !taken()
        && callers.iter().all(|&caller| !excluded(caller) && sited(caller))
}

/// [`callers_complete`] by the counts alone: some caller, no more than
/// [`CALLERS_MAX`] (the signature reads the first so many), no jumper.
fn complete_counts(callers: usize, jumpers: usize) -> bool {
    (1..=CALLERS_MAX).contains(&callers) && jumpers == 0
}

/// Адрес функции взят: значение в коде (`push offset f`, `mov eax, f`),
/// указатель в данных или экспорт — её зовут и мимо графа вызовов. Так же
/// точка входа образа и любое семя таблиц загрузчика и указателей
/// (`Image::seed_entries`: TLS-callback, GuardCF, обработчики и фильтры
/// SEH, слоты таблиц указателей) — их зовёт ОС или код по таблице: точка
/// входа, которая зовёт сама себя, иначе имела бы одного известного
/// вызывающего — себя, отдающего результат дальше, — и `Unused`.
fn address_taken(db: &dyn Db, img: ImageInput, entry: u64) -> bool {
    let image = img.parsed(db);
    // Семена — по возрастанию адреса, без повторов (`merge_seeds`).
    let seeded = image.seed_entries().binary_search_by_key(&entry, |s| s.addr).is_ok();
    image.entry_point() == Some(entry)
        || seeded
        || !crate::data_refs(db, img).to(entry).is_empty()
        || !crate::data_pointer_refs(db, img).to(entry).is_empty()
        || crate::export_names(db, img).contains_key(&entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn a_width_walk_cut_short_is_no_none() {
        // review a84fc72a #7: `f` <- forwarder `a` (its address taken, so
        // `ret_demand` skips its callers) with callers `p1..` handing the
        // result on to nobody, and `f` <- a chain `c1..c40` of forwarders,
        // the last read by `r` taking the low dword. `ret_demand` reaches
        // `r` (`Read`); this walk visits `p1..` first and runs out of
        // visits: `None` let `f`'s own eight bytes be `Confirmed`.
        let (f, a, r) = (1u64, 2u64, 3u64);
        let ps: Vec<u64> = (100..100 + DEMAND_VISITS_MAX as u64 + 6).collect();
        let cs: Vec<u64> = (1000..1040).collect();
        let mut callers: HashMap<u64, Vec<u64>> = HashMap::new();
        callers.insert(f, vec![a, cs[0]]);
        callers.insert(a, ps.clone());
        for w in cs.windows(2) {
            callers.insert(w[0], vec![w[1]]);
        }
        callers.insert(*cs.last().unwrap(), vec![r]);
        // `reads`: what `r` takes — all of `rax` (`Full`), the low dword
        // (`Dword`) or nothing seen (`Unproven`); `taken`: `a`'s address
        // is taken.
        let walk = |callers: &HashMap<u64, Vec<u64>>, reads: ReadWidth, taken: bool| {
            width_walk(
                f,
                |e| callers.get(&e).map_or(&[][..], Vec::as_slice),
                |_| &[][..],
                |_| false,
                |caller, _| {
                    let lo = if caller == r { HighHalf::Read } else { HighHalf::Forwarded };
                    let at_r = caller == r;
                    vec![(lo, at_r && reads == ReadWidth::Full, at_r && reads == ReadWidth::Dword)]
                },
                |e| taken && e == a,
            )
        };
        // Cut short, the walk proves no width (was `Dword`: four bytes past
        // a reader of all of `rax` not visited).
        assert_eq!(walk(&callers, ReadWidth::Dword, true), ReadWidth::Unproven);
        // Within the visits, the reader decides as it reads.
        callers.insert(a, Vec::new());
        assert_eq!(walk(&callers, ReadWidth::Dword, false), ReadWidth::Dword);
        assert_eq!(walk(&callers, ReadWidth::Full, false), ReadWidth::Full);
        // A reader whose take no operation shows, or a forwarder whose
        // address is taken (callers not seen): no width proven.
        assert_eq!(walk(&callers, ReadWidth::Unproven, false), ReadWidth::Unproven);
        assert_eq!(walk(&callers, ReadWidth::Dword, true), ReadWidth::Unproven);
        assert_eq!(walk(&callers, ReadWidth::Full, true), ReadWidth::Full);
        callers.insert(*cs.last().unwrap(), Vec::new());
        assert_eq!(walk(&callers, ReadWidth::Full, false), ReadWidth::None);
    }

    #[test]
    fn callers_past_the_cap_or_a_jumper_are_no_complete_set() {
        assert!(complete_counts(1, 0));
        assert!(complete_counts(CALLERS_MAX, 0));
        assert!(!complete_counts(CALLERS_MAX + 1, 0));
        assert!(!complete_counts(0, 0));
        assert!(!complete_counts(1, 1));
    }

    #[test]
    fn a_caller_excluded_unsited_or_an_address_taken_is_no_complete_set() {
        let callers = [0x10, 0x20];
        let none = |_: u64| false;
        let all = |_: u64| true;
        assert!(complete_set(&callers, 0, || false, none, all));
        // A caller in an excluded region: its read is evidence nobody
        // looked at.
        assert!(!complete_set(&callers, 0, || false, |c| c == 0x20, all));
        // A caller without a site (its SSA refused).
        assert!(!complete_set(&callers, 0, || false, none, |c| c != 0x10));
        // The address taken: callers past the graph.
        assert!(!complete_set(&callers, 0, || true, none, all));
        assert!(!complete_set(&callers, 1, || false, none, all));
    }
}
