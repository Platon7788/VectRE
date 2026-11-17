//! Спрос на целый возврат функции (x86) — по точкам вызова вызывающих, без
//! их сигнатур: ограниченный обход вверх по графу вызывающих.

use std::collections::VecDeque;

use vect_decomp::signature::{Demand, HighHalf};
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
                match site.ret_lo {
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

/// Адрес функции взят: значение в коде (`push offset f`, `mov eax, f`),
/// указатель в данных или экспорт — её зовут и мимо графа вызовов.
fn address_taken(db: &dyn Db, img: ImageInput, entry: u64) -> bool {
    !crate::data_refs(db, img).to(entry).is_empty()
        || !crate::data_pointer_refs(db, img).to(entry).is_empty()
        || crate::export_names(db, img).contains_key(&entry)
}
