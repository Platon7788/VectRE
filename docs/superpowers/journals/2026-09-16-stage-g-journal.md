# Журнал стадии G — деобф: MBA, opaque, unflatten, VM корпуса

Спек: `docs/superpowers/specs/2026-09-16-stage-g-deobf-design.md`.
План: `docs/superpowers/plans/2026-09-16-stage-g-deobf.md`.
Ветка: `stage-g-deobf`, в основном чекауте. База: 4727539 (D в master).

Цель G: пробить корпус ловушек в том же конвейере High → C. GUI нет.
remu64 не править. leftover High 11 / named 2″ 4 не расширять.

## Задачи

### Задача 1 — крейт `vect-deobf` + MBA-пакет + вызов из `high`

Новый крейт `vect-deobf` (salsa нет, rayon нет, remu64 нет). `deobf(&mut HighFunc,
&SsaFunc, Option<&dyn CodeSource>, &mut Meter) -> Vec<Diagnostic>`. Opaque /
unflatten / vm — no-op. `high()` после `simplify` зовёт `deobf` с `PageSource`.

MBA (спек §4), без переноса B2 `mba` / `mul-pow2` из `high_simplify`:

- `mba-add-andor`: `(x&y)+(x|y) → x+y` (+ коммутации And/Or/Add)
- `mba-xor-orand`: `(x|y)-(x&y) → x^y` (+ коммутации And/Or)
- `mba-neg`: `~x+1` / `1+~x` → `IntNegate(x)`

Смотрит сквозь единственный не-φ Assign, чтобы деревья High с временными
Var тоже сворачивались. `Meter::spend_egraph` — размер арены. Исчерпание —
`BudgetExhausted`, уже сделанное не откатывается.

TDD: RED `mba_and_or_folds_to_add_and_matches_ssa`. GREEN — 5 тестов
`vect-deobf`: and-or, xor-orand, neg, коммутация And, саботаж
`(x&y)+(x|y)→x` расходится с SSA. leftover High списки не трогали.
`leftover_sf` зелёный.

Ворота: `cargo fmt --all --check`, `clippy --workspace --all-targets -D
warnings`, `cargo test -p vect-deobf` (5 ok), `cargo test -p vect-decomp`
(в т.ч. leftover_sf). `high_gate` не гоняли: MBA-тождества на корпусе
конструкторов маловероятны; список leftover не меняли.

Отклонение от egg: пакет — структурный matcher, не второй `HighLang`.
B2 e-graph в `high_simplify` не трогали; Or там всё равно `Other`.

