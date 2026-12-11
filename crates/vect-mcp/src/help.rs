//! Справка по инструментам (MCP-2, дизайн §4.2): описание инструмента в
//! `tools/list` — не длиннее [`MAX_DESCRIPTION`] символов (клиенты кладут
//! весь список в контекст модели); полный текст, аргументы и поля ответа —
//! ресурс `vectre://help/<tool>` ([`PREFIX`]).

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::model::ResourceTemplate;
use serde_json::Value;

/// Схема ресурса справки.
pub const PREFIX: &str = "vectre://help/";

/// Предел описания инструмента в `tools/list` (символов).
pub const MAX_DESCRIPTION: usize = 600;

/// Полные тексты инструментов, чьё описание в `tools/list` сокращено.
const LONG: &[(&str, &str)] = &[
    (
        "gui_context",
        "Где сейчас пользователь VectRE GUI: текущая вкладка (образ — имя файла, `Engine.dll`), \
         выбранная функция, курсор и выделение листинга, все вкладки с ходом анализа, открытый \
         проект, за кем из агентов он следует.\n\
         Зови первым, чтобы узнать, на что смотрит пользователь: `current.image` и \
         `current.function.addr` годятся в аргументы остальных инструментов (`decompile`, \
         `xrefs`, …). Ждать, пока пользователь перейдёт (длинный опрос вместо уведомлений): \
         передать `since` = `view_version` из прошлого ответа — ответ придёт, как только \
         пользователь сменит вкладку, функцию, курсор или выделение, или по `timeout_ms` (по \
         умолчанию 10 000, не больше 30 000) с `changed: false`; повторять в цикле. \
         `watch: \"any\"` (с `since` = `version`) будит и на любую другую перемену (вкладки, ход \
         анализа, имена). `changes_since` = `next_seq` прошлого ответа — изменения (кто что \
         переименовал, прокомментировал, открыл) в поле `changes`; с `since` ответ приходит и на \
         новое изменение. `following` — агенты, за которыми пользователь сейчас следует. Ничего \
         не меняет.",
    ),
    (
        "gui_goto",
        "Предложить пользователю адрес. Вид пользователя (вкладка, прокрутка, выделение) по \
         умолчанию НЕ двигается: у строки листинга появляется твоя метка, на вкладке — бейдж, \
         всплывает «Агент <ты> предлагает: <функция> — Перейти / Следовать»; одно предложение на \
         тебя и вкладку (новое заменяет прежнее). Вид переходит сам (как Ctrl+G), только если \
         пользователь включил «Следовать за агентом» для тебя. Ответ: `delivered` — `suggested` \
         или `moved`, `following`, образ и путь, адрес, функция адреса (`null` вне кода). Адрес \
         вне образа — isError `<addr> is not in <path>`; вкладку закрыли — ошибка `no such image: \
         … (closed in the GUI)`. Файл и проект не меняются.",
    ),
    (
        "emulate",
        "Выполнить одну функцию открытого PE (x86/x64) в эмуляторе rdex и вернуть итог: регистр возврата (EAX/RAX), превью буферов-аргументов (`out:N` — выходной буфер) и отчёт о прогоне в `outcome.diagnostics`: причина и место остановки, израсходованные лимиты, вызовы API с моделями ответа, записи в память, исключения, покрытие. Ничего не трогает на хосте: ни сети, ни файлов, ни нативного исполнения; проект не меняется. Подтверждение человека не нужно (решение владельца 2026-12-10).\n\nБюджет выбирай сам. Начни с умолчаний (1 000 000 инструкций, 5 000 мс, 1 024 вызова API, 512 МиБ памяти гостя) или меньше для коротких функций. Остановка по лимиту — `status` `budget_exhausted`, и в `diagnostics` видно, какой лимит кончился: повтори с этим лимитом в 4–10 раз больше. Потолки: 10 000 000 инструкций, 120 000 мс, 100 000 вызовов API; память гостя — не больше 512 МиБ. Выход за потолок — отказ, не урезание. Цикл без конца (тот же адрес, покрытие не растёт) бюджетом не лечится — ищи условие выхода или другой вход.\n\nОстановка без возврата: сначала читай строки `diagnosis.*` — `diagnosis.summary` говорит причину фразой, каждая `diagnosis.hint` — одно изменение для следующего прогона. Адрес вида `0x5eedNN..` — метка незаданного значения: регистр или слово стека, которые ты не задал (`diagnosis.slot`, `diagnosis.argument`). Чтение через незаданный ECX у PE32 (`abi=thiscall`) — метод C++ без объекта: повтори с `abi` `thiscall` и первым аргументом `out` на 4096 байт. `pass_pointer_argument=N` — функция разыменует аргумент N: передай буфер. `outside_image` с `process_context` — код или данные другого модуля процесса, которых в прогоне одного PE нет.\n\nСоглашение: у PE32 без `abi` функция, что сама снимает аргументы (`ret N`), идёт как `stdcall`, иначе `cdecl`; `fastcall`/`thiscall` — укажи сам. У PE32+ всегда `win64`. Аргументы: `word` (число), `hex`/`text`/`utf16` (буфер в памяти гостя, в регистр — его адрес), `out` (обнулённый буфер на N байт). Дамп и сырой регион не запускаются.",
    ),
    (
        "threads",
        "Нити дампа со стеками (модуль+смещение, начало функции, как получен кадр, почему раскрутка кончилась) и «где упало»: код и адрес исключения, нить, модуль и функция. У 32-битного процесса (x86-дамп, WoW64) стек идёт по проверенной цепочке EBP: такие кадры — `how` `frame_pointer_chain`; где EBP не годится, вызывающий находится по высоте стека, которую код вызванной функции держит до своего `ret` (`stack_height`, функции без указателя кадра и `/O2`). Оба вида — `heuristic: true` (догадка: функция между двумя показанными может пропуститься, ложных кадров на проверочных сборках нет); первый кадр нити, стоящей на `ret`, — `leaf_return` (доказан). Раскрутка x86 кончается и названными причинами `frame_pointer_invalid` (EBP не похож на указатель кадра) и `not_after_a_call` (адрес возврата не после `call`). Нить, у которой раскрутка не дала кадров, получает `context32` — регистры и кадр 0 (EIP с модулем) и откуда они (`recorded` — запись дампа, `wow64_cpu_area`/`wow64_frame` — что сохранил `wow64cpu`). У кадра `symbol` — имя из PDB модуля со смещением (`RtlUserThreadStart+0x21`), если PDB модуля найден или скачан. Тот же вид, что Debug-панель GUI и `vectre threads`. У PE — пусто и `status` `not_applicable`/`not_a_dump` (не ошибка).",
    ),
];

/// Шаблон ресурса справки.
#[must_use]
pub fn template() -> ResourceTemplate {
    ResourceTemplate::new(format!("{PREFIX}{{tool}}"), "help")
        .with_description(
            "Справка по инструменту: полное описание (в `tools/list` — не длиннее 600 символов), \
             аргументы и поля ответа с пояснениями",
        )
        .with_mime_type("text/plain")
}

/// Свойства схемы с описаниями: `  имя — описание`.
fn fields(out: &mut String, title: &str, schema: &serde_json::Map<String, Value>) {
    let Some(props) = schema.get("properties").and_then(Value::as_object) else { return };
    if props.is_empty() {
        return;
    }
    let required: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|r| r.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    out.push_str(title);
    out.push('\n');
    for (name, p) in props {
        let desc = p.get("description").and_then(Value::as_str).unwrap_or("");
        let star = if required.contains(&name.as_str()) { " (required)" } else { "" };
        out.push_str(&format!("  {name}{star} — {}\n", desc.replace('\n', " ")));
    }
}

/// Текст справки `tool`; `None` — такого инструмента нет.
#[must_use]
pub fn text<S>(router: &ToolRouter<S>, tool: &str) -> Option<String>
where
    S: Send + Sync + 'static,
{
    let t = router.map.get(tool)?;
    let long = LONG.iter().find(|(n, _)| *n == tool).map(|(_, l)| (*l).to_owned());
    let mut out = format!(
        "{tool}\n\n{}\n\n",
        long.unwrap_or_else(|| { t.attr.description.as_deref().unwrap_or_default().to_owned() })
    );
    fields(&mut out, "Arguments:", &t.attr.input_schema);
    if let Some(o) = &t.attr.output_schema {
        fields(&mut out, "Answer fields (structuredContent):", o);
    }
    Some(out)
}

/// Инструменты со справкой длиннее описания (для проверки документации).
#[must_use]
pub fn long_tools() -> Vec<&'static str> {
    LONG.iter().map(|(n, _)| *n).collect()
}
