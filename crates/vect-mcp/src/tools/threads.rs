//! `threads` (W1): нити дампа со стеками и «где упало» — то, что GUI
//! показывает в Debug-панели, а `vectre threads` печатает. Вид и текст —
//! [`vect_image::threads`]. У PE — пусто и `not_applicable`/`not_a_dump`,
//! как у `modules`.

use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::{ErrorData as McpError, tool, tool_router};
use schemars::JsonSchema;
use serde::Serialize;
use vect_image::threads::{Threads, threads_of, threads_text};

use super::args::ImageArgs;
use crate::VectServer;
use crate::status::{Status, both_with, code};

/// Ответ `threads`.
#[derive(Serialize, JsonSchema)]
pub struct ThreadsOut {
    /// «Где упало»; `null` — в дампе нет exception stream.
    pub crash: Option<CrashOut>,
    pub threads: Vec<ThreadOut>,
    /// Почему у нити с `stop: null` нет стека.
    pub no_stack: &'static str,
    /// Раскрутка упёрлась в `table_unreadable`, а файлы модулей с диска не
    /// ищутся (офлайн, `--no-module-files`): с ними стек может пойти дальше.
    pub module_files_would_help: bool,
}

#[derive(Serialize, JsonSchema)]
pub struct CrashOut {
    pub code: u32,
    pub address: u64,
    pub thread: u32,
    /// `module+0xoffset`; `null` — вне модулей.
    pub at: Option<String>,
    /// Начало функции с адресом падения (`RUNTIME_FUNCTION`).
    pub function: Option<u64>,
}

#[derive(Serialize, JsonSchema)]
pub struct ThreadOut {
    pub tid: u32,
    /// Имя из дампа (отфильтровано; `~` в конце — изменено).
    pub name: Option<String>,
    pub crashed: bool,
    /// Почему раскрутка кончилась; `null` — стека нет.
    pub stop: Option<&'static str>,
    pub frames: Vec<FrameOut>,
    /// Регистры 32-битного мира у нити без стека (x86-дамп, WoW64):
    /// кадр 0; `null` — стек есть или регистров нет.
    pub context32: Option<Context32Out>,
}

/// Регистры 32-битной нити.
#[derive(Serialize, JsonSchema)]
pub struct Context32Out {
    pub eip: u32,
    /// `module+0xoffset` EIP; `null` — вне модулей.
    pub at: Option<String>,
    pub eax: u32,
    pub ecx: u32,
    pub edx: u32,
    pub ebx: u32,
    pub esp: u32,
    pub ebp: u32,
    pub esi: u32,
    pub edi: u32,
    pub eflags: u32,
    /// `recorded` (запись дампа; у упавшей нити — момент падения),
    /// `wow64_cpu_area` / `wow64_frame` (что сохранил `wow64cpu`; момент
    /// записи дампа).
    pub source: &'static str,
}

#[derive(Serialize, JsonSchema)]
pub struct FrameOut {
    pub rip: u64,
    pub rsp: u64,
    pub at: Option<String>,
    pub function: Option<u64>,
    /// `context`, `unwound`, `leaf_return`, `frame_pointer_chain` (x86),
    /// `stack_height` (x86), `scanned_return_address`.
    pub how: &'static str,
    /// Кадр — догадка (цепочка EBP x86, высота стека x86 или скан стека), не таблица и не
    /// контекст нити: между двумя такими кадрами может не хватать
    /// функции без указателя кадра.
    pub heuristic: bool,
    /// Имя из PDB модуля со смещением (`RtlUserThreadStart+0x21`); `null`
    /// — PDB модуля нет.
    pub symbol: Option<String>,
}

fn out(t: &Threads) -> ThreadsOut {
    ThreadsOut {
        crash: t.crash.as_ref().map(|c| CrashOut {
            code: c.code,
            address: c.address,
            thread: c.thread,
            at: c.at.clone(),
            function: c.function,
        }),
        threads: t
            .threads
            .iter()
            .map(|th| ThreadOut {
                tid: th.tid,
                name: th.name.as_ref().map(|n| n.display()),
                crashed: th.crashed,
                stop: th.stop,
                frames: th
                    .frames
                    .iter()
                    .map(|f| FrameOut {
                        rip: f.rip,
                        rsp: f.rsp,
                        at: f.at.clone(),
                        function: f.function,
                        how: f.how,
                        heuristic: f.heuristic,
                        symbol: f.symbol.clone(),
                    })
                    .collect(),
                context32: th.context32.as_ref().map(|c| Context32Out {
                    eip: c.eip,
                    at: c.at.clone(),
                    eax: c.regs[0],
                    ecx: c.regs[1],
                    edx: c.regs[2],
                    ebx: c.regs[3],
                    esp: c.regs[4],
                    ebp: c.regs[5],
                    esi: c.regs[6],
                    edi: c.regs[7],
                    eflags: c.eflags,
                    source: c.source,
                }),
            })
            .collect(),
        no_stack: t.no_stack,
        module_files_would_help: t.module_files_would_help,
    }
}

#[tool_router(router = threads_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "threads",
        description = "Нити дампа со стеками (модуль+смещение, имя из PDB модуля, начало функции, как получен кадр, почему раскрутка кончилась) и «где упало»: код и адрес исключения, нить, модуль и функция. У 32-битного процесса стек — по проверенной цепочке EBP (`frame_pointer_chain`) и по высоте стека из кода вызванных функций (`stack_height`), оба с `heuristic: true`, без кадров — `context32`: регистры и кадр 0. Тот же вид, что Debug-панель GUI и `vectre threads`. У PE — пусто и `status` `not_applicable`/`not_a_dump` (не ошибка). Подробно — `vectre://help/threads`.",
        output_schema = schema_for_type::<ThreadsOut>()
    )]
    async fn threads(
        &self,
        Parameters(ImageArgs { image }): Parameters<ImageArgs>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let Some(meta) = slot.image().dump_meta() else {
            let empty = ThreadsOut {
                crash: None,
                threads: Vec::new(),
                no_stack: "not a dump",
                module_files_would_help: false,
            };
            let text = format!(
                "{} is a PE file, not a minidump: threads belong to a captured process",
                slot.path
            );
            let status = Status::not_applicable(code::NOT_A_DUMP, text.clone());
            return both_with(format!("{text}\n"), &empty, &status);
        };
        let t = threads_of(meta, slot.image().bits());
        both_with(format!("{}: {}", slot.path, threads_text(&t)), &out(&t), &Status::ok())
    }
}
