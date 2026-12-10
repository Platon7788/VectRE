//! Нити дампа и «где упало» одним видом для MCP (`threads`) и CLI
//! (`vectre threads`); GUI показывает то же в Debug-панели. Данные —
//! [`DumpMeta`] (стеки rdex `thread_stacks_all_with`, `crash_summary`),
//! вид — модуль+смещение, начало функции по `RUNTIME_FUNCTION`, как кадр
//! получен и почему раскрутка кончилась. Имена из дампа (нити, модули)
//! проходят [`GuestText`].

use std::fmt::Write as _;

use rdex::facts::{Frame, FrameKind, WalkStop};

use super::DumpMeta;
use crate::GuestText;

/// «Где упало».
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crash {
    pub code: u32,
    pub address: u64,
    pub thread: u32,
    /// `module+0xoffset` адреса падения; `None` — вне модулей.
    pub at: Option<String>,
    /// Начало функции с адресом падения (`RUNTIME_FUNCTION`).
    pub function: Option<u64>,
}

/// Нить и её стек.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Thread {
    pub tid: u32,
    pub name: Option<GuestText>,
    /// Нить упала.
    pub crashed: bool,
    pub frames: Vec<FrameView>,
    /// Почему раскрутка остановилась; `None` — стека нет (раскрутка
    /// отказалась или контекста нет).
    pub stop: Option<&'static str>,
}

/// Кадр стека.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameView {
    pub rip: u64,
    pub rsp: u64,
    /// `module+0xoffset`; `None` — код вне модулей.
    pub at: Option<String>,
    pub function: Option<u64>,
    /// `context`, `unwound`, `leaf_return`, `scanned_return_address`.
    pub how: &'static str,
}

/// Нити дампа и падение.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Threads {
    pub crash: Option<Crash>,
    pub threads: Vec<Thread>,
    /// Почему у нити без стека его нет: rdex раскручивает только x64.
    pub no_stack: &'static str,
    /// Раскрутка упёрлась в нечитаемую `.pdata` модуля, а файлы модулей с
    /// диска не разрешены: с ними стек может пойти дальше.
    pub module_files_would_help: bool,
}

/// Вид нитей `meta` дампа разрядности `bits`: каждая нить списка дампа, со
/// стеком, если он есть.
pub fn threads_of(meta: &DumpMeta, bits: u32) -> Threads {
    let crash = meta.crash_summary.as_ref().map(|c| Crash {
        code: c.record.code,
        address: c.record.address,
        thread: c.thread_id,
        at: c.faulting_module.as_ref().map(|m| hit(&m.name, m.offset)),
        function: c.faulting_function.map(|(begin, _)| begin),
    });
    let crashed = crash.as_ref().map(|c| c.thread);
    let threads: Vec<Thread> = meta
        .thread_ids
        .iter()
        .map(|&tid| {
            let stack = meta.call_stacks.iter().find(|(t, _)| *t == tid).map(|(_, f)| f);
            Thread {
                tid,
                name: meta
                    .thread_names
                    .iter()
                    .find(|(t, _)| *t == tid)
                    .map(|(_, n)| GuestText::line(n)),
                crashed: crashed == Some(tid),
                frames: stack.map(|f| f.iter().map(frame).collect()).unwrap_or_default(),
                stop: stack.map(|f| f.last().and_then(|l| l.stop.as_ref()).map_or("none", stop)),
            }
        })
        .collect();
    let no_stack = if bits == 32 {
        "rdex walks x64 stacks only"
    } else {
        "no stack was recorded for this thread"
    };
    let module_files_would_help =
        !meta.module_files && threads.iter().any(|t: &Thread| t.stop == Some("table_unreadable"));
    Threads { crash, threads, no_stack, module_files_would_help }
}

/// Текст, как его печатают `vectre threads` и MCP `threads`.
pub fn threads_text(t: &Threads) -> String {
    let mut s = String::new();
    match &t.crash {
        Some(c) => {
            let _ = write!(s, "crash: code {:#010x} at {:#x}", c.code, c.address);
            if let Some(at) = &c.at {
                let _ = write!(s, " ({at})");
            }
            if let Some(f) = c.function {
                let _ = write!(s, " in function {f:#x}");
            }
            let _ = writeln!(s, " on thread {}", c.thread);
        }
        None => s.push_str("crash: none (no exception stream)\n"),
    }
    let _ = writeln!(s, "{} threads", t.threads.len());
    if t.module_files_would_help {
        s.push_str(
            "note: walks that end at table_unreadable may go further with module files from disk (off; CLI and vectre-mcp: --module-files; GUI: the tab menu «Look for module files and reopen»)\n",
        );
    }
    for th in &t.threads {
        let _ = write!(s, "thread {}", th.tid);
        if let Some(n) = &th.name {
            let _ = write!(s, " \"{}\"", n.display());
        }
        if th.crashed {
            s.push_str(" [crashed]");
        }
        match th.stop {
            Some(stop) => {
                let _ = writeln!(s, ": {} frames, walk ended: {stop}", th.frames.len());
            }
            None => {
                let _ = writeln!(s, ": no stack ({})", t.no_stack);
            }
        }
        for (i, f) in th.frames.iter().enumerate() {
            let _ = write!(s, "  #{i:<2} {:#018x} sp={:#x}", f.rip, f.rsp);
            if let Some(at) = &f.at {
                let _ = write!(s, " {at}");
            }
            if let Some(func) = f.function {
                let _ = write!(s, " fn={func:#x}");
            }
            let _ = writeln!(s, " ({})", f.how);
        }
    }
    s
}

fn hit(module: &str, offset: u64) -> String {
    let name = module.rsplit(['\\', '/']).next().unwrap_or(module);
    format!("{}+{offset:#x}", GuestText::new(name).display())
}

fn frame(f: &Frame) -> FrameView {
    FrameView {
        rip: f.rip,
        rsp: f.rsp,
        at: f.module.as_ref().map(|m| hit(&m.name, m.offset)),
        function: f.function.map(|(begin, _)| begin),
        how: match f.how {
            FrameKind::Context => "context",
            FrameKind::Unwound => "unwound",
            FrameKind::LeafReturn => "leaf_return",
            FrameKind::ScannedReturnAddress => "scanned_return_address",
            _ => "unrecognised",
        },
    }
}

fn stop(w: &WalkStop) -> &'static str {
    match w {
        WalkStop::EndOfStack => "end_of_stack",
        WalkStop::MaxFrames { .. } => "max_frames",
        WalkStop::NoFunctionEntry => "no_function_entry",
        WalkStop::TableUnreadable { .. } => "table_unreadable",
        WalkStop::UnwindFailed { .. } => "unwind_failed",
        WalkStop::ReturnAddressUnreadable { .. } => "return_address_unreadable",
        WalkStop::StackDidNotMoveUp { .. } => "stack_did_not_move_up",
        WalkStop::LeftTheStack { .. } => "left_the_stack",
        _ => "unrecognised",
    }
}

#[cfg(test)]
mod tests {
    use rdex::facts::{Frame, FrameKind, ModuleHit, WalkStop};

    use super::{threads_of, threads_text};
    use crate::DumpMeta;

    fn frame(rip: u64, stop: Option<WalkStop>) -> Frame {
        Frame {
            rip,
            rsp: 0x1000,
            module: Some(ModuleHit {
                name: "C:\\app\\evil\u{1b}[2J.dll".into(),
                base: 0x7000,
                offset: rip - 0x7000,
            }),
            function: Some((0x7010, 0x7100)),
            how: FrameKind::Unwound,
            stop,
        }
    }

    #[test]
    fn each_thread_is_listed_with_its_stack_and_names_are_filtered() {
        let meta = DumpMeta {
            thread_ids: vec![1, 2],
            thread_names: vec![(1, "main\u{202e}".into())],
            call_stacks: vec![(
                1,
                vec![frame(0x7020, None), frame(0x7030, Some(WalkStop::EndOfStack))],
            )],
            ..DumpMeta::default()
        };
        let t = threads_of(&meta, 64);
        assert_eq!(t.threads.len(), 2);
        assert_eq!(t.threads[0].stop, Some("end_of_stack"));
        assert_eq!(t.threads[1].stop, None);
        let text = threads_text(&t);
        assert!(text.starts_with("crash: none"), "{text}");
        assert!(text.contains("thread 1 \"main?~\": 2 frames, walk ended: end_of_stack"), "{text}");
        assert!(text.contains("thread 2: no stack (no stack was recorded"), "{text}");
        assert!(text.contains("evil??2J.dll~+0x20 fn=0x7010 (unwound)"), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
    }

    /// `CrashSummary` из rdex не собрать вне rdex (`non_exhaustive`):
    /// текст падения проверяется на готовом виде; живое падение — дамп
    /// оракула исключений rdex (`vectre threads`).
    #[test]
    fn the_crash_line_names_code_place_function_and_thread() {
        let t = super::Threads {
            crash: Some(super::Crash {
                code: 0xc000_0005,
                address: 0x7ffb_6066_56ca,
                thread: 7,
                at: Some("KERNELBASE.dll+0xc56ca".into()),
                function: Some(0x7ffb_6066_5600),
            }),
            threads: vec![super::Thread {
                tid: 7,
                name: None,
                crashed: true,
                frames: Vec::new(),
                stop: None,
            }],
            no_stack: "rdex walks x64 stacks only",
            module_files_would_help: true,
        };
        let text = threads_text(&t);
        assert!(text.starts_with(
            "crash: code 0xc0000005 at 0x7ffb606656ca (KERNELBASE.dll+0xc56ca) in function 0x7ffb60665600 on thread 7\n"
        ), "{text}");
        assert!(text.contains("\nnote: walks that end at table_unreadable"), "{text}");
        assert!(
            text.contains("thread 7 [crashed]: no stack (rdex walks x64 stacks only)"),
            "{text}"
        );
    }
}
