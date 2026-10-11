//! Сцены UI-5: окно «Кучи» на вкладке-«дампе», блок с объектом по RTTI,
//! ответ «где этот адрес» о блоке кучи с кнопкой «Открыть в «Кучах»».
//! Кучи — синтетические (у корпуса снимков минидампа нет;
//! `App::shots_heaps`, `app/shots_ui5.rs`).

use anyhow::{Result, bail};

use super::Stage;
use crate::heaps_window::{HeapObject, ObjectAnswer, ObjectTier};

/// Сцены этого модуля: имя и что делает.
pub(super) const SCENES: &[(&str, &str)] = &[
    (
        "heaps",
        "the Heaps window (synthetic heaps on the first tab): tree, blocks, a busy CRT block",
    ),
    ("heaps-object", "Heaps: a busy block whose object is named (synthetic census answer)"),
    (
        "heaps-where",
        "«where is this address» inside a heap block: the toast with «Открыть в «Кучах»»",
    ),
];

/// Смещение синтетических куч от базы образа (внутри его байт).
const HEAPS_AT: u64 = 0x2_0000;
/// Блоков в синтетической куче.
const BLOCKS: u64 = 3000;
/// Занятый блок с заголовком CRT debug (`synthetic::heaps`: i % 5 == 0).
const BLOCK: u32 = 10;

impl Stage {
    /// Сцена UI-5 по имени; `None` — не этого модуля.
    pub(super) fn scene_ui5(&mut self, name: &str) -> Option<Result<()>> {
        Some(match name {
            "heaps" => self.heaps(None),
            "heaps-object" => self.heaps(Some(ObjectAnswer::Class {
                module: "Engine.dll".into(),
                class: "UObject".into(),
                vtable: 0x1048_6A30,
                tier: ObjectTier::Census {
                    start: 0,
                    tier: "observed",
                    exactness: "exact",
                    state: "live",
                    proofs: vec!["object.heap", "object.reach.global"],
                    lifecycle: Some("unknown"),
                },
            })),
            "heaps-where" => self.heaps_where(),
            _ => return None,
        })
    }

    fn heaps(&mut self, object: Option<ObjectAnswer>) -> Result<()> {
        let id = self.lua;
        let base = self.app.shots_base(id) + HEAPS_AT;
        self.app.shots_heaps(id, base, BLOCKS, BLOCK);
        let Some(user) = self.app.shots_heap_user(id, BLOCK) else {
            bail!("the synthetic block has no user address");
        };
        self.settle(vec![])?;
        match object {
            // Настоящий ответ пула о слове блока (у PE корпуса — не vptr).
            None => self.wait("the block's object answer", move |app| {
                app.shots_heap_object_ready(id, user)
            })?,
            Some(answer) => {
                let answer = match answer {
                    ObjectAnswer::Class { module, class, vtable, tier } => {
                        let tier = match tier {
                            ObjectTier::Census {
                                tier,
                                exactness,
                                state,
                                proofs,
                                lifecycle,
                                ..
                            } => ObjectTier::Census {
                                start: user,
                                tier,
                                exactness,
                                state,
                                proofs,
                                lifecycle,
                            },
                            other => other,
                        };
                        ObjectAnswer::Class { module, class, vtable, tier }
                    }
                    other => other,
                };
                self.app.shots_heap_object(
                    id,
                    user,
                    HeapObject { word: Some(0x1048_6A30), answer },
                );
            }
        }
        self.settle(vec![])?;
        if self.text_rect("Кучи — ").is_none() {
            bail!("the Heaps window is not painted");
        }
        Ok(())
    }

    fn heaps_where(&mut self) -> Result<()> {
        let id = self.lua;
        let base = self.app.shots_base(id) + HEAPS_AT;
        self.app.shots_heaps(id, base, BLOCKS, BLOCK);
        self.app.shots_close_windows();
        let Some(user) = self.app.shots_heap_user(id, BLOCK) else {
            bail!("the synthetic block has no user address");
        };
        let ctx = self.ctx.clone();
        self.app.shots_where(&ctx, id, user + 8);
        self.settle(vec![])?;
        if self.text_rect("Открыть в «Кучах»").is_none() {
            bail!("the where-is toast has no «Открыть в «Кучах»»");
        }
        Ok(())
    }
}
