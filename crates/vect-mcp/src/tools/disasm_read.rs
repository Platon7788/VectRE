//! MCP listing decode and separately sourced project annotations.

use super::*;

impl VectServer {
    /// `disasm(image, addr)`: сырой листинг и отдельно аннотации проекта.
    pub async fn read_disasm(
        &self,
        image: &str,
        addr: u64,
        ct: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        self.disasm_reply(image, addr, ct, true).await
    }

    /// Текстовый ресурс не обращается к хранилищу аннотаций.
    pub(crate) async fn read_disasm_raw(
        &self,
        image: &str,
        addr: u64,
        ct: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        self.disasm_reply(image, addr, ct, false).await
    }

    async fn disasm_reply(
        &self,
        image: &str,
        addr: u64,
        ct: CancellationToken,
        with_annotations: bool,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(image)?;
        let path = slot.path.clone();
        let answer = slot
            .with_db(ct.clone(), move |db, img| -> Answer<Vec<DisasmBlock>> {
                let listing = vect_db::listing(db, img, Function::new(db, addr));
                if listing.blocks.is_empty() {
                    return Err(not_code(addr, &path));
                }
                let framed = args::frame_texts(db, img, addr);
                let mut text = format!("{addr:#x}: {} blocks\n", listing.blocks.len());
                let blocks = listing
                    .blocks
                    .iter()
                    .map(|b| {
                        let marker = if b.start == addr { "*" } else { " " };
                        let _ = writeln!(
                            text,
                            "{marker} {:#x}..{:#x} -> [{}]",
                            b.start,
                            b.end,
                            join_hex(&b.succs)
                        );
                        let insns =
                            b.insns.iter().map(|i| InsnOut::of(i, &framed, &mut text)).collect();
                        DisasmBlock { start: b.start, end: b.end, insns, succs: b.succs.clone() }
                    })
                    .collect();
                Ok((text, blocks))
            })
            .await
            .map_err(read_failed)?;
        let (text, blocks) = match answer {
            Ok(answer) => answer,
            Err(reason) => return Ok(refused(reason)),
        };
        let (notes, unavailable) = if with_annotations {
            let knowledge = tokio::select! {
                biased;
                () = ct.cancelled() => return Err(read_failed(ReadError::Cancelled)),
                knowledge = self.project_knowledge(&slot) => knowledge,
            };
            match knowledge {
                Ok(value) => (value, false),
                Err(_) => (None, true),
            }
        } else {
            (None, false)
        };
        both(text, &DisasmOut::for_listing(addr, blocks, notes.as_deref(), unavailable))
    }
}
