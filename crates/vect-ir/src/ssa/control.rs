//! A block has one exit environment; early exits must be split first.
use super::*;
use crate::OpCode;

impl SsaFunc {
    pub(super) fn validate_control_exits(&self) -> Result<(), String> {
        for b in &self.blocks {
            for (i, op) in b.ops.iter().enumerate() {
                if matches!(
                    op.code,
                    OpCode::Branch | OpCode::CBranch | OpCode::BranchInd | OpCode::Return
                ) && i + 1 != b.ops.len()
                {
                    return Err(format!(
                        "block {} has operations after a control exit at {:#x}",
                        b.id.index(),
                        op.addr
                    ));
                }
            }
        }
        Ok(())
    }
}
