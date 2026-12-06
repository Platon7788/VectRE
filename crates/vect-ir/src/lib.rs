//! Структуры промежуточного представления.
//!
//! Этот крейт не знает, что существует x86, и не должен узнать: знание об
//! архитектуре живёт в `vect-disasm` и `vect-lift`. Здесь только структуры
//! данных — никакой логики анализа.

#![forbid(unsafe_code)]

mod call_keeps;
mod cfg;
pub mod hash;
mod layout;
mod op;
mod ssa;
mod varnode;

pub use call_keeps::CallKeeps;
pub use cfg::{BasicBlock, BlockId, Cfg, CfgBuilder, CfgParts, CompleteIndirect};
pub use hash::{ImageHashMap, ImageHashSet, ImageHashState};
pub use layout::RegisterLayout;
pub use op::{BlockIr, FuncIr, IntrinsicId, Op, OpCode, OpId};
pub use ssa::{Def, Location, Operand, Origin, Phi, SsaBlock, SsaFunc, SsaOp, ValueId};
pub use varnode::{Space, Varnode};
