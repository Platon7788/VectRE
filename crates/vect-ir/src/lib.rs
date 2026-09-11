//! Структуры промежуточного представления.
//!
//! Этот крейт не знает, что существует x86, и не должен узнать: знание об
//! архитектуре живёт в `vect-disasm` и `vect-lift`. Здесь только структуры
//! данных — никакой логики анализа.

#![forbid(unsafe_code)]

mod cfg;
mod op;
mod varnode;

pub use cfg::{BasicBlock, BlockId, Cfg, CfgBuilder};
pub use op::{FuncIr, IntrinsicId, Op, OpCode, OpId};
pub use varnode::{Space, Varnode};
