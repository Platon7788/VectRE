//! Proof of private x86 DWORD loans, separate from unconditional outputs.

const DWORD: u64 = 0x0f;
const MAX_EXCEPTIONS: usize = 8;

/// A non-null pointer to a private x86 DWORD. No path reads the original
/// DWORD through this parameter or exposes its address. Completion, if
/// known, holds on every return except the listed exact low-EAX statuses.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReservationAccess {
    pub index: usize,
    pub incomplete_statuses: Option<Vec<u32>>,
}

pub(super) struct Scan<'a> {
    statuses: &'a [Option<u32>],
    incomplete: Option<Vec<u32>>,
    saw_write: bool,
    confined: bool,
}

impl<'a> Scan<'a> {
    pub(super) fn new(statuses: &'a [Option<u32>]) -> Self {
        Self {
            statuses,
            incomplete: Some(Vec::new()),
            saw_write: false,
            confined: !statuses.is_empty(),
        }
    }

    pub(super) fn wrote(&mut self, offsets: u64) {
        self.saw_write |= offsets & DWORD != 0;
    }

    pub(super) fn returned(&mut self, block: usize, written: u64) {
        if written & DWORD == DWORD || !self.confined {
            return;
        }
        let Some(excluded) = &mut self.incomplete else { return };
        let Some(status) = self.statuses.get(block).copied().flatten() else {
            self.incomplete = None;
            return;
        };
        if excluded.contains(&status) {
            return;
        }
        if excluded.len() == MAX_EXCEPTIONS {
            self.incomplete = None;
        } else {
            excluded.push(status);
        }
    }

    pub(super) fn unproved_exit(&mut self) {
        self.confined = false;
    }

    /// Outer `None`: no private loan; inner `None`: a safe loan without
    /// any proof of which statuses guarantee a full write.
    pub(super) fn finish(mut self, read_first: u64) -> Option<Option<Vec<u32>>> {
        if let Some(excluded) = &mut self.incomplete {
            excluded.sort_unstable();
        }
        (self.confined && self.saw_write && read_first & DWORD == 0).then_some(self.incomplete)
    }
}
