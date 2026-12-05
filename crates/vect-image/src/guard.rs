//! The Control Flow Guard slots a module's load config names.

/// `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG`.
const DIR_LOAD_CONFIG: usize = 10;

/// Offsets in `IMAGE_LOAD_CONFIG_DIRECTORY64` and `..32` (`winnt.h`).
const CHECK: [(u64, u64); 2] = [(0x70, 0x48), (0x118, 0xAC)];
const DISPATCH: [(u64, u64); 2] = [(0x78, 0x4C), (0x120, 0xB0)];

/// Addresses of the pointers a module calls its guard routines through: those
/// of CFG and of XFG, which tests a hash as well.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardSlots {
    /// `__guard_check_icall_fptr`: tests the target in `ecx`/`rcx` and returns.
    pub check: Vec<u64>,
    /// `__guard_dispatch_icall_fptr`: tests the target in `rax` and jumps there.
    pub dispatch: Vec<u64>,
}

impl GuardSlots {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.check.is_empty() && self.dispatch.is_empty()
    }
}

impl crate::Image {
    /// The guard slots of the module at `addr`; none without a load config.
    /// A field behind the structure's own `Size` is not there.
    #[must_use]
    pub fn guard_slots_at(&self, addr: u64) -> GuardSlots {
        let Some((config, _)) = self.directory_at(addr, DIR_LOAD_CONFIG) else {
            return GuardSlots::default();
        };
        let wide = self.bits() == 64;
        let width = if wide { 8 } else { 4 };
        let number = |at: u64, len: usize| {
            let bytes = self.bytes_at(at, len)?;
            let mut raw = [0u8; 8];
            raw[..len].copy_from_slice(&bytes);
            Some(u64::from_le_bytes(raw))
        };
        let size = number(config, 4).unwrap_or(0);
        let slots = |fields: [(u64, u64); 2]| {
            let offset = |(in64, in32)| if wide { in64 } else { in32 };
            fields
                .into_iter()
                .map(offset)
                .filter(|at| at + width as u64 <= size)
                .filter_map(|at| number(config.checked_add(at)?, width))
                .filter(|&slot| slot != 0)
                .collect()
        };
        GuardSlots { check: slots(CHECK), dispatch: slots(DISPATCH) }
    }
}
