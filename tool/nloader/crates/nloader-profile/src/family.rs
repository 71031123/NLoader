//! Service families (PLAN 3.1). A family is the contract the address-free
//! code implements: calling conventions, object and record formats, the
//! bounds those formats accept, and which stock functions the local service
//! audit must cover. Addresses, hashes, table contents, and firmware event
//! and navigation codes stay in the profile, so a
//! model that declares a family still has its own values checked against
//! its own image instead of inheriting the first model's.
use crate::*;
use serde::{Deserialize, Serialize};

/// Families the profile declares under `[abi]`. Each is required from the
/// first rung whose code relies on it; an unknown name fails parsing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Abi {
    /// Menu engine: window/page/item/event record formats, element and
    /// handler block layout, the stock title chain and the row-hide call.
    pub ui: Option<UiFamily>,
    /// Worker and event-flag objects, the task configuration block and the
    /// registry lookup.
    pub task: Option<TaskFamily>,
    /// File wrappers submitting numbered request operations.
    pub fs: Option<FsFamily>,
    /// Page-permission, TLB and cache services used to run code.
    pub mmu: Option<MmuFamily>,
    /// How the stock allocator and release are called.
    pub mem: Option<MemFamily>,
}

/// The heap service's calling convention. Z8's allocator returns the payload
/// and picks a heap by index. Z 6III's `sub_40171490(arena, bytes, &out)` and
/// `sub_401715b8(arena, ptr)` take the explicitly configured heap/arena manager
/// as arg 0, write the payload through `&out`, and return a status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemFamily {
    #[serde(rename = "z8_heap_v1")]
    Z8HeapV1,
    #[serde(rename = "z63_heap_v1")]
    Z63HeapV1,
}

impl MemFamily {
    /// Whether the allocator writes the payload through an out pointer.
    pub fn allocates_through_out(self) -> bool {
        matches!(self, Self::Z63HeapV1)
    }
    /// Whether `mem_alloc`/`mem_free` take the arena manager as arg 0.
    pub fn takes_arena(self) -> bool {
        matches!(self, Self::Z63HeapV1)
    }
}

/// The menu engine first decoded on Z8 C3.11. Bounds it accepts: record
/// sizes 96/80/44/32, element records of 0x44 bytes, five-slot handler
/// blocks, runtime text slots below 300 with 50-byte text, 64 list rows,
/// item IDs above 0x4dd3 and below 0xfffe, the selected row at window
/// +0x32 and list viewport bottoms of 424 or 480.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiFamily {
    #[serde(rename = "z8_menu_v1")]
    Z8MenuV1,
    /// The same menu engine on Z 6III V2.00: identical window, page, item
    /// and event records, the same navigation dispatcher, the same single
    /// widget lookup in a container the page forms with an ADD, and the
    /// same title order. Two things differ, neither an address: the event
    /// lookup is four bytes longer, so its two later terminator compares
    /// sit further in, and a runtime-text title element leaves its first
    /// word zero instead of naming the slot.
    #[serde(rename = "z63_menu_v1")]
    Z63MenuV1,
}

impl UiFamily {
    /// Whether the title element's first word carries the runtime text
    /// slot. On Z 6III it does not: its one stock list page with a
    /// runtime-text title bar, window 0x584, leaves that word zero and is
    /// otherwise identical to a string title, so the word is the string
    /// resource and the slot can only come from the runtime bind.
    pub fn title_slot_in_element(self) -> bool {
        matches!(self, Self::Z8MenuV1)
    }
    /// Length of the stock event lookup and the offsets of its four
    /// terminator compares.
    pub fn lookup_shape(self) -> (u64, [usize; 4]) {
        match self {
            Self::Z8MenuV1 => (0xb0, [0x08, 0x34, 0x6c, 0x94]),
            Self::Z63MenuV1 => (0xb4, [0x08, 0x34, 0x78, 0x9c]),
        }
    }
}

/// The worker family first decoded on Z8 C3.11: 0x58-byte worker objects
/// with the flag object at +0x38 and the callback at +0x48, a 0x1c-byte
/// task configuration, task cores 0..=3, priorities 1..=256, names of at
/// most 8 bytes and registry IDs up to 0x300.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskFamily {
    #[serde(rename = "z8_worker_v1")]
    Z8WorkerV1,
    /// The same worker objects on Z 6III V2.00 -- same 0x58 bytes, same flag
    /// slot at +0x38, same callback at +0x48 -- with two differences. The
    /// first is at the wake: the send entry takes `(id, message)`. The slot
    /// at worker+0x38 holds the queue id, while the second argument names a
    /// retained writable message whose +0x10 payload reaches the callback.
    /// An id-valued slot does not imply a `set_flg(ID, mask)` calling convention.
    ///
    /// The second is at the construction call: the stock initializer is
    /// `(worker, callback, config)`, three arguments, and `config` arrives in
    /// the register the contract uses for the wake mask. It creates the flag
    /// into worker+0x38, stores the callback at worker+0x48 and hands the
    /// kernel a body that calls back with `(self, payload)`; the object's id,
    /// its name and its starter pointer are filled in by the stock task
    /// constructor it delegates to, not by the initializer itself. Calling the
    /// raw entry with the contract's four arguments would land the mask where
    /// the config belongs, so generation has to adapt rather than wire it
    /// directly.
    #[serde(rename = "z63_worker_v1")]
    Z63WorkerV1,
}

impl TaskFamily {
    /// Whether worker+0x38 contains an id rather than an inline object.
    /// The second argument is determined independently by `wake_takes_message`.
    pub fn flag_slot_is_id(self) -> bool {
        matches!(self, Self::Z63WorkerV1)
    }
    /// Whether the stock initializer takes `(worker, callback, config)` and so
    /// cannot be called through the contract's `(worker, callback, mask,
    /// config)`. The core sends the retained message after starting the worker.
    pub fn init_takes_config_third(self) -> bool {
        matches!(self, Self::Z63WorkerV1)
    }
    /// Whether this family's send entry takes a message object rather
    /// than a bit pattern -- `(id, message)`, where the kernel links the
    /// message into the flag and the worker body hands the message's
    /// +0x10 field to the callback. Such a family cannot be driven
    /// through the mask-shaped `flag_set` member at all: the bindings
    /// publish `flag_wake` (and refuse the mask contract) instead, and
    /// core owns the message (services.h).
    pub fn wake_takes_message(self) -> bool {
        matches!(self, Self::Z63WorkerV1)
    }
}

/// The file family first decoded on Z8 C3.11: wrappers that store an
/// operation number into a request block on their stack; open takes
/// (path, 0, 0) for a plain read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FsFamily {
    #[serde(rename = "z8_file_v1")]
    Z8FileV1,
}

/// The mapping family first audited on Z8 C3.11: a manager-owned
/// single-root page table (39-bit, 4 KiB granule, 192 table pages) whose
/// protect service keeps an existing complete 2 MiB L2 block, bit 29 of
/// the protect flags suppressing the native whole-cache maintenance, an
/// explicit broadcast TLB sync, and a region predicate gating D-cache
/// maintenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MmuFamily {
    #[serde(rename = "z8_block_v1")]
    Z8BlockV1,
    /// The same mapping service on Z 6III V2.00: one manager-owned root, a
    /// 39-bit 4 KiB regime, the complete 2 MiB L2 block kept by protect,
    /// bit 29 of the protect flags suppressing the native whole-cache
    /// maintenance, an explicit broadcast TLB sync and a region predicate
    /// gating D-cache maintenance -- all as on Z8. One thing differs: its
    /// leaf modifier dispatches through a table of byte offsets scaled by
    /// four, where Z8's holds addresses.
    #[serde(rename = "z63_block_v1")]
    Z63BlockV1,
}

impl MmuFamily {
    /// Whether `attribute_dispatch` holds instruction offsets rather than
    /// addresses. The base they are added to is an ADR inside the leaf
    /// modifier, which that body's own hash already fixes.
    pub fn dispatch_is_offsets(self) -> bool {
        matches!(self, Self::Z63BlockV1)
    }
}

impl Profile {
    /// Each rung needs the families its code relies on: the menu from
    /// hook-only on, the worker and file families from load-only on (the
    /// menu task reads the card; M2 execution rereads it on the worker),
    /// and the mapping family for prepare-only and exec.
    pub(crate) fn validate_families(&self, mode: BuildMode, report: &mut ValidationReport) {
        let (ui, worker, mmu) = match mode {
            BuildMode::Marker => (false, false, false),
            BuildMode::HookOnly | BuildMode::Page => (true, false, false),
            BuildMode::LoadOnly => (true, true, false),
            BuildMode::PrepareOnly | BuildMode::Exec => (true, true, true),
        };
        if ui {
            report.require("abi.ui", self.abi.ui);
        }
        if worker {
            report.require("abi.task", self.abi.task);
            report.require("abi.fs", self.abi.fs);
            // The runtime allocates as soon as the page builds it, so the
            // heap convention is required with them.
            report.require("abi.mem", self.abi.mem);
        }
        if mmu {
            report.require("abi.mmu", self.abi.mmu);
        }
    }
}
