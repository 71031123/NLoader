//! Shared allocator contract used by validation and both C generators.
use crate::{AddressRange, IssueKind, Profile, ValidationReport};

impl Profile {
    /// Resolve only explicit declarations. No family default or cross-field
    /// fallback is permitted: a live allocator object is not an address hint.
    pub fn resolve_mem_arena(&self) -> Result<Option<u64>, ValidationReport> {
        if !self.abi.mem.is_some_and(crate::MemFamily::takes_arena)
            || (self.services.mem_alloc.is_none() && self.services.mem_free.is_none())
        {
            return Ok(self.services.mem_arena);
        }
        let mut report = ValidationReport::default();
        report.require("services.mem_alloc", self.services.mem_alloc);
        report.require("services.mem_free", self.services.mem_free);
        let arena = report.require("services.mem_arena", self.services.mem_arena);
        let Some(heap) = report.require("services.heap", self.services.heap.as_ref()) else {
            return Err(report);
        };
        let manager = report.require("services.heap.manager", heap.manager);
        if arena.is_some() && manager.is_some() && arena != manager {
            report.add(
                "services.mem_arena",
                IssueKind::Conflict,
                "mem_arena and heap.manager must be explicitly identical",
            );
        }
        for (field, actual, expected) in [
            ("list_allocated", heap.list_allocated, 0x10),
            ("list_free", heap.list_free, 8),
            ("node_pool", heap.node_pool, 0x78),
            ("node_count", heap.node_count, 0x400),
            ("node_bytes", heap.node_bytes, 0x18),
            ("node_next", heap.node_next, 0),
            ("node_base", heap.node_base, 8),
            ("node_size", heap.node_size, 0x10),
            ("guard_flag", heap.guard_flag, 0x20),
            ("guard_bytes", heap.guard_bytes, 0x1000),
            ("round_bytes", heap.round_bytes, 0x1000),
        ] {
            let field = format!("services.heap.{field}");
            if let Some(value) = report.require(&field, actual) {
                if value != expected {
                    report.add(
                        field,
                        IssueKind::Unsupported,
                        "heap layout differs from z63_heap_v1",
                    );
                }
            }
        }
        // The complete manager, including its embedded nodes, is 0x6078
        // bytes. Checked arithmetic precedes every range or overlap check.
        const BYTES: u64 = 0x78 + 0x400 * 0x18;
        if let Some(start) = arena {
            if start == 0 || start % 8 != 0 || start.checked_add(BYTES).is_none() {
                report.add(
                    "services.mem_arena",
                    IssueKind::OutOfBounds,
                    "native manager must be nonzero, aligned and non-overflowing",
                );
            } else {
                let object = AddressRange {
                    start,
                    end: start + BYTES,
                };
                if !self
                    .memory
                    .native_ram
                    .iter()
                    .any(|r| r.contains(start, BYTES))
                {
                    report.add(
                        "memory.native_ram",
                        IssueKind::OutOfBounds,
                        "complete heap manager must fit explicit writable native RAM",
                    );
                }
                let overlaps_module = self
                    .memory
                    .segments
                    .iter()
                    .any(|s| s.runtime_range().is_some_and(|r| r.overlaps(&object)));
                let overlaps_slack = self
                    .memory
                    .slack
                    .as_ref()
                    .is_some_and(|s| s.range().overlaps(&object));
                let overlaps_link = self
                    .memory
                    .link_base
                    .zip(self.memory.link_size)
                    .and_then(|(start, bytes)| {
                        start
                            .checked_add(bytes)
                            .map(|end| AddressRange { start, end })
                    })
                    .is_some_and(|r| r.overlaps(&object));
                if overlaps_module || overlaps_slack || overlaps_link {
                    report.add(
                        "services.mem_arena",
                        IssueKind::Conflict,
                        "heap manager overlaps module or injected loader storage",
                    );
                }
            }
        }
        for range in &self.memory.native_ram {
            if range.start == 0
                || range.start >= range.end
                || range.start % 8 != 0
                || range.end % 8 != 0
            {
                report.add(
                    "memory.native_ram",
                    IssueKind::OutOfBounds,
                    "native RAM ranges must be nonzero, aligned and nonempty",
                );
            }
        }
        report.into_result()?;
        Ok(arena)
    }

    pub(crate) fn validate_wake_capabilities(
        &self,
        _mode: crate::BuildMode,
        report: &mut ValidationReport,
    ) {
        if self.abi.task != Some(crate::TaskFamily::Z63WorkerV1) {
            return;
        }
        if self.services.native_card.as_ref().is_some_and(|c| c.menu.wake_flag_set.is_none()) {
            report.add(
                "services.native_card",
                IssueKind::Unsupported,
                "z63 worker messages do not provide the required GUI mask wake capability",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HeapServices, MemFamily};
    fn fixture() -> Profile {
        let mut p = Profile::default();
        p.abi.mem = Some(MemFamily::Z63HeapV1);
        p.services.mem_alloc = Some(0x1000);
        p.services.mem_free = Some(0x1100);
        p.services.mem_arena = Some(0x90000);
        p.memory.native_ram = vec![AddressRange {
            start: 0x90000,
            end: 0x96078,
        }];
        p.services.heap = Some(HeapServices {
            manager: Some(0x90000),
            list_allocated: Some(0x10),
            list_free: Some(8),
            node_pool: Some(0x78),
            node_count: Some(0x400),
            node_bytes: Some(0x18),
            node_next: Some(0),
            node_base: Some(8),
            node_size: Some(0x10),
            guard_flag: Some(0x20),
            guard_bytes: Some(0x1000),
            round_bytes: Some(0x1000),
        });
        p
    }
    #[test]
    fn explicit_identical_complete_heap_resolves() {
        assert_eq!(fixture().resolve_mem_arena().unwrap(), Some(0x90000));
    }
    #[test]
    fn missing_arena_manager_or_layout_is_refused() {
        let original = fixture();
        let mut p = original.clone();
        p.services.mem_arena = None;
        assert!(p.resolve_mem_arena().is_err());
        let mut p = original.clone();
        p.services.heap = None;
        assert!(p.resolve_mem_arena().is_err());
        let names = [
            "manager",
            "list_allocated",
            "list_free",
            "node_pool",
            "node_count",
            "node_bytes",
            "node_next",
            "node_base",
            "node_size",
            "guard_flag",
            "guard_bytes",
            "round_bytes",
        ];
        let value = toml::Value::try_from(&original).unwrap();
        for name in names {
            let mut value = value.clone();
            value["services"]["heap"]
                .as_table_mut()
                .unwrap()
                .remove(name);
            let p: Profile = value.try_into().unwrap();
            assert!(p.resolve_mem_arena().is_err(), "missing {name}");
        }
    }
    #[test]
    fn mismatched_zero_unaligned_overflow_and_outside_ram_are_refused() {
        for address in [0, 0x90001, 0x91000, u64::MAX - 7] {
            let mut p = fixture();
            p.services.mem_arena = Some(address);
            assert!(p.resolve_mem_arena().is_err(), "{address:x}");
        }
        let mut p = fixture();
        p.services.heap.as_mut().unwrap().manager = Some(0x91000);
        assert!(p.resolve_mem_arena().is_err());
        let mut p = fixture();
        p.memory.native_ram[0].end -= 8;
        assert!(p.resolve_mem_arena().is_err());
        let mut p = fixture();
        p.memory.native_ram.clear();
        assert!(p.resolve_mem_arena().is_err());
    }
    #[test]
    fn module_and_injection_overlap_are_refused() {
        let mut p = fixture();
        p.memory.segments.push(crate::MemorySegment {
            file_offset: 0,
            runtime_start: 0x91000,
            size: 0x100,
            kind: crate::MemorySegmentKind::Ram,
        });
        assert!(p.resolve_mem_arena().is_err());
        let mut p = fixture();
        p.memory.link_base = Some(0x91000);
        p.memory.link_size = Some(0x100);
        assert!(p.resolve_mem_arena().is_err());
    }
    #[test]
    fn every_layout_field_is_family_exact() {
        let value = toml::Value::try_from(fixture()).unwrap();
        for name in [
            "list_allocated",
            "list_free",
            "node_pool",
            "node_count",
            "node_bytes",
            "node_next",
            "node_base",
            "node_size",
            "guard_flag",
            "guard_bytes",
            "round_bytes",
        ] {
            let mut v = value.clone();
            let bad = v["services"]["heap"][name].as_integer().unwrap() + 1;
            v["services"]["heap"][name] = toml::Value::Integer(bad);
            let p: Profile = v.try_into().unwrap();
            assert!(p.resolve_mem_arena().is_err(), "bad {name}");
        }
    }
    #[test]
    fn z8_allocator_keeps_its_existing_contract() {
        let mut p = Profile::default();
        p.abi.mem = Some(MemFamily::Z8HeapV1);
        p.services.mem_alloc = Some(0x1000);
        assert_eq!(p.resolve_mem_arena().unwrap(), None);
    }
    #[test]
    fn message_worker_exec_retains_native_card_wake_gate() {
        let mut p = Profile::default();
        p.abi.task = Some(crate::TaskFamily::Z63WorkerV1);
        let mut r = ValidationReport::default();
        p.validate_wake_capabilities(crate::BuildMode::Exec, &mut r);
        assert!(r.is_valid());
        let mut r = ValidationReport::default();
        p.validate_wake_capabilities(crate::BuildMode::LoadOnly, &mut r);
        assert!(r.is_valid());
    }
}
