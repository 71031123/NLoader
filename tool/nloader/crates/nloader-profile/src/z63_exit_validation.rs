use super::{hash_matches, instruction, instructions_match};
use crate::{
    sha256, AddressRange, ContainerKind, IssueKind, MemorySegment, MemorySegmentKind, Profile,
    TaskFamily, ValidationReport,
};
use std::collections::BTreeSet;

const Z63_MODULE_SHA: &str = "736ceaacdd63dc233e51d68beb85378242788e2467773e762b038b2f41c47fda";
// N22 isolated DEV opt-in: exact known dev_stab only. Stock semantic/body checks remain mandatory.
const N22_DEV_STAB_SHA: &str = "72766472c7bb1e5395ce7172d666413a8d13f2c29aeed1178b7f2879500de57e";
fn z63_module_identity_allowed(hash: &str) -> bool {
    hash_matches(hash, Z63_MODULE_SHA)
        || (std::env::var("NLR_N22_DEV_STAB").as_deref() == Ok(N22_DEV_STAB_SHA)
            && hash_matches(hash, N22_DEV_STAB_SHA))
}
const Z63_XIP_BASE: u64 = 0x40160000;
const Z63_MODULE_SIZE: u64 = 0x54b719f;
const Z63_TABLE: u64 = 0x42b8d7d8;
const Z63_TABLE_SIZE: u64 = 0x958;
const Z63_TABLE_SHA: &str = "92e16364aa270ecac1c3e0b3028715698283686e21015cce5c8711efb403a137";
const Z63_CALLBACK: u64 = 0xa03367d90;
const Z63_COMBINED: u64 = 0xa03367c08;
const Z63_CALLBACK_RAM: AddressRange = AddressRange {
    start: Z63_CALLBACK,
    end: Z63_CALLBACK + 16,
};

struct Z63ExitBody {
    name: &'static str,
    address: u64,
    length: u32,
    sha256: &'static str,
}

const Z63_EXIT_SPEC: &[Z63ExitBody] = &[
    Z63ExitBody {
        name: "suspend",
        address: 0x4018da5c,
        length: 0x1dc,
        sha256: "96faed3a0971de85ad5a631be0cbfc4c1b67d1ef6eade20f010ec8cf6fa7ef45",
    },
    Z63ExitBody {
        name: "resume",
        address: 0x4018dc38,
        length: 0x190,
        sha256: "d94cab02a4ee495d428a7294895944a45a999ef3275e453fd8834f2c83b76306",
    },
    Z63ExitBody {
        name: "terminate",
        address: 0x4018bf14,
        length: 0x284,
        sha256: "cc1c30d3f6871e58241e61ee08b8f3dc7f61d3e0f2cdf697182c89c555d87794",
    },
    Z63ExitBody {
        name: "restart",
        address: 0x4018b53c,
        length: 0x198,
        sha256: "f77c4e4234fc477664c36763bf0a14865f07b62a22e6554b48ca98955a6f50ba",
    },
    Z63ExitBody {
        name: "input_register",
        address: 0x40d2b5c8,
        length: 44,
        sha256: "862094a993ae8e7e12474f0e2d75f07064abbc7fa93de029d23dcc0171e4ae18",
    },
    Z63ExitBody {
        name: "input_worker",
        address: 0x40d2ad60,
        length: 0x840,
        sha256: "5532145935e2ecf953c6227977e0691666f338e94d9c2c93ab5719e370379bfb",
    },
    Z63ExitBody {
        name: "input_bank",
        address: 0x40d2a984,
        length: 28,
        sha256: "7a44c8a4233eac16e924113f7d6d3f23bcc105e012ef15ea80076a6177c0e1f0",
    },
    Z63ExitBody {
        name: "worker_init",
        address: 0x40c00bd4,
        length: 72,
        sha256: "13df9fb331f0536b3884a10d57576299420ce22cba184e4c254919f324bbe98f",
    },
    Z63ExitBody {
        name: "worker_create",
        address: 0x40d33d64,
        length: 0x114,
        sha256: "ccf32158744253b9493f567dff0133aec33837e03ccb11cf606bdb3e8b32483b",
    },
    Z63ExitBody {
        name: "input_action",
        address: 0x403f2004,
        length: 192,
        sha256: "fbbc8bd4e5185a869c9180eeb23e294df984e03c4ed7d9cdcc22836f132dbfde",
    },
];

const Z63_FINGERPRINTS: &[(&str, u64, [u32; 6])] = &[
    (
        "exit.suspend",
        0x4018da5c,
        [
            0xf81d0ffe, 0xa90157f6, 0xa9024ff4, 0xd53b4228, 0x92407d08, 0xb2790109,
        ],
    ),
    (
        "exit.resume",
        0x4018dc38,
        [
            0xa9bd5ffe, 0xa90157f6, 0xa9024ff4, 0xd53b4228, 0x92407d08, 0xb2790109,
        ],
    ),
    (
        "exit.terminate",
        0x4018bf14,
        [
            0xf81c0ffe, 0xa9015ff8, 0xa90257f6, 0xa9034ff4, 0xd53b4228, 0x92407d08,
        ],
    ),
    (
        "exit.restart",
        0x4018b53c,
        [
            0xa9be57fe, 0xa9014ff4, 0xd53b4228, 0x92407d08, 0xb2790109, 0xd51b4229,
        ],
    ),
    (
        "worker_init",
        0x40c00bd4,
        [
            0xa9be57fe, 0xa9014ff4, 0xaa0103f4, 0xaa0003f5, 0x91003441, 0x9100e000,
        ],
    ),
    (
        "worker_start",
        0x40c00c54,
        [
            0xaa0003e1, 0x1404cc90, 0x9100e000, 0xf9000821, 0x1404c76e, 0xd10083ff,
        ],
    ),
    (
        "flag_set",
        0x40182490,
        [
            0xd101c3ff, 0xa90557fe, 0xa9064ff4, 0xd53b422a, 0x92407d4a, 0xb279014b,
        ],
    ),
    (
        "registry_lookup",
        0x40d33410,
        [
            0xb40007a2, 0x71001c1f, 0xf900005f, 0x54000748, 0x51000428, 0x710bfd1f,
        ],
    ),
];

fn z63_segments() -> [MemorySegment; 2] {
    [
        MemorySegment {
            file_offset: 0,
            runtime_start: Z63_XIP_BASE,
            size: 0x50c5000,
            kind: MemorySegmentKind::Xip,
        },
        MemorySegment {
            file_offset: 0x50c5000,
            runtime_start: 0xa02834000,
            size: 0x3f219f,
            kind: MemorySegmentKind::Ram,
        },
    ]
}

fn mov64_matches(bytes: &[u8], offsets: [usize; 4], register: u32, address: u64) -> bool {
    offsets.into_iter().enumerate().all(|(half, offset)| {
        let opcode = if half == 0 { 0xd2800000 } else { 0xf2800000 };
        instruction(bytes, offset)
            == Some(
                opcode
                    | ((half as u32) << 21)
                    | (((address >> (half * 16)) as u32 & 0xffff) << 5)
                    | register,
            )
    })
}

fn branch_matches(bytes: &[u8], address: u64, offset: usize, link: bool, target: u64) -> bool {
    instruction(bytes, offset).is_some_and(|word| {
        let opcode = if link { 0x94000000 } else { 0x14000000 };
        let displacement = i64::from(((word & 0x03ffffff) as i32) << 6 >> 6) * 4;
        word & 0xfc000000 == opcode
            && address
                .checked_add(offset as u64)
                .and_then(|pc| pc.checked_add_signed(displacement))
                == Some(target)
    })
}

fn body_range(address: u64, length: u64) -> Option<AddressRange> {
    Some(AddressRange {
        start: address,
        end: address.checked_add(length)?,
    })
}

impl Profile {
    pub(super) fn validate_z63_exit(&self, report: &mut ValidationReport) {
        let Some(exit) = &self.services.exit else {
            return;
        };
        if self.abi.task != Some(TaskFamily::Z63WorkerV1) {
            report.add(
                "abi.task",
                IssueKind::Unsupported,
                "Z63 exit requires z63_worker_v1",
            );
        }
        if self.identity.model != "z6iii"
            || self.identity.firmware != "2.00"
            || self.identity.container != Some(ContainerKind::AesCtr)
        {
            report.add(
                "identity",
                IssueKind::Unsupported,
                "Z63 exit is audited only for z6iii/2.00 AES-CTR EG-R1",
            );
        }
        if !self
            .checks
            .module_sha256
            .as_deref()
            .is_some_and(z63_module_identity_allowed)
        {
            report.add(
                "checks.module_sha256",
                IssueKind::Conflict,
                "Z63 exit requires official EG-R1 or explicit exact N22 DEV-stab identity",
            );
        }
        let expected_segments = z63_segments();
        if self.memory.xip_base != Some(Z63_XIP_BASE)
            || self.memory.module_size != Some(Z63_MODULE_SIZE)
            || self.memory.segments.len() != expected_segments.len()
            || !expected_segments
                .iter()
                .all(|segment| self.memory.segments.contains(segment))
            || self.memory.validated_segments().is_err()
        {
            report.add(
                "memory.segments",
                IssueKind::Conflict,
                "Z63 exit requires the audited EG-R1 XIP and initialized RAM mapping",
            );
        }
        if self.task.core != Some(1) || self.task.priority != Some(32) {
            report.add(
                "task",
                IssueKind::Unsupported,
                "Z63 exit supports only the candidate CPU0/core=1 priority=32 worker configuration",
            );
        }
        let callback_range = body_range(exit.input_callback, 16);
        if exit.input_callback % 8 != 0
            || !Z63_CALLBACK_RAM.contains(exit.input_callback, 16)
            || callback_range.is_none()
            || self.memory.segments.iter().any(|segment| {
                segment
                    .runtime_range()
                    .zip(callback_range)
                    .is_some_and(|(mapped, slot)| mapped.overlaps(&slot))
            })
        {
            report.add(
                "services.exit.input_callback",
                IssueKind::OutOfBounds,
                "callback/context must be the audited writable consecutive 16-byte RAM slot pair",
            );
        }
        if exit.bank != 1
            || exit.mask != 0xc000
            || exit.release_mask != 0x8000
            || exit.menu_release_code != 0x2a6
        {
            report.add("services.exit.bank", IssueKind::Unsupported, "Z63 exit requires bank 1, chord 0xc000, release bit 0x8000 and native zero-key code 0x2a6");
        }
        let mapping = &exit.menu_release_mapping;
        if mapping.name != "menu_release"
            || mapping.address != Z63_TABLE
            || mapping.element_bytes != 4
            || mapping.values != [0, 0x2a6]
        {
            report.add("services.exit.menu_release_mapping", IssueKind::Conflict, "Z63 release mapping must identify the beginning of the complete golden action table");
        }
        let mut names = BTreeSet::new();
        for body in &exit.bodies {
            let field = format!("services.exit.bodies.{}", body.name);
            let expected = Z63_EXIT_SPEC
                .iter()
                .find(|expected| expected.name == body.name);
            if !names.insert(body.name.as_str()) || expected.is_none() {
                report.add(
                    &field,
                    IssueKind::Invalid,
                    "unknown or duplicate Z63 exit role",
                );
            }
            if expected.is_some_and(|expected| {
                body.address != expected.address
                    || body.length != expected.length
                    || !hash_matches(&body.sha256, expected.sha256)
            }) {
                report.add(&field, IssueKind::Conflict, "Z63 role address, exact full length and SHA-256 must match the independent golden manifest");
            }
            if body.length == 0
                || body.length % 4 != 0
                || body.address % 4 != 0
                || !self
                    .memory
                    .is_xip_range(body.address, u64::from(body.length))
            {
                report.add(
                    &field,
                    IssueKind::OutOfBounds,
                    "Z63 exit body must be nonempty, 4-aligned and wholly inside audited XIP",
                );
            }
        }
        for expected in Z63_EXIT_SPEC {
            if !names.contains(expected.name) {
                report.add(
                    format!("services.exit.bodies.{}", expected.name),
                    IssueKind::Missing,
                    "Z63 exit requires every golden role exactly once",
                );
            }
        }
        let mut ranges = Vec::new();
        for body in &exit.bodies {
            if let Some(range) = body_range(body.address, u64::from(body.length)) {
                ranges.push((format!("services.exit.bodies.{}", body.name), range));
            }
        }
        let table_range = body_range(Z63_TABLE, Z63_TABLE_SIZE).expect("golden table range");
        ranges.push(("services.exit.menu_release_mapping".into(), table_range));
        if !self.memory.is_xip_range(Z63_TABLE, Z63_TABLE_SIZE) {
            report.add(
                "services.exit.menu_release_mapping",
                IssueKind::OutOfBounds,
                "the entire 0x958-byte action table must be in XIP",
            );
        }
        let loader = self
            .memory
            .link_base
            .zip(self.memory.link_size)
            .and_then(|(address, length)| body_range(address, length));
        if self.memory.link_base.is_some() && self.memory.link_size.is_some() && loader.is_none() {
            report.add(
                "memory.link_size",
                IssueKind::OutOfBounds,
                "loader range overflows",
            );
        }
        for (index, (field, range)) in ranges.iter().enumerate() {
            if self
                .memory
                .slack
                .as_ref()
                .is_some_and(|slack| slack.range().overlaps(range))
                || loader.is_some_and(|loader| loader.overlaps(range))
            {
                report.add(
                    field,
                    IssueKind::Conflict,
                    "Z63 exit evidence overlaps reserved slack or loader memory",
                );
            }
            if ranges[..index]
                .iter()
                .any(|(_, previous)| range.overlaps(previous))
            {
                report.add(
                    field,
                    IssueKind::Conflict,
                    "Z63 exit bodies and the complete action table must not overlap",
                );
            }
        }
        if callback_range.is_some_and(|slot| {
            self.memory
                .slack
                .as_ref()
                .is_some_and(|slack| slack.range().overlaps(&slot))
                || loader.is_some_and(|loader| loader.overlaps(&slot))
        }) {
            report.add(
                "services.exit.input_callback",
                IssueKind::Conflict,
                "callback/context slots overlap loader memory",
            );
        }
        if self.services.exec.bodies.iter().any(|body| {
            body_range(body.address, u64::from(body.length))
                .is_none_or(|range| range.overlaps(&table_range))
        }) || self.service_fingerprints.values().any(|fingerprint| {
            body_range(
                Z63_XIP_BASE.saturating_add(fingerprint.eg_off),
                fingerprint.stock.len() as u64,
            )
            .is_none_or(|range| range.overlaps(&table_range))
        }) {
            report.add(
                "services.exit.menu_release_mapping",
                IssueKind::Conflict,
                "the full native action table conflicts with declared code evidence",
            );
        }
        for (name, address, expected_words) in Z63_FINGERPRINTS {
            let declared = match *name {
                "exit.suspend" => Some(exit.suspend),
                "exit.resume" => Some(exit.resume),
                "exit.terminate" => Some(exit.terminate),
                "exit.restart" => Some(exit.restart),
                "worker_init" => self.services.worker_init,
                "worker_start" => self.services.worker_start,
                "flag_set" => self.services.flag_set,
                "registry_lookup" => self.services.registry_lookup,
                _ => None,
            };
            if declared != Some(*address)
                || name
                    .strip_prefix("exit.")
                    .or_else(|| (*name == "worker_init").then_some(*name))
                    .is_some_and(|role| {
                        self.exit_body(role)
                            .is_none_or(|body| body.address != *address)
                    })
            {
                report.add(
                    format!("services.{name}"),
                    IssueKind::Conflict,
                    "service must select the same audited entry as its golden role",
                );
            }
            let expected_bytes: Vec<u8> = expected_words
                .iter()
                .flat_map(|word| word.to_le_bytes())
                .collect();
            if !self
                .service_fingerprints
                .get(*name)
                .is_some_and(|fingerprint| {
                    fingerprint.eg_off == *address - Z63_XIP_BASE
                        && fingerprint.stock == expected_bytes
                })
            {
                report.add(format!("service_fingerprints.{name}"), IssueKind::FingerprintMismatch, "Z63 exit requires the complete audited 24-byte entry fingerprint at its golden offset");
            }
        }
    }

    fn z63_exit_slice<'a>(&self, module: &'a [u8], address: u64, length: u64) -> Option<&'a [u8]> {
        if !self.memory.is_xip_range(address, length) {
            return None;
        }
        let start = usize::try_from(self.memory.address_to_offset(address, length).ok()?).ok()?;
        module.get(start..start.checked_add(usize::try_from(length).ok()?)?)
    }

    pub(super) fn validate_z63_exit_bytes(&self, module: &[u8], report: &mut ValidationReport) {
        if self.services.exit.is_none() {
            return;
        }
        let before = report.issues.len();
        self.validate_z63_exit(report);
        if report.issues.len() != before {
            return;
        }
        if module.len() as u64 != Z63_MODULE_SIZE || !z63_module_identity_allowed(&sha256(module))
        {
            report.add(
                "checks.module_sha256",
                IssueKind::FingerprintMismatch,
                "Z63 exit bytes do not match official EG-R1 or explicit exact N22 DEV-stab identity",
            );
        }
        for expected in Z63_EXIT_SPEC {
            if !self
                .z63_exit_slice(module, expected.address, u64::from(expected.length))
                .is_some_and(|bytes| hash_matches(&sha256(bytes), expected.sha256))
            {
                report.add(
                    format!("services.exit.bodies.{}", expected.name),
                    IssueKind::FingerprintMismatch,
                    "complete Z63 role differs from the independent golden stock body",
                );
            }
        }
        for (name, address, words) in Z63_FINGERPRINTS {
            if !self
                .z63_exit_slice(module, *address, 24)
                .is_some_and(|bytes| instructions_match(bytes, 0, words))
            {
                report.add(
                    format!("service_fingerprints.{name}"),
                    IssueKind::FingerprintMismatch,
                    "actual service entry differs from the audited Z63 fingerprint",
                );
            }
        }
        if !self
            .z63_exit_slice(module, Z63_TABLE, Z63_TABLE_SIZE)
            .is_some_and(|bytes| {
                hash_matches(&sha256(bytes), Z63_TABLE_SHA)
                    && instructions_match(bytes, 0, &[0, 0x2a6])
            })
        {
            report.add(
                "services.exit.menu_release_mapping",
                IssueKind::FingerprintMismatch,
                "complete native 0x958-byte action table differs from golden stock",
            );
        }
        if report.issues.len() != before {
            return;
        }
        self.validate_z63_exit_relations(module, report);
    }

    fn validate_z63_exit_relations(&self, module: &[u8], report: &mut ValidationReport) {
        let Some(exit) = &self.services.exit else {
            return;
        };
        let words = |name: &str| {
            self.exit_body(name)
                .and_then(|body| self.exit_slice(module, body))
        };
        let check = |report: &mut ValidationReport, role: &str, matched: bool, message: &str| {
            if !matched {
                report.add(
                    format!("services.exit.bodies.{role}"),
                    IssueKind::Conflict,
                    message,
                );
            }
        };
        let registration = words("input_register").is_some_and(|bytes| {
            mov64_matches(bytes, [0, 8, 16, 24], 8, exit.input_callback)
                && exit
                    .input_callback
                    .checked_add(8)
                    .is_some_and(|context| mov64_matches(bytes, [4, 12, 20, 28], 9, context))
                && instructions_match(bytes, 32, &[0xf9000100, 0xf9000121, 0xd65f03c0])
        });
        check(
            report,
            "input_register",
            registration,
            "Z63 registration must write callback/context to the declared consecutive qwords",
        );
        let bank_address = self.exit_body("input_bank").map(|body| body.address);
        let invocation = words("input_worker")
            .zip(self.exit_body("input_worker"))
            .is_some_and(|(bytes, body)| {
                mov64_matches(bytes, [0x6d8, 0x6dc, 0x6e0, 0x6e4], 8, exit.input_callback)
                    && instructions_match(bytes, 0x6e8, &[0xf9400108, 0xb4000488])
                    && instruction(bytes, 0x704) == Some(0x360003c9)
                    && exit.input_callback.checked_add(8).is_some_and(|context| {
                        mov64_matches(bytes, [0x708, 0x710, 0x718, 0x720], 9, context)
                    })
                    && mov64_matches(bytes, [0x70c, 0x714, 0x71c, 0x724], 0, Z63_COMBINED)
                    && instructions_match(bytes, 0x728, &[0xf9400129, 0xf9000009, 0xd63f0100])
                    && mov64_matches(bytes, [0x20, 0x28, 0x30, 0x38], 22, Z63_COMBINED + 8)
                    && instruction(bytes, 0x40) == Some(0xaa1603e0)
                    && [0x54, 0x68, 0x7c]
                        .into_iter()
                        .enumerate()
                        .all(|(index, offset)| {
                            instruction(bytes, offset)
                                == Some(0x910002c0 | (((index as u32 + 1) * 20) << 10))
                        })
                    && bank_address.is_some_and(|target| {
                        [0x4c, 0x60, 0x74, 0x88]
                            .into_iter()
                            .all(|offset| branch_matches(bytes, body.address, offset, true, target))
                    })
            });
        check(report, "input_worker", invocation, "Z63 callback/context/enable gate and all four combined banks must retain their stock relationship");
        check(
            report,
            "input_bank",
            words("input_bank").is_some_and(|bytes| {
                instructions_match(
                    bytes,
                    0,
                    &[
                        0x4a010048, 0x29000801, 0x0a010109, 0x0a02010a, 0x29012408, 0xb900100a,
                        0xd65f03c0,
                    ],
                )
            }),
            "Z63 bank must retain current/previous/changed/pressed/released operations",
        );
        let initializer = words("worker_init")
            .zip(self.exit_body("worker_init"))
            .is_some_and(|(bytes, body)| {
                instructions_match(bytes, 0x10, &[0x91003441, 0x9100e000])
                    && branch_matches(bytes, body.address, 0x1c, true, 0x40d32938)
                    && instruction(bytes, 0x28) == Some(0xf90026b4)
                    && mov64_matches(bytes, [0x20, 0x2c, 0x34, 0x3c], 1, body.address + 72)
                    && self.exit_body("worker_create").is_some_and(|creator| {
                        branch_matches(bytes, body.address, 0x44, false, creator.address)
                    })
            });
        check(report, "worker_init", initializer, "Z63 three-argument initializer must create its message object, store callback and tail-call the audited creator");
        let creator = words("worker_create")
            .zip(self.exit_body("worker_create"))
            .is_some_and(|(bytes, body)| {
                branch_matches(bytes, body.address, 0x8c, true, 0x4018afb8)
                    && instruction(bytes, 0x90) == Some(0x2a0003f6)
                    && instruction(bytes, 0x98) == Some(0xb9000276)
                    && instructions_match(bytes, 0xc8, &[0x2a1f03e0, 0x2a1603e1, 0xaa1303e2])
                    && branch_matches(bytes, body.address, 0xd4, true, 0x40d33398)
                    && mov64_matches(bytes, [0x38, 0x40, 0x48, 0x54], 11, body.address + 0x114)
                    && instruction(bytes, 0x64) == Some(0xa9012ff3)
                    && instruction(bytes, 0xa0) == Some(0xf9000675)
            });
        check(
            report,
            "worker_create",
            creator,
            "Z63 creator must retain kernel id, registry id and wrapper/trampoline entry",
        );
        let worker_start = self.services.worker_start.and_then(|address| {
            self.z63_exit_slice(module, address, 8)
                .map(|bytes| (bytes, address))
        });
        let start_matches = worker_start.is_some_and(|(bytes, address)| {
            instruction(bytes, 0) == Some(0xaa0003e1)
                && branch_matches(bytes, address, 4, false, 0x40d33e98)
        }) && self.z63_exit_slice(module, 0x40d33e78, 16).is_some_and(
            |bytes| instructions_match(bytes, 0, &[0xf9401408, 0xf9400401, 0xaa0803e0, 0xd61f0020]),
        ) && self.z63_exit_slice(module, 0x40d33e98, 0x3c).is_some_and(
            |bytes| {
                instruction(bytes, 0x14) == Some(0xf9001401)
                    && branch_matches(bytes, 0x40d33e98, 0x30, true, exit.restart)
            },
        );
        check(report, "worker_create", start_matches, "Z63 worker start must reuse wrapper+0x28 self, wrapper+8 entry and the same kernel restart id");
        let action = words("input_action")
            .zip(self.exit_body("input_action"))
            .is_some_and(|(bytes, body)| {
                mov64_matches(
                    bytes,
                    [8, 0x10, 0x18, 0x20],
                    19,
                    exit.menu_release_mapping.address,
                ) && instruction(bytes, 0xc) == Some(0x52802561)
                    && branch_matches(bytes, body.address, 0x28, true, 0x403fef1c)
                    && instruction(bytes, 0x2c) == Some(0x7104a81f)
                    && instructions_match(bytes, 0x34, &[0x8b204e68, 0xb9400513])
            });
        check(
            report,
            "input_action",
            action,
            "Z63 native lookup must use the full declared table, 0x12b count and 0x12a bound",
        );
        let suspend =
            words("suspend")
                .zip(self.exit_body("suspend"))
                .is_some_and(|(bytes, body)| {
                    mov64_matches(bytes, [0x34, 0x3c, 0x40, 0x44], 8, 0xa02bd22c0)
                        && mov64_matches(bytes, [0x9c, 0xa4, 0xa8, 0xac], 8, 0xa04d11078)
                        && instruction(bytes, 0x134) == Some(0x39406268)
                        && instructions_match(bytes, 0x140, &[0x37100368, 0x321e0108])
                        && instruction(bytes, 0x14c) == Some(0x39006268)
                        && instruction(bytes, 0x168) == Some(0x52800088)
                        && instruction(bytes, 0x170) == Some(0x39006268)
                        && branch_matches(bytes, body.address, 0x17c, true, 0x4018a4fc)
                        && instruction(bytes, 0x1ac) == Some(0x12800553)
                });
        check(report, "suspend", suspend, "Z63 suspend must retain task bounds/table, TCB+0x18 bit2, ready removal and failure return");
        let resume = words("resume")
            .zip(self.exit_body("resume"))
            .is_some_and(|(bytes, body)| {
                mov64_matches(bytes, [0x40, 0x44, 0x48, 0x4c], 9, 0xa02bd22c0)
                    && mov64_matches(bytes, [0x5c, 0x64, 0x6c, 0x74], 9, 0xa04d11078)
                    && instructions_match(bytes, 0xdc, &[0x39406268, 0x37100168, 0x12800513])
                    && instruction(bytes, 0x114) == Some(0x52800037)
                    && instruction(bytes, 0x11c) == Some(0x39006277)
                    && branch_matches(bytes, body.address, 0x128, true, 0x4018a478)
                    && instruction(bytes, 0x148) == Some(0x121d7908)
                    && instruction(bytes, 0x150) == Some(0x39006268)
            });
        check(report, "resume", resume, "Z63 resume must test bit2, restore pure suspend to ready or clear only bit2 for wait+suspend");
        let terminate = words("terminate")
            .zip(self.exit_body("terminate"))
            .is_some_and(|(bytes, body)| {
                instructions_match(bytes, 0x38, &[0x12800233, 0x71000408, 0x5400068b])
                    && mov64_matches(bytes, [0x44, 0x48, 0x4c, 0x50], 9, 0xa02bd22c0)
                    && mov64_matches(bytes, [0x60, 0x68, 0x70, 0x78], 9, 0xa04d11078)
                    && instructions_match(
                        bytes,
                        0xe4,
                        &[
                            0xf9400109, 0xeb09027f, 0x54000260, 0xf9401278, 0xeb08031f, 0x54000280,
                        ],
                    )
                    && instruction(bytes, 0x140) == Some(0x12800373)
                    && branch_matches(bytes, body.address, 0x1d4, true, 0x4018a1ac)
            });
        check(report, "terminate", terminate, "Z63 terminate must retain positive-id bounds, current-task rejection, same-PCB gate and dormant transition");
        let restart =
            words("restart")
                .zip(self.exit_body("restart"))
                .is_some_and(|(bytes, body)| {
                    mov64_matches(bytes, [0x30, 0x38, 0x3c, 0x40], 8, 0xa02bd22c0)
                        && mov64_matches(bytes, [0x94, 0x9c, 0xa0, 0xa4], 8, 0xa04d11078)
                        && instructions_match(
                            bytes,
                            0x110,
                            &[0x39406008, 0x34000148, 0x39406c08, 0x37000228],
                        )
                        && instructions_match(bytes, 0x124, &[0x32000109, 0x52800028, 0x39006c09])
                        && branch_matches(bytes, body.address, 0x140, true, 0x4018a1d4)
                        && instruction(bytes, 0x160) == Some(0x12800553)
                })
                && self
                    .z63_exit_slice(module, 0x4018a1d4, 0x2c)
                    .is_some_and(|bytes| {
                        mov64_matches(bytes, [0xc, 0x10, 0x14, 0x1c], 8, 0x40190c1c)
                            && instruction(bytes, 0x24) == Some(0xa902a269)
                    });
        check(report, "restart", restart, "Z63 restart must retain dormant context reconstruction and active activation/overflow handling; runtime mapping remains unverified");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ExecutionBody, ExecutionTable, ExitServices, ServiceFingerprint};

    fn fixture() -> Profile {
        let mut profile = Profile::draft("z6iii", "2.00");
        profile.identity.container = Some(ContainerKind::AesCtr);
        profile.abi.task = Some(TaskFamily::Z63WorkerV1);
        profile.task.core = Some(1);
        profile.task.priority = Some(32);
        profile.checks.module_sha256 = Some(Z63_MODULE_SHA.into());
        profile.memory.xip_base = Some(Z63_XIP_BASE);
        profile.memory.module_size = Some(Z63_MODULE_SIZE);
        profile.memory.segments = z63_segments().to_vec();
        profile.services.worker_init = Some(0x40c00bd4);
        profile.services.worker_start = Some(0x40c00c54);
        profile.services.flag_set = Some(0x40182490);
        profile.services.registry_lookup = Some(0x40d33410);
        profile.services.exit = Some(ExitServices {
            input_callback: Z63_CALLBACK,
            bank: 1,
            mask: 0xc000,
            release_mask: 0x8000,
            menu_release_code: 0x2a6,
            menu_release_mapping: ExecutionTable {
                name: "menu_release".into(),
                address: Z63_TABLE,
                element_bytes: 4,
                values: vec![0, 0x2a6],
            },
            suspend: 0x4018da5c,
            resume: 0x4018dc38,
            terminate: 0x4018bf14,
            restart: 0x4018b53c,
            bodies: Z63_EXIT_SPEC
                .iter()
                .map(|body| ExecutionBody {
                    name: body.name.into(),
                    address: body.address,
                    length: body.length,
                    sha256: body.sha256.into(),
                })
                .collect(),
        });
        for (name, address, words) in Z63_FINGERPRINTS {
            profile.service_fingerprints.insert(
                (*name).into(),
                ServiceFingerprint {
                    eg_off: *address - Z63_XIP_BASE,
                    stock: words.iter().flat_map(|word| word.to_le_bytes()).collect(),
                },
            );
        }
        profile
    }

    fn validate(profile: &Profile) -> ValidationReport {
        let mut report = ValidationReport::default();
        profile.validate_exit(&mut report);
        report
    }

    #[test]
    fn z63_golden_manifest_is_complete_and_round_trips() {
        let profile = fixture();
        assert_eq!(Z63_EXIT_SPEC.len(), 10);
        assert_eq!(
            Profile::from_toml(&profile.to_toml().unwrap()).unwrap(),
            profile
        );
        assert!(validate(&profile).is_valid());
        let mut uppercase = profile;
        uppercase.checks.module_sha256 = Some(Z63_MODULE_SHA.to_uppercase());
        for body in &mut uppercase.services.exit.as_mut().unwrap().bodies {
            body.sha256.make_ascii_uppercase();
        }
        assert!(validate(&uppercase).is_valid());
    }

    #[test]
    fn z63_each_role_requires_exact_name_length_address_and_golden_hash() {
        for role in 0..Z63_EXIT_SPEC.len() {
            for variant in 0..8 {
                let mut profile = fixture();
                let exit = profile.services.exit.as_mut().unwrap();
                match variant {
                    0 => {
                        exit.bodies.remove(role);
                    }
                    1 => exit.bodies.push(exit.bodies[role].clone()),
                    2 => exit.bodies[role].name = "unknown".into(),
                    3 => exit.bodies[role].length -= 4,
                    4 => exit.bodies[role].length += 4,
                    5 => exit.bodies[role].address += 4,
                    6 => exit.bodies[role].sha256 = "0".repeat(64),
                    _ => {
                        exit.bodies[role].name =
                            Z63_EXIT_SPEC[(role + 1) % Z63_EXIT_SPEC.len()].name.into()
                    }
                }
                assert!(
                    !validate(&profile).is_valid(),
                    "role {role} variant {variant}"
                );
                let mut bytes_report = ValidationReport::default();
                profile.validate_exit_bytes(&[], &mut bytes_report);
                assert!(
                    !bytes_report.is_valid(),
                    "byte dispatch bypass: {role}/{variant}"
                );
            }
        }
    }

    #[test]
    fn z63_identity_mapping_slot_and_loader_conflicts_are_refused() {
        for variant in 0..25 {
            let mut profile = fixture();
            match variant {
                0 => profile.identity.model = "z8".into(),
                1 => profile.identity.firmware = "2.01".into(),
                2 => profile.identity.container = None,
                3 => profile.checks.module_sha256 = None,
                4 => profile.checks.module_sha256 = Some("7276".repeat(16)),
                5 => profile.memory.xip_base = Some(Z63_XIP_BASE + 4),
                6 => profile.memory.module_size = Some(Z63_MODULE_SIZE + 4),
                7 => profile.memory.segments[0].file_offset += 4,
                8 => profile.memory.segments[0].size -= 4,
                9 => profile.memory.segments[1].runtime_start += 8,
                10 => profile.task.core = Some(2),
                11 => profile.task.priority = Some(27),
                12 => profile.services.exit.as_mut().unwrap().input_callback += 8,
                13 => profile.services.exit.as_mut().unwrap().input_callback = 0x80000,
                14 => profile.services.exit.as_mut().unwrap().input_callback = u64::MAX - 7,
                15 => profile.services.exit.as_mut().unwrap().bodies[0].address = u64::MAX - 3,
                16 => {
                    profile.services.exit.as_mut().unwrap().bodies[0].address =
                        profile.services.exit.as_ref().unwrap().bodies[1].address
                }
                17 => {
                    profile.memory.slack = Some(crate::Slack {
                        start: Z63_TABLE + 16,
                        end: Z63_TABLE + 24,
                        require_zero: true,
                    })
                }
                18 => {
                    profile.memory.link_base = Some(Z63_TABLE + 16);
                    profile.memory.link_size = Some(16);
                }
                19 => {
                    profile.memory.link_base = Some(Z63_CALLBACK);
                    profile.memory.link_size = Some(16);
                }
                20 => profile.services.exec.bodies.push(ExecutionBody {
                    name: "code".into(),
                    address: Z63_TABLE + 16,
                    length: 4,
                    sha256: "0".repeat(64),
                }),
                21 => {
                    profile.memory.link_base = Some(u64::MAX - 7);
                    profile.memory.link_size = Some(16);
                }
                22 => profile.services.exit.as_mut().unwrap().input_callback = 0,
                23 => profile.memory.segments.push(profile.memory.segments[0]),
                _ => profile.services.exit.as_mut().unwrap().input_callback += 1,
            }
            assert!(!validate(&profile).is_valid(), "variant {variant}");
        }
    }

    #[test]
    fn z63_services_fingerprints_and_release_mapping_are_locked() {
        for (name, _, _) in Z63_FINGERPRINTS {
            for variant in 0..4 {
                let mut profile = fixture();
                match variant {
                    0 => {
                        profile.service_fingerprints.remove(*name);
                    }
                    1 => profile.service_fingerprints.get_mut(*name).unwrap().eg_off += 4,
                    2 => profile.service_fingerprints.get_mut(*name).unwrap().stock[0] ^= 1,
                    _ => {
                        profile
                            .service_fingerprints
                            .get_mut(*name)
                            .unwrap()
                            .stock
                            .pop();
                    }
                }
                assert!(!validate(&profile).is_valid(), "{name}/{variant}");
            }
        }
        for variant in 0..13 {
            let mut profile = fixture();
            let exit = profile.services.exit.as_mut().unwrap();
            match variant {
                0 => exit.menu_release_code = 0x279,
                1 => exit.bank = 0,
                2 => exit.mask = 0x8000,
                3 => exit.release_mask = 0x4000,
                4 => exit.menu_release_mapping.address += 8,
                5 => exit.menu_release_mapping.name = "other".into(),
                6 => exit.menu_release_mapping.element_bytes = 8,
                7 => exit.menu_release_mapping.values.push(0),
                8 => exit.menu_release_mapping.values[1] = 0x279,
                9 => exit.terminate += 4,
                10 => profile.services.worker_init = None,
                11 => profile.services.worker_start = Some(0x40c00c58),
                _ => profile.services.flag_set = Some(0x40182494),
            }
            assert!(!validate(&profile).is_valid(), "variant {variant}");
        }
    }

    #[test]
    fn z63_dispatch_refuses_cross_family_and_preserves_optional_exit() {
        for family in [None, Some(TaskFamily::Z8WorkerV1)] {
            let mut profile = fixture();
            profile.abi.task = family;
            assert!(!validate(&profile).is_valid());
            let mut report = ValidationReport::default();
            profile.validate_exit_bytes(&[], &mut report);
            assert!(!report.is_valid());
            profile.services.exit = None;
            assert!(validate(&profile).is_valid());
            let mut report = ValidationReport::default();
            profile.validate_exit_bytes(&[], &mut report);
            assert!(report.is_valid());
        }
        let mut profile = fixture();
        profile.services.exit = None;
        assert!(validate(&profile).is_valid());
    }

    #[test]
    fn z63_mov_and_signed_branch_decoders_reject_wrong_registers_and_opcode() {
        let mut bytes = vec![0; 16];
        for (half, chunk) in bytes.chunks_mut(4).enumerate() {
            let opcode = if half == 0 { 0xd2800000 } else { 0xf2800000 };
            let word = opcode
                | ((half as u32) << 21)
                | (((Z63_CALLBACK >> (half * 16)) as u32 & 0xffff) << 5)
                | 8;
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        assert!(mov64_matches(&bytes, [0, 4, 8, 12], 8, Z63_CALLBACK));
        assert!(!mov64_matches(&bytes, [0, 4, 8, 12], 9, Z63_CALLBACK));
        assert!(!mov64_matches(&bytes[..12], [0, 4, 8, 12], 8, Z63_CALLBACK));
        assert!(branch_matches(
            &0x17ffffffu32.to_le_bytes(),
            0x100,
            0,
            false,
            0xfc
        ));
        assert!(!branch_matches(
            &0x17ffffffu32.to_le_bytes(),
            0x100,
            0,
            true,
            0xfc
        ));
        assert!(!branch_matches(
            &0x17ffffffu32.to_le_bytes(),
            0,
            0,
            false,
            u64::MAX - 3
        ));
    }

    fn stock_module() -> Vec<u8> {
        let path = std::env::var_os("NLR_Z63_EXIT_MODULE")
            .or_else(|| std::env::var_os("NLOADER_Z63_EXIT_STOCK"))
            .expect("set NLR_Z63_EXIT_MODULE to the read-only official EG-R1 module");
        let module = std::fs::read(path).expect("read official module");
        assert_eq!(sha256(&module), Z63_MODULE_SHA);
        module
    }

    #[test]
    #[ignore = "requires the read-only official EG-R1 module via NLOADER_Z63_EXIT_STOCK"]
    fn z63_official_stock_passes_manifest_and_relationship_validation() {
        let profile = fixture();
        let module = stock_module();
        let mut report = ValidationReport::default();
        profile.validate_exit_bytes(&module, &mut report);
        assert!(report.is_valid(), "{:?}", report.issues);
    }

    #[test]
    #[ignore = "requires official module and candidate profile via NLR_Z63_EXIT_MODULE/NLR_Z63_EXIT_PROFILE"]
    fn z63_real_candidate_profile_and_official_module_static_golden() {
        let module = stock_module();
        let path = std::env::var_os("NLR_Z63_EXIT_PROFILE")
            .expect("set NLR_Z63_EXIT_PROFILE to the complete candidate TOML");
        let text = std::fs::read_to_string(path).expect("read candidate profile");
        let profile = Profile::from_toml(&text).expect("parse candidate profile");
        assert!(profile.services.exit.is_some());
        assert_eq!(profile.abi.task, Some(TaskFamily::Z63WorkerV1));
        let mut report = ValidationReport::default();
        profile.validate_exit(&mut report);
        profile.validate_exit_bytes(&module, &mut report);
        assert!(report.is_valid(), "{:?}", report.issues);
        eprintln!("CANDIDATE: official EG-R1 module and supplied profile pass static exit validation; restart execution and feature availability remain UNKNOWN");
    }

    #[test]
    #[ignore = "requires the read-only official EG-R1 module via NLOADER_Z63_EXIT_STOCK"]
    fn z63_stock_semantic_and_rehashed_mutations_are_refused() {
        let profile = fixture();
        let mut module = stock_module();
        for expected in Z63_EXIT_SPEC {
            let start = (expected.address - Z63_XIP_BASE) as usize;
            module[start] ^= 1;
            let mut tampered = profile.clone();
            tampered.checks.module_sha256 = Some(sha256(&module));
            tampered
                .services
                .exit
                .as_mut()
                .unwrap()
                .bodies
                .iter_mut()
                .find(|body| body.name == expected.name)
                .unwrap()
                .sha256 = sha256(&module[start..start + expected.length as usize]);
            let mut report = ValidationReport::default();
            tampered.validate_exit_bytes(&module, &mut report);
            assert!(!report.is_valid(), "rehashed {}", expected.name);
            module[start] ^= 1;
        }
        for (role, offsets) in [
            ("input_register", &[0usize, 4, 32, 36, 40][..]),
            (
                "input_worker",
                &[
                    0x20, 0x4c, 0x54, 0x60, 0x68, 0x74, 0x7c, 0x88, 0x6d8, 0x6e8, 0x6ec, 0x704,
                    0x708, 0x70c, 0x728, 0x72c, 0x730,
                ][..],
            ),
            ("input_bank", &[0, 4, 8, 12, 16, 20, 24][..]),
            ("worker_init", &[0x10, 0x14, 0x1c, 0x20, 0x28, 0x44][..]),
            (
                "worker_create",
                &[0x38, 0x64, 0x8c, 0x90, 0x98, 0xa0, 0xc8, 0xcc, 0xd0, 0xd4][..],
            ),
            (
                "input_action",
                &[8, 0xc, 0x10, 0x18, 0x20, 0x28, 0x2c, 0x34, 0x38][..],
            ),
            (
                "suspend",
                &[
                    0x34, 0x9c, 0x134, 0x140, 0x144, 0x14c, 0x168, 0x170, 0x17c, 0x1ac,
                ][..],
            ),
            (
                "resume",
                &[
                    0x40, 0x5c, 0xdc, 0xe0, 0xe4, 0x114, 0x11c, 0x128, 0x148, 0x150,
                ][..],
            ),
            (
                "terminate",
                &[
                    0x38, 0x3c, 0x44, 0x60, 0xe4, 0xe8, 0xec, 0xf0, 0xf4, 0xf8, 0x140, 0x1d4,
                ][..],
            ),
            (
                "restart",
                &[
                    0x30, 0x94, 0x110, 0x114, 0x118, 0x11c, 0x124, 0x128, 0x12c, 0x140, 0x160,
                ][..],
            ),
        ] {
            let body = profile.exit_body(role).unwrap();
            for offset in offsets {
                let position = (body.address - Z63_XIP_BASE) as usize + offset;
                module[position] ^= 1;
                let mut report = ValidationReport::default();
                profile.validate_z63_exit_relations(&module, &mut report);
                assert!(
                    report
                        .issues
                        .iter()
                        .any(|issue| issue.field == format!("services.exit.bodies.{role}")),
                    "semantic {role}+{offset:x}: {:?}",
                    report.issues
                );
                module[position] ^= 1;
            }
        }
        for offset in [0, 4, 16, 0x950] {
            let position = (Z63_TABLE - Z63_XIP_BASE) as usize + offset;
            module[position] ^= 1;
            let mut report = ValidationReport::default();
            profile.validate_exit_bytes(&module, &mut report);
            assert!(report
                .issues
                .iter()
                .any(|issue| issue.field == "services.exit.menu_release_mapping"));
            module[position] ^= 1;
        }
        let position =
            (profile.exit_body("input_worker").unwrap().address - Z63_XIP_BASE) as usize + 0x730;
        module[position] ^= 1;
        let mut report = ValidationReport::default();
        profile.validate_exit_bytes(&module, &mut report);
        assert!(report
            .issues
            .iter()
            .any(|issue| issue.field == "services.exit.bodies.input_worker"));
        module[position] ^= 1;
        let mut z8 = profile;
        z8.abi.task = Some(TaskFamily::Z8WorkerV1);
        let mut report = ValidationReport::default();
        z8.validate_exit_bytes(&module, &mut report);
        assert!(!report.is_valid());
    }
}
