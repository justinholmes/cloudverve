use cv_api::{
    values::{AttachMethod, PerformanceClass, ReplicaLayout},
    ApiError, OperationUpdate,
};
use serde_json::Value;
use uuid::Uuid;

use super::{
    validate_edge, CommittedStep, DiskIntent, MutationKind, StepAdvance, StepPhase, StepTransition,
};
use crate::{
    model::{Attachment, DiskSettings, IoLimits, NodeBoot},
    operation::DiskIdentity,
    placement::Placement,
};

const PHASES: &[StepPhase] = &[
    StepPhase::Admitted,
    StepPhase::Prepare,
    StepPhase::Initialize,
    StepPhase::Fence,
    StepPhase::TakeoverFence,
    StepPhase::Demote,
    StepPhase::Promote,
    StepPhase::Map,
    StepPhase::ApplyLimits,
    StepPhase::Grow,
    StepPhase::Capture,
    StepPhase::Copy,
    StepPhase::Remove,
    StepPhase::Verify,
    StepPhase::Cleanup,
    StepPhase::Finalize,
];

#[derive(Clone, Copy, Debug)]
enum DiskCase {
    None,
    New,
    Existing,
    ExistingPrimary,
    DisklessPrimary,
    Reconnect,
    Handoff,
}

fn fixture(kind: MutationKind, disk_case: DiskCase) -> CommittedStep {
    let mut disks = Vec::new();
    if !matches!(disk_case, DiskCase::None) {
        let uid = Uuid::from_u128(1);
        let old = Attachment {
            disk_uid: uid,
            vm_uid: Uuid::from_u128(2),
            compute: NodeBoot {
                node_id: "host".into(),
                boot_id: Uuid::from_u128(3),
            },
            method: AttachMethod::NvmeTcp,
            generation: 1,
        };
        let identity = DiskIdentity {
            uid,
            membership_revision: 1,
            attachment_generation: 1,
            attachment: None,
            primary_epoch: 0,
            primary: None,
        };
        let before = match disk_case {
            DiskCase::Reconnect | DiskCase::Handoff => Some(DiskIdentity {
                attachment: Some(old.clone()),
                ..identity.clone()
            }),
            DiskCase::Existing => Some(identity.clone()),
            DiskCase::DisklessPrimary => Some(DiskIdentity {
                attachment: Some(Attachment {
                    method: AttachMethod::DrbdDiskless,
                    ..old.clone()
                }),
                primary_epoch: 1,
                primary: Some(crate::model::ServingPrimary {
                    node: old.compute.clone(),
                    epoch: 1,
                }),
                ..identity.clone()
            }),
            DiskCase::ExistingPrimary => Some(DiskIdentity {
                primary_epoch: 1,
                primary: Some(crate::model::ServingPrimary {
                    node: old.compute.clone(),
                    epoch: 1,
                }),
                ..identity.clone()
            }),
            _ => None,
        };
        let after = DiskIdentity {
            attachment: Some(if matches!(disk_case, DiskCase::Handoff) {
                Attachment {
                    method: AttachMethod::DrbdDiskless,
                    generation: 2,
                    ..old
                }
            } else {
                old
            }),
            ..identity
        };
        disks.push(DiskIntent {
            name: "disk".into(),
            old: before,
            intended: after,
            cmek: None,
            placement: Placement {
                disk_name: "disk".into(),
                disk_uid: uid,
                layout: ReplicaLayout::TwoDiskful,
                settings: DiskSettings {
                    size_gib: 1,
                    class: PerformanceClass::Standard,
                    limits: IoLimits {
                        iops: 500,
                        mbps: 125,
                    },
                },
                members: vec![],
                consumer: None,
            },
        });
    }
    CommittedStep {
        operation_id: "op".into(),
        step_id: "admitted".into(),
        reissue: None,
        primary_recovery: None,
        kind,
        transition: StepTransition {
            phase: StepPhase::Admitted,
            disks,
            required_evidence: vec![],
        },
        snapshot: None,
        vm: None,
        observed_disks: vec![],
        observed_snapshot: None,
        receipts: vec![],
    }
}

fn check_edges(from: StepPhase) {
    use DiskCase::*;
    use MutationKind::{
        Attach, Clone, Create, CreateSnapshot, CreateVm, Delete, DeleteSnapshot, Detach,
        Performance, Recover, Transfer,
    };
    use StepPhase::*;

    let graphs: &[(MutationKind, DiskCase, &[StepPhase], bool)] = &[
        (
            Recover,
            Handoff,
            &[Prepare, Fence, Promote, Map, ApplyLimits, Verify],
            true,
        ),
        (Create, New, &[Prepare, Initialize, Verify], true),
        (Clone, New, &[Prepare, Initialize, Copy, Verify], true),
        (CreateVm, None, &[Prepare, Verify], true),
        (
            CreateVm,
            New,
            &[Prepare, Initialize, Promote, Map, ApplyLimits, Verify],
            true,
        ),
        (
            CreateVm,
            Existing,
            &[Prepare, Promote, Map, ApplyLimits, Verify],
            true,
        ),
        (
            CreateVm,
            ExistingPrimary,
            &[Prepare, Fence, Promote, Map, ApplyLimits, Verify],
            true,
        ),
        (
            Attach,
            ExistingPrimary,
            &[Prepare, Fence, Promote, Map, ApplyLimits, Verify],
            true,
        ),
        (
            Attach,
            Existing,
            &[Prepare, Promote, Map, ApplyLimits, Verify],
            true,
        ),
        (
            Attach,
            Reconnect,
            &[Prepare, Promote, Map, ApplyLimits, Verify],
            true,
        ),
        (
            Attach,
            Handoff,
            &[Prepare, Fence, Promote, Map, ApplyLimits, Verify],
            true,
        ),
        (
            Transfer,
            Handoff,
            &[Prepare, Fence, Promote, Map, ApplyLimits, Verify],
            true,
        ),
        (Detach, Existing, &[Prepare, Fence, Verify], false),
        (
            Detach,
            DisklessPrimary,
            &[Prepare, Fence, Demote, Verify],
            false,
        ),
        (
            MutationKind::Grow,
            Existing,
            &[Prepare, Grow, Verify],
            false,
        ),
        (
            Performance,
            Existing,
            &[Prepare, ApplyLimits, Verify],
            false,
        ),
        (Delete, Existing, &[Prepare, Fence, Remove, Verify], false),
        (CreateSnapshot, Existing, &[Prepare, Capture, Verify], true),
        (DeleteSnapshot, Existing, &[Prepare, Remove, Verify], false),
    ];
    for &(kind, case, chain, can_abort) in graphs {
        let admitted = fixture(kind, case);
        let mut previous = admitted.clone();
        previous.transition.phase = from;
        let successor = if from == Admitted {
            Some(Prepare)
        } else if kind == Recover && from == TakeoverFence {
            Some(Promote)
        } else {
            chain
                .iter()
                .position(|phase| *phase == from)
                .and_then(|index| chain.get(index + 1))
                .copied()
        };
        for &to in PHASES {
            for (outcome, operation) in [
                ("running", OperationUpdate::Running),
                ("pending", OperationUpdate::Pending),
                ("success", OperationUpdate::Succeeded(Value::Null)),
                (
                    "failure",
                    OperationUpdate::Failed(ApiError::Internal("test".into())),
                ),
            ] {
                let legal = match outcome {
                    "running" | "pending" => {
                        successor == Some(to)
                            || (to == Cleanup && can_abort && chain.contains(&from))
                    }
                    "success" => from == Verify && to == Finalize,
                    "failure" => from == Cleanup && to == Finalize && can_abort,
                    _ => unreachable!(),
                };
                let advance = StepAdvance {
                    step_id: "next".into(),
                    transition: StepTransition {
                        phase: to,
                        ..previous.transition.clone()
                    },
                    receipts: vec![],
                    disks: vec![],
                    snapshot: Option::None,
                    reservations: vec![],
                    operation,
                };
                let result = validate_edge(&admitted, &previous, &advance);
                assert_eq!(
                    result.is_ok(),
                    legal,
                    "{kind:?}/{case:?}: {from:?} -> {to:?} ({outcome})"
                );
                if !legal {
                    assert!(matches!(result, Err(ApiError::FailedPrecondition(_))));
                }
            }
        }
    }
}

macro_rules! test_illegal_edges {
    ($($test:ident: $phase:ident),+ $(,)?) => {$(
        #[test]
        fn $test() { check_edges(StepPhase::$phase); }
    )+};
}

test_illegal_edges! {
    illegal_edges_from_admitted: Admitted,
    illegal_edges_from_prepare: Prepare,
    illegal_edges_from_initialize: Initialize,
    illegal_edges_from_fence: Fence,
    illegal_edges_from_takeover_fence: TakeoverFence,
    illegal_edges_from_demote: Demote,
    illegal_edges_from_promote: Promote,
    illegal_edges_from_map: Map,
    illegal_edges_from_apply_limits: ApplyLimits,
    illegal_edges_from_grow: Grow,
    illegal_edges_from_capture: Capture,
    illegal_edges_from_copy: Copy,
    illegal_edges_from_remove: Remove,
    illegal_edges_from_verify: Verify,
    illegal_edges_from_cleanup: Cleanup,
    illegal_edges_from_finalize: Finalize,
}
