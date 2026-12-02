use cv_api::{
    values::{AttachMethod, DiskType, PerformanceClass, ReplicaLayout},
    ApiError,
};
use cv_iam::{ResourceKind, ResourceName};
use cv_kms::WrappedDek;
use cv_node_inventory::storage::{DiskfulMedia, MediaKind};
use cv_storage::{
    model::{
        effective_limits, resolve_layout, validate_attachment_method, Attachment, BackingVolume,
        DeploymentProfile, DiskLifecycle, DiskRecord, DiskSettings, IoLimits, Membership, NodeBoot,
        PerformancePlacement, Redundancy, ReplicaObservation, ReplicaRecord, ReplicaRole,
        ReplicaState, RequestedLimits, ServingPrimary, SnapshotCopy, SnapshotLifecycle,
        SnapshotRecord,
    },
    views::{DiskView, SnapshotView},
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::json;
use uuid::Uuid;

const DISK: &str = "projects/sample-project/zones/east-a/disks/data";
const SNAPSHOT: &str = "projects/sample-project/zones/east-a/disks/data/snapshots/first";

fn wire<T: DeserializeOwned + Serialize + PartialEq + std::fmt::Debug + Copy>(
    values: &[(T, &str)],
) {
    for &(value, expected) in values {
        assert_eq!(serde_json::to_value(value).unwrap(), expected);
        assert_eq!(serde_json::from_value::<T>(json!(expected)).unwrap(), value);
        assert!(serde_json::from_value::<T>(json!(expected.to_uppercase())).is_err());
    }
}

#[test]
fn disk_snapshot_names_and_enums_are_canonical() {
    use DeploymentProfile::{Evaluation, Production};
    use ReplicaLayout::{Single, ThreeDiskful, TwoDiskful};

    let name = ResourceName::parse(DISK).unwrap();
    let snapshot = ResourceName::parse(SNAPSHOT).unwrap();
    assert_eq!(name.kind(), ResourceKind::Disk);
    assert_eq!(snapshot.kind(), ResourceKind::DiskSnapshot);
    assert_eq!(snapshot.parent_disk(), Some(name));
    assert_eq!(name.parent_disk(), None);
    assert!(ResourceName::parse(&format!("{DISK}/snapshots/{}", "s".repeat(63))).is_ok());
    for invalid in [
        format!("{DISK}/snapshots"),
        format!("{DISK}/snapshots/"),
        format!("{DISK}/snapshots/{}", "s".repeat(64)),
        format!("{DISK}/snapshots/-lower"),
        format!("{DISK}/snapshots/UPPER"),
        format!("{DISK}/snapshots/a/b"),
        format!("{DISK}/snapshots/á"),
        SNAPSHOT.replace("sample-project", "small"),
        SNAPSHOT.replace("east-a", "East-A"),
    ] {
        assert!(ResourceName::parse(&invalid).is_err(), "{invalid}");
    }

    wire(&[(DiskType::Local, "local"), (DiskType::Zonal, "zonal")]);
    wire(&[
        (Single, "single"),
        (TwoDiskful, "two-diskful"),
        (ThreeDiskful, "three-diskful"),
    ]);
    wire(&[
        (PerformanceClass::Standard, "standard"),
        (PerformanceClass::Performance, "performance"),
    ]);
    wire(&[
        (AttachMethod::NvmeTcp, "nvme-tcp"),
        (AttachMethod::DrbdDiskless, "drbd-diskless"),
    ]);
    for name in ["regional", "zone-redundant"] {
        assert!(serde_json::from_value::<DiskType>(json!(name)).is_err());
    }
    assert_eq!(
        resolve_layout(DiskType::default(), None, Production).unwrap(),
        TwoDiskful
    );
    assert_eq!(
        resolve_layout(DiskType::Zonal, Some(ThreeDiskful), Production).unwrap(),
        ThreeDiskful
    );
    assert_eq!(
        resolve_layout(DiskType::Local, None, Evaluation).unwrap(),
        Single
    );
    for (kind, layout, profile) in [
        (DiskType::Local, None, Production),
        (DiskType::Local, Some(TwoDiskful), Evaluation),
        (DiskType::Zonal, Some(Single), Production),
    ] {
        let error = resolve_layout(kind, layout, profile).unwrap_err().detail();
        assert_eq!(error.status, "INVALID_ARGUMENT");
        assert_eq!(error.code, 400);
    }
    assert!(validate_attachment_method(DiskType::Local, AttachMethod::default()).is_ok());
    assert!(validate_attachment_method(DiskType::Local, AttachMethod::DrbdDiskless).is_err());
}

fn qualified(layout: ReplicaLayout) -> PerformancePlacement {
    PerformancePlacement {
        layout,
        diskful_media: vec![
            DiskfulMedia {
                kind: MediaKind::Nvme,
                power_loss_protection: true
            };
            match layout {
                ReplicaLayout::Single => 1,
                ReplicaLayout::TwoDiskful => 2,
                ReplicaLayout::ThreeDiskful => 3,
            }
        ],
        reference_10_gbe: true,
        profile_ceiling: None,
    }
}

#[test]
fn qos_defaults_caps_and_media_match_spec() {
    use PerformanceClass::{Performance, Standard};
    let default = RequestedLimits::default();
    let request = |iops, mbps| RequestedLimits {
        iops: Some(iops),
        mbps: Some(mbps),
    };
    let two = qualified(ReplicaLayout::TwoDiskful);
    let mut three = qualified(ReplicaLayout::ThreeDiskful);
    for (class, size, request, placement, expected) in [
        (Standard, 2, default, &two, (1_000, 125)),
        (Standard, 32, default, &two, (3_000, 125)),
        (Performance, 1, default, &two, (6_000, 250)),
        (Standard, 1, request(1, 1), &two, (1, 1)),
        (
            Standard,
            u64::MAX,
            request(16_000, 500),
            &three,
            (16_000, 500),
        ),
        (
            Performance,
            10,
            request(50_000, 1_000),
            &two,
            (50_000, 1_000),
        ),
        (Performance, 10, request(50_000, 550), &three, (50_000, 550)),
    ] {
        assert_eq!(
            effective_limits(class, size, request, placement).unwrap(),
            IoLimits {
                iops: expected.0,
                mbps: expected.1
            }
        );
    }
    assert_eq!(
        default.normalize(Standard, 2),
        request(1_000, 125).normalize(Standard, 2)
    );
    for (class, size, limits, placement) in [
        (Standard, 0, default, &two),
        (Standard, 2, request(1_001, 125), &two),
        (Standard, 32, request(16_001, 125), &two),
        (Standard, 32, request(2_000, 501), &two),
        (Performance, 1, request(50_001, 125), &two),
        (Performance, 1, request(10_000, 1_001), &two),
        (Performance, 1, request(10_000, 551), &three),
        (Performance, 1, request(0, 1), &two),
        (Performance, 1, request(1, 0), &two),
    ] {
        assert!(matches!(
            effective_limits(class, size, limits, placement),
            Err(ApiError::InvalidArgument(_))
        ));
    }
    three.profile_ceiling = Some(IoLimits {
        iops: 4_000,
        mbps: 300,
    });
    assert!(effective_limits(Performance, 16, request(4_000, 300), &three).is_ok());
    assert!(effective_limits(Performance, 16, request(4_001, 300), &three).is_err());
    assert!(effective_limits(Performance, 16, request(4_000, 301), &three).is_err());
    assert!(effective_limits(Performance, 16, default, &three).is_err());

    let mut placement = two;
    placement.diskful_media[1].power_loss_protection = false;
    assert!(effective_limits(Performance, 20, default, &placement).is_err());
    assert!(effective_limits(Standard, 20, default, &placement).is_ok());
    placement.diskful_media[1] = DiskfulMedia {
        kind: MediaKind::Ssd,
        power_loss_protection: true,
    };
    assert!(effective_limits(Performance, 20, default, &placement).is_err());
    placement.diskful_media.pop();
    assert!(effective_limits(Performance, 20, default, &placement).is_err());
}

#[test]
fn tenant_views_allow_only_public_disk_and_snapshot_metadata() {
    let desired = DiskSettings {
        size_gib: 16,
        class: PerformanceClass::Standard,
        limits: IoLimits {
            iops: 3_000,
            mbps: 125,
        },
    };
    let applied = DiskSettings {
        size_gib: 8,
        limits: IoLimits {
            iops: 2_000,
            mbps: 100,
        },
        ..desired
    };
    let node = NodeBoot {
        node_id: "internal-storage-node".into(),
        boot_id: Uuid::from_u128(1),
    };
    let backing = BackingVolume {
        pool_id: "internal-pool".into(),
        volume_id: "internal-volume".into(),
    };
    let disk = DiskRecord {
        name: DISK.into(),
        uid: Uuid::from_u128(2),
        disk_type: DiskType::Zonal,
        layout: ReplicaLayout::TwoDiskful,
        desired,
        applied: Some(applied),
        lifecycle: DiskLifecycle::Attached,
        redundancy: Redundancy::Degraded,
        envelope: Some(WrappedDek {
            key_version: "internal-version".into(),
            ciphertext: "internal-ciphertext".into(),
        }),
        luks_uuid: Uuid::from_u128(3),
        membership: Membership {
            revision: 4,
            replicas: [
                (&*node.node_id, ReplicaRole::Diskful, Some(backing.clone())),
                (
                    "second-storage-node",
                    ReplicaRole::Diskful,
                    Some(backing.clone()),
                ),
                ("third-storage-node", ReplicaRole::Tiebreaker, None),
            ]
            .map(|(node, role, backing)| ReplicaRecord {
                node_id: node.into(),
                region: "east".into(),
                zone: "east-a".into(),
                failure_domain: "internal-rack".into(),
                role,
                backing,
            })
            .to_vec(),
        },
        observed_replicas: [(
            node.node_id.clone(),
            ReplicaObservation {
                boot_id: node.boot_id,
                membership_revision: 4,
                state: ReplicaState::Current,
                connected: true,
                quorum: true,
            },
        )]
        .into(),
        attachment: Some(Attachment {
            disk_uid: Uuid::from_u128(2),
            vm_uid: Uuid::from_u128(5),
            compute: NodeBoot {
                node_id: "internal-compute-node".into(),
                boot_id: Uuid::from_u128(6),
            },
            method: AttachMethod::NvmeTcp,
            generation: 7,
        }),
        primary: Some(ServingPrimary {
            node: node.clone(),
            epoch: 8,
        }),
    };
    let snapshot = SnapshotRecord {
        name: SNAPSHOT.into(),
        uid: Uuid::from_u128(9),
        disk_uid: disk.uid,
        size_gib: applied.size_gib,
        envelope: disk.envelope.clone().unwrap(),
        luks_uuid: disk.luks_uuid,
        lifecycle: SnapshotLifecycle::Ready,
        redundancy: Redundancy::Degraded,
        barrier_id: Uuid::from_u128(10),
        copies: vec![SnapshotCopy {
            node_id: node.node_id.clone(),
            backing,
            offset_bytes: 0,
            length_bytes: 8 << 30,
        }],
    };
    assert_eq!(
        serde_json::from_value::<DiskRecord>(json!(&disk)).unwrap(),
        disk
    );
    assert_eq!(
        serde_json::from_value::<SnapshotRecord>(json!(&snapshot)).unwrap(),
        snapshot
    );
    let disk_name = ResourceName::parse(DISK).unwrap();
    disk.membership.validate(disk_name, disk.layout).unwrap();
    let mut invalid = disk.membership.clone();
    invalid.replicas[1].zone = "east-b".into();
    assert!(invalid.validate(disk_name, disk.layout).is_err());
    invalid.replicas[1].zone = invalid.replicas[0].zone.clone();
    invalid.replicas[1].node_id = invalid.replicas[0].node_id.clone();
    assert!(invalid.validate(disk_name, disk.layout).is_err());
    let mut attachment = disk.attachment.clone().unwrap();
    attachment.validate_for(&disk).unwrap();
    attachment.method = AttachMethod::DrbdDiskless;
    attachment.compute = node;
    assert!(attachment.validate_for(&disk).is_err());

    assert_eq!(
        json!(DiskView::from_record(&disk)),
        json!({
            "name": DISK,
            "disk_type": "zonal",
            "layout": "two-diskful",
            "desired": { "size_gib": 16, "class": "standard", "limits": {"iops": 3_000, "mbps": 125} },
            "applied": { "size_gib": 8, "class": "standard", "limits": {"iops": 2_000, "mbps": 100} },
            "status": "attached",
            "redundancy": "degraded",
        }),
    );
    assert_eq!(
        json!(SnapshotView::from_record(&snapshot)),
        json!({ "name": SNAPSHOT, "size_gib": 8, "status": "ready", "redundancy": "degraded" }),
    );
    let creating = DiskRecord {
        envelope: None,
        applied: None,
        lifecycle: DiskLifecycle::Creating,
        attachment: None,
        primary: None,
        ..disk
    };
    assert_eq!(
        serde_json::from_value::<DiskRecord>(json!(&creating)).unwrap(),
        creating,
    );
    assert!(json!(DiskView::from_record(&creating))["applied"].is_null());
}
