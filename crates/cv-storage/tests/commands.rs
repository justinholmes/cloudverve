use cv_fabric::CredentialKind;
use cv_iam::{permission::Permission, role};
use cv_storage::fabric::{service_headers, StorageMethod};
use tonic::{Code, Request};

#[test]
fn storage_rpc_contracts_use_distinct_service_permissions() {
    for (method, audience, role_name, kind) in [
        (
            StorageMethod::Execute,
            "cv:node-agent",
            "system.storage-worker",
            CredentialKind::Command,
        ),
        (
            StorageMethod::ValidateDrbd,
            "cv:node-agent",
            "system.storage-worker",
            CredentialKind::Command,
        ),
        (
            StorageMethod::ReleaseKey,
            "cv:control",
            "system.node-agent",
            CredentialKind::Node,
        ),
    ] {
        assert_eq!(method.audience(), audience);
        assert_eq!(method.credential_kind(), kind);
        assert!(role(role_name)
            .unwrap()
            .permissions
            .contains(&method.permission()));
        assert!(method.permission().parse::<Permission>().is_ok());
        assert!(!role("project.owner")
            .unwrap()
            .permissions
            .contains(&method.permission()));
    }
}

#[test]
fn service_headers_reject_missing_or_duplicate_tokens_and_delegations() {
    let mut request = Request::new(());
    assert_eq!(
        service_headers(&request).unwrap_err().code(),
        Code::Unauthenticated
    );
    request
        .metadata_mut()
        .insert("authorization", "Bearer token".parse().unwrap());
    assert_eq!(service_headers(&request).unwrap(), ("token", None));
    request
        .metadata_mut()
        .append("authorization", "Bearer other".parse().unwrap());
    assert_eq!(
        service_headers(&request).unwrap_err().code(),
        Code::Unauthenticated
    );
    request
        .metadata_mut()
        .insert("authorization", "Bearer token".parse().unwrap());
    for value in ["first", "second"] {
        request
            .metadata_mut()
            .append("cv-delegation", value.parse().unwrap());
    }
    assert_eq!(
        service_headers(&request).unwrap_err().code(),
        Code::Unauthenticated
    );
}

fn command(action: cv_storage::fabric::StorageAction) -> cv_storage::fabric::StorageCommand {
    use cv_storage::{
        fabric::{CommandBinding, StorageCommand},
        model::NodeBoot,
    };
    use uuid::Uuid;

    StorageCommand {
        operation: "disk-operation".into(),
        step: "disk-step".into(),
        effect_step_id: None,
        node_effect_id: None,
        binding: CommandBinding {
            disk_uid: Uuid::from_u128(1),
            membership_revision: 8,
            attachment_generation: 2,
            primary_epoch: 9,
            recipient: NodeBoot {
                node_id: "node-a".into(),
                boot_id: Uuid::new_v4(),
            },
        },
        deadline_unix_ms: u64::MAX,
        worker_claim_id: None,
        action,
    }
}

#[test]
fn promotion_receipt_requires_usable_local_data_or_a_qualified_diskless_path() {
    use cv_storage::fabric::{
        DrbdObservation, DrbdPeerObservation, StorageAction, StorageObservation,
    };
    use cv_storage_model::{DrbdNode, DrbdResource, DrbdRole, OnNoQuorum, Protocol, Quorum};

    let resource = DrbdResource {
        name: "volume".into(),
        port: 7789,
        protocol: Protocol::C,
        quorum: Quorum::Majority,
        on_no_quorum: OnNoQuorum::IoError,
        nodes: [
            DrbdRole::Diskful,
            DrbdRole::Diskful,
            DrbdRole::Tiebreaker,
            DrbdRole::Consumer,
        ]
        .into_iter()
        .enumerate()
        .map(|(index, role)| DrbdNode {
            host: format!("node-{index}"),
            node_id: index as u8,
            address: format!("192.0.2.{}:7789", index + 1).parse().unwrap(),
            role,
            backing: Default::default(),
        })
        .collect(),
        volumes: Vec::new(),
        peers: Vec::new(),
    };
    let cmd = command(StorageAction::Promote(resource));
    let mut observed = DrbdObservation {
        local_node_id: Some(0),
        primary: true,
        quorum: true,
        io_suspended: false,
        local_disk_state: "Inconsistent".into(),
        peers: Vec::new(),
    };
    let agrees = |state| StorageObservation::Drbd(state).matches(&cmd);
    assert!(!agrees(observed.clone()));
    observed.local_disk_state = "UpToDate".into();
    assert!(agrees(observed.clone()));
    observed.local_node_id = Some(2);
    assert!(!agrees(observed.clone()));
    observed.local_node_id = Some(3);
    observed.local_disk_state = "Diskless".into();
    assert!(!agrees(observed.clone()));
    observed.peers = ["UpToDate", "UpToDate", "Diskless"]
        .into_iter()
        .enumerate()
        .map(|(index, disk_state)| DrbdPeerObservation {
            node_id: index as u8,
            connected: true,
            primary: false,
            disk_state: disk_state.into(),
            generation: None,
        })
        .collect();
    assert!(agrees(observed));
}

#[test]
fn export_receipt_binds_the_observed_acl_and_namespace_geometry() {
    use cv_storage::fabric::{StorageAction, StorageObservation, TargetChange};
    use cv_storage_model::{
        ExportEvidence, Geometry, HostNqn, Namespace, NamespaceBacking, NamespaceEvidence,
        NvmetConfig, Subsystem,
    };
    use uuid::Uuid;

    let nqn = "nqn.2014-08.org.nvmexpress:uuid:00000000-0000-0000-0000-000000000001";
    let host = "nqn.2026-01.internal.example:compute-a";
    let disk_uid = Uuid::from_u128(1);
    let geometry = Geometry {
        size_bytes: 4096,
        logical_block_size: 512,
    };
    let cmd = command(StorageAction::Export(TargetChange {
        config: NvmetConfig {
            subsystems: vec![Subsystem {
                nqn: nqn.into(),
                fence_generation: 2,
                allow_any_host: false,
                hosts: vec![HostNqn {
                    nqn: host.into(),
                    dhchap_key: None,
                    dhchap_ctrl_key: None,
                }],
                namespaces: vec![Namespace {
                    nsid: 1,
                    device_path: "/dev/mapper/fixture".into(),
                    ana_group: 1,
                    enabled: true,
                    disk_uid,
                    geometry,
                    backing: NamespaceBacking::Serving,
                }],
            }],
            ports: Vec::new(),
        },
        subsystem_nqn: nqn.into(),
        drbd_resource: None,
        serving_device: None,
    }));
    let mut evidence = ExportEvidence {
        allowed_hosts: vec![host.into()],
        namespace: NamespaceEvidence {
            disk_uid,
            nsid: 1,
            geometry,
        },
    };
    let observes = |evidence| {
        StorageObservation::Exported {
            subsystem_nqn: nqn.into(),
            generation: 2,
            evidence,
        }
        .matches(&cmd)
    };
    assert!(!observes(None));
    assert!(observes(Some(evidence.clone())));
    evidence
        .allowed_hosts
        .push("nqn.2026-01.internal.example:unassigned".into());
    assert!(!observes(Some(evidence.clone())));
    evidence.allowed_hosts.pop();
    evidence.namespace.geometry.size_bytes *= 2;
    assert!(!observes(Some(evidence.clone())));

    let StorageAction::Export(mut change) = cmd.action else {
        unreachable!();
    };
    change.config.subsystems[0].fence_generation = 12;
    change.config.subsystems[0].namespaces[0].geometry = evidence.namespace.geometry;
    let resize = command(StorageAction::ResizeExport(change));
    let observed = |generation| StorageObservation::Exported {
        subsystem_nqn: nqn.into(),
        generation,
        evidence: Some(evidence.clone()),
    };
    assert!(!observed(resize.binding.attachment_generation).matches(&resize));
    assert!(observed(12).matches(&resize));
}
